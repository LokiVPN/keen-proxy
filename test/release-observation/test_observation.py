"""CI-only tests of correlation, non-consuming metrics and input rejection."""
import copy
import json
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'release-migration'))
from verify_payload import attestation_policy, expected_assets, SOURCE, REPO, main as admit_migration
from observer import accepted_write, identify, tcp_info
from run_awg import observed_fixture, summarize
from common import DAEMON, SERVER


class ObservationContracts(unittest.TestCase):
    def test_existing_patterns_map_all_streams_without_publishing_bytes(self):
        for stream in range(32):
            data = bytes((stream*17+i*31+9)&255 for i in range(1024))
            self.assertEqual(identify(data), stream)
            altered = bytearray(data)
            altered[7] ^= 1
            self.assertIsNone(identify(altered))
        self.assertIsNone(identify(b''))
        self.assertIsNone(identify(b'\x09'))

    def test_tcp_queue_observation_does_not_consume_data(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            with socket.create_connection(listener.getsockname(), timeout=2) as sender:
                receiver, _ = listener.accept()
                with receiver:
                    receiver.settimeout(2)
                    sender.sendall(b'synthetic-observer-test')
                    row = tcp_info(receiver)
                    self.assertIn('bytes_acked', row)
                    self.assertIn('send_q', row)
                    self.assertEqual(receiver.recv(64), b'synthetic-observer-test')

    def test_partial_sendall_accounts_for_concurrent_acks_and_remaining_queue(self):
        before = {'bytes_acked': 1000, 'send_q': 300}
        after = {'bytes_acked': 1400, 'send_q': 150}
        self.assertEqual(accepted_write(before, after), 250)

    def test_checkpoint_cannot_replace_original_final_client_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            run = root/'.agents-work/memory-regression/run.synthetic'
            stress = run/'results/stress'
            artifacts, bank = stress/'stress.artifacts', stress/'observer'
            artifacts.mkdir(parents=True)
            bank.mkdir()
            evidence = root/'evidence'
            evidence.mkdir()
            (run/'manifest.txt').write_text(f'candidate={SOURCE}\ncandidate_sha256={DAEMON}\nsbserver_sha256={SERVER}\n')
            (stress/'stress.json').write_text(json.dumps({'success': True}))
            (stress/'stress.state.json').write_text(json.dumps({'Status': 'exited', 'ExitCode': 0}))
            (artifacts/'stress.json').write_text(json.dumps({'original_publication': True}))
            (artifacts/'server-active.json').write_text(json.dumps({'tcp_connections': 0}))
            (bank/'client-final.json').write_text(json.dumps({'sampler_checkpoint': True}))
            frame = {'at_ns': 0, 'finished_ns': 1_000_000_000, 'cgroup': {'cpu.stat': 'present'},
                     'tcp': {'daemon': {}, 'server': {}}, 'tasks': [{'schedstat': [1, 0, 1]}]}
            for role in ['echo', 'client', 'resources']:
                summary = {'callback_cpu_ns': 0, 'sampler_cpu_ns': 0, 'child_cpu_ns': 0,
                           'cap': False, 'errors': [], 'connections': []}
                if role == 'echo':
                    summary['connections'] = [{'stream': n, 'pattern_matched': True} for n in range(32)]
                (bank/(role+'-summary.json')).write_text(json.dumps(summary))
                (bank/(role+'.jsonl')).write_text((json.dumps(frame)+'\n')*2)
            self.assertTrue(summarize(root, evidence, 0, 1))
            self.assertEqual(json.loads((evidence/'client-final.json').read_text()), {'original_publication': True})
            self.assertEqual(json.loads((evidence/'checkpoint-client-final.json').read_text()), {'sampler_checkpoint': True})

    def test_patch_preserves_original_fixture_logic(self):
        for name in ['scenario.py', 'stress.py']:
            observed_fixture((Path('test/memory')/name).read_text(), name)

    def test_attestation_rejects_another_run_source_or_subject(self):
        invocation = 'https://github.com/'+REPO+'/actions/runs/123/attempts/1'
        cert = {'sourceRepositoryIdentifier':'1467580052', 'sourceRepositoryURI':'https://github.com/'+REPO,
                'sourceRepositoryDigest':SOURCE, 'buildSignerDigest':SOURCE, 'sourceRepositoryRef':'refs/tags/v0.18.0',
                'buildSignerURI':f'https://github.com/{REPO}/.github/workflows/release.yml@refs/tags/v0.18.0',
                'runnerEnvironment':'github-hosted', 'issuer':'https://token.actions.githubusercontent.com',
                'runInvocationURI':invocation}
        values = [{'verificationResult':{'signature':{'certificate':cert},'statement':{
            'predicateType':'https://slsa.dev/provenance/v1',
            'subject':[{'name':'binary','digest':{'sha256':'a'*64}}]}}}]
        self.assertTrue(attestation_policy(values, 'binary', 'a'*64, 'v0.18.0', SOURCE, invocation))
        for key, wrong in [('sourceRepositoryDigest','b'*40), ('runInvocationURI',invocation+'2'),
                           ('runnerEnvironment','self-hosted'), ('sourceRepositoryIdentifier','1')]:
            changed = copy.deepcopy(values)
            changed[0]['verificationResult']['signature']['certificate'][key] = wrong
            self.assertFalse(attestation_policy(changed,'binary','a'*64,'v0.18.0',SOURCE,invocation))
        self.assertFalse(attestation_policy(values,'binary','b'*64,'v0.18.0',SOURCE,invocation))

    def test_asset_contract_includes_real_migration_files(self):
        names = expected_assets()
        self.assertIn('keenproxy-linux-arm64', names)
        self.assertIn('keenproxy_0.18.0_arm64.ipk', names)
        self.assertIn('keenproxy-source.tar.gz', names)
        self.assertIn('SHA256SUMS', names)

    def test_migration_default_is_blocked_without_substitute_run(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            inputs = root/'inputs.json'
            inputs.write_text(json.dumps({'release_run_id':None}))
            output, summary = root/'output', root/'summary'
            with patch.dict('os.environ', GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary)), \
                 patch.object(sys, 'argv', ['verify_payload.py','--inputs',str(inputs),'--work',str(root/'work')]):
                admit_migration()
            self.assertIn('ready=false', output.read_text())
            self.assertEqual(json.loads((root/'work/evidence/blocked.json').read_text())['status'],'BLOCKED')
            self.assertFalse((root/'work/vm').exists())
            self.assertFalse((root/'work/payload').exists())


if __name__ == '__main__':
    unittest.main()
