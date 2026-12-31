"""CI-only tests of correlation, non-consuming metrics and input rejection."""
import copy
import json
from pathlib import Path
import socket
import shutil
import subprocess
import os
import sys
import tempfile
import unittest
from unittest.mock import patch

from observer import accepted_write, identify, tcp_info
from run_awg import observed_fixture, summarize, prepare_fixture
from common import DAEMON, SERVER, SOURCE


class ObservationContracts(unittest.TestCase):
    def test_staged_real_fixture_imports_observer_with_its_frontier_dependency(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for name in ('scenario.py','stress.py'):
                shutil.copyfile(Path('test/memory')/name,root/name)
            prepare_fixture(root)
            environment=dict(os.environ)
            environment.pop('KEENPROXY_OBSERVER_CONTROL',None)
            subprocess.run([sys.executable,'-B','-c','import ci_observer; import scenario; import stress'],
                           cwd=root,env=environment,check=True)

    def test_long_pause_cannot_turn_full_16_mib_trace_into_complete_data(self):
        import io
        import observer
        counters=dict(observer.COUNTS,bytes=0,frames=0,cap=False)
        output=io.StringIO()
        with patch.object(observer,'COUNTS',counters):
            row={'raw':'x'*65536}
            while observer.write_frame(output,row):
                pass
            accepted=output.getvalue()
            self.assertTrue(counters['cap'])
            self.assertLessEqual(len(accepted),16*1024**2)
            self.assertGreater(len(accepted),16*1024**2-66000)
            self.assertFalse(observer.write_frame(output,row))
            self.assertEqual(output.getvalue(),accepted)
            self.assertEqual(counters['bytes'],len(accepted))

    def test_first_timeout_retains_both_namespaces_only_for_failed_owner(self):
        import observer
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            (root/'namespace-targets.json').write_text(json.dumps({'daemon':10,'server':20}))
            with patch.multiple(observer,OUT=root,ROLE='echo',FIRST_FAILURE={'cid':7,'at_ns':123,'action':'write'}), \
                    patch.object(observer,'sample',return_value={'rows':[],'at_ns':124}), \
                    patch.object(observer,'namespace_tcp',side_effect=lambda pid:{'pid':pid,'at_ns':125,'finished_ns':126}):
                observer.checkpoint('first-timeout',8)
                self.assertFalse((root/'echo-first-timeout.json').exists())
                observer.checkpoint('first-timeout',7)
                result=json.loads((root/'echo-first-timeout.json').read_text())
                self.assertEqual(result['trigger']['cid'],7)
                self.assertEqual(result['pre_close_tcp']['daemon']['pid'],10)
                self.assertEqual(result['pre_close_tcp']['server']['pid'],20)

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
                    self.assertGreater(row['sndbuf'], 0)
                    self.assertGreater(row['rcvbuf'], 0)
                    self.assertLessEqual(row['snapshot_begin_ns'], row['snapshot_end_ns'])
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
            frame['tcp'] = {role: {'sockets': [], 'output': '\n'.join(
                f'1 0 0 127.0.0.1:7901 127.0.0.1:{10000+n}' for n in range(32))}
                for role in ['daemon','server']}
            for role in ['echo', 'client', 'resources']:
                summary = {'callback_cpu_ns': 0, 'sampler_cpu_ns': 0, 'child_cpu_ns': 0,
                           'cap': False, 'errors': [], 'connections': [],
                           'exclusive_cpu': {'complete': True, 'errors': [], 'process_id': 1, 'at_ns': 1,
                               'self_cpu_ns': 0, 'child_cpu_ns': 0, 'started_children': 0, 'children': [],
                               'threads': [{'tid': 1, 'cpu_ns': 0, 'categories': {'sampler': 0}}]}}
                if role == 'echo':
                    summary['connections'] = [{'stream': n, 'pattern_matched': True,
                        'write_frontier': {'complete':True},'write_anchor':{'frontier':{'complete':True}},
                        'peer': ['127.0.0.1',10000+n]} for n in range(32)]
                if role == 'client':
                    summary['connections'] = [{'stream': n, 'local': ['127.0.0.1',10000+n]} for n in range(32)]
                (bank/(role+'-summary.json')).write_text(json.dumps(summary))
                (bank/(role+'.jsonl')).write_text((json.dumps(frame)+'\n')*2)
            self.assertTrue(summarize(root, evidence, 0, 1))
            self.assertEqual(json.loads((evidence/'client-final.json').read_text()), {'original_publication': True})
            self.assertEqual(json.loads((evidence/'checkpoint-client-final.json').read_text()), {'sampler_checkpoint': True})
            echo_path=bank/'echo-summary.json'
            echo=json.loads(echo_path.read_text())
            echo['connections'][0]['write_frontier']['complete']=False
            echo_path.write_text(json.dumps(echo))
            self.assertFalse(summarize(root,evidence,0,1))
            self.assertFalse(json.loads((evidence/'observation.json').read_text())['write_frontier_coverage'])
            echo['connections'][0]['write_frontier']['complete']=True
            echo_path.write_text(json.dumps(echo))
            summary_path = bank/'client-summary.json'
            summary = json.loads(summary_path.read_text())
            del summary['exclusive_cpu']
            summary_path.write_text(json.dumps(summary))
            self.assertFalse(summarize(root, evidence, 0, 1))
            observation = json.loads((evidence/'observation.json').read_text())
            self.assertTrue(observation['original_success'])
            self.assertIsNone(observation['observer_cpu_fraction_two_cores'])
            self.assertFalse(observation['observer_cpu_accounting_complete'])

    def test_patch_preserves_original_fixture_logic(self):
        for name in ['scenario.py', 'stress.py']:
            observed_fixture((Path('test/memory')/name).read_text(), name)


if __name__ == '__main__':
    unittest.main()
