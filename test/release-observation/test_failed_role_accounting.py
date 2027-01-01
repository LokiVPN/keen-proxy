"""CI-only replay of verified original final counters; never starts a workload."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch
import urllib.request
import zipfile
from sampler_checks import SafeRedirect
from common import REPO
import normalization_identity as ni
from run_awg import final_accounting
from observation_quality import observation_quality

PARENT='43cd1cff92c9e7dbc0bc553ca19f1e0f498a1062'
DIGEST='7bde14738a820d9d1b778fd91790b75588c32fdf78c20f2ce8afbc2a8d4088e3'


class FailedRoleAccounting(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get('GITHUB_ACTIONS')!='true':raise RuntimeError('saved-data CI only')
        cls.root=Path(os.environ['RUNNER_TEMP'])/'phase-audit';cls.root.mkdir(parents=True,exist_ok=True)
        req=urllib.request.Request(f'https://api.github.com/repos/{REPO}/actions/artifacts/18392194393/zip',headers={'Authorization':'Bearer '+os.environ['GITHUB_TOKEN'],'Accept':'application/vnd.github+json'})
        with urllib.request.build_opener(SafeRedirect).open(req,timeout=60)as response:raw=response.read(5019245)
        if len(raw)!=5019244 or hashlib.sha256(raw).hexdigest()!=DIGEST:raise RuntimeError('original artifact mismatch')
        archive=cls.root/'original-18392194393.zip';archive.write_bytes(raw)
        with zipfile.ZipFile(archive)as z:
            if z.testzip()is not None:raise RuntimeError('original ZIP CRC')
            for item in z.infolist():
                name=item.filename
                if name.startswith('native-oracle/experiment/')and name.endswith('.json')and('/control/'in name or'/results/observer/'in name or name.endswith('runtime-accounting.json')or name.endswith('results/client-verdict.json')):
                    if item.file_size>2*1024**2:raise RuntimeError('saved JSON cap')
                    p=Path(name)
                    if p.is_absolute()or'..'in p.parts:raise RuntimeError('unsafe original member')
                    target=cls.root/p;target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(z.read(item))
        cls.exp=cls.root/'native-oracle/experiment';cls.bank=cls.exp/'results/observer';cls.control=cls.exp/'control'
        cls.seed=json.loads((cls.exp/'runtime-accounting.json').read_text());cls.external=json.loads((cls.control/'external.json').read_text())
        cls.context=json.loads((cls.control/'normalization-context.json').read_text())
        cls.parent=types.ModuleType('parent_normalization')
        exec(compile(subprocess.check_output(['git','show',PARENT+':test/release-observation/normalization_identity.py']),'<exact-parent-normalization>','exec'),cls.parent.__dict__)
        with patch.object(ni,'load_context',return_value=cls.context):
            cls.new=final_accounting(copy.deepcopy(cls.seed),cls.bank,cls.control,cls.external)
        cls.inv=cls.new['normalization_identity']

    def test_original_failure_retains_measured_work_and_original_success_refusal(self):
        with self.assertRaisesRegex(RuntimeError,'normalized terminal accounting incomplete'):self.parent.validate(self.inv)
        result=ni.measurement(self.inv)
        self.assertEqual(result['base_cpu_ns'],1093850292)
        self.assertTrue(self.new['measurement_complete']);self.assertTrue(self.new['complete'])
        self.assertFalse(self.new['roles_successful']);self.assertEqual(result['role_exit_statuses']['client'],256)
        self.assertEqual(self.new['role_failure'],'normalized terminal accounting incomplete')
        self.assertEqual(self.new['full_role_receipts']['client']['observer_cpu_ns'],95616656)
        self.assertEqual(self.new['normalization_identity']['roles']['client']['trace']['inclusive_cpu_ns'],206799000)
        with self.assertRaisesRegex(RuntimeError,'normalized terminal accounting incomplete'):ni.validate(self.inv)
        original=json.loads((self.exp/'results/client-verdict.json').read_text())
        failed=next(r for r in original['results']if r['stream']==0)
        self.assertEqual(failed['send']['error'],'ConnectionResetError');self.assertEqual(failed['send']['errno'],104)
        (self.root/'replay-result.json').write_text(json.dumps(dict(measurement_complete=True,roles_successful=False,quality=False,base_cpu_ns=result['base_cpu_ns'],role_exit_statuses=result['role_exit_statuses'],original_error=self.new['role_failure'],primary_exit_preserved=1,primary_io_error=failed['send']),indent=2))

    def test_successful_control_identical_between_parent_and_candidate(self):
        # Explicitly derived successful status control; original failed data stays intact.
        good=copy.deepcopy(self.inv);good['roles']['client']['trace']['status']=0;good['summaries']['client']['exit_status']=0
        before=self.parent.validate(good);after=ni.validate(good)
        self.assertEqual(before['base_cpu_ns'],after['base_cpu_ns']);self.assertTrue(after['roles_successful'])
        self.assertEqual(before['identities'],after['identities'])

    def test_missing_final_counter_status_identity_duplicate_and_overlap_refuse(self):
        for fault in('final','status','identity','duplicate','overlap'):
            broken=copy.deepcopy(self.inv)
            if fault=='final':del broken['roles']['client']['trace']['inclusive_cpu_ns']
            elif fault=='status':broken['roles']['client']['trace']['status']=0
            elif fault=='identity':broken['roles']['client']['trace']['pid']+=1
            elif fault=='duplicate':broken['manager']['receipt']['children'].append(copy.deepcopy(broken['manager']['receipt']['children'][0]))
            else:broken['roles']['client']['binding']['tracee']=copy.deepcopy(broken['roles']['echo']['binding']['tracee'])
            with self.subTest(fault=fault),self.assertRaises((RuntimeError,KeyError)):ni.measurement(broken)

    def test_actual_failed_role_retains_full_quality_false(self):
        # Exercise the real full-quality entry on unchanged saved summaries.
        summaries={r:json.loads((self.bank/(r+'-summary.json')).read_text())for r in('echo','client','resources')}
        result=observation_quality(summaries,[],self.new)
        self.assertFalse(result['quality'])


    def test_role_success_remains_an_independent_quality_conjunct(self):
        # Derived full-quality fixture isolates the success decision; no CPU claim.
        echo=[dict(stream=i,pattern_matched=True,write_anchor={'frontier':{'complete':True}},
                   write_frontier={'complete':True},peer=['127.0.0.1',2])for i in range(32)]
        summaries={r:dict(cap=False,errors=[],connections=echo if r=='echo'else[dict(local=['127.0.0.1',1])for i in range(32)]if r=='client'else[])for r in('echo','client','resources')}
        tcp={r:dict(output='x x x 127.0.0.1:1 127.0.0.1:2',sockets=[])for r in('daemon','server')}
        frames=[dict(tcp=tcp,cgroup={'value':1},tasks=[{'schedstat':[1,0,0]}])for i in range(2)]
        accounting=dict(complete=True,base_normalization_kind='roles',roles_successful=True,exclusive_fraction_two_cores=0)
        self.assertTrue(observation_quality(summaries,frames,accounting)['quality'])
        accounting['roles_successful']=False
        self.assertFalse(observation_quality(summaries,frames,accounting)['quality'])


if __name__=='__main__':unittest.main()
