"""CI-only mode refusal and one-count external-waiter accounting contracts."""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from common import SOURCE
from comparison_evidence import capabilities_match,mount_cases,mounts_match
from launcher_boundary import reconcile
from native_handoff_probe import MODE,programs,render


def stat(pid,parent,start):
    fields=['S',str(parent)]+['0']*17+[str(start)]+['0']*32
    return str(pid)+' (owned) '+' '.join(fields)


def child(pid,parent,start,cpu):
    return dict(pid=pid,parent_pid=parent,starttime=start,identity_before=stat(pid,parent,start),
         started_ns=2,finished_ns=90,status=0,inclusive_cpu_ns=cpu)


class NativeHandoffContracts(unittest.TestCase):
    def test_complete_saved_mount_pair_and_invalid_variants(self):
        # Full run 53111437689 entry schema/order; only own Source paths relocated.
        pair=[dict(Type='bind',Source='/owned/results',Destination='/results',Mode='',RW=True,Propagation='rprivate'),
              dict(Type='bind',Source='/owned/container-tmp',Destination='/native-tmp',Mode='',RW=True,Propagation='rprivate')]
        for name,left,right,wanted in mount_cases(pair):
            with self.subTest(name=name):
                before=copy.deepcopy((left,right))
                self.assertIs(mounts_match(left,right),wanted)
                self.assertEqual((left,right),before)

    def test_saved_helper_capabilities_require_exact_list(self):
        # Both real created helpers in run 53109497234 returned this pair.
        observed=['CAP_CHOWN','CAP_DAC_OVERRIDE']
        self.assertTrue(capabilities_match('evidence-handoff',observed))
        invalid=[['CHOWN','DAC_OVERRIDE'],observed[:1],observed+['CAP_NET_ADMIN'],
                 observed+[observed[0]],list(reversed(observed)),tuple(observed),
                 set(observed),'CAP_CHOWN',None,{},True,[]]
        for value in invalid:
            with self.subTest(value=value):
                self.assertFalse(capabilities_match('evidence-handoff',value))
        for value in (None,[]):
            self.assertTrue(capabilities_match('diagnostic-results-producer',value))
        self.assertFalse(capabilities_match('diagnostic-results-producer',observed))

    def test_invalid_mode_stops_before_native_output_or_docker(self):
        frozen=subprocess.check_output(['git','show',SOURCE+':test/memory/run.sh'],text=True)
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);control=root/'control';control.mkdir()
            (control/'context.json').write_text(json.dumps(dict(invocation='guard-contract')))
            program,_=programs(frozen,'guard-contract')
            image=dict(image='owned-prepared-image',id='sha256:'+'0'*64,owner='own-run')
            source=root/'source';driver=root/'driver.sh';driver.write_text(render(frozen,source,control,program,image))
            for mode,no_load,args in ((None,'1',['--stress']),('wrong','1',['--stress']),
                                      (MODE,'0',['--stress']),(MODE,'1',['--stress','extra'])):
                with self.subTest(mode=mode,no_load=no_load,args=args):
                    env=dict(PATH=os.environ['PATH'],KEENPROXY_NO_LOAD=no_load)
                    if mode is not None:env['KEENPROXY_NATIVE_HANDOFF_MODE']=mode
                    result=subprocess.run(['sh',str(driver),*args],env=env,capture_output=True,text=True)
                    self.assertEqual(result.returncode,64)
                    self.assertIn('explicit selected native handoff mode required',result.stderr)
                    self.assertFalse(source.exists())

    def test_nonzero_measured_overlap_is_subtracted_once_and_unknowns_refuse(self):
        controller=child(200,100,6,10);work=child(201,100,8,20)
        waiter=child(250,200,9,8);waiter.update(started_ns=3,finished_ns=80)
        trace=dict(pid=500,supervisor_pid=300,identity_before=stat(500,600,7),
             started_ns=4,finished_ns=70,status=0,inclusive_cpu_ns=7,supervisor_reaped_children_ns=3)
        bundle=dict(name='evidence-handoff',trace=trace,waiter=waiter,covered_host=controller,
             tracer_identity=stat(300,250,10),mapping=dict(host_pid=500,host_stat=stat(500,600,7),
                 owner='own-run',container='own-container',source_sha256='0'*64),source_sha256='0'*64,
             diagnostic_boundary='evidence-handoff',cost_class='diagnostic',diagnostic_evidence_only=True)
        scope=dict(complete=True,measure_only=True,non_cpu_admission=False,covered=[controller],excluded=[],
             mixed=[work],outside=[bundle],base_cpu_ns=10,base_normalization_kind='host-only',
             tracees_already_normalized={},normalization_identity=None,duration_seconds=None,
             external_requirements=['evidence-handoff'])
        sealed=dict(settled=True,pid=100,starttime=5,parent_pid=1,threads=[100],children={'100':[]},at_ns=100,scope=scope)
        external=dict(pid=100,starttime=5,parent_pid=1,identity_before=stat(100,1,5),
             started_ns=1,finished_ns=101,status=0,inclusive_cpu_ns=50)
        result=reconcile(sealed,external)
        self.assertEqual(result['known_scope_cpu_ns'],50+7-3)
        self.assertEqual(result['external_tracee_net_cpu_ns'],4)
        self.assertEqual(result['diagnostic_lower_bound_cpu_ns'],34)
        self.assertTrue(result['measurement_complete'])
        self.assertFalse(result['classification_complete'])
        self.assertIsNone(result['observer_cpu_ns']);self.assertIsNone(result['fraction_two_cores'])
        for fault in ('missing','duplicate','mixed-covered'):
            with self.subTest(fault=fault):
                broken=copy.deepcopy(sealed)
                if fault=='missing':broken['scope']['outside']=[]
                elif fault=='duplicate':broken['scope']['outside'].append(copy.deepcopy(bundle))
                else:broken['scope']['mixed'].append(copy.deepcopy(controller))
                failed=reconcile(broken,external)
                self.assertFalse(failed['complete']);self.assertFalse(failed['admitted'])
                self.assertIsNone(failed['observer_cpu_ns'])


if __name__=='__main__':unittest.main()
