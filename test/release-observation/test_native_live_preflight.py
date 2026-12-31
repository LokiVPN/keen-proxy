"""No-traffic regressions; synthetic phase/RSS metadata are not kernel evidence."""
import json
from pathlib import Path
import tempfile
import unittest
from native_live_preflight import stimulus,admissible,refusal,verified_early,exit_rss
from host_registration import checked_container


class NativePreflight(unittest.TestCase):
    wm=[4096,16384,4194304];rm=[4096,131072,33554432]

    def test_old_equal_and_fixed_accepted_quota_without_traffic(self):
        for p,ok in ((33554432,False),(75662336,False),(75662592,True)):
            value=stimulus(p,self.wm,self.rm)
            self.assertEqual(value['preparation_queue_screen'],75662336)
            self.assertEqual(admissible(value),ok)
            if not ok:self.assertEqual(refusal(value)['exit'],1)
        self.assertFalse(admissible(stimulus(75662592,self.wm,[4096,131072,67108864])))

    def test_only_proven_before_role_refusal_is_recognized(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d);results=root/'results';results.mkdir()
            manager=dict(roles=[],errors=[],receipt=dict(complete=True,started_children=0,children=[]))
            self.assertIsNone(verified_early(root,1,manager))
            (root/'container.json').write_text(json.dumps([dict(State=dict(Status='exited',ExitCode=1,OOMKilled=False,Running=False,Error=''))]))
            v=stimulus(33554432,self.wm,self.rm)
            (results/'stimulus.json').write_text(json.dumps(v));(results/'preflight-refusal.json').write_text(json.dumps(refusal(v)))
            self.assertEqual(verified_early(root,1,manager)['stage'],'before-role-start')
            with self.assertRaises(RuntimeError):verified_early(root,0,manager)
            with self.assertRaises(RuntimeError):verified_early(root,1,dict(manager,roles=['resources']))
            container=json.loads((root/'container.json').read_text());container[0]['State']['OOMKilled']=True
            (root/'container.json').write_text(json.dumps(container))
            with self.assertRaises(RuntimeError):verified_early(root,1,manager)
            container[0]['State']['OOMKilled']=False;(root/'container.json').write_text(json.dumps(container))
            (results/'observer').mkdir()
            with self.assertRaises(RuntimeError):verified_early(root,1,manager)

    def test_missing_or_over_limit_final_rss_remains_refused(self):
        with tempfile.TemporaryDirectory()as d:
            root=Path(d);self.assertFalse(exit_rss(root)['complete'])
            for i,role in enumerate(('echo','client','resources')):
                (root/(role+'-mapping.json')).write_text(json.dumps(dict(host_pid=i+10,guest_pid=i+1)))
                (root/(role+'-trace.json')).write_text(json.dumps(dict(pid=i+10,maximum_rss_kib=10000,status=0,started_ns=1,finished_ns=2)))
            self.assertTrue(exit_rss(root)['complete'])
            p=root/'echo-trace.json';v=json.loads(p.read_text());v['maximum_rss_kib']=384*1024+1;p.write_text(json.dumps(v))
            self.assertFalse(exit_rss(root)['complete'])
            v['maximum_rss_kib']=10000;v['status']=9;p.write_text(json.dumps(v))
            self.assertFalse(exit_rss(root)['complete'])

    def test_supervisor_requires_the_owned_container_label(self):
        control=Path('/controlled');value=dict(Mounts=[dict(Source=str(control),Destination='/observer-control')],Config=dict(Labels={}))
        with self.assertRaises(RuntimeError):checked_container(control,[value])
        value['Config']['Labels']['keenproxy.memory.owner']='isolated-native'
        self.assertEqual(checked_container(control,[value]),value)


if __name__=='__main__':unittest.main()
