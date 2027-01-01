"""Observable full-lifetime reconciliation and rejection before workload admission."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from test_cpu import receipt
from run_awg import final_accounting
from exit_supervisor import restart_action


class FinalAccountingContracts(unittest.TestCase):
    def test_recorded_kernel_event_and_signal_delivery_stops_remain_distinct(self):
        self.assertEqual(restart_action(4991),(7,19))
        self.assertEqual(restart_action(8393599),(0x4208,0))
        self.assertEqual(restart_action(8390015),(7,0))
        self.assertEqual(restart_action(4735),(7,18))
        self.assertEqual(restart_action(3967),(7,15))

    def test_replace_old_partial_totals_and_reject_incomplete_lifetime_data(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);bank=root/'bank';control=root/'control';bank.mkdir();control.mkdir()
            def save(path,data):path.write_text(json.dumps(data))
            children=[]
            for i,role in enumerate(('echo','client','resources')):
                guest=i+1;host=i+10;tracer=i+100
                r=receipt();r['process_id']=guest;r['children'][0]['parent_pid']=guest
                terminal=dict(pid=guest,at_ns=110,self_before_ns=500,all_reaped_children_before_ns=200,
                    observer_receipt=r,complete=True,
                    attestation=dict(exit_callback_registered_first=True,workload_end_ns=105))
                save(bank/(role+'-terminal.json'),terminal)
                save(control/(role+'-mapping.json'),dict(host_pid=host,guest_pid=guest))
                save(control/(role+'-trace.json'),dict(pid=host,status=0,started_ns=0,finished_ns=200,
                    inclusive_cpu_ns=1000,supervisor_pid=tracer,supervisor_reaped_children_ns=0))
                children.append(dict(pid=tracer,parent_pid=500,started_ns=0,reaped_ns=200,
                                     user_ns=5,system_ns=5,status=0))
            manager=dict(pid=500,complete=True,receipt=dict(complete=True,errors=[],process_id=500,
                started_children=3,children=children,at_ns=201))
            save(control/'manager.json',manager)
            old=dict(complete=True,errors=[],duration_seconds=2,exclusive_role_cpu_ns={'old':240})
            external=dict(pid=501,status=0,inclusive_cpu_ns=100,finished_ns=202)
            result=final_accounting(copy.deepcopy(old),bank,control,external)
            # Arithmetic survives, but absent host-generation provenance is incomplete.
            self.assertFalse(result['complete'])
            self.assertFalse(result['measurement_complete'])
            self.assertEqual(result['exclusive_cpu_seconds'],1240/1e9)
            self.assertEqual(result['exclusive_fraction_two_cores'],1240/4e9)
            self.assertEqual(result['controller_cpu_ns'],100)
            self.assertEqual(result['exclusive_role_cpu_ns'],dict(echo=380,client=380,resources=380))
            for change in (dict(complete=False),dict(receipt=dict(manager['receipt'],started_children=4)),
                           dict(receipt=dict(manager['receipt'],children=children+[children[0]]))):
                save(control/'manager.json',dict(manager,**change))
                failed=final_accounting(copy.deepcopy(old),bank,control,external)
                self.assertFalse(failed['complete']);self.assertIsNone(failed['exclusive_cpu_seconds'])
            save(control/'manager.json',manager)
            (bank/'echo-terminal.json').unlink()
            self.assertFalse(final_accounting(copy.deepcopy(old),bank,control,external)['complete'])
