"""No sockets: kernel-final counters, preserved failure and child coverage."""
import sys
import unittest
import meter


class MeterTests(unittest.TestCase):
    def test_nonzero_exit_is_preserved_with_final_counter(self):
        r=meter.measure([sys.executable,'-c','raise SystemExit(7)'])
        self.assertEqual(r['exit_code'],7)
        self.assertTrue(r['final_wait4'])
        self.assertTrue(r['all_children_reaped'])
        self.assertGreater(r['command_tree_cpu_ns'],0)
        self.assertFalse(r['global_diagnostic_coverage'])
    def test_reaped_child_is_included_once_in_the_root_receipt(self):
        r=meter.measure([sys.executable,'-c',
            'import subprocess,sys; subprocess.run([sys.executable,"-c","sum(range(10000))"],check=True)'])
        self.assertEqual(len(r['wait4']),1)
        self.assertEqual(r['exit_code'],0)
        self.assertTrue(r['generations_complete'])
        self.assertEqual(r['command_tree_cpu_ns'],r['wait4'][0]['cpu_ns'])
    def test_orphan_is_waited_but_missing_generation_is_not_invented(self):
        r=meter.measure([sys.executable,'-c',
            'import os,time; p=os.fork(); time.sleep(.02) if p==0 else None; os._exit(0)'])
        self.assertEqual(len(r['wait4']),2)
        self.assertTrue(r['all_children_reaped'])
        self.assertFalse(r['generations_complete'])
        self.assertEqual(r['command_tree_cpu_ns'],sum(x['cpu_ns']for x in r['wait4']))


if __name__=='__main__':unittest.main()
