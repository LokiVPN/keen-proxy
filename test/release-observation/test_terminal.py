"""CI-only mixed-worker contracts; no application or AWG workload is executed."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

from observer_cpu import Accounting
from terminal_cpu import reconcile, terminal_boundary, usage_ns


WORKER = '''
import atexit, os, subprocess, sys, time
from pathlib import Path
from observer_cpu import Accounting
from terminal_cpu import terminal_boundary
def burn(seconds):
    end=time.process_time()+seconds
    while time.process_time()<end: pass
ledger=Accounting()
burn(.08)
ledger.measure('callback')(burn)(.015)
code='import time; end=time.process_time()+float(__import__("sys").argv[1])\\nwhile time.process_time()<end: pass'
ledger.measure('capture')(ledger.run)([sys.executable,'-c',code,'.02'],timeout=3)
subprocess.run([sys.executable,'-c',code,'.10'],check=True,timeout=3)
ledger.close()
def final():
    terminal_boundary(ledger,sys.argv[1])
    burn(.04)
    Path(sys.argv[1]+'.serialized').write_text('x'*200000)
atexit.register(final)
# Fixture cleanup after observer finish must not become observer CPU.
burn(.09)
raise SystemExit(int(sys.argv[2]))
'''


class TerminalBoundaryContracts(unittest.TestCase):
    def test_full_exit_tail_without_late_workload_or_unrelated_child_cpu(self):
        for exit_code in (0, 7):
            with self.subTest(exit_code=exit_code), tempfile.TemporaryDirectory() as directory:
                output=Path(directory)/'terminal.json'
                started=time.monotonic_ns()
                process=subprocess.Popen([sys.executable,'-B','-c',WORKER,str(output),str(exit_code)],
                                         cwd=Path(__file__).parent)
                pid,status,usage=os.wait4(process.pid,0)
                process.returncode=os.waitstatus_to_exitcode(status)
                self.assertEqual(process.returncode,exit_code)
                terminal=json.loads(output.read_text())
                external=dict(pid=pid,status=status,inclusive_cpu_ns=usage_ns(usage),
                              started_ns=started,finished_ns=time.monotonic_ns())
                result=reconcile(terminal,external)
                if os.environ.get('GITHUB_ACTIONS') == 'true':
                    evidence=Path(os.environ['RUNNER_TEMP'])/'terminal-contract'
                    evidence.mkdir(exist_ok=True)
                    (evidence/f'exit-{exit_code}.json').write_text(json.dumps(
                        dict(terminal=terminal,external=external,reconciled=result),indent=2))
                self.assertEqual((Path(str(output)+'.serialized')).stat().st_size,200000)
                self.assertGreaterEqual(result['terminal_tail_ns'],40_000_000)
                self.assertGreater(result['excluded_preterminal_self_ns'],170_000_000)
                self.assertGreater(result['excluded_all_reaped_children_ns'],120_000_000)
                self.assertEqual(len(terminal['observer_receipt']['children']),1)
                self.assertLess(result['observer_cpu_ns'],180_000_000)
                self.assertGreaterEqual(result['observer_cpu_ns'],75_000_000)
                self.assertEqual(result['observer_cpu_ns'],
                    result['preterminal_observer_ns']+result['terminal_tail_ns'])
                # A killed worker cannot contribute a successful receipt.
                with self.assertRaises(RuntimeError):
                    reconcile(terminal,dict(external,status=9))
                with self.assertRaises(RuntimeError):
                    reconcile(terminal,dict(external,pid=pid+1))
                with self.assertRaises(RuntimeError):
                    reconcile(dict(terminal,complete=False),external)

    def test_live_fixture_child_invalidates_terminal_boundary(self):
        ledger=Accounting(); ledger.close()
        process=subprocess.Popen([sys.executable,'-c','import time; time.sleep(10)'])
        try:
            with tempfile.TemporaryDirectory() as directory:
                with self.assertRaisesRegex(RuntimeError,'live workload'):
                    terminal_boundary(ledger,Path(directory)/'no-receipt.json')
        finally:
            process.kill(); process.wait()

    def test_unsettled_ledger_is_not_a_terminal_receipt(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(RuntimeError):
                terminal_boundary(Accounting(),Path(directory)/'no-receipt.json')
