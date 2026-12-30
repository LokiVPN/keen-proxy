"""CI-only contracts for exclusive CPU ownership and incomplete evidence."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from common import BRANCH, PREVIOUS, REPO, admission
from observer_cpu import Accounting
from run_awg import cpu_evidence, receipt_cpu


def receipt():
    return {'complete': True, 'errors': [], 'process_id': 1, 'at_ns': 100,
            'self_cpu_ns': 50, 'child_cpu_ns': 30, 'started_children': 1,
            'threads': [{'tid': 1, 'cpu_ns': 50, 'categories': {'callback': 50}}],
            'children': [{'pid': 2, 'parent_pid': 1, 'started_ns': 0, 'reaped_ns': 90,
                          'user_ns': 20, 'system_ns': 10}]}


class ExclusiveCPUContracts(unittest.TestCase):
    def test_normal_observer_finish_publishes_settled_cpu_receipt(self):
        script = ('import observer; from pathlib import Path; import sys; '
                  'observer.OUT=Path(sys.argv[1]); observer.start("echo"); '
                  'observer.checkpoint("contract"); observer.finish()')
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run([sys.executable, '-B', '-c', script, directory],
                           cwd=Path(__file__).parent, check=True, timeout=5)
            summary = json.loads((Path(directory)/'echo-summary.json').read_text())
        row = summary['exclusive_cpu']
        self.assertTrue(row['complete'])
        self.assertEqual(len(row['threads']), 2)
        self.assertGreater(receipt_cpu(row), 0)
        self.assertEqual(row['children'], [])

    def test_nested_callbacks_are_counted_once(self):
        ledger = Accounting()
        @ledger.measure('inner')
        def inner():
            return 7
        @ledger.measure('outer')
        def outer():
            return inner()
        with patch('observer_cpu.time.thread_time_ns', side_effect=[100, 150]):
            self.assertEqual(outer(), 7)
        ledger.close()
        row = ledger.snapshot()
        self.assertEqual(row['self_cpu_ns'], 50)
        self.assertEqual(row['threads'][0]['categories'], {'outer': 50})
        self.assertEqual(receipt_cpu(row), 50)

    def test_sampler_thread_and_callback_have_disjoint_cpu(self):
        ledger = Accounting()
        @ledger.measure('sampler', whole_thread=True)
        def sampler():
            sum(range(10000))
        @ledger.measure('callback')
        def callback():
            sum(range(10000))
        thread = threading.Thread(target=sampler)
        thread.start()
        callback()
        thread.join()
        ledger.close()
        row = ledger.snapshot()
        self.assertEqual(len(row['threads']), 2)
        self.assertGreater(receipt_cpu(row), 0)
        self.assertEqual(row['self_cpu_ns'], sum(x['cpu_ns'] for x in row['threads']))

    def test_repeated_scopes_preserve_accumulated_cpu_and_categories(self):
        ledger = Accounting()
        @ledger.measure('callback')
        def callback():
            return sum(range(10000))
        callback()
        first = ledger.snapshot()['self_cpu_ns']
        for _ in range(10):
            callback()
        ledger.close()
        receipt = ledger.snapshot()
        self.assertTrue(receipt['complete'])
        self.assertEqual(len(receipt['threads']),1)
        self.assertEqual(receipt['threads'][0]['scopes'],11)
        self.assertGreater(receipt_cpu(receipt),first)
        self.assertEqual(receipt['threads'][0]['categories']['callback'],receipt['self_cpu_ns'])

    def test_unrelated_reaped_client_cannot_enter_owned_child_cpu(self):
        ledger = Accounting()
        unrelated = subprocess.Popen([sys.executable, '-c',
            'import time; end=time.process_time()+.35\nwhile time.process_time()<end: pass'])
        reaper = threading.Thread(target=unrelated.wait)
        reaper.start()
        result = ledger.run([sys.executable, '-c', 'import time; time.sleep(.8); print("capture")'], timeout=5)
        reaper.join()
        ledger.close()
        row = ledger.snapshot()
        self.assertEqual(result.stdout.strip(), 'capture')
        self.assertEqual(len(row['children']), 1)
        self.assertEqual(row['children'][0]['pid'], result.observer_child_pid)
        self.assertNotEqual(row['children'][0]['pid'], unrelated.pid)
        self.assertLess(row['child_cpu_ns'], 200_000_000)
        self.assertTrue(row['complete'])

    def test_owned_child_includes_waited_descendant_cpu_once(self):
        ledger = Accounting()
        burn = 'import time; end=time.process_time()+.08\nwhile time.process_time()<end: pass'
        script = 'import subprocess,sys; subprocess.run([sys.executable,"-c",sys.argv[1]],check=True)'
        result = ledger.run([sys.executable, '-c', script, burn], timeout=5)
        ledger.close()
        row = ledger.snapshot()
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(row['children']), 1)
        self.assertGreaterEqual(row['child_cpu_ns'], 80_000_000)
        self.assertEqual(row['child_cpu_ns'], sum(x['user_ns']+x['system_ns'] for x in row['children']))

    def test_timeout_and_nonzero_exit_still_have_child_usage(self):
        ledger = Accounting()
        with self.assertRaises(subprocess.TimeoutExpired):
            ledger.run([sys.executable, '-c', 'import time; time.sleep(5)'], timeout=.03)
        result = ledger.run([sys.executable, '-c', 'raise SystemExit(7)'], timeout=5)
        ledger.close()
        row = ledger.snapshot()
        self.assertEqual(result.returncode, 7)
        self.assertEqual(row['started_children'], 2)
        self.assertEqual(len(row['children']), 2)
        self.assertTrue(row['complete'])
        self.assertTrue(os.WIFSIGNALED(row['children'][0]['status']))

    def test_missing_or_duplicate_receipts_and_unsettled_threads_are_rejected(self):
        for field in ['complete', 'errors', 'threads', 'children', 'started_children', 'self_cpu_ns']:
            row = receipt()
            del row[field]
            with self.assertRaises((KeyError, RuntimeError)):
                receipt_cpu(row)
        for change in [dict(complete=False), dict(started_children=2), dict(self_cpu_ns=51),
                       dict(errors=['missing rusage']), dict(child_cpu_ns=-1)]:
            row = dict(receipt(), **change)
            with self.assertRaises(RuntimeError):
                receipt_cpu(row)
        row = receipt()
        row['children'] *= 2
        row['started_children'] = 2
        with self.assertRaises(RuntimeError):
            receipt_cpu(row)
        ledger = Accounting()
        started, stop = threading.Event(), threading.Event()
        @ledger.measure('sampler', whole_thread=True)
        def active():
            started.set()
            stop.wait(2)
        thread = threading.Thread(target=active)
        thread.start()
        started.wait(2)
        ledger.close()
        stop.set()
        thread.join()
        self.assertFalse(ledger.snapshot()['complete'])

    def test_exclusive_formula_keeps_raw_legacy_comparison_and_never_imputes(self):
        summaries = {role: {'exclusive_cpu': receipt(), 'callback_cpu_ns': 20,
                     'sampler_cpu_ns': 30, 'child_cpu_ns': 900} for role in ['echo', 'client', 'resources']}
        result = cpu_evidence(summaries, 2)
        self.assertTrue(result['complete'])
        self.assertEqual(result['exclusive_cpu_seconds'], 240/1e9)
        self.assertEqual(result['exclusive_fraction_two_cores'], 240/1e9/4)
        self.assertEqual(result['legacy_cpu_seconds'], 2850/1e9)
        self.assertEqual(result['raw_exclusive']['resources'], receipt())
        del summaries['client']['exclusive_cpu']
        result = cpu_evidence(summaries, 2)
        self.assertFalse(result['complete'])
        self.assertIsNone(result['exclusive_cpu_seconds'])
        self.assertIsNone(result['exclusive_fraction_two_cores'])


class OneSuccessorAdmission(unittest.TestCase):
    def test_only_direct_nonforced_successor_attempt_one_is_admitted(self):
        after = '1'*40
        original = {'before': PREVIOUS, 'after': after, 'created': False, 'deleted': False, 'forced': False}
        with tempfile.TemporaryDirectory() as directory:
            event_path = Path(directory)/'event.json'
            env = {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted',
                   'GITHUB_REPOSITORY': REPO, 'GITHUB_REPOSITORY_ID': '1467580052',
                   'GITHUB_REF': BRANCH, 'GITHUB_EVENT_NAME': 'push', 'GITHUB_RUN_ATTEMPT': '1',
                   'GITHUB_EVENT_PATH': str(event_path), 'GITHUB_SHA': after}
            outputs = [f'{after} {PREVIOUS}\n', 'A\ttest/release-observation/observer.py\n']
            event_path.write_text(json.dumps(original))
            with patch.dict(os.environ, env, clear=True), patch('common.subprocess.run'), \
                    patch('common.subprocess.check_output', side_effect=outputs):
                admission()
            for change in [dict(before=after), dict(forced=True), dict(created=True), dict(deleted=True), dict(after='2'*40)]:
                event_path.write_text(json.dumps(dict(original, **change)))
                with patch.dict(os.environ, env, clear=True), self.assertRaises(RuntimeError):
                    admission()
            event_path.write_text(json.dumps(original))
            with patch.dict(os.environ, dict(env, GITHUB_RUN_ATTEMPT='2'), clear=True), self.assertRaises(RuntimeError):
                admission()
            with patch.dict(os.environ, env, clear=True), patch('common.subprocess.check_output', return_value=f'{after} {after}\n'), \
                    self.assertRaises(RuntimeError):
                admission()
