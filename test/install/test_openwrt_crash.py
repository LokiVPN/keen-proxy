"""Reject the historical false success through the crash test's normal entry."""
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'openwrt'))
import crash


def result(text='', code=0):
    return subprocess.CompletedProcess([], code, text.encode(), b'')


class CrashContracts(unittest.TestCase):
    def test_identity_rejects_helper_launcher_stale_marker_and_zombie(self):
        valid = '5661 S 13754 /usr/bin/keenproxy daemon active 5661 1138 1000'
        self.assertEqual(crash.parse_identity(valid), {'pid': 5661, 'starttime': 13754})
        for invalid in [valid.replace('active 5661', 'active 5366'),
                        valid.replace('/usr/bin/keenproxy', '/bin/busybox'),
                        valid.replace('daemon', 'helper'), valid.replace(' S ', ' Z '),
                        valid.replace('1138', '1100'), '5673 5662', '']:
            self.assertIsNone(crash.parse_identity(invalid), invalid)

    def test_readiness_waits_past_helper_and_stale_marker(self):
        class VM:
            reads = iter(['5661 S 13754 /bin/busybox daemon active 5366 1138 1000',
                          '5673 R 13764 /usr/bin/keenproxy helper active 5366 1138 1000',
                          '5661 S 13754 /usr/bin/keenproxy daemon active 5661 1138 1000',
                          '5661 S 13754 /usr/bin/keenproxy daemon active 5661 1138 1000'])

            def ssh(self, command, **_):
                return result(next(self.reads)) if command == crash.IDENTITY else result()

        self.assertEqual(crash.wait_ready(VM(), lambda *_: None, attempts=4, sleep=lambda _: None),
                         {'pid': 5661, 'starttime': 13754})

    def test_failed_kill_cannot_pass_even_when_stop_would_succeed(self):
        class VM:
            commands = []

            def ssh(self, command, **_):
                self.commands.append(command)
                if 'kill -9' in command:
                    return result('kill_exit 2', 2)
                if command == crash.IDENTITY:
                    return result('5661 S 13754 /usr/bin/keenproxy daemon active 5661 1138 1000')
                return result()

        vm = VM()
        # A failed signal must end the scenario before a successful stop can hide it.
        from unittest.mock import patch
        with patch.object(crash.time, 'sleep'), self.assertRaisesRegex(RuntimeError, 'guarded kill failed'):
            crash.run(vm)
        self.assertFalse(any('/etc/init.d/keenproxy stop' in command for command in vm.commands))

    def test_successful_kill_is_not_proof_of_process_death(self):
        class VM:
            def ssh(self, *_args, **_kwargs):
                return result('S 13754', 1)

        with self.assertRaisesRegex(RuntimeError, 'remains alive'):
            crash.wait_dead(VM(), {'pid': 5661, 'starttime': 13754}, lambda *_: None,
                            attempts=2, sleep=lambda _: None)


if __name__ == '__main__':
    unittest.main()
