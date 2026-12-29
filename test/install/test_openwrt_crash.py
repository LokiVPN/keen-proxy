"""Reject the historical false success through the crash test's normal entry."""
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'openwrt'))
import crash


class FrozenVM:
    """Model procd deletion independently from daemon death and service stop."""
    def __init__(self):
        self.commands = []
        self.registered = True
        self.deleted = False
        self.dead = False
        self.retained_respawn = False
        self.stopped = False
        self.residuals = True
        self.queries = 0
        self.respawn_query = None
        self.observation = None

    def ssh(self, command, **_):
        self.commands.append(command)
        if command.startswith('ubus call service delete'):
            self.deleted, self.registered = True, False
        elif command.startswith('ubus call service list'):
            self.queries += 1
            if self.observation is not None:
                return self.observation
            if self.queries == self.respawn_query:
                return result('{"keenproxy":{"instances":{"instance1":{"pid":99,"running":true}}}}')
            if self.registered or self.retained_respawn:
                return result('{"keenproxy":{"instances":{"instance1":{"pid":5661,"running":true,"respawn":{"threshold":3600,"timeout":5,"retry":5}}}}}')
            if not self.dead:
                return result('{"keenproxy":{"instances":{"instance1":{"pid":5661,"running":true}}}}')
            return result('{"keenproxy":{}}')
        elif 'kill -9 ' in command:
            if not self.deleted:
                raise AssertionError('second kill preceded acknowledged procd detachment')
            self.dead = True
            return result('kill_exit 0')
        elif 'kill -STOP ' in command:
            return result('kill_exit 0')
        elif command.startswith('if read -r line'):
            return result('gone')
        elif command == '/etc/init.d/keenproxy stop':
            self.stopped, self.residuals = True, False
        elif command == 'nft list ruleset':
            return result('KEENPROXY_TCP KEENPROXY_UDP KEENPROXY_DNS' if self.residuals else '')
        elif command == 'ip -6 rule && ip rule':
            return result('lookup 120' if self.residuals else '')
        elif command in ('ip route show table all', 'ip -6 route show table all'):
            return result('local default dev lo table 120' if self.residuals else '')
        return result()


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

    def test_second_crash_is_detached_before_kill_and_preserves_residuals(self):
        vm, events = FrozenVM(), []
        crash.stop_frozen_crash(vm, {'pid': 5661, 'starttime': 13754}, lambda name, data: events.append((name, data)))
        self.assertTrue(vm.stopped)
        self.assertEqual([data['phase'] for name, data in events if name == 'respawn-barrier'],
                         ['before-second-kill', 'dead-before-stop', 'immediately-before-stop', 'after-stop'])
        residuals = [data for name, data in events if name == 'snapshot']
        self.assertEqual([data['phase'] for data in residuals], ['detached-before-kill', 'dead-before-stop'])
        self.assertTrue(all('KEENPROXY_TCP' in data['nft']['stdout'] for data in residuals))

    def test_reappearing_registration_cannot_be_hidden_by_successful_stop(self):
        for boundary in (2, 3, 4):
            vm = FrozenVM()
            vm.respawn_query = boundary
            with self.assertRaisesRegex(RuntimeError, 'registered or restarted'):
                crash.stop_frozen_crash(vm, {'pid': 5661, 'starttime': 13754}, lambda *_: None)
            self.assertFalse(vm.stopped)

    def test_acknowledged_delete_without_respawn_disablement_fails(self):
        vm = FrozenVM()
        vm.retained_respawn = True
        with self.assertRaisesRegex(RuntimeError, 'registered or restarted'):
            crash.stop_frozen_crash(vm, {'pid': 5661, 'starttime': 13754}, lambda *_: None)
        self.assertFalse(vm.stopped)

    def test_failed_or_malformed_observation_is_not_process_absence(self):
        for observation in (result('', 1), result('not-json'), result('{}'),
                            result('{"keenproxy":{"instances":null}}'),
                            result('{"keenproxy":{"instances":[]}}'),
                            result('{"keenproxy":{"unexpected":true}}')):
            vm = FrozenVM()
            vm.observation = observation
            with self.assertRaises(RuntimeError):
                crash.stop_frozen_crash(vm, {'pid': 5661, 'starttime': 13754}, lambda *_: None)
            self.assertFalse(vm.stopped)

    def test_death_observation_error_is_not_a_successful_death(self):
        class VM:
            def ssh(self, *_args, **_kwargs):
                return result('', 92)
        with self.assertRaisesRegex(RuntimeError, 'observation failed'):
            crash.wait_dead(VM(), {'pid': 5661, 'starttime': 13754}, lambda *_: None)

    def test_preparation_that_cleared_rules_does_not_count_as_crash_cleanup(self):
        vm = FrozenVM()
        vm.residuals = False
        with self.assertRaisesRegex(RuntimeError, 'already removed'):
            crash.stop_frozen_crash(vm, {'pid': 5661, 'starttime': 13754}, lambda *_: None)
        self.assertFalse(vm.stopped)


if __name__ == '__main__':
    unittest.main()
