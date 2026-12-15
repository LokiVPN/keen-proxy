"""Native release transactions against an isolated OpenWrt filesystem."""
from pathlib import Path
import subprocess
import sys
import unittest

from test_bootstrap import BootstrapFixture, REPOSITORY_URL, ROOT


class NativeFixture(BootstrapFixture):
    prefix_name = 'openwrt'

    def setUp(self):
        super().setUp()
        self.env['KEENPROXY_PLATFORM'] = 'openwrt'
        (self.prefix / 'etc/init.d/rc.unslung').unlink()
        for directory in ('usr/bin', 'usr/sbin', 'usr/share/keenproxy', 'etc/rc.d'):
            (self.prefix / directory).mkdir(parents=True, exist_ok=True)
        (self.prefix / 'etc/openwrt_release').write_text("DISTRIB_ID='OpenWrt'\n")
        self.executable(self.prefix / 'sbin/procd', 'exit 0')
        self.install_firewall_fixture()
        self.install_dns_return_fixture()
        # rc.common is an external OpenWrt boundary, not an alternative installer.
        self.executable(self.prefix / 'etc/rc.common', '''
service=$1
shift
[ "$service" = "$KEENPROXY_PREFIX/etc/init.d/keenproxy" ] || exit 91
printf '%s %s\\n' "$service" "$*" >> "$KEENPROXY_PREFIX/actions"
. "$service"
case "$1" in
    enabled) test -f "$KEENPROXY_PREFIX/enabled" ;;
    enable) touch "$KEENPROXY_PREFIX/enabled" ;;
    disable) rm -f "$KEENPROXY_PREFIX/enabled" ;;
    *) native_action "$1" ;;
esac
''')
        self.command('hexdump', 'printf "%s" "${ELF_HEADER:-7f454c460201}"')
        self.command('head', '''
case "$*" in
    *'/proc/self/exe'*) printf fixture ;;
    *) exec /usr/bin/head "$@" ;;
esac''')
        self.command('grep', '''
case "$*" in
    *'/proc/cpuinfo'*) [ "${SSE2:-1}" = 1 ]; exit ;;
    *) exec /usr/bin/grep "$@" ;;
esac''')

    def install_firewall_fixture(self):
        # The installer owns one exact rule per family. A successful -C on
        # an absent rule would look like an abandoned update transaction.
        firewall = r'''
guard="$KEENPROXY_PREFIX/forwarding-guard-${0##*/}"
missing() {
    echo 'Bad rule (does a matching rule exist in that chain?).' >&2
    exit 1
}
case "$*" in
    '-t nat -S') printf '%s\n' '-P PREROUTING ACCEPT' ;;
    '-w -t nat -C PREROUTING -j KEENPROXY_DNS')
        test -f "$KEENPROXY_PREFIX/native-dns-hook" || missing ;;
    '-w -t nat -C PREROUTING -j KEENPROXY_TCP')
        test -f "$KEENPROXY_PREFIX/native-tcp-hook" || missing ;;
    '-w -t mangle -S') printf '%s\n' '-P PREROUTING ACCEPT' ;;
    '-w -t filter -S FORWARD')
        printf '%s\n' '-P FORWARD ACCEPT'
        if [ -s "$guard" ]; then cat "$guard"; fi ;;
    '-w -t filter -C FORWARD -m comment --comment keenproxy-release-guard -j DROP')
        test -s "$guard" || missing ;;
    '-w -t filter -I FORWARD -m comment --comment keenproxy-release-guard -j DROP')
        printf '%s\n' '-A FORWARD -m comment --comment keenproxy-release-guard -j DROP' >>"$guard" ;;
    '-w -t filter -D FORWARD -m comment --comment keenproxy-release-guard -j DROP')
        test -s "$guard" || missing
        sed '1d' "$guard" >"$guard.next" && mv "$guard.next" "$guard" ;;
    *) exit 2 ;;
esac
'''
        for tool in ('iptables', 'ip6tables'):
            self.executable(self.prefix / 'usr/sbin' / tool, firewall)
        self.executable(self.prefix / 'usr/sbin/iptables-restore', 'exit 2')

    def install_dns_return_fixture(self):
        self.env['FIXTURE_PYTHON'] = sys.executable
        helper = self.root / 'dns-return.py'
        self.env['FIXTURE_DNS_RETURN'] = str(helper)
        self.command('flock', 'exec "$FIXTURE_PYTHON" "$FIXTURE_DNS_RETURN" "$@"')
        # The router's root-owned paths are owned by the local test user.
        # Keep the real descriptor lease and terminal checkpoint lifecycle.
        helper.write_text(r'''
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile

prefix = Path(os.environ["KEENPROXY_PREFIX"])
state = prefix / "var/run/keenproxy"
lock = prefix / "var/lock/keenproxy-install.lock"
action_dir = state / "action.lock"
checkpoint = lock / "dns-return"
policy = state / "release-policy.json"
handoff = prefix / "handoff"
running = prefix / "running"
config = prefix / "etc/keenproxy/config.yaml"

def require(condition, message):
    if not condition:
        raise ValueError(message)

def private_dir(path):
    info = path.lstat()
    require(info.st_uid == os.geteuid() and info.st_mode == (stat.S_IFDIR | 0o700),
            "not a private installer directory")
    return [info.st_dev, info.st_ino]

def lease():
    key = private_dir(lock)
    info = os.fstat(9)
    require([info.st_dev, info.st_ino] == key, "wrong installer lock descriptor")
    fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
    return key

def atomic_record(path, data):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as temp:
        source = Path(temp.name)
        try:
            json.dump(data, temp)
            temp.flush()
            os.fsync(temp.fileno())
            os.replace(source, path)
        finally:
            if source.exists():
                source.unlink()

def read_owner():
    private_dir(action_dir)
    owner_file = action_dir / "owner"
    info = owner_file.lstat()
    require(info.st_uid == os.geteuid() and info.st_mode == (stat.S_IFREG | 0o600),
            "not a private service owner record")
    owner = Path(owner_file.read_text().removesuffix("\n"))
    require(owner.parent == prefix / "usr/share/keenproxy" and
            re.fullmatch(r"keenproxy-release\.[A-Za-z0-9]{6}", owner.name),
            "service owner is outside the staged release directory")
    private_dir(owner)
    return owner

def guards():
    return "".join(str(int(path.exists() and path.stat().st_size > 0))
                   for path in (prefix / "forwarding-guard-iptables",
                                prefix / "forwarding-guard-ip6tables"))

def live_path():
    require(all(path.is_file() for path in
                (running, config, prefix / "native-dns-hook", prefix / "native-tcp-hook")),
            "no running release with a live path")

def staged_digests(owner):
    files = (owner / "dns-handoff", prefix / "usr/bin/keenproxy",
             prefix / "etc/init.d/keenproxy", config)
    return [hashlib.sha256(path.read_bytes()).hexdigest() for path in files]

def guard_owner(owner):
    require(handoff.is_file() and policy.read_text() == str(owner),
            "no guarded DNS policy for this service owner")

def manage(action):
    if action == "verify-path":
        live_path()
        return
    owner = read_owner()
    key = lease()
    if action == "preflight-return":
        require(not os.path.lexists(checkpoint), "checkpoint already exists")
        probe = lock / "dns-return.preflight"
        atomic_record(probe, {})
        probe.unlink()
    elif action == "prepare":
        live_path()
        require(not policy.exists() and not handoff.exists(), "DNS is already held")
        policy.write_text(str(owner))
        handoff.touch()
    elif action.startswith("record-return:"):
        held = action.split(":", 1)[1]
        require(not os.path.lexists(checkpoint) and held == guards(), "invalid FORWARD guard state")
        guard_owner(owner)
        atomic_record(checkpoint, {
            "owner": str(owner), "lock": key, "action": private_dir(action_dir),
            "guards": held, "digests": staged_digests(owner), "installer": os.getppid(),
            "returned": False,
        })
    elif action == "release":
        live_path()
        guard_owner(owner)
        policy.unlink()
        handoff.unlink()
    elif action in ("confirm-return", "finalize-return"):
        record = json.loads(checkpoint.read_text())
        require((record["owner"], record["lock"], record["action"], record["installer"]) ==
                (str(owner), key, private_dir(action_dir), os.getppid()),
                "checkpoint does not match the installer and service action")
        if action == "confirm-return":
            live_path()
            require(staged_digests(owner) == record["digests"], "staged or installed files changed")
            require(not policy.exists() and not handoff.exists(), "standby DNS is still held")
            require(not any(held == "1" and present == "1"
                            for held, present in zip(record["guards"], guards())),
                    "a recorded FORWARD guard is still held")
            record["returned"] = True
            atomic_record(checkpoint, record)
        else:
            require(record["returned"] and list(lock.iterdir()) == [checkpoint],
                    "DNS return is not confirmed")
            (action_dir / "owner").unlink()
            action_dir.rmdir()
            with tempfile.TemporaryDirectory(prefix=".keenproxy-retired-", dir=lock.parent) as retired:
                retired_lock = Path(retired) / "lock"
                lock.rename(retired_lock)
                shutil.rmtree(owner)
                (retired_lock / checkpoint.name).unlink()
                retired_lock.rmdir()
    else:
        raise ValueError("unsupported fixture DNS action")

try:
    args = sys.argv[1:]
    if args == ["-n", "9"]:
        fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
    else:
        require(len(args) == 4 and args[0] == "-release-dns" and
                args[2] == "-release-state" and Path(args[3]) == state,
                "invalid fixture DNS command")
        manage(args[1])
except (KeyError, OSError, ValueError) as error:
    sys.exit(str(error))
''')

    @property
    def binary(self):
        return self.prefix / 'usr/bin/keenproxy'

    @property
    def service(self):
        return self.prefix / 'etc/init.d/keenproxy'

    @property
    def release_record(self):
        return self.prefix / 'usr/share/keenproxy/release'

    def release(self, tag, **kwargs):
        binary = super().release(tag, **kwargs)
        script = binary.read_text()
        newline = script.index('\n') + 1
        binary.write_text(script[:newline] + '''
if [ "$1" = -release-dns ]; then
    case "$2" in
        protocol) echo 2 ;;
        resume-protocol) echo 3 ;;
        *) exec "$FIXTURE_PYTHON" "$FIXTURE_DNS_RETURN" "$@" ;;
    esac
    exit $?
fi
''' + script[newline:])
        self.executable(binary.parent / 'keenproxy.openwrt', '''# KeenProxy OpenWrt service
native_action() {
    state="$KEENPROXY_PREFIX/running"
    dns_hook="$KEENPROXY_PREFIX/native-dns-hook"
    tcp_hook="$KEENPROXY_PREFIX/native-tcp-hook"
    case "$1" in
        start) "$KEENPROXY_PREFIX/usr/bin/keenproxy" --fixture-start &&
               touch "$state" "$dns_hook" "$tcp_hook" ;;
        check|status|running) test -f "$state" ;;
        stop) [ ! -f "$KEENPROXY_PREFIX/fail-stop" ] || return 1
              rm -f "$state" "$dns_hook" "$tcp_hook" ;;
        *) return 2 ;;
    esac
}''')
        self.write_checksums(binary.parent)
        return binary

    def assert_native_access(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Panel: ssh -L 8086:127.0.0.1:8086 root@192.0.2.10, '
                      'then open http://127.0.0.1:8086\n', result.stdout)
        self.assertNotIn('Access URL', result.stdout)

    def assert_clean(self):
        self.assertFalse((self.prefix / 'handoff').exists())
        self.assertFalse((self.prefix / 'var/lock/keenproxy-install.lock').exists())
        self.assertFalse((self.prefix / 'var/run/keenproxy/action.lock').exists())
        self.assertEqual(list((self.prefix / 'usr/share/keenproxy').glob('keenproxy-release.*')), [])

    def assert_installed(self, binary, current='v1.2.3', previous=''):
        self.assertEqual(self.binary.read_bytes(), binary.read_bytes())
        self.assert_release_record(f'current {current}\nprevious {previous}\nvariant full\n')
        self.assertTrue((self.prefix / 'running').exists())
        self.assert_clean()


class OpenWrtTest(NativeFixture):
    def test_install_update_downgrade_uninstall_preserves_config_and_token(self):
        first = self.release('v1.2.3')
        self.assert_native_access(self.install())
        self.assert_installed(first)
        self.assertTrue((self.prefix / 'enabled').exists())
        self.assertFalse((self.prefix / 'bin/keenproxy').exists())
        self.assertIn('br-lan', self.config.read_text())
        self.assertNotIn('token_file', self.config.read_text())
        self.config.write_text('schema_version: 1\n# operator configuration\n')
        token = self.config.with_name('token')
        token.write_text('private token\n')
        second = self.release('v1.2.4')
        self.assertEqual(self.install('--version', 'v1.2.4', '--expect-current', 'v1.2.3').returncode, 0)
        self.assert_installed(second, 'v1.2.4', 'v1.2.3')
        self.assertEqual(self.install('--version', 'v1.2.3', '--expect-current', 'v1.2.4').returncode, 0)
        self.assert_installed(first, 'v1.2.3', 'v1.2.4')
        before = self.requests.read_bytes()
        for _ in range(2):
            result = self.bootstrap('--uninstall')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(self.binary.exists())
            self.assertFalse(self.service.exists())
            self.assertFalse(self.release_record.exists())
            self.assertFalse((self.prefix / 'enabled').exists())
            self.assert_clean()
        self.assertEqual(before, self.requests.read_bytes())
        self.assertEqual(token.read_text(), 'private token\n')
        self.assertEqual(self.config.read_text(), 'schema_version: 1\n# operator configuration\n')

    def test_failed_start_restores_release_running_and_autostart_state(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.release('v1.2.4', start=False)
        for enabled in (False, True):
            with self.subTest(enabled=enabled):
                flag = self.prefix / 'enabled'
                if enabled:
                    flag.touch()
                else:
                    flag.unlink(missing_ok=True)
                result = self.install('--version', 'v1.2.4')
                self.assertNotEqual(result.returncode, 0)
                self.assert_installed(first)
                self.assertEqual(flag.exists(), enabled)

    def test_disabled_autostart_stays_disabled_on_successful_update(self):
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        (self.prefix / 'enabled').unlink()
        self.release('v1.2.4')
        result = self.install('--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.prefix / 'enabled').exists())

    def test_missing_and_corrupt_native_asset_fail_before_replacement(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        candidate = self.release('v1.2.4')
        service = candidate.parent / 'keenproxy.openwrt'
        service.write_text('corrupt download')
        before = (self.prefix / 'actions').read_bytes()
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('SHA256', result.stderr)
        service.unlink()
        self.write_checksums(candidate.parent)
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((self.prefix / 'actions').read_bytes(), before)
        self.assert_installed(first)

    def test_native_prerequisites_are_required(self):
        self.release('v1.2.3')
        for name in ('etc/openwrt_release', 'sbin/procd', 'etc/rc.common'):
            with self.subTest(name=name):
                path = self.prefix / name
                saved = path.with_name(path.name + '.saved')
                path.rename(saved)
                try:
                    self.assertNotEqual(self.install().returncode, 0)
                    self.assertFalse(self.binary.exists())
                finally:
                    saved.rename(path)

    def test_native_identity_and_linked_prerequisites_are_rejected(self):
        self.release('v1.2.3')
        identity = self.prefix / 'etc/openwrt_release'
        identity.write_text("DISTRIB_ID='OtherOS'\n")
        result = self.install()
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertFalse(self.binary.exists())
        identity.write_text("DISTRIB_ID='OpenWrt'\n")
        for name in ('etc/openwrt_release', 'sbin/procd', 'etc/rc.common'):
            with self.subTest(name=name):
                path = self.prefix / name
                saved = path.with_name(path.name + '.saved')
                path.rename(saved)
                path.symlink_to(saved)
                try:
                    self.assertNotEqual(self.install().returncode, 0)
                    self.assertFalse(self.binary.exists())
                finally:
                    path.unlink()
                    saved.rename(path)

    def test_prerequisite_directories_fail_before_download(self):
        self.release('v1.2.3')
        for name in ('sbin/procd', 'etc/rc.common'):
            with self.subTest(name=name):
                path = self.prefix / name
                saved = path.with_name(path.name + '.saved')
                path.rename(saved)
                path.mkdir()
                try:
                    result = self.install()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(self.requests.exists())
                    self.assertFalse(self.binary.exists())
                finally:
                    path.rmdir()
                    saved.rename(path)

    def test_foreign_and_symlink_service_are_never_replaced(self):
        self.release('v1.2.3')
        self.service.write_text('# operator service\n')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.service.read_text(), '# operator service\n')
        self.assertFalse(self.config.exists())
        self.service.unlink()
        target = self.root / 'foreign'
        target.write_text('# KeenProxy OpenWrt service\n')
        self.service.symlink_to(target)
        self.assertNotEqual(self.install().returncode, 0)
        self.assertTrue(self.service.is_symlink())
        self.assertFalse(self.binary.exists())

    def test_stop_failure_never_replaces_or_removes_running_release(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.release('v1.2.4')
        (self.prefix / 'fail-stop').touch()
        for args in (('--version', 'v1.2.4'), ('--uninstall',)):
            result = self.install(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assert_installed(first)
            self.assertTrue((self.prefix / 'enabled').exists())

    def test_failed_uninstall_restores_payload_and_autostart(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.command('rm', '''
for path in "$@"; do
    [ "$path" != "$KEENPROXY_PREFIX/etc/init.d/keenproxy" ] || exit 1
done
exec /bin/rm "$@"''')
        result = self.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assert_installed(first)
        self.assertTrue((self.prefix / 'enabled').exists())

    def test_transactions_never_stage_native_payload_on_tmpfs(self):
        self.release('v1.2.3')
        self.command('mktemp', '''
case "$*" in
    *"$KEENPROXY_PREFIX/tmp/"*|*"$KEENPROXY_PREFIX/var/"*) exit 93 ;;
esac
exec /usr/bin/mktemp "$@"''')
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_clean()

    def test_expected_current_is_checked_before_download(self):
        self.release('v1.2.3')
        result = self.install('--version', 'v1.2.3', '--expect-current', 'v1.2.2')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.requests.exists())


class NativeSafetyTest(NativeFixture):
    def test_auto_detection_selects_native_but_keeps_managed_entware(self):
        self.release('v1.2.3')
        del self.env['KEENPROXY_PLATFORM']
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.binary.exists())
        self.executable(self.prefix / 'etc/init.d/rc.unslung', 'exit 0')
        self.executable(self.prefix / 'etc/init.d/S99keenproxy',
                        '# KeenProxy Entware service\nexit 1')
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.prefix / 'bin/keenproxy').exists())

    def test_action_and_installer_locks_leave_existing_release_intact(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.release('v1.2.4')
        for relative in ('var/run/keenproxy/action.lock', 'var/lock/keenproxy-install.lock'):
            with self.subTest(lock=relative):
                lock = self.prefix / relative
                lock.mkdir(parents=True)
                try:
                    result = self.install('--version', 'v1.2.4')
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(lock.exists())
                    self.assertEqual(self.binary.read_bytes(), first.read_bytes())
                finally:
                    lock.rmdir()

    def test_native_candidate_validation_hides_credentials(self):
        self.release('v1.2.3', dry_run='echo private-credential >&2; exit 1')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('private-credential', result.stdout + result.stderr)
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.config.exists())
        self.assert_clean()

    def test_symlink_binary_and_config_leave_target_untouched(self):
        self.release('v1.2.3')
        target = self.root / 'operator-file'
        target.write_text('operator content\n')
        for path in (self.binary, self.config):
            with self.subTest(path=path):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.symlink_to(target)
                try:
                    self.assertNotEqual(self.install().returncode, 0)
                    self.assertTrue(path.is_symlink())
                    self.assertEqual(target.read_text(), 'operator content\n')
                finally:
                    path.unlink()


class ArchitectureTest(NativeFixture):
    def test_all_native_and_entware_assets_full_and_lite(self):
        cases = [('x86_64', 'amd64', '7f454c460201'),
                 ('x86_64', '386', '7f454c460101'),
                 ('i686', '386', '7f454c460101'),
                 ('armv7l', 'armv5', '7f454c460101'),
                 ('aarch64', 'arm64', '7f454c460201'),
                 ('mipsel', 'mipsle', '7f454c460101'),
                 ('mips', 'mipsle', '7f454c460101'),
                 ('mips', 'mipsbe', '7f454c460102')]
        for platform in ('openwrt', 'entware'):
            self.env['KEENPROXY_PLATFORM'] = platform
            self.executable(self.prefix / 'etc/init.d/rc.unslung', 'exit 0')
            for index, (cpu, suffix, header) in enumerate(cases):
                for lite in (False, True):
                    with self.subTest(platform=platform, cpu=cpu, suffix=suffix, lite=lite):
                        tag = f'v2.{index}.{int(lite)}'
                        folder = self.mirror / tag
                        if not folder.exists():
                            self.release(tag, arch=suffix, lite=lite)
                        self.env.update(CPU=cpu, ELF_HEADER=header)
                        args = ['--version', tag] + (['--lite'] if lite else [])
                        result = self.install(*args)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        asset = f'keenproxy-{"lite-" if lite else ""}linux-{suffix}'
                        self.assertIn('/' + asset, self.requests.read_text())

    def test_unknown_cpu_and_386_without_sse2_fail_closed(self):
        for cpu, header, sse2 in [('riscv64', '7f454c460201', '1'),
                                  ('i686', '7f454c460101', '0'),
                                  ('x86_64', '7f454c460101', '0')]:
            with self.subTest(cpu=cpu):
                self.env.update(CPU=cpu, ELF_HEADER=header, SSE2=sse2)
                self.assertNotEqual(self.install().returncode, 0)
                self.assertFalse(self.binary.exists())


class ProcdControllerTest(NativeFixture):
    def setUp(self):
        super().setUp()
        self.executable(self.binary, '''
[ "$*" = -startup-state-protocol ] || exit 1
case "$FIXTURE_PROTOCOL" in
    legacy) echo 'flag provided but not defined: -startup-state-protocol' >&2; exit 2 ;;
    *) echo 1 ;;
esac
''')
        self.env['FIXTURE_PROTOCOL'] = 'current'
        self.command('sleep', 'exit 0')
        self.executable(self.prefix / 'usr/sbin/iptables',
                        '[ "$FIXTURE_RESIDUAL_JUMP" = yes ]')
        self.env['FIXTURE_RESIDUAL_JUMP'] = 'no'

    def test_controller_startup_failure_cleans_up_without_recursive_rc_common(self):
        controller = ROOT / 'tools/keenproxy.openwrt'
        self.assertTrue(controller.exists(), 'native procd release asset is required')
        self.command('sleep', 'exit 0')
        result = subprocess.run(
            ['sh', '-c', '''
action=start
. "$1"
procd_running() { return 1; }
procd_open_instance() { :; }
procd_set_param() { :; }
procd_close_instance() { :; }
procd_kill() { echo "killed $1"; }
start_service || exit 94
service_started
''', 'fixture', str(controller)],
            env=self.env, text=True, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('startup failed', result.stderr)
        self.assertIn('killed keenproxy', result.stdout)
        self.assertFalse((self.prefix / 'var/run/keenproxy/action.lock').exists())

    def test_controller_only_accepts_pid_markers_or_the_legacy_firewall_check(self):
        controller = ROOT / 'tools/keenproxy.openwrt'
        marker = self.prefix / 'var/run/keenproxy/startup-state'
        for mode, pid, jump, legacy, ready in (
            ('management-only', 42, False, False, True),
            ('active', 42, False, False, True),
            ('active', 43, True, False, False),
            ('', 42, True, False, False),
            ('', 42, True, True, True),
        ):
            with self.subTest(mode=mode, marker_pid=pid, jump=jump, legacy=legacy):
                self.env['FIXTURE_RESIDUAL_JUMP'] = 'yes' if jump else 'no'
                self.env['FIXTURE_PROTOCOL'] = 'legacy' if legacy else 'current'
                result = subprocess.run(
                    ['sh', '-c', '''
action=start
. "$1"
started=no
procd_running() { [ "$*" = 'keenproxy instance1' ] && [ "$started" = yes ]; }
procd_kill() { echo "killed $1"; }
procd_open_instance() { [ "$1" = instance1 ] || exit 92; }
procd_close_instance() { :; }
procd_set_param() {
    if [ "$1" = env ]; then
        [ "$2" = "KEENPROXY_STARTUP_STATE_FILE=$keenproxy_startup_state" ] || exit 93
    fi
}
ubus() {
    [ "$*" = 'call service list {"name":"keenproxy"}' ] || return 1
    printf '%s\\n' '{"keenproxy":{"instances":{"instance1":{"running":true,"pid":42}}}}'
}
jsonfilter() {
    [ "$*" = '-e @.keenproxy.instances.instance1.pid' ] || return 1
    IFS= read -r input || return 1
    printf '%s\\n' 42
}
readlink() {
    case "$1" in /proc/42/exe|/proc/43/exe) printf '%s\\n' "$keenproxy_binary" ;; esac
}
printf '%s\\n' 'management-only 42' > "$keenproxy_startup_state"
start_service || exit 94
[ ! -e "$keenproxy_startup_state" ] || exit 95
if [ -n "$2" ]; then printf '%s %s\\n' "$2" "$3" > "$keenproxy_startup_state"; fi
started=yes
service_started || exit $?
start_service && service_started && service_stopped
''', 'fixture', str(controller), mode, str(pid)],
                    env=self.env, text=True, capture_output=True, timeout=5)
                if ready:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertNotIn('killed keenproxy', result.stdout)
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('startup failed', result.stderr)
                    self.assertIn('killed keenproxy', result.stdout)
                self.assertFalse(marker.exists())
                self.assertFalse(marker.with_name('action.lock').exists())


class ControllerMemoryTest(NativeFixture):
    def service_env(self, meminfo):
        """Return the environment the controller hands to procd."""
        if meminfo is not None:
            (self.prefix / 'proc').mkdir(exist_ok=True)
            (self.prefix / 'proc/meminfo').write_text(meminfo)
        self.executable(self.binary, 'echo 1')
        result = subprocess.run(
            ['sh', '-c', '''
action=start
. "$1"
procd_running() { return 1; }
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { [ "$1" != env ] || { shift; printf '%s\\n' "$@"; }; }
start_service
''', 'fixture', str(ROOT / 'tools/keenproxy.openwrt')],
            env=self.env, text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.splitlines()

    def test_go_memory_limit_follows_physical_memory(self):
        for total_kib, limit in ((131072, '128MiB'), (239616, '128MiB'), (497664, '243MiB'), (8 << 20, '768MiB')):
            with self.subTest(total_kib=total_kib):
                env = self.service_env(f'MemTotal:       {total_kib} kB\nMemFree: 1 kB\n')
                self.assertIn(f'GOMEMLIMIT={limit}', env)

    def test_unreadable_meminfo_keeps_the_daemon_default(self):
        env = self.service_env(None)
        self.assertFalse([item for item in env if item.startswith('GOMEMLIMIT=')], env)


class NativeInstallerTest(NativeFixture):
    def write_luci_files(self):
        for name, contents in (
            ('usr/share/luci/menu.d/luci-app-keenproxy.json', '{}\n'),
            ('usr/share/rpcd/acl.d/luci-app-keenproxy.json', '{}\n'),
            ('usr/share/ucode/luci/controller/keenproxy.uc', '// controller\n'),
            ('usr/share/ucode/luci/template/keenproxy.ut', 'template\n'),
        ):
            path = self.prefix / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents)

    def test_uclient_fetch_downloads_releases_without_curl(self):
        self.without_curl()
        # A BusyBox wget that skips certificate checks must never be used.
        self.command('wget', 'touch "$KEENPROXY_PREFIX/insecure-wget"; exit 1')
        self.command('uclient-fetch', '[ "$1 $2 $3 $4" = "-q -T 240 -O" ] || exit 9\n'
                                      'exec fixture-curl -o "$5" "$6"')
        first = self.release('v1.2.3')
        self.assert_native_access(self.install())
        self.assert_installed(first)
        self.assertFalse((self.prefix / 'insecure-wget').exists())

    def test_missing_download_tools_fail_before_changes(self):
        self.without_curl()
        self.release('v1.2.3')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing dependency: curl or uclient-fetch', result.stderr)
        self.assertFalse(self.binary.exists())

    def test_failed_download_reports_exhausted_flash(self):
        self.release('v1.2.3')
        self.command('curl', 'exit 23')
        self.command('df', "printf 'Filesystem 1K-blocks Used Available Use%% Mounted on\\n"
                           "/dev/ubi0 90000 89500 500 99%% /overlay\\n'")
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('only 0 MiB free on the installation filesystem', result.stderr)
        self.assertFalse(self.binary.exists())
        self.assert_clean()

    def test_failed_update_restores_the_original_binary_file(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        inode = self.binary.stat().st_ino
        self.release('v1.2.4', start=False)
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assert_installed(first)
        # The rollback copy shares the original file instead of a second copy on flash.
        self.assertEqual(self.binary.stat().st_ino, inode)

    def test_complete_luci_files_replace_tunnel_instructions(self):
        self.release('v1.2.3')
        self.write_luci_files()
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Panel: LuCI, Services > KeenProxy '
                      '(http://192.0.2.10/cgi-bin/luci/admin/services/keenproxy)', result.stdout)

    def test_missing_luci_acl_keeps_tunnel_instructions(self):
        self.release('v1.2.3')
        self.write_luci_files()
        (self.prefix / 'usr/share/rpcd/acl.d/luci-app-keenproxy.json').unlink()
        result = self.install()
        self.assert_native_access(result)
        self.assertNotIn('/cgi-bin/luci/admin/services/keenproxy', result.stdout)
        self.assertIn('If v1.2.3 supports LuCI, install the matching luci-app-keenproxy files.\n'
                      f'{REPOSITORY_URL}/blob/master/docs/en/getting-started.md'
                      '#install-the-luci-files--install-luci-files-\n',
                      result.stdout)

    def test_active_flow_offloading_warns_and_updates(self):
        self.command('nft', '[ "$*" = "list flowtable inet fw4 ft" ]')
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        second = self.release('v1.2.4')
        result = self.install('--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('flow offloading is active', result.stderr)
        self.assert_installed(second, 'v1.2.4', 'v1.2.3')

    def test_enabled_conflicting_services_are_reported(self):
        for name, enabled in (('podkop', 0), ('mwan3', 1)):
            self.executable(self.prefix / 'etc/init.d' / name, f'[ "$1" = enabled ] && exit {enabled}')
        self.release('v1.2.3')
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('warning: podkop is enabled', result.stderr)
        self.assertNotIn('mwan3', result.stderr)


class ControllerCleanupTest(NativeFixture):
    def stop(self, alive):
        """Run the controller's stop callbacks with the daemon alive or already gone."""
        self.executable(self.binary, 'printf "%s\\n" "$*" >> "$KEENPROXY_PREFIX/cleanup-calls"')
        result = subprocess.run(
            ['sh', '-c', '''
action=stop
. "$1"
state=$2
keenproxy_running() { [ "$state" = alive ]; }
stop_service
state=gone
service_stopped
''', 'fixture', str(ROOT / 'tools/keenproxy.openwrt'), 'alive' if alive else 'gone'],
            env=self.env, text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.prefix / 'cleanup-calls'
        return calls.read_text().splitlines() if calls.exists() else []

    def test_stop_after_a_crash_removes_stale_rules(self):
        calls = self.stop(alive=False)
        self.assertEqual(len(calls), 1, calls)
        self.assertTrue(calls[0].startswith('-cleanup -config '), calls)

    def test_stop_of_a_running_daemon_leaves_rules_to_the_daemon(self):
        self.assertEqual(self.stop(alive=True), [])

    def test_procd_respawns_a_crashed_daemon(self):
        self.executable(self.binary, 'echo 1')
        result = subprocess.run(
            ['sh', '-c', '''
action=start
. "$1"
procd_running() { return 1; }
procd_open_instance() { :; }
procd_close_instance() { :; }
procd_set_param() { [ "$1" != respawn ] || { shift; echo "respawn $*"; }; }
start_service
''', 'fixture', str(ROOT / 'tools/keenproxy.openwrt')],
            env=self.env, text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('respawn 3600 5 5', result.stdout)
