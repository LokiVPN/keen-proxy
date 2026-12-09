"""Exercise release installation without network or a live router."""
import hashlib
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[2]
ACCESS_URL = 'http://192.0.2.10:8086'
# A release from before schema 2: its dry run rejects files this release writes.
SCHEMA_1_DRY_RUN = 'if grep -qxE "schema_version: (2|3)" "$3"; then exit 1; fi\nexit 0'
SCHEMA_2_DRY_RUN = 'if grep -qx "schema_version: 3" "$3"; then exit 1; fi\nexit 0'
FIXTURE_CONFIG = '"$KEENPROXY_PREFIX/etc/keenproxy/config.yaml"'
# Start hooks: a release from before schema 2 cannot start on a schema 2 file,
# and RESET_ON_START stands in for a start that leaves a schema 2 file behind,
# which the config snapshot must undo on a failed update.
SCHEMA_1_START = f'! grep -qx "schema_version: 2" {FIXTURE_CONFIG} || exit 1; '
RESET_ON_START = f'printf "schema_version: 2\\n" > {FIXTURE_CONFIG}; '

class BootstrapFixture(unittest.TestCase):
    prefix_name = 'opt'
    bootstrap_script = ROOT / 'tools/bootstrap.sh'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.prefix = self.root / self.prefix_name
        self.commands = self.root / 'commands'
        self.commands.mkdir()
        self.mirror = self.root / 'mirror'
        self.mirror.mkdir()
        self.requests = self.root / 'requests'
        self.env = dict(os.environ, PATH=f'{self.commands}:{os.environ["PATH"]}',
                        KEENPROXY_PREFIX=str(self.prefix), FIXTURES=str(self.mirror),
                        REQUESTS=str(self.requests), CPU='aarch64')
        self.command('uname', 'echo "$CPU"')
        self.command('pidof', 'exit 1')
        self.command('curl', '''
while [ "$#" -gt 0 ]; do
    case "$1" in
        -o) out=$2; shift ;;
        https://*) url=$1 ;;
    esac
    shift
done
printf '%s\\n' "$url" >> "$REQUESTS"
case "$url" in
    */main/version.txt|*/master/version.txt) path=version.txt ;;
    */releases/latest/download/BUILD_INFO.txt) path=latest-build-info.txt ;;
    */releases/download/*) path=${url#*/releases/download/} ;;
    *) exit 22 ;;
esac
cp "$FIXTURES/$path" "$out"
''')
        for path in ('bin', 'sbin', 'etc/init.d'):
            (self.prefix / path).mkdir(parents=True)
        for name in ('iptables', 'iptables-restore', 'ip6tables'):
            self.executable(self.prefix / 'sbin' / name, 'exit 0')
        self.executable(self.prefix / 'etc/init.d/rc.unslung', 'exit 0')
        (self.mirror / 'version.txt').write_text('1.2.3\n')
        self.publish_latest('v1.2.3')

    def publish_latest(self, tag):
        (self.mirror / 'latest-build-info.txt').write_text(f'Version: {tag}\n')

    def executable(self, path, script):
        path.write_text('#!/bin/sh\n' + script + '\n')
        path.chmod(0o755)

    def command(self, name, script):
        self.executable(self.commands / name, script)

    def without_curl(self):
        """Hide curl, as on a stock OpenWrt image that has only uclient-fetch."""
        tools = self.root / 'tools'
        tools.mkdir()
        for directory in self.env['PATH'].split(':')[1:]:
            path = Path(directory)
            for entry in path.glob('*') if path.is_dir() else ():
                link = tools / entry.name
                if entry.name not in ('curl', 'wget', 'uclient-fetch') and not link.exists():
                    link.symlink_to(entry)
        (self.commands / 'curl').rename(self.commands / 'fixture-curl')
        self.env['PATH'] = f'{self.commands}:{tools}'

    def url_boundary(self, trailer):
        return (
            'if [ "$#" -ne 3 ] || [ "$2" != -config ] || [ ! -f "$3" ]; then\n'
            '    echo rejected-url-args >&2\n'
            '    exit 2\n'
            'fi\n'
            'echo "queried -config $3" >> "$KEENPROXY_PREFIX/url-invocations"\n'
            + trailer
        )

    def release(self, tag, arch='arm64', lite=False, start=True, dry_run='exit 0',
                stop='rm -f "$state"', url=None, on_start=''):
        if url is None:
            url = self.url_boundary(f"echo '{ACCESS_URL}'\nexit 0\n")
        folder = self.mirror / tag
        folder.mkdir()
        asset = f'keenproxy-{"lite-" if lite else ""}linux-{arch}'
        script = (
            '#!/bin/sh\n'
            f'# {tag}\n'
            f'if [ "$1" = --fixture-start ]; then {on_start}exit {0 if start else 1}; fi\n'
            'if [ "$1" = --url ]; then\n'
            + url +
            'fi\n'
            + dry_run + '\n'
        )
        (folder / asset).write_text(script)
        (folder / 'install.sh').write_bytes((ROOT / 'tools/install.sh').read_bytes())
        self.executable(folder / 'S99keenproxy', f'''# KeenProxy Entware service
state="$KEENPROXY_PREFIX/running"
test -n "${{KEENPROXY_SERVICE_LOCK_TOKEN:-}}" || exit 1
case "$1" in
    start) "$KEENPROXY_PREFIX/bin/keenproxy" --fixture-start && touch "$state" ;;
    check) test -f "$state" ;;
    stop) {stop} ;;
    *) exit 2 ;;
esac''')
        self.write_checksums(folder)
        return folder / asset

    def write_checksums(self, folder):
        (folder / 'SHA256SUMS').write_text(''.join(
            f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n'
            for p in sorted(folder.iterdir()) if p.name != 'SHA256SUMS'))

    def install(self, *args):
        return self.bootstrap(*args)

    def bootstrap(self, *args):
        with self.bootstrap_script.open('rb') as script:
            return subprocess.run(['sh', '-s', '--', *args],
                                  stdin=script, env=self.env, capture_output=True,
                                  text=True, timeout=20)

    @property
    def binary(self):
        return self.prefix / 'bin/keenproxy'

    @property
    def config(self):
        return self.prefix / 'etc/keenproxy/config.yaml'

    @property
    def service(self):
        return self.prefix / 'etc/init.d/S99keenproxy'

    def assert_panel_access(self, result, url=ACCESS_URL):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(
            f'Access URL: {url}\n', result.stdout)
        self.assertNotIn('panel token', result.stdout + result.stderr)
        self.assertNotIn('0.0.0.0', result.stdout)
        self.assertNotIn('rejected-url-args', result.stdout + result.stderr)

    def assert_url_queries(self, count):
        recorded = (self.prefix / 'url-invocations').read_text().splitlines()
        self.assertEqual(recorded, [f'queried -config {self.config}'] * count)

    def assert_release_record(self, fields):
        """Check the record's fields and that its hashes match the installed files."""
        lines = self.release_record.read_text().splitlines(keepends=True)
        self.assertEqual(''.join(line for line in lines if not line.startswith('sha256:')), fields)
        hashes = dict(line.split() for line in lines if line.startswith('sha256:'))
        self.assertEqual(len(hashes), 2, hashes)
        for key, digest in hashes.items():
            installed = self.prefix / key.removeprefix('sha256:')
            self.assertEqual(hashlib.sha256(installed.read_bytes()).hexdigest(), digest, key)


class BootstrapPrivilegeTest(unittest.TestCase):
    def test_system_prefix_requires_verified_root(self):
        # Run the real preflight without touching host /opt or starting installation.
        preamble = r'''
function [ {
    if [[ "$*" == '-x /opt/etc/init.d/rc.unslung ]' ]]; then return 0; fi
    builtin [ "$@"
}
command() {
    if [[ "$*" == '-v pidof' ]]; then return 1; fi
    builtin command "$@"
}
'''
        script = preamble + (ROOT / 'tools/bootstrap.sh').read_text()
        env = dict(os.environ, KEENPROXY_PLATFORM='entware', KEENPROXY_PREFIX='/opt')
        root_required = 'run this script as root'
        uid_unknown = 'cannot determine effective UID'
        for name, id_command, busybox_command, expected in (
            ('standalone root', 'echo 0', 'echo 1000', 'missing dependency: pidof'),
            ('BusyBox root', 'return 127', 'echo 0', 'missing dependency: pidof'),
            ('standalone nonroot', 'echo 1000', 'echo 0', root_required),
            ('BusyBox nonroot', 'return 127', 'echo 1000', root_required),
            ('both unavailable', 'return 127', 'return 127', uid_unknown),
            ('invalid output', 'echo unknown', 'echo 0', f'{uid_unknown}: invalid id output'),
        ):
            with self.subTest(name=name):
                functions = (
                    f'id() {{ [[ "$*" == "-u" ]] || return 2; {id_command}; }}\n'
                    f'busybox() {{ [[ "$*" == "id -u" ]] || return 2; {busybox_command}; }}\n'
                )
                result = subprocess.run(['bash', '-s', '--'], input=functions + script,
                                        env=env, capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(result.stderr.strip().startswith(f'KeenProxy: {expected}'),
                                result.stderr)


class BootstrapTest(BootstrapFixture):
    def test_entware_requires_curl_even_with_wget(self):
        self.without_curl()
        self.command('wget', 'touch "$KEENPROXY_PREFIX/insecure-wget"; exit 1')
        self.release('v1.2.3')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing dependency: curl', result.stderr)
        self.assertFalse((self.prefix / 'insecure-wget').exists())
        self.assertFalse(self.binary.exists())

    @property
    def release_record(self):
        return self.prefix / 'share/keenproxy/release'

    def assert_release(self, current, previous='', variant='full'):
        self.assert_release_record(f'current {current}\nprevious {previous}\nvariant {variant}\n')
        self.assertEqual(self.release_record.stat().st_mode & 0o777, 0o600)

    def test_uninstall_stops_service_and_preserves_settings_without_network(self):
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        token = self.config.with_name('token')
        token.write_text('test token\n')
        service_env = self.config.with_name('keenproxy.env')
        service_env.write_text('KEENPROXY_KEENETIC_AUTH_ORIGIN=off\n')
        self.config.write_text('schema_version: 1\n# local settings\n')
        client = self.prefix / 'bin/trusttunnel_client'
        self.executable(client, 'exit 0')
        before = self.requests.read_bytes()
        self.env['CPU'] = 'unsupported'
        for _ in range(2):
            result = self.bootstrap('--uninstall')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((self.prefix / 'running').exists())
            self.assertFalse(self.binary.exists())
            self.assertFalse(self.service.exists())
            self.assertFalse(self.release_record.exists())
            self.assertEqual(token.read_text(), 'test token\n')
            self.assertEqual(service_env.read_text(), 'KEENPROXY_KEENETIC_AUTH_ORIGIN=off\n')
            self.assertNotIn('test token', result.stdout + result.stderr)
            self.assertNotIn('Access URL:', result.stdout)
            self.assertIn('# local settings', self.config.read_text())
            self.assertTrue(client.exists())
        self.assertEqual(self.requests.read_bytes(), before)

    def test_uninstall_removes_owned_netfilter_hook_left_by_dead_process(self):
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        hook = self.netfilter_hook()
        (self.prefix / 'running').unlink()

        result = self.bootstrap('--uninstall')

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(hook.exists())

    def test_uninstall_removes_owned_hook_after_an_earlier_uninstall(self):
        hook = self.netfilter_hook()

        result = self.bootstrap('--uninstall')

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(hook.exists())

    def test_uninstall_keeps_foreign_netfilter_hooks(self):
        hook = self.netfilter_hook()
        foreign = '#!/bin/sh\n# operator netfilter hook\n'
        hook.write_text(foreign)
        self.assertEqual(self.bootstrap('--uninstall').returncode, 0)
        self.assertEqual(hook.read_text(), foreign)

        hook.unlink()
        target = self.root / 'operator-hook'
        target.write_text('#!/bin/sh\n# keenproxy-netfilter-hook-v1\n')
        hook.symlink_to(target)
        self.assertEqual(self.bootstrap('--uninstall').returncode, 0)
        self.assertTrue(hook.is_symlink())
        self.assertTrue(target.exists())

    def test_uninstall_keeps_owned_hook_while_unmanaged_process_runs(self):
        hook = self.netfilter_hook()
        self.command('pidof', 'exit 0')

        result = self.bootstrap('--uninstall')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unmanaged process', result.stderr)
        self.assertTrue(hook.exists())

    def netfilter_hook(self):
        hook = self.prefix / 'etc/ndm/netfilter.d/99-keenproxy.sh'
        hook.parent.mkdir(parents=True)
        self.executable(hook, '# keenproxy-netfilter-hook-v1\nexit 0')
        return hook

    def test_uninstall_refuses_an_unmanaged_binary(self):
        self.executable(self.binary, 'echo old')
        result = self.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unmanaged', result.stderr)
        self.assertIn('echo old', self.binary.read_text())
        self.assertFalse(self.requests.exists())

    def test_uninstall_preserves_installation_when_stop_fails(self):
        binary = self.release('v1.2.3', stop='exit 1')
        self.assertEqual(self.install().returncode, 0)
        hook = self.netfilter_hook()
        result = self.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('did not stop', result.stderr)
        self.assertTrue(hook.exists())
        self.assertEqual(self.binary.read_bytes(), binary.read_bytes())
        self.assertTrue(self.service.exists())
        self.assertTrue((self.prefix / 'running').exists())

    def test_uninstall_rolls_back_a_partial_removal(self):
        binary = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        service = self.service.read_bytes()
        self.command('rm', """
for path in "$@"; do
    [ "$path" != "$KEENPROXY_PREFIX/etc/init.d/S99keenproxy" ] || exit 1
done
exec /bin/rm "$@"
""")
        result = self.bootstrap('--uninstall')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('restoring the previous installation', result.stderr)
        self.assertEqual(self.binary.read_bytes(), binary.read_bytes())
        self.assertEqual(self.service.read_bytes(), service)
        self.assert_release('v1.2.3')
        self.assertTrue((self.prefix / 'running').exists())

    def test_uninstall_restores_hook_on_failed_removal(self):
        self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        hook = self.netfilter_hook()
        before = hook.read_bytes()
        self.command('rm', """
/bin/rm "$@" || exit
for path in "$@"; do
    [ "$path" != "$KEENPROXY_PREFIX/etc/ndm/netfilter.d/99-keenproxy.sh" ] || exit 1
done
""")

        result = self.bootstrap('--uninstall')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('restoring the previous installation', result.stderr)
        self.assertTrue(self.service.exists())
        self.assertEqual(hook.read_bytes(), before)
        self.assertTrue((self.prefix / 'running').exists())

    def test_bootstrap_installs_starts_and_preserves_configuration_on_update(self):
        (self.mirror / 'version.txt').write_text('1.3.0\n')
        first = self.release('v1.2.3')
        result = self.install()
        self.assert_panel_access(result)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assert_release('v1.2.3')
        self.assertTrue((self.prefix / 'running').exists())
        self.assert_url_queries(1)
        requests = self.requests.read_text().splitlines()
        self.assertIn('https://github.com/LokiVPN/keen-proxy/releases/latest/download/BUILD_INFO.txt',
                      requests)
        self.assertIn('https://github.com/LokiVPN/keen-proxy/releases/download/v1.2.3/keenproxy-linux-arm64',
                      requests)
        self.config.write_text('schema_version: 1\n# user setting\n')
        token = self.config.with_name('token')
        token.write_text('test fixture\n')
        service_env = self.config.with_name('keenproxy.env')
        service_env.write_text('KEENPROXY_KEENETIC_AUTH_ORIGIN=off\n')
        next_release = self.release('v1.2.4')
        self.publish_latest('v1.2.4')
        for _ in range(2):
            result = self.install()
            self.assert_panel_access(result)
            self.assertNotIn('test fixture', result.stdout + result.stderr)
            self.assert_release('v1.2.4', 'v1.2.3')
        self.assertEqual(self.binary.read_bytes(), next_release.read_bytes())
        self.assertIn('# user setting', self.config.read_text())
        self.assertEqual(token.read_text(), 'test fixture\n')
        self.assertEqual(service_env.read_text(), 'KEENPROXY_KEENETIC_AUTH_ORIGIN=off\n')
        self.assert_url_queries(3)

    def test_url_query_problems_keep_installation_and_hide_command_output(self):
        self.release('v1.2.3', url=self.url_boundary('echo synthetic-secret >&2\nexit 1\n'))
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('could not determine the panel access URL', result.stderr)
        self.assertNotIn('Access URL:', result.stdout)
        self.assertNotIn('synthetic-secret', result.stdout + result.stderr)
        self.assertNotIn('panel token', result.stdout)
        self.assertTrue((self.prefix / 'running').exists())
        self.assert_release('v1.2.3')
        self.assert_url_queries(1)
        self.release('v1.2.4', url=self.url_boundary('exit 0\n'))
        self.publish_latest('v1.2.4')
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('could not determine the panel access URL', result.stderr)
        self.assertNotIn('Access URL:', result.stdout)
        self.assertNotIn('synthetic-secret', result.stdout + result.stderr)
        self.assertNotIn('panel token', result.stdout)
        self.assert_release('v1.2.4', 'v1.2.3')
        self.assertTrue((self.prefix / 'running').exists())
        self.assertEqual(self.binary.read_bytes(), (self.mirror / 'v1.2.4/keenproxy-linux-arm64').read_bytes())
        self.assert_url_queries(2)

    def test_existing_updater_can_install_a_native_release(self):
        release = self.release('v1.2.3')
        for script in (ROOT / 'tools/bootstrap.sh',
                       ROOT / 'test/install/fixtures/bootstrap-external-client.sh'):
            with self.subTest(script=script.name):
                self.bootstrap_script = script
                result = self.bootstrap('--without-trusttunnel')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.binary.read_bytes(), release.read_bytes())
                self.assertTrue((self.prefix / 'running').exists())
                self.assertFalse((self.prefix / 'bin/trusttunnel_client').exists())

    def test_historical_installer_does_not_fetch_external_client(self):
        # This fixture is the unchanged tools/install.sh from release v0.3.0.
        release = self.release('v0.3.0')
        (release.parent / 'install.sh').write_bytes(
            (ROOT / 'test/install/fixtures/install-external-client.sh').read_bytes())
        self.write_checksums(release.parent)
        for args in ((), ('--without-trusttunnel',)):
            with self.subTest(args=args):
                result = self.install('--version', 'v0.3.0', *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.binary.read_bytes(), release.read_bytes())
                self.assertTrue((self.prefix / 'running').exists())
                self.assertFalse((self.prefix / 'bin/trusttunnel_client').exists())
                self.assertNotIn('TrustTunnel/TrustTunnelClient',
                                 self.requests.read_text())

    def test_explicit_lite_version_skips_latest_lookup(self):
        self.env['CPU'] = 'mipsel'
        release = self.release('v0.9.0', arch='mipsle', lite=True)
        result = self.install('--version', '0.9.0', '--lite')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.binary.read_bytes(), release.read_bytes())
        self.assert_release('v0.9.0', variant='lite')
        self.assertNotIn('/releases/latest/', self.requests.read_text())

    def test_bad_checksum_keeps_running_release(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        corrupt = self.release('v1.2.4')
        corrupt.write_text('bad download')
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('SHA256', result.stderr)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertTrue((self.prefix / 'running').exists())

    def test_entware_update_waits_for_xtables_before_switching(self):
        first = self.release('v1.2.3', stop='''
cp "$REQUESTS" "$KEENPROXY_PREFIX/requests-before-stop"
touch "$KEENPROXY_PREFIX/stopped"
rm -f "$state"
''')
        self.assert_panel_access(self.install())
        second = self.release('v1.2.4')
        self.executable(self.prefix / 'sbin/iptables', '''
if [ "$*" != "-t nat -S" ]; then exit 0; fi
[ -f "$KEENPROXY_PREFIX/running" ] && [ ! -e "$KEENPROXY_PREFIX/stopped" ] || exit 1
case "$NAT_PROBE" in
    missing) echo 'Table does not exist' >&2; exit 3 ;;
    transient)
        if [ -e "$KEENPROXY_PREFIX/waited" ]; then
            echo 'NAT probe warning from iptables' >&2
            exit 0
        fi
        ;;
esac
echo 'Another app is currently holding the xtables lock. Perhaps you want to use the -w option?' >&2
exit 4
''')
        self.command('sleep', 'echo "$1" >> "$KEENPROXY_PREFIX/waited"')
        waited = self.prefix / 'waited'
        for state, error, delays in (
            ('busy', 'xtables lock remained busy', ['1', '1', '1']),
            ('missing', 'IPv4 NAT unavailable', []),
            ('transient', None, ['1']),
        ):
            with self.subTest(state=state):
                waited.unlink(missing_ok=True)
                self.env['NAT_PROBE'] = state
                result = self.install('--version', 'v1.2.4')
                if error is None:
                    self.assert_panel_access(result)
                    self.assertIn('NAT probe warning from iptables', result.stderr)
                    self.assertEqual(self.binary.read_bytes(), second.read_bytes())
                    self.assertTrue((self.prefix / 'stopped').exists())
                    before_stop = (self.prefix / 'requests-before-stop').read_text()
                    self.assertEqual(self.requests.read_text(), before_stop)
                    for asset in ('SHA256SUMS', 'keenproxy-linux-arm64', 'S99keenproxy', 'install.sh'):
                        self.assertIn(f'/releases/download/v1.2.4/{asset}',
                                      [url.removeprefix('https://github.com/LokiVPN/keen-proxy')
                                       for url in before_stop.splitlines()])
                else:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(error, result.stderr)
                    self.assertFalse((self.prefix / 'stopped').exists())
                    self.assertEqual(self.binary.read_bytes(), first.read_bytes())
                self.assertTrue((self.prefix / 'running').exists())
                self.assertEqual(waited.read_text().splitlines() if waited.exists() else [], delays)

    def test_failed_start_restores_previous_release(self):
        first = self.release('v1.2.3')
        installed = self.install()
        self.assert_panel_access(installed)
        before = (self.prefix / 'url-invocations').read_text()
        self.release('v1.2.4', start=False)
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('Access URL:', result.stdout)
        self.assertEqual((self.prefix / 'url-invocations').read_text(), before)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3')
        self.assertTrue((self.prefix / 'running').exists())

    def test_installed_file_with_other_bytes_restores_previous_release(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.release('v1.2.4')
        # Storage that returns other bytes than were written: the installed
        # binary reads differently from the verified staged copy.
        self.command('sha256sum', f'''
case "$1" in
    {self.binary}) echo "0000000000000000000000000000000000000000000000000000000000000000  $1" ;;
    *) exec {shutil.which("sha256sum")} "$@" ;;
esac
''')
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('installed files do not match their SHA256; check the storage device', result.stderr)
        (self.commands / 'sha256sum').unlink()
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3')
        self.assertTrue((self.prefix / 'running').exists())

    def newer_configuration(self):
        """Install a schema 2 release whose daemon kept the older file as config.v1.yaml."""
        self.release('v1.2.4')
        self.publish_latest('v1.2.4')
        self.assertEqual(self.install().returncode, 0)
        newer = 'schema_version: 2\n# newer settings\n'
        kept = 'schema_version: 1\n# kept for older releases\n'
        self.config.write_text(newer)
        self.config.with_name('config.v1.yaml').write_text(kept)
        return newer, kept

    def test_rollback_restores_the_configuration_kept_for_older_releases(self):
        newer, kept = self.newer_configuration()
        older = self.release('v1.2.3', dry_run=SCHEMA_1_DRY_RUN)
        result = self.install('--version', 'v1.2.3')
        self.assert_panel_access(result)
        self.assertEqual(self.binary.read_bytes(), older.read_bytes())
        self.assertEqual(self.config.read_text(), kept)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.config.with_name('config.v1.yaml').read_text(), kept)
        self.assertEqual(self.config.with_name('config.v2.yaml').read_text(), newer)

        # A second rollback keeps the earlier newer copy and adds a timestamped one.
        self.assertEqual(self.install('--version', 'v1.2.4').returncode, 0)
        changed = 'schema_version: 2\n# changed after the upgrade\n'
        self.config.write_text(changed)
        result = self.install('--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.config.read_text(), kept)
        self.assertEqual(self.config.with_name('config.v2.yaml').read_text(), newer)
        later = list(self.config.parent.glob('config.v2.*.yaml'))
        self.assertEqual(len(later), 1, later)
        self.assertRegex(later[0].name, r'^config\.v2\.\d+\.yaml$')
        self.assertEqual(later[0].read_text(), changed)

    def schema_3_configuration(self):
        """A schema 3 file with copies the daemons kept for schema 2 and 1."""
        self.release('v1.3.0')
        self.publish_latest('v1.3.0')
        self.assertEqual(self.install().returncode, 0)
        newer = 'schema_version: 3\n# groups\n'
        kept_2 = 'schema_version: 2\n# kept for schema 2 releases\n'
        kept_1 = 'schema_version: 1\n# kept for schema 1 releases\n'
        self.config.write_text(newer)
        self.config.with_name('config.v2.yaml').write_text(kept_2)
        self.config.with_name('config.v1.yaml').write_text(kept_1)
        return newer, kept_2, kept_1

    def test_rollback_from_schema_3_restores_the_schema_2_copy(self):
        newer, kept_2, kept_1 = self.schema_3_configuration()
        self.release('v1.2.4', dry_run=SCHEMA_2_DRY_RUN)
        result = self.install('--version', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.config.read_text(), kept_2)
        self.assertEqual(self.config.with_name('config.v3.yaml').read_text(), newer)
        self.assertEqual(self.config.with_name('config.v1.yaml').read_text(), kept_1)

    def test_rollback_from_schema_6_restores_the_schema_5_copy(self):
        """0.15.2 reads schema 5 but rejects the top-level suffixes schema 6 allows."""
        self.release('v1.3.0')
        self.publish_latest('v1.3.0')
        self.assertEqual(self.install().returncode, 0)
        newer = 'schema_version: 6\ngroups:\n  - {name: Zone, target: direct, entries: [ru]}\n'
        kept_5 = 'schema_version: 5\n# kept for 0.15.x\n'
        self.config.write_text(newer)
        self.config.with_name('config.v5.yaml').write_text(kept_5)
        self.release('v0.15.2', dry_run='if grep -qx "schema_version: 6" "$3"; then exit 1; fi\nexit 0')
        result = self.install('--version', 'v0.15.2')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.config.read_text(), kept_5)
        self.assertEqual(self.config.with_name('config.v6.yaml').read_text(), newer)

    def test_rollback_from_schema_3_to_schema_1_skips_the_unreadable_copy(self):
        newer, kept_2, kept_1 = self.schema_3_configuration()
        self.release('v1.2.3', dry_run=SCHEMA_1_DRY_RUN)
        result = self.install('--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.config.read_text(), kept_1)
        self.assertEqual(self.config.with_name('config.v3.yaml').read_text(), newer)
        self.assertEqual(self.config.with_name('config.v2.yaml').read_text(), kept_2)

    def test_rollback_uses_the_newest_kept_configuration(self):
        newer, kept = self.newer_configuration()
        latest = 'schema_version: 1\n# kept by the latest upgrade\n'
        backups = {'config.v1.yaml': (kept, 100),
                   'config.v1.1700000000.yaml': (latest, 10),
                   'config.v1.1800000000.yaml': ('schema_version: 1\n# oldest\n', 200)}
        now = time.time()
        for name, (text, age) in backups.items():
            self.config.with_name(name).write_text(text)
            os.utime(self.config.with_name(name), (now - age, now - age))
        self.release('v1.2.3', dry_run=SCHEMA_1_DRY_RUN)
        result = self.install('--version', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.config.read_text(), latest)
        self.assertEqual(self.config.with_name('config.v2.yaml').read_text(), newer)
        for name, (text, _) in backups.items():
            self.assertEqual(self.config.with_name(name).read_text(), text)

    def test_release_that_reads_schema_2_never_gets_the_kept_configuration(self):
        _, kept = self.newer_configuration()
        current = self.binary.read_bytes()
        rejected = 'schema_version: 2\n# rejected by the next release\n'
        self.config.write_text(rejected)
        # The candidate reads schema 2 but rejects this file; it would accept the kept one.
        self.release('v1.2.5', dry_run='if grep -q rejected "$3"; then exit 1; fi\nexit 0')
        result = self.install('--version', 'v1.2.5')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('failed validation', result.stderr)
        self.assertEqual(self.binary.read_bytes(), current)
        self.assertEqual(self.config.read_text(), rejected)
        self.assertEqual(self.config.with_name('config.v1.yaml').read_text(), kept)
        self.assertEqual(sorted(p.name for p in self.config.parent.iterdir()),
                         ['config.v1.yaml', 'config.yaml'])
        self.assertTrue((self.prefix / 'running').exists())

    def test_failed_switch_leaves_the_newer_configuration_in_place(self):
        newer, kept = self.newer_configuration()
        current = self.binary.read_bytes()
        self.release('v1.2.3', dry_run=SCHEMA_1_DRY_RUN)
        # Copying the newer file fails after writing part of it.
        self.command('cp', '''
for last in "$@"; do :; done
case "$last" in */config.v2.yaml) printf partial > "$last"; exit 1 ;; esac
exec /bin/cp "$@"
''')
        result = self.install('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('could not switch', result.stderr)
        self.assertEqual(self.binary.read_bytes(), current)
        self.assertEqual(self.config.read_text(), newer)
        self.assertEqual(self.config.with_name('config.v1.yaml').read_text(), kept)
        self.assertEqual(sorted(p.name for p in self.config.parent.iterdir()),
                         ['config.v1.yaml', 'config.yaml'])
        self.assertTrue((self.prefix / 'running').exists())

    def test_failed_upgrade_restores_the_configuration_the_new_daemon_rewrote(self):
        first = self.release('v1.2.3', on_start=SCHEMA_1_START)
        self.assertEqual(self.install().returncode, 0)
        original = 'schema_version: 1\nfilters: []\n# settings from v0.10\n'
        self.config.write_text(original)
        mode = self.config.stat().st_mode & 0o777
        self.release('v1.2.4', start=False, on_start=RESET_ON_START)
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('restoring the previous installation', result.stderr)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertEqual(self.config.read_text(), original)
        self.assertEqual(self.config.stat().st_mode & 0o777, mode)
        self.assertTrue((self.prefix / 'running').exists())

    def test_failed_rollback_restores_the_newer_configuration(self):
        newer, kept = self.newer_configuration()
        current = self.binary.read_bytes()
        self.release('v1.2.3', dry_run=SCHEMA_1_DRY_RUN, start=False)
        result = self.install('--version', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('restoring the previous installation', result.stderr)
        self.assertEqual(self.binary.read_bytes(), current)
        self.assertEqual(self.config.read_text(), newer)
        self.assertEqual(self.config.with_name('config.v1.yaml').read_text(), kept)
        self.assertFalse(self.config.with_name('config.v2.yaml').exists())
        self.assertTrue((self.prefix / 'running').exists())

    def test_expected_release_guards_updates_and_downgrades(self):
        first = self.release('v1.2.3')
        second = self.release('v1.2.4')
        self.assertEqual(self.install().returncode, 0)
        before = self.requests.read_bytes()
        for expected in ('v1.2.2', 'v1.2.3\nv1.2.2'):
            result = self.install('--version', 'v1.2.4', '--expect-current', expected)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(self.requests.read_bytes(), before)
            self.assertEqual(self.binary.read_bytes(), first.read_bytes())
            self.assert_release('v1.2.3')
        result = self.install('--version', 'v1.2.4', '--expect-current', 'v1.2.3')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.binary.read_bytes(), second.read_bytes())
        result = self.install('--version', 'v1.2.3', '--expect-current', 'v1.2.4')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assert_release('v1.2.3', 'v1.2.4')

    def test_expected_release_requires_managed_version_metadata(self):
        result = self.install('--version', 'v1.2.4', '--expect-current', 'v1.2.3')
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.requests.exists())
        self.assertFalse(self.binary.exists())
        self.assertFalse(self.release_record.exists())

    def test_missing_assets_and_unknown_cpu_leave_existing_files(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.assertNotEqual(self.install('--version', 'v1.2.4').returncode, 0)
        self.env['CPU'] = 'riscv64'
        self.assertNotEqual(self.install().returncode, 0)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertTrue((self.prefix / 'running').exists())

    def test_unmanaged_process_is_left_alone(self):
        self.release('v1.2.3')
        self.executable(self.binary, 'echo old')
        self.command('pidof', 'echo 1234')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('unmanaged', result.stderr)
        self.assertIn('echo old', self.binary.read_text())
        self.assertFalse(self.config.exists())

    def test_dry_run_does_not_print_credentials(self):
        self.release('v1.2.3', dry_run='echo synthetic-password >&2; exit 1')
        result = self.install()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('failed validation', result.stderr)
        self.assertNotIn('synthetic-password', result.stdout + result.stderr)

    def test_upgrade_refuses_to_replace_files_during_service_action(self):
        first = self.release('v1.2.3')
        self.assertEqual(self.install().returncode, 0)
        self.release('v1.2.4')
        lock = self.prefix / 'var/run/keenproxy/action.lock'
        lock.mkdir(parents=True)
        result = self.install('--version', 'v1.2.4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('service action already in progress', result.stderr)
        self.assertEqual(self.binary.read_bytes(), first.read_bytes())
        self.assertTrue((self.prefix / 'running').exists())
        self.assertTrue(lock.is_dir())


class SpacedPrefixBootstrapTest(BootstrapFixture):
    prefix_name = 'opt dir'

    def test_access_url_is_reported_for_paths_with_spaces(self):
        self.release('v1.2.3')
        result = self.install()
        self.assert_panel_access(result)
        self.assertIn(' ', str(self.prefix))
        self.assert_url_queries(1)
