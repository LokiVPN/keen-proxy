"""OpenWrt ipk/apk packages built from release binaries."""
import gzip
import io
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUILDER = ROOT / 'tools/openwrt/build-packages.py'
ARCHES = ('amd64', 'arm64', 'armv5', 'mipsle')


def members(data):
    """Read a gzip tar into {name: (mode, bytes or None for directories)}."""
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:gz') as tar:
        return {m.name.removeprefix('./'): (m.mode, tar.extractfile(m).read() if m.isfile() else None)
                for m in tar.getmembers()}


class PackageTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dist = self.root / 'dist'
        self.dist.mkdir()
        for arch in ARCHES:
            for prefix in ('keenproxy', 'keenproxy-lite'):
                (self.dist / f'{prefix}-linux-{arch}').write_bytes(f'{prefix} {arch}'.encode())
        shutil.copy(ROOT / 'tools/keenproxy.openwrt', self.dist / 'keenproxy.openwrt')
        self.luci = self.root / 'luci'
        for path in ('root/usr/share/luci/menu.d/luci-app-keenproxy.json',
                     'root/usr/share/rpcd/acl.d/luci-app-keenproxy.json',
                     'ucode/controller/keenproxy.uc', 'ucode/template/keenproxy.ut'):
            (self.luci / path).parent.mkdir(parents=True, exist_ok=True)
            (self.luci / path).write_text(path)
        script = self.luci / 'root/usr/libexec/rpcd/luci.keenproxy'
        script.parent.mkdir(parents=True)
        script.write_text('#!/bin/sh\n')
        script.chmod(0o755)
        self.out = self.root / 'out'

    def build(self, *extra):
        return subprocess.run(['python3', '-B', str(BUILDER), '--version', 'v1.2.3', '--dist', str(self.dist),
                               '--out', str(self.out), *extra], capture_output=True, text=True, timeout=60)

    def ipk(self, name):
        outer = members((self.out / name).read_bytes())
        self.assertEqual(outer['debian-binary'][1], b'2.0\n')
        return members(outer['control.tar.gz'][1]), members(outer['data.tar.gz'][1])

    def test_daemon_packages_for_each_target_and_variant(self):
        result = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        for arch in ARCHES:
            for package, binary in (('keenproxy', 'keenproxy'), ('keenproxy-lite', 'keenproxy-lite')):
                control, data = self.ipk(f'{package}_1.2.3_{arch}.ipk')
                fields = dict(line.split(': ', 1) for line in control['control'][1].decode().splitlines())
                self.assertEqual(fields['Package'], package)
                self.assertEqual(fields['Version'], '1.2.3-r1')
                self.assertEqual(fields['Architecture'], 'all')
                for dependency in ('ip6tables-nft', 'iptables-mod-extra', 'kmod-ipt-conntrack'):
                    self.assertIn(dependency, fields['Depends'])
                self.assertIn('iptables-mod-tproxy', fields['Depends'])
                self.assertEqual(fields['Provides'], 'keenproxy-daemon')
                self.assertEqual(data['usr/bin/keenproxy'], (0o755, f'{binary} {arch}'.encode()))
                self.assertEqual(data['etc/init.d/keenproxy'][1], (self.dist / 'keenproxy.openwrt').read_bytes())
                self.assertNotIn('etc/keenproxy/config.yaml', data, 'settings must survive upgrades and removal')
                for script in ('preinst', 'postinst', 'prerm'):
                    self.assertEqual(control[script][0], 0o755)
                self.assertIn(f'release {arch}', control['preinst'][1].decode())

    def test_luci_package_only_with_its_sources(self):
        self.assertEqual(self.build().returncode, 0)
        self.assertFalse(list(self.out.glob('luci-app-*')))
        result = self.build('--luci', str(self.luci))
        self.assertEqual(result.returncode, 0, result.stderr)
        control, data = self.ipk('luci-app-keenproxy_1.2.3_all.ipk')
        self.assertIn('Depends: luci-base, ucode-mod-socket, keenproxy-daemon', control['control'][1].decode())
        for path in ('usr/share/luci/menu.d/luci-app-keenproxy.json', 'usr/share/rpcd/acl.d/luci-app-keenproxy.json',
                     'usr/share/ucode/luci/controller/keenproxy.uc', 'usr/share/ucode/luci/template/keenproxy.ut'):
            self.assertEqual(data[path][0], 0o644, path)
        self.assertEqual(data['usr/libexec/rpcd/luci.keenproxy'][0], 0o755)
        self.assertIn('rpcd reload', control['postinst'][1].decode())

    def test_preinst_refuses_another_cpu(self):
        self.assertEqual(self.build().returncode, 0)
        control, _ = self.ipk('keenproxy_1.2.3_arm64.ipk')
        script = self.root / 'preinst'
        script.write_bytes(control['preinst'][1])
        for machine, ok in (('aarch64', True), ('x86_64', False), ('mips', False)):
            fake = self.root / f'bin-{machine}'
            fake.mkdir()
            (fake / 'uname').write_text(f'#!/bin/sh\necho {machine}\n')
            (fake / 'uname').chmod(0o755)
            result = subprocess.run(['sh', str(script)], env={'PATH': f'{fake}:/usr/bin:/bin'},
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode == 0, ok, (machine, result.stderr))
            # ImageBuilder installs into IPKG_INSTROOT on the build host.
            result = subprocess.run(['sh', str(script)], env={'PATH': f'{fake}:/usr/bin:/bin', 'IPKG_INSTROOT': '/build/root'},
                                    capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, (machine, result.stderr))

    def test_arch_selection_builds_only_those_packages(self):
        for name in self.dist.glob('*-linux-mipsle'):
            name.unlink()
        result = self.build('--arch', 'arm64')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),
                         ['keenproxy-lite_1.2.3_arm64.ipk', 'keenproxy_1.2.3_arm64.ipk'])

    def test_release_tag_and_missing_binary_are_checked(self):
        (self.dist / 'keenproxy-linux-mipsle').unlink()
        result = self.build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('keenproxy-linux-mipsle', result.stderr)
        result = subprocess.run(['python3', '-B', str(BUILDER), '--version', '1.2', '--dist', str(self.dist),
                                 '--out', str(self.out)], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(result.returncode, 0)

    @unittest.skipUnless(shutil.which('apk') and 'apk-tools 3.' in subprocess.run(
        ['apk', '--version'], capture_output=True, text=True).stdout, 'apk-tools 3 is not installed')
    def test_apk_packages_when_apk_tools_are_present(self):
        result = self.build('--luci', str(self.luci), '--apk')
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ('keenproxy_1.2.3_arm64.apk', 'keenproxy-lite_1.2.3_mipsle.apk', 'luci-app-keenproxy_1.2.3_all.apk'):
            self.assertTrue((self.out / name).stat().st_size > 0, name)
