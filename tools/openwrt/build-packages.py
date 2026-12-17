#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Build OpenWrt ipk (24.10, opkg) and apk v3 (25.12) packages from release files.

Packages are an alternative to tools/bootstrap.sh for native OpenWrt. They
install the same release binary and procd controller, so later updates can use
either the bootstrap or the panel. Binaries are static Go executables: every
package is "all"/"noarch" and its pre-install script refuses another CPU, which
avoids one package per OpenWrt target name (aarch64_cortex-a53, ...).
"""

import argparse
import gzip
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

# iptables-mod-extra supplies addrtype (IPv6 router-address bypass) and
# kmod-ipt-conntrack the conntrack match of the guards and IPv4 port-forward
# exemptions; stock OpenWrt has
# neither.
DEPENDS = ['ca-bundle', 'iptables-nft', 'ip6tables-nft', 'iptables-mod-tproxy', 'iptables-mod-nat-extra',
           'iptables-mod-extra', 'kmod-ipt-conntrack', 'ucode-mod-socket', 'conntrack']
LUCI_DEPENDS = ['luci-base', 'ucode-mod-socket', 'keenproxy-daemon']
LICENSE = 'GPL-3.0-only'

# Release architecture -> `uname -m` patterns, and the MIPS ELF byte order
# (EI_DATA: 01 little, 02 big) that uname cannot tell apart.
TARGETS = {
    'amd64': ('x86_64', ''),
    'arm64': ('aarch64', ''),
    'armv5': ('armv5*|armv6*|armv7*|armv8l|arm', ''),
    'mipsle': ('mips|mipsel', '01'),
}

PREINST = '''#!/bin/sh
# KeenProxy package for release {arch}: refuse another CPU before files land.
# An image build (IPKG_INSTROOT) runs on the build host's CPU; skip the check.
[ -z "${{IPKG_INSTROOT:-}}" ] || exit 0
case "$(uname -m)" in
    {machines}) ;;
    *) echo "KeenProxy: this package is for {arch}, not $(uname -m)" >&2; exit 1 ;;
esac
if [ -n "{byte_order}" ]; then
    order=$(head -c 6 /proc/self/exe | hexdump -v -e '1/1 "%02x"')
    [ "${{order#7f454c46??}}" = "{byte_order}" ] || {{ echo 'KeenProxy: wrong MIPS byte order' >&2; exit 1; }}
fi
'''

# The bootstrap owns /usr/share/keenproxy/release; recording the package
# release there lets panel updates and rollbacks continue from it.
POSTINST = '''#!/bin/sh
[ -z "${{IPKG_INSTROOT:-}}" ] || exit 0
config=/etc/keenproxy/config.yaml
if [ ! -e "$config" ]; then
    mkdir -p /etc/keenproxy
    (umask 077; printf 'schema_version: 1\\nlan:\\n  interface: br-lan\\n' > "$config")
fi
record=/usr/share/keenproxy/release
previous=$(awk '$1 == "current" && NF == 2 {{print $2}}' "$record" 2>/dev/null)
[ "$previous" != "v{version}" ] || previous=$(awk '$1 == "previous" && NF == 2 {{print $2}}' "$record")
mkdir -p /usr/share/keenproxy
printf 'current v{version}\\nprevious %s\\nvariant {variant}\\n' "$previous" > "$record"
/etc/init.d/keenproxy enable
/etc/init.d/keenproxy restart
'''

PRERM = '''#!/bin/sh
[ -z "${IPKG_INSTROOT:-}" ] || exit 0
/etc/init.d/keenproxy stop
/etc/init.d/keenproxy disable
exit 0
'''

LUCI_POSTINST = '''#!/bin/sh
[ -z "${IPKG_INSTROOT:-}" ] || exit 0
rm -f /tmp/luci-indexcache*
/etc/init.d/rpcd reload
exit 0
'''


def tar_gz(entries):
    """Deterministic gzip tar of (name, bytes or None for a directory, mode)."""
    buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=buffer, mode='wb', mtime=0) as stream:
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as tar:
            for name, data, mode in entries:
                info = tarfile.TarInfo(f'./{name}')
                info.mode, info.uname, info.gname = mode, 'root', 'root'
                if data is None:
                    info.type = tarfile.DIRTYPE
                    tar.addfile(info)
                else:
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


class Package:
    """One package: metadata, files {path: (bytes, mode)} and shell scripts."""

    def __init__(self, name, version, description, depends, files, scripts, provides='', conflicts=''):
        self.name, self.version, self.description = name, version, description
        self.depends, self.files, self.scripts = depends, files, scripts
        self.provides, self.conflicts = provides, conflicts

    def directories(self):
        dirs = set()
        for path in self.files:
            parts = path.split('/')[:-1]
            dirs.update('/'.join(parts[:i]) for i in range(1, len(parts) + 1))
        return sorted(dirs)

    def ipk(self):
        fields = [('Package', self.name), ('Version', f'{self.version}-r1'), ('Depends', ', '.join(self.depends))]
        if self.provides:
            fields.append(('Provides', self.provides))
        if self.conflicts:
            fields.append(('Conflicts', self.conflicts))
        size = sum(len(data) for data, _ in self.files.values())
        fields += [('License', LICENSE), ('Section', 'net'), ('Architecture', 'all'),
                   ('Installed-Size', str(size)), ('Description', self.description)]
        control = ''.join(f'{k}: {v}\n' for k, v in fields).encode()
        control_entries = [('control', control, 0o644)]
        control_entries += [(name, body.encode(), 0o755) for name, body in self.scripts.items()]
        data_entries = [(d, None, 0o755) for d in self.directories()]
        data_entries += [(path, data, mode) for path, (data, mode) in sorted(self.files.items())]
        return tar_gz([('debian-binary', b'2.0\n', 0o644),
                       ('control.tar.gz', tar_gz(control_entries), 0o644),
                       ('data.tar.gz', tar_gz(data_entries), 0o644)])

    def apk(self, apk_tool, output):
        """Build an apk v3 package with apk-tools' mkpkg."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'root'
            for path, (data, mode) in self.files.items():
                target = root / path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                target.chmod(mode)
            # Fixed timestamps keep rebuilt release assets byte-identical.
            for path in [root, *root.rglob('*')]:
                os.utime(path, (0, 0), follow_symlinks=False)
            depends = list(self.depends) + ([f'!{self.conflicts}'] if self.conflicts else [])
            command = [apk_tool, 'mkpkg', '--files', str(root), '--output', str(output),
                       '--info', f'name:{self.name}', '--info', f'version:{self.version}-r1',
                       '--info', f'description:{self.description}', '--info', 'arch:noarch',
                       '--info', f'license:{LICENSE}',
                       '--info', f'depends:{" ".join(depends)}']
            if self.provides:
                command += ['--info', f'provides:{self.provides}']
            apk_types = {'preinst': 'pre-install', 'postinst': 'post-install', 'prerm': 'pre-deinstall'}
            for name, body in self.scripts.items():
                script = Path(tmp) / name
                script.write_text(body)
                script.chmod(0o755)
                command += ['--script', f'{apk_types[name]}:{script}']
            subprocess.run(command, check=True)


def daemon_packages(version, dist, arches):
    packages = []
    controller = (dist / 'keenproxy.openwrt').read_bytes()
    for arch in arches:
        machines, byte_order = TARGETS[arch]
        for name, variant, prefix, other in (('keenproxy', 'full', 'keenproxy', 'keenproxy-lite'),
                                             ('keenproxy-lite', 'lite', 'keenproxy-lite', 'keenproxy')):
            binary = dist / f'{prefix}-linux-{arch}'
            if not binary.is_file():
                sys.exit(f'missing release binary {binary.name}')
            description = f'Selective routing through VPN connections ({variant} build, release {arch})'
            files = {'usr/bin/keenproxy': (binary.read_bytes(), 0o755),
                     'etc/init.d/keenproxy': (controller, 0o755)}
            scripts = {'preinst': PREINST.format(arch=arch, machines=machines, byte_order=byte_order),
                       'postinst': POSTINST.format(version=version, variant=variant),
                       'prerm': PRERM}
            packages.append((arch, Package(name, version, description, DEPENDS, files, scripts,
                                           provides='keenproxy-daemon', conflicts=other)))
    return packages


def luci_package(version, source):
    files = {}
    for path in sorted((source / 'root').rglob('*')):
        if path.is_file():
            # Keep the source's executable bit for rpcd scripts or uci-defaults.
            mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
            files[str(path.relative_to(source / 'root'))] = (path.read_bytes(), mode)
    for kind, name in (('controller', 'keenproxy.uc'), ('template', 'keenproxy.ut')):
        files[f'usr/share/ucode/luci/{kind}/{name}'] = ((source / 'ucode' / kind / name).read_bytes(), 0o644)
    return Package('luci-app-keenproxy', version, 'LuCI pages for KeenProxy', LUCI_DEPENDS, files,
                   {'postinst': LUCI_POSTINST})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', required=True, help='release tag, such as v1.2.3')
    parser.add_argument('--dist', required=True, type=Path, help='release binaries and keenproxy.openwrt')
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--luci', type=Path, help='tools/luci-app-keenproxy, when the release has it')
    parser.add_argument('--apk', action='store_true', help='also build apk v3 packages with apk mkpkg')
    parser.add_argument('--arch', action='append', choices=sorted(TARGETS),
                        help='build only these release architectures (repeatable); default: all')
    args = parser.parse_args()
    match = re.fullmatch(r'v?(\d+\.\d+\.\d+)', args.version)
    if not match:
        sys.exit('version must look like v1.2.3')
    version = match.group(1)
    apk_tool = shutil.which('apk') if args.apk else None
    if args.apk and not apk_tool:
        sys.exit('apk-tools 3 is required for --apk')
    args.out.mkdir(parents=True, exist_ok=True)
    built = [(f'{p.name}_{version}_{arch}', p) for arch, p in daemon_packages(version, args.dist, args.arch or TARGETS)]
    if args.luci:
        built.append((f'luci-app-keenproxy_{version}_all', luci_package(version, args.luci)))
    for stem, package in built:
        (args.out / f'{stem}.ipk').write_bytes(package.ipk())
        if apk_tool:
            package.apk(apk_tool, args.out / f'{stem}.apk')
        print(stem)


if __name__ == '__main__':
    main()
