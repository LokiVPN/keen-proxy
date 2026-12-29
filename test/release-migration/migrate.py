#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Run real-asset replacement/recovery only in an isolated CI OpenWrt VM."""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

from verify_payload import OLD_FILES, OLD_MANIFEST, SOURCE, REPO, checksums, require, sha

CONFIG = b'''schema_version: 6
lan: {interface: br-lan}
dns: {upstreams: ["udp://1.1.1.1:53"]}
geoip: {databases: [{id: dbip, enabled: false}]}
intercept: {mode: tproxy, ipv6: "on"}
groups:
  - {name: Blocked, target: block, entries: ["blocked.example"]}
networks:
  - {name: LAN, cidr: 192.168.1.0/24, mode: split}
  - {name: LAN6, cidr: "fd99:1::/64", mode: split}
'''

PEERS = '''
ip -6 addr replace fd99:1::1/64 dev br-lan
ip -n cli -6 addr add fd99:1::50/64 dev vcli
ip -n cli -6 route add default via fd99:1::1
ip netns add peer
ip link add vp0 type veth peer name vp1
ip link set vp1 netns peer
ip addr add 192.0.2.1/24 dev vp0
ip -6 addr add fd99:2::1/64 dev vp0
ip link set vp0 up
ip -n peer link set lo up
ip -n peer link set vp1 up
ip -n peer addr add 192.0.2.2/24 dev vp1
ip -n peer -6 addr add fd99:2::2/64 dev vp1
ip -n peer route add default via 192.0.2.1
ip -n peer -6 route add default via fd99:2::1
iptables -I FORWARD -i br-lan -o vp0 -j ACCEPT
iptables -I FORWARD -i vp0 -o br-lan -j ACCEPT
ip6tables -I FORWARD -i br-lan -o vp0 -j ACCEPT
ip6tables -I FORWARD -i vp0 -o br-lan -j ACCEPT
nft insert rule inet fw4 forward iifname br-lan oifname vp0 accept
nft insert rule inet fw4 forward iifname vp0 oifname br-lan accept
nft insert rule inet fw4 input iifname vp0 meta l4proto ipv6-icmp accept
ip netns exec peer socat TCP4-LISTEN:9000,reuseaddr,fork EXEC:/bin/cat >/tmp/echo-tcp4.log 2>&1 &
ip netns exec peer socat UDP4-RECVFROM:9001,fork EXEC:/bin/cat >/tmp/echo-udp4.log 2>&1 &
ip netns exec peer socat TCP6-LISTEN:9000,reuseaddr,fork,ipv6only=1 EXEC:/bin/cat >/tmp/echo-tcp6.log 2>&1 &
ip netns exec peer socat UDP6-RECVFROM:9001,fork,ipv6only=1 EXEC:/bin/cat >/tmp/echo-udp6.log 2>&1 &
/etc/init.d/keenproxy restart
sleep 4
'''

CURL = b'''#!/bin/sh
set -eu
out= url=
while [ "$#" -gt 0 ]; do
  case "$1" in -o) shift; out=$1 ;; https://*) url=$1 ;; esac
  shift
done
case "$url" in https://github.com/@RELEASE_REPOSITORY@/releases/download/v0.18.0/*) ;; *) exit 2 ;; esac
[ -n "$out" ] && cp "/mnt/migration/payload/${url##*/}" "$out"
'''.replace(b'@RELEASE_REPOSITORY@', REPO.encode())

MV = b'''#!/bin/sh
set -eu
/bin/mv "$@"
last=
for arg in "$@"; do last=$arg; done
if [ "$last" = /usr/bin/keenproxy ] && [ -f /tmp/inject-migration ]; then
  kill -STOP "$PPID"
  echo "$$ $PPID" > /tmp/injected-migration
  exec 8>&-
  sleep 300
fi
'''


def package_command(fmt, path, downgrade=False):
    """Select the native installer for an already verified local package file."""
    require(fmt in ('ipk', 'apk') and Path(path).is_absolute(), 'invalid package install target')
    path = shlex.quote(path)
    if fmt == 'apk':
        # A local APK adds its exact package-identity constraint to world.
        return 'apk add --allow-untrusted '+path
    return ('opkg --force-downgrade install ' if downgrade else 'opkg install ')+path


class Scenario:
    def __init__(self, work, release):
        self.work = work
        self.release = release
        self.format = 'apk' if release.startswith('25.') else 'ipk'
        self.evidence = work/'evidence'
        self.results = []
        self.vm = None
        self.new = checksums(work/'payload/SHA256SUMS')
        self.old = checksums(work/'previous/SHA256SUMS')

    def record(self, name, value):
        self.results.append({'check':name,'result':value})
        data = json.dumps(self.results,indent=2)
        require(len(data.encode()) < 4*1024**2, 'result capture budget exceeded')
        (self.evidence/'migration-results.json').write_text(data)
        print(name, value.get('exit','recorded') if isinstance(value,dict) else value, flush=True)

    def check(self, name, script):
        result = self.vm.ssh('set -eu\n'+script, check=False)
        self.record(name,{'exit':result.returncode,'stdout':result.stdout.decode(errors='replace')[:16000],
                          'stderr':result.stderr.decode(errors='replace')[:16000]})
        require(result.returncode == 0, f'VM check failed: {name}')
        return result.stdout.decode().strip()

    def upload(self, path, destination):
        self.vm.ssh('cat > '+shlex.quote(destination),stdin=path.read_bytes())

    def identity(self):
        value = json.loads(self.vm.out('ubus call service list \'{"name":"keenproxy"}\''))
        require(isinstance(value, dict) and set(value) <= {'keenproxy'}, 'invalid procd service identity')
        instances = value.get('keenproxy', {}).get('instances', {})
        require(isinstance(instances, dict) and set(instances) <= {'instance1'}, 'invalid procd instance identity')
        instance = instances.get('instance1')
        process = None
        if instance is not None:
            require(isinstance(instance, dict) and type(instance.get('running')) is bool, 'invalid procd running state')
            if instance['running']:
                pid = instance.get('pid')
                require(type(pid) is int and pid > 1, 'invalid procd PID')
                process = self.vm.out(f'''read -r line < /proc/{pid}/stat || exit 92
set -- ${{line##*) }}
[ "$#" -ge 20 ] || exit 92
exe=$(readlink /proc/{pid}/exe) || exit 92
printf '%s %s %s %s\\n' {pid} "$1" "${{20}}" "$exe"
''')
            else:
                require(instance.get('pid') is None or
                        type(instance.get('pid')) is int and instance['pid'] == 0,
                        'nonrunning procd instance has an ambiguous PID')
        return {'registered': instance is not None, 'process': process,
                'files': self.vm.out('sha256sum /usr/bin/keenproxy /etc/init.d/keenproxy /etc/keenproxy/config.yaml')}

    def probes(self, label):
        for family,address in [('4','192.0.2.2'),('6','[fd99:2::2]')]:
            for transport,port in [('TCP','9000'),('UDP','9001')]:
                self.check(f'{label}-{transport}{family}',
                           f'test "$(printf migration-proof | ip netns exec cli socat -T 2 - {transport}{family}:{address}:{port})" = migration-proof')
        for family,resolver in [('4','192.168.1.1'),('6','fd99:1::1')]:
            for tcp in ['', '+tcp']:
                self.check(f'{label}-DNS{family}{tcp}',
                           f'ip netns exec cli dig +short +time=2 +tries=1 {tcp} @{resolver} blocked.example A | grep -Fx 0.0.0.0')

    def installed(self, version, sums):
        self.check('installed-'+version,
                   f'test "$(sha256sum /usr/bin/keenproxy | cut -d" " -f1)" = {sums["keenproxy-linux-arm64"]}\n'
                   f'test "$(sha256sum /etc/init.d/keenproxy | cut -d" " -f1)" = {sums["keenproxy.openwrt"]}\n'
                   '/etc/init.d/keenproxy running')
        self.q.crash.wait_ready(self.vm, lambda name, data: self.record('identity-'+name, data))

    def package_install(self, version, previous=False):
        """Use unmodified official packages and native lifecycle hooks, never copy files."""
        origin = 'previous' if previous else 'payload'
        package = f'keenproxy_{version}_arm64.{self.format}'
        remote = '/mnt/migration/'+package
        self.upload(self.work/origin/package, remote)
        expected = (self.old if previous else self.new)[package]
        self.check('package-input-'+version,
                   f'test "$(sha256sum {remote} | cut -d" " -f1)" = {expected}')
        command = package_command(self.format, remote, downgrade=previous)
        self.check('native-package-'+version, command)
        self.installed('v'+version, self.old if previous else self.new)
        if self.format == 'ipk':
            metadata = f'opkg status keenproxy | grep -Fx "Version: {version}"'
        else:
            metadata = f'apk info -v keenproxy | grep -Fx "keenproxy-{version}"'
        self.check('native-package-database-'+version, metadata)
        self.probes('native-package-'+version)

    def bootstrap_refusal(self):
        self.check('curl-boundary-preflight', 'test ! -e /mnt/migration/curl-original\n'
                   'if [ -e /usr/bin/curl ]; then mv /usr/bin/curl /mnt/migration/curl-original; fi')
        self.vm.ssh('cat > /usr/bin/curl',stdin=CURL)
        self.vm.ssh('chmod 755 /usr/bin/curl')
        try:
            before = self.identity()
            result = self.vm.ssh('sh /mnt/migration/bootstrap.sh --version v0.18.0',check=False)
            self.record('real-v0.17.0-stock-bootstrap-refusal',{'exit':result.returncode,
                'stdout':result.stdout.decode()[:16000],'stderr':result.stderr.decode()[:16000]})
            require(result.returncode != 0 and b'installed release lacks protected DNS handoff' in result.stderr,
                    'bootstrap did not safely refuse the real old protocol')
            require(before == self.identity(), 'bootstrap refusal changed service/files')
        finally:
            self.vm.ssh('rm -f /usr/bin/curl; if [ -e /mnt/migration/curl-original ]; then mv /mnt/migration/curl-original /usr/bin/curl; fi')
        self.probes('after-bootstrap-refusal')

    def interruption(self, command, label):
        self.check(label+'-mv-boundary-available','test ! -e /usr/bin/mv\ntest -x /bin/mv')
        self.vm.ssh('cat > /usr/bin/mv',stdin=MV)
        self.vm.ssh('chmod 755 /usr/bin/mv; touch /tmp/inject-migration; '
                    'sh -c '+shlex.quote(command)+' >/tmp/interrupted.log 2>&1 </dev/null &')
        deadline = time.monotonic()+45
        while time.monotonic() < deadline:
            if self.vm.ssh('test -s /tmp/injected-migration',check=False).returncode == 0:
                break
            time.sleep(1)
        self.check(label+'-interrupted-after-binary-replacement',
                   'test -s /tmp/injected-migration\nread shim installer < /tmp/injected-migration\n'
                   'case "$shim:$installer" in *[!0-9:]*) exit 1 ;; esac\n'
                   'grep -q "^State:.*T" /proc/"$installer"/status\n'
                   'kill -KILL "$installer" "$shim"\n'
                   'rm /usr/bin/mv /tmp/inject-migration /tmp/injected-migration\n'
                   'nft list table inet keenproxy_maintenance\n'
                   'test -s /var/run/keenproxy/maintenance-policy.json\n'
                   'test -s /usr/share/keenproxy/maintenance/old-binary')
        self.check(label+'-exact-interrupted-files',
                   f'test "$(sha256sum /usr/bin/keenproxy | cut -d" " -f1)" = {self.new["keenproxy-linux-arm64"]}\n'
                   f'test "$(sha256sum /etc/init.d/keenproxy | cut -d" " -f1)" = {self.old["keenproxy.openwrt"]}')
        for family,address in [('4','192.0.2.2'),('6','[fd99:2::2]')]:
            for transport,port in [('TCP','9000'),('UDP','9001')]:
                self.check(f'{label}-blocked-{transport}{family}',
                           f'test "$(printf migration-proof | ip netns exec cli socat -T 2 - {transport}{family}:{address}:{port} 2>/dev/null || :)" != migration-proof')
        for family,resolver in [('4','192.168.1.1'),('6','fd99:1::1')]:
            for tcp in ['', '+tcp']:
                self.check(f'{label}-blocked-DNS{family}{tcp}',
                           f'test -z "$(ip netns exec cli dig +short +time=1 +tries=1 {tcp} @{resolver} blocked.example A 2>/dev/null | grep -E "^[0-9.]+$" || :)"')
        self.check(label+'-LAN-management', 'ip netns exec cli ping -c 1 -W 2 192.168.1.1\n'
                   'ip netns exec cli ping6 -c 1 -W 2 fd99:1::1')

    def reboot_without_owner(self):
        old_boot = self.vm.out('cat /proc/sys/kernel/random/boot_id')
        try:
            self.vm.ssh('reboot',check=False,timeout=30)
        except subprocess.TimeoutExpired:
            pass
        time.sleep(15)
        self.vm.wait_ssh()  # No emulation skip; a failed reboot is a failed check.
        new_boot = self.vm.out('cat /proc/sys/kernel/random/boot_id')
        require(old_boot != new_boot, 'real guest reboot did not occur')
        self.record('real-guest-reboot',{'boot_id_changed':True,'emulation':self.vm.emulated})
        deadline = time.monotonic()+60
        while time.monotonic() < deadline:
            if self.vm.ssh('test ! -e /var/run/keenproxy/action.lock/owner',check=False).returncode == 0:
                break
            time.sleep(2)
        self.check('runtime-ownership-lost', 'test ! -e /var/run/keenproxy/maintenance-policy.json\n'
                   'test ! -e /var/run/keenproxy/action.lock/owner\n'
                   '! nft list table inet keenproxy_maintenance')
        self.check('persistent-backups-remounted', 'mount /dev/vdb /mnt/migration\n'
                   'mount --bind /mnt/migration/state /usr/share/keenproxy\n'
                   'test -s /usr/share/keenproxy/maintenance/old-binary\n'
                   'test -s /usr/share/keenproxy/maintenance/old-service')
        before = self.identity()
        result = self.vm.ssh('sh /mnt/migration/keenproxy-maintenance.openwrt rollback',check=False)
        self.record('lost-owner-rollback-refused',{'exit':result.returncode,'stdout':result.stdout.decode()[:16000],
                    'stderr':result.stderr.decode()[:16000]})
        require(result.returncode != 0 and b'no owned maintenance transaction' in result.stderr,
                'rollback did not refuse after loss of runtime ownership')
        require(before == self.identity(),'refused rollback touched installed files or process')

    def run(self):
        require(os.environ.get('GITHUB_ACTIONS') == 'true' and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted',
                'VM execution is restricted to CI')
        verified = json.loads((self.evidence/'verified-inputs.json').read_text())
        require(verified['verified'] and verified['source'] == SOURCE, 'verified payload admission missing')
        for asset in verified['assets']:
            require(sha(self.work/'payload'/asset['name']) == asset['sha256'], 'payload changed after verification')
        require(sha(self.work/'previous/SHA256SUMS') == OLD_MANIFEST, 'old manifest changed')
        for name in OLD_FILES:
            require(sha(self.work/'previous'/name) == self.old[name], 'old asset changed after verification')
        sys.path.insert(0, str(Path('test/openwrt').resolve()))
        spec = importlib.util.spec_from_file_location('openwrt_qemu',Path('test/openwrt/qemu.py'))
        q = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(q)
        self.q = q
        directory = self.work/'vm'
        directory.mkdir()
        disk = directory/'data.img'
        with disk.open('wb') as out:
            out.truncate(512 << 20)

        class MigrationVM(q.VM):
            def command(inner):
                command = super().command()
                command[command.index('-m')+1] = '1024'
                return command+['-drive',f'file={disk},format=raw,if=none,id=data',
                                '-device','virtio-blk-pci,drive=data']

        args = SimpleNamespace(release=self.release,target='aarch64',cache=directory,boot_timeout=300)
        self.vm = MigrationVM(args,directory)
        signal.signal(signal.SIGTERM,lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
        try:
            self.record('VM-start',{'firmware':self.release,'format':self.format,'arch':'aarch64','ram_mib':1024,
                                   'scope':'migration, not minimum-router or memory-gate certification'})
            self.vm.boot()
            self.vm.ssh('mkdir -p /etc/keenproxy')
            self.vm.ssh('cat > /etc/keenproxy/config.yaml',stdin=CONFIG)
            previous_package = f'keenproxy_0.17.0_arm64.{self.format}'
            self.upload(self.work/'previous'/previous_package,'/tmp/'+previous_package)
            tools = 'ip-full kmod-veth bind-dig socat flock e2fsprogs kmod-fs-ext4 ucode-mod-socket coreutils-stat'
            install = ('apk update\napk add --allow-untrusted ' if self.format == 'apk' else 'opkg update\nopkg install ')
            self.check('install-real-previous-release', install+'/tmp/'+previous_package+' '+tools)
            self.check('fixed-synthetic-ULA', "uci set network.globals.ula_prefix='fd99:1::/48'\n"
                       "uci set network.lan.ip6assign='64'\nuci set network.wan6.disabled='1'\n"
                       'uci commit network\n/etc/init.d/network restart\nsleep 6')
            self.check('dedicated-persistent-storage', 'mkfs.ext4 -F /dev/vdb\nmkdir -p /mnt/migration\n'
                       'mount /dev/vdb /mnt/migration\ncp -a /usr/share/keenproxy /mnt/migration/state\n'
                       'mount --bind /mnt/migration/state /usr/share/keenproxy\nmkdir /mnt/migration/payload')
            # A fresh VM has no client namespace: omit the QEMU smoke helper's
            # best-effort deletion preamble under this scenario's strict set -e.
            client_setup = q.CLIENT[q.CLIENT.index('ip netns add cli'):]
            self.check('synthetic-network',client_setup+PEERS)
            self.installed('v0.17.0',self.old)
            self.probes('previous-baseline')
            for name in ('keenproxy-linux-arm64','keenproxy.openwrt','SHA256SUMS','BUILD_INFO.txt'):
                self.upload(self.work/'payload'/name,'/mnt/migration/payload/'+name)
            for name in ('keenproxy-maintenance.openwrt','bootstrap.sh'):
                self.upload(self.work/'tools'/name,'/mnt/migration/'+name)
            for name,destination in [('keenproxy-linux-arm64','old-binary'),('keenproxy.openwrt','old-service')]:
                self.upload(self.work/'previous'/name,'/mnt/migration/'+destination)
            self.check('stage-exact-inputs','chmod 755 /mnt/migration/payload/keenproxy-linux-arm64 '
                       '/mnt/migration/payload/keenproxy.openwrt /mnt/migration/old-binary /mnt/migration/old-service\n'
                       'cp /etc/keenproxy/config.yaml /mnt/migration/candidate.yaml')
            self.check('uploaded-new-asset-identities',
                       f'test "$(sha256sum /mnt/migration/payload/keenproxy-linux-arm64 | cut -d" " -f1)" = {self.new["keenproxy-linux-arm64"]}\n'
                       f'test "$(sha256sum /mnt/migration/payload/keenproxy.openwrt | cut -d" " -f1)" = {self.new["keenproxy.openwrt"]}')
            for name in ('keenproxy-maintenance.openwrt','bootstrap.sh'):
                self.check('uploaded-source-'+name,
                           f'test "$(sha256sum /mnt/migration/{name} | cut -d" " -f1)" = {sha(self.work/"tools"/name)}')
            self.bootstrap_refusal()
            # Genuine native upgrade/downgrade is distinct from maintenance recovery.
            self.package_install('0.18.0')
            self.package_install('0.17.0', previous=True)
            forward = ('sh /mnt/migration/keenproxy-maintenance.openwrt replace --accept-outage '
                       '/mnt/migration/payload/keenproxy-linux-arm64 /mnt/migration/payload/keenproxy.openwrt '
                       '/mnt/migration/candidate.yaml v0.18.0 full')
            self.check('planned-upgrade',forward)
            self.installed('v0.18.0',self.new)
            self.check('upgraded-release-record','grep -Fx "current v0.18.0" /usr/share/keenproxy/release')
            self.probes('upgraded')
            reverse = ('sh /mnt/migration/keenproxy-maintenance.openwrt replace --accept-outage '
                       '/mnt/migration/old-binary /mnt/migration/old-service /mnt/migration/candidate.yaml v0.17.0 full')
            self.check('planned-return',reverse)
            self.installed('v0.17.0-return',self.old)
            self.check('returned-release-record','grep -Fx "current v0.17.0" /usr/share/keenproxy/release')
            self.probes('returned')
            self.interruption(forward,'same-boot')
            self.check('same-boot-rollback','sh /mnt/migration/keenproxy-maintenance.openwrt rollback')
            self.installed('v0.17.0-rollback',self.old)
            self.probes('rolled-back')
            self.interruption(forward,'pre-reboot')
            self.reboot_without_owner()
            self.record('complete',{'passed':True,'rebuilds':0,'workload_retries':0})
        finally:
            self.vm.stop()


def main():
    global SOURCE
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work',type=Path,required=True)
    parser.add_argument('--release', choices=['24.10.5', '25.12.6'], required=True)
    args = parser.parse_args()
    os.umask(0o077)
    inputs = json.loads(Path('test/release-migration/inputs.json').read_text())
    SOURCE = inputs.get('source')
    require(isinstance(SOURCE, str) and re.fullmatch(r'[0-9a-f]{40}', SOURCE), 'reviewed candidate source missing')
    scenario = Scenario(args.work, args.release)
    try:
        scenario.run()
    except BaseException as error:
        scenario.record('failed',{'error':str(error)[:16000]})
        raise


if __name__ == '__main__':
    main()
