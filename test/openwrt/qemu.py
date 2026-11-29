#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Boot a real OpenWrt image in QEMU and check a KeenProxy package end to end.

Unlike test/openwrt/run.sh, which runs OpenWrt userspace on Docker's kernel,
this boots the OpenWrt kernel with procd, fw4 and the stock package manager.
It installs the built ipk (24.10) or apk (25.12) with its dependencies from
the official feed, then checks interception from a LAN client in a network
namespace behind br-lan: IPv4/IPv6 DNS, local names, TCP, fw4 reload, reboot
and removal. The VM has 256 MiB of RAM, like the smallest supported router.

Usage: test/openwrt/qemu.py --release 24.10.5 --target x86_64 --packages DIR
"""

import argparse
import gzip
import hashlib
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

# (release, target) -> (download target path, image suffix, SHA-256 of the .img.gz)
IMAGES = {
    ('24.10.5', 'x86_64'): ('x86/64', 'x86-64-generic-squashfs-combined',
                            'a1d5feaf8aeb3656625581bc190bbc811b1732fa1d0b062abbd0a036f99a9264'),
    ('25.12.6', 'x86_64'): ('x86/64', 'x86-64-generic-squashfs-combined',
                            '56cf27d6f76aa582eea4c5ea18bc5f76065df48e87bf3d84e1dec82ab7f7ead4'),
    ('24.10.5', 'aarch64'): ('armsr/armv8', 'armsr-armv8-generic-squashfs-combined-efi',
                             'ee5242cfe53601a7aa6c7987aa9e92795c5814e42a37f40d33268480ba2ac8ae'),
    ('25.12.6', 'aarch64'): ('armsr/armv8', 'armsr-armv8-generic-squashfs-combined-efi',
                             'da639ebe2205532dce3ffacd2e91657c15d0ac77234c26bda1f63efbbd8efba1'),
}
AARCH64_FIRMWARE = ('/usr/share/qemu-efi-aarch64/QEMU_EFI.fd', '/usr/share/AAVMF/AAVMF_CODE.fd',
                    '/opt/homebrew/share/qemu/edk2-aarch64-code.fd', '/usr/share/qemu/edk2-aarch64-code.fd')
CONFIG = '''schema_version: 3
lan: {interface: br-lan}
dns: {upstreams: ["udp://1.1.1.1:53"]}
intercept: {mode: tproxy}
groups:
  - {name: Test, target: block, entries: ["example.com"]}
networks:
  - {name: LAN, cidr: 192.168.1.0/24, mode: split}
'''


def ok(message):
    print(f'ok   {message}', flush=True)


class Failure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)
    ok(message)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def image(release, target, cache):
    path, suffix, digest = IMAGES[(release, target)]
    archive = cache / f'openwrt-{release}-{suffix}.img.gz'
    url = f'https://downloads.openwrt.org/releases/{release}/targets/{path}/{archive.name}'
    if not archive.exists() or hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        with urllib.request.urlopen(url, timeout=120) as response:
            archive.write_bytes(response.read())
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        raise Failure(f'checksum mismatch for {archive.name}')
    raw = cache / archive.name.removesuffix('.gz')
    # OpenWrt appends signature metadata after the gzip stream.
    with gzip.open(archive) as source, raw.open('wb') as out:
        try:
            shutil.copyfileobj(source, out)
        except gzip.BadGzipFile:
            pass
    return raw


class VM:
    def __init__(self, args, work):
        self.args, self.work = args, work
        self.ssh_port, self.serial_port = free_port(), free_port()
        self.key = work / 'key'
        subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(self.key)], check=True)
        self.disk = image(args.release, args.target, args.cache)
        self.process = None
        self.emulated = False

    def command(self):
        lan = (f'user,id=lan,net=192.168.1.0/24,host=192.168.1.2,dhcpstart=192.168.1.200,ipv6=off,'
               f'hostfwd=tcp:127.0.0.1:{self.ssh_port}-192.168.1.1:22')
        kvm = os.access('/dev/kvm', os.R_OK | os.W_OK)
        native = platform.machine().lower() in ({'x86_64': ('x86_64', 'amd64'), 'aarch64': ('aarch64', 'arm64')}[self.args.target])
        accel = 'kvm' if kvm and native else 'hvf' if sys.platform == 'darwin' and native else 'tcg'
        self.emulated = accel == 'tcg'
        common = ['-m', '256', '-smp', '2', '-nographic', '-monitor', 'none', '-accel', accel,
                  # bootindex keeps UEFI from trying slow network boot first after a reboot.
                  '-drive', f'file={self.disk},format=raw,if=none,id=disk',
                  '-device', 'virtio-blk-pci,drive=disk,bootindex=0',
                  '-netdev', lan, '-device', 'virtio-net-pci,netdev=lan',
                  '-netdev', 'user,id=wan', '-device', 'virtio-net-pci,netdev=wan',
                  # The console log shows what the VM did when SSH does not answer.
                  '-chardev', f'socket,id=console,host=127.0.0.1,port={self.serial_port},server=on,wait=off,'
                  f'logfile={self.work / "serial.log"}',
                  '-serial', 'chardev:console']
        if self.args.target == 'x86_64':
            return ['qemu-system-x86_64', *common]
        firmware = next((Path(p) for p in AARCH64_FIRMWARE if Path(p).exists()), None)
        if firmware is None:
            raise Failure('no aarch64 UEFI firmware found')
        code, vars_ = self.work / 'code.fd', self.work / 'vars.fd'
        code.write_bytes(firmware.read_bytes().ljust(64 << 20, b'\0'))
        vars_.write_bytes(b'\0' * (64 << 20))
        cpu = 'host' if accel != 'tcg' else 'cortex-a57'
        return ['qemu-system-aarch64', '-M', 'virt', '-cpu', cpu, *common,
                '-drive', f'if=pflash,format=raw,readonly=on,file={code}',
                '-drive', f'if=pflash,format=raw,file={vars_}']

    def boot(self):
        log = (self.work / 'console.log').open('wb')
        self.process = subprocess.Popen(self.command(), stdout=log, stderr=subprocess.STDOUT)
        deadline = time.time() + self.args.boot_timeout
        public = self.key.with_suffix('.pub').read_text().strip()
        while time.time() < deadline:
            if self.process.poll() is not None:
                raise Failure('QEMU exited during boot')
            try:
                with socket.create_connection(('127.0.0.1', self.serial_port), timeout=5) as console:
                    console.settimeout(3)
                    console.sendall(b'\n')
                    seen = b''
                    end = time.time() + 20
                    while time.time() < end and b'root@' not in seen:
                        try:
                            seen += console.recv(65536)
                        except socket.timeout:
                            console.sendall(b'\n')
                    if b'root@' in seen:
                        console.sendall(f"echo '{public}' > /etc/dropbear/authorized_keys; "
                                        "chmod 600 /etc/dropbear/authorized_keys\n".encode())
                        time.sleep(2)
                        if self.ssh('true', check=False).returncode == 0:
                            return
            except OSError:
                pass
            time.sleep(5)
        raise Failure('OpenWrt did not offer a shell on the serial console')

    def ssh(self, script, check=True, timeout=600, stdin=None):
        result = subprocess.run(
            ['ssh', '-q', '-i', str(self.key), '-p', str(self.ssh_port), '-o', 'StrictHostKeyChecking=no',
             '-o', 'UserKnownHostsFile=/dev/null', '-o', 'ConnectTimeout=10', 'root@127.0.0.1', script],
            input=stdin, capture_output=True, timeout=timeout)
        if check and result.returncode != 0:
            raise Failure(f'command failed ({result.returncode}): {script}\n'
                          f'{result.stdout.decode(errors="replace")}{result.stderr.decode(errors="replace")}')
        return result

    def out(self, script, **kwargs):
        return self.ssh(script, **kwargs).stdout.decode(errors='replace').strip()

    def wait_ssh(self):
        # A reboot under emulation repeats the UEFI and kernel start.
        deadline = time.time() + 2 * self.args.boot_timeout
        while time.time() < deadline:
            if self.ssh('true', check=False, timeout=20).returncode == 0:
                return
            time.sleep(5)
        raise Failure('SSH did not return after reboot')

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(30)
            except subprocess.TimeoutExpired:
                self.process.kill()


CLIENT = '''
ip netns del cli 2>/dev/null
ip link del vcli0 2>/dev/null
ip netns add cli
ip link add vcli type veth peer name vcli0
ip link set vcli netns cli
ip link set vcli0 master br-lan up
ip -n cli link set lo up
ip -n cli link set vcli up
ip -n cli addr add 192.168.1.50/24 dev vcli
ip -n cli route add default via 192.168.1.1
'''


def reboot(vm, jumps):
    try:
        vm.ssh('reboot', check=False, timeout=30)
    except subprocess.TimeoutExpired:
        pass  # The connection may drop as the router goes down.
    time.sleep(15)
    vm.wait_ssh()
    for _ in range(30):
        if vm.ssh(jumps, check=False).returncode == 0:
            break
        time.sleep(2)
    check(vm.ssh(f'/etc/init.d/keenproxy running && {jumps}', check=False).returncode == 0,
          'procd starts KeenProxy and restores both families after reboot')


def run(vm, args):
    apk = args.release.startswith('25.')
    suffix = 'apk' if apk else 'ipk'
    packages = sorted(args.packages.glob(f'*.{suffix}'))
    check(packages, f'{len(packages)} .{suffix} packages to install')
    names = []
    for package in packages:
        vm.ssh(f'cat > /tmp/{package.name}', stdin=package.read_bytes())
        names.append(f'/tmp/{package.name}')
    tools = 'ip-full kmod-veth bind-dig'
    if apk:
        install = f'apk update >/dev/null && apk add {tools} >/dev/null && apk add --allow-untrusted {" ".join(names)}'
    else:
        install = f'opkg update >/dev/null && opkg install {tools} >/dev/null && opkg install {" ".join(names)}'
    # Downloads from the feed over QEMU user networking occasionally drop.
    for attempt in range(3):
        if vm.ssh(install, check=False).returncode == 0:
            break
        time.sleep(10)
    else:
        vm.ssh(install)
    ok(f'installed {", ".join(p.name for p in packages)} with dependencies from the official feed')
    check(vm.ssh('/etc/init.d/keenproxy running && /etc/init.d/keenproxy enabled', check=False).returncode == 0,
          'procd service is running and enabled')
    check(vm.ssh('ip6tables -V && iptables -V | grep -q nf_tables', check=False).returncode == 0,
          'package dependencies installed iptables-nft and ip6tables-nft')

    vm.ssh('cat > /etc/keenproxy/config.yaml', stdin=CONFIG.encode())
    vm.ssh("uci add dhcp domain >/dev/null; uci set dhcp.@domain[-1].name=nas.lan; "
           "uci set dhcp.@domain[-1].ip=192.168.1.77; uci commit dhcp; /etc/init.d/dnsmasq restart")
    vm.ssh('/etc/init.d/keenproxy restart; sleep 3')
    status = vm.out('wget -qO- http://127.0.0.1:8086/api/status')
    check('"ipv6":"on"' in status.replace(' ', ''), 'IPv6 interception is available on the OpenWrt kernel')
    vm.ssh(CLIENT)
    ula = vm.out("ip -6 addr show br-lan | grep -o 'fd[0-9a-f:]*::1' | head -1")
    vm.ssh(f'ip -n cli -6 route replace default via {ula} dev vcli 2>/dev/null; sleep 3')
    dig = 'ip netns exec cli dig +short +time=3 +tries=2'
    check(vm.out(f'{dig} @8.8.8.8 example.com A') == '0.0.0.0', 'IPv4 DNS to a public resolver is intercepted and blocked')
    check(vm.out(f'{dig} -6 @{ula} example.com AAAA') == '::', 'IPv6 DNS to the router ULA no longer bypasses KeenProxy')
    check(vm.out(f'{dig} @192.168.1.1 nas.lan A') == '192.168.1.77', 'LAN names reach dnsmasq through interception')
    public = vm.out(f'{dig} @192.168.1.1 downloads.openwrt.org A | grep -E "^[0-9.]+$" | head -1')
    check(public != '', 'public names resolve through the configured upstream')
    # Without a Host header the CDN answers with an HTTP error (wget exit 8),
    # which still proves the connection went through the engine and back.
    fetched = vm.ssh(f'ip netns exec cli wget -q -T 15 -O /dev/null http://{public}/', check=False).returncode
    check(fetched in (0, 8), f'client HTTP to {public} got a response through KeenProxy')
    counted = vm.out("iptables -t nat -L KEENPROXY_TCP -v -n -x | awk '/redir ports/ {print $1}'")
    check(counted.isdigit() and int(counted) > 0, 'client HTTP went through the REDIRECT interception')
    check(' -j TPROXY ' in vm.out('ip6tables -t mangle -S KEENPROXY_UDP') and
          vm.out('ip -6 rule').find('lookup 120') >= 0, 'IPv6 TPROXY rule and policy route are installed')

    jumps = 'iptables -t nat -C PREROUTING -j KEENPROXY_TCP && ip6tables -t nat -C PREROUTING -j KEENPROXY_TCP'

    # A device may ask the router's link-local address for DNS.
    lla = vm.out("ip -6 addr show br-lan scope link | grep -o 'fe80::[0-9a-f:]*' | head -1")
    check(vm.out(f'{dig} -6 @{lla}%vcli example.com A') == '0.0.0.0',
          'IPv6 DNS to the router link-local address is intercepted and blocked')

    # A delegated global prefix: the router's own address there stays local.
    vm.ssh('ip -6 addr add 2001:db8:1::1/64 dev br-lan; ip -n cli -6 addr add 2001:db8:1::50/64 dev vcli nodad; '
           '/etc/init.d/keenproxy restart; sleep 4')
    redirected6 = "ip6tables -t nat -L KEENPROXY_TCP -v -n -x | awk '/redir ports/ {s += $1} END {print s + 0}'"
    before = vm.out(redirected6)
    fetched = vm.ssh('ip netns exec cli wget -q -T 15 -O /dev/null "http://[2001:db8:1::1]/"', check=False).returncode
    check(fetched == 0 and vm.out(redirected6) == before,
          'LuCI on the router global IPv6 address is reached directly, not through the engine')

    # UDP data through TPROXY: an NTP exchange from the client.
    vm.ssh("ip netns exec cli sh -c 'ntpd -n -q -d -p 162.159.200.1 > /tmp/ntp.log 2>&1 & echo $! > /tmp/ntp.pid'; "
           "sleep 8; kill $(cat /tmp/ntp.pid) 2>/dev/null; true")
    proxied = vm.out("iptables -t mangle -L KEENPROXY_UDP -v -n -x | awk '/TPROXY/ {print $1}'")
    check('reply from' in vm.out('cat /tmp/ntp.log') and proxied.isdigit() and int(proxied) > 0,
          'client NTP over UDP was answered through TPROXY')

    # Crashes: procd restarts the daemon, and stopping after a crash cleans up.
    pid = vm.out('pidof keenproxy')
    vm.ssh(f'kill -9 {pid}')
    restarted = ''
    for _ in range(30):
        time.sleep(1)
        restarted = vm.out('pidof keenproxy', check=False)
        if restarted and restarted != pid and vm.ssh(jumps, check=False).returncode == 0:
            break
    check(restarted not in ('', pid), 'procd restarts a killed daemon with its rules')
    vm.ssh(f'kill -9 {restarted}; /etc/init.d/keenproxy stop')
    check(vm.out('nft list ruleset').count('KEENPROXY') == 0 and 'lookup 120' not in vm.out('ip -6 rule; ip rule'),
          'stopping the service after a crash removes the rules and routes it left')
    vm.ssh('/etc/init.d/keenproxy start; sleep 3')

    vm.ssh('fw4 reload >/dev/null 2>&1')
    check(vm.ssh(jumps, check=False).returncode == 0, 'IPv4 and IPv6 jumps survive fw4 reload')
    if vm.emulated:
        # Under full emulation the rebooted kernel sometimes stalls before its
        # console; KVM and HVF runs cover the reboot.
        print('skip reboot check under QEMU emulation', flush=True)
    else:
        reboot(vm, jumps)

    remove = 'apk del' if apk else 'opkg remove'
    vm.ssh(f'{remove} {" ".join(sorted({p.name.split("_")[0] for p in packages}, reverse=True))} >/dev/null')
    # apk also removes the iptables packages; their rules would stay in nftables.
    check(vm.out('nft list ruleset').count('KEENPROXY') == 0 and vm.ssh('pidof keenproxy', check=False).returncode != 0,
          'package removal stops the service and removes all rules')
    check(vm.ssh('test -s /etc/keenproxy/config.yaml', check=False).returncode == 0, 'package removal keeps the settings')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--release', required=True, choices=sorted({r for r, _ in IMAGES}))
    parser.add_argument('--target', required=True, choices=['x86_64', 'aarch64'])
    parser.add_argument('--packages', required=True, type=Path, help='directory with the .ipk/.apk files to install')
    parser.add_argument('--cache', type=Path, default=Path(tempfile.gettempdir()))
    parser.add_argument('--boot-timeout', type=int, default=300)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        vm = VM(args, Path(tmp))
        try:
            vm.boot()
            ok(f'OpenWrt {args.release} {args.target} booted')
            run(vm, args)
            print(f'PASS OpenWrt {args.release} {args.target}')
        except (Failure, subprocess.TimeoutExpired) as error:
            print(f'FAIL: {error}', file=sys.stderr)
            if vm.process:
                try:
                    print(vm.out('logread | tail -60', check=False, timeout=60), file=sys.stderr)
                except subprocess.TimeoutExpired:
                    pass
                for name in ('console.log', 'serial.log'):
                    console = Path(tmp) / name
                    if console.exists():
                        print(f'--- {name}', console.read_bytes()[-6000:].decode(errors='replace'), sep='\n', file=sys.stderr)
            sys.exit(1)
        finally:
            vm.stop()


if __name__ == '__main__':
    main()
