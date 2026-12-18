"""Observe the original QEMU crash/stop decisions without selecting another PID."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import signal
import subprocess
import time
from types import SimpleNamespace

from common import SOURCE, admission, require, save, snapshot_source

# No command lines, ownership tokens, config files or SSH keys are recorded.
SNAPSHOT = r'''
printf 'begin '; cut -d' ' -f1 /proc/uptime
ci_procd=$(ubus call service list '{"name":"keenproxy"}' | jsonfilter -e '@.keenproxy.instances.instance1.pid')
printf 'procd %s\n' "$ci_procd"
for p in $ci_seen $ci_procd; do
  case "$p" in ''|*[!0-9]*) continue ;; esac
  if read -r line < /proc/$p/stat 2>/dev/null; then
    set -- ${line##*) }
    purpose=other
    command=$(tr '\000' ' ' < /proc/$p/cmdline 2>/dev/null)
    case "$command" in *'-watch-dns protocol'*) purpose=watch-dns-protocol ;; *'-cleanup'*) purpose=cleanup ;; *'-config '*) purpose=daemon ;; esac
    executable=$(readlink /proc/$p/exe 2>/dev/null); executable=${executable##*/}
    case "$executable" in ''|*[!A-Za-z0-9_.-]*) executable=unavailable ;; esac
    printf 'process %s %s %s %s %s\n' "$p" "$1" "${20}" "$purpose" "$executable"
  else
    printf 'process %s gone\n' "$p"
  fi
done
printf 'ready '; if [ -f /var/run/keenproxy/startup-state ]; then
  head -c 100 /var/run/keenproxy/startup-state
fi
printf '\n'
for name in cleanup-required maintenance-policy.json release-policy.json action.lock/owner; do
  if [ -e "/var/run/keenproxy/$name" ]; then printf 'present %s\n' "$name"; fi
done
for name in apply-scope route-state; do
  if [ -f "/etc/keenproxy/config.yaml.$name.json" ]; then printf 'present %s\n' "$name"; fi
done
printf 'end '; cut -d' ' -f1 /proc/uptime
'''


def purpose_rows(text):
    """Keep the precise transient process identity without recording argv."""
    result = []
    for line in text.splitlines():
        fields = line.split()
        if fields and fields[0] == 'process':
            result.append(fields[1:])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    admission()
    work = args.work
    evidence = work/'evidence'
    evidence.mkdir(parents=True)
    source = work/'source'
    snapshot_source(source)
    save(evidence/'plan.json', {'source': SOURCE, 'release': '25.12.6', 'arch': 'aarch64',
         'vm_ram_mib': 256, 'vm_cpus': 2, 'workload_runs': 1,
         'hypothesis': 'name-only helper/stale readiness/unsuccessful kill versus residual cleanup after confirmed daemon death',
         'unchanged': 'original run(), PID selection, polling, kill/stop ordering and assertions',
         'observer_effect': 'selection metadata adds measured time; a passing diagnostic never erases original failure',
         'release_acceptance': False})
    package = work/'packages'
    package.mkdir()
    build = r'''set -eu
tags=$(make -s --eval='print-lite:;@echo $(LITE_TAGS)' print-lite)
mkdir -p dist
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -tags "$tags" -trimpath -ldflags '-s -w' -o dist/keenproxy-lite-linux-arm64 ./cmd/keenproxy
cp dist/keenproxy-lite-linux-arm64 dist/keenproxy-linux-arm64
cp tools/keenproxy.openwrt dist/
sh tools/openwrt/package.sh "v$(cat version.txt)" --arch arm64
'''
    with (work/'private-build.log').open('wb') as log:
        build_status = subprocess.run(['sh', '-c', build], cwd=source, stdout=log, stderr=subprocess.STDOUT).returncode
    save(evidence/'build.json', {'source': SOURCE, 'exit': build_status, 'variant': 'standard CI lite package',
                                'published_packages': False})
    require(build_status == 0, 'standard CI package build failed; workload not started')
    save(evidence/'package-identity.json', {'source': SOURCE,
         'lite_binary_sha256': hashlib.sha256((source/'dist/keenproxy-lite-linux-arm64').read_bytes()).hexdigest(),
         'controller_sha256': hashlib.sha256((source/'tools/keenproxy.openwrt').read_bytes()).hexdigest(),
         'purpose': 'CI observation package; never a published release asset'})
    import shutil
    for pattern in ['keenproxy-lite_*.apk', 'luci-app-keenproxy_*.apk']:
        for path in (source/'dist').glob(pattern):
            shutil.copyfile(path, package/path.name)
    spec = importlib.util.spec_from_file_location('original_qemu', source/'test/openwrt/qemu.py')
    q = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(q)
    save(evidence/'image-identity.json', {'firmware': '25.12.6', 'arch': 'aarch64',
         'image_sha256': q.IMAGES[('25.12.6','aarch64')][2], 'source': SOURCE})
    rows = []
    targets = []
    selection = 0
    stopped = False

    def record(event, data):
        rows.append({'event': event, 'host_monotonic_ns': time.monotonic_ns(), **data})
        encoded = json.dumps(rows, indent=2)
        require(len(encoded.encode()) <= 2*1024**2, 'QEMU capture cap reached')
        (evidence/'observations.json').write_text(encoded)

    class ObservedVM(q.VM):
        def ssh(self, script, check=True, timeout=600, stdin=None):
            nonlocal selection, stopped
            original = script
            if script == 'pidof keenproxy':
                selection += 1
                # Preserve the selected original value and exit code; the
                # metadata read neither substitutes procd nor adds readiness.
                script = ('ci_seen=$(pidof keenproxy); ci_rc=$?;\n' +
                          '{\n' + SNAPSHOT + '\n} > /tmp/ci-selection-' + str(selection) +
                          '\nprintf "%s\\n" "$ci_seen"; exit "$ci_rc"')
            elif script.startswith('kill -9 '):
                parts = script.split('; ', 1)
                script = parts[0] + '; ci_kill=$?; '
                if len(parts) == 2:
                    require(parts[1] == '/etc/init.d/keenproxy stop', 'unexpected observed stop command')
                    script += (parts[1] + '; ci_stop=$?; '
                               'printf "kill %s stop %s\\n" "$ci_kill" "$ci_stop" >> /tmp/ci-kill-status; '
                               'exit "$ci_stop"')
                    stopped = True
                else:
                    script += 'printf "kill %s\\n" "$ci_kill" >> /tmp/ci-kill-status; exit "$ci_kill"'
            began = time.monotonic_ns()
            result = super().ssh(script, check=False, timeout=timeout, stdin=stdin)
            end = time.monotonic_ns()
            if original == 'pidof keenproxy':
                target = result.stdout.decode().strip()
                targets.append(target)
                record('selection', {'value': target, 'exit': result.returncode, 'selection': selection,
                                     'host_begin_ns': began, 'host_end_ns': end})
            if original.startswith('kill -9 ') or (stopped and original in ['nft list ruleset', 'ip -6 rule; ip rule']):
                text = result.stdout.decode(errors='replace')
                require(len(text.encode()) <= 256*1024, 'assertion input capture cap reached')
                record('original-command', {'kind': 'kill/stop' if original.startswith('kill') else original,
                       'exit': result.returncode, 'stdout': text, 'stderr': result.stderr.decode(errors='replace')[:4096],
                       'host_begin_ns': began, 'host_end_ns': end})
            if check and result.returncode != 0:
                raise q.Failure('observed original SSH command failed, exit '+str(result.returncode))
            return result

    vm_dir = work/'vm'
    vm_dir.mkdir()
    vm = ObservedVM(SimpleNamespace(release='25.12.6', target='aarch64', cache=vm_dir,
                                   boot_timeout=300, packages=package), vm_dir)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    failure = None
    try:
        vm.boot()
        q.run(vm, vm.args)  # Exactly the original assertions and test ordering.
    except BaseException as exc:
        failure = str(exc).splitlines()[0][:1000] if str(exc) else type(exc).__name__
        record('original-failure', {'type': type(exc).__name__, 'message': failure})
    finally:
        try:
            for n in range(1, selection+1):
                raw = vm.out('cat /tmp/ci-selection-'+str(n), check=False)
                record('selection-metadata', {'selection': n, 'text': raw, 'processes': purpose_rows(raw)})
            record('kill-stop-status', {'text': vm.out('cat /tmp/ci-kill-status', check=False)})
            latest = ' '.join(x for x in targets[-1].split() if x.isdigit()) if targets else ''
            record('post-verdict-state', {'process': vm.out('ci_seen="'+latest+'"\n'+SNAPSHOT, check=False),
                  'nft': vm.out('nft list ruleset', check=False)[:256*1024],
                  'ip4_rule': vm.out('ip rule', check=False), 'ip6_rule': vm.out('ip -6 rule', check=False)})
        except Exception as exc:
            record('capture-error', {'type': type(exc).__name__})
        vm.stop()
        save(evidence/'result.json', {'source': SOURCE, 'original_success': failure is None,
             'original_failure': failure, 'selected_values': targets, 'workload_runs': 1,
             'reboot_skip_is_original_behavior': vm.emulated, 'release_acceptance': False,
             'overhead': 'guest selection begin/end and host SSH intervals retained; no unobserved timing control',
             'uncertainty': 'metadata reads perturb timing; no particular PID or race inferred automatically'})
    return 1 if failure else 0


if __name__ == '__main__':
    raise SystemExit(main())
