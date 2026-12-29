"""Run the corrected crash test against unchanged tagged runtime in hosted CI."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from types import SimpleNamespace

from common import SOURCE, admission, require, save, snapshot_source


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
         'changed': 'test-only ready procd identity, guarded kills, death confirmation and separate stop/cleanup verdicts',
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
    save(evidence/'build.json', {'source': SOURCE, 'exit': build_status,
                                'variant': 'standard CI lite package', 'published_packages': False})
    require(build_status == 0, 'standard CI package build failed; workload not started')
    save(evidence/'package-identity.json', {'source': SOURCE,
         'lite_binary_sha256': hashlib.sha256((source/'dist/keenproxy-lite-linux-arm64').read_bytes()).hexdigest(),
         'controller_sha256': hashlib.sha256((source/'tools/keenproxy.openwrt').read_bytes()).hexdigest(),
         'purpose': 'CI observation package; never a published release asset'})
    for pattern in ['keenproxy-lite_*.apk', 'luci-app-keenproxy_*.apk']:
        for path in (source/'dist').glob(pattern):
            shutil.copyfile(path, package/path.name)
    for name in ['qemu.py', 'crash.py']:
        shutil.copyfile(Path('test/openwrt')/name, source/'test/openwrt'/name)
    sys.path.insert(0, str(source/'test/openwrt'))
    spec = importlib.util.spec_from_file_location('original_qemu', source/'test/openwrt/qemu.py')
    q = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(q)
    save(evidence/'image-identity.json', {'firmware': '25.12.6', 'arch': 'aarch64',
         'image_sha256': q.IMAGES[('25.12.6','aarch64')][2], 'source': SOURCE})
    rows = []

    def record(event, data):
        rows.append({'event': event, 'host_monotonic_ns': time.monotonic_ns(), **data})
        encoded = json.dumps(rows, indent=2)
        require(len(encoded.encode()) <= 2*1024**2, 'QEMU capture cap reached')
        (evidence/'observations.json').write_text(encoded)

    class ObservedVM(q.VM):
        def record_crash(self, event, data):
            record(event, data)

    vm_dir = work/'vm'
    vm_dir.mkdir()
    vm = ObservedVM(SimpleNamespace(release='25.12.6', target='aarch64', cache=vm_dir,
                                   boot_timeout=300, packages=package), vm_dir)
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
    failure = None
    try:
        vm.boot()
        q.run(vm, vm.args)
    except BaseException as exc:
        failure = str(exc).splitlines()[0][:1000] if str(exc) else type(exc).__name__
        record('failure', {'type': type(exc).__name__, 'message': failure})
    finally:
        try:
            q.crash.snapshot(vm, record, 'post-verdict')
        except Exception as exc:
            record('capture-error', {'type': type(exc).__name__})
        vm.stop()
        save(evidence/'result.json', {'source': SOURCE, 'success': failure is None,
             'failure': failure, 'workload_runs': 1,
             'reboot_skip_is_original_behavior': vm.emulated, 'release_acceptance': False,
             'uncertainty': 'guest identity reads perturb timing; no hardware or migration acceptance'})
    return 1 if failure else 0


if __name__ == '__main__':
    raise SystemExit(main())
