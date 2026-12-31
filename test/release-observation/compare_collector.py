"""CI-only collector comparison; workload sockets belong to the external harness.

Each observer worker is pure collection, so wait4 measures its complete life,
including imports, serialization and exit. Its final internal counter is only
a diagnostic: it cannot omit the tail from the externally scored numerator.
This boundary is not yet an accounting replacement for mixed AWG processes.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time


def worker(mode, output):
    from namespace_collector import dump
    from observer_cpu import Accounting
    ledger = Accounting()
    if mode == 'boundary':
        ledger.run([sys.executable, '-c', 'raise SystemExit(7)'], timeout=2)
        try:
            ledger.run([sys.executable, '-c', 'import time; time.sleep(10)'], timeout=.05)
        except subprocess.TimeoutExpired:
            pass
    captures = []
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as netlink:
        netlink.bind((0, 0)); netlink.connect((0, 0)); netlink.settimeout(.5)
        sequence = 0
        for _ in range(32 if mode != 'boundary' else 2):
            began = time.monotonic_ns()
            rows, sequence, _, phases = dump(netlink, sequence, combined=mode != 'original',
                                             raw_records=mode == 'raw')
            capture = dict(at_ns=began, finished_ns=time.monotonic_ns(), sockets=rows, phases=phases)
            if len(json.dumps(capture).encode()) > 128*1024:
                raise RuntimeError('unchanged capture size cap exceeded')
            captures.append(capture)
            time.sleep(max(0, .2-(time.monotonic_ns()-began)/1e9))
    ledger.close()
    receipt = ledger.snapshot()
    internal_cpu_ns = time.process_time_ns()
    if mode == 'boundary':
        until = time.process_time_ns()+40_000_000
        while time.process_time_ns() < until:
            pass
    Path(output).write_text(json.dumps(dict(mode=mode, captures=captures,
        internal_cpu_ns=internal_cpu_ns, children=receipt['children'],
        complete=receipt['complete'])))


def measured(mode, output):
    # This harness owns traffic sockets, never passes their CPU into wait4.
    process = subprocess.Popen([sys.executable, '-B', __file__, '--worker', mode,
                                '--output', str(output)])
    pid, status, usage = os.wait4(process.pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)
    output.with_suffix('.exit.json').write_text(json.dumps(dict(pid=pid, status=status,
        user_seconds=usage.ru_utime, system_seconds=usage.ru_stime,
        complete=process.returncode == 0)))
    if process.returncode:
        raise RuntimeError('collector worker failed; no usable comparison')
    data = json.loads(output.read_text())
    children = data['children']
    if not data['complete'] or len({x['pid'] for x in children}) != len(children):
        raise RuntimeError('missing or duplicate child receipt')
    total = round((usage.ru_utime+usage.ru_stime)*1e9)
    descendants = sum(x['user_ns']+x['system_ns'] for x in children)
    data['external'] = dict(pid=pid, status=status, total_ns=total,
        inclusive_user_seconds=usage.ru_utime, inclusive_system_seconds=usage.ru_stime,
        direct_parent_ns=total-descendants, child_ns=descendants,
        tail_ns=total-descendants-data['internal_cpu_ns'])
    if data['external']['tail_ns'] < 0:
        raise RuntimeError('external counter does not enclose internal CPU')
    output.write_text(json.dumps(data))
    return data


def stable(row):
    return (tuple(row['local']), tuple(row['peer']), row['state'], row['inode'],
            tuple(row['cookie']), row['recv_q'], row['send_q'],
            tuple(sorted(row['tcp'].items())), tuple(row['skmem']))


def ss_queues(text):
    """Read original ss established tuples/queues without matching bare ports."""
    result = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0] == 'ESTAB':
            def endpoint(value):
                host, port = value.rsplit(':', 1)
                return host.strip('[]'), int(port)
            result[endpoint(parts[3]), endpoint(parts[4])] = (int(parts[1]), int(parts[2]))
    return result


def main(directory):
    from common import admission, save
    from namespace_collector import decode_record
    admission()
    directory.mkdir(parents=True, exist_ok=True)
    sockets, expected = [], set()
    try:
        # Static non-consuming connections make byte/queue equality meaningful.
        # Both address families are mandatory, including a real IPv6 payload.
        for family, host, count in [(socket.AF_INET, '127.0.0.1', 32),
                                     (socket.AF_INET6, '::1', 2)]:
            listener = socket.socket(family); sockets.append(listener)
            listener.bind((host, 0)); listener.listen(count)
            for _ in range(count):
                sender = socket.create_connection(listener.getsockname()[:2], timeout=2)
                peer, _ = listener.accept(); sockets.extend([sender, peer])
                sender.sendall(b'collector-parity')
                expected.add((tuple(peer.getsockname()[:2]), tuple(peer.getpeername()[:2])))
                expected.add((tuple(sender.getsockname()[:2]), tuple(sender.getpeername()[:2])))
        time.sleep(.1)
        ss = subprocess.check_output(['ss', '-tinmeH'], text=True)
        (directory/'ss.txt').write_text(ss)
        ss_rows = ss_queues(ss)
        if not expected <= ss_rows.keys():
            raise RuntimeError('fixture missing from original ss')
        results = []
        # Reverse order for the second pair; no favorable sample selection.
        for index, mode in enumerate(['original', 'combined', 'raw', 'raw', 'combined', 'original', 'boundary']):
            results.append(measured(mode, directory/f'{index}-{mode}.json'))
        reference = None
        for result in results:
            times = [c['at_ns'] for c in result['captures']]
            if any(b-a > 300_000_000 for a,b in zip(times,times[1:])):
                raise RuntimeError('capture interval exceeded; comparison incomplete')
            for capture in result['captures']:
                rows = [decode_record(r) for r in capture['sockets']]
                mapped = {(tuple(r['local']),tuple(r['peer'])):r for r in rows}
                if not expected <= mapped.keys():
                    raise RuntimeError('family or tuple missing')
                if any((mapped[k]['recv_q'], mapped[k]['send_q']) != ss_rows[k] for k in expected):
                    raise RuntimeError('original ss queue parity failed')
                values = {stable(mapped[key]) for key in expected}
                reference = values if reference is None else reference
                if reference != values:
                    raise RuntimeError('ACK/window/queue/cookie parity failed')
        boundary = results[-1]
        children = boundary['children']
        if (len(children) != 2 or boundary['external']['tail_ns'] < 40_000_000 or
                os.waitstatus_to_exitcode(children[0]['status']) != 7 or
                not os.WIFSIGNALED(children[1]['status'])):
            raise RuntimeError('normal/nonzero/killed child or parent tail missing')
        old = sum(x['external']['total_ns'] for x in results if x['mode']=='original')
        new = sum(x['external']['total_ns'] for x in results if x['mode']=='combined')
        raw = sum(x['external']['total_ns'] for x in results if x['mode']=='raw')
        save(directory/'comparison.json', dict(original_ns=old, combined_ns=new, raw_ns=raw,
            saving_fraction=1-new/old, captures_per_worker=32, cadence_seconds=.2,
            tuple_count=len(expected), complete=True, boundary=boundary['external'],
            limitation='Static collector comparison only; no AWG transfer or mixed-parent tail acceptance'))
    finally:
        for sock in sockets:
            sock.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--worker', choices=['original', 'combined', 'raw', 'boundary'])
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker, args.output)
    else:
        main(args.output)
