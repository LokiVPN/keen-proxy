"""Bounded synthetic counters outside the measured Go programs and I/O contract.

The sampler never consumes socket data. Existing sendall/recv calls stay intact.
Only pattern-derived stream numbers, sizes, counters and guest timings survive.
"""
import time
_IMPORT_CPU_BEGAN = time.thread_time_ns()

import array
import atexit
import fcntl
import json
import os
from pathlib import Path
import resource
import socket
import struct
import threading
import sys

from observer_cpu import Accounting
from namespace_collector import Collector
from terminal_cpu import terminal_boundary
from write_frontier import begin_write, classify

CPU = Accounting()

OUT = Path('/results/observer')
LOCK = threading.Lock()
ROWS = {}
PROCESSES = {}
COLLECTORS = {}
STOP = threading.Event()
THREAD = None
ROLE = None
FIRST_FAILURE = None
EXIT_CALLBACK_FIRST = False
NEXT_TCP_NS = 0
LIMIT = 16 * 1024**2
COUNTS = {'callback_calls': 0, 'callback_cpu_ns': 0, 'callback_wall_ns': 0,
          'sampler_cpu_ns': 0, 'child_cpu_ns': 0, 'frames': 0, 'bytes': 0, 'cap': False, 'errors': []}
FIELDS = {'rto_us': (8, 'I'), 'unacked': (24, 'I'), 'lost': (32, 'I'),
          'retrans': (36, 'I'), 'snd_cwnd': (80, 'I'), 'total_retrans': (100, 'I'),
          'bytes_acked': (120, 'Q'), 'bytes_received': (128, 'Q'),
          'notsent': (144, 'I'), 'bytes_sent': (200, 'Q'), 'snd_wnd': (228, 'I')}


def identify(data):
    """Derive an existing stream ID from its first unchanged synthetic page."""
    if len(data) < 16:
        return None
    stream = ((data[0] - 9) * 241) % 256
    if stream >= 32:
        return None
    positions = set(range(min(16, len(data)))) | {len(data) - 1}
    return stream if all(data[i] == (stream * 17 + i * 31 + 9) & 255 for i in positions) else None


def tcp_info(sock):
    """Linux TCP_INFO plus non-consuming queue ioctls, with length admission."""
    began = time.monotonic_ns()
    raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    result = {'state': raw[0], 'retransmits': raw[2], 'backoff': raw[4]}
    for name, (offset, fmt) in FIELDS.items():
        if offset + struct.calcsize(fmt) > len(raw):
            raise RuntimeError('required TCP_INFO counter unavailable')
        result[name] = struct.unpack_from('=' + fmt, raw, offset)[0]
    for name, code in [('recv_q', 0x541B), ('send_q', 0x5411)]:
        number = array.array('i', [0])
        fcntl.ioctl(sock.fileno(), code, number, True)
        result[name] = number[0]
    # Queue ioctls are not atomic with ACK processing. Preserve both bounds;
    # never promote their sum to an exact payload frontier during a race.
    after = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    if len(after) < 128:
        raise RuntimeError('required trailing ACK counter unavailable')
    result.update(ack_upper=struct.unpack_from('=Q', after, 120)[0], state_after=after[0],
                  cookie=struct.unpack('=Q', sock.getsockopt(socket.SOL_SOCKET, 57, 8))[0])
    result.update(sndbuf=sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF),
                  rcvbuf=sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF),
                  snapshot_begin_ns=began, snapshot_end_ns=time.monotonic_ns())
    return result


def error(kind):
    if len(COUNTS['errors']) < 16:
        COUNTS['errors'].append(kind)


@CPU.measure('callback')
def observe(kind, cid=None, sock=None, action=None, data=None, state=None, count=0, requested=0):
    """Record operation boundaries while keeping payload and socket behavior unchanged."""
    global FIRST_FAILURE
    began, cpu = time.monotonic_ns(), time.thread_time_ns()
    try:
        with LOCK:
            if kind == 'open':
                if len(ROWS) >= 64:
                    raise RuntimeError('connection capture bound')
                cid = len(ROWS)
                ROWS[cid] = {'cid': cid, 'socket': sock, 'tid': threading.get_native_id(),
                             'stream': None, 'op': 0, 'pending': False, 'read_total': 0,
                             'written_total': 0, 'closed': False,
                             'local': list(sock.getsockname()), 'peer': list(sock.getpeername())}
            if kind in ('client', 'client-write', 'client-blocked'):
                cid = state['index']
                if cid not in ROWS:
                    ROWS[cid] = {'cid': cid, 'socket': sock, 'tid': threading.get_native_id(),
                                 'stream': cid, 'op': 0, 'closed': False,
                                 'local': list(sock.getsockname()), 'peer': list(sock.getpeername()),
                                 'sent_total': 0, 'write_calls': 0, 'read_calls': 0,
                                 'partial_writes': 0, 'blocked_writes': 0}
                ROWS[cid].update(verified=state['verified'], last_iteration=state['last'],
                                 observed_ns=time.monotonic_ns())
                row = ROWS[cid]
                if kind == 'client-write':
                    row.update(sent_total=row['sent_total']+count, write_calls=row['write_calls']+1,
                               partial_writes=row['partial_writes']+int(count < requested),
                               last_write_ns=began, last_write_bytes=count, last_write_requested=requested)
                elif kind == 'client-blocked':
                    row['blocked_writes'] += 1
                else:
                    row.update(read_calls=row['read_calls']+1, last_read_bytes=count)
                return cid
            row = ROWS.get(cid)
            if row is None:
                return cid
            now = time.monotonic_ns()
            if kind == 'begin':
                row.update(op=row['op']+1, action=action, pending=True, begin_ns=now,
                           request_bytes=len(data) if data is not None else None)
                if action == 'write':
                    row['begin_tcp'] = tcp_info(row['socket'])
                    row['write_frontier'] = begin_write(row['begin_tcp'], row['written_total'],
                        row.get('write_origin'), cid, row['op'], row['local'], row['peer'],
                        row['request_bytes'], row.get('write_ledger_complete', True))
                    if 'write_anchor' not in row:
                        row['write_anchor'] = dict(frontier=row['write_frontier'], tcp=row['begin_tcp'])
                    row['write_origin'] = row['write_frontier']['origin']
            elif kind == 'end':
                row.update(pending=False, end_ns=now)
                if action == 'read':
                    if row['read_total'] == 0 and data:
                        row['stream'] = identify(data)
                        row['pattern_matched'] = row['stream'] is not None
                    row['read_total'] += len(data)
                    row.update(last_read_bytes=len(data), partial_reads=row.get('partial_reads', 0)+int(len(data) < 65536))
                elif action == 'write':
                    row['last_completed_write'] = dict(op=row['op'], begin_ns=row['begin_ns'],
                        end_ns=now, payload_start=row['written_total'], bytes=len(data))
                    row['written_total'] += len(data)
            elif kind == 'timeout':
                row.update(timeout_ns=now, timeout_action=action)
                row['timeout_tcp'] = tcp_info(row['socket'])
                if FIRST_FAILURE is None:
                    FIRST_FAILURE = {'at_ns': now, 'type': 'echo-timeout', 'action': action,
                                     'cid': cid, 'stream': row['stream'], 'tcp': row['timeout_tcp']}
                if action == 'write':
                    row['write_attribution'] = write_attribution(row, row['timeout_tcp'], True)
                    row['partial_write_accepted'] = row['write_attribution']['accepted_exact']
                    row['write_ledger_complete'] = False
                    if FIRST_FAILURE.get('cid') == cid:
                        FIRST_FAILURE.update(op=row['op'], write_frontier=row['write_frontier'],
                                             write_attribution=row['write_attribution'])
            elif kind == 'close':
                row['final_tcp'] = tcp_info(row['socket'])
                row.update(closed=True, close_ns=now)
            return cid
    except Exception as exc:
        error(type(exc).__name__)
        return cid
    finally:
        COUNTS['callback_calls'] += 1
        COUNTS['callback_cpu_ns'] += time.thread_time_ns() - cpu
        COUNTS['callback_wall_ns'] += time.monotonic_ns() - began


@CPU.measure('setup')
def track(daemon, server):
    PROCESSES.update(daemon=daemon, server=server)
    OUT.mkdir(exist_ok=True, parents=True)
    target = OUT/'namespace-targets.json'
    temporary = target.with_suffix('.tmp')
    temporary.write_text(json.dumps(PROCESSES))
    temporary.replace(target)


def accepted_write(before, after):
    """ACKed plus still queued bytes locate a partial sendall without replacing it.

    One handler is the sole writer. Socket queue bytes include unacked and
    unsent bytes; adding cumulative ACKed bytes accounts for bytes consumed
    concurrently by the peer. The unchanged sendall has no partial return.
    """
    return after['bytes_acked'] + after['send_q'] - before['bytes_acked'] - before['send_q']


def write_attribution(row, tcp, stable):
    """Keep attribution tied to the saved cookie/tuple/operation, never just a cid."""
    return classify(row.get('write_frontier', {}), tcp, row['cid'], row['op'],
                    row['local'], row['peer'], stable)


@CPU.measure('capture')
def namespace_tcp(pid):
    """Read both proxy kernel boundaries, preserving tuples, queues, ACKs and windows."""
    began = time.monotonic_ns()
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        if pid not in COLLECTORS:
            COLLECTORS[pid] = Collector(CPU, pid, optimized=True)
        value = COLLECTORS[pid].capture()
        # The child formats text from its one validated decode. Re-inflating
        # every raw record here duplicates work without adding evidence.
        value['dump_finished_ns'] = value['finished_ns']
        value['finished_ns'] = time.monotonic_ns()
        return value
    finally:
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        COUNTS['child_cpu_ns'] += int(1e9*(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime))


def sched(pid, tid):
    try:
        return [int(x) for x in Path(f'/proc/{pid}/task/{tid}/schedstat').read_text().split()]
    except (OSError, ValueError):
        return None


def resources():
    global NEXT_TCP_NS
    result = {'cgroup': {}, 'tasks': []}
    capture_tcp = time.monotonic_ns() >= NEXT_TCP_NS
    if capture_tcp:
        NEXT_TCP_NS = time.monotonic_ns() + 200_000_000
    for name in ['cpu.stat', 'cpu.pressure', 'memory.pressure', 'memory.events', 'cpu.max', 'cpuset.cpus.effective']:
        try:
            result['cgroup'][name] = Path('/sys/fs/cgroup', name).read_text()[:4096]
        except OSError:
            result['cgroup'][name] = None
    for label, pid in list(PROCESSES.items()):
        if capture_tcp:
            result.setdefault('tcp', {})[label] = namespace_tcp(pid)
        tasks = list(Path(f'/proc/{pid}/task').glob('[0-9]*'))
        if len(tasks) > 64:
            error('task capture bound')
        for task in tasks[:64]:
            result['tasks'].append({'role': label, 'tid': int(task.name), 'schedstat': sched(pid, task.name)})
    return result


def sample():
    began = time.monotonic_ns()
    with LOCK:
        rows = [dict(row) for row in ROWS.values() if not row['closed']]
    for row in rows:
        sock = row.pop('socket')
        # The immutable origin proof survives in the summary; repeating it
        # every sample would spend the bounded trace on unchanged setup data.
        row.pop('write_anchor', None)
        try:
            row['tcp'] = tcp_info(sock)
            row['tcp_at_ns'] = time.monotonic_ns()
            row['schedstat'] = sched(os.getpid(), row['tid'])
            with LOCK:
                current = ROWS[row['cid']]
                keys = ['op', 'pending', 'observed_ns', 'closed']
                row['stable'] = all(current.get(key) == row.get(key) for key in keys)
            if row.get('action') == 'write' and row.get('pending'):
                row['write_attribution'] = write_attribution(row, row['tcp'], row['stable'])
            if 'write_frontier' in row:
                # The full beginning counters already survive as begin_tcp.
                # Keep one raw copy per frame, never spend the cap twice.
                row['write_frontier'] = {k:v for k,v in row['write_frontier'].items()
                                         if k not in ('tcp','cid','local','peer')}
        except (OSError, ValueError):
            row['closed_during_sample'] = True
        except RuntimeError:
            error('TCP_INFO unavailable')
    result = {'at_ns': began, 'wall_ns': time.time_ns(), 'rows': rows,
              'write_frontier_counter_source': 'begin_tcp',
              'write_frontier_identity_from_row': ['cid','local','peer']}
    if ROLE == 'resources':
        result.update(resources())
    result['finished_ns'] = time.monotonic_ns()
    return result


@CPU.measure('metadata')
def metadata():
    with LOCK:
        rows = [{k: v for k, v in row.items() if k != 'socket'} for row in ROWS.values()]
    target = OUT / (ROLE + '-summary.json')
    tmp = target.with_suffix('.tmp')
    tmp.write_text(json.dumps(dict(COUNTS, role=ROLE, connections=rows, first_failure=FIRST_FAILURE,
                                  exclusive_cpu=CPU.snapshot())))
    tmp.replace(target)


@CPU.measure('sampler', whole_thread=True)
def sampling_loop():
    with (OUT / (ROLE + '.jsonl')).open('w', buffering=65536) as out:
        while not STOP.is_set():
            cpu = time.thread_time_ns()
            try:
                row = sample()
                if not write_frame(out, row):
                    break
                if COUNTS['frames'] % 5 == 0:
                    out.flush()
                    metadata()
            except Exception as exc:
                error(type(exc).__name__)
            COUNTS['sampler_cpu_ns'] += time.thread_time_ns() - cpu
            STOP.wait(.1)
    metadata()


def write_frame(out, row):
    """A full trace cap invalidates collection; never truncate a frame."""
    encoded = json.dumps(row, separators=(',', ':')) + '\n'
    if COUNTS['bytes']+len(encoded) > LIMIT:
        COUNTS['cap'] = True
        return False
    out.write(encoded)
    COUNTS['bytes'] += len(encoded)
    COUNTS['frames'] += 1
    return True


@CPU.measure('setup')
def start(role):
    global THREAD, ROLE
    ROLE = role
    OUT.mkdir(exist_ok=True, parents=True)
    if os.environ.get('KEENPROXY_OBSERVER_CONTROL'):
        registration=dict(role=role,pid=os.getpid(),stat=Path('/proc/self/stat').read_text(),
            netns=os.readlink('/proc/self/ns/net'),pidns=os.readlink('/proc/self/ns/pid'),argv=sys.argv,
            exit_callback_first=EXIT_CALLBACK_FIRST)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as channel:
            channel.settimeout(5)
            channel.connect(os.environ['KEENPROXY_OBSERVER_CONTROL']+'/socket')
            channel.sendall(json.dumps(registration).encode()+b'\n')
            if channel.recv(64)!=b'attached\n':
                raise RuntimeError('external observer attachment failed')
    THREAD = threading.Thread(target=sampling_loop, name='ci-observer', daemon=True)
    THREAD.start()


@CPU.measure('checkpoint')
def checkpoint(name, cid=None):
    """Preserve first failure and final live state before fixture shutdown."""
    cpu = time.thread_time_ns()
    try:
        if name == 'first-timeout' and (FIRST_FAILURE is None or FIRST_FAILURE.get('cid') != cid):
            return
        value = sample()
        if name == 'first-timeout' and ROLE == 'echo':
            # Only the first failed handler waits here, after its unchanged
            # I/O already timed out and before its socket is closed.
            targets = json.loads((OUT/'namespace-targets.json').read_text())
            if set(targets) != {'daemon','server'} or not all(type(pid) is int and pid>0 for pid in targets.values()):
                raise RuntimeError('timeout namespace targets unavailable')
            value['trigger'] = dict(FIRST_FAILURE)
            value['pre_close_tcp'] = {role:namespace_tcp(pid) for role,pid in targets.items()}
        encoded = json.dumps(value)
        if len(encoded.encode()) > 2*1024**2:
            raise RuntimeError('checkpoint cap reached')
        (OUT/(ROLE+'-'+name+'.json')).write_text(encoded)
    except Exception as exc:
        error('checkpoint '+type(exc).__name__)
    finally:
        COUNTS['callback_cpu_ns'] += time.thread_time_ns()-cpu


@CPU.measure('failure')
def failure(exc):
    global FIRST_FAILURE
    if FIRST_FAILURE is None:
        FIRST_FAILURE = {'at_ns': time.monotonic_ns(), 'error': str(exc)[:1000], 'type': type(exc).__name__}
        checkpoint('first-failure')


@CPU.measure('finish')
def finish():
    STOP.set()
    if THREAD is not None:
        THREAD.join(3)
        if THREAD.is_alive():
            CPU.errors.append('sampler did not stop')
    if ROLE is not None:
        checkpoint('final')
        # Charge checkpoint and final serialization work before the terminal
        # CPU receipt. Its counter-read instant is the accounting boundary.
        metadata()
        before = resource.getrusage(resource.RUSAGE_CHILDREN)
        for collector in COLLECTORS.values():
            try:
                collector.close()
            except Exception as exc:
                error('collector stop '+type(exc).__name__)
        after = resource.getrusage(resource.RUSAGE_CHILDREN)
        COUNTS['child_cpu_ns'] += round(1e9*(after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime))
        CPU.close()
        metadata()


def terminal_finish():
    """First registered exit callback runs last, after fixture work/cleanup."""
    if ROLE is None:
        return
    terminal_boundary(CPU,OUT/(ROLE+'-terminal.json'),dict(
        workload_end_ns=time.monotonic_ns(),exit_callback_registered_first=EXIT_CALLBACK_FIRST))


if os.environ.get('KEENPROXY_OBSERVER_CONTROL'):
    if atexit._ncallbacks()!=0:
        raise RuntimeError('observer must precede all workload exit callbacks')
    atexit.register(terminal_finish)
    EXIT_CALLBACK_FIRST = True
CPU.add_setup(_IMPORT_CPU_BEGAN)
