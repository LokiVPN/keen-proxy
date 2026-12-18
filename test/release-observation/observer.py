"""Bounded synthetic counters outside the measured Go programs and I/O contract.

The sampler never consumes socket data. Existing sendall/recv calls stay intact.
Only pattern-derived stream numbers, sizes, counters and guest timings survive.
"""
import array
import fcntl
import json
import os
from pathlib import Path
import socket
import struct
import threading
import time

OUT = Path('/results/observer')
LOCK = threading.Lock()
ROWS = {}
PROCESSES = {}
STOP = threading.Event()
THREAD = None
ROLE = None
LIMIT = 16 * 1024**2
COUNTS = {'callback_calls': 0, 'callback_cpu_ns': 0, 'callback_wall_ns': 0,
          'sampler_cpu_ns': 0, 'frames': 0, 'bytes': 0, 'cap': False, 'errors': []}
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
    return result


def error(kind):
    if len(COUNTS['errors']) < 16:
        COUNTS['errors'].append(kind)


def observe(kind, cid=None, sock=None, action=None, data=None, state=None):
    """Record operation boundaries while keeping payload and socket behavior unchanged."""
    began, cpu = time.monotonic_ns(), time.thread_time_ns()
    try:
        with LOCK:
            if kind == 'open':
                if len(ROWS) >= 64:
                    raise RuntimeError('connection capture bound')
                cid = len(ROWS)
                ROWS[cid] = {'cid': cid, 'socket': sock, 'tid': threading.get_native_id(),
                             'stream': None, 'op': 0, 'pending': False, 'read_total': 0,
                             'written_total': 0, 'closed': False}
            if kind == 'client':
                cid = state['index']
                if cid not in ROWS:
                    ROWS[cid] = {'cid': cid, 'socket': sock, 'tid': threading.get_native_id(),
                                 'stream': cid, 'op': 0, 'closed': False}
                ROWS[cid].update(verified=state['verified'], last_iteration=state['last'],
                                 observed_ns=time.monotonic_ns())
                return cid
            row = ROWS.get(cid)
            if row is None:
                return cid
            now = time.monotonic_ns()
            if kind == 'begin':
                row.update(op=row['op']+1, action=action, pending=True, begin_ns=now,
                           request_bytes=len(data) if data is not None else None)
            elif kind == 'end':
                row.update(pending=False, end_ns=now)
                if action == 'read':
                    if row['read_total'] == 0 and data:
                        row['stream'] = identify(data)
                        row['pattern_matched'] = row['stream'] is not None
                    row['read_total'] += len(data)
                elif action == 'write':
                    row['written_total'] += len(data)
            elif kind == 'timeout':
                row.update(timeout_ns=now, timeout_action=action)
                row['timeout_tcp'] = tcp_info(row['socket'])
            elif kind == 'close':
                row.update(closed=True, close_ns=now)
            return cid
    except Exception as exc:
        error(type(exc).__name__)
        return cid
    finally:
        COUNTS['callback_calls'] += 1
        COUNTS['callback_cpu_ns'] += time.thread_time_ns() - cpu
        COUNTS['callback_wall_ns'] += time.monotonic_ns() - began


def track(daemon, server):
    PROCESSES.update(daemon=daemon, server=server)


def sched(pid, tid):
    try:
        return [int(x) for x in Path(f'/proc/{pid}/task/{tid}/schedstat').read_text().split()]
    except (OSError, ValueError):
        return None


def resources():
    result = {'cgroup': {}, 'tasks': []}
    for name in ['cpu.stat', 'cpu.pressure', 'memory.pressure', 'memory.events', 'cpu.max', 'cpuset.cpus.effective']:
        try:
            result['cgroup'][name] = Path('/sys/fs/cgroup', name).read_text()[:4096]
        except OSError:
            result['cgroup'][name] = None
    for label, pid in list(PROCESSES.items()):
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
        try:
            row['tcp'] = tcp_info(sock)
            row['tcp_at_ns'] = time.monotonic_ns()
            row['schedstat'] = sched(os.getpid(), row['tid'])
            with LOCK:
                current = ROWS[row['cid']]
                keys = ['op', 'pending', 'observed_ns', 'closed']
                row['stable'] = all(current.get(key) == row.get(key) for key in keys)
        except (OSError, ValueError):
            row['closed_during_sample'] = True
        except RuntimeError:
            error('TCP_INFO unavailable')
    result = {'at_ns': began, 'wall_ns': time.time_ns(), 'rows': rows}
    if ROLE == 'resources':
        result.update(resources())
    result['finished_ns'] = time.monotonic_ns()
    return result


def metadata():
    with LOCK:
        rows = [{k: v for k, v in row.items() if k != 'socket'} for row in ROWS.values()]
    target = OUT / (ROLE + '-summary.json')
    tmp = target.with_suffix('.tmp')
    tmp.write_text(json.dumps(dict(COUNTS, role=ROLE, connections=rows)))
    tmp.replace(target)


def sampling_loop():
    with (OUT / (ROLE + '.jsonl')).open('w', buffering=65536) as out:
        while not STOP.is_set():
            cpu = time.thread_time_ns()
            try:
                row = sample()
                encoded = json.dumps(row, separators=(',', ':')) + '\n'
                if COUNTS['bytes'] + len(encoded) > LIMIT:
                    COUNTS['cap'] = True
                    break
                out.write(encoded)
                COUNTS['bytes'] += len(encoded)
                COUNTS['frames'] += 1
                if COUNTS['frames'] % 5 == 0:
                    out.flush()
                    metadata()
            except Exception as exc:
                error(type(exc).__name__)
            COUNTS['sampler_cpu_ns'] += time.thread_time_ns() - cpu
            STOP.wait(.1)
    metadata()


def start(role):
    global THREAD, ROLE
    ROLE = role
    OUT.mkdir(exist_ok=True, parents=True)
    THREAD = threading.Thread(target=sampling_loop, name='ci-observer', daemon=True)
    THREAD.start()


def finish():
    STOP.set()
    if THREAD is not None:
        THREAD.join(3)
    if ROLE is not None:
        metadata()
