"""Persistent, read-only Linux inet_diag collector and bounded pipe client.

ABI reference: Linux include/uapi/linux/inet_diag.h. Raw kernel records are
retained beside decoded values; this collector never touches TCP payload.
"""
import base64
import json
import os
import resource
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib

CAP = 128 * 1024
# Match the original ss -tinmeH default SS_CONN filter. In particular, API
# polling TIME_WAIT buckets were never part of that capture contract.
# Reference: iproute2 misc/ss.c, SS_CONN and default_dbs[TCP_DB].
SS_DEFAULT_STATES = 0xfff & ~sum(1 << state for state in (3, 6, 7, 10))
FIELDS = {'rto_us': (8, 'I'), 'unacked': (24, 'I'), 'lost': (32, 'I'),
          'retrans': (36, 'I'), 'snd_cwnd': (80, 'I'), 'total_retrans': (100, 'I'),
          'bytes_acked': (120, 'Q'), 'bytes_received': (128, 'Q'),
          'notsent': (144, 'I'), 'bytes_sent': (200, 'Q'), 'snd_wnd': (228, 'I')}


def decode(body, retain_raw=True):
    """Decode network-order tuples and native-endian Linux counters."""
    if len(body) < 72:
        raise RuntimeError('short inet_diag message')
    family, state, timer, retrans = body[:4]
    if family not in (socket.AF_INET, socket.AF_INET6):
        raise RuntimeError('unexpected socket family')
    size = 4 if family == socket.AF_INET else 16
    local = [socket.inet_ntop(family, body[8:8+size]), struct.unpack_from('!H', body, 4)[0]]
    peer = [socket.inet_ntop(family, body[24:24+size]), struct.unpack_from('!H', body, 6)[0]]
    expires, recv_q, send_q, uid, inode = struct.unpack_from('=5I', body, 52)
    attrs, offset = {}, 72
    while offset < len(body):
        if offset+4 > len(body):
            raise RuntimeError('truncated inet_diag attribute')
        length, kind = struct.unpack_from('=HH', body, offset)
        if length < 4 or offset+length > len(body):
            raise RuntimeError('invalid inet_diag attribute')
        attrs[kind & 0x3fff] = body[offset+4:offset+length]
        offset += (length+3) & ~3
    info = attrs.get(2, b'')
    tcp = {}
    if state == 1 and (len(info) < 232 or len(attrs.get(7, b'')) < 36):
        raise RuntimeError('required established TCP information unavailable')
    for name, (position, fmt) in FIELDS.items():
        if len(info) >= position+struct.calcsize(fmt):
            tcp[name] = struct.unpack_from('='+fmt, info, position)[0]
    result = {'local': local, 'peer': peer, 'state': state, 'timer': timer,
            'retransmits': retrans, 'expires_ms': expires, 'recv_q': recv_q, 'send_q': send_q,
            'uid': uid, 'inode': inode, 'cookie': list(struct.unpack_from('=2I', body, 44)),
            'tcp': tcp, 'skmem': list(struct.unpack('='+str(len(attrs.get(7,b''))//4)+'I', attrs.get(7,b'')))}
    if retain_raw:
        result['raw_inet_diag_base64'] = base64.b64encode(body).decode()
    return result


def summary_line(row):
    """Format legacy tuple lookups from the already validated kernel record."""
    return (f"{row['state']} {row['recv_q']} {row['send_q']} "
            f"{row['local'][0]}:{row['local'][1]} {row['peer'][0]}:{row['peer'][1]} "
            f"bytes_acked:{row['tcp'].get('bytes_acked',0)} snd_wnd:{row['tcp'].get('snd_wnd',0)}")


def process_cpu():
    """Raw collector-only counters; phase deltas are never added to wait4 CPU."""
    usage = resource.getrusage(resource.RUSAGE_SELF)
    return {'user_ns': round(usage.ru_utime*1e9), 'system_ns': round(usage.ru_stime*1e9)}


def dump(netlink, sequence, combined=False, raw_records=False):
    """Request both address families, rejecting interrupted/truncated dumps."""
    rows, output, phases = [], [], []
    # Linux inet_diag_dump_compat uses AF_UNSPEC and walks the TCP table once.
    # Keep the original two-family path as the measured comparison/control.
    for family in ((socket.AF_UNSPEC,) if combined else (socket.AF_INET, socket.AF_INET6)):
        phase = {'family': family, 'started_ns': time.monotonic_ns(),
                 'cpu_before': process_cpu(), 'recv_calls': 0, 'recv_cpu_ns': 0,
                 'encode_cpu_ns': 0,
                 'records_before': len(rows)}
        sequence += 1
        request = (struct.pack('=BBBB', 0, 0, 0, 67) + bytes(48) +
                   struct.pack('=II', SS_DEFAULT_STATES, 0)) if combined else (
                   struct.pack('=BBBBI', family, socket.IPPROTO_TCP, 67, 0, SS_DEFAULT_STATES) + bytes(48))
        message_type = 18 if combined else 20
        cpu = time.thread_time_ns()
        netlink.send(struct.pack('=IHHII', 16+len(request), message_type, 0x301, sequence, 0)+request)
        phase['send_cpu_ns'] = time.thread_time_ns()-cpu
        done = False
        while not done:
            cpu = time.thread_time_ns()
            packet, _, flags, _ = netlink.recvmsg(CAP)
            phase['recv_cpu_ns'] += time.thread_time_ns()-cpu
            phase['recv_calls'] += 1
            if flags & socket.MSG_TRUNC:
                raise RuntimeError('truncated netlink datagram')
            offset = 0
            while offset < len(packet):
                if offset+16 > len(packet):
                    raise RuntimeError('short netlink header')
                length, kind, nlflags, seq, _ = struct.unpack_from('=IHHII', packet, offset)
                if length < 16 or offset+length > len(packet) or seq != sequence or nlflags & 0x10:
                    raise RuntimeError('incomplete or interrupted netlink dump')
                body = packet[offset+16:offset+length]
                if kind == 3:
                    if len(body) >= 4 and struct.unpack_from('=i', body)[0]:
                        raise RuntimeError('netlink dump failed')
                    done = True
                elif kind == message_type:
                    row = decode(body, retain_raw=False)
                    output.append(summary_line(row))
                    cpu = time.thread_time_ns()
                    rows.append(('raw:' + base64.b64encode(body).decode()) if raw_records else
                                base64.b64encode(zlib.compress(body,1)).decode())
                    phase['encode_cpu_ns'] += time.thread_time_ns()-cpu
                    if len(rows) > 128:
                        raise RuntimeError('socket capture bound')
                else:
                    raise RuntimeError('unexpected netlink response')
                offset += (length+3) & ~3
        phase.update(cpu_after=process_cpu(), finished_ns=time.monotonic_ns(),
                     records=len(rows)-phase['records_before'])
        phases.append(phase)
    return rows, sequence, '\n'.join(output), phases


def decode_record(record):
    """Lossless bounded raw record, avoiding duplicated decoded JSON per frame."""
    if record.startswith('raw:'):
        # Raw and compressed paths have the same ABI validation and byte cap.
        if len(record) > 4+4*((8192+2)//3):
            raise RuntimeError('invalid raw inet_diag record')
        raw = base64.b64decode(record[4:], validate=True)
        if len(raw) > 8192:
            raise RuntimeError('invalid raw inet_diag record')
        return decode(raw)
    decoder = zlib.decompressobj()
    raw = decoder.decompress(base64.b64decode(record,validate=True),8193)
    if len(raw)>8192 or not decoder.eof or decoder.unused_data:
        raise RuntimeError('invalid compressed inet_diag record')
    return decode(raw)


def serve(optimized=False):
    """One namespace entry and netlink socket for the collector's full life."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as netlink:
        netlink.bind((0, 0))
        netlink.connect((0, 0))
        netlink.settimeout(.5)
        sequence = 0
        for command in sys.stdin.buffer:
            if command != b'capture\n':
                raise RuntimeError('invalid collector request')
            began = time.monotonic_ns()
            rows, sequence, output, phases = dump(netlink, sequence,
                                                  combined=optimized, raw_records=optimized)
            result = {'at_ns': began, 'finished_ns': time.monotonic_ns(), 'sockets': rows,
                      'socket_encoding': ('raw+base64' if optimized else 'zlib+base64')+' inet_diag_msg',
                      'output': output,
                      'cpu_phases': phases,
                      'phase_cpu_contract': 'breakdown only; included once in lifetime wait4',
                      'namespace_inode': os.stat('/proc/self/ns/net').st_ino, 'sequence': sequence}
            encoded = json.dumps(result, separators=(',', ':')).encode()
            if len(encoded) > CAP:
                raise RuntimeError('namespace capture cap')
            sys.stdout.buffer.write(struct.pack('=I',len(encoded))+encoded)
            sys.stdout.buffer.flush()


class Collector:
    """Serialize bounded requests; the CPU ledger alone owns child reaping."""
    def __init__(self, ledger, pid=None, optimized=False):
        args = [sys.executable, '-B', str(Path(__file__).resolve())]
        self.sequence_step = 1 if optimized else 2
        if optimized:
            args.append('--optimized')
        if pid is not None:
            args = ['nsenter', '-t', str(pid), '-n', *args]
        self.ledger, self.lock = ledger, threading.Lock()
        self.namespace_inode = os.stat('/proc/self/ns/net' if pid is None else f'/proc/{pid}/ns/net').st_ino
        self.process = ledger.spawn(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, bufsize=0)
        self.sequence = 0
        self.captures = 0
        self.identity_bound=False

    def read(self, count, deadline):
        value = bytearray()
        while len(value) < count:
            remaining = deadline-time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout],[],[],remaining)[0]:
                raise RuntimeError('namespace capture timeout')
            part = os.read(self.process.stdout.fileno(), count-len(value))
            if not part:
                raise RuntimeError('namespace collector exited')
            value.extend(part)
        return bytes(value)

    def capture(self):
        with self.lock:
            began = time.monotonic_ns()
            deadline = time.monotonic()+.5
            self.process.stdin.write(b'capture\n')
            length, = struct.unpack('=I', self.read(4,deadline))
            if length > CAP:
                raise RuntimeError('namespace capture cap')
            value = json.loads(self.read(length,deadline))
            if (value['sequence'] != self.sequence+self.sequence_step or value['namespace_inode'] != self.namespace_inode or
                    not began <= value['at_ns'] <= value['finished_ns'] <= time.monotonic_ns()):
                raise RuntimeError('stale or incomplete namespace capture')
            self.sequence = value['sequence']
            self.captures += 1
            if not self.identity_bound and os.environ.get('KEENPROXY_EXACT_BINDING')=='1'and os.environ.get('KEENPROXY_OBSERVER_CONTROL'):
                from normalization_identity import register_collector
                self.identity_bound=True
                try:register_collector(self.ledger,self.process,value['namespace_inode'])
                except Exception:
                    self.ledger.errors.append('namespace child identity binding failed');raise
            value.update(observer_child_pid=self.process.pid, request_at_ns=began)
            return value

    def close(self):
        with self.lock:
            try:
                self.process.stdin.close()
            except BrokenPipeError:
                pass
            try:
                status = self.process.wait(timeout=.5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
                self.ledger.errors.append('namespace collector stop timeout')
                raise RuntimeError('namespace collector stop timeout')
            finally:
                self.process.stdout.close()
            if status:
                self.ledger.errors.append('namespace collector failed')
                raise RuntimeError('namespace collector failed')


if __name__ == '__main__':
    serve(optimized=sys.argv[1:] == ['--optimized'])
