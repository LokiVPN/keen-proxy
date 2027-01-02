"""Bounded metadata around the original I/O; collection failure never masks I/O."""
import json
import hashlib
import os
from pathlib import Path
import resource
import socket
import struct
import subprocess
import threading
import time

CAP = 300000
BYTE_CAP = 16 * 1024 * 1024
_lock = threading.RLock()
_rows = []
_errors = []
_connections = {}
_written = 0
_serial = 0
_stop = threading.Event()
_thread = None
_path = None
_cpu = 0
_file = None
_receipts = []
_local = threading.local()


def identity(sock=None):
    root = Path('/proc/self')
    value = {'pid': os.getpid(), 'tid': threading.get_native_id(),
             'starttime': (root/'stat').read_text().rsplit(') ',1)[1].split()[19],
             'namespace': (root/'ns/net').stat().st_ino}
    if sock is not None:
        value.update(fd=sock.fileno(), cookie=struct.unpack('=Q', sock.getsockopt(socket.SOL_SOCKET,57,8))[0],
                     local_port=sock.getsockname()[1], peer_port=sock.getpeername()[1])
    return value


def record(kind, **values):
    global _serial, _written
    with _lock:
        row = dict(kind=kind, seq=_serial, monotonic_ns=time.monotonic_ns(), unix_ns=time.time_ns(), **values)
        _serial += 1
        size = len(json.dumps(row)) + 1
        if _serial > CAP or _written + size > BYTE_CAP-512:
            if 'journal overflow' not in _errors:
                _errors.append('journal overflow')
                if _file is not None:_file.write(json.dumps({'kind':'overflow','seq':_serial})+'\n');_file.flush()
            return
        _written += size
        if _file is not None: _file.write(json.dumps(row,separators=(',',':'))+'\n'); _file.flush()


def safe(action, *args, **kwargs):
    global _cpu
    nested=getattr(_local,'inside',False)
    begin=time.thread_time_ns()if not nested else 0
    _local.inside=True
    try:
        return action(*args, **kwargs)
    except Exception as exc:
        with _lock: _errors.append(type(exc).__name__)
    finally:
        _local.inside=nested
        if not nested:
            with _lock: _cpu += time.thread_time_ns()-begin


def open_connection(sock, stream=None):
    with _lock:
        key=len(_connections)
        if key>=64: raise RuntimeError('connection cap exceeded')
        value=dict(key=key, socket=sock, identity=identity(sock), stream=stream,
                   operation=0, completed=0, received=0, prefix=bytearray())
        _connections[key]=value
        record('open', connection=key, identity=value['identity'], stream=stream)
        safe(tcp_sample,key)
        return key


def received(key, data):
    with _lock:
        c=_connections[key]
        if len(c['prefix'])<256:
            c['prefix'].extend(data[:256-len(c['prefix'])])
            if len(c['prefix'])==256:
                found=[i for i in range(32)if bytes((i*17+j*31+9)&255 for j in range(256))==c['prefix']]
                c['stream']=found[0] if len(found)==1 else None
                record('mapping',connection=key,stream=c['stream'],prefix_sha256=hashlib.sha256(c['prefix']).hexdigest(),identity=identity(c['socket']))
        c['received']+=len(data)


def tcp_sample(key):
    c=_connections[key]
    if c.get('closed'): return
    start=time.monotonic_ns()
    proof=identity(c['socket'])
    if {k:v for k,v in proof.items()if k!='tid'}!={k:v for k,v in c['identity'].items()if k!='tid'}: raise RuntimeError('socket generation changed')
    raw=c['socket'].getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,256)
    if len(raw)<232: raise RuntimeError('TCP_INFO layout incomplete')
    # Linux tcp_info ABI offsets; no traffic contents are read or retained.
    fields={'state':raw[0], 'unacked':struct.unpack_from('=I',raw,24)[0],
            'bytes_acked':struct.unpack_from('=Q',raw,120)[0],
            'bytes_received':struct.unpack_from('=Q',raw,128)[0],
            'notsent_bytes':struct.unpack_from('=I',raw,144)[0],
            'bytes_sent':struct.unpack_from('=Q',raw,200)[0],
            'snd_wnd':struct.unpack_from('=I',raw,228)[0]}
    record('tcp',connection=key,identity=proof,started_ns=start,finished_ns=time.monotonic_ns(),fields=fields)


def sendall(sock,data,key):
    c=_connections.get(key)
    if c is None:
        safe(record,'missing_connection')
        return sock.sendall(data)
    op=c['operation']; safe(io_begin,key,'write',len(data)); c['operation']+=1
    try:
        result=sock.sendall(data)
    except BaseException as exc:
        at=time.monotonic_ns()
        safe(outcome,key,op,'write',None,exc,at)
        safe(tcp_sample,key) # Terminal only: never relabeled as pre-error evidence.
        raise
    c['completed']+=len(data)
    safe(outcome,key,op,'write',len(data),None,time.monotonic_ns())
    return result


def close_connection(key):
    with _lock:
        c=_connections.get(key)
        if c is not None:
            safe(tcp_sample,key)
            record('close',connection=key,operations=c['operation'],completed=c['completed'],received=c['received'])
            c['closed']=True


def start(directory,role):
    global _path,_thread,_file
    if _path is not None:return
    _path=Path(directory)/('preerror-'+role+'.jsonl')
    _file=_path.open('x')
    import atexit
    atexit.register(finish)
    install_wait4()
    def sample():
        while not _stop.wait(.2):
            with _lock:
                for key in list(_connections): safe(tcp_sample,key)
    _thread=threading.Thread(target=sample,name='preerror-tcp',daemon=True);_thread.start()


def finish():
    if _path is None or _file.closed:return
    _stop.set()
    if _thread is not None:_thread.join(timeout=2)
    record('terminal',errors=list(_errors),diagnostic_scopes_cpu_ns=_cpu,
           sampler_stopped=not _thread.is_alive(),identity=identity(),
           process_cpu_ns=round((resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime)*1e9))
    # Exclusive creation prevents overwriting or reusing an earlier journal.
    _file.flush()
    _file.close()


def launch_args(directory,label,args):
    if label in ('keenproxy','sbserver'):
        destination=Path(directory)/('preerror-'+label)
        destination.mkdir()
        return ['/usr/bin/env','KEENPROXY_PREERROR_DIR='+str(destination),*args]
    return args


def client_bind(sockets):
    for index,sock in enumerate(sockets):safe(open_connection,sock,index)


def before_close():
    for key in list(_connections):safe(close_connection,key)


def install_wait4():
    base=subprocess.Popen
    class Owned(base):
        def __init__(self,*args,**kwargs):
            self.pre_start=time.monotonic_ns()
            super().__init__(*args,**kwargs)
            try:
                self.pre_identity={'pid':self.pid,'starttime':Path('/proc',str(self.pid),'stat').read_text().rsplit(') ',1)[1].split()[19], 'namespace':Path('/proc',str(self.pid),'ns/net').stat().st_ino}
            except OSError:self.pre_identity=None
        def _try_wait(self,flags):
            try:pid,status,usage=os.wait4(self.pid,flags)
            except ChildProcessError:
                safe(record,'wait4_missing',pid=self.pid)
                return self.pid,0
            if pid:
                safe(record,'wait4',identity=self.pre_identity,status=status,started_ns=self.pre_start,reaped_ns=time.monotonic_ns(),user_ns=round(usage.ru_utime*1e9),system_ns=round(usage.ru_stime*1e9))
            return pid,status
        def _internal_poll(self,_deadstate=None):
            if self.returncode is None and self._waitpid_lock.acquire(False):
                try:
                    if self.returncode is None:
                        pid,status=self._try_wait(os.WNOHANG)
                        if pid==self.pid:self._handle_exitstatus(status)
                finally:self._waitpid_lock.release()
            return self.returncode
    subprocess.Popen=Owned


def bind_go(daemon,server):
    for role,proc in [('keenproxy',daemon),('sbserver',server)]:
        root=Path('/proc',str(proc.pid))
        record('go_binding',role=role,pid=proc.pid,starttime=(root/'stat').read_text().rsplit(') ',1)[1].split()[19],namespace=(root/'ns/net').stat().st_ino)


def io_begin(key,kind,size):
    c=_connections[key]
    proof=identity(c['socket'])
    expected=c['identity']
    if any(proof[k]!=expected[k]for k in expected if k!='tid'):raise RuntimeError('I/O identity changed')
    tcp_sample(key)
    record('begin',direction=kind,connection=key,operation=c['operation'],size=size,frontier=c['completed'],identity=proof)


def outcome(key,op,kind,size,exc,at):
    c=_connections[key]
    record('outcome',direction=kind,connection=key,operation=op,
           outcome='exception'if exc else 'success',size=size,io_at_ns=at,
           exception=type(exc).__name__if exc else None,errno=getattr(exc,'errno',None),
           frontier=c['completed'],identity=identity(c['socket']))


def socket_key(sock):
    return next((key for key,c in _connections.items()if c['socket']is sock),None)


def send(sock,data):
    key=socket_key(sock)
    if key is None:return sock.send(data)
    c=_connections[key];op=c['operation'];safe(io_begin,key,'write',len(data));c['operation']+=1
    try:n=sock.send(data)
    except BaseException as exc:
        safe(outcome,key,op,'write',None,exc,time.monotonic_ns());raise
    c['completed']+=n;safe(outcome,key,op,'write',n,None,time.monotonic_ns());return n


def recv(sock,size):
    key=socket_key(sock)
    if key is None:return sock.recv(size)
    c=_connections[key];op=c['operation'];safe(io_begin,key,'read',size);c['operation']+=1
    try:data=sock.recv(size)
    except BaseException as exc:
        safe(outcome,key,op,'read',None,exc,time.monotonic_ns());raise
    safe(outcome,key,op,'read',len(data),None,time.monotonic_ns());return data
