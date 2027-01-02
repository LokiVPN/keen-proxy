"""Bounded metadata around the original I/O; collection failure never masks I/O."""
import json
from bounded_journal import Writer
import hashlib
import fcntl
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
_run_id = None
_receipts = []
_local = threading.local()
_resource_active = False
_go = {}
_writer = None
_history_file = None
_error_count = 0


def identity(sock=None):
    root = Path('/proc/self')
    value = {'pid': os.getpid(), 'tid': threading.get_native_id(),
             'starttime': (root/'stat').read_text().rsplit(') ',1)[1].split()[19],
             'namespace': (root/'ns/net').stat().st_ino,
             'thread_starttime':(root/'task'/str(threading.get_native_id())/'stat').read_text().rsplit(') ',1)[1].split()[19]}
    if sock is not None:
        value.update(fd=sock.fileno(), cookie=struct.unpack('=Q', sock.getsockopt(socket.SOL_SOCKET,57,8))[0],
                     local_port=sock.getsockname()[1], peer_port=sock.getpeername()[1])
    return value


def record(kind, **values):
    global _serial, _written, _resource_active
    with _lock:
        row = dict(run_id=_run_id, kind=kind, seq=_serial, monotonic_ns=time.monotonic_ns(), unix_ns=time.time_ns(), **values)
        _serial += 1
        if kind=='window_begin':_resource_active=True
        elif kind=='window_end':_resource_active=False
        if _writer is not None:
            _writer.append(row)
            _written = _writer.used
            if _writer.lost and 'journal overflow' not in _errors:
                _errors.append('journal overflow')


def safe(action, *args, **kwargs):
    global _cpu, _error_count
    nested=getattr(_local,'inside',False)
    begin=time.thread_time_ns()if not nested else 0
    _local.inside=True
    try:
        return action(*args, **kwargs)
    except Exception as exc:
        with _lock:
            _error_count += 1
            if len(_errors)<64:_errors.append(type(exc).__name__)
    finally:
        _local.inside=nested
        if not nested:
            with _lock: _cpu += time.thread_time_ns()-begin


def open_connection(sock, stream=None):
    with _lock:
        key=len(_connections)
        if key>=64: raise RuntimeError('connection cap exceeded')
        value=dict(key=key, socket=sock, identity=identity(sock), stream=stream,
                   operation=0, completed=0, received=0, prefix=bytearray(), io_starts={})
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
    if {k:v for k,v in proof.items()if k not in ('tid','thread_starttime')}!={k:v for k,v in c['identity'].items()if k not in ('tid','thread_starttime')}: raise RuntimeError('socket generation changed')
    raw=c['socket'].getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,256)
    if len(raw)<232: raise RuntimeError('TCP_INFO layout incomplete')
    # Linux tcp_info ABI offsets; no traffic contents are read or retained.
    fields={'state':raw[0], 'unacked':struct.unpack_from('=I',raw,24)[0],
            'bytes_acked':struct.unpack_from('=Q',raw,120)[0],
            'bytes_received':struct.unpack_from('=Q',raw,128)[0],
            'notsent_bytes':struct.unpack_from('=I',raw,144)[0],
            'bytes_sent':struct.unpack_from('=Q',raw,200)[0],
            'snd_wnd':struct.unpack_from('=I',raw,228)[0],
            'outq_bytes':struct.unpack('=i',fcntl.ioctl(c['socket'].fileno(),0x5411,struct.pack('=i',0)))[0]}
    record('tcp',connection=key,identity=proof,started_ns=start,finished_ns=time.monotonic_ns(),fields=fields)


def sendall(sock,data,key):
    c=_connections.get(key)
    if c is None:
        safe(record,'missing_connection')
        return sock.sendall(data)
    op=c['operation']; safe(io_begin,key,'write',len(data)); c['operation']+=1
    c['io_starts'][op]=time.monotonic_ns()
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
    global _path,_thread,_file,_run_id,_writer,_history_file
    if _path is not None:return
    _run_id=hashlib.sha256(Path(directory).name.encode()).hexdigest()
    _path=Path(directory)/('preerror-'+role+'.jsonl')
    _file=_path.open('xb')
    _history_file=_path.with_suffix('.history.jsonl').open('xb')
    _writer=Writer(_file,_history_file,_run_id,role,limit=BYTE_CAP,row_cap=CAP)
    import atexit
    atexit.register(finish)
    install_wait4()
    def sample():
        while not _stop.wait(.1 if role=='fixture'else .2):
            with _lock:
                if role=='fixture'and _resource_active:safe(resource_frame)
                for key in list(_connections): safe(tcp_sample,key)
    _thread=threading.Thread(target=sample,name='preerror-tcp',daemon=True);_thread.start()


def finish():
    if _path is None or _file.closed:return
    _stop.set()
    if _thread is not None:_thread.join(timeout=2)
    with _lock:
        record('terminal',errors=list(_errors),caught_diagnostic_exceptions=_error_count,diagnostic_scopes_cpu_ns=_cpu,
               sampler_stopped=_thread is not None and not _thread.is_alive(),identity=identity(),
               process_cpu_ns=round((resource.getrusage(resource.RUSAGE_SELF).ru_utime+resource.getrusage(resource.RUSAGE_SELF).ru_stime)*1e9))
        # Completion has its own prepaid reserve, even after the stream stops.
        _writer.finish()
        _file.close()
        _history_file.close()


def launch_args(directory,label,args):
    if label in ('keenproxy','sbserver'):
        destination=Path(directory)/('preerror-'+label)
        destination.mkdir()
        return ['/usr/bin/env','KEENPROXY_PREERROR_DIR='+str(destination),'KEENPROXY_PREERROR_RUN='+hashlib.sha256(Path(directory).name.encode()).hexdigest(),*args]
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
        _go[role]=proc.pid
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
           exception=type(exc).__name__ if exc else None,errno=getattr(exc,'errno',None),
           frontier=c['completed'],identity=identity(c['socket']),io_started_ns=c['io_starts'].pop(op))


def socket_key(sock):
    return next((key for key,c in _connections.items()if c['socket']is sock),None)


def send(sock,data):
    key=socket_key(sock)
    if key is None:return sock.send(data)
    c=_connections[key];op=c['operation'];safe(io_begin,key,'write',len(data));c['operation']+=1
    c['io_starts'][op]=time.monotonic_ns()
    try:n=sock.send(data)
    except BaseException as exc:
        safe(outcome,key,op,'write',None,exc,time.monotonic_ns());raise
    c['completed']+=n;safe(outcome,key,op,'write',n,None,time.monotonic_ns());return n


def recv(sock,size):
    key=socket_key(sock)
    if key is None:return sock.recv(size)
    c=_connections[key];op=c['operation'];safe(io_begin,key,'read',size);c['operation']+=1
    c['io_starts'][op]=time.monotonic_ns()
    try:data=sock.recv(size)
    except BaseException as exc:
        safe(outcome,key,op,'read',None,exc,time.monotonic_ns());raise
    safe(outcome,key,op,'read',len(data),None,time.monotonic_ns());return data


def run_main(main):
    """PID-1 owner waits past the last workload descendant; status is preserved.

    Inclusive wait4 is a mixed upper bound, never added to its own child receipts.
    Owner work after the last wait is strictly post-runtime and reported apart.
    """
    import sys
    if len(sys.argv)>1 and sys.argv[1]=='_stress':return main()
    if os.getpid()!=1:raise RuntimeError('runtime waiter requires the owned container PID namespace')
    output=Path(sys.argv[sys.argv.index('--output')+1]).parent/'preerror-runtime-wait4.json'
    read_fd,write_fd=os.pipe();start=time.monotonic_ns();pid=os.fork()
    if pid==0:
        os.close(write_fd);os.read(read_fd,1);os.close(read_fd)
        try:
            code=main()
        except Exception as exc:
            print('memory stress failed: '+str(exc),file=sys.stderr,flush=True);code=1
        except SystemExit as exc:code=exc.code if type(exc.code)is int else 1
        finally:safe(finish)
        os._exit(code or 0)
    os.close(read_fd)
    root=Path('/proc',str(pid))
    worker={'pid':pid,'starttime':(root/'stat').read_text().rsplit(') ',1)[1].split()[19],
            'namespace':(root/'ns/net').stat().st_ino,'pid_namespace':(root/'ns/pid').stat().st_ino}
    os.write(write_fd,b'1');os.close(write_fd)
    receipts=[];status=None
    while True:
        try:child,raw,usage=os.wait4(-1,0)
        except InterruptedError:continue
        except ChildProcessError:break
        receipts.append({'pid':child,'status':raw,'user_ns':round(usage.ru_utime*1e9),'system_ns':round(usage.ru_stime*1e9),'reaped_ns':time.monotonic_ns()})
        if child==pid:status=raw
    owner_usage=resource.getrusage(resource.RUSAGE_SELF)
    value={'worker':worker,'started_ns':start,'last_descendant_reaped_ns':time.monotonic_ns(),
           'root_status':status,'wait4':receipts,'final_wait4':status is not None,
           'worker_tree_mixed_upper_ns':sum(r['user_ns']+r['system_ns']for r in receipts),
           'owner_pre_postprocessing_mixed_upper_ns':round((owner_usage.ru_utime+owner_usage.ru_stime)*1e9),
           'all_runtime_descendants_reaped':True,'adopted_generation_unknown':any(r['pid']!=pid for r in receipts),
           'child_receipts_must_not_be_added':True,
           'post_runtime_serialization_and_upload_cpu_ns':None}
    with output.open('x')as file:json.dump(value,file,indent=2);file.write('\n')
    if status is None:return 1
    code=os.waitstatus_to_exitcode(status)
    if code<0:
        signal_number=-code
        import signal
        if signal_number not in (signal.SIGKILL,signal.SIGSTOP):signal.signal(signal_number,signal.SIG_DFL)
        os.kill(os.getpid(),signal_number)
        return 128+signal_number
    return code


def resource_frame():
    rows={}
    for role,pid in _go.items():
        root=Path('/proc',str(pid));fields=(root/'stat').read_text().rsplit(') ',1)[1].split()
        rows[role]={'pid':pid,'starttime':fields[19],'namespace':(root/'ns/net').stat().st_ino,
                    'user_ticks':int(fields[11]),'system_ticks':int(fields[12])}
    record('resource',rows=rows)
