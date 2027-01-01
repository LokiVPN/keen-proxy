"""Selected-only independent native sendall intentions and actual outcomes.

No payload is serialized. Disk and native producer state have fixed bounds.
The source ledger is independent of observer callback/proof success.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import threading
import time

LIMIT=16*1024**2
MAX_WRITES=20000
MAX_CONNECTIONS=32
ROW_LIMIT=128
HEADER_LIMIT=1024
_SCHEMA='native-write-v1'
_state=None


def _start(pid,tid):
    return int(Path(f'/proc/{pid}/task/{tid}/stat').read_text().rsplit(')',1)[1].split()[19])


class Journal:
    """Own the append stream; retain only bounded per-connection state in RAM."""
    def __init__(self,observer,scenario):
        self.o=observer;self.lock=threading.RLock();self.connections={};self.bytes=0;self.writes=0
        self.digest=hashlib.sha256();self.errors=[];self.fd=None;self.finished=False
        self.source=None;self.scenario=None
        try:
            self.source=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
            self.scenario=hashlib.sha256(Path(scenario).read_bytes()).hexdigest()
        except OSError:self.fail('journal-source')
        self.path=observer.OUT/'native-writes.jsonl'
        # Like existing bounded observer traces, metadata must be readable by
        # the unprivileged host gatherer; no ownership helper is introduced.
        try:self.fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        except OSError:self.fail('journal-open')

    def fail(self,reason):
        if len(self.errors)<16:self.errors.append(reason)
        self.o.error('native operation '+reason)

    def emit(self,row,header=False):
        raw=(json.dumps(row,separators=(',',':'))+'\n').encode()
        if self.errors:return
        if len(raw)>(HEADER_LIMIT if header else ROW_LIMIT)or self.bytes+len(raw)>LIMIT:
            self.fail('overflow');return
        try:
            if self.fd is None or os.write(self.fd,raw)!=len(raw):raise OSError('short journal write')
            self.bytes+=len(raw);self.digest.update(raw)
        except OSError:self.fail('journal-write')

    def identity(self,sock):
        pid=os.getpid();tid=threading.get_native_id();fd=sock.fileno()
        cookie=int.from_bytes(sock.getsockopt(socket.SOL_SOCKET,57,8),__import__('sys').byteorder)
        return pid,tid,fd,cookie

    def open(self,sock):
        with self.lock:
            key=self.identity(sock)
            if key in self.connections or len(self.connections)>=MAX_CONNECTIONS:
                self.fail('connection-cardinality');return
            pid,tid,fd,cookie=key;sid=len(self.connections);now=time.monotonic_ns()
            row=dict(id=sid,key=key,n=0,completed=0,pending=None,last=None,closed=False)
            self.connections[key]=row
            self.emit(['h',sid,pid,tid,_start(pid,pid),_start(pid,tid),
                       os.readlink('/proc/self/ns/pid'),os.readlink('/proc/self/ns/net'),fd,cookie,
                       list(sock.getsockname()),list(sock.getpeername()),now],True)

    def begin(self,sock,size):
        with self.lock:
            row=self.connections.get(self.identity(sock))
            if row is None or row['closed']or row['pending']is not None:
                self.fail('unowned-or-pending');return None
            row['n']+=1;self.writes+=1;key=[row['id'],row['n']];row['pending']=key;row['last']=key
            if self.writes>MAX_WRITES:self.fail('overflow')
            self.emit(['b',*key,size,row['completed'],time.monotonic_ns()])
            return key

    def outcome(self,sock,key,status,size,at_ns):
        with self.lock:
            row=self.connections.get(self.identity(sock))
            if row is None or row['pending']!=key:self.fail('outcome-key');return
            if status=='ok':row['completed']+=size
            self.emit(['e',*key,status,row['completed'],at_ns]);row['pending']=None

    def last(self,sock):
        with self.lock:
            row=self.connections.get(self.identity(sock));return row['last']if row else None

    def close(self,sock):
        with self.lock:
            row=self.connections.get(self.identity(sock))
            if row is None or row['closed']:self.fail('close-key');return
            if row['pending']is not None:self.fail('incomplete-tail')
            self.emit(['c',row['id'],row['n'],row['completed'],time.monotonic_ns()]);row['closed']=True

    def finish(self):
        with self.lock:
            if self.finished:return
            self.finished=True
            if len(self.connections)!=32 or not all(r['closed']and r['pending']is None for r in self.connections.values()):self.fail('incomplete-connections')
            if self.fd is not None:
                try:os.close(self.fd)
                except OSError:self.fail('journal-close')
                self.fd=None
            value=dict(schema=_SCHEMA,bytes=self.bytes,sha256=self.digest.hexdigest(),connections=len(self.connections),
                       writes=self.writes,complete=not self.errors,errors=self.errors,
                       source_sha256=self.source,scenario_sha256=self.scenario,
                       cpu_classification='native-sendall-envelope-upper',format_limit=LIMIT,max_writes=MAX_WRITES)
            self.path.with_name('native-writes-manifest.json').write_text(json.dumps(value))


def install(observer,scenario):
    """Attach only in the prepared selected echo; preserve all base callbacks."""
    global _state,open_connection,close_connection,last_key,sendall
    _state=observer.CPU.measure('native_journal_setup')(Journal)(observer,scenario)
    def safe(function,*args):
        try:return function(*args)
        except Exception:_state.fail('journal-exception');return None
    open_connection=observer.CPU.measure('native_journal_open')(lambda sock:safe(_state.open,sock))
    close_connection=observer.CPU.measure('native_journal_close')(lambda sock:safe(_state.close,sock))
    last_key=observer.CPU.measure('native_journal_key')(lambda sock:safe(_state.last,sock))
    finish=observer.finish
    def done():
        observer.CPU.measure('native_journal_finish')(lambda:safe(_state.finish))()
        return finish()
    observer.finish=done
    def invoke(sock,data,cid):
        key=safe(_state.begin,sock,len(data))
        observer.observe('begin',cid,action='write',data=data,_native_attempt=key)
        try:sock.sendall(data)
        except BaseException as exc:
            returned=time.monotonic_ns()
            status='timeout'if isinstance(exc,socket.timeout)else'error'
            safe(_state.outcome,sock,key,status,len(data),returned)
            if status=='error':observer.observe('native-error',cid,action='write',_native_attempt=key)
            raise
        else:
            returned=time.monotonic_ns()
            safe(_state.outcome,sock,key,'ok',len(data),returned)
            observer.observe('end',cid,action='write',data=data,_native_attempt=key)
    # This enclosing upper bound includes native sendall CPU and nested callback
    # work once. It must never be advertised as exact diagnostic CPU/admission.
    sendall=observer.CPU.measure('native_sendall_envelope_upper')(invoke)


def format_budget(begins=17811):
    return dict(begins=begins,records=2*begins+64,
                maximum_bytes=2*begins*ROW_LIMIT+32*HEADER_LIMIT+32*ROW_LIMIT,
                limit=LIMIT,full_AWG_capacity_proven=False)
