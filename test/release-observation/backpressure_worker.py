"""Synthetic 32-socket failure-path contract, never the AWG application gate."""
import observer as _observer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time

ROOT=Path('/results')
SIZE=65536


@_observer.CPU.measure('contract-record')
def save(name,value):
    path=ROOT/name;tmp=path.with_suffix('.tmp')
    tmp.write_text(json.dumps(value));tmp.replace(path)


def wait(name,seconds=15):
    deadline=time.monotonic()+seconds
    while not (ROOT/name).exists():
        if time.monotonic()>deadline:raise RuntimeError('contract coordination deadline')
        time.sleep(.01)


def pattern(stream):
    return bytes((stream*17+i*31+9)&255 for i in range(SIZE))


@_observer.CPU.measure('contract-identities')
def identities(sockets):
    """Charge endpoint/cookie collection to observation, including setup."""
    return [dict(stream=i,local=s.getsockname(),peer=s.getpeername(),
        cookie=int.from_bytes(s.getsockopt(socket.SOL_SOCKET,57,8),sys.byteorder),
        sndbuf=s.getsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF),
        rcvbuf=s.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF),
        mss=s.getsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG))for i,s in enumerate(sockets)]


def echo(case):
    _observer.start('echo');results=[];lock=threading.Lock()
    def handle(sock,index):
        cid=_observer.observe('open',sock=sock)
        events=[];outcome='ok'
        def event(name):events.append(dict(name=name,at_ns=time.monotonic_ns()))
        try:
            sock.settimeout(5)
            wait('release')
            _observer.observe('begin',cid,action='read')
            data=bytearray()
            while len(data)<SIZE:
                part=sock.recv(SIZE-len(data))
                if not part:raise RuntimeError('short contract request')
                data.extend(part)
            data=bytes(data)
            _observer.observe('end',cid,action='read',data=data)
            if data!=pattern(index):raise RuntimeError('request identity mismatch')
            if index==0:
                # One completed prefix deliberately creates prior accepted
                # bytes on the SAME socket. No extra payload is transmitted.
                _observer.observe('begin',cid,action='write',data=data[:8192])
                sock.sendall(data[:8192])
                _observer.observe('end',cid,action='write',data=data[:8192])
                data=data[8192:]
            _observer.observe('begin',cid,action='write',data=data)
            event('write-begin')
            if index==0:
                save('write-begin.json',dict(cid=cid,stream=index,op=3,prior_completed_bytes=8192,
                     request_bytes=len(data),local=sock.getsockname(),
                     peer=sock.getpeername(),at_ns=events[-1]['at_ns']))
            try:
                sock.sendall(data)
                _observer.observe('end',cid,action='write',data=data)
                event('write-success')
            except socket.timeout:
                outcome='timeout'
                event('write-timeout')
                _observer.observe('timeout',cid,action='write')
                if case!='pause-nohook':
                    _observer.checkpoint('first-timeout',cid)
                    event('capture-returned')
        except Exception as exc:
            outcome=type(exc).__name__+': '+str(exc)
        finally:
            _observer.observe('close',cid)
            event('close-begin');sock.close();event('closed')
            with lock:results.append(dict(stream=index,cid=cid,op=3 if index==0 else 2,
                                         outcome=outcome,events=events))
    with socket.socket()as listener:
        listener.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,4096)
        listener.setsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG,1024)
        listener.bind(('127.0.0.1',0));listener.listen(32);listener.settimeout(15)
        save('listener.json',dict(address=listener.getsockname(),pid=os.getpid()))
        threads=[]
        for index in range(32):
            sock,_=listener.accept();thread=threading.Thread(target=handle,args=(sock,index));thread.start();threads.append(thread)
        for thread in threads:
            thread.join(15)
            if thread.is_alive():raise RuntimeError('contract handler did not stop')
    failed=[r for r in results if r['outcome']!='ok']
    save('echo-verdict.json',dict(exit=1 if failed else 0,results=sorted(results,key=lambda r:r['stream'])))
    _observer.finish()
    return 1 if failed else 0


def client(case):
    _observer.start('client');wait('listener.json');address=json.loads((ROOT/'listener.json').read_text())['address']
    sockets=[];results=[]
    for stream in range(32):
        sock=socket.socket();sock.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096)
        sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_MAXSEG,1024)
        sock.settimeout(10);sock.connect(tuple(address));sock.sendall(pattern(stream));sockets.append(sock)
    save('client-ready.json',dict(pid=os.getpid(),tuples=identities(sockets)))
    def receive(stream,sock):
        data=bytearray();error=None
        state=dict(index=stream,verified=0,last=time.monotonic())
        _observer.observe('client',sock=sock,state=state,count=0)
        try:
            wait('release')
            if stream==0:
                wait('write-begin.json')
                began=json.loads((ROOT/'write-begin.json').read_text())['at_ns']
                if case.startswith('pause'):
                    time.sleep(max(0,6-(time.monotonic_ns()-began)/1e9))
            while len(data)<SIZE:
                if stream==0 and case=='trickle':time.sleep(.1)
                chunk=sock.recv(512 if stream==0 and case=='trickle' else SIZE-len(data))
                if not chunk:break
                data.extend(chunk);state.update(verified=len(data),last=time.monotonic())
                _observer.observe('client',sock=sock,state=state,count=len(chunk))
            if bytes(data)!=pattern(stream)[:len(data)]:raise RuntimeError('echo payload mismatch')
        except Exception as exc:error=type(exc).__name__+': '+str(exc)
        finally:
            _observer.observe('close',stream)
            sock.close();results.append(dict(stream=stream,bytes=len(data),error=error,closed_ns=time.monotonic_ns()))
    threads=[threading.Thread(target=receive,args=(i,s))for i,s in enumerate(sockets)]
    for thread in threads:thread.start()
    for thread in threads:
        thread.join(20)
        if thread.is_alive():raise RuntimeError('contract client did not stop')
    save('client-verdict.json',dict(results=sorted(results,key=lambda r:r['stream'])))
    _observer.finish()
    return 0 if all(r['error']is None for r in results)else 1


def main(role,case):
    if role=='echo':return echo(case)
    if role=='client':return client(case)
    _observer.start('resources')
    server=subprocess.Popen([sys.executable,'-B',__file__,'echo',case]);wait('listener.json')
    peer=subprocess.Popen([sys.executable,'-B',__file__,'client',case]);wait('client-ready.json')
    _observer.track(peer.pid,server.pid)
    time.sleep(.25);_observer.checkpoint('prepared')
    save('release',dict(at_ns=time.monotonic_ns()))
    server_exit=server.wait();client_exit=peer.wait()
    save('workload-verdict.json',dict(case=case,echo_exit=server_exit,client_exit=client_exit,
         streams=32,request_bytes=SIZE,write_timeout_seconds=5,read_delay_seconds=6 if case.startswith('pause')else 0,
         limits='synthetic socket stimuli; original AWG load, limits and 5% gate unchanged'))
    _observer.finish()
    return server_exit or client_exit


if __name__=='__main__':
    raise SystemExit(main(sys.argv[1],sys.argv[2]))
