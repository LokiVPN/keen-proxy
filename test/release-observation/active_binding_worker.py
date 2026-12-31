"""New local callback identity experiment; no AWG or backpressure scenarios."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import ci_observer as o

ROOT=Path('/results');SIZE=4096


def save(name,value):
    (ROOT/name).write_text(json.dumps(value))


def wait(name):
    until=time.monotonic()+15
    while not(ROOT/name).exists():
        if time.monotonic()>until:raise RuntimeError('local setup deadline')
        time.sleep(.01)
    return json.loads((ROOT/name).read_text())


def payload(index):return bytes((index*17+i*31+9)&255 for i in range(SIZE))


def exact_read(sock):
    data=bytearray()
    while len(data)<SIZE:
        part=sock.recv(SIZE-len(data))
        if not part:raise RuntimeError('short local payload')
        data.extend(part)
    return bytes(data)


def echo():
    o.start('echo');errors=[];threads=[]
    def handle(sock):
        cid=o.observe('open',sock=sock)
        try:
            sock.settimeout(5)
            o.observe('begin',cid,action='read');data=exact_read(sock);o.observe('end',cid,action='read',data=data)
            o.observe('begin',cid,action='write',data=data)
            sock.sendall(data)
            o.observe('end',cid,action='write',data=data)
        except Exception as exc:errors.append(str(exc))
        finally:o.observe('close',cid);sock.close()
    with socket.socket()as listener:
        listener.bind(('127.0.0.1',0));listener.listen(32);listener.settimeout(15)
        save('listener.json',dict(address=listener.getsockname()))
        for _ in range(32):
            sock,_=listener.accept();thread=threading.Thread(target=handle,args=(sock,));thread.start();threads.append(thread)
        for thread in threads:thread.join()
    save('echo-result.json',dict(errors=errors,connections=len(threads)));o.finish()
    return int(bool(errors))


def client():
    o.start('client');address=wait('listener.json')['address'];errors=[];threads=[]
    def request(index):
        sock=socket.socket();sock.settimeout(5)
        try:
            sock.connect(tuple(address));sock.sendall(payload(index))
            if exact_read(sock)!=payload(index):raise RuntimeError('payload mismatch')
        except Exception as exc:errors.append(str(exc))
        finally:sock.close()
    for index in range(32):
        t=threading.Thread(target=request,args=(index,));t.start();threads.append(t)
    for t in threads:t.join()
    save('client-result.json',dict(errors=errors,connections=len(threads)));o.finish()
    return int(bool(errors))


def resources():
    o.start('resources')
    server=subprocess.Popen([sys.executable,'-B',__file__,'echo'])
    peer=subprocess.Popen([sys.executable,'-B',__file__,'client'])
    o.track(peer.pid,server.pid)
    a=server.wait();b=peer.wait();o.finish()
    save('exit.json',dict(echo=a,client=b))
    return int(bool(a or b))


if __name__=='__main__':raise SystemExit(dict(echo=echo,client=client,resources=resources)[sys.argv[1]]())
