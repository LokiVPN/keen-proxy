"""Pure observer controller: own labelled-container roles and final wait4 helpers.

The caller externally reaps this entire controller, including every Docker
query, tracer and final serialization. Tracee CPU is normalized only where
the kernel reports it as reaped tracer descendants. No workload is its child.
"""
import json
import os
from pathlib import Path
import socket
import sys
import time

from observer_cpu import Accounting
from host_registration import checked_container,resolve
from normalization_identity import track_children,bind_registration,capture,bind_live_child


def save(path, value):
    temporary=path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value,indent=2));temporary.replace(path)


def starttime(stat):
    return int(stat.rsplit(')',1)[1].split()[19])


def serve(control,prefix=None):
    ledger=Accounting();roles={};errors=[]
    track_children(ledger)
    control=control.resolve()
    def query(*args):
        result=ledger.run(list(args),timeout=10)
        if result.returncode:raise RuntimeError('owned container query failed')
        return result.stdout.strip()
    def container():
        ids=query('docker','ps','--filter','label=keenproxy.memory.owner','--format','{{.ID}}').splitlines()
        found=checked_container(control,json.loads(query('docker','inspect',*ids))if ids else[])
        save(control/'container.json',found);return found
    meta=None
    with (prefix.listener if prefix else socket.socket(socket.AF_UNIX,socket.SOCK_STREAM))as listener:
        if prefix is None:
            listener.bind(str(control/'socket'));os.chmod(control/'socket',0o666);listener.listen(4)
            save(control/'ready.json',dict(pid=os.getpid(),at_ns=time.monotonic_ns()))
        while True:
            connection,_=listener.accept()
            with connection:
                connection.settimeout(5)
                data=bytearray()
                while not data.endswith(b'\n'):
                    part=connection.recv(4096)
                    if not part or len(data)+len(part)>8192:raise RuntimeError('invalid registration')
                    data.extend(part)
                request=json.loads(data)
                if request.get('command')=='finish':
                    connection.sendall(b'closing\n');break
                if request.get('command')=='observer-child':
                    try:response=bind_live_child(control,request)
                    except Exception as exc:
                        errors.append(str(exc));response=dict(error=str(exc))
                    connection.sendall(json.dumps(response).encode()+b'\n');continue
                try:
                    role=request['role']
                    if role not in ('echo','client','resources')or role in roles:
                        raise RuntimeError('duplicate or unknown role')
                    if request.get('exit_callback_first') is not True:
                        raise RuntimeError('unattested terminal callback order')
                    if prefix:
                        mapping,meta=prefix.lookup(request,meta)
                    else:
                        if meta is None:meta=container()
                        mapping=resolve(request,meta)
                    save(control/(role+'-mapping.json'),mapping)
                    ready=control/(role+'-attached.json');trace=control/(role+'-trace.json')
                    process=ledger.spawn([sys.executable,'-B',str(Path(__file__).with_name('exit_supervisor.py')),
                        str(mapping['host_pid']),str(ready),str(trace)])
                    roles[role]=process
                    deadline=time.monotonic()+5
                    while not ready.exists():
                        if time.monotonic()>deadline:raise RuntimeError('role attach timed out')
                        time.sleep(.01)
                    bind_registration(control,role,mapping,meta,process.pid)
                    connection.sendall(b'attached\n')
                except Exception as exc:
                    errors.append(type(exc).__name__+': '+str(exc))
                    connection.sendall(b'failed\n')
        for role,process in roles.items():
            try:
                if process.wait(timeout=10):errors.append(role+' tracer failed')
            except Exception as exc:
                process.kill();process.wait();errors.append(role+' '+type(exc).__name__)
    ledger.close()
    receipt=ledger.snapshot()
    save(control/'manager.json',dict(pid=os.getpid(),roles=list(roles),errors=errors,
        receipt=receipt,process_identity=capture(os.getpid()),
        complete=set(roles)=={'echo','client','resources'} and not errors and receipt['complete']))
    if prefix:prefix.finish()


if __name__=='__main__':
    serve(Path(sys.argv[1]))
