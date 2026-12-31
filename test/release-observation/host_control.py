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


def save(path, value):
    temporary=path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value,indent=2));temporary.replace(path)


def starttime(stat):
    return int(stat.rsplit(')',1)[1].split()[19])


def serve(control):
    ledger=Accounting();roles={};errors=[]
    control=control.resolve()
    def query(*args):
        result=ledger.run(list(args),timeout=10)
        if result.returncode:raise RuntimeError('owned container query failed')
        return result.stdout.strip()
    def container():
        ids=query('docker','ps','--filter','label=keenproxy.memory.owner','--format','{{.ID}}').splitlines()
        found=[]
        if ids:
            for meta in json.loads(query('docker','inspect',*ids)):
                if any(m['Source']==str(control) and m['Destination']=='/observer-control' for m in meta['Mounts']):
                    if not meta['Config']['Labels'].get('keenproxy.memory.owner'):
                        raise RuntimeError('missing owner')
                    found.append(meta)
        if len(found)!=1:raise RuntimeError('only one owned observation container is allowed')
        save(control/'container.json',found[0]);return found[0]
    meta=None
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as listener:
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
                try:
                    role=request['role']
                    if role not in ('echo','client','resources')or role in roles:
                        raise RuntimeError('duplicate or unknown role')
                    if request.get('exit_callback_first') is not True:
                        raise RuntimeError('unattested terminal callback order')
                    if meta is None:meta=container()
                    root=meta['State']['Pid']
                    candidates=[root]+[int(x)for x in Path(f'/proc/{root}/task/{root}/children').read_text().split()]
                    matching=[]
                    for pid in candidates:
                        try:
                            status=Path(f'/proc/{pid}/status').read_text()
                            nspid=next(line.split()[1:]for line in status.splitlines()if line.startswith('NSpid:'))
                            stat=Path(f'/proc/{pid}/stat').read_text()
                            if (int(nspid[-1])==request['pid'] and starttime(stat)==starttime(request['stat']) and
                                    os.readlink(f'/proc/{pid}/ns/pid')==request['pidns'] and
                                    os.readlink(f'/proc/{pid}/ns/net')==request['netns']):
                                args=Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[:-1]
                                argv=[x.decode()for x in args]
                                if argv[-len(request['argv']):]!=request['argv']:
                                    raise RuntimeError('role commandline mismatch')
                                matching.append(dict(host_pid=pid,guest_pid=request['pid'],nspid=nspid,
                                    host_stat=stat,host_pidns=os.readlink(f'/proc/{pid}/ns/pid'),
                                    host_netns=os.readlink(f'/proc/{pid}/ns/net'),host_argv=argv,guest=request))
                        except (FileNotFoundError,ProcessLookupError):
                            continue
                    if len(matching)!=1:raise RuntimeError('unowned or ambiguous role PID')
                    mapping=matching[0];save(control/(role+'-mapping.json'),mapping)
                    ready=control/(role+'-attached.json');trace=control/(role+'-trace.json')
                    process=ledger.spawn([sys.executable,'-B',str(Path(__file__).with_name('exit_supervisor.py')),
                        str(mapping['host_pid']),str(ready),str(trace)])
                    roles[role]=process
                    deadline=time.monotonic()+5
                    while not ready.exists():
                        if time.monotonic()>deadline:raise RuntimeError('role attach timed out')
                        time.sleep(.01)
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
        receipt=receipt,complete=set(roles)=={'echo','client','resources'} and not errors and receipt['complete']))


if __name__=='__main__':
    serve(Path(sys.argv[1]))
