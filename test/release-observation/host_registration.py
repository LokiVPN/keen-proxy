"""The same owned-container and role identity checks for both host backends."""
import os
from pathlib import Path


def starttime(stat):
    return int(stat.rsplit(')',1)[1].split()[19])


def checked_container(control,metadata):
    found=[]
    for meta in metadata:
        if any(m['Source']==str(control)and m['Destination']=='/observer-control'for m in meta['Mounts']):
            if not meta['Config']['Labels'].get('keenproxy.memory.owner'):
                raise RuntimeError('missing owner')
            found.append(meta)
    if len(found)!=1:raise RuntimeError('only one owned observation container is allowed')
    return found[0]


def resolve(request,meta):
    """Bind a guest role to one actual host PID, never a supplied PID alone."""
    root=meta['State']['Pid']
    candidates=[root]+[int(x)for x in Path(f'/proc/{root}/task/{root}/children').read_text().split()]
    matching=[]
    for pid in candidates:
        try:
            status=Path(f'/proc/{pid}/status').read_text()
            nspid=next(line.split()[1:]for line in status.splitlines()if line.startswith('NSpid:'))
            stat=Path(f'/proc/{pid}/stat').read_text()
            if (int(nspid[-1])==request['pid']and starttime(stat)==starttime(request['stat'])and
                    os.readlink(f'/proc/{pid}/ns/pid')==request['pidns']and
                    os.readlink(f'/proc/{pid}/ns/net')==request['netns']):
                argv=[x.decode()for x in Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')[:-1]]
                if argv[-len(request['argv']):]!=request['argv']:raise RuntimeError('role commandline mismatch')
                matching.append(dict(host_pid=pid,guest_pid=request['pid'],nspid=nspid,
                    host_stat=stat,host_pidns=os.readlink(f'/proc/{pid}/ns/pid'),
                    host_netns=os.readlink(f'/proc/{pid}/ns/net'),host_argv=argv,guest=request))
        except (FileNotFoundError,ProcessLookupError):continue
    if len(matching)!=1:raise RuntimeError('unowned or ambiguous role PID')
    return matching[0]
