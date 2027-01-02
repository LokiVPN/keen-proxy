"""Externally own a command until its final wait4 and all adopted children exit.

The command-tree counter is exact and includes reaped descendants once. This
module's OWN terminal tail and a sibling GitHub upload action are outside it;
that missing global boundary is deliberately reported, never assigned zero.
"""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time


def stamp(pid):
    root=Path('/proc',str(pid))
    return {'pid':pid,'starttime':(root/'stat').read_text().rsplit(') ',1)[1].split()[19],
            'namespace':(root/'ns/net').stat().st_ino,'pid_namespace':(root/'ns/pid').stat().st_ino}


def measure(command):
    """Only owned new children enter this tree; no global waitpid guessing."""
    if threading_children():raise RuntimeError('meter has preexisting children')
    if ctypes.CDLL(None,use_errno=True).prctl(36,1,0,0,0)!=0:
        raise OSError(ctypes.get_errno(),'subreaper unavailable')
    read_fd,write_fd=os.pipe();began=time.monotonic_ns()
    pid=os.fork()
    if pid==0:
        os.close(write_fd)
        try:
            os.setsid()
            os.read(read_fd,1);os.close(read_fd)
            os.execvp(command[0],command)
        except BaseException:os._exit(127)
    os.close(read_fd)
    try:identity=stamp(pid)
    except BaseException:
        os.close(write_fd);os.kill(pid,signal.SIGKILL);os.wait4(pid,0);raise
    os.write(write_fd,b'1');os.close(write_fd)
    receipts=[];root_status=None
    while True:
        try:child,status,usage=os.wait4(-1,0)
        except InterruptedError:continue
        except ChildProcessError:break
        receipts.append({'pid':child,'status':status,'user_seconds':usage.ru_utime,
                         'system_seconds':usage.ru_stime,'finished_ns':time.monotonic_ns(),
                         'cpu_ns':round((usage.ru_utime+usage.ru_stime)*1e9)})
        if child==pid:root_status=status
    finished=time.monotonic_ns()
    own=resource.getrusage(resource.RUSAGE_SELF)
    if root_status is None:raise RuntimeError('root final wait4 missing')
    # Kernel wait4 includes only children reaped by that child. A separately
    # adopted child was not reaped by the root and is not in the root's sum.
    adopted=[r for r in receipts if r['pid']!=pid]
    return {'schema':1,'root_identity':identity,'started_ns':began,'finished_ns':finished,
            'root_status':root_status,'exit_code':os.waitstatus_to_exitcode(root_status),
            'final_wait4':True,'all_children_reaped':not threading_children(),
            'generations_complete':not adopted,'wait4':receipts,
            'command_tree_cpu_ns':sum(r['cpu_ns']for r in receipts),
            'owner_pre_postprocessing_cpu_ns':round((own.ru_utime+own.ru_stime)*1e9),
            'scope':'owned_command_tree_including_reaped_descendants',
            'mixed_cost':True,'global_diagnostic_coverage':False,
            'missing_boundaries':['meter own terminal tail','sibling artifact upload action'],
            'command_sha256':hashlib.sha256(json.dumps(command).encode()).hexdigest()}


def threading_children():
    return [int(n)for t in Path('/proc/self/task').iterdir()for n in(t/'children').read_text().split()]


if __name__=='__main__':
    output=Path(sys.argv[1]);command=sys.argv[2:]
    if not command:raise SystemExit('missing measured command')
    value=measure(command)
    output.parent.mkdir(parents=True,exist_ok=True)
    with output.open('x')as f:json.dump(value,f,indent=2);f.write('\n')
    code=value['exit_code'];raise SystemExit(code if code>=0 else 128-code)
