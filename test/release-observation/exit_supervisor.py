"""Read owned tracee exit usage without being its workload parent.

Linux PTRACE_SEIZE does not stop at attachment. No memory/register/syscall
inspection is enabled. Signals are forwarded and group stops are listened to.
The actual final wait4, rather than an early exit-stop, is the CPU boundary.
Only disposable CI fixture PIDs may be supplied by the owning controller.
"""
import ctypes
import json
import os
from pathlib import Path
import signal
import sys
import time
import resource
from normalization_identity import capture


def ptrace(request, pid, data=0):
    libc=ctypes.CDLL(None,use_errno=True)
    libc.ptrace.argtypes=[ctypes.c_uint,ctypes.c_int,ctypes.c_void_p,ctypes.c_void_p]
    libc.ptrace.restype=ctypes.c_long
    if libc.ptrace(request,pid,None,ctypes.c_void_p(data)) == -1:
        raise OSError(ctypes.get_errno(), 'owned exit supervision failed')


def restart_action(status):
    """Kernel event stops are not signal delivery and must not inject SIGTRAP."""
    sig=os.WSTOPSIG(status);event=status>>16
    if event==128 and sig in (signal.SIGSTOP,signal.SIGTSTP,signal.SIGTTIN,signal.SIGTTOU):
        return 0x4208,0
    return 7,0 if event else sig


def observe(pid, ready, output):
    began=time.monotonic_ns()
    identity=Path(f'/proc/{pid}/stat').read_text()
    supervisor_identity=capture(os.getpid());tracee_identity=capture(pid);waiter_identity=capture(os.getppid())
    ptrace(0x4206,pid)  # PTRACE_SEIZE; no syscall/exec/fork/exit-stop options.
    Path(ready).write_text(json.dumps(dict(pid=pid,supervisor_pid=os.getpid(),
         supervisor_identity=supervisor_identity,tracee_identity=tracee_identity,waiter_identity=waiter_identity)))
    stops=[]
    while True:
        found,status,usage=os.wait4(pid,0x40000000)  # __WALL, exact owned tracee.
        if found != pid:
            raise RuntimeError('unexpected exit receipt PID')
        if os.WIFEXITED(status) or os.WIFSIGNALED(status):
            break
        if not os.WIFSTOPPED(status) or len(stops)>=4096:
            raise RuntimeError('invalid or excessive tracee stops')
        stops.append(dict(at_ns=time.monotonic_ns(),status=status))
        request,delivery=restart_action(status)
        if request==0x4208:
            Path(str(output)+'.listening').write_text(json.dumps(dict(pid=pid,status=status)))
        ptrace(request,pid,delivery)
    children=resource.getrusage(resource.RUSAGE_CHILDREN)
    Path(output).write_text(json.dumps(dict(pid=pid,status=status,started_ns=began,
        finished_ns=time.monotonic_ns(),identity_before=identity,stops=stops,
        inclusive_cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),
        user_seconds=usage.ru_utime,system_seconds=usage.ru_stime,maximum_rss_kib=usage.ru_maxrss,
        supervisor_pid=os.getpid(),
        supervisor_identity=supervisor_identity,tracee_identity=tracee_identity,waiter_identity=waiter_identity,
        supervisor_reaped_children_ns=round((children.ru_utime+children.ru_stime)*1e9))))


if __name__ == '__main__':
    observe(int(sys.argv[1]),sys.argv[2],sys.argv[3])
