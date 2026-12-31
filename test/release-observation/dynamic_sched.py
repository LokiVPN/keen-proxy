"""CI-only dynamic owned-child proc handles; no live observer integration.

Full path/starttime validation intentionally remains charged on each refresh.
This proves barrier-controlled membership admission, not cheap concurrent churn.
"""
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time
from foreign_sched_lifetime import receive, stat, read
from sampler_checks import save, waited


def child(command,result):
    active=[]
    def add(count):
        for _ in range(count):
            event=threading.Event();thread=threading.Thread(target=event.wait)
            thread.start();active.append((event,thread))
    add(32)
    while True:
        os.write(result,(json.dumps(dict(pid=os.getpid(),tids=[t.native_id for _,t in active],at_ns=time.monotonic_ns()))+'\n').encode())
        action=os.read(command,1)
        if action==b'h':
            for event,thread in active[:16]:event.set();thread.join()
            active[:16]=[]
        elif action==b'r':add(16)
        elif action==b'x':
            for event,thread in active:event.set();thread.join()
            return
        else:raise RuntimeError('unexpected child command')


def worker(root):
    root.mkdir(parents=True);cr,cw=os.pipe();rr,rw=os.pipe();pid=os.fork()
    if pid==0:
        os.close(cw);os.close(rr)
        try:child(cr,rw)
        except BaseException:os._exit(7)
        os._exit(0)
    os.close(cr);os.close(rw);handles={};starts={};reaped=False
    evidence=dict(pid=os.getpid(),child=pid,frames=[],retired=[],closed_probe=None)
    try:
        owner_start=stat(pid,pid)
        for epoch,action in enumerate((None,b'h',b'r',b'h',b'r')):
            if action:os.write(cw,action)
            ready=receive(rr);expected=set(ready['tids'])|{pid}
            for frame in range(5):
                began=time.monotonic_ns()
                # The child is barrier-stable; no foreign or unrelated process is touched.
                current={int(t.name)for t in Path(f'/proc/{pid}/task').iterdir()}
                deadline=time.monotonic()+2
                while current!=expected:
                    if time.monotonic()>deadline:raise RuntimeError('kernel task membership differs from owned barrier')
                    time.sleep(.01);current={int(t.name)for t in Path(f'/proc/{pid}/task').iterdir()}
                for tid in set(handles)-current:
                    probe=read(handles[tid],False)
                    evidence['retired'].append(dict(tid=tid,starttime=starts[tid],probe=probe,at_ns=time.monotonic_ns()))
                    if probe['admitted']:raise RuntimeError('retired task admitted')
                    os.close(handles.pop(tid));starts.pop(tid)
                rows=[]
                for tid in sorted(current):
                    before=stat(pid,tid);opened=False
                    if tid not in handles:
                        handles[tid]=os.open(f'/proc/{pid}/task/{tid}/schedstat',os.O_RDONLY);starts[tid]=before;opened=True
                    if starts[tid]!=before:raise RuntimeError('numeric identity changed; invalidate rather than admit')
                    if epoch==0 and frame==0 and tid==pid:
                        os.close(handles[tid]);probe=read(handles[tid],True)
                        evidence['closed_probe']=probe
                        if probe['admitted']:raise RuntimeError('closed descriptor admitted')
                        handles[tid]=os.open(f'/proc/{pid}/task/{tid}/schedstat',os.O_RDONLY)
                    low=[int(x)for x in Path(f'/proc/{pid}/task/{tid}/schedstat').read_text().split()]
                    value=read(handles[tid],True)
                    high=[int(x)for x in Path(f'/proc/{pid}/task/{tid}/schedstat').read_text().split()]
                    after=stat(pid,tid)
                    stable=before==after==starts[tid]and stat(pid,pid)==owner_start
                    if not stable or not value['admitted']or not all(a<=b<=c for a,b,c in zip(low,value['value'],high)):
                        raise RuntimeError('incomplete or unstable task data')
                    rows.append(dict(tid=tid,starttime=before,after=after,fd=handles[tid],opened=opened,low=low,cached=value,high=high))
                evidence['frames'].append(dict(epoch=epoch,index=frame,at_ns=began,finished_ns=time.monotonic_ns(),child_ready=ready,expected=sorted(expected),rows=rows,complete=True))
                time.sleep(.1)
        os.write(cw,b'x');child_pid,status,usage=os.wait4(pid,0);reaped=True
        evidence['child_wait4']=dict(pid=child_pid,status=status,user_seconds=usage.ru_utime,system_seconds=usage.ru_stime,cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),finished_ns=time.monotonic_ns())
        if status!=0:raise RuntimeError('owned child failed')
        evidence['after_exit']=[dict(tid=tid,probe=read(fd,False))for tid,fd in handles.items()]
        evidence['after_exit_complete']=False
        if any(x['probe']['admitted']for x in evidence['after_exit']):raise RuntimeError('exited process admitted')
    finally:
        if not reaped:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            child_pid,status,usage=os.wait4(pid,0)
            evidence['incomplete_child_wait4']=dict(pid=child_pid,status=status,cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9))
        for fd in handles.values():os.close(fd)
        os.close(cw);os.close(rr);save(root/'dynamic.json',evidence)
        if(root/'dynamic.json').stat().st_size>16*1024**2:raise RuntimeError('unchanged evidence cap exceeded')


if __name__=='__main__':
    if sys.argv[1]=='worker':worker(Path(sys.argv[2]))
    else:
        if os.environ.get('GITHUB_ACTIONS')!='true'or os.environ.get('GITHUB_REPOSITORY_ID')!='1467580052':raise SystemExit('isolated CI only')
        root=Path(sys.argv[1]);root.mkdir(parents=True)
        w=waited([sys.executable,'-B',__file__,'worker',str(root/'results')],root/'worker-wait4.json')
        if w['exit']!=0:raise SystemExit('dynamic admission failed; preserve incomplete evidence')
        e=json.loads((root/'results/dynamic.json').read_text());subset=e['child_wait4']['cpu_ns']
        if subset>w['cpu_ns']:raise RuntimeError('child usage exceeds inclusive parent')
        save(root/'full-cpu.json',dict(total_ns=w['cpu_ns'],child_subset_ns=subset,worker_own_ns=w['cpu_ns']-subset,limitation='barrier-controlled dynamic membership; no forced ID reuse, concurrent pread/exit race or AWG budget proof'))
