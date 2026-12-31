"""CI-only kernel proc-FD lifetime evidence from one owned child and 32 threads.

This is not an admitted foreign-process cache. Every dead-task probe remains
unadmitted even if the kernel still returns bytes. No application runs here.
"""
import json
import os
from pathlib import Path
import select
import signal
import sys
import threading
import time
from sampler_checks import save, waited


def receive(fd):
    if not select.select([fd],[],[],5)[0]:raise RuntimeError('owned child coordination timeout')
    data=b''
    while not data.endswith(b'\n'):
        part=os.read(fd,1)
        if not part:raise RuntimeError('owned child coordination EOF')
        data+=part
        if len(data)>4096:raise RuntimeError('coordination cap')
    return json.loads(data)


def stat(pid,tid):
    text=Path(f'/proc/{pid}/task/{tid}/stat').read_text()
    return int(text.rsplit(')',1)[1].split()[19])


def read(fd,admissible):
    try:
        value=[int(x)for x in os.pread(fd,4096,0).split()]
        return dict(value=value,error=None,admitted=admissible and len(value)==3)
    except (OSError,ValueError)as exc:
        return dict(value=None,error=dict(type=type(exc).__name__,errno=getattr(exc,'errno',None)),admitted=False)


def own_child(command,result):
    events=[threading.Event()for _ in range(32)]
    threads=[threading.Thread(target=e.wait)for e in events]
    for t in threads:t.start()
    tids=[t.native_id for t in threads]
    os.write(result,(json.dumps(dict(pid=os.getpid(),tids=tids))+'\n').encode())
    if os.read(command,1)!=b'h':raise RuntimeError('expected half-exit command')
    for e in events[:16]:e.set()
    for t in threads[:16]:t.join()
    os.write(result,(json.dumps(dict(dead=tids[:16],live=tids[16:]))+'\n').encode())
    if os.read(command,1)!=b'x':raise RuntimeError('expected process-exit command')
    for e in events[16:]:e.set()
    for t in threads[16:]:t.join()


def worker(root):
    root.mkdir(parents=True);cr,cw=os.pipe();rr,rw=os.pipe();began=time.monotonic_ns()
    pid=os.fork()
    if pid==0:
        os.close(cw);os.close(rr)
        try:own_child(cr,rw)
        except BaseException:os._exit(7)
        os._exit(0)
    os.close(cr);os.close(rw);handles={};reaped=False
    evidence=dict(parent_pid=os.getpid(),child_pid=pid,owners={},live=[],half=[],exited=[])
    try:
        ready=receive(rr)
        if ready['pid']!=pid or len(set(ready['tids']))!=32:raise RuntimeError('foreign owner identity mismatch')
        process_start=stat(pid,pid);evidence['process_starttime']=process_start
        for tid in ready['tids']:
            start=stat(pid,tid);fd=os.open(f'/proc/{pid}/task/{tid}/schedstat',os.O_RDONLY);handles[tid]=fd
            if start!=stat(pid,tid)or process_start!=stat(pid,pid):raise RuntimeError('owner changed during open')
            evidence['owners'][tid]=dict(pid=pid,tid=tid,starttime=start,fd=fd)
        for tid,fd in handles.items():
            low=[int(x)for x in Path(f'/proc/{pid}/task/{tid}/schedstat').read_text().split()]
            value=read(fd,True)
            high=[int(x)for x in Path(f'/proc/{pid}/task/{tid}/schedstat').read_text().split()]
            if not value['admitted']or not all(a<=b<=c for a,b,c in zip(low,value['value'],high)):
                raise RuntimeError('foreign live counter mismatch')
            evidence['live'].append(dict(tid=tid,low=low,cached=value,high=high))
        os.write(cw,b'h');half=receive(rr)
        if set(half['dead'])!=set(ready['tids'][:16])or set(half['live'])!=set(ready['tids'][16:]):
            raise RuntimeError('thread transition mismatch')
        deadline=time.monotonic()+2
        while any(Path(f'/proc/{pid}/task/{tid}').exists()for tid in half['dead']):
            if time.monotonic()>deadline:raise RuntimeError('kernel task exit not confirmed')
            time.sleep(.01)
        for tid,fd in handles.items():
            live=tid in half['live'];value=read(fd,live)
            if live and (not value['admitted']or stat(pid,tid)!=evidence['owners'][tid]['starttime']):
                raise RuntimeError('remaining thread became incomplete')
            evidence['half'].append(dict(tid=tid,expected_live=live,path_exists=Path(f'/proc/{pid}/task/{tid}').exists(),cached=value))
        os.write(cw,b'x');child,status,usage=os.wait4(pid,0);reaped=True
        evidence['child_wait4']=dict(pid=child,parent_pid=os.getpid(),status=status,started_ns=began,
            finished_ns=time.monotonic_ns(),user_seconds=usage.ru_utime,system_seconds=usage.ru_stime,
            cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9))
        if status!=0:raise RuntimeError('owned child failed')
        for tid,fd in handles.items():
            evidence['exited'].append(dict(tid=tid,cached=read(fd,False),path_exists=Path(f'/proc/{pid}/task/{tid}').exists()))
        if any(x['path_exists']for x in evidence['exited']):
            raise RuntimeError('exited owner path remains present or was reused')
    finally:
        if not reaped:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            child,status,usage=os.wait4(pid,0)
            evidence['incomplete_child_wait4']=dict(pid=child,status=status,cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9))
        for fd in handles.values():os.close(fd)
        os.close(cw);os.close(rr)
        save(root/'lifetime.json',evidence)
    dead=[x['cached']for x in evidence['half']if not x['expected_live']]+[x['cached']for x in evidence['exited']]
    save(root/'assessment.json',dict(all_dead_unadmitted=all(not x['admitted']for x in dead),
        kernel_returns_old_dead_values=any(x['value']is not None for x in dead),
        limitation='one owned child with explicit lifecycle barriers; no general foreign cache, PID reuse or AWG acceptance'))


if __name__=='__main__':
    if sys.argv[1]=='worker':worker(Path(sys.argv[2]))
    else:
        if os.environ.get('GITHUB_ACTIONS')!='true'or os.environ.get('GITHUB_REPOSITORY_ID')!='1467580052':
            raise SystemExit('isolated CI only')
        root=Path(sys.argv[1]);root.mkdir(parents=True)
        r=waited([sys.executable,'-B',__file__,'worker',str(root/'results')],root/'worker-wait4.json')
        if r['exit']!=0:raise SystemExit('foreign lifetime contract failed')
        evidence=json.loads((root/'results/lifetime.json').read_text());child=evidence['child_wait4']['cpu_ns']
        if child>r['cpu_ns']:raise RuntimeError('overlapping usage normalization')
        save(root/'full-cpu.json',dict(total_ns=r['cpu_ns'],child_subset_ns=child,worker_self_ns=r['cpu_ns']-child,
            boundary='exact wait4 worker inclusive includes reaped owned child; outer GNU time overlaps'))
