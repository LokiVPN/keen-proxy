"""CI-only combined owned/foreign sched acquisition; no live observer selection.

The foreign PID is a directly owned, barrier-controlled child. Fixed threads
never change identity during measurement. This is not automatic daemon-task
registration or a proof for numeric ID reuse on arbitrary kernels.
"""
import json
import os
from pathlib import Path
import signal
import statistics
import sys
import threading
import time
from sampler_checks import save, waited
from foreign_sched_lifetime import own_child, receive, stat
from sampler_phases import SchedFiles

COUNTS={'own':17831,'foreign':11784}
FRAMES=558


def original(pid,tid):
    try:return [int(x)for x in Path(f'/proc/{pid}/task/{tid}/schedstat').read_text().split()]
    except (OSError,ValueError):return None


class ForeignFiles:
    """Only a fixed registered child cohort, with immutable held proc handles."""
    def __init__(self,pid,tids):
        self.pid=pid;self.start=stat(pid,pid);self.files={};self.owners={};self.checks=[];self.negative={}
        for tid in tids:
            start=stat(pid,tid);fd=os.open(f'/proc/{pid}/task/{tid}/schedstat',os.O_RDONLY)
            self.files[tid]=fd
            if start!=stat(pid,tid)or self.start!=stat(pid,pid):raise RuntimeError('foreign identity changed at open')
            self.owners[tid]=dict(pid=pid,tid=tid,starttime=start,fd=fd)
        self.verify()
        tid=next(iter(self.files));fd=self.files[tid];os.close(fd)
        self.negative['closed_fd']=self.read(pid,tid)
        if self.negative['closed_fd']is not None:raise RuntimeError('closed foreign FD admitted')
        self.files[tid]=os.open(f'/proc/{pid}/task/{tid}/schedstat',os.O_RDONLY)
        self.owners[tid]['reopened_fd']=self.files[tid]
        self.negative['foreign_pid']=self.read(pid+1,tid);self.negative['missing_tid']=self.read(pid,-1)
        if any(v is not None for v in self.negative.values()):raise RuntimeError('foreign registration guard failed')
    def read(self,pid,tid):
        if pid!=self.pid or tid not in self.files:return None
        try:
            values=[int(x)for x in os.pread(self.files[tid],4096,0).split()]
            return values if len(values)==3 and min(values)>=0 else None
        except (OSError,ValueError):return None
    def verify(self):
        if stat(self.pid,self.pid)!=self.start:raise RuntimeError('foreign process changed')
        for tid in self.files:
            began=time.monotonic_ns()
            low=original(self.pid,tid);value=self.read(self.pid,tid);high=original(self.pid,tid)
            if stat(self.pid,tid)!=self.owners[tid]['starttime']or value is None or low is None or high is None or not all(a<=b<=c for a,b,c in zip(low,value,high)):
                raise RuntimeError('foreign live bracket failed')
            self.checks.append(dict(tid=tid,low=low,value=value,high=high,began_ns=began,finished_ns=time.monotonic_ns()))
    def close(self):
        for fd in self.files.values():os.close(fd)
        self.files.clear()


def worker(root,cached):
    root.mkdir(parents=True);os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:2])
    events=[threading.Event()for _ in range(32)];threads=[threading.Thread(target=e.wait)for e in events]
    cr,cw=os.pipe();rr,rw=os.pipe();began=time.monotonic_ns()
    # Fork a fresh process with no inherited Python worker threads running in it.
    pid=os.fork()
    if pid==0:
        os.close(cw);os.close(rr)
        try:own_child(cr,rw)
        except BaseException:os._exit(7)
        os._exit(0)
    os.close(cr);os.close(rw);reaped=False;local=None;foreign=None;evidence={}
    for thread in threads:thread.start()
    own_tids=[t.native_id for t in threads]
    try:
        ready=receive(rr)
        if ready['pid']!=pid or len(set(ready['tids']))!=32:raise RuntimeError('child identity mismatch')
        tids={'own':own_tids,'foreign':ready['tids']};pids={'own':os.getpid(),'foreign':pid}
        evidence['owners']={g:[dict(pid=pids[g],tid=tid,starttime=stat(pids[g],tid))for tid in ts]for g,ts in tids.items()}
        if cached:local=SchedFiles(threads,original);foreign=ForeignFiles(pid,tids['foreign'])
        calls=dict(own=0,foreign=0);phase=dict(own=0,foreign=0);previous={};frames=[]
        for index in range(FRAMES):
            frame=dict(at_ns=time.monotonic_ns(),rows=[])
            for group in ('own','foreign'):
                number=((index+1)*COUNTS[group]//FRAMES)-(index*COUNTS[group]//FRAMES)
                start=time.thread_time_ns()
                for _ in range(number):
                    slot=calls[group]%32;tid=tids[group][slot];owner=pids[group]
                    value=(local.read(owner,tid)if group=='own'else foreign.read(owner,tid))if cached else original(owner,tid)
                    if value is None or len(value)!=3 or min(value)<0:raise RuntimeError('missing or invalid task counters')
                    key=(group,slot)
                    if key in previous and any(a>b for a,b in zip(previous[key],value)):raise RuntimeError('task counters regressed')
                    previous[key]=value;calls[group]+=1
                    frame['rows'].append(dict(group=group,slot=slot,pid=owner,tid=tid,value=value))
                phase[group]+=time.thread_time_ns()-start
            frame['finished_ns']=time.monotonic_ns();frames.append(frame)
            time.sleep(.1)
        if calls!=COUNTS:raise RuntimeError('changed call volume')
        if cached:local.verify();foreign.verify()
        # Half exit checks a task lifetime while the same child stays live.
        os.write(cw,b'h');half=receive(rr);negative=[]
        for tid in half['dead']:
            deadline=time.monotonic()+2
            while Path(f'/proc/{pid}/task/{tid}').exists():
                if time.monotonic()>deadline:raise RuntimeError('task exit not confirmed')
                time.sleep(.01)
            value=foreign.read(pid,tid)if cached else original(pid,tid)
            negative.append(dict(tid=tid,value=value,admitted=False))
            if value is not None:raise RuntimeError('dead task returned stale counters; candidate not safe on this kernel')
        os.write(cw,b'x');child,status,usage=os.wait4(pid,0);reaped=True
        evidence['child_wait4']=dict(pid=child,parent_pid=os.getpid(),status=status,started_ns=began,finished_ns=time.monotonic_ns(),user_seconds=usage.ru_utime,system_seconds=usage.ru_stime,cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9))
        if status!=0:raise RuntimeError('owned child failed')
        after_exit=[]
        for tid in tids['foreign']:
            value=foreign.read(pid,tid)if cached else original(pid,tid)
            after_exit.append(dict(tid=tid,value=value,admitted=False))
            if value is not None:raise RuntimeError('exited owner returned data')
        evidence.update(after_exit=after_exit,negative=negative,phase_cpu_ns=phase,calls=calls,
            local_proof=local.evidence if cached else None,
            foreign_proof=dict(pid=foreign.pid,process_starttime=foreign.start,owners=foreign.owners,checks=foreign.checks,negative=foreign.negative)if cached else None)
        with(root/'trace.jsonl').open('w')as output:
            size=0
            for frame in frames:
                text=json.dumps(frame,separators=(',',':'))+'\n';size+=len(text.encode())
                if size>16*1024**2:raise RuntimeError('unchanged trace cap exceeded')
                output.write(text)
        gaps=[b['at_ns']-a['at_ns']for a,b in zip(frames,frames[1:])]
        schedule=[[(x['group'],x['slot'],len(x['value']))for x in frame['rows']]for frame in frames]
        import hashlib
        evidence.update(schedule_sha256=hashlib.sha256(json.dumps(schedule).encode()).hexdigest(),bytes=size,frames=FRAMES,interval_min_ns=min(gaps),interval_median_ns=statistics.median(gaps),interval_max_ns=max(gaps),wait_seconds=.1,cached=cached,
            limitation='fixed own and owned-child cohorts; no PID reuse/churn, live collector or AWG admission')
    finally:
        if not reaped:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            child,status,usage=os.wait4(pid,0)
            evidence['incomplete_child_wait4']=dict(pid=child,status=status,cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9))
        for event in events:event.set()
        for thread in threads:thread.join(3)
        if local:
            if any(local.read(os.getpid(),tid)is not None for tid in own_tids):raise RuntimeError('dead own task admitted')
            local.close()
        if foreign:foreign.close()
        os.close(cw);os.close(rr);save(root/'result.json',evidence)


def controller(root):
    root.mkdir(parents=True);children=[];pairs=[];here=str(Path(__file__).resolve())
    for index in range(3):
        order=('off','cached')if index%2==0 else('cached','off');v={};full={}
        for mode in order:
            directory=root/f'{index}-{mode}'
            w=waited([sys.executable,'-B',here,'worker',str(directory),mode],root/f'{index}-{mode}-wait4.json');children.append(w)
            if w['exit']!=0:raise RuntimeError('combined worker failed')
            v[mode]=json.loads((directory/'result.json').read_text());full[mode]=w['cpu_ns']
        for key in ('calls','frames','wait_seconds','schedule_sha256'):
            if v['off'][key]!=v['cached'][key]:raise RuntimeError('paired volume changed')
        pairs.append(dict(pair=index,order=order,off_full_ns=full['off'],cached_full_ns=full['cached'],full_saving_ns=full['off']-full['cached'],
            own_phase_saving_ns=v['off']['phase_cpu_ns']['own']-v['cached']['phase_cpu_ns']['own'],foreign_phase_saving_ns=v['off']['phase_cpu_ns']['foreign']-v['cached']['phase_cpu_ns']['foreign']))
    save(root/'comparison.json',dict(pairs=pairs,children=children,children_subset_ns=sum(c['cpu_ns']for c in children),median_full_saving_ns=statistics.median(p['full_saving_ns']for p in pairs),target_ns=408284000,
        all_pairs_meet_target=min(p['full_saving_ns']for p in pairs)>=408284000))


if __name__=='__main__':
    if sys.argv[1]=='worker':worker(Path(sys.argv[2]),sys.argv[3]=='cached')
    elif sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        if os.environ.get('GITHUB_ACTIONS')!='true'or os.environ.get('GITHUB_REPOSITORY_ID')!='1467580052':raise SystemExit('isolated CI only')
        root=Path(sys.argv[1]);root.mkdir(parents=True)
        w=waited([sys.executable,'-B',__file__,'controller',str(root/'results')],root/'controller-wait4.json')
        if w['exit']!=0:raise SystemExit('combined adapter contract failed')
        c=json.loads((root/'results/comparison.json').read_text());subset=c['children_subset_ns']
        if subset>w['cpu_ns']:raise RuntimeError('double-counted descendant usage')
        save(root/'full-cpu.json',dict(total_ns=w['cpu_ns'],worker_subsets_ns=subset,controller_self_ns=w['cpu_ns']-subset,boundary='workers include their reaped children; do not add descendant subsets again'))
