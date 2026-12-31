"""CI-only joint real-sampler cost with controlled owned-child membership.

Two socket samplers and one resource sampler are charged together per arm.
The resource namespace has no application traffic; no loaded AWG claim follows.
"""
import json
import os
from pathlib import Path
import signal
import sys
import time
from dynamic_sched import child
from foreign_sched_lifetime import receive, stat, read
from sampler_checks import save, waited

FRAMES=424
CHANGES={95:b'h',164:b'r',259:b'h',328:b'r'}


class Stop:
    """Preserve normal waits and stop only after the prescribed full frames."""
    def __init__(self):
        import threading
        self.event=threading.Event();self.count=0
    def is_set(self):return self.event.is_set()
    def set(self):self.event.set()
    def wait(self,timeout=None):
        v=self.event.wait(timeout)
        if timeout==.1:
            self.count+=1
            if self.count==FRAMES:self.set()
        return v


def resource_worker(root,cached,profile=False,stat_handles=False,fresh_raw=False):
    import observer
    root.mkdir(parents=True);observer.OUT=root/'data';observer.OUT.mkdir();observer.STOP=Stop()
    cr,cw=os.pipe();rr,rw=os.pipe();pid=os.fork()
    if pid==0:
        os.close(cw);os.close(rr)
        try:child(cr,rw)
        except BaseException:os._exit(7)
        os._exit(0)
    os.close(cr);os.close(rw);handles={};starts={};reaped=False;finished=False;proof=[];retired=[];closures=[]
    ready=None;owner=None;index=0;original_sample=observer.sample;original_sched=observer.sched
    stat_files={};stat_registered=[];stat_closed=[];stat_exited=[];refreshed={}
    fresh_io=dict(enabled=fresh_raw,opened=0,read=0,closed=0)
    observer.PROCESSES['owned']=pid
    from resource_profile import Meter
    meter=Meter() if profile else None
    def cached_read(process,tid):
        tid=int(tid)
        if process!=pid or tid not in handles:return None
        result=read(handles[tid],True)
        return result['value']if result['admitted']else None
    def held_start(fd):
        try:
            raw=os.pread(fd,4096,0)
            if not raw or len(raw)==4096:raise ValueError('incomplete stat record')
            return dict(value=int(raw.rsplit(b')',1)[1].split()[19]),error=None)
        except (OSError,ValueError,IndexError)as exc:
            return dict(value=None,error=dict(type=type(exc).__name__,errno=getattr(exc,'errno',None)))
    def close_stat(tid):
        fd=stat_files.pop(tid);before=held_start(fd);os.close(fd);after=held_start(fd)
        stat_closed.append(dict(tid=tid,fd=fd,raw_before_close=before,raw_after_close=after,admitted=False))
        if after['value']is not None or after['error']['errno']!=9:raise RuntimeError('stat descriptor close incomplete')
    def refresh(expected):
        refreshed.clear()
        for tid in set(handles)-expected:
            retired.append(dict(tid=tid,starttime=starts[tid],raw=read(handles[tid],False)))
            fd=handles.pop(tid);os.close(fd);closures.append(dict(tid=tid,fd=fd,after_close=read(fd,False)));starts.pop(tid)
            if stat_handles:close_stat(tid)
        for tid in expected:
            if stat_handles and tid in stat_files:
                value=held_start(stat_files[tid])
                if value['error']is not None:raise RuntimeError('held stat identity unavailable')
                before=value['value']
            else:before=stat(pid,tid)
            if stat_handles:refreshed[tid]=before
            if tid not in handles:
                handles[tid]=os.open(f'/proc/{pid}/task/{tid}/schedstat',os.O_RDONLY);starts[tid]=before
                if stat_handles:
                    stat_files[tid]=os.open(f'/proc/{pid}/task/{tid}/stat',os.O_RDONLY)
                    value=held_start(stat_files[tid])
                    if value['value']!=before or value['error']is not None:raise RuntimeError('stat identity changed at registration')
                    stat_registered.append(dict(pid=pid,tid=tid,fd=stat_files[tid],starttime=before,opened_value=value))
            if starts[tid]!=before:raise RuntimeError('stale task identity')
    def fresh_start(tid):
        # Always open the path AFTER collection; never reuse a registered stat FD.
        fd=os.open(f'/proc/{pid}/task/{tid}/stat',os.O_RDONLY);fresh_io['opened']+=1
        try:
            if fd in handles.values()or fd in stat_files.values():raise RuntimeError('fresh path reused a held descriptor')
            value=held_start(fd);fresh_io['read']+=1
            if value['error']is not None or value['value']is None:raise RuntimeError('fresh path identity unavailable')
            return value['value']
        finally:
            os.close(fd);fresh_io['closed']+=1
    def fresh_identities(expected):
        return {tid:(fresh_start(tid)if fresh_raw else stat(pid,tid))for tid in expected}
    def sampled():
        nonlocal index,ready
        if index in CHANGES:
            os.write(cw,CHANGES[index]);ready=receive(rr)
        expected=set(ready['tids'])|{pid};deadline=time.monotonic()+2
        while {int(t.name)for t in Path(f'/proc/{pid}/task').iterdir()}!=expected:
            if time.monotonic()>deadline:raise RuntimeError('incomplete owned task transition')
            time.sleep(.01)
        if stat(pid,pid)!=owner:raise RuntimeError('owned process identity changed')
        refresh_started_ns=time.monotonic_ns()
        if cached:refresh(expected)
        refresh_finished_ns=time.monotonic_ns()
        row=original_sample()
        tasks=row['tasks']
        if {x['tid']for x in tasks}!=expected or any(x['schedstat']is None for x in tasks):raise RuntimeError('missing task data')
        # This validation remains in both arms, and is charged rather than hidden.
        fresh_started_ns=time.monotonic_ns()
        fresh_io_before=dict(fresh_io)
        identities=fresh_identities(expected)
        fresh_finished_ns=time.monotonic_ns()
        if cached and any(identities[tid]!=starts[tid]for tid in expected):raise RuntimeError('task changed during capture')
        if stat_handles and refreshed!=identities:raise RuntimeError('held stat differs from fresh path identity')
        proof.append(dict(index=index,expected=sorted(expected),starttimes=identities,fd=dict(handles),at_ns=row['at_ns'],
            stat_fd=dict(stat_files),held_starttimes=dict(refreshed),
            refresh_started_ns=refresh_started_ns,refresh_finished_ns=refresh_finished_ns,
            fresh_started_ns=fresh_started_ns,fresh_finished_ns=fresh_finished_ns,
            fresh_io_before=fresh_io_before,fresh_io_after=dict(fresh_io)))
        index+=1
        return row
    observer.sample=sampled
    if cached:observer.sched=cached_read
    if meter:
        refresh=meter.wrap('registration',refresh)
        held_start=meter.wrap('stat_fd_raw',held_start)
        fresh_identities=meter.fresh(fresh_identities)
        meter.install(observer,sys.modules[__name__])
    try:
        ready=receive(rr);owner=stat(pid,pid)
        observer.start('resources');observer.THREAD.join(65)
        if observer.THREAD.is_alive():raise RuntimeError('resource sampler did not stop')
        observer.finish();finished=True  # Includes final sample/metadata and collector shutdown.
        receipt=observer.CPU.snapshot()
        summary=json.loads((observer.OUT/'resources-summary.json').read_text())
        frames=[json.loads(x)for x in(observer.OUT/'resources.jsonl').read_text().splitlines()]
        if len(frames)!=FRAMES or summary['cap']or summary['errors']or not receipt['complete']:raise RuntimeError('incomplete resource evidence')
        if sum(len(f['tasks'])for f in frames)!=11784:raise RuntimeError('foreign read volume changed')
        if not any('tcp'in f for f in frames):raise RuntimeError('namespace capture missing')
        os.write(cw,b'x');cp,status,u=os.wait4(pid,0);reaped=True
        child_receipt=dict(pid=cp,status=status,cpu_ns=round((u.ru_utime+u.ru_stime)*1e9),user_seconds=u.ru_utime,system_seconds=u.ru_stime)
        if status!=0:raise RuntimeError('owned child failed')
        after=[dict(tid=t,raw=read(fd,False))for t,fd in handles.items()]
        stat_exited.extend(dict(tid=t,raw=held_start(fd),admitted=False)for t,fd in stat_files.items())
        save(root/'result.json',dict(cached=cached,frames=FRAMES,sampling_reads=11784,proof=proof,retired=retired,after_exit=after,child_wait4=child_receipt,exclusive_cpu=receipt,fresh_path_io=dict(fresh_io),bytes=(observer.OUT/'resources.jsonl').stat().st_size,limitation='barrier changes; no forced reuse or race during pread; empty own namespace TCP'))
    finally:
        observer.STOP.set();observer.sample=original_sample;observer.sched=original_sched
        if not finished:
            try:observer.finish()
            except Exception as exc:save(root/'incomplete-cleanup.json',dict(error=type(exc).__name__))
        if not reaped:
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            cp,status,u=os.wait4(pid,0);save(root/'incomplete-child.json',dict(pid=cp,status=status,cpu_ns=round((u.ru_utime+u.ru_stime)*1e9)))
        for tid,fd in handles.items():os.close(fd);closures.append(dict(tid=tid,fd=fd,after_close=read(fd,False)))
        for tid in list(stat_files):close_stat(tid)
        save(root/'stat-lifetime.json',dict(enabled=stat_handles,registered=stat_registered,closed=stat_closed,after_exit=stat_exited))
        save(root/'closed-fds.json',closures);os.close(cw);os.close(rr)
        if meter:meter.close()
        save(root/'phases.json',dict(enabled=profile,rows=meter.rows if meter else {},boundary='exclusive thread CPU phases are subsets; final receipt serialization tail stays in external wait4'))


def controller(root):
    root.mkdir(parents=True);receipts=[];pairs=[];here=str(Path(__file__).resolve());sampler=str(Path(__file__).with_name('sampler_phases.py').resolve())
    for pair,order in enumerate([('off','cached'),('cached','off')]):
        costs={};semantics={}
        for mode in order:
            costs[mode]=0;signatures=[]
            for role in ('own0','own1','resources'):
                name=f'{pair}-{mode}-{role}';directory=root/name
                argv=[sys.executable,'-B',here,'resource',str(directory),mode]if role=='resources'else[sys.executable,'-B',sampler,'worker',str(directory),mode]
                if role=='resources' and mode=='cached' and os.environ.get('KEENPROXY_JOINT_STATFD')=='1':
                    argv+=['plain','statfd']
                    if os.environ.get('KEENPROXY_JOINT_FRESHRAW')=='1':argv.append('freshraw')
                r=waited(argv,root/(name+'-wait4.json'));receipts.append(r);costs[mode]+=r['cpu_ns']
                if r['exit']!=0:raise RuntimeError('joint worker failed; preserve incomplete data')
                e=json.loads((directory/'result.json').read_text())
                if role!='resources':signatures.append({k:e[k]for k in('frames','active_rows','shape','metadata_shape','semantic_sha256','closed_rows','closed_admitted')})
                else:
                    frames=[json.loads(x)for x in(directory/'data/resources.jsonl').read_text().splitlines()]
                    final=json.loads((directory/'data/resources-final.json').read_text())
                    if len(e['proof'])!=425:raise RuntimeError('resource identity proof incomplete')
                    for q,f in zip(e['proof'],frames+[final]):
                        if not(q['refresh_started_ns']<=q['refresh_finished_ns']<=f['at_ns']<=f['finished_ns']<=q['fresh_started_ns']<=q['fresh_finished_ns']):raise RuntimeError('identity check chronology invalid')
                    if mode=='cached' and os.environ.get('KEENPROXY_JOINT_STATFD')=='1':
                        life=json.loads((directory/'stat-lifetime.json').read_text())
                        if len(life['registered'])!=65 or len(life['closed'])!=65 or len(life['after_exit'])!=33:raise RuntimeError('stat-FD lifetime incomplete')
                        if any(q['held_starttimes']!=q['starttimes']for q in e['proof']):raise RuntimeError('held identity differs from independent fresh path')
                        if any(x['admitted']or x['raw_after_close']['error']['errno']!=9 for x in life['closed']):raise RuntimeError('stat close proof invalid')
                        if os.environ.get('KEENPROXY_JOINT_FRESHRAW')=='1':
                            if not e['fresh_path_io']['enabled']or any(e['fresh_path_io'][k]!=11817 for k in ('opened','read','closed')):raise RuntimeError('fresh path FD lifetime incomplete')
                            for q in e['proof']:
                                if any(q['fresh_io_after'][k]-q['fresh_io_before'][k]!=len(q['expected'])for k in ('opened','read','closed')):raise RuntimeError('fresh path per-sample evidence incomplete')
                    signatures.append(dict(frames=e['frames'],reads=e['sampling_reads'],membership=[len(x['expected'])for x in e['proof']]))
            semantics[mode]=signatures
        if semantics['off']!=semantics['cached']:raise RuntimeError('joint completeness or semantics changed')
        pairs.append(dict(pair=pair,order=order,off_full_ns=costs['off'],cached_full_ns=costs['cached'],saving_ns=costs['off']-costs['cached'],target_ns=408284000))
    save(root/'comparison.json',dict(pairs=pairs,worker_subsets_ns=sum(r['cpu_ns']for r in receipts),receipts=receipts,limitation='joint measured experiment, no addition of prior savings; no AWG acceptance'))


if __name__=='__main__':
    if sys.argv[1]=='resource':resource_worker(Path(sys.argv[2]),sys.argv[3]=='cached',len(sys.argv)>4 and sys.argv[4]=='meter',len(sys.argv)>5 and sys.argv[5]=='statfd',len(sys.argv)>6 and sys.argv[6]=='freshraw')
    elif sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        if os.environ.get('GITHUB_ACTIONS')!='true'or os.environ.get('GITHUB_REPOSITORY_ID')!='1467580052':raise SystemExit('isolated CI only')
        root=Path(sys.argv[1]);root.mkdir(parents=True)
        r=waited([sys.executable,'-B',__file__,'controller',str(root/'results')],root/'controller-wait4.json')
        if r['exit']!=0:raise SystemExit('joint experiment failed')
        c=json.loads((root/'results/comparison.json').read_text());subset=c['worker_subsets_ns']
        if subset>r['cpu_ns']:raise RuntimeError('overlapping CPU subsets')
        save(root/'full-cpu.json',dict(total_ns=r['cpu_ns'],worker_subsets_ns=subset,controller_own_ns=r['cpu_ns']-subset))
