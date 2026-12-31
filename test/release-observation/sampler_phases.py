"""CI-only paired phase profiling of the real sampler on 32 owned sockets.

The live observer is not patched. Temporary wrappers are installed only in
an experimental worker. Exclusive phase intervals are disjoint subsets;
wait4 is the authoritative whole-process cost, including meter overhead.
"""
import hashlib
import json
import os
from pathlib import Path
import socket
import statistics
import sys
import threading
import time

from sampler_checks import save, waited

SCALE=os.environ.get('KEENPROXY_SCHED_SCALE')=='1'
FRAMES=279 if SCALE else 200


class Phases:
    """Subtract entire nested wrapper intervals, never add inclusive children twice."""
    def __init__(self):
        self.local=threading.local();self.rows={};self.restore=[]

    def wrap(self, name, function):
        def measured(*args, **kwargs):
            entry=time.thread_time_ns()
            stack=getattr(self.local,'stack',None)
            if stack is None:stack=self.local.stack=[]
            frame=[0];stack.append(frame);start=time.thread_time_ns()
            try:return function(*args,**kwargs)
            finally:
                end=time.thread_time_ns();stack.pop()
                inclusive=end-start;exclusive=inclusive-frame[0]
                if exclusive<0:raise RuntimeError('nested CPU exceeds parent')
                row=self.rows.setdefault(name,dict(calls=0,inclusive_ns=0,exclusive_ns=0,meter_ns=0))
                row['calls']+=1;row['inclusive_ns']+=inclusive;row['exclusive_ns']+=exclusive
                elapsed=time.thread_time_ns()-entry
                row['meter_ns']+=elapsed-inclusive
                if stack:stack[-1][0]+=elapsed
        return measured

    def patch(self, owner, key, name):
        original=getattr(owner,key);self.restore.append((owner,key,original))
        setattr(owner,key,self.wrap(name,original))

    def install(self, observer):
        for function,phase in (('sampling_loop','entry'),('sample','rows'),('tcp_info','tcp_info'),
                               ('sched','sched'),('metadata','metadata'),('write_frame','frame_overhead')):
            self.patch(observer,function,phase)
        self.patch(observer.CPU,'snapshot','cpu_snapshot')
        self.patch(json,'dumps','encode')
        self.patch(Path,'write_text','write_flush')
        self.patch(Path,'replace','write_flush')
        original_open=Path.open;meter=self
        class Output:
            def __init__(self, file):self.file=file
            def __enter__(self):self.file.__enter__();return self
            def __exit__(self,*args):return meter.wrap('write_flush',self.file.__exit__)(*args)
            def write(self,*args):return meter.wrap('write_flush',self.file.write)(*args)
            def flush(self):return meter.wrap('write_flush',self.file.flush)()
        def opened(path,*args,**kwargs):
            file=original_open(path,*args,**kwargs)
            return Output(file) if path.suffix=='.jsonl' else file
        self.restore.append((Path,'open',original_open))
        Path.open=opened

    def close(self):
        for owner,key,value in reversed(self.restore):
            if value is None:delattr(owner,key)
            else:setattr(owner,key,value)


class BoundedStop(threading.Event):
    """Keep the normal 0.1s wait; stop after a fixed, equal frame count."""
    def __init__(self):super().__init__();self.waits=0
    def wait(self, timeout=None):
        result=super().wait(timeout)
        if timeout==.1:
            self.waits+=1
            if self.waits==FRAMES:self.set()
        return result


class SchedFiles:
    """Own proc handles only while the exact registered thread objects live."""
    def __init__(self, threads, original):
        self.threads={t.native_id:t for t in threads};self.files={};self.original=original
        self.evidence=dict(owners={},brackets=[],negative={})
        for tid in self.threads:
            before=self.starttime(tid)
            self.files[tid]=os.open(f'/proc/{os.getpid()}/task/{tid}/schedstat',os.O_RDONLY)
            after=self.starttime(tid)
            if before!=after or not self.threads[tid].is_alive():
                raise RuntimeError('thread identity changed while opening proc handle')
            self.evidence['owners'][tid]=dict(pid=os.getpid(),tid=tid,starttime=before,
                fd=self.files[tid],starttime_after_open=after,alive_at_open=True,thread_ident=self.threads[tid].ident)
        self.checks=0
        self.verify()
        tid=next(iter(self.files));old_fd=self.files[tid];os.close(old_fd)
        self.evidence['negative']['closed_fd']=self.read(os.getpid(),tid)
        if self.evidence['negative']['closed_fd']is not None:raise RuntimeError('closed proc descriptor admitted')
        self.files[tid]=os.open(f'/proc/{os.getpid()}/task/{tid}/schedstat',os.O_RDONLY)
        self.evidence['reopen']=dict(tid=tid,old_fd=old_fd,new_fd=self.files[tid])
        self.evidence['owners'][tid]['fd']=self.files[tid]
        self.evidence['negative']['foreign_pid']=self.read(os.getpid()+1,tid)
        self.evidence['negative']['missing_tid']=self.read(os.getpid(),-1)
        if self.evidence['negative']['foreign_pid']is not None or self.evidence['negative']['missing_tid']is not None:
            raise RuntimeError('foreign or absent thread admitted')
    def starttime(self,tid):
        return int(Path(f'/proc/{os.getpid()}/task/{tid}/stat').read_text().rsplit(')',1)[1].split()[19])
    def read(self,pid,tid):
        if pid!=os.getpid() or tid not in self.files or not self.threads[tid].is_alive():return None
        try:
            values=[int(x)for x in os.pread(self.files[tid],4096,0).split()]
            return values if len(values)==3 else None
        except (OSError,ValueError):return None
    def verify(self):
        for tid in self.threads:
            began=time.monotonic_ns();start=self.starttime(tid)
            low=self.original(os.getpid(),tid);value=self.read(os.getpid(),tid);high=self.original(os.getpid(),tid)
            if start!=self.starttime(tid)or start!=self.evidence['owners'][tid]['starttime']:
                raise RuntimeError('registered task starttime changed')
            self.evidence['brackets'].append(dict(tid=tid,fd=self.files[tid],starttime=start,
                low=low,value=value,high=high,began_ns=began,finished_ns=time.monotonic_ns()))
            if low is None or value is None or high is None or not all(a<=b<=c for a,b,c in zip(low,value,high)):
                raise RuntimeError('persistent sched counters fail live fresh-path bracket')
            self.checks+=1
    def close(self):
        self.evidence['closed_count']=len(self.files)
        self.evidence['closed_fds']=list(self.files.values())
        for fd in self.files.values():os.close(fd)
        self.files.clear()


def worker(root, mode):
    enabled=mode=='on'
    import observer
    os.sched_setaffinity(0,sorted(os.sched_getaffinity(0))[:2])
    root.mkdir(parents=True);observer.OUT=root/'data';observer.OUT.mkdir()
    observer.STOP=BoundedStop()
    errors=[];ready=[threading.Event()for _ in range(32)];clients=[];threads=[]
    def handle(sock, stream):
        cid=None
        try:
            sock.settimeout(40)
            cid=observer.observe('open',sock=sock)
            observer.observe('begin',cid,action='read');data=b''
            while len(data)<16:
                chunk=sock.recv(16-len(data))
                if not chunk:raise RuntimeError('short synthetic request')
                data+=chunk
            observer.observe('end',cid,action='read',data=data)
            observer.observe('begin',cid,action='write',data=data);sock.sendall(data)
            observer.observe('end',cid,action='write',data=data)
            observer.observe('begin',cid,action='read');ready[stream].set()
            last=sock.recv(1)
            observer.observe('end',cid,action='read',data=last)
            if last!=b'!':raise RuntimeError('controlled read result changed')
            if sock.recv(1)!=b'':raise RuntimeError('expected peer EOF')
        except Exception as exc:errors.append(type(exc).__name__+': '+str(exc))
        finally:
            if cid is not None:observer.observe('close',cid)
            sock.close()
    meter=Phases();installed=False;cache=None;original_sched=observer.sched
    try:
        with socket.socket()as listener:
            listener.bind(('127.0.0.1',0));listener.listen(32)
            for stream in range(32):
                client=socket.create_connection(listener.getsockname(),timeout=5);clients.append(client)
                sock,_=listener.accept();thread=threading.Thread(target=handle,args=(sock,stream));thread.start();threads.append(thread)
                payload=bytes((stream*17+i*31+9)&255 for i in range(16));client.sendall(payload)
                reply=b''
                while len(reply)<16:
                    chunk=client.recv(16-len(reply))
                    if not chunk:raise RuntimeError('short synthetic reply')
                    reply+=chunk
                if reply!=payload:raise RuntimeError('synthetic stream pattern mismatch')
            if not all(event.wait(5)for event in ready):raise RuntimeError('incomplete 32-thread setup')
            time.sleep(.25)  # Settle initial delayed ACKs before the paired sampler window.
            if mode=='cached':
                cache=SchedFiles(threads,original_sched);observer.sched=cache.read
            if enabled:meter.install(observer);installed=True
            observer.start('echo');observer.THREAD.join(35)
            if observer.THREAD.is_alive():raise RuntimeError('bounded sampler did not stop')
            if installed:meter.close();installed=False
            if cache is not None:cache.verify()
    finally:
        if installed:meter.close()
        observer.STOP.set()
        observer.sched=original_sched
        for client in clients:
            try:client.sendall(b'!');client.shutdown(socket.SHUT_WR)
            except OSError:pass
        for thread in threads:thread.join(3)
        for client in clients:client.close()
    if errors or any(t.is_alive()for t in threads):raise RuntimeError('owned handler failed or did not exit: '+str(errors))
    cache_checks=0
    if cache is not None:
        cache_checks=cache.checks
        cache.evidence['alive_after_join']={t.native_id:t.is_alive()for t in threads}
        cache.evidence['dead_threads']={t.native_id:cache.read(os.getpid(),t.native_id)for t in threads}
        if any(v is not None for v in cache.evidence['dead_threads'].values()):
            raise RuntimeError('dead thread admitted by cached sched handle')
        cache.close()
        cache.evidence['after_close']={t.native_id:cache.read(os.getpid(),t.native_id)for t in threads}
        if any(v is not None for v in cache.evidence['after_close'].values()):
            raise RuntimeError('closed sched handle admitted')
    post=observer.sample()
    if post['rows']:raise RuntimeError('closed socket admitted after completion')
    observer.finish();receipt=observer.CPU.snapshot()
    frames=[json.loads(l)for l in(observer.OUT/'echo.jsonl').read_text().splitlines()]
    summary=json.loads((observer.OUT/'echo-summary.json').read_text())
    if len(frames)!=FRAMES or summary['cap']or summary['errors']or not receipt['complete']:
        raise RuntimeError('incomplete sampler evidence')
    shape=set();identities={};semantic=[]
    for frame in frames:
        if len(frame['rows'])!=32:raise RuntimeError('missing active socket')
        semantic_frame=[]
        for row in frame['rows']:
            tcp=row['tcp'];cid=row['cid']
            if (not row['stable']or row.get('closed_during_sample')or row['closed']or
                    tcp['state']!=tcp['state_after']or tcp['state']!=1 or row['op']!=3 or
                    not row['pending']or row['action']!='read' or tcp['bytes_acked']!=16 or
                    tcp['send_q']!=0 or row['schedstat'] is None or row['read_total']!=16 or row['written_total']!=16):
                raise RuntimeError('changed or inadmissible active operation')
            if cid in identities and identities[cid]!=tcp['cookie']:raise RuntimeError('reused cookie')
            identities[cid]=tcp['cookie']
            shape.add(tuple(sorted(row)));shape.add(('tcp',)+tuple(sorted(tcp)))
            semantic_frame.append((row['stream'],row['op'],row['action'],row['read_total'],row['written_total'],tcp['state'],tcp['bytes_acked'],tcp['send_q']))
        if sorted(r['stream']for r in frame['rows'])!=list(range(32)):raise RuntimeError('ambiguous stream')
        semantic.append(sorted(semantic_frame))
    if any(not r['closed']or r['final_tcp']['state']not in(7,8)for r in summary['connections']):
        raise RuntimeError('closing kernel state missing')
    size=(observer.OUT/'echo.jsonl').stat().st_size
    if size>16*1024**2:raise RuntimeError('unchanged trace cap exceeded')
    gaps=[y['at_ns']-x['at_ns']for x,y in zip(frames,frames[1:])]
    # Same calibration in BOTH arms; its cost remains in whole-process usage.
    calibration=Phases();noop=lambda:None;counted=calibration.wrap('noop',noop)
    start=time.thread_time_ns()
    for _ in range(10000):noop()
    plain=time.thread_time_ns()-start;start=time.thread_time_ns()
    for _ in range(10000):counted()
    counted_ns=time.thread_time_ns()-start
    phases=meter.rows
    if enabled and phases.get('write_flush',{}).get('calls')!=323:
        raise RuntimeError('sampler stream write/flush/close phases are incomplete')
    entry=phases.get('entry',{}).get('inclusive_ns')
    named=('tcp_info','sched','rows','metadata','cpu_snapshot','encode','write_flush')
    exclusive=sum(phases.get(n,{}).get('exclusive_ns',0)for n in named)
    residual=None if entry is None else entry-exclusive
    if residual is not None and residual<0:raise RuntimeError('phase overlap')
    def structure(value):
        if isinstance(value,dict):return {k:structure(v)for k,v in sorted(value.items())}
        if isinstance(value,list):return sorted([structure(v)for v in value],key=repr)
        return type(value).__name__
    save(root/'result.json',dict(cache_evidence=cache.evidence if cache else None,mode=mode,sched_freshness_checks=cache_checks,metadata_shape=structure(summary),enabled=enabled,frames=len(frames),active_rows=FRAMES*32,bytes=size,
        shape=sorted(shape),semantic_sha256=hashlib.sha256(json.dumps(semantic).encode()).hexdigest(),
        period_wait_seconds=.1,interval_min_ns=min(gaps),interval_median_ns=statistics.median(gaps),interval_max_ns=max(gaps),
        sampler_thread_cpu_ns=sum(t['categories'].get('sampler',0)for t in receipt['threads']),
        phases=phases,entry_cpu_ns=entry,unattributed_including_meter_ns=residual,
        meter_noop_10000_ns=counted_ns-plain,closed_rows=len(summary['connections']),closed_admitted=len(post['rows']),
        limitation='own stable read-pending sockets; no AWG or namespace collector load; phase CPU is cost, not demonstrated savings'))


def controller(directory):
    directory.mkdir(parents=True);pairs=[];children=[]
    here=str(Path(__file__).resolve())
    proof=os.environ.get('KEENPROXY_SCHED_PROOF')=='1'
    orders=(('off','cached'),('cached','off'),('off','cached')) if SCALE else (('off','cached'),) if proof else (('off','on','cached'),('cached','on','off'),('on','off','cached'))
    for index,order in enumerate(orders):
        results={};usage={}
        for mode in order:
            replicas=[];usage[mode]=0
            for replica in range(2 if SCALE else 1):
                name=f'{index}-{mode}-{replica}' if SCALE else f'{index}-{mode}'
                root=directory/name
                r=waited([sys.executable,'-B',here,'worker',str(root),mode],directory/f'{name}-wait4.json')
                children.append(r)
                if r['exit']!=0:raise RuntimeError('phase worker failed; preserve partial data')
                replicas.append(json.loads((root/'result.json').read_text()));usage[mode]+=r['cpu_ns']
            results[mode]=dict(replicas[0])
            if SCALE:
                for key in ('frames','active_rows','shape','metadata_shape','semantic_sha256','period_wait_seconds','closed_rows','closed_admitted'):
                    if replicas[0][key]!=replicas[1][key]:raise RuntimeError('replica completeness changed')
                for key in ('bytes','sampler_thread_cpu_ns'):
                    results[mode][key]=sum(x[key]for x in replicas)
        for key in ('frames','active_rows','shape','metadata_shape','semantic_sha256','period_wait_seconds','closed_rows','closed_admitted'):
            if any(results['off'][key]!=results[mode][key]for mode in order):raise RuntimeError('profiling changed data completeness or admission')
        if proof or SCALE:
            pairs.append(dict(pair=index,order=order,full_off_ns=usage['off'],cached_full_ns=usage['cached'],
                full_cached_saving_ns=usage['off']-usage['cached'],
                cached_sampler_saving_ns=results['off']['sampler_thread_cpu_ns']-results['cached']['sampler_thread_cpu_ns'],
                bytes_off=results['off']['bytes'],bytes_cached=results['cached']['bytes']))
            continue
        pairs.append(dict(cached_full_ns=usage['cached'],full_cached_saving_ns=usage['off']-usage['cached'],
            cached_sampler_saving_ns=results['off']['sampler_thread_cpu_ns']-results['cached']['sampler_thread_cpu_ns'],
            bytes_cached=results['cached']['bytes'],interval_cached=results['cached']['interval_median_ns'],
            pair=index,order=order,full_off_ns=usage['off'],full_on_ns=usage['on'],full_meter_delta_ns=usage['on']-usage['off'],
            sampler_meter_delta_ns=results['on']['sampler_thread_cpu_ns']-results['off']['sampler_thread_cpu_ns'],
            on_phases=results['on']['phases'],unattributed_including_meter_ns=results['on']['unattributed_including_meter_ns'],
            bytes_off=results['off']['bytes'],bytes_on=results['on']['bytes'],
            interval_off=results['off']['interval_median_ns'],interval_on=results['on']['interval_median_ns']))
    if len({x['pid']for x in children})!=(12 if SCALE else 2 if proof else 9):raise RuntimeError('duplicate child receipt')
    save(directory/'comparison.json',dict(pairs=pairs,children=children,child_cpu_ns=sum(x['cpu_ns']for x in children),
        median_full_meter_delta_ns=None if proof or SCALE else statistics.median(p['full_meter_delta_ns']for p in pairs),
        median_full_cached_saving_ns=statistics.median(p['full_cached_saving_ns']for p in pairs),
        frames_per_process=FRAMES, processes_per_arm=2 if SCALE else 1, own_sched_calls=FRAMES*32*(2 if SCALE else 1),
        limitation='fixed 0.1s frames and 32 own sockets per arm; no foreign cache or AWG admission; byte values and scheduling can differ'))


if __name__=='__main__':
    if sys.argv[1]=='worker':worker(Path(sys.argv[2]),sys.argv[3])
    elif sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        if os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('GITHUB_REPOSITORY_ID')!='1467580052':
            raise SystemExit('isolated CI only')
        root=Path(sys.argv[1]);root.mkdir(parents=True)
        r=waited([sys.executable,'-B',__file__,'controller',str(root/'results')],root/'controller-wait4.json')
        if r['exit']!=0:raise SystemExit('phase experiment failed')
        comparison=json.loads((root/'results/comparison.json').read_text());children=comparison['child_cpu_ns']
        if children>r['cpu_ns']:raise RuntimeError('child normalization failed')
        save(root/'full-cpu.json',dict(total_ns=r['cpu_ns'],children_subset_ns=children,controller_self_ns=r['cpu_ns']-children,
            boundary='exact wait4 through controller and every experimental worker exit; GNU time outside is inclusive and overlaps'))
