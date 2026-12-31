"""CI-only resource phase profiling; counters never select the working observer."""
import json
import os
from pathlib import Path
import sys
import threading
import time
from sampler_checks import save, waited


class Meter:
    """Exclusive thread CPU removes entire nested wrapper intervals, including meters."""
    def __init__(self):self.local=threading.local();self.rows={};self.restore=[]
    def wrap(self,name,function):
        def measured(*args,**kwargs):
            entered=time.thread_time_ns();stack=getattr(self.local,'stack',None)
            if stack is None:stack=self.local.stack=[]
            frame=[0];stack.append(frame);start=time.thread_time_ns()
            try:return function(*args,**kwargs)
            finally:
                end=time.thread_time_ns();stack.pop();inclusive=end-start;exclusive=inclusive-frame[0]
                if exclusive<0:raise RuntimeError('resource phase overlap')
                label='fresh_path_stat' if name=='starttime' and getattr(self.local,'fresh_path',False) else name
                key=getattr(self.local,'stage','lifetime')+'/'+label
                row=self.rows.setdefault(key,dict(calls=0,inclusive_ns=0,exclusive_ns=0,meter_ns=0))
                row['calls']+=1;row['inclusive_ns']+=inclusive;row['exclusive_ns']+=exclusive
                elapsed=time.thread_time_ns()-entered;row['meter_ns']+=elapsed-inclusive
                if stack:stack[-1][0]+=elapsed
        return measured
    def patch(self,obj,key,name):
        original=getattr(obj,key);self.restore.append((obj,key,original));setattr(obj,key,self.wrap(name,original))
    def staged(self,stage,function):
        def called(*args,**kwargs):
            old=getattr(self.local,'stage','lifetime');self.local.stage=stage
            try:return function(*args,**kwargs)
            finally:self.local.stage=old
        return called
    def fresh(self,function):
        measured=self.wrap('fresh_path_map',function)
        def called(*args,**kwargs):
            old=getattr(self.local,'fresh_path',False);self.local.fresh_path=True
            try:return measured(*args,**kwargs)
            finally:self.local.fresh_path=old
        return called
    def install(self,observer,module):
        self.patch(module,'stat','starttime');self.patch(module,'read','sched_raw')
        self.patch(observer,'sched','schedstat');self.patch(observer,'resources','resource_rows')
        self.patch(observer,'namespace_tcp','namespace_parent');self.patch(observer,'metadata','metadata')
        self.patch(observer.CPU,'snapshot','cpu_snapshot');self.patch(json,'dumps','encoding')
        self.patch(observer,'finish','finish')
        from namespace_collector import Collector
        self.patch(Collector,'close','closing')
        for key,stage in [('sampling_loop','periodic'),('checkpoint','checkpoint')]:
            original=getattr(observer,key);self.restore.append((observer,key,original))
            setattr(observer,key,self.staged(stage,self.wrap('entry',original)))
        # Materialize lazy traversal inside the timed call; values/order stay unchanged.
        for key in ('iterdir','glob'):
            original=getattr(Path,key)
            def traversal(path,*args,_original=original,**kwargs):return iter(list(_original(path,*args,**kwargs)))
            self.restore.append((Path,key,original));setattr(Path,key,self.wrap('discovery',traversal))
        import os
        self.patch(os,'close','closing')
        original_open=Path.open;meter=self
        class Output:
            def __init__(self,f):self.f=f
            def __enter__(self):self.f.__enter__();return self
            def __exit__(self,*args):return meter.wrap('write_flush',self.f.__exit__)(*args)
            def write(self,*args):return meter.wrap('write_flush',self.f.write)(*args)
            def flush(self):return meter.wrap('write_flush',self.f.flush)()
        def opened(path,*args,**kwargs):
            f=original_open(path,*args,**kwargs)
            mode=args[0] if args else kwargs.get('mode','r')
            return Output(f)if path.suffix=='.jsonl' and mode in ('w','a','x')else f
        self.restore.append((Path,'open',original_open));Path.open=opened
        self.patch(Path,'write_text','write_flush');self.patch(Path,'replace','write_flush')
    def close(self):
        for obj,key,original in reversed(self.restore):setattr(obj,key,original)


def controller(root):
    root.mkdir(parents=True);here=str(Path(__file__).with_name('dynamic_cost.py').resolve());receipts=[];groups=[]
    orders=[('off-plain','cached-plain','off-meter','cached-meter'),('cached-meter','off-meter','cached-plain','off-plain')]
    for pair,order in enumerate(orders):
        result={};cpu={};shape=None
        for variant in order:
            mode,measure=variant.split('-');name=f'{pair}-{variant}';d=root/name
            argv=[sys.executable,'-B',here,'resource',str(d),mode,measure]
            selected_statfd=mode=='cached' and os.environ.get('KEENPROXY_PROFILE_STATFD')=='1'
            if selected_statfd:argv.append('statfd')
            w=waited(argv,root/(name+'-wait4.json'));receipts.append(w)
            if w['exit']!=0:raise RuntimeError('resource profiling worker failed; keep partial evidence')
            e=json.loads((d/'result.json').read_text());frames=[json.loads(x)for x in(d/'data/resources.jsonl').read_text().splitlines()]
            signature=dict(frames=len(frames),membership=[len(x['tasks'])for x in frames],fields=sorted({tuple(sorted(x))for f in frames for x in f['tasks']}),cgroup=sorted(frames[0]['cgroup']),reads=e['sampling_reads'])
            if shape is None:shape=signature
            elif shape!=signature:raise RuntimeError('phase counters changed completeness or fields')
            profile=json.loads((d/'phases.json').read_text())
            if len(e['proof'])!=425 or len(e['proof'][-1]['expected'])!=33:raise RuntimeError('final task checkpoint incomplete')
            if mode=='cached':
                closes=json.loads((d/'closed-fds.json').read_text())
                if len(closes)!=65 or any(x['after_close']['error']['errno']!=9 or x['after_close']['admitted']for x in closes):raise RuntimeError('descriptor closure incomplete')
                if len(e['retired'])!=32 or len(e['after_exit'])!=33 or any(x['raw']['admitted']for x in e['retired']+e['after_exit']):raise RuntimeError('stale task data admitted')
            final=json.loads((d/'data/resources-final.json').read_text())
            for q,f in zip(e['proof'],frames+[final]):
                if not(q['refresh_started_ns']<=q['refresh_finished_ns']<=f['at_ns']<=f['finished_ns']<=q['fresh_started_ns']<=q['fresh_finished_ns']):raise RuntimeError('fresh path check chronology invalid')
            if selected_statfd:
                life=json.loads((d/'stat-lifetime.json').read_text())
                if len(life['registered'])!=65 or len(life['closed'])!=65 or len(life['after_exit'])!=33:raise RuntimeError('stat lifetime incomplete')
                if any(q['held_starttimes']!=q['starttimes']for q in e['proof']):raise RuntimeError('held identity differs from fresh path')
                if any(x['admitted']or x['raw_after_close']['error']['errno']!=9 for x in life['closed']):raise RuntimeError('stat close proof incomplete')
            if measure=='meter':
                rows=profile['rows']
                if rows['periodic/schedstat']['calls']!=11784 or rows['checkpoint/schedstat']['calls']!=33:raise RuntimeError('sched phase counts differ')
                if rows['checkpoint/entry']['calls']!=1:raise RuntimeError('final checkpoint phase missing')
                if rows['periodic/fresh_path_stat']['calls']!=11784 or rows['checkpoint/fresh_path_stat']['calls']!=33:raise RuntimeError('fresh identity phase counts differ')
                child=e['child_wait4']['cpu_ns'];collector=e['exclusive_cpu']['child_cpu_ns']
                if sum(x['exclusive_ns']for x in rows.values())>w['cpu_ns']-child-collector:raise RuntimeError('exclusive phases overlap process usage')
            elif profile['rows']:raise RuntimeError('disabled phase counters have data')
            result[variant]=dict(full_ns=w['cpu_ns'],profile=profile,bytes=e['bytes'],statfd=selected_statfd);cpu[variant]=w['cpu_ns']
        groups.append(dict(pair=pair,order=order,variants=result,plain_saving_ns=cpu['off-plain']-cpu['cached-plain'],meter_saving_ns=cpu['off-meter']-cpu['cached-meter'],off_meter_cost_ns=cpu['off-meter']-cpu['off-plain'],cached_meter_cost_ns=cpu['cached-meter']-cpu['cached-plain']))
    save(root/'comparison.json',dict(groups=groups,worker_subsets_ns=sum(w['cpu_ns']for w in receipts),receipts=receipts,limitation='resource-only profiling; no prior experiment savings added; phase cost is not demonstrated saving'))


if __name__=='__main__':
    import os
    if sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        if os.environ.get('GITHUB_ACTIONS')!='true'or os.environ.get('GITHUB_REPOSITORY_ID')!='1467580052':raise SystemExit('isolated CI only')
        root=Path(sys.argv[1]);root.mkdir(parents=True)
        w=waited([sys.executable,'-B',__file__,'controller',str(root/'results')],root/'controller-wait4.json')
        if w['exit']!=0:raise SystemExit('resource phase profiling failed')
        c=json.loads((root/'results/comparison.json').read_text());subset=c['worker_subsets_ns']
        if subset>w['cpu_ns']:raise RuntimeError('overlapping process usage')
        save(root/'full-cpu.json',dict(total_ns=w['cpu_ns'],worker_subsets_ns=subset,controller_own_ns=w['cpu_ns']-subset))
