"""CI-only paired stat-FD comparison; no working-observer cache selection."""
import json
import os
from pathlib import Path
import sys
from sampler_checks import save, waited


def controller(root):
    root.mkdir(parents=True);receipts=[];groups=[];worker=str(Path(__file__).with_name('dynamic_cost.py').resolve())
    fresh_compare=os.environ.get('KEENPROXY_FRESH_RAW_COMPARE')=='1'
    orders=[('baseline','statfd','freshraw'),('freshraw','statfd','baseline')]if fresh_compare else[('baseline','cached','statfd'),('statfd','cached','baseline')]
    for pair,order in enumerate(orders):
        costs={};semantic=None
        for mode in order:
            name=f'{pair}-{mode}';d=root/name
            argv=[sys.executable,'-B',worker,'resource',str(d),'off'if mode=='baseline'else'cached','plain']
            if mode in('statfd','freshraw'):argv.append('statfd')
            if mode=='freshraw':argv.append('freshraw')
            w=waited(argv,root/(name+'-wait4.json'));receipts.append(w)
            if w['exit']!=0:raise RuntimeError('stat-FD comparison failed; preserve incomplete evidence')
            e=json.loads((d/'result.json').read_text());frames=[json.loads(x)for x in(d/'data/resources.jsonl').read_text().splitlines()]
            shape=dict(frames=len(frames),membership=[len(x['tasks'])for x in frames],fields=sorted({tuple(sorted(x))for f in frames for x in f['tasks']}),cgroup=sorted(frames[0]['cgroup']),reads=e['sampling_reads'])
            if semantic is None:semantic=shape
            elif semantic!=shape:raise RuntimeError('identity adapter changed data completeness')
            if len(e['proof'])!=425 or len(e['proof'][-1]['expected'])!=33:raise RuntimeError('final checkpoint incomplete')
            if mode!='baseline':
                closes=json.loads((d/'closed-fds.json').read_text())
                if len(closes)!=65 or any(x['after_close']['error']['errno']!=9 or x['after_close']['admitted']for x in closes):raise RuntimeError('sched closure incomplete')
                if any(x['raw']['admitted']for x in e['retired']+e['after_exit']):raise RuntimeError('stale sched data admitted')
            if mode in('statfd','freshraw'):
                life=json.loads((d/'stat-lifetime.json').read_text())
                if len(life['registered'])!=65 or len(life['closed'])!=65 or len(life['after_exit'])!=33:raise RuntimeError('stat lifetime evidence missing')
                for q in e['proof']:
                    if q['held_starttimes']!=q['starttimes']or set(q['stat_fd'])!=set(q['starttimes']):raise RuntimeError('held identity differs from fresh path')
                if any(x['raw_after_close']['error']['errno']!=9 or x['admitted']for x in life['closed']):raise RuntimeError('closed stat FD admitted')
                if any(x['admitted']for x in life['after_exit']):raise RuntimeError('exited stat FD admitted')
            final=json.loads((d/'data/resources-final.json').read_text())
            for q,f in zip(e['proof'],frames+[final]):
                if not(q['refresh_started_ns']<=q['refresh_finished_ns']<=f['at_ns']<=f['finished_ns']<=q['fresh_started_ns']<=q['fresh_finished_ns']):raise RuntimeError('fresh read chronology invalid')
                if mode=='freshraw':
                    for key in ('opened','read','closed'):
                        if q['fresh_io_after'][key]-q['fresh_io_before'][key]!=len(q['expected']):raise RuntimeError('per-sample fresh path count changed')
            if mode=='freshraw' and any(e['fresh_path_io'][k]!=11817 for k in ('opened','read','closed')):raise RuntimeError('fresh FD lifetime incomplete')
            costs[mode]=w['cpu_ns']
        if fresh_compare:
            groups.append(dict(pair=pair,order=order,full_ns=costs,statfd_vs_baseline_saving_ns=costs['baseline']-costs['statfd'],freshraw_vs_baseline_saving_ns=costs['baseline']-costs['freshraw'],freshraw_vs_statfd_saving_ns=costs['statfd']-costs['freshraw']))
        else:
            groups.append(dict(pair=pair,order=order,full_ns=costs,old_cached_saving_ns=costs['baseline']-costs['cached'],statfd_vs_baseline_saving_ns=costs['baseline']-costs['statfd'],statfd_vs_cached_saving_ns=costs['cached']-costs['statfd']))
    save(root/'comparison.json',dict(groups=groups,receipts=receipts,worker_subsets_ns=sum(x['cpu_ns']for x in receipts),limitation='resource-only, empty TCP, barrier membership; no prior gains added or AWG acceptance'))


if __name__=='__main__':
    if sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        if os.environ.get('GITHUB_ACTIONS')!='true'or os.environ.get('GITHUB_REPOSITORY_ID')!='1467580052':raise SystemExit('isolated CI only')
        root=Path(sys.argv[1]);root.mkdir(parents=True)
        w=waited([sys.executable,'-B',__file__,'controller',str(root/'results')],root/'controller-wait4.json')
        if w['exit']!=0:raise SystemExit('stat-FD experiment failed')
        c=json.loads((root/'results/comparison.json').read_text());subset=c['worker_subsets_ns']
        if subset>w['cpu_ns']:raise RuntimeError('overlapping process usage')
        save(root/'full-cpu.json',dict(total_ns=w['cpu_ns'],worker_subsets_ns=subset,controller_own_ns=w['cpu_ns']-subset))
