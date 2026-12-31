"""CI-only real task-birth race with test barriers; no network workload."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time

BASE='1d7c981641788a988fbc8bc7f5b5b041f2de7acc'


def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value,indent=2)+'\n')


def target():
    held=threading.Event();thread=None
    print(json.dumps(dict(pid=os.getpid(),at_ns=time.monotonic_ns())),flush=True)
    for command in sys.stdin:
        if command.strip()=='spawn':
            ready=threading.Event()
            def live():ready.set();held.wait()
            thread=threading.Thread(target=live);thread.start()
            if not ready.wait(5):raise RuntimeError('test thread not ready')
            print(json.dumps(dict(pid=os.getpid(),tid=thread.native_id,at_ns=time.monotonic_ns())),flush=True)
        elif command.strip()=='stop':
            held.set();thread.join(5)
            if thread.is_alive():raise RuntimeError('test thread did not stop')
            print(json.dumps(dict(stopped=True,at_ns=time.monotonic_ns())),flush=True)
        elif command.strip()=='quit':break
    if thread is not None and thread.is_alive():raise RuntimeError('test thread leaked')


def worker(fixture,root,case):
    from observation_quality import frame_identity_coverage
    root.mkdir();sys.path.insert(0,str(fixture))
    children=[];waits=[]
    def ask(child,command):
        child.stdin.write(command+'\n');child.stdin.flush()
        value=child.stdout.readline()
        if not value:raise RuntimeError('test barrier child exited')
        return json.loads(value)
    for unused in range(2):
        p=subprocess.Popen([sys.executable,'-B',__file__,'target'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        first=json.loads(p.stdout.readline());children.append(p)
        if first['pid']!=p.pid:raise RuntimeError('barrier PID mismatch')
    os.environ['KEENPROXY_EXACT_BINDING']='1'
    import observer_base as base
    real_sample=base.sample;state=dict(phase='before',spawned=False,stopped=False,late=None,faults=0)
    log=[];opened=[];byfd={}
    real_open=os.open;real_read=os.pread;real_close=os.close
    def mark(kind,**kw):
        row=dict(event=kind,at_ns=time.monotonic_ns(),owner_pid=os.getpid(),**kw);log.append(row);return row
    def collection():
        state['phase']='collection'
        if not state['spawned']:
            mark('preparation-enumeration-finished',tids=[int(x.name)for x in Path(f'/proc/{children[0].pid}/task').iterdir()])
            state['late']=ask(children[0],'spawn');state['spawned']=True
            mark('late-thread-created',target=state['late'],
                 pidns=os.readlink(f"/proc/{state['late']['pid']}/task/{state['late']['tid']}/ns/pid"),
                 netns=os.readlink(f"/proc/{state['late']['pid']}/task/{state['late']['tid']}/ns/net"))
        row=real_sample()
        mark('actual-collection-finished',frame_at_ns=row['at_ns'],frame_end_ns=row['finished_ns'])
        if case=='disappear'and not state['stopped']:
            mark('stop-before-fresh',response=ask(children[0],'stop'));state['stopped']=True
        state['phase']='post-collection'
        return row
    base.sample=collection
    # Unrelated namespace collection is explicitly unexercised, not fabricated TCP evidence.
    base.namespace_tcp=lambda pid:dict(not_exercised='no-network identity race test',pid=pid)
    import ci_observer as o
    import selected_adapter as adapter
    real_start=adapter.task_start;starts=0
    def generation(pid,tid,receipt=None):
        nonlocal starts
        value=real_start(pid,tid,receipt)
        late=state['late']
        if late and (pid,tid)==(late['pid'],late['tid'])and state['phase']=='collection':
            starts+=1
            if case=='generation'and starts==2:
                state['faults']+=1;mark('derived-generation-return',actual=value,returned=value+1);return value+1
        return value
    adapter.task_start=generation
    def open_fd(path,flags,*args,**kw):
        requested=str(path);actual=requested;late=state['late']
        if late and requested==f"/proc/{late['pid']}/task/{late['tid']}/schedstat" and case=='foreign-fd'and not state['faults']:
            actual=f'/proc/{children[1].pid}/task/{children[1].pid}/schedstat';state['faults']+=1
        fd=real_open(actual,flags,*args,**kw)
        if requested.startswith('/proc/'):
            stat=os.fstat(fd);record=mark('open',fd=fd,requested=requested,actual=os.readlink(f'/proc/self/fd/{fd}'),device=stat.st_dev,inode=stat.st_ino,generation=len(opened))
            opened.append(record);byfd[fd]=record
        return fd
    def read_fd(fd,size,offset):
        record=byfd.get(fd);path=record['requested']if record else None;late=state['late'];raw=real_read(fd,size,offset)
        if late and state['phase']=='collection'and not state['faults']:
            stem=f"/proc/{late['pid']}/task/{late['tid']}/"
            if (case=='short-sched'and path==stem+'schedstat')or(case=='short-stat'and path==stem+'stat'):
                mark('derived-incomplete-read',fd=fd,original_bytes=len(raw),returned_bytes=0);raw=b'';state['faults']+=1
        mark('pread',fd=fd,path=path,generation=record['generation']if record else None,bytes=len(raw),data=raw.decode(errors='replace'))
        return raw
    def close_fd(fd):
        result=real_close(fd)
        if fd in byfd:
            record=byfd.pop(fd);record['closed_ns']=time.monotonic_ns();mark('close',fd=fd,generation=record['generation'])
        return result
    o.OUT=root/'bank';o.OUT.mkdir();o.ROLE='resources'
    frames=[]
    try:
        os.open=open_fd;os.pread=read_fd;os.close=close_fd
        o.track(children[0].pid,children[1].pid)
        frames.append(o.sample())
        if case=='steady':frames.append(o.sample())
        # Disable derived inputs during teardown, but retain the original bad frame/proof.
        adapter.task_start=real_start;state['phase']='teardown';case_saved=case;case='teardown'
        o.finish();o.ROLE=None
    finally:
        os.open=real_open;os.pread=real_read;os.close=real_close;adapter.task_start=real_start
        for index,p in enumerate(children):
            if index==0 and state['spawned']and not state['stopped']:ask(p,'stop');state['stopped']=True
            p.stdin.write('quit\n');p.stdin.flush()
            pid,status,usage=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
            waits.append(dict(pid=pid,status=status,cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),maximum_rss_kib=usage.ru_maxrss))
        save(root/'events.json',log);save(root/'frames.json',frames);save(root/'children-wait4.json',waits);save(root/'test-state.json',state)
    bank=json.loads((o.OUT/'resources-selected.json').read_text())
    final=json.loads((o.OUT/'resources-final.json').read_text());allframes=frames+[final]
    value=dict(bank,sample_frames=allframes)
    accepted=frame_identity_coverage(value)
    first_proof=next(q for q in bank['proof']if q['sample_at_ns']==frames[0]['at_ns'])
    late=state['late'];items=[i for i in first_proof['identities']if (i['pid'],i['tid'])==(late['pid'],late['tid'])]
    if len(items)!=1:raise RuntimeError('late task missing or duplicated in actual collection')
    item=items[0]
    expected=fixture.name=='fixed'and case_saved=='steady'
    if accepted!=expected:raise RuntimeError('unexpected independent frame-identity decision')
    if fixture.name=='baseline':
        if item['complete']or item['registered']is not None or item['schedstat_before_validation']is not None or item['fresh']is None:raise RuntimeError('baseline race not reproduced')
    if expected and (not item['complete']or item['registered']!=item['fresh']or item['schedstat_before_validation']is None):raise RuntimeError('fixed target was not independently bound')
    if case_saved=='disappear'and (item['complete']or item['fresh_read'].get('error',{}).get('errno')!=2 or item['schedstat_before_validation']is None):raise RuntimeError('real disappearance before fresh was not reproduced')
    if case_saved=='short-sched'and (item['complete']or item['schedstat_before_validation']is not None or item['registered']is None or item['fresh']is None):raise RuntimeError('incomplete held read was admitted or untested')
    if case_saved in ('short-stat','generation','foreign-fd')and (item['complete']or item['registered']is not None or item['fresh']is None):raise RuntimeError('registration fault was not strictly rejected')
    if case_saved in ('short-sched','short-stat','generation','foreign-fd')and state['faults']!=1:raise RuntimeError('derived fault did not execute once')
    late_reads=[r for r in log if r['event']=='pread'and r.get('path')==f"/proc/{late['pid']}/task/{late['tid']}/schedstat"]
    if expected and not late_reads:raise RuntimeError('fixed collection did not actually read late task')
    if expected:
        if late_reads[0]['fd']!=item['fd'][0]:raise RuntimeError('collection used a foreign held FD')
        for child in children:
            if sum(r['requested']==f'/proc/{child.pid}/task/{child.pid}/schedstat'for r in opened)!=1:raise RuntimeError('existing task was reopened')
    if any('closed_ns'not in r for r in opened):raise RuntimeError('test left held proc FD open')
    if case_saved=='steady':
        second=next(q for q in bank['proof']if q['sample_at_ns']==frames[1]['at_ns'])
        for i in first_proof['identities']:
            after=next(q for q in second['identities']if (q['pid'],q['tid'])==(i['pid'],i['tid']))
            if i['complete']and(i['fd']!=after['fd']or i['registered']!=after['registered']):raise RuntimeError('existing registration changed')
    save(root/'events.json',log);save(root/'frames.json',allframes);save(root/'children-wait4.json',waits)
    save(root/'result.json',dict(variant=fixture.name,case=case_saved,frame_identity_accepted=accepted,expected=expected,
        narrow_reason='complete-same-frame-identity'if accepted else 'incomplete-same-frame-identity',
        first_late_identity=item,actual_tids=[x['tid']for x in frames[0]['tasks']],
        live_task_birth=True,derived_fault=case_saved not in ('steady','disappear'),
        disappeared_before_fresh=case_saved=='disappear',all_proc_fds_closed=True,
        resource_window_seconds=None,budget_cpu_seconds=None,overall_quality=False,
        source_loaded=o.SELECTED_LOADED,manifest=o.SELECTED_VARIANT,
        limitation='real task/proc collection with test barriers; unrelated namespace/TCP collection explicitly unexercised; no full 32-flow or CPU-budget admission'))


def controller(root):
    from common import admission
    from sampler_checks import waited
    from prepare_selection_probe import archive
    from observation_quality import frame_identity_coverage
    import shutil
    admission();root.mkdir()
    entry=Path(__file__).with_name('run_awg.py')
    prepared=root/'preparation'
    r=waited([sys.executable,'-B',str(entry),'--work',str(prepared),'--collector','selected','--prepare-only'],root/'prepare-wait4.json')
    if r['exit']:raise RuntimeError('real selected preparation failed')
    original=prepared/'source/test/memory';baseline=root/'baseline';fixed=root/'fixed'
    shutil.copytree(original,baseline);shutil.copytree(original,fixed)
    old=subprocess.check_output(['git','show',BASE+':test/release-observation/selected_adapter.py'])
    save(root/'source-identity.json',dict(baseline_sha=BASE,
        baseline_adapter_sha256=hashlib.sha256(old).hexdigest(),
        fixed_adapter_sha256=hashlib.sha256((fixed/'selected_adapter.py').read_bytes()).hexdigest(),
        checker_sha256=hashlib.sha256(Path(__file__).with_name('observation_quality.py').read_bytes()).hexdigest(),
        test_driver_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()))
    (baseline/'selected_adapter.py').write_bytes(old)
    manifest=json.loads((baseline/'selected-manifest.json').read_text());manifest['files']['selected_adapter.py']=hashlib.sha256(old).hexdigest();save(baseline/'selected-manifest.json',manifest)
    receipts=[]
    for fixture,case in [(baseline,'steady')]+[(fixed,c)for c in ('steady','disappear','short-sched','short-stat','generation','foreign-fd')]:
        name=fixture.name+'-'+case
        r=waited([sys.executable,'-B',__file__,'worker',str(fixture.resolve()),str((root/name).resolve()),case],root/(name+'-wait4.json'))
        receipts.append(r)
        if r['exit']:raise RuntimeError('task-birth case failed: '+name)
    source=archive(root/'historical',18339548633,4961205,'f39484ea7d1883db6255fcc9919f4b599248f1672b21c2610b5761661ea27944',52988893303)
    metadata=json.loads((root/'historical/api.json').read_text())
    if metadata['workflow_run']['head_sha']!=BASE:raise RuntimeError('historical source SHA mismatch')
    bank=source/'native-live-selected/experiment/results/observer';oldbank=json.loads((bank/'resources-selected.json').read_text());frame=json.loads((bank/'resources-prepared.json').read_text())
    q=next(q for q in oldbank['proof']if q['sample_at_ns']==967059447720)
    bad=[i for i in q['identities']if not i['complete']]
    view=dict(oldbank,proof=[q],sample_frames=[frame])
    if {(i['pid'],i['tid'])for i in bad}!={(10,t)for t in range(36,41)}or frame_identity_coverage(view):raise RuntimeError('historical incomplete frame was admitted')
    later=[dict(sample_ns=p['sample_at_ns'],pid=i['pid'],tid=i['tid'])for p in oldbank['proof']for i in p['identities']if not i['complete']and i['fresh']is not None and p['sample_at_ns']!=q['sample_at_ns']]
    if later!=[dict(sample_ns=967085985542,pid=16,tid=53)]:raise RuntimeError('historical valid-late-stat provenance changed')
    save(root/'historical-result.json',dict(run=52988893303,sample_ns=q['sample_at_ns'],incomplete=bad,later_valid_stat_without_registration=later,
        correction='first checkpoint has five; the sixth valid-late-stat case is in the next collection',
        frame_identity_accepted=False,unchanged_source_sha256=hashlib.sha256((bank/'resources-selected.json').read_bytes()).hexdigest()))
    save(root/'result.json',dict(cases=7,all_expected=True,historical_still_incomplete=True,
        no_network_load=True,overall_quality=False,resource_window_seconds=None,budget_cpu_seconds=None,
        child_receipts_are_nested_in_controller_not_added_again=True))


if __name__=='__main__':
    mode=sys.argv[1]
    if mode=='target':target()
    elif mode=='worker':worker(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])
    elif mode=='controller':controller(Path(sys.argv[2]))
    else:
        from common import admission
        from sampler_checks import waited
        admission();root=Path(mode);root.mkdir(parents=True)
        receipt=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'external-wait4.json')
        save(root/'accounting.json',dict(complete=receipt['exit']==0,external_inclusive_cpu_ns=receipt['cpu_ns'],
            resource_window_seconds=None,budget_cpu_seconds=None,overall_quality=False,
            scope='whole no-traffic experiment controller and reaped descendants through exit; GNU launcher separate'))
        if receipt['exit']:raise SystemExit('registration race verification failed; source evidence retained')
