"""One live A/B/B/A producer comparison; no AWG, retries or padded window."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import statistics
import subprocess
import sys

import common
import run_awg
from common import admission,save
from selected_contract import prepare
from journal_probe import waited
from observer_cpu import Accounting
from live_producer import restore
from timeout_binding_probe import bindings,coverage,independent
from backpressure_contract import check as original_case
from observation_quality import observation_quality,selected_coverage,load_selected
from prepare_selection_probe import archive
from journal_probe import replay,ARTIFACT,SIZE,DIGEST,SOURCE_RUN
from direct_journal import HEADER,FOOTER,FRAME,LIMIT,need


class Tracked:
    """Record host helper waits after import; outer wait4 also encloses imports."""
    def __init__(self):self.ledger=Accounting();self.commands=[]
    def __getattr__(self,name):return getattr(subprocess,name)
    def Popen(self,args,**kwargs):
        child=self.ledger.spawn(args,**kwargs);self.commands.append(dict(pid=child.pid,argv=list(args)));return child
    def run(self,args,check=False,timeout=None,**kwargs):
        with self.Popen(args,**kwargs)as child:
            try:out,err=child.communicate(timeout=timeout)
            except BaseException:
                child.kill();child.wait();raise
            result=subprocess.CompletedProcess(args,child.returncode,out,err)
            if check:result.check_returncode()
            return result
    def check_output(self,args,**kwargs):
        return self.run(args,check=True,stdout=subprocess.PIPE,**kwargs).stdout


def prepared(root,mode):
    fixture,manifest=prepare(root)
    for name in('direct_journal.py','live_producer.py'):
        shutil.copyfile(Path(__file__).with_name(name),fixture/name)
        manifest['files'][name]=hashlib.sha256((fixture/name).read_bytes()).hexdigest()
    wrapper=(fixture/'ci_observer.py').read_text()
    need(wrapper.count('install(_base)')==1,'prepared-install-site')
    wrapper=wrapper.replace('install(_base)','from live_producer import Producer\ninstall(_base,producer=Producer(_base,"'+mode+'"))',1)
    (fixture/'ci_observer.py').write_text(wrapper)
    manifest['files']['ci_observer.py']=hashlib.sha256(wrapper.encode()).hexdigest()
    save(fixture/'selected-manifest.json',manifest);save(root/'prepared-manifest.json',manifest)
    return fixture,manifest


def stream_role(role,value,entries,bank):
    """Validate this role even when another role cannot be decoded."""
    tcp={e['value']['tcp']['producer_collection_id']:e['value']for e in entries if e['event']=='tcp'}
    all_tcp=[e for e in entries if e['event']=='tcp']
    need(len(tcp)==len(all_tcp),'duplicate-source-collection')
    fresh_list=[e['value']['receipt']for e in entries if e['event']=='fresh']
    fresh={x['producer_fresh_id']:x for x in fresh_list};need(len(fresh)==len(fresh_list),'duplicate-source-fresh-id')
    held={e['value']['producer_sched_id']:e['value']for e in entries if e['event']=='held-read'}
    verified=0
    proof_ids=[q['producer_sample_id']for q in value['proof']]
    frame_ids=[f['producer_sample_id']for f in value['sample_frames']]
    need(len(proof_ids)==len(set(proof_ids))and len(frame_ids)==len(set(frame_ids))and set(proof_ids)==set(frame_ids),'sample-source-membership')
    callbacks={e['value']['callback_id']:e['value']for e in entries if e['event']=='callback-result'}
    registrations={e['value']['record']['producer_registration_id']:e['value']['record']for e in entries if e['event']=='registration'}
    fd_events=[e for e in entries if e['event']=='fd']
    for generation,reg in registrations.items():
        for held_fd in reg['held']:
            opened=[e for e in fd_events if e['value']['operation']=='held-open'and e['value'].get('producer_registration_id')==generation and e['value']['fd']==held_fd['fd']]
            closed=[e for e in fd_events if e['value']['operation']=='held-close'and e['value'].get('producer_registration_id')==generation and e['value']['fd']==held_fd['fd']]
            need(len(opened)==len(closed)==1,'held-generation-open-close')
            need(opened[0]['value']['owner_pid']==closed[0]['value']['owner_pid']==held_fd['owner_pid'],'held-generation-owner')
            need(reg['started_ns']<=opened[0]['at_ns']<=reg['finished_ns']<closed[0]['at_ns'],'held-generation-lifetime')
            retired=[r for r in value['closed']if r.get('producer_registration_id')==generation and r['fd']==held_fd['fd']]
            need(len(retired)==1 and retired[0]['errno']==9 and closed[0]['at_ns']<=retired[0]['at_ns'],'held-generation-retirement')
    for proof in value['proof']:
        for identity in proof['identities']:
            receipt=identity['fresh_read'];need(fresh.get(receipt['producer_fresh_id'])==receipt,'sample-fresh-source-occurrence')
            context=receipt['producer_context'];need(context['phase']=='post-sample'and context['sample_id']==proof['producer_sample_id']==identity['producer_sample_id'],'sample-fresh-context')
            sched=held.get(identity['producer_sched_id']);need(sched is not None and sched['sample_id']==proof['producer_sample_id'],'sample-held-read-context')
            need((sched['pid'],sched['tid'])==(identity['pid'],identity['tid']),'sample-held-read-owner')
            need(sched.get('result')==identity['schedstat_before_validation'],'sample-held-read-value')
            verified+=1
    for record in value.get('bound_callbacks',[]):
        captured=tcp.get(record['tcp'].get('producer_collection_id'))
        need(captured is not None and captured['tcp']==record['tcp'],'callback-tcp-source')
        need(captured['tid']==record['tid']and captured['owner_pid']==record['task_identity']['pid'],'callback-tcp-owner')
        source=callbacks[captured['callback_id']];need(source['kind']==record['event']and all(source['row'][k]==record[k]for k in('cid','op','local','peer','tid')),'callback-operation-source')
        proof=next(b for b in value['exact_bindings']if b['id']==record['binding_id'])
        generation=record['task_identity']['producer_registration_id'];need(registrations.get(generation)==proof['registration'],'callback-registration-source')
        receipt=proof['fresh'];need(fresh.get(receipt['producer_fresh_id'])==receipt,'callback-fresh-source-occurrence')
        need(receipt['producer_context']['collection_id']==record['tcp']['producer_collection_id']and receipt['producer_context']['callback_id']==captured['callback_id'],'callback-fresh-context')
    # Each commit hashes the exact original frame including its newline.
    lines=(bank/(role+'.jsonl')).read_bytes().splitlines(keepends=True)
    encoded_frames=[e['value']for e in entries if e['event']=='frame-value']
    indexed={x['sample_id']:x for x in encoded_frames};need(len(indexed)==len(encoded_frames),'duplicate-frame-encoding')
    commits=[e['value']for e in entries if e['event']=='frame-commit']
    written=[x for x in commits if x['written']]
    need(len(written)==len(lines),'raw-frame-commit-count');offset=0
    for receipt,line in zip(written,lines):
        need(receipt['offset']==offset and receipt['bytes']==len(line)and receipt['sha256']==hashlib.sha256(line).hexdigest(),'raw-frame-commit-bytes')
        frame=json.loads(line);need(receipt['sample_at_ns']==frame['at_ns'],'raw-frame-commit-sample')
        descriptor=indexed[frame['producer_sample_id']];need(descriptor['bytes']==len(line)-1 and descriptor['sha256']==hashlib.sha256(line[:-1]).hexdigest(),'frame-encoding-source');offset+=len(line)
    checkpoint_commits=[e['value']for e in entries if e['event']=='checkpoint-commit']
    for receipt in checkpoint_commits:
        need('error'not in receipt,'checkpoint-commit-error')
        if receipt.get('skipped'):continue
        raw=(bank/(role+'-'+receipt['name']+'.json')).read_bytes()
        need(len(raw)==receipt['bytes']and hashlib.sha256(raw).hexdigest()==receipt['sha256'],'checkpoint-commit-bytes')
        frame=json.loads(raw);need(frame['at_ns']==receipt['sample_at_ns'],'checkpoint-commit-sample')
        descriptor=indexed[frame['producer_sample_id']];need(descriptor['bytes']==len(raw)and descriptor['sha256']==hashlib.sha256(raw).hexdigest(),'checkpoint-encoding-source')
    cuts=[e['value']['json']for e in entries if e['event']=='metadata-cut']
    need(cuts and cuts[-1].encode()==(bank/(role+'-summary.json')).read_bytes(),'final-metadata-cut-source')
    return dict(source_tcp_collections=len(tcp),all_fresh_calls=len(fresh),sample_read_associations=verified,
        callback_bindings=len(value.get('bound_callbacks',[])),frame_commits=commits,checkpoint_commits=checkpoint_commits,sample_count=len(lines),errors=[])


def stream_checks(values,streams,bank):
    result={}
    for role in('echo','client','resources'):
        try:
            need(role in values,'role-restoration-unavailable')
            result[role]=dict(ok=True,value=stream_role(role,values[role],streams[role],bank))
        except Exception as exc:result[role]=dict(ok=False,reason=type(exc).__name__+': '+str(exc))
    return dict(ok=all(v['ok']for v in result.values()),roles=result,
        limitation='sequential source facts; no borrowed identities or universal race guarantee')


def historical(root):
    data=archive(root/'historical-source',ARTIFACT,SIZE,DIGEST,SOURCE_RUN)
    metadata=json.loads((root/'historical-source/api.json').read_text())
    need(metadata['workflow_run']['head_sha']=='0da38b63349b18c6fbdaed2311126eb9ac920d95','historical-source-sha')
    values=load_selected(data/'timeout-binding/experiment/results/observer')
    return replay(data,values)


def finish_manager(control,process,tracker):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as channel:
        channel.settimeout(5);channel.connect(str(control/'socket'))
        channel.sendall(b'{"command":"finish"}\n');need(channel.recv(64)==b'closing\n','controller-finish-ack')
    need(process.wait()==0,'controller-exit')
    row=next(c for c in tracker.ledger.children if c['pid']==process.pid)
    result=dict(pid=process.pid,status=row['status'],inclusive_cpu_ns=row['user_ns']+row['system_ns'],finished_ns=row['reaped_ns'])
    (control/'socket').unlink(missing_ok=True);save(control/'external.json',result);return result


def external_binding(root,values,manifest):
    roles={}
    for role,value in values.items():
        mapping=json.loads((root/'control'/(role+'-mapping.json')).read_text())
        meta=json.loads((root/'results/observer'/(role+'-producer.json')).read_text())['source']
        need(meta['pid']==value['process_id']==mapping['guest_pid'],'external-role-pid')
        need(meta['role']==role and meta['case']==os.environ['KEENPROXY_LIVE_CASE'],'external-role-case')
        start=lambda s:int(s.rsplit(')',1)[1].split()[19])
        need(start(meta['stat'])==start(mapping['guest']['stat']),'external-role-starttime')
        need((meta['pidns'],meta['netns'])==(mapping['guest']['pidns'],mapping['guest']['netns']),'external-role-namespace')
        for name,loaded in meta['loaded'].items():
            need(loaded['path']=='/observer/'+name and loaded['sha256']==manifest['files'][name],'actual-producer-import')
        roles[role]=dict(mapping=mapping,producer=meta)
    files={}
    for path in (root/'results').rglob('*'):
        if path.is_file():files[str(path.relative_to(root))]=dict(bytes=path.stat().st_size,sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    return dict(ok=True,roles=roles,files=files,all_hashes_after_role_exit=True)


def controller(root,mode,name):
    root.mkdir(parents=True);os.environ['KEENPROXY_LIVE_CASE']=name;tracker=Tracked()
    common.subprocess=tracker;run_awg.subprocess=tracker
    report=dict(mode=mode,case=name,measurement_errors=[],checks={})
    image='keenproxy-live-journal-'+os.environ['GITHUB_RUN_ID']+'-'+name
    manager=None;cid=None;external=None
    try:
        fixture,manifest=prepared(root/'preparation',mode)
        results=root/'results';results.mkdir();results.chmod(0o777)
        control=root/'control';manager=run_awg.start_control(control)
        with(root/'image-build.log').open('w')as log:
            tracker.run(['docker','build','-t',image,'-f','test/memory/Dockerfile','test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
        cid=tracker.check_output(['docker','create','--network','none','--privileged','--memory','2g','--memory-swap','2g','--cpus','2','--cpuset-cpus','0-1',
            '--label','keenproxy.memory.owner=live-journal-'+os.environ['GITHUB_RUN_ID']+'-'+name,'--entrypoint','python3',
            '-e','GOMEMLIMIT=320MiB','-e','KEENPROXY_OBSERVER_CONTROL=/observer-control','-e','KEENPROXY_EXACT_BINDING=1','-e','KEENPROXY_TIMEOUT_BINDING=1',
            '-e','GITHUB_RUN_ID='+os.environ['GITHUB_RUN_ID'],'-e','GITHUB_RUN_ATTEMPT='+os.environ['GITHUB_RUN_ATTEMPT'],
            '-e','KEENPROXY_LIVE_CASE='+name,
            '-v',str(fixture.resolve())+':/observer:ro','-v',str(results.resolve())+':/results',
            '-v',str(control.resolve())+':/observer-control',image,'-B','/observer/backpressure_worker.py','resources','pause-nohook'],text=True).strip()
        with(root/'workload.log').open('w')as log:
            status=tracker.run(['docker','start','-a',cid],stdout=log,stderr=subprocess.STDOUT).returncode
        save(root/'container.json',json.loads(tracker.check_output(['docker','inspect',cid],text=True)))
        report['original_status']=status
    except Exception as exc:report['measurement_errors'].append(type(exc).__name__+': '+str(exc))
    finally:
        if manager is not None:
            try:external=finish_manager(root/'control',manager,tracker)
            except Exception as exc:report['measurement_errors'].append('control finish: '+str(exc))
        if cid:
            try:tracker.run(['docker','rm','-f',cid],check=True)
            except Exception as exc:report['measurement_errors'].append('container cleanup: '+str(exc))
        tracker.run(['docker','image','rm','-f',image])
    bank=root/'results/observer'
    values=None
    try:
        summaries={r:json.loads((bank/(r+'-summary.json')).read_text())for r in('echo','client','resources')}
        frames=[json.loads(line)for line in(bank/'resources.jsonl').read_text().splitlines()]
        duration=(frames[-1]['finished_ns']-frames[0]['at_ns'])/1e9 if len(frames)>=2 else 0
        accounting=run_awg.final_accounting(run_awg.cpu_evidence(summaries,duration),bank,root/'control',external)
        save(root/'runtime-accounting.json',accounting)
        report['window']=dict(actual_ns=frames[-1]['finished_ns']-frames[0]['at_ns']if len(frames)>=2 else None,actual_seconds=duration,frames=len(frames),intervals_ns=[b['at_ns']-a['at_ns']for a,b in zip(frames,frames[1:])])
        restored_values={}
        def reconstruction():
            v={};a={};e={};errors={}
            for role in('echo','client','resources'):
                try:
                    vr,ar,er=restore(bank,mode,roles=(role,));v.update(vr);a.update(ar);e.update(er)
                except Exception as exc:errors[role]=type(exc).__name__+': '+str(exc)
            restored_values.update(values=v,streams=e)
            return dict(ok=not errors,roles=a,errors=errors)
        restored=independent(root,'restoration',reconstruction)
        if restored['ok']:
            values=restored_values['values'];streams=restored_values['streams']
            if len(values)!=3:report['measurement_errors'].append('partial role restoration')
            independent(root,'external-binding',lambda:external_binding(root,values,manifest))
            independent(root,'stream-checks',lambda:stream_checks(values,streams,bank))
            independent(root,'exact-timeout',lambda:bindings(values['echo']))
            independent(root,'coverage',lambda:coverage(bank,values,manifest))
            independent(root,'selected-coverage',lambda:dict(ok=selected_coverage(values)))
            quality=observation_quality(summaries,frames,accounting,'selected',values)
            save(root/'runtime-quality.json',quality)
            non_cpu=dict(mapped=len(quality['mapped'])==32 and set(quality['mapped'])==set(range(32)),
                frontier_coverage=quality['frontier_coverage'],tuple_coverage=quality['tuple_coverage'],persistent=quality['persistent'],
                client_count=len(summaries['client']['connections'])==32,
                raw_complete=not any(x['cap']or x['errors']for x in summaries.values()),
                cgroup_complete=all(v is not None for f in frames for v in f['cgroup'].values()),
                tasks_present=any(f['tasks']for f in frames),task_complete=all(t['schedstat']is not None for f in frames for t in f['tasks']),
                namespace_pair_count=sum(set(f.get('tcp',{}))=={'daemon','server'}for f in frames)>=2,
                task_ran=any(t['schedstat']and t['schedstat'][0]>0 for f in frames for t in f['tasks']),
                selected=selected_coverage(values))
            save(root/'non-cpu-criteria.json',dict(derived_exact_conjunction_of_actual_source_checks=non_cpu,
                original_runtime_quality=quality,all_checks_executed_independently=True))
        else:
            report['measurement_errors'].append('restoration unavailable')
        independent(root,'original-case',lambda:original_case(bank,'pause-nohook',accounting))
        sizes={p.name:p.stat().st_size for p in bank.iterdir()if p.is_file()}
        save(root/'sizes.json',dict(files=sizes,within_cap=all(x<=LIMIT for x in sizes.values()),
            projection_17811_is_not_observed=True,reference_projection_framing_subset_only=HEADER+FOOTER+3*FRAME*17811,
            prototype_framing_alone_including_two_final_record_headers=HEADER+FOOTER+2*FRAME+6*FRAME*17811,
            all_other_payloads_and_record_headers_unbounded_before_actual_counts=True))
        report['files_within_cap']=all(x<=LIMIT for x in sizes.values())
        report['original_workload']=json.loads((root/'results/workload-verdict.json').read_text())
        report['echo_outcomes']=[x['outcome']for x in json.loads((root/'results/echo-verdict.json').read_text())['results']]
    except Exception as exc:report['measurement_errors'].append('analysis: '+type(exc).__name__+': '+str(exc))
    independent(root,'historical-refusals',lambda:historical(root))
    # This ledger is a decomposition only. Its CPU is already inside Q wait4.
    tracker.ledger.close();child_ledger=tracker.ledger.snapshot()
    report['host_children_complete']=child_ledger['complete']
    save(root/'host-children.json',dict(commands=tracker.commands,receipt=child_ledger,
        accounting='decomposition only; self is not measured by this ledger; all Q/import/self/child CPU is inside external Q wait4'))
    if (root/'container.json').exists():report['image_id']=json.loads((root/'container.json').read_text())[0]['Image']
    if values:report['python']={role:json.loads((bank/(role+'-producer.json')).read_text())['source']['python']for role in values}
    save(root/'case.json',report)


def finish(root,receipt):
    """Add Q's preparation/validation/final tail once, after external exit."""
    exp=root/'experiment';report=json.loads((exp/'case.json').read_text());checks={}
    for name in('restoration','external-binding','stream-checks','exact-timeout','coverage','selected-coverage','original-case','historical-refusals'):
        p=exp/(name+'.json');checks[name]=json.loads(p.read_text())if p.exists()else dict(ok=False,reason='not-executed')
    path=exp/'runtime-accounting.json';accounting=json.loads(path.read_text())if path.exists()else dict(complete=False,errors=['runtime accounting absent'])
    complete=accounting['complete']and receipt['exit']==0 and report.get('host_children_complete',False)
    external=accounting.get('raw_controller_external',{});extra=receipt['cpu_ns']-external.get('inclusive_cpu_ns',receipt['cpu_ns']+1)
    complete=complete and extra>=0
    total_ns=(sum(r['observer_cpu_ns']for r in accounting['full_role_receipts'].values())+accounting['controller_cpu_ns']+extra)if complete else None
    total=total_ns/1e9 if complete else None
    window_ns=report.get('window',{}).get('actual_ns')
    span=accounting.get('duration_seconds',0);budget=.1*span if span>0 else None
    passed=all(x.get('ok')and (x.get('value',{}).get('ok',True)if isinstance(x.get('value',{}),dict)else True)for x in checks.values())
    criteria_path=exp/'non-cpu-criteria.json'
    criteria=json.loads(criteria_path.read_text())if criteria_path.exists()else None
    non_cpu=criteria['derived_exact_conjunction_of_actual_source_checks']if criteria else {}
    quality=dict(quality=bool(non_cpu and all(non_cpu.values())and complete and span>0 and 10*total_ns<=window_ns),
        non_cpu_criteria=non_cpu,full_cpu_gate=bool(complete and span>0 and 10*total_ns<=window_ns))
    rss_ok=receipt.get('maximum_rss_kib',384*1024+1)<=384*1024
    trace_rss={}
    for role in('echo','client','resources'):
        trace=exp/'control'/(role+'-trace.json')
        if trace.exists():trace_rss[role]=json.loads(trace.read_text()).get('maximum_rss_kib')
    rss_ok=rss_ok and len(trace_rss)==3 and all(v is not None and v<=384*1024 for v in trace_rss.values())
    result=dict(case=report['case'],mode=report['mode'],complete=complete,external_case_wait4=receipt,
        nested_controller_cpu_ns=external.get('inclusive_cpu_ns'),case_extra_cpu_ns=extra if extra>=0 else None,
        runtime=accounting,total_cpu_ns=total_ns,total_cpu_seconds=total,actual_window_ns=window_ns,actual_window_seconds=span if span>0 else None,
        two_core_denominator=2*span if span>0 else None,budget_cpu_seconds=budget,
        fraction=total/(2*span)if complete and span>0 else None,margin_cpu_seconds=budget-total if complete and budget is not None else None,
        quality=quality,independent_checks=checks,
        original_workload=report.get('original_workload'),echo_outcomes=report.get('echo_outcomes'),image_id=report.get('image_id'),python=report.get('python'),
        rss_complete_and_within_limit=rss_ok,role_peak_rss_kib=trace_rss,go_limit_mib=320,go_daemon_exercised=False,
        facts_complete=bool(passed and not report['measurement_errors']),
        admitted=bool(complete and rss_ok and passed and not report['measurement_errors']and quality['quality']and report.get('files_within_cap')and report.get('original_status')==1),
        limitation='per-case full live work; final outer metrology/report is separately timed, never claimed AWG acceptance')
    save(root/'result.json',result);return result


def main(root):
    admission();need(os.environ.get('KEENPROXY_NO_LOAD')=='1','original AWG load must be forbidden');root.mkdir(parents=True)
    save(root/'preflight.json',dict(population_is_observed_not_maximum=17811,fixed_bytes=HEADER+FOOTER,
        reference_layout_headers_per_write=3,reference_variable_header_bytes=3*FRAME*17811,reference_framing_subset_bytes=HEADER+FOOTER+3*FRAME*17811,
        mandatory_counts_and_end_headers=2*FRAME,reference_framing_with_those_headers=HEADER+FOOTER+2*FRAME+3*FRAME*17811,
        prototype_complete_begin_records=6,prototype_begin_framing_and_end_headers=HEADER+FOOTER+2*FRAME+6*FRAME*17811,
        remaining_payload_and_other_records=LIMIT-(HEADER+FOOTER+3*FRAME*17811),
        expected_experiment_write_begins=33,historical_operation_source_run=52887436523,no_projected_fresh_reads=True,plan=['A','B','B','A']))
    results=[]
    for name,mode in(('ab-a','A'),('ab-b','B'),('ba-b','B'),('ba-a','A')):
        case=root/name;case.mkdir()
        receipt=waited([sys.executable,'-B',__file__,'controller',str(case/'experiment'),mode,name],case/'controller-wait4.json')
        results.append(finish(case,receipt))
    pairs=[]
    for first,last in((results[0],results[1]),(results[3],results[2])):
        comparable=first['complete']and last['complete']and first['facts_complete']and last['facts_complete']and first['original_workload']==last['original_workload']and first['echo_outcomes']==last['echo_outcomes']and first['image_id']==last['image_id']and first['python']==last['python']
        a,b=first['total_cpu_seconds'],last['total_cpu_seconds']
        pairs.append(dict(a=first['case'],b=last['case'],comparable=bool(comparable),
            diagnostic_delta_b_minus_a=b-a if a is not None and b is not None else None,
            actual_windows=[first['actual_window_seconds'],last['actual_window_seconds']],
            b_fraction_at_a_window=b/(2*first['actual_window_seconds'])if b is not None and first['actual_window_seconds']else None,
            admitted_saving_seconds=a-b if comparable and first['admitted']and last['admitted']else None))
    def spread(mode):
        xs=[x['total_cpu_seconds']for x in results if x['mode']==mode and x['total_cpu_seconds']is not None]
        return dict(values=xs,count=len(xs),min=min(xs)if xs else None,max=max(xs)if xs else None,spread=max(xs)-min(xs)if xs else None,descriptive_stddev=statistics.pstdev(xs)if xs else None)
    ok=all(x['admitted']for x in results)and all(x['comparable']for x in pairs)
    save(root/'comparison.json',dict(admitted=ok,pairs=pairs,spread={m:spread(m)for m in('A','B')},
        each_case_must_pass=True,conditional_old_capacity_is_not_a_gate=True,not_awg_acceptance=True))
    if not ok:raise SystemExit('live comparison not admitted; all independent facts and budget refusals retained')


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='controller':controller(Path(sys.argv[2]),sys.argv[3],sys.argv[4])
    else:main(Path(sys.argv[1]))
