"""One unchanged pause-nohook workload; independently report every admission gate."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys

from active_binding import check,check_timeout_pair,check_timeout_bank
from backpressure_contract import check as check_original_case
from common import admission,save
from observation_quality import observation_quality,selected_coverage,load_selected
from run_awg import start_control,finish_control,cpu_evidence,final_accounting
from sampler_checks import waited
from selected_contract import prepare
from write_frontier import classify


def independent(root,name,operation):
    """Retain this decision even when an unrelated admission predicate fails."""
    try:
        value=operation();result=dict(ok=True,value=value)
    except Exception as exc:
        result=dict(ok=False,reason=type(exc).__name__+': '+str(exc))
    save(root/(name+'.json'),result)
    return result


def bindings(echo):
    records=echo['bound_callbacks'];proofs={b['id']:b for b in echo['exact_bindings']}
    closes={x['cid']:dict(x,held_retirements=echo['closed'])for x in echo['events']if x['event']=='close'}
    decisions=[]
    for active in records:
        ok,reason=check(active,proofs.get(active.get('binding_id'),{}),closes.get(active['cid'],{}))
        decisions.append(dict(cid=active['cid'],op=active['op'],event=active['event'],ok=ok,reason=reason,source='original'))
    timeouts=[x for x in records if x['event']=='timeout'];begins=[x for x in records if x['event']=='begin']
    if len(timeouts)!=1:return dict(ok=False,reason='expected-one-original-timeout',decisions=decisions)
    timeout=timeouts[0];same=[x for x in begins if (x['cid'],x['op'])==(timeout['cid'],timeout['op'])]
    if len(same)!=1:return dict(ok=False,reason='missing-unique-current-begin',decisions=decisions)
    begin=same[0];close=closes[timeout['cid']]
    ok,reason=check_timeout_pair(begin,timeout,proofs,close)
    decisions.append(dict(control='original-pair',ok=ok,reason=reason,source='original'))
    if not all(x['ok']for x in decisions):return dict(ok=False,reason='original-binding-or-pair-rejected; derived controls unavailable',decisions=decisions)
    previous=[x for x in begins if x['cid']==begin['cid']and x['op']<begin['op']]
    if len(previous)!=1:return dict(ok=False,reason='missing-completed-prior-write',decisions=decisions)
    # Every control starts from the retained, independently checked original.
    for name in ('previous-operation','foreign','closed','unstable','missing','stale','previous-snapshot'):
        b=copy.deepcopy(begin);t=copy.deepcopy(timeout);p=copy.deepcopy(proofs)
        if name=='previous-operation':b=copy.deepcopy(previous[0])
        elif name=='foreign':t['binding_id']=next(x['binding_id']for x in begins if x['cid']!=begin['cid'])
        elif name=='closed':t['tcp']['state']=t['tcp']['state_after']=7
        elif name=='unstable':t['eligible']=False
        elif name=='missing':p.pop(t['binding_id'],None)
        elif name=='stale':p[t['binding_id']]['fresh']['at_ns']=t['tcp']['snapshot_begin_ns']-1
        else:p[t['binding_id']]=copy.deepcopy(proofs[previous[0]['binding_id']])
        accepted,why=check_timeout_pair(b,t,p,close)
        decisions.append(dict(control=name,ok=accepted,reason=why,source='derived-copy'))
    frontier=begin['write_frontier'];tcp=copy.deepcopy(timeout['tcp']);old=None
    if frontier['tcp']['ack_upper']<frontier['frontier']:
        ack=frontier['tcp']['ack_upper']+1
        tcp.update(bytes_acked=ack,ack_upper=ack,send_q=frontier['frontier']-ack)
        old=classify(frontier,tcp,begin['cid'],begin['op'],begin['local'],begin['peer'],True)
    derived=[x for x in decisions if x['source']=='derived-copy']
    return dict(ok=check_timeout_bank(echo)and all(x['ok']for x in decisions if x['source']=='original')and
        len(derived)==7 and all(not x['ok']for x in derived)and old is not None and old['kind']=='old-queue-only',
        decisions=decisions,derived_old_queue=old,begin_id=begin.get('binding_id'),timeout_id=timeout.get('binding_id'),
        failed_operation=timeout['op'],previous_operation=previous[0]['op'],
        actual_attribution=classify(frontier,timeout['tcp'],begin['cid'],begin['op'],begin['local'],begin['peer'],True),
        limitation='old-queue mutation is derived; original pair uses two sequential real captures, never simultaneous')


def coverage(bank,values,manifest):
    findings={};errors=[]
    for role,value in values.items():
        match=value['variant']==manifest and value['loaded']['base_sha256']==manifest['files']['observer_base.py']and value['loaded']['adapter_sha256']==manifest['files']['selected_adapter.py']
        if not match:errors.append(role+' prepared-runtime-mismatch')
        findings[role]=dict(runtime_matches=match,loaded=value['loaded'],process_id=value['process_id'],targets=value['targets'],
            periodic_proofs=len(value['proof']),incomplete_identities=[dict(sample_at_ns=q['sample_at_ns'],identity=i)
                for q in value['proof']for i in q['identities']if not i['complete']],
            held_close_count=len(value['closed']),held_close_ok=all(x['errno']==9 for x in value['closed']))
        if not findings[role]['held_close_ok']:errors.append(role+' held-close')
    for role in ('echo','client'):
        value=values[role];closes=[x for x in value['events']if x['event']=='close'];by_cid={x['cid']:x for x in closes}
        findings[role]['client_or_echo_closes']=len(closes)
        if len(closes)!=32 or len(by_cid)!=32 or any(x['eligible']for x in closes):errors.append(role+' close-coverage')
        rows_after_close=[dict(frame_at_ns=f['at_ns'],cid=r['cid'])for f in value['sample_frames']for r in f['rows']
                          if r['cid']not in by_cid or f['at_ns']>=by_cid[r['cid']]['at_ns']]
        findings[role]['rows_after_close']=rows_after_close
        if rows_after_close:errors.append(role+' rows-after-close')
    verdict=json.loads((bank.parent/'client-verdict.json').read_text())
    closes={x['cid']:x for x in values['client']['events']if x['event']=='close'}
    if any(r['stream']not in closes or closes[r['stream']]['at_ns']>=r['closed_ns']for r in verdict['results']):errors.append('client real close ordering')
    if set(values['resources']['targets'])!={'daemon','server'}:errors.append('registered-targets')
    else:
        for label,role in [('daemon','client'),('server','echo')]:
            target=values['resources']['targets'][label]
            fields=target['stat'].rsplit(')',1)[1].split()
            if target['pid']!=values[role]['process_id']or int(fields[1])!=values['resources']['process_id']or int(fields[19])!=target['starttime']:errors.append(label+' registration identity')
    ready=json.loads((bank.parent/'client-ready.json').read_text())['tuples']
    summary=json.loads((bank/'echo-summary.json').read_text())
    for row in summary['connections']:
        peer=next(x for x in ready if x['stream']==row['stream'])
        if row['local']!=peer['peer']or row['peer']!=peer['local']:errors.append('peer tuple '+str(row['cid']))
    return dict(ok=not errors,errors=errors,roles=findings,client_tuples=ready,
        selected_coverage=selected_coverage(values),
        limitation='missing or exited tasks remain incomplete; no retry, no borrowed neighboring proof')


def controller(root):
    fixture,manifest=prepare(root)
    image='keenproxy-timeout-binding-'+os.environ['GITHUB_RUN_ID'];results=root/'results';results.mkdir();results.chmod(0o777)
    with(root/'image-build.log').open('w')as log:
        subprocess.run(['docker','build','-t',image,'-f','test/memory/Dockerfile','test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
    control=root/'control';manager=start_control(control);cid=None
    try:
        # The existing worker body, buffers, release, five-second sendall timeout,
        # six-second peer pause and immediate timeout->observe->close are unchanged.
        cid=subprocess.check_output(['docker','create','--network','none','--privileged','--memory','2g','--memory-swap','2g','--cpus','2','--cpuset-cpus','0-1',
            '--label','keenproxy.memory.owner=timeout-binding-'+os.environ['GITHUB_RUN_ID'],'--entrypoint','python3',
            '-e','KEENPROXY_OBSERVER_CONTROL=/observer-control','-e','KEENPROXY_EXACT_BINDING=1','-e','KEENPROXY_TIMEOUT_BINDING=1',
            '-v',str(fixture)+':/observer:ro','-v',str(results)+':/results','-v',str(control)+':/observer-control',image,
            '-B','/observer/backpressure_worker.py','resources','pause-nohook'],text=True).strip()
        with(root/'workload.log').open('w')as log:status=subprocess.run(['docker','start','-a',cid],stdout=log,stderr=subprocess.STDOUT).returncode
        save(root/'container.json',json.loads(subprocess.check_output(['docker','inspect',cid],text=True)))
        save(root/'workload-status.json',dict(exit=status,expected_original_exit=1))
    finally:
        external=finish_control(control,manager)
        if cid:subprocess.run(['docker','rm','-f',cid],check=True)
        subprocess.run(['docker','image','rm','-f',image],check=True)
    bank=results/'observer';values=load_selected(bank)
    summaries={r:json.loads((bank/(r+'-summary.json')).read_text())for r in values}
    frames=[json.loads(l)for l in(bank/'resources.jsonl').read_text().splitlines()]
    span=(frames[-1]['finished_ns']-frames[0]['at_ns'])/1e9 if len(frames)>=2 else 0
    accounting=final_accounting(cpu_evidence(summaries,span),bank,control,external)
    if len(frames)<2:accounting['errors'].append('actual resource window unavailable; no padded duration')
    save(root/'runtime-accounting.json',accounting)
    # Persist all raw data before any adversarial copy or admission decision.
    independent(root,'exact-timeout',lambda:bindings(values['echo']))
    independent(root,'coverage',lambda:coverage(bank,values,manifest))
    independent(root,'original-case',lambda:check_original_case(bank,'pause-nohook',accounting))
    sizes={p.name:p.stat().st_size for p in bank.iterdir()if p.is_file()}
    save(root/'collection-status.json',dict(status_matches=status==1,bytes=sizes,within_cap=all(n<=16*1024**2 for n in sizes.values()),
        sampler_errors={r:s['errors']for r,s in summaries.items()},sampler_caps={r:s['cap']for r,s in summaries.items()},
        original_observer_quality=observation_quality(summaries,frames,accounting,'selected',values)))


def finish(root,receipt):
    """Charge the experimental controller/CLI work too, replacing its nested wait4."""
    experiment=root/'experiment';bank=experiment/'results/observer'
    accounting=json.loads((experiment/'runtime-accounting.json').read_text())
    external=accounting.get('raw_controller_external',{})
    extra=receipt['cpu_ns']-external.get('inclusive_cpu_ns',receipt['cpu_ns']+1)
    if receipt['exit']or extra<0 or not accounting['complete']:
        accounting.update(complete=False,exclusive_cpu_seconds=None,exclusive_fraction_two_cores=None)
        accounting['errors'].append('experiment controller normalization unavailable')
    else:
        accounting['runtime_observer_cpu_seconds']=accounting['exclusive_cpu_seconds']
        accounting['experiment_controller_and_cli_cpu_ns']=extra
        accounting['exclusive_cpu_seconds']+=extra/1e9
        accounting['exclusive_fraction_two_cores']=accounting['exclusive_cpu_seconds']/(2*accounting['duration_seconds'])
    save(root/'accounting.json',accounting)
    values=load_selected(bank);summaries={r:json.loads((bank/(r+'-summary.json')).read_text())for r in values}
    frames=[json.loads(l)for l in(bank/'resources.jsonl').read_text().splitlines()]
    quality=observation_quality(summaries,frames,accounting,'selected',values)
    checks={n:json.loads((experiment/(n+'.json')).read_text())for n in ('exact-timeout','coverage','original-case')}
    collection=json.loads((experiment/'collection-status.json').read_text())
    passing=all(v['ok']and v.get('value',{}).get('ok',True)for v in checks.values())
    accepted=passing and quality['quality']and collection['status_matches']and collection['within_cap']
    budget=.05*2*accounting['duration_seconds']if len(frames)>=2 else None
    save(root/'result.json',dict(independent_checks=checks,quality=quality,overall_observation_accepted=accepted,
        budget_cpu_seconds=budget,cpu_seconds=accounting['exclusive_cpu_seconds'],
        margin_cpu_seconds=budget-accounting['exclusive_cpu_seconds']if budget is not None and accounting['complete']else None,
        all_measured_costs_charged_through_experiment_controller_exit=accounting['complete'],not_awg_acceptance=True,
        launcher_wait_and_final_offline_report_are_separately_recorded_by_gnu_time=True,
        limitation='one existing local pause-nohook schedule; sequential TCP and namespace captures, no guarantee against all reuse/races; full AWG retention is unresolved'))
    return accepted


if __name__=='__main__':
    if sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        admission();root=Path(sys.argv[1]);root.mkdir(parents=True)
        receipt=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'controller-wait4.json')
        if receipt['exit']:raise SystemExit('timeout experiment failed; preserve raw data and external receipt')
        if not finish(root,receipt):raise SystemExit('timeout observation not admitted; independent decisions retained')
