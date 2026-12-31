"""One new owned local-connection experiment with exact callback proofs."""
import copy
import hashlib
import json
from pathlib import Path
import os
import shutil
import subprocess
import sys

from active_binding import check,check_bank
from common import admission,save
from run_awg import start_control,finish_control,cpu_evidence,final_accounting
from observation_quality import observation_quality,load_selected
from sampler_checks import waited
from selected_contract import prepare


def controller(root):
    fixture,manifest=prepare(root)
    script=Path(__file__).with_name('active_binding_worker.py')
    shutil.copyfile(script,fixture/script.name);manifest['files'][script.name]=hashlib.sha256(script.read_bytes()).hexdigest()
    save(fixture/'selected-manifest.json',manifest);save(root/'prepared-manifest.json',manifest)
    image='keenproxy-binding-'+os.environ['GITHUB_RUN_ID'];results=root/'results';results.mkdir();results.chmod(0o777)
    with(root/'image-build.log').open('w')as log:subprocess.run(['docker','build','-t',image,'-f','test/memory/Dockerfile','test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
    control=root/'control';manager=start_control(control);cid=None
    try:
        cid=subprocess.check_output(['docker','create','--network','none','--privileged','--memory','2g','--memory-swap','2g','--cpus','2','--cpuset-cpus','0-1',
            '--label','keenproxy.memory.owner=exact-binding-'+os.environ['GITHUB_RUN_ID'],'--entrypoint','python3',
            '-e','KEENPROXY_OBSERVER_CONTROL=/observer-control','-e','KEENPROXY_EXACT_BINDING=1',
            '-v',str(fixture)+':/observer:ro','-v',str(results)+':/results','-v',str(control)+':/observer-control',image,'-B','/observer/'+script.name,'resources'],text=True).strip()
        with(root/'workload.log').open('w')as log:status=subprocess.run(['docker','start','-a',cid],stdout=log,stderr=subprocess.STDOUT).returncode
        save(root/'container.json',json.loads(subprocess.check_output(['docker','inspect',cid],text=True)))
    finally:
        external=finish_control(control,manager)
        if cid:subprocess.run(['docker','rm','-f',cid],check=True)
        subprocess.run(['docker','image','rm','-f',image],check=True)
    if status:raise RuntimeError('new local workload failed; preserve raw evidence')
    bank=results/'observer';values={r:json.loads((bank/(r+'-selected.json')).read_text())for r in ('echo','client','resources')}
    for value in values.values():
        if value['variant']!=manifest:raise RuntimeError('prepared runtime mismatch')
    echo=values['echo'];bindings={b['id']:b for b in echo['exact_bindings']};closes={x['cid']:dict(x,held_retirements=echo['closed'])for x in echo['events']if x['event']=='close'}
    save(root/'raw-binding-input.json',dict(echo=echo,closes=closes))
    decisions=[]
    if not check_bank(echo):raise RuntimeError('selected exact subgate failed')
    if len(echo['last_active'])!=32 or len(bindings)!=32:raise RuntimeError('32 exact active bindings unavailable')
    for cid,active in echo['last_active'].items():
        if active['op']!=echo['latest_attempted'][cid]['op']:raise RuntimeError('previous operation substituted')
        binding=bindings[active['binding_id']];closed=closes[active['cid']]
        ok,reason=check(active,binding,closed);decisions.append(dict(cid=cid,control='original',ok=ok,reason=reason))
        if not ok:raise RuntimeError('original exact binding rejected: '+reason)
        for field in ('pid','tid','starttime','fd0','fd1','missing','stale'):
            changed=copy.deepcopy(active)
            if field in ('pid','tid','starttime'):changed['task_identity'][field]+=1
            elif field.startswith('fd'):changed['task_identity']['fds'][int(field[-1])]+=1000
            elif field=='missing':changed.pop('task_identity')
            else:changed['task_identity']['binding_id']='stale-snapshot'
            ok,reason=check(changed,binding,closed);decisions.append(dict(cid=cid,control=field,ok=ok,reason=reason,derived=True))
            if ok:raise RuntimeError('changed identity accepted: '+field)
        foreign=next(b for b in bindings.values()if b['id']!=binding['id'])
        ok,reason=check(active,foreign,closed);decisions.append(dict(cid=cid,control='foreign-snapshot',ok=ok,reason=reason,derived=True))
        if ok:raise RuntimeError('foreign collection accepted')
        for field in ('missing-proof','neighbor-bracket','stale-result'):
            changed=copy.deepcopy(binding)
            if field=='missing-proof':changed={}
            elif field=='neighbor-bracket':changed['snapshot_begin_ns']+=1
            else:changed['fresh']['at_ns']=active['tcp']['snapshot_begin_ns']-1
            ok,reason=check(active,changed,closed);decisions.append(dict(cid=cid,control=field,ok=ok,reason=reason,derived=True))
            if ok:raise RuntimeError('changed collection accepted: '+field)
    save(root/'binding-decisions.json',decisions)
    summaries={r:json.loads((bank/(r+'-summary.json')).read_text())for r in values}
    frames=[json.loads(l)for l in(bank/'resources.jsonl').read_text().splitlines()]
    if len(frames)<2:raise RuntimeError('actual resource window unavailable; no padded duration')
    span=(frames[-1]['finished_ns']-frames[0]['at_ns'])/1e9
    accounting=final_accounting(cpu_evidence(summaries,span),bank,control,external)
    save(root/'accounting.json',accounting)
    full_quality=observation_quality(summaries,frames,accounting,'selected',load_selected(bank))
    save(root/'result.json',dict(binding_pass=True,full_quality=full_quality,accounting=accounting,within_cpu_budget=accounting['complete']and accounting['exclusive_fraction_two_cores']<=.05,
        periodic_identity_complete=all(i['complete']for v in values.values()for q in v['proof']for i in q['identities']),
        sampler_errors={r:summaries[r]['errors']for r in summaries},
        overall_observation_accepted=False,not_awg_acceptance=True,
        limitation='one owned 32-flow schedule; no timeout or independent concurrent close injected; no guarantee against unobserved ID reuse or races'))
    if not accounting['complete']:raise RuntimeError('incomplete full lifetime CPU')
    if any(p.stat().st_size>16*1024**2 for p in bank.iterdir()if p.is_file()):raise RuntimeError('original trace cap exceeded')


if __name__=='__main__':
    if sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        admission();root=Path(sys.argv[1]);root.mkdir(parents=True)
        value=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'controller-wait4.json')
        if value['exit']:raise SystemExit('exact callback experiment failed')
