"""Two reverse launch-only pairs; mandatory prefix bounds never prove sufficiency."""
import hashlib
import json
from pathlib import Path
import statistics
import sys

import backpressure_contract as pressure
from common import admission,save
from host_prefix_probe import prefix_bound,residual
from run_awg import start_control
from sampler_checks import waited
from selected_contract import prepare,audit_cases

# Orientation only; actual cases must keep their own unchanged denominator.
SOURCE_SPAN_NS=809_594_878
SOURCE_BUDGET_NS=SOURCE_SPAN_NS/10
SITE_ONLY={'site','_sitebuiltins','_distutils_hack'}


def equivalent_runtime(baseline,nosite):
    """Fail closed on changed dependencies, customization, binary or non-site flags."""
    for key in ('executable','executable_sha256','version','prefix','base_prefix','uid','gid','environment'):
        if baseline[key]!=nosite[key]:raise RuntimeError('non-equivalent runtime '+key)
    if baseline['flags']['no_site']!=0 or nosite['flags']['no_site']!=1:raise RuntimeError('wrong launch mode')
    a={k:v for k,v in baseline['flags'].items()if k!='no_site'}
    b={k:v for k,v in nosite['flags'].items()if k!='no_site'}
    if a!=b:raise RuntimeError('other Python flags changed')
    # Only the control directory differs between otherwise identical launches.
    if baseline['argv'][:-1]!=[x for x in nosite['argv'][:-1]if x!='-S']:
        raise RuntimeError('launch differs beyond -S and output directory')
    def required_paths(runtime):
        return [p for p in runtime['path']if Path(p).name not in ('site-packages','dist-packages')]
    if required_paths(baseline)!=required_paths(nosite):raise RuntimeError('required import path changed')
    if any(Path(p).name in ('site-packages','dist-packages')for p in nosite['path']):
        raise RuntimeError('no-site unexpectedly retained site search paths')
    for runtime in (baseline,nosite):
        if {'sitecustomize','usercustomize'}&runtime['modules'].keys():raise RuntimeError('unproven site customization')
        if not runtime['modules']:raise RuntimeError('missing module evidence')
    names=set(baseline['modules'])|set(nosite['modules'])
    for name in names-SITE_ONLY:
        if baseline['modules'].get(name)!=nosite['modules'].get(name):raise RuntimeError('required module changed: '+name)
    if 'site'in nosite['modules']:raise RuntimeError('no-site imported site later')
    return dict(equivalent=True,site_only_modules=sorted(names&SITE_ONLY),
        limitation='same required module origins/hashes and admitted workload; no claim about arbitrary site customization')


def comparison(baseline,nosite):
    """Keep every actual and fixed-window budget separate; never subtract meters."""
    result=dict(full_cpu_saved_ns=baseline['full_cpu_ns']-nosite['full_cpu_ns'],
        full_host_cpu_saved_ns=baseline['full_host_cpu_ns']-nosite['full_host_cpu_ns'],
        mandatory_saved_ns=baseline['prefix_lower_bound_ns']-nosite['prefix_lower_bound_ns'])
    for name,value in (('baseline',baseline),('nosite',nosite)):
        allowance=value['budget_cpu_ns']-value['retained_ns']
        result[name+'_actual_margin_ns']=allowance-value['prefix_lower_bound_ns']
        result[name+'_source_window_margin_ns']=SOURCE_BUDGET_NS-value['retained_ns']-value['prefix_lower_bound_ns']
    result['nosite_same_baseline_window_margin_ns']=baseline['budget_cpu_ns']-nosite['retained_ns']-nosite['prefix_lower_bound_ns']
    return result


def trial_record(trial,hashes,flags):
    audit_cases(trial,json.loads((trial.parent/'prepared-manifest.json').read_text()),cases=('drain',))
    record=residual(trial)
    if not record['full_cpu_complete']:raise RuntimeError('incomplete lifetime accounting')
    control=trial/'cases/drain/control'
    value=json.loads((control/'prefix.json').read_text())
    manager=json.loads((control/'manager.json').read_text());external=json.loads((control/'external.json').read_text())
    mappings={role:json.loads((control/(role+'-mapping.json')).read_text())for role in ('echo','client','resources')}
    lower=prefix_bound(value,manager,external,mappings,hashes)
    backend=Path(__file__).with_name('host_control.py').resolve()
    if Path(value['backend_file']).resolve()!=backend or value['backend_sha256']!=hashlib.sha256(backend.read_bytes()).hexdigest():
        raise RuntimeError('unexpected apparatus backend')
    if value['runtime']['flags']['no_site']!=int('-S'in flags):raise RuntimeError('requested launch did not reach runtime')
    marker=value['runtime_evidence_cost']
    if not manager['receipt']['at_ns']<=marker['started_ns']<=marker['finished_ns']<=external['finished_ns']:
        raise RuntimeError('late evidence is not enclosed by full host wait4')
    account=json.loads((trial/'cases/drain/accounting.json').read_text())
    record.update(prefix_lower_bound_ns=lower,initial_cpu_ns=value['initial_cpu_ns'],
        registration_cpu_ns=sum(r['cpu_ns']for r in value['registrations']),
        runtime_evidence_cpu_ns=marker['cpu_ns'],full_host_cpu_ns=account['controller_cpu_ns'],
        actual_denominator_seconds=2*record['original_duration_seconds'],
        actual_replacement_allowance_ns=record['budget_cpu_ns']-record['retained_ns'],
        source_window_replacement_allowance_ns=SOURCE_BUDGET_NS-record['retained_ns'],
        actual_full_deficit_ns=record['full_cpu_ns']-record['budget_cpu_ns'],
        joint_candidate_sufficient=False)
    return record,value


def controller(root):
    fixture,manifest=prepare(root)
    script=Path(__file__).with_name('host_prefix.py').resolve()
    hashes={n:hashlib.sha256(script.with_name(n).read_bytes()).hexdigest()
            for n in ('host_prefix.py','host_prefix_core.py','host_registration.py')}
    order=[('ab-baseline',()),('ab-nosite',('-S',)),('ba-nosite',('-S',)),('ba-baseline',())]
    save(root/'plan.json',dict(order=[dict(name=n,python_flags=f)for n,f in order],source_hashes=hashes,
        harness_hashes={name:hashlib.sha256(script.with_name(name).read_bytes()).hexdigest()
            for name in ('host_prefix_nosite_probe.py','host_prefix_probe.py','run_awg.py','host_control.py')},
        variable='only the diagnostic host prefix Python -S launch flag; same executable, fixture and backend',
        source_span_ns=SOURCE_SPAN_NS,source_budget_ns=SOURCE_BUDGET_NS,
        accounting='all legacy apparatus, late runtime fingerprints, cleanup and serialization stay in full wait4',
        limitation='fresh processes, not cold filesystem caches; two reverse pairs are not a stable distribution',
        joint_candidate_sufficient=False,not_awg_acceptance=True))
    records={};values={};errors=[];original=pressure.start_control
    try:
        for name,flags in order:
            trial=root/name
            pressure.start_control=lambda control,options=flags:start_control(control,script=script,python_flags=options)
            try:
                pressure.run(trial/'cases',prepared=fixture,cases=('drain',))
                records[name],values[name]=trial_record(trial,hashes,flags)
            except Exception as exc:errors.append(name+' '+type(exc).__name__+': '+str(exc))
    finally:pressure.start_control=original
    result=dict(trials=records,errors=errors,complete=False,pairs={},joint_candidate_sufficient=False,not_awg_acceptance=True)
    try:
        if errors:raise RuntimeError('one or more trials incomplete; no pair admitted')
        images=[json.loads((root/n/'cases/drain/container.json').read_text())[0]['Image']for n,_ in order]
        if len(set(images))!=1:raise RuntimeError('paired fixture runtime images differ')
        identities=[(v['pid'],v['runtime']['process_stat'].rsplit(')',1)[1].split()[19])for v in values.values()]
        if len(set(identities))!=4:raise RuntimeError('not four independent cold process identities')
        for label in ('ab','ba'):
            a,b=label+'-baseline',label+'-nosite'
            equivalence=equivalent_runtime(values[a]['runtime'],values[b]['runtime'])
            result['pairs'][label]=dict(**comparison(records[a],records[b]),runtime_equivalence=equivalence)
        for field in ('full_cpu_saved_ns','full_host_cpu_saved_ns','mandatory_saved_ns'):
            observations=[v[field]for v in result['pairs'].values()]
            result[field+'_summary']=dict(values=observations,median=statistics.median(observations),
                minimum=min(observations),maximum=max(observations),spread=max(observations)-min(observations))
        result['complete']=True
    except Exception as exc:
        errors.append('comparison '+type(exc).__name__+': '+str(exc))
        result['pairs']={}
    save(root/'result.json',result)
    if errors:raise RuntimeError('launch comparison incomplete or non-equivalent; no saving admitted')


if __name__=='__main__':
    if sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        admission();root=Path(sys.argv[1]);root.mkdir(parents=True)
        receipt=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'controller-wait4.json')
        if receipt['exit']!=0:raise SystemExit('prefix no-site comparison failed; preserve partial evidence')
