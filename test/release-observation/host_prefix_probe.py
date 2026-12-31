"""One paired drain trial; only the frozen host prefix is a candidate lower bound."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

import backpressure_contract as pressure
from common import admission,save
from run_awg import start_control
from sampler_checks import waited
from selected_contract import prepare,audit_cases

REFERENCE='8c919042b44f1b7ad7fe72b2a36703c27d2612b2'
REFERENCE_SPAN_NS=1_043_754_102
REFERENCE_BUDGET_NS=REFERENCE_SPAN_NS/10


def prefix_bound(value,manager,external,mappings,hashes):
    """A prefix interval and three real lookups, never inclusive child CPU again."""
    if value['pid']!=manager['pid']or value['source_hashes']!=hashes:raise RuntimeError('prefix runtime identity mismatch')
    registrations=value['registrations']
    if {x['role']for x in registrations}!={'echo','client','resources'}or len(registrations)!=3:raise RuntimeError('incomplete prefix registrations')
    previous=value['initial_end_ns']
    for row in registrations:
        mapping=mappings[row['role']]
        if (row['host_pid']!=mapping['host_pid']or row['guest_pid']!=mapping['guest_pid']or
                not previous<=row['started_ns']<=row['finished_ns']<=manager['receipt']['at_ns']or row['cpu_ns']<0):raise RuntimeError('prefix lookup interval or PID mismatch')
        previous=row['finished_ns']
    lower=value['initial_cpu_ns']+sum(x['cpu_ns']for x in registrations)
    if value['initial_cpu_ns']<=0 or not 0<lower==value['lower_bound_ns']<=value['self_at_finish_ns']<=external['inclusive_cpu_ns']:raise RuntimeError('invalid prefix lower bound')
    if len(value['queries'])!=2:raise RuntimeError('prefix did not preserve the two Docker lookups')
    first=registrations[0]
    if any(not first['started_ns']<=q['started_ns']<=q['finished_ns']<=first['finished_ns']for q in value['queries']):raise RuntimeError('Docker lookup is outside registration')
    if (not value['queries'][0]['path'].startswith('/containers/json?filters=')or
            not value['queries'][1]['path'].startswith('/containers/')or
            not value['queries'][1]['path'].endswith('/json')):raise RuntimeError('unexpected prefix Docker lookup')
    return lower


def residual(trial):
    """Recompute the actual retained remainder, not the historical constant."""
    bank=trial/'cases/drain/results/observer';a=json.loads((trial/'cases/drain/accounting.json').read_text())
    categories={};initial=0
    for role in ('echo','client','resources'):
        receipt=json.loads((bank/(role+'-terminal.json')).read_text())['observer_receipt']
        for thread in receipt['threads']:
            for name,cpu in thread['categories'].items():categories[name]=categories.get(name,0)+cpu
        frames=[json.loads(line)for line in(bank/(role+'.jsonl')).read_text().splitlines()]
        for name in ('prepared','final'):
            path=bank/(role+'-'+name+'.json')
            if path.exists():frames.append(json.loads(path.read_text()))
        for child in receipt['children']:
            phases=[phase for frame in frames for capture in frame.get('tcp',{}).values()
                    if capture['observer_child_pid']==child['pid']for phase in capture['cpu_phases']]
            if not phases:raise RuntimeError('collector initialization boundary missing')
            first=min(phases,key=lambda x:x['started_ns']);initial+=sum(first['cpu_before'].values())
    envelope=a['controller_cpu_ns']+initial+sum(categories[k]for k in ('import','selected_observe','sampler','selected_finish'))
    envelope+=sum(x['terminal_tail_ns']for x in a['full_role_receipts'].values())
    total=round(a['exclusive_cpu_seconds']*1e9);remaining=total-envelope
    if remaining<0:raise RuntimeError('overlapping candidate envelope')
    return dict(full_cpu_ns=total,retained_ns=remaining,envelope_ns=envelope,
        original_duration_seconds=a['duration_seconds'],budget_cpu_ns=a['duration_seconds']*100_000_000,
        original_fraction=a['exclusive_fraction_two_cores'],full_cpu_complete=a['complete'],
        within_original_cpu_budget=a['exclusive_fraction_two_cores']<=.05)


def controller(root):
    fixture,manifest=prepare(root)
    original=root/'reference-host';original.mkdir()
    for name in ('host_control.py','observer_cpu.py','exit_supervisor.py'):
        (original/name).write_bytes(subprocess.check_output(['git','show',REFERENCE+':test/release-observation/'+name]))
    hashes={n:hashlib.sha256(Path(__file__).with_name(n).read_bytes()).hexdigest()
            for n in ('host_prefix.py','host_prefix_core.py','host_registration.py')}
    save(root/'plan.json',dict(reference=REFERENCE,source_hashes=hashes,
        measured='mandatory frozen Python host prefix only; candidate shared backend is not implemented',
        control='exact reference host sources; identical prepared 32-stream drain fixture',
        accounting='all legacy apparatus stays in full cost; prefix is never added again or subtracted',
        applicability='only a future backend using this unchanged frozen bootstrap and lookup code; not a native replacement prefix'))
    records={};errors=[];original_start=pressure.start_control
    try:
        for name,script in [('control',original/'host_control.py'),('prefix',Path(__file__).with_name('host_prefix.py').resolve())]:
            trial=root/name
            pressure.start_control=lambda control,entry=script:start_control(control,script=entry)
            try:pressure.run(trial/'cases',prepared=fixture,cases=('drain',))
            except Exception as exc:errors.append(name+' runtime '+type(exc).__name__+': '+str(exc))
            try:
                audit_cases(trial,manifest,cases=('drain',));records[name]=residual(trial)
            except Exception as exc:errors.append(name+' admission '+type(exc).__name__+': '+str(exc))
    finally:pressure.start_control=original_start
    result=dict(trials=records,errors=errors,complete=not errors,not_awg_acceptance=True,
        historical_orientation=dict(replacement_cpu_ns=52047923,retained_cpu_ns=52327487),
        original_drain_denominator_ns=2*REFERENCE_SPAN_NS,original_drain_budget_cpu_ns=REFERENCE_BUDGET_NS,
        refutation_scope='this measured frozen Python-prefix configuration and stated retained remainder; not all schedules or a native front end',
        limitation='A cheap prefix does not establish joint feasibility; changed residual requires a changed allowance')
    if not errors:
        try:
            states=[json.loads((root/name/'cases/drain/container.json').read_text())[0]for name in ('control','prefix')]
            if states[0]['Image']!=states[1]['Image']:raise RuntimeError('paired fixture runtime images differ')
            control=root/'prefix/cases/drain/control';value=json.loads((control/'prefix.json').read_text())
            backend=Path(__file__).with_name('host_control.py').resolve()
            if (Path(value['backend_file']).resolve()!=backend or
                    value['backend_sha256']!=hashlib.sha256(backend.read_bytes()).hexdigest()):raise RuntimeError('unexpected prefix apparatus backend')
            manager=json.loads((control/'manager.json').read_text());external=json.loads((control/'external.json').read_text())
            mappings={role:json.loads((control/(role+'-mapping.json')).read_text())for role in ('echo','client','resources')}
            lower=prefix_bound(value,manager,external,mappings,hashes)
            actual=records['prefix'];allowance=REFERENCE_BUDGET_NS-actual['retained_ns']
            result.update(prefix_lower_bound_ns=lower,actual_retained_ns=actual['retained_ns'],actual_replacement_allowance_ns=allowance,
                actual_span_formula_allowance_ns=actual['budget_cpu_ns']-actual['retained_ns'],
                full_prototype_fraction_original_denominator=actual['full_cpu_ns']/(2*REFERENCE_SPAN_NS),
                whole_case_refuted_by_prefix_alone=lower>REFERENCE_BUDGET_NS,
                refuted_if_actual_remainder_is_preserved=lower>allowance,
                joint_candidate_sufficient=False,
                conclusion='refutation-only bound; actual full prototype still includes original observer and three legacy tracers')
            if lower>allowance:result['fixed_prefix_candidate_refuted']=True
        except Exception as exc:
            errors.append('bound '+type(exc).__name__+': '+str(exc));result['complete']=False
    save(root/'result.json',result)
    if errors:raise RuntimeError('prefix probe incomplete; no bound admitted')


if __name__=='__main__':
    if sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        admission();root=Path(sys.argv[1]);root.mkdir(parents=True)
        outcome=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'controller-wait4.json')
        if outcome['exit']!=0:raise SystemExit('prefix feasibility probe failed; preserve incomplete evidence')
