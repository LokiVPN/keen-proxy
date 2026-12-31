"""Selected prepared-fixture integration, never the original AWG workload."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
from common import admission, save, snapshot_source
from run_awg import prepare_fixture
from backpressure_contract import run
from sampler_checks import waited
from write_frontier import classify


def prepare(root):
    admission();root.mkdir(parents=True);source=root/'source';snapshot_source(source)
    fixture=root/'prepared';fixture.mkdir()
    for name in ('scenario.py','stress.py'):shutil.copyfile(source/'test/memory'/name,fixture/name)
    prepare_fixture(fixture,selected=True)
    shutil.rmtree(source)
    original=Path(__file__).with_name('backpressure_worker.py').read_text()
    if original.count('import observer as _observer')!=1:raise RuntimeError('synthetic import boundary changed')
    replacement=original.replace('import observer as _observer','import ci_observer as _observer',1)
    if replacement.replace('import ci_observer as _observer','import observer as _observer',1)!=original:raise RuntimeError('synthetic I/O body changed')
    (fixture/'backpressure_worker.py').write_text(replacement)
    manifest=json.loads((fixture/'selected-manifest.json').read_text());manifest['files']['backpressure_worker.py']=hashlib.sha256(replacement.encode()).hexdigest();save(fixture/'selected-manifest.json',manifest)
    save(root/'prepared-manifest.json',manifest)
    return fixture,manifest


def audit_cases(root,manifest,cases=('drain','pause-nohook','pause','trickle')):
    findings=[]
    for case in cases:
        d=root/'cases'/case;bank=d/'results/observer';echo=json.loads((bank/'echo-selected.json').read_text());resource=json.loads((bank/'resources-selected.json').read_text())
        for role in ('echo','client','resources'):
            value=json.loads((bank/(role+'-selected.json')).read_text())
            if value['variant']!=manifest or value['loaded']['base_sha256']!=manifest['files']['observer_base.py']or value['loaded']['adapter_sha256']!=manifest['files']['selected_adapter.py']:raise RuntimeError('fixture did not load prepared version')
            if any(x['errno']!=9 for x in value['closed']):raise RuntimeError('selected FD close incomplete')
            for q in value['proof']:
                if not(q['at_ns']<=q['sample_at_ns']<=q['sample_end_ns']<=q['fresh_started_ns']<=q['fresh_finished_ns']):raise RuntimeError('selected post-read chronology invalid')
                for identity in q['identities']:
                    read=identity['fresh_read']
                    if (read['pid']!=identity['pid']or read['tid']!=identity['tid']or
                            read['path']!=f"/proc/{identity['pid']}/task/{identity['tid']}/stat"or
                            not q['fresh_started_ns']<=read['at_ns']<=read['finished_ns']<=q['fresh_finished_ns']):raise RuntimeError('selected fresh syscall identity or chronology invalid')
                    if identity['complete']and(read.get('error')or read.get('close_error')or
                            read.get('starttime')!=identity['fresh']or read.get('close_result')!=0):raise RuntimeError('failed fresh syscall admitted')
                if any(not x['complete']for x in q['identities']):raise RuntimeError('selected identity measurement incomplete; not admitted')
        if set(resource['targets'])!={'daemon','server'}:raise RuntimeError('real target registration missing')
        client=json.loads((bank/'client-selected.json').read_text())
        client_verdict=json.loads((d/'results/client-verdict.json').read_text())
        client_closes={}
        for receipt in client['events']:
            if receipt['event']!='close':continue
            if receipt['cid']in client_closes or receipt['eligible']:raise RuntimeError('ambiguous or admitted client close')
            client_closes[receipt['cid']]=receipt
        if set(client_closes)!=set(range(32)):raise RuntimeError('client close boundary missing')
        for result in client_verdict['results']:
            if client_closes[result['stream']]['at_ns']>=result['closed_ns']:raise RuntimeError('client close receipt is not before close')
        for line in(bank/'client.jsonl').read_text().splitlines():
            frame=json.loads(line)
            if any(frame['at_ns']>=client_closes[r['cid']]['at_ns']for r in frame['rows']):raise RuntimeError('closed client resampled as active')
        if len(echo['latest_attempted'])!=32 or len(echo['last_active'])!=32:raise RuntimeError('active or attempted operation receipt missing')
        summary=json.loads((bank/'echo-summary.json').read_text());verdict=json.loads((d/'results/echo-verdict.json').read_text())
        negatives=[]
        for row in summary['connections']:
            key=str(row['cid']);attempt=echo['latest_attempted'][key];active=echo['last_active'][key]
            if attempt['op']!=row['op']or active['op']>attempt['op']or not active['eligible']or len(active['task_identity']['fds'])!=2 or active['task_identity']['starttime']is None:raise RuntimeError('operation was replaced by prior evidence')
            frontier=active['write_frontier'];tcp=dict(active['tcp']);tcp['snapshot_begin_ns']=frontier['tcp']['snapshot_end_ns']+1;tcp['snapshot_end_ns']=tcp['snapshot_begin_ns']+1
            args=dict(cid=active['cid'],op=active['op'],local=active['local'],peer=active['peer'],stable=True)
            if 'accepted_bounds'not in classify(frontier,tcp,**args):raise RuntimeError('derived classifier positive control invalid')
            variants=[dict(args,stable=False),dict(args,op=args['op']+1)]
            for changed in variants:
                if classify(frontier,tcp,**changed)['kind']!='insufficient-data':raise RuntimeError('unstable or previous operation admitted')
            for state in (7,8):
                changed=dict(tcp,state=state,state_after=state)
                if classify(frontier,changed,**args)['kind']!='insufficient-data':raise RuntimeError('closed socket attributed exactly')
            changed=dict(tcp,cookie=tcp['cookie']+1)
            if classify(frontier,changed,**args)['kind']!='insufficient-data':raise RuntimeError('stale socket cookie admitted')
            if frontier['tcp']['ack_upper']<frontier['frontier']:
                ack=frontier['tcp']['ack_upper']+1
                old=dict(tcp,bytes_acked=ack,ack_upper=ack,send_q=frontier['frontier']-ack)
                if classify(frontier,old,**args)['kind']!='old-queue-only':raise RuntimeError('old queue ACK credited to current write')
            negatives.append(dict(derived_classifier_control=True,cid=row['cid'],latest_attempted=attempt['op'],last_active=active['op'],closed=row['closed'],rejected=['unstable','operation-jump','closed7','closed8','cookie-change']))
        if any(x['eligible']for x in echo['events']if x['event']=='close'):raise RuntimeError('close event admitted as exact active write')
        frames=[json.loads(x)for x in(bank/'echo.jsonl').read_text().splitlines()]
        if case!='drain':
            late=[r for f in frames for r in f['rows']if r['stream']==0 and r.get('op')==3 and r.get('stable')and r.get('pending')and r.get('selected_identity_complete')]
            if len(late)<3:raise RuntimeError('selected pending operation observations incomplete')
        analysis=json.loads((d/'analysis.json').read_text())
        findings.append(dict(case=case,original_exit=verdict['exit'],negatives=negatives,observation_cpu_within_budget=analysis['accounting'].get('within_original_cpu_budget'),not_awg_acceptance=True))
    save(root/'selected-contract.json',dict(cases=findings,limitation='artificial timeouts and own fixture roles; budget failures retained, never AWG acceptance'))


def controller(root):
    fixture,manifest=prepare(root)
    # Existing four cases keep all I/O, timeouts and original outcome checks.
    run(root/'cases',prepared=fixture)
    audit_cases(root,manifest)


if __name__=='__main__':
    if sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        admission();root=Path(sys.argv[1]);root.mkdir(parents=True)
        w=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'controller-wait4.json')
        if w['exit']!=0:raise SystemExit('selected diagnostic integration failed; preserve partial evidence')
        save(root/'scope.json',dict(controller=w,container_accounting='per-case host-control external receipts; do not add overlapping supervisor/container subsets',release_acceptance=False))
