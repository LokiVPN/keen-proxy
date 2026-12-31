"""CI-only pre-close data contract; intentional timeout is never AWG acceptance."""
import json
import os
from pathlib import Path
import subprocess
import sys

from common import admission, save
from namespace_collector import decode_record
from run_awg import start_control, finish_control, final_accounting, cpu_evidence


def check(bank,case,accounting):
    evidence=bank.parent
    verdict=json.loads((evidence/'echo-verdict.json').read_text())
    client=json.loads((evidence/'client-verdict.json').read_text())
    expected=0 if case=='drain' else 1
    if verdict['exit']!=expected or len(verdict['results'])!=32 or len(client['results'])!=32:
        raise RuntimeError('original synthetic write verdict or 32-flow coverage changed')
    target=verdict['results'][0]
    if any(r['outcome']!='ok'for r in verdict['results'][1:]):
        raise RuntimeError('uncontrolled non-target stream failure')
    if any(r['error']is not None for r in client['results']):
        raise RuntimeError('unexpected client error/reset rather than the intended write timeout')
    summary=json.loads((bank/'echo-summary.json').read_text())
    if sorted(r['stream']for r in summary['connections'])!=list(range(32)):
        raise RuntimeError('ambiguous stream identity')
    if any(not r.get('write_frontier',{}).get('complete') for r in summary['connections']):
        raise RuntimeError('missing socket-bound application byte frontier')
    row=next(r for r in summary['connections']if r['cid']==target['cid'])
    frontier=row['write_frontier']
    if frontier['prior_completed_bytes']!=8192 or frontier['requested']!=57344 or frontier['op']!=3:
        raise RuntimeError('target did not preserve the completed prefix and current request ledger')
    anchor=row['write_anchor']
    initial=anchor['tcp']
    if (anchor['frontier']['op']!=2 or anchor['frontier']['prior_completed_bytes']!=0 or
            initial['cookie']!=frontier['cookie'] or initial['bytes_acked']!=initial['ack_upper'] or
            initial['bytes_acked']+initial['send_q']!=frontier['origin']):
        raise RuntimeError('initial byte-counter origin has no independent raw anchor')
    if case=='drain':
        if summary['first_failure']is not None or any(r['bytes']!=65536 for r in client['results']):
            raise RuntimeError('draining control failed')
        if (bank/'echo-first-timeout.json').exists():raise RuntimeError('control unexpectedly captured timeout')
        return dict(verdict=verdict,mode='completed-write control',accounting=accounting)
    events={e['name']:e['at_ns']for e in target['events']}
    completed=row['last_completed_write']
    if (completed['op']!=2 or completed['bytes']!=8192 or completed['payload_start']!=0 or
            not completed['begin_ns']<completed['end_ns']<=row['begin_ns']):
        raise RuntimeError('prior prefix was not completed before this operation')
    if row['begin_tcp']['send_q']<=0:
        raise RuntimeError('prior accepted bytes created no pending old queue for this control')
    if (target['outcome']!='timeout' or row['stream']!=0 or row['op']!=3 or
            row['timeout_action']!='write' or row['timeout_ns']-row['begin_ns']<5_000_000_000):
        raise RuntimeError('not the identified original five-second write timeout')
    attribution=row['write_attribution']
    accepted=attribution.get('accepted_bounds',[])
    if (len(accepted)!=2 or not 0<accepted[0]<=accepted[1]<57344 or
            not accepted[0]<=client['results'][0]['bytes']-8192<=accepted[1]):
        raise RuntimeError('partial write evidence is missing or substituted with requested bytes')
    expected_kinds=('current-write-acked',) if case=='trickle' else ('no-progress','old-queue-only')
    if attribution['kind'] not in expected_kinds:
        raise RuntimeError('current payload ACK attribution hypothesis falsified or incomplete')
    frames=[json.loads(l)for l in(bank/'echo.jsonl').read_text().splitlines()]
    exact=[];excluded=0
    for frame in frames:
        for sample in frame['rows']:
            if sample['cid']!=target['cid']:continue
            tcp=sample.get('tcp',{})
            if (sample.get('stable')is True and not sample.get('closed_during_sample') and
                    sample.get('op')==3 and sample.get('action')=='write' and sample.get('pending') and
                    row['begin_ns']<=tcp.get('snapshot_begin_ns',0)<=tcp.get('snapshot_end_ns',0)<=row['timeout_ns']):
                exact.append(sample)
            else:excluded+=1
    late=[s for s in exact if s['tcp']['snapshot_begin_ns']>=row['begin_ns']+1_000_000_000]
    if len(late)<3 or max(s['tcp']['snapshot_end_ns']for s in late)<row['begin_ns']+4_000_000_000:
        raise RuntimeError('insufficient stable same-operation timeout-window data')
    ack=[s['tcp']['bytes_acked']for s in late]
    if case.startswith('pause'):
        if max(ack)!=min(ack) or not any(s['tcp']['send_q']>0 and s['tcp']['snd_wnd']==0 for s in late):
            raise RuntimeError('paused-read ACK plateau/queue hypothesis falsified')
    elif max(ack)<=min(ack):
        raise RuntimeError('slow-read ACK-progress hypothesis falsified')
    trace=None
    checkpoint=bank/'echo-first-timeout.json'
    if case=='pause-nohook':
        if checkpoint.exists():raise RuntimeError('capture-disabled control ran the hook')
    else:
        trace=json.loads(checkpoint.read_text())
        if set(trace['pre_close_tcp'])!={'daemon','server'}:raise RuntimeError('incomplete pre-close boundaries')
        if trace['trigger']['cid']!=target['cid'] or not row['timeout_ns']<=trace['at_ns']<=trace['finished_ns']<row['close_ns']:
            raise RuntimeError('pre-close causal ordering invalid')
        for label,value in trace['pre_close_tcp'].items():
            if label not in('daemon','server')or not value['finished_ns']<row['close_ns']:
                raise RuntimeError('namespace dump completed after socket close')
            rows=[decode_record(r)for r in value['sockets']]
            ready=json.loads((evidence/'client-ready.json').read_text())['tuples'][0]
            for local,peer in ((row['local'],row['peer']),(row['peer'],row['local'])):
                matches=[r for r in rows if r['local']==local and r['peer']==peer and r['state']==1]
                if len(matches)!=1 or not matches[0]['tcp']or not matches[0]['skmem']:
                    raise RuntimeError('missing/ambiguous pre-close endpoint or kernel fields')
                match=matches[0]
                cookie=match['cookie'][0]+(match['cookie'][1]<<32)
                expected_cookie=frontier['cookie'] if local==row['local'] else ready['cookie']
                if cookie!=expected_cookie or ready['local']!=row['peer'] or ready['peer']!=row['local']:
                    raise RuntimeError('pre-close socket cookie/peer application identity changed')
            if not value['finished_ns']<=events['capture-returned']<events['close-begin']<events['closed']:
                raise RuntimeError('error/capture/close ordering was lost')
    children=json.loads((bank/'echo-terminal.json').read_text())['observer_receipt']['children']
    if len(children)!=(0 if case=='pause-nohook'else 2):
        raise RuntimeError('missing or extra failure-path owned PIDs')
    return dict(verdict=verdict,target=row,exact_same_operation_samples=exact,
        excluded_state_time_or_stability=excluded,late_ack_delta=max(ack)-min(ack),preclose=trace,
        timeout_attribution=attribution,verified_current_prefix=client['results'][0]['bytes']-8192,
        hook_delay_ns=events['close-begin']-events['write-timeout'],
        accounting=accounting,not_awg_acceptance=True)


def run(directory, prepared=None, cases=('drain','pause-nohook','pause','trickle')):
    admission();directory=directory.resolve();directory.mkdir(parents=True)
    here=Path(prepared) if prepared is not None else Path(__file__).resolve().parent;image='keenproxy-backpressure-'+os.environ['GITHUB_RUN_ID']
    with (directory/'image-build.log').open('w')as log:
        subprocess.run(['docker','build','-t',image,'-f','test/memory/Dockerfile','test/memory'],
                       stdout=log,stderr=subprocess.STDOUT,check=True)
    try:
        for case in cases:
            root=directory/case;root.mkdir();results=root/'results';results.mkdir();results.chmod(0o777)
            control=root/'control';manager=start_control(control);cid=None
            try:
                cid=subprocess.check_output(['docker','create','--network','none','--privileged',
                    '--memory','2g','--memory-swap','2g','--cpus','2','--cpuset-cpus','0-1',
                    '--label','keenproxy.memory.owner=backpressure-'+os.environ['GITHUB_RUN_ID']+'-'+case,
                    '--entrypoint','python3','-e','KEENPROXY_OBSERVER_CONTROL=/observer-control',
                    '-v',str(here)+':/observer:ro','-v',str(control)+':/observer-control',
                    '-v',str(results)+':/results',image,'-B','/observer/backpressure_worker.py','resources',case],text=True).strip()
                with (root/'container.log').open('w')as log:
                    status=subprocess.run(['docker','start','-a',cid],stdout=log,stderr=subprocess.STDOUT).returncode
                save(root/'container.json',json.loads(subprocess.check_output(['docker','inspect',cid],text=True)))
            finally:
                external=finish_control(control,manager)
                if cid:subprocess.run(['docker','rm','-f',cid],check=True)
            if status!=(0 if case=='drain'else 1):raise RuntimeError('synthetic original failure status masked or changed')
            bank=results/'observer';summaries={r:json.loads((bank/(r+'-summary.json')).read_text())for r in('echo','client','resources')}
            if any(s['cap']or s['errors']for s in summaries.values()):raise RuntimeError('incomplete collection')
            if any(f.stat().st_size>16*1024**2 for f in bank.glob('*.jsonl')):
                raise RuntimeError('unchanged 16 MiB trace cap exceeded')
            frames=[json.loads(l)for l in(bank/'resources.jsonl').read_text().splitlines()]
            duration=(frames[-1]['finished_ns']-frames[0]['at_ns'])/1e9
            accounting=final_accounting(cpu_evidence(summaries,duration),bank,control,external)
            save(root/'accounting.json',accounting)
            if not accounting['complete']:raise RuntimeError('incomplete failure-path CPU')
            accounting['within_original_cpu_budget']=accounting['exclusive_fraction_two_cores']<=.05
            accounting['not_awg_acceptance']=True
            save(root/'analysis.json',check(bank,case,accounting))
    finally:
        subprocess.run(['docker','image','rm','-f',image],check=True)


if __name__=='__main__':
    run(Path(sys.argv[1]))
