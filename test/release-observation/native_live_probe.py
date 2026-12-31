"""One new native echo control; fixed own-client stimulus, never AWG."""
import hashlib
import json
import os
import resource
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time

from native_live_preflight import stimulus,admissible,refusal,verified_early,exit_rss

PAYLOAD=75662592
ROOT=Path('/results')


def write(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2)+'\n')


def wait(test,description):
    deadline=time.monotonic()+15
    while not test():
        if time.monotonic()>deadline:raise RuntimeError('preparation timeout: '+description)
        time.sleep(.01)


def client():
    import ci_observer as o
    o.start('client');sockets=[];results=[];errors=[]
    try:
        for i in range(32):
            s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096);s.settimeout(10)
            s.connect(('203.0.113.81',18080));sockets.append(s)
        write(ROOT/'client-ready.json',dict(tuples=[dict(stream=i,local=s.getsockname(),peer=s.getpeername(),
            rcvbuf=s.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF),sndbuf=s.getsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF))for i,s in enumerate(sockets)]))
        wait(lambda:(ROOT/'release.json').exists(),'release')
        def handle(i,s):
            state=dict(index=i,verified=0,last=time.monotonic());done=threading.Event();sent={};read_error=None
            unit=bytes((i*17+k*31+9)&255 for k in range(256))
            payload=unit*((PAYLOAD if i==0 else 65536)//256)
            o.observe('client',sock=s,state=state,count=0)
            def send():
                try:
                    s.sendall(payload);sent.update(complete=True,bytes=len(payload))
                    s.shutdown(socket.SHUT_WR)
                except OSError as exc:sent.update(complete=False,error=type(exc).__name__,errno=exc.errno)
                finally:done.set()
            writer=threading.Thread(target=send) if i==0 else None
            if writer:writer.start()
            else:send()
            received=0
            try:
                while True:
                    # Slow reads are this client's fixed stimulus. After sender termination
                    # drain naturally; there is no server pause or artificial resource tail.
                    if i==0 and not done.is_set():time.sleep(.1)
                    data=s.recv(512 if i==0 and not done.is_set() else 65536)
                    if not data:break
                    expected=(unit*((len(data)+received%256+255)//256+1))[received%256:received%256+len(data)]
                    if data!=expected:raise RuntimeError('native echo payload mismatch')
                    received+=len(data);state.update(verified=received,last=time.monotonic())
                    o.observe('client',sock=s,state=state,count=len(data))
            except Exception as exc:read_error=dict(type=type(exc).__name__,errno=getattr(exc,'errno',None))
            finally:
                o.observe('close',i);s.close();closed=time.monotonic_ns()
                if writer:writer.join(11)
                if writer and writer.is_alive():errors.append('writer still alive '+str(i))
                results.append(dict(stream=i,received=received,send=sent,read_error=read_error,closed_ns=closed))
        threads=[threading.Thread(target=handle,args=(i,s))for i,s in enumerate(sockets)]
        for t in threads:t.start()
        for t in threads:t.join(30)
        if any(t.is_alive()for t in threads):errors.append('client handler still alive')
    finally:
        write(ROOT/'client-verdict.json',dict(results=results,errors=errors,streams=32,new_stimulus=True))
        o.finish()
    return 1 if errors or any(not r['send'].get('complete') or r['read_error'] for r in results) else 0


def resources():
    import ci_observer as o
    import scenario
    # No native server option, buffer or address is changed.
    for target in scenario.TARGETS:subprocess.run(['ip','addr','add',target+'/32','dev','lo'],check=True)
    wm=[int(x)for x in Path('/proc/sys/net/ipv4/tcp_wmem').read_text().split()]
    rm=[int(x)for x in Path('/proc/sys/net/ipv4/tcp_rmem').read_text().split()]
    value=stimulus(PAYLOAD,wm,rm)
    write(ROOT/'stimulus.json',value)
    if not admissible(value):
        rejected=refusal(value);write(ROOT/'preflight-refusal.json',rejected)
        raise RuntimeError(rejected['reason'])
    o.start('resources');server=None;peer=None
    try:
        server=subprocess.Popen([sys.executable,'-B',__file__,'echo'])
        def listening():
            lines=Path('/proc/net/tcp').read_text().splitlines()[1:]
            return sum(x.split()[1].endswith(':46A0')and x.split()[3]=='0A'for x in lines)==2
        wait(listening,'two actual native TCP listeners')
        peer=subprocess.Popen([sys.executable,'-B',__file__,'client'])
        wait(lambda:(ROOT/'client-ready.json').exists(),'32 connected clients')
        o.track(peer.pid,server.pid);o.checkpoint('prepared');write(ROOT/'release.json',dict(at_ns=time.monotonic_ns()))
        status=peer.wait();server.send_signal(signal.SIGTERM);server_status=server.wait()
        write(ROOT/'process-verdict.json',dict(client_exit=status,server_exit=server_status,not_awg=True))
    finally:
        for p in (peer,server):
            if p is not None and p.poll() is None:p.terminate();p.wait(timeout=15)
        write(ROOT/'peak-memory.json',dict(children_peak_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
            self_peak_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,rss_ceiling_bytes=384*1024**2,
            go_limit='320MiB unchanged environment; no Go application in own-socket control'))
        o.finish()


def analyze(root):
    from active_binding import check_timeout_pair
    from native_timeout_link import gather_bank,gather_native,read_gathered
    from observation_quality import load_selected,observation_quality
    from write_frontier import classify
    bank=root/'results/observer';evidence=root/'gather';evidence.mkdir()
    values=load_selected(bank);echo=values['echo'];summaries={r:json.loads((bank/(r+'-summary.json')).read_text())for r in values}
    frames=[json.loads(l)for l in(bank/'resources.jsonl').read_text().splitlines()]
    accounting=json.loads((root/'accounting.json').read_text())
    decisions={}
    def independent(name,fn):
        try:decisions[name]=dict(executed=True,value=fn())
        except Exception as exc:decisions[name]=dict(executed=True,error=type(exc).__name__+': '+str(exc))
        write(root/'independent.json',decisions)
    def gathered():
        gather_bank(bank,evidence);gather_native(root/'results/server-active.json',evidence)
        result=read_gathered(evidence);write(root/'native-joins.json',result);return result
    independent('gather-native-reference',gathered)
    independent('full-original-quality',lambda:observation_quality(summaries,frames,accounting,'selected',values))
    def current():
        callbacks=echo['bound_callbacks'];proofs={x['id']:x for x in echo['exact_bindings']};answers=[]
        target=json.loads((root/'results/client-ready.json').read_text())['tuples'][0]
        for timeout in (x for x in callbacks if x['event']=='timeout' and x['action']=='write'):
            begins=[x for x in callbacks if x['event']=='begin' and (x['cid'],x['op'])==(timeout['cid'],timeout['op'])]
            closes=[x for x in echo['events']if x['event']=='close'and x['cid']==timeout['cid']]
            if len(begins)!=1 or len(closes)!=1:
                answers.append(dict(ok=False,reason='missing-unique-begin-or-close'));continue
            begin=begins[0];closed=dict(closes[0],held_retirements=echo['closed'])
            ok,reason=check_timeout_pair(begin,timeout,proofs,closed);samples=[];excluded=[]
            for frame in echo['sample_frames']:
                q=[x for x in echo['proof']if x['sample_at_ns']==frame['at_ns']]
                for row in frame['rows']:
                    if row['cid']!=timeout['cid']:continue
                    why=None;tcp=row.get('tcp',{});identity=begin['task_identity']
                    identities=[i for p in q for i in p['identities']if (i['pid'],i['tid'])==(identity['pid'],identity['tid'])]
                    if not ok:why='callback-pair-unbound'
                    elif not row.get('stable')or row.get('closed_during_sample')or not row.get('pending')or row.get('action')!='write'or row.get('op')!=timeout['op']or row.get('tid')!=timeout['tid']:why='not-stable-current-pending-write'
                    elif len(q)!=1 or len(identities)!=1:why='missing-unique-post-sample-proof'
                    else:
                        proof=q[0];item=identities[0];fresh=item['fresh_read']
                        if proof['sample_end_ns']!=frame['finished_ns']:why='different-sample-end'
                        if not (begin['at_ns']<=tcp.get('snapshot_begin_ns',0)<=tcp.get('snapshot_end_ns',0)<=frame['finished_ns']<=proof['fresh_started_ns']<=fresh.get('at_ns',0)<=fresh.get('opened_ns',0)<=fresh.get('read_finished_ns',0)<=fresh.get('closed_ns',0)<=fresh.get('finished_ns',0)<=proof['fresh_finished_ns']<timeout['timeout_ns']):why='not-completely-pre-error'
                        elif not row.get('selected_identity_complete')or not item['complete']or (fresh.get('pid'),fresh.get('tid'))!=(identity['pid'],identity['tid'])or fresh.get('error')or fresh.get('close_error')or fresh.get('close_result')!=0 or item['registered']!=identity['starttime']or item['fresh']!=identity['starttime']or fresh.get('starttime')!=identity['starttime']or item['fd']!=identity['fds']or fresh.get('path')!=f"/proc/{identity['pid']}/task/{identity['tid']}/stat":why='fresh-owner-or-held-fd'
                    result=classify(begin['write_frontier'],tcp,row['cid'],row['op'],row['local'],row['peer'],why is None)
                    if why is None and result['kind']=='insufficient-data':why='incomplete-byte-frontier'
                    record=dict(frame_ns=frame['at_ns'],tcp=tcp,attribution=result,reason=why)
                    (excluded if why else samples).append(record)
            answers.append(dict(cid=timeout['cid'],op=timeout['op'],callback_pair_ok=ok,callback_reason=reason,
                target_client_match=timeout['local']==target['peer'] and timeout['peer']==target['local'],
                begin=begin,timeout=timeout,pre_error_samples=samples,excluded=excluded,
                current_bytes_acked_strictly_pre_error=any(x['attribution']['current_acked_bounds'][0]>0 for x in samples),
                old_queue_bounds_at_begin=[max(0,begin['write_frontier']['frontier']-begin['tcp'][k]) for k in ('ack_upper','bytes_acked')] if begin['write_frontier']['complete'] else None,
                previous_completed=timeout.get('last_completed_write')))
        return dict(timeouts=answers,missing_timeout=not answers,positive=any(x.get('target_client_match')and x.get('current_bytes_acked_strictly_pre_error')for x in answers))
    independent('pre-error-current-ack',current)
    def coverage():
        native=json.loads((root/'results/server-active.json').read_text());client=json.loads((root/'results/client-verdict.json').read_text())
        return dict(native=native,client=client,closes={r:sum(x['event']=='close'for x in v['events'])for r,v in values.items()},
                    callback_counts={r:len(v.get('bound_callbacks',[]))for r,v in values.items()},
                    original_exact32_check_preserved=True,original_33plus1_check_preserved=True,
                    files={x.name:x.stat().st_size for x in bank.iterdir()if x.is_file()})
    independent('coverage-and-original-outcomes',coverage)
    return decisions


def controller(root):
    from common import admission,require
    from run_awg import start_control,finish_control,cpu_evidence,final_accounting
    from sampler_checks import waited
    admission();root.mkdir(parents=True)
    # Same real entry and selection checks as the no-traffic native join.
    entry=str(Path(__file__).with_name('run_awg.py').resolve())
    receipt=waited([sys.executable,'-B',entry,'--work',str(root/'preparation'),'--collector','selected','--prepare-only'],root/'prepare-wait4.json')
    require(receipt['exit']==0,'real selected preparation failed')
    fixture=root/'preparation/source/test/memory';shutil=__import__('shutil');shutil.copyfile(__file__,fixture/'native_live_probe.py')
    shutil.copyfile(Path(__file__).with_name('native_live_preflight.py'),fixture/'native_live_preflight.py')
    manifest=json.loads((fixture/'selected-manifest.json').read_text());manifest['files']['native_live_probe.py']=hashlib.sha256((fixture/'native_live_probe.py').read_bytes()).hexdigest();manifest['files']['native_live_preflight.py']=hashlib.sha256((fixture/'native_live_preflight.py').read_bytes()).hexdigest();write(fixture/'selected-manifest.json',manifest)
    image='native-selected-'+os.environ['GITHUB_RUN_ID'];results=root/'results';results.mkdir();results.chmod(0o777)
    with(root/'build.log').open('w')as log:subprocess.run(['docker','build','-t',image,'-f','test/memory/Dockerfile','test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
    control=root/'control';manager=start_control(control);cid=None
    try:
        cid=subprocess.check_output(['docker','create','--label','keenproxy.memory.owner=native-selected-'+os.environ['GITHUB_RUN_ID'],'--network','none','--privileged','--memory','2g','--memory-swap','2g','--cpus','2','--cpuset-cpus','0-1',
            '--entrypoint','python3','-e','GOMEMLIMIT=320MiB','-e','KEENPROXY_OBSERVER_CONTROL=/observer-control','-e','KEENPROXY_EXACT_BINDING=1','-e','KEENPROXY_TIMEOUT_BINDING=1',
            '-v',str(fixture.resolve())+':/observer:ro','-v',str(results.resolve())+':/results','-v',str(control.resolve())+':/observer-control',image,'-B','/observer/native_live_probe.py','resources'],text=True).strip()
        with(root/'workload.log').open('w')as log:status=subprocess.run(['docker','start','-a',cid],stdout=log,stderr=subprocess.STDOUT).returncode
        write(root/'container.json',json.loads(subprocess.check_output(['docker','inspect',cid],text=True)))
        write(root/'exit.json',dict(status=status))
    finally:
        external=finish_control(control,manager)
        if cid:subprocess.run(['docker','rm','-f',cid],check=True)
        subprocess.run(['docker','image','rm','-f',image],check=True)
    write(root/'exit-rss.json',exit_rss(control))
    manager_state=json.loads((control/'manager.json').read_text())
    early=verified_early(root,status,manager_state)
    if early is not None:
        write(root/'early-refusal.json',dict(original=early,workload_exit=status,
            unexecuted=['resource sampler','native server','client','timeout','gather','ACK analysis'],
            resource_window_seconds=None,full_cpu_seconds=None,peak_workload_rss=None,
            general_admission=False))
        return status
    bank=results/'observer';summaries={r:json.loads((bank/(r+'-summary.json')).read_text())for r in ('echo','client','resources')}
    frames=[json.loads(l)for l in(bank/'resources.jsonl').read_text().splitlines()]
    span=(frames[-1]['finished_ns']-frames[0]['at_ns'])/1e9 if len(frames)>=2 else 0
    accounting=final_accounting(cpu_evidence(summaries,span),bank,control,external)
    if len(frames)<2:accounting.update(complete=False,exclusive_cpu_seconds=None,exclusive_fraction_two_cores=None)
    write(root/'runtime-accounting.json',accounting)
    write(root/'accounting.json',accounting)
    try:analyze(root)
    except Exception as exc:write(root/'analysis-error.json',dict(type=type(exc).__name__,reason=str(exc)))


def launcher(root):
        """Retain all post-controller diagnostics inside the externally waited launcher."""
        from common import admission
        from sampler_checks import waited
        from launcher_boundary import covered_receipt,set_scope
        admission();root.mkdir(parents=True)
        receipt=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'controller-wait4.json')
        exp=root/'experiment';accounting=json.loads((exp/'runtime-accounting.json').read_text())if(exp/'runtime-accounting.json').exists()else dict(complete=False)
        if accounting['complete']:
            extra=receipt['cpu_ns']-accounting['raw_controller_external']['inclusive_cpu_ns']
            if extra<0:accounting.update(complete=False)
            else:
                accounting['experiment_controller_and_cli_cpu_ns']=extra
                accounting['exclusive_cpu_seconds']+=extra/1e9
                accounting['exclusive_fraction_two_cores']=accounting['exclusive_cpu_seconds']/(2*accounting['duration_seconds'])
        write(exp/'accounting.json',accounting)
        decisions=json.loads((exp/'independent.json').read_text())if(exp/'independent.json').exists()else {}
        general=decisions.get('full-original-quality',{}).get('value',{}).get('quality',False) and accounting.get('complete',False) and accounting.get('exclusive_fraction_two_cores',1)<=.05
        memory=json.loads((exp/'exit-rss.json').read_text())if(exp/'exit-rss.json').exists()else dict(complete=False)
        general=general and memory['complete']
        joins=decisions.get('gather-native-reference',{}).get('value',{}).get('reference_coverage',False)
        ack=decisions.get('pre-error-current-ack',{}).get('value',{}).get('positive',False)
        set_scope(accounting,[covered_receipt(receipt)],non_cpu_admission=general and joins and ack)
        ack_result=decisions.get('pre-error-current-ack',{}).get('value')
        if ack_result is None:ack_state='unavailable'
        elif ack_result.get('missing_timeout'):ack_state='no-write-timeout'
        elif any(t.get('target_client_match')and t.get('callback_pair_ok')and t.get('pre_error_samples')for t in ack_result['timeouts']):
            ack_state='current-byte-ACK-observed'if ack else 'eligible-samples-without-current-byte-ACK'
        else:ack_state='no-eligible-pre-error-proof'
        write(root/'result.json',dict(ack_measurement_state=ack_state,general_admission=False,general_admission_before_launcher=general,
            launcher_exit_pending=True,native_join=joins,positive_current_ack=ack,narrow_live_example=joins and ack,
            controller_exit=receipt['exit'],peak_workload_rss=memory,
            early_refusal=json.loads((exp/'early-refusal.json').read_text())if(exp/'early-refusal.json').exists()else None,
            not_awg_acceptance=True,gnu_launcher_separate=True,
            budget_cpu_seconds=.1*accounting['duration_seconds']if accounting.get('complete')else None,
            margin_cpu_seconds=.1*accounting['duration_seconds']-accounting['exclusive_cpu_seconds']if accounting.get('complete')else None))
        if receipt['exit'] or not(general and joins and ack):raise SystemExit('native control not admitted; independent results and original failures retained')


if __name__=='__main__':
    if sys.argv[1]=='__diagnostic_launcher_child__':
        from launcher_boundary import consume_child
        consume_child()
    role=sys.argv[1]
    if role=='echo':
        import scenario
        scenario.echo_server(ROOT/'server-active.json')
    elif role=='client':raise SystemExit(client())
    elif role=='resources':resources()
    elif role=='controller':raise SystemExit(controller(Path(sys.argv[2])))
    else:
        from launcher_boundary import entry
        root=Path(role)
        raise SystemExit(entry(lambda:launcher(root)))
