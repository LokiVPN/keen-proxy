"""CI-only bounded launcher tail/exit checks; two pure container CPU fixtures."""
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    raw=json.dumps(value,indent=2)+'\n'
    if len(raw.encode())>2*1024**2:raise RuntimeError('probe JSON over cap')
    path.write_text(raw)


def burn(ns):
    began=time.process_time_ns()
    while time.process_time_ns()-began<ns:pass
    return time.process_time_ns()-began


def ready(path,process=None):
    deadline=time.monotonic()+10
    while not path.exists():
        if time.monotonic()>deadline or process is not None and process.poll()is not None:
            raise RuntimeError('bounded launcher test coordination failed')
        time.sleep(.01)


def command(*args):return subprocess.check_output(args,text=True).strip()


def target(root):
    save(root/'identity.json',dict(pid=os.getpid(),stat=Path('/proc/self/stat').read_text(),
         pidns=os.readlink('/proc/self/ns/pid'),netns=os.readlink('/proc/self/ns/net')))
    ready(root/'release')
    save(root/'cpu.json',dict(actual_cpu_ns=burn(20_000_000),not_workload=True))


def controller(root,image):
    from launcher_boundary import wait_child,starttime
    root.mkdir();owner='launcher-'+os.environ['GITHUB_RUN_ID']+'-'+root.parent.name
    cid=None;supervisor=None
    try:
        began=time.monotonic_ns();child=subprocess.Popen([sys.executable,'-B',__file__,'burn'])
        save(root/'nested-host-child.json',wait_child(child,began))
        output=root/'container';output.mkdir()
        cid=command('docker','create','--label','keenproxy.memory.owner='+owner,'--network','none','--privileged',
             '--memory','2g','--memory-swap','2g','--cpus','2','--cpuset-cpus','0-1','--entrypoint','python3',
             '-v',str(Path(__file__).parent.resolve())+':/observer:ro','-v',str(output.resolve())+':/results',
             image,'-B','/observer/launcher_boundary_probe.py','target','/results')
        command('docker','start',cid);ready(output/'identity.json')
        meta=json.loads(command('docker','inspect',cid))[0]
        if meta['Config']['Labels'].get('keenproxy.memory.owner')!=owner:raise RuntimeError('foreign fixture container')
        pid=meta['State']['Pid'];identity=json.loads((output/'identity.json').read_text())
        hoststat=Path(f'/proc/{pid}/stat').read_text();status=Path(f'/proc/{pid}/status').read_text()
        ns=next(line.split()[1:]for line in status.splitlines()if line.startswith('NSpid:'))
        if not(int(ns[0])==pid and int(ns[-1])==identity['pid']==1 and starttime(hoststat)==starttime(identity['stat'])):
            raise RuntimeError('owned fixture PID generation mismatch')
        if command('sudo','-n','readlink',f'/proc/{pid}/ns/net')!=identity['netns']or command('sudo','-n','readlink',f'/proc/{pid}/ns/pid')!=identity['pidns']:
            raise RuntimeError('owned fixture namespace mismatch')
        limits={k:meta['HostConfig'][k]for k in ('Memory','MemorySwap','NanoCpus','CpusetCpus','NetworkMode','Privileged')}
        if limits!=dict(Memory=2147483648,MemorySwap=2147483648,NanoCpus=2000000000,CpusetCpus='0-1',NetworkMode='none',Privileged=True):
            raise RuntimeError('fixture isolation changed')
        save(root/'mapping.json',dict(container=cid,owner=owner,host_pid=pid,host_stat=hoststat,guest=identity,limits=limits))
        began=time.monotonic_ns()
        supervisor=subprocess.Popen(['sudo','-n',sys.executable,'-B',str(Path(__file__).with_name('exit_supervisor.py')),
                                     str(pid),str(root/'attached.json'),str(root/'trace.json')])
        ready(root/'attached.json',supervisor);(output/'release').touch()
        status=int(command('docker','wait',cid))
        if status!=0:raise RuntimeError('pure fixture changed exit')
        receipt=wait_child(supervisor,began);save(root/'supervisor-wait4.json',receipt)
        if supervisor.returncode!=0:raise RuntimeError('fixture external waiter failed')
        state=json.loads(command('docker','inspect',cid))[0]['State']
        save(root/'state.json',{k:state[k]for k in ('Status','ExitCode','OOMKilled','Error')})
        if state['OOMKilled']or state['Status']!='exited'or state['ExitCode']!=0:raise RuntimeError('fixture incomplete')
    finally:
        if cid:
            if command('docker','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',cid)!=owner:
                raise RuntimeError('foreign fixture cleanup')
            command('docker','rm','-f',cid)
        if supervisor is not None and supervisor.returncode is None:
            save(root/'cleanup-supervisor-wait4.json',wait_child(supervisor))


def measured(root,image,case):
    from launcher_boundary import set_scope,wait_child,seal
    root.mkdir(parents=True,exist_ok=True)
    if case=='unsettled':
        began=time.monotonic_ns();p=subprocess.Popen([sys.executable,'-B',__file__,'burn'])
        controller_receipt=wait_child(p,began);base=controller_receipt['inclusive_cpu_ns'];trace=None
    else:
        began=time.monotonic_ns();p=subprocess.Popen([sys.executable,'-B',__file__,'controller',str(root/'controller'),image])
        controller_receipt=wait_child(p,began)
        if p.returncode:raise RuntimeError('bounded controller failed')
        trace=json.loads((root/'controller/trace.json').read_text())
        base=controller_receipt['inclusive_cpu_ns']+trace['inclusive_cpu_ns']-trace['supervisor_reaped_children_ns']
    save(root/'controller-wait4.json',controller_receipt)
    excluded=[]
    if case!='unsettled':
        # A real direct host child stands in for the unchanged make/runner
        # subtree. It is not an AWG measurement or an observer cost estimate.
        began=time.monotonic_ns();workload=subprocess.Popen([sys.executable,'-B',__file__,'burn'])
        excluded=[wait_child(workload,began)]
        save(root/'excluded-host-fixture.json',dict(derived_workload_role=True,receipt=excluded[0]))
    set_scope(dict(complete=True,exclusive_cpu_seconds=base/1e9,duration_seconds=None,
         full_role_receipts={'fixture_trace':trace}if trace else{}),[controller_receipt],excluded,measure_only=True)
    cpu_before=time.process_time_ns();tail_start=time.monotonic_ns()
    tail=burn(50_000_000)
    save(root/'serialized-after-controller.json',dict(payload='x'*1048576,tail_cpu_ns=tail))
    save(root/'tail.json',dict(controller_finished_ns=controller_receipt['finished_ns'],
         started_ns=tail_start,finished_ns=time.monotonic_ns(),cpu_ns=time.process_time_ns()-cpu_before,
         own_cpu_before_tail_ns=cpu_before,own_cpu_after_tail_ns=time.process_time_ns(),
         serialization_bytes=(root/'serialized-after-controller.json').stat().st_size))
    if case=='unsettled':
        child=subprocess.Popen([sys.executable,'-B',__file__,'live-child'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        identity=json.loads(child.stdout.readline());save(root/'unsettled-child.json',identity)
        seal()  # It must remain refused even after the explicit cleanup below.
        child.stdin.write('quit\n');child.stdin.flush()
        save(root/'unsettled-child-cleanup.json',wait_child(child))
    return 7 if case=='error'else 0


def setup_worker(fixture,destination):
    """Check the real enclosing import counter without a role or socket."""
    sys.path.insert(0,str(fixture.resolve()))
    os.environ.update(KEENPROXY_EXACT_BINDING='1',KEENPROXY_TIMEOUT_BINDING='1',KEENPROXY_OBSERVER_CONTROL='/observer-control')
    import container_entry
    real=container_entry.importlib.import_module;seen=[]
    def observed_import(name,*args,**kw):
        value=real(name,*args,**kw)
        if name=='ci_observer':
            seen.append(dict(at_ns=time.thread_time_ns(),before=value.CPU.snapshot()['self_cpu_ns']))
        return value
    container_entry.importlib.import_module=observed_import
    container_entry.enter(fixture/'stress.py','__main__')
    after=time.thread_time_ns();observer=sys.modules['ci_observer'];observer.CPU.close();receipt=observer.CPU.snapshot()
    if not(len(seen)==1 and observer.ROLE is None and not observer.COLLECTORS and
           len(receipt['threads'])==1 and receipt['self_cpu_ns']>=seen[0]['before']and
           seen[0]['at_ns']-container_entry._ENTRY_CPU_BEGAN<=receipt['self_cpu_ns']<=after-container_entry._ENTRY_CPU_BEGAN):
        raise RuntimeError('prepared entry setup lost or doubled import CPU')
    save(destination,dict(no_role_or_socket=True,entry_cpu_began_ns=container_entry._ENTRY_CPU_BEGAN,
         original_import=seen[0],after_ns=after,receipt=receipt,resource_window_seconds=None,quality=False))


def exercise(root):
    from common import admission
    from launcher_boundary import reconcile
    admission();root.mkdir(parents=True)
    if os.environ.get('KEENPROXY_NO_LOAD')!='1':raise RuntimeError('bounded no-load checks only')
    boundary=str(Path(__file__).with_name('launcher_boundary.py'))
    awg=str(Path(__file__).with_name('run_awg.py'))
    prepared=root/'real-preparation'
    with(root/'real-preparation.log').open('w')as log:
        subprocess.run([sys.executable,'-B',boundary,'--output',str(prepared/'evidence'),awg,
             '--work',str(prepared),'--collector','selected','--prepare-only'],stdout=log,stderr=subprocess.STDOUT,check=True)
    real=json.loads((prepared/'evidence/launcher-measurement.json').read_text())
    if not(real['complete']and real['measure_only']and real['duration_seconds']is None and real['admitted']is False):
        raise RuntimeError('real AWG preparation did not use the shared external entry')
    with(root/'direct-entry-refusal.log').open('w')as log:
        refused=subprocess.run([sys.executable,'-B',awg,'--work',str(root/'forbidden')],stdout=log,stderr=subprocess.STDOUT)
    if refused.returncode==0 or(root/'forbidden').exists():raise RuntimeError('direct unmeasured workload entry was not refused')
    from run_awg import prepare_fixture
    fixture=root/'setup-fixture';fixture.mkdir()
    for name in ('scenario.py','stress.py'):shutil.copyfile(Path('test/memory')/name,fixture/name)
    prepare_fixture(fixture,selected=True)
    subprocess.run([sys.executable,'-B',__file__,'setup-worker',str(fixture.resolve()),str((root/'setup-counter.json').resolve())],check=True)
    image='launcher-boundary-'+os.environ['GITHUB_RUN_ID'];owner=image
    with(root/'image-build.log').open('w')as log:
        subprocess.run(['docker','build','--label','keenproxy.memory.owner='+owner,'-t',image,
             '-f','test/memory/Dockerfile','test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
    results={}
    try:
        for case,expected in (('success',0),('error',7),('unsettled',1)):
            result=subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('launcher_boundary.py')),
                 '--output',str(root/case/'measurement'),__file__,'worker',str(root/case),image,case])
            if result.returncode!=expected:raise RuntimeError('original status or refusal changed: '+case)
            out=root/case/'measurement';external=json.loads((out/'launcher-wait4.json').read_text())
            sealed=json.loads((out/'launcher-sealed.json').read_text());value=json.loads((out/'launcher-measurement.json').read_text())
            results[case]=value
            if case=='unsettled':
                if value['complete']or not any(sealed['children'].values()):raise RuntimeError('live child silently admitted')
                continue
            tail=json.loads((root/case/'tail.json').read_text())
            covered=sealed['scope']['covered'][0]
            trace=json.loads((root/case/'controller/trace.json').read_text())
            nested=json.loads((root/case/'controller/nested-host-child.json').read_text())
            mapping=json.loads((root/case/'controller/mapping.json').read_text())
            attached=json.loads((root/case/'controller/attached.json').read_text())
            excluded=sealed['scope']['excluded'][0]
            expected_cpu=external['inclusive_cpu_ns']+trace['inclusive_cpu_ns']-trace['supervisor_reaped_children_ns']-excluded['inclusive_cpu_ns']
            if not(value['complete']and value['observer_cpu_ns']==expected_cpu and
                   value['additional_launcher_cpu_ns']>=tail['cpu_ns']>=50_000_000 and
                   nested['parent_pid']==covered['pid']and covered['inclusive_cpu_ns']>=nested['inclusive_cpu_ns']and
                   excluded['parent_pid']==sealed['pid']and excluded['status']==0 and excluded['inclusive_cpu_ns']>0 and
                   len(sealed['scope']['covered'])==1 and trace['pid']==mapping['host_pid']==attached['pid']and
                   trace['supervisor_pid']==attached['supervisor_pid']and
                   external['maximum_rss_kib']*1024<=384*1024**2 and trace['maximum_rss_kib']*1024<=384*1024**2 and
                   covered['finished_ns']<=tail['started_ns']<=tail['finished_ns']<=sealed['at_ns']<=external['finished_ns']and
                   value['original_launcher_exit']==(7 if case=='error'else 0)and
                   value['duration_seconds']is None and value['admitted']is False):
                raise RuntimeError('post-controller work missing or counted twice')
        out=root/'success/measurement';good=json.loads((out/'launcher-sealed.json').read_text());external=json.loads((out/'launcher-wait4.json').read_text())
        faults={}
        for fault in ('missing','generation','duplicate','foreign','counter','live-contradiction'):
            broken=copy.deepcopy(good)
            if fault=='missing':broken=None
            elif fault=='generation':broken['starttime']+=1
            elif fault=='duplicate':broken['scope']['covered'].append(copy.deepcopy(broken['scope']['covered'][0]))
            elif fault=='foreign':broken['scope']['covered'][0]['parent_pid']+=1
            elif fault=='counter':broken['scope']['covered'][0]['inclusive_cpu_ns']=external['inclusive_cpu_ns']+1
            else:broken['children'][str(broken['pid'])]=['999999']
            answer=reconcile(broken,external);faults[fault]=answer
            if answer['complete']or answer['admitted']:raise RuntimeError('derived contradictory receipt admitted')
        save(root/'derived-refusals.json',dict(derived_only=True,cases=faults))
        save(root/'result.json',dict(cases=results,derived_refusals=6,no_network_traffic=True,
             resource_window_seconds=None,budget_cpu_seconds=None,quality=False,
             outside='test orchestrator/image setup and one fixed independent meter; GNU time separate'))
    finally:
        if command('docker','image','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',image)!=owner:
            raise RuntimeError('foreign image cleanup')
        command('docker','image','rm','-f',image)


if __name__=='__main__':
    if sys.argv[1]=='__diagnostic_launcher_child__':
        from launcher_boundary import consume_child
        consume_child()
    mode=sys.argv[1]
    if mode=='target':target(Path(sys.argv[2]))
    elif mode=='burn':burn(20_000_000)
    elif mode=='live-child':
        print(json.dumps(dict(pid=os.getpid(),stat=Path('/proc/self/stat').read_text())),flush=True)
        sys.stdin.readline()
    elif mode=='controller':controller(Path(sys.argv[2]),sys.argv[3])
    elif mode=='setup-worker':setup_worker(Path(sys.argv[2]),Path(sys.argv[3]))
    elif mode=='worker':
        from launcher_boundary import entry
        root=Path(sys.argv[2]);image=sys.argv[3];case=sys.argv[4]
        raise SystemExit(entry(lambda:measured(root,image,case)))
    else:exercise(Path(mode))
