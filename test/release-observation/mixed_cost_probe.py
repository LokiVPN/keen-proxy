"""CI-only mixed preparation and external evidence-handoff accounting control.

The modeled make tree performs the real prepared-overlay copy and a separate
ordinary CPU task. It never invokes make memory-stress, a socket or an AWG role.
Container handoff runs the frozen source helper after a test-only attachment
barrier. This measures the control, not historical or future workload CPU.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time


def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True)
    raw=(json.dumps(value,indent=2)+'\n').encode()
    if len(raw)>2*1024**2:raise RuntimeError('mixed-cost JSON cap exceeded')
    path.write_bytes(raw)


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def command(*args):return subprocess.check_output(args,text=True).strip()


def ready(path,process=None):
    deadline=time.monotonic()+10
    while not path.exists():
        if time.monotonic()>deadline or process is not None and process.poll()is not None:
            raise RuntimeError('bounded mixed-cost coordination failed')
        time.sleep(.01)


def ordinary():
    # This exact reviewed branch has no diagnostic preparation or output.
    began=time.process_time_ns()
    while time.process_time_ns()-began<10_000_000:pass


def copy_overlay(source,destination):
    shutil.copytree(source,destination)
    original={str(p.relative_to(source)):digest(p)for p in source.rglob('*')if p.is_file()}
    copied={str(p.relative_to(destination)):digest(p)for p in destination.rglob('*')if p.is_file()}
    if original!=copied:raise RuntimeError('prepared overlay copy differs')
    save(destination.parent/'copy-proof.json',dict(source_files=original,copied_files=copied,
         observed_bytes=sum(p.stat().st_size for p in source.rglob('*')if p.is_file()),cpu_inferred_from_bytes=False))


def mixed_tree(root,source):
    from launcher_boundary import wait_child
    root.mkdir(parents=True)
    rows={}
    for role,args in (('diagnostic-preparation',['copy',str(source),str(root/'fixture')]),('ordinary-work',['ordinary'])):
        began=time.monotonic_ns();child=subprocess.Popen([sys.executable,'-B',__file__,*args])
        rows[role]=wait_child(child,began)
        if child.returncode:raise RuntimeError('modeled make child failed: '+role)
    save(root/'children.json',rows)


def handoff_target(root):
    save(root/'identity.json',dict(pid=os.getpid(),stat=Path('/proc/self/stat').read_text(),
         pidns=os.readlink('/proc/self/ns/pid'),netns=os.readlink('/proc/self/ns/net')))
    ready(root/'release')
    source=(root/'handoff.py').read_text()
    sys.argv=['handoff.py',(root/'uid').read_text(),(root/'gid').read_text(),'/evidence/results','/evidence/container-tmp']
    exec(compile(source,'frozen-evidence-handoff','exec'),{'__name__':'__main__'})


def handoff_controller(root,image,normalization_context=None):
    from launcher_boundary import wait_child,starttime
    from normalization_identity import load_context
    context=load_context(normalization_context.parent)if normalization_context is not None else None
    root.mkdir(parents=True)
    output=root/'container';output.mkdir()
    for name in ('results','container-tmp'):(output/name).mkdir()
    shutil.copyfile(root.parent.parent/'handoff.py',output/'handoff.py')
    (output/'uid').write_text(str(os.getuid()));(output/'gid').write_text(str(os.getgid()))
    # These are diagnostic records, so the entire helper is diagnostic in
    # this clean control. Real mixed output trees are not split by filename.
    save(output/'results/diagnostic.json',dict(origin='bounded-control',no_live_event=True))
    save(output/'container-tmp/diagnostic.json',dict(pending=False))
    owner='mixed-cost-'+os.environ['GITHUB_RUN_ID']+'-'+root.parent.name
    cid=None;supervisor=None
    try:
        cid=command('docker','create','--label','keenproxy.memory.owner='+owner,'--network','none','--read-only',
             '--user','0:0','--pids-limit','32','--memory','128m','--memory-swap','128m',
             '--cap-drop','ALL','--cap-add','CHOWN','--cap-add','DAC_OVERRIDE','--security-opt','no-new-privileges',
             '--entrypoint','python3','-v',str(Path(__file__).parent.resolve())+':/observer:ro',
             '-v',str(output.resolve())+':/results','-v',str((output/'results').resolve())+':/evidence/results',
             '-v',str((output/'container-tmp').resolve())+':/evidence/container-tmp',
             image,'-B','/observer/mixed_cost_probe.py','handoff-target','/results')
        command('docker','start',cid);ready(output/'identity.json')
        meta=json.loads(command('docker','inspect',cid))[0];guest=json.loads((output/'identity.json').read_text())
        if meta['Config']['Labels'].get('keenproxy.memory.owner')!=owner:raise RuntimeError('foreign handoff container')
        pid=meta['State']['Pid'];stat=Path(f'/proc/{pid}/stat').read_text()
        status=Path(f'/proc/{pid}/status').read_text()
        ns=next(line.split()[1:]for line in status.splitlines()if line.startswith('NSpid:'))
        if not(int(ns[0])==pid and int(ns[-1])==guest['pid']==1 and starttime(stat)==starttime(guest['stat'])):
            raise RuntimeError('handoff PID generation mismatch')
        if command('sudo','-n','readlink',f'/proc/{pid}/ns/net')!=guest['netns']or command('sudo','-n','readlink',f'/proc/{pid}/ns/pid')!=guest['pidns']:
            raise RuntimeError('handoff namespace mismatch')
        limits={key:meta['HostConfig'][key]for key in ('NetworkMode','ReadonlyRootfs','Memory','MemorySwap','PidsLimit','Privileged')}
        if limits!=dict(NetworkMode='none',ReadonlyRootfs=True,Memory=134217728,MemorySwap=134217728,PidsLimit=32,Privileged=False):
            raise RuntimeError('handoff isolation changed')
        mapping=dict(container=cid,owner=owner,host_pid=pid,host_stat=stat,guest=guest,limits=limits,
                     source_sha256=digest(output/'handoff.py'))
        save(root/'mapping.json',mapping)
        began=time.monotonic_ns()
        supervisor=subprocess.Popen(['sudo','-n',sys.executable,'-B',str(Path(__file__).with_name('exit_supervisor.py')),
             str(pid),str(root/'attached.json'),str(root/'trace.json')])
        ready(root/'attached.json',supervisor)
        attached=json.loads((root/'attached.json').read_text())
        process_identity=attached['tracee_identity']
        tracer=Path(f"/proc/{attached['supervisor_pid']}/stat").read_text()
        save(root/'tracer-identity.json',dict(stat=tracer,waiter_pid=supervisor.pid))
        tasks=list(Path(f'/proc/{pid}/task').iterdir())
        descendants={p.name:(p/'children').read_text().split()for p in tasks}
        save(root/'settlement-before-release.json',dict(tasks=[p.name for p in tasks],children=descendants,at_ns=time.monotonic_ns()))
        if len(tasks)!=1 or any(descendants.values()):raise RuntimeError('handoff fixture has unmeasured descendants')
        (output/'release').touch()
        exited=int(command('docker','wait',cid))
        waiter=wait_child(supervisor,began);save(root/'waiter.json',waiter)
        state=json.loads(command('docker','inspect',cid))[0]['State']
        save(root/'state.json',{key:state[key]for key in ('Status','ExitCode','OOMKilled','Error')})
        if exited!=0 or waiter['status']!=0 or state['OOMKilled']or state['Status']!='exited':
            raise RuntimeError('handoff failed or incomplete')
        trace=json.loads((root/'trace.json').read_text())
        if trace['pid']!=pid or starttime(trace['identity_before'])!=starttime(stat):raise RuntimeError('handoff trace mismatch')
        for tree in ('results','container-tmp'):
            if any((p.stat().st_uid,p.stat().st_gid)!=(os.getuid(),os.getgid())for p in (output/tree).rglob('*')):
                raise RuntimeError('handoff did not normalize ownership')
        save(root/'bundle.json',dict(name='evidence-handoff',diagnostic_boundary='evidence-handoff',
             cost_class='diagnostic',diagnostic_evidence_only=True,
             source_sha256=digest(output/'handoff.py'),mapping=mapping,trace=trace,waiter=waiter,
             normalization_context=context,process_identity=process_identity,
             tracer_identity=tracer,one_thread_no_children_before_release=descendants))
    finally:
        if cid:
            if command('docker','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',cid)!=owner:
                raise RuntimeError('foreign handoff cleanup')
            command('docker','rm','-f',cid)
        if supervisor is not None and supervisor.returncode is None:
            save(root/'cleanup-waiter.json',wait_child(supervisor))


def measured(root,image,case):
    from launcher_boundary import set_scope,wait_child
    root.mkdir(parents=True)
    began=time.monotonic_ns();controller=subprocess.Popen([sys.executable,'-B',__file__,'handoff-controller',str(root/'handoff'),image])
    host=wait_child(controller,began);save(root/'controller-wait4.json',host)
    if host['status']!=0:raise RuntimeError('handoff controller incomplete')
    bundle=json.loads((root/'handoff/bundle.json').read_text());bundle['covered_host']=host
    began=time.monotonic_ns()
    args=['mixed-tree',str(root/'modeled-make'),str(root.parent/'prepared')]if case=='mixed'else['ordinary']
    work=subprocess.Popen([sys.executable,'-B',__file__,*args]);row=wait_child(work,began)
    save(root/'make-model-wait4.json',row)
    if row['status']!=0:raise RuntimeError('modeled work failed')
    excluded=[];mixed=[]
    if case=='mixed':mixed=[row]
    else:
        row['non_diagnostic_boundary']=dict(identity=[row['pid'],row['starttime']],source_sha256=digest(Path(__file__)),
             source_boundary='mixed_cost_probe.py: ordinary branch only; no diagnostic work',diagnostic_work_absent=True)
        excluded=[row]
    set_scope(dict(complete=True,exclusive_cpu_seconds=host['inclusive_cpu_ns']/1e9,duration_seconds=None,base_normalization_kind='host-only'),
         [host],excluded,measure_only=True,mixed=mixed,outside=[bundle],external_requirements=['evidence-handoff'])
    # Post-controller normalization and serialization remain in the measured L.
    save(root/'post-controller.json',dict(controller_finished_ns=host['finished_ns'],at_ns=time.monotonic_ns(),
         retained_make_cpu_ns=row['inclusive_cpu_ns'],case=case))
    return 0


def exercise(root):
    from common import admission,SOURCE
    from launcher_boundary import reconcile
    from run_awg import prepare_fixture
    admission()
    if os.environ.get('KEENPROXY_NO_LOAD')!='1':raise RuntimeError('no-load-only mixed-cost control')
    root.mkdir(parents=True)
    source=command('git','show',SOURCE+':test/memory/run.sh')
    helper=source.split("evidence_handoff_script() {\n    cat <<'PY'\n",1)[1].split('\nPY\n}',1)[0]+'\n'
    (root/'handoff.py').write_text(helper)
    fixture=root/'prepared';fixture.mkdir()
    for name in ('scenario.py','stress.py'):shutil.copyfile(Path('test/memory')/name,fixture/name)
    prepare_fixture(fixture,selected=True)
    image='mixed-cost-'+os.environ['GITHUB_RUN_ID'];owner=image
    with(root/'image-build.log').open('w')as log:
        subprocess.run(['docker','build','--label','keenproxy.memory.owner='+owner,'-t',image,
             '-f','test/memory/Dockerfile','test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
    results={}
    try:
        for case,exit_code in (('mixed',1),('clean',0)):
            result=subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('launcher_boundary.py')),
                 '--output',str(root/case/'measurement'),__file__,'worker',str(root/case),image,case])
            out=root/case/'measurement';sealed=json.loads((out/'launcher-sealed.json').read_text())
            external=json.loads((out/'launcher-wait4.json').read_text());value=json.loads((out/'launcher-measurement.json').read_text())
            if result.returncode!=exit_code:raise RuntimeError('unexpected mixed-cost result: '+case)
            host=sealed['scope']['covered'][0];bundle=sealed['scope']['outside'][0]
            row=json.loads((root/case/'make-model-wait4.json').read_text())
            expected=external['inclusive_cpu_ns']+bundle['trace']['inclusive_cpu_ns']-bundle['trace']['supervisor_reaped_children_ns']
            if case=='clean':expected-=row['inclusive_cpu_ns']
            if not(value['known_scope_cpu_ns']==expected and value['measurement_complete']and
                   value['complete']==(case=='clean')and not value['admitted']and value['duration_seconds']is None and
                   value['budget_cpu_seconds']is None and external['maximum_rss_kib']*1024<=384*1024**2 and
                   host['finished_ns']<=json.loads((root/case/'post-controller.json').read_text())['at_ns']<=sealed['at_ns']):
                raise RuntimeError('full mixed/handoff scope not preserved')
            if case=='mixed':
                children=json.loads((root/case/'modeled-make/children.json').read_text())
                if not(all(r['parent_pid']==row['pid']and r['status']==0 for r in children.values())and
                       sum(r['inclusive_cpu_ns']for r in children.values())<=row['inclusive_cpu_ns']and
                       children['diagnostic-preparation']['inclusive_cpu_ns']>0):
                    raise RuntimeError('mixed preparation subtree missing')
                old=external['inclusive_cpu_ns']-row['inclusive_cpu_ns']+bundle['trace']['inclusive_cpu_ns']-bundle['trace']['supervisor_reaped_children_ns']
                old_scope=copy.deepcopy(sealed)
                old_scope['scope']['excluded']=old_scope['scope']['mixed'];old_scope['scope']['mixed']=[]
                old_rejected=reconcile(old_scope,external)
                if old_rejected['complete']or old_rejected['error']!='unproven non-diagnostic child exclusion':
                    raise RuntimeError('legacy mixed exclusion still accepted by shared logic')
                save(root/'old-error.json',dict(derived_old_formula=True,old_diagnostic_cpu_ns=old,
                     corrected_known_scope_cpu_ns=expected,omitted_whole_mixed_cpu_ns=expected-old,
                     measured_diagnostic_preparation_child_cpu_ns=children['diagnostic-preparation']['inclusive_cpu_ns'],
                     old_scope=old_scope,shared_rejection=old_rejected,
                     no_estimate_of_real_awg_cpu=True))
            results[case]=value
        clean=root/'clean/measurement'
        original=json.loads((clean/'launcher-sealed.json').read_text());external=json.loads((clean/'launcher-wait4.json').read_text())
        refusals={}
        for fault in ('missing-handoff','duplicate-handoff','overlapping-handoff','missing-trace-counter',
                      'duplicate-host','overlapping-mixed','unproven-exclusion','wrong-generation','foreign-waiter','unfinished-handoff',
                      'already-normalized-handoff','unclassified-handoff'):
            broken=copy.deepcopy(original);scope=broken['scope']
            if fault=='missing-handoff':scope['outside']=[]
            elif fault=='duplicate-handoff':scope['outside'].append(copy.deepcopy(scope['outside'][0]))
            elif fault=='overlapping-handoff':scope['outside'][0]['waiter']=copy.deepcopy(scope['covered'][0])
            elif fault=='missing-trace-counter':del scope['outside'][0]['trace']['inclusive_cpu_ns']
            elif fault=='duplicate-host':scope['covered'].append(copy.deepcopy(scope['covered'][0]))
            elif fault=='overlapping-mixed':scope['mixed']=[copy.deepcopy(scope['covered'][0])]
            elif fault=='unproven-exclusion':del scope['excluded'][0]['non_diagnostic_boundary']
            elif fault=='wrong-generation':scope['outside'][0]['mapping']['host_stat']=external['identity_before']
            elif fault=='foreign-waiter':scope['outside'][0]['waiter']['parent_pid']+=1
            elif fault=='already-normalized-handoff':scope['tracees_already_normalized']={'unresolved_role':{'observer_cpu_ns':1}}
            elif fault=='unclassified-handoff':del scope['outside'][0]['cost_class']
            else:scope['outside'][0]['trace']['status']=4991
            answer=reconcile(broken,external);refusals[fault]=dict(sealed=broken,result=answer)
            if answer['complete']or answer['admitted']or answer['observer_cpu_ns']is not None:
                raise RuntimeError('incomplete/overlapping receipt accepted: '+fault)
        save(root/'derived-refusals.json',dict(derived_only=True,cases=refusals))
        mixed_external=copy.deepcopy(original)
        mixed_external['scope']['outside'][0]['cost_class']='mixed'
        mixed_external['scope']['outside'][0]['diagnostic_evidence_only']=False
        uncertain=reconcile(mixed_external,external)
        if uncertain['complete']or uncertain['observer_cpu_ns']is not None or not uncertain['measurement_complete']:
            raise RuntimeError('mixed external helper claimed an exact diagnostic total')
        save(root/'derived-mixed-handoff.json',dict(derived_only=True,sealed=mixed_external,result=uncertain))
        save(root/'result.json',dict(cases=results,negative_controls=len(refusals),no_traffic=True,
             resource_window_seconds=None,quality=False,frozen_handoff_sha256=digest(root/'handoff.py'),
             outside='test orchestration/image setup; fixed independent meter validation and measurement files; GNU time separate'))
    finally:
        if command('docker','image','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',image)!=owner:
            raise RuntimeError('foreign mixed-cost image cleanup')
        command('docker','image','rm','-f',image)


if __name__=='__main__':
    if sys.argv[1]=='__diagnostic_launcher_child__':
        from launcher_boundary import consume_child
        consume_child()
    mode=sys.argv[1]
    if mode=='ordinary':ordinary()
    elif mode=='copy':copy_overlay(Path(sys.argv[2]),Path(sys.argv[3]))
    elif mode=='mixed-tree':mixed_tree(Path(sys.argv[2]),Path(sys.argv[3]))
    elif mode=='handoff-target':handoff_target(Path(sys.argv[2]))
    elif mode=='handoff-controller':handoff_controller(Path(sys.argv[2]),sys.argv[3])
    elif mode=='worker':
        from launcher_boundary import entry
        raise SystemExit(entry(lambda:measured(Path(sys.argv[2]),sys.argv[3],sys.argv[4])))
    else:exercise(Path(mode))
