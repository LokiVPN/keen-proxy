"""One joint no-traffic normalization/handoff identity control in hosted CI.

Three own processes use the real host registration, trace waiters, terminal
normalization and outer reconciliation. They do not run an observer sampler,
network workload or AWG. Saved older inputs remain explicitly incomplete.
"""
import atexit
import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import zipfile

from mixed_cost_probe import save,ready,command,handoff_controller


def role_worker(role,root):
    from observer_cpu import Accounting
    from terminal_cpu import terminal_boundary
    ledger=Accounting()
    def final():
        terminal_boundary(ledger,root/(role+'-terminal.json'),dict(
             workload_end_ns=time.monotonic_ns(),exit_callback_registered_first=True))
    atexit.register(final)
    request=dict(role=role,pid=os.getpid(),stat=Path('/proc/self/stat').read_text(),
         pidns=os.readlink('/proc/self/ns/pid'),netns=os.readlink('/proc/self/ns/net'),argv=sys.argv,exit_callback_first=True)
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as channel:
        channel.settimeout(5);channel.connect('/observer-control/socket');channel.sendall(json.dumps(request).encode()+b'\n')
        if channel.recv(64)!=b'attached\n':raise RuntimeError('own role registration refused')
    children=[]
    collector=None
    if role=='echo':
        from namespace_collector import Collector
        @ledger.measure('namespace-child-setup')
        def start_collector():
            c=Collector(ledger,os.getpid(),optimized=True)
            save(root/'echo-namespace.json',c.capture());return c
        collector=start_collector()
    if role=='resources':
        for name in ('echo','client'):
            children.append(subprocess.Popen([sys.executable,'-B',__file__,'role',name,str(root)]))
    (root/(role+'-ready')).touch();ready(root/'release')
    @ledger.measure('bounded-own-role')
    def observed_work():
        began=time.process_time_ns()
        while time.process_time_ns()-began<5_000_000:pass
    observed_work()
    for child in children:
        if child.wait()!=0:raise RuntimeError('own role child failed')
    if collector is not None:ledger.measure('namespace-child-close')(collector.close)()
    ledger.close()


def measured(root,image):
    from run_awg import start_control,finish_control,final_accounting
    from launcher_boundary import set_scope,wait_child
    root.mkdir(parents=True);control=root/'control';bank=root/'bank';bank.mkdir();bank.chmod(0o777)
    manager=start_control(control);cid=None;handoff=None;host=None
    owner='identity-'+os.environ['GITHUB_RUN_ID']
    try:
        cid=command('docker','create','--label','keenproxy.memory.owner='+owner,'--network','none',
             '--privileged','--memory','2g','--memory-swap','2g','--cpus','2','--cpuset-cpus','0-1',
             '--entrypoint','python3','-e','KEENPROXY_EXACT_BINDING=1','-e','KEENPROXY_OBSERVER_CONTROL=/observer-control',
             '-v',str(Path(__file__).parent.resolve())+':/observer:ro',
             '-v',str(bank.resolve())+':/bank','-v',str(control.resolve())+':/observer-control',image,
             '-B','/observer/normalization_identity_probe.py','role','resources','/bank')
        command('docker','start',cid)
        for role in ('resources','echo','client'):ready(bank/(role+'-ready'))
        # Both namespaces are alive when the independent handoff is mapped.
        began=time.monotonic_ns()
        handoff=subprocess.Popen([sys.executable,'-B',__file__,'handoff',str(root/'handoff'),image,
             str(control/'normalization-context.json')])
        handoff_host=wait_child(handoff,began);save(root/'handoff-controller-wait4.json',handoff_host)
        if handoff_host['status']!=0:raise RuntimeError('joint handoff failed')
        (bank/'release').touch()
        if int(command('docker','wait',cid))!=0:raise RuntimeError('own role container failed')
        state=json.loads(command('docker','inspect',cid))[0]
        limits={k:state['HostConfig'][k]for k in('NetworkMode','Memory','MemorySwap','NanoCpus','CpusetCpus','Privileged')}
        save(root/'container-state.json',dict(id=state['Id'],owner=state['Config']['Labels']['keenproxy.memory.owner'],
             state=state['State'],limits=limits))
        if limits!=dict(NetworkMode='none',Memory=2147483648,MemorySwap=2147483648,NanoCpus=2000000000,CpusetCpus='0-1',Privileged=True):
            raise RuntimeError('own role isolation or limits changed')
        if state['State']['OOMKilled']or state['State']['ExitCode']!=0 or state['State']['Status']!='exited':
            raise RuntimeError('own role state incomplete')
    finally:
        if cid:
            if command('docker','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',cid)!=owner:
                raise RuntimeError('foreign own-role cleanup')
            with(root/'roles.log').open('w')as log:
                subprocess.run(['docker','logs',cid],stdout=log,stderr=subprocess.STDOUT)
            command('docker','rm','-f',cid)
        host=finish_control(control,manager)
        save(root/'controller-wait4.json',host)
        if handoff is not None and handoff.returncode is None:
            save(root/'handoff-cleanup-wait4.json',wait_child(handoff))
    accounting=final_accounting(dict(complete=True,errors=[],duration_seconds=None,exclusive_role_cpu_ns={}),bank,control,host)
    save(root/'normalized-base.json',accounting)
    if not(accounting['complete']and accounting['normalization_identity']['complete']):
        raise RuntimeError('actual normalized identity producer incomplete: '+str(accounting.get('normalization_identity')))
    accounting['exclusive_cpu_seconds']+=handoff_host['inclusive_cpu_ns']/1e9
    bundle=json.loads((root/'handoff/bundle.json').read_text());bundle['covered_host']=handoff_host
    set_scope(accounting,[host,handoff_host],measure_only=True,outside=[bundle],external_requirements=['evidence-handoff'])
    save(root/'post-controller.json',dict(at_ns=time.monotonic_ns(),normalized_roles=list(accounting['full_role_receipts']),
         base_including_handoff_controller_ns=round(accounting['exclusive_cpu_seconds']*1e9),no_resource_window=True))
    return 0


def saved_initial_problem(root):
    """Read the already verified original input; never synthesize role identity."""
    from launcher_boundary import reconcile
    from sampler_checks import SafeRedirect
    from common import REPO
    from urllib.request import Request,build_opener
    root.mkdir()
    endpoint=f'https://api.github.com/repos/{REPO}/actions/artifacts/18349950103'
    headers={'Authorization':'Bearer '+os.environ['GITHUB_TOKEN'],'Accept':'application/vnd.github+json',
             'User-Agent':'normalization-identity-control'}
    opener=build_opener(SafeRedirect)
    with opener.open(Request(endpoint,headers=headers),timeout=60)as response:
        meta=json.loads(response.read(2*1024**2+1))
    if (meta['workflow_run']['id']!=53011742782 or meta['workflow_run']['head_sha']!='37f9ffded79ba316089dda76a9761ba3f87137a1'or
        meta['name']!='mixed-cost-53011742782-1'or meta['size_in_bytes']!=138156):
        raise RuntimeError('saved input provenance mismatch')
    with opener.open(Request(endpoint+'/zip',headers=headers),timeout=60)as response:
        raw=response.read(138157)
    if len(raw)!=138156 or hashlib.sha256(raw).hexdigest()!='ac5eab74e023c7d81e2213bcca9deec71838545d9770388636c4b1a6e68b0834':
        raise RuntimeError('saved original ZIP integrity mismatch')
    path=root/'original.zip';path.write_bytes(raw)
    with zipfile.ZipFile(path)as z:
        if z.testzip()is not None:raise RuntimeError('saved original ZIP CRC failed')
        faults=json.loads(z.read('mixed-cost/derived-refusals.json'))
        old=faults['cases']['already-normalized-handoff']
        external=json.loads(z.read('mixed-cost/clean/measurement/launcher-wait4.json'))
        mixed=json.loads(z.read('mixed-cost/mixed/measurement/launcher-sealed.json'))
        mixed_external=json.loads(z.read('mixed-cost/mixed/measurement/launcher-wait4.json'))
    if old['result']['error']!='external disjointness from normalized role data unproven':
        raise RuntimeError('known initial issue not retained')
    now=reconcile(old['sealed'],external)
    if now['complete']or now['observer_cpu_ns']is not None:raise RuntimeError('old unknown identities were invented')
    save(root/'initial-problem.json',dict(original_artifact=meta,derived_old_input=True,old=old,current=now,
         not_a_joint_live_normalized_positive=True))
    # The old producer is source-reviewed as host-only B=H. This is an
    # explicit derived format annotation, not invented observed identities.
    mixed['scope']['base_normalization_kind']='host-only'
    retained=reconcile(mixed,mixed_external)
    if retained['observer_cpu_ns']is not None or retained['diagnostic_lower_bound_cpu_ns']!=351106000 or retained['diagnostic_upper_bound_cpu_ns']!=486273000:
        raise RuntimeError('historical mixed uncertainty changed')
    absent=copy.deepcopy(mixed);absent['scope']['outside']=[]
    incomplete=reconcile(absent,mixed_external)
    if incomplete['diagnostic_upper_bound_cpu_ns']is not None or incomplete['observer_cpu_ns']is not None:
        raise RuntimeError('missing handoff acquired a finite upper bound')
    save(root/'retained-old-boundaries.json',dict(derived_only=True,source_run=53011742782,
         format_annotation='source-reviewed host-only B=H; not normalized-role proof',mixed=retained,missing_handoff=incomplete))


def controls(root):
    from launcher_boundary import reconcile
    good=json.loads((root/'measurement/launcher-sealed.json').read_text())
    external=json.loads((root/'measurement/launcher-wait4.json').read_text())
    actual=reconcile(good,external)
    if not(actual['complete']and actual['measurement_complete']and actual['observer_cpu_ns']is not None and
           actual['measure_only']and actual['duration_seconds']is None and not actual['admitted']):
        raise RuntimeError('joint nonempty identity case not accepted')
    inventory=good['scope']['normalization_identity']
    if set(inventory['roles'])!={'echo','client','resources'}:raise RuntimeError('empty identity shortcut')
    producer=json.loads((root/'normalized-base.json').read_text())
    if producer['normalization_identity']!=inventory:raise RuntimeError('producer identity contract changed in transit')
    scope=good['scope'];covered=sum(row['inclusive_cpu_ns']for row in scope['covered']);bundle=scope['outside'][0]
    T=bundle['trace']['inclusive_cpu_ns'];N=bundle['trace']['supervisor_reaped_children_ns']
    expected=scope['base_cpu_ns']+external['inclusive_cpu_ns']-covered+T-N
    role_normalization=sum(row['trace']['supervisor_reaped_children_ns']for row in inventory['roles'].values())
    normalized_base=sum(row['observer_cpu_ns']for row in inventory['summaries'].values())+inventory['covered_host']['inclusive_cpu_ns']-role_normalization
    extra_host=sum(row['inclusive_cpu_ns']for row in scope['covered']if row!=inventory['covered_host'])
    raw=external['inclusive_cpu_ns']+inventory['roles']['resources']['trace']['inclusive_cpu_ns']-role_normalization+T-N
    if actual['observer_cpu_ns']!=expected or scope['base_cpu_ns']!=normalized_base+extra_host or raw<expected:
        raise RuntimeError('joint normalized CPU overlap arithmetic changed')
    peaks=dict(launcher=external['maximum_rss_kib'],handoff=bundle['trace']['maximum_rss_kib'],
               **{role:row['trace']['maximum_rss_kib']for role,row in inventory['roles'].items()})
    if any(value*1024>384*1024**2 for value in peaks.values()):raise RuntimeError('bounded role RSS ceiling exceeded')
    save(root/'cpu-evidence.json',dict(B=scope['base_cpu_ns'],normalized_base_before_handoff_host=normalized_base,
         L=external['inclusive_cpu_ns'],covered_H=covered,T=T,N=N,K=expected,raw_owned_tree_cpu_ns=raw,
         raw_basis='L plus resources root lifetime (including its two reaped role children), plus external T, minus enclosed tracer reaped counters',
         peak_rss_kib=peaks,
         resource_window_seconds=None,budget_cpu_seconds=None,not_awg_attribution=True))
    results={}
    specific={
        'missing-inventory':'normalized identity inventory incomplete',
        'empty-roles':'normalized role membership missing or duplicate',
        'missing-role':'normalized role membership missing or duplicate',
        'same-pid-new-starttime':'normalized process generation or namespace contradiction',
        'same-pid-trace-starttime':'normalized tracee generation or mapping contradiction',
        'external-same-pid-new-starttime':'normalized process generation or namespace contradiction',
        'different-invocation':'external normalization invocation mismatch',
        'different-owner':'normalized container owner or source contradiction',
        'missing-descendant':'normalized host descendant identity missing',
        'duplicate-external':'duplicate or overlapping external accounting',
        'external-overlap':'external process overlaps normalized scope',
        'missing-handoff':'diagnostic classification or external accounting incomplete',
        'base-counter':'normalized base CPU provenance contradiction',
        'missing-tracer-generation':'normalized tracer generation unavailable or contradictory',
        'cleared-normalization-summary':'normalized role summary membership contradiction',
        'forged-host-only-empty':'base normalization provenance missing or contradictory',
        'incomplete-base':'launcher scope incomplete'}
    for fault in ('missing-inventory','empty-roles','missing-role','duplicate-role-root','same-pid-new-starttime',
                  'different-invocation','different-owner','different-namespace','missing-descendant',
                  'duplicate-external','external-overlap','missing-handoff','base-counter','missing-tracer-generation',
                  'same-pid-trace-starttime','external-same-pid-new-starttime','cleared-normalization-summary',
                  'forged-host-only-empty','incomplete-base','external-supervisor-generation','external-waiter-generation'):
        broken=copy.deepcopy(good);scope=broken['scope'];inv=scope['normalization_identity']
        if fault=='missing-inventory':scope['normalization_identity']=None
        elif fault=='empty-roles':inv['roles']={}
        elif fault=='missing-role':del inv['roles']['client']
        elif fault=='duplicate-role-root':inv['roles']['client']=copy.deepcopy(inv['roles']['echo'])
        elif fault=='same-pid-new-starttime':inv['roles']['echo']['binding']['tracee']['starttime']+=1
        elif fault=='same-pid-trace-starttime':
            raw=inv['roles']['echo']['trace']['identity_before'];head,tail=raw.rsplit(')',1);fields=tail.split()
            fields[19]=str(int(fields[19])+1)
            inv['roles']['echo']['trace']['identity_before']=head+') '+' '.join(fields)+'\n'
        elif fault=='external-same-pid-new-starttime':scope['outside'][0]['process_identity']['starttime']+=1
        elif fault=='cleared-normalization-summary':scope['tracees_already_normalized']={}
        elif fault=='forged-host-only-empty':
            scope['tracees_already_normalized']={};scope['normalization_identity']=None;scope['base_normalization_kind']='host-only'
        elif fault=='incomplete-base':scope['complete']=False
        elif fault=='external-supervisor-generation':scope['outside'][0]['trace']['supervisor_identity']['starttime']+=1
        elif fault=='external-waiter-generation':scope['outside'][0]['trace']['waiter_identity']['starttime']+=1
        elif fault=='different-invocation':scope['outside'][0]['normalization_context']['invocation']='foreign'
        elif fault=='different-owner':inv['roles']['client']['binding']['container']['owner']='foreign'
        elif fault=='different-namespace':inv['roles']['client']['binding']['tracee']['pidns']='pid:[foreign]'
        elif fault=='missing-descendant':inv['manager']['receipt']['host_child_identities'].pop()
        elif fault=='duplicate-external':scope['outside'].append(copy.deepcopy(scope['outside'][0]))
        elif fault=='external-overlap':
            role=inv['roles']['echo'];bundle=scope['outside'][0]
            bundle['process_identity']=copy.deepcopy(role['binding']['tracee']);bundle['trace']=copy.deepcopy(role['trace'])
            bundle['mapping'].update(host_pid=role['mapping']['host_pid'],host_stat=role['mapping']['host_stat'],guest=role['mapping']['guest'])
        elif fault=='missing-handoff':scope['outside']=[]
        elif fault=='base-counter':scope['base_cpu_ns']+=1
        else:del inv['roles']['echo']['trace']['supervisor_identity']
        answer=reconcile(broken,external)
        destination=root/'derived'/(fault+'.json')
        save(destination,dict(derived_only=True,sealed=broken,result=answer))
        results[fault]=dict(path=str(destination.relative_to(root)),bytes=destination.stat().st_size,
             sha256=hashlib.sha256(destination.read_bytes()).hexdigest(),result=answer)
        if answer['complete']or answer['observer_cpu_ns']is not None or answer['admitted']:
            raise RuntimeError('identity corruption accepted: '+fault)
        if fault in specific and answer['error']!=specific[fault]:
            raise RuntimeError('identity refusal obscured by another defect: '+fault+': '+answer['error'])
    save(root/'derived-refusals.json',results)
    child_cases={};receipt=inventory['roles']['echo']['terminal']['observer_receipt']
    if len(receipt['children'])!=1 or receipt['child_cpu_ns']<=0 or len(receipt['role_child_bindings'])!=1:
        raise RuntimeError('real namespace child missing or zero CPU')
    child=receipt['children'][0];binding=receipt['role_child_bindings'][0]
    if binding['child']['pid']in{r['binding']['tracee']['pid']for r in inventory['roles'].values()}:
        raise RuntimeError('namespace child was substituted by a role root')
    for fault in ('missing-host-binding','same-pid-generation','owner','namespace','missing-receipt','double-binding','handoff-overlap'):
        broken=copy.deepcopy(good);r=broken['scope']['normalization_identity']['roles']['echo']['terminal']['observer_receipt']
        b=r['role_child_bindings'][0]
        if fault=='missing-host-binding':del r['role_child_bindings']
        elif fault=='same-pid-generation':b['child']['starttime']+=1
        elif fault=='owner':b['owner']=copy.deepcopy(inventory['roles']['resources']['binding']['tracee'])
        elif fault=='namespace':b['child']['netns']='net:[0]'
        elif fault=='missing-receipt':r['children']=[]
        elif fault=='double-binding':
            r['role_child_bindings'].append(copy.deepcopy(b));r['children'].append(copy.deepcopy(r['children'][0]))
            r['started_children']+=1;r['child_cpu_ns']*=2
        else:
            external_binding=broken['scope']['outside'][0]
            raw=external_binding['trace']['identity_before'];head,tail=raw.rsplit(')',1);fields=tail.split()
            fields[19]=str(b['child']['starttime']);external_binding['trace']['pid']=b['child']['pid']
            external_binding['trace']['identity_before']=str(b['child']['pid'])+head[head.index(' '):]+') '+' '.join(fields)+'\n'
        answer=reconcile(broken,external)
        if answer['complete']or answer['observer_cpu_ns']is not None:raise RuntimeError('role child corruption admitted: '+fault)
        if fault=='missing-host-binding'and answer['error']!='normalized role descendant host generation unavailable':
            raise RuntimeError('original child refusal was not reproduced')
        if fault=='handoff-overlap'and answer['error']!='external process overlaps normalized scope':
            raise RuntimeError('child/handoff overlap masked by another refusal')
        child_cases[fault]=dict(derived_only=True,sealed=broken,result=answer)
    save(root/'child-refusals.json',child_cases)
    save(root/'child-accounting.json',dict(child_receipt=child,live_host_binding=binding,
         original_refusal=child_cases['missing-host-binding']['result'],included_once_cpu_ns=receipt['child_cpu_ns'],
         formula='echo observer = scoped self + child wait4 + role terminal tail; raw parent includes child, never added twice',
         resource_window_seconds=None,admitted=False))
    save(root/'result.json',dict(actual=actual,derived_controls=len(results),no_traffic=True,no_awg_attribution=True,
         outside='test orchestration/image setup and fixed independent meter; GNU time separate'))


def exercise(root):
    from common import admission,SOURCE
    admission()
    if os.environ.get('KEENPROXY_NO_LOAD')!='1':raise RuntimeError('no-load identity control only')
    root.mkdir(parents=True);saved_initial_problem(root/'saved-source')
    text=command('git','show',SOURCE+':test/memory/run.sh')
    (root/'handoff.py').write_text(text.split("evidence_handoff_script() {\n    cat <<'PY'\n",1)[1].split('\nPY\n}',1)[0]+'\n')
    image='normalization-identity-'+os.environ['GITHUB_RUN_ID'];owner=image
    with(root/'build.log').open('w')as log:
        subprocess.run(['docker','build','--label','keenproxy.memory.owner='+owner,'-t',image,
             '-f','test/memory/Dockerfile','test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
    try:
        subprocess.run([sys.executable,'-B',str(Path(__file__).with_name('launcher_boundary.py')),
             '--output',str(root/'joint/measurement'),__file__,'worker',str(root/'joint'),image],check=True)
        controls(root/'joint')
    finally:
        if command('docker','image','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',image)!=owner:
            raise RuntimeError('foreign identity image cleanup')
        command('docker','image','rm','-f',image)


if __name__=='__main__':
    if sys.argv[1]=='__diagnostic_launcher_child__':
        from launcher_boundary import consume_child
        consume_child()
    mode=sys.argv[1]
    if mode=='role':role_worker(sys.argv[2],Path(sys.argv[3]))
    elif mode=='handoff':handoff_controller(Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]))
    elif mode=='worker':
        from launcher_boundary import entry
        raise SystemExit(entry(lambda:measured(Path(sys.argv[2]),sys.argv[3])))
    else:exercise(Path(mode))
