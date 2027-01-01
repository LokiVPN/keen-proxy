"""Host-coordinate provenance for already normalized diagnostic process roots.

Only producers read procfs. Consumers validate saved records and never repair
an absent generation with a later process. Unknown descendant membership is
an incomplete contract, not an empty identity set or a new CPU estimate.
"""
import hashlib
import json
import os
from pathlib import Path
import time
import uuid
import socket

ROLES=('echo','client','resources')


def generation(raw):return int(raw.rsplit(')',1)[1].split()[19])
def parent(raw):return int(raw.rsplit(')',1)[1].split()[1])
def fingerprint(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def sources():return {name:hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                      for name in('normalization_identity.py','host_control.py','exit_supervisor.py','namespace_collector.py')}


def capture(pid):
    """One generation/namespace snapshot while this exact producer owns the PID."""
    root=Path(f'/proc/{pid}');raw=(root/'stat').read_text();status=(root/'status').read_text()
    value=dict(pid=pid,starttime=generation(raw),parent_pid=parent(raw),stat=raw,
         pidns=os.readlink(root/'ns/pid'),netns=os.readlink(root/'ns/net'),at_ns=time.monotonic_ns(),
         boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
         uids=next([int(x)for x in line.split()[1:]]for line in status.splitlines()if line.startswith('Uid:')),
         nspid=next([int(x)for x in line.split()[1:]]for line in status.splitlines()if line.startswith('NSpid:')))
    if int(raw.split()[0])!=pid:raise RuntimeError('process capture PID contradiction')
    return value


def create_context(control):
    """One launcher-owned invocation, shared by its actual identity producers."""
    value=dict(schema='normalization-context-v1',invocation=uuid.uuid4().hex,
         run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],sha=os.environ['GITHUB_SHA'],
         boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),host_pidns=os.readlink('/proc/self/ns/pid'),
         producer_sources=sources(),launcher_identity=capture(os.getpid()))
    (control/'normalization-context.json').write_text(json.dumps(value,indent=2)+'\n')
    return value


def load_context(control):
    value=json.loads((control/'normalization-context.json').read_text())
    if (value.get('schema')!='normalization-context-v1'or not value.get('invocation')or
        value.get('boot_id')!=Path('/proc/sys/kernel/random/boot_id').read_text().strip()or
        value.get('host_pidns')!=os.readlink('/proc/self/ns/pid')or value.get('producer_sources')!=sources()):
        raise RuntimeError('normalization invocation host context mismatch')
    return value


def track_children(ledger):
    """Attach exact owned host child identities without replacing its wait owner."""
    original_spawn=ledger.spawn;original_snapshot=ledger.snapshot;identities=[]
    def spawn(args,**kwargs):
        began=time.monotonic_ns();process=original_spawn(args,**kwargs)
        try:identities.append(dict(began_ns=began,identity=capture(process.pid)))
        except (OSError,RuntimeError,ValueError,StopIteration)as exc:
            identities.append(dict(began_ns=began,pid=process.pid,error=type(exc).__name__))
        return process
    def snapshot():
        value=original_snapshot();value['host_child_identities']=list(identities)
        return value
    ledger.spawn=spawn;ledger.snapshot=snapshot


def bind_registration(control,role,mapping,meta,tracer_pid):
    """Persist independently captured host identities before replying attached."""
    context=load_context(control)
    value=dict(context=context,role=role,producer=capture(os.getpid()),
         covered_waiter=capture(context['controller_pid']),
         tracee=capture(mapping['host_pid']),tracer=capture(tracer_pid),mapping_sha256=fingerprint(mapping),
         container=dict(id=meta['Id'],owner=meta['Config']['Labels']['keenproxy.memory.owner'],image=meta['Image']))
    (control/(role+'-identity.json')).write_text(json.dumps(value,indent=2)+'\n')


def bind_live_child(control,request):
    """Resolve a live child; retain the existing census without another poll/reap."""
    if int(request['owner_stat'].split()[0])!=request['owner_pid']or int(request['child_stat'].split()[0])!=request['child_pid']:
        raise RuntimeError('observer child guest identity contradiction')
    matches=[]
    for role in ROLES:
        path=control/(role+'-identity.json')
        if path.exists():
            b=json.loads(path.read_text())
            if b['tracee']['nspid'][-1]==request['owner_pid']and b['tracee']['starttime']==generation(request['owner_stat']):matches.append((role,b))
    if len(matches)!=1:raise RuntimeError('observer child owner mapping missing or ambiguous')
    role,binding=matches[0];owner=capture(binding['tracee']['pid']);pids=set()
    if request['collector_sha256']!=sources()['namespace_collector.py']:
        raise RuntimeError('observer child collector source mismatch')
    for task in Path(f"/proc/{owner['pid']}/task").iterdir():pids.update(int(x)for x in(task/'children').read_text().split())
    found=[];owner_children=[]
    for pid in pids:
        child=capture(pid)
        owner_children.append(child)
        if child['nspid'][-1]==request['child_pid']and child['starttime']==generation(request['child_stat']):found.append(child)
    if len(found)!=1:raise RuntimeError('observer child host generation missing or ambiguous')
    child=found[0]
    if (checked(owner)!=checked(binding['tracee'])or child['parent_pid']!=owner['pid']or child['pidns']!=owner['pidns']or
        child['uids']!=owner['uids']or int(child['netns'].split('[')[1][:-1])!=request['namespace_inode']):
        raise RuntimeError('observer child owner or namespace contradiction')
    value=dict(context=load_context(control),role=role,owner=owner,child=child,request=request,
               owner_children=owner_children)
    path=control/f"child-{child['pid']}-{child['starttime']}.json"
    if path.exists():raise RuntimeError('duplicate observer child registration')
    path.write_text(json.dumps(value,indent=2)+'\n');return value


def register_collector(ledger,process,namespace_inode):
    """Add identity serialization while retaining the ledger's sole wait owner."""
    request=dict(command='observer-child',owner_pid=os.getpid(),owner_stat=Path('/proc/self/stat').read_text(),
         child_pid=process.pid,child_stat=Path(f'/proc/{process.pid}/stat').read_text(),namespace_inode=namespace_inode,
         collector_sha256=hashlib.sha256(Path(__file__).with_name('namespace_collector.py').read_bytes()).hexdigest())
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as channel:
        channel.settimeout(5);channel.connect(os.environ['KEENPROXY_OBSERVER_CONTROL']+'/socket')
        channel.sendall(json.dumps(request).encode()+b'\n');raw=bytearray()
        while not raw.endswith(b'\n'):
            part=channel.recv(4096)
            if not part or len(raw)+len(part)>2*1024**2:raise RuntimeError('observer child binding response incomplete')
            raw.extend(part)
    value=json.loads(raw)
    if 'error'in value:raise RuntimeError(value['error'])
    if value['request']!=request:raise RuntimeError('observer child response provenance mismatch')
    if not hasattr(ledger,'role_child_bindings'):
        ledger.role_child_bindings=[];original=ledger.snapshot
        def snapshot():return dict(original(),role_child_bindings=list(ledger.role_child_bindings))
        ledger.snapshot=snapshot
    ledger.role_child_bindings.append(value)


def checked(value):
    raw=value['stat']
    if (int(raw.split()[0])!=value['pid']or generation(raw)!=value['starttime']or parent(raw)!=value['parent_pid']or
        not value['pidns']or not value['netns']or not value['boot_id']or len(value['uids'])!=4 or
        not value['nspid']or value['nspid'][0]!=value['pid']):
        raise RuntimeError('normalized process generation or namespace contradiction')
    return value['pid'],value['starttime']


def build(control,bank,external,roles,manager):
    """Carry raw normalization inputs; missing historical identities stay missing."""
    try:
        value=dict(schema='normalized-host-identities-v1',complete=True,context=load_context(control),
             expected_roles=list(ROLES),covered_host=external,manager=manager,roles={},summaries=roles)
        meta=json.loads((control/'container.json').read_text())
        value['container']=dict(id=meta['Id'],owner=meta['Config']['Labels']['keenproxy.memory.owner'],image=meta['Image'])
        value['descendant_bindings']=[json.loads(p.read_text())for p in sorted(control.glob('child-*.json'))]
        for role in ROLES:
            value['roles'][role]={key:json.loads((directory/(role+suffix)).read_text())for key,directory,suffix in
                (('mapping',control,'-mapping.json'),('trace',control,'-trace.json'),
                 ('binding',control,'-identity.json'),('terminal',bank,'-terminal.json'))}
        result=measurement(value)
        value.update(measurement_complete=True,roles_successful=result['roles_successful'],role_exit_statuses=result['role_exit_statuses'])
        return value
    except (OSError,KeyError,TypeError,ValueError,RuntimeError,StopIteration)as exc:
        return dict(schema='normalized-host-identities-v1',complete=False,error=str(exc))


def validate(value):
    """Preserve strict success validation for every existing admission caller."""
    result=measurement(value)
    if not result['roles_successful']:raise RuntimeError('normalized terminal accounting incomplete')
    return result


def measurement(value):
    """Re-establish membership and CPU provenance from producer records, not names."""
    if value.get('schema')!='normalized-host-identities-v1'or value.get('complete')is not True:
        raise RuntimeError('normalized identity inventory incomplete')
    if value['expected_roles']!=list(ROLES)or set(value['roles'])!=set(ROLES)or set(value['summaries'])!=set(ROLES):
        raise RuntimeError('normalized role membership missing or duplicate')
    context=value['context'];host=value['covered_host'];manager=value['manager'];ledger=manager['receipt']
    if (context.get('schema')!='normalization-context-v1'or not context.get('invocation')or not context.get('boot_id')or
        not context.get('run_id')or not context.get('attempt')or not context.get('sha')or not context.get('host_pidns')or
        manager['complete']is not True or not ledger['complete']or ledger['errors']or
        set(manager['roles'])!=set(ROLES)or len(manager['roles'])!=3 or ledger['process_id']!=manager['pid']or
        ledger['started_children']!=len(ledger['children'])):
        raise RuntimeError('normalized producer or invocation incomplete')
    if context.get('controller_pid')!=host['pid']or context.get('controller_starttime')!=host['starttime']:
        raise RuntimeError('normalized covered waiter generation contradiction')
    launcher=context['launcher_identity'];checked(launcher)
    if launcher['pid']!=host['parent_pid']or launcher['pidns']!=context['host_pidns']or launcher['boot_id']!=context['boot_id']:
        raise RuntimeError('normalized launcher ancestry contradiction')
    if (host['status']!=0 or host['finished_ns']<ledger['at_ns']or
        host['inclusive_cpu_ns']<sum(c['user_ns']+c['system_ns']for c in ledger['children'])):
        raise RuntimeError('normalized covered host lifetime or counter contradiction')
    manager_identity=value['manager'].get('process_identity')
    if manager_identity is None or checked(manager_identity)[0]!=manager['pid']or not ledger['at_ns']<=manager_identity['at_ns']<=host['finished_ns']:
        raise RuntimeError('normalized manager generation or lifetime missing')
    identities=set();tracees=set();tracers=set();containers=set();pidns=set();normalized=0;cpu=0;bound_children=[]
    child_ids=ledger.get('host_child_identities')
    if child_ids is None or len(child_ids)!=len(ledger['children']):raise RuntimeError('normalized host descendant identity missing')
    host_children={}
    for child in ledger['children']:
        matches=[r for r in child_ids if r.get('identity',{}).get('pid')==child['pid']and
                 r['began_ns']<=child['started_ns']<=r['identity']['at_ns']<=child['reaped_ns']]
        if len(matches)!=1:raise RuntimeError('normalized host descendant identity ambiguous')
        identity=matches[0]['identity'];key=checked(identity)
        if key in identities or identity['parent_pid']!=manager['pid']or child['status']!=0:
            raise RuntimeError('normalized host descendant overlap or owner mismatch')
        if identity['pidns']!=context['host_pidns']or identity['boot_id']!=context['boot_id']:
            raise RuntimeError('normalized host descendant namespace mismatch')
        if not host['started_ns']<=child['started_ns']<=child['reaped_ns']<=ledger['at_ns']:
            raise RuntimeError('normalized host descendant lifetime contradiction')
        identities.add(key);host_children[child['pid']]=(identity,child)
    for role in ROLES:
        row=value['roles'][role];binding=row['binding'];mapping=row['mapping'];trace=row['trace'];terminal=row['terminal']
        if binding['context']!=context or binding['role']!=role or binding['mapping_sha256']!=fingerprint(mapping):
            raise RuntimeError('normalized source mapping provenance mismatch')
        root=binding['tracee'];tracer=binding['tracer'];producer=binding['producer']
        root_key=checked(root);tracer_key=checked(tracer);producer_key=checked(producer)
        if producer_key!=checked(manager_identity):raise RuntimeError('normalized producer generation contradiction')
        cover=binding['covered_waiter']
        if checked(cover)!=(host['pid'],host['starttime'])or any(p['boot_id']!=context['boot_id']for p in(root,tracer,producer,cover)):
            raise RuntimeError('normalized host owner or boot context contradiction')
        if (any(p['pidns']!=context['host_pidns']for p in(producer,tracer,cover))or
            tracer['uids'][1]!=producer['uids'][1]or cover['uids'][1]!=producer['uids'][1]):
            raise RuntimeError('normalized host owner or namespace mismatch')
        identities.add(checked(cover))
        if producer['pid']!=manager['pid']or producer['pidns']!=context['host_pidns']or not(
            producer_key==(host['pid'],host['starttime'])or producer['parent_pid']==host['pid']):
            raise RuntimeError('normalized producer ownership mismatch')
        if (root_key in tracees or root_key in identities or tracer_key in tracers or
            trace['pid']!=root['pid']or root['pid']!=mapping['host_pid']or root['starttime']!=generation(mapping['host_stat'])or
            int(mapping['host_stat'].split()[0])!=root['pid']or
            root['starttime']!=generation(trace['identity_before'])or int(trace['identity_before'].split()[0])!=root['pid']or
            root['pidns']!=mapping['host_pidns']or root['netns']!=mapping['host_netns']or
            mapping['guest_pid']!=mapping['guest']['pid']or mapping['guest_pid']!=root['nspid'][-1]or
            int(mapping['guest']['stat'].split()[0])!=mapping['guest_pid']or
            generation(mapping['guest']['stat'])!=root['starttime']or
            mapping['guest']['pidns']!=root['pidns']or mapping['guest']['netns']!=root['netns']):
            raise RuntimeError('normalized tracee generation or mapping contradiction')
        trace_supervisor=trace.get('supervisor_identity')
        if trace_supervisor is None or checked(trace_supervisor)!=tracer_key:
            raise RuntimeError('normalized tracer generation unavailable or contradictory')
        if trace_supervisor['boot_id']!=context['boot_id']or trace_supervisor['pidns']!=tracer['pidns']or trace_supervisor['uids']!=tracer['uids']:
            raise RuntimeError('normalized independent tracer owner contradiction')
        trace_waiter=trace.get('waiter_identity')
        if trace_waiter is None or checked(trace_waiter)!=producer_key or trace_waiter['uids']!=producer['uids']:
            raise RuntimeError('normalized independent waiter generation or owner contradiction')
        trace_root=trace.get('tracee_identity')
        if (trace_root is None or checked(trace_root)!=root_key or trace_root['pidns']!=root['pidns']or trace_root['netns']!=root['netns']or
            trace_root['boot_id']!=context['boot_id']or trace_root['uids']!=root['uids']):
            raise RuntimeError('normalized independent tracee binding contradiction')
        if tracer['pid']!=trace['supervisor_pid']or tracer['parent_pid']!=producer['pid']or tracer_key!=checked(host_children[tracer['pid']][0]):
            raise RuntimeError('normalized tracer owner or descendant mismatch')
        if not(host['started_ns']<=trace['started_ns']<=root['at_ns']<=terminal['at_ns']<=trace['finished_ns']<=host['finished_ns']):
            raise RuntimeError('normalized tracee lifetime contradiction')
        receipt=terminal['observer_receipt']
        # Older role-owned child receipts have no host generation. Preserve
        # that gap instead of treating a guest PID as a host process identity.
        child_bindings=receipt.get('role_child_bindings',[])
        if len(child_bindings)!=len(receipt['children'])or receipt['started_children']!=len(receipt['children']):
            raise RuntimeError('normalized role descendant host generation unavailable')
        child_cpu=0
        for descendant in receipt['children']:
            candidates=[b for b in child_bindings if b['request']['child_pid']==descendant['pid']]
            if len(candidates)!=1:raise RuntimeError('normalized role descendant binding missing or duplicate')
            b=candidates[0];key=checked(b['child'])
            if key in identities or key in tracees:raise RuntimeError('normalized role descendant identity overlap')
            if (b['context']!=context or b['role']!=role or checked(b['owner'])!=root_key or
                b['request']['collector_sha256']!=context['producer_sources']['namespace_collector.py']or
                b['child']['parent_pid']!=root['pid']or b['child']['uids']!=root['uids']or
                b['child']['boot_id']!=context['boot_id']or b['owner']['boot_id']!=context['boot_id']or
                b['request']['owner_pid']!=mapping['guest_pid']or generation(b['request']['owner_stat'])!=root_key[1]or
                int(b['request']['owner_stat'].split()[0])!=mapping['guest_pid']or
                b['child']['nspid'][-1]!=descendant['pid']or int(b['request']['child_stat'].split()[0])!=descendant['pid']or
                b['child']['pidns']!=root['pidns']or int(b['child']['netns'].split('[')[1][:-1])!=b['request']['namespace_inode']or
                generation(b['request']['child_stat'])!=key[1]or descendant['parent_pid']!=mapping['guest_pid']or
                not descendant['started_ns']<=b['child']['at_ns']<=descendant['reaped_ns']<=terminal['at_ns']or descendant['status']!=0):
                raise RuntimeError('normalized role descendant generation owner or namespace contradiction')
            if sum(record==b for record in value.get('descendant_bindings',[]))!=1:
                raise RuntimeError('normalized role descendant producer provenance mismatch')
            bound_children.append(key)
            identities.add(key);tracees.add(key);child_cpu+=descendant['user_ns']+descendant['system_ns']
        if (type(trace['status'])is not int or not 0<=trace['status']<=65535 or not os.WIFEXITED(trace['status'])or
            trace['status']!=value['summaries'][role].get('exit_status',trace['status'])):
            raise RuntimeError('normalized role final status contradiction')
        if (terminal['pid']!=mapping['guest_pid']or receipt['process_id']!=terminal['pid']or
            not terminal['complete']or not receipt['complete']or receipt['errors']or
            receipt['child_cpu_ns']!=child_cpu or not receipt['at_ns']<=terminal['at_ns']or
            not terminal['attestation']['exit_callback_registered_first']or
            not terminal['attestation']['workload_end_ns']<=terminal['at_ns']):
            raise RuntimeError('normalized terminal accounting incomplete')
        if (len({r['tid']for r in receipt['threads']})!=len(receipt['threads'])or
            sum(r['cpu_ns']for r in receipt['threads'])!=receipt['self_cpu_ns']or
            terminal['self_before_ns']<receipt['self_cpu_ns']or terminal['all_reaped_children_before_ns']<receipt['child_cpu_ns']or
            round((trace['user_seconds']+trace['system_seconds'])*1e9)!=trace['inclusive_cpu_ns']):
            raise RuntimeError('normalized raw CPU counter contradiction')
        tail=trace['inclusive_cpu_ns']-terminal['self_before_ns']-terminal['all_reaped_children_before_ns']
        observed=receipt['self_cpu_ns']+receipt['child_cpu_ns']+tail
        if tail<0 or observed!=value['summaries'][role]['observer_cpu_ns']:
            raise RuntimeError('normalized role CPU provenance contradiction')
        nested=trace['supervisor_reaped_children_ns']
        child=host_children[tracer['pid']][1]
        if not 0<=nested<=child['user_ns']+child['system_ns']:raise RuntimeError('normalized tracer overlap counter contradiction')
        normalized+=nested;cpu+=observed
        tracees.add(root_key);tracers.add(tracer_key);identities.add(root_key);identities.add(producer_key)
        container=binding['container']
        if container!=value['container']:raise RuntimeError('normalized container owner or source contradiction')
        if not container['id']or not container['owner']or not container['image']:raise RuntimeError('normalized container provenance missing')
        containers.add((container['id'],container['owner']));pidns.add(root['pidns'])
    if len(containers)!=1 or len(pidns)!=1:raise RuntimeError('normalized container membership contradiction')
    if len(bound_children)!=len(value.get('descendant_bindings',[])):
        raise RuntimeError('normalized role descendant producer membership incomplete')
    if host['inclusive_cpu_ns']<normalized:raise RuntimeError('normalized covered host counter contradiction')
    return dict(context=context,identities=identities,tracees=tracees,tracers=tracers,containers=containers,pidns=pidns,
                base_cpu_ns=cpu+host['inclusive_cpu_ns']-normalized,covered_host=host,
                roles_successful=all(value['roles'][r]['trace']['status']==0 for r in ROLES),
                role_exit_statuses={r:value['roles'][r]['trace']['status']for r in ROLES})
