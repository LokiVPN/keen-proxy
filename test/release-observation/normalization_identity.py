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

ROLES=('echo','client','resources')


def generation(raw):return int(raw.rsplit(')',1)[1].split()[19])
def parent(raw):return int(raw.rsplit(')',1)[1].split()[1])
def fingerprint(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
def sources():return {name:hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                      for name in('normalization_identity.py','host_control.py','exit_supervisor.py')}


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
        for role in ROLES:
            value['roles'][role]={key:json.loads((directory/(role+suffix)).read_text())for key,directory,suffix in
                (('mapping',control,'-mapping.json'),('trace',control,'-trace.json'),
                 ('binding',control,'-identity.json'),('terminal',bank,'-terminal.json'))}
        validate(value)
        return value
    except (OSError,KeyError,TypeError,ValueError,RuntimeError,StopIteration)as exc:
        return dict(schema='normalized-host-identities-v1',complete=False,error=str(exc))


def validate(value):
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
    identities=set();tracees=set();tracers=set();containers=set();pidns=set();normalized=0;cpu=0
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
            root['pid']!=mapping['host_pid']or root['starttime']!=generation(mapping['host_stat'])or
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
        if receipt['children']or receipt['started_children']!=0:
            raise RuntimeError('normalized role descendant host generation unavailable')
        if (terminal['pid']!=mapping['guest_pid']or receipt['process_id']!=terminal['pid']or
            not terminal['complete']or not receipt['complete']or receipt['errors']or trace['status']!=0 or
            receipt['child_cpu_ns']!=0 or not receipt['at_ns']<=terminal['at_ns']or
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
    if host['inclusive_cpu_ns']<normalized:raise RuntimeError('normalized covered host counter contradiction')
    return dict(context=context,identities=identities,tracees=tracees,tracers=tracers,containers=containers,pidns=pidns,
                base_cpu_ns=cpu+host['inclusive_cpu_ns']-normalized,covered_host=host)
