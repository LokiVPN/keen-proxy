"""Exact callback-collection identity attestations; never borrow sampler proofs."""
import os
from pathlib import Path
import time


def capture(active,held,registered,registration,read_identity,sequence):
    """Run after this callback's TCP capture, without a wait or retry."""
    pid=os.getpid();tid=active['tid'];tcp=active['tcp'];fresh={}
    result=dict(id=f'{pid}:{tid}:{sequence}',producer_pid=pid,
        pidns=os.readlink('/proc/self/ns/pid'),netns=os.readlink('/proc/self/ns/net'),
        cid=active['cid'],op=active['op'],cookie=tcp['cookie'],local=active['local'],peer=active['peer'],
        snapshot_begin_ns=tcp['snapshot_begin_ns'],snapshot_end_ns=tcp['snapshot_end_ns'],
        registration=registration,held=[],fresh=fresh,complete=False)
    for kind,fd in zip(('schedstat','stat'),held):
        stat=os.fstat(fd)
        result['held'].append(dict(owner_pid=pid,fd=fd,purpose=kind,path=os.readlink(f'/proc/self/fd/{fd}'),device=stat.st_dev,inode=stat.st_ino))
    try:value=read_identity(pid,tid,receipt=fresh)
    except Exception as exc:
        result.update(error=type(exc).__name__,finished_ns=time.monotonic_ns())
        return result
    result.update(registered=registered,fresh_starttime=value,finished_ns=time.monotonic_ns(),complete=value==registered)
    return result


def check(active,binding,closed):
    """Return the narrow result/reason, independently of global quality or CPU."""
    try:
        if not binding['complete']:return False,'incomplete-binding'
        identity=active['task_identity'];tcp=active['tcp'];fresh=binding['fresh'];reg=binding['registration']
        if active.get('binding_id')!=binding['id']:return False,'snapshot-id'
        for key in ('cid','op','local','peer'):
            if active[key]!=binding[key]:return False,'operation-'+key
        if tcp['cookie']!=binding['cookie']:return False,'cookie'
        if (tcp['snapshot_begin_ns'],tcp['snapshot_end_ns'])!=(binding['snapshot_begin_ns'],binding['snapshot_end_ns']):return False,'snapshot-bracket'
        if not active['eligible']or tcp['state']!=1 or tcp['state_after']!=1:return False,'ineligible-socket'
        if identity['binding_id']!=binding['id']:return False,'identity-snapshot-id'
        if identity['pid']!=binding['producer_pid']or identity['pid']!=fresh['pid']:return False,'task-pid'
        if identity['tid']!=active['tid']or identity['tid']!=fresh['tid']:return False,'task-tid'
        if identity['starttime']!=binding['registered']or identity['starttime']!=fresh['starttime']:return False,'task-starttime'
        if identity['fds']!=[x['fd']for x in binding['held']]:return False,'task-fds'
        if reg['pid']!=identity['pid']or reg['tid']!=identity['tid']or reg['starttime']!=identity['starttime']:return False,'registration-identity'
        if not reg['finished_ns']<=tcp['snapshot_begin_ns']<=tcp['snapshot_end_ns']<=fresh['at_ns']<=fresh['opened_ns']<=fresh['read_finished_ns']<=fresh['closed_ns']<=fresh['finished_ns']<=binding['finished_ns']<=active['at_ns']<closed['at_ns']:return False,'chronology'
        if fresh.get('error')or fresh.get('close_error')or fresh['close_result']!=0 or fresh['path']!=f"/proc/{identity['pid']}/task/{identity['tid']}/stat":return False,'fresh-read'
        if (binding['pidns'],binding['netns'])!=(reg['pidns'],reg['netns']):return False,'namespace'
        if len(binding['held'])!=2:return False,'held-count'
        for index,h in enumerate(binding['held']):
            purpose=('schedstat','stat')[index]
            if h['owner_pid']!=identity['pid']or h['purpose']!=purpose or h['path']!=f"/proc/{identity['pid']}/task/{identity['tid']}/{purpose}"or h!=reg['held'][index]:return False,'held-owner-lifetime'
            if not any(c['pid']==identity['pid']and c['tid']==identity['tid']and c['starttime']==identity['starttime']and c['fd']==h['fd']and c['errno']==9 and c['at_ns']>binding['finished_ns']for c in closed['held_retirements']):return False,'held-retirement'
        return True,'exact-callback-binding'
    except (KeyError,TypeError,ValueError):return False,'missing-binding-field'


def check_bank(echo):
    """The selected exact subgate, separate from the full CPU/coverage decision."""
    try:
        bindings={b['id']:b for b in echo['exact_bindings']}
        if len(bindings)!=32 or len(echo['last_active'])!=32:return False
        closes={x['cid']:dict(x,held_retirements=echo['closed'])for x in echo['events']if x['event']=='close'}
        return all(check(a,bindings[a['binding_id']],closes[a['cid']])[0]for a in echo['last_active'].values())
    except (KeyError,TypeError,ValueError):return False


def check_timeout_pair(begin,timeout,bindings,closed):
    """Bind two sequential captures to one failed write, never a previous write."""
    from write_frontier import classify
    try:
        if begin['event']!='begin' or timeout['event']!='timeout':return False,'pair-event'
        for key in ('cid','op','tid','local','peer','begin_ns','write_frontier'):
            if begin[key]!=timeout[key]:return False,'pair-operation-'+key
        if not begin['pending'] or not timeout['pending'] or begin['action']!=timeout['action'] or begin['action']!='write':return False,'pair-not-pending-write'
        for label,record in [('begin',begin),('timeout',timeout)]:
            ok,reason=check(record,bindings[record['binding_id']],closed)
            if not ok:return False,label+'-'+reason
        first=bindings[begin['binding_id']];last=bindings[timeout['binding_id']]
        if first['id']==last['id']:return False,'pair-reused-snapshot'
        if any(first[k]!=last[k]for k in ('producer_pid','pidns','netns','registered','held')):return False,'pair-owner'
        if (begin['task_identity']|{'binding_id':None})!=(timeout['task_identity']|{'binding_id':None}):return False,'pair-task-identity'
        if not begin['begin_ns']<=begin['tcp']['snapshot_begin_ns']<=begin['tcp']['snapshot_end_ns']<begin['at_ns']<=timeout['timeout_ns']<=timeout['tcp']['snapshot_begin_ns']:return False,'pair-chronology'
        result=classify(begin['write_frontier'],timeout['tcp'],timeout['cid'],timeout['op'],timeout['local'],timeout['peer'],True)
        if result['kind']=='insufficient-data':return False,'pair-byte-frontier'
        return True,'exact-timeout-'+result['kind']
    except (KeyError,TypeError,ValueError):return False,'missing-timeout-pair-field'


def check_timeout_bank(echo):
    """Opt-in multiwrite case; the original exactly-32 bank remains unchanged."""
    try:
        callbacks=echo['bound_callbacks'];begins=[x for x in callbacks if x['event']=='begin']
        timeouts=[x for x in callbacks if x['event']=='timeout']
        bindings={b['id']:b for b in echo['exact_bindings']}
        if len(begins)!=33 or len(timeouts)!=1 or len(callbacks)!=34 or len(bindings)!=34 or len(echo['exact_bindings'])!=34:return False
        if {x['binding_id']for x in callbacks}!=set(bindings):return False
        closes={x['cid']:dict(x,held_retirements=echo['closed'])for x in echo['events']if x['event']=='close'}
        if len(closes)!=32 or sum(x['event']=='close'for x in echo['events'])!=32 or any(x['eligible']for x in closes.values()):return False
        if any(not check(x,bindings[x['binding_id']],closes[x['cid']])[0]for x in callbacks):return False
        if len(echo['latest_attempted'])!=32 or len(echo['last_active'])!=32:return False
        for key,attempt in echo['latest_attempted'].items():
            active=echo['last_active'][key]
            if active!=attempt or not any(x==active for x in begins):return False
        timeout=timeouts[0];same=[x for x in begins if (x['cid'],x['op'])==(timeout['cid'],timeout['op'])]
        return len(same)==1 and check_timeout_pair(same[0],timeout,bindings,closes[timeout['cid']])[0]
    except (KeyError,TypeError,ValueError):return False
