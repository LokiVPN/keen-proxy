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
    value=read_identity(pid,tid,receipt=fresh)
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
