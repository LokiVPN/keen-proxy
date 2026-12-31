"""Pure native-control admission metadata; never invent missing role evidence."""
import json
import os
from pathlib import Path

REFUSAL='fixed client payload does not exceed conservative queue screen; no traffic admitted'


def stimulus(payload, wm, rm):
    if len(wm)!=3 or len(rm)!=3 or any(type(x)is not int or x<=0 for x in wm+rm):
        raise ValueError('incomplete TCP buffer limits')
    return dict(payload=payload,other_payload=65536,connections=32,
        client_rcvbuf_requested=4096,client_slow_read_bytes=512,client_slow_interval=.1,
        tcp_wmem=wm,tcp_rmem=rm,preparation_queue_screen=2*(wm[2]+rm[2])+2*65536+8192+5*5120,
        no_server_buffer_changes=True,no_timeout_or_progress_guarantee=True)


def admissible(value):
    expected=stimulus(value['payload'],value['tcp_wmem'],value['tcp_rmem'])
    if value!=expected:raise ValueError('inconsistent preparation metadata')
    return value['payload']>value['preparation_queue_screen']


def refusal(value):
    if admissible(value):raise ValueError('admissible stimulus is not a refusal')
    return dict(kind='native-preflight-refusal-v1',reason=REFUSAL,exit=1,
                stage='before-role-start',roles_started=False,stimulus=value)


def verified_early(root, status, manager):
    """Only an explicit, matching before-role refusal suppresses summary loading."""
    results=Path(root)/'results';path=results/'preflight-refusal.json'
    if not path.exists():return None
    value=json.loads(path.read_text())
    if (status!=1 or manager.get('roles')!=[] or manager.get('errors')!=[] or
            not manager.get('receipt',{}).get('complete') or
            manager['receipt'].get('started_children')!=0 or manager['receipt'].get('children')!=[]):
        raise RuntimeError('early refusal contradicts role supervision')
    containers=json.loads((Path(root)/'container.json').read_text())
    if len(containers)!=1:raise RuntimeError('ambiguous early-refusal container')
    state=containers[0]['State']
    if state.get('Status')!='exited' or state.get('ExitCode')!=1 or state.get('OOMKilled')is not False or state.get('Running')is not False or state.get('Error'):
        raise RuntimeError('early refusal contradicts container exit')
    actual=json.loads((results/'stimulus.json').read_text())
    if value!=refusal(actual):raise RuntimeError('early refusal metadata mismatch')
    if {p.relative_to(results).as_posix() for p in results.rglob('*')}!={'stimulus.json','preflight-refusal.json'}:
        raise RuntimeError('early refusal contradicts workload artifacts')
    return value


def exit_rss(control):
    """Read exact role wait4 RSS through exit, including final serialization."""
    result=dict(roles={},errors=[],rss_ceiling_bytes=384*1024**2,complete=False)
    seen=set()
    for role in ('echo','client','resources'):
        try:
            mapping=json.loads((control/(role+'-mapping.json')).read_text())
            trace=json.loads((control/(role+'-trace.json')).read_text())
            peak=trace['maximum_rss_kib'];pid=trace['pid']
            if (pid!=mapping['host_pid'] or pid in seen or type(peak)is not int or peak<=0 or
                    not 0<=trace['started_ns']<=trace['finished_ns']):
                raise ValueError('incomplete or mismatched exit RSS')
            seen.add(pid)
            result['roles'][role]=dict(host_pid=pid,guest_pid=mapping['guest_pid'],maximum_rss_kib=peak,status=trace['status'])
            if not os.WIFEXITED(trace['status']):result['errors'].append(role+' signalled or incomplete exit')
            if peak*1024>result['rss_ceiling_bytes']:result['errors'].append(role+' RSS over ceiling')
        except (OSError,KeyError,TypeError,ValueError)as exc:result['errors'].append(role+' '+type(exc).__name__+': '+str(exc))
    result['complete']=len(result['roles'])==3 and not result['errors']
    return result
