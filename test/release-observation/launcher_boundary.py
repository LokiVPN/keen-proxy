"""One independent lifetime waiter outside the measured diagnostic launcher.

The launcher retains preparation, analysis, normalization and serialization.
Only exact waiting, receipt validation and final counter arithmetic live here.
No observation or workload is moved to this external measuring process.
"""
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time

MARKER='__diagnostic_launcher_child__'
_context=None
_scope=None
_sealed=False


def starttime(raw):
    return int(raw.rsplit(')',1)[1].split()[19])


def save(path,value):
    raw=json.dumps(value,indent=2)+'\n'
    if len(raw.encode())>2*1024**2:raise RuntimeError('launcher receipt over JSON cap')
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(raw)


def consume_child():
    """Accept only the direct child of the recorded external measuring parent."""
    global _context
    if len(sys.argv)>4 and sys.argv[1]==MARKER:
        parent,generation=int(sys.argv[2]),int(sys.argv[3]);path=Path(sys.argv[4])
        if os.getppid()!=parent or starttime(Path(f'/proc/{parent}/stat').read_text())!=generation:
            raise RuntimeError('launcher measurement parent mismatch')
        _context=path
        del sys.argv[1:5]
    return _context is not None


def set_scope(accounting,covered,excluded=(),measure_only=False,non_cpu_admission=False):
    """Describe already-accounted direct host children; never list them twice.

    Existing role/tracee normalization remains inside the measured launcher.
    The outer wait adds only host CPU missing from that existing total.
    """
    global _scope
    _scope=dict(base_cpu_ns=round(accounting.get('exclusive_cpu_seconds',0)*1e9)
                if accounting.get('exclusive_cpu_seconds')is not None else None,
                complete=accounting.get('complete')is True,covered=list(covered),excluded=list(excluded),
                duration_seconds=accounting.get('duration_seconds'),measure_only=measure_only,
                non_cpu_admission=non_cpu_admission,
                tracees_already_normalized=accounting.get('full_role_receipts',{}))


def seal():
    """Record settlement inside the measured process, without an early CPU total."""
    global _sealed
    if _context is None or _sealed:return
    tasks=list(Path('/proc/self/task').iterdir())
    children={p.name:(p/'children').read_text().split()for p in tasks}
    value=dict(pid=os.getpid(),parent_pid=os.getppid(),starttime=starttime(Path('/proc/self/stat').read_text()),
               at_ns=time.monotonic_ns(),threads=[int(p.name)for p in tasks],children=children,
               scope=_scope,settled=len(tasks)==1 and threading.active_count()==1 and not any(children.values()))
    save(_context,value);_sealed=True


def reconcile(sealed,external):
    """Add the whole launcher once; reject missing, contradictory or live data."""
    try:
        if type(external['inclusive_cpu_ns'])is not int or external['inclusive_cpu_ns']<0:
            raise RuntimeError('invalid external launcher CPU')
        if int(external['identity_before'].split()[0])!=external['pid']or starttime(external['identity_before'])!=external['starttime']:
            raise RuntimeError('external launcher generation contradiction')
        if not sealed or sealed['settled']is not True or sealed['pid']!=external['pid']or sealed['starttime']!=external['starttime']or sealed['parent_pid']!=external['parent_pid']:
            raise RuntimeError('launcher identity or settlement incomplete')
        if sealed['threads']!=[sealed['pid']]or set(sealed['children'])!={str(sealed['pid'])}or any(sealed['children'].values()):
            raise RuntimeError('launcher settlement contradicts live descendants')
        if not external['started_ns']<=sealed['at_ns']<=external['finished_ns']or not os.WIFEXITED(external['status']):
            raise RuntimeError('launcher lifetime or exit incomplete')
        scope=sealed['scope']
        if not scope or scope['complete']is not True:raise RuntimeError('launcher scope incomplete')
        if type(scope['measure_only'])is not bool or type(scope['non_cpu_admission'])is not bool:
            raise RuntimeError('invalid launcher scope mode')
        if scope['measure_only']and(scope['duration_seconds']is not None or scope['non_cpu_admission']):
            raise RuntimeError('measurement-only scope claims workload admission')
        all_children=scope['covered']+scope['excluded'];identities=set()
        for row in all_children:
            key=(row['pid'],row['starttime'])
            if int(row['identity_before'].split()[0])!=row['pid']or starttime(row['identity_before'])!=row['starttime']:
                raise RuntimeError('launcher child generation contradiction')
            if key in identities or row['parent_pid']!=sealed['pid']or not os.WIFEXITED(row['status']):
                raise RuntimeError('duplicate or foreign launcher child')
            identities.add(key)
            if not external['started_ns']<=row['started_ns']<=row['finished_ns']<=sealed['at_ns']:
                raise RuntimeError('launcher child outside lifetime')
            if type(row['inclusive_cpu_ns'])is not int or row['inclusive_cpu_ns']<0:
                raise RuntimeError('invalid launcher child CPU')
        covered=sum(x['inclusive_cpu_ns']for x in scope['covered'])
        excluded=sum(x['inclusive_cpu_ns']for x in scope['excluded'])
        base=scope['base_cpu_ns'];extra=external['inclusive_cpu_ns']-covered-excluded
        if type(base)is not int or base<0 or extra<0:raise RuntimeError('launcher CPU does not enclose children')
        total=base+extra;duration=scope['duration_seconds']
        if duration is not None and (not isinstance(duration,(int,float))or isinstance(duration,bool)or not math.isfinite(duration)or duration<=0):
            raise RuntimeError('invalid resource-frame duration')
        fraction=total/1e9/(2*duration)if duration is not None and duration>0 else None
        admitted=bool(external['status']==0 and not scope['measure_only']and scope['non_cpu_admission']and fraction is not None and fraction<=.05)
        return dict(complete=True,base_cpu_ns=base,covered_host_cpu_ns=covered,excluded_workload_host_cpu_ns=excluded,
                    launcher_inclusive_cpu_ns=external['inclusive_cpu_ns'],additional_launcher_cpu_ns=extra,
                    observer_cpu_ns=total,duration_seconds=duration,fraction_two_cores=fraction,
                    budget_cpu_seconds=.1*duration if fraction is not None else None,
                    admitted=admitted,measure_only=scope['measure_only'],error=None)
    except (KeyError,TypeError,ValueError,RuntimeError,AttributeError,IndexError,OverflowError)as exc:
        return dict(complete=False,admitted=False,observer_cpu_ns=None,error=str(exc))


def launch(argv,destination):
    """One external meter; its own waiting/report overhead is explicitly outside."""
    with tempfile.TemporaryDirectory(prefix='diagnostic-launcher-')as temp:
        receipt=Path(temp)/'sealed.json';parent=os.getpid();parent_start=starttime(Path('/proc/self/stat').read_text())
        began=time.monotonic_ns()
        child=subprocess.Popen([argv[0],'-B',argv[1],MARKER,str(parent),str(parent_start),str(receipt),*argv[2:]])
        before=Path(f'/proc/{child.pid}/stat').read_text()
        found,status,usage=os.wait4(child.pid,0);child.returncode=os.waitstatus_to_exitcode(status)
        external=dict(pid=found,parent_pid=parent,starttime=starttime(before),identity_before=before,
             started_ns=began,finished_ns=time.monotonic_ns(),status=status,
             inclusive_cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),maximum_rss_kib=usage.ru_maxrss)
        try:sealed=json.loads(receipt.read_text())if receipt.exists()else None
        except (OSError,ValueError):sealed=None
        result=reconcile(sealed,external)
        # Failed admission may not turn an original nonzero exit into success.
        code=child.returncode
        if code==0 and (not result['complete']or not(result.get('measure_only')or result['admitted'])):code=1
        destination=Path(destination)
        if not destination.parent.exists():destination=destination.parent.parent/('exit-'+destination.parent.name)
        save(destination/'launcher-wait4.json',external)
        save(destination/'launcher-sealed.json',sealed)
        save(destination/'launcher-measurement.json',dict(result,original_launcher_exit=child.returncode,exit=code,
             outside='independent parent startup, exact wait4, receipt checks, final arithmetic and these three measurement files; GNU time separate'))
        return code


def entry(main):
    """Run only as the direct measured child of the single external CLI."""
    consume_child()
    if _context is not None:
        try:
            return main()
        finally:
            try:seal()
            except (OSError,ValueError,RuntimeError)as exc:
                # The external meter rejects the absent receipt; retain the
                # measured launcher's own original exception/exit status.
                print('launcher settlement receipt failed: '+type(exc).__name__,file=sys.stderr)
    raise RuntimeError('diagnostic launcher requires the external launcher_boundary.py entry')


def wait_child(process,started_ns=None):
    """Exact direct workload wait used only for disjoint host-work exclusion."""
    before=Path(f'/proc/{process.pid}/stat').read_text();began=started_ns if started_ns is not None else time.monotonic_ns()
    try:
        found,status,usage=os.wait4(process.pid,0)
    except BaseException:
        # Match subprocess.run's exceptional cleanup without leaving a child.
        try:process.kill()
        except ProcessLookupError:pass
        found,status,usage=os.wait4(process.pid,0)
        process.returncode=os.waitstatus_to_exitcode(status)
        raise
    process.returncode=os.waitstatus_to_exitcode(status)
    return dict(pid=found,parent_pid=os.getpid(),identity_before=before,starttime=starttime(before),started_ns=began,
         finished_ns=time.monotonic_ns(),status=status,inclusive_cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9))


def covered_receipt(value):
    """Adapt an existing direct-child wait4 receipt without adding its CPU again."""
    return dict(pid=value['pid'],parent_pid=value['parent_pid'],
         identity_before=value['identity_before'],starttime=starttime(value['identity_before']),started_ns=value['started_ns'],
         finished_ns=value['finished_ns'],status=value['status'],inclusive_cpu_ns=value['cpu_ns'])


if __name__=='__main__':
    import argparse
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('script',type=Path)
    parser.add_argument('arguments',nargs=argparse.REMAINDER)
    options=parser.parse_args()
    raise SystemExit(launch([sys.executable,str(options.script.resolve()),*options.arguments],options.output))
