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


def set_scope(accounting,covered,excluded=(),measure_only=False,non_cpu_admission=False,
              mixed=(),outside=(),external_requirements=()):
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
                mixed=list(mixed),outside=list(outside),external_requirements=list(external_requirements),
                base_normalization_kind=accounting.get('base_normalization_kind'),
                normalization_identity=accounting.get('normalization_identity'),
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
        mixed=scope.get('mixed',[]);outside=scope.get('outside',[])
        all_children=scope['covered']+scope['excluded']+mixed;identities=set()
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
        # Purity is a source/call-site claim, never inferred from a command
        # name. The proof binds that reviewed boundary to this exact child.
        for row in scope['excluded']:
            proof=row.get('non_diagnostic_boundary',{})
            if (proof.get('identity')!=[row['pid'],row['starttime']]or
                proof.get('source_sha256')is None or len(proof['source_sha256'])!=64 or
                any(c not in '0123456789abcdef'for c in proof['source_sha256'])or
                not proof.get('source_boundary')or proof.get('diagnostic_work_absent')is not True):
                raise RuntimeError('unproven non-diagnostic child exclusion')
        covered=sum(x['inclusive_cpu_ns']for x in scope['covered'])
        excluded=sum(x['inclusive_cpu_ns']for x in scope['excluded'])
        base=scope['base_cpu_ns'];extra=external['inclusive_cpu_ns']-covered-excluded
        if type(base)is not int or base<0 or extra<0:raise RuntimeError('launcher CPU does not enclose children')
        # Docker tracees are outside the host CLI tree. Their exact waiter is
        # already inside H/L; subtract only its measured reaped-child counter.
        normalized=None
        if scope.get('base_normalization_kind')=='roles':
            from normalization_identity import measurement
            normalized=measurement(scope.get('normalization_identity')or{})
            if scope['tracees_already_normalized']!=scope['normalization_identity']['summaries']:
                raise RuntimeError('normalized role summary membership contradiction')
            enclosed=normalized['covered_host'];launcher=normalized['context']['launcher_identity']
            covers=[r for r in scope['covered']if r==enclosed or
                    ((r['pid'],r['starttime'])==(launcher['pid'],launcher['starttime'])and
                     r['started_ns']<=enclosed['started_ns']<=enclosed['finished_ns']<=r['finished_ns'])]
            if len(covers)!=1:raise RuntimeError('normalized covered host identity missing or ambiguous')
            covering=covers[0]
            expected_base=normalized['base_cpu_ns']+covering['inclusive_cpu_ns']-enclosed['inclusive_cpu_ns']+sum(r['inclusive_cpu_ns']for r in scope['covered']if r!=covering)
            if base!=expected_base:raise RuntimeError('normalized base CPU provenance contradiction')
        elif outside:
            if (scope.get('base_normalization_kind')!='host-only'or scope.get('tracees_already_normalized')or
                scope.get('normalization_identity')or base!=covered):
                raise RuntimeError('base normalization provenance missing or contradictory')
        outside_cpu=0;outside_mixed=0;seen=set();tracees=set();waiters=set()
        for bundle in outside:
            trace=bundle['trace'];mapping=bundle['mapping'];waiter=bundle['waiter']
            host=bundle['covered_host'];name=bundle['name']
            key=(trace['pid'],starttime(trace['identity_before']))
            waiter_key=(waiter['pid'],waiter['starttime'])
            if normalized is not None and key in normalized['identities']:
                raise RuntimeError('external process overlaps normalized scope')
            if name in seen or key in tracees or key in identities or key in waiters or waiter_key in waiters or waiter_key in identities or waiter_key in tracees:
                raise RuntimeError('duplicate or overlapping external accounting')
            seen.add(name);tracees.add(key);waiters.add(waiter_key)
            if host not in scope['covered']or waiter['parent_pid']!=host['pid']:
                raise RuntimeError('external waiter outside covered host')
            if (int(waiter['identity_before'].split()[0])!=waiter['pid']or
                starttime(waiter['identity_before'])!=waiter['starttime']or
                not host['started_ns']<=waiter['started_ns']<=trace['started_ns']<=trace['finished_ns']<=waiter['finished_ns']<=host['finished_ns']or
                not os.WIFEXITED(waiter['status'])or waiter['status']!=0 or not os.WIFEXITED(trace['status'])):
                raise RuntimeError('external waiter identity or lifetime incomplete')
            tracer=bundle['tracer_identity']
            tracer_pid=int(tracer.split()[0]);tracer_parent=int(tracer.rsplit(')',1)[1].split()[1])
            if tracer_pid!=trace['supervisor_pid']or not(tracer_parent==waiter['pid']or
                    tracer_pid==waiter['pid']and starttime(tracer)==waiter['starttime']):
                raise RuntimeError('external tracer ancestry incomplete')
            parent=int(trace['identity_before'].rsplit(')',1)[1].split()[1])
            if (int(trace['identity_before'].split()[0])!=trace['pid']or mapping['host_pid']!=trace['pid']or
                starttime(mapping['host_stat'])!=key[1]or int(mapping['host_stat'].split()[0])!=trace['pid']or
                not mapping['owner']or not mapping['container']or
                parent in {sealed['pid'],waiter['pid'],*(row['pid']for row in all_children)}or
                not(bundle.get('diagnostic_boundary')=='evidence-handoff'or
                    bundle.get('diagnostic_boundary')=='diagnostic-results-producer'and
                    name=='diagnostic-results-producer'and scope['measure_only']and
                    scope.get('base_normalization_kind')=='host-only')or bundle.get('source_sha256')is None or
                len(bundle['source_sha256'])!=64 or any(c not in '0123456789abcdef'for c in bundle['source_sha256'])or
                mapping.get('source_sha256')!=bundle['source_sha256']):
                raise RuntimeError('external tracee ownership or source incomplete')
            if normalized is not None:
                from normalization_identity import checked
                if bundle.get('normalization_context')!=normalized['context']:
                    raise RuntimeError('external normalization invocation mismatch')
                external_identity=bundle.get('process_identity')
                if external_identity is None or checked(external_identity)!=key:
                    raise RuntimeError('external process generation missing or contradictory')
                if (external_identity['boot_id']!=normalized['context']['boot_id']or
                    external_identity['pidns']!=mapping['guest']['pidns']or external_identity['netns']!=mapping['guest']['netns']or
                    external_identity['nspid'][-1]!=mapping['guest']['pid']):
                    raise RuntimeError('external process namespace mapping contradiction')
                supervisor=trace.get('supervisor_identity');waiting=trace.get('waiter_identity')
                if supervisor is None or waiting is None:
                    raise RuntimeError('external supervisor or waiter identity missing')
                wrapper_key=checked(supervisor)if tracer_pid==waiter['pid']else checked(waiting)
                expected_parent=(host['pid'],host['starttime'])if tracer_pid==waiter['pid']else waiter_key
                if (checked(supervisor)!=(tracer_pid,starttime(tracer))or wrapper_key!=waiter_key or
                    (checked(waiting)if tracer_pid==waiter['pid']else (waiting['pid'],waiting['starttime']))!=expected_parent or
                    supervisor['parent_pid']!=waiting['pid']or
                    (tracer_pid!=waiter['pid']and supervisor['uids'][1]!=waiting['uids'][1])or
                    any(p['boot_id']!=normalized['context']['boot_id']or p['pidns']!=normalized['context']['host_pidns']for p in(supervisor,waiting))):
                    raise RuntimeError('external supervisor or waiter generation context contradiction')
                if key in normalized['identities']:raise RuntimeError('external process overlaps normalized scope')
                if any(pid==key[0]for pid,_ in normalized['identities']):
                    raise RuntimeError('external normalized PID generation conflict')
                if mapping['container']in{cid for cid,_ in normalized['containers']}or external_identity['pidns']in normalized['pidns']:
                    raise RuntimeError('external container or namespace separation unproven')
                if waiter_key in normalized['tracees']or waiter_key in normalized['tracers']or tracer_pid in{pid for pid,_ in normalized['tracers']}:
                    raise RuntimeError('external waiter or tracer normalization overlap')
            total_trace=trace['inclusive_cpu_ns'];nested=trace['supervisor_reaped_children_ns']
            if (type(total_trace)is not int or type(nested)is not int or
                not 0<=nested<=total_trace or type(waiter['inclusive_cpu_ns'])is not int or
                not nested<=waiter['inclusive_cpu_ns']<=host['inclusive_cpu_ns']):
                raise RuntimeError('external tracee normalization contradiction')
            if bundle.get('cost_class')=='mixed':outside_mixed+=total_trace
            elif not(bundle.get('cost_class')=='diagnostic'and bundle.get('diagnostic_evidence_only')is True):
                raise RuntimeError('external handoff classification unproven')
            outside_cpu+=total_trace-nested
        requirements=scope.get('external_requirements',[])
        if len(requirements)!=len(set(requirements))or seen-set(requirements):
            raise RuntimeError('external accounting requirement contradiction')
        missing=sorted(set(requirements)-seen)
        known_total=base+extra+outside_cpu
        mixed_cpu=sum(row['inclusive_cpu_ns']for row in mixed)+outside_mixed
        lower=known_total-mixed_cpu
        if lower<0:raise RuntimeError('mixed tree counter exceeds known scope')
        classification_complete=not mixed and not outside_mixed and not missing
        total=known_total if classification_complete else None
        duration=scope['duration_seconds']
        if duration is not None and (not isinstance(duration,(int,float))or isinstance(duration,bool)or not math.isfinite(duration)or duration<=0):
            raise RuntimeError('invalid resource-frame duration')
        fraction=total/1e9/(2*duration)if total is not None and duration is not None and duration>0 else None
        roles_successful=normalized is None or normalized['roles_successful']
        admitted=bool(roles_successful and external['status']==0 and all(row['status']==0 for row in all_children)and
                      all(row['trace']['status']==0 for row in outside)and not scope['measure_only']and
                      scope['non_cpu_admission']and fraction is not None and fraction<=.05)
        return dict(roles_successful=roles_successful,complete=classification_complete,measurement_complete=not missing,classification_complete=classification_complete,
                    base_cpu_ns=base,covered_host_cpu_ns=covered,excluded_workload_host_cpu_ns=excluded,
                    launcher_inclusive_cpu_ns=external['inclusive_cpu_ns'],additional_launcher_cpu_ns=extra,
                    external_tracee_net_cpu_ns=outside_cpu,unpartitioned_mixed_cpu_ns=mixed_cpu,
                    known_scope_cpu_ns=known_total,diagnostic_lower_bound_cpu_ns=lower,
                    diagnostic_upper_bound_cpu_ns=known_total if not missing else None,
                    missing_external=missing,
                    observer_cpu_ns=total,duration_seconds=duration,fraction_two_cores=fraction,
                    budget_cpu_seconds=.1*duration if fraction is not None else None,
                    admitted=admitted,measure_only=scope['measure_only'],
                    error=None if classification_complete else 'diagnostic classification or external accounting incomplete')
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
        external=dict(pid=found,parent_pid=parent,parent_starttime=parent_start,starttime=starttime(before),identity_before=before,
             started_ns=began,finished_ns=time.monotonic_ns(),status=status,
             inclusive_cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),maximum_rss_kib=usage.ru_maxrss,
             user_seconds=usage.ru_utime,system_seconds=usage.ru_stime)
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
    """Retain an exact direct-child tree counter without assuming its purpose."""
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
         finished_ns=time.monotonic_ns(),status=status,inclusive_cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),
         user_seconds=usage.ru_utime,system_seconds=usage.ru_stime)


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
