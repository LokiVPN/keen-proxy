"""One real selected make prefix, physically stopped before application builds.

The frozen Makefile and every executed native prefix command remain intact.
Only the disposable selected driver gains a mandatory mode guard and stop.
No ownership helper is extracted, copied as a helper, or executed.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import sys
import time

from common import SOURCE, admission
from launcher_boundary import consume_child, entry, launch, set_scope, save
from normalization_identity import capture, create_context

MODE = 'selected-fixture-copy-only-v1'
DRIVER_HASH = '8c801195591faee470a608c0f2adb71295ede286787ae6b584c26ccffb4a6c59'
MAKE_HASH = '94416b4657f43da10fd4b04a4b4d86ff32fd9d75aabebb97f9585a97b059fcea'
COPY = 'cp -R "$ROOT/test/memory" "$OUT/fixture"\n'
RECIPE = 'memory-stress:\n\tsh test/memory/run.sh --stress\n'


def digest(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def reject(condition, reason):
    if not condition:raise RuntimeError(reason)


def split_driver(text):
    """Keep the original prefix and remove unreachable ownership-helper code."""
    reject(text.count(COPY)==1, 'prefix copy marker missing or repeated')
    prefix=text.split(COPY)[0]
    begin='# Walk only the mounted output trees, without following links or changing modes.\n'
    end='# A helper is necessary after an exited/OOMKilled workload: docker exec cannot run.\n'
    reject(prefix.count(begin)==prefix.count(end)==1, 'prefix ownership markers changed')
    prefix=prefix.split(begin)[0]+end+prefix.split(end)[1]
    begin='normalize_evidence() {\n';end='# Register cleanup before creating any Docker resource.\n'
    lines=prefix.splitlines(keepends=True)
    starts=[i for i,line in enumerate(lines)if line==begin]
    ends=[i for i,line in enumerate(lines)if line==end]
    reject(len(starts)==len(ends)==1 and starts[0]<ends[0], 'prefix cleanup markers changed')
    # The original no-dirty return is retained; this mode never permits handoff.
    refusal=('normalize_evidence() {\n'
             '    if [ "$EVIDENCE_DIRTY" != 1 ]; then\n        return 0\n    fi\n'
             '    echo "ERROR: ownership handoff forbidden in selected prefix" >&2\n    return 1\n}\n\n')
    return ''.join(lines[:starts[0]])+refusal+''.join(lines[ends[0]:])


def verification_exit(code, result):
    """Preserve the measured failure before checking the expected positive case."""
    if result['original_launcher_exit']!=0:
        reject(code==result['original_launcher_exit'],'prefix original exit contradiction')
        return code
    # Expected mixed accounting is a negative admission, not a failed control.
    reject(code==1 and result['measurement_complete']and
           not result['classification_complete']and result['observer_cpu_ns']is None and not result['admitted']and
           result['duration_seconds']is None and result['fraction_two_cores']is None and result['budget_cpu_seconds']is None,
           'prefix uncertainty or original exit was hidden')
    return 0


def render_driver(text, root):
    """A missing selection fails before native setup; no later driver is present."""
    guard=(f'if [ "$#" != 1 ] || [ "$1" != --stress ] || '
           f'[ "${{KEENPROXY_MAKE_PREFIX_MODE-}}" != {shlex.quote(MODE)} ] || '
           '[ "${KEENPROXY_NO_LOAD-}" != 1 ]; then\n'
           '    echo "ERROR: explicit selected prefix mode required" >&2\n    exit 64\nfi\n')
    prefix=split_driver(text)
    prefix=prefix.replace('set -eu\n','set -eu\n'+guard,1)
    anchor='ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)\n'
    reject(prefix.count(anchor)==1, 'prefix root marker changed')
    prefix=prefix.replace(anchor,anchor+f'[ "$ROOT" = {shlex.quote(str(root.resolve()))} ] || exit 65\n',1)
    stopped=(f'\n[ "$MODE" = stress ] && [ "$IMAGE_OWNED" = 0 ] && '
             '[ "$CONTAINER_OWNED" = 0 ] && [ "$HANDOFF_OWNED" = 0 ] && '
             '[ "$EVIDENCE_DIRTY" = 0 ] && [ "$EVIDENCE_QUIESCENT" = 1 ] || '
             'fail "prefix lifecycle changed"\n'
             f'{shlex.quote(sys.executable)} -B {shlex.quote(str(Path(__file__).resolve()))} '
             'record "$OUT" "$ROOT" "$$"\nexit 0\n')
    return prefix+'times >"$OUT/prefix-before-copy.times"\n'+COPY+'times >"$OUT/prefix-after-copy.times"\n'+stopped


def inventory(root):
    """Retain every copied file, including selected additions; reject links."""
    rows={}
    for path in sorted(root.rglob('*')):
        reject(not path.is_symlink(), 'prefix fixture contains a link')
        if path.is_file():rows[str(path.relative_to(root))]=dict(bytes=path.stat().st_size,sha256=digest(path))
    return rows


def checked_identity(value):
    raw=value['stat'];fields=raw.rsplit(')',1)[1].split()
    reject((int(raw.split()[0]),int(fields[19]),int(fields[1]))==
           (value['pid'],value['starttime'],value['parent_pid']), 'prefix generation contradiction')
    reject(value['nspid']and value['nspid'][0]==value['pid'],'prefix namespace PID contradiction')
    return value['pid'],value['starttime']


def validate_owned(row, context):
    """Accept original exact wait4 and two pre-exec identities, never late data."""
    reject(all(name in row for name in ('producer','independent','wait4','released_ns')),'prefix owned record incomplete')
    producer=row['producer'];independent=row['independent'];wait=row['wait4']
    key=checked_identity(producer)
    reject(key==checked_identity(independent)==(wait['pid'],wait['starttime']), 'prefix identity mismatch')
    reject(producer['parent_pid']==independent['parent_pid']==wait['parent_pid']==context['launcher_identity']['pid'],
           'prefix foreign owner')
    for field in ('pidns','netns','uids','boot_id'):
        reject(producer[field]==independent[field]==context['launcher_identity'][field], 'prefix namespace or owner contradiction')
    reject(wait['started_ns']<=producer['at_ns']<=independent['at_ns']<=row['released_ns']<=wait['finished_ns'],
           'prefix identity outside lifetime')
    reject(os.WIFEXITED(wait['status'])and type(wait['inclusive_cpu_ns'])is int and wait['inclusive_cpu_ns']>=0,
           'prefix missing normal exit usage')
    reject(round((wait['user_seconds']+wait['system_seconds'])*1e9)==wait['inclusive_cpu_ns'],
           'prefix raw CPU contradiction')


def validate_members(rows, context):
    seen=set()
    for row in rows:
        validate_owned(row,context);key=(row['wait4']['pid'],row['wait4']['starttime'])
        reject(key not in seen,'prefix overlapping receipts');seen.add(key)


def owned(args, cwd, environment, log, context, rows):
    """One fork/exec and sole wait4; the real executable is never substituted."""
    read_id,write_id=os.pipe();read_release,write_release=os.pipe();began=time.monotonic_ns()
    with log.open('wb')as stream:
        pid=os.fork()
        if pid==0:
            try:
                os.close(read_id);os.close(write_release)
                producer=capture(os.getpid())
                os.write(write_id,(json.dumps(producer)+'\n').encode());os.close(write_id)
                if os.read(read_release,1)!=b'1':os._exit(125)
                os.close(read_release);os.chdir(cwd)
                os.dup2(stream.fileno(),1);os.dup2(stream.fileno(),2)
                env=dict(environment)
                if env.pop('KEENPROXY_PREFIX_EXPORT_MAKE',None)=='1':
                    reject(args==['make','memory-stress'],'prefix unexpected measured executable')
                    env['KEENPROXY_PREFIX_MAKE_PID']=str(os.getpid())
                    env['KEENPROXY_PREFIX_MAKE_ID']=json.dumps([producer['pid'],producer['starttime']])
                for name in ('SIGPIPE','SIGXFZ','SIGXFSZ'):
                    if hasattr(signal,name):signal.signal(getattr(signal,name),signal.SIG_DFL)
                os.execvpe(args[0],args,env)
            except BaseException as exc:
                os.write(stream.fileno(),('prefix owned exec failed: '+type(exc).__name__+'\n').encode());os._exit(126)
        os.close(write_id);os.close(read_release);reaped=False
        try:
            raw=bytearray();deadline=time.monotonic()+5
            while not raw.endswith(b'\n'):
                remaining=deadline-time.monotonic()
                reject(remaining>0 and select.select([read_id],[],[],remaining)[0], 'prefix identity handoff timeout')
                part=os.read(read_id,4096)
                reject(bool(part)and len(raw)+len(part)<=2*1024**2,'prefix identity handoff incomplete');raw.extend(part)
            producer=json.loads(raw);independent=capture(pid);released=time.monotonic_ns()
            os.write(write_release,b'1');os.close(write_release);write_release=None
            found,status,usage=os.wait4(pid,0);reaped=True
            wait=dict(pid=found,starttime=producer['starttime'],parent_pid=os.getpid(),identity_before=producer['stat'],
                 started_ns=began,finished_ns=time.monotonic_ns(),status=status,
                 user_seconds=usage.ru_utime,system_seconds=usage.ru_stime,
                 inclusive_cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),maximum_rss_kib=usage.ru_maxrss)
            row=dict(argv=args,cwd=str(cwd),producer=producer,independent=independent,released_ns=released,wait4=wait)
            rows.append(row);save(log.with_suffix('.wait4.json'),row);validate_owned(row,context)
            reject(log.stat().st_size<=16*1024**2,'prefix log over cap; original retained')
            return row
        finally:
            os.close(read_id)
            if write_release is not None:os.close(write_release)
            if not reaped:
                try:os.kill(pid,signal.SIGKILL)
                except ProcessLookupError:pass
                found,status,usage=os.wait4(pid,0)
                save(log.with_suffix('.failed-wait4.json'),dict(pid=found,status=status,
                     inclusive_cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),complete=False))


def prepared(source, mode, contract, context):
    """Refuse before make on any mode/source/recipe/staged-file disagreement."""
    reject(mode==MODE and os.environ.get('KEENPROXY_NO_LOAD')=='1','prefix selection refused before make')
    reject(contract['source']==SOURCE and contract['invocation']==context['invocation']and
           contract['root']==str(source.resolve()),'prefix source context mismatch')
    reject(contract['stop_mode']==MODE and contract['context']==context,'prefix selected contract mismatch')
    reject(digest(source/'Makefile')==MAKE_HASH,'prefix frozen Makefile mismatch')
    reject(not(source/'GNUmakefile').exists()and not(source/'makefile').exists(),'prefix alternate makefile refused')
    reject((source/'Makefile').read_text().count(RECIPE)==1,'prefix native make recipe changed')
    driver=source/'test/memory/run.sh'
    reject(digest(driver)==contract['driver_sha256'],'prefix prepared driver mismatch')
    reject(inventory(source/'test/memory')==contract['files'],'prefix prepared fixture mismatch')
    reject(contract['argv']==['make','memory-stress'],'prefix prepared command mismatch')


def record(out, source, driver_pid):
    """Executed only immediately after the native copy, while make still lives."""
    reject(os.environ.get('KEENPROXY_MAKE_PREFIX_MODE')==MODE and os.environ.get('KEENPROXY_NO_LOAD')=='1',
           'prefix stop mode mismatch')
    source=source.resolve();contract=json.loads((source.parent/'prefix-contract.json').read_text())
    own=capture(os.getpid());driver=capture(driver_pid);make_pid=int(os.environ['KEENPROXY_PREFIX_MAKE_PID']);make=capture(make_pid)
    reject(driver['pid']==own['parent_pid']and driver['parent_pid']==make_pid,'prefix native ancestry mismatch')
    reject(checked_identity(make)==tuple(json.loads(os.environ['KEENPROXY_PREFIX_MAKE_ID'])),'prefix live make generation changed')
    for item in (own,driver,make):
        for field in ('boot_id','pidns','netns','uids'):
            reject(item[field]==contract['context']['launcher_identity'][field],'prefix stop owner or namespace changed')
    cmd=[x.decode()for x in Path(f'/proc/{make_pid}/cmdline').read_bytes().split(b'\0')if x]
    reject(cmd==['make','memory-stress'],'prefix actual make argv mismatch')
    reject(os.readlink(f'/proc/{make_pid}/exe')==contract['tools']['make'],'prefix actual make executable mismatch')
    copied=inventory(out/'fixture');reject(copied==contract['files'],'prefix native copy incomplete')
    reject(not list((out/'bin').iterdir())and not(out/'image-build.log').exists(),'prefix later build detected')
    reject(not any((out/n).exists()for n in('create.log','handoff.state.json','container-tmp','manifest.txt')),
           'prefix later lifecycle detected')
    save(out/'selected-prefix-stop.json',dict(mode=MODE,source=SOURCE,invocation=contract['invocation'],
         recorder=own,driver=driver,make=make,make_argv=cmd,make_executable=os.readlink(f'/proc/{make_pid}/exe'),
         driver_executable=os.readlink(f'/proc/{driver_pid}/exe'),
         driver_argv=[x.decode()for x in Path(f'/proc/{driver_pid}/cmdline').read_bytes().split(b'\0')if x],
         files=copied,stopped=True,after_native_copy=True,at_ns=time.monotonic_ns(),
         no_build=True,no_workload_container=True,no_traffic=True,no_handoff=True))


def negative_controls(good, context, source, contract):
    """Derivative refusals leave original measured records and copied files intact."""
    results={}
    reasons={'missing-wait4':'prefix owned record incomplete','late-identity':'prefix identity outside lifetime',
             'overlap':'prefix overlapping receipts','generation':'prefix generation contradiction',
             'namespace':'prefix namespace or owner contradiction'}
    for name in ('missing-wait4','late-identity','overlap','generation','namespace'):
        rows=[copy.deepcopy(good)];row=rows[0]
        if name=='missing-wait4':del row['wait4']
        elif name=='late-identity':row['independent']['at_ns']=row['wait4']['finished_ns']+1
        elif name=='overlap':rows.append(copy.deepcopy(row))
        elif name=='generation':row['independent']['starttime']+=1
        else:row['producer']['pidns']='pid:[0]'
        try:validate_members(rows,context)
        except (KeyError,RuntimeError)as exc:
            reject(str(exc)==reasons[name],'prefix refusal masked: '+name)
            results[name]=dict(derived_only=True,records=rows,reason=str(exc),accepted=False)
        else:raise RuntimeError('prefix invalid receipt accepted: '+name)
    for name,value in (('missing-mode',None),('wrong-mode','original')):
        try:prepared(source,value,contract,context)
        except RuntimeError as exc:results[name]=dict(derived_only=True,mode=value,reason=str(exc),make_started=False)
        else:raise RuntimeError('prefix selection fallback: '+name)
    for name in ('source','command','driver'):
        broken=copy.deepcopy(contract)
        if name=='source':broken['source']='0'*40
        elif name=='command':broken['argv']=['make']
        else:broken['driver_sha256']='0'*64
        try:prepared(source,MODE,broken,context)
        except RuntimeError as exc:results[name]=dict(derived_only=True,contract=broken,reason=str(exc),make_started=False)
        else:raise RuntimeError('prefix preparation mismatch accepted: '+name)
    return results


def worker(root, mode):
    from run_awg import configure_container_script
    import subprocess
    admission();reject(mode==MODE and os.environ.get('KEENPROXY_NO_LOAD')=='1','prefix mode required')
    root.mkdir(parents=True);context_dir=root/'context';context_dir.mkdir();context=create_context(context_dir);rows=[]
    # A projection of the prior failed wrapper result, not a new process event.
    failed=dict(original_launcher_exit=1,measurement_complete=False,observer_cpu_ns=None,
                admitted=False,error='launcher scope incomplete')
    original=copy.deepcopy(failed)
    reject(verification_exit(1,failed)==1 and failed==original,'prefix failed worker outcome changed')
    save(root/'wrapper-failure-regression.json',dict(derived_only=True,source_run=53032494455,
         projected_input=original,returned_exit=1,input_unchanged=failed==original))
    environment=dict(os.environ)
    for key in list(environment):
        if key.startswith(('MAKE','BASH_FUNC_','KEENPROXY_PREFIX_','KEENPROXY_MAKE_PREFIX_'))or key in ('MFLAGS','SHELL','BASH_ENV','ENV','GO','GOFLAGS',
                 'LD_PRELOAD','LD_LIBRARY_PATH','GITHUB_TOKEN','GH_TOKEN','ACTIONS_RUNTIME_TOKEN','ACTIONS_ID_TOKEN_REQUEST_TOKEN'):
            environment.pop(key,None)
    prepare=root/'preparation';runner=Path(__file__).with_name('run_awg.py').resolve()
    prep=owned([sys.executable,'-B',str(runner),'--work',str(prepare),'--collector','selected','--prepare-only'],
         Path.cwd(),environment,root/'prepare.log',context,rows)
    reject(prep['wait4']['status']==0,'prefix selected preparation failed')
    source=prepare/'source';driver=source/'test/memory/run.sh'
    metadata=json.loads((prepare/'evidence/preparation.json').read_text())
    reject(metadata['collector']=='selected'and metadata['prepare_only']and not metadata['workload_started'],
           'prefix real selected preparation mismatch')
    reject(all(p.stat().st_size<=2*1024**2 for p in(prepare/'evidence').glob('*.json')),
           'prefix preparation JSON over cap')
    reject(subprocess.check_output(['git','-C',str(source),'rev-parse','HEAD'],text=True).strip()==SOURCE,
           'prefix source checkout mismatch')
    frozen=subprocess.check_output(['git','show',SOURCE+':test/memory/run.sh'],text=True)
    reject(hashlib.sha256(frozen.encode()).hexdigest()==DRIVER_HASH,'prefix pinned source changed')
    reject(driver.read_text()==configure_container_script(frozen,True),'prefix selected driver provenance mismatch')
    shape_results={}
    for name,text in (
        ('missing-copy',frozen.replace(COPY,'',1)),('duplicate-copy',frozen+COPY),
        ('ownership-marker',frozen.replace('# Walk only the mounted output trees, without following links or changing modes.\n','',1)),
        ('missing-cleanup',frozen.replace('normalize_evidence() {\n','',1)),
        ('duplicate-cleanup',frozen.replace('normalize_evidence() {\n','normalize_evidence() {\nnormalize_evidence() {\n',1)),
        ('cleanup-marker',frozen.replace('normalize_evidence() {\n','changed_normalize_evidence() {\n',1))):
        try:split_driver(text)
        except RuntimeError as exc:shape_results[name]=dict(derived_only=True,source_sha256=hashlib.sha256(text.encode()).hexdigest(),
             reason=str(exc),make_started=False)
        else:raise RuntimeError('prefix marker disagreement accepted: '+name)
    save(root/'shape-refusals.json',shape_results)
    original_prefix=split_driver(frozen)
    save(root/'shape-original.json',dict(source_sha256=hashlib.sha256(frozen.encode()).hexdigest(),
         prefix_sha256=hashlib.sha256(original_prefix.encode()).hexdigest(),accepted=True,make_started=False))
    stopped=render_driver(driver.read_text(),source)
    reject('def handoff(directory)'not in stopped and 'docker build --label'not in stopped and
           stopped.endswith('exit 0\n')and stopped.count(COPY)==1,'prefix physical stop invalid')
    driver.write_text(stopped);driver.chmod(0o444)
    files=inventory(source/'test/memory')
    original={}
    for name in subprocess.check_output(['git','-C',str(source),'ls-tree','-r','--name-only',SOURCE,'test/memory'],text=True).splitlines():
        raw=subprocess.check_output(['git','-C',str(source),'show',SOURCE+':'+name])
        original[name.removeprefix('test/memory/')]=hashlib.sha256(raw).hexdigest()
    reject(set(original)<=set(files)and set(files)-set(original),'prefix native or added fixture files missing')
    tools={n:shutil.which(n)for n in ('make','sh','cp','docker','go','git','python3')}
    reject(all(tools.values()),'prefix native required tool unavailable')
    contract=dict(source=SOURCE,invocation=context['invocation'],driver_sha256=digest(driver),
         argv=['make','memory-stress'],files=files,root=str(source),stop_mode=MODE,context=context,
         original_files=original,original_unchanged=[n for n,h in original.items()if files[n]['sha256']==h],
         original_selected_modified=[n for n,h in original.items()if files[n]['sha256']!=h],
         diagnostic_added=sorted(set(files)-set(original)),
         tools={n:os.path.realpath(path)for n,path in tools.items()})
    save(source.parent/'prefix-contract.json',contract);save(root/'prefix-contract.json',contract)
    prepared(source,mode,contract,context)
    # Direct driver selection failures run before native setup, never through make.
    guard_results={}
    for name,value in (('missing',None),('wrong','original')):
        env=dict(environment)
        if value is None:env.pop('KEENPROXY_MAKE_PREFIX_MODE',None)
        else:env['KEENPROXY_MAKE_PREFIX_MODE']=value
        denied=owned(['sh','test/memory/run.sh','--stress'],source,env,root/(name+'-guard.log'),context,rows)
        reject(os.waitstatus_to_exitcode(denied['wait4']['status'])==64,'prefix direct guard did not refuse')
        reject(not(source/'.agents-work/memory-regression').exists(),'prefix guard entered native setup')
        guard_results[name]=denied
    environment['KEENPROXY_MAKE_PREFIX_MODE']=MODE
    # The owned fork sets these two non-secret fields before the actual exec.
    environment['KEENPROXY_PREFIX_EXPORT_MAKE']='1'
    live=owned(contract['argv'],source,environment,root/'make-prefix.log',context,rows)
    save(root/'original-make-status.json',live['wait4'])
    reject(live['wait4']['status']==0,'prefix original make failed')
    outputs=list((source/'.agents-work/memory-regression').glob('run.*'));reject(len(outputs)==1,'prefix output count changed')
    out=outputs[0];stop=json.loads((out/'selected-prefix-stop.json').read_text())
    reject(stop['invocation']==context['invocation']and checked_identity(stop['make'])==
           (live['wait4']['pid'],live['wait4']['starttime'])and live['released_ns']<=stop['make']['at_ns']<=
           stop['at_ns']<=live['wait4']['finished_ns'],'prefix stop identity or lifetime mismatch')
    reject((out/'exit-code').read_text().strip()=='0','prefix original cleanup exit changed')
    before=(out/'prefix-before-copy.times').read_text();after=(out/'prefix-after-copy.times').read_text()
    def seconds(text):
        tokens=re.findall(r'(\d+)m(\d+(?:\.\d+)?)s',text)
        reject(len(tokens)==4,'prefix shell times incomplete')
        return [int(m)*60+float(s)for m,s in tokens]
    earlier,later=seconds(before),seconds(after)
    reject(all(a<=b for a,b in zip(earlier,later)),'prefix shell counters decreased')
    save(root/'copy-counters.json',dict(before_raw=before,after_raw=after,before_seconds=earlier,after_seconds=later,
         clock_ticks_per_second=os.sysconf('SC_CLK_TCK'),
         child_reported_delta_seconds=sum(later[2:])-sum(earlier[2:]),
         self_reported_delta_seconds=sum(later[:2])-sum(earlier[:2]),exact_copy_cpu_ns=None,
         note='reported shell precision only; no rounding model imputed; included once in W and L'))
    save(root/'stop-proof.json',stop)
    # Publish the actual native output by rename, never by a second copy test.
    before_move=out.stat();destination=root/'native-output';out.rename(destination);after_move=destination.stat()
    reject((before_move.st_dev,before_move.st_ino)==(after_move.st_dev,after_move.st_ino),
           'prefix native output identity changed during preservation')
    reject(inventory(destination/'fixture')==files,'prefix preserved fixture changed')
    save(root/'preservation.json',dict(original_path=str(out),saved_path=str(destination),
         device=after_move.st_dev,inode=after_move.st_ino,renamed_after_original_wait4=True,
         copied_fixture_unchanged=True))
    validate_members(rows,context)
    save(root/'refusals.json',negative_controls(live,context,source,contract))
    reject(live['wait4']['inclusive_cpu_ns']>0,'prefix make CPU absent')
    save(root/'owned-processes.json',dict(context=context,records=rows))
    save(root/'prefix-result.json',dict(real_make=True,original_status=live['wait4']['status'],guard_refusals=guard_results,
         W_ns=live['wait4']['inclusive_cpu_ns'],W_class='mixed',copy_cpu_exact_ns=None,
         copy_counter='raw shell times before/after; reported precision only, already inside W',
         copy_cpu_bounds_ns=[0,live['wait4']['inclusive_cpu_ns']],no_workload=True,
         handoff='unexecuted,not solved',gather='not exercised',role_exit1='not solved',ACK='unobserved',
         resource_window_seconds=None,budget_cpu_seconds=None,admitted=False))
    set_scope(dict(complete=True,exclusive_cpu_seconds=0,duration_seconds=None,
                   base_normalization_kind='host-only'),[],mixed=[live['wait4']],measure_only=True)
    return 0


def main():
    consume_child()
    if len(sys.argv)>1 and sys.argv[1]=='record':
        record(Path(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]));return 0
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True);parser.add_argument('--mode',choices=[MODE],required=True)
    parser.add_argument('--worker',action='store_true');args=parser.parse_args()
    if args.worker:return entry(lambda:worker(args.root,args.mode))
    code=launch([sys.executable,str(Path(__file__).resolve()),'--root',str(args.root),'--mode',args.mode,'--worker'],
         args.root/'measurement')
    result=json.loads((args.root/'measurement/launcher-measurement.json').read_text())
    return verification_exit(code,result)


if __name__=='__main__':raise SystemExit(main())
