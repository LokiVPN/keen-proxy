"""Precheck both components before exactly one authorized diagnostic workload."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import prepare
import consume
import meter
import shutil

TAGS='with_quic,with_utls,with_wireguard,with_awg,with_gvisor,with_xhttp,with_trusttunnel'


def main():
    out=Path(sys.argv[1]).resolve()
    evidence=out.parent/'preerror-evidence'
    evidence.mkdir(exist_ok=True)
    result={'source':prepare.SOURCE,'head':os.environ.get('GITHUB_SHA'),
            'mode':'prechecks_then_single_diagnostic_stress','stress_runs':0,
            'live_association_verified':False,'global_cpu_coverage':False,
            'cpu_budget_admitted':False,'overhead_limit':.05,
            'missing_boundaries':['measurement owner terminal tail','GitHub sibling artifact upload action'],
            'resource_window':None,'diagnostic_cpu_ns':None,
            'reason':'No invented window; a negative or unknown global admission remains explicit.'}
    began=time.monotonic_ns()
    try:
        src=prepare.prepare(out)
        result['prepared_original_ast_equal']=True
        # The copied fixtures are compiled but never executed by these checks.
        subprocess.run([sys.executable,'-B','-m','py_compile',
                        str(src/'test/memory/scenario.py'),str(src/'test/memory/stress.py')],check=True)
        subprocess.run([sys.executable,'-B','-m','unittest','discover','-s',str(prepare.HERE),'-p','test_*.py','-v'],check=True)
        result['consumer_regressions_passed']=True
        subprocess.run(['make','check-language'],cwd=prepare.HERE.parents[1],check=True)
        compiled=evidence/'compiled';compiled.mkdir()
        for name,package in [('daemon','./cmd/keenproxy'),('sbserver','./test/netns/sbserver')]:
            binary=out/name
            command=['go','build','-mod=readonly','-buildvcs=false','-trimpath','-tags',TAGS,
                     '-overlay',str(out/'overlay.json'),'-modfile',str(out/'diagnostic.mod'),'-o',str(binary),package]
            env=dict(os.environ,CGO_ENABLED='0',GOOS='linux',GOARCH='amd64')
            with (compiled/(name+'-build.log')).open('w')as log:
                subprocess.run(command,cwd=src,env=env,stdout=log,stderr=subprocess.STDOUT,check=True)
            info=subprocess.check_output(['go','version','-m',str(binary)],cwd=src,text=True)
            if str(out/'modules/gvisor')not in info or 'github.com/sagernet/gvisor'not in info:
                raise RuntimeError('compiled private gVisor source binding mismatch')
            (compiled/(name+'-build-info.txt')).write_text(info)
            symbols=subprocess.check_output(['go','tool','nm',str(binary)],cwd=src,text=True)
            selected=[x for x in symbols.splitlines()if 'tcp.StartPreerror'in x or 'tcp.preerrorLoop'in x]
            if not selected:raise RuntimeError('test overlay not linked into '+name)
            (compiled/(name+'-selected-symbols.txt')).write_text('\n'.join(selected)+'\n')
            result[name]={'sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
                          'compiled':True,'overlay_linked':True}
        result['prechecks_completed']=True
        result['verification_completed']=True
        # One authorized actual entry, only after all preceding checks pass.
        result['stress_runs']=1
        old_flags=os.environ.get('GOFLAGS')
        os.environ['GOFLAGS']='-mod=readonly -modfile='+str(out/'diagnostic.mod')+' -overlay='+str(out/'overlay.json')
        try:
            with (out/'private-driver.log').open('w')as log:
                saved_stdout=os.dup(1);saved_stderr=os.dup(2)
                try:
                    os.dup2(log.fileno(),1);os.dup2(log.fileno(),2)
                    runtime=meter.measure(['sh',str(src/'test/memory/run.sh'),'--stress'])
                finally:os.dup2(saved_stdout,1);os.dup2(saved_stderr,2);os.close(saved_stdout);os.close(saved_stderr)
        finally:
            if old_flags is None:os.environ.pop('GOFLAGS',None)
            else:os.environ['GOFLAGS']=old_flags
        (evidence/'host-driver-wait4.json').write_text(json.dumps(runtime,indent=2)+'\n')
        result['original_stress_exit']=runtime['exit_code']
        runs=list((src/'.agents-work/memory-regression').glob('run.*'))
        if len(runs)!=1:raise RuntimeError('expected exactly one driver run')
        run=runs[0];artifacts=run/'results/stress/stress.artifacts'
        selected=evidence/'runtime';selected.mkdir()
        for path in (artifacts.rglob('*')if artifacts.exists()else []):
            if not path.is_file():continue
            rel=path.relative_to(artifacts)
            allowed=(str(rel)in ('stress.json','server-active.json')or
                     path.name in ('preerror-fixture.jsonl','preerror-client.jsonl','preerror-echo.jsonl',
                                   'preerror-fixture.history.jsonl','preerror-client.history.jsonl','preerror-echo.history.jsonl')or
                     str(rel)in ('preerror-keenproxy/gvisor.jsonl','preerror-sbserver/gvisor.jsonl'))
            if allowed:
                if path.is_symlink()or path.stat().st_size>16*1024*1024:raise RuntimeError('unsafe or oversized evidence')
                dest=selected/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(path,dest)
        for name,relative in [('original-verdict.json','results/stress/stress.json'),
                              ('container-state.json','results/stress/stress.state.json'),
                              ('runtime-wait4.json','results/stress/preerror-runtime-wait4.json'),
                              ('runtime-manifest.txt','manifest.txt')]:
            if (run/relative).exists():shutil.copyfile(run/relative,evidence/name)
        for name in ('candidate-build.log','server-build.log','candidate-build-info.txt','sbserver-build-info.txt'):
            if (run/name).exists():shutil.copyfile(run/name,evidence/('runtime-'+name))
        try:
            retained=consume.retained_intervals(selected)
            (evidence/'retained-intervals.json').write_text(json.dumps(retained,indent=2)+'\n')
            association=consume.consume_directory(selected)
            result['live_association_verified']=association['association_verified']
        except (consume.Rejected,ValueError,TypeError,KeyError,OSError)as exc:
            association={'association_verified':False,'admitted':False,'reason':str(exc)}
        (evidence/'association.json').write_text(json.dumps(association,indent=2)+'\n')
        if runtime['exit_code']!=0:raise RuntimeError('original stress failed with exit '+str(runtime['exit_code']))
        if not association['association_verified']:raise RuntimeError('live association rejected: '+association['reason'])
    except BaseException as exc:
        result['verification_completed']=False
        result['first_failure_type']=type(exc).__name__
        result['first_failure']=str(exc)
        raise
    finally:
        result['verification_elapsed_ns']=time.monotonic_ns()-began
        if (out/'provenance.json').exists():(evidence/'provenance.json').write_bytes((out/'provenance.json').read_bytes())
        (evidence/'result.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':main()
