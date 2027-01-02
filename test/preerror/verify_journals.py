"""Hosted-CI only: saved-input replay, real writer tests and compile-only overlay."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import meter
import prepare
import replay_overflow
from run import TAGS


def call(command, directory, log, env=None):
    with log.open('x') as file:
        subprocess.run(command,cwd=directory,env=env,stdout=file,stderr=subprocess.STDOUT,check=True)


def main(out):
    replay_overflow.admission()
    out.mkdir()
    result={'head':os.environ['GITHUB_SHA'],'source':prepare.SOURCE,'mode':'saved_data_and_compile_only',
            'stress_runs':0,'daemon_executions':0,'socket_scenarios':0,
            'live_cpu_measured':False,'full_original_admission':False,'compiled':{}}
    try:
        # Authentication precedes decoding, transformations and positive controls.
        replay_overflow.main(out/'replay')
        boundaries=out/'boundaries';boundaries.mkdir()
        test_env=dict(os.environ,PREERROR_BOUNDARY_EVIDENCE=str(boundaries))
        call([sys.executable,'-B','-m','unittest','discover','-s',str(prepare.HERE),'-p','test_*.py','-v'],prepare.HERE.parents[1],out/'regressions.log',test_env)
        result['regressions_passed']=True
        result['boundary_sizes']={path.name:json.loads(path.read_text())for path in boundaries.glob('*.json')}
        call(['make','check-language'],prepare.HERE.parents[1],out/'language.log')
        src=prepare.prepare(out/'prepared')
        call([sys.executable,'-B','-m','py_compile',str(src/'test/memory/scenario.py'),str(src/'test/memory/stress.py'),str(src/'test/memory/preerror_native.py'),str(src/'test/memory/bounded_journal.py')],src,out/'fixture-compile.log')
        # The isolated package compiles the exact verbatim writer used in the
        # overlaid TCP package; it never starts preerrorLoop or creates sockets.
        raw=(prepare.HERE/'endpoint.go.in').read_text()
        a=raw.index('type peWriter struct');b=raw.index('\nfunc preerrorLoop()',a)
        writer=raw[a:b]
        unit=out/'go-writer';unit.mkdir()
        (unit/'go.mod').write_text('module preerror-writer\n\ngo 1.27.5\n')
        (unit/'writer.go').write_text('package tcp\nimport ("os";"io";"errors";"encoding/json")\n'+writer+'\n')
        shutil.copyfile(prepare.HERE/'pe_writer_test.go.txt',unit/'writer_test.go')
        result['verbatim_go_writer_sha256']=hashlib.sha256(writer.encode()).hexdigest()
        env=dict(os.environ,CGO_ENABLED='0',GOOS='linux',GOARCH='amd64')
        call(['go','test','-count=1','-v','./...'],unit,out/'go-writer-tests.log',env)
        result['go_writer_regressions_passed']=True
        for role,package in [('daemon','./cmd/keenproxy'),('sbserver','./test/netns/sbserver')]:
            binary=out/role
            call(['go','build','-mod=readonly','-buildvcs=false','-trimpath','-tags',TAGS,
                  '-overlay',str(out/'prepared/overlay.json'),'-modfile',str(out/'prepared/diagnostic.mod'),'-o',str(binary),package],src,out/(role+'-build.log'),env)
            info=subprocess.check_output(['go','version','-m',str(binary)],cwd=src,text=True)
            if str(out/'prepared/modules/gvisor')not in info:raise RuntimeError('private gVisor binding changed')
            (out/(role+'-build-info.txt')).write_text(info)
            symbols=subprocess.check_output(['go','tool','nm',str(binary)],cwd=src,text=True)
            selected=[row for row in symbols.splitlines()if 'tcp.StartPreerror'in row or 'tcp.preerrorLoop'in row]
            if not selected:raise RuntimeError('diagnostic overlay not linked')
            (out/(role+'-selected-symbols.txt')).write_text('\n'.join(selected)+'\n')
            result['compiled'][role]={'sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'overlay_linked':True,'executions':0}
        result['verification_completed']=True
    except BaseException as exc:
        result.update(verification_completed=False,first_failure_type=type(exc).__name__,first_failure=str(exc))
        raise
    finally:
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':main(Path(sys.argv[1]).resolve())
