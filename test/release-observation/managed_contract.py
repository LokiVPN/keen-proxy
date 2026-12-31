"""CI prerequisite for the exact host controller and three real observer APIs."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from common import admission, save
from run_awg import start_control, finish_control, final_accounting


def run(directory):
    admission();directory=directory.resolve();directory.mkdir(parents=True)
    control=directory/'control';results=directory/'results';results.mkdir();results.chmod(0o777)
    here=Path(__file__).resolve().parent
    owner='managed-'+os.environ['GITHUB_RUN_ID']
    image='keenproxy-'+owner
    with (directory/'image-build.log').open('w')as log:
        subprocess.run(['docker','build','-t',image,'-f','test/memory/Dockerfile','test/memory'],
                       stdout=log,stderr=subprocess.STDOUT,check=True)
    manager=start_control(control)
    cid=None
    try:
        cid=subprocess.check_output(['docker','create','--network','none','--privileged',
            '--memory','2g','--memory-swap','2g','--cpus','2','--cpuset-cpus','0-1',
            '--label','keenproxy.memory.owner='+owner,'--entrypoint','python3',
            '-e','KEENPROXY_OBSERVER_CONTROL=/observer-control',
            '-v',str(here)+':/observer:ro','-v',str(control)+':/observer-control',
            '-v',str(results)+':/results',image,'-B','/observer/managed_worker.py','resources'],text=True).strip()
        subprocess.run(['docker','start',cid],check=True)
        deadline=time.monotonic()+10
        while not (control/'echo-attached.json').exists():
            if time.monotonic()>deadline:raise RuntimeError('managed child registration timed out')
            time.sleep(.01)
        echo=json.loads((control/'echo-mapping.json').read_text())
        if echo['guest_pid']==1:raise RuntimeError('signal contract requires a non-init worker')
        subprocess.run(['sudo','-n','kill','-STOP',str(echo['host_pid'])],check=True)
        deadline=time.monotonic()+3
        while not (control/'echo-trace.json.listening').exists():
            if time.monotonic()>deadline:raise RuntimeError('non-init group stop was not preserved')
            time.sleep(.01)
        subprocess.run(['sudo','-n','kill','-CONT',str(echo['host_pid'])],check=True)
        status=int(subprocess.check_output(['docker','wait',cid],text=True))
        with (directory/'container.log').open('w')as log:
            subprocess.run(['docker','logs',cid],stdout=log,stderr=subprocess.STDOUT,check=True)
        save(directory/'container.json',json.loads(subprocess.check_output(['docker','inspect',cid],text=True)))
    finally:
        external=finish_control(control,manager)
        if cid:subprocess.run(['docker','rm','-f',cid],check=True)
        subprocess.run(['docker','image','rm','-f',image],check=True)
    if status:raise RuntimeError('managed fixture failed; no AWG admitted')
    bank=results/'observer'
    accounting=final_accounting(dict(complete=True,errors=[],duration_seconds=1,exclusive_role_cpu_ns={}),bank,control,external)
    save(directory/'accounting.json',dict(accounting=accounting,
        limitation='three-role plumbing contract; duration=1 is not an AWG denominator or quality score'))
    if not accounting['complete']:raise RuntimeError('managed final accounting incomplete: '+str(accounting['errors']))
    for role in ('echo','client','resources'):
        last=json.loads((bank/(role+'-last-workload.json')).read_text())
        terminal=json.loads((bank/(role+'-terminal.json')).read_text())
        if last['at_ns']>terminal['at_ns']:raise RuntimeError('workload after terminal boundary')


if __name__=='__main__':
    run(Path(sys.argv[1]))
