"""CI-owned container PID mapping and controlled signal/exit comparisons.

Build only the existing fixture image; no daemon or AWG workload is built or
run. A labelled container and its verified host PID are the only attach targets.
"""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from common import admission, save
from terminal_cpu import reconcile, usage_ns


def command(*args):
    return subprocess.check_output(list(args),text=True).strip()


def wait_file(path, seconds=10):
    deadline=time.monotonic()+seconds
    while not path.exists():
        if time.monotonic()>deadline:
            raise RuntimeError('owned fixture coordination timed out')
        time.sleep(.01)


def starttime(stat):
    return int(stat.rsplit(')',1)[1].split()[19])


def run(directory):
    admission()
    directory=directory.resolve();directory.mkdir(parents=True,exist_ok=True)
    here=Path(__file__).resolve().parent
    owner='observer-'+os.environ['GITHUB_RUN_ID']+'-'+os.environ['GITHUB_RUN_ATTEMPT']
    image='keenproxy-'+owner
    with (directory/'image-build.log').open('w') as log:
        subprocess.run(['docker','build','-t',image,'-f','test/memory/Dockerfile','test/memory'],
                       stdout=log,stderr=subprocess.STDOUT,check=True)
    save(directory/'image.json',json.loads(command('docker','image','inspect',image)))
    results=[]
    try:
        for case in ('exit0','exit7','term','stop','kill'):
            for traced in (False,True):
                bank=directory/(case+('-observed' if traced else '-control'))
                bank.mkdir();bank.chmod(0o777)
                cid=command('docker','create','--label','keenproxy.observer.owner='+owner,
                    '--network','none','--privileged','--memory','2g','--memory-swap','2g',
                    '--cpus','2','--cpuset-cpus','0-1','--entrypoint','python3',
                    '-v',str(here)+':/observer:ro','-v',str(bank)+':/evidence',image,
                    '-B','/observer/container_worker.py','/evidence',case)
                supervisor=None
                try:
                    command('docker','start',cid)
                    wait_file(bank/'identity.json')
                    meta=json.loads(command('docker','inspect',cid))[0]
                    if meta['Config']['Labels'].get('keenproxy.observer.owner')!=owner:
                        raise RuntimeError('foreign container cannot be observed')
                    pid=meta['State']['Pid'];identity=json.loads((bank/'identity.json').read_text())
                    hoststat=Path(f'/proc/{pid}/stat').read_text()
                    hoststatus=Path(f'/proc/{pid}/status').read_text()
                    nspid=next(line.split()[1:] for line in hoststatus.splitlines() if line.startswith('NSpid:'))
                    if (identity['pid']!=1 or int(nspid[-1])!=1 or int(nspid[0])!=pid or
                            starttime(hoststat)!=starttime(identity['stat']) or
                            command('sudo','-n','readlink',f'/proc/{pid}/ns/net')!=identity['netns']):
                        raise RuntimeError('host/container PID identity mismatch')
                    save(bank/'mapping.json',dict(host_pid=pid,guest_pid=1,nspid=nspid,
                        host_stat=hoststat,host_status=hoststatus,container=meta))
                    if traced:
                        supervisor=subprocess.Popen(['sudo','-n',sys.executable,'-B',
                            str(here/'exit_supervisor.py'),str(pid),str(bank/'attached.json'),str(bank/'trace.json')])
                        wait_file(bank/'attached.json',5)
                    actions=[]
                    def send(sig):
                        actions.append(dict(signal=sig,at_ns=time.monotonic_ns()))
                        command('docker','kill','--signal',sig,cid)
                    if case=='stop':
                        send('STOP')
                        deadline=time.monotonic()+3
                        while Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()[0] not in ('T','t'):
                            if time.monotonic()>deadline:raise RuntimeError('group stop not preserved')
                            time.sleep(.01)
                        send('CONT')
                    if case in ('term','kill'):
                        send('TERM' if case=='term' else 'KILL')
                    else:
                        (bank/'release').touch()
                    status=int(command('docker','wait',cid))
                    expected={'exit0':0,'exit7':7,'term':23,'stop':0,'kill':137}[case]
                    if status!=expected:raise RuntimeError('original container exit status changed')
                    monitor=None
                    if traced:
                        monitor_pid,monitor_status,usage=os.wait4(supervisor.pid,0)
                        supervisor.returncode=os.waitstatus_to_exitcode(monitor_status)
                        if supervisor.returncode:raise RuntimeError('exit supervisor failed')
                        trace=json.loads((bank/'trace.json').read_text())
                        cpu=usage_ns(usage)-trace['supervisor_reaped_children_ns']
                        if cpu<0:raise RuntimeError('invalid supervisor CPU normalization')
                        monitor=dict(pid=monitor_pid,status=monitor_status,inclusive_cpu_ns=usage_ns(usage),
                                     observer_cpu_ns=cpu,trace=trace)
                        if case=='kill':
                            if trace['status']!=9 or (bank/'terminal.json').exists():
                                raise RuntimeError('killed worker falsely reported terminal completeness')
                        else:
                            if os.waitstatus_to_exitcode(trace['status'])!=expected:
                                raise RuntimeError('trace/container statuses differ')
                            term=json.loads((bank/'terminal.json').read_text())
                            if term['pid']!=1:raise RuntimeError('unexpected guest receipt PID')
                            # Explicit namespace translation, preserving both originals.
                            translated=json.loads(json.dumps(term))
                            translated['pid']=pid
                            translated['observer_receipt']['process_id']=pid
                            for child in translated['observer_receipt']['children']:
                                child['parent_pid']=pid
                            monitor['reconciled']=reconcile(translated,trace)
                    events=json.loads((bank/'events.json').read_text())
                    if case!='kill':
                        names=[e['name']for e in events]
                        term=json.loads((bank/'terminal.json').read_text())
                        if (names[-2:]!=['last-workload-operation','observer-terminal'] or
                                not events[-2]['at_ns']<=term['at_ns']<=events[-1]['at_ns']):
                            raise RuntimeError('workload continued after terminal boundary')
                        if case=='term' and 'SIGTERM'not in names:raise RuntimeError('SIGTERM was masked')
                        if case=='stop' and 'SIGCONT'not in names:raise RuntimeError('SIGCONT was masked')
                    row=dict(case=case,traced=traced,container_exit=status,actions=actions,
                             events=events,supervisor=monitor,complete=case!='kill')
                    save(bank/'result.json',row);results.append(row)
                finally:
                    with (bank/'container.log').open('w')as log:
                        subprocess.run(['docker','logs',cid],stdout=log,stderr=subprocess.STDOUT)
                    subprocess.run(['docker','rm','-f',cid],check=True)
                    if supervisor is not None and supervisor.poll()is None:
                        supervisor.kill();supervisor.wait()
        save(directory/'comparison.json',dict(results=results,
            limitation='owned PID-1 synthetic stand; no loaded AWG or causal throughput comparison'))
    finally:
        subprocess.run(['docker','image','rm','-f',image],check=True)


if __name__ == '__main__':
    run(Path(sys.argv[1]))
