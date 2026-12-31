"""CI-only non-parent exit receipt, preserving normal workload ownership."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from common import admission, save
from terminal_cpu import reconcile, usage_ns


def run(directory):
    admission()
    directory.mkdir(parents=True,exist_ok=True)
    here=Path(__file__).resolve().parent
    for code in (0,7):
        terminal=directory/f'terminal-{code}.json'
        ready=directory/f'ready-{code}.json'
        release=directory/f'release-{code}'
        trace=directory/f'trace-{code}.json'
        script=('from pathlib import Path; import sys,time\n'
                'while not Path(sys.argv[3]).exists(): time.sleep(.01)\n'
                'from test_terminal import WORKER\nexec(WORKER)')
        worker=subprocess.Popen([sys.executable,'-B','-c',script,str(terminal),str(code),str(release)],cwd=here)
        supervisor=None
        try:
            began=time.monotonic_ns()
            supervisor=subprocess.Popen(['sudo','-n',sys.executable,'-B',str(here/'exit_supervisor.py'),
                                          str(worker.pid),str(ready),str(trace)])
            deadline=time.monotonic()+5
            while not ready.exists():
                if supervisor.poll() is not None or time.monotonic()>deadline:
                    raise RuntimeError('exit supervisor attachment failed; no workload admitted')
                time.sleep(.01)
            release.touch()
            # The original workload owner still reaps its original PID/status.
            pid,status,usage=os.wait4(worker.pid,0)
            worker.returncode=os.waitstatus_to_exitcode(status)
            monitor_pid,monitor_status,monitor_usage=os.wait4(supervisor.pid,0)
            supervisor.returncode=os.waitstatus_to_exitcode(monitor_status)
            if worker.returncode!=code or supervisor.returncode!=0:
                raise RuntimeError('original exit status or supervisor failed')
            external=json.loads(trace.read_text())
            result=reconcile(json.loads(terminal.read_text()),external)
            own_cpu=usage_ns(monitor_usage)-external['supervisor_reaped_children_ns']
            if own_cpu<0 or result['terminal_tail_ns']<40_000_000:
                raise RuntimeError('missing complete supervisor CPU or terminal tail')
            save(directory/f'result-{code}.json',dict(trace=external,reconciled=result,
                original_parent=dict(pid=pid,status=status,inclusive_cpu_ns=usage_ns(usage)),
                supervisor=dict(pid=monitor_pid,status=monitor_status,started_ns=began,
                    finished_ns=time.monotonic_ns(),inclusive_cpu_ns=usage_ns(monitor_usage),
                    normalized_observer_cpu_ns=own_cpu),
                complete_observer_cpu_ns=result['observer_cpu_ns']+own_cpu,
                limitation='sibling-process kernel contract; not yet actual container integration'))
        finally:
            for process in (worker,supervisor):
                if process is not None and process.poll() is None:
                    process.kill();process.wait()


if __name__ == '__main__':
    run(Path(sys.argv[1]))
