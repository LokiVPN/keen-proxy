"""Owned PID-1 fixture for namespace, signal and terminal-boundary contracts."""
import time
_IMPORT_BEGAN=time.thread_time_ns()
import atexit
import json
import os
from pathlib import Path
import signal
import subprocess
import sys

from observer_cpu import Accounting
from terminal_cpu import terminal_boundary


def main(root, case):
    events=[]
    def event(name):
        events.append(dict(name=name,at_ns=time.monotonic_ns()))
        (root/'events.json').write_text(json.dumps(events))
    def burn(seconds):
        until=time.process_time()+seconds
        while time.process_time()<until:
            pass
    class Terminated(Exception):
        pass
    def term(*_):
        event('SIGTERM')
        raise Terminated()
    signal.signal(signal.SIGTERM,term)
    signal.signal(signal.SIGCONT,lambda *_:event('SIGCONT'))
    ledger=Accounting()
    ledger.add_setup(_IMPORT_BEGAN)
    identity=dict(pid=os.getpid(),stat=Path('/proc/self/stat').read_text(),
        status=Path('/proc/self/status').read_text(),netns=os.readlink('/proc/self/ns/net'),
        executable=os.readlink('/proc/self/exe'),cgroup=Path('/proc/self/cgroup').read_text())
    (root/'identity.json').write_text(json.dumps(identity))
    event('ready')
    status=0
    try:
        deadline=time.monotonic()+20
        while not (root/'release').exists():
            if time.monotonic()>deadline:
                raise RuntimeError('controller release deadline exceeded')
            time.sleep(.01)
        event('payload-begin')
        burn(.03)
        ledger.measure('callback')(burn)(.01)
        child='import time; end=time.process_time()+.02\nwhile time.process_time()<end: pass'
        ledger.measure('capture')(ledger.run)([sys.executable,'-c',child],timeout=3)
        subprocess.run([sys.executable,'-c',child],check=True,timeout=3)
        burn(.03)
        status=7 if case=='exit7' else 0
    except Terminated:
        status=23
    event('last-workload-operation')
    ledger.close()
    if atexit._ncallbacks()!=0:
        raise RuntimeError('unattested exit callback after workload boundary')
    terminal_boundary(ledger,root/'terminal.json')
    # Only observer serialization/exit follows; no payload callbacks or children.
    event('observer-terminal')
    burn(.02)
    (root/'final.json').write_text(json.dumps(dict(exit_code=status,events=events,
        no_later_workload_callbacks=True,terminal_before_exit=True)))
    return status


if __name__ == '__main__':
    raise SystemExit(main(Path(sys.argv[1]),sys.argv[2]))
