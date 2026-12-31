"""One synthetic process tree exercising the real observer role protocol."""
import observer as _observer
import atexit
import json
from pathlib import Path
import subprocess
import sys
import time


def main(role):
    _observer.start(role)
    if role=='resources':
        children=[subprocess.Popen([sys.executable,'-B',__file__,r])for r in ('echo','client')]
        for child in children:
            if child.wait()!=0:raise RuntimeError('managed role failed')
    else:
        time.sleep(.8)
    _observer.finish()
    # Exercise real fixture cleanup after finish but before the terminal hook.
    def last_workload():
        end=time.process_time()+.01
        while time.process_time()<end:pass
        Path('/results/observer',role+'-last-workload.json').write_text(json.dumps(
            dict(at_ns=time.monotonic_ns(),role=role)))
    atexit.register(last_workload)
    return 0


if __name__=='__main__':
    raise SystemExit(main(sys.argv[1]))
