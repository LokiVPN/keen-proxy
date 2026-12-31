"""Prepared diagnostic entry contract; entry-only mode never starts workload."""
import time
_ENTRY_CPU_BEGAN=time.thread_time_ns()
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys

FLAGS = ('KEENPROXY_EXACT_BINDING', 'KEENPROXY_TIMEOUT_BINDING')


def save(path, value):
    raw=json.dumps(value, indent=2) + '\n'
    if len(raw.encode()) > 2*1024**2:
        raise RuntimeError('entry JSON over cap')
    path.write_text(raw)


def enter(script, module_name):
    """Validate explicit container settings before the stress module can run.

    The entry-only switch is a prepared-file setting, not inherited environment.
    Its coordination barrier belongs only to the no-traffic CI fixture.
    """
    if module_name != '__main__':
        return
    here = Path(script).resolve().parent
    contract = json.loads((here/'container-entry-contract.json').read_text())
    selected = contract['selected']
    entry_only = contract['entry_only']
    if type(selected) is not bool or type(entry_only) is not bool:
        raise RuntimeError('invalid prepared entry contract')
    destination = Path('/results')
    control = Path('/observer-control')
    if entry_only:
        save(destination/'entry-identity.json', dict(pid=os.getpid(),
             stat=Path('/proc/self/stat').read_text(), argv=sys.argv,
             pidns=os.readlink('/proc/self/ns/pid'), netns=os.readlink('/proc/self/ns/net')))
        deadline = time.monotonic() + 10
        while not (control/'entry-release').exists():
            if time.monotonic() > deadline:
                raise RuntimeError('entry-only external waiter was not attached')
            time.sleep(.01)
    expected = '1' if selected else '0'
    settings = {key: os.environ.get(key) for key in FLAGS}
    safe = {key: value if value in (None, '0', '1') else '<invalid>'
            for key, value in settings.items()}
    failure = next((key+' must equal '+expected for key, value in settings.items()
                    if value != expected), None)
    if os.environ.get('KEENPROXY_OBSERVER_CONTROL') != str(control):
        failure = 'KEENPROXY_OBSERVER_CONTROL must equal /observer-control'
    if failure:
        if entry_only:
            save(destination/'entry-error.json', dict(reason=failure, settings=safe,
                 workload_started=False, selected=selected, fallback=False))
        raise RuntimeError(failure)
    if not entry_only:
        # The guard precedes the ordinary observer import. Replace its initial
        # import span with this enclosing setup span, never add both intervals.
        observer=importlib.import_module('ci_observer')
        observer.CPU.add_setup(_ENTRY_CPU_BEGAN)
        return
    # These are the actual imports that the unchanged stress entry would use.
    observer = importlib.import_module('ci_observer')
    scenario = importlib.import_module('scenario')
    files = {Path(script).name: str(Path(script).resolve()),
             'scenario.py': str(Path(scenario.__file__).resolve()),
             'ci_observer_runtime': str(Path(observer.__file__).resolve())}
    loaded = getattr(observer, 'SELECTED_LOADED', None)
    if selected != bool(loaded):
        raise RuntimeError('collector import changed or silently fell back')
    if selected:
        manifest = json.loads((here/'selected-manifest.json').read_text())
        if observer.SELECTED_VARIANT != manifest:
            raise RuntimeError('selected entry manifest mismatch')
        files['selected_adapter.py'] = loaded['adapter_file']
        link = observer.NATIVE_TIMEOUT_LINK
        if link.__class__.__module__ != 'native_timeout_link':
            raise RuntimeError('native reference consumer is not the prepared module')
        import native_timeout_link as native
        files['native_timeout_link.py'] = native.__file__
        native_contract = dict(link_type=type(link).__name__,
             bind_callable=callable(observer.native_timeout_bind),
             reference_callable=callable(observer.native_timeout_reference),
             persistence_reader=[native.gather_native.__name__, native.gather_bank.__name__,
                                 native.read_gathered.__name__])
    else:
        native_contract = None
    save(destination/'container-entry.json', dict(pid=os.getpid(), argv=sys.argv,
         selected=selected, settings=safe, control=str(control), loaded=loaded,
         imports={key: dict(path=str(path), sha256=hashlib.sha256(Path(path).read_bytes()).hexdigest())
                  for key, path in files.items()}, native_contract=native_contract,
         workload_started=False, no_traffic=True, resource_window_seconds=None,
         quality=False, reason='entry contract only; no live timeout, ACK or budget measurement'))
    raise SystemExit(0)
