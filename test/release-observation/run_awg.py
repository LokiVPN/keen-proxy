"""Run exactly one observed copy of the unchanged AMD64 stress scenario in CI."""
import argparse
import ast
import json
from pathlib import Path
import shutil
import subprocess
import time
import os
import socket
import sys
import signal
from terminal_cpu import reconcile, usage_ns
from observation_quality import observation_quality,load_selected
from native_timeout_link import gather_bank, gather_native, read_gathered
from launcher_boundary import entry as launcher_entry, consume_child, set_scope, wait_child, starttime
from normalization_identity import create_context,build as normalized_identities

from common import SOURCE, DAEMON, SERVER, admission, require, save, snapshot_source


def replace_once(text, old, new):
    require(text.count(old) == 1, 'fixture observation boundary changed')
    return text.replace(old, new, 1)


class StripObserver(ast.NodeTransformer):
    """Prove observer insertion did not change the original executable AST."""
    def visit_Import(self, node):
        return None if any(x.name in ('ci_observer', 'container_entry') for x in node.names) else node

    def observer_call(self, node):
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id in ('_observer', '_entry_contract')

    def visit_Expr(self, node):
        return None if self.observer_call(node.value) else self.generic_visit(node)

    def visit_Assign(self, node):
        return None if self.observer_call(node.value) else self.generic_visit(node)

    def visit_Dict(self, node):
        kept = [(k,v) for k,v in zip(node.keys,node.values)
                if not (isinstance(k,ast.Constant) and k.value == "selected_ref" and self.observer_call(v))]
        node.keys = [k for k,v in kept]; node.values = [v for k,v in kept]
        return self.generic_visit(node)


class StripNativeWrite(ast.NodeTransformer):
    """Remove only selected ledger hooks and restore the single native sendall."""
    def visit_Import(self,node):
        return None if len(node.names)==1 and node.names[0].name=='native_write'else node
    def visit_Expr(self,node):
        call=node.value
        if isinstance(call,ast.Call)and isinstance(call.func,ast.Attribute)and isinstance(call.func.value,ast.Name)and call.func.value.id=='_native_ops':
            if call.func.attr=='sendall'and len(call.args)==3:
                return ast.Expr(value=ast.Call(func=ast.Attribute(value=call.args[0],attr='sendall',ctx=ast.Load()),args=[call.args[1]],keywords=[]))
            if call.func.attr in('install','open_connection','close_connection'):return None
        return self.generic_visit(node)


def observed_fixture(source, name):
    original = source
    if name == 'scenario.py':
        source = replace_once(source, 'def echo_server(active_path):\n',
            'def echo_server(active_path):\n    import ci_observer as _observer\n    _observer.start("echo")\n')
        source = replace_once(source, '            update(1)\n            operation = "read"',
            '            update(1)\n            _cid = _observer.observe("open", sock=self.request)\n            operation = "read"')
        source = replace_once(source, '                    data = self.request.recv(65536)\n',
            '                    _observer.observe("begin", _cid, action="read")\n                    data = self.request.recv(65536)\n                    _observer.observe("end", _cid, action="read", data=data)\n')
        source = replace_once(source, '                    self.request.sendall(data)\n',
            '                    _observer.observe("begin", _cid, action="write", data=data)\n                    self.request.sendall(data)\n                    _observer.observe("end", _cid, action="write", data=data)\n')
        source = replace_once(source, '                timed_out(self.client_address, operation)\n',
            '                _observer.observe("timeout", _cid, action=operation)\n                _observer.checkpoint("first-timeout", _cid)\n                timed_out(self.client_address, operation)\n')
        source = replace_once(source, '                update(-1)\n    class UDP',
            '                update(-1)\n                _observer.observe("close", _cid)\n    class UDP')
        source = replace_once(source, '            thread.join(timeout=3)\n\n\ndef traffic_worker',
            '            thread.join(timeout=3)\n        _observer.finish()\n\n\ndef traffic_worker')
    else:
        source = replace_once(source, 'import scenario\n', 'import scenario\nimport ci_observer as _observer\n')
        source = replace_once(source, '    state["last"] = now\n    return count',
            '    state["last"] = now\n    _observer.observe("client", sock=sock, state=state, count=count)\n    return count')
        source = replace_once(source, '    state["pending"] = pending[sent:]\n',
            '    _observer.observe("client-write", sock=sock, state=state, count=sent, requested=len(pending))\n    state["pending"] = pending[sent:]\n')
        source = replace_once(source, '        state["pending"] = pending\n',
            '        _observer.observe("client-blocked", sock=sock, state=state)\n        state["pending"] = pending\n')
        source = replace_once(source, '    except Exception as exc:\n        errors.append(str(exc))\n    finally:\n',
            '    except Exception as exc:\n        _observer.failure(exc)\n        errors.append(str(exc))\n    finally:\n')
        source = replace_once(source, '    errors, seq, next_publish = [], 0, 0.0\n',
            '    errors, seq, next_publish = [], 0, 0.0\n    _observer.start("client")\n')
        source = replace_once(source, '        finish_client(sockets, ordered, errors, seq, publish, monotonic, stop, stop_path, deadline)\n',
            '        _observer.checkpoint("before-close")\n        finish_client(sockets, ordered, errors, seq, publish, monotonic, stop, stop_path, deadline)\n        _observer.finish()\n')
        source = replace_once(source, '    pid = identity["pid"]\n',
            '    pid = identity["pid"]\n    _observer.track(pid, server.pid)\n    _observer.start("resources")\n')
        source = replace_once(source, '        cleanup_error = attempt(cleanup.close, result, "cleanup_error")\n',
            '        _observer.finish()\n        cleanup_error = attempt(cleanup.close, result, "cleanup_error")\n')
        source = replace_once(source, '        error = exc\n        result["error"] = str(exc)\n',
            '        _observer.failure(exc)\n        error = exc\n        result["error"] = str(exc)\n')
    require(ast.dump(StripObserver().visit(ast.parse(source))) == ast.dump(ast.parse(original)),
            'original fixture logic or verdict changed')
    lines=source.splitlines(keepends=True)
    nodes=ast.parse(source).body
    insertion=0
    for node in nodes:
        if (isinstance(node,ast.Expr) and isinstance(node.value,ast.Constant) and
                isinstance(node.value.value,str)) or isinstance(node,ast.ImportFrom) and node.module=='__future__':
            insertion=node.end_lineno
        else:
            break
    lines.insert(insertion,'import ci_observer as _observer\n')
    source=''.join(lines)
    require(ast.dump(StripObserver().visit(ast.parse(source))) == ast.dump(ast.parse(original)),
            'early finalizer import changed fixture AST')
    return source


def start_control(control,script='host_control.py',python_flags=()):
    control.mkdir(parents=True);control.chmod(0o777)
    normalization_context=create_context(control)
    script=Path(script)
    if not script.is_absolute():script=Path(__file__).with_name(str(script))
    with (control/'manager.log').open('w')as log:
        began=time.monotonic_ns()
        process=subprocess.Popen(['sudo','-n',sys.executable,'-B',*python_flags,str(script),str(control)],
                                 stdout=log,stderr=subprocess.STDOUT)
        process.launcher_started_ns=began
        process.launcher_identity=Path(f'/proc/{process.pid}/stat').read_text()
        process.launcher_starttime=starttime(process.launcher_identity)
        normalization_context.update(controller_pid=process.pid,controller_starttime=process.launcher_starttime)
        save(control/'normalization-context.json',normalization_context)
    deadline=time.monotonic()+5
    while not (control/'ready.json').exists():
        if time.monotonic()>deadline:
            try:os.kill(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            pid,status,usage=os.wait4(process.pid,0)
            process.returncode=os.waitstatus_to_exitcode(status)
            save(control/'startup-failure.json',dict(pid=pid,status=status,cpu_ns=usage_ns(usage)))
            (control/'socket').unlink(missing_ok=True)
            raise RuntimeError('observer controller failed to start')
        time.sleep(.01)
    return process


def finish_control(control, process):
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as channel:
        channel.settimeout(5);channel.connect(str(control/'socket'))
        channel.sendall(b'{"command":"finish"}\n')
        require(channel.recv(64)==b'closing\n','controller finish receipt missing')
    pid,status,usage=os.wait4(process.pid,0)
    process.returncode=os.waitstatus_to_exitcode(status)
    (control/'socket').unlink(missing_ok=True)
    require(process.returncode==0,'controller failed')
    result=dict(pid=pid,parent_pid=os.getpid(),starttime=process.launcher_starttime,
        identity_before=process.launcher_identity,started_ns=process.launcher_started_ns,
        status=status,inclusive_cpu_ns=usage_ns(usage),finished_ns=time.monotonic_ns())
    save(control/'external.json',result)
    return result


def final_accounting(accounting, bank, control, external):
    """Replace bounded role counters with complete exit receipts, never sum both."""
    try:
        manager=json.loads((control/'manager.json').read_text())
        require(manager['complete'],'incomplete controller')
        ledger=manager['receipt'];children=ledger['children']
        require(ledger['complete'] and not ledger['errors'] and ledger['process_id']==manager['pid'] and
                ledger['started_children']==len(children) and
                len({(c['pid'],c['started_ns'])for c in children})==len(children) and
                all(c['parent_pid']==manager['pid'] and c['status']==0 and
                    c['started_ns']<=c['reaped_ns']<=ledger['at_ns'] and
                    c['user_ns']>=0 and c['system_ns']>=0 for c in children),
                'missing or duplicate controller child receipt')
        require(os.WIFEXITED(external['status']) and os.WEXITSTATUS(external['status'])==0 and
                external['inclusive_cpu_ns']>=sum(c['user_ns']+c['system_ns']for c in children) and
                external['finished_ns']>=ledger['at_ns'],
                'controller external receipt does not enclose child lifetimes')
        require(accounting['complete'],'incomplete earlier observer ledger')
        roles={};normalization=0;hosts=set();tracers=set()
        for role in ('echo','client','resources'):
            mapping=json.loads((control/(role+'-mapping.json')).read_text())
            trace=json.loads((control/(role+'-trace.json')).read_text())
            terminal=json.loads((bank/(role+'-terminal.json')).read_text())
            require(terminal['attestation']['exit_callback_registered_first'] is True and
                    terminal['attestation']['workload_end_ns']<=terminal['at_ns'],
                    'unattested workload completion before terminal boundary')
            guest=terminal['pid'];host=mapping['host_pid']
            require(host not in hosts,'duplicate host role PID')
            hosts.add(host)
            require(guest==mapping['guest_pid'] and trace['pid']==host,'terminal role identity mismatch')
            terminal['pid']=host;terminal['observer_receipt']['process_id']=host
            for child in terminal['observer_receipt']['children']:
                require(child['parent_pid']==guest,'foreign observer child')
                child['parent_pid']=host
            roles[role]=dict(reconcile(terminal,trace),exit_status=trace['status'])
            require(trace['supervisor_pid']not in tracers,'duplicate role supervisor PID')
            tracers.add(trace['supervisor_pid'])
            require(any(c['pid']==trace['supervisor_pid']for c in children),
                    'unowned role supervisor')
            normalization+=trace['supervisor_reaped_children_ns']
        overhead=external['inclusive_cpu_ns']-normalization
        require(overhead>=0,'controller CPU normalization failed')
        cpu=(sum(r['observer_cpu_ns']for r in roles.values())+overhead)/1e9
        accounting.update(complete=True,exclusive_cpu_seconds=cpu,
            exclusive_fraction_two_cores=cpu/(2*accounting['duration_seconds'])if accounting['duration_seconds']is not None else None,
            full_role_receipts=roles,controller_cpu_ns=overhead,
            bounded_role_cpu_ns=accounting['exclusive_role_cpu_ns'],
            exclusive_role_cpu_ns={role:r['observer_cpu_ns']for role,r in roles.items()},
            raw_controller_external=external,controller_tracee_normalization_ns=normalization,
            terminal_boundary='external wait4 through actual role and controller exit')
        accounting['base_normalization_kind']='roles'
        inventory=normalized_identities(control,bank,external,roles,manager)
        accounting['normalization_identity']=inventory
        accounting['measurement_complete']=inventory.get('measurement_complete',False)
        accounting['roles_successful']=inventory.get('roles_successful')
        accounting['role_exit_statuses']={r:roles[r]['exit_status']for r in roles}
        accounting['complete']=accounting['measurement_complete']
        if accounting['roles_successful']is False:
            accounting['role_failure']='normalized terminal accounting incomplete'
        if not accounting['measurement_complete']:
            accounting['errors'].append('normalization: '+inventory.get('error','incomplete inventory'))
    except (OSError,RuntimeError,KeyError,TypeError,ValueError)as exc:
        accounting.update(complete=False,exclusive_cpu_seconds=None,exclusive_fraction_two_cores=None)
        accounting['errors'].append('final accounting: '+str(exc))
    return accounting


def receipt_cpu(receipt):
    """Reject partial or inconsistent CPU evidence instead of imputing a cost."""
    require(receipt['complete'] is True and not receipt['errors'], 'incomplete exclusive CPU receipt')
    threads, children = receipt['threads'], receipt['children']
    require(threads and len(threads) <= 64 and len(children) <= 2048, 'CPU receipt bounds')
    require(len({row['tid'] for row in threads}) == len(threads), 'duplicate thread receipt')
    require(receipt['started_children'] == len(children), 'missing owned child receipt')
    require(len({(row['pid'], row['started_ns']) for row in children}) == len(children), 'duplicate child receipt')
    numbers = [receipt['self_cpu_ns'], receipt['child_cpu_ns']]
    for row in threads:
        numbers.extend([row['cpu_ns'], *row['categories'].values()])
        require(sum(row['categories'].values()) == row['cpu_ns'], 'thread category CPU mismatch')
    for row in children:
        numbers.extend([row['user_ns'], row['system_ns']])
        require(row['parent_pid'] == receipt['process_id'] and row['started_ns'] <= row['reaped_ns'] <= receipt['at_ns'],
                'child ownership or time bracket mismatch')
    require(all(type(value) is int and value >= 0 for value in numbers), 'invalid CPU counter')
    require(sum(row['cpu_ns'] for row in threads) == receipt['self_cpu_ns'], 'thread CPU sum mismatch')
    require(sum(row['user_ns'] + row['system_ns'] for row in children) == receipt['child_cpu_ns'], 'child CPU sum mismatch')
    return receipt['self_cpu_ns'] + receipt['child_cpu_ns']


def cpu_evidence(summaries, duration):
    """Keep the old contaminated formula alongside exclusive per-role evidence."""
    legacy = {role: {key: value[key] for key in ['callback_cpu_ns', 'sampler_cpu_ns', 'child_cpu_ns']}
              for role, value in summaries.items()}
    legacy_ns = sum(sum(row.values()) for row in legacy.values())
    errors, roles = [], {}
    for role, value in summaries.items():
        try:
            roles[role] = receipt_cpu(value['exclusive_cpu'])
        except (RuntimeError, KeyError, TypeError, ValueError) as exc:
            errors.append(role + ': ' + str(exc))
    complete = not errors and duration > 0
    cpu = sum(roles.values()) / 1e9 if complete else None
    return {'complete': complete, 'errors': errors, 'exclusive_cpu_seconds': cpu,
            'duration_seconds': duration,
            'exclusive_fraction_two_cores': cpu / (2 * duration) if complete else None,
            'exclusive_role_cpu_ns': roles,
            'raw_exclusive': {role: value.get('exclusive_cpu') for role, value in summaries.items()},
            'legacy_components_ns': legacy, 'legacy_cpu_seconds': legacy_ns / 1e9,
            'legacy_fraction_two_cores': legacy_ns / 1e9 / (2 * duration) if duration > 0 else None,
            'legacy_attribution': 'shared RUSAGE_CHILDREN may include client/curl; diagnostic comparison only',
            'denominator': 'two cores times unchanged first-to-last resource frame span',
            'terminal_boundary': 'final observer counter read; terminal receipt serialization follows it'}


def summarize(output, evidence, status, elapsed, supervision=None, collector="original"):
    runs = list((output/'.agents-work/memory-regression').glob('run.*'))
    require(len(runs) == 1, 'exactly one observation was permitted')
    run = runs[0]
    manifest = dict(row.split('=', 1) for row in (run/'manifest.txt').read_text().splitlines() if '=' in row)
    require(manifest['candidate'] == SOURCE and manifest['candidate_sha256'] == DAEMON and manifest['sbserver_sha256'] == SERVER,
            'measured binaries differ from exact-source controls')
    save(evidence/'identity.json', {key: value for key, value in manifest.items()
         if key not in ['image_owner']})
    result = json.loads((run/'results/stress/stress.json').read_text())
    save(evidence/'original-verdict.json', {k: v for k, v in result.items()
         if k not in ['retained_artifacts', 'diagnostic_error', 'failure_log_error']})
    value = json.loads((run/'results/stress/stress.artifacts/stress.json').read_text())
    save(evidence/'client-final.json', value)
    native_publication=gather_native(run/'results/stress/stress.artifacts/server-active.json', evidence)
    state = json.loads((run/'results/stress/stress.state.json').read_text())
    save(evidence/'container-result.json', {k: state.get(k) for k in ['Status', 'ExitCode', 'OOMKilled', 'Error']})
    bank = run/'results/stress/observer'
    summaries = gather_bank(bank, evidence)
    if collector == "selected":
        save(evidence/"native-timeout-links.json", read_gathered(evidence))
    frames = [json.loads(row) for row in (bank/'resources.jsonl').read_text().splitlines()]
    require(len(frames) >= 2, 'resource observation span unavailable')
    duration = (frames[-1]['finished_ns']-frames[0]['at_ns'])/1e9
    accounting = cpu_evidence(summaries, duration)
    if supervision is None and any(bank.glob('*-terminal.json')):
        accounting.update(complete=False,exclusive_cpu_seconds=None,exclusive_fraction_two_cores=None)
        accounting['errors'].append('external receipts required for terminal evidence')
    if supervision is not None:
        control,external=supervision
        accounting=final_accounting(accounting,bank,control,external)
        for path in control.glob('*.json'):
            require(path.stat().st_size<=2*1024**2,'controller evidence over cap')
            shutil.copyfile(path,evidence/('supervision-'+path.name))
    save(evidence/'cpu-accounting.json', accounting)
    cpu = accounting['exclusive_cpu_seconds']
    selected=load_selected(bank)if collector=='selected'else None
    if selected is not None:
        selected['echo']['native_publication']=native_publication
        selected['echo']['native_owner']=selected['resources']['targets']['server']
    checks=observation_quality(summaries,frames,accounting,collector,selected)
    quality=checks['quality'];mapped=checks['mapped'];tuple_coverage=checks['tuple_coverage']
    persistent=checks['persistent'];frontier_coverage=checks['frontier_coverage']
    save(evidence/'observation.json', {'source': SOURCE, 'daemon_sha256': DAEMON, 'server_sha256': SERVER,
         'original_exit': status, 'original_success': result['success'], 'observer_cpu_seconds': cpu,
         'resource_observation_seconds': duration,
         'observer_cpu_fraction_two_cores': accounting['exclusive_fraction_two_cores'],
         'observer_cpu_accounting_complete': accounting['complete'],
         'legacy_observer_cpu_seconds': accounting['legacy_cpu_seconds'],
         'legacy_observer_cpu_fraction_two_cores': accounting['legacy_fraction_two_cores'],
         'observer_quality': quality, 'mapped_echo_streams': sorted(mapped), 'workload_runs': 1,
         'launcher_exit_pending': True,
         'namespace_tuple_coverage': tuple_coverage, 'persistent_namespace_collectors': persistent,
         'write_frontier_coverage': frontier_coverage,
         'clock': 'same Linux guest monotonic; wall pairs are audit only',
         'kernel': subprocess.check_output(['uname', '-a'], text=True).strip(),
         'overhead_limit': .05, 'causal_no_observer_overhead_comparison': False,
         'release_acceptance': False, 'host_elapsed_seconds': elapsed})
    return quality


def configure_container_script(text, selected=False):
    """Use literal settings, never opt into selected from the parent's env."""
    value = '1' if selected else '0'
    return replace_once(text,
        '        -v "$OUT/results/$MODE:/results" "$IMAGE" \\\n',
        '        -v "$ROOT/.agents-work/observer-control:/observer-control" \\\n'
        '        -e KEENPROXY_OBSERVER_CONTROL=/observer-control \\\n'
        f'        -e KEENPROXY_EXACT_BINDING={value} \\\n'
        f'        -e KEENPROXY_TIMEOUT_BINDING={value} \\\n'
        '        -v "$OUT/results/$MODE:/results" "$IMAGE" \\\n')


def prepare_fixture(fixture, selected=False, entry_only=False):
    """Stage the unchanged-I/O overlay and every import it needs in the fixture mount."""
    for name in ['scenario.py', 'stress.py']:
        (fixture/name).write_text(observed_fixture((fixture/name).read_text(), name))
    for original,target in [('observer.py','ci_observer.py'),('observer_cpu.py','observer_cpu.py'),
                            ('namespace_collector.py','namespace_collector.py'),
                            ('terminal_cpu.py','terminal_cpu.py'),('write_frontier.py','write_frontier.py')]:
        shutil.copyfile(Path(__file__).with_name(original), fixture/('observer_base.py' if selected and original=='observer.py' else target))

    shutil.copyfile(Path(__file__).with_name('container_entry.py'),fixture/'container_entry.py')
    save(fixture/'container-entry-contract.json',dict(selected=selected,entry_only=entry_only))
    stress=fixture/'stress.py'
    stress.write_text('import container_entry as _entry_contract\n_entry_contract.enter(__file__, __name__)\n'+stress.read_text())
    original=subprocess.check_output(['git','show',SOURCE+':test/memory/stress.py'],text=True)
    require(ast.dump(StripObserver().visit(ast.parse(stress.read_text())))==ast.dump(ast.parse(original)),
            'container entry changed original stress logic')

    if selected:
        import hashlib
        scenario = fixture/'scenario.py'
        text = scenario.read_text()
        text = replace_once(text, '                timed_out(self.client_address, operation)\n',
            '                _observer.native_timeout_bind(_cid, self.client_address, operation)\n                timed_out(self.client_address, operation)\n')
        text = replace_once(text, '"operation": operation})',
            '"operation": operation, "selected_ref": _observer.native_timeout_reference(peer, operation)})')
        original = subprocess.check_output(['git','show',SOURCE+':test/memory/scenario.py'],text=True)
        require(ast.dump(StripObserver().visit(ast.parse(text))) == ast.dump(ast.parse(original)),
                'native link changed original fixture logic')
        # The native journal allocates its key and observes actual I/O outcomes,
        # independently of selected callback/proof success.
        text=replace_once(text,'    _observer.start("echo")\n',
            '    _observer.start("echo")\n    import native_write as _native_ops\n    _native_ops.install(_observer, __file__)\n')
        text=replace_once(text,'            _cid = _observer.observe("open", sock=self.request)\n',
            '            _native_ops.open_connection(self.request)\n            _cid = _observer.observe("open", sock=self.request)\n')
        text=replace_once(text,'                    _observer.observe("begin", _cid, action="write", data=data)\n                    self.request.sendall(data)\n                    _observer.observe("end", _cid, action="write", data=data)\n',
            '                    _native_ops.sendall(self.request, data, _cid)\n')
        text=replace_once(text,'                _observer.observe("timeout", _cid, action=operation)\n',
            '                _observer.observe("timeout", _cid, action=operation, _native_attempt=_native_ops.last_key(self.request) if operation=="write" else None)\n')
        text=replace_once(text,'                _observer.observe("close", _cid)\n',
            '                _observer.observe("close", _cid)\n                _native_ops.close_connection(self.request)\n')
        restored=StripObserver().visit(StripNativeWrite().visit(ast.parse(text)))
        require(ast.dump(restored)==ast.dump(ast.parse(original)),'native journal changed original I/O AST')
        scenario.write_text(text)
        shutil.copyfile(Path(__file__).with_name('native_write.py'),fixture/'native_write.py')
        shutil.copyfile(Path(__file__).with_name('operation_check.py'),fixture/'operation_check.py')
        shutil.copyfile(Path(__file__).with_name('native_timeout_link.py'),fixture/'native_timeout_link.py')
        shutil.copyfile(Path(__file__).with_name('selected_adapter.py'),fixture/'selected_adapter.py')
        shutil.copyfile(Path(__file__).with_name('active_binding.py'),fixture/'active_binding.py')
        wrapper="import time\n_began=time.thread_time_ns()\nimport native_write\nimport observer_base as _base\nfrom selected_adapter import install\ninstall(_base)\nimport sys\nsys.modules[__name__]=_base\n_base.CPU.add_setup(_began)\n"
        (fixture/'ci_observer.py').write_text(wrapper)
        shutil.copyfile(Path(__file__).with_name('normalization_identity.py'),fixture/'normalization_identity.py')
        names=['scenario.py','stress.py','container_entry.py','container-entry-contract.json','native_timeout_link.py','active_binding.py','observer_base.py','selected_adapter.py','ci_observer.py','observer_cpu.py','namespace_collector.py','terminal_cpu.py','write_frontier.py','normalization_identity.py','native_write.py','operation_check.py']
        save(fixture/'selected-manifest.json',dict(variant='selected-own-fresh-resource-v1',native_operation_journal='native-write-v1',sha=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),files={n:hashlib.sha256((fixture/n).read_bytes()).hexdigest()for n in names}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--collector',choices=('original','selected'),default='original')
    parser.add_argument('--prepare-only',action='store_true')
    parser.add_argument('--container-entry-only',action='store_true')
    args = parser.parse_args()
    admission()
    if os.environ.get('KEENPROXY_NO_LOAD')=='1':
        require(args.prepare_only,'isolated preparation requires an explicit stop')
    evidence = args.work/'evidence'
    evidence.mkdir(parents=True)
    source = args.work/'source'
    snapshot_source(source)
    fixture = source/'test/memory'
    require(not args.container_entry_only or args.prepare_only,'entry-only requires preparation without load')
    prepare_fixture(fixture,selected=args.collector=='selected',entry_only=args.container_entry_only)
    script=fixture/'run.sh'
    script.write_text(configure_container_script(script.read_text(),args.collector=='selected'))
    if args.collector=='selected':
        manifest=json.loads((fixture/'selected-manifest.json').read_text())
        script="import json,ci_observer as o; print(json.dumps(dict(variant=o.SELECTED_VARIANT,loaded=o.SELECTED_LOADED)))"
        environment=dict(os.environ);environment.pop('KEENPROXY_OBSERVER_CONTROL',None)
        for key in ('KEENPROXY_EXACT_BINDING','KEENPROXY_TIMEOUT_BINDING'):
            environment.pop(key,None)
        with (evidence/'prepared-import.log').open('w')as log:
            process=subprocess.Popen([sys.executable,'-B','-c',script],cwd=fixture,env=environment,
                                     stdout=log,stderr=subprocess.STDOUT)
            imported,status,usage=os.wait4(process.pid,0)
            process.returncode=os.waitstatus_to_exitcode(status)
        save(evidence/'prepared-import-wait4.json',dict(pid=imported,status=status,
            user_seconds=usage.ru_utime,system_seconds=usage.ru_stime))
        require(process.returncode==0,'prepared collector import failed; no fallback')
        loaded=json.loads((evidence/'prepared-import.log').read_text())
        require(loaded['variant']==manifest and loaded['loaded']['base_sha256']==manifest['files']['observer_base.py'] and
                loaded['loaded']['adapter_sha256']==manifest['files']['selected_adapter.py'],'prepared collector runtime mismatch')
        save(evidence/'prepared-runtime.json',loaded)
    save(evidence/'preparation.json',dict(collector=args.collector,prepare_only=args.prepare_only,
        workload_started=False,container_entry_only=args.container_entry_only,fixture=str(fixture)))
    if args.prepare_only:
        set_scope(dict(complete=True,exclusive_cpu_seconds=0,duration_seconds=None),[],measure_only=True)
        return 0
    require(os.environ.get('KEENPROXY_NO_LOAD')!='1','load forbidden in preparation verification')
    control=source/'.agents-work/observer-control'
    save(evidence/'plan.json', {'source': SOURCE, 'streams': 32, 'mtu': 1280, 's4': 12,
         'phase_seconds': [5, 30, 20], 'fresh_seconds': 2, 'go_limit_mib': 320,
         'rss_ceiling_mib': 384, 'cpu_quota': 2, 'cpuset': '0-1', 'memory_gib': 2,
         'observer_period_seconds': .1, 'per_file_cap_mib': 16, 'observer_cpu_budget': .05,
         'stop': 'one original verdict, missing mapping/telemetry or excess overhead is inconclusive',
         'hypothesis': 'same-operation ACKs beyond the prior accepted-byte frontier versus old-queue-only advancement or plateau before close; uncertain rows stay inconclusive',
         'control': 'retained successful exact-source CI; no additional workload or acceptance rerun'})
    began = time.monotonic()
    controller=start_control(control)
    # Raw logs and fixture secrets remain only on this disposable hosted runner.
    try:
        with (args.work/'private-run.log').open('wb') as log:
            workload_started_ns=time.monotonic_ns()
            workload=subprocess.Popen(['make','memory-stress'],cwd=source,stdout=log,stderr=subprocess.STDOUT)
            workload_host=wait_child(workload,workload_started_ns)
            save(evidence/'workload-host-wait4.json',workload_host)
            status=workload.returncode
    finally:
        try:
            external=finish_control(control,controller)
        except Exception as exc:
            external={'error':str(exc)}
            save(evidence/'controller-failure.json',external)
            if controller.returncode is None:
                try:os.kill(controller.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                pid,cleanup_status,cleanup_usage=os.wait4(controller.pid,0)
                controller.returncode=os.waitstatus_to_exitcode(cleanup_status)
                save(evidence/'controller-cleanup.json',dict(pid=pid,status=cleanup_status,
                    inclusive_cpu_ns=usage_ns(cleanup_usage),complete=False))
        for path in control.glob('*.json'):
            if path.stat().st_size<=2*1024**2:
                shutil.copyfile(path,evidence/('supervision-'+path.name))
        if (control/'manager.log').stat().st_size<=2*1024**2:
            shutil.copyfile(control/'manager.log',evidence/'supervision-manager.log')
    try:
        quality = summarize(source, evidence, status, time.monotonic()-began,(control,external),collector=args.collector)
        accounting=json.loads((evidence/'cpu-accounting.json').read_text())
        # make also copies the prepared diagnostic overlay. Its whole tree
        # is retained as mixed; no CPU split follows from its command name.
        # The separate Docker ownership-handoff tracee is not covered by
        # make's host wait4 or the three observed workload roles.
        set_scope(accounting,[external],mixed=[workload_host],
                  external_requirements=['evidence-handoff'],non_cpu_admission=quality)
    except Exception as exc:
        save(evidence/'capture-failure.json', {'error': type(exc).__name__,
                                             'reason': str(exc) if isinstance(exc, RuntimeError) else 'capture unavailable',
                                             'original_exit': status, 'workload_runs': 1})
        raise
    return status if status else (0 if quality else 1)


if __name__ == '__main__':
    measured_child=consume_child()
    if '--prepare-only'in sys.argv and not measured_child:
        # Already enclosed when called by a measured diagnostic controller;
        # no second independent meter is added for this preparation helper.
        raise SystemExit(main())
    raise SystemExit(launcher_entry(main))
