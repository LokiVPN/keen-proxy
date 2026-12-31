"""Run exactly one observed copy of the unchanged AMD64 stress scenario in CI."""
import argparse
import ast
import json
from pathlib import Path
import shutil
import subprocess
import time

from common import SOURCE, DAEMON, SERVER, admission, require, save, snapshot_source


def replace_once(text, old, new):
    require(text.count(old) == 1, 'fixture observation boundary changed')
    return text.replace(old, new, 1)


class StripObserver(ast.NodeTransformer):
    """Prove observer insertion did not change the original executable AST."""
    def visit_Import(self, node):
        return None if any(x.name == 'ci_observer' for x in node.names) else node

    def observer_call(self, node):
        return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name) and node.func.value.id == '_observer'

    def visit_Expr(self, node):
        return None if self.observer_call(node.value) else self.generic_visit(node)

    def visit_Assign(self, node):
        return None if self.observer_call(node.value) else self.generic_visit(node)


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
    return source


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
            'exclusive_fraction_two_cores': cpu / (2 * duration) if complete else None,
            'exclusive_role_cpu_ns': roles,
            'raw_exclusive': {role: value.get('exclusive_cpu') for role, value in summaries.items()},
            'legacy_components_ns': legacy, 'legacy_cpu_seconds': legacy_ns / 1e9,
            'legacy_fraction_two_cores': legacy_ns / 1e9 / (2 * duration) if duration > 0 else None,
            'legacy_attribution': 'shared RUSAGE_CHILDREN may include client/curl; diagnostic comparison only',
            'denominator': 'two cores times unchanged first-to-last resource frame span',
            'terminal_boundary': 'final observer counter read; terminal receipt serialization follows it'}


def summarize(output, evidence, status, elapsed):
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
    for name in ['stress.json', 'server-active.json']:
        value = json.loads((run/'results/stress/stress.artifacts'/name).read_text())
        save(evidence/('client-final.json' if name == 'stress.json' else name), value)
    state = json.loads((run/'results/stress/stress.state.json').read_text())
    save(evidence/'container-result.json', {k: state.get(k) for k in ['Status', 'ExitCode', 'OOMKilled', 'Error']})
    bank = run/'results/stress/observer'
    for path in bank.glob('*.json'):
        require(path.stat().st_size <= 2*1024**2, 'checkpoint over cap')
        # A sampler checkpoint must never replace the original client publication.
        name = path.name if path.name.endswith('-summary.json') else 'checkpoint-'+path.name
        shutil.copyfile(path, evidence/name)
    summaries = {}
    for role in ['echo', 'client', 'resources']:
        for suffix in ['.jsonl', '-summary.json']:
            path = bank/(role+suffix)
            require(path.is_file() and path.stat().st_size <= 16*1024**2, 'observer evidence unavailable or over cap')
            shutil.copyfile(path, evidence/path.name)
        summaries[role] = json.loads((bank/(role+'-summary.json')).read_text())
    frames = [json.loads(row) for row in (bank/'resources.jsonl').read_text().splitlines()]
    require(len(frames) >= 2, 'resource observation span unavailable')
    duration = (frames[-1]['finished_ns']-frames[0]['at_ns'])/1e9
    accounting = cpu_evidence(summaries, duration)
    save(evidence/'cpu-accounting.json', accounting)
    cpu = accounting['exclusive_cpu_seconds']
    echo = summaries['echo']['connections']
    mapped = [x['stream'] for x in echo if x.get('pattern_matched')]
    daemon_tuples = set()
    server_tuples = set()
    for frame in frames:
        for boundary, target in [('daemon',daemon_tuples),('server',server_tuples)]:
            for line in frame.get('tcp',{}).get(boundary,{}).get('output','').splitlines():
                target.update(line.split()[3:5])
    tuple_coverage = (all(':'.join(map(str,row['local'])) in daemon_tuples
                          for row in summaries['client']['connections']) and
                      all(':'.join(map(str,row['peer'])) in server_tuples for row in echo))
    persistent = any('sockets' in value for frame in frames for value in frame.get('tcp',{}).values())
    quality = (len(mapped) == 32 and set(mapped) == set(range(32)) and
               len(summaries['client']['connections']) == 32 and
               not any(x['cap'] or x['errors'] for x in summaries.values()) and
               accounting['complete'] and accounting['exclusive_fraction_two_cores'] <= .05 and
               persistent and tuple_coverage and
               all(v is not None for frame in frames for v in frame['cgroup'].values()) and
               any(frame['tasks'] for frame in frames) and
               all(task['schedstat'] is not None for frame in frames for task in frame['tasks']) and
               sum(set(frame.get('tcp', {})) == {'daemon', 'server'} for frame in frames) >= 2 and
               any(task['schedstat'] and task['schedstat'][0] > 0 for frame in frames for task in frame['tasks']))
    save(evidence/'observation.json', {'source': SOURCE, 'daemon_sha256': DAEMON, 'server_sha256': SERVER,
         'original_exit': status, 'original_success': result['success'], 'observer_cpu_seconds': cpu,
         'resource_observation_seconds': duration,
         'observer_cpu_fraction_two_cores': accounting['exclusive_fraction_two_cores'],
         'observer_cpu_accounting_complete': accounting['complete'],
         'legacy_observer_cpu_seconds': accounting['legacy_cpu_seconds'],
         'legacy_observer_cpu_fraction_two_cores': accounting['legacy_fraction_two_cores'],
         'observer_quality': quality, 'mapped_echo_streams': sorted(mapped), 'workload_runs': 1,
         'namespace_tuple_coverage': tuple_coverage, 'persistent_namespace_collectors': persistent,
         'clock': 'same Linux guest monotonic; wall pairs are audit only',
         'kernel': subprocess.check_output(['uname', '-a'], text=True).strip(),
         'overhead_limit': .05, 'causal_no_observer_overhead_comparison': False,
         'release_acceptance': False, 'host_elapsed_seconds': elapsed})
    return quality


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--work', type=Path, required=True)
    args = parser.parse_args()
    admission()
    evidence = args.work/'evidence'
    evidence.mkdir(parents=True)
    source = args.work/'source'
    snapshot_source(source)
    fixture = source/'test/memory'
    for name in ['scenario.py', 'stress.py']:
        (fixture/name).write_text(observed_fixture((fixture/name).read_text(), name))
    shutil.copyfile(Path(__file__).with_name('observer.py'), fixture/'ci_observer.py')
    shutil.copyfile(Path(__file__).with_name('observer_cpu.py'), fixture/'observer_cpu.py')
    shutil.copyfile(Path(__file__).with_name('namespace_collector.py'), fixture/'namespace_collector.py')
    save(evidence/'plan.json', {'source': SOURCE, 'streams': 32, 'mtu': 1280, 's4': 12,
         'phase_seconds': [5, 30, 20], 'fresh_seconds': 2, 'go_limit_mib': 320,
         'rss_ceiling_mib': 384, 'cpu_quota': 2, 'cpuset': '0-1', 'memory_gib': 2,
         'observer_period_seconds': .1, 'per_file_cap_mib': 16, 'observer_cpu_budget': .05,
         'stop': 'one original verdict, missing mapping/telemetry or excess overhead is inconclusive',
         'hypothesis': 'a mapped echo sendall deadline despite ACK progress versus delivery or scheduling stall',
         'control': 'retained successful exact-source CI; no additional workload or acceptance rerun'})
    began = time.monotonic()
    # Raw logs and fixture secrets remain only on this disposable hosted runner.
    with (args.work/'private-run.log').open('wb') as log:
        status = subprocess.run(['make', 'memory-stress'], cwd=source, stdout=log, stderr=subprocess.STDOUT).returncode
    try:
        quality = summarize(source, evidence, status, time.monotonic()-began)
    except Exception as exc:
        save(evidence/'capture-failure.json', {'error': type(exc).__name__,
                                             'reason': str(exc) if isinstance(exc, RuntimeError) else 'capture unavailable',
                                             'original_exit': status, 'workload_runs': 1})
        raise
    return status if status else (0 if quality else 1)


if __name__ == '__main__':
    raise SystemExit(main())
