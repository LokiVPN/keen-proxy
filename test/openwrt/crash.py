"""Crash only a ready procd daemon; preserve each failure boundary separately."""
import json
import re
import time


# Linux exposes process starttime in USER_HZ (100), including on ARM64.
IDENTITY_FUNCTION = r'''
ci_identity() {
  if [ "$#" = 1 ]; then
    p=$1
  else
    service=$(ubus call service list '{"name":"keenproxy"}') || return 1
    p=$(printf '%s' "$service" | jsonfilter -e '@.keenproxy.instances.instance1.pid') || return 1
  fi
  case "$p" in ''|*[!0-9]*|0|1) printf 'identity: no procd PID\n' >&2; return 1 ;; esac
  read -r line < /proc/$p/stat 2>/dev/null || { printf 'identity: no process stat\n' >&2; return 1; }
  set -- ${line##*) }
  [ "$#" -ge 20 ] || return 1
  state=$1; start=${20}
  exe=$(readlink /proc/$p/exe 2>/dev/null) || { printf 'identity: no executable\n' >&2; return 1; }
  role=other
  command=$(tr '\000' ' ' < /proc/$p/cmdline 2>/dev/null) || return 1
  case "$command" in
    *-watch-dns*|*-cleanup*|*-startup-state-protocol*) role=helper ;;
    '/usr/bin/keenproxy -config /etc/keenproxy/config.yaml '*) role=daemon ;;
  esac
  marker=/var/run/keenproxy/startup-state
  [ -f "$marker" ] && [ ! -L "$marker" ] || { printf 'identity: no regular startup marker\n' >&2; return 1; }
  ready=$(cat "$marker") || return 1
  mtime=$(stat -c %Y "$marker") || { printf 'identity: marker stat failed\n' >&2; return 1; }
  boot=$(awk '$1 == "btime" {print $2}' /proc/stat) || return 1
  for number in "$start" "$mtime" "$boot"; do
    case "$number" in ''|*[!0-9]*) return 1 ;; esac
  done
  printf '%s %s %s %s %s %s %s %s\n' "$p" "$state" "$start" "$exe" "$role" "$ready" "$mtime" "$boot"
}
'''
IDENTITY = IDENTITY_FUNCTION + '\nci_identity\n'

JUMPS = ('iptables -t nat -C PREROUTING -j KEENPROXY_TCP && '
         'ip6tables -t nat -C PREROUTING -j KEENPROXY_TCP')


def parse_identity(text):
    """Reject launchers, helpers, zombies and stale readiness, even with live rules."""
    parts = text.split()
    if len(parts) != 9:
        return None
    pid, state, start, exe, role, mode, ready_pid, mtime, boot = parts
    if not all(x.isdigit() for x in (pid, start, ready_pid, mtime, boot)):
        return None
    if (int(pid) <= 1 or int(start) <= 0 or state not in ('R', 'S') or
            exe != '/usr/bin/keenproxy' or role != 'daemon' or
            mode != 'active' or ready_pid != pid or
            int(mtime) < int(boot) + int(start) // 100):
        return None
    return {'pid': int(pid), 'starttime': int(start)}


def require(value, message):
    if not value:
        raise RuntimeError(message)


def wait_ready(vm, record, previous=None, attempts=90, sleep=time.sleep):
    """Require two matching live procd identities and both installed jumps."""
    last = None
    for _ in range(attempts):
        result = vm.ssh(IDENTITY, check=False)
        raw = result.stdout.decode(errors='replace').strip()
        identity = parse_identity(raw) if result.returncode == 0 else None
        jumps = vm.ssh(JUMPS, check=False).returncode
        record('readiness', {'identity': raw, 'exit': result.returncode, 'jumps_exit': jumps,
                             'stderr': result.stderr.decode(errors='replace')[:4096]})
        if identity and identity != previous and jumps == 0 and identity == last:
            return identity
        last = identity if jumps == 0 else None
        sleep(1)
    raise RuntimeError('ready live procd daemon not observed')


def kill_main(vm, identity, record, stopped=False, signal='9'):
    """Revalidate in the signaling shell; a failed guard cannot send a signal."""
    pid, start = identity['pid'], identity['starttime']
    state_guard = '[ "$state" = T ]' if stopped else '{ [ "$state" = R ] || [ "$state" = S ]; }'
    source = IDENTITY_FUNCTION + (f'\nci_identity {pid}\n' if stopped else '\nci_identity\n')
    script = source + f'''
ci_guard=$?
[ "$ci_guard" = 0 ] && [ "$p" = {pid} ] && [ "$start" = {start} ] &&
[ "$exe" = /usr/bin/keenproxy ] && [ "$role" = daemon ] &&
{state_guard} && [ "$ready" = "active {pid}" ] &&
[ "$mtime" -ge "$((boot + start / 100))" ] || exit 91
{JUMPS} || exit 92
kill -{signal} {pid}
ci_kill=$?
printf 'kill_exit %s\\n' "$ci_kill"
exit "$ci_kill"
'''
    result = vm.ssh(script, check=False)
    text = result.stdout.decode(errors='replace')
    record('kill' if signal == '9' else 'pause', {'target': identity, 'exit': result.returncode, 'stdout': text,
                    'stderr': result.stderr.decode(errors='replace')[:4096]})
    require(result.returncode == 0 and 'kill_exit 0' in text,
            'guarded kill failed; stop cannot mask this failure')


def wait_dead(vm, identity, record, attempts=30, sleep=time.sleep):
    """PID reuse counts as death only when the old starttime is gone."""
    pid, start = identity['pid'], identity['starttime']
    script = f'''if read -r line < /proc/{pid}/stat; then
set -- ${{line##*) }}
[ "$#" -ge 20 ] || exit 92
case "${{20}}" in ''|*[!0-9]*) exit 92 ;; esac
printf '%s %s\\n' "$1" "${{20}}"
[ "${{20}}" != {start} ] || [ "$1" = Z ] || [ "$1" = X ]
else
# Successful enumeration distinguishes an absent PID from an unreadable stat.
[ "$(stat -f -c %T /proc)" = proc ] || exit 92
entries=$(ls -1 /proc) || exit 92
flat=$(printf '%s' "$entries" | tr '\\n' ' ') || exit 92
case " $flat " in
  *' {pid} '*) exit 92 ;;
  *) printf 'gone\\n' ;;
esac
fi'''
    for _ in range(attempts):
        result = vm.ssh(script, check=False)
        record('death', {'target': identity, 'exit': result.returncode,
                         'stdout': result.stdout.decode(errors='replace')})
        if result.returncode == 0:
            return
        require(result.returncode == 1, 'process death observation failed')
        sleep(.1)
    raise RuntimeError('signaled daemon identity remains alive')


def detached(vm, record, phase, identity=None, allow_removed=False, native=False):
    """An acknowledged deletion removes the only procd respawn authority."""
    result = vm.ssh('ubus call service list \'{"name":"keenproxy"}\'', check=False)
    require(result.returncode == 0, 'procd observation failed')
    try:
        value = json.loads(result.stdout)
    except (ValueError, UnicodeError) as exc:
        raise RuntimeError('invalid procd observation') from exc
    require(isinstance(value, dict), 'invalid procd service map')
    if allow_removed and value == {}:
        instances = {}
    else:
        require(set(value) == {'keenproxy'} and isinstance(value['keenproxy'], dict), 'missing procd service observation')
        service = value['keenproxy']
        require(set(service) <= {'instances', 'autostart', 'data'}, 'invalid procd service fields')
        require('autostart' not in service or type(service['autostart']) is bool, 'invalid procd autostart state')
        require('data' not in service or isinstance(service['data'], dict), 'invalid procd service data')
        # service_dump omits instances entirely when its instance tree is empty.
        instances = service.get('instances', {})
    require(isinstance(instances, dict), 'invalid procd instance map')
    rows = {name: {key: item.get(key) for key in ('pid', 'running', 'respawn', 'respawn_policy', 'next_restart')}
            for name, item in instances.items() if isinstance(item, dict)}
    record('registration-observation', {'phase': phase, 'instances': rows})
    if native:
        require(set(instances) == {'instance1'} and isinstance(instances['instance1'], dict), 'native instance missing')
        item = instances['instance1']
        require(item.get('pid') == identity['pid'] and item.get('running') is True and
                item.get('respawn') == {'threshold': 3600, 'timeout': 5, 'retry': 5},
                'native respawn policy or identity changed')
        return
    if instances:
        # procd keeps a halting instance visible until it reaps the frozen child.
        require(identity is not None and set(instances) == {'instance1'} and
                isinstance(instances['instance1'], dict), 'procd instance still registered or restarted')
        item = instances['instance1']
        require(type(item.get('pid')) is int and item['pid'] == identity['pid'] and
                type(item.get('running')) is bool and
                all(key not in item for key in ('respawn', 'respawn_policy', 'next_restart')),
                'procd instance still registered or restarted')
    record('respawn-barrier', {'phase': phase, 'instance_registered': bool(instances),
                             'respawn_disabled': True, 'exit': result.returncode})


def stop_frozen_crash(vm, identity, record):
    """Detach a frozen daemon before SIGKILL, so SIGTERM cannot clean its rules.

    The exclusive action directory also inhibits the service's stopped-daemon
    observer. No shipped controller is changed. Removing only instance1 keeps
    the service available for the ordinary stop action and stale-rule cleanup.
    """
    lock = '/var/run/keenproxy/action.lock'
    detached(vm, record, 'native-before-freeze', identity=identity, native=True)
    locked = vm.ssh('mkdir '+lock, check=False)
    require(locked.returncode == 0, 'cannot acquire test crash action lock')
    try:
        kill_main(vm, identity, record, signal='STOP')
        pid, start = identity['pid'], identity['starttime']
        frozen = f'''read -r line < /proc/{pid}/stat || exit 92
set -- ${{line##*) }}
[ "$#" -ge 20 ] && [ "${{20}}" = {start} ] || exit 92
[ "$1" = T ] || exit 1
for task in /proc/{pid}/task/*/stat; do
  read -r line < "$task" || exit 92
  set -- ${{line##*) }}
  [ "$#" -ge 20 ] || exit 92
  [ "$1" = T ] || exit 1
done
'''
        for _ in range(30):
            state = vm.ssh(frozen, check=False)
            require(state.returncode in (0, 1), 'frozen process observation failed')
            if state.returncode == 0:
                break
            time.sleep(.1)
        else:
            raise RuntimeError('daemon did not stop for crash isolation')
        deleted = vm.ssh('ubus call service delete \'{"name":"keenproxy","instance":"instance1"}\'', check=False)
        record('detach', {'target': identity, 'exit': deleted.returncode,
                          'stderr': deleted.stderr.decode(errors='replace')[:4096]})
        require(deleted.returncode == 0, 'procd instance deletion failed')
        detached(vm, record, 'before-second-kill', identity=identity)
        require(vm.ssh(frozen, check=False).returncode == 0, 'detached daemon changed or executed queued SIGTERM')
        require_residuals(snapshot(vm, record, 'detached-before-kill'))
        kill_main(vm, identity, record, stopped=True)
        wait_dead(vm, identity, record)
        detached(vm, record, 'dead-before-stop', identity=identity)
        require_residuals(snapshot(vm, record, 'dead-before-stop'))
    finally:
        require(vm.ssh('rmdir '+lock, check=False).returncode == 0, 'cannot release test crash action lock')
    detached(vm, record, 'immediately-before-stop', identity=identity)
    stopped = vm.ssh('/etc/init.d/keenproxy stop', check=False)
    record('stop', {'exit': stopped.returncode, 'stdout': stopped.stdout.decode(errors='replace'),
                    'stderr': stopped.stderr.decode(errors='replace')[:4096]})
    require(stopped.returncode == 0, 'stop failed after confirmed daemon crash')
    detached(vm, record, 'after-stop', allow_removed=True)


def snapshot(vm, record, phase):
    """Keep pre-stop residual rules and the original cleanup assertion inputs."""
    data = {'phase': phase}
    for name, command in [('nft', 'nft list ruleset'), ('rules', 'ip -6 rule && ip rule'),
                          ('routes4', 'ip route show table all'),
                          ('routes6', 'ip -6 route show table all'), ('identity', IDENTITY)]:
        result = vm.ssh(command, check=False)
        text = result.stdout.decode(errors='replace')
        require(len(text.encode()) <= 256 * 1024, 'crash snapshot exceeded bound')
        data[name] = {'exit': result.returncode, 'stdout': text,
                      'stderr': result.stderr.decode(errors='replace')[:4096]}
    record('snapshot', data)
    return data


def require_residuals(data):
    """Preparation and SIGKILL must leave actual interception for stop to remove."""
    require(all(data[key]['exit'] == 0 for key in ('nft', 'rules', 'routes4', 'routes6')),
            'residual rule/route observation failed')
    require(all(name in data['nft']['stdout'] for name in ('KEENPROXY_TCP', 'KEENPROXY_UDP', 'KEENPROXY_DNS')) and
            'lookup 120' in data['rules']['stdout'] and
            all(re.search(r'\btable 120\b', data[key]['stdout']) for key in ('routes4', 'routes6')),
            'preparation or crash already removed interception before stop')


def run(vm, record=lambda *_: None):
    """A clean stop passes only after two independently confirmed daemon deaths."""
    initial = wait_ready(vm, record)
    snapshot(vm, record, 'before-first-kill')
    kill_main(vm, initial, record)
    wait_dead(vm, initial, record)
    restarted = wait_ready(vm, record, previous=initial)
    require_residuals(snapshot(vm, record, 'before-second-kill'))
    stop_frozen_crash(vm, restarted, record)
    after = snapshot(vm, record, 'after-stop')
    require(all(after[key]['exit'] == 0 for key in ('nft', 'rules', 'routes4', 'routes6')),
            'cleanup assertion input unavailable')
    require('KEENPROXY' not in after['nft']['stdout'] and
            'lookup 120' not in after['rules']['stdout'],
            'stopping the service after a crash removes the rules and routes it left')
    require(not any(re.search(r'\btable 120\b', after[key]['stdout'])
                    for key in ('routes4', 'routes6')),
            'crash cleanup left routes in table 120')
