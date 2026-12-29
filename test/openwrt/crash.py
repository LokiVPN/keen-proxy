"""Crash only a ready procd daemon; preserve each failure boundary separately."""
import re
import time


# Linux exposes process starttime in USER_HZ (100), including on ARM64.
IDENTITY = r'''
ci_identity() {
  p=$(ubus call service list '{"name":"keenproxy"}' | jsonfilter -e '@.keenproxy.instances.instance1.pid')
  case "$p" in ''|*[!0-9]*|0|1) printf 'identity: no procd PID\n' >&2; return 1 ;; esac
  read -r line < /proc/$p/stat 2>/dev/null || { printf 'identity: no process stat\n' >&2; return 1; }
  set -- ${line##*) }
  state=$1; start=${20}
  exe=$(readlink /proc/$p/exe 2>/dev/null) || { printf 'identity: no executable\n' >&2; return 1; }
  role=other
  command=$(tr '\000' ' ' < /proc/$p/cmdline 2>/dev/null)
  case "$command" in
    *-watch-dns*|*-cleanup*|*-startup-state-protocol*) role=helper ;;
    '/usr/bin/keenproxy -config /etc/keenproxy/config.yaml '*) role=daemon ;;
  esac
  marker=/var/run/keenproxy/startup-state
  [ -f "$marker" ] && [ ! -L "$marker" ] || { printf 'identity: no regular startup marker\n' >&2; return 1; }
  ready=$(cat "$marker")
  mtime=$(stat -c %Y "$marker") || { printf 'identity: marker stat failed\n' >&2; return 1; }
  boot=$(awk '$1 == "btime" {print $2}' /proc/stat)
  printf '%s %s %s %s %s %s %s %s\n' "$p" "$state" "$start" "$exe" "$role" "$ready" "$mtime" "$boot"
}
ci_identity
'''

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


def kill_main(vm, identity, record):
    """Revalidate in the signaling shell; a failed guard cannot send a signal."""
    pid, start = identity['pid'], identity['starttime']
    script = IDENTITY + f'''
ci_guard=$?
[ "$ci_guard" = 0 ] && [ "$p" = {pid} ] && [ "$start" = {start} ] &&
[ "$exe" = /usr/bin/keenproxy ] && [ "$role" = daemon ] &&
{{ [ "$state" = R ] || [ "$state" = S ]; }} && [ "$ready" = "active {pid}" ] &&
[ "$mtime" -ge "$((boot + start / 100))" ] || exit 91
{JUMPS} || exit 92
kill -9 {pid}
ci_kill=$?
printf 'kill_exit %s\\n' "$ci_kill"
exit "$ci_kill"
'''
    result = vm.ssh(script, check=False)
    text = result.stdout.decode(errors='replace')
    record('kill', {'target': identity, 'exit': result.returncode, 'stdout': text,
                    'stderr': result.stderr.decode(errors='replace')[:4096]})
    require(result.returncode == 0 and 'kill_exit 0' in text,
            'guarded kill failed; stop cannot mask this failure')


def wait_dead(vm, identity, record, attempts=30, sleep=time.sleep):
    """PID reuse counts as death only when the old starttime is gone."""
    pid, start = identity['pid'], identity['starttime']
    script = f'''if read -r line < /proc/{pid}/stat 2>/dev/null; then
set -- ${{line##*) }}
printf '%s %s\\n' "$1" "${{20}}"
[ "${{20}}" != {start} ] || [ "$1" = Z ] || [ "$1" = X ]
else printf 'gone\\n'; fi'''
    for _ in range(attempts):
        result = vm.ssh(script, check=False)
        record('death', {'target': identity, 'exit': result.returncode,
                         'stdout': result.stdout.decode(errors='replace')})
        if result.returncode == 0:
            return
        sleep(.1)
    raise RuntimeError('signaled daemon identity remains alive')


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


def run(vm, record=lambda *_: None):
    """A clean stop passes only after two independently confirmed daemon deaths."""
    initial = wait_ready(vm, record)
    snapshot(vm, record, 'before-first-kill')
    kill_main(vm, initial, record)
    wait_dead(vm, initial, record)
    restarted = wait_ready(vm, record, previous=initial)
    snapshot(vm, record, 'before-second-kill')
    kill_main(vm, restarted, record)
    wait_dead(vm, restarted, record)
    snapshot(vm, record, 'dead-before-stop')
    # Do not let a respawn followed by graceful stop masquerade as crash cleanup.
    stop_script = r'''
ci_stop_pid=$(ubus call service list '{"name":"keenproxy"}' | jsonfilter -e '@.keenproxy.instances.instance1.pid')
case "$ci_stop_pid" in
  ''|*[!0-9]*) ;;
  *) if read -r line < /proc/$ci_stop_pid/stat 2>/dev/null; then
       set -- ${line##*) }
       [ "$1" = Z ] || [ "$1" = X ] || exit 93
     fi ;;
esac
/etc/init.d/keenproxy stop
'''
    stopped = vm.ssh(stop_script, check=False)
    record('stop', {'exit': stopped.returncode,
                    'stdout': stopped.stdout.decode(errors='replace'),
                    'stderr': stopped.stderr.decode(errors='replace')[:4096]})
    after = snapshot(vm, record, 'after-stop')
    require(stopped.returncode == 0, 'stop failed after confirmed daemon crash')
    require(all(after[key]['exit'] == 0 for key in ('nft', 'rules', 'routes4', 'routes6')),
            'cleanup assertion input unavailable')
    require('KEENPROXY' not in after['nft']['stdout'] and
            'lookup 120' not in after['rules']['stdout'],
            'stopping the service after a crash removes the rules and routes it left')
    require(not any(re.search(r'\btable 120\b', after[key]['stdout'])
                    for key in ('routes4', 'routes6')),
            'crash cleanup left routes in table 120')
