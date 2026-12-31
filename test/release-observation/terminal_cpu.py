"""External CPU reconciliation for a mixed worker's observer-only exit phase.

Call terminal_boundary only after workload, observer scopes and all children
settle. An external exact-PID waiter supplies lifetime wait4. RUSAGE_CHILDREN
is used only to remove ALL previously reaped descendants from that lifetime
normalization; only observer-owned receipts enter the observation numerator.
This module does not identify an arbitrary callback as workload-free.
"""
import json
import os
from pathlib import Path
import resource
import threading
import time


def usage_ns(usage):
    return round((usage.ru_utime+usage.ru_stime)*1e9)


def terminal_boundary(ledger, destination, attestation=None):
    """Record the last workload boundary before pure terminal serialization.

The caller must attest that no further workload/atexit callback executes.
Any unsettled thread or child invalidates the boundary instead of imputing
its future CPU. The final internal counter is not the external exit counter.
"""
    baseline = usage_ns(resource.getrusage(resource.RUSAGE_SELF))
    children = usage_ns(resource.getrusage(resource.RUSAGE_CHILDREN))
    receipt = ledger.snapshot()
    tasks = list(Path('/proc/self/task').iterdir())
    unsettled = [p.name for p in tasks if (p/'children').read_text().strip()]
    if (not receipt['complete'] or ledger.active or unsettled or
            len(tasks) != 1 or threading.active_count() != 1):
        raise RuntimeError('terminal boundary has live workload, thread or child')
    value = dict(pid=os.getpid(), at_ns=time.monotonic_ns(),
        self_before_ns=baseline, all_reaped_children_before_ns=children,
        observer_receipt=receipt, complete=True,
        attestation=attestation,
        contract='caller guarantees no workload after this boundary')
    Path(destination).write_text(json.dumps(value))


def reconcile(terminal, external):
    """Add the externally enclosed terminal tail once, excluding fixture CPU."""
    from run_awg import receipt_cpu
    if (not terminal['complete'] or terminal['pid'] != external['pid'] or
            terminal['observer_receipt']['process_id'] != terminal['pid'] or
            not external['started_ns'] <= terminal['observer_receipt']['at_ns'] <=
                terminal['at_ns'] <= external['finished_ns'] or
            not os.WIFEXITED(external['status'])):
        raise RuntimeError('missing, signalled or mismatched terminal receipt')
    observed = receipt_cpu(terminal['observer_receipt'])
    inclusive = external['inclusive_cpu_ns']
    tail = (inclusive-terminal['self_before_ns']-
            terminal['all_reaped_children_before_ns'])
    if (tail < 0 or terminal['self_before_ns'] < terminal['observer_receipt']['self_cpu_ns'] or
            terminal['all_reaped_children_before_ns'] < terminal['observer_receipt']['child_cpu_ns']):
        raise RuntimeError('external lifetime does not enclose terminal boundary')
    return dict(observer_cpu_ns=observed+tail, preterminal_observer_ns=observed,
        terminal_tail_ns=tail, external_inclusive_ns=inclusive,
        excluded_preterminal_self_ns=terminal['self_before_ns'],
        excluded_all_reaped_children_ns=terminal['all_reaped_children_before_ns'])
