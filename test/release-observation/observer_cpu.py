"""Exclusive observer CPU scopes and single-owner child reaping on Linux.

Fixture processes also run clients and curl. Process-wide CPU deltas therefore
cannot measure observation. Only observer scopes and children launched here
belong to this ledger; wait4 includes descendants reaped by the owned child.
"""
from functools import wraps
import os
import subprocess
import threading
import time


class Accounting:
    """Keep disjoint outer thread scopes and exact per-PID child usage."""
    def __init__(self):
        self.lock = threading.RLock()
        self.local = threading.local()
        self.threads = {}
        self.active = {}
        self.children = []
        self.started_children = 0
        self.errors = []
        self.final = False

    def measure(self, category, whole_thread=False):
        """Nested observer calls share their caller's outer CPU interval."""
        def decorate(function):
            @wraps(function)
            def measured(*args, **kwargs):
                if getattr(self.local, 'inside', False):
                    return function(*args, **kwargs)
                began = 0 if whole_thread else time.thread_time_ns()
                identity = getattr(self.local, 'identity', None)
                if identity is None:
                    tid = threading.get_native_id()
                    clock = time.pthread_getcpuclockid(threading.get_ident())
                    with self.lock:
                        row = self.threads.setdefault(tid, {'tid': tid, 'cpu_ns': 0, 'scopes': 0, 'categories': {}})
                    identity = self.local.identity = (tid, clock, row)
                tid, clock, row = identity
                self.local.inside = True
                with self.lock:
                    self.active[tid] = (began, clock, category)
                try:
                    return function(*args, **kwargs)
                finally:
                    with self.lock:
                        row['scopes'] += 1
                        del self.active[tid]
                        self.local.inside = False
                        cpu = time.thread_time_ns() - began
                        row['cpu_ns'] += cpu
                        row['categories'][category] = row['categories'].get(category, 0) + cpu
            return measured
        return decorate

    def add_setup(self, began):
        """Include observer module initialization before any fixture execution."""
        tid = threading.get_native_id()
        cpu = time.thread_time_ns() - began
        self.threads[tid] = {'tid': tid, 'cpu_ns': cpu, 'scopes': 1, 'categories': {'import': cpu}}

    def snapshot(self):
        """Read live thread clocks while their owners still hold active scopes."""
        with self.lock:
            rows = []
            for tid, stored in self.threads.items():
                row = dict(stored, categories=dict(stored['categories']))
                if tid in self.active:
                    began, clock, category = self.active[tid]
                    cpu = time.clock_gettime_ns(clock) - began
                    row['cpu_ns'] += cpu
                    row['categories'][category] = row['categories'].get(category, 0) + cpu
                rows.append(row)
            children = [dict(row) for row in self.children]
            return {'process_id': os.getpid(), 'at_ns': time.monotonic_ns(),
                    'self_cpu_ns': sum(row['cpu_ns'] for row in rows),
                    'child_cpu_ns': sum(row['user_ns'] + row['system_ns'] for row in children),
                    'threads': rows, 'children': children, 'started_children': self.started_children,
                    'complete': self.final and not self.errors and len(children) == self.started_children,
                    'errors': list(self.errors)}

    def close(self):
        """A final receipt requires all other observer threads and children settled."""
        with self.lock:
            if set(self.active) - {threading.get_native_id()}:
                self.errors.append('observer thread still active at final receipt')
            if len(self.children) != self.started_children:
                self.errors.append('observer child usage missing at final receipt')
            self.final = True

    def spawn(self, args, **kwargs):
        """Own a process from creation through its final wait4, including polling."""
        ledger = self

        class OwnedProcess(subprocess.Popen):
            # Popen serializes waits with its own waitpid lock. Keep both its
            # blocking and polling paths under that same receipt owner.
            def _internal_poll(self, _deadstate=None):
                # send_signal/kill and destructor polling must use the same
                # receipt owner instead of Popen's separate waitpid shortcut.
                if self.returncode is None and self._waitpid_lock.acquire(False):
                    try:
                        if self.returncode is None:
                            pid, status = self._try_wait(os.WNOHANG)
                            if pid == self.pid:
                                self._handle_exitstatus(status)
                    finally:
                        self._waitpid_lock.release()
                return self.returncode

            def _try_wait(self, flags):
                try:
                    pid, status, usage = os.wait4(self.pid, flags)
                except ChildProcessError:
                    with ledger.lock:
                        ledger.errors.append('owned child was reaped without usage')
                    return self.pid, 0
                if pid:
                    with ledger.lock:
                        if len(ledger.children) >= 2048:
                            ledger.errors.append('owned child receipt cap reached')
                        else:
                            ledger.children.append({'pid': pid, 'parent_pid': os.getpid(),
                                'started_ns': began, 'reaped_ns': time.monotonic_ns(),
                                'status': status, 'user_ns': round(usage.ru_utime * 1e9),
                                'system_ns': round(usage.ru_stime * 1e9),
                                'user_seconds': usage.ru_utime, 'system_seconds': usage.ru_stime})
                return pid, status

        began = time.monotonic_ns()
        process = OwnedProcess(args, **kwargs)
        with self.lock:
            self.started_children += 1
        return process

    def run(self, args, timeout):
        """Own communicate/wait/kill; no global wait or unrelated-child counters."""
        with self.spawn(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as process:
            try:
                stdout, stderr = process.communicate(timeout=timeout)
            except BaseException:
                process.kill()
                process.communicate()
                raise
            result = subprocess.CompletedProcess(args, process.returncode, stdout, stderr)
            result.observer_child_pid = process.pid
            return result
