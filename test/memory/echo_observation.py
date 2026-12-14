"""Bounded observations of echo I/O; socket operations and deadlines stay unchanged."""
from collections import deque
import socket
import struct
import sys
import threading
import time


def tcp_progress(sock):
    """Read Linux tcp_info's stable ACK/receive counters, never payload bytes."""
    if sys.platform != "linux":
        raise OSError("Linux TCP_INFO is unavailable")
    raw = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 256)
    if len(raw) < 136:
        raise OSError("TCP_INFO lacks byte counters")
    acked, received = struct.unpack_from("=QQ", raw, 120)
    result = {"bytes_acked": acked, "bytes_received": received,
              "unacked": struct.unpack_from("=I", raw, 24)[0],
              "total_retrans": struct.unpack_from("=I", raw, 100)[0]}
    if len(raw) >= 148:
        result["notsent_bytes"] = struct.unpack_from("=I", raw, 144)[0]
    return result


class EchoObserver:
    """One sampler retains eight seconds per flow, with bounded connection history."""

    def __init__(self):
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.active = []
        self.history = deque(maxlen=128)
        self.thread = threading.Thread(target=self._run, name="echo-io-observer", daemon=True)
        self.thread.start()

    def connection(self, sock, peer_port):
        state = {"socket": sock, "peer_port": peer_port, "operation": "accepted", "operation_id": 0,
                 "operation_started_at": time.monotonic(), "operation_started_unix": time.time(),
                 "received_bytes": 0, "sent_bytes": 0, "samples": deque(maxlen=80), "sample_count": 0}
        with self.lock:
            self.active.append(state)
            self.history.append(state)
        self._sample(state)
        return state

    def begin(self, state, operation):
        with self.lock:
            state.update(operation=operation, operation_id=state["operation_id"] + 1,
                         operation_started_at=time.monotonic(), operation_started_unix=time.time())

    def end(self, state, count):
        with self.lock:
            key = "received_bytes" if state["operation"] == "recv" else "sent_bytes"
            state[key] += count
            state["operation_completed_at"] = time.monotonic()

    def _sample(self, state):
        with self.lock:
            if "closed_at" in state:
                return
            sample = {key: state[key] for key in ("operation", "operation_id", "operation_started_at",
                                                  "received_bytes", "sent_bytes")}
        sample.update(at=time.monotonic(), unix_seconds=time.time())
        try:
            sample.update(tcp_progress(state["socket"]))
        except OSError as exc:
            sample["counter_error"] = str(exc)
        with self.lock:
            if "closed_at" not in state:
                state["samples"].append(sample)
                state["sample_count"] += 1

    def _run(self):
        while not self.stop.wait(0.1):
            with self.lock:
                current = tuple(self.active)
            for state in current:
                self._sample(state)

    @staticmethod
    def _copy(state):
        return {key: list(value) if key == "samples" else value
                for key, value in state.items() if key != "socket"}

    def snapshot(self, state):
        self._sample(state)
        with self.lock:
            return self._copy(state)

    def finish(self, state):
        self._sample(state)
        with self.lock:
            state["closed_at"] = time.monotonic()
            self.active.remove(state)

    def close(self):
        self.stop.set()
        self.thread.join(timeout=2)
        with self.lock:
            return {"sampler_stopped": not self.thread.is_alive(), "interval_seconds": 0.1,
                    "sample_limit": 80, "connection_history_limit": 128,
                    "connections": [self._copy(state) for state in self.history]}
