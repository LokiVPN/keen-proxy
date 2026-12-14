"""Exercise the actual echo handler's timeout path under controlled backpressure."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import unittest


@unittest.skipUnless(sys.platform == "linux", "TCP_INFO progress requires Linux")
class EchoProgressTests(unittest.TestCase):
    def test_handler_records_sendall_timeout_while_acknowledgements_advance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            active, port_path = root / "server-active.json", root / "port"
            launcher = """
import os, socket, socketserver, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
import scenario
scenario.TARGETS, scenario.PORT, scenario.ECHO_IDLE_TIMEOUT = ('127.0.0.1',), 0, 0.35
accept = socketserver.TCPServer.get_request
def small_send_buffer(self):
    conn, peer = accept(self)
    conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    return conn, peer
socketserver.TCPServer.get_request = small_send_buffer
activate = socketserver.TCPServer.server_activate
def report(self):
    activate(self)
    Path(sys.argv[2] + '.tmp').write_text(str(self.server_address[1]))
    os.replace(sys.argv[2] + '.tmp', sys.argv[2])
socketserver.TCPServer.server_activate = report
scenario.echo_server(sys.argv[3])
"""
            server = subprocess.Popen([sys.executable, "-B", "-c", launcher,
                                       str(Path(__file__).parent), str(port_path), str(active)])
            self.addCleanup(lambda: server.poll() is None and (server.kill(), server.wait()))
            deadline = time.monotonic() + 5
            while not port_path.exists() and server.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(port_path.exists(), "echo handler never listened")
            client = socket.socket()
            self.addCleanup(client.close)
            client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            client.settimeout(2)
            client.connect(("127.0.0.1", int(port_path.read_text())))
            payload = bytes(range(256)) * 1024
            client.sendall(payload)
            echoed = bytearray()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    chunk = client.recv(1024)
                except ConnectionResetError:
                    break
                if not chunk:
                    break
                echoed.extend(chunk)
                time.sleep(0.01)
            client.close()
            self.assertTrue(echoed)
            self.assertEqual(echoed, payload[:len(echoed)])
            deadline = time.monotonic() + 5
            state = {}
            while time.monotonic() < deadline:
                if active.exists():
                    state = json.loads(active.read_text())
                if state.get("timeout_count") and state.get("tcp_connections") == 0:
                    break
                time.sleep(0.01)
            server.terminate()
            server.wait(timeout=5)
            self.assertEqual(state.get("timeout_count"), 1)
            event = state["timeouts"][0]
            flow = event["io"]
            self.assertEqual(flow["operation"], "sendall")
            self.assertEqual(event["peer_port"], flow["peer_port"])
            self.assertGreater(flow["received_bytes"], flow["sent_bytes"])
            self.assertGreaterEqual(event["at"] - flow["operation_started_at"], 0.34)
            samples = [sample for sample in flow["samples"]
                       if sample["operation_id"] == flow["operation_id"]]
            self.assertGreaterEqual(len(samples), 2)
            self.assertTrue(all("counter_error" not in sample for sample in samples))
            self.assertGreater(samples[-1]["bytes_acked"], samples[0]["bytes_acked"])
            trace = json.loads(active.with_name("echo-io.json").read_text())
            self.assertTrue(trace["sampler_stopped"])
            self.assertEqual(len(trace["connections"]), 1)
            print("echo_progress_proof=" + json.dumps({
                "operation": flow["operation"], "operation_id": flow["operation_id"],
                "operation_seconds": event["at"] - flow["operation_started_at"],
                "echoed_bytes": len(echoed), "samples_in_call": len(samples),
                "acked_first": samples[0]["bytes_acked"], "acked_last": samples[-1]["bytes_acked"],
                "sample_times": [sample["at"] for sample in samples],
            }, sort_keys=True))
