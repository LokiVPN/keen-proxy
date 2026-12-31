"""CI-only contracts for persistent kernel collection and complete PID usage."""
import base64
import socket
import struct
import os
import signal
import subprocess
import unittest

from namespace_collector import Collector, decode, decode_record, summary_line
from observer_cpu import Accounting


class NamespaceContracts(unittest.TestCase):
    def test_real_optimized_pipe_retains_both_families_and_owned_exit_usage(self):
        ledger=Accounting(); collector=Collector(ledger,optimized=True)
        try:
            first,second=collector.capture(),collector.capture()
            self.assertEqual(second['sequence'],first['sequence']+1)
            self.assertEqual(first['socket_encoding'],'raw+base64 inet_diag_msg')
            self.assertEqual([p['family'] for p in first['cpu_phases']],[socket.AF_UNSPEC])
            for record in first['sockets']:
                self.assertIn(decode_record(record)['state'],range(1,13))
        finally:
            collector.close()
        ledger.close()
        self.assertTrue(ledger.snapshot()['complete'])
        self.assertEqual(len(ledger.snapshot()['children']),1)

    def test_matches_original_ss_default_for_closed_time_wait_socket(self):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0)); listener.listen(1)
            sender=socket.create_connection(listener.getsockname(),timeout=2)
            peer,_=listener.accept(); peer.settimeout(2)
            local,remote=list(sender.getsockname()),list(sender.getpeername())
            try:
                sender.shutdown(socket.SHUT_WR)
                self.assertEqual(peer.recv(1),b'')
                peer.close()
                self.assertEqual(sender.recv(1),b'')
            finally:
                peer.close(); sender.close()
            # Prove the fixture created a real TIME_WAIT bucket, and compare
            # with the exact original command rather than a copied mask.
            all_closed=subprocess.check_output(['ss','-tanH','state','time-wait'],text=True)
            needle=f'{local[0]}:{local[1]}'
            self.assertIn(needle,all_closed)
            original=subprocess.check_output(['ss','-tinmeH'],text=True)
            self.assertNotIn(needle,original)
            ledger=Accounting(); collector=Collector(ledger)
            try:
                captured=[decode_record(r) for r in collector.capture()['sockets']]
                self.assertFalse(any(r['local']==local and r['peer']==remote for r in captured))
                self.assertFalse(any(r['state']==6 for r in captured))
            finally:
                collector.close()

    def test_32_tuples_queues_ack_windows_memory_and_same_pid_without_payload_read(self):
        ledger = Accounting()
        peers, senders = [], []
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0))
            listener.listen(32)
            try:
                for _ in range(32):
                    sender = socket.create_connection(listener.getsockname(),timeout=2)
                    peer,_ = listener.accept()
                    peer.settimeout(2)
                    senders.append(sender); peers.append(peer)
                    sender.sendall(b'non-consuming-metric')
                collector = Collector(ledger)
                try:
                    first, second = collector.capture(), collector.capture()
                    self.assertEqual(first['observer_child_pid'],second['observer_child_pid'])
                    self.assertEqual(second['sequence'], first['sequence']+2)
                    phase_cpu = 0
                    for capture in [first,second]:
                        self.assertEqual([x['family'] for x in capture['cpu_phases']],
                                         [socket.AF_INET,socket.AF_INET6])
                        self.assertEqual(sum(x['records'] for x in capture['cpu_phases']),len(capture['sockets']))
                        for phase in capture['cpu_phases']:
                            self.assertLessEqual(phase['started_ns'],phase['finished_ns'])
                            self.assertGreater(phase['recv_calls'],0)
                            self.assertGreaterEqual(phase['send_cpu_ns'],0)
                            self.assertGreaterEqual(phase['recv_cpu_ns'],0)
                            for key in ['user_ns','system_ns']:
                                delta=phase['cpu_after'][key]-phase['cpu_before'][key]
                                self.assertGreaterEqual(delta,0)
                                phase_cpu += delta
                    for peer in peers:
                        row = next(r for r in map(decode_record,second['sockets']) if r['local']==list(peer.getsockname()) and r['peer']==list(peer.getpeername()))
                        raw = base64.b64decode(row['raw_inet_diag_base64'])
                        self.assertEqual(decode(raw),row)
                        self.assertIn(summary_line(row),second['output'].splitlines())
                        self.assertGreater(row['recv_q'],0)
                        self.assertGreater(row['inode'],0)
                        self.assertGreaterEqual(len(row['skmem']),9)
                        self.assertIn('snd_wnd',row['tcp'])
                        self.assertIn('bytes_acked',row['tcp'])
                        # Same TCP_INFO ABI as getsockopt; cumulative receive
                        # count stays stable because this test sends once.
                        info = peer.getsockopt(socket.IPPROTO_TCP,socket.TCP_INFO,256)
                        self.assertEqual(row['tcp']['bytes_received'],struct.unpack_from('=Q',info,128)[0])
                        self.assertEqual(peer.recv(64),b'non-consuming-metric')
                finally:
                    collector.close()
                ledger.close()
                receipt = ledger.snapshot()
                self.assertTrue(receipt['complete'])
                self.assertEqual(receipt['started_children'],1)
                self.assertEqual(len(receipt['children']),1)
                self.assertEqual(receipt['children'][0]['pid'],first['observer_child_pid'])
                self.assertGreater(receipt['child_cpu_ns'],0)
                self.assertLessEqual(phase_cpu,receipt['child_cpu_ns'])
            finally:
                for sock in peers+senders:
                    sock.close()

    def test_ipv6_tuple_and_cookie(self):
        with socket.socket(socket.AF_INET6) as listener:
            listener.bind(('::1',0)); listener.listen(1)
            with socket.create_connection(listener.getsockname()[:2],timeout=2) as sender:
                peer,_=listener.accept()
                with peer:
                    ledger=Accounting(); collector=Collector(ledger)
                    try:
                        capture=collector.capture()
                        row=next(r for r in map(decode_record,capture['sockets']) if r['local']==list(peer.getsockname()[:2]) and r['peer']==list(peer.getpeername()[:2]))
                        self.assertEqual(len(row['cookie']),2)
                    finally:
                        collector.close()

    def test_short_and_truncated_attributes_are_rejected(self):
        for raw in [b'', bytes(71)]:
            with self.assertRaises(RuntimeError): decode(raw)
        base=bytearray(72); base[0]=socket.AF_INET; base[1]=1
        with self.assertRaises(RuntimeError): decode(bytes(base))
        with self.assertRaises(RuntimeError): decode(bytes(base)+struct.pack('=HH',1000,2))

    def test_kernel_units_endianness_and_unknown_raw_extensions(self):
        base=bytearray(72); base[0]=socket.AF_INET; base[1]=1; base[2]=4; base[3]=2
        struct.pack_into('!HH',base,4,1234,5678)
        base[8:12]=socket.inet_pton(socket.AF_INET,'127.0.0.1')
        base[24:28]=socket.inet_pton(socket.AF_INET,'127.0.0.2')
        struct.pack_into('=2I',base,44,10,11)
        struct.pack_into('=5I',base,52,700,800,900,1000,1100)
        info=bytearray(232); struct.pack_into('=Q',info,120,2**40+12); struct.pack_into('=I',info,228,1300)
        body=bytes(base)+struct.pack('=HH',236,2)+info+struct.pack('=HH9I',40,7,*range(9))+struct.pack('=HHI',8,99,123)
        row=decode(body)
        self.assertEqual(decode_record('raw:'+base64.b64encode(body).decode()),row)
        self.assertEqual(row['local'],['127.0.0.1',1234])
        self.assertEqual(row['peer'],['127.0.0.2',5678])
        self.assertEqual((row['expires_ms'],row['recv_q'],row['send_q']),(700,800,900))
        self.assertEqual(row['tcp']['bytes_acked'],2**40+12)
        self.assertEqual(row['tcp']['snd_wnd'],1300)
        self.assertEqual(row['skmem'],list(range(9)))
        self.assertEqual(base64.b64decode(row['raw_inet_diag_base64']),body)

    def test_capture_and_stop_timeout_preserve_killed_child_usage(self):
        ledger=Accounting(); collector=Collector(ledger)
        os.kill(collector.process.pid,signal.SIGSTOP)
        try:
            with self.assertRaisesRegex(RuntimeError,'timeout'): collector.capture()
        finally:
            with self.assertRaisesRegex(RuntimeError,'stop timeout'): collector.close()
        ledger.close()
        self.assertFalse(ledger.snapshot()['complete'])
        self.assertEqual(len(ledger.snapshot()['children']),1)

    def test_early_exit_cannot_be_reused_as_success_and_is_reaped(self):
        ledger=Accounting(); collector=Collector(ledger)
        collector.process.kill()
        try:
            with self.assertRaises((RuntimeError,BrokenPipeError)):
                collector.capture()
        finally:
            with self.assertRaises(RuntimeError): collector.close()
        ledger.close()
        self.assertFalse(ledger.snapshot()['complete'])
        self.assertEqual(len(ledger.snapshot()['children']),1)

    def test_compressed_record_cap_and_corruption_are_rejected(self):
        import zlib
        for value in ['!', 'raw:!', 'raw:'+base64.b64encode(bytes(9000)).decode(),
                      'raw:'+base64.b64encode(bytes(71)).decode(),
                      base64.b64encode(zlib.compress(bytes(9000))).decode()]:
            with self.assertRaises((RuntimeError,ValueError)):
                decode_record(value)
