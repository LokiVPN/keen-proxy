"""CI-only regressions: original I/O outcomes and bounded evidence failures."""
import io
import unittest
from unittest.mock import patch
import native
from bounded_journal import Writer


class Socket:
    def __init__(self,error=None):self.error=error;self.calls=[]
    def sendall(self,data):
        self.calls.append(data)
        if self.error is not None:raise self.error
    def send(self,data):return len(data)
    def recv(self,size):return b'x'


class NativeTests(unittest.TestCase):
    def setUp(self):
        native._connections.clear();native._errors.clear();native._rows.clear()
        native._serial=0;native._written=0;native._file=None;native._writer=None
        self.proof=dict(pid=1,tid=2,starttime='3',namespace=4,fd=5,cookie=6,local_port=7,peer_port=8)
        self.identity=patch.object(native,'identity',return_value=self.proof);self.identity.start()
        self.sample=patch.object(native,'tcp_sample');self.sample.start()
    def tearDown(self):self.identity.stop();self.sample.stop();native._file=None;native._writer=None
    def test_original_exception_is_preserved_and_not_counted_as_completed(self):
        error=TimeoutError(110,'timed out');sock=Socket(error)
        key=native.open_connection(sock)
        with self.assertRaises(TimeoutError)as result:native.sendall(sock,b'unchanged',key)
        self.assertIs(result.exception,error)
        self.assertEqual(sock.calls,[b'unchanged'])
        self.assertEqual(native._connections[key]['completed'],0)
        self.assertEqual(native._connections[key]['operation'],1)
    def test_success_returns_original_value_and_advances_full_frontier_once(self):
        sock=Socket();key=native.open_connection(sock)
        self.assertIsNone(native.sendall(sock,b'abc',key))
        self.assertEqual(sock.calls,[b'abc'])
        self.assertEqual(native._connections[key]['completed'],3)
    def test_mapping_requires_full_prefix_and_rejects_corruption(self):
        key=native.open_connection(Socket())
        pattern=bytes((7*17+j*31+9)&255 for j in range(256))
        native.received(key,pattern[:128])
        self.assertIsNone(native._connections[key]['stream'])
        native.received(key,pattern[128:])
        self.assertEqual(native._connections[key]['stream'],7)
        other=native.open_connection(Socket())
        native.received(other,pattern[:-1]+bytes([pattern[-1]^1]))
        self.assertIsNone(native._connections[other]['stream'])
    def test_overflow_is_explicit_in_the_retained_stream(self):
        native._run_id='a'*64
        native._file=io.BytesIO()
        history=io.BytesIO()
        native._writer=Writer(native._file,history,native._run_id,'test',row_cap=2)
        native.record('first');native.record('second')
        native.record('terminal',errors=[],sampler_stopped=True)
        native._writer.finish()
        self.assertIn(b'"lost":1',native._file.getvalue())
        self.assertIn('journal overflow',native._errors)
    def test_foreign_identity_rejects_capture_without_changing_io_outcome(self):
        sock=Socket();key=native.open_connection(sock)
        with patch.object(native,'identity',return_value=dict(self.proof,cookie=99)):
            self.assertIsNone(native.sendall(sock,b'abc',key))
        self.assertTrue(native._errors)
        self.assertEqual(sock.calls,[b'abc'])


if __name__=='__main__':unittest.main()
