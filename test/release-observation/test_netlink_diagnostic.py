"""Pure parser/recorder regressions; live inputs are verified by the owned probe."""
import base64
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import socket
import struct
import tempfile
import types
import unittest
from unittest.mock import patch

import netlink_diagnostic as diagnostic
import namespace_collector as original


def body():
    value=bytearray(72);value[0]=socket.AF_INET;value[1]=1
    struct.pack_into('!HH',value,4,18080,40001)
    value[8:12]=socket.inet_pton(socket.AF_INET,'192.0.2.1')
    value[24:28]=socket.inet_pton(socket.AF_INET,'192.0.2.2')
    struct.pack_into('=2I',value,44,123,0);struct.pack_into('=5I',value,52,0,0,0,0,456)
    return bytes(value)+struct.pack('=HH',236,2)+bytes(232)+struct.pack('=HH',40,7)+bytes(36)


def packet(kind,value=b'',sequence=1,flags=2):
    return struct.pack('=IHHII',16+len(value),kind,flags,sequence,0)+value


class Pipe:
    def __init__(self,packets):self.packets=list(packets);self.sent=[]
    def __enter__(self):return self
    def __exit__(self,*args):pass
    def bind(self,*args):pass
    def connect(self,*args):pass
    def settimeout(self,*args):pass
    def send(self,value):self.sent.append(value);return len(value)
    def recvmsg(self,cap):
        if not self.packets:raise RuntimeError('incomplete netlink transcript')
        value=self.packets.pop(0);return value,[],0,None


def fresh():
    spec=importlib.util.spec_from_file_location('diagnostic_actual_collector',original.__file__)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module


class NetlinkDiagnostic(unittest.TestCase):
    def test_exact_original_parser_and_serve_protocol_with_disjoint_scopes(self):
        source=Path(original.__file__).read_bytes()
        with tempfile.TemporaryDirectory()as temp:
            root=Path(temp);(root/'context.json').write_text('{}');recorder=diagnostic.Diagnostic(root)
            actual=fresh();diagnostic.instrument(actual,recorder)
            raw=[packet(18,body()),packet(3,bytes(4))]
            pipe=Pipe(raw)
            actual.socket=types.SimpleNamespace(**{**socket.__dict__,'socket':lambda *args:pipe})
            output=io.BytesIO();actual.sys=types.SimpleNamespace(stdin=types.SimpleNamespace(buffer=io.BytesIO(b'capture\n')),stdout=types.SimpleNamespace(buffer=output))
            actual.serve(optimized=True);recorder.close()
            wire=output.getvalue();length,=struct.unpack_from('=I',wire);self.assertEqual(length,len(wire)-4)
            value=json.loads(wire[4:]);expected=original.dump(Pipe(raw),0,combined=True,raw_records=True)
            self.assertEqual((value['sockets'],value['sequence'],value['output']),expected[:3])
            self.assertEqual(Path(original.__file__).read_bytes(),source)
            records=[json.loads(row)for row in recorder.path.read_bytes().splitlines()]
            self.assertEqual(records[0]['collector_sha256'],hashlib.sha256(source).hexdigest())
            self.assertEqual([r['kind']for r in records],['header','request','datagram','datagram','done'])
            self.assertEqual([base64.b64decode(r['raw'])for r in records if r['kind']=='datagram'],raw)
            self.assertEqual(diagnostic.replay(records[1:]),[{k:value[k]for k in('sequence','sockets','output')}])
            self.assertEqual(len(recorder.samples),1)
            for name in('request_build','send','receive','parse','validate','format','record_encode','ipc_encode','ipc_write','raw_persist'):
                self.assertGreater(recorder.calls[name],0);self.assertGreaterEqual(recorder.cpu[name],0)
            self.assertGreaterEqual(recorder.wall['receive'],recorder.cpu['receive'])

    def test_original_error_decisions_and_first_failure_preserved(self):
        bad=[packet(18,body(),sequence=9),packet(18,body(),flags=0x12),packet(18,b'bad'),packet(3,struct.pack('=i',-1)),b'bad',struct.pack('=IHHII',1,18,0,1,0)]
        for raw in bad:
            with self.subTest(raw=raw[:16]),tempfile.TemporaryDirectory()as temp:
                root=Path(temp);(root/'context.json').write_text('{}');recorder=diagnostic.Diagnostic(root);actual=fresh();diagnostic.instrument(actual,recorder)
                errors=[]
                for module in(original,actual):
                    try:module.dump(Pipe([raw]),0,combined=True,raw_records=True)
                    except Exception as exc:errors.append((type(exc).__name__,str(exc)))
                    else:self.fail('invalid original packet accepted')
                self.assertEqual(errors[0],errors[1]);recorder.close(dict(type=errors[1][0],reason=errors[1][1]))
                meta=json.loads(recorder.path.with_suffix('.json').read_text())
                self.assertFalse(meta['complete']);self.assertEqual(meta['first_failure']['reason'],errors[0][1])
                records=[json.loads(row)for row in recorder.path.read_bytes().splitlines()]
                self.assertEqual(base64.b64decode(records[-1]['raw']),raw)

    def test_caps_and_incomplete_request_refuse_without_truncated_success(self):
        with tempfile.TemporaryDirectory()as temp:
            root=Path(temp);(root/'context.json').write_text('{}');recorder=diagnostic.Diagnostic(root)
            with patch.object(diagnostic,'LIMIT',recorder.bytes+1):
                with self.assertRaisesRegex(RuntimeError,'transcript cap'):recorder.record(dict(kind='extra'))
            recorder.request(b'own-request',1,0)
            with self.assertRaisesRegex(RuntimeError,'request bound'):recorder.request(b'duplicate',2,0)
            recorder.close();self.assertFalse(json.loads(recorder.path.with_suffix('.json').read_text())['complete'])


if __name__=='__main__':unittest.main()
