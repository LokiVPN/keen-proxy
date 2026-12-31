"""Client lifetime regression at the synthetic fixture's normal entry point."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import backpressure_worker as worker


class ClientCloseContract(unittest.TestCase):
    def test_every_client_reports_close_before_the_socket_closes_on_success_and_error(self):
        for coordination,fail_read in (('valid',False),('valid',True),('missing',False),('incomplete',False)):
            with self.subTest(coordination=coordination,fail_read=fail_read), tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                (root/'listener.json').write_text(json.dumps({'address':['127.0.0.1',1]}))
                sockets=[];violations=[];published=[];read_started=[]

                class Endpoint:
                    def __init__(self):
                        self.stream=len(sockets);self.closed=False;self.events=[]
                        self.local=['127.0.0.1',10000+self.stream];self.sent_bytes=0
                        sockets.append(self)

                    def setsockopt(self,*args):pass
                    def settimeout(self,*args):pass
                    def connect(self,address):self.peer=list(address)
                    def sendall(self,data):self.sent_bytes+=len(data)

                    def recv(self,size):
                        if self.stream==0:read_started.append(worker.time.monotonic_ns())
                        if fail_read and self.stream==0:raise OSError('synthetic read failure')
                        return worker.pattern(self.stream)

                    def close(self):
                        self.events.append('socket-close');self.closed=True

                def wait(name):
                    if name!='write-begin.json' or coordination=='missing':return
                    if len(sockets)!=32 or any(s.sent_bytes!=worker.SIZE for s in sockets):
                        raise RuntimeError('coordination preceded client request setup')
                    # Model the peer's op-3 publication at the client wait boundary.
                    value=dict(cid=0,stream=0,op=3,prior_completed_bytes=8192,
                        request_bytes=worker.SIZE-8192,local=sockets[0].peer,
                        peer=sockets[0].local,at_ns=worker.time.monotonic_ns())
                    if coordination=='incomplete':value.pop('at_ns')
                    worker.save(name,value);published.append(value)

                def observe(kind,cid=None,**kwargs):
                    if kind=='close':
                        endpoint=sockets[cid]
                        if endpoint.closed:violations.append(cid)
                        endpoint.events.append('observer-close')

                with patch.object(worker,'ROOT',root), patch.object(worker,'wait',side_effect=wait), \
                        patch.object(worker,'identities',return_value=[]), \
                        patch.object(worker.socket,'socket',side_effect=Endpoint), \
                        patch.object(worker._observer,'start'), patch.object(worker._observer,'finish'), \
                        patch.object(worker._observer,'observe',side_effect=observe):
                    status=worker.client('drain')
                verdict=json.loads((root/'client-verdict.json').read_text())
                failed=fail_read or coordination!='valid'
                self.assertEqual(status,int(failed))
                self.assertEqual(len(verdict['results']),32)
                self.assertEqual(violations,[])
                self.assertTrue(all(s.events==['observer-close','socket-close']for s in sockets))
                self.assertEqual(sum(r['error']is not None for r in verdict['results']),int(failed))
                if coordination=='valid':
                    self.assertEqual(len(published),1)
                    self.assertEqual(json.loads((root/'write-begin.json').read_text()),published[0])
                    self.assertGreater(published[0]['at_ns'],0)
                    self.assertEqual(len(read_started),1)
                    self.assertLessEqual(published[0]['at_ns'],read_started[0])
                    if fail_read:self.assertEqual(verdict['results'][0]['error'],'OSError: synthetic read failure')
                else:
                    self.assertEqual(read_started,[])
                    self.assertTrue(verdict['results'][0]['error'].startswith(
                        'FileNotFoundError:'if coordination=='missing'else'KeyError:'))
                self.assertTrue(all(r['bytes']==worker.SIZE for r in verdict['results'][int(failed):]))


if __name__=='__main__':unittest.main()
