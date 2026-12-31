"""Client lifetime regression at the synthetic fixture's normal entry point."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import backpressure_worker as worker


class ClientCloseContract(unittest.TestCase):
    def test_every_client_reports_close_before_the_socket_closes_on_success_and_error(self):
        for fail_read in (False, True):
            with self.subTest(fail_read=fail_read), tempfile.TemporaryDirectory() as directory:
                root=Path(directory)
                (root/'listener.json').write_text(json.dumps({'address':['127.0.0.1',1]}))
                sockets=[];violations=[]

                class Endpoint:
                    def __init__(self):
                        self.stream=len(sockets);self.closed=False;self.events=[]
                        sockets.append(self)

                    def setsockopt(self,*args):pass
                    def settimeout(self,*args):pass
                    def connect(self,*args):pass
                    def sendall(self,data):pass

                    def recv(self,size):
                        if fail_read and self.stream==0:raise OSError('synthetic read failure')
                        return worker.pattern(self.stream)

                    def close(self):
                        self.events.append('socket-close');self.closed=True

                def observe(kind,cid=None,**kwargs):
                    if kind=='close':
                        endpoint=sockets[cid]
                        if endpoint.closed:violations.append(cid)
                        endpoint.events.append('observer-close')

                with patch.object(worker,'ROOT',root), patch.object(worker,'wait'), \
                        patch.object(worker,'identities',return_value=[]), \
                        patch.object(worker.socket,'socket',side_effect=Endpoint), \
                        patch.object(worker._observer,'start'), patch.object(worker._observer,'finish'), \
                        patch.object(worker._observer,'observe',side_effect=observe):
                    status=worker.client('drain')
                verdict=json.loads((root/'client-verdict.json').read_text())
                self.assertEqual(status,int(fail_read))
                self.assertEqual(len(verdict['results']),32)
                self.assertEqual(violations,[])
                self.assertTrue(all(s.events==['observer-close','socket-close']for s in sockets))
                self.assertEqual(sum(r['error']is not None for r in verdict['results']),int(fail_read))
                self.assertTrue(all(r['bytes']==worker.SIZE for r in verdict['results'][int(fail_read):]))


if __name__=='__main__':unittest.main()
