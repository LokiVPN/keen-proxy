"""Frozen Python front end of the candidate shared host supervisor.

The measured startup and real registration spans are mandatory parts of
this specific candidate. Legacy tracers are measurement apparatus, not a
claim that the remaining candidate has been implemented or is cheap.
"""
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import time
import urllib.parse

from host_registration import checked_container,resolve


def save(path,value):
    tmp=path.with_suffix('.tmp');tmp.write_text(json.dumps(value,indent=2));tmp.replace(path)


class Engine(http.client.HTTPConnection):
    def __init__(self,path):
        super().__init__('localhost',timeout=10);self.path=path

    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout);self.sock.connect(self.path)


class Prefix:
    """One cold-process prefix plus three nonoverlapping actual role lookups."""
    def __init__(self,control):
        self.control=control.resolve();self.registrations=[];self.queries=[]
        endpoint=os.environ.get('DOCKER_HOST','unix:///var/run/docker.sock')
        if not endpoint.startswith('unix:///'):raise RuntimeError('prefix requires the local Docker Unix endpoint')
        self.engine_path=endpoint.removeprefix('unix://')
        self.listener=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.listener.bind(str(self.control/'socket'));os.chmod(self.control/'socket',0o666);self.listener.listen(4)
        save(self.control/'ready.json',dict(pid=os.getpid(),at_ns=time.monotonic_ns()))
        self.initial_end_ns=time.monotonic_ns()
        # From process birth: interpreter, imports, listener and ready receipt.
        self.initial_cpu_ns=time.process_time_ns()

    def get(self,path):
        connection=Engine(self.engine_path);began=time.monotonic_ns()
        try:
            connection.request('GET',path);response=connection.getresponse()
            data=response.read(16*1024**2+1)
            if response.status!=200 or len(data)>16*1024**2:raise RuntimeError('prefix Docker response incomplete: status '+str(response.status))
            value=json.loads(data)
        finally:connection.close()
        self.queries.append(dict(path=path,started_ns=began,finished_ns=time.monotonic_ns(),bytes=len(data)))
        return value

    def container(self):
        filters=urllib.parse.quote(json.dumps({'label':['keenproxy.memory.owner']},separators=(',',':')))
        listing=self.get('/containers/json?filters='+filters)
        if len(listing)>64:raise RuntimeError('prefix container lookup bound')
        metadata=[self.get('/containers/'+item['Id']+'/json')for item in listing]
        result=checked_container(self.control,metadata)
        save(self.control/'container.json',result)
        return result

    def lookup(self,request,meta):
        began=time.monotonic_ns();cpu=time.process_time_ns()
        if meta is None:meta=self.container()
        mapping=resolve(request,meta)
        spent=time.process_time_ns()-cpu;ended=time.monotonic_ns()
        self.registrations.append(dict(role=request['role'],host_pid=mapping['host_pid'],guest_pid=mapping['guest_pid'],
            started_ns=began,finished_ns=ended,cpu_ns=spent))
        return mapping,meta

    def finish(self):
        # This serialization is in full host wait4, outside the lower bound.
        save(self.control/'prefix.json',dict(pid=os.getpid(),initial_cpu_ns=self.initial_cpu_ns,
            initial_end_ns=self.initial_end_ns,registrations=self.registrations,queries=self.queries,
            backend_file=self.backend_file,backend_sha256=hashlib.sha256(Path(self.backend_file).read_bytes()).hexdigest(),
            lower_bound_ns=self.initial_cpu_ns+sum(r['cpu_ns']for r in self.registrations),
            self_at_finish_ns=time.process_time_ns(),
            source_hashes={n:hashlib.sha256(Path(__file__).with_name(n).read_bytes()).hexdigest()
                for n in ['host_prefix.py','host_prefix_core.py','host_registration.py']},
            scope='cold initialization plus actual registration only; legacy backend and tracers remain fully charged, not candidate savings')))
