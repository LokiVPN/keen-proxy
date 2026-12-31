"""Full producer facts for a paired diagnostic; never the default observer."""
import copy
import hashlib
import json
import os
from pathlib import Path
import sys
import threading
import time
from direct_journal import Writer,Ref,read,LIMIT,need
import direct_journal


class Sequence:
    """Store immutable list entries directly as record references in B."""
    def __init__(self,producer,label):self.producer=producer;self.label=label;self.refs=[]
    def __len__(self):return len(self.refs)
    def append(self,value):self.refs.append(self.producer.record('retained-'+self.label,value))
    def references(self):return[Ref(x)for x in self.refs]


class Producer:
    """A retains JSON trees; B encodes arrivals and drains on the existing sampler."""
    def __init__(self,o,mode):
        need(mode in('A','B'),'producer-mode');self.o=o;self.mode=mode;self.lock=threading.RLock()
        self.error=o.error
        self.role=sys.argv[1];need(self.role in('echo','client','resources'),'producer-role')
        self.events=[];self.counts={};self.failures=[];self.ordinal=0;self.collection=0;self.callback=0;self.fresh=0;self.samples=0;self.registrations=0;self.sched_reads=0;self.local=threading.local()
        initial={};fd=None;path='/proc/self/stat'
        try:
            initial.update(owner_pid=os.getpid(),path=path,at_ns=time.monotonic_ns())
            fd=os.open(path,os.O_RDONLY);initial.update(fd=fd,opened_ns=time.monotonic_ns())
            raw=os.pread(fd,4096,0);initial.update(read_finished_ns=time.monotonic_ns(),read_bytes=len(raw))
            need(0<len(raw)<4096,'bootstrap-stat-incomplete');initial['starttime']=int(raw.rsplit(b')',1)[1].split()[19])
        finally:
            if fd is not None:os.close(fd);initial.update(closed_ns=time.monotonic_ns(),close_result=0)
            initial['finished_ns']=time.monotonic_ns()
        self.source=dict(run=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],case=os.environ['KEENPROXY_LIVE_CASE'],
            role=self.role,pid=os.getpid(),argv=sys.argv,pidns=os.readlink('/proc/self/ns/pid'),netns=os.readlink('/proc/self/ns/net'),
            stat=raw.decode(),bootstrap_fresh=initial,python=dict(executable=sys.executable,version=sys.version,executable_sha256=hashlib.sha256(Path(sys.executable).read_bytes()).hexdigest()),loaded={name:dict(path=str(Path(module.__file__).resolve()),sha256=hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest())for name,module in [('live_producer.py',sys.modules[__name__]),('direct_journal.py',direct_journal)]},manifest=json.loads(Path(__file__).with_name('selected-manifest.json').read_text()),mode=mode)
        self.binding=hashlib.sha256(json.dumps(self.source,sort_keys=True,separators=(',',':')).encode()).digest()
        self.writer=Writer(self.binding,('echo','client','resources').index(self.role)+1)if mode=='B'else None
        self.path=o.OUT/(self.role+'-selected.jev');self.closed=False
        self.record('run-meta',self.source)
        self.record('bootstrap-fresh',initial)
        tcp=o.tcp_info
        def capture(sock):
            value=tcp(sock)
            with self.lock:
                self.collection+=1
                value['producer_collection_id']=f'{self.role}:{os.getpid()}:{self.collection}'
                self.local.collection_id=value['producer_collection_id']
                self.record('tcp',dict(tid=threading.get_native_id(),owner_pid=os.getpid(),callback_id=getattr(self.local,'callback_id',None),sample_id=getattr(self.local,'sample_id',None),socket_fd=sock.fileno(),tcp=value))
            return value
        o.tcp_info=capture
        self.json=o.json
        class JsonProxy:
            def __getattr__(inner,name):return getattr(self.json,name)
            def dumps(inner,value,*args,**kwargs):
                result=self.json.dumps(value,*args,**kwargs)
                if type(value)is dict and 'rows'in value:
                    self.record('frame-value',dict(sample_id=value['producer_sample_id'],bytes=len(result.encode()),sha256=hashlib.sha256(result.encode()).hexdigest()))
                elif type(value)is dict and 'connections'in value:
                    # The exact serialized cut, not a later copy of mutable counters.
                    self.record('metadata-cut',dict(json=result))
                return result
        o.json=JsonProxy()
        original_error=o.error
        def error(reason):
            self.record('error',dict(reason=reason));return original_error(reason)
        o.error=error
        original_write=o.write_frame
        def write(out,row):
            before=o.COUNTS['bytes'];result=original_write(out,row)
            self.record('frame-commit',dict(sample_at_ns=row['at_ns'],offset=before,
                bytes=o.COUNTS['bytes']-before,written=result,
                sha256=hashlib.sha256((self.json.dumps(row,separators=(',',':'))+'\n').encode()).hexdigest()))
            return result
        o.write_frame=write
        original_checkpoint=o.checkpoint
        @o.CPU.measure('producer-checkpoint')
        def checkpoint(name,cid=None):
            self.record('checkpoint-request',dict(name=name,cid=cid))
            skipped=name=='first-timeout'and(o.FIRST_FAILURE is None or o.FIRST_FAILURE.get('cid')!=cid)
            original_checkpoint(name,cid)
            path=o.OUT/(o.ROLE+'-'+name+'.json')
            if skipped:self.record('checkpoint-commit',dict(name=name,cid=cid,skipped=True))
            else:
                try:
                    raw=path.read_bytes();frame=self.json.loads(raw)
                    self.record('checkpoint-commit',dict(name=name,cid=cid,skipped=False,bytes=len(raw),
                        sample_at_ns=frame['at_ns'],sha256=hashlib.sha256(raw).hexdigest()))
                except Exception as exc:
                    self.record('checkpoint-commit',dict(name=name,cid=cid,error=type(exc).__name__))
                    self.error('producer checkpoint commit unavailable')
        o.checkpoint=checkpoint
    def callback_start(self):
        with self.lock:
            self.callback+=1;self.local.callback_id=self.callback;self.local.sample_id=None;self.local.collection_id=None;self.local.phase="callback";self.local.registration_id=None;return self.callback
    def registration_start(self):
        with self.lock:
            self.registrations+=1;self.local.registration_id=f"{self.role}:{os.getpid()}:reg:{self.registrations}";return self.local.registration_id
    def fresh_start(self,receipt):
        with self.lock:
            self.fresh+=1;receipt['producer_fresh_id']=f'{self.role}:{os.getpid()}:fresh:{self.fresh}'
            receipt['producer_context']=dict(callback_id=getattr(self.local,'callback_id',None),
                sample_id=getattr(self.local,'sample_id',None),collection_id=getattr(self.local,'collection_id',None),phase=getattr(self.local,'phase',None),registration_id=getattr(self.local,'registration_id',None))
    def sample_start(self):
        with self.lock:
            self.samples+=1;self.local.sample_id=f'{self.role}:{os.getpid()}:sample:{self.samples}'
            self.local.phase='discovery';self.local.sched={};self.local.collection_id=None;self.local.registration_id=None
            self.record('sample-begin',dict(sample_id=self.local.sample_id,reader_tid=threading.get_native_id()))
    def sample_end(self):
        error=sys.exc_info()[1]
        self.record("sample-end",dict(sample_id=self.local.sample_id,error=type(error).__name__ if error else None,errno=getattr(error,"errno",None)))
        self.local.sample_id=None;self.local.phase=None;self.local.collection_id=None;self.local.registration_id=None
    def scheduled(self,value):
        with self.lock:
            self.sched_reads+=1;identity=f'{self.role}:{os.getpid()}:sched:{self.sched_reads}'
            value=dict(value,argument_pid=value['pid'],argument_tid=value['tid'],pid=int(value['pid']),tid=int(value['tid']),producer_sched_id=identity,sample_id=getattr(self.local,'sample_id',None),owner_pid=os.getpid())
            if hasattr(self.local,'sched'):self.local.sched[(value['pid'],value['tid'])]=identity
            self.record('held-read',value)
    def record(self,event,value):
        with self.lock:
            if self.closed:raise RuntimeError('producer work after journal completion')
            self.ordinal+=1;self.counts[event]=self.counts.get(event,0)+1
            item=dict(event=event,source_sequence=self.ordinal,at_ns=time.monotonic_ns(),value=value)
            if self.writer:
                kinds={'run-meta':1,'target':2,'registration':3,'registration-attempt':3,'registration-error':3,'registration-check':3,
                    'fd':4,'fresh':4,'bootstrap-fresh':4,'held-read':4,'tcp':6,'retained-exact_bindings':7,
                    'retained-proof':8,'sample':8,'sample-begin':8,'sample-end':8,'frame-value':9,'frame-commit':9,
                    'metadata-cut':11,'checkpoint-request':11,'checkpoint-commit':11,'error':12}
                try:return self.writer.append(kinds.get(event,5),item)
                except Exception as exc:
                    self.failures[:]=self.failures or [dict(event=event,source_sequence=self.ordinal,reason=str(exc))];self.error('direct producer incomplete');return 0
            self.events.append(copy.deepcopy(item));return len(self.events)
    def sequence(self,label):return Sequence(self,label)if self.writer else []
    def drain(self):
        if self.writer and threading.current_thread().name=='ci-observer':
            with self.lock:
                pending=self.writer.parts;self.writer.parts=[]
            # Filesystem writes hold neither selected nor producer callback lock.
            try:self.writer.write_parts(self.path,pending)
            except Exception as exc:
                with self.lock:
                    self.failures[:]=self.failures or [dict(stage='drain',reason=str(exc))]
                    self.writer.failed=dict(kind=0,reason='io',position=self.writer.sequence+1)
                    self.error('direct producer drain failed')
    def finish(self,value):
        with self.lock:
            stats=dict(complete=False)
            try:
                need(self.o.ROLE==self.role,'role-mismatch')
                for key,item in list(value.items()):
                    if isinstance(item,Sequence):value[key]=item.references()
                if self.writer:
                    try:
                        if not self.writer.failed:
                            self.writer.append(13,dict(source=self.source,counts=self.counts,source_events=self.ordinal,failures=self.failures))
                            self.writer.append(14,dict(selected=value))
                    except Exception:
                        self.error('direct producer final records incomplete')
                    stats=self.writer.close(self.path)
                else:
                    value['producer_stream']=self.events;value['producer_source']=self.source;value['producer_counts']=self.counts
                    text=json.dumps(value);need(len(text.encode())<=LIMIT,'legacy-selected-cap')
                    path=self.o.OUT/(self.role+'-selected.json')
                    with path.open('w')as out:
                        descriptor=dict(owner_pid=os.getpid(),fd=out.fileno(),purpose='legacy-selected',path=str(path),opened_ns=time.monotonic_ns(),opened_by_tid=threading.get_native_id())
                        out.write(text);descriptor["close_begin_ns"]=time.monotonic_ns()
                    descriptor.update(closed_ns=time.monotonic_ns(),closed_by_tid=threading.get_native_id(),close_result=0)
                    stats=dict(bytes=len(text.encode()),records=len(self.events),counts=self.counts,complete=not self.failures,file_descriptor=descriptor)
            except Exception as exc:
                self.failures[:]=self.failures or [dict(stage='finish',reason=str(exc))]
                self.error('producer finish incomplete: '+type(exc).__name__)
            finally:
                self.closed=True
                try:
                    text=json.dumps(dict(source=self.source,binding=self.binding.hex(),stats=stats,failures=self.failures,mode=self.mode,limit=LIMIT))
                    need(len(text.encode())<=2*1024**2,'producer-service-cap')
                    (self.o.OUT/(self.role+'-producer.json')).write_text(text)
                except Exception:self.error('producer service evidence incomplete')

    def incomplete_finish(self):
        """Keep available events after another finalization condition failed."""
        with self.lock:
            self.failures[:]=self.failures or [dict(stage='selected-finalization',reason='source state incomplete')]
            stats=dict(complete=False)
            try:
                if self.writer:
                    self.writer.failed=self.writer.failed or dict(kind=14,reason='source',position=self.writer.sequence+1)
                    stats=self.writer.close(self.path)
                else:
                    text=json.dumps(dict(producer_stream=self.events,producer_source=self.source,incomplete=True))
                    need(len(text.encode())<=LIMIT,'legacy-incomplete-cap')
                    (self.o.OUT/(self.role+'-selected.json')).write_text(text)
                text=json.dumps(dict(source=self.source,binding=self.binding.hex(),stats=stats,failures=self.failures,mode=self.mode,limit=LIMIT))
                need(len(text.encode())<=2*1024**2,'producer-service-cap')
                (self.o.OUT/(self.role+'-producer.json')).write_text(text)
            except Exception:self.error('producer incomplete evidence could not finalize')
            finally:self.closed=True


def materialize(value,entries):
    """Only exact original occurrence references may populate a retained list."""
    for name in('events','proof','closed','exact_bindings','bound_callbacks'):
        if name in value:
            expected=[x for x in entries if x.get('event')=='retained-'+name]
            need(len(expected)==len(value[name])and all(a is b for a,b in zip(value[name],expected)),'wrong-retained-reference')
            value[name]=[x['value']for x in value[name]]
    def normalize(item):
        if isinstance(item,list):return[normalize(x)for x in item]
        if type(item)is dict:
            result={}
            for key,child in item.items():
                name=key if type(key)is str else str(key)if type(key)is int else next(iter(json.loads(json.dumps({key:None}))))
                need(name not in result,'ambiguous-json-view-key');result[name]=normalize(child)
            return result
        return item
    return normalize(value)


def restore(bank,mode,roles=("echo","client","resources")):
    """Restore all roles and verify raw producer counts before running quality."""
    values={};audits={};streams={}
    for role in roles:
        meta=json.loads((bank/(role+'-producer.json')).read_text());need(meta['mode']==mode and meta['stats']['complete']and not meta['failures'],'producer-failure')
        binding=hashlib.sha256(json.dumps(meta['source'],sort_keys=True,separators=(',',':')).encode()).digest()
        need(binding.hex()==meta['binding'],'external-source-binding')
        if mode=='B':
            stream=read(bank/(role+'-selected.jev'),binding,('echo','client','resources').index(role)+1);entries=stream['records'][:-2]
            value=stream['records'][-1]['selected'];counts=stream['records'][-2]['counts']
            need(stream['reference_count']==sum(len(value.get(k,[]))for k in('events','proof','closed','exact_bindings','bound_callbacks')),'reference-context')
            value=materialize(value,entries)
            audits[role]=dict(wire_bytes=stream['bytes'],record_lengths=stream['lengths'],kinds=stream['kinds'],reference_count=stream['reference_count'])
        else:
            value=json.loads((bank/(role+'-selected.json')).read_text());entries=value.pop('producer_stream');counts=value.pop('producer_counts');value.pop('producer_source')
            audits[role]=dict(wire_bytes=(bank/(role+'-selected.json')).stat().st_size,record_lengths=[len(json.dumps(e).encode())for e in entries])
        need([x['source_sequence']for x in entries]==list(range(1,len(entries)+1)),'producer-source-gap')
        actual={}
        for entry in entries:actual[entry['event']]=actual.get(entry['event'],0)+1
        need(actual==counts,'producer-count-mismatch')
        need(entries[0]['value']==meta['source'],'producer-origin')
        source_calls=[x for x in entries if x['event']=='callback-input'];results=[x for x in entries if x['event']=='callback-result']
        summary=json.loads((bank/(role+'-summary.json')).read_text())
        need(len(source_calls)==len(results)==summary['callback_calls'],'callback-completeness')
        need(all(x['value']['called'] for x in results),'original-callback-missing')
        need(sorted(x['value']['callback_id']for x in source_calls)==sorted(x['value']['callback_id']for x in results)==list(range(1,len(results)+1)),'callback-entry-result-membership')
        samples=[json.loads(line)for line in(bank/(role+'.jsonl')).read_text().splitlines()]
        for path in bank.glob(role+'-*.json'):
            frame=json.loads(path.read_text())
            if type(frame)is dict and 'rows'in frame and 'at_ns'in frame and 'finished_ns'in frame:samples.append(frame)
        value['sample_frames']=samples;values[role]=value;streams[role]=entries
        audits[role].update(source=meta['source'],counts=counts,source_events=len(entries),callbacks=len(source_calls),fresh_reads=counts.get('fresh',0),bootstrap_fresh_reads=counts.get('bootstrap-fresh',0),
            registration_records=counts.get('registration',0),sample_records=counts.get('sample',0),all_events_available=True)
    return values,audits,streams
