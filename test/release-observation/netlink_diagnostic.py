"""Opt-in bounded raw inputs and disjoint CPU scopes for the real collector."""
from contextlib import contextmanager
import base64
import hashlib
import json
import os
from pathlib import Path
import threading
import time

LIMIT=16*1024**2
MAX_REQUESTS=64


class Diagnostic:
    """No packet content is TCP payload: only owned namespace inet_diag replies."""
    def __init__(self,root):
        self.root=Path(root);self.cpu={};self.wall={};self.calls={};self.samples=[];self.active=None;self.meter_ns=0;self.bytes=0
        self.requests=0;self.current=None;self.failure=None;self.digest=hashlib.sha256()
        self.path=self.root/f'netlink-{os.getpid()}.jsonl'
        self.fd=os.open(self.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
        self.record(dict(kind='header',pid=os.getpid(),tid=threading.get_native_id(),
          stat=Path('/proc/self/stat').read_text(),netns=os.readlink('/proc/self/ns/net'),
          pidns=os.readlink('/proc/self/ns/pid'),context=json.loads((self.root/'context.json').read_text()),
          collector_sha256=hashlib.sha256(Path(__file__).with_name('namespace_collector.py').read_bytes()).hexdigest(),
          recorder_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()))

    @contextmanager
    def phase(self,name):
        if self.active is not None:raise RuntimeError('diagnostic CPU phase overlap')
        self.active=name
        wall=time.monotonic_ns();before=time.thread_time_ns();self.calls[name]=self.calls.get(name,0)+1
        began=time.thread_time_ns();self.meter_ns+=began-before
        try:yield
        finally:
            ended=time.thread_time_ns();self.cpu[name]=self.cpu.get(name,0)+ended-began
            self.wall[name]=self.wall.get(name,0)+time.monotonic_ns()-wall
            finished=time.thread_time_ns();self.meter_ns+=finished-ended;self.active=None

    def record(self,value):
        with self.phase('raw_persist'):
            raw=(json.dumps(value,separators=(',',':'))+'\n').encode()
            if self.bytes+len(raw)>LIMIT:raise RuntimeError('netlink diagnostic transcript cap')
            if os.write(self.fd,raw)!=len(raw):raise RuntimeError('short netlink diagnostic transcript')
            self.bytes+=len(raw);self.digest.update(raw)

    def request(self,raw,sequence,family):
        if self.current is not None or self.requests>=MAX_REQUESTS:raise RuntimeError('netlink diagnostic request bound')
        self.requests+=1;self.current=sequence
        self.sample_before=dict(cpu=dict(self.cpu),wall=dict(self.wall),meter=self.meter_ns,bytes=self.bytes,sequence=sequence)
        self.record(dict(kind='request',sequence=sequence,family=family,at_ns=time.monotonic_ns(),raw=base64.b64encode(raw).decode()))

    def packet(self,raw,flags):
        if self.current is None:raise RuntimeError('netlink diagnostic packet without request')
        self.record(dict(kind='datagram',sequence=self.current,at_ns=time.monotonic_ns(),flags=flags,bytes=len(raw),raw=base64.b64encode(raw).decode()))

    def done(self):
        self.record(dict(kind='done',sequence=self.current,at_ns=time.monotonic_ns()));self.current=None

    def reply_done(self):
        prior=self.sample_before
        self.samples.append(dict(sequence=prior['sequence'],cpu_ns={k:v-prior['cpu'].get(k,0)for k,v in self.cpu.items()},
          wall_ns={k:v-prior['wall'].get(k,0)for k,v in self.wall.items()},bytes=self.bytes-prior['bytes'],
          meter_bookkeeping_ns=self.meter_ns-prior['meter']))

    def close(self,error=None):
        self.failure=error or ('incomplete-request'if self.current is not None else None)
        os.close(self.fd)
        import resource
        value=dict(complete=self.failure is None,first_failure=self.failure,bytes=self.bytes,sha256=self.digest.hexdigest(),
                   maximum_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,requests=self.requests,cpu_ns=self.cpu,wall_ns=self.wall,samples=self.samples,calls=self.calls,meter_bookkeeping_ns=self.meter_ns,
                   cost_contract='phase breakdown only; full final wait4 includes meter, import, persistence and exit',limit=LIMIT)
        self.path.with_suffix('.json').write_text(json.dumps(value))


class Replay:
    """Feed exact original datagrams to the actual dump parser without a socket."""
    def __init__(self,records):self.records=iter(records);self.current=None
    def next(self):
        try:return next(self.records)
        except StopIteration:raise RuntimeError('incomplete netlink transcript')from None
    def send(self,raw):
        row=self.next()
        if row['kind']!='request'or self.current is not None or base64.b64decode(row['raw'],validate=True)!=raw:raise RuntimeError('replay request mismatch')
        self.current=row['sequence']
    def recvmsg(self,cap):
        row=self.next()
        if row['kind']!='datagram'or row['sequence']!=self.current:raise RuntimeError('incomplete netlink transcript')
        raw=base64.b64decode(row['raw'],validate=True)
        if len(raw)!=row['bytes']or len(raw)>cap:raise RuntimeError('replay datagram mismatch')
        return raw,[],row['flags'],None
    def done(self):
        row=self.next()
        if row['kind']!='done'or row['sequence']!=self.current:raise RuntimeError('replay terminal mismatch')
        self.current=None


def replay(records):
    from namespace_collector import dump
    reader=Replay(records);reader.records=iter(records);sequence=0;results=[]
    count=sum(r['kind']=='request'for r in records)
    for _ in range(count):
        rows,sequence,output,phases=dump(reader,sequence,combined=True,raw_records=True)
        reader.done();results.append(dict(sequence=sequence,sockets=rows,output=output))
    try:next(reader.records)
    except StopIteration:return results
    raise RuntimeError('extra netlink transcript')


def instrument(module,diagnostic):
    """Wrap original AST statements; no second parser and no default-file edit."""
    import ast,inspect
    class Scopes(ast.NodeTransformer):
        def scoped(self,node,name):
            call=ast.Call(func=ast.Attribute(value=ast.Name(id='_DIAG',ctx=ast.Load()),attr='phase',ctx=ast.Load()),args=[ast.Constant(name)],keywords=[])
            return ast.copy_location(ast.With(items=[ast.withitem(context_expr=call)],body=[node]),node)
        def hook(self,text,node):return ast.copy_location(ast.parse(text).body[0],node)
        def visit_If(self,node):
            node=self.generic_visit(node)
            # Evaluate each original guard exactly once; implicit struct errors
            # stay at their original parsing operation rather than being hidden.
            test=ast.Lambda(args=ast.arguments(posonlyargs=[],args=[],vararg=None,kwonlyargs=[],kw_defaults=[],kwarg=None,defaults=[]),body=node.test)
            node.test=ast.Call(func=ast.Attribute(value=ast.Name(id='_DIAG',ctx=ast.Load()),attr='guard',ctx=ast.Load()),args=[test],keywords=[])
            return node
        def visit_Assign(self,node):
            node=self.generic_visit(node);text=ast.unparse(node)
            if 'netlink.recvmsg('in text:
                return [self.scoped(node,'receive'),self.hook('_DIAG.packet(packet,flags)',node)]
            if 'json.dumps(result'in text:return self.scoped(node,'ipc_encode')
            if any(isinstance(t,ast.Name)and t.id in('request','message_type')for t in node.targets):return self.scoped(node,'request_build')
            # Phase/timer bookkeeping is retained in the measured residual.
            if any(s in text for s in('time.','process_cpu(','phase','sequence','done =','rows, output, phases')):return node
            if isinstance(node.value,ast.Call)and isinstance(node.value.func,ast.Name)and node.value.func.id=='decode':return node
            return self.scoped(node,'parse')
        def visit_Expr(self,node):
            node=self.generic_visit(node);text=ast.unparse(node)
            if text.startswith('netlink.send('):
                arg=ast.unparse(node.value.args[0])
                node.value.args[0]=ast.Name(id='_diag_message',ctx=ast.Load())
                return [self.scoped(self.hook('_diag_message = '+arg,node),'request_build'),self.hook('_DIAG.request(_diag_message,sequence,family)',node),self.scoped(node,'send')]
            if 'output.append(summary_line('in text:return self.scoped(node,'format')
            if text.startswith('rows.append('):return self.scoped(node,'record_encode')
            if text.startswith('sys.stdout.buffer.write('):return self.scoped(node,'ipc_write')
            if text.startswith('sys.stdout.buffer.flush('):return [self.scoped(node,'ipc_write'),self.hook('_DIAG.reply_done()',node)]
            if text=='phases.append(phase)':return [node,self.hook('_DIAG.done()',node)]
            return node
    bodies=[]
    for name in('decode','dump','serve'):
        lines,first=inspect.getsourcelines(getattr(module,name));tree=ast.parse(''.join(lines));ast.increment_lineno(tree,first-1)
        tree=Scopes().visit(tree);bodies.extend(tree.body)
    module.__dict__['_DIAG']=diagnostic
    tree=ast.fix_missing_locations(ast.Module(body=bodies,type_ignores=[]))
    exec(compile(tree,module.__file__,'exec'),module.__dict__)


def _guard(self,function):
    with self.phase('validate'):return function()
Diagnostic.guard=_guard


from namespace_collector import Collector
class DiagnosticCollector(Collector):
    """Keep the original pipe protocol, identity binding and sole wait owner."""
    def __init__(self,ledger,pid=None,optimized=False,diagnostic=None):
        if not optimized or diagnostic is None:raise RuntimeError('explicit selected diagnostic mode required')
        self.parent_reads=[];self.parent_captures=[]
        original=ledger.spawn
        def spawn(args,**kwargs):
            args=list(args);source=str(Path(__file__).with_name('namespace_collector.py').resolve())
            if source not in args:raise RuntimeError('unexpected collector source')
            args[args.index(source)]=str(Path(__file__).resolve());args+=['--root',str(diagnostic)]
            return original(args,**kwargs)
        ledger.spawn=spawn
        try:super().__init__(ledger,pid,optimized=True)
        finally:ledger.spawn=original

    def read(self,count,deadline):
        cpu=time.thread_time_ns();wall=time.monotonic_ns()
        try:return super().read(count,deadline)
        finally:self.parent_reads.append(dict(bytes_requested=count,cpu_ns=time.thread_time_ns()-cpu,wall_ns=time.monotonic_ns()-wall))

    def capture(self):
        cpu=time.thread_time_ns();wall=time.monotonic_ns();before=len(self.parent_reads)
        value=super().capture()
        row=dict(sequence=value['sequence'],cpu_ns=time.thread_time_ns()-cpu,wall_ns=time.monotonic_ns()-wall,
                 reads=self.parent_reads[before:])
        # Parent totals enclose read intervals; never sum these nested values.
        value['diagnostic_parent']=row;self.parent_captures.append(row)
        return value


if __name__=='__main__':
    if len(__import__('sys').argv)!=4 or __import__('sys').argv[1:3]!=['--optimized','--root']:raise RuntimeError('explicit diagnostic entry required')
    import namespace_collector as actual
    recorder=Diagnostic(__import__('sys').argv[3]);instrument(actual,recorder)
    try:actual.serve(optimized=True)
    except BaseException as exc:
        try:recorder.close(dict(type=type(exc).__name__,reason=str(exc)[:128]))
        except Exception:pass
        raise
    else:recorder.close()
