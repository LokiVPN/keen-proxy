"""Hosted-CI saved-packet equivalence and alternating whole-process comparison."""
import base64
import copy
import hashlib
import json
import os
from pathlib import Path,PurePosixPath
import resource
import stat
import struct
import subprocess
import sys
import time
import zipfile

PARENT='a3a633d021f9b629e028735bb2071fb0f46dc443'
SOURCE_RUN=53127250403
ARTIFACT=18395834470
SIZE=177568
DIGEST='34721065ee41756fe2ff03d4547686b2be977078ddd047d61c2ba3577d115496'
BATCHES=16
PAIRS=8


def save(path,value):
    path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value,indent=2)+'\n')


def inputs(root):
    records=[]
    for pid in(19,20):
        p=root/f'netlink/bank/netlink/netlink-{pid}.jsonl';raw=p.read_bytes();meta=json.loads(p.with_suffix('.json').read_text())
        if len(raw)!=meta['bytes']or hashlib.sha256(raw).hexdigest()!=meta['sha256']or not meta['complete']:raise RuntimeError('source transcript incomplete')
        rows=[json.loads(l)for l in raw.splitlines()];header=rows.pop(0)
        if header['context']['sha']!=PARENT or header['context']['run_id']!=str(SOURCE_RUN):raise RuntimeError('source invocation changed')
        records.append(rows)
    return records


def replay(module,records):
    from netlink_diagnostic import Replay
    reader=Replay(records);sequence=0;result=[]
    for _ in range(32):
        value=module.dump(reader,sequence,combined=True,raw_records=True);sequence=value[1];reader.done();result.append(value)
    try:next(reader.records)
    except StopIteration:return result
    raise RuntimeError('extra source transcript')


def exact(a,b):
    """Include ordering and Python types, rather than JSON coercion equality."""
    if type(a)is not type(b):return False
    if isinstance(a,dict):return list(a)==list(b)and all(exact(a[k],b[k])for k in a)
    if isinstance(a,(list,tuple)):return len(a)==len(b)and all(exact(x,y)for x,y in zip(a,b))
    return a==b


class Clocks:
    """Replay actual baseline clock reads only for semantic equality, never timing."""
    def __init__(self):self.values=[];self.index=None
    def call(self,name,fn):
        if self.index is None:
            value=fn();self.values.append((name,value));return value
        if self.index>=len(self.values)or self.values[self.index][0]!=name:raise RuntimeError('clock call order changed')
        value=self.values[self.index][1];self.index+=1;return value
    def install(self,module):
        import types
        module.time=types.SimpleNamespace(monotonic_ns=lambda:self.call('wall',time.monotonic_ns),thread_time_ns=lambda:self.call('cpu',time.thread_time_ns))
        module.resource=types.SimpleNamespace(RUSAGE_SELF=resource.RUSAGE_SELF,getrusage=lambda kind:self.call('usage',lambda:resource.getrusage(kind)))


def decision(module,records):
    try:return ('return',replay(module,records))
    except Exception as exc:return ('raise',type(exc).__name__,str(exc))


def compare(records):
    from summary_candidate import modules
    a,b,keys=modules();clock=Clocks();clock.install(a);clock.install(b)
    left=decision(a,records);clock.index=0;right=decision(b,records)
    if not exact(left,right)or clock.index!=len(clock.values):raise RuntimeError('candidate result or refusal differs')
    return dict(outcome=left[0],error=left[1:]if left[0]=='raise'else None,clock_calls=len(clock.values))


def controls(root,sets):
    from summary_candidate import modules
    a,b,keys=modules();bodies=0
    for records in sets:
        for row in records:
            if row['kind']!='datagram':continue
            packet=base64.b64decode(row['raw']);offset=0
            while offset<len(packet):
                n,k=struct.unpack_from('=IH',packet,offset);body=packet[offset+16:offset+n];offset+=(n+3)&~3
                if k!=18:continue
                for raw in(False,True):
                    left=a.decode(body,retain_raw=raw);right=b.decode(body,retain_raw=raw);names=keys+(('raw_inet_diag_base64',)if raw else())
                    if len(right)!=len(names)or not exact(left,dict(zip(names,right))):raise RuntimeError('full decoded field mismatch')
                    if a.summary_line(left)!=b.summary_line(right):raise RuntimeError('summary mismatch')
                bodies+=1
    if bodies!=2048:raise RuntimeError('source record count changed')
    verdicts=[]
    for namespace,records in enumerate(sets):
        positive=compare(records)
        if positive['outcome']!='return':raise RuntimeError('original complete source refused')
        cases={}
        for fault in('missing-done','foreign-sequence','short-header','invalid-length','interrupted','truncated','unexpected-kind','short-body','wrong-family','bad-attribute','missing-tcp','bad-skmem'):
            changed=copy.deepcopy(records);i=next(i for i,r in enumerate(changed)if r['kind']=='datagram');packet=bytearray(base64.b64decode(changed[i]['raw']))
            if fault=='missing-done':
                i=next(i for i,r in enumerate(changed)if r['kind']=='done');changed.pop(i-1)
            else:
                if fault=='foreign-sequence':struct.pack_into('=I',packet,8,99999)
                elif fault=='short-header':packet=packet[:7]
                elif fault=='invalid-length':struct.pack_into('=I',packet,0,1)
                elif fault=='interrupted':struct.pack_into('=H',packet,6,0x12)
                elif fault=='truncated':changed[i]['flags']=32
                elif fault=='unexpected-kind':struct.pack_into('=H',packet,4,99)
                elif fault=='short-body':struct.pack_into('=I',packet,0,17)
                elif fault=='wrong-family':packet[16]=99
                elif fault=='bad-attribute':struct.pack_into('=H',packet,16+72,65535)
                elif fault in('missing-tcp','bad-skmem'):
                    offset=16+72
                    while True:
                        n,k=struct.unpack_from('=HH',packet,offset)
                        if k&0x3fff==(2 if fault=='missing-tcp'else 7):
                            if fault=='missing-tcp':struct.pack_into('=H',packet,offset+2,99)
                            else:struct.pack_into('=H',packet,offset,n-1)
                            break
                        offset+=(n+3)&~3
                changed[i].update(raw=base64.b64encode(packet).decode(),bytes=len(packet))
            cases[fault]=compare(changed)
            if cases[fault]['outcome']!='raise':raise RuntimeError('negative source accepted: '+fault)
        verdicts.append(dict(namespace=namespace,positive=positive,cases=cases))
    save(root/'equivalence.json',dict(record_bodies=bodies,requests=64,verdicts=verdicts,clock_contract='baseline actual clock values replayed only for equality; benchmark uses real clocks'))


def worker(mode,source,destination):
    # Both variants pay identical input and candidate preparation, even A.
    from summary_candidate import modules
    sets=inputs(source);a,b,keys=modules();selected=a if mode=='A'else b
    begin=time.process_time_ns();digest=hashlib.sha256();count=0
    for _ in range(BATCHES):
        for records in sets:
            results=replay(selected,records)
            for rows,sequence,output,phases in results:
                digest.update(json.dumps([rows,sequence,output],separators=(',',':')).encode());count+=len(rows)
    elapsed=time.process_time_ns()-begin
    save(destination,dict(mode=mode,batches=BATCHES,requests=BATCHES*64,records=count,consumed_sha256=digest.hexdigest(),processing_cpu_ns=elapsed,affinity=sorted(os.sched_getaffinity(0))))


def main(root):
    from common import admission,REPO
    from sampler_checks import SafeRedirect
    from urllib.request import Request,build_opener
    admission();root.mkdir(parents=True);opener=build_opener(SafeRedirect)
    headers={'Authorization':'Bearer '+os.environ['GITHUB_TOKEN'],'Accept':'application/vnd.github+json','User-Agent':'saved-summary-comparison'}
    endpoint=f'https://api.github.com/repos/{REPO}/actions/artifacts/{ARTIFACT}'
    with opener.open(Request(endpoint,headers=headers),timeout=60)as response:meta=json.loads(response.read(2*1024**2))
    w=meta['workflow_run']
    if meta['id']!=ARTIFACT or meta['name']!='netlink-phases-53127250403-1'or meta['size_in_bytes']!=SIZE or meta['digest']!='sha256:'+DIGEST or w['id']!=SOURCE_RUN or w['head_sha']!=PARENT or w['repository_id']!=1467580052:raise RuntimeError('original artifact provenance mismatch')
    save(root/'source-api.json',meta)
    with opener.open(Request(endpoint+'/zip',headers=headers),timeout=60)as response:raw=response.read(SIZE+1)
    if len(raw)!=SIZE or hashlib.sha256(raw).hexdigest()!=DIGEST:raise RuntimeError('original ZIP integrity mismatch')
    archive=root/'original.zip';archive.write_bytes(raw);source=root/'source';source.mkdir();members=[];names=set()
    with zipfile.ZipFile(archive)as z:
        if z.testzip()is not None:raise RuntimeError('original CRC failed')
        for item in z.infolist():
            p=PurePosixPath(item.filename)
            if item.filename in names or p.is_absolute()or '..'in p.parts or '\\'in item.filename or stat.S_ISLNK(item.external_attr>>16)or item.file_size>16*1024**2:raise RuntimeError('unsafe original member')
            names.add(item.filename);data=z.read(item);target=source.joinpath(*p.parts)
            if item.is_dir():target.mkdir(parents=True,exist_ok=True)
            else:target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
            members.append(dict(name=item.filename,bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
    if (source/'netlink/sources/namespace_collector.py').read_bytes()!=Path(__file__).with_name('namespace_collector.py').read_bytes():raise RuntimeError('baseline collector differs from original source')
    save(root/'members.json',members);sets=inputs(source);controls(root,sets)
    # Token is preparation-only and is never passed to the measured workers.
    env={k:v for k,v in os.environ.items()if k!='GITHUB_TOKEN'};waits=[];digests=set()
    parent_begin=time.process_time_ns()
    for pair in range(PAIRS):
        for mode in(('A','B')if pair%2==0 else('B','A')):
            path=root/f'pair-{pair}-{mode}.json';began=time.monotonic_ns();child=subprocess.Popen([sys.executable,'-B',__file__,'worker',mode,str(source),str(path)],env=env)
            identity=Path(f'/proc/{child.pid}/stat').read_text();found,status,usage=os.wait4(child.pid,0);child.returncode=os.waitstatus_to_exitcode(status)
            row=json.loads(path.read_text());digests.add(row['consumed_sha256'])
            waits.append(dict(pair=pair,mode=mode,pid=found,identity_before=identity,starttime=int(identity.rsplit(')',1)[1].split()[19]),parent_pid=os.getpid(),began_ns=began,finished_ns=time.monotonic_ns(),status=status,user_seconds=usage.ru_utime,system_seconds=usage.ru_stime,cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),maximum_rss_kib=usage.ru_maxrss,result=row))
            save(root/'waits.json',waits)
            if status!=0:raise RuntimeError('comparison worker failed')
    if len(digests)!=1:raise RuntimeError('consumption differed')
    save(root/'comparison.json',dict(complete=True,pairs=PAIRS,batches=BATCHES,waits=waits,parent_pair_meter_cpu_ns=time.process_time_ns()-parent_begin,contract='final waits enclose processing counters; do not sum nested counters; no live send or resource-window admission'))
    return 0


def measure(root):
    """The sole external waiter encloses preparation, controls and all pair workers."""
    root.mkdir(parents=True);begin=time.monotonic_ns();child=subprocess.Popen([sys.executable,'-B',__file__,'run',str(root/'comparison')])
    identity=Path(f'/proc/{child.pid}/stat').read_text();pid,status,usage=os.wait4(child.pid,0);child.returncode=os.waitstatus_to_exitcode(status)
    save(root/'controller-wait4.json',dict(pid=pid,identity_before=identity,starttime=int(identity.rsplit(')',1)[1].split()[19]),parent_pid=os.getpid(),started_ns=begin,finished_ns=time.monotonic_ns(),status=status,user_seconds=usage.ru_utime,system_seconds=usage.ru_stime,cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),maximum_rss_kib=usage.ru_maxrss))
    save(root/'external-meter.json',dict(self_cpu_before_report_ns=time.process_time_ns(),contract='partial external meter counter; remaining serialization/exit outside exact wait, GNU time encloses both'))
    return child.returncode


if __name__=='__main__':
    if sys.argv[1]=='worker':worker(sys.argv[2],Path(sys.argv[3]),Path(sys.argv[4]))
    elif sys.argv[1]=='run':raise SystemExit(main(Path(sys.argv[2])))
    else:raise SystemExit(measure(Path(sys.argv[1])))
