"""Independent evidence consumer; association, operation coverage and CPU differ."""
import hashlib
import json
import bounded_journal
from collections import Counter
from pathlib import Path

STREAMS = set(range(32))
IDENTITY = ('pid','starttime','namespace','fd','cookie','local_port','peer_port')
CPU_CATEGORIES = {'native','embedded_go','sampler_exit','measurement','gather','serialize','upload'}


class Rejected(ValueError):
    """Missing, ambiguous or contradicted evidence never supplies admission."""


def need(value,message):
    if not value: raise Rejected(message)


def integer(value):return type(value)is int and value>=0


def digest(stream):
    return hashlib.sha256(bytes((stream*17+j*31+9)&255 for j in range(256))).hexdigest()


def proof(value):
    need(type(value)is dict and all(k in value for k in IDENTITY),'identity fields missing')
    need(all(type(value[k])is int and value[k]>0 for k in IDENTITY if k not in ('starttime','fd'))and type(value['fd'])is int and value['fd']>=0,'invalid identity')
    need(type(value['starttime'])is str and value['starttime'].isdigit()and int(value['starttime'])>0,'invalid starttime')
    need(type(value.get('tid'))is int and value['tid']>0,'invalid TID')
    need(type(value.get('thread_starttime'))is str and value['thread_starttime'].isdigit()and int(value['thread_starttime'])>0,'missing thread generation')
    return tuple(value[k]for k in IDENTITY)


def read_journal(path):
    """Exclusive produced file, bounded bytes and a complete final line."""
    path=Path(path)
    need(not path.is_symlink()and path.is_file(),'missing journal')
    need(path.stat().st_size<=16*1024*1024,'journal byte limit')
    raw=path.read_bytes();need(raw.endswith(b'\n'),'incomplete journal tail')
    first=json.loads(raw.split(b'\n',1)[0])
    if first.get('kind')=='journal_header':
        try:return bounded_journal.read_stream(raw)[0]
        except ValueError as exc:raise Rejected(str(exc))from exc
    rows=[json.loads(line)for line in raw.splitlines()]
    need(0<len(rows)<=300001,'journal row limit')
    if rows[-1].get('kind')=='gvisor_footer':
        lines=raw.splitlines(keepends=True)
        need(rows[-1].get('accepted_bytes')==sum(map(len,lines[:-1]))and rows[-1].get('accepted_frames')==len(rows)-1, 'gVisor completion byte boundary changed')
    return rows


def saved_interval(stream_raw, history_raw):
    """Validate retained observations without promoting them to full coverage.

    The first actual failed I/O and its independent frontier are frozen. Time
    outside the retained samples remains unknown, even with a valid envelope.
    """
    try:
        accepted, footer = bounded_journal.read_stream(stream_raw, require_complete=False)
        samples, history = bounded_journal.read_history(history_raw)
    except ValueError as exc:
        raise Rejected(str(exc))from exc
    need(footer['run_id']==history['run_id'] and footer['role']==history['role'] and
         footer['terminal']==history['terminal'] and footer['connections']==history['connections'], 'mixed journal and history')
    need(history['full_stream_complete']is footer['complete'], 'history completeness changed')
    need(history.get('metadata_lost')==0, 'history identity or intent overflow')
    source={row['seq']:row for row in accepted}
    opened={};mapped={};closed={}
    for row in history['connections']:
        need(integer(row.get('seq'))and row['seq']<footer['attempts']-1, 'history metadata outside source')
        if row['seq']in source:need(row==source[row['seq']], 'history metadata contradicts retained source')
        key=row.get('connection');kind=row.get('kind')
        if kind=='go_binding':continue
        need(integer(key), 'missing history generation')
        if kind=='open':
            need(key not in opened, 'duplicate history generation')
            need(proof(row['identity'])not in [proof(v['identity'])for v in opened.values()], 'ambiguous history socket')
            opened[key]=row
        elif kind=='mapping':
            need(key not in mapped and type(row.get('stream'))is int and row['stream']in STREAMS and row.get('prefix_sha256')==digest(row['stream']), 'ambiguous history pattern')
            mapped[key]=row
        elif kind=='close':closed[key]=row
        else:raise Rejected('foreign history metadata')
    need(len({row['stream']for row in mapped.values()})==len(mapped), 'ambiguous history mapping')
    for key,row in mapped.items():
        need(key in opened and proof(row['identity'])==proof(opened[key]['identity']), 'foreign mapping generation')
    for row in samples:
        key=row.get('connection')
        need(key in opened and proof(row['identity'])==proof(opened[key]['identity']), 'foreign history generation')
        need(integer(row.get('started_ns'))and row['started_ns']<=row.get('finished_ns',-1)<=row.get('monotonic_ns',-1), 'invalid history capture interval')
        need(set(row.get('fields',{}))=={'state','unacked','bytes_sent','bytes_acked','bytes_received','notsent_bytes','snd_wnd','outq_bytes'}and all(integer(v)for v in row['fields'].values()), 'invalid history counters')
        if key in closed:need(row['finished_ns']<=closed[key]['monotonic_ns'], 'history sample after close')
    failure=history.get('failure');result={'saved_interval_verified':True,
        'full_stream_complete':footer['complete'], 'full_admission':False,
        'lost_records':footer['lost'], 'sample_count':len(samples),
        'failed_operation_verified':False, 'whole_call_covered':False,
        'before_first_and_after_last_sample':'unknown'}
    if failure is None:return result
    begin,end=failure.get('begin'),failure.get('outcome')
    need(type(begin)is dict and type(end)is dict, 'missing frozen I/O intent')
    need(begin.get('run_id')==end.get('run_id')==history['run_id'], 'foreign failed operation')
    for row in (begin,end):
        if row.get('seq')in source:need(row==source[row['seq']], 'frozen operation contradicts retained source')
    key=begin.get('connection')
    need(key in opened and end.get('connection')==key and begin.get('kind')=='begin'and end.get('kind')=='outcome', 'foreign failed connection')
    need(proof(begin['identity'])==proof(end['identity'])==proof(opened[key]['identity']), 'foreign failed socket generation')
    need(all(begin['identity'][k]==end['identity'][k]==opened[key]['identity'][k]for k in ('tid','thread_starttime')), 'foreign failed I/O thread')
    need(integer(begin.get('operation'))and end.get('operation')==begin['operation']and begin.get('direction')in ('read','write')and end.get('direction')==begin['direction'], 'foreign failed operation number or direction')
    need(end.get('outcome')=='exception'and end.get('exception')not in (None,'BlockingIOError','InterruptedError')and end.get('size')is None and integer(begin.get('size'))and integer(begin.get('frontier'))and end.get('frontier')==begin['frontier'], 'invalid failed outcome or frontier')
    need(integer(begin.get('seq'))and begin['seq']<end.get('seq',-1)<footer['attempts']-1, 'failed sequence outside source')
    need(integer(end.get('io_started_ns'))and begin['monotonic_ns']<=end['io_started_ns']<=end.get('io_at_ns',-1)<=end.get('monotonic_ns',-1), 'failed I/O times changed')
    inside=[row for row in samples if row['connection']==key and row['started_ns']>=end['io_started_ns']and row['finished_ns']<end['io_at_ns']]
    result.update(failed_operation_verified=True, connection=key, operation=begin['operation'],
                  direction=begin['direction'], frontier=begin['frontier'],
                  io_started_ns=end['io_started_ns'], io_at_ns=end['io_at_ns'],
                  pre_error_samples=len(inside), first_sample_ns=min(row['started_ns']for row in inside)if inside else None,
                  last_sample_ns=max(row['finished_ns']for row in inside)if inside else None)
    # This receipt never substitutes for native(), association() or CPU gates.
    return result


def validate_run_records(rows):
    """A minimal overflow is a fatal control, never an unlabeled data record.

    Validate every ordinary identity even when overflow is present, so mixed
    data cannot hide behind a valid control. Only the producer's exact schema
    and first-overflow position receive this classification; nothing is filled.
    """
    need(type(rows)is list and rows,'missing journal rows')
    need(all(type(row)is dict for row in rows),'invalid journal record')
    controls=[]
    for index,row in enumerate(rows):
        if row.get('kind')=='overflow':
            need(set(row)=={'kind','seq'}and type(row['seq'])is int and row['seq']>0,'malformed overflow control')
            controls.append(index)
    need(len(controls)<=1,'malformed overflow count')
    ordinary=[row for i,row in enumerate(rows)if i not in controls]
    run=ordinary[0].get('run_id')if ordinary else None
    need(type(run)is str and len(run)==64 and all(row.get('run_id')==run for row in ordinary),'foreign run identity')
    if controls:
        index=controls[0]
        need(rows[index]['seq']==index+1 and all(row.get('seq')==i for i,row in enumerate(rows[:index])),'malformed overflow position or prefix')
        raise Rejected('producer journal overflow')
    return run


def native(rows,publication=None):
    """Reconcile independent terminal counts with each real I/O intent/outcome."""
    run=validate_run_records(rows)
    need(all(row.get('seq')==i for i,row in enumerate(rows)),'journal gap or duplicate')
    need(rows[-1].get('kind')=='terminal','missing terminal record')
    need(not rows[-1].get('errors')and rows[-1].get('sampler_stopped')is True,'producer incomplete')
    need(all(row.get('kind')not in ('overflow','missing_connection','wait4_missing')for row in rows),'producer overflow or missing evidence')
    stamps=[row.get('monotonic_ns')for row in rows]
    need(all(integer(t)for t in stamps)and stamps==sorted(stamps),'journal clock regressed')
    opened={};mapped={};closed={};begins={};ends={};samples={}
    for row in rows:
        kind=row['kind'];key=row.get('connection')
        if kind=='open':
            need(integer(key)and key not in opened,'duplicate connection generation')
            p=proof(row['identity']);need(p not in [proof(x['identity'])for x in opened.values()],'socket identity reused')
            need((row['identity']['namespace'],row['identity']['cookie'])not in {(x['identity']['namespace'],x['identity']['cookie'])for x in opened.values()},'duplicate kernel socket cookie')
            opened[key]=row;samples[key]=[]
        elif kind in ('mapping','begin','outcome','tcp','close'):
            need(key in opened and key not in closed,'event outside connection lifetime')
            if kind!='close':need(proof(row['identity'])==proof(opened[key]['identity']),'foreign socket generation')
            if kind in ('begin','outcome'):
                need(all(row['identity'][k]==opened[key]['identity'][k]for k in ('tid','thread_starttime')),'I/O thread generation changed')
            if kind=='mapping':
                need(key not in mapped,'duplicate mapping')
                index=row.get('stream');need(type(index)is int and index in STREAMS,'ambiguous stream pattern')
                need(row.get('prefix_sha256')==digest(index),'stream pattern mismatch')
                mapped[key]=index
            elif kind=='begin':
                op=row.get('operation');need(integer(op)and (key,op)not in begins,'duplicate operation intent')
                need(row.get('direction')in ('read','write')and integer(row.get('size'))and integer(row.get('frontier')),'invalid operation intent')
                begins[key,op]=row
            elif kind=='outcome':
                op=row.get('operation');need((key,op)in begins and (key,op)not in ends,'missing intent or duplicate outcome')
                begin=begins[key,op]
                need(row.get('direction')==begin['direction'],'operation direction changed')
                need(row.get('outcome')in ('success','exception'),'invalid I/O outcome')
                need(integer(row.get('io_started_ns'))and integer(row.get('io_at_ns'))and
                     begin['monotonic_ns']<=row['io_started_ns']<=row['io_at_ns']<=row['monotonic_ns'],'I/O time outside intent/outcome')
                if row['outcome']=='success':need(integer(row.get('size'))and row['size']<=begin['size'],'invalid completed size')
                else:need(row.get('size')is None and type(row.get('exception'))is str,'exception replaced by completed bytes')
                ends[key,op]=row
            elif kind=='tcp':
                need(integer(row.get('started_ns'))and row['started_ns']<=row.get('finished_ns',-1)<=row['monotonic_ns'],'invalid sample interval')
                need(set(row.get('fields',{}))=={'state','unacked','bytes_sent','bytes_acked','bytes_received','notsent_bytes','snd_wnd','outq_bytes'}and all(integer(v)for v in row['fields'].values()),'invalid native counters')
                samples[key].append(row)
            elif kind=='close':closed[key]=row
    need(len(opened)==32 and set(opened)==set(closed),'incomplete connection set')
    if publication is not None:
        ports=publication.get('local_ports');verified=publication.get('verified')
        need(type(ports)is list and len(ports)==32 and len(set(ports))==32,'invalid independent client ports')
        need(type(verified)is list and len(verified)==32 and all(integer(x)and x>=256 for x in verified),'client pattern verification incomplete')
        for key,op in opened.items():
            index=op.get('stream');need(type(index)is int and index in STREAMS,'invalid client stream')
            need(op['identity']['local_port']==ports[index],'permuted client stream')
            mapped[key]=index
    need(set(mapped)==set(opened)and Counter(mapped.values())==Counter(STREAMS),'missing or nonunique stream association')
    operations=[]
    for key in opened:
        count=closed[key].get('operations');need(integer(count),'missing independent operation count')
        expected={(key,i)for i in range(count)}
        need({x for x in begins if x[0]==key}==expected=={x for x in ends if x[0]==key},'operation count, middle or tail missing')
        frontier=0
        for op in range(count):
            begin=begins[key,op];end=ends[key,op]
            need(begin['frontier']==frontier,'incorrect write frontier')
            if begin['direction']=='write'and end['outcome']=='success':frontier+=end['size']
            need(end.get('frontier')==frontier,'outcome frontier changed')
            operations.append({'stream':mapped[key],'generation':key,'begin':begin,'end':end,'samples':samples[key]})
        need(closed[key].get('completed')==frontier,'independent final frontier mismatch')
    return {'run_id':run,'connections':opened,'closed':closed,'mapping':mapped,'operations':operations,'samples':samples}


def gvisor(frames,binding):
    """One endpoint generation per stream, bound to the real process and namespace."""
    need(type(frames)is list and frames,'missing gVisor snapshots')
    for frame in frames:
        need(all(frame.get(k)==binding[k]for k in ('run_id','pid','starttime','namespace')), 'foreign gVisor process generation')
    controls=[(index,frame)for index,frame in enumerate(frames)if frame.get('kind')=='gvisor_footer']
    if controls:
        need(len(controls)==1 and controls[0][0]==len(frames)-1, 'malformed gVisor completion')
        index,control=controls[0]
        need(set(control)=={'kind','version','complete','reason','accepted_frames','accepted_bytes','attempted_bytes','run_id','pid','starttime','tid','namespace'}and control['version']==2 and control['complete']is False and control['reason']in ('byte cap exceeded','endpoint cap exceeded','frame cap exceeded')and control['accepted_frames']==index and type(control['tid'])is int and control['tid']>0 and all(integer(control[k])for k in ('accepted_bytes','attempted_bytes'))and control['accepted_bytes']<=16*1024*1024-4096, 'malformed gVisor completion')
        raise Rejected('producer gVisor overflow')
    endpoints={};seen={};last=-1
    for index,frame in enumerate(frames):
        need(not frame.get('error')and frame.get('seq')==index,'gVisor overflow, gap or duplicate')
        need(all(frame.get(k)==binding[k]for k in ('run_id','pid','starttime','namespace')),'foreign gVisor process generation')
        need(type(frame.get('tid'))is int and frame['tid']>0,'missing gVisor thread')
        a,b=frame.get('started_ns'),frame.get('finished_ns')
        need(integer(a)and integer(b)and last<=a<=b,'invalid gVisor capture interval');last=b
        ids=set()
        need(type(frame.get('rows'))is list and len(frame['rows'])<=256,'gVisor row limit')
        for row in frame['rows']:
            key=row.get('Endpoint');need(type(key)is int and key>0 and key not in ids,'duplicate endpoint in snapshot');ids.add(key)
            ports=(row.get('LocalPort'),row.get('RemotePort'))
            need(all(type(p)is int and 0<p<65536 for p in ports),'invalid gVisor tuple')
            if key in endpoints:need(endpoints[key]==ports,'endpoint generation reused')
            endpoints[key]=ports
            stream=row.get('Stream');need(type(stream)is int and stream in (STREAMS|{-1}),'invalid gVisor stream')
            if stream==-1:
                need(key not in seen,'established gVisor association disappeared')
                continue # Explicitly unclassified before the initial prefix is complete.
            need(row.get('PrefixSHA256')==digest(stream),'gVisor pattern/stream permutation')
            need(all(integer(row.get(k))for k in ('RcvNxt','RcvAcc','SndUna','SndNxt','SendUsed','RecvUsed')),'missing gVisor state')
            need(key not in seen or seen[key]==stream,'endpoint changed stream')
            seen[key]=stream
    need(Counter(seen.values())==Counter(STREAMS),'missing or ambiguous gVisor stream generation')
    need(set(endpoints)==set(seen),'unclassified endpoint generation')
    return seen


def intervals(operation):
    """Only samples wholly inside the actual observed call can prove progress."""
    begin,end=operation['begin'],operation['end'];all_rows=operation['samples']
    baseline=[r for r in all_rows if r['finished_ns']<=begin['monotonic_ns']]
    inside=[r for r in all_rows if end['io_started_ns']<=r['started_ns']<=r['finished_ns']<end['io_at_ns']]
    if not baseline or len(inside)<2:return {'complete':False,'reason':'missing initial baseline or pre-error interval','intervals':[]}
    initial=all_rows[0]['fields']
    need(initial.get('bytes_sent')==0 and initial.get('outq_bytes')==0 and initial.get('bytes_acked')in (0,1),'byte origin is not proven')
    offset=initial['bytes_acked'];frontier=begin['frontier'];result=[]
    for left,right in zip(inside,inside[1:]):
        a=left['fields']['bytes_acked']-offset;b=right['fields']['bytes_acked']-offset
        need(0<=a<=b,'ACK counter regressed')
        progress=('current_write_ack'if b>frontier and b>a else
                  'older_queue_ack'if b>a else 'no_observed_ack_progress')
        # TCP_INFO ACK is read before SIOCOUTQ. Under monotone ACK/acceptance,
        # this sum is a lower bound on bytes accepted by the latter read.
        accepted_lower=b+right['fields']['outq_bytes']
        result.append({'from_ns':left['started_ns'],'to_ns':right['finished_ns'],
                       'ack_before':a,'ack_after':b,'decision':progress,
                       'current_write_accepted':accepted_lower>frontier})
    return {'complete':False,'reason':'only sampled intervals are proven; gaps before first and after last remain unknown',
            'intervals':result,'error_observation_ns':end['io_at_ns']}


def association(client_rows,echo_rows,publication,go_frames,bindings):
    """Shared pattern proof joins logical streams; native cookies stay distinct."""
    client=native(client_rows,publication);echo=native(echo_rows)
    need(len({r['namespace']for r in bindings.values()})==2,'proxy namespaces not distinct')
    need(len({(r['identity']['pid'],r['identity']['starttime'],r['identity']['namespace'])for r in client['connections'].values()})==1,'client process generation changed')
    need(len({(r['identity']['pid'],r['identity']['starttime'],r['identity']['namespace'])for r in echo['connections'].values()})==1,'echo process generation changed')
    need(all(r['identity']['namespace']not in {b['namespace']for b in bindings.values()}for r in client['connections'].values()),'client namespace not isolated')
    need(client['run_id']==echo['run_id']and all(b['run_id']==client['run_id']for b in bindings.values()),'mixed run association')
    need({r['identity']['namespace']for r in echo['connections'].values()}=={bindings['sbserver']['namespace']},'echo namespace mismatch')
    go={role:gvisor(go_frames[role],bindings[role])for role in ('keenproxy','sbserver')}
    for stream in STREAMS:
        ckey=next(k for k,v in client['mapping'].items()if v==stream)
        ekey=next(k for k,v in echo['mapping'].items()if v==stream)
        copen=client['connections'][ckey];eopen=echo['connections'][ekey]
        start=max(copen['monotonic_ns'],eopen['monotonic_ns'])
        end=min(client['closed'][ckey]['monotonic_ns'],echo['closed'][ekey]['monotonic_ns'])
        need(start<end,'connection lifetimes do not overlap')
        for role in ('keenproxy','sbserver'):
            endpoint=next(k for k,v in go[role].items()if v==stream)
            need(any(start<=f['started_ns']<=f['finished_ns']<=end and
                     any(r['Endpoint']==endpoint and r['Stream']==stream for r in f['rows'])
                     for f in go_frames[role]),'gVisor association has no live overlap')
    return {'association_verified':True,'stream_count':32,'native_generation_count':64,
            'gvisor_generation_count':sum(len(v)for v in go.values()),
            'client':client,'echo':echo,'gvisor':go,'gvisor_frames':go_frames}


def cpu(receipts,window):
    """Conservative full-tree bounds require all categories and disjoint roots."""
    try:
        need(type(window)is dict and window.get('source')=='original_resource_observation'and window.get('cpus')==2,'wrong resource window')
        start,end=window['started_ns'],window['finished_ns'];need(integer(start)and integer(end)and end>start,'invalid resource window')
        covered=set();roots=set();upper=0;pure=[];mixed=False
        for r in receipts:
            need(r.get('tree_complete')is True and r.get('final_wait4')is True,'incomplete process tree')
            identity=(r['pid'],r['starttime'],r['namespace']);need(identity not in roots,'duplicate measured root');roots.add(identity)
            need(not set(r.get('included_roots',[])),'unproved overlap subtraction')
            need(integer(r.get('cpu_ns')),'missing final CPU')
            covered.update(r['categories']);upper+=r['cpu_ns']
            if r.get('mixed')is False:pure.append(r['cpu_ns'])
            else:mixed=True
        need(CPU_CATEGORIES<=covered,'missing runtime, measurement, finalization or upload boundary')
        # Identity alone cannot exclude a nested tree. An external owner must
        # prove root disjointness; an untrusted caller flag is insufficient.
        owners={r.get('owner_receipt_id')for r in receipts}
        need(len(receipts)==1 and None not in owners,'multiple roots lack independently proven disjointness')
        budget=(end-start)*2*.05
        return {'coverage_complete':True,'kind':'conservative_upper_bound'if mixed else 'exact',
                'upper_bound_ns':upper,'lower_bound_ns':sum(pure)if pure else None,
                'budget_ns':budget,'within_budget':upper<=budget}
    except (Rejected,KeyError,TypeError)as exc:
        return {'coverage_complete':False,'kind':'unknown','upper_bound_ns':None,'lower_bound_ns':None,
                'within_budget':False,'reason':str(exc)}


def timeouts(joined,server_state):
    """Join the independent fixture timeout list bijectively to real I/O errors.

    Port, generation lifetime, direction and original exception must all agree;
    nearest timestamp is never an identity rule. Float-clock uncertainty is
    enclosed rather than hidden by a tolerance that could select a neighbor.
    """
    import math
    from decimal import Decimal
    count=server_state.get('timeout_count');events=server_state.get('timeouts')
    need(integer(count)and type(events)is list and count==len(events),'timeout source missing or truncated')
    echo=joined['echo'];expected={}
    for op in echo['operations']:
        if op['end']['outcome']=='exception'and op['end'].get('exception')=='TimeoutError':
            expected[op['generation'],op['begin']['operation']]=op
    result=[];used=set()
    for event in events:
        stamp=event.get('at');need(type(stamp)in (int,float)and math.isfinite(stamp),'invalid fixture timeout time')
        value=Decimal(str(stamp))*1000000000
        uncertainty=Decimal(str(math.ulp(float(stamp))))*500000000
        direction=event.get('operation');need(direction in ('read','write'),'unknown timeout direction')
        candidates=[]
        for key,op in expected.items():
            opened=echo['connections'][op['generation']];closed=echo['closed'][op['generation']]
            if (opened['identity']['peer_port']==event.get('peer_port')and op['begin']['direction']==direction and
                Decimal(op['end']['monotonic_ns'])<=value-uncertainty<=value+uncertainty<=Decimal(closed['monotonic_ns'])):
                candidates.append(key)
        need(len(candidates)==1 and candidates[0]not in used,'unconfirmed, ambiguous or duplicate timeout')
        key=candidates[0];used.add(key);op=expected[key]
        result.append({'stream':op['stream'],'generation':key[0],'operation':key[1],
                       'io_error_observed_ns':op['end']['io_at_ns'],'fixture_event':event,
                       'sampled_intervals':intervals(op),
                       'gvisor_pre_error':go_pre_error(joined,op)})
    need(used==set(expected),'native timeout lacks independent fixture confirmation')
    return result


def go_pre_error(joined,operation):
    """Select the same endpoint generation strictly inside this failed call."""
    result={}
    for role in ('keenproxy','sbserver'):
        endpoint=next(k for k,v in joined['gvisor'][role].items()if v==operation['stream'])
        frames=[]
        for frame in joined['gvisor_frames'][role]:
            if operation['end']['io_started_ns']<=frame['started_ns']<=frame['finished_ns']<operation['end']['io_at_ns']:
                selected=[r for r in frame['rows']if r['Endpoint']==endpoint and r['Stream']==operation['stream']]
                if selected:frames.append({'started_ns':frame['started_ns'],'finished_ns':frame['finished_ns'],'state':selected[0]})
        result[role]={'samples':frames,'intervals_available':len(frames)>=2,
                      'current_write_byte_alignment':None}
    return {'roles':result,'full_operation_coverage':False,
            'reason':'gVisor sequence-to-application-byte origin is not proven; unsampled gaps stay unknown'}


def retained_intervals(directory):
    """Read version-2 supplements at the same fixed gather entry point."""
    root=Path(directory);result={}
    for role in ('fixture','client','echo'):
        path=root/('preerror-'+role+'.jsonl')
        need(path.is_file()and not path.is_symlink()and path.stat().st_size<=bounded_journal.LIMIT, 'missing or oversized role journal')
        with path.open('rb')as file:first=file.readline(8193)
        if json.loads(first).get('kind')!='journal_header':continue
        history=path.with_suffix('.history.jsonl')
        try:
            need(history.is_file()and not history.is_symlink()and history.stat().st_size<=bounded_journal.HISTORY, 'missing or oversized history')
            need(path.stat().st_size+history.stat().st_size<=bounded_journal.LIMIT, 'combined journal byte limit')
            result[role]=saved_interval(path.read_bytes(),history.read_bytes())
        except (ValueError,KeyError,TypeError,OSError)as exc:
            result[role]={'saved_interval_verified':False,'full_admission':False,'reason':str(exc)}
    return result


def consume_directory(directory):
    """Use only fixed owned artifact names; never infer a missing input."""
    root=Path(directory)
    need(root.is_dir()and not root.is_symlink(),'invalid artifact directory')
    saved=retained_intervals(root)
    need(all(value.get('saved_interval_verified')is True for value in saved.values()), 'invalid retained history')
    fixture=read_journal(root/'preerror-fixture.jsonl')
    need(all(row.get('seq')==i for i,row in enumerate(fixture)),'fixture journal gap')
    binding_rows=[r for r in fixture if r.get('kind')=='go_binding']
    need(Counter(r.get('role')for r in binding_rows)==Counter(['keenproxy','sbserver']),'missing or duplicate proxy binding')
    bindings={r['role']:{k:r[k]for k in ('run_id','pid','starttime','namespace')}for r in binding_rows}
    joined=association(read_journal(root/'preerror-client.jsonl'),read_journal(root/'preerror-echo.jsonl'),
                       json.loads((root/'stress.json').read_text()),
                       {role:read_journal(root/('preerror-'+role)/'gvisor.jsonl')for role in bindings},bindings)
    confirmed=timeouts(joined,json.loads((root/'server-active.json').read_text()))
    # No external complete-tree + uploader receipt exists in this candidate.
    # Keep this independent association result useful, without inventing CPU.
    accounting=cpu([],None)
    return {'association_verified':True,'streams':32,'native_generations':64,
            'gvisor_generations':joined['gvisor_generation_count'],'timeouts':confirmed,
            'accounting':accounting,'retained_intervals':saved,'admitted':False}


if __name__=='__main__':
    import sys
    output=Path(sys.argv[2])
    try:result=consume_directory(sys.argv[1])
    except (Rejected,KeyError,OSError,ValueError,TypeError)as exc:
        result={'association_verified':False,'admitted':False,'reason':str(exc)}
    with output.open('x')as f:json.dump(result,f,indent=2);f.write('\n')
    raise SystemExit(0 if result['association_verified']else 1)
