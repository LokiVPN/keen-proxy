"""General selected write coverage against the independent native I/O journal."""
import hashlib
import json
from pathlib import Path
from native_write import LIMIT,MAX_WRITES,ROW_LIMIT,HEADER_LIMIT


def load_journal(directory):
    """Decode bounded original bytes; missing, truncated and overflow sources fail."""
    directory=Path(directory);p=directory/'native-writes.jsonl';m=directory/'native-writes-manifest.json'
    if m.stat().st_size>2*1024**2 or p.stat().st_size>LIMIT:raise ValueError('journal-over-cap')
    meta=json.loads(m.read_text());raw=p.read_bytes()
    if meta['complete']is not True or type(meta['errors'])is not list or meta['errors']or meta['schema']!='native-write-v1':raise ValueError('journal-incomplete')
    if meta['format_limit']!=LIMIT or meta['max_writes']!=MAX_WRITES:raise ValueError('journal-format-limit')
    if len(raw)!=meta['bytes']or hashlib.sha256(raw).hexdigest()!=meta['sha256']:raise ValueError('journal-integrity')
    if raw and not raw.endswith(b'\n'):raise ValueError('journal-tail')
    records=[]
    for line in raw.splitlines(keepends=True):
        row=json.loads(line)
        if type(row)is not list or not row:raise ValueError('journal-row')
        if len(line)>(HEADER_LIMIT if row[0]=='h'else ROW_LIMIT):raise ValueError('journal-row-over-cap')
        records.append(row)
        if len(records)>2*MAX_WRITES+64:raise ValueError('journal-record-overflow')
    return dict(manifest=meta,records=records)


def integer(value,minimum=0):
    return type(value)is int and value>=minimum


def endpoint(value):
    return type(value)is list and len(value)==2 and type(value[0])is str and bool(value[0])and integer(value[1],1)and value[1]<=65535


def expected(source):
    """Enumerate only native intentions, actual outcomes and connection terminals."""
    meta=source['manifest'];connections={};attempts={};closed=set();identities=set()
    if meta['complete']is not True or type(meta['errors'])is not list or meta['errors']or meta['schema']!='native-write-v1':raise ValueError('journal-incomplete')
    if len(source['records'])>2*MAX_WRITES+64:raise ValueError('journal-record-overflow')
    for r in source['records']:
        if type(r)is not list or not r:raise ValueError('journal-row')
        if r[0]=='h':
            if len(r)!=13 or not integer(r[1])or r[1]!=len(connections)or len(connections)>=32:raise ValueError('connection-header')
            if any(not integer(r[i],1)for i in(2,3,4,5,9,12))or not integer(r[8]):raise ValueError('connection-generation')
            if any(type(r[i])is not str or not r[i]for i in(6,7))or not all(endpoint(r[i])for i in(10,11)):raise ValueError('connection-context')
            identity=(r[2],r[4],r[6],r[7],r[9])
            if identity in identities:raise ValueError('duplicate-connection')
            identities.add(identity);connections[r[1]]=dict(header=r,n=0,completed=0,pending=None,last=r[12],failed=False)
        elif r[0]=='b':
            if len(r)!=6 or not all(integer(r[i])for i in(1,2,3,4,5))or r[1]not in connections:raise ValueError('attempt-header')
            c=connections[r[1]];key=tuple(r[1:3])
            if c['failed']:raise ValueError('write-after-failure')
            if r[1]in closed or c['pending']or r[2]!=c['n']+1 or key in attempts:raise ValueError('attempt-sequence')
            if r[3]<=0 or r[4]!=c['completed']or r[5]<c['last']:raise ValueError('attempt-frontier')
            c.update(n=r[2],pending=key,last=r[5]);attempts[key]=dict(begin=r,header=c['header'])
            if len(attempts)>MAX_WRITES:raise ValueError('attempt-overflow')
        elif r[0]=='e':
            if len(r)!=6 or not all(integer(r[i])for i in(1,2,4,5))or r[1]not in connections:raise ValueError('outcome-header')
            c=connections[r[1]];key=tuple(r[1:3])
            if c['pending']!=key or key not in attempts or 'outcome'in attempts[key]:raise ValueError('outcome-sequence')
            a=attempts[key];want=c['completed']+(a['begin'][3]if r[3]=='ok'else 0)
            if r[3]not in('ok','timeout','error')or r[4]!=want or r[5]<c['last']:raise ValueError('outcome-frontier')
            a['outcome']=r;c.update(completed=want,pending=None,last=r[5],failed=r[3]!='ok')
        elif r[0]=='c':
            if len(r)!=5 or not all(integer(v)for v in r[1:])or r[1]not in connections or r[1]in closed:raise ValueError('close-header')
            c=connections[r[1]]
            if c['pending']or r[2]!=c['n']or r[3]!=c['completed']or r[4]<c['last']:raise ValueError('close-tail')
            closed.add(r[1]);c['close']=r[4]
        else:raise ValueError('unknown-native-record')
    if len(connections)!=32 or closed!=set(connections)or not integer(meta['writes'])or len(attempts)!=meta['writes']or meta['connections']!=32:raise ValueError('incomplete-native-source')
    if any('outcome'not in a for a in attempts.values()):raise ValueError('incomplete-native-tail')
    return connections,attempts


def check_operations(echo,source):
    """Preserve separate source, membership, identity and timeout decisions.

    The independent source is checked before candidate proofs. A partial fresh
    binding cannot hide a separate corruption, or turn a real source into a
    complete positive binding control. Costs remain a mixed upper bound.
    """
    result=dict(complete=False,source_complete=False,membership_complete=False,
                identity_complete=False,native_timeout_complete=False,cpu_classification_complete=False,problems=[])
    def problem(reason):
        if reason not in result['problems']and len(result['problems'])<128:result['problems'].append(reason)
    try:
        connections,attempts=expected(source);meta=source['manifest'];variant=echo['variant']['files']
        if echo['variant'].get('native_operation_journal')!='native-write-v1':raise ValueError('native-source-contract')
        if meta['source_sha256']!=variant['native_write.py']or meta['scenario_sha256']!=variant['scenario.py']:raise ValueError('native-source-hash')
        result.update(source_complete=True,native_attempts=len(attempts),connections=32,
                      timeouts=sum(a['outcome'][3]=='timeout'for a in attempts.values()),
                      outcomes={s:sum(a['outcome'][3]==s for a in attempts.values())for s in('ok','timeout','error')})
        callbacks=echo['bound_callbacks'];actual={}
        for r in callbacks:
            key=r.get('native_attempt')
            if type(key)is not list or len(key)!=2 or not all(integer(v)for v in key):raise ValueError('callback-key')
            semantic=(tuple(key),r['event'])
            if semantic in actual:raise ValueError('duplicate-callback')
            actual[semantic]=r
        wanted={}
        for key,a in attempts.items():
            wanted[(key,'begin')]=a
            wanted[(key,{'ok':'end','timeout':'timeout','error':'native-error'}[a['outcome'][3]])]=a
        if actual.keys()!=wanted.keys():raise ValueError('operation-membership')
        result['membership_complete']=True
        closes=[r for r in echo['events']if r['event']=='close'];closemap={r['cid']:dict(r,held_retirements=echo['closed'])for r in closes}
        if len(closes)!=32 or len(closemap)!=32:raise ValueError('connection-close-cardinality')
        proofs={p['id']:p for p in echo['exact_bindings']}
        if len(proofs)!=len(echo['exact_bindings']):raise ValueError('duplicate-proof')
        owner=echo['native_owner'];used=set();cids={};timeout_records=[];origins={}
        for (key,event),a in wanted.items():
            r=actual[(key,event)];b=a['begin'];e=a['outcome'];h=a['header'];begin=actual[(key,'begin')]
            if h[2]!=echo['process_id']or(h[2],h[4],h[6],h[7])!=(owner['pid'],owner['starttime'],owner['pidns'],owner['netns']):problem('process-generation')
            if any(r[k]!=begin[k]for k in('cid','op','tid','begin_ns','write_frontier','local','peer')):problem('operation-pair')
            if any(not integer(r[k])for k in('cid','op','tid','begin_ns','at_ns','written_total','request_bytes'))or not integer(r['write_frontier']['prior_completed_bytes']):problem('operation-type')
            if r['action']!='write'or r['request_bytes']!=b[3]or r['write_frontier']['prior_completed_bytes']!=b[4]:problem('operation-frontier')
            if r['write_frontier'].get('payload_interval')!=[b[4],b[4]+b[3]]:problem('operation-interval')
            if r['write_frontier'].get('complete')is not True:problem('incomplete-write-frontier')
            if event=='begin':
                from write_frontier import begin_write
                frontier=begin_write(r.get('tcp')or{},b[4],origins.get(key[0]),r['cid'],r['op'],r['local'],r['peer'],b[3],True)
                if frontier!=r['write_frontier']:problem('operation-frontier-definition')
                origins[key[0]]=frontier['origin']
            if r['written_total']!=(e[4]if event=='end'else b[4]):problem('operation-outcome')
            task=r['task_identity'];tcp=r.get('tcp')or{}
            if(task['pid'],task['tid'],task['starttime'])!=(h[2],h[3],h[5])or r.get('native_socket_fd')!=h[8]or tcp.get('cookie')!=h[9]or(r['local'],r['peer'])!=(h[10],h[11]):problem('operation-owner')
            if not b[5]<=r['begin_ns']<=r['at_ns']<=connections[key[0]]['close']:problem('operation-time')
            if event=='begin'and(not r['pending']or r['at_ns']>e[5]):problem('begin-not-pending')
            if event=='end'and r['pending']:problem('end-pending')
            if event!='begin'and not e[5]<=tcp.get('snapshot_begin_ns',0):problem('outcome-time')
            if event=='timeout':
                if not r['pending']or not e[5]<=r['timeout_ns']:problem('timeout-boundary')
                timeout_records.append(r)
            cids.setdefault(key[0],set()).add(r['cid'])
            binding=r.get('binding_id')
            if binding is None or binding not in proofs:problem('missing-fresh-binding');continue
            if binding in used:problem('reused-proof')
            used.add(binding);proof=proofs[binding]
            if(proof['pidns'],proof['netns'])!=(h[6],h[7]):problem('operation-namespace')
            from active_binding import check
            ok,reason=check(r,proof,closemap[r['cid']])
            if not ok:problem('fresh-'+reason)
        assigned=[]
        for sid,c in connections.items():
            h=c['header']
            if(h[2],h[4],h[6],h[7])!=(owner['pid'],owner['starttime'],owner['pidns'],owner['netns']):problem('process-generation')
            matching=[r for r in closes if r['local']==h[10]and r['peer']==h[11]and(r['task_identity']['pid'],r['tid'],r['task_identity']['starttime'])==(h[2],h[3],h[5])]
            if len(matching)!=1 or not h[12]<=matching[0]['at_ns']<=c['close']or(matching[0].get('tcp')or{}).get('cookie')!=h[9]:problem('native-close-binding');continue
            cid=matching[0]['cid'];assigned.append(cid)
            if cids.get(sid,{cid})!={cid}:problem('connection-alias')
        if len(set(assigned))!=32:problem('connection-alias')
        # Every exact proof must have one operation owner; extra/unreferenced
        # proofs and an omitted operation cannot cancel by matching lengths.
        if used!=set(proofs):problem('proof-membership')
        result['identity_complete']=not result['problems']
        native=echo['native_publication'];published=native['timeouts']
        if not integer(native['timeout_count'])or len(published)!=native['timeout_count']:problem('native-publication-incomplete')
        write_events=[r for r in published if r['operation']=='write']
        from native_timeout_link import key as timeout_key,resolve
        refs=[r.get('selected_ref',{}).get('id')if type(r.get('selected_ref'))is dict else None for r in write_events]
        expected_refs=[timeout_key(r)for r in timeout_records]
        if None in refs or len(set(refs))!=len(refs)or set(refs)!=set(expected_refs):problem('native-timeout-membership')
        before=len(result['problems'])
        for event in write_events:
            ok,reason=resolve(event,echo)
            if not ok:problem('native-'+reason)
        result['native_timeout_complete']=len(result['problems'])==before and not any(p.startswith('native-publication')or p=='native-timeout-membership'for p in result['problems'])
        result['complete']=result['identity_complete']and result['native_timeout_complete']
    except (KeyError,TypeError,ValueError,IndexError)as exc:
        problem(str(exc)if isinstance(exc,ValueError)else'incomplete-operation-evidence')
    result['reason']=result['problems'][0]if result['problems']else'native-operation-bijection'
    return result
