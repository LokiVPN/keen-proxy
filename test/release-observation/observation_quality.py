"""The unchanged full observation gate shared by preparation replay and AWG."""
import json
from collections import Counter
from write_frontier import valid


def native_contract(variant):
    """New source files cannot opt out of their journal by removing one marker."""
    return ('native_operation_journal'in variant or
            any(n in variant.get('files',{})for n in('native_write.py','operation_check.py')))


def load_selected(bank):
    """Bind every saved sample to its independently retained identity proof."""
    result={}
    for role in ('echo','client','resources'):
        value=json.loads((bank/(role+'-selected.json')).read_text())
        samples=[json.loads(line)for line in(bank/(role+'.jsonl')).read_text().splitlines()]
        for path in bank.glob(role+'-*.json'):
            frame=json.loads(path.read_text())
            if 'rows'in frame and 'at_ns'in frame and 'finished_ns'in frame:samples.append(frame)
        value['sample_frames']=samples;result[role]=value
    if native_contract(result['echo']['variant']):
        from operation_check import load_journal
        try:result['echo']['native_journal']=load_journal(bank)
        except (OSError,ValueError,KeyError,TypeError)as exc:result['echo']['native_journal_error']=type(exc).__name__
    return result


def frame_identity_coverage(value):
    """The existing per-frame subgate, usable independently of global quality."""
    try:
        if not value['proof'] or any(c['errno']!=9 for c in value['closed']):return False
        proofs={q['sample_at_ns']:q for q in value['proof']}
        samples={f['at_ns']:f for f in value['sample_frames']}
        if set(proofs)!=set(samples):return False
        for stamp,frame in samples.items():
            expected=Counter((value['process_id'],r['tid'])for r in frame['rows'])
            expected.update((value['targets'][r['role']]['pid'],r['tid'])for r in frame.get('tasks',[]))
            q=proofs[stamp]
            if Counter((i['pid'],i['tid'])for i in q['identities'])!=expected or q['sample_end_ns']!=frame['finished_ns']:return False
        for q in value['proof']:
            if not q['at_ns']<=q['sample_at_ns']<=q['sample_end_ns']<=q['fresh_started_ns']<=q['fresh_finished_ns']:return False
            for i in q['identities']:
                r=i['fresh_read']
                if not i['complete'] or i['registered']!=i['fresh'] or i['schedstat_before_validation']is None:return False
                if (r.get('error')or r.get('close_error')or r['close_result']!=0 or r['starttime']!=i['registered']or
                    (r['pid'],r['tid'],r['path'])!=(i['pid'],i['tid'],f"/proc/{i['pid']}/task/{i['tid']}/stat")or
                    not q['fresh_started_ns']<=r['at_ns']<=r['finished_ns']<=q['fresh_finished_ns']):return False
        return True
    except (KeyError,TypeError,ValueError):return False


def selected_coverage(values,operation_result=None):
    """Missing identities and older active operations never repair final coverage."""
    try:
        if set(values)!={'echo','client','resources'}:return False
        variant=values['echo']['variant']
        for role,value in values.items():
            if value['variant']!=variant or value['loaded']['base_sha256']!=variant['files']['observer_base.py'] or value['loaded']['adapter_sha256']!=variant['files']['selected_adapter.py']:return False
            if not frame_identity_coverage(value):return False
        echo=values['echo']
        if len(echo['latest_attempted'])!=32 or set(echo['latest_attempted'])!=set(echo['last_active']):return False
        for key,attempt in echo['latest_attempted'].items():
            active=echo['last_active'][key];tcp=active['tcp'];frontier=active['write_frontier']
            if not active['eligible']or not valid(tcp)or not frontier['complete']:return False
            if any(active[k]!=attempt[k]for k in ('cid','op','local','peer'))or tcp['cookie']!=frontier['cookie']:return False
            if active['task_identity']['starttime']is None or len(active['task_identity']['fds'])!=2:return False
        for role in ('echo','client'):
            closes=[x for x in values[role]['events']if x['event']=='close']
            if len(closes)!=32 or len({x['cid']for x in closes})!=32 or any(x['eligible']for x in closes):return False
        closes={str(x['cid']):x for x in echo['events']if x['event']=='close'}
        for key,active in echo['last_active'].items():
            if not active['tcp']['snapshot_end_ns']<=active['at_ns']<closes[key]['at_ns']:return False
            if any(active[k]!=active['write_frontier'][k]for k in ('cid','op','local','peer')):return False
        if echo.get('exact_binding_required'):
            from active_binding import check_bank,check_timeout_bank
            if native_contract(variant):
                from operation_check import check_operations
                verdict=operation_result if operation_result is not None else check_operations(echo,echo.get('native_journal',{}))
                if not verdict['complete']:return False
            elif not (check_timeout_bank(echo)if echo.get('timeout_binding_required')else check_bank(echo)):return False
        return True
    except (KeyError,TypeError,ValueError):return False


def observation_quality(summaries,frames,accounting,collector='original',selected=None):
    """Use full lifetime receipts and the original all-final-frontiers rule."""
    if collector not in ('original','selected'):raise RuntimeError('unknown collector')
    echo = summaries['echo']['connections']
    mapped = [x['stream'] for x in echo if x.get('pattern_matched')]
    daemon_tuples = set()
    server_tuples = set()
    for frame in frames:
        for boundary, target in [('daemon',daemon_tuples),('server',server_tuples)]:
            for line in frame.get('tcp',{}).get(boundary,{}).get('output','').splitlines():
                target.update(line.split()[3:5])
    tuple_coverage = (all(':'.join(map(str,row['local'])) in daemon_tuples
                          for row in summaries['client']['connections']) and
                      all(':'.join(map(str,row['peer'])) in server_tuples for row in echo))
    persistent = any('sockets' in value for frame in frames for value in frame.get('tcp',{}).values())
    frontier_coverage = len(echo)==32 and all(
        row.get('write_anchor',{}).get('frontier',{}).get('complete') is True and
        row.get('write_frontier',{}).get('complete') is True and
        (row.get('timeout_action')!='write' or row.get('write_attribution',{}).get('kind') in
            ('no-progress','old-queue-only','current-write-acked')) for row in echo)
    quality = (len(mapped) == 32 and set(mapped) == set(range(32)) and frontier_coverage and
               len(summaries['client']['connections']) == 32 and
               not any(x['cap'] or x['errors'] for x in summaries.values()) and
               accounting['complete'] and
               (accounting.get('base_normalization_kind')!='roles' or accounting.get('roles_successful')is True)and
               accounting['exclusive_fraction_two_cores'] <= .05 and
               persistent and tuple_coverage and
               all(v is not None for frame in frames for v in frame['cgroup'].values()) and
               any(frame['tasks'] for frame in frames) and
               all(task['schedstat'] is not None for frame in frames for task in frame['tasks']) and
               sum(set(frame.get('tcp', {})) == {'daemon', 'server'} for frame in frames) >= 2 and
               any(task['schedstat'] and task['schedstat'][0] > 0 for frame in frames for task in frame['tasks']))
    operation_result=None
    if collector=='selected'and selected and native_contract(selected.get('echo',{}).get('variant',{})):
        from operation_check import check_operations
        operation_result=check_operations(selected['echo'],selected['echo'].get('native_journal',{}))
    if collector == "selected":
        quality = quality and selected_coverage(selected,operation_result)
        if operation_result is not None:quality=quality and operation_result.get('cpu_classification_complete',False)
    if operation_result is not None:
        return dict(quality=quality,mapped=mapped,tuple_coverage=tuple_coverage,persistent=persistent,frontier_coverage=frontier_coverage,native_operations=operation_result)
    return dict(quality=quality,mapped=mapped,tuple_coverage=tuple_coverage,persistent=persistent,frontier_coverage=frontier_coverage)
