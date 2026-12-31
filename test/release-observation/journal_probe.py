"""Saved-data KPJ1 feasibility only: no new sockets, proc sampling or workload."""
import copy
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

from common import admission,save
from immutable_journal import encode,decode,unpack,seal,write,canonical,JournalError,LIMIT
from observation_quality import observation_quality,load_selected,selected_coverage
from prepare_selection_probe import archive
from timeout_binding_probe import bindings

SOURCE_RUN=52942029524
SOURCE_SHA='0da38b63349b18c6fbdaed2311126eb9ac920d95'
ARTIFACT=18320645992
SIZE=19412408
DIGEST='9157a1600f0be3a3fb707a2f32ae777d53cf9e722bff84358faf52e9a458323a'
CAPACITY=.0976690979


def waited(argv,destination):
    """Sole wait owner; enclose this worker/controller through actual exit."""
    environment=dict(os.environ)
    if argv[3]=='worker':environment.pop('GITHUB_TOKEN',None)
    began=time.monotonic_ns();process=subprocess.Popen(argv,env=environment)
    identity=Path(f'/proc/{process.pid}/stat').read_text()
    pid,status,usage=os.wait4(process.pid,0);process.returncode=os.waitstatus_to_exitcode(status)
    value=dict(pid=pid,parent_pid=os.getpid(),identity_before=identity,started_ns=began,finished_ns=time.monotonic_ns(),
        status=status,exit=process.returncode,user_seconds=usage.ru_utime,system_seconds=usage.ru_stime,
        cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),maximum_rss_kib=usage.ru_maxrss)
    save(destination,value)
    return value


def source_record(role,path,member=None):
    return dict(run=SOURCE_RUN,sha=SOURCE_SHA,artifact=ARTIFACT,archive_sha256=DIGEST,
                member=member or 'timeout-binding/experiment/results/observer/'+role+'-selected.json',
                member_sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                tree_sha256=hashlib.sha256(canonical(json.loads(path.read_text()))).hexdigest(),role=role)


def changed_reference(raw,source):
    """Reseal derived reference controls; no original source record is edited."""
    doc=unpack(raw,source);keys=doc['keys'];nodes=doc['nodes']
    def field(index,key):
        return next(pair for pair in nodes[index][1]if keys[pair[0]]==key)
    array=field(doc['root'],'exact_bindings')[1][1]
    refs=nodes[array][1];current=refs[-1][1];older=refs[-2][1]
    old=field(older,'fresh')[1]
    decisions=[]
    for kind in ('missing-fresh','foreign-fresh','cycle-fresh','duplicate-fresh','stale-fresh','source-swap','unused-node'):
        d=copy.deepcopy(doc);pairs=d['nodes'][current][1]
        edge=next(p for p in pairs if d['keys'][p[0]]=='fresh')
        if kind=='missing-fresh':pairs.remove(edge)
        elif kind=='foreign-fresh':edge[1]=[-1,len(d['nodes'])+1]
        elif kind=='cycle-fresh':edge[1]=[-1,current]
        elif kind=='duplicate-fresh':pairs.append(copy.deepcopy(edge))
        elif kind=='stale-fresh':edge[1]=copy.deepcopy(old)
        elif kind=='source-swap':d['source']['role']='foreign-role'
        else:d['nodes'].append([1,[]])
        try:decode(seal(d),source)
        except JournalError as exc:decisions.append(dict(control=kind,rejected=True,reason=str(exc),derived=True))
        else:raise RuntimeError('corrupted reference admitted: '+kind)
    return decisions


def size_envelope(original,raw,source,history):
    """Byte arithmetic only; no template is presented as an unobserved capture."""
    begins=[x for x in original['bound_callbacks']if x['event']=='begin'];ids={x['binding_id']for x in begins}
    proofs=[b for b in original['exact_bindings']if b['id']in ids]
    # A no-sharing envelope includes EVERY dict/list node and every reference.
    # It is conditional on source shapes/string widths; integers are widened.
    ref=b'[-1,9999999]';key=b'9999'
    def shape(value):
        if type(value)is dict:
            total=len(b'[0,[]]')+1
            for k,v in value.items():
                child,nested=entry(v);total+=len(key)+len(child)+4+nested
            return total
        total=len(b'[1,[]]')+1
        for v in value:
            child,nested=entry(v);total+=len(child)+1+nested
        return total
    def entry(value):
        if type(value)in(dict,list):return ref,shape(value)
        if type(value)is int:return b'9'*21,0
        if type(value)is str:return b'"'+b'x'*max(254,len(canonical(value))-2)+b'"',0
        return canonical(value),0
    max_shape=max(shape(a)+shape(next(b for b in proofs if b['id']==a['binding_id']))for a in begins)
    summary=json.loads(history.read_text());count=sum(r['op']//2 for r in summary['connections'])
    if count!=17811 or len(summary['connections'])!=32 or summary['errors']or summary['cap']:raise RuntimeError('historical operation-count source changed')
    doc=unpack(raw,source)
    return dict(primary_write_begins=len(begins),primary_bindings=len(original['exact_bindings']),hypothetical_write_begins=count,operation_count_source_run=52887436523,
        operation_count_source_sha256=hashlib.sha256(history.read_bytes()).hexdigest(),
        actual_wire_bytes=len(raw),key_catalogue_bytes=len(canonical(doc['keys'])),nodes=len(doc['nodes']),
        no_sharing_max_source_shape_node_and_reference_bytes=max_shape,
        conditional_complete_shape_envelope_bytes=count*(max_shape+2*(len(ref)+1))+len(raw)+64,
        formula='short entire journal retained conservatively + N*(max observed begin-pair shapes, 21-character integers, at least 256-byte string slots, 7-digit node refs, 4-digit keys, two root-array index slots) + 64 header growth bytes',
        envelope_is_not_a_universal_bound=True,full_awg_size_bytes=None,
        assumptions=['source record shapes and key set unchanged','each scalar string stays within its max(256, observed encoded bytes) slot','integer fields fit the specified 21-character width','all additional non-operation work fits the retained short-file remainder; not established for AWG'],
        missing=['actual distinct per-operation snapshots/fresh reads','full-load non-operation/periodic-proof remainder','error/new-shape and string-width bounds','timeout count and ID/FD lifetime changes'],
        limitations='no new identities or fresh reads are generated; no cross-file capacity pooling; this no-sharing envelope assumes stated shapes/string slots and does not establish a 16 MiB full-load pass or failure')


def replay(data,values):
    exp=data/'timeout-binding/experiment';bank=exp/'results/observer'
    source=load_selected(bank)
    current={role:dict(value,sample_frames=source[role]['sample_frames'])for role,value in values.items()}
    exact=bindings(current['echo']);expected=json.loads((exp/'exact-timeout.json').read_text())['value']
    if exact!=expected or not exact['ok']:raise RuntimeError('34 bindings or seven refusals changed')
    summaries={r:json.loads((bank/(r+'-summary.json')).read_text())for r in values}
    frames=[json.loads(x)for x in(bank/'resources.jsonl').read_text().splitlines()]
    cpu=json.loads((data/'timeout-binding/accounting.json').read_text())
    result=observation_quality(summaries,frames,cpu,'selected',current)
    expected_quality=json.loads((data/'timeout-binding/result.json').read_text())['quality']
    if result!=expected_quality or result['quality']:raise RuntimeError('source CPU refusal changed')
    retained=data/'retained-regressions/experiment'
    hist=retained/'historical/data';s={r:json.loads((hist/(r+'-summary.json')).read_text())for r in values}
    fs=[json.loads(x)for x in(hist/'resources.jsonl').read_text().splitlines()];c=json.loads((hist/'cpu-accounting.json').read_text())
    frontiers=sum(x['write_frontier']['complete']for x in s['echo']['connections']);q=observation_quality(s,fs,c)
    if frontiers!=18 or q['quality']or q['frontier_coverage']:raise RuntimeError('18/32 refusal changed')
    old=retained/'selected-source/data/host-prefix-nosite/experiment';history={}
    for name in ('ab-baseline','ab-nosite','ba-nosite','ba-baseline'):
        b=old/name/'cases/drain/results/observer';v=load_selected(b);s={r:json.loads((b/(r+'-summary.json')).read_text())for r in values}
        fs=[json.loads(x)for x in(b/'resources.jsonl').read_text().splitlines()];c=json.loads((b.parent.parent/'accounting.json').read_text())
        identity=selected_coverage(v);full=observation_quality(s,fs,c,'selected',v)
        if identity!=(name=='ba-baseline')or full['quality']:raise RuntimeError('historical refusal changed')
        history[name]=dict(selected_identity=identity,quality=full)
    return dict(exact=exact,quality=result,source_cpu=cpu,frontiers=frontiers,historical=history,
        result_of_refusal_check=True,result_of_underlying_diagnostic=False,not_awg_acceptance=True)


def worker(root):
    source=root/'source/data';bank=source/'timeout-binding/experiment/results/observer'
    output=root/'journals';output.mkdir();original={};sources={};encoded={};decoded={};stages=[]
    for role in ('echo','client','resources'):
        path=bank/(role+'-selected.json');original[role]=json.loads(path.read_text());sources[role]=source_record(role,path)
    # Source JSON parsing is NOT priced as mandatory live writer work.
    began=time.process_time_ns()
    for role in original:
        encoded[role]=encode(original[role],sources[role]);write(output/(role+'.journal'),encoded[role])
    stages.append(dict(name='encode-hash-serialize-write-close',cpu_ns=time.process_time_ns()-began))
    began=time.process_time_ns()
    for role in original:
        raw=(output/(role+'.journal')).read_bytes();decoded[role]=decode(raw,sources[role])
    stages.append(dict(name='read-wire-ref-decode-semantic-validation',cpu_ns=time.process_time_ns()-began))
    mandatory=sum(s['cpu_ns']for s in stages)
    save(root/'mandatory-subset.json',dict(cpu_ns=mandatory,stages=stages,
        source_dataset='actual three selected files from 52942029524, no new collection',
        belongs_to='chosen writer finish + required offline reader/format admission; a strict subset of A/sampler/callback/finish replacement',
        source_json_parse_and_regressions_excluded=True,whole_replacement_measured=False,
        historical_conditional_capacity_seconds=CAPACITY,
        measured_subset_exceeds_old_conditional_capacity=mandatory/1e9>CAPACITY,
        limitation='applies only to this implementation and source set with old remainder/window; not a new CPU gate and not transferable to N=17811 or AWG'))
    for role in original:
        if canonical(decoded[role])!=canonical(original[role]):raise RuntimeError('lossy tree reconstruction')
        save(root/'restored'/(role+'-selected.json'),decoded[role])
    extras=[]
    members=['timeout-binding/experiment/results/'+n for n in ('echo-verdict.json','client-verdict.json','workload-verdict.json','client-ready.json','write-begin.json')]
    members+=['timeout-binding/accounting.json','timeout-binding/result.json']
    for index,member in enumerate(members):
        path=source/member;value=json.loads(path.read_text());provenance=source_record('evidence',path,member)
        raw=encode(value,provenance);write(output/f'evidence-{index}.journal',raw)
        restored=decode((output/f'evidence-{index}.journal').read_bytes(),provenance)
        if canonical(restored)!=canonical(value):raise RuntimeError('outcome/accounting reconstruction changed')
        extras.append(dict(source=provenance,wire_bytes=len(raw),lossless=True,outside_mandatory_subset=True))
    save(root/'additional-outcomes.json',extras)
    save(root/'reference-controls.json',changed_reference(encoded['echo'],sources['echo']))
    save(root/'replay.json',replay(source,decoded))
    save(root/'scale.json',size_envelope(original['echo'],encoded['echo'],sources['echo'],source/'retained-regressions/experiment/historical/data/echo-summary.json'))
    save(root/'format-result.json',dict(lossless_roles=list(original),source=sources,
        wire_bytes={r:len(v)for r,v in encoded.items()},mandatory_subset_cpu_ns=mandatory,
        maximum_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        source_quality_admitted=False,full_scale_admitted=False,full_replacement_admitted=False,
        no_new_workload=True,source_observations_unchanged=True,not_awg_acceptance=True))


def controller(root):
    root.mkdir()
    archive(root/'source',ARTIFACT,SIZE,DIGEST,SOURCE_RUN)
    metadata=json.loads((root/'source/api.json').read_text())
    if metadata['workflow_run']['head_sha']!=SOURCE_SHA or metadata['workflow_run']['repository_id']!=1467580052:raise RuntimeError('source SHA/repository binding changed')
    archive(root/'source-terminal',18320522065,1309,'1d93d7f6f81b4fa0efe450e03283e6a78e37b2862166e74edc214916b1e945ff',SOURCE_RUN)
    result=waited([sys.executable,'-B',__file__,'worker',str(root)],root/'worker-wait4.json')
    if result['exit']:raise RuntimeError('journal worker failed; evidence retained')
    if result['maximum_rss_kib']>384*1024:raise RuntimeError('unchanged 384 MiB RSS ceiling exceeded')
    if not(root/'mandatory-subset.json').exists():raise RuntimeError('mandatory cost unavailable')


if __name__=='__main__':
    if sys.argv[1]=='worker':worker(Path(sys.argv[2]))
    elif sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        admission();root=Path(sys.argv[1]);root.mkdir(parents=True)
        result=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'controller-wait4.json')
        if result['exit']:raise SystemExit('immutable journal feasibility failed')
        child=json.loads((root/'experiment/worker-wait4.json').read_text())
        if result['cpu_ns']<child['cpu_ns']:raise SystemExit('nested wait4 CPU normalization invalid')
        if result['maximum_rss_kib']>384*1024:raise SystemExit('processing RSS ceiling exceeded')
        save(root/'process-cost.json',dict(full_inclusive_cpu_ns=result['cpu_ns'],worker_inclusive_cpu_ns=child['cpu_ns'],
            controller_exclusive_of_worker_ns=result['cpu_ns']-child['cpu_ns'],
            denominator=None,cpu_budget_admitted=False,
            boundary='external wait4 of processing controller includes worker once; outer launcher/GNU time separate',
            limitation='no fresh resource window is generated; do not use replay wall time as AWG denominator'))
