"""Replay one authenticated original artifact; never run a workload or build."""
import collections
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path,PurePosixPath
import re
import resource
import stat
import subprocess
import sys
import zipfile
import zlib

import consume
from test_consume import inputs,journal

SOURCE='6c52e7e18249f5af9bce028cf55bc4f546c4c1bd'
INPUT_SHA='ad19fc3d5d637ed73f776d301906955dea7b65c1'
PREVIOUS='3c6c3ffa150d032c0d4896404ce5246981df19e6'
RUN=53333349055
ARTIFACT=18479837070
SIZE=2897736
DIGEST='22488d8e309705ee4bed02d709c1161e3ffd14a6e1275c035aeb04013b7748d0'
ROOT=Path(__file__).resolve().parents[2]


def require(value,message):
    if not value:raise RuntimeError(message)


def git(*args):return subprocess.check_output(['git','-C',str(ROOT),*args])


def publisher():
    text=git('show',SOURCE+':tools/bootstrap.sh').decode()
    names=re.findall(r'^releases=https://github\.com/([A-Za-z0-9_.-]+/keen-proxy)/releases$',text,re.MULTILINE)
    require(len(names)==1,'canonical publisher unavailable')
    return names[0]


def admission():
    require(os.environ.get('GITHUB_ACTIONS')=='true'and os.environ.get('RUNNER_ENVIRONMENT')=='github-hosted','hosted CI only')
    require(ROOT==Path(os.environ['GITHUB_WORKSPACE']).resolve(),'checkout binding changed')
    require(os.environ.get('GITHUB_REPOSITORY')==publisher()and os.environ.get('GITHUB_REPOSITORY_ID')=='1467580052','wrong repository')
    require(os.environ.get('GITHUB_REF')=='refs/heads/test/awg-preerror-state'and os.environ.get('GITHUB_EVENT_NAME')=='push'and os.environ.get('GITHUB_RUN_ATTEMPT')=='1','wrong branch, event or attempt')
    sha=os.environ['GITHUB_SHA'];event=json.loads(Path(os.environ['GITHUB_EVENT_PATH']).read_text())
    require(git('rev-list','--parents','-1','HEAD').decode().split()==[sha,PREVIOUS],'wrong direct predecessor')
    require(event.get('before')==PREVIOUS and event.get('after')==sha and event.get('created')is False and event.get('forced')is False and event.get('deleted')is False,'wrong successor event')
    require(not git('status','--porcelain'),'dirty checkout')
    allowed={'test/preerror/'+name for name in ('replay_overflow.py','bounded_journal.py','native.py','consume.py','prepare.py','run.py','endpoint.go.in','test_bounded.py','test_native.py','pe_writer_test.go.txt','verify_journals.py','README.md')}|{'.github/workflows/preerror-state.yml'}
    changes=set(git('diff','--name-only',PREVIOUS,sha).decode().splitlines())
    require(changes and changes<=allowed,'outside saved-data correction')


def api(path):
    return subprocess.check_output(['gh','api','--hostname','github.com','repos/'+publisher()+'/'+path])


def rejection(function,rows):
    try:function(rows)
    except (ValueError,KeyError,TypeError)as exc:return str(exc)
    raise AssertionError('incomplete or mutated journal was accepted')


def main(destination):
    admission();destination.mkdir()
    metadata=json.loads(api('actions/artifacts/'+str(ARTIFACT)))
    run=json.loads(api('actions/runs/'+str(RUN)+'/attempts/1'))
    require(run['repository']['id']==1467580052 and run['head_sha']==INPUT_SHA and run['run_attempt']==1 and run['status']=='completed','source run binding mismatch')
    w=metadata['workflow_run']
    require(w['id']==RUN and w['head_sha']==INPUT_SHA and w['repository_id']==w['head_repository_id']==1467580052 and w['head_branch']=='test/awg-preerror-state','artifact source binding mismatch')
    require(metadata['id']==ARTIFACT and metadata['name']=='preerror-diagnostic-53333349055-1'and not metadata['expired'],'artifact identity changed')
    require(metadata['size_in_bytes']==SIZE and metadata['digest']=='sha256:'+DIGEST,'source metadata size/digest mismatch')
    raw=api('actions/artifacts/'+str(ARTIFACT)+'/zip')
    require(len(raw)==metadata['size_in_bytes']==SIZE and hashlib.sha256(raw).hexdigest()==DIGEST and metadata['digest']=='sha256:'+DIGEST,'original ZIP integrity mismatch')
    original=destination/(metadata['name']+'.zip');original.write_bytes(raw)
    (destination/'artifact-metadata.json').write_text(json.dumps(metadata,indent=2)+'\n')
    (destination/'source-run.json').write_text(json.dumps(run,indent=2)+'\n')
    records={};manifest=[];seen=set();total=0
    needed={'runtime/preerror-client.jsonl','runtime/preerror-echo.jsonl','runtime/preerror-fixture.jsonl',
            'runtime/preerror-keenproxy/gvisor.jsonl','runtime/preerror-sbserver/gvisor.jsonl','result.json'}
    with zipfile.ZipFile(original)as z:
        for info in z.infolist():
            name=PurePosixPath(info.filename)
            require(not name.is_absolute()and '..'not in name.parts and '\\'not in info.filename and info.filename not in seen and not stat.S_ISLNK(info.external_attr>>16),'unsafe archive member')
            seen.add(info.filename);total+=info.file_size
            require(info.file_size<=16*1024*1024 and total<=320*1024*1024,'archive size cap')
            data=z.read(info)
            require(len(data)==info.file_size and zlib.crc32(data)&0xffffffff==info.CRC,'member CRC or size mismatch')
            manifest.append({'name':info.filename,'bytes':len(data),'crc32':format(info.CRC,'08x'),'sha256':hashlib.sha256(data).hexdigest()})
            if info.filename in needed:
                require(data.endswith(b'\n'),'source member tail incomplete')
                records[info.filename]=[json.loads(s)for s in data.splitlines()]if info.filename.endswith('.jsonl')else json.loads(data)
    require(needed<=records.keys(),'required original members missing')
    (destination/'member-integrity.json').write_text(json.dumps(manifest,indent=2)+'\n')
    # Import exactly the frozen consumer only after authenticating all inputs.
    before_bytes=git('show',INPUT_SHA+':test/preerror/consume.py')
    private=destination.parent/('before-consumer-'+os.environ['GITHUB_RUN_ID']+'.py')
    with private.open('xb')as f:f.write(before_bytes)
    spec=importlib.util.spec_from_file_location('frozen_before_consumer',private)
    before=importlib.util.module_from_spec(spec);spec.loader.exec_module(before)
    results={};cases=[]
    for role in ('client','echo'):
        rows=records['runtime/preerror-'+role+'.jsonl']
        old=rejection(before.native,rows);new=rejection(consume.native,rows)
        require(old=='foreign run identity'and new=='producer journal overflow','before/after rejection mismatch')
        index=next(i for i,row in enumerate(rows)if row.get('kind')=='overflow')
        require(set(rows[index])=={'kind','seq'},'source marker contract changed')
        begins={(x['connection'],x['operation'])for x in rows if x.get('kind')=='begin'}
        outcomes={(x['connection'],x['operation'])for x in rows if x.get('kind')=='outcome'}
        results[role]={'before':old,'after':new,'full_admitted':False,'marker_index':index,
                       'marker':rows[index],'retained_begins':len(begins),'retained_outcomes':len(outcomes),
                       'pending_intents':len(begins-outcomes),'open_count':sum(x.get('kind')=='open'for x in rows),
                       'close_count':sum(x.get('kind')=='close'for x in rows),'terminal_present':any(x.get('kind')=='terminal'for x in rows),
                       'accounted_prefix_bytes':sum(len(json.dumps(x))+1 for x in rows[:index]),
                       'written_prefix_bytes':sum(len(json.dumps(x,separators=(',',':')))+1 for x in rows[:index])}
        mutations=[]
        for label,marker in [('missing_seq',{'kind':'overflow'}),('bool_seq',{'kind':'overflow','seq':True}),
                             ('wrong_seq',dict(rows[index],seq=rows[index]['seq']+1)),
                             ('extra_field',dict(rows[index],extra=0)),
                             ('added_run_id',dict(rows[index],run_id=rows[0]['run_id'])),
                             ('wrong_kind',dict(rows[index],kind='overfl0w'))]:
            changed=list(rows);changed[index]=marker;mutations.append((label,changed))
        for label,value in [('foreign_data','f'*64),('missing_data_id',None)]:
            changed=list(rows);changed[1]=dict(rows[1],run_id=value);mutations.append((label,changed))
        changed=list(rows);changed.insert(index,copy.copy(rows[index]));mutations.append(('duplicate_control',changed))
        changed=list(rows);changed.pop(5);mutations.append(('missing_middle',changed))
        changed=list(rows);changed.pop(index);mutations.append(('missing_control_no_restored_tail',changed))
        for label,changed in mutations:
            message=rejection(consume.native,changed)
            if label in ('foreign_data','missing_data_id'):require(message=='foreign run identity','overflow masked foreign ordinary data')
            cases.append({'role':role,'mutation':label,'rejected':True,'reason':message})
    # Positive controls are explicit: complete synthetic native data, and the
    # complete REAL fixture identity / both original Go snapshot datasets.
    require(len(before.native(journal())['connections'])==len(consume.native(journal())['connections'])==32,'complete native positive changed')
    require(before.association(*inputs())['association_verified']and consume.association(*inputs())['association_verified'],'complete synthetic association failed')
    fixture=records['runtime/preerror-fixture.jsonl'];consume.validate_run_records(fixture)
    bindings={r['role']:r for r in fixture if r.get('kind')=='go_binding'}
    # Preserve the original state validator's decisions, including invalid
    # signed queue values. Do not normalize a real negative into a positive.
    real_go={}
    for role in ('keenproxy','sbserver'):
        frames=records['runtime/preerror-'+role+'/gvisor.jsonl'];binding=bindings[role]
        outcomes=[]
        for module in (before,consume):
            try:outcomes.append({'accepted':True,'generations':len(module.gvisor(frames,binding))})
            except ValueError as exc:outcomes.append({'accepted':False,'reason':str(exc)})
        require(outcomes[0]==outcomes[1],'unrelated gVisor decision changed')
        invalid=[]
        for frame in frames:
            for row in frame['rows']:
                if row['Stream']<0:continue
                for key in ('RcvNxt','RcvAcc','SndUna','SndNxt','SendUsed','RecvUsed'):
                    if type(row.get(key))is not int or row[key]<0:
                        invalid.append({'frame_seq':frame['seq'],'endpoint':row['Endpoint'],'stream':row['Stream'],'field':key,'value':row.get(key)})
        real_go[role]={'before':outcomes[0],'after':outcomes[1],'invalid_field_count':len(invalid),'first_invalid_fields':invalid[:3]}
    require(real_go['sbserver']['after']=={'accepted':True,'generations':32},'full real helper positive failed')
    require(not real_go['keenproxy']['after']['accepted']and real_go['keenproxy']['after']['reason']=='missing gVisor state','original daemon refusal changed')
    from bounded_journal import Writer
    import io
    written_prefixes={}
    for role in ('client','echo'):
        rows=records['runtime/preerror-'+role+'.jsonl']
        prefix=rows[:next(i for i,row in enumerate(rows)if row.get('kind')=='overflow')]
        stream,history=io.BytesIO(),io.BytesIO()
        writer=Writer(stream,history,prefix[0]['run_id'],role)
        for row in prefix:writer.append(row)
        try:writer.finish()
        except ValueError as exc:require(str(exc)=='missing terminal record','source tail refusal changed')
        else:raise AssertionError('missing original completion was invented')
        written_prefixes[role]={'source_prefix_rows':len(prefix),'exact_stream_bytes':len(stream.getvalue()),'history_retained_encoded_bytes':writer.ring_bytes,'history_samples':len(writer.ring),'sample_evictions':writer.evicted,'new_stream_lost':writer.lost,'metadata_lost':writer.metadata_lost,'missing_original_terminal_rejected':True,'original_missing_tail_not_reconstructed':True}
    source=records['result.json'];require(source['stress_runs']==1 and source['original_stress_exit']==0,'original workload result changed')
    require(hashlib.sha256(original.read_bytes()).hexdigest()==DIGEST,'original bytes changed during replay')
    report={'input_id':ARTIFACT,'input_sha256':DIGEST,'source_sha':INPUT_SHA,'head':os.environ['GITHUB_SHA'],
            'before_consumer_sha256':hashlib.sha256(before_bytes).hexdigest(),'journals':results,'mutations':cases,'actual_prefix_writer_replay':written_prefixes,
            'complete_native_positive':'synthetic 32-stream contract data; no original tail invented',
            'unchanged_real_go_decisions':real_go,'complete_real_fixture_identity_rows':len(fixture),
            'original_stress_exit':source['original_stress_exit'],'original_stress_runs':source['stress_runs'],
            'new_stress_runs':0,'new_daemon_executions':0,'full_original_native_coverage':False,
            'global_cpu_admitted':False,'original_timeout_cause_resolved':False,
            'replay_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}
    (destination/'result.json').write_text(json.dumps(report,indent=2)+'\n')
    print('Saved-data before/after and '+str(len(cases))+' rejection mutations passed; full original admission remains false.')


if __name__=='__main__':main(Path(sys.argv[1]).resolve())
