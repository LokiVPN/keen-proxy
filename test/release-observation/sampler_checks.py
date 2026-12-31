"""CI-only saved-data encoder comparison and own-socket phase contracts.

Only JSON-decoded acyclic data uses the candidate encoder. This experiment
changes no live observer. Exact wait4 encloses every experimental worker and
controller through exit; outer launch instrumentation is separately timed.
"""
import hashlib
import json
import os
from pathlib import Path
import resource
import socket
import statistics
import subprocess
import sys
import time
import threading
import urllib.request
import zipfile

from write_frontier import begin_write, classify

ARTIFACT=18298096234
SIZE=4397149
DIGEST='9059b8854a08208cb12db1b1f5b385178bf702d8a17fe7b3ec30aea0f36ccc6e'
LIMIT=16*1024**2


def save(path, value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,indent=2)+'\n')


def cpu():
    return time.process_time_ns()


def waited(argv, destination):
    """One direct process, no shell or unregistered descendants; full exit usage."""
    began=time.monotonic_ns()
    environment=dict(os.environ)
    if len(argv)>3 and argv[3]in('worker','boundary'):
        environment.pop('GITHUB_TOKEN',None)
    child=subprocess.Popen(argv,env=environment)
    identity=Path(f'/proc/{child.pid}/stat').read_text()
    pid,status,usage=os.wait4(child.pid,0)
    child.returncode=os.waitstatus_to_exitcode(status)
    row=dict(pid=pid,parent_pid=os.getpid(),identity_before=identity,started_ns=began,finished_ns=time.monotonic_ns(),
             status=status,exit=child.returncode,user_seconds=usage.ru_utime,
             system_seconds=usage.ru_stime,cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9))
    save(destination,row)
    return row


class SafeRedirect(urllib.request.HTTPRedirectHandler):
    """Never forward the API credential to a signed blob-storage destination."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected=super().redirect_request(req,fp,code,msg,headers,newurl)
        if redirected is not None:
            redirected.remove_header('Authorization')
        return redirected


def download(directory):
    directory.mkdir()
    repository=os.environ['GITHUB_REPOSITORY']
    request=urllib.request.Request(
        f'https://api.github.com/repos/{repository}/actions/artifacts/{ARTIFACT}/zip',
        headers={'Authorization':'Bearer '+os.environ['GITHUB_TOKEN'],
                 'Accept':'application/vnd.github+json','User-Agent':'isolated-sampler-contract'})
    with urllib.request.build_opener(SafeRedirect).open(request,timeout=60)as response:
        raw=response.read(SIZE+1)
    if len(raw)!=SIZE or hashlib.sha256(raw).hexdigest()!=DIGEST:
        raise RuntimeError('original artifact size/digest mismatch')
    archive=directory/'source.zip';archive.write_bytes(raw)
    names=['echo.jsonl','client.jsonl','resources.jsonl','echo-summary.json']
    with zipfile.ZipFile(archive)as z:
        if z.testzip()is not None:raise RuntimeError('original archive CRC failed')
        for name in names:
            item=z.getinfo(name)
            if item.file_size>LIMIT:raise RuntimeError('input exceeds original cap')
            data=z.read(name)
            if len(data)!=item.file_size:raise RuntimeError('short artifact member')
            (directory/name).write_bytes(data)
    return dict(id=ARTIFACT,bytes=SIZE,sha256=DIGEST,
                members={n:dict(bytes=(directory/n).stat().st_size,
                    sha256=hashlib.sha256((directory/n).read_bytes()).hexdigest())for n in names})


def replay(source, output, mode):
    """Encode every saved frame once; report phase CPU and the full process separately."""
    result={};encoder=json.JSONEncoder(separators=(',',':'),check_circular=mode=='original')
    for role in ('echo','client','resources'):
        start=cpu();frames=[json.loads(line)for line in(source/(role+'.jsonl')).read_text().splitlines()]
        decoded=cpu()-start;start=cpu();byte_count=0;digest=hashlib.sha256();intervals=[]
        # Hashing is verification, not part of encoder-only CPU. It remains
        # inside full-life CPU; all outputs stay bounded and unmodified.
        encoding=0;verify=0;classes={}
        for index,frame in enumerate(frames):
            tick=cpu();text=json.dumps(frame,separators=(',',':')) if mode=='original' else encoder.encode(frame)
            data=(text+'\n').encode();encoding+=cpu()-tick
            tick=cpu();byte_count+=len(data)
            if byte_count>LIMIT:raise RuntimeError('unchanged per-role trace cap exceeded')
            digest.update(data)
            if index:intervals.append(frame['at_ns']-frames[index-1]['at_ns'])
            for row in frame['rows']:
                value=row.get('write_attribution',{}).get('kind')
                if value:classes[value]=classes.get(value,0)+1
            verify+=cpu()-tick
        result[role]=dict(frames=len(frames),bytes=byte_count,sha256=digest.hexdigest(),
            intervals_sha256=hashlib.sha256(json.dumps(intervals).encode()).hexdigest(),
            classes=classes,min_interval_ns=min(intervals),max_interval_ns=max(intervals),
            first_at_ns=frames[0]['at_ns'],last_finished_ns=frames[-1]['finished_ns'],
            decode_cpu_ns=decoded,encode_cpu_ns=encoding,
            verify_cpu_ns=verify,encode_loop_cpu_ns=cpu()-start)
    if resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime or resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime:
        raise RuntimeError('replay worker unexpectedly reaped an unregistered child')
    save(output,dict(mode=mode,roles=result,acyclic_provenance='fresh json.loads of original ZIP members'))


def boundary(source, output, failure):
    """Real own TCP state transition; never changes an application fixture."""
    from observer import tcp_info
    records=[]
    with socket.socket()as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1)
        peer=socket.socket();peer.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4096)
        peer.connect(listener.getsockname());sender,_=listener.accept()
        with peer,sender:
            sender.setsockopt(socket.SOL_SOCKET,socket.SO_SNDBUF,4096)
            sender.settimeout(.5)
            data=b'x'*(131072 if failure else 8)
            first=tcp_info(sender);peer_first=tcp_info(peer)
            peer_identity=dict(local=list(peer.getsockname()),peer=list(peer.getpeername()),cookie=peer_first['cookie'])
            if sender.getsockname()!=peer.getpeername()or sender.getpeername()!=peer.getsockname():
                raise RuntimeError('two-sided endpoint identity mismatch')
            begin=begin_write(first,0,None,1,1,list(sender.getsockname()),list(sender.getpeername()),len(data),True)
            if not begin['complete']:raise RuntimeError('missing live initial anchor')
            status=0;error=None;pending=[];go=threading.Event()
            def probe():
                go.wait();time.sleep(.1)
                pending.append(dict(began_ns=time.monotonic_ns(),sender=tcp_info(sender),
                                    peer=tcp_info(peer),finished_ns=time.monotonic_ns()))
            thread=threading.Thread(target=probe) if failure else None
            if thread is not None:thread.start()
            operation_start=time.monotonic_ns();go.set()
            try:sender.sendall(data)
            except socket.timeout:status=7;error='TimeoutError'
            operation_end=time.monotonic_ns()
            if thread is not None:
                thread.join(2)
                if thread.is_alive()or len(pending)!=1 or not operation_start<pending[0]['began_ns']<=pending[0]['finished_ns']<operation_end:
                    raise RuntimeError('pending probe missed the actual operation window')
            after=tcp_info(sender);peer_after=tcp_info(peer)
            identity=dict(cid=1,op=1,local=begin['local'],peer=begin['peer'],stable=True)
            live=classify(begin,after,**identity)
            peer.shutdown(socket.SHUT_WR)
            if sender.recv(1)!=b'':raise RuntimeError('peer EOF not observed')
            closed=tcp_info(sender);peer_closed=tcp_info(peer);rejected=classify(begin,closed,**identity)
            pending_attribution=classify(begin,pending[0]['sender'],**identity) if pending else None
            if pending_attribution is not None and pending_attribution['kind']=='insufficient-data':
                raise RuntimeError('live pending operation lacks attributable data')
            if closed['state']not in(7,8)or rejected['kind']!='insufficient-data':
                raise RuntimeError('closing socket admitted as active evidence')
            sender.shutdown(socket.SHUT_WR)
            peer.settimeout(2);received=0
            while True:
                chunk=peer.recv(65536)
                if not chunk:break
                if chunk!=b'x'*len(chunk):raise RuntimeError('byte sequence mismatch')
                received+=len(chunk)
            if status!=(7 if failure else 0):raise RuntimeError('original controlled status changed')
            bounds=live.get('accepted_bounds')
            if bounds is None or not bounds[0]<=received<=bounds[1]:
                raise RuntimeError('partial acceptance does not match received prefix')
            if after['cookie']!=first['cookie']or closed['cookie']!=first['cookie']:
                raise RuntimeError('socket identity changed')
            negatives={}
            for change in ({'op':2},{'cid':2},{'stable':False}):
                args=dict(identity);args.update(change)
                negatives[str(change)]=classify(begin,after,**args)['kind']
                if negatives[str(change)]!='insufficient-data':
                    raise RuntimeError('unstable or different operation admitted')
            for state,following in ((7,7),(8,8),(1,8)):
                label=f'kernel-state-{state}/{following}'
                negatives[label]=classify(begin,dict(after,state=state,state_after=following),**identity)['kind']
                if negatives[label]!='insufficient-data':raise RuntimeError('closed or racing state admitted')
            wrong=dict(after,cookie=after['cookie']+1)
            if classify(begin,wrong,**identity)['kind']!='insufficient-data':raise RuntimeError('reused cookie admitted')
            if classify({},after,**identity)['kind']!='insufficient-data':raise RuntimeError('missing begin admitted')
            if peer_first['cookie']!=peer_after['cookie']or peer_after['cookie']!=peer_closed['cookie']:
                raise RuntimeError('peer socket identity changed')
            records.append(dict(begin=begin,first=first,after=after,closing=closed,
                peer_identity=peer_identity,peer_first=peer_first,peer_after=peer_after,peer_closing=peer_closed,
                pending=pending,pending_attribution=pending_attribution,negative_cases=negatives,
                live=live,closed=rejected,received=received,original_exit=status,error=error,
                operation_start_ns=operation_start,operation_end_ns=operation_end,
                after_close_probe_ns=time.monotonic_ns()))
    # Existing deterministic brackets test an ACK race not reliably forced by a live socket.
    race_first=dict(state=1,state_after=1,cookie=42,bytes_acked=390,ack_upper=410,send_q=500,
                    snapshot_begin_ns=10,snapshot_end_ns=11)
    race=begin_write(race_first,800,100,7,3,[],[],1000,True)
    race_after=dict(race_first,bytes_acked=890,ack_upper=910,send_q=250,snapshot_begin_ns=20,snapshot_end_ns=21)
    ambiguous=classify(race,race_after,7,3,[],[],True)
    if ambiguous['kind']!='insufficient-data'or ambiguous['accepted_bounds']!=[240,260]:
        raise RuntimeError('ACK race promoted to precise evidence')
    save(output,dict(records=records,forced_race=ambiguous,
        limitation='controlled state transition and forced race, not AWG or historical failure'))
    return status


def origins(source):
    summary=json.loads((source/'echo-summary.json').read_text());bad=[]
    for row in summary['connections']:
        frontier=row['write_frontier']
        if frontier['complete']:continue
        before=row['begin_tcp']
        anchor=row['write_anchor']
        if before['cookie']!=anchor['tcp']['cookie']or before['cookie']!=frontier['cookie']:
            raise RuntimeError('historical socket identity changed')
        if before['state']not in(7,8)or before['state_after']!=before['state']:
            raise RuntimeError('unexplained historical frontier omission')
        bad.append(dict(cid=row['cid'],stream=row['stream'],latest_op=row['op'],
            last_write_op=frontier['op'],same_operation=row['op']==frontier['op'],
            state=before['state'],cookie=before['cookie'],prior=frontier['prior_completed_bytes'],
            latest_action=row['action'],latest_begin_ns=row['begin_ns'],
            last_completed_write=row.get('last_completed_write'),
            ack_bounds=[before['bytes_acked'],before['ack_upper']],send_q=before['send_q'],
            counter_sum_bounds=[before['bytes_acked']+before['send_q'],before['ack_upper']+before['send_q']],
            expected_frontier_if_open=frontier['origin']+frontier['prior_completed_bytes'],
            snapshot_begin_ns=before['snapshot_begin_ns'],snapshot_end_ns=before['snapshot_end_ns'],
            admission=False,reason='closing last write; never replaced by previous accepted operation'))
    if len(bad)!=14:raise RuntimeError('historical 14 omissions not reproduced')
    return bad


def controller(directory):
    directory.mkdir(parents=True,exist_ok=True);private=directory.parent/'sampler-private'
    integrity=download(private);save(directory/'input-integrity.json',integrity)
    save(directory/'historical-closing.json',origins(private))
    receipts=[];pairs=[];here=str(Path(__file__).resolve())
    for pair in range(5):
        order=('original','candidate')if pair%2==0 else('candidate','original');values={};full={}
        for mode in order:
            output=directory/f'{pair}-{mode}.json'
            receipt=waited([sys.executable,'-B',here,'worker',str(private),str(output),mode],directory/f'{pair}-{mode}-wait4.json')
            receipts.append(receipt);full[mode]=receipt['cpu_ns']
            if receipt['exit']!=0:raise RuntimeError('replay worker failed')
            values[mode]=json.loads(output.read_text())
        for role in ('echo','client','resources'):
            if values['original']['roles'][role]['sha256']!=integrity['members'][role+'.jsonl']['sha256']:
                raise RuntimeError('original replay changed a source byte')
            for key in ('frames','bytes','sha256','intervals_sha256','classes'):
                if values['original']['roles'][role][key]!=values['candidate']['roles'][role][key]:
                    raise RuntimeError('candidate changed mandatory sampler data or conclusions')
        original=sum(v['encode_cpu_ns']for v in values['original']['roles'].values())
        candidate=sum(v['encode_cpu_ns']for v in values['candidate']['roles'].values())
        pairs.append(dict(pair=pair,order=order,original_ns=original,candidate_ns=candidate,
                          encoder_saving_ns=original-candidate,original_full_ns=full['original'],
                          candidate_full_ns=full['candidate'],full_saving_ns=full['original']-full['candidate']))
    for mode,expected in (('normal',0),('failed',7)):
        receipt=waited([sys.executable,'-B',here,'boundary',str(private),str(directory/(mode+'.json')),mode],directory/(mode+'-wait4.json'))
        receipts.append(receipt)
        if receipt['exit']!=expected:raise RuntimeError('boundary status changed or contract failed')
    if len(receipts)!=12 or len({r['pid']for r in receipts})!=12:
        raise RuntimeError('missing or duplicate experimental PID receipt')
    deltas=[x['encoder_saving_ns']for x in pairs]
    save(directory/'comparison.json',dict(pairs=pairs,median_encoder_saving_ns=statistics.median(deltas),
         minimum_encoder_saving_ns=min(deltas),target_ns=408284000,
         every_pair_meets_target=min(deltas)>=408284000 and min(x['full_saving_ns']for x in pairs)>=408284000,
         median_full_saving_ns=statistics.median(x['full_saving_ns']for x in pairs),
         child_cpu_ns=sum(r['cpu_ns']for r in receipts),children=receipts,
         complete=True,limitation='one complete saved-data volume per variant; not loaded AWG cost or 5% acceptance'))


if __name__=='__main__':
    if sys.argv[1]=='worker':
        replay(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])
    elif sys.argv[1]=='boundary':
        raise SystemExit(boundary(Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4]=='failed'))
    elif sys.argv[1]=='controller':
        controller(Path(sys.argv[2]))
    else:
        if (os.environ.get('GITHUB_ACTIONS')!='true' or
                os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted' or
                os.environ.get('GITHUB_REPOSITORY_ID')!='1467580052' or
                os.environ.get('GITHUB_REF')!='refs/heads/chore/awg-amd64-observation'):
            raise SystemExit('isolated GitHub-hosted diagnostic CI only')
        directory=Path(sys.argv[1]).resolve();directory.mkdir(parents=True)
        receipt=waited([sys.executable,'-B',__file__,'controller',str(directory/'results')],directory/'controller-wait4.json')
        if receipt['exit']!=0:raise SystemExit('sampler/phase contract failed; retain partial receipts')
        result=json.loads((directory/'results/comparison.json').read_text())
        residual=receipt['cpu_ns']-result['child_cpu_ns']
        if residual<0:raise RuntimeError('double-counted child CPU or missing usage')
        launcher_usage=resource.getrusage(resource.RUSAGE_SELF)
        save(directory/'full-cpu.json',dict(external_launcher_pid=os.getpid(),
            launcher_self_before_final_seconds=[launcher_usage.ru_utime,launcher_usage.ru_stime],
            outer_precision='GNU time complete inclusive exit usage, reported to 0.01 seconds; do not sum with inner total',
            controller_inclusive_ns=receipt['cpu_ns'],
            child_subsets_ns=result['child_cpu_ns'],controller_self_ns=residual,
            total_ns=receipt['cpu_ns'],complete=True,
            boundary='exact wait4 through experimental controller and all 12 children exit; external launcher measured separately'))
