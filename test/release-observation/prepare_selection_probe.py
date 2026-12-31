"""Real run_awg CLI preparation and saved-data quality; workload is forbidden."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.request
import zipfile

from common import admission,save
from observation_quality import observation_quality,selected_coverage,load_selected
from sampler_checks import SafeRedirect,waited


def archive(root,aid,size,digest,run):
    url=f"https://api.github.com/repos/{os.environ['GITHUB_REPOSITORY']}/actions/artifacts/{aid}"
    opener=urllib.request.build_opener(SafeRedirect)
    headers={'Authorization':'Bearer '+os.environ['GITHUB_TOKEN'],'User-Agent':'prepare-only-selection'}
    with opener.open(urllib.request.Request(url,headers=headers),timeout=60)as response:metadata=json.load(response)
    if metadata['workflow_run']['id']!=run or metadata['size_in_bytes']!=size or metadata['digest']!='sha256:'+digest:raise RuntimeError('source archive binding changed')
    with opener.open(urllib.request.Request(url+'/zip',headers=headers),timeout=60)as response:raw=response.read(size+1)
    if len(raw)!=size or hashlib.sha256(raw).hexdigest()!=digest:raise RuntimeError('source archive integrity changed')
    root.mkdir();path=root/'original.zip';path.write_bytes(raw);save(root/'api.json',metadata)
    with zipfile.ZipFile(path)as z:
        if z.testzip()is not None:raise RuntimeError('archive CRC failure')
        for info in z.infolist():
            if Path(info.filename).is_absolute()or '..'in Path(info.filename).parts or info.file_size>16*1024**2 or (info.external_attr>>16)&0o170000==0o120000:raise RuntimeError('unsafe archive member')
        z.extractall(root/'data')
    return root/'data'


def invalidate_identity(values):
    """Mutate one recorded identity, retaining legitimate empty startup samples."""
    for proof in values['resources']['proof']:
        for identity in proof['identities']:
            identity['complete']=False
            return dict(sample_at_ns=proof['sample_at_ns'],pid=identity['pid'],tid=identity['tid'])
    raise RuntimeError('no identity available for the missing-data control')


def controller(root):
    root.mkdir();entry=str(Path(__file__).with_name('run_awg.py').resolve())
    os.environ['KEENPROXY_NO_LOAD']='1'
    for name,flags in [('default',[]),('selected',['--collector','selected'])]:
        receipt=waited([sys.executable,'-B',entry,'--work',str(root/name),'--prepare-only',*flags],root/(name+'-wait4.json'))
        if receipt['exit']!=0:raise RuntimeError('real preparation entry failed')
        value=json.loads((root/name/'evidence/preparation.json').read_text())
        if value['workload_started']or value['collector']!=('original'if name=='default'else'selected'):raise RuntimeError('wrong selection or workload entered')
    denied=waited([sys.executable,'-B',entry,'--work',str(root/'forbidden')],root/'forbidden-wait4.json')
    if denied['exit']==0 or (root/'forbidden').exists():raise RuntimeError('hard stop bypassed')
    fixture=root/'selected/source/test/memory'
    (fixture/'selected_adapter.py').write_text((fixture/'selected_adapter.py').read_text()+'\n# tampered replay control\n')
    with (root/'tamper.log').open('w')as log:
        # Only import the already prepared module, never start a role or socket.
        pid=subprocess.Popen([sys.executable,'-B','-c','import ci_observer'],cwd=fixture,stdout=log,stderr=subprocess.STDOUT)
        child,status,usage=os.wait4(pid.pid,0);pid.returncode=os.waitstatus_to_exitcode(status)
    save(root/'tamper-wait4.json',dict(pid=child,status=status,user=usage.ru_utime,system=usage.ru_stime))
    if pid.returncode==0:raise RuntimeError('tampered prepared code silently admitted')
    old=archive(root/'historical',18298096234,4397149,'9059b8854a08208cb12db1b1f5b385178bf702d8a17fe7b3ec30aea0f36ccc6e',52887436523)
    summaries={role:json.loads((old/(role+'-summary.json')).read_text())for role in ('echo','client','resources')}
    frames=[json.loads(l)for l in(old/'resources.jsonl').read_text().splitlines()]
    accounting=json.loads((old/'cpu-accounting.json').read_text())
    historical=observation_quality(summaries,frames,accounting)
    count=sum(row['write_frontier']['complete']for row in summaries['echo']['connections'])
    if count!=18 or historical['frontier_coverage']or historical['quality']:raise RuntimeError('historical incomplete coverage admitted')
    stored=archive(root/'selected-source',18315398098,611837,'06b6558678c2e28f2701c123410f7b427f5aca6f8413cadff2d8ed68a35877c6',52930855898)
    exp=stored/'host-prefix-nosite/experiment';checks={};full_checks={}
    for name in ('ab-baseline','ab-nosite','ba-nosite','ba-baseline'):
        bank=exp/name/'cases/drain/results/observer'
        values=load_selected(bank)
        checks[name]=selected_coverage(values)
        if checks[name]!=(name=='ba-baseline'):raise RuntimeError('saved identity admission changed')
        current_summaries={r:json.loads((bank/(r+'-summary.json')).read_text())for r in values}
        current_frames=[json.loads(l)for l in(bank/'resources.jsonl').read_text().splitlines()]
        current_account=json.loads((bank.parent.parent/'accounting.json').read_text())
        full_checks[name]=observation_quality(current_summaries,current_frames,current_account,'selected',values)
        if full_checks[name]['quality']:raise RuntimeError('failed saved full observation admitted')
    # Derived adversarial copies are never labelled new live observations.
    bank=exp/'ba-baseline/cases/drain/results/observer'
    good=load_selected(bank)
    missing_target=None
    for kind in ('operation','cookie','closed','unstable','foreign','missing','gap','close','time'):
        values=copy.deepcopy(good);active=values['echo']['last_active']['0']
        if kind=='operation':active['op']-=1
        elif kind=='cookie':active['tcp']['cookie']+=1
        elif kind=='closed':active['tcp']['state']=7
        elif kind=='unstable':active['eligible']=False
        elif kind=='foreign':active['peer']=['127.0.0.1',1]
        elif kind=='missing':missing_target=invalidate_identity(values)
        elif kind=='gap':values['resources']['proof'].pop()
        elif kind=='close':values['echo']['events'][-1]['eligible']=True
        else:active['tcp']['snapshot_end_ns']=active['at_ns']+1
        if selected_coverage(values):raise RuntimeError('derived negative control admitted: '+kind)
    save(root/'replay.json',dict(historical=historical,final_frontiers=count,saved_selected_identity=checks,saved_full_quality=full_checks,
        missing_control_target=missing_target,derived_controls=['operation','cookie','closed','unstable','foreign','missing','gap','close','time'],
        workload_started=False,not_awg_acceptance=True,
        limitation='saved real records and derived controls; no new live timeout, registration or loaded CPU measurement; sequential captures remain sequential'))


if __name__=='__main__':
    if sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        admission();root=Path(sys.argv[1]);root.mkdir(parents=True)
        receipt=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'controller-wait4.json')
        if receipt['exit']!=0:raise SystemExit('prepare-only selection verification failed')
