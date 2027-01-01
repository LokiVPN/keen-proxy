"""Measure the native inline ownership handoff in a stopped selected driver.

Only own diagnostic records are produced. No make, application, networking
workload or extracted ownership helper is executed by this mode.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import time

MODE='selected-native-handoff-only-v1'
KINDS=('diagnostic-results-producer','evidence-handoff')
IMAGE_BASE='debian:bookworm-slim'


def require(value, reason):
    if not value:raise RuntimeError(reason)


def save(path, value):
    raw=(json.dumps(value,indent=2)+'\n').encode()
    require(len(raw)<=2*1024**2,'native handoff JSON over cap')
    path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_name(path.name+'.tmp');temporary.write_bytes(raw);temporary.replace(path)


def read(path):return json.loads(path.read_text())
def digest(raw):return hashlib.sha256(raw).hexdigest()


def query(*args):
    return subprocess.check_output(args,text=True).strip()


def own_root(root):
    """Refuse links or paths outside this ephemeral runner's private scratch."""
    base=Path(os.environ['RUNNER_TEMP']).resolve()
    require(root.is_absolute()and root==root.resolve()and root.is_relative_to(base)and root!=base,
            'native diagnostic root outside owned runner scratch')
    if root.exists():require(root.stat().st_uid==os.getuid(),'native diagnostic root owner changed')


def prepare_image(root):
    """Keep ordinary image preparation separate from the measured invocation."""
    from common import SOURCE
    own_root(root);root.mkdir(parents=True)
    frozen=subprocess.check_output(['git','show',SOURCE+':test/memory/Dockerfile'])
    require(Path('test/memory/Dockerfile').read_bytes()==frozen,'native image recipe changed')
    owner='native-handoff-'+os.environ['GITHUB_RUN_ID']+'-'+os.environ['GITHUB_RUN_ATTEMPT']
    image=owner
    existing=subprocess.run(['docker','image','inspect',image],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    require(existing.returncode!=0,'native preparation image collision')
    require(not query('docker','image','ls','--filter','reference='+image+':latest','--format','{{.ID}}'),
            'native preparation image absence unconfirmed')
    local=subprocess.run(['docker','image','inspect',IMAGE_BASE],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    with(root/'base-pull.log').open('w')as log:
        if local.returncode:
            subprocess.run(['docker','pull',IMAGE_BASE],stdout=log,stderr=subprocess.STDOUT,check=True)
    base=json.loads(query('docker','image','inspect',IMAGE_BASE))[0]
    require(base['Os']=='linux'and base['Architecture']=='amd64','native base platform changed')
    digests=base.get('RepoDigests',[])
    pinned=[v for v in digests if v.startswith('debian@sha256:')and len(v)==len('debian@sha256:')+64]
    require(len(pinned)==1,'native base digest unavailable or ambiguous')
    require(frozen.startswith(('FROM '+IMAGE_BASE+'\n').encode()),'native base recipe changed')
    recipe=frozen.replace(('FROM '+IMAGE_BASE+'\n').encode(),('FROM '+pinned[0]+'\n').encode(),1)
    dockerfile=root/'Dockerfile';dockerfile.write_bytes(recipe)
    save(root/'base.json',dict(requested=IMAGE_BASE,id=base['Id'],digests=digests,platform='linux/amd64',
         original_recipe_sha256=digest(frozen),pinned_recipe_sha256=digest(recipe),source=SOURCE,
         ordinary_ci_preparation=True,measurement_started=False))
    save(root/'image-owned.json',dict(image=image,owner=owner,creation_attempted=True))
    with(root/'image-build.log').open('w')as log:
        subprocess.run(['docker','build','--pull=false','--label','keenproxy.memory.owner='+owner,'-t',image,
             '-f',str(dockerfile.resolve()),'test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
    meta=json.loads(query('docker','image','inspect',image))[0]
    require(meta['Config']['Labels'].get('keenproxy.memory.owner')==owner and
            meta['Os']=='linux'and meta['Architecture']=='amd64','native prepared image owner changed')
    save(root/'image.json',dict(image=image,id=meta['Id'],owner=owner,base=pinned[0],source=SOURCE,
         recipe_sha256=digest(frozen),phase='ordinary-ci-preparation',run_id=os.environ['GITHUB_RUN_ID'],
         attempt=os.environ['GITHUB_RUN_ATTEMPT'],sha=os.environ['GITHUB_SHA']))


def prepared_image(path):
    """Use only this run's owned immutable image, with no pull during measurement."""
    from common import SOURCE
    value=read(path)
    require(value['source']==SOURCE and value['run_id']==os.environ['GITHUB_RUN_ID']and
            value['attempt']==os.environ['GITHUB_RUN_ATTEMPT']and value['sha']==os.environ['GITHUB_SHA']and
            value['phase']=='ordinary-ci-preparation'and value['owner']==value['image']==
            'native-handoff-'+value['run_id']+'-'+value['attempt'],'native prepared image provenance changed')
    meta=json.loads(query('docker','image','inspect',value['id']))[0]
    require(meta['Id']==value['id']and meta['Config']['Labels'].get('keenproxy.memory.owner')==value['owner']and
            meta['Os']=='linux'and meta['Architecture']=='amd64','native prepared image identity changed')
    require(value['recipe_sha256']==digest(subprocess.check_output(['git','show',SOURCE+':test/memory/Dockerfile'])),
            'native prepared image recipe changed')
    return value


def cleanup_image(root):
    """Remove only the image registered by this run's preparation phase."""
    own_root(root)
    if not(root/'image-owned.json').is_file():return
    registered=read(root/'image-owned.json');expected='native-handoff-'+os.environ['GITHUB_RUN_ID']+'-'+os.environ['GITHUB_RUN_ATTEMPT']
    require(registered['image']==registered['owner']==expected,'native cleanup image registration changed')
    ids=query('docker','image','ls','--filter','reference='+expected+':latest','--format','{{.ID}}').splitlines()
    if ids:
        require(len(ids)==1,'native cleanup image ambiguous')
        meta=json.loads(query('docker','image','inspect',expected))[0]
        require(meta['Config']['Labels'].get('keenproxy.memory.owner')==expected,'native cleanup foreign image')
        if(root/'image.json').is_file():require(meta['Id']==read(root/'image.json')['id'],'native cleanup image retagged')
        subprocess.run(['docker','image','rm',expected],check=True)
    require(not query('docker','image','ls','--filter','reference='+expected+':latest','--format','{{.ID}}'),
            'native prepared image removal unconfirmed')
    save(root/'image-cleanup.json',dict(owner=expected,removed_or_confirmed_absent=True,ordinary_ci_preparation=True))


def wait_file(path, control, seconds=15):
    """Bound coordination only; never poll or reap a process for success."""
    deadline=time.monotonic()+seconds
    while not path.exists():
        require(not(control/'abort').exists(),'native handoff coordination aborted')
        require(time.monotonic()<deadline,'native handoff coordination expired')
        time.sleep(.01)


def gate(kind, invocation):
    """Emit live guest identity in native result mounts before host attachment."""
    root='/results'if kind==KINDS[0]else'/evidence/results'
    return (f'\n# Diagnostic attachment inside the original inline process.\n'
        'import json, time\n'
        f'_root={root!r}\n_invocation={invocation!r}\n_kind={kind!r}\n'
        '_entry=dict(pid=os.getpid(),stat=open("/proc/self/stat").read(),\n'
        '    pidns=os.readlink("/proc/self/ns/pid"),netns=os.readlink("/proc/self/ns/net"),\n'
        '    uids=list(os.getresuid()),at_ns=time.monotonic_ns(),invocation=_invocation,kind=_kind)\n'
        'with open(_root+"/entry-"+_kind+".tmp","x")as _file:json.dump(_entry,_file)\n'
        'os.replace(_root+"/entry-"+_kind+".tmp",_root+"/entry-"+_kind+".json")\n'
        '_deadline=time.monotonic()+10\n'
        'while not os.path.exists(_root+"/release-"+_kind):\n'
        '    if time.monotonic()>_deadline:raise RuntimeError("native attachment expired")\n'
        '    time.sleep(.01)\n'
        'with open(_root+"/release-"+_kind)as _file:\n'
        '    if _file.read()!=_invocation:raise RuntimeError("native attachment invocation changed")\n')


def programs(frozen, invocation):
    """Keep the helper inline in its native function; never write a helper file."""
    start="evidence_handoff_script() {\n    cat <<'PY'\n"
    require(frozen.count(start)==1,'native helper declaration changed')
    inline=frozen.split(start,1)[1].split('\nPY\n}',1)[0]+'\n'
    require(inline.count('signal.alarm(60)\n')==1,'native helper deadline changed')
    measured=inline.replace('signal.alarm(60)\n','signal.alarm(60)\n'+gate(KINDS[1],invocation),1)
    writer=('import os, resource\n'+gate(KINDS[0],invocation)+
        '\n# These are this process\'s actual diagnostics, not workload fixtures.\n'
        '_usage=resource.getrusage(resource.RUSAGE_SELF)\n'
        '_result=dict(pid=os.getpid(),stat=open("/proc/self/stat").read(),\n'
        '    at_ns=time.monotonic_ns(),user_seconds=_usage.ru_utime,system_seconds=_usage.ru_stime,\n'
        '    maximum_rss_kib=_usage.ru_maxrss,invocation=_invocation)\n'
        'for _path in ("/results/diagnostic-result.json","/native-tmp/diagnostic-exit.json"):\n'
        '    with open(_path,"x")as _file:json.dump(_result,_file)\n')
    # The native command substitution removes its trailing newlines.
    return {KINDS[0]:writer,KINDS[1]:measured.rstrip('\n')},inline


def render(frozen, source, control, program, image):
    """Retain native lifecycle functions; remove every application continuation."""
    from make_prefix_probe import DRIVER_HASH
    require(digest(frozen.encode())==DRIVER_HASH,'native pinned driver changed')
    boundary='for tool in docker go git python3 make; do\n'
    require(frozen.count(boundary)==1,'native top-level boundary changed')
    text=frozen.split(boundary,1)[0]
    begin='build() {\n';end='claim_container() {\n'
    require(text.count(begin)==text.count(end)==1,'native build boundary changed')
    text=text.split(begin,1)[0]+end+text.split(end,1)[1]
    text=text.replace('signal.alarm(60)\n','signal.alarm(60)\n'+gate(KINDS[1],read(control/'context.json')['invocation']),1)
    guard=(f'if [ "$#" != 1 ] || [ "$1" != --stress ] || '
        f'[ "${{KEENPROXY_NATIVE_HANDOFF_MODE-}}" != {MODE} ] || [ "${{KEENPROXY_NO_LOAD-}}" != 1 ]; then\n'
        '    echo "ERROR: explicit selected native handoff mode required" >&2\n    exit 64\nfi\n')
    text=text.replace('set -eu\n','set -eu\n'+guard,1)
    anchor='ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)\n'
    require(text.count(anchor)==1,'native root boundary changed')
    text=text.replace(anchor,anchor+f'[ "$ROOT" = {shlex.quote(str(source))} ] || exit 65\n',1)
    command=f'{shlex.quote(sys.executable)} -B {shlex.quote(str(Path(__file__).resolve()))} register {shlex.quote(str(control))}'
    original='        docker start -a "$HANDOFF_CONTAINER" >>"$OUT/cleanup.log" 2>&1 || handoff_status=$?\n'
    require(text.count(original)==1,'native handoff start boundary changed')
    text=text.replace(original,
        f'        {command} {KINDS[1]} "$OUT" "$OWNER" "$HANDOFF_CONTAINER" "$IMAGE_ID" "$$" || handoff_status=$?\n'
        '        if [ "$handoff_status" = 0 ]; then\n'+original+'        fi\n',1)
    tail=(
        '\n# This mode creates only the native diagnostic result producer.\n'
        f'IMAGE={shlex.quote(image["image"])}\nIMAGE_ID={shlex.quote(image["id"])}\n'
        'image_owner=$(docker image inspect --format \'{{ index .Config.Labels "keenproxy.memory.owner" }}\' "$IMAGE_ID")\n'
        f'[ "$image_owner" = {shlex.quote(image["owner"])} ] || fail "diagnostic image owner changed"\n'
        'claim_container\n'
        # Same pending-writer transition as native run_candidate_only, not a
        # quiescence override. The process really writes both native mounts.
        'EVIDENCE_DIRTY=1\n'
        'mkdir -p "$OUT/results" "$OUT/container-tmp"\n'
        'chmod 777 "$OUT/results" "$OUT/container-tmp"\n'
        'docker create --name "$CONTAINER" --label "keenproxy.memory.owner=$OWNER" \\\n'
        '    --network none --read-only --user 0:0 --pids-limit 32 \\\n'
        '    --memory "$STRESS_MEMORY" --memory-swap "$STRESS_MEMORY" --cpus 2 --cpuset-cpus 0-1 \\\n'
        '    --cap-drop ALL --security-opt no-new-privileges --entrypoint python3 \\\n'
        '    --mount "type=bind,src=$OUT/results,dst=/results" \\\n'
        '    --mount "type=bind,src=$OUT/container-tmp,dst=/native-tmp" \\\n'
        f'    "$IMAGE_ID" -B -c {shlex.quote(program[KINDS[0]])} >"$OUT/create.log"\n'
        f'{command} {KINDS[0]} "$OUT" "$OWNER" "$CONTAINER" "$IMAGE_ID" "$$"\n'
        'status=0\n'
        'docker start -a "$CONTAINER" >"$OUT/diagnostic-producer.log" 2>&1 || status=$?\n'
        'prove_container_finished "$OUT/diagnostic-producer.state.json" "diagnostic producer" "$status"\n'
        '[ -s "$OUT/results/diagnostic-result.json" ] && [ -s "$OUT/container-tmp/diagnostic-exit.json" ] || fail "native diagnostic results missing"\n'
        'release_container\n'
        f'{shlex.quote(sys.executable)} -B {shlex.quote(str(Path(__file__).resolve()))} stopped {shlex.quote(str(control))} "$OUT" "$$"\n'
        'exit 0\n')
    value=text+tail
    require('go build'not in value and 'run_candidate_only()'not in value and 'scenario()'not in value,
            'native application continuation survived')
    require(value.count('docker start -a "$HANDOFF_CONTAINER"')==1 and value.endswith('exit 0\n'),
            'native stop construction changed')
    return value


def selected(control):
    """Bind the candidate checkout and frozen copy separately, without chdir."""
    from common import SOURCE
    require(os.environ.get('KEENPROXY_NO_LOAD')=='1'and os.environ.get('KEENPROXY_NATIVE_HANDOFF_MODE')==MODE,
            'native handoff explicit selection required')
    require(control.is_absolute()and control==control.resolve(),'native control path changed')
    own_root(control.parent)
    require(control.stat().st_uid==os.getuid(),'native control owner changed')
    contract=read(control/'contract.json')
    checkout=Path(__file__).resolve().parents[2];context=contract['context']
    require(contract['diagnostic_checkout']==str(checkout)==str(Path(os.environ['GITHUB_WORKSPACE']).resolve())and
            context['sha']==os.environ['GITHUB_SHA']and context['run_id']==os.environ['GITHUB_RUN_ID']and
            context['attempt']==os.environ['GITHUB_RUN_ATTEMPT'], 'native diagnostic checkout context changed')
    source=control.parent/'preparation/source'
    require(contract['source']==SOURCE and contract['source_root']==str(source)==str(source.resolve())and
            contract['driver']==str(source/'test/memory/run.sh')and source.stat().st_uid==os.getuid(),
            'native selected source binding changed')
    require(query('git','-C',str(source),'rev-parse','HEAD')==SOURCE and
            query('git','-C',str(source),'rev-parse','--show-toplevel')==str(source),
            'native selected frozen checkout changed')
    require(digest(Path(__file__).read_bytes())==digest(subprocess.check_output(
            ['git','-C',str(checkout),'show',context['sha']+':test/release-observation/native_handoff_probe.py'])),
            'native probe differs from the CI commit')
    require(contract['mode']==MODE and digest(Path(__file__).read_bytes())==contract['probe_sha256']and
            digest(Path(contract['driver']).read_bytes())==contract['driver_sha256'],
            'native handoff prepared source changed')
    for relative,field in (('test/memory/run.sh','frozen_driver_sha256'),('Makefile','makefile_sha256'),
                           ('test/memory/Dockerfile','dockerfile_sha256')):
        frozen=digest(subprocess.check_output(['git','-C',str(checkout),'show',SOURCE+':'+relative]))
        require(frozen==contract[field]and(relative=='test/memory/run.sh'or
                digest((source/relative).read_bytes())==frozen),'native selected frozen hash changed')
    return contract


def ingress_regression(control, environment, rows):
    """Exercise the real selected cwd; restore each derived input before launch."""
    from make_prefix_probe import owned
    original=(control/'contract.json').read_bytes();contract=read(control/'contract.json')
    root=control.parent/'ingress-regression';root.mkdir()
    source=Path(contract['source_root']);results={}
    cases={'positive':None,'source':'native diagnostic checkout context changed',
           'sha':'only the single authorized successor push is admitted',
           'copy':'native selected source binding changed','frozen-source':'native selected source binding changed',
           'driver-hash':'native handoff prepared source changed'}
    try:
        for name,reason in cases.items():
            supplied=copy.deepcopy(contract);env=dict(environment)
            if name=='source':supplied['diagnostic_checkout']=str(source)
            elif name=='sha':env['GITHUB_SHA']='0'*40
            elif name=='copy':supplied['source_root']=contract['diagnostic_checkout']
            elif name=='frozen-source':supplied['source']='0'*40
            elif name=='driver-hash':supplied['driver_sha256']='0'*64
            save(root/(name+'-contract.json'),supplied);save(control/'contract.json',supplied)
            row=owned([sys.executable,'-B',str(Path(__file__).resolve()),'check-admission',str(control)],
                 source,env,root/(name+'.log'),contract['context'],rows)
            require(row['wait4']['status']==(0 if reason is None else 256),'native ingress regression exit changed: '+name)
            if reason is not None:require(reason in(root/(name+'.log')).read_text(),'native ingress regression reason changed: '+name)
            results[name]=dict(derived_input=reason is not None,reason=reason,owned=row)
    finally:
        temporary=control/'contract.restore';temporary.write_bytes(original);temporary.replace(control/'contract.json')
    selected(control)
    save(root/'results.json',dict(cwd=str(source),checkout=contract['diagnostic_checkout'],cases=results,
         restored_sha256=digest((control/'contract.json').read_bytes()),original_sha256=digest(original),cpu_already_inside_L=True))


def register(control, kind, out, owner, container, image, shell):
    """Called immediately before the unchanged native Docker start command."""
    from normalization_identity import capture
    contract=selected(control);require(kind in KINDS,'native unknown producer')
    source=Path(contract['source_root']);require(not out.is_symlink(),'native output link changed');out=out.resolve()
    require(out.parent==source/'.agents-work/memory-regression'and out.name.startswith('run.')and
            not out.is_symlink()and out.stat().st_uid==os.getuid()and
            owner==out.name.lower()+'-'+str(shell),'native output owner or path changed')
    caller=capture(shell);producer=capture(os.getpid())
    require(producer['parent_pid']==shell and caller['parent_pid']==contract['context']['launcher_identity']['pid'],
            'native callsite ancestry changed')
    argv=[v.decode()for v in Path(f'/proc/{shell}/cmdline').read_bytes().split(b'\0')if v]
    cwd=os.readlink(f'/proc/{shell}/cwd')
    require(argv==['sh','test/memory/run.sh','--stress']and cwd==str(source),'native callsite command changed')
    meta=json.loads(query('docker','inspect',container))[0]
    expected_cmd=['-B','-c',contract['programs'][kind]]
    if kind==KINDS[1]:expected_cmd += [str(os.getuid()),str(os.getgid()),'/evidence/results','/evidence/container-tmp']
    require(meta['State']['Status']=='created'and meta['Config']['Labels'].get('keenproxy.memory.owner')==owner and
            meta['Image']==image and meta['Config']['Entrypoint']==['python3']and
            meta['Config']['Cmd']==expected_cmd,'native created command or owner changed')
    from comparison_evidence import created,capabilities_match
    created(control,kind,contract,owner,meta,out)
    mounts={m['Destination']:(m['Source'],m['RW'])for m in meta['Mounts']}
    expected={'/results':(str(out/'results'),True),'/native-tmp':(str(out/'container-tmp'),True)}if kind==KINDS[0]else{
        '/evidence/results':(str(out/'results'),True),'/evidence/container-tmp':(str(out/'container-tmp'),True)}
    require(mounts==expected,'native mount ownership changed')
    host=meta['HostConfig']
    require(host['NetworkMode']=='none'and host['ReadonlyRootfs']and not host['Privileged']and host['PidsLimit']==32 and
            host['CapDrop']==['ALL']and host['Memory']==host['MemorySwap']==(2147483648 if kind==KINDS[0]else 134217728),
            'native isolation or limits changed')
    require(capabilities_match(kind,host['CapAdd'])and
            'no-new-privileges'in host['SecurityOpt']and meta['Config']['User']=='0:0','native capabilities changed')
    if kind==KINDS[0]:require(host['NanoCpus']==2000000000 and host['CpusetCpus']=='0-1','native producer CPU limits changed')
    value=dict(kind=kind,out=str(out),owner=owner,container=meta['Id'],image=image,caller=caller,producer=producer,argv=argv,cwd=cwd,
         source_sha256=digest(contract['programs'][kind].encode()),limits={k:host[k]for k in(
         'NetworkMode','ReadonlyRootfs','Privileged','PidsLimit','Memory','MemorySwap','CapDrop','CapAdd','SecurityOpt',
         'NanoCpus','CpusetCpus')},created=dict(id=meta['Id'],image=meta['Image'],state=meta['State'],
         user=meta['Config']['User'],entrypoint=meta['Config']['Entrypoint'],cmd=meta['Config']['Cmd'],mounts=meta['Mounts']))
    request=control/(kind+'-request.json');require(not request.exists(),'duplicate native invocation')
    save(request,value)


def supervise(control, kind, pid, ready, output):
    """Use the existing sole tracee waiter, retaining its real overlap baseline."""
    import resource
    from normalization_identity import capture
    from exit_supervisor import observe
    require(os.geteuid()==0,'native tracer requires the existing CI observer owner')
    request=read(control/(kind+'-request.json'));contract=read(control/'contract.json')
    manager=read(control/'controller-ready.json');current_manager=capture(manager['pid'])
    parent=capture(os.getppid())
    require(manager['starttime']==current_manager['starttime']and
            current_manager['parent_pid']==contract['context']['launcher_identity']['pid']and
            current_manager['uids']==contract['context']['launcher_identity']['uids']and
            current_manager['boot_id']==contract['context']['boot_id']and
            (parent['pid']==manager['pid']or parent['parent_pid']==manager['pid'])and
            digest(Path(__file__).read_bytes())==contract['probe_sha256'], 'native supervisor owner context changed')
    meta=json.loads(query('docker','inspect',request['container']))[0]
    require(meta['State']['Pid']==pid and meta['State']['Running']and
            meta['Id']==request['container']and meta['Image']==request['image']and
            meta['Config']['Labels'].get('keenproxy.memory.owner')==request['owner']and
            meta['Config']['Entrypoint']==request['created']['entrypoint']and
            meta['Config']['User']==request['created']['user']and
            meta['Config']['Cmd']==request['created']['cmd'],'native live container changed')
    from comparison_evidence import live,mounts_match
    live(control,kind,contract,request,meta)
    require(all(meta['HostConfig'][key]==value for key,value in request['limits'].items())and
            mounts_match(request['created']['mounts'],meta['Mounts']),'native live isolation or mounts changed')
    identity=capture(pid);guest=read(Path(request['out'])/'results'/('entry-'+kind+'.json'))
    require(identity['nspid'][-1]==guest['pid']==1 and identity['starttime']==int(guest['stat'].rsplit(')',1)[1].split()[19])and
            identity['pidns']==guest['pidns']and identity['netns']==guest['netns']and
            identity['uids']==[0,0,0,0]and guest['uids']==[0,0,0], 'native guest host generation or namespace changed')
    require(guest['invocation']==contract['context']['invocation']and guest['kind']==kind,'native guest source context changed')
    tasks=list(Path(f'/proc/{pid}/task').iterdir());children={p.name:(p/'children').read_text().split()for p in tasks}
    require(len(tasks)==1 and not any(children.values()),'native producer has unmeasured descendants')
    save(control/(kind+'-mapping.json'),dict(container=request['container'],owner=request['owner'],host_pid=pid,
         host_stat=identity['stat'],guest=guest,limits=request['limits'],source_sha256=request['source_sha256'],
         process_identity=identity,context=contract['context'],tasks=[int(p.name)for p in tasks],children=children,
         live_container=dict(id=meta['Id'],image=meta['Image'],state=meta['State'],owner=meta['Config']['Labels']['keenproxy.memory.owner'],
             entrypoint=meta['Config']['Entrypoint'],cmd=meta['Config']['Cmd'])))
    initial=resource.getrusage(resource.RUSAGE_CHILDREN)
    baseline=round((initial.ru_utime+initial.ru_stime)*1e9)
    observe(pid,str(ready),str(output))
    trace=read(output);raw=trace['supervisor_reaped_children_ns'];final=resource.getrusage(resource.RUSAGE_CHILDREN)
    require(round((final.ru_utime+final.ru_stime)*1e9)==raw,'native tracer child counter changed after final wait')
    trace.update(raw_supervisor_reaped_children_ns=raw,supervisor_children_before_observe_ns=baseline,
                 supervisor_reaped_children_ns=raw-baseline,
                 supervisor_children_before=dict(user_seconds=initial.ru_utime,system_seconds=initial.ru_stime),
                 supervisor_children_after=dict(user_seconds=final.ru_utime,system_seconds=final.ru_stime))
    save(output,trace)


def controller(control):
    """Own both tracers outside the shell tree; their CPU is enclosed once."""
    from normalization_identity import capture
    from launcher_boundary import wait_child
    contract=selected(control);context=contract['context']
    require(os.getppid()==context['launcher_identity']['pid'],'native controller foreign parent')
    save(control/'controller-ready.json',capture(os.getpid()));wait_file(control/'controller-release',control)
    for kind in KINDS:
        wait_file(control/(kind+'-request.json'),control,140)
        request=read(control/(kind+'-request.json'));entry=Path(request['out'])/'results'/('entry-'+kind+'.json')
        wait_file(entry,control)
        meta=json.loads(query('docker','inspect',request['container']))[0];pid=meta['State']['Pid']
        require(pid>0 and meta['Config']['Labels'].get('keenproxy.memory.owner')==request['owner'],'native live PID unavailable')
        ready=control/(kind+'-attached.json');output=control/(kind+'-trace.json');began=time.monotonic_ns()
        tracer=subprocess.Popen(['sudo','-n',sys.executable,'-B',str(Path(__file__).resolve()),
             'supervise',str(control),kind,str(pid),str(ready),str(output)])
        try:
            wait_file(ready,control)
            attached=read(ready);mapping=read(control/(kind+'-mapping.json'))
            require(attached['tracee_identity']['pid']==pid and attached['tracee_identity']['starttime']==
                    mapping['process_identity']['starttime'],'native attachment generation changed')
            if kind==KINDS[1]:
                before={}
                for tree in ('results','container-tmp'):
                    base=Path(request['out'])/tree
                    for path in [base,*sorted(base.rglob('*'))]:
                        info=path.lstat();require(not path.is_symlink(),'native evidence link changed')
                        before[str(path.relative_to(Path(request['out'])))]=dict(uid=info.st_uid,gid=info.st_gid,
                            device=info.st_dev,inode=info.st_ino,mode=info.st_mode,
                            bytes=info.st_size if path.is_file()else None,sha256=digest(path.read_bytes())if path.is_file()else None)
                require(before['results/diagnostic-result.json']['uid']==0 and
                        before['container-tmp/diagnostic-exit.json']['uid']==0,'native producer ownership not observed')
                save(control/'ownership-before-handoff.json',dict(at_ns=time.monotonic_ns(),files=before))
            release_started=time.monotonic_ns()
            release=Path(request['out'])/'results'/('release-'+kind)
            require(not release.exists(),'native attachment released twice')
            temporary=release.with_name(release.name+'.tmp')
            with temporary.open('x')as stream:stream.write(context['invocation'])
            temporary.replace(release)
            release_finished=time.monotonic_ns()
            wait_file(output,control)
        finally:
            # Only this owner consumes the tracer's original exit status.
            waiter=wait_child(tracer,began);save(control/(kind+'-waiter.json'),waiter)
        trace=read(output)
        require(trace['status']==0 and waiter['status']==0,'native tracee or tracer failed')
        save(control/(kind+'-bundle.json'),dict(name=kind,diagnostic_boundary=kind,cost_class='diagnostic',
             diagnostic_evidence_only=True,source_sha256=request['source_sha256'],mapping=mapping,trace=trace,
             waiter=waiter,tracer_identity=trace['supervisor_identity']['stat'],process_identity=trace['tracee_identity'],
             invocation=context['invocation'],release_started_ns=release_started,release_finished_ns=release_finished))
    tasks=list(Path('/proc/self/task').iterdir());children={p.name:(p/'children').read_text().split()for p in tasks}
    require(len(tasks)==1 and not any(children.values()),'native controller descendants unfinished')
    save(control/'controller-settled.json',dict(identity=capture(os.getpid()),threads=[int(p.name)for p in tasks],children=children))
    return 0


def validate(host, bundles, contract, caller):
    """Bind the actual native invocations to disjoint complete exit receipts."""
    from make_prefix_probe import checked_identity
    require(len({b['name']for b in bundles})==len(bundles),'native external receipt duplicated')
    require(len(bundles)==2,'native external receipt missing')
    names=set();pids=set();waiters=set();net=0;context=contract['context']
    for bundle in bundles:
        kind=bundle['name'];trace=bundle['trace'];mapping=bundle['mapping'];waiter=bundle['waiter']
        require(kind not in names,'native external receipt duplicated');names.add(kind)
        require(kind in KINDS and bundle['invocation']==context['invocation'],'native invocation changed')
        identity=bundle['process_identity'];key=checked_identity(identity)[:2]
        require(key not in pids and key not in {(host['pid'],host['starttime']),(caller['pid'],caller['starttime']),
                (context['launcher_identity']['pid'],context['launcher_identity']['starttime'])},
                'native external process overlaps host scope');pids.add(key)
        require(key==checked_identity(mapping['process_identity'])[:2]and trace['pid']==key[0]and
                int(trace['identity_before'].rsplit(')',1)[1].split()[19])==key[1], 'native generation changed')
        require(mapping['owner']==contract['requests'][kind]['owner']and mapping['container']==contract['requests'][kind]['container'],
                'native owner or container changed')
        require(mapping['context']==context and mapping['guest']['invocation']==context['invocation']and
                mapping['guest']['pidns']==identity['pidns']and mapping['guest']['netns']==identity['netns'],
                'native namespace or context changed')
        require(identity['boot_id']==context['boot_id']and identity['uids']==[0,0,0,0]and
                mapping['guest']['at_ns']<=mapping['process_identity']['at_ns']<=trace['started_ns']<=
                identity['at_ns']<=bundle['release_started_ns']<=bundle['release_finished_ns']<=trace['finished_ns'],
                'native live proof or release incomplete')
        request=contract['requests'][kind];driver=request['caller'];producer=request['producer']
        require(checked_identity(driver)==(caller['pid'],caller['starttime'])and producer['parent_pid']==caller['pid']and
                caller['started_ns']<=driver['at_ns']<=producer['at_ns']<=caller['finished_ns']and
                driver['uids']==context['launcher_identity']['uids']and driver['pidns']==context['host_pidns'],
                'native callsite owner or lifetime changed')
        require(bundle['source_sha256']==mapping['source_sha256']==digest(contract['programs'][kind].encode()),
                'native source changed')
        supervisor=trace['supervisor_identity'];waiting=trace['waiter_identity']
        require(checked_identity(supervisor)==(trace['supervisor_pid'],int(bundle['tracer_identity'].rsplit(')',1)[1].split()[19]))and
                checked_identity(waiting)==(waiter['pid'],waiter['starttime'])and
                supervisor['parent_pid']==waiter['pid']and waiting['parent_pid']==host['pid']and
                supervisor['uids']==[0,0,0,0]and waiting['uids'][1]==0 and
                all(v['boot_id']==context['boot_id']and v['pidns']==context['host_pidns']for v in(supervisor,waiting)),
                'native supervisor or waiter generation changed')
        waiter_key=(waiter['pid'],waiter['starttime'])
        require(waiter_key not in waiters,'native waiter receipt duplicated');waiters.add(waiter_key)
        require(waiter['parent_pid']==host['pid']and host['started_ns']<=waiter['started_ns']<=trace['started_ns']<=
                trace['finished_ns']<=waiter['finished_ns']<=host['finished_ns']and trace['status']==waiter['status']==0,
                'native exit or lifetime incomplete')
        total=trace['inclusive_cpu_ns'];nested=trace['supervisor_reaped_children_ns']
        require(type(total)is int and type(nested)is int and total>0 and 0<=nested<=total and
                total==round((trace['user_seconds']+trace['system_seconds'])*1e9)and
                waiter['inclusive_cpu_ns']==round((waiter['user_seconds']+waiter['system_seconds'])*1e9)and
                nested==trace['raw_supervisor_reaped_children_ns']-trace['supervisor_children_before_observe_ns']and
                trace['raw_supervisor_reaped_children_ns']==round(sum(trace['supervisor_children_after'].values())*1e9)and
                trace['supervisor_children_before_observe_ns']==round(sum(trace['supervisor_children_before'].values())*1e9)and
                nested<=waiter['inclusive_cpu_ns']<=host['inclusive_cpu_ns'],'native overlap counter contradiction')
        net+=total-nested
    require(names==set(KINDS),'native external membership changed')
    return net


def stopped(control, out, shell):
    """Record real ownership transfer only after native release returned."""
    from normalization_identity import capture
    contract=selected(control);require(capture(shell)['parent_pid']==contract['context']['launcher_identity']['pid'],
                                        'native stop foreign driver')
    items={}
    for tree in ('results','container-tmp'):
        for path in [out/tree,*sorted((out/tree).rglob('*'))]:
            info=path.lstat();require(not path.is_symlink()and info.st_uid==os.getuid()and info.st_gid==os.getgid(),
                                    'native ownership transfer incomplete')
            items[str(path.relative_to(out))]=dict(bytes=info.st_size if path.is_file()else None,
                sha256=digest(path.read_bytes())if path.is_file()else None,uid=info.st_uid,gid=info.st_gid,
                device=info.st_dev,inode=info.st_ino,mode=info.st_mode)
    require((out/'results/diagnostic-result.json').is_file()and(out/'container-tmp/diagnostic-exit.json').is_file(),
            'native real diagnostic output missing')
    save(control/'native-stop.json',dict(out=str(out),at_ns=time.monotonic_ns(),driver=capture(shell),files=items,
         context=contract['context'],native_release_completed=True,no_make=True,no_application=True,no_load=True))


def preserve_native(source, root):
    """Keep actual native failure output too; no hidden-tree upload assumption."""
    runs=list((source/'.agents-work/memory-regression').glob('run.*'))
    if len(runs)!=1:
        save(root/'preservation.json',dict(preserved=False,run_count=len(runs),reason='native output unavailable or ambiguous'))
        return
    original=runs[0]
    if original.is_symlink()or original.stat().st_uid!=os.getuid():
        save(root/'preservation.json',dict(preserved=False,reason='native output owner changed'));return
    before=original.stat();original.rename(root/'native-output');after=(root/'native-output').stat()
    save(root/'preservation.json',dict(original_path=str(original),saved_path=str(root/'native-output'),
         device=after.st_dev,inode=after.st_ino,preserved=(before.st_dev,before.st_ino)==(after.st_dev,after.st_ino),
         renamed_after_original_wait4=True))


def worker(root, image_path):
    from common import SOURCE,admission
    from normalization_identity import capture,create_context
    from make_prefix_probe import owned,validate_owned
    from launcher_boundary import set_scope
    admission();require(os.environ.get('KEENPROXY_NO_LOAD')=='1','native load forbidden')
    require(os.getuid()!=0,'native ownership transfer needs a non-root output owner')
    own_root(root)
    root.mkdir(parents=True);control=root/'control';control.mkdir();context=create_context(control)
    save(control/'context.json',context);rows=[];environment=dict(os.environ)
    for name in list(environment):
        if name.startswith(('MAKE','BASH_FUNC_','KEENPROXY_'))or name in ('MFLAGS','SHELL','BASH_ENV','ENV','GO','GOFLAGS',
                'LD_PRELOAD','LD_LIBRARY_PATH','GH_TOKEN','GITHUB_TOKEN','ACTIONS_RUNTIME_TOKEN','ACTIONS_ID_TOKEN_REQUEST_TOKEN'):
            environment.pop(name,None)
    environment['KEENPROXY_NO_LOAD']='1';environment['KEENPROXY_NATIVE_HANDOFF_MODE']=MODE
    preparation=root/'preparation'
    prepare=owned([sys.executable,'-B',str(Path(__file__).with_name('run_awg.py').resolve()),'--work',str(preparation),
         '--collector','selected','--prepare-only'],Path.cwd(),environment,root/'prepare.log',context,rows)
    require(prepare['wait4']['status']==0,'native selected preparation failed')
    source=(preparation/'source').resolve();driver=source/'test/memory/run.sh'
    from run_awg import configure_container_script
    from make_prefix_probe import MAKE_HASH
    require(query('git','-C',str(source),'rev-parse','HEAD')==SOURCE,'native selected checkout changed')
    frozen=subprocess.check_output(['git','show',SOURCE+':test/memory/run.sh'],text=True)
    require(driver.read_text()==configure_container_script(frozen,True),'native selected driver provenance changed')
    require(digest((source/'Makefile').read_bytes())==MAKE_HASH and
            (source/'test/memory/Dockerfile').read_bytes()==subprocess.check_output(['git','show',SOURCE+':test/memory/Dockerfile']),
            'native build source changed')
    image=prepared_image(image_path)
    program,original=programs(frozen,context['invocation']);staged=render(frozen,source,control,program,image)
    driver.write_text(staged);driver.chmod(0o444)
    contract=dict(mode=MODE,context=context,source=SOURCE,source_root=str(source),driver=str(driver),
         diagnostic_checkout=str(Path(__file__).resolve().parents[2]),
         driver_sha256=digest(driver.read_bytes()),probe_sha256=digest(Path(__file__).read_bytes()),programs=program,original_inline_sha256=digest(original.encode()),
         measured_inline_sha256=digest(program[KINDS[1]].encode()),requests={},
         frozen_driver_sha256=digest(frozen.encode()),makefile_sha256=digest((source/'Makefile').read_bytes()),
         dockerfile_sha256=digest((source/'test/memory/Dockerfile').read_bytes()),image=image)
    save(control/'contract.json',contract)
    selected(control)
    ingress_regression(control,environment,rows)
    from comparison_evidence import controls
    controls(control,contract)
    began=time.monotonic_ns();manager=subprocess.Popen([sys.executable,'-B',str(Path(__file__).resolve()),'controller',str(control)],env=environment)
    independent=None;driver_row=None
    try:
        wait_file(control/'controller-ready.json',control);producer=read(control/'controller-ready.json');independent=capture(manager.pid)
        require(producer['pid']==independent['pid']==manager.pid and producer['starttime']==independent['starttime'],
                'native controller generation changed')
        released=time.monotonic_ns();(control/'controller-release').write_text(context['invocation'])
        driver_row=owned(['sh','test/memory/run.sh','--stress'],source,environment,root/'native-driver.log',context,rows)
    finally:
        if driver_row is None or driver_row['wait4']['status']!=0:(control/'abort').touch()
        found,status,usage=os.wait4(manager.pid,0);manager.returncode=os.waitstatus_to_exitcode(status)
        wait=dict(pid=found,parent_pid=os.getpid(),starttime=producer['starttime']if independent else None,
             identity_before=producer['stat']if independent else None,started_ns=began,finished_ns=time.monotonic_ns(),status=status,
             inclusive_cpu_ns=round((usage.ru_utime+usage.ru_stime)*1e9),user_seconds=usage.ru_utime,system_seconds=usage.ru_stime,
             maximum_rss_kib=usage.ru_maxrss)
        save(root/'controller-wait4.json',wait)
        preserve_native(source,root)
    if driver_row['wait4']['status']!=0:
        save(root/'primary-failure.json',dict(reason='native original driver failed',driver=driver_row['wait4'],controller=wait))
        return os.waitstatus_to_exitcode(driver_row['wait4']['status'])
    if wait['status']!=0:
        save(root/'primary-failure.json',dict(reason='native controller failed',driver=driver_row['wait4'],controller=wait))
        return os.waitstatus_to_exitcode(wait['status'])
    controller_row=dict(producer=producer,independent=independent,released_ns=released,wait4=wait)
    validate_owned(controller_row,context);save(root/'controller-owned.json',controller_row)
    settled=read(control/'controller-settled.json')
    require(settled['identity']['pid']==wait['pid']and settled['identity']['starttime']==wait['starttime']and
            settled['identity']['at_ns']<=wait['finished_ns']and settled['threads']==[wait['pid']]and
            not any(settled['children'].values()),'native controller final proof changed')
    host=driver_row['wait4'];stop=read(control/'native-stop.json')
    require(stop['context']==context,'native stop invocation changed')
    require(read(root/'preservation.json')['preserved']and(root/'native-output/exit-code').read_text().strip()=='0'and stop['driver']['pid']==host['pid']and
            stop['driver']['starttime']==host['starttime']and stop['at_ns']<=host['finished_ns'],'native cleanup or stop changed')
    prior=read(control/'ownership-before-handoff.json')
    for name,value in prior['files'].items():
        require(all(stop['files'][name][field]==value[field]for field in('device','inode','mode')),
                'native ownership handoff replaced an inode or mode')
        if value['sha256']is not None:
            require(stop['files'][name]['sha256']==value['sha256']and stop['files'][name]['bytes']==value['bytes'],
                    'native ownership handoff changed content')
    bundles=[read(control/(kind+'-bundle.json'))for kind in KINDS]
    contract['requests']={kind:read(control/(kind+'-request.json'))for kind in KINDS}
    save(control/'contract-final.json',contract);net=validate(wait,bundles,contract,host)
    controls={};reasons=dict(missing='native external receipt missing',duplicate='native external receipt duplicated',
         generation='prefix generation contradiction',owner='native owner or container changed',
         namespace='native namespace or context changed',overlap='native external process overlaps host scope',
         source='native source changed',**{'tracer-generation':'prefix generation contradiction',
         'waiter-generation':'prefix generation contradiction'},
         **{'overlap-counter':'native overlap counter contradiction'})
    for fault in ('missing','duplicate','generation','owner','namespace','overlap','source',
                  'tracer-generation','waiter-generation','overlap-counter'):
        broken=copy.deepcopy(bundles)
        if fault=='missing':broken.pop()
        elif fault=='duplicate':broken.append(copy.deepcopy(broken[0]))
        elif fault=='generation':broken[0]['process_identity']['starttime']+=1
        elif fault=='owner':broken[0]['mapping']['owner']='foreign'
        elif fault=='namespace':broken[0]['mapping']['guest']['netns']='net:[0]'
        elif fault=='overlap':broken[0]['process_identity']=copy.deepcopy(context['launcher_identity'])
        elif fault=='source':broken[0]['mapping']['source_sha256']='f'*64
        elif fault=='tracer-generation':broken[0]['trace']['supervisor_identity']['starttime']+=1
        elif fault=='waiter-generation':broken[0]['trace']['waiter_identity']['starttime']+=1
        else:broken[0]['trace']['supervisor_reaped_children_ns']+=1
        try:validate(wait,broken,contract,host)
        except RuntimeError as exc:
            require(str(exc)==reasons[fault],'native refusal masked: '+fault)
            controls[fault]=dict(derived_only=True,reason=str(exc),bundles=broken)
        else:raise RuntimeError('native invalid accounting accepted: '+fault)
    save(root/'refusals.json',controls)
    save(root/'known-costs.json',dict(controller=wait,driver=host,preparation=prepare['wait4'],net_external_cpu_ns=net,
         context=context,raw_bundles=bundles,exact_workload_cpu=None,admitted=False,resource_window=None,
         missing='Mixed native driver remains unpartitioned; ordinary image preparation and fixed external meter are separate',no_make=True))
    require(all(path.stat().st_size<=16*1024**2 for path in root.rglob('*.log')),'native trace over cap; original retained')
    for bundle in bundles:bundle['covered_host']=wait
    set_scope(dict(complete=True,exclusive_cpu_seconds=wait['inclusive_cpu_ns']/1e9,
         duration_seconds=None,base_normalization_kind='host-only'),[wait],mixed=[host],outside=bundles,
         external_requirements=list(KINDS),measure_only=True)
    return 0


def main():
    from launcher_boundary import consume_child,entry,launch
    consume_child()
    if len(sys.argv)>1 and sys.argv[1]=='supervise':
        supervise(Path(sys.argv[2]),sys.argv[3],int(sys.argv[4]),Path(sys.argv[5]),Path(sys.argv[6]));return 0
    from common import admission
    admission();require(os.environ.get('KEENPROXY_NO_LOAD')=='1','native load forbidden')
    if len(sys.argv)>1 and sys.argv[1]=='check-admission':
        contract=selected(Path(sys.argv[2]))
        require(str(Path.cwd())==contract['source_root'],'native ingress caller cwd changed')
        print(json.dumps(dict(checkout=contract['diagnostic_checkout'],source=contract['source_root'],sha=contract['context']['sha'])))
        return 0
    if len(sys.argv)>1 and sys.argv[1]=='register':
        register(Path(sys.argv[2]),sys.argv[3],Path(sys.argv[4]),sys.argv[5],sys.argv[6],sys.argv[7],int(sys.argv[8]));return 0
    if len(sys.argv)>1 and sys.argv[1]=='controller':return controller(Path(sys.argv[2]))
    if len(sys.argv)>1 and sys.argv[1]=='stopped':
        stopped(Path(sys.argv[2]),Path(sys.argv[3]),int(sys.argv[4]));return 0
    if len(sys.argv)>1 and sys.argv[1]=='prepare-image':
        prepare_image(Path(sys.argv[2]));return 0
    if len(sys.argv)>1 and sys.argv[1]=='cleanup-image':
        cleanup_image(Path(sys.argv[2]));return 0
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--mode',choices=[MODE],required=True);parser.add_argument('--image-manifest',type=Path,required=True)
    parser.add_argument('--worker',action='store_true');args=parser.parse_args()
    os.environ['KEENPROXY_NATIVE_HANDOFF_MODE']=args.mode
    if args.worker:return entry(lambda:worker(args.root,args.image_manifest))
    code=launch([sys.executable,str(Path(__file__).resolve()),'--root',str(args.root),'--mode',args.mode,
         '--image-manifest',str(args.image_manifest),'--worker'],args.root/'measurement')
    result=read(args.root/'measurement/launcher-measurement.json')
    if result['original_launcher_exit']!=0:return code
    require(code==1 and result['observer_cpu_ns']is None and not result['admitted']and
            result['measurement_complete']and not result['classification_complete']and
            result['missing_external']==[]and result['unpartitioned_mixed_cpu_ns']>0 and result['duration_seconds']is None,
            'native incomplete scope was hidden')
    return 0


if __name__=='__main__':raise SystemExit(main())
