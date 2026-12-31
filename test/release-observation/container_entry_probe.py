"""One CI-only real prepared Docker entry matrix; never execute workload."""
import ast
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time
from unittest.mock import patch

from common import admission, require, save
from sampler_checks import waited
from terminal_cpu import usage_ns

FLAGS = ('KEENPROXY_EXACT_BINDING', 'KEENPROXY_TIMEOUT_BINDING')


def command(*argv):
    return subprocess.check_output(argv, text=True).strip()


def await_file(path, process=None):
    deadline = time.monotonic() + 15
    while not path.exists():
        if time.monotonic() > deadline or process is not None and process.poll() is not None:
            raise RuntimeError('entry fixture coordination failed: '+path.name)
        time.sleep(.01)


def function(text, name):
    """Extract the actual shell function, with no second Docker command copy."""
    start = text.index(name+'() {\n')
    end = text.index('\n}\n', start) + 3
    return text[start:end]


def reference_format(root, fixture):
    """Persist a labelled existing unit fixture through the prepared library.

    These are derived format objects, never a timeout, identity or ACK sample.
    The separate real entry receipts bind this library to the container imports.
    """
    sys.path.insert(0,str(fixture.resolve()))
    import native_timeout_link as native
    from test_native_timeout_link import fixture as example
    event,bank=example()
    link=native.NativeTimeoutLink(bank['events'],bank['latest_attempted'])
    with patch.object(native,'identity',return_value=(8,18)):
        link.bind(0,['127.0.0.1',2],'write')
    reference=link.reference(['127.0.0.1',2],'write')
    require(reference==event['selected_ref'],'derived producer reference changed')
    root.mkdir();source=root/'bank';source.mkdir();out=root/'gather';out.mkdir()
    for role in ('echo','client','resources'):
        save(source/(role+'-summary.json'),{})
        (source/(role+'.jsonl')).write_text('')
    save(source/'echo-selected.json',bank)
    publication=root/'server-active.json';save(publication,dict(timeout_count=1,timeouts=[event]))
    native.gather_native(publication,out);native.gather_bank(source,out)
    # Remove access to originals, keeping an auditable renamed source directory.
    source.rename(root/'retained-derived-source');publication.rename(root/'retained-derived-publication.json')
    decision=native.read_gathered(out)
    require(decision['reference_coverage'],'actual gather lost derived reference')
    save(root/'result.json',dict(derived_format_only=True,live_event=False,kernel_measurement=False,
         producer_reference=reference,reader=decision,
         library_sha256=hashlib.sha256(Path(native.__file__).read_bytes()).hexdigest(),
         provenance='existing test_native_timeout_link.fixture, not saved or new traffic',quality=False))


def one(root, fixture, name, image, changed=None, selected=True):
    directory = root/name
    directory.mkdir()
    out = directory/'out'
    out.mkdir()
    (out/'bin').mkdir()
    shutil.copytree(fixture, out/'fixture')
    (out/'results/stress').mkdir(parents=True)
    control_root = directory/'owned'
    control = control_root/'.agents-work/observer-control'
    control.mkdir(parents=True)
    original = (out/'fixture/run.sh').read_text()
    script = original
    if changed == 'baseline':
        for key in FLAGS:
            script = script.replace(f'        -e {key}=1 \\\n', '')
    elif changed is not None:
        key, value = changed
        before = f'        -e {key}=1 \\\n'
        require(script.count(before) == 1, 'fault target is not the actual command')
        script = script.replace(before, '' if value is None else f'        -e {key}={value} \\\n')
    if name == 'tampered-selected':
        with (out/'fixture/selected_adapter.py').open('a') as stream:
            stream.write('\n# Derived import-integrity fault, never a fallback.\n')
    create = function(script, 'run_candidate_only')
    boundary = '    prove_container_finished '
    require(create.count(boundary) == 1, 'real start/finish boundary changed')
    # Execute the verbatim real function through docker start. Its subsequent
    # workload-result checks are deliberately not a claim of this entry test.
    prefix = create[:create.index(boundary)] + '}\n'
    owner = 'entry-'+os.environ['GITHUB_RUN_ID']+'-'+name
    container = 'keenproxy-'+owner
    variables = dict(ROOT=control_root.resolve(), OUT=out.resolve(), MODE='stress',
                     OWNER=owner, CONTAINER=container, IMAGE=image,
                     STRESS_MEMORY=2147483648, gate_name='entry only')
    shell = 'set -eu\n' + '\n'.join(key+'='+shlex.quote(str(value)) for key,value in variables.items())+'\n'
    shell += 'fail() { echo "ERROR: $*" >&2; exit 1; }\n'
    shell += function(script, 'claim_container')+'\n'+function(script, 'verify_stress_container')+'\n'+prefix+'\nrun_candidate_only\n'
    save(directory/'command-provenance.json', dict(prepared_script_sha256=hashlib.sha256(original.encode()).hexdigest(),
         executed_script_sha256=hashlib.sha256(script.encode()).hexdigest(),
         actual_function=create, executed_prefix=prefix, changed=changed,
         omitted_after='prove_container_finished and workload-result interpretation',
         derived_fault=bool(changed or name=='tampered-selected')))
    (directory/'entry.sh').write_text(shell)
    environment = dict(os.environ)
    # Parent poisoning must not turn original into selected or disable selected.
    environment.update({key: '1' if not selected else 'invalid-parent' for key in FLAGS})
    child = supervisor = None
    try:
        require(command('docker', 'ps', '-aq', '--filter', 'name=^/'+container+'$') == '', 'container name already owned')
        with (directory/'shell.log').open('w') as log:
            child = subprocess.Popen(['sh', str(directory/'entry.sh')], env=environment,
                                     stdout=log, stderr=subprocess.STDOUT)
        result = out/'results/stress'
        await_file(result/'entry-identity.json', child)
        meta = json.loads(command('docker', 'inspect', container))[0]
        require(meta['Config']['Labels'].get('keenproxy.memory.owner') == owner, 'foreign container')
        pid = meta['State']['Pid']
        identity = json.loads((result/'entry-identity.json').read_text())
        hoststat = Path(f'/proc/{pid}/stat').read_text()
        status = Path(f'/proc/{pid}/status').read_text()
        nspid = next(line.split()[1:] for line in status.splitlines() if line.startswith('NSpid:'))
        generation = lambda raw: int(raw.rsplit(')', 1)[1].split()[19])
        require(identity['pid'] == int(nspid[-1]) == 1 and int(nspid[0]) == pid and
                generation(hoststat) == generation(identity['stat']), 'entry PID/generation mismatch')
        require(command('sudo','-n','readlink',f'/proc/{pid}/ns/pid') == identity['pidns'] and
                command('sudo','-n','readlink',f'/proc/{pid}/ns/net') == identity['netns'], 'entry namespace mismatch')
        # Persist only the settings relevant to this contract, never Config.Env.
        settings = dict(item.split('=',1) for item in meta['Config']['Env'])
        save(directory/'container.json', dict(id=meta['Id'], image=meta['Image'], owner=owner,
             host_pid=pid, host_stat=hoststat, nspid=nspid, identity=identity,
             limits={key:meta['HostConfig'][key] for key in ('Memory','MemorySwap','NanoCpus','CpusetCpus','NetworkMode','Privileged')},
             entrypoint=meta['Config']['Entrypoint'], command=meta['Config']['Cmd'],
             settings={key:settings.get(key) for key in (*FLAGS,'KEENPROXY_OBSERVER_CONTROL')},
             mounts=[{key:m[key] for key in ('Source','Destination','RW')} for m in meta['Mounts']]))
        require(meta['HostConfig']['NetworkMode']=='none' and meta['HostConfig']['Memory']==2147483648 and
                meta['HostConfig']['MemorySwap']==2147483648 and meta['HostConfig']['NanoCpus']==2000000000 and
                meta['HostConfig']['CpusetCpus']=='0-1', 'entry isolation changed')
        supervisor = subprocess.Popen(['sudo','-n',sys.executable,'-B',str(Path(__file__).with_name('exit_supervisor.py')),
                                      str(pid),str(directory/'attached.json'),str(directory/'trace.json')])
        await_file(directory/'attached.json', supervisor)
        (control/'entry-release').touch()
        for process, label in ((child,'shell'),(supervisor,'supervisor')):
            found, raw, usage = os.wait4(process.pid,0)
            process.returncode = os.waitstatus_to_exitcode(raw)
            save(directory/(label+'-wait4.json'), dict(pid=found,status=raw,cpu_ns=usage_ns(usage),maximum_rss_kib=usage.ru_maxrss))
            require(process.returncode == 0, label+' failed')
        final = json.loads(command('docker','inspect',container))[0]['State']
        save(directory/'state.json', {key:final[key] for key in ('Status','ExitCode','OOMKilled','Error')})
        success = changed is None and name != 'tampered-selected'
        require(final['Status']=='exited' and not final['OOMKilled'] and final['ExitCode']==(0 if success else 1), 'entry outcome mismatch')
        if success:
            value=json.loads((result/'container-entry.json').read_text())
            require(value['selected']==selected and not value['workload_started'], 'wrong consumer or workload entered')
            require(all(value['settings'][key]==('1'if selected else'0') for key in FLAGS), 'parent flags leaked')
            if selected:
                manifest=json.loads((out/'fixture/selected-manifest.json').read_text())
                for item in value['imports'].values():
                    path=Path(item['path']).name
                    expected=manifest['files'].get(path)
                    if expected:require(item['sha256']==expected, 'actual import hash mismatch')
                require(value['native_contract']['bind_callable'] and value['native_contract']['reference_callable'], 'native producer unavailable')
        else:
            require(not (result/'container-entry.json').exists(), 'failed entry fell back')
            error = (result/'entry-error.json')
            if name=='tampered-selected':
                require('prepared diagnostic version mismatch' in (result/'stress.log').read_text(), 'wrong import refusal')
            else:
                reason=json.loads(error.read_text())['reason']
                key = FLAGS[0] if changed=='baseline' else changed[0]
                require(reason==key+' must equal 1','wrong flag-specific refusal')
        require(not (result/'stress.json').exists(), 'workload verdict was generated')
        save(directory/'decision.json',dict(expected_success=success,verified=True,selected=selected,
             workload_started=False,live_timeout=None,current_byte_ack=None,quality=False))
    finally:
        if child is not None and child.returncode is None:
            require(command('docker','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',container)==owner,'refusing foreign stop')
            subprocess.run(['docker','kill',container],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            found,raw,usage=os.wait4(child.pid,0);child.returncode=os.waitstatus_to_exitcode(raw)
            save(directory/'failed-shell-wait4.json',dict(pid=found,status=raw,cpu_ns=usage_ns(usage)))
        if supervisor is not None and supervisor.returncode is None:
            found,raw,usage=os.wait4(supervisor.pid,0);supervisor.returncode=os.waitstatus_to_exitcode(raw)
            save(directory/'failed-supervisor-wait4.json',dict(pid=found,status=raw,cpu_ns=usage_ns(usage)))
        existing=command('docker','ps','-aq','--filter','name=^/'+container+'$')
        if existing:
            require(command('docker','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',container)==owner,'refusing foreign cleanup')
            command('docker','rm','-f',container)


def controller(root):
    admission();root.mkdir()
    require(os.environ.get('KEENPROXY_NO_LOAD')=='1','entry probe requires load prohibition')
    entry=str(Path(__file__).with_name('run_awg.py').resolve())
    fixtures={}
    for name, flags in (('default',[]),('original',['--collector','original']),('selected',['--collector','selected'])):
        destination=root/name
        result=waited([sys.executable,'-B',entry,'--work',str(destination),'--prepare-only','--container-entry-only',*flags],root/(name+'-prepare-wait4.json'))
        require(result['exit']==0,'real preparation failed')
        fixtures[name]=destination/'source/test/memory'
    denied=waited([sys.executable,'-B',entry,'--work',str(root/'forbidden')],root/'load-guard-wait4.json')
    require(denied['exit']!=0 and not (root/'forbidden').exists(),'load guard bypassed')
    # Independently bind the baseline's omitted flags to the actual old overlay,
    # rather than merely calling a missing-setting mutation the old behavior.
    old=command('git','show','8485f08e77a3de0c6d82b48568077ab7f2ebc9b2:test/release-observation/run_awg.py')
    replacements=[node for node in ast.walk(ast.parse(old)) if isinstance(node,ast.Call) and
                  isinstance(node.func,ast.Name) and node.func.id=='replace_once' and len(node.args)==3 and
                  isinstance(node.args[2],ast.Constant) and isinstance(node.args[2].value,str) and
                  'KEENPROXY_OBSERVER_CONTROL=/observer-control' in node.args[2].value]
    require(len(replacements)==1,'historical container command is ambiguous')
    before,after=(node.value for node in replacements[0].args[1:])
    historical=command('git','show','de56664399e030650afabb9a75e995e790bf5459:test/memory/run.sh')
    require(historical.count(before)==1,'historical mount changed')
    baseline=(fixtures['selected']/'run.sh').read_text()
    for key in FLAGS:baseline=baseline.replace(f'        -e {key}=1 \\\n','')
    require(function(baseline,'run_candidate_only')==function(historical.replace(before,after),'run_candidate_only'),
            'baseline command differs from the historical actual entry')
    save(root/'baseline-source.json',dict(source_sha='8485f08e77a3de0c6d82b48568077ab7f2ebc9b2',
         historical_overlay_sha256=hashlib.sha256(old.encode()).hexdigest(),actual_create_function_equal=True))
    image='keenproxy-entry-'+os.environ['GITHUB_RUN_ID']
    owner='entry-'+os.environ['GITHUB_RUN_ID']
    with (root/'image-build.log').open('w')as log:
        subprocess.run(['docker','build','--label','keenproxy.memory.owner='+owner,'-t',image,
                        '-f','test/memory/Dockerfile','test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
    cases=root/'cases';cases.mkdir()
    try:
        for name in ('default','original'):
            one(cases,fixtures[name],name,image,selected=False)
        one(cases,fixtures['selected'],'selected',image)
        one(cases,fixtures['selected'],'baseline',image,changed='baseline')
        for key in FLAGS:
            for value, label in ((None,'missing'),('0','wrong')):
                one(cases,fixtures['selected'],label+'-'+key.lower(),image,changed=(key,value))
        one(cases,fixtures['selected'],'tampered-selected',image)
        reference_format(root/'derived-reference-format',fixtures['selected'])
        actual=json.loads((cases/'selected/out/results/stress/container-entry.json').read_text())
        derived=json.loads((root/'derived-reference-format/result.json').read_text())
        require(derived['library_sha256']==actual['imports']['native_timeout_link.py']['sha256'],
                'gather/producer library differs from actual container import')
        save(root/'result.json',dict(entry_cases=9,all_expected=True,no_network_load=True,
             historical_measurements_used=False,live_timeout=None,current_byte_ack=None,
             resource_window_seconds=None,budget_cpu_seconds=None,quality=False,
             boundary='actual prepared run_candidate_only through docker start; entry stops before stress workload'))
    finally:
        require(command('docker','image','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',image)==owner,'foreign image cleanup')
        command('docker','image','rm','-f',image)


if __name__=='__main__':
    if sys.argv[1]=='controller':
        controller(Path(sys.argv[2]))
    else:
        admission();root=Path(sys.argv[1]);root.mkdir(parents=True)
        receipt=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'external-wait4.json')
        traces=[json.loads(p.read_text())for p in (root/'experiment/cases').glob('*/trace.json')]
        # Outer wait4 already encloses the host shell/supervisors. Normalize the
        # kernel's traced-child contribution, then add each owned entry once.
        full=receipt['cpu_ns']-sum(x['supervisor_reaped_children_ns']for x in traces)+sum(x['inclusive_cpu_ns']for x in traces)
        save(root/'accounting.json',dict(external_host_inclusive_ns=receipt['cpu_ns'],entry_traces=traces,
             normalized_runtime_cpu_ns=full,complete=receipt['exit']==0 and len(traces)==9,
             resource_window_seconds=None,budget_cpu_seconds=None,quality=False,
             scope='host controller/reaped descendants and nine owned entries through external wait4; image build daemon work is setup, not observer cost',
             gnu_time_is_separate=True))
        if receipt['exit']:raise SystemExit('container entry verification failed; facts retained')
