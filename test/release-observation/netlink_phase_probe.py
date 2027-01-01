"""Owned two-namespace, 32-stream input capture; no application or TCP payload."""
import atexit
import functools
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from mixed_cost_probe import save,ready,command

STREAMS=32
CAPTURES=32
PERIOD_NS=200000000


def own_identity():
    return dict(pid=os.getpid(),stat=Path('/proc/self/stat').read_text(),netns=os.readlink('/proc/self/ns/net'),pidns=os.readlink('/proc/self/ns/pid'))


def role_worker(role,root):
    if role not in('resources','echo','client')or str(root)!='/bank':raise RuntimeError('explicit owned diagnostic role required')
    from observer_cpu import Accounting
    from terminal_cpu import terminal_boundary
    from netlink_diagnostic import DiagnosticCollector
    if role=='echo':
        import observer as o
        ledger=o.CPU;ledger.threads.clear();o.OUT=root;o.ROLE=role
        # Whole-main-thread scope below includes import from CPU time zero once.
    else:
        ledger=Accounting()
        atexit.register(lambda:terminal_boundary(ledger,root/(role+'-terminal.json'),dict(workload_end_ns=time.monotonic_ns(),exit_callback_registered_first=True)))
    @ledger.measure('diagnostic-role',whole_thread=True)
    def run():
        if os.readlink('/proc/self/ns/net')==os.environ['DIAGNOSTIC_HOST_NETNS']:raise RuntimeError('host namespace forbidden')
        if role=='client':
            from normalization_identity_probe import namespace_target
            namespace_target(ledger,root)
        identity=own_identity();save(root/(role+'-target.json'),identity)
        request=dict(role=role,**identity,argv=sys.argv,exit_callback_first=True)
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as channel:
            channel.settimeout(5);channel.connect('/observer-control/socket');channel.sendall(json.dumps(request).encode()+b'\n')
            if channel.recv(64)!=b'attached\n':raise RuntimeError('own role attach failed')
        children=[];sockets=[];listener=None;commands=[]
        def own_command(*args):
            from launcher_boundary import wait_child
            with (root/'namespace-command-output.txt').open('a')as log:
                began=time.monotonic_ns();child=subprocess.Popen(list(args),stdout=log,stderr=subprocess.STDOUT)
                receipt=wait_child(child,began)
            commands.append(dict(argv=list(args),receipt=receipt));save(root/'namespace-command-wait4.json',commands)
            if receipt['status']!=0:raise RuntimeError('owned namespace setup command failed')

        try:
            if role=='resources':
                for name in('echo','client'):children.append(subprocess.Popen([sys.executable,'-B',__file__,'role',name,str(root)]))
                ready(root/'client-target.json');target=json.loads((root/'client-target.json').read_text())
                if target['netns']==identity['netns']or int(target['stat'].rsplit(')',1)[1].split()[1])!=os.getpid():raise RuntimeError('own distinct namespace target failed')
                # Both endpoints are inside this network-none container and its own child netns.
                own_command('ip','link','add','diag-a','type','veth','peer','name','diag-b')
                own_command('ip','link','set','diag-b','netns',str(target['pid']))
                for args in [('addr','add','192.0.2.1/30','dev','diag-a'),('link','set','diag-a','up'),('link','set','lo','up')]:own_command('ip',*args)
                for args in [('addr','add','192.0.2.2/30','dev','diag-b'),('link','set','diag-b','up'),('link','set','lo','up')]:own_command('nsenter','-t',str(target['pid']),'-n','ip',*args)
                routes=[]
                for argv in [('ip','route','show','default'),('nsenter','-t',str(target['pid']),'-n','ip','route','show','default')]:
                    from launcher_boundary import wait_child
                    began=time.monotonic_ns();child=subprocess.Popen(argv,stdout=subprocess.PIPE)
                    raw=child.stdout.read(4097);receipt=wait_child(child,began);child.stdout.close()
                    commands.append(dict(argv=list(argv),receipt=receipt));save(root/'namespace-command-wait4.json',commands)
                    if receipt['status']!=0 or len(raw)>4096:raise RuntimeError('owned route query incomplete')
                    routes.append(raw.decode().strip())
                if routes!=['','']:raise RuntimeError('external route forbidden')
                save(root/'network-isolation.json',dict(default_routes=routes,namespace_targets=[identity,target]))
                (root/'network-ready').touch()
                for child in children:
                    if child.wait()!=0:raise RuntimeError('owned namespace role failed')
            elif role=='client':
                ready(root/'network-ready');ready(root/'listener-ready')
                for _ in range(STREAMS):
                    sock=socket.socket();sock.settimeout(5);sock.connect(('192.0.2.1',18080));sockets.append(sock)
                save(root/'client-sockets.json',socket_inventory(sockets));(root/'connections-ready').touch()
                ready(root/'release-sockets')
            else:
                ready(root/'network-ready')
                listener=socket.socket();listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);listener.bind(('192.0.2.1',18080));listener.listen(128);listener.settimeout(5);(root/'listener-ready').touch()
                for _ in range(STREAMS):sockets.append(listener.accept()[0])
                ready(root/'connections-ready');save(root/'echo-sockets.json',socket_inventory(sockets))
                target=json.loads((root/'client-target.json').read_text());rawroot=root/'netlink'
                if target['netns']==identity['netns']:raise RuntimeError('namespace alias')
                o.Collector=functools.partial(DiagnosticCollector,diagnostic=rawroot)
                captures=[];scheduled=time.monotonic_ns()
                for index in range(CAPTURES):
                    if index:
                        remaining=(scheduled-time.monotonic_ns())/1e9
                        if remaining<0:raise RuntimeError('diagnostic capture cadence overrun')
                        time.sleep(remaining)
                    began=time.monotonic_ns();pair={}
                    for label,pid in [('daemon',os.getpid()),('server',target['pid'])]:pair[label]=o.namespace_tcp(pid)
                    captures.append(dict(index=index,scheduled_ns=scheduled,began_ns=began,finished_ns=time.monotonic_ns(),tcp=pair));scheduled+=PERIOD_NS
                save(root/'captures.json',captures)
                # The original observer closes/reaps its collectors in their original order.
                o.finish();verify_inputs(root);(root/'release-sockets').touch()
        finally:
            if role=='echo':(root/'release-sockets').touch()
            for sock in sockets:sock.close()
            if listener is not None:listener.close()
            for child in children:
                if child.poll()is None:child.terminate();child.wait(timeout=5)
            if role!='echo':ledger.close()
    run()


def socket_inventory(sockets):
    return dict(owner=own_identity(),sockets=[dict(fd=s.fileno(),inode=os.fstat(s.fileno()).st_ino,local=list(s.getsockname()),peer=list(s.getpeername()),cookie=int.from_bytes(s.getsockopt(socket.SOL_SOCKET,57,8),sys.byteorder))for s in sockets])


def verify_inputs(root):
    """Compare actual owned socket inodes and replay the exact parser decisions."""
    import base64,copy,struct
    from namespace_collector import decode_record
    from netlink_diagnostic import replay
    captures=json.loads((root/'captures.json').read_text());targets=[json.loads((root/(name+'-sockets.json')).read_text())for name in('echo','client')]
    inodes=[int(t['owner']['netns'].split('[')[1][:-1])for t in targets]
    if len(set(inodes))!=2:raise RuntimeError('namespace inode not distinct')
    if len(captures)!=CAPTURES:raise RuntimeError('missing scheduled capture')
    if len(set(s['inode']for t in targets for s in t['sockets']))!=2*STREAMS:raise RuntimeError('own socket inode overlap')
    verdicts=[]
    for label,target,inode in zip(('daemon','server'),targets,inodes):
        stream=[frame['tcp'][label]for frame in captures];pid=stream[0]['observer_child_pid']
        path=root/'netlink'/f'netlink-{pid}.jsonl';meta=json.loads(path.with_suffix('.json').read_text());raw=path.read_bytes()
        if not meta['complete']or meta['bytes']!=len(raw)or meta['sha256']!=hashlib.sha256(raw).hexdigest():raise RuntimeError('incomplete original netlink transcript')
        records=[json.loads(l)for l in raw.splitlines()];header=records.pop(0)
        if int(header['netns'].split('[')[1][:-1])!=inode or header['pid']!=pid:raise RuntimeError('transcript owner mismatch')
        if header['context']!=json.loads((root/'netlink/context.json').read_text()):raise RuntimeError('transcript invocation mismatch')
        for key,name in [('collector_sha256','namespace_collector.py'),('recorder_sha256','netlink_diagnostic.py')]:
            if header[key]!=hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest():raise RuntimeError('transcript source mismatch')
        if len(expected:={s['inode']:s for s in target['sockets']})!=STREAMS:raise RuntimeError('duplicate own socket inode')
        for index,frame in enumerate(stream):
            if frame['observer_child_pid']!=pid or frame['sequence']!=index+1:raise RuntimeError('collector generation or sequence changed')
            rows=[decode_record(r)for r in frame['sockets']]
            if frame['namespace_inode']!=inode or len(rows)!=STREAMS or{r['inode']for r in rows}!=set(expected):raise RuntimeError('owned namespace socket membership')
            for r in rows:
                s=expected[r['inode']]
                if r['local']!=s['local']or r['peer']!=s['peer']or r['cookie'][0]+(r['cookie'][1]<<32)!=s['cookie']or r['state']!=1:raise RuntimeError('owned socket identity')
        # Echo has not exited here. Its ledger already holds the two final waits;
        # compare breakdowns now and leave full host reconciliation to the caller.
        import observer
        waits=[r for r in observer.CPU.children if r['pid']==pid]
        if len(waits)!=1:raise RuntimeError('collector final wait missing or duplicate')
        final=waits[0]['user_ns']+waits[0]['system_ns'];breakdown=sum(meta['cpu_ns'].values())+meta['meter_bookkeeping_ns']
        if breakdown>final:raise RuntimeError('phase CPU overlaps or exceeds final wait')
        if meta['maximum_rss_kib']>384*1024:raise RuntimeError('collector RSS ceiling exceeded')
        if len(meta['samples'])!=CAPTURES or meta['requests']!=CAPTURES:raise RuntimeError('missing measured request')
        original=[{k:f[k]for k in('sequence','sockets','output')}for f in stream]
        if replay(records)!=original:raise RuntimeError('actual parser replay differs')
        cases={}
        for fault in('missing-done','foreign-sequence','corruption'):
            changed=copy.deepcopy(records)
            packets=[i for i,r in enumerate(changed)if r['kind']=='datagram']
            terminal=None;done_slice=None
            for i in packets:
                packet=base64.b64decode(changed[i]['raw']);offset=0
                while offset<len(packet):
                    length,kind=struct.unpack_from('=IH',packet,offset)
                    if kind==3:terminal=i;done_slice=(offset,offset+((length+3)&~3));break
                    offset+=(length+3)&~3
                if terminal is not None:break
            if terminal is None:raise RuntimeError('original completion unavailable')
            if fault=='missing-done':
                packet=base64.b64decode(changed[terminal]['raw']);packet=packet[:done_slice[0]]+packet[done_slice[1]:]
                if packet:changed[terminal].update(raw=base64.b64encode(packet).decode(),bytes=len(packet))
                else:changed.pop(terminal)
            else:
                i=packets[0];packet=bytearray(base64.b64decode(changed[i]['raw']))
                if fault=='foreign-sequence':struct.pack_into('=I',packet,8,99999)
                else:struct.pack_into('=I',packet,0,1)
                changed[i]['raw']=base64.b64encode(packet).decode()
            try:replay(changed)
            except (RuntimeError,ValueError)as exc:cases[fault]=dict(refused=True,reason=str(exc))
            else:raise RuntimeError('invalid transcript accepted')
        verdicts.append(dict(label=label,namespace_inode=inode,pid=pid,captures=len(stream),records=sum(len(f['sockets'])for f in stream),bytes=len(raw),transcript_sha256=meta['sha256'],cpu=meta,final_wait4=waits[0],phase_plus_meter_ns=breakdown,residual_ns=final-breakdown,replay_equal=True,negative_cases=cases))
    save(root/'verified-inputs.json',dict(namespaces_distinct=True,own_connections=STREAMS,results=verdicts,no_payload=True,not_an_AWG_measurement=True))


def main(root):
    from common import admission
    from run_awg import start_control,finish_control,final_accounting
    from launcher_boundary import set_scope
    admission();root.mkdir(parents=True);bank=root/'bank';bank.mkdir();bank.chmod(0o777);rawroot=bank/'netlink';rawroot.mkdir();rawroot.chmod(0o777)
    save(rawroot/'context.json',dict(run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],sha=os.environ['GITHUB_SHA']))
    sources=root/'sources';sources.mkdir()
    for name in('netlink_diagnostic.py','netlink_phase_probe.py','namespace_collector.py','observer.py','observer_cpu.py'):
        (sources/name).write_bytes(Path(__file__).with_name(name).read_bytes())
    image='netlink-phases-'+os.environ['GITHUB_RUN_ID']
    with(root/'build.log').open('w')as log:subprocess.run(['docker','build','-t',image,'-f','test/memory/Dockerfile','test/memory'],stdout=log,stderr=subprocess.STDOUT,check=True)
    control=root/'control';manager=start_control(control);cid=None
    context=json.loads((control/'normalization-context.json').read_text())
    save(rawroot/'context.json',dict(run_id=context['run_id'],attempt=context['attempt'],sha=context['sha'],invocation=context['invocation']))
    try:
        cid=command('docker','create','--label','keenproxy.memory.owner='+image,'--network','none','--privileged','--memory','2g','--memory-swap','2g','--cpus','2','--cpuset-cpus','0-1','--entrypoint','python3',
          '-e','GOMEMLIMIT=320MiB','-e','KEENPROXY_EXACT_BINDING=1','-e','KEENPROXY_OBSERVER_CONTROL=/observer-control','-e','DIAGNOSTIC_HOST_NETNS='+os.readlink('/proc/self/ns/net'),
          '-v',str(Path(__file__).parent.resolve())+':/observer:ro','-v',str(bank.resolve())+':/bank','-v',str(control.resolve())+':/observer-control',image,'-B','/observer/netlink_phase_probe.py','role','resources','/bank')
        created=json.loads(command('docker','inspect',cid))[0]
        mounts={m['Destination']:(m['Source'],m['RW'])for m in created['Mounts']}
        expected_mounts={'/observer':(str(Path(__file__).parent.resolve()),False),'/bank':(str(bank.resolve()),True),'/observer-control':(str(control.resolve()),True)}
        if mounts!=expected_mounts or len(created['Mounts'])!=3 or created['Config']['Labels'].get('keenproxy.memory.owner')!=image:raise RuntimeError('owned diagnostic mounts changed')
        save(root/'created-mounts.json',dict(id=cid,owner=image,mounts=mounts))
        command('docker','start',cid)
        if int(command('docker','wait',cid))!=0:raise RuntimeError('owned diagnostic container failed')
        state=json.loads(command('docker','inspect',cid))[0]
        limits={k:state['HostConfig'][k]for k in('NetworkMode','Memory','MemorySwap','NanoCpus','CpusetCpus','Privileged')}
        save(root/'container-state.json',dict(id=state['Id'],owner=state['Config']['Labels']['keenproxy.memory.owner'],image=state['Image'],limits=limits,state=state['State']))
        if limits!=dict(NetworkMode='none',Memory=2147483648,MemorySwap=2147483648,NanoCpus=2000000000,CpusetCpus='0-1',Privileged=True):raise RuntimeError('original isolation or limits changed')
        if state['State']['OOMKilled']or state['State']['ExitCode']!=0 or state['State']['Status']!='exited':raise RuntimeError('owned container exit incomplete')
    except BaseException as exc:
        save(root/'primary-failure.json',dict(type=type(exc).__name__,reason=str(exc)))
        raise
    finally:
        primary_active=sys.exc_info()[0]is not None
        cleanup_errors=[]
        if cid:
            try:
                if command('docker','inspect','--format','{{ index .Config.Labels "keenproxy.memory.owner" }}',cid)!=image:raise RuntimeError('foreign container cleanup refused')
                with(root/'roles.log').open('w')as log:subprocess.run(['docker','logs',cid],stdout=log,stderr=subprocess.STDOUT)
                command('docker','rm','-f',cid)
            except Exception as exc:cleanup_errors.append(type(exc).__name__+': '+str(exc))
        try:external=finish_control(control,manager)
        except Exception as exc:cleanup_errors.append(type(exc).__name__+': '+str(exc))
        try:command('docker','image','rm','-f',image)
        except Exception as exc:cleanup_errors.append(type(exc).__name__+': '+str(exc))
        save(root/'cleanup.json',dict(errors=cleanup_errors,primary_preserved=primary_active))
        if cleanup_errors and not primary_active:raise RuntimeError('owned cleanup incomplete')

    accounting=final_accounting(dict(complete=True,errors=[],duration_seconds=None,exclusive_role_cpu_ns={}),bank,control,external)
    save(root/'accounting.json',accounting)
    if not accounting['measurement_complete']or not accounting['roles_successful']:raise RuntimeError('diagnostic accounting incomplete')
    rss={role:json.loads((control/(role+'-trace.json')).read_text())['maximum_rss_kib']for role in('resources','echo','client')}
    if any(value>384*1024 for value in rss.values()):raise RuntimeError('owned role RSS ceiling exceeded')
    save(root/'rss.json',dict(roles=rss,ceiling_kib=384*1024,not_a_daemon_admission=True))
    set_scope(accounting,[external],measure_only=True)
    return 0


if __name__=='__main__':
    if sys.argv[1]=='role':role_worker(sys.argv[2],Path(sys.argv[3]))
    else:
        from launcher_boundary import consume_child,entry
        consume_child();raise SystemExit(entry(lambda:main(Path(sys.argv[1]))))
