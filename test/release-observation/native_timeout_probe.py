"""CI-only native handler -> selected reference -> real gather; no traffic."""
import copy
import hashlib
import importlib
import json
import os
from pathlib import Path
import shutil
import socket
import socketserver
import sys
from unittest.mock import patch

from common import admission, require, save
from prepare_selection_probe import archive
from sampler_checks import waited

ARTIFACT = 18320645992
SIZE = 19412408
DIGEST = '9157a1600f0be3a3fb707a2f32ae777d53cf9e722bff84358faf52e9a458323a'
SOURCE_RUN = 52942029524
SOURCE_SHA = '0da38b63349b18c6fbdaed2311126eb9ac920d95'


def exercise(fixture, original_bank, root):
    """Execute the prepared native handler with socket/clock/observer input doubles.

    The observer input is a saved callback bank, never a new socket measurement.
    The installed link producer and the native save/timeout/finally paths are real.
    """
    sys.path.insert(0, str(fixture))
    import ci_observer as observer
    import scenario
    link_module = importlib.import_module('native_timeout_link')
    require(Path(observer.SELECTED_LOADED['base_file']).parent == fixture, 'prepared base not loaded')
    require(Path(scenario.__file__).parent == fixture, 'prepared handler not loaded')
    require(observer.SELECTED_VARIANT == json.loads((fixture/'selected-manifest.json').read_text()), 'prepared manifest mismatch')
    bank = copy.deepcopy(original_bank)
    timeout = next(x for x in bank['bound_callbacks'] if x['event'] == 'timeout')
    writes = [x for x in bank['bound_callbacks'] if x['event'] == 'begin' and x['cid'] == timeout['cid']]
    require([x['op'] for x in writes] == [2,3], 'saved operation sequence changed')
    close = next(x for x in bank['events'] if x['event']=='close' and x['cid']==timeout['cid'])
    native_ns = (timeout['at_ns'] + close['at_ns']) // 2
    publication = root/'server-active.json';calls=[];sockets=[];servers=[]
    link = observer.NATIVE_TIMEOUT_LINK
    link.events.extend(bank['events'])
    link.attempted.update(bank['latest_attempted'])
    link.attempted[timeout['cid']] = writes[0]

    def observe(kind, cid=None, **kw):
        calls.append(dict(kind=kind,cid=cid,action=kw.get('action'),bytes=len(kw.get('data') or b'')))
        if kind=='begin' and kw.get('action')=='write':
            index=sum(x['kind']=='begin' and x['action']=='write' for x in calls)-1
            link.attempted[timeout['cid']] = writes[index]
        return timeout['cid']

    class OwnedSocket:
        def __init__(self, timed):self.timed=timed;self.reads=0;self.writes=0;self.closed=False;self.calls=[]
        def settimeout(self, value):self.calls.append(['settimeout',value])
        def recv(self, size):
            self.calls.append(['recv',size]);self.reads+=1
            return b'x'*(8192 if self.reads==1 else 57344) if self.timed and self.reads<=2 else b''
        def sendall(self, data):
            self.calls.append(['sendall',len(data)]);self.writes+=1
            if self.writes==2:raise socket.timeout('derived saved op3 timeout')
        def shutdown(self, how):self.calls.append(['shutdown',how])
        def close(self):self.calls.append(['close']);self.closed=True

    class Server:
        def __init__(self, address, handler):self.RequestHandlerClass=handler;servers.append(self)
        def serve_forever(self):pass
        def shutdown(self):pass
        def server_close(self):pass
        finish_request=socketserver.BaseServer.finish_request
        process_request=socketserver.BaseServer.process_request
        shutdown_request=socketserver.TCPServer.shutdown_request
        close_request=socketserver.TCPServer.close_request

    class Thread:
        def __init__(self, **kw):pass
        def start(self):pass
        def join(self, timeout):require(timeout==3,'native thread join changed')

    class Stop:
        def set(self):pass
        def wait(self):
            # Actual BaseServer finish_request constructs the actual prepared TCP handler;
            # actual TCPServer shutdown_request then closes the controlled socket naturally.
            tcp=next(x for x in servers if x.RequestHandlerClass.__name__=='TCP')
            for timed in (True,False):
                owned=OwnedSocket(timed);sockets.append(owned)
                tcp.process_request(owned,tuple(timeout['peer']))

    def forbid(*a,**kw):raise RuntimeError('network or new observation forbidden')
    controlled = dict(pid=timeout['task_identity']['pid'],tid=timeout['tid'],monotonic_ns=native_ns)
    # No actual socket, observer sampler, task registration or TCP/proc collection runs here.
    with patch.object(scenario.socketserver,'ThreadingTCPServer',Server), \
         patch.object(scenario.socketserver,'ThreadingUDPServer',Server), \
         patch.object(scenario.threading,'Thread',Thread), \
         patch.object(scenario.threading,'Event',Stop), \
         patch.object(scenario.signal,'signal',lambda *a:None), \
         patch.object(scenario.time,'monotonic',return_value=native_ns/1e9), \
         patch.object(socket,'socket',side_effect=forbid), \
         patch.object(observer,'start',lambda role:None), \
         patch.object(observer,'finish',lambda:None), \
         patch.object(observer,'observe',side_effect=observe), \
         patch.object(observer,'checkpoint',lambda *a:None), \
         patch.object(link_module,'identity',return_value=(controlled['pid'],controlled['tid'])), \
         patch.object(observer,'tcp_info',side_effect=forbid), \
         patch.object(observer,'sample',side_effect=forbid):
        scenario.echo_server(publication)
    native=json.loads(publication.read_text())
    require(native['timeout_count']==1 and native['tcp_connections']==0 and len(native['timeouts'])==1,'native publication or close changed')
    require(all(x.closed for x in sockets),'native socket close missing')
    require(sockets[0].calls==[['settimeout',5],['recv',65536],['sendall',8192],['recv',65536],['sendall',57344],['shutdown',1],['close']], 'native timeout I/O changed')
    require(sockets[1].calls==[['settimeout',5],['recv',65536],['shutdown',1],['close']], 'native EOF I/O changed')
    require(sum(x['kind']=='timeout' for x in calls)==1 and sum(x['kind']=='close' for x in calls)==2,'native observer callback sequence changed')
    require(native['timeouts'][0]['selected_ref'] is not None,'native reference absent')
    save(root/'handler.json',dict(derived=True,source_run=SOURCE_RUN,controlled=controlled,
         calls=calls,socket_calls=[x.calls for x in sockets],native=native,loaded=observer.SELECTED_LOADED,
         handler_file=scenario.__file__,handler_sha256=hashlib.sha256(Path(scenario.__file__).read_bytes()).hexdigest(),
         link_file=link_module.__file__,link_sha256=hashlib.sha256(Path(link_module.__file__).read_bytes()).hexdigest(),
         limitation='saved op3 callback inputs; controlled identity, clock and socket timeout; no new kernel event, ACK or thread-lifetime evidence'))
    # Same selected writer and same gather functions used by run_awg.summarize.
    from native_timeout_link import save_selected,gather_bank,gather_native,read_gathered,resolve,key
    staged=root/'bank';shutil.copytree(original_bank_path,staged)
    save_selected(staged/'echo-selected.json',bank)
    require(json.loads((staged/'echo-selected.json').read_text())==original_bank,'selected target changed in serialization')
    evidence=root/'gather';evidence.mkdir()
    gather_bank(staged,evidence);gather_native(publication,evidence)
    # The consumer reads only gathered paths. Removing the staging tree prohibits fallback.
    shutil.rmtree(staged)
    gathered=json.loads((evidence/'checkpoint-echo-selected.json').read_text())
    event=json.loads((evidence/'server-active.json').read_text())['timeouts'][0]
    require(gathered==original_bank,'gather changed original callback bank')
    reader=read_gathered(evidence)
    save(root/'gathered-reader.json',reader)
    require(reader['reference_coverage'],'actual gathered reader rejected valid link')
    accepted,reason=resolve(event,gathered)
    require(accepted,'valid derived native link rejected: '+reason)
    decisions=[dict(name='unchanged-op3',accepted=accepted,reason=reason,derived=True)]
    for name in ('previous-op2','foreign-owner','foreign-peer','missing','stale','ambiguous'):
        value=copy.deepcopy(gathered);changed=copy.deepcopy(event)
        if name=='previous-op2':changed['selected_ref']['id']=key(writes[0])
        elif name=='missing':changed['selected_ref']['id']='nt1:missing'
        else:
            target=copy.deepcopy(timeout);target['at_ns']-=1
            if name=='foreign-owner':target['task_identity']['pid']+=1
            elif name=='foreign-peer':target['peer'][0]='127.0.0.2'
            elif name=='stale':
                proof=copy.deepcopy(next(x for x in value['exact_bindings'] if x['id']==target['binding_id']))
                proof['id']+=':derived-stale';proof['fresh']['at_ns']=target['tcp']['snapshot_begin_ns']-1
                target['binding_id']=proof['id'];target['task_identity']['binding_id']=proof['id']
                value['exact_bindings'].append(proof);value['events'].append(target)
            value['bound_callbacks'].append(target)
            if name=='ambiguous':value['bound_callbacks'].append(copy.deepcopy(target))
            changed['selected_ref']['id']=key(target)
        ok,why=resolve(changed,value)
        require(not ok,'invalid reference admitted: '+name)
        original_ok,original_reason=resolve(event,value)
        require(original_ok,'derived target damaged original op3: '+name+' '+original_reason)
        decisions.append(dict(name=name,accepted=ok,reason=why,original_op3_still_valid=original_ok,derived=True))
    expected={'previous-op2':'reference-op','foreign-owner':'reference-owner','foreign-peer':'reference-peer',
              'missing':'missing-reference-object','stale':'timeout-chronology','ambiguous':'ambiguous-reference-object'}
    require(all(d['reason']==expected[d['name']] for d in decisions[1:]),'wrong narrow refusal reason')
    save(root/'decisions.json',decisions)
    from active_binding import check_bank,check_timeout_bank
    from timeout_binding_probe import bindings
    require(not check_bank(gathered) and check_timeout_bank(gathered),'original 32 versus 33+1 distinction changed')
    old=bindings(gathered);require(old['ok'],'saved seven narrow refusals changed')
    save(root/'original-narrow-decisions.json',old)
    accounting_path=original_bank_path.parent.parent.parent/'accounting.json'
    historical=json.loads(accounting_path.read_text())
    require(historical['complete'] and historical['exclusive_fraction_two_cores'] > .05,'historical CPU refusal changed')
    save(root/'historical-cpu-refusal.json',dict(source_run=SOURCE_RUN,source_sha=SOURCE_SHA,
         source_sha256=hashlib.sha256(accounting_path.read_bytes()).hexdigest(),
         original_accounting=historical,accepted=False,not_replay_cost=True))
    # This replay has no resource-frame window; its CPU cannot replace the historical one.
    save(root/'limits.json',dict(files={p.name:p.stat().st_size for p in evidence.iterdir()},
         json_limit=2*1024**2,trace_limit=16*1024**2,resource_window_seconds=None,budget_cpu_seconds=None,
         overall_quality=False,reason='no live resource observation in derived link replay',
         historical_cpu_refusal_preserved=True,not_awg_acceptance=True))


def controller(root):
    global original_bank_path
    root.mkdir();os.environ['KEENPROXY_NO_LOAD']='1'
    entry=str(Path(__file__).with_name('run_awg.py').resolve())
    for name,flags in [('default',[]),('selected',['--collector','selected'])]:
        receipt=waited([sys.executable,'-B',entry,'--work',str(root/name),'--prepare-only',*flags],root/(name+'-wait4.json'))
        require(receipt['exit']==0,'real preparation failed')
        result=json.loads((root/name/'evidence/preparation.json').read_text())
        require(not result['workload_started'] and result['collector']==('original' if name=='default' else 'selected'),'unsafe preparation selection')
    denied=waited([sys.executable,'-B',entry,'--work',str(root/'forbidden')],root/'forbidden-wait4.json')
    require(denied['exit']!=0 and not (root/'forbidden').exists(),'load guard bypass')
    source=archive(root/'source-archive',ARTIFACT,SIZE,DIGEST,SOURCE_RUN)
    metadata=json.loads((root/'source-archive/api.json').read_text())
    require(metadata['workflow_run']['head_sha']==SOURCE_SHA,'source SHA changed')
    original_bank_path=source/'timeout-binding/experiment/results/observer'
    value=json.loads((original_bank_path/'echo-selected.json').read_text())
    save(root/'source-binding.json',dict(artifact=ARTIFACT,run=SOURCE_RUN,head_sha=SOURCE_SHA,zip_sha256=DIGEST,
         members={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in original_bank_path.iterdir() if p.is_file()},
         fixture='derived saved op3; original archive retained untouched'))
    os.environ['KEENPROXY_EXACT_BINDING']='1';os.environ['KEENPROXY_TIMEOUT_BINDING']='1'
    # Import the prepared copy first: its manifest verifies every loaded helper, including this link.
    fixture=(root/'selected/source/test/memory').resolve()
    for name in ('native_timeout_link','selected_adapter','observer_base','ci_observer','scenario'):
        sys.modules.pop(name,None)
    exercise(fixture,value,root)
    save(root/'result.json',dict(reference_transfer_verified=True,gather_verified=True,network_scenarios_started=0,
         fresh_kernel_measurements=0,default_original=True,no_silent_fallback=True,overall_quality=False,
         historical_cpu_and_identity_refusals_unmodified=True,not_awg_acceptance=True))


if __name__=='__main__':
    if sys.argv[1]=='controller':controller(Path(sys.argv[2]))
    else:
        admission();root=Path(sys.argv[1]);root.mkdir(parents=True)
        receipt=waited([sys.executable,'-B',__file__,'controller',str(root/'experiment')],root/'controller-wait4.json')
        save(root/'accounting.json',dict(external_inclusive_cpu_ns=receipt['cpu_ns'],exit=receipt['exit'],
             children_included_not_added_again=True,resource_window_seconds=None,budget_cpu_seconds=None,
             overall_quality=False,scope='complete replay controller and children through external wait4; not live observer cost'))
        if receipt['exit']:raise SystemExit('native timeout reference verification failed; raw data retained')
