"""Selected diagnostic adapter; never changes the base observer or application I/O."""
import copy
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from write_frontier import valid
from native_timeout_link import NativeTimeoutLink, save_selected


def task_start(pid,tid,receipt=None):
    """Read one task identity; optional receipts preserve failures without retries."""
    path=f'/proc/{pid}/task/{tid}/stat';fd=None;stage='open'
    if receipt is not None:receipt.update(pid=pid,tid=tid,path=path,at_ns=time.monotonic_ns())
    try:
        fd=os.open(path,os.O_RDONLY)
        if receipt is not None:receipt.update(fd=fd,opened_ns=time.monotonic_ns())
        stage='pread';raw=os.pread(fd,4096,0)
        if receipt is not None:receipt.update(read_finished_ns=time.monotonic_ns(),read_bytes=len(raw))
        stage='parse'
        if not raw or len(raw)==4096:raise RuntimeError('incomplete fresh stat')
        value=int(raw.rsplit(b')',1)[1].split()[19])
        if receipt is not None:receipt.update(starttime=value)
        return value
    except Exception as exc:
        if receipt is not None:receipt.update(error=dict(stage=stage,type=type(exc).__name__,errno=getattr(exc,'errno',None)))
        raise
    finally:
        try:
            if fd is not None:
                try:
                    os.close(fd)
                    if receipt is not None:receipt.update(closed_ns=time.monotonic_ns(),close_result=0)
                except OSError as exc:
                    if receipt is not None:receipt.update(close_error=dict(type=type(exc).__name__,errno=exc.errno))
                    raise
        finally:
            if receipt is not None:receipt.update(finished_ns=time.monotonic_ns())


def install(o,producer=None):
    manifest=json.loads(Path(__file__).with_name('selected-manifest.json').read_text())
    if Path(o.__file__).resolve()!=Path(__file__).with_name('observer_base.py').resolve():raise RuntimeError('unexpected loaded base observer')
    loaded=dict(base_file=o.__file__,base_sha256=hashlib.sha256(Path(o.__file__).read_bytes()).hexdigest(),adapter_file=__file__,adapter_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest())
    for name,digest in manifest['files'].items():
        if hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()!=digest:raise RuntimeError('prepared diagnostic version mismatch')
    o.SELECTED_VARIANT=manifest;o.SELECTED_LOADED=loaded
    registrations={};bindings=producer.sequence("exact_bindings")if producer else [];bound_callbacks=producer.sequence("bound_callbacks")if producer else []
    timeout_binding=os.environ.get('KEENPROXY_TIMEOUT_BINDING')=='1'
    if timeout_binding and os.environ.get('KEENPROXY_EXACT_BINDING')!='1':raise RuntimeError('timeout binding requires exact binding')
    files={};threads={};owners={};proof=producer.sequence("proof")if producer else [];closed=producer.sequence("closed")if producer else [];attempted={};active={};events=producer.sequence("events")if producer else [];targets={};lock=threading.RLock()
    links=NativeTimeoutLink(events,attempted)
    o.NATIVE_TIMEOUT_LINK=links
    @o.CPU.measure('selected_native_timeout_bind')
    def native_bind(cid,peer,operation):
        try:links.bind(cid,peer,operation)
        except Exception as exc:o.error('native timeout reference '+str(exc))
    @o.CPU.measure('selected_native_timeout_reference')
    def native_reference(peer,operation):
        return links.reference(peer,operation)
    o.native_timeout_bind=native_bind;o.native_timeout_reference=native_reference
    original={k:getattr(o,k)for k in ('observe','sample','sched','track','finish')}
    def emit(event,value):
        if producer:
            if event=="held-read":producer.scheduled(value)
            else:producer.record(event,value)
    def start(pid,tid,receipt=None):
        if not producer:return task_start(pid,tid)if receipt is None else task_start(pid,tid,receipt=receipt)
        retained=receipt if receipt is not None else {}
        producer.fresh_start(retained)
        try:return task_start(pid,tid,receipt=retained)
        finally:emit('fresh',dict(owner_pid=os.getpid(),receipt=retained))
    def retire(key):
        for fd in files.pop(key):
            emit('fd',dict(operation='held-close-begin',owner_pid=os.getpid(),pid=key[0],tid=key[1],fd=fd,**(dict(producer_registration_id=registrations[key]['producer_registration_id'])if producer else {})))
            try:os.close(fd)
            except OSError as exc:
                emit('fd',dict(operation='held-close-error',owner_pid=os.getpid(),pid=key[0],tid=key[1],fd=fd,errno=exc.errno));raise
            emit('fd',dict(operation='held-close',owner_pid=os.getpid(),pid=key[0],tid=key[1],starttime=owners[key],fd=fd,**(dict(producer_registration_id=registrations[key]['producer_registration_id'])if producer else {})))
            try:os.pread(fd,4096,0)
            except OSError as exc:
                if exc.errno!=9:raise
                closed.append(dict(pid=key[0],tid=key[1],starttime=owners[key],fd=fd,errno=exc.errno,at_ns=time.monotonic_ns(),**(dict(producer_registration_id=registrations[key]['producer_registration_id'])if producer else {})))
            else:raise RuntimeError('selected FD close failed')
        owners.pop(key);threads.pop(key,None)
    def register(pid,tid,thread=None):
        key=(pid,tid)
        if key in files:
            stage='held-stat-read';raw=None
            try:
                raw=os.pread(files[key][1],4096,0);stage='held-stat-parse'
                if not raw or len(raw)==4096 or int(raw.rsplit(b')',1)[1].split()[19])!=owners[key]:raise RuntimeError('selected held identity changed')
            except BaseException as exc:
                emit('registration-error',dict(pid=pid,tid=tid,stage=stage,fd=files[key][1],type=type(exc).__name__,errno=getattr(exc,'errno',None),read_bytes=len(raw)if raw is not None else None));raise
            emit('registration-check',dict(pid=pid,tid=tid,starttime=owners[key],held_stat_fd=files[key][1],read_bytes=len(raw)))
            return
        registration_began=time.monotonic_ns()
        generation=producer.registration_start()if producer else None
        emit('registration-attempt',dict(pid=pid,tid=tid,owner_pid=os.getpid(),started_ns=registration_began,producer_registration_id=generation))
        opened=[];registration_stage='fresh-before'
        try:
            before=start(pid,tid)
            for name in ('schedstat','stat'):
                registration_stage='open-'+name
                opened.append(os.open(f'/proc/{pid}/task/{tid}/{name}',os.O_RDONLY))
                emit('fd',dict(operation='held-open',owner_pid=os.getpid(),pid=pid,tid=tid,purpose=name,fd=opened[-1],path=f'/proc/{pid}/task/{tid}/{name}',producer_registration_id=generation))
            registration_stage='held-owner'
            for fd,name in zip(opened,('schedstat','stat')):
                if os.readlink(f'/proc/self/fd/{fd}')!=f'/proc/{pid}/task/{tid}/{name}':
                    raise RuntimeError('selected registration FD owner mismatch')
            registration_stage='fresh-after'
            if start(pid,tid)!=before:raise RuntimeError('selected task changed during registration')
        except BaseException as exc:
            emit('registration-error',dict(pid=pid,tid=tid,producer_registration_id=generation,stage=registration_stage,type=type(exc).__name__,errno=getattr(exc,'errno',None)))
            for fd in opened:
                try:os.close(fd)
                except OSError as close_error:
                    emit('fd',dict(operation='partial-registration-close-error',owner_pid=os.getpid(),pid=pid,tid=tid,fd=fd,producer_registration_id=generation,errno=close_error.errno));raise
                emit('fd',dict(operation='partial-registration-close',owner_pid=os.getpid(),pid=pid,tid=tid,fd=fd,producer_registration_id=generation))
            raise
        files[key]=opened;owners[key]=before
        if os.environ.get('KEENPROXY_EXACT_BINDING')=='1':
            registrations[key]=dict(pid=pid,tid=tid,starttime=before,started_ns=registration_began,
                finished_ns=time.monotonic_ns(),pidns=os.readlink('/proc/self/ns/pid'),netns=os.readlink('/proc/self/ns/net'),
                held=[dict(owner_pid=os.getpid(),fd=fd,purpose=kind,path=os.readlink(f'/proc/self/fd/{fd}'),
                    device=os.fstat(fd).st_dev,inode=os.fstat(fd).st_ino)for kind,fd in zip(('schedstat','stat'),opened)])
        if key in registrations:
            registrations[key]['finished_ns']=time.monotonic_ns()
            if producer:registrations[key]['producer_registration_id']=generation
        if thread is not None:threads[key]=thread
        emit("registration",dict(pid=pid,tid=tid,starttime=before,own_thread=thread is not None,record=registrations.get(key)))
        if producer:producer.local.registration_id=None
    @o.CPU.measure('selected_track')
    def track(daemon,server):
        with lock:
            original['track'](daemon,server)
            for label,pid in [('daemon',daemon),('server',server)]:
                stat=Path(f'/proc/{pid}/stat').read_text();fields=stat.rsplit(')',1)[1].split()
                if int(fields[1])!=os.getpid():raise RuntimeError('selected target is not a fixture child')
                targets[label]=dict(pid=pid,starttime=start(pid,pid),stat=stat,pidns=os.readlink(f'/proc/{pid}/ns/pid'),netns=os.readlink(f'/proc/{pid}/ns/net'))
                emit('target',dict(label=label,record=targets[label]))
    def recorded_observe(kind,cid=None,_receipt_state=None,_native_attempt=None,**kwargs):
        with lock:
            if kind=='open'or kind.startswith('client'):
                thread=threading.current_thread();register(os.getpid(),thread.native_id,thread)
            result=original['observe'](kind,cid,**kwargs)
            _receipt_state.update(called=True,result=result)
            if kind in ('begin','end','timeout','close','native-error'):
                with o.LOCK:
                    row=o.ROWS.get(result)
                    if row:
                        tcp=row.get('timeout_tcp')if kind=='timeout'else row.get('final_tcp')if kind=='close'else row.get('begin_tcp')
                        receipt={k:copy.deepcopy(row.get(k))for k in ('cid','tid','stream','op','action','pending','local','peer','begin_ns','request_bytes','written_total','write_frontier','write_attribution')}
                        if _native_attempt is not None:
                            receipt['native_attempt']=list(_native_attempt)
                            receipt['native_socket_fd']=row['socket'].fileno()
                            if kind in('end','native-error'):tcp=o.tcp_info(row['socket'])
                        receipt['task_identity']=dict(pid=os.getpid(),tid=row['tid'],starttime=owners.get((os.getpid(),row['tid'])),fds=list(files.get((os.getpid(),row['tid']),[])))
                        if producer:receipt['task_identity']['producer_registration_id']=registrations.get((os.getpid(),row['tid']),{}).get('producer_registration_id')
                        receipt.update(event=kind,at_ns=time.monotonic_ns(),tcp=copy.deepcopy(tcp),eligible=bool(kind!='close' and not row.get('closed')and row.get('action')=='write' and row.get('write_frontier',{}).get('op')==row['op']and row.get('write_frontier',{}).get('complete')and tcp and valid(tcp)))
                        if kind=='timeout':receipt['timeout_ns']=row.get('timeout_ns')
                        if timeout_binding:
                            receipt['timeout_ns']=row.get('timeout_ns')
                            receipt['last_completed_write']=copy.deepcopy(row.get('last_completed_write'))
                        if (kind=='begin' or (timeout_binding and kind=='timeout')or(_native_attempt is not None and kind in('end','native-error')))and receipt['eligible']and os.environ.get('KEENPROXY_EXACT_BINDING')=='1':
                            from active_binding import capture
                            key=(os.getpid(),row['tid'])
                            try:
                                binding=capture(receipt,files[key],owners[key],registrations[key],start,len(bindings))
                                bindings.append(binding);receipt['binding_id']=binding['id']
                                receipt['task_identity']['binding_id']=binding['id']
                                receipt['at_ns']=time.monotonic_ns()
                                if not binding['complete']:
                                    receipt['eligible']=False;o.error('exact callback identity incomplete')
                            except Exception as exc:
                                receipt['eligible']=False;receipt['binding_error']=type(exc).__name__
                                o.error('exact callback identity incomplete')
                        if timeout_binding and (kind in('begin','timeout')or(_native_attempt is not None and kind in('end','native-error')))and row.get('action')=='write':bound_callbacks.append(copy.deepcopy(receipt))
                        if kind=='begin':
                            attempted[result]=receipt
                            if receipt['eligible']:active[result]=copy.deepcopy(receipt)
                        if kind in ('timeout','close'):events.append(receipt)
            return result
    @o.CPU.measure('selected_observe')
    def observe(kind,cid=None,**kwargs):
        state={}
        if producer:
            argument=dict(kind=kind,cid=cid,tid=threading.get_native_id(),owner_pid=os.getpid(),callback_id=producer.callback_start())
            for key,item in kwargs.items():
                argument[key]=len(item)if key=='data'and item is not None else item.fileno()if key=='sock'else copy.deepcopy(item)
            emit('callback-input',argument)
        try:return recorded_observe(kind,cid,_receipt_state=state,**kwargs)
        except Exception as exc:
            o.error('selected callback '+type(exc).__name__)
            if state.get('called'):return state['result']
            fallback={k:v for k,v in kwargs.items()if k!='_native_attempt'}
            result=original['observe'](kind,cid,**fallback);state.update(called=True,result=result);return result
        finally:
            if producer:
                with o.LOCK:
                    row=o.ROWS.get(state.get('result'))
                    retained={k:v for k,v in row.items()if k!='socket'}if row is not None else None
                    emit('callback-result',dict(kind=kind,callback_id=argument['callback_id'],called=state.get('called',False),result=state.get('result'),row=retained))
                producer.local.callback_id=None
    def sched(pid,tid):
        with lock:
            key=(int(pid),int(tid))
            if key not in files:
                # A task can be born after the preparation scan. Register it
                # at this collection point, before reading its held schedstat.
                try:
                    if key[0]!=os.getpid():
                        labels=[label for label,value in o.PROCESSES.items()if value==key[0]]
                        if not labels or any(start(key[0],key[0])!=targets[label]['starttime']for label in labels):
                            raise RuntimeError('selected unowned collection target')
                    register(*key)
                except (OSError,ValueError,RuntimeError)as exc:
                    emit('held-read',dict(pid=pid,tid=tid,result=None,reason='collection-registration-failed',type=type(exc).__name__))
                    return None
            if key in threads and not threads[key].is_alive():
                emit('held-read',dict(pid=pid,tid=tid,result=None,reason='own-thread-not-alive'));return None
            try:
                value=[int(x)for x in os.pread(files[key][0],4096,0).split()]
                emit('held-read',dict(pid=pid,tid=tid,owner_pid=os.getpid(),fd=files[key][0],starttime=owners[key],value=value,result=value if len(value)==3 and min(value)>=0 else None))
                return value if len(value)==3 and min(value)>=0 else None
            except (OSError,ValueError)as exc:
                emit('held-read',dict(pid=pid,tid=tid,result=None,type=type(exc).__name__,errno=getattr(exc,'errno',None)));return None
    @o.CPU.measure('selected_sample')
    def sample():
        if producer:producer.sample_start()
        try:return recorded_sample()
        finally:
            if producer:producer.sample_end()
    def recorded_sample():
        with lock:
            began=time.monotonic_ns();desired=set()
            for label,pid in o.PROCESSES.items():
                if pid!=targets[label]['pid']:raise RuntimeError('selected target changed')
                if Path(f'/proc/{pid}').exists()and start(pid,pid)!=targets[label]['starttime']:raise RuntimeError('selected process identity reused')
                tids=[int(t.name)for t in Path(f'/proc/{pid}/task').glob('[0-9]*')]
                if len(tids)>64:raise RuntimeError('selected task bound')
                for tid in tids:
                    register(pid,tid);desired.add((pid,tid))
            for key in list(files):
                if key[0]!=os.getpid()and key not in desired:retire(key)
            row=original['sample']();fresh_begin=time.monotonic_ns();identities=[]
            if producer:
                row['producer_sample_id']=producer.local.sample_id;producer.local.phase='post-sample'
            observations=[(os.getpid(),r['tid'],r)for r in row['rows']]+[(o.PROCESSES[r['role']],r['tid'],r)for r in row.get('tasks',[])]
            for pid,tid,item in observations:
                key=(pid,int(tid));good=False;value=None;fresh_read={}
                before_validation=copy.deepcopy(item.get('schedstat'))
                if producer:producer.local.collection_id=item.get('tcp',{}).get('producer_collection_id')
                try:value=start(*key,receipt=fresh_read);good=key in owners and value==owners[key]and item.get('schedstat')is not None
                except (OSError,ValueError):pass
                item['selected_identity_complete']=good
                if not good:
                    if 'stable'in item:item['stable']=False
                    item['schedstat']=None
                    if 'write_attribution'in item:
                        item['unadmitted_write_attribution']=item['write_attribution']
                        item['write_attribution']=dict(kind='insufficient-data',accepted_exact=None)
                identities.append(dict(pid=pid,tid=tid,registered=owners.get(key),fresh=value,complete=good,fd=files.get(key),
                    fresh_read=fresh_read,schedstat_before_validation=before_validation,
                    **(dict(producer_sample_id=producer.local.sample_id,producer_sched_id=producer.local.sched.get(key))if producer else {})))
            proof.append(dict(at_ns=began,sample_at_ns=row['at_ns'],sample_end_ns=row['finished_ns'],fresh_started_ns=fresh_begin,fresh_finished_ns=time.monotonic_ns(),identities=identities,**(dict(producer_sample_id=producer.local.sample_id)if producer else {})))
            emit('sample',dict(at_ns=row['at_ns'],finished_ns=row['finished_ns'],row_membership=[r['cid']for r in row['rows']],task_membership=[dict(role=r['role'],tid=r['tid'])for r in row.get('tasks',[])]))
        if producer:producer.drain()
        return row
    def finish_selected():
        original['finish']()
        with lock:
            for key in list(files):retire(key)
            value=dict(variant=manifest,loaded=loaded,role=o.ROLE,process_id=os.getpid(),targets=targets,latest_attempted=attempted,last_active=active,events=events,proof=proof,closed=closed,exact_bindings=bindings,exact_binding_required=os.environ.get('KEENPROXY_EXACT_BINDING')=='1',
                limitation='last_active is separate historical evidence, never substituted for latest_attempted; incomplete identities remain unadmitted')
            if timeout_binding:value.update(timeout_binding_required=True,bound_callbacks=bound_callbacks)
            if producer:producer.finish(value)
            else:
                save_selected(o.OUT/(o.ROLE+'-selected.json'),value)
    @o.CPU.measure('selected_finish')
    def finish():
        try:finish_selected()
        except Exception as exc:
            o.error('selected finish '+type(exc).__name__)
            for key in list(files):
                try:retire(key)
                except Exception as close_error:o.error('selected close '+type(close_error).__name__)
            o.metadata()
        finally:
            if producer and not producer.closed:producer.incomplete_finish()
    o.observe=observe;o.sched=sched;o.sample=sample;o.track=track;o.finish=finish
