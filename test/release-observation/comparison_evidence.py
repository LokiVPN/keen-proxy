"""Allowlisted observations of existing comparisons, never acceptance decisions."""
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import time

MISSING=object()
LIMITS=('NetworkMode','ReadonlyRootfs','Privileged','PidsLimit','Memory','MemorySwap',
        'CapDrop','CapAdd','SecurityOpt','NanoCpus','CpusetCpus')
MOUNT_KEYS=('Type','Source','Destination','Mode','RW','Propagation','Name','Driver')
DESTINATIONS=('/results','/native-tmp','/evidence/results','/evidence/container-tmp')
SAFE_STRINGS={
    'NetworkMode':{'','none','host','bridge','default'},'Type':{'bind','volume','tmpfs'},
    'Destination':set(DESTINATIONS),'Mode':{'','rw','ro','z','Z','rw,z','ro,z','rw,Z','ro,Z'},
    'Propagation':{'','private','rprivate','shared','rshared','slave','rslave'},
    'CapAdd':{'ALL','CHOWN','DAC_OVERRIDE','CAP_CHOWN','CAP_DAC_OVERRIDE'},
    'CapDrop':{'ALL','CHOWN','DAC_OVERRIDE','CAP_CHOWN','CAP_DAC_OVERRIDE'},
    'SecurityOpt':{'no-new-privileges','no-new-privileges=true','no-new-privileges=false','label=disable'},
    'Status':{'created','running','exited','dead','paused','restarting','removing'},
}


def capabilities_match(kind, value):
    """Keep producer semantics; require the helper's exact ordered Docker list."""
    if kind=='diagnostic-results-producer':return set(value or[])==set()
    return type(value)is list and value==['CAP_CHOWN','CAP_DAC_OVERRIDE']


def same_json(left, right):
    """Compare every JSON key/value recursively, including exact value types."""
    if type(left)is not type(right):return False
    if type(left)is dict:
        return all(type(k)is str for k in left)and all(type(k)is str for k in right)and left.keys()==right.keys()and all(same_json(left[k],right[k])for k in left)
    if type(left)is list:
        return len(left)==len(right)and all(same_json(a,b)for a,b in zip(left,right))
    return type(left)in(str,int,float,bool,type(None))and left==right


def mounts_match(expected, observed):
    """Allow only a permutation of the complete two unique owned mount entries."""
    for rows in(expected,observed):
        if type(rows)is not list or len(rows)!=2:return False
        destinations=[]
        for row in rows:
            if type(row)is not dict:return False
            destination=row.get('Destination')
            if type(destination)is not str or not destination or destination in destinations:return False
            destinations.append(destination)
    left={row['Destination']:row for row in expected}
    right={row['Destination']:row for row in observed}
    return left.keys()==right.keys()and all(same_json(left[k],right[k])for k in left)


def mount_cases(pair):
    """Derived full-entry controls; no case changes a real container or fixture."""
    yield 'original',copy.deepcopy(pair),copy.deepcopy(pair),True
    yield 'reversed',copy.deepcopy(pair),list(reversed(copy.deepcopy(pair))),True
    for side in(0,1):
        for fault in('duplicate','missing','extra','destination-missing','destination-empty','destination-type','destination-value',
                     'source-value','source-type','rw-value','rw-type','mode','propagation','type','field-added',
                     'field-removed','entry-type','list-type'):
            rows=[copy.deepcopy(pair),copy.deepcopy(pair)];target=rows[side]
            if fault=='duplicate':target[1]=copy.deepcopy(target[0])
            elif fault=='missing':target.pop()
            elif fault=='extra':target.append(copy.deepcopy(target[0]))
            elif fault=='destination-missing':del target[0]['Destination']
            elif fault=='destination-empty':target[0]['Destination']=''
            elif fault=='destination-type':target[0]['Destination']=None
            elif fault=='destination-value':target[0]['Destination']='/unowned'
            elif fault=='source-value':target[0]['Source']='/private/DO_NOT_RECORD'
            elif fault=='source-type':target[0]['Source']=1
            elif fault=='rw-value':target[0]['RW']=False
            elif fault=='rw-type':target[0]['RW']=1
            elif fault=='mode':target[0]['Mode']='ro'
            elif fault=='propagation':target[0]['Propagation']='private'
            elif fault=='type':target[0]['Type']='volume'
            elif fault=='field-added':target[0]['Unexpected']='DO_NOT_RECORD'
            elif fault=='field-removed':del target[0]['Mode']
            elif fault=='entry-type':target[0]=[]
            else:rows[side]=tuple(target)
            yield str(side)+'-'+fault,rows[0],rows[1],False


def fingerprint(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def typed(value, field, out):
    """Preserve JSON types/order; unknown strings and paths have no plaintext."""
    if value is MISSING:return dict(present=False,type='missing')
    kind=type(value).__name__
    result=dict(present=True,type='null'if value is None else kind)
    if value is None or type(value)in(bool,int,float):result['value']=value
    elif isinstance(value,str):
        if value in SAFE_STRINGS.get(field,set())or(field in('User','CpusetCpus')and
                len(value)<=64 and re.fullmatch(r'[0-9,:-]*',value)):
            result['value']=value
        else:
            result.update(bytes=len(value.encode()),sha256=hashlib.sha256(value.encode()).hexdigest())
            if field=='Source':
                result['binding']=next((tree for tree in('results','container-tmp')if value==str(out/tree)),
                                       'other-path')
    elif isinstance(value,(list,tuple,set)):
        values=sorted(value)if isinstance(value,set)else value
        result['items']=[typed(v,field,out)for v in values]
    elif isinstance(value,dict):
        # Only mount dictionaries are expanded. Other unexpected objects
        # retain type/size/digest without arbitrary keys or values.
        result.update(keys=len(value),sha256=fingerprint(value))
        if field=='Mounts':
            result['key_order']=[key for key in value if key in MOUNT_KEYS]
            result['fields']={key:typed(value.get(key,MISSING),key,out)for key in MOUNT_KEYS}
            result['unlisted_keys']=[hashlib.sha256(str(key).encode()).hexdigest()for key in value if key not in MOUNT_KEYS]
    else:result['unsupported']=True
    return result


def evaluated(rule, expected, observed):
    """Mirror Python operations only for evidence; real guards remain in caller."""
    if observed is MISSING or expected is MISSING:return dict(matches=None,error='KeyError')
    try:
        if rule=='full-mounts-by-destination':match=mounts_match(expected,observed)
        elif rule=='exact-capability-list':match=type(observed)is list and observed==expected
        elif rule=='set-or-empty':match=set(observed or[])==expected
        elif rule=='contains':match=expected in observed
        elif rule=='truthy':match=bool(observed)
        elif rule=='falsy':match=not observed
        else:match=observed==expected
        return dict(matches=bool(match),error=None)
    except (TypeError,ValueError,KeyError)as exc:return dict(matches=None,error=type(exc).__name__)


def mount_differences(expected, observed, out):
    """Preserve positional differences alongside the destination-keyed verdict."""
    differences=[]
    if not isinstance(expected,list)or not isinstance(observed,list):return differences
    for index in range(max(len(expected),len(observed))):
        left=expected[index]if index<len(expected)else MISSING
        right=observed[index]if index<len(observed)else MISSING
        if isinstance(left,dict)and isinstance(right,dict):
            for key in dict.fromkeys([*left,*right]):
                a=left.get(key,MISSING);b=right.get(key,MISSING)
                if a is MISSING or b is MISSING or a!=b or type(a)is not type(b):
                    label=key if key in MOUNT_KEYS else 'unlisted-key-sha256:'+hashlib.sha256(str(key).encode()).hexdigest()
                    def safe(v):
                        if key in MOUNT_KEYS or v is MISSING:return typed(v,key,out)
                        return dict(present=True,type=type(v).__name__,sha256=fingerprint(v))
                    differences.append(dict(index=index,key=label,expected=safe(a),observed=safe(b),
                         matches=False if a is MISSING or b is MISSING else a==b))
        elif left is MISSING or right is MISSING or left!=right:
            differences.append(dict(index=index,key='entry',expected=typed(left,'Mounts',out),
                 observed=typed(right,'Mounts',out),matches=False))
    return differences


def record(control, kind, phase, context, owner, meta, expected, expected_mounts, out, derived=False):
    """Close a unique bounded record before the caller's original assertion."""
    host=meta.get('HostConfig',{});config=meta.get('Config',{});mounts=meta.get('Mounts',MISSING)
    rows=[]
    rules={'ReadonlyRootfs':'truthy','Privileged':'falsy','CapAdd':'set-or-empty'if kind=='diagnostic-results-producer'else'exact-capability-list','SecurityOpt':'contains'}
    for key in expected:
        if key not in LIMITS:continue
        rule=rules.get(key,'equality')if phase=='register-created'else'equality'
        target=expected[key]
        origin='source-constant'if phase=='register-created'else'created-request'
        if phase=='register-created'and key=='Memory':
            target=host.get('MemorySwap',MISSING);origin='same-object HostConfig.MemorySwap'
        if phase=='register-created'and key=='CapAdd'and kind=='diagnostic-results-producer':target=set(target)
        if phase=='register-created'and key=='SecurityOpt':target='no-new-privileges'
        value=host.get(key,MISSING)
        rows.append(dict(key='HostConfig.'+key,rule=rule,expected_origin=origin,expected=typed(target,key,out),
             observed=typed(value,key,out),**evaluated(rule,target,value)))
    if phase=='register-created':
        value=config.get('User',MISSING)
        rows.append(dict(key='Config.User',rule='equality',expected=typed('0:0','User',out),
             observed=typed(value,'User',out),**evaluated('equality','0:0',value)))
        differences=[]
        try:
            if mounts is MISSING:raise KeyError('Mounts')
            mapped={m['Destination']:(m['Source'],m['RW'])for m in mounts}
            mount_result=dict(matches=mapped==expected_mounts,error=None)
            for destination in dict.fromkeys([*expected_mounts,*mapped]):
                left=expected_mounts.get(destination,MISSING);right=mapped.get(destination,MISSING)
                if left is MISSING or right is MISSING:
                    differences.append(dict(destination=typed(destination,'Destination',out),key='binding',
                        expected_present=left is not MISSING,observed_present=right is not MISSING,matches=False))
                else:
                    for index,key in enumerate(('Source','RW')):
                        if left[index]!=right[index]or type(left[index])is not type(right[index]):
                            differences.append(dict(destination=typed(destination,'Destination',out),key=key,
                                expected=typed(left[index],key,out),observed=typed(right[index],key,out),
                                matches=left[index]==right[index]))
        except (KeyError,TypeError)as exc:mount_result=dict(matches=None,error=type(exc).__name__)
        safe_expected=[dict(Destination=key,Source=value[0],RW=value[1])for key,value in expected_mounts.items()]
        mount_rule='destination-map-source-rw-equality'
    else:
        safe_expected=expected_mounts;mount_result=evaluated('full-mounts-by-destination',expected_mounts,mounts)
        mount_rule='full-mounts-by-destination'
        differences=mount_differences(expected_mounts,mounts,out)
    rows.append(dict(key='Mounts',rule=mount_rule,expected=typed(safe_expected,'Mounts',out),
         observed=typed(mounts,'Mounts',out),**mount_result))
    if phase=='register-created':
        order=('Mounts','HostConfig.NetworkMode','HostConfig.ReadonlyRootfs','HostConfig.Privileged',
            'HostConfig.PidsLimit','HostConfig.CapDrop','HostConfig.Memory','HostConfig.MemorySwap',
            'HostConfig.CapAdd','HostConfig.SecurityOpt','Config.User','HostConfig.NanoCpus','HostConfig.CpusetCpus')
        rows.sort(key=lambda row:order.index(row['key']))
    at=time.monotonic_ns()
    value=dict(schema='native-comparison-v1',phase=phase,role=kind,derived_input=derived,at_ns=at,
         recorder=dict(pid=os.getpid(),parent_pid=os.getppid()),
         recorder_source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
         context={key:context[key]for key in('run_id','attempt','sha','invocation','boot_id')},
         container=dict(id=meta.get('Id'),image=meta.get('Image'),expected_owner=owner,
             owner_matches=config.get('Labels',{}).get('keenproxy.memory.owner')==owner,
             state={key:typed(meta.get('State',{}).get(key,MISSING),key,out)for key in('Pid','Running','Status')}),
         comparisons=rows,mount_differences=differences,
         first_nonmatch=next((r['key']for r in rows if r['matches']is not True),None),
         false_keys=[r['key']for r in rows if r['matches']is False],
         unavailable_keys=[r['key']for r in rows if r['error']is not None])
    raw=(json.dumps(value,indent=2)+'\n').encode()
    if len(raw)>2*1024**2:raise RuntimeError('native comparison evidence exceeds JSON cap')
    path=Path(control)/(kind+'-'+phase+'-'+str(os.getpid())+'-'+str(at)+'.comparison.json')
    with path.open('xb')as stream:stream.write(raw)
    return path,value


def created(control, kind, contract, owner, meta, out):
    """Expected constants follow the existing register expressions verbatim."""
    producer=kind=='diagnostic-results-producer'
    expected=dict(NetworkMode='none',ReadonlyRootfs=True,Privileged=False,PidsLimit=32,
         Memory=2147483648 if producer else 134217728,MemorySwap=2147483648 if producer else 134217728,
         CapDrop=['ALL'],CapAdd=[]if producer else['CAP_CHOWN','CAP_DAC_OVERRIDE'],SecurityOpt=['no-new-privileges'])
    if producer:expected.update(NanoCpus=2000000000,CpusetCpus='0-1')
    mounts={'/results':(str(out/'results'),True),'/native-tmp':(str(out/'container-tmp'),True)}if producer else{
        '/evidence/results':(str(out/'results'),True),'/evidence/container-tmp':(str(out/'container-tmp'),True)}
    return record(control,kind,'register-created',contract['context'],owner,meta,expected,mounts,out)


def live(control, kind, contract, request, meta):
    return record(control,kind,'supervise-live',contract['context'],request['owner'],meta,
                  {key:value for key,value in request['limits'].items()if key in LIMITS},
                  request['created']['mounts'],Path(request['out']))


def controls(control, contract):
    """Current-L derived metadata cases preserve decisions and refused records."""
    root=Path(control).parent/'comparison-controls';root.mkdir()
    out=root/'owned-output';owner='derived-only'
    expected=dict(NetworkMode='none',ReadonlyRootfs=True,Privileged=False,PidsLimit=32,Memory=134217728,
         MemorySwap=134217728,CapDrop=['ALL'],CapAdd=['CAP_CHOWN','CAP_DAC_OVERRIDE'],SecurityOpt=['no-new-privileges'])
    mounts=[dict(Type='bind',Source=str(out/tree),Destination='/evidence/'+tree,Mode='',RW=True,Propagation='rprivate')
            for tree in('results','container-tmp')]
    original=dict(Id='derived-only',Image='derived-only',State={},HostConfig=expected,
         Config=dict(User='0:0',Labels={'keenproxy.memory.owner':owner},Env=['DO_NOT_RECORD']),Mounts=mounts)
    cases=('match','mount-order','missing','null','empty-list','empty-string','caps-order','caps-prefix',
           'bool-int','private-path','missing-mount-source','caps-missing','caps-extra','caps-duplicate','caps-type')
    results={}
    for name in cases:
        observed=copy.deepcopy(original)
        if name=='mount-order':observed['Mounts'].reverse()
        elif name=='missing':del observed['HostConfig']['PidsLimit']
        elif name=='null':observed['HostConfig']['PidsLimit']=None
        elif name=='empty-list':observed['HostConfig']['CapDrop']=[]
        elif name=='empty-string':observed['HostConfig']['NetworkMode']=''
        elif name=='caps-order':observed['HostConfig']['CapAdd'].reverse()
        elif name=='caps-prefix':observed['HostConfig']['CapAdd']=['CHOWN','DAC_OVERRIDE']
        elif name=='caps-missing':observed['HostConfig']['CapAdd'].pop()
        elif name=='caps-extra':observed['HostConfig']['CapAdd'].append('CAP_NET_ADMIN')
        elif name=='caps-duplicate':observed['HostConfig']['CapAdd'].append('CAP_CHOWN')
        elif name=='caps-type':observed['HostConfig']['CapAdd']=tuple(observed['HostConfig']['CapAdd'])
        elif name=='bool-int':observed['HostConfig']['Privileged']=0
        elif name=='private-path':observed['Mounts'][0]['Source']='/private/DO_NOT_RECORD'
        elif name=='missing-mount-source':del observed['Mounts'][0]['Source']
        path,value=record(root,'evidence-handoff','supervise-live',contract['context'],owner,observed,expected,mounts,out,True)
        try:
            match=all(observed['HostConfig'][key]==v for key,v in expected.items())and mounts_match(mounts,observed['Mounts'])
            if not match:raise RuntimeError('derived comparison refused')
            decision='match'
        except KeyError:decision='KeyError'
        except RuntimeError:decision='refused'
        data=json.loads(path.read_text())
        if data!=value or 'DO_NOT_RECORD'in path.read_text():raise RuntimeError('comparison evidence retention or redaction failed')
        expected_decision='match'if name in('match','mount-order','bool-int')else'KeyError'if name=='missing'else'refused'
        if decision!=expected_decision:raise RuntimeError('comparison control decision changed: '+name)
        if (decision=='match')!=(not value['false_keys']and not value['unavailable_keys']):
            raise RuntimeError('comparison control evidence decision changed: '+name)
        mapped={m['Destination']:(m['Source'],m['RW'])for m in mounts}
        created_path,created_value=record(root,'evidence-handoff','register-created',contract['context'],owner,
             observed,expected,mapped,out,True)
        try:
            h=observed['HostConfig']
            match=({m['Destination']:(m['Source'],m['RW'])for m in observed['Mounts']}==mapped and
                h['NetworkMode']=='none'and h['ReadonlyRootfs']and not h['Privileged']and h['PidsLimit']==32 and
                h['CapDrop']==['ALL']and h['Memory']==h['MemorySwap']==134217728 and
                capabilities_match('evidence-handoff',h['CapAdd'])and
                'no-new-privileges'in h['SecurityOpt']and observed['Config']['User']=='0:0')
            if not match:raise RuntimeError('derived comparison refused')
            created_decision='match'
        except KeyError:created_decision='KeyError'
        except RuntimeError:created_decision='refused'
        expected_created='match'if name in('match','mount-order','bool-int')else(
            'KeyError'if name in('missing','missing-mount-source')else'refused')
        if created_decision!=expected_created or json.loads(created_path.read_text())!=created_value:
            raise RuntimeError('created comparison control decision or retention changed: '+name)
        if 'DO_NOT_RECORD'in created_path.read_text():raise RuntimeError('created comparison redaction failed')
        if (created_decision=='match')!=(not created_value['false_keys']and not created_value['unavailable_keys']):
            raise RuntimeError('created comparison evidence decision changed: '+name)
        results[name]=dict(live_decision=decision,live_file=path.name,created_decision=created_decision,
             created_file=created_path.name,false_keys=value['false_keys'],unavailable_keys=value['unavailable_keys'])
    mount_results={}
    for name,left,right,wanted in mount_cases(mounts):
        observed=copy.deepcopy(original);observed['Mounts']=right
        path,value=record(root,'evidence-handoff','supervise-live',contract['context'],owner,observed,expected,left,out,True)
        if mounts_match(left,right)is not wanted:raise RuntimeError('full mount comparison decision changed: '+name)
        row=next(r for r in value['comparisons']if r['key']=='Mounts')
        if row['matches']is not wanted or json.loads(path.read_text())!=value or 'DO_NOT_RECORD'in path.read_text():
            raise RuntimeError('full mount comparison evidence or redaction changed: '+name)
        mount_results[name]=dict(file=path.name,matches=wanted,derived_only=True)
    with(root/'mount-results.json').open('x')as stream:json.dump(mount_results,stream,indent=2)
    summary=root/'results.json'
    with summary.open('x')as stream:json.dump(dict(derived_only=True,cpu_already_inside_L=True,cases=results),stream,indent=2)
