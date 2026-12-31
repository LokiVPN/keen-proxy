"""KPJ1: strict self-contained immutable-value references; no collector hooks."""
import hashlib
import json
from pathlib import Path

LIMIT=16*1024**2
MAX_ITEMS=LIMIT
MAX_DEPTH=128


class JournalError(ValueError):
    """A malformed/incomplete journal is unusable; no original-data fallback."""


def require(value,reason):
    if not value:raise JournalError(reason)


def canonical(value):
    try:return json.dumps(value,ensure_ascii=True,allow_nan=False,separators=(',',':')).encode()
    except (ValueError,TypeError)as exc:raise JournalError('non-json-value')from exc


def seal(document,limit=LIMIT):
    payload=canonical(document)
    raw=b'KPJ1\n'+payload+b'\n'+hashlib.sha256(payload).hexdigest().encode()+b'\n'
    require(len(raw)<=limit,'wire-cap')
    return raw


def encode(value,source,limit=LIMIT):
    """Intern exact compound values only; no capture or identity is synthesized."""
    keys=[];key_ids={};nodes=[];intern={};items=0
    def visit(item,depth):
        nonlocal items
        require(depth<=MAX_DEPTH,'depth-cap');items+=1
        require(items<=MAX_ITEMS,'expansion-cap')
        if isinstance(item,dict):
            pairs=[]
            for key,child in item.items():
                require(type(key)is str,'non-string-key')
                if key not in key_ids:key_ids[key]=len(keys);keys.append(key)
                pairs.append([key_ids[key],visit(child,depth+1)])
            node=[0,pairs]
        elif isinstance(item,list):node=[1,[visit(child,depth+1)for child in item]]
        else:
            require(item is None or type(item)in(bool,int,float,str),'non-json-scalar')
            return item
        token=canonical(node)
        if token not in intern:intern[token]=len(nodes);nodes.append(node)
        return [-1,intern[token]]
    root=visit(value,0)
    require(type(root)is list,'compound-root-required')
    semantic=hashlib.sha256(canonical(value)).hexdigest()
    require(source.get('tree_sha256')==semantic,'source-semantic-binding')
    return seal(dict(version=1,source=source,keys=keys,nodes=nodes,root=root[1],
        semantic_sha256=semantic,tree_items=items),limit)


def unique_object(pairs):
    result={}
    for key,value in pairs:
        require(key not in result,'duplicate-json-key');result[key]=value
    return result


def unpack(raw,source,limit=LIMIT):
    """Check wire/source binding before interpreting a single data reference."""
    require(len(raw)<=limit,'wire-cap')
    parts=raw.split(b'\n')
    require(len(parts)==4 and parts[0]==b'KPJ1' and parts[-1]==b'','wire-framing')
    payload,digest=parts[1:3]
    require(digest==hashlib.sha256(payload).hexdigest().encode(),'wire-checksum')
    try:doc=json.loads(payload,object_pairs_hook=unique_object)
    except (UnicodeError,json.JSONDecodeError)as exc:raise JournalError('wire-json')from exc
    require(type(doc)is dict and set(doc)=={'version','source','keys','nodes','root','semantic_sha256','tree_items'},'wire-fields')
    require(doc['version']==1 and type(doc['version'])is int,'wire-version')
    require(canonical(doc['source'])==canonical(source),'source-provenance')
    require(type(source.get('tree_sha256'))is str and doc['semantic_sha256']==source['tree_sha256'],'source-semantic-binding')
    return doc


def decode(raw,source,limit=LIMIT):
    """Resolve references to fresh trees; equal subtrees never become aliases."""
    doc=unpack(raw,source,limit);keys=doc['keys'];nodes=doc['nodes']
    require(type(keys)is list and all(type(k)is str for k in keys)and len(set(keys))==len(keys),'key-catalogue')
    require(type(nodes)is list and nodes,'node-catalogue')
    require(type(doc['root'])is int and 0<=doc['root']<len(nodes),'root-reference')
    weights=[];depths=[];edges=[];seen=set();used_keys=set()
    for index,node in enumerate(nodes):
        require(type(node)is list and len(node)==2 and type(node[0])is int and node[0]in(0,1)and type(node[1])is list,'node-shape')
        token=canonical(node);require(token not in seen,'duplicate-node');seen.add(token)
        refs=[];weight=1;depth=0
        def child(item):
            nonlocal weight,depth
            if type(item)is list:
                require(len(item)==2 and item[0]==-1 and type(item[0])is int and type(item[1])is int and 0<=item[1]<index,'backward-reference')
                refs.append(item[1]);weight+=weights[item[1]];depth=max(depth,depths[item[1]]+1)
            else:
                require(item is None or type(item)in(bool,int,float,str),'scalar-shape');weight+=1;depth=max(depth,1)
        if node[0]==0:
            local=set()
            for pair in node[1]:
                require(type(pair)is list and len(pair)==2 and type(pair[0])is int and 0<=pair[0]<len(keys),'object-key-reference')
                require(pair[0]not in local,'duplicate-object-key');local.add(pair[0]);used_keys.add(pair[0]);child(pair[1])
        else:
            for value in node[1]:child(value)
        require(weight<=MAX_ITEMS and depth<=MAX_DEPTH,'expansion-cap')
        weights.append(weight);depths.append(depth);edges.append(refs)
    reachable=set();todo=[doc['root']]
    while todo:
        index=todo.pop()
        if index not in reachable:reachable.add(index);todo.extend(edges[index])
    require(len(reachable)==len(nodes),'unreachable-nodes')
    require(len(used_keys)==len(keys),'unreachable-keys')
    require(type(doc['tree_items'])is int and doc['tree_items']==weights[doc['root']],'tree-item-count')
    def materialize(index):
        tag,values=nodes[index]
        def value(item):return materialize(item[1])if type(item)is list else item
        return {keys[k]:value(v)for k,v in values}if tag==0 else [value(v)for v in values]
    result=materialize(doc['root'])
    require(hashlib.sha256(canonical(result)).hexdigest()==doc['semantic_sha256'],'semantic-hash')
    return result


def write(path,raw):
    """Charge atomic output and close; over-cap/partial data is never admitted."""
    require(len(raw)<=LIMIT,'wire-cap');path=Path(path);temporary=path.with_suffix('.tmp')
    with temporary.open('wb')as out:
        count=out.write(raw)
        require(count==len(raw),'short-write')
    temporary.replace(path)
