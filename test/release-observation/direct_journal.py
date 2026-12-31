"""JEV1 streaming values and backward references; diagnostic use only."""
import hashlib
import os
import threading
import time
import struct
from pathlib import Path

LIMIT=16*1024**2
HEADER=112
FOOTER=128
FRAME=24
MAGIC=b'KPJEV1\0\0'
END=b'KPJEND1\0'
SCHEMA=b'JEV1:112:24:128:typed-leb128-key-dictionary-backrefs:v1'


class JournalError(ValueError):
    """An incomplete or ambiguous stream must never fall back to old data."""


class Ref:
    """One earlier immutable record, never a search by equal value."""
    def __init__(self,sequence):self.sequence=sequence


def need(value,reason):
    if not value:raise JournalError(reason)


def uint(value):
    need(type(value)is int and value>=0,'unsigned-value')
    out=bytearray()
    while value>=128:out.append((value&127)|128);value>>=7
    out.append(value)
    return bytes(out)


class Encoder:
    """Encode only the arriving value; no full-tree interning or sorting."""
    def __init__(self):self.keys={}
    def text(self,value,limit):
        need(len(value)<=limit,'wire-cap')
        chunks=[];total=0
        for at in range(0,len(value),4096):
            part=value[at:at+4096].encode('utf-8','surrogatepass');total+=len(part)
            need(total<=limit,'wire-cap');chunks.append(part)
        raw=b''.join(chunks);return uint(len(raw))+raw
    def value(self,value,limit=LIMIT):
        need(limit>=1,'wire-cap')
        if value is None:raw=b'\0'
        elif type(value)is bool:raw=b'\2'if value else b'\1'
        elif type(value)is int:
            need(value.bit_length()<=7*limit,'wire-cap');raw=b'\3'+uint(2*value if value>=0 else -2*value-1)
        elif type(value)is float:raw=b'\4'+struct.pack('<d',value)
        elif isinstance(value,Ref):raw=b'\11'+struct.pack('<I',value.sequence)
        elif type(value)is bytes:
            need(len(value)<=limit,'wire-cap');raw=b'\5'+uint(len(value))+value
        elif type(value)is str:raw=b'\6'+self.text(value,limit-1)
        elif type(value)in(list,tuple):
            out=bytearray(b'\7'+uint(len(value)))
            for item in value:out.extend(self.value(item,limit-len(out)))
            raw=bytes(out)
        else:
            need(type(value)is dict,'unsupported-value');out=bytearray(b'\10'+uint(len(value)))
            for key,item in value.items():
                if type(key)is str:
                    if key in self.keys:out.extend(b'\40'+struct.pack('<I',self.keys[key]))
                    else:
                        encoded=self.text(key,limit-len(out)-1);self.keys[key]=len(self.keys)+1
                        out.extend(b'\41'+encoded)
                else:out.extend(b'\42'+self.value(key,limit-len(out)-1))
                need(len(out)<=limit,'wire-cap');out.extend(self.value(item,limit-len(out)))
            raw=bytes(out)
        need(len(raw)<=limit,'wire-cap');return raw


class Decoder:
    """Decode bounded complete records, resolving only prior occurrences."""
    def __init__(self):self.keys=[];self.records=[];self.refs=[]
    def take(self,n):
        need(0<=n<=len(self.raw)-self.at,'truncated-value')
        value=self.raw[self.at:self.at+n];self.at+=n;return value
    def number(self):
        value=shift=0;start=self.at
        while True:
            byte=self.take(1)[0];value|=(byte&127)<<shift
            if not byte&128:break
            shift+=7
        need(self.raw[start:self.at]==uint(value),'noncanonical-integer')
        return value
    def value(self):
        tag=self.take(1)[0]
        if tag==0:return None
        if tag in(1,2):return tag==2
        if tag==3:
            n=self.number();return n//2 if not n&1 else -(n//2)-1
        if tag==4:return struct.unpack('<d',self.take(8))[0]
        if tag in(5,6):
            raw=self.take(self.number());return raw if tag==5 else raw.decode('utf-8','surrogatepass')
        if tag==7:
            n=self.number();need(n<=len(self.raw)-self.at,'array-count');return[self.value()for _ in range(n)]
        if tag==9:
            ref=struct.unpack('<I',self.take(4))[0]
            need(0<ref<=len(self.records),'missing-or-forward-reference');self.refs.append(ref)
            return self.records[ref-1]
        need(tag==8,'unknown-tag');n=self.number();need(n<=len(self.raw)-self.at,'map-count');out={}
        for _ in range(n):
            keytag=self.take(1)[0]
            if keytag==32:
                i=struct.unpack('<I',self.take(4))[0];need(0<i<=len(self.keys),'missing-key-reference');key=self.keys[i-1]
            elif keytag==33:
                key=self.take(self.number()).decode('utf-8','surrogatepass');need(key not in self.keys,'redefined-key');self.keys.append(key)
            else:
                need(keytag==34,'unknown-key-tag');key=self.value()
            need(type(key)in(str,int,float,bool,bytes,type(None)),'invalid-key')
            need(key not in out,'duplicate-key');out[key]=self.value()
        return out
    def payload(self,raw):
        self.raw=raw;self.at=0;value=self.value();need(self.at==len(raw),'payload-suffix');return value


class Writer:
    """Keep bounded encoded buffers, then close after original socket work."""
    def __init__(self,binding,role):
        self.binding=binding;self.role=role;self.encoder=Encoder();self.sequence=0;self.previous=0
        self.failed=None;self.lengths=[];self.kinds=[]
        self.header=MAGIC+struct.pack('<HHBBH',1,0,role,1,0)+hashlib.sha256(SCHEMA).digest()+binding+hashlib.sha256(binding+bytes([role])).digest()
        self.parts=[self.header];self.size=len(self.header);self.output=None;self.digest=hashlib.sha256();self.drained=0
    def append(self,kind,value):
        if self.failed:raise JournalError('stream-already-incomplete')
        try:
            payload=self.encoder.value(value,LIMIT-self.size-FOOTER-FRAME);length=FRAME+len(payload)
            need(self.size+length+FOOTER<=LIMIT,'wire-cap')
            raw=struct.pack('<HHIIIII',kind,0,self.sequence+1,len(payload),1,self.previous,0)+payload
        except Exception as exc:
            self.failed=dict(kind=kind,reason=str(exc),position=self.sequence+1)
            raise
        self.parts.append(raw);self.previous=self.size;self.size+=length;self.sequence+=1
        self.lengths.append(length);self.kinds.append(kind);return self.sequence
    def write_parts(self,path,parts):
        if self.output is None:
            self.output=Path(path).open("wb")
            self.descriptor=dict(owner_pid=os.getpid(),fd=self.output.fileno(),purpose='journal',path=str(path),opened_ns=time.monotonic_ns(),opened_by_tid=threading.get_native_id())
        for part in parts:
            self.output.write(part);self.digest.update(part);self.drained+=len(part)
    def drain(self,path):
        parts=self.parts;self.parts=[];self.write_parts(path,parts)
    def close(self,path):
        self.drain(path)
        prefix_length=self.drained
        footer=bytearray(FOOTER);footer[:8]=END
        status=int(self.failed is not None);reason=(1 if self.failed['reason']=='wire-cap'else 3 if self.failed['reason']=='io'else 4 if self.failed['reason']=='source'else 2)if self.failed else 0;flags=3 if self.failed else 0
        struct.pack_into('<BBHIIIIHHQ',footer,8,status,reason,flags,self.sequence,self.sequence,
            0 if self.failed else self.sequence-1,self.sequence+1 if self.failed else 0,
            self.failed['kind']if self.failed else 0,0,prefix_length)
        # Fixed offsets are part of the specification, not native struct padding.
        struct.pack_into('<Q',footer,32,prefix_length)
        footer[40:72]=self.binding;footer[72:104]=self.digest.digest()
        need(prefix_length+len(footer)<=LIMIT,'wire-cap')
        self.output.write(footer);self.descriptor["close_begin_ns"]=time.monotonic_ns();self.output.close()
        self.descriptor.update(closed_ns=time.monotonic_ns(),closed_by_tid=threading.get_native_id(),close_result=0)
        return dict(bytes=prefix_length+FOOTER,records=self.sequence,record_bytes=self.lengths,
            kinds=self.kinds,dictionary_entries=len(self.encoder.keys),complete=not self.failed,failure=self.failed,
            header_bytes=HEADER,footer_bytes=FOOTER,record_header_bytes=FRAME*self.sequence,index_bytes_in_record_headers=8*self.sequence,file_descriptor=self.descriptor)


def read(path,binding,role=None):
    """Validate the entire original stream before exposing any restored value."""
    raw=Path(path).read_bytes();need(HEADER+FOOTER<=len(raw)<=LIMIT,'wire-cap-or-short')
    header=raw[:HEADER];footer=raw[-FOOTER:];prefix=raw[:-FOOTER]
    need(header[:8]==MAGIC and header[8:12]==struct.pack('<HH',1,0),'header-version')
    need(header[12]in(1,2,3)and header[13:16]==bytes([1,0,0])and(role is None or header[12]==role),'file-role')
    need(header[16:48]==hashlib.sha256(SCHEMA).digest(),'schema-binding')
    need(header[48:80]==binding==footer[40:72],'source-binding')
    need(header[80:112]==hashlib.sha256(binding+header[12:13]).digest(),'file-instance')
    need(footer[:8]==END and footer[8:12]==bytes(4),'incomplete-footer')
    need(footer[72:104]==hashlib.sha256(prefix).digest(),'prefix-checksum')
    need(struct.unpack_from('<Q',footer,32)[0]==len(prefix),'prefix-length')
    d=Decoder();at=HEADER;previous=0;kinds=[];lengths=[]
    while at<len(prefix):
        need(at+FRAME<=len(prefix),'record-header')
        kind,flags,seq,length,version,back,reserved=struct.unpack_from('<HHIIIII',prefix,at)
        need(1<=kind<=16 and not flags and not reserved and version==1,'record-schema')
        need(seq==len(d.records)+1 and back==previous,'record-index')
        end=at+FRAME+length;need(end<=len(prefix),'record-length')
        before_refs=len(d.refs);value=d.payload(prefix[at+FRAME:end])
        need(kind==14 or len(d.refs)==before_refs,'reference-context')
        d.records.append(value);kinds.append(kind);lengths.append(FRAME+length)
        previous=at;at=end
    count,last,counters=struct.unpack_from('<III',footer,12)
    need(count==last==len(d.records) and len(kinds)>=2 and kinds[-2:]==[13,14] and kinds.count(13)==kinds.count(14)==1 and counters==len(kinds)-1,'completion-counts')
    need(not any(footer[24:32])and not any(footer[104:]),'footer-reserved')
    return dict(records=d.records,kinds=kinds,lengths=lengths,reference_count=len(d.refs),bytes=len(raw))
