"""Contract regressions are synthetic; they do not certify a live connection."""
import copy
import unittest
import consume as c

RUN='a'*64


def journal(client=False):
    rows=[]
    def add(kind,at,**values):
        rows.append(dict(run_id=RUN,kind=kind,seq=len(rows),monotonic_ns=at,**copy.deepcopy(values)))
    for stream in range(32):
        ident=dict(pid=11 if client else 12,tid=100+stream,thread_starttime='8',starttime='7',namespace=3 if client else 2,
                   fd=10+stream,cookie=1000+stream,local_port=40000+stream if client else 18080,peer_port=18080 if client else 50000+stream)
        add('open',10,connection=stream,identity=ident,stream=stream if client else None)
        add('tcp',20,connection=stream,identity=ident,started_ns=15,finished_ns=19,
            fields=dict(state=1,unacked=0,bytes_sent=0,bytes_acked=1,bytes_received=0,notsent_bytes=0,snd_wnd=65535,outq_bytes=0))
        if not client:add('mapping',30,connection=stream,stream=stream,prefix_sha256=c.digest(stream),identity=ident)
        add('begin',40,connection=stream,operation=0,direction='write',size=256,frontier=0,identity=ident)
        add('outcome',70,connection=stream,operation=0,direction='write',outcome='success',size=256,
            io_started_ns=41,io_at_ns=69,frontier=256,identity=ident)
        add('close',100,connection=stream,operations=1,completed=256)
    # Real producers serialize concurrent connections by capture time.
    rows.sort(key=lambda r:r['monotonic_ns'])
    for i,row in enumerate(rows):row['seq']=i
    add('terminal',110,errors=[],sampler_stopped=True)
    return rows


def inputs():
    native=journal(True);echo=journal()
    pub={'local_ports':list(range(40000,40032)),'verified':[256]*32}
    bindings={role:dict(run_id=RUN,pid=pid,starttime='9',namespace=ns)for role,pid,ns in [('keenproxy',21,1),('sbserver',22,2)]}
    frames={}
    for role in bindings:
        rows=[dict(Endpoint=i+1,Stream=i,PrefixSHA256=c.digest(i),LocalPort=18080,RemotePort=45000+i,
                   RcvNxt=1,RcvAcc=2,SndUna=3,SndNxt=4,SendUsed=0,RecvUsed=0)for i in range(32)]
        frames[role]=[dict(bindings[role],tid=30,seq=0,started_ns=50,finished_ns=60,rows=rows)]
    return native,echo,pub,frames,bindings


class ConsumerTests(unittest.TestCase):
    def test_complete_bijection_is_separate_from_cpu_admission(self):
        result=c.association(*inputs())
        self.assertTrue(result['association_verified'])
        self.assertEqual(result['native_generation_count'],64)
        self.assertEqual(result['gvisor_generation_count'],64)
        self.assertFalse(c.cpu([],None)['within_budget'])
    def rejected(self,change):
        values=copy.deepcopy(inputs());change(values)
        with self.assertRaises(c.Rejected):c.association(*values)
    def test_client_stream_permutation(self):
        self.rejected(lambda v:v[2]['local_ports'].reverse())
    def test_echo_stream_permutation(self):
        self.rejected(lambda v:next(r for r in v[1]if r['kind']=='mapping').update(stream=1))
    def test_gvisor_stream_permutation(self):
        self.rejected(lambda v:v[3]['sbserver'][0]['rows'][0].update(Stream=1))
    def test_missing_middle_and_tail(self):
        for kind in ['begin','outcome','terminal']:
            def change(v,kind=kind):v[1].remove(next(r for r in v[1]if r['kind']==kind))
            self.rejected(change)
    def test_same_length_duplicate_instead_of_missing(self):
        self.rejected(lambda v:v[1].__setitem__(30,copy.deepcopy(v[1][29])))
    def test_ambiguous_pattern(self):
        self.rejected(lambda v:next(r for r in v[1]if r['kind']=='mapping').update(stream=None))
    def test_overflow(self):
        self.rejected(lambda v:v[1][20].update(kind='overflow'))
    def test_foreign_native_generation(self):
        self.rejected(lambda v:next(r for r in v[1]if r['kind']=='begin')['identity'].update(cookie=999))
    def test_foreign_gvisor_generation_or_run(self):
        for field,value in [('starttime','99'),('namespace',99),('run_id','b'*64)]:
            self.rejected(lambda v,field=field,value=value:v[3]['keenproxy'][0].update({field:value}))
    def test_stale_association_after_close(self):
        self.rejected(lambda v:v[3]['sbserver'][0].update(started_ns=101,finished_ns=102))
    def test_unclassified_endpoint_generation(self):
        def change(v):
            extra=copy.deepcopy(v[3]['sbserver'][0]['rows'][0]);extra.update(Endpoint=99,Stream=-1,PrefixSHA256='')
            v[3]['sbserver'][0]['rows'].append(extra)
        self.rejected(change)
    def test_duplicate_endpoint_or_mapping(self):
        self.rejected(lambda v:v[3]['sbserver'][0]['rows'].append(copy.deepcopy(v[3]['sbserver'][0]['rows'][0])))
    def test_wrong_frontier_or_outcome(self):
        for field,value in [('frontier',257),('outcome','timeout')]:
            self.rejected(lambda v,field=field,value=value:next(r for r in v[1]if r['kind']=='outcome').update({field:value}))
    def test_incomplete_counters_and_overlap_reject_cpu(self):
        window=dict(source='original_resource_observation',cpus=2,started_ns=0,finished_ns=100)
        incomplete=dict(pid=1,starttime='2',namespace=3,final_wait4=False,tree_complete=False,cpu_ns=1,categories=[])
        self.assertFalse(c.cpu([incomplete],window)['coverage_complete'])
        complete=dict(incomplete,final_wait4=True,tree_complete=True,categories=list(c.CPU_CATEGORIES),owner_receipt_id='test-owner',mixed=True,included_roots=['other'])
        self.assertFalse(c.cpu([complete],window)['coverage_complete'])
    def test_old_queue_ack_is_not_current_write_progress(self):
        operation={'begin':dict(monotonic_ns=20,frontier=100),'end':dict(io_started_ns=21,io_at_ns=90),'samples':[
            dict(started_ns=1,finished_ns=2,fields=dict(bytes_sent=0,bytes_acked=1,outq_bytes=0)),
            dict(started_ns=30,finished_ns=31,fields=dict(bytes_acked=21,outq_bytes=0)),
            dict(started_ns=40,finished_ns=41,fields=dict(bytes_acked=81,outq_bytes=0)),
            dict(started_ns=91,finished_ns=92,fields=dict(bytes_acked=201,outq_bytes=0))]}
        result=c.intervals(operation)
        self.assertFalse(result['complete'])
        self.assertEqual(len(result['intervals']),1)
        self.assertEqual(result['intervals'][0]['decision'],'older_queue_ack')
        self.assertFalse(result['intervals'][0]['current_write_accepted'])
    def test_current_write_and_straddling_capture(self):
        op={'begin':dict(monotonic_ns=20,frontier=100),'end':dict(io_started_ns=21,io_at_ns=90),'samples':[
            dict(started_ns=1,finished_ns=2,fields=dict(bytes_sent=0,bytes_acked=1,outq_bytes=0)),
            dict(started_ns=30,finished_ns=31,fields=dict(bytes_acked=81,outq_bytes=30)),
            dict(started_ns=40,finished_ns=41,fields=dict(bytes_acked=121,outq_bytes=0)),
            dict(started_ns=80,finished_ns=95,fields=dict(bytes_acked=221,outq_bytes=0))]}
        result=c.intervals(op)['intervals']
        self.assertEqual(len(result),1)
        self.assertEqual(result[0]['decision'],'current_write_ack')
    def test_record_loss_with_repaired_sequence_still_rejects(self):
        for kind in ('begin','outcome'):
            def change(v,kind=kind):
                v[1].remove(next(r for r in v[1]if r['kind']==kind))
                for i,row in enumerate(v[1]):row['seq']=i
            self.rejected(change)
    def test_independently_confirmed_timeout_and_its_rejections(self):
        values=inputs();rows=values[1]
        ident=copy.deepcopy(next(r['identity']for r in rows if r['kind']=='open'and r['connection']==0))
        rows.extend([
            dict(run_id=RUN,kind='begin',monotonic_ns=75,connection=0,operation=1,direction='write',size=256,frontier=256,identity=ident),
            dict(run_id=RUN,kind='outcome',monotonic_ns=85,connection=0,operation=1,direction='write',outcome='exception',size=None,
                 io_started_ns=76,io_at_ns=84,frontier=256,identity=copy.deepcopy(ident),exception='TimeoutError',errno=None)])
        next(r for r in rows if r['kind']=='close'and r['connection']==0)['operations']=2
        rows.sort(key=lambda r:r['monotonic_ns'])
        for i,row in enumerate(rows):row['seq']=i
        joined=c.association(*values)
        event=dict(at=88/1e9,peer_port=50000,operation='write')
        state=dict(timeout_count=1,timeouts=[event])
        result=c.timeouts(joined,state)
        self.assertEqual((result[0]['stream'],result[0]['operation']),(0,1))
        for bad in [dict(timeout_count=0,timeouts=[]),dict(timeout_count=2,timeouts=[event]),
                    dict(timeout_count=1,timeouts=[dict(event,peer_port=50001)]),
                    dict(timeout_count=1,timeouts=[dict(event,operation='read')]),
                    dict(timeout_count=2,timeouts=[event,event])]:
            with self.assertRaises(c.Rejected):c.timeouts(joined,bad)
    def test_gvisor_error_cutoff_excludes_late_and_straddling_samples(self):
        joined=c.association(*inputs())
        for role in joined['gvisor_frames']:
            template=joined['gvisor_frames'][role][0]
            joined['gvisor_frames'][role]=[dict(template,started_ns=a,finished_ns=b)for a,b in [(50,55),(60,65),(66,70),(71,72)]]
        operation=dict(stream=0,end=dict(io_started_ns=41,io_at_ns=69))
        result=c.go_pre_error(joined,operation)
        self.assertFalse(result['full_operation_coverage'])
        for role in result['roles'].values():
            self.assertEqual(len(role['samples']),2)
            self.assertTrue(role['intervals_available'])
            self.assertIsNone(role['current_write_byte_alignment'])
    def test_unconfirmed_timeout_is_not_created(self):
        result=c.association(*inputs())
        self.assertFalse(any(op['end']['outcome']=='exception'for op in result['echo']['operations']))
        self.assertEqual(c.timeouts(result,dict(timeout_count=0,timeouts=[])),[])
        with self.assertRaises(c.Rejected):c.timeouts(result,dict(timeout_count=1,timeouts=[dict(at=88/1e9,peer_port=50000,operation='write')]))


if __name__=='__main__':unittest.main()
