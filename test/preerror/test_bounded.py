"""Real byte writer/reader regressions; no sockets, workload or repaired evidence."""
import copy
import io
import json
import os
import itertools
import threading
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import bounded_journal as b
import consume
import native
from test_consume import journal, inputs

RUN = 'a'*64


class Capture:
    numbers=itertools.count()
    def __init__(self, **options):
        self.stream, self.history = io.BytesIO(), io.BytesIO()
        self.writer = b.Writer(self.stream, self.history, RUN, 'test', **options)
        self.number=next(self.numbers)
        self.seq = 0
        self.clock = 0

    def add(self, kind, **fields):
        self.clock=max(self.clock+1,fields.pop('monotonic_ns',0))
        row = dict(run_id=RUN, kind=kind, seq=self.seq, monotonic_ns=self.clock, **fields)
        self.seq += 1
        self.writer.append(row)
        return row

    def finish(self):
        self.add('terminal', errors=[], sampler_stopped=True)
        self.sizes = self.writer.finish()
        if os.environ.get('PREERROR_BOUNDARY_EVIDENCE'):
            prefix=Path(os.environ['PREERROR_BOUNDARY_EVIDENCE'])/('capture-'+str(self.number))
            for suffix,raw in [('.stream.jsonl',self.stream.getvalue()),('.history.jsonl',self.history.getvalue()),('.json',b.encode(dict(self.sizes,limit=self.writer.limit,stream_limit=self.writer.stream_limit,history_limit=self.writer.history_limit,attempts=self.writer.attempts,retained_frames=len(self.writer.ring),evicted=self.writer.evicted)))]:
                with Path(str(prefix)+suffix).open('xb')as file:file.write(raw)
        return self.stream.getvalue(), self.history.getvalue()


def failure_capture():
    capture = Capture(row_cap=4)
    identity = journal()[0]['identity']
    capture.add('open', connection=0, identity=identity)
    capture.add('mapping', connection=0, stream=0, prefix_sha256=consume.digest(0), identity=identity)
    capture.add('begin', connection=0, operation=0, direction='write', size=256, frontier=0, identity=identity)
    capture.add('tcp', connection=0, identity=identity, monotonic_ns=7, started_ns=5, finished_ns=6,
                fields=dict(state=1,unacked=0,bytes_sent=10,bytes_acked=1,bytes_received=0,notsent_bytes=0,snd_wnd=65535,outq_bytes=10))
    capture.add('outcome', connection=0, operation=0, direction='write', outcome='exception', monotonic_ns=9,
                size=None, io_started_ns=4, io_at_ns=8, frontier=0,
                exception='TimeoutError', errno=110, identity=identity)
    return capture


def repack_history(rows):
    """Update derived checksums, leaving independent sample counts unchanged."""
    frame_bytes=b''.join(b.encode(row)for row in rows[1:-2])
    for control in rows[-2:]:
        control['frame_count']=len(rows)-3
        control['frame_bytes']=len(frame_bytes)
        control['frames_sha256']=b.hashlib.sha256(frame_bytes).hexdigest()
    rows[-1]['freeze_sha256']=b.hashlib.sha256(b.encode(rows[-2])).hexdigest()
    return b''.join(map(b.encode,rows))


class BoundedTests(unittest.TestCase):
    def test_complete_real_writer_roundtrip_through_normal_consumer(self):
        capture = Capture()
        for row in journal():
            capture.writer.append(row)
        capture.seq = len(journal())
        capture.writer.finish()
        rows, footer = b.read_stream(capture.stream.getvalue())
        self.assertEqual(rows, journal())
        self.assertTrue(footer['complete'])
        self.assertEqual(len(consume.native(rows)['operations']), 32)
        with tempfile.TemporaryDirectory()as directory:
            path=Path(directory)/'journal.jsonl';path.write_bytes(capture.stream.getvalue())
            self.assertEqual(consume.read_journal(path),journal())

    def test_exact_encoded_fill_then_one_byte_over_and_repeated_loss(self):
        c = Capture(limit=262144, history_limit=98304, reserve=65536)
        c.add('data', text='x'*4000)
        remaining = c.writer.stream_limit-c.writer.reserve-c.writer.used
        while remaining>8192:
            c.add('data',text='x'*4000)
            remaining=c.writer.stream_limit-c.writer.reserve-c.writer.used
        accepted=c.seq+1
        skeleton = dict(run_id=RUN,kind='data',seq=c.seq,monotonic_ns=c.seq+1,text='')
        padding = remaining-len(b.encode(skeleton))
        self.assertGreater(padding, 0)
        c.add('data', text='x'*padding)
        self.assertEqual(c.writer.used, c.writer.stream_limit-c.writer.reserve)
        frozen = c.writer.used
        c.add('data', text='')
        c.add('data', text='late')
        self.assertEqual(c.writer.used, frozen)
        stream, history = c.finish()
        with self.assertRaisesRegex(ValueError, 'overflow'): b.read_stream(stream)
        _, footer = b.read_stream(stream, False)
        self.assertEqual((footer['lost'],footer['first_lost']), (2,accepted))
        self.assertEqual(footer['terminal']['seq'], accepted+2)
        self.assertLessEqual(len(stream)+len(history), 262144)

    def test_delimiters_escapes_and_unicode_are_charged_before_write(self):
        c = Capture()
        row = c.add('data', text='\\\n\"\u0430')
        self.assertEqual(c.writer.used, len(b.encode(c.writer.header))+len(b.encode(row)))
        stream, history = c.finish()
        self.assertEqual(c.sizes['combined_bytes'],len(stream)+len(history))
        self.assertEqual(b.read_stream(stream)[0][0],row)

    def test_first_failure_and_completion_survive_late_many_streams(self):
        c = failure_capture()
        first = copy.deepcopy(c.writer.failure)
        frozen_bytes=c.history.getvalue()
        self.assertIn(b'"kind":"history_freeze"',frozen_bytes)
        for index in range(1000):
            c.add('data', connection=index%32, value=index)
        c.add('begin', connection=0,operation=1,direction='write',size=1,frontier=0,identity=first['begin']['identity'])
        c.add('outcome', connection=0,operation=1,direction='write',outcome='exception',size=None,
              io_started_ns=2000,io_at_ns=2001,frontier=0,exception='TimeoutError',errno=110,identity=first['begin']['identity'])
        c.add('close', connection=0,operations=2,completed=0,received=0)
        stream, history = c.finish()
        self.assertEqual(c.writer.failure, first)
        self.assertTrue(history.startswith(frozen_bytes))
        answer = consume.saved_interval(stream,history)
        self.assertTrue(answer['failed_operation_verified'])
        self.assertEqual(answer['operation'],0)
        self.assertEqual(answer['pre_error_samples'],1)
        self.assertFalse(answer['full_admission'])
        self.assertFalse(answer['full_stream_complete'])
        with self.assertRaisesRegex(ValueError,'overflow'):b.read_stream(stream)

    def test_readiness_exception_does_not_freeze_later_actual_failure(self):
        c = Capture()
        identity = journal()[0]['identity']
        c.add('begin',connection=0,operation=0)
        c.add('outcome',connection=0,operation=0,outcome='exception',exception='BlockingIOError')
        self.assertIsNone(c.writer.failure)
        c.add('begin',connection=0,operation=1,identity=identity)
        c.add('outcome',connection=0,operation=1,outcome='exception',exception='TimeoutError')
        self.assertEqual(c.writer.failure['begin']['operation'],1)

    def test_ring_is_bounded_and_eviction_never_means_whole_call_coverage(self):
        c = Capture(limit=262144,history_limit=98304,reserve=65536,row_cap=2)
        for index in range(500):
            c.add('tcp',connection=0,started_ns=index,finished_ns=index,identity={},fields={})
        stream, history = c.finish()
        frames, end = b.read_history(history)
        self.assertGreater(end['evicted'],0)
        self.assertEqual(end['sample_attempts'],500)
        self.assertEqual([row['history_index']for row in frames],list(range(end['evicted'],500)))
        self.assertLessEqual(c.writer.ring_bytes,98304-65536)
        self.assertLessEqual(len(stream)+len(history),262144)

    def test_missing_duplicate_mixed_corrupt_and_lost_completion_refuse(self):
        c = failure_capture();stream,history=c.finish()
        source=[json.loads(line)for line in history.splitlines()]
        mutations=[]
        missing=copy.deepcopy(source);missing.pop(1);mutations.append(missing)
        duplicate=copy.deepcopy(source);duplicate.insert(1,copy.deepcopy(duplicate[1]));mutations.append(duplicate)
        mixed=copy.deepcopy(source);mixed[1]['run_id']='b'*64;mutations.append(mixed)
        foreign=copy.deepcopy(source);foreign[-2]['failure']['outcome']['identity']['cookie']=999;mutations.append(foreign)
        absent=copy.deepcopy(source);absent[-2]['failure']['begin']=None;mutations.append(absent)
        for rows in mutations:
            with self.subTest(rows=len(rows)):
                with self.assertRaises((ValueError,consume.Rejected)):
                    consume.saved_interval(stream,repack_history(rows))
        for broken in [history[:-1],b'\n'.join(history.splitlines()[:-1])+b'\n',history+b'bad\n']:
            with self.assertRaises((ValueError,consume.Rejected)):consume.saved_interval(stream,broken)

    def test_semantic_failed_operation_and_pattern_changes_refuse(self):
        c=failure_capture();stream,history=c.finish()
        for field,value in [('operation',99),('frontier',1),('io_started_ns',100),('direction','read')]:
            rows=[json.loads(line)for line in history.splitlines()]
            rows[-2]['failure']['outcome'][field]=value
            with self.assertRaises(consume.Rejected):consume.saved_interval(stream,repack_history(rows))
        rows=[json.loads(line)for line in history.splitlines()]
        rows[1]['identity']['cookie']=999
        with self.assertRaises(consume.Rejected):consume.saved_interval(stream,repack_history(rows))

    def test_oversized_record_and_repeated_loss_keep_final_completion(self):
        c=Capture()
        c.add('data',value='x'*9000)
        c.add('data',value='late')
        stream,history=c.finish()
        rows,end=b.read_stream(stream,False)
        self.assertEqual(end['lost'],2)
        self.assertEqual(end['first_lost'],0)
        self.assertEqual(len(rows),1)
        self.assertEqual(b.read_history(history)[1]['terminal'],rows[-1])

    def test_native_exclusive_creation_preserves_existing_source(self):
        with tempfile.TemporaryDirectory()as directory:
            path=Path(directory)/'preerror-client.jsonl';path.write_bytes(b'original')
            with patch.multiple(native,_path=None,_writer=None,_file=None,_history_file=None,_run_id=None):
                with self.assertRaises(FileExistsError):native.start(directory,'client')
            self.assertEqual(path.read_bytes(),b'original')

    def test_gvisor_reserved_overflow_is_fatal_and_foreign_identity_stays_foreign(self):
        values=inputs();frame=values[3]['keenproxy'][0];binding=values[4]['keenproxy']
        footer=dict(binding,tid=30,kind='gvisor_footer',version=2,complete=False,reason='byte cap exceeded',accepted_frames=1,accepted_bytes=100,attempted_bytes=10)
        with self.assertRaisesRegex(consume.Rejected,'producer gVisor overflow'):consume.gvisor([frame,footer],binding)
        for key,value in [('run_id','b'*64),('accepted_frames',0),('complete',True)]:
            changed=dict(footer,**{key:value})
            with self.assertRaises(consume.Rejected):consume.gvisor([frame,changed],binding)
        bad=copy.deepcopy(frame);bad['rows'][0]['SendUsed']=-1
        with self.assertRaisesRegex(consume.Rejected,'missing gVisor state'):consume.gvisor([bad],binding)

    def test_mixed_footer_and_false_completeness_refuse(self):
        c=failure_capture();stream,history=c.finish()
        for location in ('run_id','complete'):
            rows=[json.loads(line)for line in stream.splitlines()]
            rows[-1][location]='b'*64 if location=='run_id'else True
            with self.assertRaises((ValueError,consume.Rejected)):
                consume.saved_interval(b''.join(map(b.encode,rows)),history)

    def test_multiple_threads_share_one_sequence_and_final_receipt(self):
        c=Capture(row_cap=21);lock=threading.Lock()
        def write(connection):
            for number in range(40):
                with lock:c.add('data',connection=connection,operation=number)
        threads=[threading.Thread(target=write,args=(i,))for i in range(32)]
        for thread in threads:thread.start()
        for thread in threads:thread.join()
        stream,history=c.finish();rows,end=b.read_stream(stream,False)
        self.assertEqual((end['attempts'],end['rows'],end['lost']),(1281,20,1260))
        self.assertEqual(rows[-1]['seq'],1280)
        self.assertEqual(b.read_history(history)[1]['terminal'],rows[-1])

    def test_actual_native_record_and_final_exception_keep_original_io(self):
        # Exercise record(), not a test-only alternate producer.
        with patch.multiple(native,_writer=None,_serial=0,_run_id=RUN,_written=0):
            c=Capture(row_cap=2);native._writer=c.writer
            native.record('first');native.record('second')
            native.record('terminal',errors=['journal overflow'],sampler_stopped=True)
            native._writer.finish()
            _,end=b.read_stream(c.stream.getvalue(),False)
            self.assertEqual(end['lost'],1)
            self.assertEqual(end['terminal']['errors'],['journal overflow'])


if __name__=='__main__':unittest.main()
