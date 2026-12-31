"""Behavioral format regressions; execution belongs to isolated CI only."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import direct_journal as j


class DirectJournalTests(unittest.TestCase):
    def make(self,path):
        binding=hashlib.sha256(b'owned-source').digest();w=j.Writer(binding,1)
        first=w.append(1,dict(key='value',integer=2**100,negative=-(2**90),empty=None,flag=False,number=-0.0))
        second=w.append(3,dict(key='value'))
        w.append(13,dict(records=2));w.append(14,dict(values=[j.Ref(first),j.Ref(second)]));stats=w.close(path)
        return binding,stats
    def test_lossless_and_distinct_occurrences(self):
        with tempfile.TemporaryDirectory()as tmp:
            p=Path(tmp)/'case.jev';binding,stats=self.make(p);v=j.read(p,binding)
            self.assertEqual(v['records'][0]['integer'],2**100)
            self.assertEqual(v['records'][0]['negative'],-(2**90))
            self.assertIs(v['records'][-1]['values'][0],v['records'][0])
            self.assertIs(v['records'][-1]['values'][1],v['records'][1])
            self.assertEqual(v['reference_count'],2)
            self.assertEqual(stats['bytes'],112+128+sum(v['lengths']))
    def test_bound_source_without_original_fallback(self):
        with tempfile.TemporaryDirectory()as tmp:
            p=Path(tmp)/'case.jev';self.make(p)
            with self.assertRaisesRegex(j.JournalError,'source-binding'):j.read(p,bytes(32))
    def test_resealed_missing_reference_rejected_specifically(self):
        with tempfile.TemporaryDirectory()as tmp:
            p=Path(tmp)/'case.jev';binding,_=self.make(p);raw=bytearray(p.read_bytes())
            marker=b'\11'+struct.pack('<I',1);at=raw.find(marker,112)
            self.assertGreaterEqual(at,112);raw[at+1:at+5]=struct.pack('<I',99)
            raw[-56:-24]=hashlib.sha256(raw[:-128]).digest();p.write_bytes(raw)
            with self.assertRaisesRegex(j.JournalError,'missing-or-forward-reference'):j.read(p,binding)
    def test_foreign_role_is_rejected_before_values_are_exposed(self):
        with tempfile.TemporaryDirectory()as tmp:
            p=Path(tmp)/'case.jev';binding,_=self.make(p)
            with self.assertRaisesRegex(j.JournalError,'file-role'):j.read(p,binding,2)
    def test_torn_or_corrupt_file_rejected(self):
        with tempfile.TemporaryDirectory()as tmp:
            p=Path(tmp)/'case.jev';binding,_=self.make(p);raw=p.read_bytes();p.write_bytes(raw[:-1])
            with self.assertRaises(j.JournalError):j.read(p,binding)
            raw=bytearray(raw);raw[140]^=1;p.write_bytes(raw)
            with self.assertRaisesRegex(j.JournalError,'prefix-checksum'):j.read(p,binding)
    def test_overflow_is_incomplete_not_truncated_success(self):
        with tempfile.TemporaryDirectory()as tmp,patch.object(j,'LIMIT',1024):
            p=Path(tmp)/'case.jev';w=j.Writer(bytes(32),1);w.append(1,dict(data=bytes(512)))
            with self.assertRaisesRegex(j.JournalError,'wire-cap'):w.append(5,dict(data=bytes(512)))
            stats=w.close(p);self.assertFalse(stats['complete']);self.assertLessEqual(p.stat().st_size,1024)
            with self.assertRaisesRegex(j.JournalError,'incomplete-footer'):j.read(p,bytes(32))
    def test_equal_values_cannot_replace_occurrence_identity(self):
        from live_producer import materialize
        first=dict(event='retained-proof',value=dict(value=1));second=dict(event='retained-proof',value=dict(value=1))
        self.assertEqual(materialize(dict(proof=[first,second]),[first,second]),dict(proof=[dict(value=1),dict(value=1)]))
        with self.assertRaisesRegex(j.JournalError,'wrong-retained-reference'):
            materialize(dict(proof=[first,first]),[first,second])
    def test_foreign_list_and_missing_list_references_fail(self):
        from live_producer import materialize
        entry=dict(event='retained-events',value=dict(cid=0))
        with self.assertRaisesRegex(j.JournalError,'wrong-retained-reference'):materialize(dict(proof=[entry]),[entry])
        with self.assertRaisesRegex(j.JournalError,'wrong-retained-reference'):materialize(dict(events=[]),[entry])
    def test_json_view_key_collision_is_not_losslessly_reconstructed(self):
        from live_producer import materialize
        with self.assertRaisesRegex(j.JournalError,'ambiguous-json-view-key'):
            materialize(dict(latest_attempted={1:'one','1':'other'}),[])
    def test_capacity_arithmetic_uses_actual_record_headers(self):
        self.assertEqual(j.HEADER+j.FOOTER,240)
        self.assertEqual(j.HEADER+j.FOOTER+3*j.FRAME*17811,1282632)
        self.assertEqual(j.LIMIT-1282632,15494584)
        self.assertEqual(j.HEADER+j.FOOTER+2*j.FRAME+3*j.FRAME*17811,1282680)
        self.assertEqual(j.HEADER+j.FOOTER+2*j.FRAME+6*j.FRAME*17811,2565072)


if __name__=='__main__':unittest.main()
