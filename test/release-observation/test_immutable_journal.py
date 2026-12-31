"""Pure format regressions; no sockets, processes, proc reads or load fixture."""
import copy
import hashlib
import json
import unittest
from immutable_journal import encode,decode,seal,canonical,JournalError


def provenance(value):
    return dict(run=52942029524,member='echo-selected.json',member_sha256='source-member',
                tree_sha256=hashlib.sha256(canonical(value)).hexdigest())


class JournalFormat(unittest.TestCase):
    def test_typed_values_order_and_mutable_independence(self):
        value=dict(a=dict(n=1),b=dict(n=1),literal=[-1,0],types=[True,1,None,1.0,'1'])
        source=provenance(value);raw=encode(value,source);restored=decode(raw,source)
        self.assertEqual(json.dumps(restored),json.dumps(value))
        restored['a']['n']=2
        self.assertEqual(restored['b']['n'],1)

    def document(self):
        value=dict(left=dict(n=1),right=[2,3]);source=provenance(value)
        raw=encode(value,source)
        return json.loads(raw.splitlines()[1]),source

    def test_reference_failures_have_explicit_reasons(self):
        for kind in ('out-of-range','cycle','duplicate-key','duplicate-node','foreign-source'):
            doc,source=self.document();root=doc['nodes'][doc['root']]
            if kind=='out-of-range':root[1][0][1]=[-1,999999]
            elif kind=='cycle':root[1][0][1]=[-1,doc['root']]
            elif kind=='duplicate-key':root[1].append(copy.deepcopy(root[1][0]))
            elif kind=='duplicate-node':doc['nodes'].append(copy.deepcopy(doc['nodes'][0]))
            else:doc['source']['run']+=1
            with self.subTest(kind=kind):
                with self.assertRaises(JournalError):decode(seal(doc),source)

    def test_valid_but_wrong_reference_cannot_replace_the_source(self):
        value=dict(left=dict(n=1),right=dict(n=2),anchor=dict(n=1));source=provenance(value)
        doc=json.loads(encode(value,source).splitlines()[1]);root=doc['nodes'][doc['root']]
        root[1][0][1]=copy.deepcopy(root[1][1][1])
        with self.assertRaisesRegex(JournalError,'semantic-hash'):decode(seal(doc),source)

    def test_resealing_cannot_replace_the_external_semantic_hash(self):
        doc,source=self.document();doc['semantic_sha256']='0'*64
        with self.assertRaisesRegex(JournalError,'source-semantic-binding'):decode(seal(doc),source)

    def test_duplicate_wire_keys_and_corrupted_checksum_fail(self):
        doc,source=self.document();raw=seal(doc)
        with self.assertRaisesRegex(JournalError,'wire-checksum'):
            decode(raw[:-2]+(b'1'if raw[-2:-1]==b'0'else b'0')+b'\n',source)
        payload=json.dumps(doc,separators=(',',':'));payload=payload[:-1]+',"root":0}'
        raw=b'KPJ1\n'+payload.encode()+b'\n'+hashlib.sha256(payload.encode()).hexdigest().encode()+b'\n'
        with self.assertRaisesRegex(JournalError,'duplicate-json-key'):decode(raw,source)

    def test_cap_is_on_the_entire_wire_file(self):
        value=dict(value='x'*100)
        with self.assertRaisesRegex(JournalError,'wire-cap'):encode(value,provenance(value),limit=32)


if __name__=='__main__':unittest.main()
