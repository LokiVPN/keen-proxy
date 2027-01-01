"""Derived format/wiring regressions; genuine I/O evidence comes only from CI."""
import copy
import hashlib
import json
from pathlib import Path
import socket
import tempfile
import unittest
from types import SimpleNamespace

from native_write import format_budget,LIMIT,MAX_WRITES
from operation_check import expected,load_journal,check_operations


def source_example():
    rows=[]
    for sid in range(32):
        rows.append(['h',sid,8,18+sid,100,100+sid,'pid:[1]','net:[2]',sid+5,sid+95,
                     ['127.0.0.1',18080],['127.0.0.1',10000+sid],1])
        if sid==0:
            for n,status in((1,'ok'),(2,'ok'),(3,'timeout')):
                rows.extend([['b',sid,n,10,10*(n-1),n*10],
                             ['e',sid,n,status,10*n if status=='ok'else 20,n*10+1]])
        rows.append(['c',sid,3 if sid==0 else 0,20 if sid==0 else 0,50])
    return dict(manifest=dict(schema='native-write-v1',complete=True,errors=[],writes=3,connections=32),records=rows)


class NativeSource(unittest.TestCase):
    def test_independent_zero_write_terminals_and_realistic_multiwrite_shape(self):
        connections,attempts=expected(source_example())
        self.assertEqual(len(connections),32);self.assertEqual(len(attempts),3)
        self.assertEqual(connections[0]['completed'],20)
        self.assertEqual(sum(c['n']==0 for c in connections.values()),31)

    def test_missing_middle_tail_duplicate_foreign_frontier_outcome_overflow(self):
        for name,reason in [('middle','attempt-sequence'),('tail','close-tail'),
                            ('duplicate','attempt-sequence'),('foreign','attempt-header'),
                            ('frontier','attempt-frontier'),('outcome','outcome-frontier'),
                            ('overflow','journal-incomplete'),('missing-terminal','incomplete-native-source')]:
            value=source_example();rows=value['records']
            if name=='middle':del rows[3:5]
            elif name=='tail':del rows[5:7]
            elif name=='duplicate':rows[3:5]=copy.deepcopy(rows[1:3])
            elif name=='foreign':rows[1][1]=99
            elif name=='frontier':rows[3][4]+=1
            elif name=='outcome':rows[6][3]='ok'
            elif name=='overflow':value['manifest'].update(complete=False,errors=['overflow'])
            else:rows.pop()
            with self.subTest(name=name),self.assertRaisesRegex(ValueError,reason):expected(value)

    def test_bool_type_reuse_and_missing_source_refuse(self):
        for change in('bool','cookie','source'):
            value=source_example()
            if change=='bool':value['records'][1][2]=True
            elif change=='cookie':value['records'][8][9]=95
            else:value={}
            self.assertFalse(check_operations({},value)['complete'])

    def test_17811_budget_is_format_only_and_bounded(self):
        budget=format_budget()
        self.assertEqual(budget['maximum_bytes'],4596480)
        self.assertLess(budget['maximum_bytes'],LIMIT)
        self.assertGreater(MAX_WRITES,17811)
        self.assertFalse(budget['full_AWG_capacity_proven'])

    def test_gather_retains_original_bytes_and_incomplete_tail_refuses(self):
        from native_timeout_link import gather_bank
        with tempfile.TemporaryDirectory()as temp:
            root=Path(temp);bank=root/'bank';bank.mkdir();out=root/'gather';out.mkdir()
            source=source_example();raw=b''.join((json.dumps(r,separators=(',',':'))+'\n').encode()for r in source['records'])
            source['manifest'].update(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),format_limit=LIMIT,max_writes=MAX_WRITES)
            (bank/'native-writes.jsonl').write_bytes(raw)
            (bank/'native-writes-manifest.json').write_text(json.dumps(source['manifest']))
            for role in('echo','client','resources'):
                (bank/(role+'.jsonl')).write_text('')
                (bank/(role+'-summary.json')).write_text('{}')
            gather_bank(bank,out)
            self.assertEqual((out/'native-writes.jsonl').read_bytes(),raw)
            self.assertEqual(expected(load_journal(out))[1].keys(),expected(source)[1].keys())
            (out/'native-writes.jsonl').write_bytes(raw[:-1])
            with self.assertRaisesRegex(ValueError,'journal-integrity'):load_journal(out)
            source['manifest'].update(bytes=len(raw)-1,sha256=hashlib.sha256(raw[:-1]).hexdigest())
            (out/'native-writes-manifest.json').write_text(json.dumps(source['manifest']))
            with self.assertRaisesRegex(ValueError,'journal-tail'):load_journal(out)

    def test_independent_checkpoint_failure_cannot_erase_gathered_native_source(self):
        from native_timeout_link import gather_bank
        with tempfile.TemporaryDirectory()as temp:
            root=Path(temp);bank=root/'bank';out=root/'out';bank.mkdir();out.mkdir()
            raw=b'original native source\n'
            (bank/'native-writes.jsonl').write_bytes(raw)
            (bank/'native-writes-manifest.json').write_text('{}')
            (bank/'echo-selected.json').write_bytes(b'x'*(2*1024**2+1))
            with self.assertRaisesRegex(RuntimeError,'checkpoint over cap'):gather_bank(bank,out)
            self.assertEqual((out/'native-writes.jsonl').read_bytes(),raw)

    def test_same_length_candidate_duplicate_does_not_fill_missing_attempt(self):
        source=source_example();source['manifest'].update(source_sha256='a',scenario_sha256='b')
        echo=dict(variant=dict(native_operation_journal='native-write-v1',files={'native_write.py':'a','scenario.py':'b'}),
                  bound_callbacks=[dict(native_attempt=[0,1],event='begin')]*6)
        self.assertEqual(check_operations(echo,source)['reason'],'duplicate-callback')
        echo['bound_callbacks']=[dict(native_attempt=[0,77],event='begin')]
        self.assertEqual(check_operations(echo,source)['reason'],'operation-membership')

    def test_marker_alone_cannot_disable_native_source_requirement(self):
        from observation_quality import native_contract
        self.assertTrue(native_contract(dict(files={'native_write.py':'a'})))
        self.assertTrue(native_contract(dict(native_operation_journal='wrong',files={})))
        self.assertFalse(native_contract(dict(files={'observer_base.py':'old'})))


class NativeWiring(unittest.TestCase):
    def test_actual_call_once_with_original_exception_and_independent_order(self):
        import native_write
        from observer_cpu import Accounting
        for status in('ok','timeout','error'):
            with self.subTest(status=status),tempfile.TemporaryDirectory()as temp:
                root=Path(temp);events=[];failure=socket.timeout('derived')if status=='timeout'else OSError('derived')
                class Socket:
                    calls=0
                    def fileno(self):return 5
                    def getsockopt(self,*args):return (95).to_bytes(8,__import__('sys').byteorder)
                    def getsockname(self):return ('127.0.0.1',18080)
                    def getpeername(self):return ('127.0.0.1',10000)
                    def sendall(self,data):
                        self.calls+=1
                        rows=[json.loads(l)for l in(root/'native-writes.jsonl').read_text().splitlines()]
                        events.append('io');self_test.assertEqual(rows[-1][0],'b')
                        if status!='ok':raise failure
                self_test=self
                observer=SimpleNamespace(OUT=root,CPU=Accounting(),error=lambda x:None,
                    observe=lambda event,*a,**kw:events.append(event),finish=lambda:events.append('finish'))
                native_write.install(observer,__file__);sock=Socket();native_write.open_connection(sock)
                if status=='ok':native_write.sendall(sock,b'derived',0)
                else:
                    with self.assertRaises(type(failure))as got:native_write.sendall(sock,b'derived',0)
                    self.assertIs(got.exception,failure)
                native_write.close_connection(sock);observer.finish()
                rows=[json.loads(l)for l in(root/'native-writes.jsonl').read_text().splitlines()]
                self.assertEqual(sock.calls,1);self.assertEqual([r[0]for r in rows],['h','b','e','c'])
                self.assertEqual(rows[2][3],status)
                self.assertEqual(events[:2],['begin','io'])
                self.assertFalse(json.loads((root/'native-writes-manifest.json').read_text())['complete'])
                # A one-connection derived wiring test must never certify 32 flows.
                self.assertIn('native_sendall_envelope_upper',observer.CPU.snapshot()['threads'][0]['categories'])

    def test_prepared_selected_restores_original_ast_and_native_exception_handler(self):
        import ast
        import shutil
        from run_awg import prepare_fixture,StripObserver,StripNativeWrite
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory)
            for name in('scenario.py','stress.py'):shutil.copyfile(Path('test/memory')/name,root/name)
            prepare_fixture(root,selected=True)
            original=Path('test/memory/scenario.py').read_text();prepared=(root/'scenario.py').read_text()
            self.assertEqual(ast.dump(StripObserver().visit(StripNativeWrite().visit(ast.parse(prepared)))),ast.dump(ast.parse(original)))
            self.assertIn('native_operation_journal',json.loads((root/'selected-manifest.json').read_text()))


if __name__=='__main__':unittest.main()
