"""Derived reference format checks, separate from actual container execution."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from common import save
from native_timeout_link import gather_bank, gather_native, read_gathered
from test_native_timeout_link import fixture


class GatherReference(unittest.TestCase):
    def test_reference_survives_actual_gather_and_reader_without_source_fallback(self):
        native,bank=fixture()
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);source=root/'bank';source.mkdir();out=root/'gather';out.mkdir()
            for role in ('echo','client','resources'):
                save(source/(role+'-summary.json'),{})
                (source/(role+'.jsonl')).write_text('')
            save(source/'echo-selected.json',bank)
            publication=root/'server-active.json'
            save(publication,dict(timeout_count=1,timeouts=[native]))
            gather_native(publication,out);gather_bank(source,out)
            # Destroy the sources; only the files retained by actual gather count.
            for path in source.iterdir():path.unlink()
            publication.unlink()
            value=read_gathered(out)
            self.assertTrue(value['reference_coverage'])
            self.assertEqual(value['decisions'][0]['reason'],'exact-timeout-no-progress')
            saved=json.loads((out/'checkpoint-echo-selected.json').read_text())
            damaged=copy.deepcopy(saved);damaged['latest_attempted']={}
            save(out/'checkpoint-echo-selected.json',damaged)
            self.assertEqual(read_gathered(out)['decisions'][0]['reason'],'native-latest-attempt')
            self.assertFalse(read_gathered(out)['reference_coverage'])
