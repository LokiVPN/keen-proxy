"""Regression for reading saved JSONL while experimental output meters are active."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from resource_profile import Meter


class ResourceProfileIO(unittest.TestCase):
    def test_saved_jsonl_remains_readable_after_metered_write_and_append(self):
        noop=lambda *args,**kwargs:None
        observer=SimpleNamespace(**{k:noop for k in ('sched','resources','namespace_tcp','metadata','finish','sampling_loop','checkpoint')})
        observer.CPU=SimpleNamespace(snapshot=noop)
        module=SimpleNamespace(stat=noop,read=noop)
        with TemporaryDirectory()as directory:
            path=Path(directory)/'resources.jsonl';meter=Meter()
            meter.install(observer,module)
            try:
                path.write_text('{"frame":0}\n')
                with path.open('a')as output:
                    output.write('{"frame":1}\n');output.flush()
                expected='{"frame":0}\n{"frame":1}\n'
                self.assertEqual(path.read_text(),expected)
                self.assertEqual(path.read_bytes(),expected.encode())
                with path.open()as source:self.assertEqual(source.read(),expected)
            finally:meter.close()
