"""Selection and completeness regressions; actual preparation is checked in CI."""
import unittest
from observation_quality import selected_coverage,observation_quality


class SelectionQuality(unittest.TestCase):
    def test_missing_or_partial_selected_evidence_is_never_admitted(self):
        for value in (None,{},dict(echo={},client={},resources={})):
            with self.subTest(value=value):self.assertFalse(selected_coverage(value))

    def test_unknown_collector_does_not_fall_back(self):
        with self.assertRaises(RuntimeError):observation_quality({},[],{},'unrecognized')


if __name__=='__main__':unittest.main()
