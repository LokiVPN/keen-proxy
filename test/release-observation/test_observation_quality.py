"""Selection and completeness regressions; actual preparation is checked in CI."""
import unittest
from observation_quality import selected_coverage,observation_quality


class SelectionQuality(unittest.TestCase):
    def test_missing_or_partial_selected_evidence_is_never_admitted(self):
        for value in (None,{},dict(echo={},client={},resources={})):
            with self.subTest(value=value):self.assertFalse(selected_coverage(value))

    def test_unknown_collector_does_not_fall_back(self):
        with self.assertRaises(RuntimeError):observation_quality({},[],{},'unrecognized')


class MissingIdentityControl(unittest.TestCase):
    def test_initial_empty_resource_frames_do_not_hide_the_target(self):
        from prepare_selection_probe import invalidate_identity
        empty=dict(sample_at_ns=10,identities=[])
        real=dict(pid=1,tid=2,complete=True)
        values=dict(resources=dict(proof=[empty,dict(sample_at_ns=20,identities=[real])]))
        self.assertEqual(invalidate_identity(values),dict(sample_at_ns=20,pid=1,tid=2))
        self.assertEqual(empty['identities'],[])
        self.assertFalse(real['complete'])

    def test_missing_target_fails_instead_of_skipping_the_control(self):
        from prepare_selection_probe import invalidate_identity
        with self.assertRaisesRegex(RuntimeError,'no identity'):
            invalidate_identity(dict(resources=dict(proof=[dict(identities=[])])))


if __name__=='__main__':unittest.main()
