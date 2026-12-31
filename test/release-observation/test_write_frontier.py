"""CI regressions for byte ownership, counter races and rejected evidence."""
import unittest

from write_frontier import begin_write, classify


def tcp(ack, queue, upper=None, cookie=42, start=10):
    return dict(state=1, state_after=1, cookie=cookie, bytes_acked=ack,
                ack_upper=ack if upper is None else upper, send_q=queue,
                snapshot_begin_ns=start, snapshot_end_ns=start+1)


class WriteFrontierContracts(unittest.TestCase):
    def begin(self, row=None, written=0, origin=None):
        return begin_write(row or tcp(100, 0), written, origin, 7, 3,
                           ['127.0.0.1', 1], ['127.0.0.1', 2], 1000, True)

    def check(self, before, after, **changes):
        args=dict(cid=7, op=3, local=['127.0.0.1', 1], peer=['127.0.0.1', 2], stable=True)
        args.update(changes)
        return classify(before, after, **args)

    def test_previous_accepted_bytes_are_not_current_write_acks(self):
        before=self.begin(tcp(400, 500), written=800, origin=100)
        self.assertEqual(before['frontier'], 900)
        self.assertEqual(self.check(before, tcp(400, 700, start=20))['kind'], 'no-progress')
        old=self.check(before, tcp(700, 450, start=20))
        self.assertEqual(old['kind'], 'old-queue-only')
        self.assertEqual(old['current_acked_bounds'], [0, 0])
        self.assertEqual(old['accepted_bounds'], [250, 250])
        current=self.check(before, tcp(950, 200, start=20))
        self.assertEqual(current['kind'], 'current-write-acked')
        self.assertEqual(current['current_acked_bounds'], [50, 50])
        self.assertEqual(current['accepted_bounds'], [250, 250])

    def test_counter_race_produces_bounds_not_fake_exact_bytes(self):
        before=self.begin(tcp(390, 500, upper=410), written=800, origin=100)
        self.assertTrue(before['complete'])
        uncertain=self.check(before, tcp(890, 250, upper=910, start=20))
        self.assertEqual(uncertain['kind'], 'insufficient-data')
        self.assertEqual(uncertain['accepted_bounds'], [240, 260])
        self.assertIsNone(uncertain['accepted_exact'])
        self.assertFalse(self.begin(tcp(100, 0, upper=101))['complete'])

    def test_closed_reused_changed_or_inconsistent_operation_is_not_evidence(self):
        before=self.begin()
        for change in ({'op':4}, {'cid':8}, {'stable':False}, {'peer':['127.0.0.1', 3]}):
            self.assertEqual(self.check(before, tcp(150, 10, start=20), **change)['kind'], 'insufficient-data')
        for row in (tcp(150, 10, cookie=99, start=20), tcp(99, 10, start=20),
                    dict(tcp(150, 10, start=20), state_after=7), tcp(150, 10, start=9)):
            self.assertEqual(self.check(before, row)['kind'], 'insufficient-data')
        self.assertFalse(self.begin(tcp(400, 500), written=700, origin=100)['complete'])
        self.assertEqual(self.check(before, tcp(1200, 0, start=20))['kind'], 'insufficient-data')

    def test_missing_ledger_or_kernel_fields_is_incomplete(self):
        before=begin_write(tcp(100, 0), 0, None, 7, 3, [], [], 1000, False)
        self.assertFalse(before['complete'])
        self.assertEqual(self.check(before, {})['kind'], 'insufficient-data')
