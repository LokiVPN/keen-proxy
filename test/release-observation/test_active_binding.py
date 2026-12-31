"""Exact binding validator refuses missing records, not global quality flags."""
import unittest
from active_binding import check,check_bank


class ExactBindingContract(unittest.TestCase):
    def test_missing_proof_has_its_own_reason(self):
        self.assertEqual(check({}, {}, {}),(False,'missing-binding-field'))
        self.assertFalse(check_bank({}))


if __name__=='__main__':unittest.main()
