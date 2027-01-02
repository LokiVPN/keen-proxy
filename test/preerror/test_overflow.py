"""Only the exact producer control schema gets the overflow classification."""
import copy
import unittest
import consume
from test_consume import journal,inputs


class OverflowTests(unittest.TestCase):
    def marked(self):
        rows=journal();index=40
        rows.insert(index,{'kind':'overflow','seq':index+1})
        return rows
    def rejected(self,rows,message):
        with self.assertRaisesRegex(consume.Rejected,message):consume.native(rows)
    def test_minimal_control_is_fatal_overflow(self):
        self.rejected(self.marked(),'producer journal overflow')
    def test_complete_positive_control_is_unchanged(self):
        self.assertEqual(len(consume.native(journal())['connections']),32)
        self.assertTrue(consume.association(*inputs())['association_verified'])
        self.assertFalse(consume.cpu([],None)['within_budget'])
    def test_normal_foreign_or_missing_run_is_not_hidden_by_control(self):
        for bad in [None,'b'*64]:
            rows=self.marked();rows[1]['run_id']=bad
            self.rejected(rows,'foreign run identity')
    def test_malformed_control_is_never_accepted(self):
        for marker in [{'kind':'overflow'},{'kind':'overflow','seq':True},
                       {'kind':'overflow','seq':-1},{'kind':'overflow','seq':41.0},
                       {'kind':'overflow','seq':41,'run_id':'a'*64},
                       {'kind':'overflow','seq':41,'extra':0},
                       {'kind':'overflow','seq':42}]:
            rows=self.marked();rows[40]=marker
            self.rejected(rows,'malformed overflow')
    def test_duplicate_marker_and_loss_of_prefix_are_fatal(self):
        rows=self.marked();rows.insert(41,copy.deepcopy(rows[40]))
        self.rejected(rows,'malformed overflow')
        rows=self.marked();del rows[2]
        self.rejected(rows,'malformed overflow')
    def test_no_control_does_not_restore_missing_terminal_or_middle(self):
        rows=journal();rows.pop()
        self.rejected(rows,'missing terminal')
        rows=journal();rows.pop(50)
        self.rejected(rows,'journal gap')


if __name__=='__main__':unittest.main()
