"""AST erasure preserves the original I/O assignment as its observable output."""
import ast
import unittest
from prepare import Erase


class ErasureTests(unittest.TestCase):
    def test_send_and_recv_results_still_have_their_original_assignment(self):
        for operation in ('send','recv'):
            tree=Erase().visit(ast.parse('value = _pre.'+operation+'(sock, argument)'))
            self.assertEqual(len(tree.body),1)
            self.assertIsInstance(tree.body[0],ast.Assign)
            self.assertEqual(tree.body[0].targets[0].id,'value')
            call=tree.body[0].value
            self.assertEqual(call.func.value.id,'sock')
            self.assertEqual(call.func.attr,operation)
            self.assertEqual(call.args[0].id,'argument')
    def test_observation_only_assignment_is_erased(self):
        tree=Erase().visit(ast.parse('_key = _pre.safe(_pre.open_connection, sock)'))
        self.assertEqual(tree.body,[])


if __name__=='__main__':unittest.main()
