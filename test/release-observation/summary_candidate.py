"""Isolated tuple-row candidate; the default collector never imports this module."""
import ast
import importlib.util
import inspect
from pathlib import Path
import namespace_collector


def modules():
    """Prepare both implementations equally, retaining original decisions verbatim."""
    def fresh():
        spec=importlib.util.spec_from_file_location('isolated_collector',namespace_collector.__file__)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        return module
    baseline,candidate=fresh(),fresh()
    tree=ast.parse(inspect.getsource(candidate.decode));assignments=[n for n in ast.walk(tree)if isinstance(n,ast.Assign)and any(isinstance(t,ast.Name)and t.id=='result'for t in n.targets)]
    if len(assignments)!=1 or not isinstance(assignments[0].value,ast.Dict):raise RuntimeError('candidate source shape changed')
    original=assignments[0].value;keys=tuple(k.value for k in original.keys)
    assignments[0].value=ast.Tuple(elts=original.values,ctx=ast.Load())
    class Raw(ast.NodeTransformer):
        def visit_Assign(self,node):
            if any(isinstance(t,ast.Subscript)and isinstance(t.value,ast.Name)and t.value.id=='result'for t in node.targets):
                return ast.copy_location(ast.Assign(targets=[ast.Name(id='result',ctx=ast.Store())],value=ast.BinOp(left=ast.Name(id='result',ctx=ast.Load()),op=ast.Add(),right=ast.Tuple(elts=[node.value],ctx=ast.Load()))),node)
            return self.generic_visit(node)
    tree=Raw().visit(tree)
    summary=ast.parse(inspect.getsource(candidate.summary_line))
    class Index(ast.NodeTransformer):
        def visit_Subscript(self,node):
            node=self.generic_visit(node)
            if isinstance(node.value,ast.Name)and node.value.id=='row'and isinstance(node.slice,ast.Constant):node.slice=ast.Constant(keys.index(node.slice.value))
            return node
    summary=Index().visit(summary)
    combined=ast.fix_missing_locations(ast.Module(body=tree.body+summary.body,type_ignores=[]))
    exec(compile(combined,str(Path(__file__).resolve()),'exec'),candidate.__dict__)
    return baseline,candidate,keys
