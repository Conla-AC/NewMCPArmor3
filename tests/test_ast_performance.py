# -*- coding: utf-8 -*-
"""Work-count regressions for AST construction; no flaky timing thresholds."""
from __future__ import print_function
import ast
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.environ.get(
    'MCPARMOR_TEST_ROOT', os.path.join(os.path.dirname(__file__), '..'))))
from MCP_Armor_Src.ast_obf import pipeline
from MCP_Armor_Src.ast_obf.StringTransfer.literals import insert_source_string_xor_helpers


class ASTPerformanceTests(unittest.TestCase):
    @unittest.skipUnless(sys.version_info[:2]==(2,7),'target AST')
    def test_rejected_vm_candidate_does_not_mutate_with_body(self):
        from MCP_Armor_Src.ast_obf.VM.vm import SourceVMTransformer
        tree=ast.parse('def work(manager):\n    with manager as value:\n        return value\n')
        before=ast.dump(tree)
        transformer=SourceVMTransformer(100,1,1,1,[],[],True,False,False,False,False)
        transformer.visit(tree)
        self.assertEqual(transformer.count,0)
        self.assertEqual(ast.dump(tree),before)
    def test_fast_walkers_match_stdlib_order_splicing_and_removal(self):
        from MCP_Armor_Src.ast_obf.traversal import FastNodeVisitor, FastNodeTransformer
        source = 'x = [1, 2, 3]\ny = x[1] + 9\npass\n'
        def apply(base):
            class Transform(base):
                def visit_Pass(self, node):
                    return [ast.Expr(value=ast.Num(n=4)), ast.Pass()]
                def visit_Num(self, node):
                    return None if node.n == 2 else node
            return Transform().visit(ast.parse(source))
        expected = apply(ast.NodeTransformer)
        actual = apply(FastNodeTransformer)
        self.assertEqual(ast.dump(actual), ast.dump(expected))
        def collect(base):
            class Visitor(base):
                def __init__(self):
                    self.order = []
                def visit(self, node):
                    self.order.append(type(node).__name__)
                    return super(Visitor, self).visit(node)
            visitor = Visitor()
            visitor.visit(actual)
            return visitor.order
        self.assertEqual(collect(FastNodeVisitor), collect(ast.NodeVisitor))

    def test_fused_snapshot_matches_reference_collector(self):
        sources = ['x = [lambda a: a]\n',
                   'class A:\n    def m(self):\n        class B:\n            "nested class"\n            def inner(self):\n                return 1\n        return lambda x: x\n',
                   'def f(x=(lambda k: k)):\n    "doc"\n    return x\n']
        for source in sources:
            tree = ast.parse(source)
            reference = pipeline.SourceASTSmokeCollector()
            reference.visit(tree)
            self.assertEqual(pipeline.source_ast_smoke_snapshot(tree),
                             (tuple(reference.arguments), tuple(reference.docstrings)))

    def test_validation_does_not_walk_tree_twice(self):
        tree = ast.parse('def calculate(value):\n    return value + 7\n' * 80)
        baseline = pipeline.source_ast_smoke_snapshot(tree)
        original = ast.iter_child_nodes
        calls = [0]
        def counted(node):
            calls[0] += 1
            return original(node)
        ast.iter_child_nodes = counted
        try:
            pipeline.source_ast_smoke_validate(tree, baseline, 'performance-test')
        finally:
            ast.iter_child_nodes = original
        limit = sum(1 for node in ast.walk(tree)) if sys.version_info[0] >= 3 else 0
        self.assertLessEqual(calls[0], limit, 'validation must use a fused direct-field walk')

    def test_helper_insertion_repairs_only_new_subtrees(self):
        tree = ast.parse('"doc"\nfrom __future__ import division\nx = 7\n')
        helper = ast.Assign(targets=[ast.Name(id='helper', ctx=ast.Store())], value=ast.Num(n=9))
        original = ast.fix_missing_locations
        repaired = []
        def counted(node):
            repaired.append(node)
            return original(node)
        ast.fix_missing_locations = counted
        try:
            insert_source_string_xor_helpers(tree, [helper])
        finally:
            ast.fix_missing_locations = original
        self.assertNotIn(tree, repaired)
        self.assertIs(tree.body[2], helper)
        ns = {}
        eval(compile(tree, '<helper-insertion>', 'exec'), ns)
        self.assertEqual((ns['x'], ns['helper'], ns['__doc__']), (7, 9, 'doc'))

    def test_smoke_layout_keeps_nested_and_synthetic_rules(self):
        tree = ast.parse('"doc"\nf = lambda x: x\nclass Box:\n    "class doc"\n    def method(self, a, *args, **kw):\n        "method doc"\n        def nested(x):\n            return lambda y: x + y\n        return a\n')
        baseline = pipeline.source_ast_smoke_snapshot(tree)
        hidden = ast.parse('def helper(hidden):\n    return 3\n').body[0]
        hidden._mcp_source_synthetic = True
        tree.body.insert(1, hidden)
        self.assertEqual(pipeline.source_ast_smoke_snapshot(tree), baseline)
        method = tree.body[-1].body[1]
        method.body[1].args.args = []
        self.assertEqual(pipeline.source_ast_smoke_snapshot(tree), baseline)
        method.args.vararg = None
        self.assertNotEqual(pipeline.source_ast_smoke_snapshot(tree), baseline)


if __name__ == '__main__':
    unittest.main()
