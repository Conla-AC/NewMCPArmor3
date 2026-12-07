# -*- coding: utf-8 -*-
"""Import layout and composed-transform checks for AST feature packages."""
from __future__ import print_function
import ast
import importlib
import inspect
import os
import random
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.ast_obf.pipeline import build_source_tree
from MCP_Armor_Src.ast_obf.FlowTransfer.flatten import ControlFlowFlattener
from MCP_Armor_Src.ast_obf.StringTransfer.literals import SourceStringSplitter
from MCP_Armor_Src.ast_obf.ConstantTransfer.constants import SourceConstantPool
from MCP_Armor_Src.ast_obf.emitter import render_source_tree


class ASTLayoutTests(unittest.TestCase):
    def test_all_feature_modules_import(self):
        for module in ('StringTransfer.literals', 'StringTransfer.string_compare',
                       'ConstantTransfer.constants', 'FlowTransfer.flatten',
                       'FlowTransfer.scheduling', 'FlowTransfer.exceptions',
                       'FlowTransfer.dead_flow', 'FlowTransfer.predicates',
                       'RenameTransfer.names', 'RenameTransfer.global_rename',
                       'RenameTransfer.module_rename', 'FunctionTransfer.identity',
                       'FunctionTransfer.function_split', 'ReferenceTransfer.references',
                       'VM.vm', 'VM.vm_analysis', 'VM.vm_runtime', 'analysis', 'emitter', 'pipeline'):
            self.assertIsNotNone(importlib.import_module('MCP_Armor_Src.ast_obf.' + module))

    def test_implementations_live_in_feature_packages(self):
        for symbol, group in ((ControlFlowFlattener, 'FlowTransfer'),
                              (SourceStringSplitter, 'StringTransfer'),
                              (SourceConstantPool, 'ConstantTransfer')):
            self.assertEqual(os.path.basename(os.path.dirname(inspect.getfile(symbol))), group)
        self.assertEqual(build_source_tree.__module__, 'MCP_Armor_Src.ast_obf.pipeline')

    @unittest.skipUnless(sys.version_info[0] == 2, "Composed transforms execute in the Python 2 target worker")
    def test_composed_transforms_preserve_result(self):
        source = '''"module doc"
def calculate(value):
    "function doc"
    first = "hello_world"
    second = "hello_world"
    answer = value + 23
    return (answer, first, second)
RESULT = calculate(7)
'''
        rng = random.getstate()
        try:
            random.seed(20261206)
            tree = build_source_tree(source, source_string_split=True,
                                     source_string_xor=True, source_constant_pool=True,
                                     source_constant_rewrite=True, source_linearize_calls=True,
                                     source_schedule=True, source_dead_flow=True)
            namespace = {}
            eval(compile(tree, '<composed>', 'exec'), namespace)
            self.assertEqual(namespace['RESULT'], (30, 'hello_world', 'hello_world'))
            self.assertEqual(namespace['__doc__'], 'module doc')
            self.assertEqual(namespace['calculate'].__doc__, 'function doc')
            rendered = render_source_tree(tree)
            self.assertTrue(rendered.startswith('# -*- coding: utf-8 -*-'))
        finally:
            random.setstate(rng)


if __name__ == '__main__':
    unittest.main()
