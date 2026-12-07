# -*- coding: utf-8 -*-
from __future__ import print_function
import ast
import os
import random
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.ast_obf.ReferenceTransfer.references import obfuscate_source_references
from MCP_Armor_Src.ast_obf.emitter import render_source_tree

SOURCE = '''trace = []
class Descriptor(object):
    def __get__(self, obj, cls):
        trace.append("get")
        return obj._value
    def __set__(self, obj, value):
        trace.append(("set", value))
        obj._value = value
    def __delete__(self, obj):
        trace.append("delete")
        obj._value = -1
class Box(object):
    field = Descriptor()
    def __init__(self):
        self._value = 1
        self.__private = 17
    def method(self, value):
        return self.field + value
    def private(self):
        return self.__private
    @staticmethod
    def static(value):
        return value * 2
box = Box()
def owner():
    trace.append("owner")
    return box
def rhs():
    trace.append("rhs")
    return 9
owner().field = rhs()
first = owner().method(3)
second = Box.static(5)
del owner().field
RESULT = (first, second, box.private(), box._value)
'''


def execute(source):
    namespace = {}
    eval(compile(source, '<reference-test>', 'exec'), namespace)
    return namespace


class ReferenceTransferTests(unittest.TestCase):
    def test_pure_source_descriptors_order_and_private(self):
        baseline = execute(SOURCE)
        for seed in range(9):
            random.seed(seed)
            tree, count = obfuscate_source_references(ast.parse(SOURCE), 100, writes=True)
            self.assertGreater(count, 0)
            source = render_source_tree(ast.fix_missing_locations(tree))
            result = execute(source)
            self.assertEqual(result['RESULT'], baseline['RESULT'])
            self.assertEqual(result['trace'], baseline['trace'])
            for n in ast.walk(ast.parse(source)):
                if isinstance(n, ast.Call):
                    name = n.func.id if isinstance(n.func, ast.Name) else n.func.attr if isinstance(n.func, ast.Attribute) else ''
                    self.assertNotIn(name, ('exec', 'eval', 'compile', '__import__', 'FunctionType', 'CodeType'))
                if hasattr(ast, 'Exec'): self.assertNotIsInstance(n, ast.Exec)
            # User-facing selected attribute names no longer occur at access sites.
            direct = [n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)]
            self.assertNotIn('field', direct)
            self.assertNotIn('method', direct)
            self.assertIn('__private', direct)

    def test_builtin_shadowing_does_not_change_resolution(self):
        source = 'class Box(object):\n    value = 5\ngetattr = None\nlen = None\nchr = None\nenumerate = None\nRESULT = Box.value\n'
        tree, _ = obfuscate_source_references(ast.parse(source), 100)
        self.assertEqual(execute(render_source_tree(ast.fix_missing_locations(tree)))['RESULT'], 5)

    def test_cache_does_not_freeze_bound_methods_or_values(self):
        source = '''class Box(object):
    value = 1
box = Box()
def read():
    return box.value
first = read()
box.value = 7
RESULT = (first, read())
'''
        tree, _ = obfuscate_source_references(ast.parse(source), 100, writes=True)
        self.assertEqual(execute(render_source_tree(ast.fix_missing_locations(tree)))['RESULT'], (1, 7))

    def test_limit_exclusion_and_augassign(self):
        tree, count = obfuscate_source_references(ast.parse('a.x = 1\na.x += 2\nb = a.x\nc = a.y\n'), 100, excludes=['y'], writes=True, limit=1)
        self.assertEqual(count, 1)
        self.assertTrue(any(isinstance(n, ast.AugAssign) for n in ast.walk(tree)))
        self.assertTrue(any(isinstance(n, ast.Attribute) and n.attr == 'y' for n in ast.walk(tree)))


if __name__ == '__main__': unittest.main()
