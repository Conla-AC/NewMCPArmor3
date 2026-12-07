# -*- coding: utf-8 -*-
"""Regression and work-budget tests, runnable on CPython 2.7 and 3.x."""
from __future__ import print_function
import ast
import os
import random
import sys
import unittest
import zlib

sys.path.insert(0, os.path.abspath(os.environ.get('MCPARMOR_TEST_ROOT', os.path.join(os.path.dirname(__file__), '..'))))
from MCP_Armor_Src.ast_obf.pipeline import (
    source_ast_smoke_snapshot,
    source_ast_smoke_validate,
)
from MCP_Armor_Src.utils import encoding


class PipelinePerformanceTests(unittest.TestCase):
    def test_smoke_traversal_budget(self):
        tree = ast.parse('def calculate(value):\n    return value + 7\n')
        baseline = source_ast_smoke_snapshot(tree)
        size = len(list(ast.walk(tree)))
        original = ast.iter_child_nodes
        calls = [0]
        def counted(node):
            calls[0] += 1
            return original(node)
        ast.iter_child_nodes = counted
        try:
            source_ast_smoke_validate(tree, baseline, 'test')
        finally:
            ast.iter_child_nodes = original
        self.assertLessEqual(calls[0], size * (2 if sys.version_info[0] >= 3 else 1))

    def test_smoke_repairs_missing_and_invalid_locations(self):
        tree = ast.parse('"module doc"\ndef calculate(value):\n    "function doc"\n    return value + 7\n')
        baseline = source_ast_smoke_snapshot(tree)
        for node in ast.walk(tree):
            for field in ('lineno', 'col_offset', 'end_lineno', 'end_col_offset'):
                if hasattr(node, field):
                    delattr(node, field)
        tree.body[1].lineno = -3
        tree.body[1].col_offset = 'bad'
        source_ast_smoke_validate(tree, baseline, 'test')
        ns = {}
        eval(compile(tree, '<test>', 'exec'), ns)
        self.assertEqual(ns['calculate'](5), 12)
        self.assertEqual(ns['calculate'].__doc__, 'function doc')
        for node in ast.walk(tree):
            self.assertGreaterEqual(node.lineno, 1)
            self.assertGreaterEqual(node.col_offset, 0)

    def test_smoke_preserves_positions(self):
        tree = ast.parse('\n\ndef calculate(value):\n    return value + 7\n')
        before = [(n, n.lineno, n.col_offset) for n in ast.walk(tree) if hasattr(n, 'lineno')]
        source_ast_smoke_validate(tree, source_ast_smoke_snapshot(tree), 'test')
        for node, line, column in before:
            self.assertEqual((node.lineno, node.col_offset), (line, column))

    def test_smoke_still_rejects_signature_docstring_and_compile_changes(self):
        for change in ('signature', 'docstring', 'compile'):
            tree = ast.parse('"module doc"\ndef calculate(value):\n    return value + 7\n')
            baseline = source_ast_smoke_snapshot(tree)
            if change == 'signature':
                tree.body[1].args.args = []
            elif change == 'docstring':
                tree.body[0].value = ast.Str(s='changed')
            else:
                tree.body.append(ast.Break())
            with self.assertRaises(ValueError):
                source_ast_smoke_validate(tree, baseline, 'test')

    def test_legacy_payload_byte_equivalence(self):
        rng = random.Random(901)
        for size in (0, 1, 17, 1024, 65536):
            raw = encoding.bytes_from_values(rng.randrange(256) for _ in range(size))
            for key_size in (1, 7, 16, 257):
                key = encoding.bytes_from_values(rng.randrange(256) for _ in range(key_size))
                for key in (key, bytearray(key)):
                    expected = zlib.compress(raw, 6)
                    expected = encoding.xor_data(expected, key)
                    expected = encoding.add_data(expected, key)
                    expected = encoding.roll_data(expected, key)[::-1]
                    actual, ops = encoding.encode_payload(raw, key, 6)
                    self.assertEqual(actual, expected)
                    self.assertEqual(ops, [4, 0, 1, 2, 3])
                    self.assertIsInstance(actual, bytes)

    def test_payload_avoids_three_intermediate_transforms(self):
        calls = []
        originals = {}
        def counted(name, original):
            def call(*args):
                calls.append(name)
                return original(*args)
            return call
        for name in ('xor_data', 'add_data', 'roll_data'):
            originals[name] = getattr(encoding, name)
            setattr(encoding, name, counted(name, originals[name]))
        try:
            encoding.encode_payload(b'payload' * 100, b'secret', 6)
        finally:
            for name, original in originals.items():
                setattr(encoding, name, original)
        self.assertEqual(calls, [])

    def test_payload_chacha_and_text_compatibility(self):
        key = b'key'; chacha_key = b'k' * 32
        payload, ops = encoding.encode_payload(u'\u4e2d\u6587', key, 6)
        encrypted, encrypted_ops = encoding.encode_payload(u'\u4e2d\u6587', key, 6, chacha_key)
        self.assertEqual(encrypted, encoding.chacha8(payload, chacha_key))
        self.assertEqual(encrypted_ops, ops + [5])
        self.assertEqual(encoding.encode_payload(b'abc', 'key', 6), encoding.encode_payload(b'abc', b'key', 6))
        with self.assertRaises(ZeroDivisionError):
            encoding.encode_payload(b'abc', b'', 6)


if __name__ == '__main__':
    unittest.main()
