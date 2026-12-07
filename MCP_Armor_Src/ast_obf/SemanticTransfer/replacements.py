# -*- coding: utf-8 -*-
"""Single-evaluation semantic rewrites; never use operator-algebra guesses."""
import ast
from MCP_Armor_Src.ast_obf.traversal import FastNodeVisitor, FastNodeTransformer
import fnmatch
import random
from MCP_Armor_Src.ast_obf.PresetUtils.registry import HOT_PATTERNS


class SemanticReplacer(FastNodeTransformer):
    def __init__(self, ratio=50, limit=128, hot_patterns=HOT_PATTERNS):
        self.ratio, self.limit = ratio, limit
        self.hot_patterns = hot_patterns
        self.count = 0
        self.identity_context = 0

    def eligible(self):
        return self.count < self.limit and self.ratio > 0 and random.randrange(100) < self.ratio

    def visit_FunctionDef(self, node):
        if (getattr(node, '_mcp_source_synthetic', False) or
                getattr(node, '_mcp_source_cost_budget', 100) <= 0 or node.decorator_list or
                any(fnmatch.fnmatchcase(node.name, pattern) for pattern in self.hot_patterns)):
            return node
        return self.generic_visit(node)

    def visit_If(self, node):
        self.generic_visit(node)
        if self.eligible():
            # Swap branches and invert truth once. No bool(), globals, new
            # local names, duplicated call or rich-comparison inversion.
            node.test = ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=node.test), node.test)
            node.body, node.orelse = node.orelse or [ast.copy_location(ast.Pass(), node)], node.body
            self.count += 1
        return node

    def visit_IfExp(self, node):
        self.generic_visit(node)
        if self.eligible():
            node.test = ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=node.test), node.test)
            node.body, node.orelse = node.orelse, node.body
            self.count += 1
        return node

    def visit_Compare(self, node):
        # Keep identity-compared constants intact.
        self.identity_context += 1
        try:
            self.generic_visit(node)
        finally:
            self.identity_context -= 1
        # Only identity has an unconditional inverse. Do not substitute
        # __eq__/__ne__, membership or chained comparisons on arbitrary objects.
        if len(node.ops) == 1 and isinstance(node.ops[0], (ast.Is, ast.IsNot)) and self.eligible():
            node.ops[0] = ast.IsNot() if isinstance(node.ops[0], ast.Is) else ast.Is()
            self.count += 1
            return ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=node), node)
        return node


    def integer(self, node, value):
        # Only exact int literals, not arbitrary arithmetic operands, bools,
        # huge integers, or identity-comparison values.
        if self.identity_context or type(value) is not int or not -5 <= value <= 256 or not self.eligible():
            return node
        salt = random.randint(1, 255)
        mode = random.randrange(4)
        if mode == 0:
            result = ast.BinOp(left=ast.Num(n=value ^ salt), op=ast.BitXor(), right=ast.Num(n=salt))
        elif mode == 1:
            result = ast.BinOp(left=ast.Num(n=value + salt), op=ast.Sub(), right=ast.Num(n=salt))
        elif mode == 2:
            result = ast.UnaryOp(op=ast.Invert(), operand=ast.Num(n=~value))
        else:
            result = ast.BinOp(left=ast.Num(n=value - salt), op=ast.Add(), right=ast.Num(n=salt))
        self.count += 1
        return ast.copy_location(result, node)

    def visit_Num(self, node):
        return self.integer(node, node.n)

    def visit_Constant(self, node):
        return self.integer(node, node.value)

    def visit_While(self, node):
        self.generic_visit(node)
        if self.eligible():
            # While consumes truth, never the operand itself. Evaluate its
            # truth protocol exactly once, preserving loop/else/break behavior.
            node.test = ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=
                ast.UnaryOp(op=ast.Not(), operand=node.test)), node.test)
            self.count += 1
        return node

    def visit_UnaryOp(self, node):
        self.generic_visit(node)
        if isinstance(node.op, ast.Not) and self.eligible():
            self.count += 1
            return ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=
                ast.UnaryOp(op=ast.Not(), operand=node)), node)
        return node


def replace_semantics(tree, ratio=50, limit=128, hot_patterns=HOT_PATTERNS):
    if ratio <= 0 or limit <= 0:
        return tree, 0
    transformer = SemanticReplacer(ratio, limit, hot_patterns)
    tree = transformer.visit(tree)
    return tree, transformer.count
