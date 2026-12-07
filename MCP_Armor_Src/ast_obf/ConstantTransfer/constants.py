# -*- coding: utf-8 -*-
"""Constant pooling and integer expression rewriting."""
import ast
from MCP_Armor_Src.ast_obf.traversal import FastNodeVisitor, FastNodeTransformer
import random
from MCP_Armor_Src.utils.encoding import random_ident
from MCP_Armor_Src.ast_obf.StringTransfer.literals import _text_type, source_string_is_safe

class SourceConstantPool(FastNodeTransformer):
    def __init__(self, min_length=4, max_items=128, protected=None):
        self.min_length = max(2, int(min_length or 0))
        self.max_items = max(0, int(max_items or 0))
        self.pool = {}
        self.used = set()
        self.protected = protected or set()
        self.counts = {}

    def value_key(self, value):
        return ('u' if isinstance(value, _text_type) else 's', value)

    def collect_used(self, tree):
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                self.used.add(node.id)

    def collect_values(self, tree):
        for node in ast.walk(tree):
            if (isinstance(node, ast.Str) and id(node) not in self.protected and
                    source_string_is_safe(node.s) and len(node.s) >= self.min_length):
                key = self.value_key(node.s)
                self.counts[key] = self.counts.get(key, 0) + 1

    def visit_Str(self, node):
        value = node.s
        key = self.value_key(value)
        if (id(node) in self.protected or not source_string_is_safe(value) or
                len(value) < self.min_length or self.counts.get(key, 0) < 2):
            return node
        if key not in self.pool and len(self.pool) < self.max_items:
            name = random_ident('cp')
            while name in self.used:
                name = random_ident('cp')
            self.used.add(name)
            self.pool[key] = name
        if key in self.pool:
            return ast.copy_location(ast.Name(id=self.pool[key], ctx=ast.Load()), node)
        return node

    def visit_Module(self, node):
        self.collect_used(node)
        self.collect_values(node)
        body = list(node.body)
        node.body = [self.visit(stmt) for stmt in body]
        assignments = []
        for value_key, name in sorted(list(self.pool.items()), key=lambda item: item[1]):
            assignments.append(ast.Assign(
                targets=[ast.Name(id=name, ctx=ast.Store())],
                value=ast.Str(s=value_key[1])))
        insert_at = 0
        if node.body and isinstance(node.body[0], ast.Expr) and isinstance(node.body[0].value, ast.Str):
            insert_at = 1
        while insert_at < len(node.body):
            stmt = node.body[insert_at]
            if not (isinstance(stmt, ast.ImportFrom) and stmt.module == '__future__'):
                break
            insert_at += 1
        node.body[insert_at:insert_at] = assignments
        if self.pool:
            ast.fix_missing_locations(node)
        return node

class SourceLocalConstantRewrite(FastNodeTransformer):
    def __init__(self, limit=8):
        self.limit = max(0, int(limit or 0))
        self.depth = 0
        self.counts = []
        self.skip_number = 0

    def visit_FunctionDef(self, node):
        self.depth += 1
        self.counts.append(0)
        node.body = [self.visit(stmt) for stmt in node.body]
        self.counts.pop()
        self.depth -= 1
        return node

    def visit_Lambda(self, node):
        return node

    def visit_ClassDef(self, node):
        body = []
        for stmt in node.body:
            if isinstance(stmt, (ast.FunctionDef, ast.ClassDef)):
                stmt = self.visit(stmt)
            body.append(stmt)
        node.body = body
        return node

    def visit_Compare(self, node):
        if any(isinstance(op, (ast.Is, ast.IsNot)) for op in node.ops):
            self.skip_number += 1
            self.generic_visit(node)
            self.skip_number -= 1
            return node
        return self.generic_visit(node)

    def visit_Num(self, node):
        if (self.depth <= 0 or not self.counts or self.counts[-1] >= self.limit or
                self.skip_number or isinstance(node.n, bool) or type(node.n) is not int):
            return node
        value = int(node.n)
        if value in (-1, 0, 1) or abs(value) > 1000000:
            return node
        self.counts[-1] += 1
        if value > 1:
            mode = random.randint(0, 2)
            if mode == 0:
                left = random.randint(1, value - 1)
                expr = ast.BinOp(left=ast.Num(n=left), op=ast.Add(), right=ast.Num(n=value - left))
            elif mode == 1:
                salt = random.randint(1, 255)
                expr = ast.BinOp(left=ast.Num(n=value ^ salt), op=ast.BitXor(), right=ast.Num(n=salt))
            else:
                salt = random.randint(1, 255)
                expr = ast.BinOp(left=ast.Num(n=value + salt), op=ast.Sub(), right=ast.Num(n=salt))
        else:
            magnitude = abs(value)
            salt = random.randint(1, 255)
            positive = ast.BinOp(left=ast.Num(n=magnitude + salt), op=ast.Sub(), right=ast.Num(n=salt))
            expr = ast.UnaryOp(op=ast.USub(), operand=positive)
        return ast.copy_location(expr, node)
