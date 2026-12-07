# -*- coding: utf-8 -*-
"""Location repair without generator/visitor dispatch for every AST edge.

No nodes are cached: callers may mutate a tree between any two passes.
"""
import ast


class FastNodeVisitor(ast.NodeVisitor):
    """Standard dispatch with direct-field traversal, no global monkeypatch."""
    def generic_visit(self, node):
        attrs = node.__dict__
        for field in node._fields:
            value = attrs.get(field)
            if isinstance(value, ast.AST):
                self.visit(value)
            elif isinstance(value, list):
                for child in value:
                    if isinstance(child, ast.AST):
                        self.visit(child)


class FastNodeTransformer(ast.NodeTransformer):
    """Keep NodeTransformer's deletion/splicing and list identity semantics."""
    def generic_visit(self, node):
        attrs = node.__dict__
        for field in node._fields:
            old = attrs.get(field)
            if isinstance(old, ast.AST):
                new = self.visit(old)
                if new is None:
                    delattr(node, field)
                else:
                    setattr(node, field, new)
            elif isinstance(old, list):
                values = []
                for value in old:
                    if isinstance(value, ast.AST):
                        value = self.visit(value)
                        if value is None:
                            continue
                        if not isinstance(value, ast.AST):
                            values.extend(value)
                            continue
                    values.append(value)
                old[:] = values
        return node


def repair_locations(tree, lineno=1, col_offset=0):
    stack = [(tree, lineno, col_offset)]
    ast_type = ast.AST
    while stack:
        node, line, col = stack.pop()
        if not isinstance(node, ast_type):
            continue
        attrs = node.__dict__
        current_line = attrs.get('lineno')
        current_col = attrs.get('col_offset')
        if not isinstance(current_line, int) or current_line < 1:
            current_line = line
            node.lineno = current_line
        if not isinstance(current_col, int) or current_col < 0:
            current_col = col
            node.col_offset = current_col
        for field in reversed(node._fields):
            value = attrs.get(field)
            if isinstance(value, ast_type):
                stack.append((value, current_line, current_col))
            elif isinstance(value, list):
                for child in reversed(value):
                    if isinstance(child, ast_type):
                        stack.append((child, current_line, current_col))
    return tree
