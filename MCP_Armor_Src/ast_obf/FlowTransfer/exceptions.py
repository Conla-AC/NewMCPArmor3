# -*- coding: utf-8 -*-
"""Reshape existing exception blocks without adding live exception paths."""
import ast
from MCP_Armor_Src.ast_obf.traversal import FastNodeVisitor, FastNodeTransformer

class SourceExceptionShell(FastNodeTransformer):
    """Reshape existing exception blocks without creating try blocks in every function."""
    def visit_TryExcept(self, node):
        self.generic_visit(node)
        if not node.orelse:
            node.orelse = [ast.Pass()]
        ast.fix_missing_locations(node)
        return node

    def visit_TryFinally(self, node):
        self.generic_visit(node)
        if not node.finalbody:
            node.finalbody = [ast.Pass()]
        elif not isinstance(node.finalbody[-1], ast.Pass):
            node.finalbody.append(ast.Pass())
        ast.fix_missing_locations(node)
        return node
