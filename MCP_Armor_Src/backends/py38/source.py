# -*- coding: utf-8 -*-
"""3.8-only source renderer; retain all Python 3.8 syntax and signatures."""
import ast
import copy
from MCP_Armor_Src.backends.py38.unparse import unparse


class Normalize(ast.NodeTransformer):
    def generic_visit(self, node):
        # Python-2-compatible transforms construct Assign/For/With/arg nodes
        # without optional 3.8 fields. The backported unparser reads them even
        # though CPython's compiler accepts the missing optional values.
        super().generic_visit(node)
        defaults = {'type_comment': None, 'annotation': None}
        for field, default in defaults.items():
            if field in getattr(node, '_fields', ()) and not hasattr(node, field):
                setattr(node, field, default)
        return node

    def visit_Index(self, node):
        # 3.9 removed the wrapper; the backported unparser expects its value.
        return self.visit(node.value)

    def visit_ExtSlice(self, node):
        return ast.Tuple(elts=[self.visit(value) for value in node.dims], ctx=ast.Load())

    def visit_Module(self, node):
        self.generic_visit(node)
        if not hasattr(node, 'type_ignores'):
            node.type_ignores = []
        return node

    def visit_arguments(self, node):
        self.generic_visit(node)
        for field in ('posonlyargs', 'kwonlyargs', 'kw_defaults', 'defaults'):
            if not hasattr(node, field):
                setattr(node, field, [])
        return node

    def visit_FunctionDef(self, node):
        self.generic_visit(node)
        for field in ('returns', 'type_comment'):
            if not hasattr(node, field):
                setattr(node, field, None)
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node):
        self.generic_visit(node)
        # Shared Python-2-compatible generators may still attach these fields.
        if getattr(node, 'starargs', None) is not None:
            node.args.append(ast.Starred(value=node.starargs, ctx=ast.Load()))
            node.starargs = None
        if getattr(node, 'kwargs', None) is not None:
            node.keywords.append(ast.keyword(arg=None, value=node.kwargs))
            node.kwargs = None
        return node

    def visit_Constant(self, node):
        if isinstance(node.value, ast.AST):
            return self.visit(node.value)
        if not hasattr(node, 'kind'):
            node.kind = None
        return node


def render_source(tree, parenthesis_noise=False):
    # Normalize a copy; rendering must never append star arguments twice to a
    # live tree subsequently used by another pass or a report.
    candidate = Normalize().visit(copy.deepcopy(tree))
    ast.fix_missing_locations(candidate)
    return '# -*- coding: utf-8 -*-\n' + unparse(candidate) + '\n'
