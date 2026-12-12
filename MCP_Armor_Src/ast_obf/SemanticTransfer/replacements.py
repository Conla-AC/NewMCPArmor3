# -*- coding: utf-8 -*-
"""Single-evaluation semantic rewrites; never use operator-algebra guesses."""
import ast
import math
import sys
from MCP_Armor_Src.ast_obf.traversal import FastNodeVisitor, FastNodeTransformer
import fnmatch
import random
from MCP_Armor_Src.ast_obf.PresetUtils.registry import HOT_PATTERNS
from MCP_Armor_Src.ast_obf.SemanticTransfer.semantic_templates import (
    INTEGER_TEMPLATES,
    build_float_template,
    boolean_templates,
    choose_templates,
    float_template_specs,
    integer_template,
)


class SemanticReplacer(FastNodeTransformer):
    def __init__(self, ratio=50, limit=128, hot_patterns=HOT_PATTERNS,
                 integer_encrypt=True, boolean_encrypt=True,
                 float_encrypt=True, templates=None):
        self.ratio, self.limit = ratio, limit
        self.hot_patterns = hot_patterns
        self.integer_encrypt = bool(integer_encrypt)
        self.boolean_encrypt = bool(boolean_encrypt)
        self.float_encrypt = bool(float_encrypt)
        self.templates = tuple(templates or ())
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
        # Keep the rewrite within the original Python-2 int/long category and
        # cap giant literals so semantic obfuscation cannot explode output.
        try:
            integer_types = (int, long)
        except NameError:
            integer_types = (int,)
        if (not self.integer_encrypt or self.identity_context or
                type(value) not in integer_types or
                abs(value).bit_length() > 1024 or not self.eligible()):
            return node
        try:
            is_python2_int = (sys.version_info[0] < 3 and type(value) is int)
            int_min = -sys.maxint - 1 if is_python2_int else None
            int_max = sys.maxint if is_python2_int else None
        except AttributeError:
            is_python2_int = False
            int_min = int_max = None

        def keep_int_category(intermediate):
            return (not is_python2_int or
                    int_min <= intermediate <= int_max)

        salt = random.randint(1, 255)
        allowed = set(self.templates) if self.templates else None
        names = [name for name in INTEGER_TEMPLATES
                 if allowed is None or name in allowed]
        random.shuffle(names)
        for name in names:
            intermediate = None
            if name == 'integer_xor_mask':
                intermediate = value ^ salt
            elif name == 'integer_add_subtract':
                intermediate = value + salt
            elif name == 'integer_subtract_add':
                intermediate = value - salt
            elif name == 'integer_shift_round_trip':
                intermediate = value << 1
            elif name == 'integer_multiply_divide':
                intermediate = value * salt
            elif name == 'integer_double_invert':
                intermediate = ~value
            if (intermediate is not None and
                    not keep_int_category(intermediate)):
                continue
            result = integer_template(value, salt, name)
            if result is not None:
                self.count += 1
                return ast.copy_location(result, node)
        return node

    def boolean(self, node, value):
        if (not self.boolean_encrypt or self.identity_context or
                not self.eligible()):
            return node
        recipes = choose_templates(
            boolean_templates(value), self.templates, 'boolean')
        if not recipes:
            return node
        _template_name, result = random.choice(recipes)
        self.count += 1
        return ast.copy_location(result, node)

    def floating(self, node, value):
        if (not self.float_encrypt or self.identity_context or
                type(value) is not float or value == 0.0 or
                math.isnan(value) or math.isinf(value) or not self.eligible()):
            return node
        # Search a small bounded set of nearby representable deltas. Accept
        # only a recipe proven equal by the host's IEEE-754 operation; the same
        # binary64 semantics hold in the supported Python 2.7/3.x runtimes.
        allowed = set(self.templates) if self.templates else None
        specs = [spec for spec in float_template_specs(value)
                 if allowed is None or spec[0] in allowed]
        if not specs:
            return node
        self.count += 1
        result = build_float_template(random.choice(specs))
        return ast.copy_location(result, node)

    def visit_Num(self, node):
        value = node.n
        if type(value) is bool:
            return self.boolean(node, value)
        if type(value) is float:
            return self.floating(node, value)
        return self.integer(node, value)

    def visit_Constant(self, node):
        value = node.value
        if type(value) is bool:
            return self.boolean(node, value)
        if type(value) is float:
            return self.floating(node, value)
        if type(value) is int:
            return self.integer(node, value)
        return node

    def visit_Name(self, node):
        # Python 2.7 represents True/False as Name nodes rather than constants.
        if (sys.version_info[0] < 3 and
                isinstance(node.ctx, ast.Load) and
                node.id in ('True', 'False')):
            return self.boolean(node, node.id == 'True')
        return node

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


def replace_semantics(tree, ratio=50, limit=128, hot_patterns=HOT_PATTERNS,
                      integer_encrypt=True, boolean_encrypt=True,
                      float_encrypt=True, templates=None):
    if ratio <= 0 or limit <= 0:
        return tree, 0
    transformer = SemanticReplacer(
        ratio, limit, hot_patterns, integer_encrypt, boolean_encrypt,
        float_encrypt, templates)
    tree = transformer.visit(tree)
    ast.fix_missing_locations(tree)
    return tree, transformer.count
