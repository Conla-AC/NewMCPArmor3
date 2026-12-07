# -*- coding: utf-8 -*-
"""Polymorphic encrypted attribute and method reference rewriting."""
from __future__ import absolute_import

import ast
from MCP_Armor_Src.ast_obf.traversal import FastNodeVisitor, FastNodeTransformer
from MCP_Armor_Src.ast_obf.traversal import repair_locations
import fnmatch
import random

from MCP_Armor_Src.utils.encoding import random_ident, byte_value, reserve_short_identifiers
from MCP_Armor_Src.ast_obf.StringTransfer.literals import (
    insert_source_string_xor_helpers,
)


LOGICAL_ARGS = ('owner', 'row', 'site', 'seal', 'noise', 'flow')


class ReferenceVariant(object):
    def __init__(self, mode, operation='get', string_table=None):
        self.operation = operation
        self.string_table = string_table
        self.mode = int(mode)
        self.helper_name = random_ident('ref')
        self.seed = random.randint(1, 0x7fffffff)
        self.step = random.randint(3, 253) | 1
        self.bias = random.randint(1, 255)
        self.drift = random.randint(1, 127) | 1
        self.seal_mul = random.randint(0x10001, 0x7fffffff) | 1
        self.seal_bias = random.randint(1, 0x7fffffff)
        self.reverse = bool(random.getrandbits(1))
        self.arg_order = list(LOGICAL_ARGS)
        random.shuffle(self.arg_order)
        if operation == 'set':
            # Assignment evaluates RHS before the owner expression.
            self.arg_order.remove('owner')
            self.arg_order = ['value', 'owner'] + self.arg_order

    def key_byte(self, site, index, flow=0):
        seed = self.seed ^ int(flow or 0)
        if self.mode == 0:
            return (seed + site + index * self.step) & 255
        return ((seed ^ site) + index * self.step) & 255

    def encode(self, name, site, noise, flow=0):
        raw = name.encode('utf-8')
        if self.reverse:
            raw = raw[::-1]
        values = []
        for index, value in enumerate(raw):
            byte = byte_value(value)
            key = self.key_byte(site, index, flow)
            if self.mode == 0:
                encoded = byte ^ key
            elif self.mode == 1:
                encoded = (byte + key + self.bias) & 255
            else:
                encoded = ((byte ^ key) + self.bias +
                           index * self.drift) & 255
            values.append(encoded)
        seal = ((site * self.seal_mul) ^ self.seed ^ int(flow or 0) ^
                (len(values) * self.seal_bias) ^ noise) & 0x7fffffff
        return tuple(values), seal

    def call(self, owner, name, flow_node=None, flow_token=0, value=None):
        site = random.randint(1, 0x7fffffff)
        noise = random.randint(1, 0x7fffffff)
        encoded, seal = self.encode(name, site, noise, flow_token)
        logical = {
            'owner': owner,
            'value': value,
            'row': ast.Tuple(
                elts=[ast.Num(n=value) for value in encoded], ctx=ast.Load()),
            'site': ast.Num(n=site),
            'seal': ast.Num(n=seal),
            'noise': ast.Num(n=noise),
            'flow': flow_node or ast.Num(n=0),
        }
        if self.string_table is not None:
            keys=('row','site','seal','noise')
            index=self.string_table.add([logical[key] for key in keys])
            for field,key in enumerate(keys):logical[key]=self.string_table.reference(index,field)
        return ast.Call(
            func=ast.Name(id=self.helper_name, ctx=ast.Load()),
            args=[logical[name] for name in self.arg_order],
            keywords=[], starargs=None, kwargs=None)


class SourceReferenceObfuscator(FastNodeTransformer):
    def __init__(self, variants, ratio=35, excludes=None, bind_flow=False, writes=False, limit=0):
        self.variants = list(variants)
        self.operation_variants = {}
        self.writes = writes
        self.limit = max(0, int(limit))
        self.ratio = max(0, min(100, int(ratio or 0)))
        self.excludes = list(excludes or ())
        self.count = 0
        self.bind_flow = bool(bind_flow)
        self.flow_stack = []
        self.budget_stack = []

    def visit_FunctionDef(self, node):
        if (getattr(node, '_mcp_source_synthetic', False) or
                getattr(node, '_mcp_source_vm_wrapped', False)):
            return node
        flow_arg = (getattr(node, '_mcp_source_flow_arg', None)
                    if self.bind_flow else None)
        flow_token = (getattr(node, '_mcp_source_flow_token', 0)
                      if flow_arg else 0)
        self.flow_stack.append((flow_arg, flow_token))
        self.budget_stack.append(
            getattr(node, '_mcp_source_cost_budget', 100))
        try:
            return self.generic_visit(node)
        finally:
            self.flow_stack.pop()
            self.budget_stack.pop()

    def excluded(self, name):
        # ``obj.__private`` is compiled as ``obj._ClassName__private`` inside
        # a class body. Replacing it with getattr(obj, '__private') bypasses
        # name mangling and changes runtime behavior. Keep both private and
        # magic double-underscore attributes direct.
        if name.startswith('__'):
            return True
        return any(fnmatch.fnmatch(name, pattern)
                   for pattern in self.excludes)

    def visit_Attribute(self, node):
        node.value = self.visit(node.value)
        budget = self.budget_stack[-1] if self.budget_stack else 100
        effective_ratio = int(self.ratio * budget / 100)
        if (self.limit and self.count >= self.limit):
            return node
        if (not isinstance(node.ctx, ast.Load) or self.excluded(node.attr) or
                random.randint(1, 100) > effective_ratio):
            return node
        flow_arg, flow_token = self.flow_stack[-1] if self.flow_stack else (None, 0)
        flow_node = (ast.Name(id=flow_arg, ctx=ast.Load())
                     if flow_arg else ast.Num(n=0))
        replacement = random.choice(self.variants).call(
            node.value, node.attr, flow_node, flow_token)
        self.count += 1
        return ast.copy_location(replacement, node)


    def write_variant(self, node):
        budget = self.budget_stack[-1] if self.budget_stack else 100
        if (not self.writes or self.excluded(node.attr) or
                (self.limit and self.count >= self.limit) or
                random.randint(1, 100) > int(self.ratio * budget / 100)):
            return None
        return random.randrange(3)

    def mutation(self, target, mode, operation, value=None):
        key = (operation, mode)
        if key not in self.operation_variants:
            self.operation_variants[key] = ReferenceVariant(mode, operation, self.variants[0].string_table)
        variant = self.operation_variants[key]
        flow_arg, token = self.flow_stack[-1] if self.flow_stack else (None, 0)
        flow = ast.Name(id=flow_arg, ctx=ast.Load()) if flow_arg else ast.Num(n=0)
        self.count += 1
        return variant.call(target.value, target.attr, flow, token, value)

    def target_proxy(self, node):
        if isinstance(node, (ast.Tuple, ast.List)):
            node.elts = [self.target_proxy(item) for item in node.elts]
            return node
        if not isinstance(node, ast.Attribute):
            return self.visit(node)
        node.value = self.visit(node.value)
        mode = self.write_variant(node)
        if mode is None:
            return node
        call = self.mutation(node, mode, 'proxy')
        return ast.copy_location(ast.Subscript(value=call,
            slice=ast.Index(value=ast.Num(n=0)), ctx=node.ctx), node)

    def visit_Assign(self, node):
        node.value = self.visit(node.value)
        if len(node.targets) != 1 or not isinstance(node.targets[0], ast.Attribute):
            node.targets = [self.target_proxy(target) for target in node.targets]
            return node
        target = node.targets[0]
        target.value = self.visit(target.value)
        mode = self.write_variant(target)
        if mode is None:
            return node
        return ast.copy_location(ast.Expr(value=self.mutation(target, mode, 'set', node.value)), node)

    def visit_AugAssign(self, node):
        node.target = self.target_proxy(node.target)
        node.value = self.visit(node.value)
        return node

    def visit_Delete(self, node):
        node.targets = [self.target_proxy(target) for target in node.targets]
        return node

    def visit_For(self, node):
        node.target = self.target_proxy(node.target)
        node.iter = self.visit(node.iter)
        # generic_visit on a fresh wrapper handles statement-list expansion.
        for field in ('body', 'orelse'):
            wrapper = ast.Module(body=getattr(node, field))
            self.generic_visit(wrapper)
            setattr(node, field, wrapper.body)
        return node

    def visit_comprehension(self, node):
        node.target = self.target_proxy(node.target)
        node.iter = self.visit(node.iter)
        node.ifs = [self.visit(item) for item in node.ifs]
        return node

    def visit_With(self, node):
        # Python 2 single-with and Python 3 withitem are different ASTs.
        if hasattr(node, 'items'):
            for item in node.items:
                item.context_expr = self.visit(item.context_expr)
                if item.optional_vars is not None:
                    item.optional_vars = self.target_proxy(item.optional_vars)
        else:
            node.context_expr = self.visit(node.context_expr)
            if node.optional_vars is not None:
                node.optional_vars = self.target_proxy(node.optional_vars)
        wrapper = ast.Module(body=node.body)
        self.generic_visit(wrapper)
        node.body = wrapper.body
        return node


def _variant_names(variant):
    return dict((logical, random_ident(logical[:2]))
                for logical in variant.arg_order)


def _decode_expression(variant, names):
    row = names['row']
    site = names['site']
    flow = names['flow']
    index = random_ident('index')
    value = random_ident('value')
    if variant.mode == 0:
        expression = (
            'chr(%(value)s ^ (((%(seed)d ^ %(flow)s) + %(site)s + '
            '%(index)s * %(step)d) & 255))')
    elif variant.mode == 1:
        expression = (
            'chr((%(value)s - (((%(seed)d ^ %(flow)s ^ %(site)s) + '
            '%(index)s * %(step)d) & 255) - %(bias)d) & 255)')
    else:
        expression = (
            'chr(((%(value)s - %(bias)d - %(index)s * %(drift)d) & 255) '
            '^ (((%(seed)d ^ %(flow)s ^ %(site)s) + %(index)s * %(step)d) & 255))')
    values = {
        'value': value, 'index': index, 'site': site,
        'seed': variant.seed, 'step': variant.step, 'flow': flow,
        'bias': variant.bias, 'drift': variant.drift,
    }
    return expression % values, index, value, row


def _reference_helper(variant):
    names = _variant_names(variant)
    proxy_name = random_ident('refproxy')
    params = [names[name] for name in variant.arg_order]
    cache = random_ident('cache')
    token = random_ident('token')
    decoded = random_ident('decoded')
    expression, index, value, row = _decode_expression(variant, names)
    chars = random_ident('chars')
    seal_expr = (
        '((%(site)s * %(mul)d) ^ %(seed)d ^ %(flow)s ^ '
        '(len(%(row)s) * %(bias)d) ^ %(noise)s) & 0x7fffffff') % {
            'site': names['site'], 'mul': variant.seal_mul,
            'seed': variant.seed, 'row': row,
            'bias': variant.seal_bias, 'noise': names['noise'],
            'flow': names['flow'],
        }
    reverse = '[::-1]' if variant.reverse else ''
    if variant.mode == 0:
        body = (
            '    %(token)s = (%(row)s, %(site)s, %(noise)s, %(flow)s)\n'
            '    try:\n'
            '        %(decoded)s = %(cache)s[%(token)s]\n'
            '    except KeyError:\n'
            '        %(chars)s = []\n'
            '        for %(index)s, %(value)s in enumerate(%(row)s):\n'
            '            %(chars)s.append(%(expr)s)\n'
            "        %(decoded)s = bytearray(ord(%(char_value)s) for %(char_value)s in ''.join(%(chars)s)%(reverse)s).decode('utf-8')\n"
            '        %(cache)s[%(token)s] = %(decoded)s\n')
    elif variant.mode == 1:
        body = (
            '    %(token)s = (%(site)s, %(noise)s, %(row)s, %(flow)s)\n'
            '    %(decoded)s = %(cache)s.get(%(token)s)\n'
            '    if %(decoded)s is None:\n'
            '        %(chars)s = []\n'
            '        %(index)s = 0\n'
            '        while %(index)s < len(%(row)s):\n'
            '            %(value)s = %(row)s[%(index)s]\n'
            '            %(chars)s.append(%(expr)s)\n'
            '            %(index)s += 1\n'
            "        %(decoded)s = bytearray(ord(%(char_value)s) for %(char_value)s in ''.join(%(chars)s)%(reverse)s).decode('utf-8')\n"
            '        %(cache)s[%(token)s] = %(decoded)s\n')
    else:
        body = (
            '    %(token)s = (%(noise)s, %(row)s, %(site)s, %(flow)s)\n'
            '    if %(token)s not in %(cache)s:\n'
            '        %(chars)s = []\n'
            '        for %(index)s, %(value)s in enumerate(%(row)s):\n'
            '            %(chars)s.append(%(expr)s)\n'
            "        %(decoded)s = bytearray(ord(%(char_value)s) for %(char_value)s in ''.join(%(chars)s)%(reverse)s).decode('utf-8')\n"
            '        %(cache)s[%(token)s] = %(decoded)s\n'
            '    %(decoded)s = %(cache)s[%(token)s]\n')
    values = dict(names)
    values.update({
        'helper': variant.helper_name, 'params': ', '.join(params),
        'cache': cache, 'token': token, 'decoded': decoded,
        'expr': expression, 'index': index, 'value': value, 'row': row,
        'reverse': reverse, 'chars': chars, 'char_value': random_ident('char'),
    })
    source = (
        'def %(helper)s(%(params)s, %(cache)s={}):\n'
        '    if %(seal)s != %(seal_expr)s:\n'
        '        raise ValueError()\n'
        '%(body)s'
        '%(operation_body)s'
     ) % dict(values, seal_expr=seal_expr, body=(body % values),
             operation_body=(
                 '    return setattr(%s, %s, %s)\n' % (names['owner'], decoded, names['value'])
                 if variant.operation == 'set' else
                 '    return delattr(%s, %s)\n' % (names['owner'], decoded)
                 if variant.operation == 'del' else
                 '    return %s(%s, %s)\n' % (proxy_name, names['owner'], decoded)
                 if variant.operation == 'proxy' else
                 '    return getattr(%s, %s)\n' % (names['owner'], decoded)))
    statement = ast.parse(source).body[0]
    builtins_name, sys_name = random_ident('bi'), random_ident('sys')
    class BindBuiltins(FastNodeTransformer):
        def visit_Name(self, node):
            if isinstance(node.ctx, ast.Load) and node.id in (
                    'getattr', 'setattr', 'delattr', 'len', 'chr', 'ord',
                    'enumerate', 'bytearray', 'KeyError', 'ValueError'):
                return ast.copy_location(ast.Attribute(
                    value=ast.Name(id=builtins_name, ctx=ast.Load()),
                    attr=node.id, ctx=ast.Load()), node)
            return node
    statement = BindBuiltins().visit(statement)
    imports = ('import sys as %s\nif %s.version_info[0] < 3:\n'
               '    import __builtin__ as %s\nelse:\n'
               '    import builtins as %s\n') % (
                   sys_name, sys_name, builtins_name, builtins_name)
    statement.body[0:0] = ast.parse(imports).body
    statement._mcp_source_synthetic = True
    statements = [statement]
    if variant.operation == 'proxy':
        owner_name, attr_name = random_ident('owner'), random_ident('attr')
        proxy_source = (
            'class %(proxy)s(object):\n'
            '    def __init__(self, owner, name):\n'
            '        self.%(owner)s = owner\n'
            '        self.%(attr)s = name\n'
            '    def __getitem__(self, unused):\n'
            '        return getattr(self.%(owner)s, self.%(attr)s)\n'
            '    def __setitem__(self, unused, value):\n'
            '        setattr(self.%(owner)s, self.%(attr)s, value)\n'
            '    def __delitem__(self, unused):\n'
            '        delattr(self.%(owner)s, self.%(attr)s)\n'
        ) % {'proxy':proxy_name, 'owner':owner_name, 'attr':attr_name}
        cls = BindBuiltins().visit(ast.parse(proxy_source).body[0])
        # Import builtins locally in each accessor, avoiding user shadowing.
        for method in cls.body:
            if isinstance(method, ast.FunctionDef):
                method.body[0:0] = ast.parse(imports).body
                method._mcp_source_synthetic = True
        cls._mcp_source_synthetic = True
        statements.insert(0, cls)
    return statements


def obfuscate_source_references(tree, ratio=35, excludes=None, variants=3,
                                bind_flow=False, writes=False, limit=0, string_table=None):
    # Generated global resolver names must not collide with any user local,
    # including local names in methods and imported aliases.
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            names.append(node.name)
        elif isinstance(node, ast.alias):
            names.append(node.asname or node.name.split('.')[0])
        elif hasattr(ast, 'arg') and isinstance(node, ast.arg):
            names.append(node.arg)
    reserve_short_identifiers(names)
    variant_count = max(2, min(6, int(variants or 3)))
    modes = [index % 3 for index in range(variant_count)]
    random.shuffle(modes)
    pool = [ReferenceVariant(mode, string_table=string_table) for mode in modes]
    transformer = SourceReferenceObfuscator(
        pool, ratio, excludes, bind_flow, writes, limit)
    tree = transformer.visit(tree)
    if transformer.count:
        helpers = [statement for variant in
                   pool + list(transformer.operation_variants.values())
                   for statement in _reference_helper(variant)]
        random.shuffle(helpers)
        tree = insert_source_string_xor_helpers(tree, helpers)
    repair_locations(tree)
    if hasattr(ast, 'Constant'):
        ast.fix_missing_locations(tree)
    return tree, transformer.count
