# -*- coding: utf-8 -*-
"""State-machine flattening for eligible function bodies."""
import ast
import random
from MCP_Armor_Src.utils.encoding import random_ident

def has_unsafe_flatten_node(node):
    unsafe = tuple(value for value in (
        getattr(ast, 'TryExcept', None), getattr(ast, 'TryFinally', None),
        getattr(ast, 'Try', None), ast.With, ast.Yield, ast.Lambda, ast.Global,
        ast.Nonlocal if hasattr(ast, 'Nonlocal') else ast.Global)
        if value is not None)
    for child in ast.walk(node):
        if isinstance(child, unsafe):
            return True
    return False

def is_flattenable_stmt(stmt):
    return isinstance(stmt, (ast.Assign, ast.AugAssign, ast.Expr, ast.If, ast.Return))

def make_name(name, ctx):
    return ast.Name(id=name, ctx=ctx)

def make_num(value):
    return ast.Num(n=value)

def assign_name(name, value):
    return ast.Assign(targets=[make_name(name, ast.Store())], value=value)

def state_assign(state_name, value):
    return assign_name(state_name, make_num(value))

def state_test(state_name, value):
    return ast.Compare(left=make_name(state_name, ast.Load()), ops=[ast.Eq()], comparators=[make_num(value)])

def is_return_stmt(stmt):
    return isinstance(stmt, ast.Return)

def flatten_function_body(body, state_name, ret_name, max_blocks):
    if not body or len(body) < 3 or len(body) > max_blocks:
        return None
    if any(not is_flattenable_stmt(stmt) for stmt in body):
        return None
    if any(has_unsafe_flatten_node(stmt) for stmt in body):
        return None
    blocks = []
    for idx, stmt in enumerate(body):
        next_state = idx + 1 if idx + 1 < len(body) else -1
        block_body = []
        if isinstance(stmt, ast.Return):
            block_body.append(assign_name(ret_name, stmt.value or ast.Name(id='None', ctx=ast.Load())))
            block_body.append(state_assign(state_name, -1))
        elif isinstance(stmt, ast.If):
            true_state = next_state
            false_state = next_state
            true_body = list(stmt.body)
            false_body = list(stmt.orelse)
            if len(true_body) == 1 and isinstance(true_body[0], ast.Return):
                true_state = -1
                true_body = [assign_name(ret_name, true_body[0].value or ast.Name(id='None', ctx=ast.Load()))]
            if len(false_body) == 1 and isinstance(false_body[0], ast.Return):
                false_state = -1
                false_body = [assign_name(ret_name, false_body[0].value or ast.Name(id='None', ctx=ast.Load()))]
            if not true_body:
                true_body = [ast.Pass()]
            if not false_body:
                false_body = [ast.Pass()]
            true_body.append(state_assign(state_name, true_state))
            false_body.append(state_assign(state_name, false_state))
            block_body.append(ast.If(test=stmt.test, body=true_body, orelse=false_body))
        else:
            block_body.append(stmt)
            block_body.append(state_assign(state_name, next_state))
        blocks.append((idx, block_body))
    random.shuffle(blocks)
    dispatch_body = []
    for state, block_body in blocks:
        dispatch_body.append(ast.If(test=state_test(state_name, state), body=block_body, orelse=[]))
    dispatch_body.append(ast.If(test=state_test(state_name, -1), body=[ast.Break()], orelse=[]))
    return [assign_name(state_name, make_num(0)), assign_name(ret_name, ast.Name(id='None', ctx=ast.Load())), ast.While(test=ast.Name(id='True', ctx=ast.Load()), body=dispatch_body, orelse=[]), ast.Return(value=make_name(ret_name, ast.Load()))]

class ControlFlowFlattener(ast.NodeTransformer):
    def __init__(self, max_blocks):
        self.max_blocks = max_blocks

    def visit_FunctionDef(self, node):
        self.generic_visit(node)
        if has_unsafe_flatten_node(node):
            return node
        state_name = random_ident()
        ret_name = random_ident()
        new_body = flatten_function_body(node.body, state_name, ret_name, self.max_blocks)
        if new_body:
            node.body = new_body
        return node

def flatten_source_control_flow(source, max_blocks):
    tree = ast.parse(source)
    tree = ControlFlowFlattener(max_blocks).visit(tree)
    ast.fix_missing_locations(tree)
    return tree
