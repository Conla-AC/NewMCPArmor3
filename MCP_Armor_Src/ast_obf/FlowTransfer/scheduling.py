# -*- coding: utf-8 -*-
"""Call linearization and safe expression scheduling."""
import ast
from MCP_Armor_Src.ast_obf.traversal import FastNodeVisitor, FastNodeTransformer
import random
from MCP_Armor_Src.utils.encoding import random_ident

class SourceLinearizeExpression(object):
    def __init__(self, temp_func):
        self.prefix = []
        self.temp_func = temp_func

    def _temp_name(self):
        return self.temp_func()

    def _store_temp(self, value, template):
        name = self._temp_name()
        assign = ast.Assign(targets=[ast.Name(id=name, ctx=ast.Store())], value=value)
        self.prefix.append(ast.copy_location(assign, template))
        return ast.copy_location(ast.Name(id=name, ctx=ast.Load()), template)

    def _linearize_list(self, values):
        return [self.linearize(value) for value in values]

    def linearize(self, node):
        if node is None:
            return None
        if isinstance(node, ast.Call):
            func = self.linearize(node.func)
            args = self._linearize_list(node.args)
            keywords = []
            for keyword in node.keywords:
                keywords.append(ast.keyword(arg=keyword.arg, value=self.linearize(keyword.value)))
            starargs = self.linearize(node.starargs) if getattr(node, 'starargs', None) is not None else None
            kwargs = self.linearize(node.kwargs) if getattr(node, 'kwargs', None) is not None else None
            call = ast.Call(func=func, args=args, keywords=keywords, starargs=starargs, kwargs=kwargs)
            return self._store_temp(ast.copy_location(call, node), node)
        if isinstance(node, ast.Attribute):
            value = self.linearize(node.value)
            attr = ast.Attribute(value=value, attr=node.attr, ctx=ast.Load())
            return self._store_temp(ast.copy_location(attr, node), node)
        if isinstance(node, ast.BoolOp):
            return node
        if isinstance(node, ast.BinOp):
            node.left = self.linearize(node.left)
            node.right = self.linearize(node.right)
            return node
        if isinstance(node, ast.Compare):
            if len(node.ops) != 1:
                return node
            node.left = self.linearize(node.left)
            node.comparators = self._linearize_list(node.comparators)
            return node
        if isinstance(node, ast.UnaryOp):
            node.operand = self.linearize(node.operand)
            return node
        if isinstance(node, ast.IfExp):
            return node
        if isinstance(node, ast.List):
            node.elts = self._linearize_list(node.elts)
            return node
        if isinstance(node, ast.Tuple):
            node.elts = self._linearize_list(node.elts)
            return node
        if isinstance(node, ast.Dict):
            return node
        return node

class SourceCallLinearizer(FastNodeTransformer):
    def __init__(self):
        self.counter = random.randint(100, 999)

    def _temp_name(self):
        self.counter += 1
        # Keep source-level linearization temporaries indistinguishable from
        # other generated locals; the old _mcp_lz prefix leaked implementation
        # details to static scanners.
        return random_ident()

    def _linearize_expr(self, expr):
        linearizer = SourceLinearizeExpression(self._temp_name)
        expr = linearizer.linearize(expr)
        return linearizer.prefix, expr

    def _linearize_body(self, body):
        output = []
        for stmt in body:
            output.extend(self._linearize_stmt(stmt))
        return output

    def _linearize_stmt(self, stmt):
        if isinstance(stmt, ast.Assign):
            prefix, value = self._linearize_expr(stmt.value)
            stmt.value = value
            return prefix + [stmt]
        if isinstance(stmt, ast.AugAssign):
            prefix, value = self._linearize_expr(stmt.value)
            stmt.value = value
            return prefix + [stmt]
        if isinstance(stmt, ast.Expr):
            original = stmt.value
            prefix, value = self._linearize_expr(stmt.value)
            if prefix and isinstance(original, (ast.Call, ast.Attribute)):
                return prefix
            stmt.value = value
            return prefix + [stmt]
        if isinstance(stmt, ast.Return):
            prefix, value = self._linearize_expr(stmt.value)
            stmt.value = value
            return prefix + [stmt]
        if isinstance(stmt, ast.If):
            prefix, test = self._linearize_expr(stmt.test)
            stmt.test = test
            stmt.body = self._linearize_body(stmt.body)
            stmt.orelse = self._linearize_body(stmt.orelse)
            return prefix + [stmt]
        if isinstance(stmt, ast.For):
            prefix, iter_value = self._linearize_expr(stmt.iter)
            stmt.iter = iter_value
            stmt.body = self._linearize_body(stmt.body)
            stmt.orelse = self._linearize_body(stmt.orelse)
            return prefix + [stmt]
        if isinstance(stmt, ast.While):
            stmt.body = self._linearize_body(stmt.body)
            stmt.orelse = self._linearize_body(stmt.orelse)
            return [stmt]
        return [stmt]

    def visit_FunctionDef(self, node):
        self.generic_visit(node)
        prefix = []
        body = list(node.body)
        if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], 'value', None), ast.Str):
            prefix.append(body.pop(0))
        node.body = prefix + self._linearize_body(body)
        return node

def linearize_source_calls(tree):
    tree = SourceCallLinearizer().visit(tree)
    ast.fix_missing_locations(tree)
    return tree

class SourceScheduleExtractor(FastNodeTransformer):
    SAFE_EXPR_TYPES = (ast.BoolOp, ast.BinOp, ast.Compare)

    def __init__(self, max_exprs):
        self.max_exprs = max(0, max_exprs)
        self.items = []

    def _has_unsafe_child(self, node):
        unsafe = (
            ast.Call, ast.Yield, ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp,
            ast.GeneratorExp, ast.Attribute, ast.Subscript,
        )
        for child in ast.walk(node):
            if child is node:
                continue
            if isinstance(child, unsafe):
                return True
        return False

    def _can_extract(self, node):
        return (
            self.max_exprs > 0 and
            len(self.items) < self.max_exprs and
            isinstance(node, self.SAFE_EXPR_TYPES) and
            not self._has_unsafe_child(node)
        )

    def _extract(self, node):
        name = random_ident('ss')
        self.items.append((name, node))
        return ast.copy_location(ast.Name(id=name, ctx=ast.Load()), node)

    def visit_Lambda(self, node):
        return node

    def visit_ListComp(self, node):
        return node

    def visit_SetComp(self, node):
        return node

    def visit_DictComp(self, node):
        return node

    def visit_GeneratorExp(self, node):
        return node

    def visit_BoolOp(self, node):
        self.generic_visit(node)
        if self._can_extract(node):
            return self._extract(node)
        return node

    def visit_BinOp(self, node):
        self.generic_visit(node)
        if self._can_extract(node):
            return self._extract(node)
        return node

    def visit_Compare(self, node):
        self.generic_visit(node)
        if self._can_extract(node):
            return self._extract(node)
        return node

class SourceScheduleTransformer(FastNodeTransformer):
    def __init__(self, max_exprs=4, window=8):
        self.max_exprs = max(0, max_exprs)
        self.window = max(2, window)

    def _read_names(self, node):
        result = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
                result.add(child.id)
        return result

    def _write_names(self, node):
        result = set()
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and isinstance(child.ctx, (ast.Store, ast.Del)):
                result.add(child.id)
        return result

    def _has_runtime_effect(self, node):
        unsafe = (
            ast.Call, ast.Yield, ast.Lambda, ast.ListComp, ast.SetComp, ast.DictComp,
            ast.GeneratorExp, ast.Attribute, ast.Subscript,
        )
        for child in ast.walk(node):
            if isinstance(child, unsafe):
                return True
        return False

    def _stmt_info(self, stmt):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
            if isinstance(target, ast.Name) and not self._has_runtime_effect(stmt.value):
                return (self._read_names(stmt.value), set([target.id]))
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, (ast.Str, ast.Num, ast.Name, ast.Tuple, ast.List, ast.Dict)):
            return (self._read_names(stmt), set())
        return None

    def _can_swap(self, left_info, right_info):
        left_reads, left_writes = left_info
        right_reads, right_writes = right_info
        if left_writes & right_reads:
            return False
        if right_writes & left_reads:
            return False
        if left_writes & right_writes:
            return False
        return True

    def _shuffle_window(self, window):
        items = [(stmt, self._stmt_info(stmt)) for stmt in window]
        if len(items) < 2 or any(info is None for _stmt, info in items):
            return window
        order = list(range(len(items)))
        for _ in range(len(order) * 2):
            index = random.randint(0, len(order) - 2)
            left = order[index]
            right = order[index + 1]
            if self._can_swap(items[left][1], items[right][1]):
                order[index], order[index + 1] = order[index + 1], order[index]
        if order == list(range(len(items))):
            return window
        return [items[index][0] for index in order]

    def _schedule_body(self, body):
        output = []
        index = 0
        while index < len(body):
            if self._stmt_info(body[index]) is None:
                output.append(body[index])
                index += 1
                continue
            window = [body[index]]
            index += 1
            while index < len(body) and len(window) < self.window and self._stmt_info(body[index]) is not None:
                window.append(body[index])
                index += 1
            output.extend(self._shuffle_window(window))
        return output

    def _should_skip_function(self, node):
        if getattr(node, 'decorator_list', None):
            return True
        skip_names = set([
            '__init__', 'InitClient', 'InitServer', 'DestroyClient', 'DestroyServer',
            'Update', 'Destroy',
        ])
        if getattr(node, 'name', None) in skip_names:
            return True
        unsafe = tuple(cls for cls in (ast.Yield, ast.Lambda, ast.Global,
                                       getattr(ast, 'TryExcept', None),
                                       getattr(ast, 'TryFinally', None), ast.With)
                       if cls is not None)
        for child in ast.walk(node):
            if isinstance(child, unsafe):
                return True
        return False

    def _transform_stmt(self, stmt):
        if not isinstance(stmt, (ast.Assign, ast.If, ast.Return, ast.Expr)):
            return [stmt]
        extractor = SourceScheduleExtractor(self.max_exprs)
        if isinstance(stmt, ast.If):
            # Visiting the whole If also walks its already-transformed body and
            # hoists branch-local expressions before the condition.  That can
            # read temporaries before their assignments (notably recursive
            # calls and Python 2 tuple/comprehension locals).  Only the test is
            # evaluated unconditionally, so only the test may be extracted.
            stmt.test = extractor.visit(stmt.test)
        else:
            stmt = extractor.visit(stmt)
        prefix = [
            ast.copy_location(ast.Assign(targets=[ast.Name(id=name, ctx=ast.Store())], value=value), stmt)
            for name, value in extractor.items
        ]
        return prefix + [stmt]

    def _transform_body_once(self, body):
        output = []
        for stmt in body:
            if isinstance(stmt, ast.If):
                stmt.body = self._transform_body_once(stmt.body)
                stmt.orelse = self._transform_body_once(stmt.orelse)
            output.extend(self._transform_stmt(stmt))
        return self._schedule_body(output)

    def visit_FunctionDef(self, node):
        self.generic_visit(node)
        if self._should_skip_function(node):
            return node
        prefix = []
        body = list(node.body)
        if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], 'value', None), ast.Str):
            prefix.append(body.pop(0))
        node.body = prefix + self._transform_body_once(body)
        return node

def schedule_source_execution(tree, max_exprs=4, window=8):
    tree = SourceScheduleTransformer(max_exprs, window).visit(tree)
    ast.fix_missing_locations(tree)
    return tree
