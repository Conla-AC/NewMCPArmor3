# -*- coding: utf-8 -*-
"""Late bounded dead-code islands with no assignments or namespace changes."""
import ast
import fnmatch
import random
from MCP_Armor_Src.ast_obf.PresetUtils.registry import HOT_PATTERNS
from MCP_Armor_Src.ast_obf.PresetUtils.dead_presets import DEAD_PRESETS
from MCP_Armor_Src.ast_obf.PresetUtils.dead_code_templates import (
    DEAD_CODE_TEMPLATES,
    DEAD_CODE_TEMPLATE_NAMES,
)


def make_island(width, template):
    seed = random.randint(4096, 0x3fffffff)
    if isinstance(template, int):
        # Backward-compatibility for callers that stored shape indexes.
        requested_shape = max(0, min(8, template))
        template = next(name for name in DEAD_CODE_TEMPLATE_NAMES
                        if DEAD_CODE_TEMPLATES[name]['shape'] == requested_shape)
    spec = DEAD_CODE_TEMPLATES.get(template)
    if spec is None:
        raise ValueError('unknown dead-code template: %s' % template)
    guard_type = spec['guard']
    if guard_type == 'xor_zero':
        false_test = '((%d ^ %d) != 0)' % (seed, seed)
    elif guard_type == 'mod_one':
        false_test = '((%d %% %d) == 1)' % (seed, seed)
    elif guard_type == 'self_less':
        false_test = '(%d < %d)' % (seed, seed)
    else:
        # A zero mask is always zero. Comparing it with zero via != used to
        # make the supposedly dead body execute and raise its deliberate
        # division-by-zero payload on every run.
        false_test = '((%d & 0) != 0)' % seed
    # A faulting expression is never executed and cannot be constant-folded
    # into an empty statement by the compiler. No imports or bound names.
    rows = []
    for i in range(width):
        if spec['payload'] == 'tuple_fault':
            row = '(%d ^ %d, %d // (%d - %d), (%d,))' % (
                seed, i, seed, i, i, seed)
        elif spec['payload'] == 'list_fault':
            row = '[%d | %d, %d // (%d - %d)]' % (
                seed, i, seed, i, i)
        elif spec['payload'] == 'dict_fault':
            row = '{%d: (%d, %d // (%d - %d))}' % (
                i, seed, seed, i, i)
        else:
            row = '((%d + %d) * (%d - %d), %d // (%d - %d))' % (
                seed, i, seed, i, seed, i, i)
        rows.append(row)
    shape = spec['shape']
    if shape == 0:
        source = 'if %s:\n%s\n' % (false_test, '\n'.join('    '+row for row in rows))
    elif shape == 1:
        source = 'while %s:\n%s\n' % (false_test, '\n'.join('    '+row for row in rows))
    elif shape == 2:
        source = 'if %s:\n    if %s:\n%s\n    else:\n        pass\n' % (false_test, false_test, '\n'.join('        '+row for row in rows))
    elif shape == 3:
        source = 'if %s:\n%s\nelif %s:\n    pass\n' % (false_test, '\n'.join('    '+row for row in rows), false_test)
    elif shape == 4:
        source = 'if %s:\n    while %s:\n%s\n    else:\n        pass\n' % (false_test,false_test,'\n'.join('        '+row for row in rows))
    elif shape == 5:
        source = 'if %s:\n    try:\n%s\n    except:\n        pass\n' % (false_test,'\n'.join('        '+row for row in rows))
    elif shape == 6:
        source = 'if %s:\n    try:\n%s\n    finally:\n        pass\n' % (false_test,'\n'.join('        '+row for row in rows))
    elif shape == 7:
        source = 'if %s:\n    (%s,)\n' % (false_test, ', '.join(rows))
    elif shape == 8:
        source = 'if %s:\n    {%s}\n' % (false_test, ', '.join('%d: %s' % (i,row) for i,row in enumerate(rows)))
    else:
        raise ValueError('unknown dead code shape')
    node = ast.parse(source).body[0]
    node._mcp_source_dead_flow = True
    return node


class DeadCodeInjector(ast.NodeTransformer):
    def __init__(self, blocks, width, budget, hot_patterns=HOT_PATTERNS, preset='classic'):
        self.blocks, self.width, self.remaining = blocks, width, budget
        self.hot_patterns = hot_patterns
        if preset not in DEAD_PRESETS:raise ValueError('unknown dead-code preset')
        self.shapes = DEAD_PRESETS[preset]
        self.preset = preset
        self.count = 0
        self.added_nodes = 0
        self.exhausted = False

    def inject(self, body):
        start = 1 if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Str) else 0
        while start < len(body) and isinstance(body[start], ast.ImportFrom) and body[start].module == '__future__':
            start += 1
        for _ in range(self.blocks):
            if self.exhausted or self.remaining <= 0:
                break
            template = (self.shapes[self.count % len(self.shapes)]
                        if self.preset == 'storm' else
                        random.choice(self.shapes))
            node = make_island(self.width, template)
            size = sum(1 for _ in ast.walk(node))
            if size > self.remaining:
                self.exhausted = True
                break
            self.remaining -= size
            self.added_nodes += size
            self.count += 1
            body.insert(random.randint(start, len(body)), node)
        return body

    def visit_FunctionDef(self, node):
        if self.exhausted or self.remaining <= 0 or self.blocks <= 0:
            return node
        if (getattr(node, '_mcp_source_synthetic', False) or
                getattr(node, '_mcp_source_cost_budget', 100) <= 0 or node.decorator_list or
                any(fnmatch.fnmatchcase(node.name, pattern) for pattern in self.hot_patterns)):
            return node
        self.generic_visit(node)
        node.body = self.inject(node.body)
        return node

    def visit_ClassDef(self, node):
        # Do not inject class namespace entries; eligible methods are visited.
        if getattr(node, '_mcp_source_synthetic', False):
            return node
        return self.generic_visit(node)

    def visit_Module(self, node):
        self.generic_visit(node)
        node.body = self.inject(node.body)
        return node


def inject_dead_code(tree, blocks=2, width=3, budget=2048, hot_patterns=HOT_PATTERNS, preset='classic'):
    if blocks <= 0 or budget <= 0:
        return tree, dict(islands=0, nodes=0)
    transformer = DeadCodeInjector(blocks, width, budget, hot_patterns, preset)
    tree = transformer.visit(tree)
    return tree, dict(islands=transformer.count, nodes=transformer.added_nodes)
