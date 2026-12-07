# -*- coding: utf-8 -*-
from __future__ import print_function
import ast
import os
import random
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.ast_obf import pipeline
from MCP_Armor_Src.ast_obf.emitter import render_source_tree
from MCP_Armor_Src.ast_obf.PresetUtils.registry import PRESETS, DEFAULTS, get_preset, normalize
from MCP_Armor_Src.ast_obf.SemanticTransfer.replacements import replace_semantics
from MCP_Armor_Src.ast_obf.FlowTransfer.dead_code import inject_dead_code
from MCP_Armor_Src.cli.parser import build_arg_parser
from MCP_Armor_Src.cli.config import apply_config, collect_provided_options
from MCP_Armor_Src.pipeline.options import merge_options

SOURCE = '''"module doc"
from __future__ import division
trace = []
class Probe:
    def __nonzero__(self):
        trace.append("truth")
        return True
    __bool__ = __nonzero__
    def __eq__(self, other):
        trace.append("eq")
        return False
    def __ne__(self, other):
        raise AssertionError("must not replace equality")
def side(value):
    trace.append(value)
    return value
def choose(value):
    "function doc"
    if value:
        result = side(7)
    else:
        result = side(9)
    result2 = side(11) if value else side(13)
    return result, result2
probe = Probe()
RESULT = (choose(probe), probe == None, probe is None, probe is not None, 1 / 2)
'''


def run(tree):
    ns = {}
    eval(compile(ast.fix_missing_locations(tree), '<semantics>', 'exec'), ns)
    return ns


class ASTPresetTests(unittest.TestCase):
    def test_registry_has_81_distinct_combinations_and_no_shared_state(self):
        mixes = [k for k in PRESETS if k.startswith('mix-')]
        self.assertEqual(len(mixes), 81)
        self.assertEqual(len(set(tuple(sorted(get_preset(k).items())) for k in mixes)), 81)
        p = get_preset('furious'); p['dead_code_budget'] = -1
        self.assertEqual(get_preset('furious')['dead_code_budget'], 8192)
        self.assertFalse(DEFAULTS['semantic_replace'])
        self.assertFalse(DEFAULTS['dead_code'])

    def test_semantics_truth_once_rich_compare_untouched(self):
        baseline = run(ast.parse(SOURCE))
        for seed in range(12):
            random.seed(seed)
            tree, count = replace_semantics(ast.parse(SOURCE), 100, 128)
            self.assertGreater(count, 0)
            result = run(tree)
            self.assertEqual(result['RESULT'], baseline['RESULT'])
            self.assertEqual(result['trace'], baseline['trace'])
            self.assertEqual(result['choose'].__doc__, 'function doc')

    def test_semantics_limit_hot_paths_and_chained_comparison(self):
        tree = ast.parse('def OnTick(v):\n    return 1 if v else 2\nx = a is b is c\n')
        original = ast.dump(tree)
        tree, count = replace_semantics(tree, 100, 20)
        self.assertEqual(count, 0)
        self.assertEqual(ast.dump(tree), original)
        tree, count = replace_semantics(ast.parse(SOURCE), 100, 1)
        self.assertEqual(count, 1)

    def test_dead_code_budgets_namespace_future_and_hot_paths(self):
        baseline = run(ast.parse(SOURCE))
        for budget in (0, 1, 128, 2048):
            tree, stats = inject_dead_code(ast.parse(SOURCE), 8, 4, budget)
            self.assertLessEqual(stats['nodes'], budget)
            result = run(tree)
            self.assertEqual(result['RESULT'], baseline['RESULT'])
            self.assertEqual(result['trace'], baseline['trace'])
            self.assertEqual(set(result), set(baseline))
            self.assertEqual(result['choose'].__code__.co_varnames if sys.version_info[0] > 2 else result['choose'].func_code.co_varnames,
                             baseline['choose'].__code__.co_varnames if sys.version_info[0] > 2 else baseline['choose'].func_code.co_varnames)
        tree = ast.parse('def OnTick(v):\n    return v\n')
        before = ast.dump(tree.body[0]); tree, stats = inject_dead_code(tree, 2, 2, 2048)
        self.assertEqual(ast.dump(next(n for n in tree.body if isinstance(n, ast.FunctionDef))), before)

    def test_every_preset_compiles_and_preserves_behavior(self):
        baseline = run(ast.parse(SOURCE))
        for name in sorted(PRESETS):
            random.seed(77)
            tree = pipeline.build_source_tree(SOURCE, ast_advanced=get_preset(name))
            result = run(tree)
            self.assertEqual(result['RESULT'], baseline['RESULT'], name)
            self.assertEqual(result['trace'], baseline['trace'], name)
            rendered_result = run(ast.parse(render_source_tree(tree)))
            self.assertEqual(rendered_result['RESULT'], baseline['RESULT'], name)

    def test_noop_stages_do_not_recompile(self):
        stages = []; original = pipeline.source_ast_smoke_validate
        def capture(tree, baseline, stage):
            stages.append(stage)
            return original(tree, baseline, stage)
        pipeline.source_ast_smoke_validate = capture
        try:
            pipeline.build_source_tree('def plain(x):\n    return x + 1\n', source_string_xor=True,
                                       source_string_split=True, source_constant_pool=True)
        finally:
            pipeline.source_ast_smoke_validate = original
        self.assertEqual(stages, ['parse'])

    def test_modified_string_stage_still_validates(self):
        stages = []; original = pipeline.source_ast_smoke_validate
        def capture(tree, baseline, stage):
            stages.append(stage)
            return original(tree, baseline, stage)
        pipeline.source_ast_smoke_validate = capture
        try:
            pipeline.build_source_tree('text = "abcdefgh"\n', source_string_split=True)
        finally:
            pipeline.source_ast_smoke_validate = original
        self.assertIn('string-split', stages)

    def test_config_overrides_preset_and_does_not_mutate_args(self):
        parser = build_arg_parser()
        argv = ['--ast-preset', 'furious', '--no-source-dead-code', '--source-semantic-ratio', '17']
        args = parser.parse_args(argv); args._provided_options = collect_provided_options(argv)
        args = apply_config(args, {'source': {'dead_code': True}})
        before = vars(args).copy(); opts = merge_options(args)
        self.assertFalse(opts.ast_advanced['dead_code'])
        self.assertEqual(opts.ast_advanced['semantic_ratio'], 17)
        self.assertEqual(vars(args), before)
        self.assertTrue(opts.source_vm_extension)
        args = parser.parse_args([]); args._provided_options = set()
        args = apply_config(args, {'source': {'ast_preset': 'furious', 'vm_extension': False, 'semantic_replace': False}})
        opts = merge_options(args)
        self.assertFalse(opts.source_vm_extension)
        self.assertFalse(opts.ast_advanced['semantic_replace'])
        self.assertTrue(opts.ast_advanced['dead_code'])

    def test_invalid_budget_rejected(self):
        for values in ({'dead_code_budget': -1}, {'dead_code_width': 99}, {'semantic_ratio': 101}):
            with self.assertRaises(ValueError): normalize(values)
        with self.assertRaises(ValueError): get_preset('missing')


if __name__ == '__main__':
    unittest.main()
