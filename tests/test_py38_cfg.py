# -*- coding: utf-8 -*-
import os
import sys
import types
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

OPTIONS = ('real_block_reorder', 'safe_dead_blocks', 'oparg_poison',
           'bytecode_taken_jump_poison', 'bytecode_decoy_islands',
           'bytecode_opaque_predicates', 'bytecode_entry_noise',
           'bytecode_exception_decoys', 'bytecode_stack_noise',
           'bytecode_jump_inversion', 'bytecode_jump_trampolines',
           'bytecode_flow', 'bytecode_flow_loop_dispatch',
           'bytecode_flow_block_seeds', 'bytecode_flow_block_shuffle',
           'bytecode_flow_slot_permute', 'bytecode_flow_decoy_islands',
           'bytecode_strategy_variation', 'dead_bad_bytecode',
           'dead_nop_bloat', 'dead_stop_bloat', 'dead_arg_poison',
           'dead_exception_poison', 'dead_call_poison')

@unittest.skipUnless(sys.version_info[:2] == (3, 8), 'actual CPython 3.8 only')
class CFGMigrationTests(unittest.TestCase):
    def test_every_requested_cfg_option_has_a_native_adapter(self):
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        from MCP_Armor_Src.backends.py38.adapters import apply_legacy_adapters
        from MCP_Armor_Src.backends.py38.hardening import normalize, harden
        for name in OPTIONS:
            defaults = dict((option, False) for option in OPTIONS)
            defaults.update(bytecode_strategy_seed=17, bytecode_flow_ratio=100,
                bytecode_flow_max_edges=12, bytecode_entry_noise=2,
                safe_dead_width=4, safe_dead_interval=2, dead_bad_bytecode=0,
                dead_nop_bloat=0, dead_stop_bloat=0, dead_arg_poison=0,
                dead_exception_poison=0, dead_call_poison=0, no_bytecode_obf=False)
            opts = types.SimpleNamespace(**defaults)
            setattr(opts, name, True)
            require_migrated(opts)
            config = normalize(dict(exclude=[], ratio=100, max_added_bytes=16384,
                                   growth_percent=2000, randomize_build=False))
            mapped = apply_legacy_adapters(opts, config)
            self.assertTrue(mapped, name)
            reports = []
            original = compile('def work(value):\n    total=0\n    for item in range(value):\n        if item%2: total+=item\n        else: total-=item\n    if total>8: return total*2\n    return total-1\n', '<cfg-diff>', 'exec')
            changed = harden(original, config, reports)
            scope_a, scope_b = {}, {}
            exec(original, scope_a)
            exec(changed, scope_b)
            self.assertEqual([scope_a['work'](n) for n in range(-3, 10)],
                             [scope_b['work'](n) for n in range(-3, 10)], name)
            if config['entry_noise']:
                self.assertTrue(any(row.get('entry_noise') for row in reports), name)
            if config['poison']:
                self.assertTrue(any(row.get('island_entry_proven') for row in reports), name)

    def test_combined_maximal_cfg_profile_preserves_semantics_and_poison_is_cold(self):
        from MCP_Armor_Src.backends.py38.adapters import apply_legacy_adapters
        from MCP_Armor_Src.backends.py38.hardening import harden, normalize
        from MCP_Armor_Src.backends.py38.wordcode import validate
        options = dict((name, True) for name in OPTIONS)
        options.update(bytecode_strategy_seed=77, bytecode_flow_ratio=100,
                       bytecode_flow_max_edges=12, bytecode_entry_noise=2,
                       safe_dead_width=4, safe_dead_interval=2,
                       dead_bad_bytecode=1, dead_arg_poison=1,
                       dead_exception_poison=1, dead_call_poison=1,
                       exclude=[])
        opts = types.SimpleNamespace(**options)
        config = normalize(dict(exclude=[], ratio=100, max_added_bytes=32768,
                                growth_percent=2000, max_code_bytes=65535))
        mapped = apply_legacy_adapters(opts, config)
        source = ('def work(value):\n    total=0\n    for item in range(value):\n'
                  '        if item%2: total+=item\n        else: total-=item\n'
                  '    if total>8: return total*2\n    return total-1\n')
        original = compile(source, '<all-cfg>', 'exec')
        reports = []
        changed = harden(original, config, reports)
        self.assertTrue(any(row.get('committed') for row in reports))
        self.assertNotEqual(changed.co_consts, original.co_consts)
        scope_a, scope_b = {}, {}
        exec(original, scope_a)
        exec(changed, scope_b)
        self.assertEqual([scope_a['work'](n) for n in range(-8, 16)],
                         [scope_b['work'](n) for n in range(-8, 16)])
        self.assertTrue(any(row.get('committed') for row in reports))
        self.assertTrue(any(row.get('island_entry_proven') for row in reports))
        observed=[]
        for row in reports:
            observed.extend(row.get('island_families',{}).keys())
        for family in ('watermark','invalid','exceptions','calls','args'):
            self.assertIn(family,observed)
        self.assertTrue(validate(changed, allow_unreachable_invalid=True)['valid'])
        self.assertTrue(mapped)
