# -*- coding: utf-8 -*-
"""Explicit migration inventory: never silently drop enabled py27 features.

Every listed loader option now has a native adapter. Explicit adapter binding
is still required before admission, so future additions cannot silently vanish.
"""
MIGRATED_LEGACY_OPTIONS = ('const_noise', 'tail_noise', 'ghost_names', 'const_swamp', 'root_const_swamp', 'const_ref_chains', 'bytecode_const_salts', 'bytecode_name_chaff', 'bytecode_stack_pad', 'metadata_poison', 'metadata_binary', 'metadata_name_poison', 'index_pool_shuffle', 'index_pool_mirrors', 'slot_mirage', 'bytecode_delayed_const_access', 'bytecode_extended_arg_prefix', 'fake_code_objects', 'taunt_inner_consts', 'adaptive_strength', 'bytecode_lnotab_noise', 'real_block_reorder', 'safe_dead_blocks', 'oparg_poison', 'bytecode_taken_jump_poison', 'bytecode_decoy_islands', 'bytecode_opaque_predicates', 'bytecode_entry_noise', 'bytecode_exception_decoys', 'bytecode_stack_noise', 'bytecode_jump_inversion', 'bytecode_jump_trampolines', 'bytecode_flow', 'bytecode_flow_loop_dispatch', 'bytecode_flow_block_seeds', 'bytecode_flow_block_shuffle', 'bytecode_flow_slot_permute', 'bytecode_flow_decoy_islands', 'bytecode_strategy_variation', 'dead_bad_bytecode', 'dead_nop_bloat', 'dead_stop_bloat', 'dead_arg_poison', 'dead_exception_poison', 'dead_call_poison', 'bytecode_split_gates', 'split_adaptive', 'loop_shadow_gates')
PENDING_OPTIONS = ('fake_mcs_tables', 'taunt_outer_refs', 'lazy_function_capsules', 'fake_payload_mirrors', 'loader_decoy_tuples', 'outer_closure_vault', 'outer_tuple_gateway', 'outer_closure_index_mirage', 'outer_generator_frame_mirage', 'outer_method_descriptor_mirage', 'outer_defaults_dict_doppelganger', 'outer_dynamic_method', 'outer_dynamic_class', 'outer_callable_proxy', 'outer_frame_namespace', 'outer_generator_stages', 'outer_exception_state', 'opcode_restore_noise', 'api_decoy_refs', 'loader_vm', 'loader_junk', 'trampoline_layers', 'fake_ref_layers')

PENDING_HARDENING = ()


def pending_features(options):
    if getattr(options, 'no_bytecode_obf', False):
        return []
    adapted = set(getattr(options, '_py38_adapted_options', ()))
    result = [name for name in PENDING_OPTIONS
              if getattr(options, name, False) and name not in adapted]
    result.extend('bc_' + name for name in PENDING_HARDENING
                  if getattr(options, 'bytecode_hardening', {}).get(name))
    return sorted(result)


def require_migrated(options):
    pending = pending_features(options)
    if pending:
        raise ValueError('CPython 3.8 full migration is still in progress; '
                         'these enabled features have no verified 3.8 adapter: ' + ', '.join(pending))
