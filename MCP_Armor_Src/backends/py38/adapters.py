# -*- coding: utf-8 -*-
"""Translate legacy option names into verified native CPython 3.8 passes."""


def apply_legacy_adapters(options, config):
    """Mutate an already-normalized native config and return an audit record."""
    requested = []
    families = []
    def enabled(name):
        return bool(getattr(options, name, False))
    def mark(name, *targets):
        requested.append(dict(option=name, adapters=list(targets)))
    if enabled('real_block_reorder') or enabled('bytecode_flow_block_shuffle'):
        config['blocks'] = True
        config['ratio'] = max(config['ratio'], 75)
        if enabled('real_block_reorder'):
            mark('real_block_reorder', 'verified-block-shuffle')
        if enabled('bytecode_flow_block_shuffle'):
            mark('bytecode_flow_block_shuffle', 'verified-block-shuffle')
    if enabled('safe_dead_blocks') or enabled('bytecode_decoy_islands') or enabled('bytecode_flow_decoy_islands'):
        families.append('watermark')
        if enabled('safe_dead_blocks'):
            mark('safe_dead_blocks', 'cold-island')
        if enabled('bytecode_decoy_islands'):
            mark('bytecode_decoy_islands', 'cold-island')
        if enabled('bytecode_flow_decoy_islands'):
            mark('bytecode_flow_decoy_islands', 'cold-island')
    if enabled('dead_bad_bytecode') or enabled('bytecode_taken_jump_poison'):
        families.append('invalid')
        config['invalid'] = True
        if enabled('dead_bad_bytecode'):
            mark('dead_bad_bytecode', 'unreachable-invalid-opcode')
        if enabled('bytecode_taken_jump_poison'):
            mark('bytecode_taken_jump_poison', 'unreachable-invalid-opcode')
    if enabled('oparg_poison'):
        families.append('args')
        config['invalid'] = True
        config['include_oparg_poison'] = True
        mark('oparg_poison', 'unreachable-out-of-range-operands')
    if enabled('dead_exception_poison') or enabled('bytecode_exception_decoys'):
        families.append('exceptions')
        if enabled('dead_exception_poison'):
            mark('dead_exception_poison', 'cold-exception-scaffold')
        if enabled('bytecode_exception_decoys'):
            mark('bytecode_exception_decoys', 'cold-exception-scaffold')
    if enabled('dead_call_poison'):
        families.append('calls')
        mark('dead_call_poison', 'cold-call-scaffold')
    if enabled('dead_arg_poison'):
        families.append('args')
        mark('dead_arg_poison', 'cold-argument-scaffold')
    if enabled('dead_nop_bloat') or enabled('dead_stop_bloat'):
        families.append('returns')
        if enabled('dead_nop_bloat'):
            mark('dead_nop_bloat', 'cold-return-scaffold')
        if enabled('dead_stop_bloat'):
            mark('dead_stop_bloat', 'cold-return-scaffold')
    if enabled('bytecode_opaque_predicates'):
        config['runtime_state'] = True
        mark('bytecode_opaque_predicates', 'verified-runtime-state')
    if enabled('bytecode_stack_noise'):
        config['stack_noise'] = True
        config['stack_noise_limit'] = max(config['stack_noise_limit'], min(256, int(getattr(options, 'bytecode_stack_noise_limit', 6) or 6)))
        mark('bytecode_stack_noise', 'stack-neutral-constant-pop')
    if enabled('bytecode_jump_inversion') or enabled('bytecode_jump_trampolines'):
        config['local_edges'] = True
        config['edge_limit'] = max(config['edge_limit'], 8)
        if enabled('bytecode_jump_inversion'):
            mark('bytecode_jump_inversion', 'verified-conditional-edge-proxy')
        if enabled('bytecode_jump_trampolines'):
            mark('bytecode_jump_trampolines', 'verified-conditional-edge-proxy')
    flow = any(enabled(name) for name in ('bytecode_flow', 'bytecode_flow_loop_dispatch', 'bytecode_flow_block_seeds', 'bytecode_flow_block_shuffle'))
    if flow:
        config['runtime_state'] = True
        config['region_routes'] = True
        config['blocks'] = config['blocks'] or enabled('bytecode_flow_block_shuffle')
        config['local_edges'] = config['local_edges'] or enabled('bytecode_flow')
        config['edge_limit'] = max(config['edge_limit'], min(64, int(getattr(options, 'bytecode_flow_max_edges', 6) or 6)))
        config['ratio'] = max(config['ratio'], min(100, int(getattr(options, 'bytecode_flow_ratio', 60) or 60)))
        if enabled('bytecode_flow'):
            mark('bytecode_flow', 'verified-state-dispatch', 'edge-proxy')
        if enabled('bytecode_flow_loop_dispatch'):
            mark('bytecode_flow_loop_dispatch', 'verified-state-dispatch-loops')
        if enabled('bytecode_flow_block_seeds'):
            mark('bytecode_flow_block_seeds', 'verified-state-dispatch')
        if enabled('bytecode_flow_block_shuffle'):
            mark('bytecode_flow_block_shuffle', 'verified-block-shuffle')
    if enabled('bytecode_flow_slot_permute'):
        setattr(options, 'slot_mirage', True)
        mark('bytecode_flow_slot_permute', 'verified-local-slot-permutation')
    rotation_enabled=bool(enabled('bytecode_strategy_rotation') or config.get('strategy_rotation'))
    if enabled('bytecode_strategy_variation') or rotation_enabled:
        config['randomize_build'] = False
        config['blocks'] = True
        config['ratio'] = max(config['ratio'], 65)
        config['seed'] = int(getattr(options, 'bytecode_strategy_seed', config['seed']) or config['seed'])
        config['strategy_rotation'] = rotation_enabled
        if enabled('bytecode_strategy_variation'):
            mark('bytecode_strategy_variation', 'seeded-block-and-strategy-variation')
        if rotation_enabled:
            mark('bytecode_strategy_rotation', 'seeded-per-code-native-strategy-rotation')
    if enabled('bytecode_entry_noise'):
        config['entry_noise'] = min(64, max(config['entry_noise'], int(getattr(options, 'bytecode_entry_noise', 0) or 0)))
        mark('bytecode_entry_noise', 'stack-neutral-entry-prefix')
    if enabled('bytecode_split_gates'):
        mark('bytecode_split_gates', 'forward-gates-over-unreachable-invalid-wordcode')
    if enabled('split_adaptive'):
        mark('split_adaptive', 'code-size-adaptive-gate-interval')
    if enabled('loop_shadow_gates'):
        mark('loop_shadow_gates', 'nested-function-loop-entry-gates')
    if families:
        config['poison'] = True
        config['dead_preset'] = 'storm'
        limits = [max(0, int(getattr(options, name, 0) or 0)) for name in (
            'dead_bad_bytecode', 'dead_nop_bloat', 'dead_stop_bloat',
            'dead_arg_poison', 'dead_exception_poison', 'dead_call_poison',
            'bytecode_exception_decoys')]
        if enabled('safe_dead_blocks'):
            limits.append(int(getattr(options, 'safe_dead_limit', 6) or 6))
        if enabled('bytecode_decoy_islands'):
            limits.append(int(getattr(options, 'bytecode_decoy_island_limit', 2) or 2))
        if enabled('bytecode_flow_decoy_islands'):
            limits.append(2)
        if enabled('bytecode_taken_jump_poison') or enabled('oparg_poison'):
            limits.append(1)
        config['island_limit'] = max(len(families), 1, min(64, max(limits or [1])))
        config['junk_width'] = max(config['junk_width'], min(32, int(getattr(options, 'safe_dead_width', 4) or 4)))
        config['interval'] = max(1, min(1024, int(getattr(options, 'safe_dead_interval', 12) or 12)))
        if len(families) > 1:
            config['interval'] = 1
        config['island_families'] = list(dict.fromkeys(families))
    return requested
