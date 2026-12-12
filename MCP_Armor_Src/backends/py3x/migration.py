# -*- coding: utf-8 -*-
"""Feature gate for the native CPython 3.11+ backend."""


NATIVE_POOL_OPTIONS = frozenset((
    'shuffle', 'constants', 'encoded_constants'))
POOL_TUNING_OPTIONS = frozenset((
    'analysis_cache', 'randomize_build', 'ratio', 'constant_limit',
    'seed', 'build_nonce'))
SUPPORTED_LOADER_OPTIONS = frozenset(('watermark',))

UNSUPPORTED_LOADER_OPTIONS = (
    'anti_debug', 'experimental_anti_debug', 'runtime_opcode_layer',
    'per_code_runtime_opcode', 'opcode_replacement', 'loader_vm',
    'lazy_function_capsules', 'loader_junk', 'trampoline_layers',
    'fake_ref_layers', 'payload_graph_split', 'fake_payload_mirrors',
    'loader_decoy_tuples', 'outer_closure_vault', 'outer_tuple_gateway')


def pending_features(options, source_only=False):
    pending = []
    config = getattr(options, 'bytecode_hardening', {}) or {}
    from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import DEFAULTS
    if source_only:
        if getattr(options, 'opcode_file', None):
            pending.append('opcode_file requires bytecode output')
        return pending
    pool_requested = any(bool(config.get(name))
                         for name in NATIVE_POOL_OPTIONS)
    watermark_requested = bool(config.get('watermark'))
    for name, value in config.items():
        if name in NATIVE_POOL_OPTIONS or name in SUPPORTED_LOADER_OPTIONS:
            continue
        if name in POOL_TUNING_OPTIONS:
            if pool_requested or value == DEFAULTS.get(name):
                continue
            pending.append('bytecode_hardening.' + name +
                           ' requires a native constant/name-pool pass')
            continue
        if name == 'watermark_text':
            if watermark_requested or value == DEFAULTS.get(name):
                continue
            pending.append('bytecode_hardening.watermark_text requires watermark')
            continue
        if value != DEFAULTS.get(name):
            pending.append('bytecode_hardening.' + name)
    for name in UNSUPPORTED_LOADER_OPTIONS:
        if getattr(options, name, False):
            pending.append(name)
    if getattr(options, 'loader_mode', 'cpickle') not in ('cpickle', 'marshal'):
        pending.append('loader_mode=' + str(options.loader_mode))
    if getattr(options, 'payload_cipher', 'legacy') == 'chacha':
        pending.append('payload_cipher=chacha')
    return sorted(set(pending))


def require_migrated(options, source_only=False):
    pending = pending_features(options, source_only)
    if pending:
        raise ValueError('CPython 3.11+ native backend does not yet adapt: ' +
                         ', '.join(pending))
