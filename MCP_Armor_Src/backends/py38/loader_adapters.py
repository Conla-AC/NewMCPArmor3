# -*- coding: utf-8 -*-
"""Explicit adapters for loader/code-graph options on the CPython 3.8 target.

These adapters do not reuse the NetEase 2.7 loader. They select capabilities
already implemented by the native 16-field graph and its self-contained
CPython 3.8 restore runtime, and leave unsupported outer-runtime features in
the migration gate.
"""

from MCP_Armor_Src.backends.py38.outer_runtime import OUTER_OPTIONS

MIGRATED_LOADER_OPTIONS = OUTER_OPTIONS + (
    'lazy_function_capsules',
    'anti_debug', 'experimental_anti_debug', 'reflection_metadata_decoy',
    'loader_junk', 'loader_vm', 'loader_decoy_tuples', 'fake_mcs_tables',
    'fake_payload_mirrors', 'taunt_outer_refs', 'opcode_restore_noise',
    'api_decoy_refs', 'fake_ref_layers', 'trampoline_layers',
    'code_ref_table', 'code_ref_decoys', 'code_tuple_field_shuffle',
    'code_bytes_split', 'code_bytes_fake_chunks', 'code_unit_arena',
    'code_operand_graph', 'code_const_arena', 'code_const_arena_decoys',
    'code_global_arena', 'loader_reference_cleanup',
    'code_tuple_fragments', 'code_tuple_fragment_providers',
    'code_tuple_provider_graph', 'code_field_descriptors',
    'code_provider_context_bind', 'code_const_provider_graph',
    'code_fused_restore', 'code_block_relocation', 'code_template_delta',
    'code_ref_wide_rows', 'code_ref_mask_markers',
    'payload_graph_split', 'outer_decompiler_baits',
    'code_capsule_proxy', 'code_capsule_protocol_guard',
    'import_facade_layer', 'module_registry_protection')


def apply_loader_adapters(options, hardening_config=None):
    """Bind supported loader options to the native 3.8 graph implementation.

    The original values remain on ``options`` so the native loader can vary
    packing/restore. ``_py38_adapted_options`` is a write-once audit marker
    consumed by migration.pending_features; no option is silently discarded.
    """
    adapted = set(getattr(options, '_py38_adapted_options', ()))
    requested = []
    implementations = {
        'anti_debug': 'trace-profile-module-and-uuid-loader-guard',
        'experimental_anti_debug': 'extended-frame-trace-and-debug-module-guard',
        'reflection_metadata_decoy': 'bootstrap-function-name-qualname-module-doc-decoy',
        'loader_junk': 'bounded-unused-loader-padding',
        'loader_vm': 'staged-payload-decrypt',
        'loader_decoy_tuples': 'bounded-unused-code-graph-rows',
        'fake_mcs_tables': 'bounded-unused-code-graph-rows',
        'fake_payload_mirrors': 'bounded-payload-mirror-records',
        'taunt_outer_refs': 'inert-taunt-functions',
        'api_decoy_refs': 'inert-reference-functions',
        'opcode_restore_noise': 'python38-native-opcode-abi-no-restore-table',
        'fake_ref_layers': 'inert-decoy-callables',
        'trampoline_layers': 'inert-decoy-callables',
        'code_ref_table': 'native-code-graph-nodes',
        'code_ref_decoys': 'unused-code-graph-rows',
        'code_tuple_field_shuffle': 'shuffled-sixteen-field-records',
        'code_bytes_split': 'chunked-code-bytes',
        'code_bytes_fake_chunks': 'ignored-code-byte-chunks',
        'code_unit_arena': 'shuffled-wordcode-units',
        'code_operand_graph': 'wordcode-unit-arena',
        'code_const_arena': 'module-constant-arena',
        'code_const_arena_decoys': 'unused-constant-arena-records',
        'code_global_arena': 'native-code-graph-arena',
        'loader_reference_cleanup': 'pre-execution-reference-release',
        'code_tuple_fragments': 'shuffled-native-field-records',
        'code_tuple_fragment_providers': 'native-field-provider-objects',
        'code_field_descriptors': 'native-field-provider-descriptors',
        'code_tuple_provider_graph': 'sealed-native-field-provider-graph',
        'code_provider_context_bind': 'node-and-field-bound-provider-seal',
        'code_const_provider_graph': 'node-and-index-bound-constant-seal',
        'code_template_delta': 'sparse-fields-over-code-type-template',
        'code_ref_wide_rows': 'loader-reads-node-prefix-and-ignores-wide-decoys',
        'code_ref_mask_markers': 'xor-masked-child-node-id',
        'code_fused_restore': 'mapped-opcodes-restored-during-graph-build',
        'code_block_relocation': 'verified-native-cfg-block-relocation',
        'import_facade_layer': 'module-type-exec-context-and-export',
        'module_registry_protection': 'temporary-sys-modules-alias-restored-without-replacing-registry',
        'code_capsule_proxy': 'guarded-code-graph-restore-proxy',
        'code_capsule_protocol_guard': 'code-graph-protocol-check',
        'payload_graph_split': 'shuffled-authenticated-payload-fragment-graph',
        'outer_decompiler_baits': 'budgeted-cold-cpython38-code-object-baits',
    }
    implementations.update((name,'native-3.8-'+name.replace('_','-')) for name in OUTER_OPTIONS)
    implementations['lazy_function_capsules']='encrypted-independent-16-field-code-graphs-with-cell-preserving-wrappers'
    if getattr(options,'lazy_function_capsules',False):
        options.code_tuple_payload=True
    if getattr(options,'module_registry_protection',False):
        options.import_facade_layer=True
    if getattr(options,'anti_debug',False) and not getattr(options,'anti_debug_manifest_uuid',None):
        raise ValueError('anti_debug requires behavior-pack manifest header.uuid')
    for name in MIGRATED_LOADER_OPTIONS:
        if not getattr(options, name, False):
            continue
        adapted.add(name)
        requested.append(dict(option=name, adapter=implementations[name]))
    if getattr(options,'payload_graph_split',False):
        # A one-tag "graph split" has no graph topology. Enforce the smallest
        # meaningful fan-out while keeping the authored request bounded.
        options.payload_splits=max(2,min(64,int(getattr(options,'payload_splits',3) or 3)))
        options.payload_graph_decoys=max(0,min(512,int(getattr(options,'payload_graph_decoys',16) or 0)))
    if getattr(options,'outer_decompiler_baits',False):
        options.outer_decompiler_baits=max(0,min(4,int(options.outer_decompiler_baits or 0)))
        options.outer_decompiler_bait_budget=max(0,min(65536,int(getattr(options,'outer_decompiler_bait_budget',8192) or 0)))
    if getattr(options, 'code_block_relocation', False):
        settings=hardening_config if hardening_config is not None else getattr(options, 'bytecode_hardening', None)
        if settings is not None:
            settings['blocks']=True
            settings['ratio']=100
    # Decoy counts use bounded, unused native graph/runtime records.
    decoys = max(int(getattr(options, 'loader_decoy_tuples', 0) or 0),
                 int(getattr(options, 'fake_mcs_tables', 0) or 0))
    if decoys:
        options.code_ref_decoys = max(int(getattr(options, 'code_ref_decoys', 0) or 0), decoys)
    if getattr(options, 'trampoline_layers', 0):
        options.loader_junk = max(int(getattr(options, 'loader_junk', 0) or 0),
                                  min(128, int(getattr(options, 'trampoline_layers', 0) or 0)))
        adapted.add('loader_junk')
        if not any(row['option']=='loader_junk' for row in requested):
            requested.append(dict(option='loader_junk',adapter='unused-loader-padding'))
        options._py38_adapted_options = tuple(sorted(adapted))
    options._py38_adapted_options = tuple(sorted(adapted))
    options._py38_loader_adapters = tuple(requested)
    return requested
