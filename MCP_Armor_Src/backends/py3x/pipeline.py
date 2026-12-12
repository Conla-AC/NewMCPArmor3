# -*- coding: utf-8 -*-
"""Target-native source and bytecode pipeline for CPython 3.11+ minors."""
import copy
import importlib._bootstrap_external as _bootstrap_external
import json
import os
import random
import sys

from MCP_Armor_Src.ast_obf.pipeline import make_source_only_output
from MCP_Armor_Src.backends.py3x.bytecode import (
    remap_opcode_tree, shuffle_const_pool)
from MCP_Armor_Src.backends.py3x.loader import make_loader
from MCP_Armor_Src.backends.py3x.migration import require_migrated
from MCP_Armor_Src.compat.targets import normalize_target, target_version
from MCP_Armor_Src.utils.branding import (
    add_mcp_shiled_header, output_date_timestamp)
from MCP_Armor_Src.utils.filesystem import (
    decode_source_bytes, read_file, write_file)


def require_py3x(options=None):
    expected = target_version(options)
    if expected not in ((3, 11), (3, 12), (3, 13)):
        raise RuntimeError('native py3x backend requires target 3.11, 3.12, or 3.13')
    if sys.implementation.name != 'cpython' or sys.version_info[:2] != expected:
        raise RuntimeError('native backend ABI mismatch: target %s, running %s %s' %
                           (normalize_target(getattr(options, 'target_python', None)),
                            sys.implementation.name, sys.version.split()[0]))


def _write_pyc(path, code, source_size, output_date):
    stamp = output_date_timestamp(output_date)
    encoder = getattr(_bootstrap_external, '_code_to_timestamp_pyc', None)
    if encoder is None:
        raise RuntimeError('this CPython runtime has no timestamp pyc encoder')
    payload = encoder(code, stamp, int(source_size))
    write_file(path, payload)
    try:
        os.utime(path, (stamp, stamp))
    except (OSError, ValueError, TypeError):
        pass


def _write_source(path, source, options):
    text = add_mcp_shiled_header(
        source, options.header_mode, options.output_date)
    write_file(path, text)
    try:
        stamp = output_date_timestamp(options.output_date)
        os.utime(path, (stamp, stamp))
    except (OSError, ValueError, TypeError):
        pass


def _source(src, options, rel, ast_skipped):
    if ast_skipped:
        return decode_source_bytes(read_file(src))
    analysis = getattr(options, 'source_project_analyses', {}).get(
        os.path.abspath(src))
    return make_source_only_output(
        src, options, source_analysis=analysis,
        ast_advanced=getattr(options, 'ast_advanced', {}),
        source_vm_profile=getattr(options, 'source_vm_profile', None),
        native_unparse=True)


def _native_pool_requested(options):
    config = getattr(options, 'bytecode_hardening', {}) or {}
    return bool(config.get('shuffle') or config.get('constants') or
                config.get('encoded_constants'))


def obfuscate_file(src, dst, options, rel=None):
    """Obfuscate source under its selected CPython ABI, never the host's ABI."""
    require_py3x(options)
    from MCP_Armor_Src.pipeline.processor import (
        apply_resource_budget, opcode_excluded)

    opts = copy.copy(apply_resource_budget(options, os.path.getsize(src)))
    ast_skipped = bool(rel and opcode_excluded(
        rel, getattr(opts, 'ast_exclude', ())))
    source = _source(src, opts, rel, ast_skipped)
    source_only = bool(getattr(opts, 'no_bytecode_obf', False) or
                       (rel and opcode_excluded(
                           rel, getattr(opts, 'source_only', ()))))
    target = normalize_target(getattr(opts, 'target_python', None))
    report = dict(target_python=target, source=src, output=dst,
                  source_only=source_only, ast_excluded=ast_skipped,
                  adapted_options=list(getattr(opts, '_py3x_adapted_options', ())),
                  loader=dict(kind=('source-only' if source_only else
                                    'native-marshal'),
                              requested=getattr(opts, 'loader_mode', 'cpickle'),
                              target_minor=target),
                  native=dict(committed=False, validation=None,
                              changed_indices=0, code_objects=0),
                  unsupported=[], status='native-py3x')
    require_migrated(opts, source_only=source_only)
    if not source_only:
        requested_loader = getattr(opts, 'loader_mode', 'cpickle')
        report['loader']['adapted'] = requested_loader != 'marshal'
        if requested_loader != 'marshal':
            report['adapted_options'].append(
                'loader_mode=%s=>native_marshal' % requested_loader)
    filename = (src if getattr(opts, 'filename_mode', 'mem') == 'keep'
                else '<mcp-py3x>')
    code = compile(source, filename, 'exec', 0, True)
    opcode_fixups = None
    if source_only:
        if getattr(opts, 'emit_pyc', False):
            _write_pyc(dst, code, len(source.encode('utf-8')),
                       opts.output_date)
        else:
            _write_source(dst, source, opts)
    else:
        config = getattr(opts, 'bytecode_hardening', {}) or {}
        seed = int(config.get('seed', 0) or 0)
        build_nonce = int(config.get('build_nonce', 0) or 0)
        if config.get('randomize_build'):
            seed ^= build_nonce or int.from_bytes(os.urandom(8), 'little')
        if _native_pool_requested(opts):
            code, report['native'] = shuffle_const_pool(
                code, random.Random(seed),
                ratio=config.get('ratio', 100),
                limit=config.get('constant_limit', 24),
                use_cache=config.get('analysis_cache', True),
                shuffle_locals=bool(config.get('shuffle')))
            report['native']['seed'] = seed
            applied = []
            if config.get('shuffle'):
                applied.append('shuffle=>constant_pool_index_permutation')
            if config.get('constants'):
                applied.append('constants=>constant_pool_index_permutation')
            if config.get('encoded_constants'):
                applied.append('encoded_constants=>constant_pool_index_permutation')
            if report['native'].get('name_pool', {}).get('committed'):
                applied.append('name_pool=>versioned_name_operand_permutation')
            if report['native'].get('local_pool', {}).get('committed'):
                applied.append('local_pool=>versioned_fast_local_operand_permutation')
            report['native']['implemented_features'] = list(applied)
            report['native']['adapted_options'] = applied
            report['adapted_options'].extend(applied)
        if getattr(opts, 'opcode_document', None) is not None:
            from MCP_Armor_Src.opcodes.package import validate_runtime_document
            validate_runtime_document(opts.opcode_document)
            code, opcode_fixups, opcode_report = remap_opcode_tree(
                code, opts.opcode_document)
            report['opcode_remap'] = opcode_report
            report['opcode_remap']['map_id'] = opts.opcode_document['map_id']
            report['opcode_remap']['abi'] = dict(
                opts.opcode_document['abi'])
            report['adapted_options'].append('opcode_file=>native_opcode_alias_map')
        loader_source = make_loader(
            code, target, opts, opcode_fixups=opcode_fixups)
        if getattr(opts, 'emit_pyc', False):
            loader_code = compile(loader_source, '<mcp-py3x-loader>',
                                  'exec', 0, True)
            _write_pyc(dst, loader_code,
                       len(loader_source.encode('utf-8')), opts.output_date)
        else:
            _write_source(dst, loader_source, opts)
    write_file(dst + '.compat.json',
               json.dumps(report, sort_keys=True, indent=2))
    return report
