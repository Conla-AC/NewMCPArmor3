# -*- coding: utf-8 -*-
"""One-file target pipeline; folder controller keeps its existing project ABI."""
import copy
import json
import os
from MCP_Armor_Src.backends.py38.codeobjects import require_py38
from MCP_Armor_Src.backends.py38.hardening import harden
from MCP_Armor_Src.backends.py38.adapters import apply_legacy_adapters
from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
from MCP_Armor_Src.backends.py38.loader import make_loader
from MCP_Armor_Src.backends.py38.legacy import transform_legacy
from MCP_Armor_Src.backends.py38.migration import require_migrated
from MCP_Armor_Src.ast_obf.pipeline import make_source_only_output
from MCP_Armor_Src.utils.filesystem import write_file


def obfuscate_file(src, dst, options, rel=None):
    require_py38()
    from MCP_Armor_Src.pipeline.processor import apply_resource_budget, opcode_excluded, write_obfuscated_artifact
    from MCP_Armor_Src.utils.branding import add_mcp_shiled_header
    opts = apply_resource_budget(options, os.path.getsize(src))
    opts = copy.copy(opts)
    ast_skipped = bool(rel and opcode_excluded(rel, getattr(opts, 'ast_exclude', ())))
    if ast_skipped:
        with open(src, 'r', encoding='utf-8-sig') as stream:
            source = stream.read()
    else:
        analysis=getattr(opts,'source_project_analyses',{}).get(os.path.abspath(src))
        if getattr(opts,'source_global_rename',False) and analysis is None:
            from MCP_Armor_Src.pipeline.processor import prepare_single_global_rename
            prepare_single_global_rename(src,opts)
            analysis=getattr(opts,'source_project_analyses',{}).get(os.path.abspath(src))
        source = make_source_only_output(src, opts, source_analysis=analysis, ast_advanced=getattr(opts, 'ast_advanced', {}))
    source_only = bool(getattr(opts, 'no_bytecode_obf', False) or
                       rel and opcode_excluded(rel, getattr(opts, 'source_only', ())))
    reports = []
    legacy_reports=[]
    legacy_adapters=[]
    loader_adapters=[]
    native_settings = copy.deepcopy(getattr(opts, 'bytecode_hardening', {}))
    if not source_only:
        loader_adapters = apply_loader_adapters(opts, native_settings)
        require_migrated(opts)
    if source_only:
        result = source
    else:
        filename = src if opts.filename_mode == 'keep' else '<mem>'
        code = compile(source, filename, 'exec', 0, True)
        legacy_reports=[]
        legacy_adapters = apply_legacy_adapters(opts, native_settings)
        # Advanced templates own first access to original CFG/windows. Slot
        # permutations and redundant prefixes run last, so they remain present
        # instead of being normalized away by a later decoder/rewriter.
        code = harden(code, native_settings, reports)
        code=transform_legacy(code,opts,legacy_reports)
        result = make_loader(code, opts)
    # Make capability/fallback evidence available next to each final artifact.
    # No report means "all requested passes succeeded"; remaining per-feature
    # migration is recorded explicitly rather than silently reusing py27.
    report = dict(target_python='3.8.x', source=src, output=dst, source_only=source_only,
                  ast_excluded=ast_skipped, lazy_capsules=getattr(opts,'_py38_capsule_report',None), legacy=legacy_reports, native=reports, legacy_adapters=legacy_adapters, loader_adapters=loader_adapters, status='target-backend-integration')
    write_obfuscated_artifact(dst, add_mcp_shiled_header(result, opts.header_mode, opts.output_date), opts)
    write_file(dst + '.compat.json', json.dumps(report, sort_keys=True, indent=2))
    from MCP_Armor_Src.bytecode_obf.SemanticIR.reporting import write_report
    write_report(dst, src, '3.8.x', opts, reports)
