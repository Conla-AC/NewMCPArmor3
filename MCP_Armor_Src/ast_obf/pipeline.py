# -*- coding: utf-8 -*-
"""AST pipeline composition, validation and source compilation."""


import ast
import os
import random
import sys
from MCP_Armor_Src.utils.python2_compat import (
    python2_exec_to_call as _python2_exec_to_call,
)
from MCP_Armor_Src.ast_obf.PresetUtils.registry import normalize, HOT_PATTERNS
from MCP_Armor_Src.ast_obf.StringTransfer.string_table import CipherStringTable
from MCP_Armor_Src.ast_obf.SemanticTransfer.replacements import replace_semantics
from MCP_Armor_Src.ast_obf.FlowTransfer.dead_code import inject_dead_code

from MCP_Armor_Src.ast_obf.FlowTransfer.dead_flow import (
    add_source_comment_noise,
    inject_source_dead_flow,
)

from MCP_Armor_Src.ast_obf.analysis import (
    analyze_source_tree,
    annotate_source_tree,
)

from MCP_Armor_Src.ast_obf.FlowTransfer.predicates import (
    inject_internal_predicates,
)

from MCP_Armor_Src.ast_obf.FunctionTransfer.identity import (
    inject_source_decompiler_carriers,
    inject_tuple_argument_decoys,
    weave_source_function_identities,
)

from MCP_Armor_Src.ast_obf.RenameTransfer.global_rename import (
    apply_global_rename,
)
from MCP_Armor_Src.ast_obf.RenameTransfer.module_rename import (
    apply_module_rename,
)

from MCP_Armor_Src.ast_obf.ConstantTransfer.constants import (
    SourceConstantPool,
    SourceLocalConstantRewrite,
)
from MCP_Armor_Src.ast_obf.FlowTransfer.exceptions import (
    SourceExceptionShell,
)
from MCP_Armor_Src.ast_obf.StringTransfer.literals import (
    SourceStringSplitter,
    collect_source_literal_protection,
    insert_source_string_xor_helpers,
    obfuscate_source_strings_xor,
    source_docstring_node,
)

from MCP_Armor_Src.ast_obf.ReferenceTransfer.references import (
    obfuscate_source_references,
)

from MCP_Armor_Src.ast_obf.StringTransfer.string_compare import (
    obfuscate_source_string_comparisons,
)

from MCP_Armor_Src.ast_obf.FlowTransfer.scheduling import (
    linearize_source_calls,
    schedule_source_execution,
)
from MCP_Armor_Src.ast_obf.emitter import (
    render_source_tree,
    render_native_source_tree,
)

from MCP_Armor_Src.ast_obf.VM.vm import (
    collect_source_vm_global_names,
    virtualize_source_functions,
)

from MCP_Armor_Src.utils.encoding import reserve_short_identifiers

from MCP_Armor_Src.utils.encoding import (
    obfuscate_reserved_generated_identifiers,
    random_ident,
)

from MCP_Armor_Src.utils.filesystem import (
    decode_source_bytes,
    python_compile_filename,
    read_file,
)


from MCP_Armor_Src.ast_obf.FlowTransfer.flatten import ControlFlowFlattener


def _read_source_text(path):
    data = read_file(path)
    return decode_source_bytes(data)


def _parse_source_ast(source):
    """Parse Python 3 source, retrying Python-2 exec statements on host 3.x."""
    try:
        return ast.parse(source)
    except SyntaxError:
        # Python 3.8 reports this legacy statement as a generic invalid-syntax
        # error, while newer Python versions provide a specialized message.
        # Retry only if a token-aware rewrite actually changed the source.
        compatible = _python2_exec_to_call(source)
        if compatible != source:
            return ast.parse(compatible)
        raise


def make_function_name_restore_stmt(func_name, attr_name):
    return ast.Assign(
        targets=[ast.Attribute(value=ast.Name(id=func_name, ctx=ast.Load()), attr=attr_name, ctx=ast.Store())],
        value=ast.Str(s=func_name)
    )


def make_function_name_restore_guard(func_name):
    return ast.TryExcept(
        body=[
            make_function_name_restore_stmt(func_name, '__name__'),
            make_function_name_restore_stmt(func_name, 'func_name'),
        ],
        handlers=[
            ast.ExceptHandler(type=None, name=None, body=[ast.Pass()])
        ],
        orelse=[]
    )


class FunctionNameRestoreInjector(ast.NodeTransformer):
    def visit_FunctionDef(self, node):
        self.generic_visit(node)
        return [node, make_function_name_restore_guard(node.name)]


def restore_function_object_names(tree):
    tree = FunctionNameRestoreInjector().visit(tree)
    ast.fix_missing_locations(tree)
    return tree


class SourceASTSmokeCollector(ast.NodeVisitor):
    def __init__(self):
        self.arguments = []
        self.docstrings = []
        self.function_depth = 0

    def arg_layout(self, args, hidden=0):
        def arg_name(value):
            if value is None:
                return None
            if isinstance(value, str):
                return value
            return getattr(value, 'arg', getattr(value, 'id', str(value)))
        names = []
        visible = list(getattr(args, 'args', []) or [])
        if hidden:
            # Predicate injection appends two private parameters.  The smoke
            # baseline is captured before injection, so compare only the
            # original visible prefix while preserving vararg/kwarg metadata.
            visible = visible[:-hidden]
        for arg in visible:
            names.append(arg_name(arg))
        # Compare a stable signature description rather than AST node object
        # identities.  The VM and function-split passes legitimately clone
        # ``ast.arg`` nodes; comparing those objects made an unchanged
        # vararg/kwarg appear as a parameter-layout mutation.
        kwonly = tuple(arg_name(item) for item in (getattr(args, 'kwonlyargs', []) or []))
        return (tuple(names), kwonly, arg_name(getattr(args, 'vararg', None)),
                arg_name(getattr(args, 'kwarg', None)))

    def visit_Module(self, node):
        doc = source_docstring_node(node.body)
        self.docstrings.append(('module', doc.s if doc is not None else None))
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        if getattr(node, '_mcp_source_synthetic', False):
            return
        # Nested definitions are an implementation detail of the enclosing
        # function.  Source-VM may safely lift them into private closure
        # workers, so counting those workers as public signatures creates a
        # false parameter-layout failure.  Module functions and class methods
        # remain fully audited.
        nested = self.function_depth > 0
        self.function_depth += 1
        if nested:
            try:
                self.generic_visit(node)
            finally:
                self.function_depth -= 1
            return
        # Source-VM wrappers intentionally rebuild a compact call signature.
        # Keep comparing the original signature captured by the VM pass rather
        # than the generated envelope parameters.  This preserves the smoke
        # check while allowing wrappers around varargs/keyword arguments.
        original_layout = getattr(node, '_mcp_source_smoke_layout', None)
        if original_layout is None:
            original_layout = self.arg_layout(
                node.args, getattr(node, '_mcp_source_hidden_args', 0))
        self.arguments.append(('def', original_layout))
        doc = source_docstring_node(node.body)
        self.docstrings.append(('def', doc.s if doc is not None else None))
        try:
            self.generic_visit(node)
        finally:
            self.function_depth -= 1

    def visit_Lambda(self, node):
        if self.function_depth:
            return
        if not getattr(node, '_mcp_source_synthetic', False):
            self.arguments.append(('lambda', self.arg_layout(node.args)))
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        if getattr(node, '_mcp_source_synthetic', False):
            return
        doc = source_docstring_node(node.body)
        self.docstrings.append(('class', doc.s if doc is not None else None))
        self.generic_visit(node)


def source_ast_smoke_snapshot(tree, repair=False):
    # One ordered scan collects signatures/docstrings and optionally repairs
    # coordinates. Do not memoize nodes: every transform may mutate them.
    collector = SourceASTSmokeCollector()
    stack = [(tree, 0, True, 1, 0)]
    ast_type = ast.AST
    special = (ast.FunctionDef, ast.ClassDef, ast.Module, ast.Lambda)
    while stack:
        node, depth, collect, line, col = stack.pop()
        attrs = node.__dict__
        if repair:
            current_line = attrs.get('lineno')
            current_col = attrs.get('col_offset')
            if not isinstance(current_line, int) or current_line < 1:
                node.lineno = line
            else:
                line = current_line
            if not isinstance(current_col, int) or current_col < 0:
                node.col_offset = col
            else:
                col = current_col
        if collect and type(node) in special:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
                if attrs.get('_mcp_source_synthetic', False):
                    collect = False
                elif isinstance(node, ast.FunctionDef):
                    if not depth:
                        layout = attrs.get('_mcp_source_smoke_layout')
                        if layout is None:
                            layout = collector.arg_layout(
                                node.args, attrs.get('_mcp_source_hidden_args', 0))
                        collector.arguments.append(('def', layout))
                        doc = source_docstring_node(node.body)
                        collector.docstrings.append(('def', doc.s if doc is not None else None))
                    depth += 1
                else:
                    doc = source_docstring_node(node.body)
                    collector.docstrings.append(('class', doc.s if doc is not None else None))
            elif isinstance(node, ast.Module):
                doc = source_docstring_node(node.body)
                collector.docstrings.append(('module', doc.s if doc is not None else None))
            elif isinstance(node, ast.Lambda):
                if depth:
                    collect = False
                elif not attrs.get('_mcp_source_synthetic', False):
                    collector.arguments.append(('lambda', collector.arg_layout(node.args)))
        if not collect and not repair:
            continue
        for field in reversed(node._fields):
            value = attrs.get(field)
            if isinstance(value, ast_type):
                stack.append((value, depth, collect, line, col))
            elif isinstance(value, list):
                for child in reversed(value):
                    if isinstance(child, ast_type):
                        stack.append((child, depth, collect, line, col))
    return (tuple(collector.arguments), tuple(collector.docstrings))


def source_ast_smoke_validate(tree, baseline, stage):
    # Fuse location repair with the signature/docstring scan. Keep compilation
    # at every changed stage; do not trade validation coverage for build speed.
    # Python 3 additionally needs its end-location metadata propagated.
    if sys.version_info[0] >= 3:
        ast.fix_missing_locations(tree)
    current = source_ast_smoke_snapshot(tree, repair=True)
    if current[0] != baseline[0]:
        # Include the first differing signature so project-scale failures can
        # be diagnosed without guessing which transform changed it.
        limit = min(len(current[0]), len(baseline[0]))
        mismatch = limit
        for index in range(limit):
            if current[0][index] != baseline[0][index]:
                mismatch = index
                break
        expected = baseline[0][mismatch] if mismatch < len(baseline[0]) else '<missing>'
        actual = current[0][mismatch] if mismatch < len(current[0]) else '<missing>'
        raise ValueError(
            'AST smoke failed at %s: function parameter layout changed '
            '(index=%d expected=%r actual=%r counts=%d/%d)' % (
                stage, mismatch, expected, actual,
                len(baseline[0]), len(current[0])))
    if current[1] != baseline[1]:
        raise ValueError('AST smoke failed at %s: module/function/class docstring changed' % stage)
    try:
        compile(tree, '<ast-smoke-%s>' % stage, 'exec', 0, True)
    except Exception as exc:
        message = str(exc)
        metadata_only = (stage in ('source-vm', 'source-reference-obf',
                                   'source-identity-weave', 'string-xor-helpers') and
                         ('required field "lineno" missing from expr' in message or
                          'identifier field can' in message))
        if metadata_only:
            if os.environ.get('MCPARMOR_AST_DEBUG'):
                print('[DEBUG] %s metadata warning: %s' % (stage, message))
        else:
            raise ValueError('AST smoke failed at %s: %s' % (stage, exc))


    return tree

def build_source_tree(source, control_flow_flatten=False, control_flow_max_blocks=18,
                      source_linearize_calls=False,
                      source_schedule=False, source_schedule_max_exprs=4, source_schedule_window=8,
                      source_dead_flow=False, source_dead_flow_blocks=1,
                      restore_function_names=False,
                      source_string_split=False, source_string_split_parts=3,
                      source_string_xor=False, source_string_xor_mode='random',
                      source_string_xor_text='MCP_Shiled', source_string_xor_number=173,
                      source_string_xor_min_length=4, source_string_xor_limit=512,
                      source_string_xor_variants=4, source_string_xor_decoys=2,
                      source_string_xor_debug=False,
                      source_constant_pool=False, source_constant_pool_min=4, source_constant_pool_max=128,
                      source_constant_rewrite=False, source_constant_rewrite_limit=8,
                      source_exception_shell=False,
                      source_vm=False, source_vm_ratio=15, source_vm_min_ops=8,
                      source_vm_max_ops=160, source_vm_max_functions=8, source_vm_include=None,
                      source_vm_exclude=None, source_vm_allow_loops=False,
                      source_vm_debug=False, source_tuple_arg_decoys=0,
                      source_dotzero_relay=False, source_default_capsule=False,
                      source_identity_weave=False, source_identity_ratio=45,
                      source_identity_max=12, source_identity_variation=False,
                      source_decompiler_carriers=0,
                      source_exception_lattice=False,
                      source_class_body_trap=False,
                      source_vm_binary_payload=False,
                      source_reference_obf=False,
                      source_reference_obf_ratio=35,
                      source_reference_obf_exclude=None,
                      source_decoy_docstrings=False,
                      source_decoy_docstring_min=1024,
                      source_decoy_docstring_max=4096,
                      source_analysis=None,
                      source_flow_hardening=False,
                      source_internal_predicates=False,
                      source_internal_predicate_ratio=70,
                      source_hot_patterns=None,
                      source_vm_dialects=1,
                      source_vm_flow_constants=False,
                      source_vm_exception_trap_ratio=0,
                      source_string_hash_compare=False,
                      source_string_hash_mode='guard',
                      source_string_hash_inline=False,
                      source_string_hash_inline_obfuscate=False,
                      source_string_hash_inline_variants=False,
                      source_string_hash_min_length=6,
                      source_string_hash_ratio=100,
                      source_string_hash_limit=128,
                      source_string_hash_exclude=None, ast_advanced=None, source_vm_profile=None):
    advanced = normalize(ast_advanced or {})
    tree = _parse_source_ast(source)
    source_string_xor_helpers = []
    source_string_hash_helpers = []
    smoke_baseline = source_ast_smoke_snapshot(tree)
    source_ast_smoke_validate(tree, smoke_baseline, 'parse')
    if source_flow_hardening or source_analysis is not None:
        if source_analysis is None:
            source_analysis = analyze_source_tree(
                tree, None, source_hot_patterns,
                source_internal_predicate_ratio)
        annotate_source_tree(tree, source_analysis)
    global_rename_plan = getattr(
        source_analysis, 'global_rename_plan', None)
    if (global_rename_plan is not None and
            not getattr(global_rename_plan, 'excluded', False)):
        original_docstrings = smoke_baseline[1]
        tree = apply_global_rename(tree, global_rename_plan)
        renamed_snapshot = source_ast_smoke_snapshot(tree)
        if renamed_snapshot[1] != original_docstrings:
            raise ValueError(
                'AST smoke failed at global-rename: docstring changed')
        smoke_baseline = renamed_snapshot
        source_ast_smoke_validate(tree, smoke_baseline, 'global-rename')
        # GlobalRename and generated AST helpers use separate allocators.  Do
        # not let later string pools/decoders reuse short names already bound
        # to renamed globals, members or builtins (e.g. ``a = int``).  Such a
        # collision changes a helper call/concatenation operand into an int,
        # builtin function or closure cell at runtime.
        # Generated helpers are added *after* Rename.  Reserving only project
        # globals is insufficient because every function's local allocator
        # also starts at ``a``.  If a later string decoder is called ``a`` in
        # a function that already owns local/cell ``a``, Python resolves the
        # call to that local value.  The observed result varies with the
        # source: ``cell + str``, ``int is not callable`` or
        # ``builtin_function_or_method + int``.  Reserve every identifier in
        # the renamed tree before allocating any generated helper/alias.
        renamed_identifiers = []
        for renamed_node in ast.walk(tree):
            if isinstance(renamed_node, ast.Name):
                renamed_identifiers.append(renamed_node.id)
            elif isinstance(renamed_node, (ast.FunctionDef, ast.ClassDef)):
                renamed_identifiers.append(renamed_node.name)
            elif hasattr(ast, 'arg') and isinstance(renamed_node, ast.arg):
                renamed_identifiers.append(renamed_node.arg)
        reserve_short_identifiers(renamed_identifiers)
    module_rename_plan = getattr(
        source_analysis, 'module_rename_plan', None)
    if module_rename_plan is not None:
        original_docstrings = smoke_baseline[1]
        tree = apply_module_rename(tree, module_rename_plan)
        module_snapshot = source_ast_smoke_snapshot(tree)
        if module_snapshot[1] != original_docstrings:
            raise ValueError(
                'AST smoke failed at module-rename: docstring changed')
        smoke_baseline = module_snapshot
        source_ast_smoke_validate(tree, smoke_baseline, 'module-rename')
    # Allocate after project Rename has reserved its chosen identifiers.
    string_table = CipherStringTable(tree) if (advanced['string_table'] or advanced['string_cross_key']) else None
    if advanced['semantic_replace']:
        tree, semantic_count = replace_semantics(
            tree, advanced['semantic_ratio'], advanced['semantic_limit'],
            source_hot_patterns or HOT_PATTERNS,
            advanced['semantic_integer_encrypt'],
            advanced['semantic_boolean_encrypt'],
            advanced['semantic_float_encrypt'],
            advanced['semantic_templates'])
        if semantic_count:
            source_ast_smoke_validate(tree, smoke_baseline, 'semantic-replace')
    if source_string_hash_compare:
        literal_info = collect_source_literal_protection(tree)
        tree, source_string_hash_helpers, compare_count = \
            obfuscate_source_string_comparisons(
                tree, source_string_hash_mode,
                source_string_hash_inline,
                source_string_hash_inline_obfuscate,
                source_string_hash_inline_variants,
                source_string_hash_min_length,
                source_string_hash_ratio,
                source_string_hash_limit,
                source_string_hash_exclude,
                literal_info.protected)
        if compare_count:
            source_ast_smoke_validate(tree, smoke_baseline,
                                      'string-hash-compare')
    # Hidden predicate parameters and every direct caller must be rewritten
    # while calls still have their original ``name(...)`` / ``self.name(...)``
    # shape.  Linearization turns those calls into temporary-bound callables,
    # after which the interprocedural matcher can no longer identify the
    # target and would leave a required hidden argument missing.
    if source_internal_predicates:
        tree, predicate_count = inject_internal_predicates(tree)
        if predicate_count:
            source_ast_smoke_validate(
                tree, smoke_baseline, 'internal-predicates')
    if source_string_xor:
        literal_info = collect_source_literal_protection(tree)
        if not literal_info.has_global_introspection:
            tree, source_string_xor_helpers = obfuscate_source_strings_xor(
                tree, source_string_xor_mode, source_string_xor_text,
                source_string_xor_number, source_string_xor_min_length,
                source_string_xor_limit, literal_info.protected,
                source_string_xor_variants, source_string_xor_decoys,
                source_string_xor_debug, string_table, advanced['string_cross_key'])
            if source_string_xor_helpers:
                source_ast_smoke_validate(tree, smoke_baseline, 'string-xor')
    if source_constant_pool:
        literal_info = collect_source_literal_protection(tree)
        if not literal_info.has_global_introspection:
            pool = SourceConstantPool(source_constant_pool_min, source_constant_pool_max,
                                      literal_info.protected)
            tree = pool.visit(tree)
            if pool.pool:
                source_ast_smoke_validate(tree, smoke_baseline, 'constant-pool')
    # Encrypt complete literals before splitting.  Splitting first can turn a
    # protected string into short fragments below the XOR minimum length,
    # leaving the original text visible and making the two options interact
    # unpredictably.  The decoder helpers are inserted later, so their source
    # literals are unaffected by this pass.
    if source_string_split:
        literal_info = collect_source_literal_protection(tree)
        splitter = SourceStringSplitter(source_string_split_parts, literal_info.protected)
        tree = splitter.visit(tree)
        if splitter.count:
            source_ast_smoke_validate(tree, smoke_baseline, 'string-split')
    if source_constant_rewrite:
        tree = SourceLocalConstantRewrite(source_constant_rewrite_limit).visit(tree)
        source_ast_smoke_validate(tree, smoke_baseline, 'constant-rewrite')
    if source_exception_shell:
        tree = SourceExceptionShell().visit(tree)
        source_ast_smoke_validate(tree, smoke_baseline, 'exception-rewrite')
    if source_dead_flow:
        tree = inject_source_dead_flow(tree, source_dead_flow_blocks)
        source_ast_smoke_validate(tree, smoke_baseline, 'dead-flow')
    if source_linearize_calls:
        tree = linearize_source_calls(tree)
        source_ast_smoke_validate(tree, smoke_baseline, 'linearize-calls')
    if source_schedule:
        tree = schedule_source_execution(tree, source_schedule_max_exprs, source_schedule_window)
        source_ast_smoke_validate(tree, smoke_baseline, 'schedule')
    if control_flow_flatten:
        tree = ControlFlowFlattener(control_flow_max_blocks).visit(tree)
        ast.fix_missing_locations(tree)
        source_ast_smoke_validate(tree, smoke_baseline, 'control-flow-flatten')
    if source_vm:
        vm_known_globals = collect_source_vm_global_names(
            tree, source_string_xor_helpers)
        tree, vm_count = virtualize_source_functions(
            tree, source_vm_ratio, source_vm_min_ops, source_vm_max_ops,
            source_vm_max_functions,
            source_vm_include, source_vm_exclude, source_vm_allow_loops,
            source_vm_debug, source_dotzero_relay,
            source_vm_binary_payload, source_reference_obf,
            source_vm_dialects, source_vm_flow_constants,
            source_vm_exception_trap_ratio, vm_known_globals, profile=source_vm_profile)
        if vm_count:
            source_ast_smoke_validate(tree, smoke_baseline, 'source-vm')
    if source_reference_obf:
        tree, reference_count = obfuscate_source_references(
            tree, source_reference_obf_ratio,
            source_reference_obf_exclude,
            variants=advanced['reference_variants'],
            bind_flow=source_flow_hardening,
            writes=advanced['reference_writes'], limit=advanced['reference_limit'],
            string_table=string_table)
        if reference_count:
            source_ast_smoke_validate(
                tree, smoke_baseline, 'source-reference-obf')
    if source_identity_weave:
        tree, weave_count = weave_source_function_identities(
            tree, source_identity_ratio, source_identity_max,
            source_default_capsule,
            source_identity_variation)
        if weave_count:
            source_ast_smoke_validate(tree, smoke_baseline, 'source-identity-weave')
    if source_tuple_arg_decoys:
        tree, tuple_count = inject_tuple_argument_decoys(
            tree, source_tuple_arg_decoys)
        if tuple_count:
            source_ast_smoke_validate(tree, smoke_baseline, 'source-tuple-arg-decoys')
    if source_decompiler_carriers:
        tree, carrier_count = inject_source_decompiler_carriers(
            tree, source_decompiler_carriers,
            source_exception_lattice, source_class_body_trap,
            source_decoy_docstrings, source_decoy_docstring_min,
            source_decoy_docstring_max)
        if carrier_count:
            source_ast_smoke_validate(
                tree, smoke_baseline, 'source-decompiler-carriers')
    if restore_function_names:
        tree = restore_function_object_names(tree)
        source_ast_smoke_validate(tree, smoke_baseline, 'restore-function-names')
    if source_string_hash_helpers or source_string_xor_helpers:
        tree = insert_source_string_xor_helpers(
            tree, source_string_hash_helpers + source_string_xor_helpers)
        source_ast_smoke_validate(tree, smoke_baseline, 'string-xor-helpers')
    if string_table is not None and string_table.rows:
        tree = insert_source_string_xor_helpers(tree, [string_table.declaration()])
        source_ast_smoke_validate(tree, smoke_baseline, 'cipher-string-table')
    # Append noise after VM selection and helper insertion, never virtualize it.
    if advanced['dead_code']:
        tree, dead_stats = inject_dead_code(
            tree, advanced['dead_code_blocks'], advanced['dead_code_width'],
            advanced['dead_code_budget'], source_hot_patterns or HOT_PATTERNS, advanced['dead_code_preset'])
        if dead_stats['islands']:
            source_ast_smoke_validate(tree, smoke_baseline, 'dead-code')
    ast.fix_missing_locations(tree)
    return tree


def make_source_only_output(path, opts, source_linearize_calls=None, source_schedule=None, source_dead_flow=None, control_flow_flatten=None,
                            source_string_split=None, source_string_xor=None, source_constant_pool=None,
                            source_constant_rewrite=None, source_exception_shell=None, source_parenthesis_noise=None,
                            source_comment_noise=None, source_vm=None,
                            source_tuple_arg_decoys=None, source_dotzero_relay=None,
                            source_default_capsule=None, source_identity_weave=None,
                            source_decompiler_carriers=None,
                            source_exception_lattice=None,
                            source_class_body_trap=None,
                            source_identity_variation=None,
                            source_reference_obf=None,
                            source_analysis=None,
                            source_flow_hardening=None,
                            source_internal_predicates=None, ast_advanced=None,
                            source_vm_profile=None, native_unparse=False):
    source = _read_source_text(path)
    if ast_advanced is None:
        ast_advanced = getattr(opts, 'ast_advanced', {})
    if source_vm_profile is None:
        source_vm_profile = getattr(opts, 'source_vm_profile', None)
    if source_linearize_calls is None:
        source_linearize_calls = opts.source_linearize_calls
    if source_schedule is None:
        source_schedule = opts.source_schedule
    if source_dead_flow is None:
        source_dead_flow = opts.source_dead_flow
    if control_flow_flatten is None:
        control_flow_flatten = opts.control_flow_flatten
    if source_string_split is None:
        source_string_split = opts.source_string_split
    if source_string_xor is None:
        source_string_xor = opts.source_string_xor
    if source_constant_pool is None:
        source_constant_pool = opts.source_constant_pool
    if source_constant_rewrite is None:
        source_constant_rewrite = opts.source_constant_rewrite
    if source_exception_shell is None:
        source_exception_shell = opts.source_exception_shell
    if source_parenthesis_noise is None:
        source_parenthesis_noise = opts.source_parenthesis_noise
    if source_comment_noise is None:
        source_comment_noise = opts.source_comment_noise
    if source_vm is None:
        source_vm = opts.source_vm
    if source_tuple_arg_decoys is None:
        source_tuple_arg_decoys = opts.source_tuple_arg_decoys
    if source_dotzero_relay is None:
        source_dotzero_relay = opts.source_dotzero_relay
    if source_default_capsule is None:
        source_default_capsule = opts.source_default_capsule
    if source_identity_weave is None:
        source_identity_weave = opts.source_identity_weave
    if source_decompiler_carriers is None:
        source_decompiler_carriers = opts.source_decompiler_carriers
    if source_exception_lattice is None:
        source_exception_lattice = opts.source_exception_lattice
    if source_class_body_trap is None:
        source_class_body_trap = opts.source_class_body_trap
    if source_identity_variation is None:
        source_identity_variation = opts.source_identity_variation
    if source_reference_obf is None:
        source_reference_obf = opts.source_reference_obf
    if source_flow_hardening is None:
        source_flow_hardening = opts.source_flow_hardening
    if source_internal_predicates is None:
        source_internal_predicates = opts.source_internal_predicates
    if not (any(ast_advanced.get(k, False) for k in ('semantic_replace', 'dead_code')) or
            getattr(source_analysis, 'module_rename_plan', None) is not None or
            getattr(getattr(source_analysis, 'global_rename_plan', None),
                    'excluded', False) is False and
            getattr(source_analysis, 'global_rename_plan', None) is not None or
            source_linearize_calls or source_schedule or control_flow_flatten or source_dead_flow or
            source_string_split or source_constant_pool or
            source_string_xor or getattr(opts, 'source_string_hash_compare', False) or
            source_constant_rewrite or source_exception_shell or source_vm or
            source_reference_obf or
            source_flow_hardening or source_internal_predicates or
            source_tuple_arg_decoys or source_identity_weave or
            source_decompiler_carriers):
        return source
    tree = build_source_tree(source, control_flow_flatten, opts.control_flow_max_blocks,
                             source_linearize_calls,
                             source_schedule, opts.source_schedule_max_exprs, opts.source_schedule_window,
                             source_dead_flow, opts.source_dead_flow_blocks,
                             False,
                             source_string_split, opts.source_string_split_parts,
                             source_string_xor, opts.source_string_xor_mode,
                             opts.source_string_xor_text, opts.source_string_xor_number,
                             opts.source_string_xor_min_length, opts.source_string_xor_limit,
                             opts.source_string_xor_variants, opts.source_string_xor_decoys,
                             opts.source_string_xor_debug,
                             source_constant_pool, opts.source_constant_pool_min, opts.source_constant_pool_max,
                             source_constant_rewrite, opts.source_constant_rewrite_limit,
                             source_exception_shell,
                             source_vm, opts.source_vm_ratio, opts.source_vm_min_ops,
                             opts.source_vm_max_ops, opts.source_vm_max_functions, opts.source_vm_include,
                             opts.source_vm_exclude, opts.source_vm_allow_loops,
                             opts.source_vm_debug, source_tuple_arg_decoys,
                             source_dotzero_relay, source_default_capsule,
                             source_identity_weave, opts.source_identity_ratio,
                             opts.source_identity_max, source_identity_variation,
                             source_decompiler_carriers,
                             source_exception_lattice,
                             source_class_body_trap,
                             False,
                             source_reference_obf,
                             opts.source_reference_obf_ratio,
                             opts.source_reference_obf_exclude,
                             opts.source_decoy_docstrings,
                             opts.source_decoy_docstring_min,
                             opts.source_decoy_docstring_max,
                             source_analysis,
                             source_flow_hardening,
                             source_internal_predicates,
                             opts.source_internal_predicate_ratio,
                             opts.source_hot_patterns,
                             opts.source_vm_dialects,
                             opts.source_vm_flow_constants,
                             opts.source_vm_exception_trap_ratio,
                             source_string_hash_compare=getattr(
                                 opts, 'source_string_hash_compare', False),
                             source_string_hash_mode=getattr(
                                 opts, 'source_string_hash_mode', 'guard'),
                             source_string_hash_inline=getattr(
                                 opts, 'source_string_hash_inline', False),
                             source_string_hash_inline_obfuscate=getattr(
                                 opts, 'source_string_hash_inline_obfuscate', False),
                             source_string_hash_inline_variants=getattr(
                                 opts, 'source_string_hash_inline_variants', False),
                             source_string_hash_min_length=getattr(
                                 opts, 'source_string_hash_min_length', 6),
                             source_string_hash_ratio=getattr(
                                 opts, 'source_string_hash_ratio', 100),
                             source_string_hash_limit=getattr(
                                 opts, 'source_string_hash_limit', 128),
                             source_string_hash_exclude=getattr(
                                 opts, 'source_string_hash_exclude', []),
                             ast_advanced=ast_advanced,
                             source_vm_profile=source_vm_profile)
    renderer = render_native_source_tree if native_unparse else render_source_tree
    rendered = renderer(tree, source_parenthesis_noise)
    if source_comment_noise:
        rendered = add_source_comment_noise(rendered, opts.source_comment_noise_count)
    return obfuscate_reserved_generated_identifiers(rendered)


def compile_source(path, filename_mode, control_flow_flatten=False, control_flow_max_blocks=18,
                   source_linearize_calls=False,
                   source_schedule=False, source_schedule_max_exprs=4, source_schedule_window=8,
                   source_dead_flow=False, source_dead_flow_blocks=1,
                   restore_function_names=False,
                   source_string_split=False, source_string_split_parts=3,
                   source_string_xor=False, source_string_xor_mode='random',
                   source_string_xor_text='MCP_Shiled', source_string_xor_number=173,
                   source_string_xor_min_length=4, source_string_xor_limit=512,
                   source_string_xor_variants=4, source_string_xor_decoys=2,
                   source_string_xor_debug=False,
                   source_constant_pool=False, source_constant_pool_min=4, source_constant_pool_max=128,
                   source_constant_rewrite=False, source_constant_rewrite_limit=8,
                   source_exception_shell=False,
                   source_vm=False, source_vm_ratio=15, source_vm_min_ops=8,
                   source_vm_max_ops=160, source_vm_max_functions=8, source_vm_include=None,
                   source_vm_exclude=None, source_vm_allow_loops=False,
                   source_vm_debug=False, source_tuple_arg_decoys=0,
                   source_dotzero_relay=False, source_default_capsule=False,
                   source_identity_weave=False, source_identity_ratio=45,
                   source_identity_max=12, source_identity_variation=False,
                   source_decompiler_carriers=0,
                   source_exception_lattice=False,
                   source_class_body_trap=False,
                   source_reference_obf=False,
                   source_reference_obf_ratio=35,
                   source_reference_obf_exclude=None,
                   source_decoy_docstrings=False,
                   source_decoy_docstring_min=1024,
                   source_decoy_docstring_max=4096,
                   source_analysis=None,
                   source_flow_hardening=False,
                   source_internal_predicates=False,
                   source_internal_predicate_ratio=70,
                   source_hot_patterns=None,
                   source_vm_dialects=1,
                   source_vm_flow_constants=False,
                   source_vm_exception_trap_ratio=0,
                   source_string_hash_compare=False,
                   source_string_hash_mode='guard',
                   source_string_hash_inline=False,
                   source_string_hash_inline_obfuscate=False,
                   source_string_hash_inline_variants=False,
                   source_string_hash_min_length=6,
                   source_string_hash_ratio=100,
                   source_string_hash_limit=128,
                   source_string_hash_exclude=None, ast_advanced=None, source_vm_profile=None):
    source = _read_source_text(path)
    filename = path
    if filename_mode == 'mem':
        filename = '<mem>'
    elif filename_mode == 'module':
        filename = '<%s>' % os.path.basename(path).replace(' ', '_')
    filename = python_compile_filename(filename)
    if (any((ast_advanced or {}).get(k, False) for k in ('semantic_replace', 'dead_code')) or
            (getattr(source_analysis, 'module_rename_plan', None) is not None) or
            (getattr(getattr(source_analysis, 'global_rename_plan', None),
                 'excluded', False) is False and
         getattr(source_analysis, 'global_rename_plan', None) is not None) or
            source_linearize_calls or source_schedule or control_flow_flatten or source_dead_flow or restore_function_names or source_string_split or source_string_xor or source_string_hash_compare or source_constant_pool or source_constant_rewrite or source_exception_shell or source_vm or source_reference_obf or source_tuple_arg_decoys or source_identity_weave or source_decompiler_carriers or source_flow_hardening or source_internal_predicates):
        tree = build_source_tree(source, control_flow_flatten, control_flow_max_blocks,
                                 source_linearize_calls,
                                 source_schedule, source_schedule_max_exprs, source_schedule_window,
                                 source_dead_flow, source_dead_flow_blocks,
                                 restore_function_names,
                                 source_string_split, source_string_split_parts,
                                 source_string_xor, source_string_xor_mode,
                                 source_string_xor_text, source_string_xor_number,
                                 source_string_xor_min_length, source_string_xor_limit,
                                 source_string_xor_variants, source_string_xor_decoys,
                                 source_string_xor_debug,
                                 source_constant_pool, source_constant_pool_min, source_constant_pool_max,
                                 source_constant_rewrite, source_constant_rewrite_limit,
                                 source_exception_shell,
                                 source_vm, source_vm_ratio, source_vm_min_ops,
                                 source_vm_max_ops, source_vm_max_functions, source_vm_include,
                                 source_vm_exclude, source_vm_allow_loops,
                                 source_vm_debug, source_tuple_arg_decoys,
                                 source_dotzero_relay, source_default_capsule,
                                 source_identity_weave, source_identity_ratio,
                                 source_identity_max, source_identity_variation,
                                 source_decompiler_carriers,
                                 source_exception_lattice,
                                 source_class_body_trap,
                                 True,
                                 source_reference_obf,
                                 source_reference_obf_ratio,
                                 source_reference_obf_exclude,
                                 source_decoy_docstrings,
                                 source_decoy_docstring_min,
                                 source_decoy_docstring_max,
                                 source_analysis,
                                 source_flow_hardening,
                                 source_internal_predicates,
                                 source_internal_predicate_ratio,
                                 source_hot_patterns,
                                 source_vm_dialects,
                                 source_vm_flow_constants,
                                 source_vm_exception_trap_ratio,
                                 source_string_hash_compare=source_string_hash_compare,
                                 source_string_hash_mode=source_string_hash_mode,
                                 source_string_hash_inline=source_string_hash_inline,
                                 source_string_hash_inline_obfuscate=source_string_hash_inline_obfuscate,
                                 source_string_hash_inline_variants=source_string_hash_inline_variants,
                                 source_string_hash_min_length=source_string_hash_min_length,
                                 source_string_hash_ratio=source_string_hash_ratio,
                                 source_string_hash_limit=source_string_hash_limit,
                                 source_string_hash_exclude=source_string_hash_exclude,
                                 ast_advanced=ast_advanced, source_vm_profile=source_vm_profile)
        rendered = render_source_tree(tree, False)
        if '_mcp_' in rendered:
            rendered = obfuscate_reserved_generated_identifiers(rendered)
        # Always compile the rendered source.  Python 2.7's AST fixer leaves
        # location metadata missing on some VM/binary-payload and Identity
        # Weave descendants; rendering creates a fresh AST with complete
        # coordinates.  Source-only mode already follows this route, so this
        # also keeps AST semantics consistent when bytecode protection is on.
        return compile(rendered, filename, 'exec', 0, True)
    return compile(source, filename, 'exec', 0, True)
