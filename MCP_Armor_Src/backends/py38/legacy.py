# -*- coding: utf-8 -*-
"""Verified adapters for append-only metadata and index/local-slot transforms."""
import hashlib
import random
import types
import opcode
from MCP_Armor_Src.backends.py38.codeobjects import replace_code, require_py38
from MCP_Armor_Src.backends.py38.wordcode import decode, assemble, emit, validate, TERMINAL, UNCONDITIONAL
from MCP_Armor_Src.backends.py38.transforms import insert_split_gates
from MCP_Armor_Src.backends.py38.metadata import uses_reflection

MIGRATED_OPTIONS = (
    'const_noise', 'tail_noise', 'ghost_names', 'const_swamp', 'root_const_swamp',
    'const_ref_chains', 'bytecode_const_salts', 'bytecode_name_chaff', 'bytecode_stack_pad',
    'metadata_poison', 'metadata_binary', 'metadata_name_poison', 'index_pool_shuffle',
    'index_pool_mirrors', 'slot_mirage', 'bytecode_delayed_const_access',
    'bytecode_extended_arg_prefix', 'fake_code_objects', 'taunt_inner_consts',
    'adaptive_strength', 'bytecode_lnotab_noise', 'bytecode_split_gates',
    'split_adaptive', 'loop_shadow_gates')


def _get(options, key, default=0):
    return getattr(options, key, default)


def _force_shuffle(indices, rng):
    positions = list(indices)
    rng.shuffle(positions)
    if len(indices) > 1 and positions == indices:
        positions = positions[1:] + positions[:1]
    return dict(zip(indices, positions))


def transform_legacy(code, options, reports=None):
    require_py38()
    reports = [] if reports is None else reports
    tree_reflection = uses_reflection(code)
    seed = int(_get(options, 'bytecode_strategy_seed'))
    settings = _get(options, 'bytecode_hardening', {})
    max_bytes = settings.get('max_code_bytes', 60000)
    growth = settings.get('growth_percent', 300)
    added = settings.get('max_added_bytes', 4096)
    def walk(original, path):
        values = [walk(value, path + (i,)) if isinstance(value, types.CodeType) else value
                  for i, value in enumerate(original.co_consts)]
        original = replace_code(original, co_consts=tuple(values))
        report = dict(name=original.co_name, path=list(path), committed=False, skip=None,
                      tail_rows=0, fake_code_objects=0, pool_tables=0, delayed_constants=0,
                      extended_arg_prefixes=0, slot_permutation=0, metadata_changed=False,
                      split_gates=0, split_invalid_units=0, split_nops=0,
                      loop_shadow_gates=0, split_interval=max(1,int(_get(options,'bytecode_split_interval',18) or 18)))
        reports.append(report)
        token = hashlib.sha256(original.co_code + repr((path, seed)).encode('ascii')).hexdigest()[:12]
        rng = random.Random(int(token, 16))
        scale = 1 + min(max(0, int(_get(options, 'adaptive_max_scale', 4)) - 1),
                        len(original.co_code) // 4096 + min(len(path), 2)) if _get(options, 'adaptive_strength') else 1
        consts, names, locals_ = list(original.co_consts), list(original.co_names), list(original.co_varnames)
        marker = str(_get(options, 'taunt_text', 'MCPArmor'))
        def noise(count, family):
            for index in range(min(4096, max(0, int(count)))):
                consts.append((family, marker, token, index, rng.randrange(0x7fffffff)))
        noise(int(_get(options, 'const_noise')) * scale, 'constant')
        noise(int(_get(options, 'const_swamp')) * scale + (int(_get(options, 'root_const_swamp')) if not path else 0), 'swamp')
        noise(int(_get(options, 'bytecode_const_salts')) * scale, 'salt')
        noise(int(_get(options, 'taunt_inner_consts')), 'watermark')
        chain = None
        for index in range(min(128, int(_get(options, 'const_ref_chains')) * scale)):
            chain = ('reference', index, chain, token)
            consts.append(chain)
        for index in range(min(1024, int(_get(options, 'ghost_names')) * scale + int(_get(options, 'bytecode_name_chaff')) * scale)):
            names.append('MCPArmor_%s_%d' % (token, index))
        for index in range(min(128, int(_get(options, 'fake_code_objects')) * scale)):
            template = compile('None', '<mcp38-decoy>', 'eval', 0, True)
            consts.append(replace_code(template, co_name='decoy_%s_%d' % (token, index)))
            report['fake_code_objects'] += 1
        try:
            rows = decode(original.co_code)
            # Mirrors are append-only; arbitrary object constants keep identity.
            for index in range(min(1024, int(_get(options, 'index_pool_mirrors')))):
                consts.append(consts[1 + index % (len(consts) - 1)] if len(consts) > 1 else ('mirror', index))
                names.append(names[index % len(names)] if names else 'mirror_%d' % index)
            if _get(options, 'bytecode_delayed_const_access'):
                output = []
                for row in rows:
                    if (row.name == 'LOAD_CONST' and row.argument != 0 and
                            report['delayed_constants'] < int(_get(options, 'bytecode_delayed_const_limit', 3)) and
                            not isinstance(consts[row.argument], types.CodeType)):
                        value = consts[row.argument]
                        index = len(consts)
                        position = rng.randrange(4)
                        arena = [None, rng.randrange(65536), None, rng.randrange(65536)]
                        arena[position] = value
                        consts.extend((tuple(arena), position))
                        output.extend((emit('LOAD_CONST', index, label=row.label), emit('LOAD_CONST', index + 1), emit('BINARY_SUBSCR')))
                        report['delayed_constants'] += 1
                    else:
                        output.append(row)
                rows = output
            protected = (original.co_argcount + original.co_kwonlyargcount +
                         bool(original.co_flags & 4) + bool(original.co_flags & 8))
            if not original.co_cellvars and not original.co_freevars and not tree_reflection:
                indices = list(range(protected, len(locals_)))
                if _get(options, 'slot_mirage'):
                    for index in range(min(64, int(_get(options, 'slot_mirage_limit', 8)))):
                        locals_.append('slot_%s_%d' % (token, index))
                    indices = list(range(protected, len(locals_)))
                if _get(options, 'slot_mirage') or _get(options, 'index_pool_shuffle'):
                    mapping = _force_shuffle(indices, rng)
                    previous = list(locals_)
                    for old, new in mapping.items():
                        locals_[new] = previous[old]
                    for row in rows:
                        if row.opcode in opcode.haslocal and row.argument in mapping:
                            row.argument = mapping[row.argument]
                    report['slot_permutation'] = sum(old != new for old, new in mapping.items())
            elif _get(options, 'slot_mirage') or _get(options, 'index_pool_shuffle'):
                report['slot_fence'] = 'closure-or-reflection'
            if _get(options, 'index_pool_shuffle'):
                for table, operations, start in ((consts, opcode.hasconst, 1), (names, opcode.hasname, 0)):
                    mapping = _force_shuffle(list(range(start, len(table))), rng)
                    previous = list(table)
                    for old, new in mapping.items():
                        table[new] = previous[old]
                    for row in rows:
                        if row.opcode in operations:
                            row.argument = mapping.get(row.argument, row.argument)
                    report['pool_tables'] += 1
            if _get(options, 'bytecode_extended_arg_prefix'):
                interval = max(1, int(_get(options, 'bytecode_extended_arg_interval', 11)))
                for index, row in enumerate(rows):
                    if (index % interval == 0 and row.opcode >= opcode.HAVE_ARGUMENT and
                            row.argument <= 0xffffff and report['extended_arg_prefixes'] < int(_get(options, 'bytecode_extended_arg_limit', 6))):
                        row.prefixes = 1
                        report['extended_arg_prefixes'] += 1
            if _get(options, 'tail_noise'):
                if rows and rows[-1].name in TERMINAL | UNCONDITIONAL:
                    index = len(consts)
                    consts.append(None)
                    for _ in range(min(256, int(_get(options, 'tail_noise')) * scale)):
                        rows.extend((emit('NOP'), emit('LOAD_CONST', index), emit('POP_TOP')))
                        report['tail_rows'] += 1
                    rows.extend((emit('LOAD_CONST', index), emit('RETURN_VALUE')))
                else:
                    report['tail_fence'] = 'terminal-required'
            if _get(options, 'bytecode_split_gates'):
                if _get(options, 'taunt_text') and not consts:
                    consts.append(None)
                rows, split_stats = insert_split_gates(
                    rows,
                    interval=_get(options, 'bytecode_split_interval', 18),
                    bad_units=_get(options, 'bytecode_split_bad_units', 2),
                    nop_bloat=_get(options, 'bytecode_split_nop_bloat', 2),
                    taunt_text=_get(options, 'taunt_text'),
                    adaptive=bool(_get(options, 'split_adaptive')),
                    shadow_loops=bool(_get(options, 'loop_shadow_gates')),
                    shadow_allowed=(len(path) > 0 and original.co_name != '<module>' and
                                    not original.co_freevars and not original.co_cellvars),
                    taunt_const_index=0,
                    rng=rng)
                report.update(split_stats)
            elif _get(options, 'split_adaptive'):
                report['split_adaptive_fence']='requires bytecode_split_gates'
            elif _get(options, 'loop_shadow_gates'):
                report['loop_shadow_fence']='requires bytecode_split_gates'
            binary = assemble(rows)
            if len(binary) > max_bytes or len(binary) - len(original.co_code) > min(added, len(original.co_code) * growth // 100):
                report['skip'] = 'legacy-growth-budget'
                return original
            fields = dict(co_code=binary, co_consts=tuple(consts), co_names=tuple(names),
                          co_varnames=tuple(locals_), co_nlocals=len(locals_),
                          co_stacksize=original.co_stacksize + 2 + max(0, min(4096, int(_get(options, 'bytecode_stack_pad')))))
            if binary != original.co_code:
                fields['co_lnotab'] = b''
            elif _get(options, 'bytecode_lnotab_noise'):
                fields['co_lnotab'] = original.co_lnotab + b'\x00\x00' * min(512, int(_get(options, 'bytecode_lnotab_noise')))
            if binary!=original.co_code and _get(options,'bytecode_lnotab_noise'):
                fields['co_lnotab']=fields.get('co_lnotab',b'')+b'\x00\x00'*min(512,int(_get(options,'bytecode_lnotab_noise')))
            if _get(options, 'metadata_poison') and not tree_reflection:
                fields.update(co_filename='<mcp38-%s>' % token, co_firstlineno=1, co_lnotab=b'')
                if _get(options, 'metadata_name_poison') and original.co_name != '<module>':
                    fields['co_name'] = 'code_%s' % token
                if _get(options, 'metadata_binary'):
                    fields['co_filename'] += ''.join(chr(rng.randrange(0x100, 0x200)) for _ in range(8))
                report['metadata_changed'] = True
            candidate = replace_code(original, **fields)
            checked = validate(candidate,allow_unreachable_invalid=(
                settings.get('invalid',False) or report['split_invalid_units'] > 0))
            if not checked['valid']:
                report['skip'] = 'legacy-validation:' + checked.get('error', '')
                return original
            report.update(committed=(candidate.co_code != original.co_code or candidate.co_consts != original.co_consts or
                                     candidate.co_names != original.co_names or candidate.co_filename != original.co_filename or
                                     candidate.co_stacksize != original.co_stacksize), added_bytes=len(binary) - len(original.co_code))
            return candidate
        except (ValueError, KeyError, TypeError, IndexError) as error:
            report['skip'] = 'legacy:' + type(error).__name__ + ':' + str(error)
            return original
    return walk(code, ())
