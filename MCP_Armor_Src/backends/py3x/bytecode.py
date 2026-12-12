# -*- coding: utf-8 -*-
"""Length-preserving code-object passes for CPython 3.11, 3.12 and 3.13.

This backend never imports Python 2.7 or Python 3.8 opcode tables.  Its first
native pass permutes equal-width constant-pool indexes and rewrites only the
corresponding operands. Instruction offsets, inline caches, jumps, exception
tables and line tables therefore remain byte-for-byte layout compatible.
"""
import opcode
import types
import dis
import sys


def _argument_width(index):
    return max(1, (int(index).bit_length() + 7) // 8)


def _pool_permutation(count, rng, ratio=100, limit=0, start_index=0):
    ratio = max(0, min(100, int(ratio)))
    limit = max(0, int(limit))
    if ratio <= 0 or limit <= 0:
        return {}
    groups = {}
    for index in range(start_index, count):
        groups.setdefault(_argument_width(index), []).append(index)
    result = {}
    for indices in groups.values():
        if len(indices) < 2:
            continue
        candidates = [index for index in indices
                      if rng.randrange(100) < ratio]
        if len(candidates) < 2 and ratio:
            candidates = list(indices[:2])
        remaining = limit - len(result)
        if remaining < 2:
            break
        if len(candidates) > remaining:
            candidates = rng.sample(candidates, remaining)
        if len(candidates) < 2:
            continue
        shuffled = list(candidates)
        rng.shuffle(shuffled)
        if shuffled == candidates:
            shuffled = shuffled[1:] + shuffled[:1]
        result.update(zip(candidates, shuffled))
    return result


def _rewrite_const_operands(code, permutation):
    """Return same-length code bytes with const-bearing operands remapped."""
    raw = bytearray(code)
    extended = []
    offset = 0
    ext_opcode = opcode.opmap.get('EXTENDED_ARG')
    has_argument = opcode.HAVE_ARGUMENT
    has_const = frozenset(opcode.hasconst)
    while offset < len(raw):
        operation = raw[offset]
        if operation == ext_opcode:
            extended.append(offset)
            offset += 2
            if offset >= len(raw):
                raise ValueError('trailing EXTENDED_ARG in CPython code')
            continue
        if operation in has_const:
            if operation < has_argument:
                raise ValueError('constant-table opcode has no operand')
            argument = 0
            for prefix in extended:
                argument = (argument << 8) | raw[prefix + 1]
            argument = (argument << 8) | raw[offset + 1]
            replacement = permutation.get(argument, argument)
            width = len(extended) + 1
            if replacement >= (1 << (8 * width)):
                raise ValueError('constant remap changes EXTENDED_ARG width')
            if replacement != argument:
                for index, prefix in enumerate(extended):
                    shift = 8 * (len(extended) - index)
                    raw[prefix + 1] = (replacement >> shift) & 255
                raw[offset + 1] = replacement & 255
        offset += 2
        extended = []
    if extended:
        raise ValueError('unterminated EXTENDED_ARG chain')
    return bytes(raw)


def _name_operand_shift(name, version):
    if name == 'LOAD_GLOBAL':
        # The low bit selects whether the interpreter pushes a NULL call slot.
        return 1
    if version >= (3, 12) and name == 'LOAD_ATTR':
        # CPython 3.12+ reserves the low bit for method-call specialization.
        return 1
    if version >= (3, 12) and name == 'LOAD_SUPER_ATTR':
        return 2
    return 0


def _extended_operand_width(raw, offset):
    ext_opcode = opcode.opmap.get('EXTENDED_ARG')
    width = 1
    cursor = offset - 2
    while cursor >= 0 and raw[cursor] == ext_opcode:
        width += 1
        cursor -= 2
    return width


def _write_instruction_argument(raw, offset, argument):
    width = _extended_operand_width(raw, offset)
    if argument < 0 or argument >= (1 << (8 * width)):
        raise ValueError('native bytecode rewrite changes EXTENDED_ARG width')
    for index in range(width):
        byte_shift = 8 * (width - index - 1)
        instruction_offset = offset - 2 * (width - index - 1)
        raw[instruction_offset + 1] = (argument >> byte_shift) & 255


def shuffle_name_pool(code, rng, ratio=100, limit=24):
    """Permute directly indexed co_names with per-opcode flag preservation.

    Only the common direct-index forms and the versioned LOAD_GLOBAL/LOAD_ATTR
    flag encodings are admitted. Any new opcode family fails closed for that
    code object rather than risking an incorrect global or attribute lookup.
    """
    version = sys.version_info[:2]
    has_name = frozenset(opcode.hasname)
    direct = frozenset((
        'STORE_NAME', 'DELETE_NAME', 'STORE_ATTR', 'DELETE_ATTR',
        'STORE_GLOBAL', 'DELETE_GLOBAL', 'LOAD_NAME', 'IMPORT_NAME',
        'IMPORT_FROM', 'LOAD_GLOBAL', 'LOAD_ATTR', 'LOAD_METHOD',
        'LOAD_SUPER_ATTR', 'LOAD_FROM_DICT_OR_GLOBALS'))
    report = dict(committed=False, changed_indices=0, changed_instructions=0,
                  skip=None)
    if len(code.co_names) < 2 or int(ratio) <= 0 or int(limit) < 2:
        return code, report
    raw = bytearray(code.co_code)
    references = {}
    patches = []
    try:
        for instruction in dis.get_instructions(code, show_caches=True):
            if instruction.opcode not in has_name:
                continue
            if (instruction.opname not in direct or
                    not isinstance(instruction.argval, str) or
                    instruction.arg is None):
                report['skip'] = 'unsupported-name-opcode:' + instruction.opname
                return code, report
            shift = _name_operand_shift(instruction.opname, version)
            flags = instruction.arg & ((1 << shift) - 1)
            index = instruction.arg >> shift
            if (index >= len(code.co_names) or
                    code.co_names[index] != instruction.argval):
                report['skip'] = 'name-operand-validation:' + instruction.opname
                return code, report
            width = _extended_operand_width(raw, instruction.offset)
            references.setdefault(index, []).append((width, shift, flags))
            patches.append((instruction.offset, index, shift, flags))
    except (ValueError, IndexError, TypeError) as error:
        report['skip'] = 'name-disassembly:' + type(error).__name__
        return code, report

    groups = {}
    for index, rows in references.items():
        signature = tuple(sorted(rows))
        groups.setdefault(signature, []).append(index)
    permutation = {}
    ratio = max(0, min(100, int(ratio)))
    remaining = max(0, int(limit))
    for signature in sorted(groups, key=repr):
        indices = sorted(groups[signature])
        if not signature or len(indices) < 2 or remaining < 2:
            continue
        selected = [index for index in indices
                    if rng.randrange(100) < ratio]
        if len(selected) < 2 and ratio:
            selected = indices[:2]
        if len(selected) > remaining:
            selected = rng.sample(selected, remaining)
        if len(selected) < 2:
            continue
        shuffled = list(selected)
        rng.shuffle(shuffled)
        if shuffled == selected:
            shuffled = shuffled[1:] + shuffled[:1]
        permutation.update(zip(selected, shuffled))
        remaining -= len(selected)

    if not permutation:
        return code, report
    names = list(code.co_names)
    for old, new in permutation.items():
        names[new] = code.co_names[old]
    for offset, old, shift, flags in patches:
        new = permutation.get(old, old)
        if new != old:
            _write_instruction_argument(raw, offset, (new << shift) | flags)
            report['changed_instructions'] += 1
    transformed = code.replace(co_code=bytes(raw), co_names=tuple(names))
    for instruction in dis.get_instructions(transformed, show_caches=True):
        if instruction.opcode in has_name:
            if (not isinstance(instruction.argval, str) or
                    instruction.arg is None or
                    instruction.argval not in transformed.co_names):
                raise ValueError('native name index invalid after permutation')
    report.update(committed=bool(report['changed_instructions']),
                  changed_indices=sum(old != new for old, new in permutation.items()),
                  validation='versioned-name-operand-flags-and-layout')
    return transformed, report


def _validate_const_operands(code):
    has_const = frozenset(opcode.hasconst)
    for instruction in dis.get_instructions(code, show_caches=True):
        if instruction.opcode in has_const:
            if instruction.arg is None or not (0 <= instruction.arg <
                                                len(code.co_consts)):
                raise ValueError('constant index out of range after permutation')


def shuffle_local_pool(code, rng, ratio=100, limit=24):
    """Permute non-argument fast-local slots without changing code layout.

    CPython 3.11+ stores ordinary local indexes in one or more bytecode
    operands. 3.13 also packs pairs of local indexes into the high/low
    nibbles of LOAD_FAST_LOAD_FAST and its STORE_* counterparts. The pass
    understands those layouts, preserves operand width, and fails closed on
    unknown local opcodes or closure/reflection-sensitive frames.
    """
    version = sys.version_info[:2]
    report = dict(committed=False, changed_indices=0,
                  changed_instructions=0, skip=None, validation=None)
    if version not in ((3, 11), (3, 12), (3, 13)):
        report['skip'] = 'unsupported-runtime'
        return code, report
    if not isinstance(code, types.CodeType):
        raise TypeError('expected CodeType')
    if code.co_cellvars or code.co_freevars:
        report['skip'] = 'closure-layout'
        return code, report
    if any(name in code.co_names for name in
           ('locals', 'vars', 'eval', 'exec', '_getframe',
            'currentframe', 'f_locals')):
        report['skip'] = 'reflection-sensitive'
        return code, report
    if int(ratio) <= 0 or int(limit) < 2:
        report['skip'] = 'disabled-or-below-limit'
        return code, report

    varnames = code.co_varnames
    argument_count = (code.co_argcount + code.co_kwonlyargcount +
                      bool(code.co_flags & 0x04) +
                      bool(code.co_flags & 0x08))
    if argument_count > len(varnames) or len(varnames) != code.co_nlocals:
        report['skip'] = 'local-layout-mismatch'
        return code, report
    if len(varnames) - argument_count < 2:
        return code, report

    single_ops = frozenset((
        'LOAD_FAST', 'STORE_FAST', 'DELETE_FAST', 'LOAD_FAST_CHECK',
        'LOAD_FAST_AND_CLEAR', 'STORE_FAST_MAYBE_NULL'))
    paired_ops = frozenset((
        'LOAD_FAST_LOAD_FAST', 'STORE_FAST_LOAD_FAST',
        'STORE_FAST_STORE_FAST')) if version >= (3, 13) else frozenset()
    local_opcodes = frozenset(opcode.haslocal)
    extended_arg = opcode.opmap.get('EXTENDED_ARG')
    raw = bytearray(code.co_code)
    references = []
    if len(raw) % 2:
        report['skip'] = 'odd-wordcode-length'
        return code, report
    extended_value = 0
    extended_count = 0
    for offset in range(0, len(raw), 2):
        operation = raw[offset]
        argument = raw[offset + 1]
        if operation == extended_arg:
            extended_value = (extended_value << 8) | argument
            extended_count += 1
            continue
        if operation in local_opcodes:
            name = opcode.opname[operation]
            if name in single_ops:
                index = (extended_value << 8) | argument
                if not 0 <= index < len(varnames):
                    report['skip'] = 'local-index-out-of-range:' + name
                    return code, report
                references.append((name, offset, (index,),
                                   extended_count + 1))
            elif name in paired_ops:
                if extended_count:
                    report['skip'] = 'packed-local-has-extended-arg:' + name
                    return code, report
                indices = ((argument >> 4) & 15, argument & 15)
                if any(index >= len(varnames) for index in indices):
                    report['skip'] = 'packed-local-index-out-of-range:' + name
                    return code, report
                references.append((name, offset, indices, 1))
            else:
                report['skip'] = 'unsupported-local-opcode:' + name
                return code, report
        extended_value = 0
        extended_count = 0

    # A packed 3.13 pair can encode only slots 0..15. Keep that property, as
    # well as EXTENDED_ARG width, by forming independent permutation groups.
    groups = {}
    for index in range(argument_count, len(varnames)):
        key = (_argument_width(index), index < 16)
        groups.setdefault(key, []).append(index)
    permutation = {}
    ratio = max(0, min(100, int(ratio)))
    remaining = max(0, int(limit))
    for key in sorted(groups):
        indices = groups[key]
        if len(indices) < 2 or remaining < 2:
            continue
        selected = [index for index in indices
                    if rng.randrange(100) < ratio]
        if len(selected) < 2 and ratio:
            selected = list(indices[:2])
        if len(selected) > remaining:
            selected = rng.sample(selected, remaining)
        if len(selected) < 2:
            continue
        shuffled = list(selected)
        rng.shuffle(shuffled)
        if shuffled == selected:
            shuffled = shuffled[1:] + shuffled[:1]
        permutation.update(zip(selected, shuffled))
        remaining -= len(selected)

    changed = {old: new for old, new in permutation.items()
               if old != new}
    if not changed:
        report['skip'] = 'no-permutation'
        return code, report

    changed_instructions = 0
    for opname, offset, indices, _width in references:
        if opname in paired_ops:
            first, second = indices
            new_argument = ((permutation.get(first, first) << 4) |
                            permutation.get(second, second))
            raw[offset + 1] = new_argument
            changed_instructions += int(
                permutation.get(first, first) != first or
                permutation.get(second, second) != second)
        else:
            index = indices[0]
            _write_instruction_argument(
                raw, offset, permutation.get(index, index))
            changed_instructions += int(
                permutation.get(index, index) != index)

    names = list(varnames)
    for old, new in permutation.items():
        names[new] = varnames[old]
    # The only code-byte writes above target the operand bytes of recognized
    # local opcodes; opcode bytes, instruction offsets and all tables stay
    # fixed. Verify every remapped operand still names its original local.
    for _name, _offset, indices, _width in references:
        if any(names[permutation.get(index, index)] != varnames[index]
               for index in indices):
            report['skip'] = 'local-pool-validation'
            return code, report
    if len(raw) != len(code.co_code):
        report['skip'] = 'local-pool-validation'
        return code, report
    transformed = code.replace(co_code=bytes(raw), co_varnames=tuple(names))
    report.update(committed=True, changed_indices=len(changed),
                  changed_instructions=changed_instructions,
                  validation='local-index-width-and-layout-preserved')
    return transformed, report


def shuffle_const_pool(code, rng, ratio=100, limit=24, use_cache=True,
                       shuffle_locals=True):
    """Recursively permute same-width constant indexes without relocating code."""
    if not isinstance(code, types.CodeType):
        raise TypeError('expected CodeType')
    report = dict(committed=False, code_objects=0, changed_indices=0,
                  changed_functions=0, added_bytes=0, validation=None,
                  cache_hits=0, cache_misses=0,
                  name_pool=dict(committed=False, code_objects=0,
                                 changed_indices=0,
                                 changed_instructions=0, skipped=[],
                                 skip=None,
                                 validation='versioned-name-operand-flags-and-layout'),
                  local_pool=dict(committed=False, code_objects=0,
                                  changed_indices=0,
                                  changed_instructions=0, skipped=[],
                                  validation='local-index-width-and-layout-preserved'))
    memo = {}
    instruction_cache = {}
    permutation_cache = {}
    cached_bytes = [0]

    def visit(original):
        identity = id(original)
        if identity in memo:
            return memo[identity]
        report['code_objects'] += 1
        values = [visit(value) if isinstance(value, types.CodeType) else value
                  for value in original.co_consts]
        cache_key = (original.co_code, len(values), int(ratio), int(limit))
        permutation = (permutation_cache.get(cache_key)
                       if use_cache else None)
        if permutation is None:
            permutation = _pool_permutation(
                len(values), rng, ratio, limit, start_index=1)
            if use_cache and len(permutation_cache) < 128 and len(original.co_code) <= 65536:
                if cached_bytes[0] + len(original.co_code) <= 1048576:
                    permutation_cache[cache_key] = permutation
                    cached_bytes[0] += len(original.co_code)
        else:
            report['cache_hits'] += 1
        if permutation:
            reordered = list(values)
            for old_index, new_index in permutation.items():
                reordered[new_index] = values[old_index]
            binary = _rewrite_const_operands(original.co_code, permutation)
            transformed = original.replace(co_code=binary,
                                           co_consts=tuple(reordered))
            raw = transformed.co_code
            referenced = instruction_cache.get(raw) if use_cache else None
            if referenced is None:
                referenced = tuple(
                    instruction.arg for instruction in
                    dis.get_instructions(transformed, show_caches=True)
                    if instruction.opcode in frozenset(opcode.hasconst))
                report['cache_misses'] += 1
                if use_cache and len(instruction_cache) < 128 and len(raw) <= 65536:
                    if cached_bytes[0] + len(raw) <= 1048576:
                        instruction_cache[raw] = referenced
                        cached_bytes[0] += len(raw)
            else:
                report['cache_hits'] += 1
            for index in referenced:
                if index is None or not 0 <= index < len(transformed.co_consts):
                    raise ValueError(
                        'constant index out of range after permutation')
            report['changed_indices'] += sum(
                old != new for old, new in permutation.items())
            report['changed_functions'] += 1
        else:
            transformed = original
            if tuple(values) != original.co_consts:
                transformed = original.replace(co_consts=tuple(values))
        if shuffle_locals:
            transformed, local_report = shuffle_local_pool(
                transformed, rng, ratio=ratio, limit=limit)
        else:
            local_report = dict(committed=False, changed_indices=0,
                                changed_instructions=0, skip='disabled',
                                validation=None)
        local_pool = report['local_pool']
        local_pool['code_objects'] += 1
        local_pool['changed_indices'] += local_report['changed_indices']
        local_pool['changed_instructions'] += local_report['changed_instructions']
        report['changed_indices'] += local_report['changed_indices']
        report['changed_functions'] += int(local_report['committed'])
        if (local_report['skip'] and local_report['skip'] != 'disabled' and
                local_report['skip'] not in local_pool['skipped']):
            local_pool['skipped'].append(local_report['skip'])
        if local_report['committed']:
            local_pool['committed'] = True
        transformed, name_report = shuffle_name_pool(
            transformed, rng, ratio=ratio, limit=limit)
        name_pool = report['name_pool']
        name_pool['code_objects'] += 1
        name_pool['changed_indices'] += name_report['changed_indices']
        name_pool['changed_instructions'] += name_report['changed_instructions']
        report['changed_indices'] += name_report['changed_indices']
        report['changed_functions'] += int(name_report['committed'])
        if (name_report['skip'] and
                name_report['skip'] not in name_pool['skipped']):
            name_pool['skipped'].append(name_report['skip'])
            if name_pool['skip'] is None:
                name_pool['skip'] = name_report['skip']
        if name_report['committed']:
            name_pool['committed'] = True
        memo[identity] = transformed
        return transformed

    result = visit(code)
    report['committed'] = bool(report['changed_indices'])
    report['validation'] = 'recursive-equal-width-pool-operands-and-layout'
    return result, report


def remap_opcode_tree(code, document):
    """Encode opcode bytes under an exact OPMCP v3 ABI map.

    The returned manifest contains original opcode bytes at the precise
    disassembly offsets for each nested code object. The stored code object
    is never executed in this encoded state; the native marshal loader restores
    those bytes immediately before exec. CACHE and EXTENDED_ARG remain fixed,
    and OPMCP validation only permits aliases with equal argument/cache shape.
    """
    from MCP_Armor_Src.opcodes.package import (
        mapping_from_document, validate_runtime_document)

    validate_runtime_document(document)
    mapping = mapping_from_document(document, 'std')
    report = dict(committed=False, code_objects=0, changed_instructions=0,
                  changed_opcode_bytes=0, mapping_entries=len(mapping),
                  validation='native-opcode-fixup-manifest')

    def visit(original):
        if not isinstance(original, types.CodeType):
            raise TypeError('expected CodeType in opcode remap graph')
        report['code_objects'] += 1
        raw = bytearray(original.co_code)
        patches = []
        if len(raw) % 2:
            raise ValueError('CPython wordcode has an odd byte length')
        try:
            # CPython 3.11+ stores fixed two-byte code units. Opcode bytes are
            # at even offsets, operands at odd offsets; CACHE entries use an
            # identity mapping. This avoids a second disassembly pass for each
            # code object while retaining the exact same version-native ABI.
            for offset in range(0, len(raw), 2):
                standard = raw[offset]
                if standard not in mapping:
                    raise ValueError('opcode byte absent from OPMCP v3: %d' %
                                     standard)
                target = mapping[standard]
                if target != standard:
                    patches.append((offset, target, standard))
                    raw[offset] = target
        except (ValueError, IndexError, TypeError) as error:
            raise ValueError('cannot encode native opcode stream: %s' % error)

        constants = list(original.co_consts)
        children = []
        for index, value in enumerate(constants):
            if isinstance(value, types.CodeType):
                transformed, child_manifest = visit(value)
                constants[index] = transformed
                if child_manifest[0] or child_manifest[1]:
                    children.append((index, child_manifest))
        transformed = original.replace(
            co_code=bytes(raw), co_consts=tuple(constants))
        report['changed_instructions'] += len(patches)
        report['changed_opcode_bytes'] += len(patches)
        return transformed, (tuple(patches), tuple(children))

    transformed, manifest = visit(code)
    report['committed'] = bool(report['changed_opcode_bytes'])
    return transformed, manifest, report
