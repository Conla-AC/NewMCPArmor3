# -*- coding: utf-8 -*-
"""CPython 2.7 metadata decoys that leave reachable program behavior intact.

Python 2.7 has no function-annotation table. MAKE_FUNCTION's argument is the
number of default values, not an annotation bitfield. The signature decoy here
therefore adds a real-looking, *unreachable* nested CodeType and a matching
MAKE_FUNCTION 0 sequence after a terminal instruction; it never edits a live
MAKE_FUNCTION operand or a referenced program constant.
"""
import hashlib
import types

from MCP_Armor_Src.core import py27_opcode as opcode
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder import decode_instructions
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.relocator import encode_oparg
from MCP_Armor_Src.bytecode_obf.model import rebuild_code
from MCP_Armor_Src.utils.encoding import byte_char

OP = opcode.opmap
_TERMINAL = set(('RETURN_VALUE', 'RAISE_VARARGS', 'STOP_CODE'))
_SIGNATURE_NAMES = ('Generic', 'Optional', 'User', 'Entity', 'Protocol', 'List', 'Dict')
_SIGNATURE_SOURCE = (
    'def _MCPArmor_GenericSignature(T, U):\n'
    '    """Generic[T, U] extends User; Optional[Entity]"""\n'
    '    return Optional[User]\n')
_REFLECTION_NAMES = set((
    'locals', 'getattr', 'hasattr', 'dir', 'vars', 'inspect', 'dis', 'marshal',
    '__name__', '__doc__', '__dict__', '__module__', '__qualname__',
    'func_name', 'func_doc', 'func_defaults', '__defaults__',
    'co_name', 'co_filename', 'co_consts', 'co_names', 'co_varnames',
    'co_lnotab', 'co_firstlineno', 'co_argcount', 'co_flags',
    'f_code', 'f_locals', 'f_globals', 'f_lineno', 'f_lasti'))

try:
    _TEXT_TYPES = (basestring,)
except NameError:
    _TEXT_TYPES = (str, bytes)


def build_signature_template():
    """Compile one tiny decoy template in the active target interpreter."""
    module_code = compile(_SIGNATURE_SOURCE, '<mcp-signature-decoy>', 'exec')
    for value in module_code.co_consts:
        if isinstance(value, types.CodeType):
            return value
    raise ValueError('signature decoy compiler produced no nested CodeType')


def code_tree_uses_metadata_reflection(co):
    """Conservatively find direct reflection across a code-object tree."""
    if _REFLECTION_NAMES.intersection(getattr(co, 'co_names', ())):
        return True
    for value in getattr(co, 'co_consts', ()):
        if isinstance(value, types.CodeType) and code_tree_uses_metadata_reflection(value):
            return True
    return False


def _token(co, path, seed):
    name = co.co_name
    if not isinstance(name, bytes):
        try:
            name = name.encode('utf-8', 'replace')
        except AttributeError:
            name = str(name)
    payload = (name + co.co_code + repr(tuple(path)).encode('ascii', 'replace') +
               str(int(seed or 0)).encode('ascii'))
    return hashlib.sha256(payload).hexdigest()[:12]


def add_signature_decoys(co, template, limit, seed, path,
                         max_code_bytes, byte_budget):
    """Append bounded, unreachable generic-signature decoys to one function.

    The emitted MAKE_FUNCTION uses the real Python 2.7 default-count operand
    (zero). No existing instruction or referenced constant/name is altered.
    """
    limit = max(0, min(8, int(limit or 0)))
    if not limit:
        return co, 0, 'disabled'
    try:
        instructions = decode_instructions(co.co_code)
    except (IndexError, KeyError, TypeError, ValueError):
        return co, 0, 'decode-failed'
    if not instructions or opcode.opname[instructions[-1].opcode] not in _TERMINAL:
        return co, 0, 'no-terminal-tail'
    if any(item.target == len(co.co_code) for item in instructions):
        return co, 0, 'end-is-branch-target'

    consts = list(co.co_consts)
    names = list(co.co_names)
    none_index = None
    for index, value in enumerate(consts):
        if value is None:
            none_index = index
            break
    if none_index is None:
        none_index = len(consts)
        consts.append(None)
    # A decoy code object and a default None entry per row must fit in the
    # target's 16-bit code-object tables.
    capacity = min(limit, 65535 - len(consts))
    if capacity <= 0:
        return co, 0, 'constant-table-full'

    token = _token(co, path, seed)
    body = []
    added = 0
    for index in range(capacity):
        if len(consts) >= 65535:
            break
        decoy_name = '_MCPArmor_GenericSignature_%s_%d' % (token, index)
        decoy = rebuild_code(template, filename='<mcp-signature-decoy>',
                             name=decoy_name, firstlineno=1)
        const_index = len(consts)
        consts.append(decoy)
        body.extend((encode_oparg(OP['LOAD_CONST'], const_index),
                     encode_oparg(OP['MAKE_FUNCTION'], 0),
                     byte_char(OP['POP_TOP'])))
        added += 7
    if not added:
        return co, 0, 'constant-table-full'
    body.extend((encode_oparg(OP['LOAD_CONST'], none_index),
                 byte_char(OP['RETURN_VALUE'])))
    suffix = b''.join(body)
    if len(co.co_code) + len(suffix) > int(max_code_bytes or 65535):
        return co, 0, 'code-size-budget'
    if len(suffix) > int(byte_budget or 0):
        return co, 0, 'growth-budget'
    if len(names) + len(_SIGNATURE_NAMES) > 65535:
        return co, 0, 'name-table-full'
    for name in _SIGNATURE_NAMES:
        if name not in names:
            names.append(name)
    result = rebuild_code(co, consts=consts, names=names,
                          code_bytes=co.co_code + suffix)
    return result, added // 7, None


def anonymize_metadata(co, path, seed):
    """Anonymize descriptive/unused metadata without changing live operands.

    Argument names and referenced constants/global names are preserved because
    CPython uses argument names for keyword binding and the other entries for
    program behavior. Unused chaff, docstrings, local-only names, code name,
    filename and line table are transformed.
    """
    try:
        instructions = decode_instructions(co.co_code)
    except (IndexError, KeyError, TypeError, ValueError):
        return co, dict(changed=False, reason='decode-failed')
    if any(item.opcode == opcode.opmap.get('EXTENDED_ARG')
           for item in instructions):
        return co, dict(changed=False, reason='extended-arg')
    if _REFLECTION_NAMES.intersection(co.co_names):
        return co, dict(changed=False, reason='reflection-sensitive')

    token = _token(co, path, seed)
    used_consts = set(item.argument for item in instructions
                      if item.opcode in opcode.hasconst)
    used_names = set(item.argument for item in instructions
                     if item.opcode in opcode.hasname)
    consts = list(co.co_consts)
    names = list(co.co_names)
    varnames = list(co.co_varnames)
    redacted = 0
    renamed_names = 0
    renamed_locals = 0

    for index, value in enumerate(consts):
        if index in used_consts or isinstance(value, types.CodeType):
            continue
        if isinstance(value, _TEXT_TYPES):
            if index == 0:
                consts[index] = '<mcp-doc-%s>' % token
            else:
                consts[index] = '<mcp-const-%s-%d>' % (token, index)
            redacted += 1

    for index, value in enumerate(names):
        if index in used_names:
            continue
        names[index] = '__mcp_name_%s_%d' % (token, index)
        renamed_names += 1

    flags = int(getattr(co, 'co_flags', 0) or 0)
    if not (flags & 0x04 or flags & 0x08):
        for index in range(min(int(co.co_argcount), len(varnames)), len(varnames)):
            varnames[index] = 'v_%s_%d' % (token, index)
            renamed_locals += 1

    result = rebuild_code(
        co,
        consts=consts,
        names=names,
        varnames=varnames,
        filename='<mcp-%s>' % token,
        name='f_%s' % token,
        firstlineno=1,
        lnotab=b'')
    return result, dict(changed=True, token=token, redacted_constants=redacted,
                        renamed_unused_names=renamed_names,
                        renamed_locals=renamed_locals,
                        variadic_locals_preserved=bool(flags & (0x04 | 0x08)))
