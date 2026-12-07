# -*- coding: utf-8 -*-
"""3.8 signature/metadata transforms, with a tree-wide reflection fence."""
import hashlib
import opcode
import types
from MCP_Armor_Src.backends.py38.codeobjects import replace_code
from MCP_Armor_Src.backends.py38.wordcode import emit, decode, assemble, TERMINAL, UNCONDITIONAL, validate

REFLECTION_NAMES = frozenset((
    'locals', 'getattr', 'hasattr', 'dir', 'vars', 'inspect', 'dis', 'marshal',
    '__name__', '__doc__', '__dict__', '__module__', '__qualname__', '__annotations__',
    '__defaults__', '__kwdefaults__', '__code__', 'co_name', 'co_filename', 'co_consts',
    'co_names', 'co_varnames', 'co_lnotab', 'co_firstlineno', 'co_argcount',
    'co_posonlyargcount', 'co_kwonlyargcount', 'co_flags', 'f_code', 'f_locals',
    'f_globals', 'f_lineno', 'f_lasti'))
_SIGNATURE_TEMPLATE = None


def uses_reflection(code):
    return bool(REFLECTION_NAMES.intersection(code.co_names) or any(
        uses_reflection(value) for value in code.co_consts if isinstance(value, types.CodeType)))


def _token(code, path, seed):
    return hashlib.sha256(code.co_code + code.co_name.encode('utf8', 'replace') +
                          repr((tuple(path), seed)).encode('ascii')).hexdigest()[:12]


def signature_template():
    global _SIGNATURE_TEMPLATE
    if _SIGNATURE_TEMPLATE is None:
        # Compile on the actual target. In 3.8 MAKE_FUNCTION has bit flags;
        # annotations/defaults/kwdefaults are real compiler-produced operands.
        source = ("def Generic(a:'Generic[T]',/,b:'Optional[U]'=None,*,c:'Protocol[V]'=None)->'Result[T]':\n"
                  "    return (a,b,c)\n")
        _SIGNATURE_TEMPLATE = compile(source, '<mcp38-signature>', 'exec', 0, True)
    return _SIGNATURE_TEMPLATE


def add_signature_decoys(code, config, path, budget):
    original = decode(code.co_code)
    if not original or original[-1].name not in TERMINAL | UNCONDITIONAL:
        return code, 0, 'terminal-tail-required'
    template = signature_template()
    template_rows = decode(template.co_code)
    consts = list(code.co_consts)
    suffix, count = [], 0
    token = _token(code, path, config['seed'])
    for index in range(config['signature_decoy_limit']):
        for item in template_rows:
            if item.name == 'STORE_NAME':
                suffix.append(emit('POP_TOP'))
                break
            row = emit(item.name, item.argument)
            if item.opcode in opcode.hasconst:
                value = template.co_consts[item.argument]
                if isinstance(value, types.CodeType):
                    value = replace_code(value, co_name='Signature_%s_%d' % (token, index),
                                         co_filename='<mcp38-signature>')
                row.argument = len(consts)
                consts.append(value)
            suffix.append(row)
        count += 1
    if not count:
        return code, 0, 'disabled'
    none_index = len(consts)
    consts.append(None)
    suffix.extend((emit('LOAD_CONST', none_index), emit('RETURN_VALUE')))
    binary = code.co_code + assemble(suffix)
    if len(binary) - len(code.co_code) > budget or len(binary) > config['max_code_bytes']:
        return code, 0, 'growth-budget'
    candidate = replace_code(code, co_code=binary, co_consts=tuple(consts),
                             co_stacksize=max(code.co_stacksize, template.co_stacksize))
    # Existing poison instructions remain unreachable, including the suffix.
    checked = validate(candidate, allow_unreachable_invalid=config['invalid'])
    if not checked['valid']:
        return code, 0, 'validation:' + checked.get('error', '')
    return candidate, count, None


def anonymize_metadata(code, path, seed):
    if REFLECTION_NAMES.intersection(code.co_names):
        return code, dict(changed=False, reason='reflection-sensitive')
    rows = decode(code.co_code)
    used_consts = set(row.argument for row in rows if row.opcode in opcode.hasconst)
    used_names = set(row.argument for row in rows if row.opcode in opcode.hasname)
    token = _token(code, path, seed)
    consts, names, locals_ = list(code.co_consts), list(code.co_names), list(code.co_varnames)
    redacted = 0
    for index, value in enumerate(consts):
        # Keep the function docstring too: users can access it indirectly,
        # and metadata anonymization must not mutate a live annotation/value.
        if index == 0 or index in used_consts or isinstance(value, types.CodeType):
            continue
        if isinstance(value, (str, bytes)):
            replacement = '<mcp38-%s-%d>' % (token, index)
            consts[index] = replacement.encode('ascii') if isinstance(value, bytes) else replacement
            redacted += 1
    renamed_names = 0
    for index in range(len(names)):
        if index not in used_names:
            names[index] = '__mcp_name_%s_%d' % (token, index)
            renamed_names += 1
    # co_argcount includes positional-only arguments; kwonly and variadic
    # storage slots immediately follow. Never rename keyword-binding slots.
    protected = (code.co_argcount + code.co_kwonlyargcount +
                 bool(code.co_flags & 4) + bool(code.co_flags & 8))
    for index in range(protected, len(locals_)):
        locals_[index] = 'v_%s_%d' % (token, index)
    candidate = replace_code(code, co_consts=tuple(consts), co_names=tuple(names),
                             co_varnames=tuple(locals_), co_name='f_%s' % token,
                             co_filename='<mcp38-%s>' % token, co_firstlineno=1, co_lnotab=b'')
    return candidate, dict(changed=True, token=token, redacted_constants=redacted,
                          renamed_unused_names=renamed_names, renamed_locals=len(locals_) - protected,
                          protected_parameter_slots=protected)
