# -*- coding: utf-8 -*-
"""Minor-version-locked encrypted marshal loader for CPython 3.11+."""
import base64
import marshal
import os

from MCP_Armor_Src.utils.encoding import encode_payload, random_ident


def _literal_chunks(value, width=96):
    return '\n'.join('    %r' % value[index:index + width]
                     for index in range(0, len(value), width))


def make_loader(code, target, options, opcode_fixups=None):
    """Serialize under the exact target ABI and emit a self-contained loader."""
    version = tuple(int(part) for part in target.split('.')[:2])
    if opcode_fixups is None:
        raw = marshal.dumps(code)
    else:
        raw = marshal.dumps(('MCP_OPMCP_V3', code, opcode_fixups))
    key = os.urandom(max(1, int(getattr(options, 'key_len', 16) or 16)))
    encoded, operations = encode_payload(
        raw, key, int(getattr(options, 'compress_level', 6) or 6))
    payload = base64.b64encode(encoded).decode('ascii')
    encoded_key = base64.b64encode(key).decode('ascii')
    names = dict((key, random_ident('mcp_' + key)) for key in (
        'sys', 'base64', 'zlib', 'marshal', 'payload', 'key', 'data',
        'operation', 'index', 'value', 'code', 'run', 'restore'))
    lines = [
        'import sys as %(sys)s' % names,
        'if %s.version_info[:2] != %r:' % (names['sys'], version) +
        " raise RuntimeError('MCPArmor target ABI mismatch')",
        'import base64 as %(base64)s' % names,
        'import zlib as %(zlib)s' % names,
        'import marshal as %(marshal)s' % names,
        '%s = (\n%s\n)' % (names['payload'], _literal_chunks(payload)),
        '%s = %r' % (names['key'], encoded_key),
        '%(data)s = %(base64)s.b64decode(%(payload)s.encode("ascii"))' % names,
        '%(key)s = %(base64)s.b64decode(%(key)s.encode("ascii"))' % names,
        '%(key)s_len = len(%(key)s)' % names,
        'for %s in reversed(%r):' % (names['operation'], operations),
        '    if %(operation)s == 0:' % names,
        '        %(data)s = bytes(%(value)s ^ %(key)s[%(index)s %% %(key)s_len] '
        'for %(index)s, %(value)s in enumerate(%(data)s))' % dict(
            names, value=names['value'], index=names['index']),
        '    elif %(operation)s == 1:' % names,
        '        %(data)s = bytes((%(value)s - %(key)s[%(index)s %% %(key)s_len]) & 255 '
        'for %(index)s, %(value)s in enumerate(%(data)s))' % dict(
            names, value=names['value'], index=names['index']),
        '    elif %(operation)s == 2:' % names,
        '        %(data)s = bytes(%(value)s ^ ((%(key)s[%(index)s %% %(key)s_len] + %(index)s) & 255) '
        'for %(index)s, %(value)s in enumerate(%(data)s))' % dict(
            names, value=names['value'], index=names['index']),
        '    elif %(operation)s == 3:' % names,
        '        %(data)s = %(data)s[::-1]' % names,
        '    elif %(operation)s == 4:' % names,
        '        %(data)s = %(zlib)s.decompress(%(data)s)' % names,
        '%(code)s = %(marshal)s.loads(%(data)s)' % names,
        'exec(%(code)s, globals(), globals())' % names,
    ]
    if opcode_fixups is not None:
        load_line = '%(code)s = %(marshal)s.loads(%(data)s)' % names
        load_index = lines.index(load_line)
        restore_lines = [
            'def %(restore)s(_code, _manifest):' % names,
            '    _raw = bytearray(_code.co_code)',
            '    for _offset, _stored, _opcode in _manifest[0]:',
            '        if (_offset < 0 or _offset + 1 >= len(_raw) or ',
            '                _offset % 2 or _raw[_offset] != _stored):',
            "            raise ValueError('invalid OPMCP v3 opcode fixup')",
            '        _raw[_offset] = _opcode',
            '    _consts = list(_code.co_consts)',
            '    for _index, _child in _manifest[1]:',
            '        _consts[_index] = %(restore)s(_consts[_index], _child)' % names,
            '    return _code.replace(co_code=bytes(_raw), co_consts=tuple(_consts))',
        ]
        lines[load_index:load_index] = restore_lines
        guard_line = ('if (isinstance(%(code)s, tuple) and len(%(code)s) == 3 and ' % names +
                      "%(code)s[0] == 'MCP_OPMCP_V3'):" % names)
        lines.insert(load_index + len(restore_lines) + 1, guard_line)
        lines.insert(load_index + len(restore_lines) + 2,
                     '    %(code)s = %(restore)s(%(code)s[1], %(code)s[2])' % names)
    settings = getattr(options, 'bytecode_hardening', {}) or {}
    if settings.get('watermark'):
        watermark_name = random_ident('mcp_mark')
        watermark_text = str(settings.get('watermark_text') or 'MCPArmor')
        lines.insert(5, '%s = %r' % (watermark_name, watermark_text))
    return '\n'.join(lines) + '\n'
