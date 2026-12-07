# -*- coding: utf-8 -*-
"""Native 3.8 lazy code capsules; never reconstruct using the 2.7 ABI."""
import fnmatch
import hashlib
import hmac
import keyword
import os
import pickle
import random
import types
import zlib

from MCP_Armor_Src.backends.py38.codeobjects import require_py38
from MCP_Armor_Src.utils.encoding import random_ident


def make_wrapper(code, manager, identifier):
    """Keep MAKE_FUNCTION's defaults, kwdefaults, annotations and cell ABI.

    Only code is replaced: the original MAKE_FUNCTION still builds the public
    function. The manager receives *cells*, not their current values, so writes
    through nonlocal and __class__/super retain the original cell identity.
    """
    positional = list(code.co_varnames[:code.co_argcount])
    kwonly = list(code.co_varnames[code.co_argcount:
                                  code.co_argcount + code.co_kwonlyargcount])
    cursor = code.co_argcount + code.co_kwonlyargcount
    vararg = code.co_varnames[cursor] if code.co_flags & 4 else None
    cursor += bool(code.co_flags & 4)
    varkw = code.co_varnames[cursor] if code.co_flags & 8 else None
    params = []
    for index, name in enumerate(positional):
        params.append(name)
        if index + 1 == code.co_posonlyargcount:
            params.append('/')
    if vararg:
        params.append('*' + vararg)
    elif kwonly:
        params.append('*')
    params.extend(kwonly)
    if varkw:
        params.append('**' + varkw)
    args = '(' + ','.join(positional) + (',' if positional else '') + ')'
    if vararg:
        args = '(%s+%s)' % (args, vararg)
    kwargs = '{' + ','.join('%r:%s' % (name, name) for name in kwonly)
    if varkw:
        kwargs += (',' if kwonly else '') + '**' + varkw
    kwargs += '}'
    used = set(code.co_varnames + code.co_freevars + code.co_names)
    def fresh():
        name = random_ident('lazy')
        while name in used:
            name = random_ident('lazy')
        used.add(name)
        return name
    wrapper, cells = fresh(), fresh()
    async_fn = bool(code.co_flags & (0x80 | 0x200))
    rows = [('async ' if async_fn else '') + 'def %s(%s):' % (wrapper, ','.join(params))]
    # Preserve the docstring constant used by MAKE_FUNCTION and introspection.
    if code.co_consts and isinstance(code.co_consts[0], str):
        rows.append('    ' + repr(code.co_consts[0]))
    if code.co_freevars:
        rows += ['    def %s():' % cells,
                 '        return (%s,)' % ','.join(code.co_freevars)]
        closure = cells + '.__closure__'
    else:
        closure = 'None'
    call = '%s(%d,%s,%s,%s)' % (manager, identifier, args, kwargs, closure)
    if code.co_flags & 0x200:
        gen, value, sent, info = fresh(), fresh(), fresh(), fresh()
        rows += ['    %s=%s' % (gen, call), '    try:',
                 '        %s=await %s.__anext__()' % (value, gen),
                 '        while True:', '            try:',
                 '                %s=yield %s' % (sent, value),
                 '            except GeneratorExit:',
                 '                await %s.aclose()' % gen, '                raise',
                 '            except BaseException:',
                 "                %s=__import__('sys').exc_info()" % info,
                 '                %s=await %s.athrow(*%s)' % (value, gen, info),
                 '            else:',
                 '                %s=await %s.asend(%s)' % (value, gen, sent),
                 '    except StopAsyncIteration:', '        return']
    elif code.co_flags & 0x80:
        rows.append('    return await ' + call)
    elif code.co_flags & 0x20:
        rows.append('    return (yield from ' + call + ')')
    else:
        rows.append('    return ' + call)
    # A lexical shell creates real freevar slots with the original names.
    source = '\n'.join(rows) + '\n'
    if code.co_freevars:
        shell = fresh()
        source = 'def %s(%s):\n' % (shell, ','.join(code.co_freevars)) + ''.join(
            '    ' + line + '\n' for line in source.splitlines()) + '    return %s\n' % wrapper
    compiled = compile(source, '<mcp38-lazy-wrapper>', 'exec', 0, True)
    def find(co):
        for child in co.co_consts:
            if isinstance(child, types.CodeType):
                if child.co_name == wrapper:
                    return child
                nested = find(child)
                if nested is not None:
                    return nested
    result = find(compiled)
    if result is None or result.co_freevars != code.co_freevars:
        raise ValueError('3.8 capsule closure layout mismatch: %r' % (code.co_freevars,))
    result = result.replace(co_name=code.co_name, co_filename=code.co_filename,
                            co_firstlineno=code.co_firstlineno,
                            co_flags=result.co_flags | (code.co_flags & 0x100))
    assert (result.co_argcount, result.co_posonlyargcount, result.co_kwonlyargcount) == (
        code.co_argcount, code.co_posonlyargcount, code.co_kwonlyargcount)
    return result


def extract(code, options, manager):
    require_py38()
    entries, decisions = [], []
    ratio = max(0, min(100, int(getattr(options, 'lazy_capsule_ratio', 20))))
    limit = max(0, min(256, int(getattr(options, 'lazy_capsule_max_functions', 8))))
    mode = getattr(options, 'lazy_capsule_mode', 'adaptive')
    if mode not in ('adaptive', 'call', 'once', 'count'):
        raise ValueError('unknown lazy capsule mode: ' + str(mode))
    ids = set()
    def walk(co):
        children = []
        for child in co.co_consts:
            if not isinstance(child, types.CodeType):
                children.append(child)
                continue
            reason = None
            if not child.co_flags & 1 or child.co_name.startswith('<'):
                reason = 'not-named-function'
            elif any(not name.isidentifier() or keyword.iskeyword(name)
                     for name in child.co_varnames[:child.co_argcount + child.co_kwonlyargcount +
                                                  bool(child.co_flags & 4) + bool(child.co_flags & 8)] + child.co_freevars):
                reason = 'non-source-identifier'
            elif getattr(options, 'lazy_capsule_include', ()) and not any(
                    fnmatch.fnmatch(child.co_name, pattern) for pattern in options.lazy_capsule_include):
                reason = 'include-filter'
            elif any(fnmatch.fnmatch(child.co_name, pattern)
                     for pattern in getattr(options, 'lazy_capsule_exclude', ())):
                reason = 'exclude-filter'
            elif limit and len(entries) >= limit:
                reason = 'function-budget'
            elif random.randrange(100) >= ratio:
                reason = 'ratio'
            # Reserve the parent slot before visiting children to honor the
            # module-wide function budget, including nested functions.
            if reason is None:
                identifier = random.randrange(0x10000, 0x7fffffff)
                while identifier in ids:
                    identifier = random.randrange(0x10000, 0x7fffffff)
                ids.add(identifier)
                record = dict(id=identifier, name=child.co_name, code=None)
                entries.append(record)
                record['code'] = walk(child)
                children.append(make_wrapper(record['code'], manager, identifier))
            else:
                decisions.append(dict(name=child.co_name, reason=reason))
                children.append(walk(child))
        return co.replace(co_consts=tuple(children))
    result = walk(code)
    options._py38_capsule_report = dict(selected=len(entries), mode=mode,
        entries=[dict(id=row['id'], name=row['name']) for row in entries], skipped=decisions)
    return result, entries


RUNTIME = '''
def _mcp_lazy_factory(_mcp_records,_mcp_binding,_mcp_scope):
    _mcp_hash=__import__('hashlib').sha256
    _mcp_hmac=__import__('hmac')
    _mcp_stats={'restores':0,'hits':0,'rotations':0,'calls':0,'carriers':0,'routes':0}
    def _mcp_lazy_manager(_mcp_id,_mcp_args,_mcp_kwargs,_mcp_cells):
        _mcp_stats['calls']+=1
        _mcp_record=dict(_mcp_records[_mcp_id])
        _mcp_code=_mcp_record.get('cache')
        if _mcp_code is None:
            _mcp_key=bytes(value^_mcp_binding[index%len(_mcp_binding)] for index,value in enumerate(_mcp_record['key'])) if _mcp_binding else _mcp_record['key']
            if not _mcp_hmac.compare_digest(_mcp_hmac.new(_mcp_key,_mcp_record['data'],_mcp_hash).digest(),_mcp_record['seal']):
                raise RuntimeError('MCPArmor lazy capsule integrity failure')
            _mcp_stream=_mcp_hash(_mcp_key+_mcp_record['nonce']).digest()
            _mcp_compressed=bytes(value^_mcp_stream[index%32] for index,value in enumerate(_mcp_record['data']))
            _mcp_graph=__import__('pickle').loads(__import__('zlib').decompress(_mcp_compressed))
            _mcp_code=_mcp_restore(_mcp_graph)
            _mcp_stats['restores']+=1
            if _mcp_rotate and len(_mcp_record['data'])<=_mcp_rotate_limit:
                _mcp_record['nonce']=__import__('os').urandom(16)
                _mcp_stream=_mcp_hash(_mcp_key+_mcp_record['nonce']).digest()
                _mcp_record['data']=bytes(value^_mcp_stream[index%32] for index,value in enumerate(_mcp_compressed))
                _mcp_record['seal']=_mcp_hmac.new(_mcp_key,_mcp_record['data'],_mcp_hash).digest()
                _mcp_stats['rotations']+=1
        else:
            _mcp_stats['hits']+=1
        _mcp_record['calls']+=1
        _mcp_record['cache']=_mcp_code if _mcp_mode!='call' else None
        if _mcp_mode=='count' and _mcp_record['calls']>=_mcp_retain:
            _mcp_record['cache']=None
            _mcp_record['calls']=0
        if _mcp_swap and _mcp_stats['calls']%2:
            _mcp_records[_mcp_id]=tuple(_mcp_record.items())
            _mcp_stats['carriers']+=1
        else:
            _mcp_records[_mcp_id]=_mcp_record
        return __import__('types').FunctionType(_mcp_code,_mcp_scope,_mcp_code.co_name,None,_mcp_cells)(*_mcp_args,**_mcp_kwargs)
    _mcp_lazy_manager.capsule_stats=_mcp_stats
    _mcp_lazy_manager.capsule_records=_mcp_records
    if _mcp_proxy or _mcp_route:
        class _mcp_lazy_proxy:
            capsule_stats=_mcp_stats
            capsule_records=_mcp_records
            def __call__(self,*args):
                if _mcp_route and _mcp_stats['calls']%2:
                    _mcp_stats['routes']+=1
                    return self.dispatch(*args)
                return _mcp_lazy_manager(*args)
            def dispatch(self,*args):return _mcp_lazy_manager(*args)
        return _mcp_lazy_proxy()
    return _mcp_lazy_manager
'''


def loader_source(entries, options, manager, scope, binding_key, packer):
    if not entries:
        return ''
    cross = bool(getattr(options, 'lazy_capsule_cross_key', False))
    binding = hashlib.sha256(binding_key).digest() if cross else b''
    records = {}
    for entry in entries:
        compressed = zlib.compress(pickle.dumps(packer(entry['code'], options), protocol=4),
                                   max(0, min(9, int(getattr(options, 'compress_level', 6)))))
        key, nonce = os.urandom(32), os.urandom(16)
        stream = hashlib.sha256(key + nonce).digest()
        data = bytes(value ^ stream[index % 32] for index, value in enumerate(compressed))
        keyshare = bytes(value ^ binding[index % 32] for index, value in enumerate(key)) if cross else key
        records[entry['id']] = dict(data=data, key=keyshare, nonce=nonce,
            seal=hmac.new(key, data, hashlib.sha256).digest(), calls=0, cache=None)
    mode = getattr(options, 'lazy_capsule_mode', 'adaptive')
    if mode == 'adaptive':
        mode = 'count'
    settings = dict(_mcp_mode=mode,
        _mcp_retain=max(1, min(1024, int(getattr(options, 'lazy_capsule_retain_calls', 4)))),
        _mcp_rotate=bool(getattr(options, 'lazy_capsule_rotate_payload', False)),
        _mcp_rotate_limit=max(0, min(16*1024*1024, int(getattr(options, 'lazy_capsule_rotate_max_bytes', 0)))),
        _mcp_swap=bool(getattr(options, 'lazy_capsule_carrier_swap', False)),
        _mcp_proxy=bool(getattr(options, 'lazy_capsule_manager_proxy', False)),
        _mcp_route=bool(getattr(options, 'lazy_capsule_carrier_route_rotation', False)))
    source = '\n'.join('%s=%r' % pair for pair in settings.items()) + '\n' + RUNTIME
    source += '\n%s[%r]=_mcp_lazy_factory(%r,%s,%s)\n' % (
        scope, manager, records, "__import__('hashlib').sha256(_mcp_key).digest()" if cross else "b''", scope)
    return source
