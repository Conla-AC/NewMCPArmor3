# -*- coding: utf-8 -*-
"""CPython 3.8 ABI-preserving CodeType reconstruction."""
import sys
import types

FIELDS = ('argcount', 'posonlyargcount', 'kwonlyargcount', 'nlocals',
          'stacksize', 'flags', 'code', 'consts', 'names', 'varnames',
          'filename', 'name', 'firstlineno', 'lnotab', 'freevars', 'cellvars')


def require_py38():
    if sys.version_info[:2] != (3, 8):
        raise RuntimeError('CPython 3.8 code-object operation in wrong interpreter')


def replace_code(code, **updates):
    require_py38()
    if not isinstance(code, types.CodeType):
        raise TypeError('expected code object')
    unknown = set(updates) - set('co_' + name for name in FIELDS)
    if unknown:
        raise ValueError('unknown CodeType fields: %s' % sorted(unknown))
    return code.replace(**updates)


def code_to_fields(code):
    require_py38()
    return tuple(getattr(code, 'co_' + name) for name in FIELDS)


def fields_to_code(fields):
    require_py38()
    if len(fields) != len(FIELDS):
        raise ValueError('CPython 3.8 CodeType requires 16 fields')
    return types.CodeType(*fields)
