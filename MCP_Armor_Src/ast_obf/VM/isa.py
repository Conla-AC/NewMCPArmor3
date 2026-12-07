# -*- coding: utf-8 -*-
"""Data-only VMMCP opcode maps and the VM instruction schema (Python 2.7)."""
import json
import os
from MCP_Armor_Src.ast_obf.FlowTransfer.dead_flow import SOURCE_VM_OPS

FUSIBLE = ('ADD','SUB','MUL','DIV','FLOORDIV','MOD','POW','LSHIFT',
           'RSHIFT','BITOR','BITXOR','BITAND','UADD','USUB','NOT','INVERT',
           'LT','LE','EQ','NE','GT','GE','IS','ISNOT','IN','NOTIN','CONST')
LOGICAL_OPS = tuple(SOURCE_VM_OPS) + tuple(op + '_STORE' for op in FUSIBLE)
VM_OPS = LOGICAL_OPS + tuple(op + '_V1' for op in LOGICAL_OPS) + tuple(op + '_V2' for op in LOGICAL_OPS)
try:
    INTEGER_TYPES = (int, long)
except NameError:
    INTEGER_TYPES = (int,)


def split_operation(name):
    variant = int(name[-1]) if name.endswith(('_V1', '_V2')) else 0
    if variant: name = name[:-3]
    fused = name.endswith('_STORE')
    return (name[:-6] if fused else name), fused, variant


def validate_mapping(mapping):
    if not isinstance(mapping, dict) or set(mapping) != set(VM_OPS):
        raise ValueError('VMMCP must contain exactly the supported VM instruction names')
    values = list(mapping.values())
    if any(isinstance(v, bool) or not isinstance(v, INTEGER_TYPES) or
           not 1 <= v <= 0x6fffffff for v in values):
        raise ValueError('VMMCP opcode must be an integer in 1..0x6fffffff')
    if len(set(values)) != len(values):
        raise ValueError('VMMCP opcode values must be unique')
    return mapping


def _unique(pairs):
    result = {}
    for name, value in pairs:
        if name in result: raise ValueError('duplicate VMMCP opcode: ' + name)
        result[name] = value
    return result


def load_mapping(path):
    if not path.lower().endswith('.vmmcp'):
        raise ValueError('VM map must end in .vmmcp')
    with open(path, 'rb') as stream: raw = stream.read(65537)
    if len(raw) > 65536: raise ValueError('VMMCP exceeds 64 KiB')
    return validate_mapping(json.loads(raw.decode('utf-8-sig'), object_pairs_hook=_unique))


def write_mapping(path):
    if not path.lower().endswith('.vmmcp'): raise ValueError('VM map must end in .vmmcp')
    mapping = dict((name, index + 1) for index, name in enumerate(VM_OPS))
    raw = (json.dumps(mapping, sort_keys=True, indent=2) + '\n').encode('utf-8')
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, 'O_BINARY', 0), 0o666)
    with os.fdopen(fd, 'wb') as stream: stream.write(raw)
    return load_mapping(path)


if __name__ == '__main__':
    import sys
    result=write_mapping(sys.argv[1])
    sys.stdout.write('VMMCP: %d unique operations\n' % len(result))
