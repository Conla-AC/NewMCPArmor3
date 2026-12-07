# -*- coding: utf-8 -*-
"""Read-only simplification of our known patterns; not a security score."""
from MCP_Armor_Src.backends.py38.wordcode import graph
from MCP_Armor_Src.backends.py38.transforms import SEQUENCE_SHAPES

IDENTITIES = (('DUP_TOP', 'POP_TOP'), ('ROT_TWO', 'ROT_TWO'),
              ('DUP_TOP', 'ROT_TWO', 'ROT_TWO', 'POP_TOP'))


def simplify_audit(code, consts=()):
    try:
        facts = graph(code, mutable=False)
    except (ValueError, KeyError, IndexError) as error:
        return dict(supported=False, reason=str(error))
    if not facts['complete']:
        return dict(supported=False, reason='exception-stack-not-modeled', instructions=len(facts['rows']))
    original = facts['rows']
    rows = [row for row in original if row.offset in facts['depths']]
    targets = set(row.target for row in rows if row.target is not None)
    removed = set()
    for index, row in enumerate(rows):
        if row.name not in ('LOAD_FAST', 'LOAD_CONST'):
            continue
        for prefix, suffix in SEQUENCE_SHAPES:
            width = 3 + len(prefix) + len(suffix)
            window = rows[index:index + width]
            if len(window) != width or any(item.offset in targets for item in window[1:]):
                continue
            names = tuple(item.name for item in window)
            if (names[1:1 + len(prefix)] == prefix and names[1 + len(prefix)] in ('LOAD_FAST', 'LOAD_CONST') and
                    names[2 + len(prefix):-1] == suffix and names[-1].startswith('BINARY_')):
                removed.update(item.offset for item in window[1:1 + len(prefix)])
                removed.update(item.offset for item in window[2 + len(prefix):-1])
    for index in range(len(rows)):
        if rows[index].offset in removed:
            continue
        for pattern in sorted(IDENTITIES, key=len, reverse=True):
            window = rows[index:index + len(pattern)]
            if (len(window) == len(pattern) and not any(row.offset in targets for row in window[1:]) and
                    tuple(row.name for row in window) == pattern and
                    all(a.offset + a.size == b.offset for a, b in zip(window, window[1:]))):
                removed.update(row.offset for row in window)
                break
    normalized, folds, fallthroughs = [], 0, 0
    filtered = [row for row in rows if row.offset not in removed]
    for index, row in enumerate(filtered):
        name = row.name
        if name in ('JUMP_FORWARD', 'JUMP_ABSOLUTE') and index + 1 < len(filtered) and row.target == filtered[index + 1].offset:
            fallthroughs += 1
            continue
        value = consts[row.argument] if name == 'LOAD_CONST' and row.argument < len(consts) else row.argument
        record = ['CONST' if name == 'LOAD_CONST' else name, value, row.offset]
        if name in ('BINARY_XOR', 'BINARY_ADD', 'BINARY_SUBTRACT', 'BINARY_SUBSCR') and len(normalized) >= 2:
            a, b = normalized[-2:]
            if a[0] == b[0] == 'CONST' and b[2] not in targets and row.offset not in targets:
                result, folded = None, False
                if type(a[1]) is type(b[1]) is int and max(abs(a[1]), abs(b[1])) <= 0x7fffffff:
                    if name == 'BINARY_XOR': result, folded = a[1] ^ b[1], True
                    if name == 'BINARY_ADD': result, folded = a[1] + b[1], True
                    if name == 'BINARY_SUBTRACT': result, folded = a[1] - b[1], True
                elif name == 'BINARY_SUBSCR' and type(a[1]) is tuple and type(b[1]) is int and -len(a[1]) <= b[1] < len(a[1]):
                    result, folded = a[1][b[1]], True
                if folded:
                    normalized[-2:] = [['CONST', result, a[2]]]
                    folds += 1
                    continue
        normalized.append(record)
    def summary(value):
        return repr(value)[:120] if type(value) in (int, bool, str, bytes, float, type(None)) else '<%s>' % type(value).__name__
    return dict(supported=True, instructions=len(original), unreachable=len(original) - len(rows),
                removed_stack_noise=len(removed), folded_constants=folds,
                fallthrough_jumps=fallthroughs, normalized_count=len(normalized),
                normalized=[[name, summary(value) if name == 'CONST' else value] for name, value, _offset in normalized])
