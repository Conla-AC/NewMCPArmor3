# -*- coding: utf-8 -*-
"""CPython 3.8 two-byte instruction codec, label assembler and CFG checker.

Jump operands are byte offsets in 3.8, not 3.10 instruction offsets. Decode
EXTENDED_ARG chains as one indivisible instruction and resolve size changes to
a fixed point. Opcode numbers come only from the actual 3.8 interpreter.
"""
import dis
import opcode
import threading
from collections import deque, namedtuple
from contextlib import contextmanager
from types import MappingProxyType
from MCP_Armor_Src.backends.py38.codeobjects import require_py38

OP = opcode.opmap
TERMINAL = frozenset(('RETURN_VALUE', 'RAISE_VARARGS', 'RERAISE'))
UNCONDITIONAL = frozenset(('JUMP_ABSOLUTE', 'JUMP_FORWARD', 'CONTINUE_LOOP'))
EXCEPTION_OPS = frozenset(('SETUP_FINALLY', 'SETUP_WITH', 'SETUP_ASYNC_WITH',
                           'BEGIN_FINALLY', 'END_FINALLY', 'POP_FINALLY',
                           'CALL_FINALLY', 'WITH_CLEANUP_START', 'WITH_CLEANUP_FINISH'))
_LOCAL = threading.local()


class FrozenInstruction(namedtuple('_FrozenInstruction', 'opcode argument label target offset size prefixes')):
    __slots__ = ()

    @property
    def name(self):
        return opcode.opname[self.opcode]


@contextmanager
def analysis_session(enabled=True, min_bytes=512):
    """Build-scoped facts only; never return shared mutable instructions."""
    previous = getattr(_LOCAL,'session',None)
    session = dict(enabled=enabled, entries={}, hits=0, misses=0, bypassed=0, min_bytes=min_bytes)
    _LOCAL.session = session
    try:
        yield session
    finally:
        _LOCAL.session = previous


class Instruction(object):
    def __init__(self, opcode_value, argument=0, label=None, target=None):
        self.opcode = opcode_value
        self.argument = argument
        self.label = label
        self.target = target
        self.offset = 0
        self.size = 2
        self.prefixes = 0

    @property
    def name(self):
        return opcode.opname[self.opcode]


def emit(name, argument=0, label=None, target=None):
    return Instruction(OP[name], argument, label, target)


def encode(opcode_value, argument=0):
    require_py38()
    if not 0 <= opcode_value <= 255 or not 0 <= argument <= 0xffffffff:
        raise ValueError('wordcode operand out of range')
    if opcode_value < opcode.HAVE_ARGUMENT:
        return bytes((opcode_value, 0))
    parts = [argument & 255]
    argument >>= 8
    while argument:
        parts.append(argument & 255)
        argument >>= 8
    result = []
    for value in reversed(parts[1:]):
        result.extend((OP['EXTENDED_ARG'], value))
    result.extend((opcode_value, parts[0]))
    return bytes(result)


def _encode_row(row, argument):
    binary = encode(row.opcode, argument)
    return bytes((OP['EXTENDED_ARG'], 0)) * getattr(row, 'prefixes', 0) + binary


def decode(code):
    require_py38()
    if len(code) % 2:
        raise ValueError('odd-length CPython 3.8 wordcode')
    result = []
    index = 0
    while index < len(code):
        start = index
        argument = 0
        prefixes = 0
        while code[index] == OP['EXTENDED_ARG']:
            argument = (argument | code[index + 1]) << 8
            index += 2
            prefixes += 1
            if prefixes > 3 or index >= len(code):
                raise ValueError('invalid EXTENDED_ARG chain')
        operation = code[index]
        argument |= code[index + 1]
        index += 2
        if operation < opcode.HAVE_ARGUMENT:
            if prefixes:
                raise ValueError('EXTENDED_ARG before argument-less opcode')
            argument = 0
        target = (argument if operation in opcode.hasjabs else
                  index + argument if operation in opcode.hasjrel else None)
        row = Instruction(operation, argument, start, target)
        row.offset, row.size = start, index - start
        canonical_prefixes = max(0, (len(encode(operation, argument)) - 2) // 2)
        row.prefixes = max(0, prefixes - canonical_prefixes)
        result.append(row)
    return result


def assemble(rows):
    require_py38()
    sizes = [len(_encode_row(row, row.argument)) for row in rows]
    for iteration in range(32):
        labels = {}
        cursor = 0
        for row, size in zip(rows, sizes):
            if row.label is not None:
                if row.label in labels:
                    raise ValueError('duplicate wordcode label')
                labels[row.label] = cursor
            row.offset = cursor
            cursor += size
        new_sizes, output = [], []
        for row, size in zip(rows, sizes):
            argument = row.argument
            if row.target is not None:
                if row.target not in labels:
                    raise ValueError('missing wordcode target: %r' % (row.target,))
                argument = labels[row.target]
                if row.opcode in opcode.hasjrel:
                    argument -= row.offset + size
            binary = _encode_row(row, argument)
            output.append(binary)
            new_sizes.append(len(binary))
        if new_sizes == sizes:
            return b''.join(output)
        sizes = new_sizes
    raise ValueError('wordcode relocation did not converge')


def successors(row, next_offset, code_size):
    if row.name in TERMINAL:
        return []
    if row.target is not None:
        if row.name.startswith('SETUP_') or row.name == 'CALL_FINALLY':
            return [(next_offset, False)] if next_offset < code_size else []
        if row.name in UNCONDITIONAL:
            return [(row.target, True)]
        result = [(row.target, True)]
        if next_offset < code_size:
            result.append((next_offset, False))
        return result
    return [(next_offset, False)] if next_offset < code_size else []


def stack_effect(row, jump=False):
    return dis.stack_effect(row.opcode, row.argument, jump=jump) if row.opcode >= opcode.HAVE_ARGUMENT else dis.stack_effect(row.opcode, jump=jump)


def _graph(code):
    rows = decode(code)
    by_offset = dict((row.offset, row) for row in rows)
    starts = set([0]) if rows else set()
    for row in rows:
        if row.target is not None:
            if row.target not in by_offset:
                raise ValueError('branch into operand/prefix/end: %s' % row.target)
            starts.add(row.target)
        end = row.offset + row.size
        if (row.target is not None or row.name in TERMINAL) and end < len(code):
            starts.add(end)
    depths = {0: 0} if rows else {}
    queue = deque(depths)
    maximum = 0
    while queue:
        offset = queue.popleft()
        row = by_offset[offset]
        incoming = depths[offset]
        if row.name in TERMINAL and incoming + stack_effect(row) < 0:
            raise ValueError('negative terminal stack at %d' % offset)
        for target, jump in successors(row, row.offset + row.size, len(code)):
            outgoing = incoming + stack_effect(row, jump)
            if outgoing < 0:
                raise ValueError('negative stack at %d' % offset)
            maximum = max(maximum, outgoing)
            if target not in depths:
                depths[target] = outgoing
                queue.append(target)
            elif depths[target] != outgoing:
                raise ValueError('stack merge mismatch at %d' % target)
    return dict(rows=rows, starts=starts, depths=depths, maximum=maximum,
                complete=not any(row.name in EXCEPTION_OPS and row.offset in depths for row in rows))


def graph(code, mutable=True):
    session = getattr(_LOCAL,'session',None)
    if session is None or not session['enabled']:
        return _graph(code)
    if len(code)<session['min_bytes']:
        session['bypassed']+=1
        return _graph(code)
    entries = session['entries']
    fresh = None
    if code not in entries:
        facts = _graph(code)
        fresh = facts
        frozen_rows = tuple(FrozenInstruction(row.opcode, row.argument, row.label, row.target, row.offset, row.size, row.prefixes)
                            for row in facts['rows'])
        frozen = MappingProxyType(dict(rows=frozen_rows, starts=frozenset(facts['starts']),
                                       depths=MappingProxyType(dict(facts['depths'])),
                                       maximum=facts['maximum'], complete=facts['complete']))
        # Keep peak cache retention bounded in large folder workers.
        if len(entries) >= 128:
            entries.clear()
        entries[code] = frozen
        session['misses'] += 1
    else:
        session['hits'] += 1
    frozen = entries[code]
    if not mutable:
        return frozen
    if fresh is not None:
        return fresh
    rows = []
    for operation, argument, label, target, offset, size, prefixes in frozen['rows']:
        row = Instruction(operation, argument, label, target)
        row.offset, row.size = offset, size
        row.prefixes = prefixes
        rows.append(row)
    return dict(rows=rows, starts=set(frozen['starts']), depths=dict(frozen['depths']),
                maximum=frozen['maximum'], complete=frozen['complete'])


def validate(code_object, allow_unreachable_invalid=False):
    try:
        facts = graph(code_object.co_code, mutable=False)
        # Ordinary stack analysis deliberately excludes interpreter-managed
        # exception entries. Reachability for INVALID opcode admission must
        # nevertheless include them, or a live exception handler could be
        # mistaken for an unreachable poison island.
        by_offset = dict((row.offset, row) for row in facts['rows'])
        reachable_offsets, queue = set(), deque([0]) if facts['rows'] else deque()
        while queue:
            offset = queue.popleft()
            if offset in reachable_offsets:
                continue
            row = by_offset[offset]
            reachable_offsets.add(offset)
            following = row.offset + row.size
            queue.extend(target for target, _jump in successors(row, following, len(code_object.co_code)))
            if row.target is not None and (row.name.startswith('SETUP_') or row.name == 'CALL_FINALLY'):
                queue.append(row.target)
        free_count = len(code_object.co_freevars) + len(code_object.co_cellvars)
        for row in facts['rows']:
            reachable = row.offset in reachable_offsets
            if row.name.startswith('<') and (reachable or not allow_unreachable_invalid):
                raise ValueError('invalid opcode')
            limits = ((opcode.hasconst, len(code_object.co_consts)),
                      (opcode.hasname, len(code_object.co_names)),
                      (opcode.haslocal, code_object.co_nlocals),
                      (opcode.hasfree, free_count), (opcode.hascompare, len(dis.cmp_op)))
            for operations, count in limits:
                if row.opcode in operations and row.argument >= count and (reachable or not allow_unreachable_invalid):
                    raise ValueError('table index out of range')
        if facts['maximum'] > code_object.co_stacksize:
            raise ValueError('declared stack size too small')
        return dict(valid=True, complete=facts['complete'], maximum=facts['maximum'])
    except (ValueError, KeyError, IndexError) as error:
        return dict(valid=False, error=str(error), complete=False)
