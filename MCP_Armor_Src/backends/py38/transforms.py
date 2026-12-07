# -*- coding: utf-8 -*-
"""3.8 wordcode-local rewrites with explicit evaluation/edge invariants."""
import opcode
import random
from MCP_Armor_Src.backends.py38.wordcode import (
    OP, Instruction, emit, graph, assemble, TERMINAL, UNCONDITIONAL)

SEQUENCE_SHAPES = (
    (('DUP_TOP',), ('ROT_TWO', 'POP_TOP')),
    (('DUP_TOP',), ('ROT_THREE', 'ROT_THREE', 'POP_TOP')),
    (('DUP_TOP', 'ROT_TWO'), ('ROT_TWO', 'POP_TOP')))


def prove_sequence(prefix, suffix):
    stack = ['LEFT']
    def step(name):
        if name == 'DUP_TOP':
            stack.append(stack[-1])
        elif name == 'POP_TOP':
            stack.pop()
        elif name == 'ROT_TWO':
            stack[-2:] = stack[-1:] + stack[-2:-1]
        elif name == 'ROT_THREE':
            stack[-3:] = stack[-1:] + stack[-3:-1]
        else:
            raise ValueError('unknown stack template')
    for name in prefix:
        step(name)
    stack.append('RIGHT')
    for name in suffix:
        step(name)
    if stack != ['LEFT', 'RIGHT']:
        raise ValueError('sequence does not preserve operands')


def sequence_windows(facts, config, rng):
    before, after, occupied, counts = {}, {}, set(), {}
    rows = facts['rows']
    starts = facts['starts']
    sites = 0
    for index in range(len(rows) - 3):
        if sites >= config['sequence_limit']:
            break
        left, right, binary, store = rows[index:index + 4]
        if (left.name not in ('LOAD_FAST', 'LOAD_CONST') or
                right.name not in ('LOAD_FAST', 'LOAD_CONST') or
                not binary.name.startswith('BINARY_') or store.name != 'STORE_FAST' or
                any(row.offset in occupied for row in (left, right, binary, store)) or
                any(row.offset in starts for row in (right, binary, store)) or
                any(row.offset not in facts['depths'] for row in (left, right, binary, store)) or
                rng.randrange(100) >= config['ratio']):
            continue
        choices = [n for n in range(len(SEQUENCE_SHAPES)) if counts.get(n, 0) < config['template_repeat']]
        if not choices:
            break
        choice = rng.choice(choices)
        prefix, suffix = SEQUENCE_SHAPES[choice]
        prove_sequence(prefix, suffix)
        after[left.offset] = [emit(name) for name in prefix]
        before[binary.offset] = [emit(name) for name in suffix]
        occupied.update(row.offset for row in (left, right, binary, store))
        counts[choice] = counts.get(choice, 0) + 1
        sites += 1
    return before, after, dict(sequences=sites, sequence_templates=counts)


def redirect_edges(code, config, rng):
    facts = graph(code)
    if not facts['complete']:
        return code, 0, 'exception-control-flow'
    rows = facts['rows']
    inverse = {OP['POP_JUMP_IF_FALSE']: OP['POP_JUMP_IF_TRUE'],
               OP['POP_JUMP_IF_TRUE']: OP['POP_JUMP_IF_FALSE']}
    out, count = [], 0
    for row in rows:
        if (row.opcode in inverse and count < config['edge_limit'] and
                row.offset + row.size < len(code) and rng.randrange(100) < config['ratio']):
            # Execute exactly one original truth test; only destinations swap.
            taken, following = row.target, row.offset + row.size
            out.append(emit('POP_JUMP_IF_TRUE' if row.opcode == OP['POP_JUMP_IF_FALSE'] else
                            'POP_JUMP_IF_FALSE', label=row.label, target=following))
            out.append(emit('JUMP_ABSOLUTE', target=taken))
            count += 1
        else:
            out.append(row)
    return assemble(out), count, None


def shuffle_blocks(code, config, rng):
    facts = graph(code)
    if not facts['complete']:
        return code, 0, 'exception-control-flow'
    blocks, block = [], []
    for row in facts['rows']:
        if row.offset in facts['starts'] and block:
            blocks.append(block)
            block = []
        block.append(row)
    if block:
        blocks.append(block)
    if len(blocks) < 3 or len(blocks) > config['max_blocks']:
        return code, 0, 'block-count'
    original = [block[0].label for block in blocks]
    for block in blocks:
        last = block[-1]
        following = last.offset + last.size
        if last.name == 'FOR_ITER':
            # FOR_ITER is relative and must stay forward even when its target
            # block moves backwards. Use an adjacent absolute bridge.
            target = last.target
            bridge = ('iterator_exit', block[0].label)
            last.target = bridge
            block.extend((emit('JUMP_ABSOLUTE', target=following),
                          emit('JUMP_ABSOLUTE', label=bridge, target=target)))
        elif last.name == 'JUMP_FORWARD':
            last.opcode = OP['JUMP_ABSOLUTE']
        elif last.name not in TERMINAL and last.name not in UNCONDITIONAL:
            if following < len(code):
                block.append(emit('JUMP_ABSOLUTE', target=following))
    first, tail = blocks[0], blocks[1:]
    rng.shuffle(tail)
    if [block[0].label for block in tail] == original[1:]:
        tail = tail[1:] + tail[:1]
    ordered = [first] + tail
    moved = sum(block[0].label != old for block, old in zip(ordered, original))
    return assemble([row for block in ordered for row in block]), moved, None


def insert_split_gates(rows, interval=18, bad_units=2, nop_bloat=2,
                       taunt_text=None, adaptive=False, shadow_loops=False,
                       shadow_allowed=False, taunt_const_index=0, rng=None):
    """Insert forward branches over dead poison rows in CPython 3.8 wordcode.

    The gate takes every ordinary incoming edge to the original instruction,
    then jumps over the cold payload. The original instruction receives a new
    label, so loop back-edges cannot accidentally enter the invalid rows.
    """
    rng = rng or random.Random(0)
    rows = list(rows)
    interval = max(1, min(1024, int(interval or 18)))
    stats = dict(split_gates=0, split_invalid_units=0, split_nops=0,
                 loop_shadow_gates=0, split_interval=interval)
    if len(rows) < interval + 4:
        return rows, stats
    if adaptive:
        if len(rows) > 900:
            interval = max(5, interval // 3)
        elif len(rows) > 350:
            interval = max(7, interval // 2)
        elif len(rows) < 80:
            interval = max(interval, 28)
    stats['split_interval'] = interval

    selected = set(range(interval, max(interval, len(rows) - 2), interval))
    shadow = set()
    if shadow_loops and shadow_allowed:
        loop_ops = ('FOR_ITER', 'JUMP_ABSOLUTE', 'SETUP_LOOP', 'CONTINUE_LOOP')
        shadow = set(index for index, row in enumerate(rows)
                     if index + 2 < len(rows) and row.name in loop_ops)
        selected.update(shadow)
    if not selected:
        return rows, stats

    bad_ops = [value for value in (255, 254, 251, 250, 249, 248, 247)
               if value < len(opcode.opname) and opcode.opname[value].startswith('<')]
    if bad_units and not bad_ops:
        return rows, stats
    output = []
    for index, row in enumerate(rows):
        if index not in selected:
            output.append(row)
            continue

        original_label = row.label
        body_label = ('mcp_split_body', index, row.offset)
        row.label = body_label
        gate = emit('JUMP_FORWARD', label=original_label, target=body_label)
        output.append(gate)
        for _unused in range(max(0, min(12, int(nop_bloat or 0)))):
            output.append(emit('NOP'))
            stats['split_nops'] += 1
        if taunt_text and index % 3 == 0:
            output.extend((emit('LOAD_CONST', taunt_const_index), emit('POP_TOP')))
        for _unused in range(max(0, min(8, int(bad_units or 0)))):
            value = rng.choice(bad_ops)
            output.append(Instruction(value, rng.randrange(256)))
            stats['split_invalid_units'] += 1
        stats['split_gates'] += 1
        if index in shadow:
            stats['loop_shadow_gates'] += 1
        output.append(row)
    return output, stats
