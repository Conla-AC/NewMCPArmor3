from MCP_Armor_Src.utils.encoding import byte_char, byte_value
# -*- coding: utf-8 -*-
"""Build and validate a basic-block graph from CPython 2.7 bytecode."""


from MCP_Armor_Src.core import py27_opcode as opcode
from collections import deque
from MCP_Armor_Src.bytecode_obf.analysis_cache import cached_decode

from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.model import BasicBlock, ControlFlowGraph, Edge, Instruction
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.stack import instruction_stack_effect


HAVE_ARGUMENT = opcode.HAVE_ARGUMENT
CONDITIONAL_NAMES = set(('POP_JUMP_IF_FALSE', 'POP_JUMP_IF_TRUE',
                         'JUMP_IF_FALSE_OR_POP', 'JUMP_IF_TRUE_OR_POP',
                         'FOR_ITER'))
UNCONDITIONAL_NAMES = set(('JUMP_ABSOLUTE', 'JUMP_FORWARD', 'CONTINUE_LOOP'))
TERMINAL_NAMES = set(('RETURN_VALUE', 'RAISE_VARARGS', 'BREAK_LOOP', 'STOP_CODE'))
EXCEPTION_NAMES = set(('SETUP_EXCEPT', 'SETUP_FINALLY', 'SETUP_WITH',
                       'WITH_CLEANUP', 'END_FINALLY'))


def _read_arg(code_bytes, offset):
    return byte_value(code_bytes[offset + 1]) | (byte_value(code_bytes[offset + 2]) << 8)


def _decode_instructions(code_bytes):
    instructions = []
    offset = 0
    size = len(code_bytes)
    while offset < size:
        opv = byte_value(code_bytes[offset])
        width = 3 if opv >= HAVE_ARGUMENT else 1
        if offset + width > size:
            raise ValueError('truncated bytecode instruction at %d' % offset)
        argument = _read_arg(code_bytes, offset) if width == 3 else None
        target = None
        if width == 3 and opv in opcode.hasjrel:
            target = offset + width + argument
        elif width == 3 and opv in opcode.hasjabs:
            target = argument
        instructions.append(Instruction(
            offset, opv, argument, width,
            code_bytes[offset:offset + width], target))
        offset += width
    return instructions


def decode_instructions(code_bytes):
    return cached_decode(code_bytes, _decode_instructions, Instruction)


def _successor_specs(item, code_size):
    name = opcode.opname[item.opcode]
    next_offset = item.next_offset
    if name == 'SETUP_LOOP':
        return [('fallthrough', next_offset)] if next_offset < code_size else []
    if name in CONDITIONAL_NAMES:
        result = [('taken', item.target)]
        if next_offset < code_size:
            result.append(('fallthrough', next_offset))
        return result
    if name in UNCONDITIONAL_NAMES:
        return [('jump', item.target)]
    if name in TERMINAL_NAMES:
        return []
    if name.startswith('SETUP_'):
        result = [('exception', item.target)]
        if next_offset < code_size:
            result.append(('fallthrough', next_offset))
        return result
    if next_offset < code_size:
        return [('fallthrough', next_offset)]
    return []


def _analyze_stack(instructions, code_size):
    by_offset = dict((item.offset, item) for item in instructions)
    depths = {0: 0}
    queue = deque([0])
    while queue:
        offset = queue.popleft()
        item = by_offset[offset]
        incoming = depths[offset]
        for kind, target in _successor_specs(item, code_size):
            # Exception edges enter handlers with an interpreter-managed
            # stack shape (traceback/value/type plus block-stack unwind).
            # Keep them in the CFG, but do not pretend that the ordinary
            # operand-stack model can prove their height.
            if kind == 'exception':
                continue
            effect = instruction_stack_effect(item, kind)
            if effect is None:
                return depths, False, 'unknown stack effect for %s' % opcode.opname[item.opcode]
            outgoing = incoming + effect
            if outgoing < 0:
                return depths, False, 'negative stack at %d' % offset
            if target is None or target == code_size:
                continue
            previous = depths.get(target)
            if previous is None:
                depths[target] = outgoing
                queue.append(target)
            elif previous != outgoing:
                return depths, False, 'stack merge mismatch at %d' % target
    return depths, True, None


def exception_protected_offsets(instructions, code_size):
    """Return instructions that must not be edited around exception blocks.

    This deliberately recognizes only simple SETUP_EXCEPT regions.  Finally,
    with, nested exception setup, and malformed/unclosed handlers conservatively
    protect the remainder of the function.  A protected opcode can still be
    decoded, relocated, and validated; this set only fences insertions and
    instruction rewrites.
    """
    protected = set()
    exception_setups = set(('SETUP_EXCEPT', 'SETUP_FINALLY', 'SETUP_WITH'))
    by_offset = dict((item.offset, index)
                     for index, item in enumerate(instructions))
    for index, item in enumerate(instructions):
        name = opcode.opname[item.opcode]
        if name not in exception_setups:
            continue
        start = item.next_offset
        end = code_size
        if name == 'SETUP_EXCEPT' and item.target in by_offset:
            target_index = by_offset[item.target]
            end_index = None
            for handler_index in range(target_index, len(instructions)):
                if opcode.opname[instructions[handler_index].opcode] == 'END_FINALLY':
                    end_index = handler_index
                    break
            scope_end = len(instructions) if end_index is None else end_index
            nested = any(
                opcode.opname[other.opcode] in exception_setups
                for other in instructions[index + 1:scope_end])
            if not nested and end_index is not None:
                end = instructions[end_index].next_offset
        for other in instructions:
            if start <= other.offset < end or other.offset == item.offset:
                protected.add(other.offset)
    return protected


def build_control_flow_graph(code_bytes, extra_leaders=None):
    instructions = decode_instructions(code_bytes)
    if not instructions:
        raise ValueError('empty bytecode')
    code_size = len(code_bytes)
    boundaries = set(item.offset for item in instructions)
    boundaries.add(code_size)
    leaders = set([0])
    for leader in extra_leaders or ():
        if leader not in boundaries or leader == code_size:
            raise ValueError('invalid extra block leader %d' % leader)
        leaders.add(leader)
    for item in instructions:
        name = opcode.opname[item.opcode]
        if item.target is not None:
            if item.target not in boundaries:
                raise ValueError('invalid jump target %d' % item.target)
            if item.target < code_size:
                leaders.add(item.target)
        if (name in CONDITIONAL_NAMES or name in UNCONDITIONAL_NAMES or
                name in TERMINAL_NAMES or name.startswith('SETUP_')):
            if item.next_offset < code_size:
                leaders.add(item.next_offset)

    ordered = sorted(leaders)
    blocks = []
    instruction_index = dict((item.offset, index)
                             for index, item in enumerate(instructions))
    for block_id, start in enumerate(ordered):
        end = ordered[block_id + 1] if block_id + 1 < len(ordered) else code_size
        start_index = instruction_index[start]
        body = []
        index = start_index
        while index < len(instructions) and instructions[index].offset < end:
            body.append(instructions[index])
            index += 1
        blocks.append(BasicBlock(block_id, start, body))

    block_by_start = dict((block.start, block) for block in blocks)
    edges = []
    for block in blocks:
        item = block.terminator
        for kind, target in _successor_specs(item, code_size):
            if target == code_size:
                continue
            target_block = block_by_start.get(target)
            if target_block is None:
                raise ValueError('edge target has no block: %d' % target)
            edge = Edge(block, target_block, kind)
            edges.append(edge)
            block.successors.append(edge)
            target_block.predecessors.append(edge)

    depths, stack_safe, unsafe_reason = _analyze_stack(instructions, code_size)
    graph = ControlFlowGraph(code_size, instructions, blocks, edges, depths,
                             stack_safe, unsafe_reason)
    # Materialize edge-local stack facts once.  All ByteCode_Flow transforms
    # can now use the same compatibility gate instead of reimplementing the
    # conditional/iterator stack rules independently.
    for edge in edges:
        source = edge.source.terminator
        if edge.kind == 'exception':
            # Exception handlers start with a CPython-managed stack shape;
            # expose no false ordinary-stack proof for this edge.
            edge.stack_in = None
            edge.stack_out = None
            edge.stack_effect = None
            edge.stack_compatible = False
            continue
        edge.stack_in = depths.get(source.offset)
        edge.stack_out = depths.get(edge.target.start)
        edge.stack_effect = instruction_stack_effect(source, edge.kind)
        if (edge.stack_in is not None and edge.stack_out is not None and
                edge.stack_effect is not None):
            edge.stack_compatible = (
                edge.stack_in + edge.stack_effect == edge.stack_out and
                edge.stack_out >= 0)
    graph.conditional_opcodes = set(
        opcode.opmap[name] for name in ('POP_JUMP_IF_FALSE', 'POP_JUMP_IF_TRUE')
        if name in opcode.opmap)
    graph.has_exception_flow = any(opcode.opname[item.opcode] in EXCEPTION_NAMES
                                   for item in instructions)
    graph.validate()
    return graph
