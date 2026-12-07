# -*- coding: utf-8 -*-
"""Bounded, proof-gated CPython 2.7 state/edge/call rewrites.

Never used for exception regions, generators, closures or reflective code.
All state arithmetic operates on our own integers, never user operands.
"""
from MCP_Armor_Src.core import py27_opcode as op
from MCP_Armor_Src.bytecode_obf.model import rebuild_code
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder import build_control_flow_graph
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.relocator import encode_oparg, relocate_stream, RelocationLayout
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.validator import validate_code_object_layout
from MCP_Armor_Src.utils.encoding import byte_char

OP = op.opmap


def _schedule(co, graph):
    """Exchange independent first writes of immutable constants, within a block.

    No overwritten objects (and thus no __del__) or unbound reads move.
    """
    writes = {}
    first_read = {}
    for item in graph.instructions:
        if item.opcode in (OP['STORE_FAST'], OP['DELETE_FAST']):
            writes[item.argument] = writes.get(item.argument, 0) + 1
        if item.opcode == OP['LOAD_FAST']:
            first_read.setdefault(item.argument, item.offset)
    args = co.co_argcount + bool(co.co_flags & 4) + bool(co.co_flags & 8)
    pieces = dict((i.offset, i.raw) for i in graph.instructions)
    moved = 0
    for block in graph.blocks:
        rows = block.instructions
        index = 0
        while index + 3 < len(rows):
            a, b, c, d = rows[index:index + 4]
            if (a.opcode == c.opcode == OP['LOAD_CONST'] and
                    b.opcode == d.opcode == OP['STORE_FAST'] and
                    b.argument != d.argument and min(b.argument, d.argument) >= args and
                    writes[b.argument] == writes[d.argument] == 1 and
                    first_read.get(b.argument, len(co.co_code)) > d.offset and
                    first_read.get(d.argument, len(co.co_code)) > d.offset and
                    type(co.co_consts[a.argument]) in (int, bool, type(None)) and
                    type(co.co_consts[c.argument]) in (int, bool, type(None))):
                pieces[a.offset], pieces[b.offset] = c.raw, d.raw
                pieces[c.offset], pieces[d.offset] = a.raw, b.raw
                moved += 1
                index += 4
            else:
                index += 1
    return b''.join(pieces[i.offset] for i in graph.instructions), moved


def rewrite(co, config, rng, budget, report):
    graph = build_control_flow_graph(co.co_code)
    report.update(runtime_constants=0, runtime_edges=0, call_bridges=0,
                  scheduled_pairs=0, regions=0)
    forbidden = ('BREAK_LOOP', 'CONTINUE_LOOP', 'EXTENDED_ARG', 'YIELD_VALUE')
    if (not graph.stack_safe or graph.has_exception_flow or
            any(op.opname[i.opcode] in forbidden for i in graph.instructions)):
        report['skip'] = 'advanced-control-flow-fence'
        return co
    if len(graph.blocks) > config['max_blocks']:
        report['skip'] = 'advanced-block-budget'
        return co
    if config.get('instruction_schedule'):
        code, report['scheduled_pairs'] = _schedule(co, graph)
        graph = build_control_flow_graph(code)
    consts = list(co.co_consts)
    varnames = list(co.co_varnames)
    before, after = {}, {}
    prefix = b''
    state_mode = config.get('runtime_state') or config.get('region_routes')
    state_slot = len(varnames)
    states = {}

    def constant(value):
        if len(consts) >= 65535:
            raise ValueError('advanced constant budget')
        index = len(consts)
        consts.append(value)
        return encode_oparg(OP['LOAD_CONST'], index)

    if state_mode:
        private = '_mcp_s_%x' % rng.randrange(0x7fffffff)
        while private in varnames:
            private += '_'
        varnames.append(private)
        for block in graph.blocks:
            states[block.start] = rng.randint(65536, 0x7fffff)
        prefix = constant(states[0]) + encode_oparg(OP['STORE_FAST'], state_slot)

    for block in graph.blocks:
        for item in block.instructions:
            if item.offset not in graph.stack_depths:
                continue
            if rng.randrange(100) >= config['ratio']:
                continue
            if (config.get('runtime_state') and item.opcode == OP['LOAD_CONST'] and
                    item.argument != 0 and report['runtime_constants'] < config['constant_limit']):
                value = consts[item.argument]
                # Only CPython's cached-int range preserves `is` identity.
                if type(value) is int and -5 <= value <= 256:
                    item.argument = len(consts)
                    constant(value ^ states[block.start])
                    after[item.offset] = (encode_oparg(OP['LOAD_FAST'], state_slot) +
                                          byte_char(OP['BINARY_XOR']))
                    report['runtime_constants'] += 1
            if (config.get('call_bridges') and item.opcode == OP['CALL_FUNCTION'] and
                    item.argument <= 8 and report['call_bridges'] < config['sequence_limit']):
                # Positional-only calls: arguments are already evaluated.
                # Build a real tuple, never call a user iterator or mapping.
                before[item.offset] = encode_oparg(OP['BUILD_TUPLE'], item.argument)
                if rng.randrange(2):
                    before[item.offset] += encode_oparg(OP['BUILD_MAP'], 0)
                    item.opcode = OP['CALL_FUNCTION_VAR_KW']
                else:
                    item.opcode = OP['CALL_FUNCTION_VAR']
                item.argument = 0
                report['call_bridges'] += 1

    routes = []
    if state_mode:
        for edge in graph.edges:
            if not edge.stack_compatible:
                raise ValueError('advanced edge has no stack proof')
            source, target = edge.source.start, edge.target.start
            delta = states[source] ^ states[target]
            transition = (encode_oparg(OP['LOAD_FAST'], state_slot) + constant(delta) +
                          byte_char(OP['BINARY_XOR']) + encode_oparg(OP['STORE_FAST'], state_slot))
            terminator = edge.source.terminator
            if edge.kind == 'fallthrough':
                after[terminator.offset] = after.get(terminator.offset, b'') + transition
            else:
                routes.append((terminator.offset, target, transition))
            report['runtime_edges'] += 1
    layout = RelocationLayout(graph, len(prefix),
        dict((i, len(v)) for i, v in before.items()),
        dict((i, len(v)) for i, v in after.items()))
    overrides, suffix = {}, []
    cursor = layout.main_end
    rng.shuffle(routes)
    # Region gateways are shared by target, distinct from edge-local state
    # updates. No branch can enter the middle of a transition.
    gateways = {}
    if config.get('region_routes'):
        targets = sorted(set(target for _offset, target, _transition in routes))
        blocks_by_start=dict((block.start,block.block_id) for block in graph.blocks)
        groups={}
        for target in targets:groups.setdefault(blocks_by_start[target]//8,[]).append(target)
        order=list(groups);rng.shuffle(order);targets=[]
        for group in order:
            rng.shuffle(groups[group]);targets.extend(groups[group])
        base = cursor + sum(len(row[2]) + 3 for row in routes)
        gateways = dict((target, base + index * 3) for index, target in enumerate(targets))
        report['regions'] = len(groups)
    for offset, target, transition in routes:
        overrides[offset] = cursor
        end = gateways.get(target, layout.mapped_target(target))
        part = transition + encode_oparg(OP['JUMP_ABSOLUTE'], end)
        suffix.append(part)
        cursor += len(part)
    for target, address in sorted(gateways.items(), key=lambda row: row[1]):
        suffix.append(encode_oparg(OP['JUMP_ABSOLUTE'], layout.mapped_target(target)))
    code, _layout = relocate_stream(graph, prefix, before, after, overrides, b''.join(suffix))
    if len(code) - len(co.co_code) > budget or len(code) > config['max_code_bytes']:
        report['skip'] = 'advanced-growth-budget'
        return co
    checked = validate_code_object_layout(co, code, consts, co.co_names, varnames, co.co_stacksize + 3)
    if not checked.valid or not checked.stack_complete:
        report['skip'] = 'advanced-validation-failed'
        return co
    return rebuild_code(co, consts=consts, code_bytes=code, varnames=varnames,
                        nlocals=len(varnames), stacksize=co.co_stacksize + 3)
