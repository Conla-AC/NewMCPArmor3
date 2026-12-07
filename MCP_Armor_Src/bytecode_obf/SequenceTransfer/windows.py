# -*- coding: utf-8 -*-
"""Verified same-order expression windows; no new locals or helper calls."""
from MCP_Armor_Src.core import py27_opcode as opcode
from MCP_Armor_Src.utils.encoding import byte_char
OP = opcode.opmap


def sequence_windows(graph, rng, ratio, limit, budget, repeat_limit=2,
                     allowed_offsets=None):
    """Return insertion maps for load/load/binary/store windows.

    Duplicate the first loaded operand, then remove the duplicate before the
    original binary operation. Evaluation order, overloaded operator dispatch
    and references present at the operation boundary are unchanged.
    """
    targets = set(i.target for i in graph.instructions if i.target is not None)
    instructions = graph.instructions
    before, after, counts, occupied = {}, {}, {}, set()
    made = used = 0
    variants = ((('DUP_TOP',), ('ROT_TWO', 'POP_TOP')),
                (('DUP_TOP',), ('ROT_THREE', 'ROT_THREE', 'POP_TOP')),
                (('DUP_TOP', 'ROT_TWO'), ('ROT_TWO', 'POP_TOP')))
    for n in range(len(instructions) - 3):
        a,b,op,store = instructions[n:n+4]
        if made >= limit: break
        if any(i.offset in occupied for i in (a,b,op,store)): continue
        if allowed_offsets is not None and any(
                i.offset not in allowed_offsets for i in (a,b,op,store)):
            continue
        if (a.opcode not in (OP['LOAD_FAST'],OP['LOAD_CONST']) or
            b.opcode not in (OP['LOAD_FAST'],OP['LOAD_CONST']) or
            not opcode.opname[op.opcode].startswith('BINARY_') or
            store.opcode != OP['STORE_FAST'] or
            any(i.offset in targets for i in (b,op,store))): continue
        if rng.randrange(100) >= ratio: continue
        available = [i for i in range(len(variants)) if counts.get(i,0) < repeat_limit]
        if not available: break
        choice = rng.choice(available);prefix,suffix=variants[choice]
        cost = len(prefix)+len(suffix)
        if used+cost > budget: continue
        after[a.offset] = b''.join(byte_char(OP[x]) for x in prefix)
        before[op.offset] = b''.join(byte_char(OP[x]) for x in suffix)
        counts[choice] = counts.get(choice,0)+1
        occupied.update(i.offset for i in (a,b,op,store)); made+=1; used+=cost
    return before,after,dict(sites=made,bytes=used,templates=counts),occupied
