# -*- coding: utf-8 -*-
"""Read-only simplifier audit. It is a lower bound, not a security score.

Produces normalized instruction IR rather than executable bytes. No opcode
restoration, marshal input, or untrusted-code execution takes place here.
"""
from collections import deque
from MCP_Armor_Src.core import py27_opcode as op
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder import decode_instructions, _successor_specs

IDENTITIES=(('ROT_TWO','ROT_TWO'),('DUP_TOP','POP_TOP'),
            ('DUP_TOP','ROT_THREE','ROT_THREE','ROT_THREE','POP_TOP'),
            ('ROT_TWO','DUP_TOP','POP_TOP','ROT_TWO'),
            ('DUP_TOP','DUP_TOP','POP_TOP','POP_TOP'),
            ('DUP_TOP','ROT_TWO','ROT_TWO','POP_TOP'))


def simplify_audit(code,consts=()):
    instructions=decode_instructions(code)
    if not instructions:return dict(supported=True,instructions=0,unreachable=0,identity_removed=0,constant_folds=0,jump_chains=0,normalized=[])
    # A simple SETUP_EXCEPT has an explicit exception edge in the shared CFG.
    # Reachability can therefore include the handler without guessing its
    # runtime stack contents.  Finally/with and loop-unwind edges stay outside
    # this read-only normalizer's proof boundary.
    if any(op.opname[i.opcode] in ('EXTENDED_ARG','SETUP_FINALLY','SETUP_WITH','WITH_CLEANUP','BREAK_LOOP','CONTINUE_LOOP') for i in instructions):
        return dict(supported=False,reason='unmodeled-control-flow',instructions=len(instructions))
    by_offset={i.offset:i for i in instructions};seen=set();queue=deque([0])
    while queue:
        offset=queue.popleft()
        if offset in seen:continue
        if offset not in by_offset:return dict(supported=False,reason='invalid-target',instructions=len(instructions))
        seen.add(offset)
        for kind,target in _successor_specs(by_offset[offset],len(code)):
            if target is not None and target!=len(code):queue.append(target)
    targeted=set(i.target for i in instructions if i.offset in seen and i.target is not None)
    live=[i for i in instructions if i.offset in seen]
    fallthrough_jumps=0;filtered=[]
    for index,item in enumerate(live):
        if (op.opname[item.opcode] in ('JUMP_FORWARD','JUMP_ABSOLUTE') and
            index+1<len(live) and item.target==live[index+1].offset):
            fallthrough_jumps+=1
        else:filtered.append(item)
    live=filtered;removed=set();n=0;sequence_removed=0
    # Recognize the new sequence scaffolds too; otherwise this auditor would
    # unfairly make our own new templates appear harder than they are.
    sequence_patterns=((('DUP_TOP',),('ROT_TWO','POP_TOP')),
                       (('DUP_TOP',),('ROT_THREE','ROT_THREE','POP_TOP')),
                       (('DUP_TOP','ROT_TWO'),('ROT_TWO','POP_TOP')))
    for start in range(len(live)):
        if op.opname[live[start].opcode] not in ('LOAD_FAST','LOAD_CONST'):continue
        for prefix,suffix in sequence_patterns:
            width=1+len(prefix)+1+len(suffix)+1
            window=live[start:start+width]
            if len(window)!=width or any(i.offset in removed for i in window):continue
            if any(i.offset in targeted for i in window[1:]):continue
            names=tuple(op.opname[i.opcode] for i in window)
            if (names[1:1+len(prefix)]==prefix and names[1+len(prefix)] in ('LOAD_FAST','LOAD_CONST') and
                names[2+len(prefix):-1]==suffix and names[-1].startswith('BINARY_')):
                scaffolds=list(window[1:1+len(prefix)])+list(window[2+len(prefix):-1])
                removed.update(i.offset for i in scaffolds);sequence_removed+=len(scaffolds);break
    for start in range(len(live)):
        if live[start].offset in removed:continue
        for pattern in sorted(IDENTITIES,key=len,reverse=True):
            window=live[start:start+len(pattern)]
            if len(window)!=len(pattern):continue
            if any(window[i].next_offset!=window[i+1].offset for i in range(len(window)-1)):continue
            if any(i.offset in targeted for i in window[1:]):continue
            if tuple(op.opname[i.opcode] for i in window)==pattern:
                removed.update(i.offset for i in window);n+=len(window);break
    rows=[];folds=chains=0
    # Fold only pure numeric/tuple windows whose start has no internal target.
    for item in live:
        if item.offset in removed:continue
        name=op.opname[item.opcode]
        row=(name,item.argument,item.offset)
        if name=='LOAD_CONST' and item.argument<len(consts):row=('CONST',consts[item.argument],item.offset)
        if name in ('BINARY_XOR','BINARY_ADD','BINARY_SUBTRACT','BINARY_SUBSCR') and len(rows)>=2:
            a,b=rows[-2:]
            if a[0]==b[0]=='CONST' and b[2] not in targeted and item.offset not in targeted:
                value=None;ok=False
                if type(a[1]) is int and type(b[1]) is int and max(abs(a[1]),abs(b[1]))<=0x7fffffff:
                    if name=='BINARY_XOR':value=a[1]^b[1];ok=True
                    elif name=='BINARY_ADD':value=a[1]+b[1];ok=True
                    elif name=='BINARY_SUBTRACT':value=a[1]-b[1];ok=True
                elif name=='BINARY_SUBSCR' and type(a[1]) is tuple and type(b[1]) is int and -len(a[1])<=b[1]<len(a[1]):
                    value=a[1][b[1]];ok=True
                if ok:rows[-2:]=[('CONST',value,a[2])];folds+=1;continue
        if name in ('JUMP_ABSOLUTE','JUMP_FORWARD'):
            target=item.target;visited=set()
            while target in by_offset and target not in visited:
                visited.add(target);other=by_offset[target]
                if op.opname[other.opcode] not in ('JUMP_ABSOLUTE','JUMP_FORWARD'):break
                target=other.target;chains+=1
            row=('JUMP',target,item.offset)
        rows.append(row)
    # repr is bounded for reporting; do not serialize arbitrary object internals.
    def summary(value):
        if type(value) in (int,bool,str,float,type(None)):
            return repr(value)[:120]
        return '<%s>' % type(value).__name__
    normalized=[(name,(summary(value) if name=='CONST' else value),offset) for name,value,offset in rows]
    return dict(supported=True,instructions=len(instructions),unreachable=len(instructions)-len(seen),
                identity_removed=n,sequence_scaffolds_removed=sequence_removed,fallthrough_jumps_removed=fallthrough_jumps,constant_folds=folds,jump_chains=chains,
                normalized_count=len(rows),normalized=normalized)
