# -*- coding: utf-8 -*-
"""Conservative IR superoperators, dependency scheduling and audit metrics."""
from MCP_Armor_Src.ast_obf.VM.isa import FUSIBLE, split_operation


def leaders(compiler):
    result = set([0])
    for i, row in enumerate(compiler.instructions):
        name, _fused, variant = split_operation(row[0])
        row = list(row)
        if variant == 2: row[2],row[3] = row[3],row[2]
        field = {'JUMP':1, 'JTRUE':2, 'JFALSE':2, 'NEXT':3}.get(name)
        if field is not None and 0 <= row[field] < len(compiler.instructions): result.add(row[field])
        if name in ('JUMP','JTRUE','JFALSE','NEXT','RETURN') and i+1 < len(compiler.instructions): result.add(i+1)
        if i and compiler.instruction_handlers[i] != compiler.instruction_handlers[i-1]: result.add(i)
    for ctx in compiler.exception_contexts:
        result.update(start for _typ, start in ctx['clauses'])
    return result


def normalize_ir(rows):
    """De-alias and unfold superoperators, including relocated branch indices."""
    expanded=[];mapping={}
    for index,raw in enumerate(rows):
        mapping[index]=len(expanded)
        row=list(raw);base,fused,variant=split_operation(row[0]);row[0]=base
        if variant==2:row[2],row[3]=row[3],row[2]
        if fused:
            destination=row[4];row[4]=-1
            expanded.append(row)
            expanded.append(['MOVE',destination,row[1],-1,-1,-1])
        else:expanded.append(row)
    mapping[len(rows)]=len(expanded)
    for row in expanded:
        field={'JUMP':1,'JTRUE':2,'JFALSE':2,'NEXT':3}.get(row[0])
        if field is not None:row[field]=mapping[row[field]]
    return expanded


def optimize(compiler, rng, superops=True, schedule=True, variants=True):
    original = len(compiler.instructions)
    starts = leaders(compiler)
    rows = compiler.instructions
    # Only immutable constant loads can be reordered without evaluating user
    # operators, changing unbound-local error order, or invoking arbitrary code.
    scheduled = 0
    if schedule:
        for i in range(1, len(rows)):
            a,b = rows[i-1:i+1]
            if (i not in starts and a[0] == b[0] == 'CONST' and a[1] != b[1]
                    and type(compiler.constants[a[2]]) in (int,bool,type(None))
                    and type(compiler.constants[b[2]]) in (int,bool,type(None))
                    and rng.randrange(2)):
                rows[i-1],rows[i] = b,a
                scheduled += 1
    scheduled_snapshot=[list(row) for row in rows]
    output=[]; handlers=[]; remap={}; merged=0; index=0
    while index < len(rows):
        row=list(rows[index]); remap[index]=len(output)
        if (superops and index+1 < len(rows) and index+1 not in starts
                and row[0] in FUSIBLE and rows[index+1][0] == 'MOVE'
                and rows[index+1][2] == row[1]):
            row[0] += '_STORE';row[4]=rows[index+1][1]
            remap[index+1]=len(output);merged+=1;index+=1
        output.append(row);handlers.append(compiler.instruction_handlers[index]);index+=1
    remap[len(rows)] = len(output)
    for row in output:
        field={'JUMP':1,'JTRUE':2,'JFALSE':2,'NEXT':3}.get(row[0])
        if field is not None: row[field]=remap[row[field]]
    for ctx in compiler.exception_contexts:
        ctx['clauses']=[(typ,remap[start]) for typ,start in ctx['clauses']]
    aliases={}
    if variants:
        for row in output:
            variant=rng.randrange(3)
            if variant:
                row[0]+='_V'+str(variant)
                # Variant 2 physically exchanges operand fields B/C; handler
                # interpretation is independently changed to match.
                if variant==2:row[2],row[3]=row[3],row[2]
            aliases[variant]=aliases.get(variant,0)+1
    normalized=normalize_ir(output)
    roundtrip=(normalized==scheduled_snapshot)
    if not roundtrip:raise ValueError('VM superoperator audit mismatch')
    compiler.instructions=output;compiler.instruction_handlers=handlers
    compiler.used_ops=set(row[0] for row in output)
    return dict(original_instructions=original,instructions=len(output),
                superoperators=merged,scheduled_pairs=scheduled,variants=aliases,
                audit_roundtrip_equal=roundtrip,
                audit_expanded_operations=sum(2 if split_operation(r[0])[1] else 1 for r in output),
                opcode_histogram=dict((op,sum(1 for r in output if r[0]==op)) for op in compiler.used_ops))
