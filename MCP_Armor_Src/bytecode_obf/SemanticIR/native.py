# -*- coding: utf-8 -*-
"""Independent byte encoders and validators for 2.7.18 and 3.8 wordcode."""
import sys
from MCP_Armor_Src.bytecode_obf.SemanticIR.planner import plan
from MCP_Armor_Src.bytecode_obf.SemanticIR.lines import remap_lnotab


def _peak(rows, expected):
    depth=0;maximum=0
    for name,arg in rows:
        if name.startswith('LOAD_'):depth+=1
        elif name=='STORE_FAST':depth-=1
        elif name.startswith('BINARY_'):depth-=1
        if depth<0:raise ValueError('negative generated integer stack')
        maximum=max(maximum,depth)
    if depth!=expected:raise ValueError('generated integer stack effect mismatch')
    return maximum


def _extra_stack(result):
    return max([_peak(result['prefix'],0)]+[_peak(rows,1) for rows in result['replacements'].values()])


def _constants(values):
    generated={}
    def index(operation,value):
        if operation=='LOAD_ARENA':
            values.append(value);return len(values)-1
        if value not in generated:
            values.append(value);generated[value]=len(values)-1
        return generated[value]
    return index


def apply(code, config, rng, budget):
    try:
        return _py27(code,config,rng,budget) if sys.version_info[:2]==(2,7) else _py38(code,config,rng,budget)
    except (ValueError,KeyError,IndexError,TypeError) as error:
        return code,dict(committed=False,skip='native-proof-or-codec:'+type(error).__name__+':'+str(error),sites=0)


def _py27(code,config,rng,budget):
    from MCP_Armor_Src.core import py27_opcode as op
    from MCP_Armor_Src.bytecode_obf.model import rebuild_code
    from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder import build_control_flow_graph
    from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.relocator import relocate_stream,encode_oparg
    from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.validator import validate_code_object_layout
    graph=build_control_flow_graph(code.co_code)
    if (not graph.stack_safe or graph.has_exception_flow or
            any(item.opcode not in op.opmap.values() or op.opname[item.opcode] in
                ('EXTENDED_ARG',) for item in graph.instructions)):
        return code,dict(committed=False,skip='exception-extendedarg-or-unproved-cfg',sites=0)
    sites=[(item.offset,item.argument) for item in graph.instructions
           if item.opcode==op.opmap['LOAD_CONST'] and item.offset in graph.stack_depths]
    regions=dict((item.offset,block.block_id) for block in graph.blocks for item in block.instructions)
    cost=lambda rows:sum(3 if name in ('LOAD_CONST_VALUE','LOAD_ARENA','LOAD_FAST','STORE_FAST') else 1 for name,arg in rows)
    result,report=plan(code,sites,regions,config,rng,budget,cost)
    if result is None:return code,report
    consts=result['consts'];index=_constants(consts)
    def emit(rows):
        output=[]
        for name,arg in rows:
            if name in ('LOAD_CONST_VALUE','LOAD_ARENA'):arg=index(name,arg);name='LOAD_CONST'
            output.append(encode_oparg(op.opmap[name],arg) if arg is not None else chr(op.opmap[name]))
        return b''.join(output)
    prefix=emit(result['prefix']);before={}
    for item in graph.instructions:
        if item.offset in result['replacements']:
            before[item.offset]=emit(result['replacements'][item.offset])
            item.opcode=op.opmap['NOP'];item.argument=None;item.size=1;item.raw=chr(item.opcode)
    binary,layout=relocate_stream(graph,prefix=prefix,before=before)
    if len(binary)-len(code.co_code)>budget or len(binary)>config['max_code_bytes']:
        report['skip']='final-growth-budget';return code,report
    stack=code.co_stacksize+_extra_stack(result)
    checked=validate_code_object_layout(code,binary,consts,code.co_names,result['varnames'],stack)
    if not checked.valid or not checked.stack_complete:
        report['skip']='final-stack-cfg-validation';return code,report
    output=rebuild_code(code,code_bytes=binary,consts=consts,varnames=result['varnames'],
                        nlocals=len(result['varnames']),stacksize=stack,
                        lnotab=remap_lnotab(code,layout.entry_offsets,len(binary)))
    report.update(committed=True,added_bytes=len(binary)-len(code.co_code),validation='py27-cfg-stack-and-indices')
    return output,report


def _py38(code,config,rng,budget):
    from MCP_Armor_Src.backends.py38.codeobjects import require_py38
    from MCP_Armor_Src.backends.py38.wordcode import graph,emit,assemble,validate
    require_py38();facts=graph(code.co_code)
    if not facts['complete'] or any(row.name.startswith('<') for row in facts['rows']):
        return code,dict(committed=False,skip='exception-or-unproved-cfg',sites=0)
    sites=[(row.offset,row.argument) for row in facts['rows'] if row.name=='LOAD_CONST' and row.offset in facts['depths']]
    leaders=sorted(facts['starts']);region=0;regions={}
    for row in facts['rows']:
        if row.offset in facts['starts']:region+=1
        regions[row.offset]=region
    # Account for a widened constant/local index, not only the two-byte unit.
    cost=lambda rows:sum(4 if name in ('LOAD_CONST_VALUE','LOAD_ARENA','LOAD_FAST','STORE_FAST') else 2 for name,arg in rows)
    result,report=plan(code,sites,regions,config,rng,budget,cost)
    if result is None:return code,report
    consts=result['consts'];index=_constants(consts)
    def convert(rows):
        output=[]
        for name,arg in rows:
            if name in ('LOAD_CONST_VALUE','LOAD_ARENA'):arg=index(name,arg);name='LOAD_CONST'
            output.append(emit(name,0 if arg is None else arg))
        return output
    rows=convert(result['prefix'])
    for row in facts['rows']:
        if row.offset in result['replacements']:
            replacement=convert(result['replacements'][row.offset]);replacement[0].label=row.label;rows.extend(replacement)
        else:rows.append(row)
    binary=assemble(rows)
    positions=dict((row.label,row.offset) for row in rows if isinstance(row.label,int))
    if len(binary)-len(code.co_code)>budget or len(binary)>config['max_code_bytes']:
        report['skip']='final-growth-budget';return code,report
    output=code.replace(co_code=binary,co_consts=tuple(consts),co_varnames=tuple(result['varnames']),
                        co_nlocals=len(result['varnames']),co_stacksize=code.co_stacksize+_extra_stack(result),
                        co_lnotab=remap_lnotab(code,positions,len(binary)))
    checked=validate(output)
    if not checked['valid'] or not checked['complete']:
        report['skip']='final-stack-cfg-validation';return code,report
    report.update(committed=True,added_bytes=len(binary)-len(code.co_code),validation='py38-wordcode-stack-and-indices')
    return output,report
