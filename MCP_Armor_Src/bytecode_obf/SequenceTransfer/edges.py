# -*- coding: utf-8 -*-
"""Conditional inversion plus explicit bridge; preserve truth evaluation once."""
from MCP_Armor_Src.core import py27_opcode as opcode
from MCP_Armor_Src.utils.encoding import byte_char
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder import build_control_flow_graph
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.relocator import relocate_stream, encode_oparg
OP=opcode.opmap


def redirect_edges(code,rng,ratio,limit,budget):
    graph=build_control_flow_graph(code)
    inverse={OP['POP_JUMP_IF_FALSE']:OP['POP_JUMP_IF_TRUE'],OP['POP_JUMP_IF_TRUE']:OP['POP_JUMP_IF_FALSE']}
    selected=[]
    for i in graph.instructions:
        if len(selected)>=limit or (len(selected)+1)*3>budget:break
        if i.opcode in inverse and i.next_offset<len(code) and rng.randrange(100)<ratio:selected.append(i)
    if not selected:return code,0
    after={i.offset:encode_oparg(OP['JUMP_ABSOLUTE'],0) for i in selected}
    raw,layout=relocate_stream(graph,after=after)
    out=bytearray(raw)
    for i in selected:
        pos=layout.instruction_offsets[i.offset]
        out[pos:pos+3]=bytearray(encode_oparg(inverse[i.opcode],layout.entry_offsets[i.next_offset]))
        out[pos+3:pos+6]=bytearray(encode_oparg(OP['JUMP_ABSOLUTE'],layout.mapped_target(i.target)))
    # This module executes only in the Python 2 target worker.
    return str(out),len(selected)
