# -*- coding: utf-8 -*-
"""Local constant encodings; never infer types of dynamic operands."""
from MCP_Armor_Src.core import py27_opcode as opcode
from MCP_Armor_Src.utils.encoding import byte_char
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.relocator import encode_oparg
OP=opcode.opmap


def encode_cached_integer(value, start, rng, block_state=0):
    # The target is CPython 2.7: only its cached-small-int range has identity
    # preserved when reconstructed. Other integers and strings stay objects.
    if type(value) is not int or not -5 <= value <= 256: return None
    # Each basic block gets a different compile-time state salt.  The
    # arithmetic remains ordinary CPython 2.7 bytecode, but identical cached
    # integers no longer share a uniform operand recipe across the function.
    state=int(block_state or 0)&0xffff
    salt=(rng.randint(257,65535)^((state*0x9e37)&0xffff))&0xffff
    if salt<257:salt+=257
    mode=(rng.randrange(3)+(state%3))%3
    if mode==0: extras=[value ^ salt,salt];operation=OP['BINARY_XOR']
    elif mode==1: extras=[value + salt,salt];operation=OP['BINARY_SUBTRACT']
    else: extras=[value - salt,salt];operation=OP['BINARY_ADD']
    suffix=encode_oparg(OP['LOAD_CONST'],start+1)+byte_char(operation)
    return extras,suffix,mode


def compact_unused_constants(code,consts):
    """Drop original numeric slots no longer referenced; preserve slot zero."""
    from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder import decode_instructions
    ins=decode_instructions(code);used={0}
    used.update(i.argument for i in ins if i.opcode==OP['LOAD_CONST'])
    # Retain nested code constants even if unused; recursive metadata matters.
    import types
    used.update(i for i,v in enumerate(consts) if isinstance(v,types.CodeType))
    indices=sorted(used);mapping={old:new for new,old in enumerate(indices)}
    output=[]
    for i in ins:
        output.append(encode_oparg(i.opcode,mapping[i.argument]) if i.opcode==OP['LOAD_CONST'] else i.raw)
    return b''.join(output),[consts[i] for i in indices]
