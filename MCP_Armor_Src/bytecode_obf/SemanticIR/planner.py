# -*- coding: utf-8 -*-
"""Native constant/index regions coupled through path-dependent private shares."""
import time
import types
from MCP_Armor_Src.bytecode_obf.SemanticIR import enabled
from MCP_Armor_Src.bytecode_obf.SemanticIR.expressions import (
    constant as C,local as L,binary as B,instructions,equivalent,select)

FENCES=frozenset(('locals','vars','eval','exec','execfile','compile','inspect','_getframe',
                  'currentframe','f_locals','func_code','__code__','getrefcount'))
MASK=(1<<20)-1


def decode(bank, left=None, right=None):
    a=L(bank['left']) if left is None else left
    b=L(bank['right']) if right is None else right
    return B(bank['kind'],a,b)


def encode(bank, value, right):
    if bank['kind']=='xor':return B('xor',value,right)
    if bank['kind']=='add':return B('sub',value,right)
    return B('add',value,right)


def rotation(bank, neighbor, next_slot, decoded_slot, step, salt):
    """Preserve decode(left,right)==seed for every branch/loop visit count.

    Next mask depends on the neighboring live bank; no source operand, user
    method, global lookup or Python call is introduced by these instructions.
    """
    next_value=B('and',B('add',B('xor',L(bank['right']),L(neighbor['right'])),C(step)),C(MASK))
    next_value=B('xor',next_value,C(salt))
    original=decode(bank)
    new_left=encode(bank,original,next_value)
    if not equivalent(original,decode(bank,new_left,next_value)):
        raise ValueError('share transition lacks algebraic proof')
    rows=instructions(original)+[('STORE_FAST',decoded_slot)]
    rows+=instructions(next_value)+[('STORE_FAST',next_slot)]
    rows+=instructions(encode(bank,L(decoded_slot),L(next_slot)))+[('STORE_FAST',bank['left'])]
    rows+=[('LOAD_FAST',next_slot),('STORE_FAST',bank['right'])]
    return rows


def plan(code, sites, regions, config, rng, budget, unit_cost):
    started=time.time()
    report=dict(version=1,committed=False,sites=0,generated_candidates=0,
        proofs_checked=0,rotations=0,banks=0,grammars={},recipes=[],
        rejection_counts=dict(cost=0,repeat=0,folded=0),skip=None,
        audit_scope='bounded-local-integer-simplification-not-security-strength',
        prerequisites=['private-exact-integer-carrier'],fence_counts={})
    if not enabled(config):
        report['skip']='audit-only' if config.get('selection_audit') else 'disabled'
        return None,report
    reason=None
    if not code.co_flags & 1 or not code.co_flags & 2:reason='not-optimized-function'
    elif code.co_flags & (0x20|0x80|0x200):reason='suspendable-function'
    elif code.co_cellvars or code.co_freevars:reason='closure-cell-abi'
    elif FENCES.intersection(code.co_names):reason='reflection-or-reference-count'
    if reason:
        report['skip']=reason;return None,report
    banks=[];slots=list(code.co_varnames)
    kinds=['xor','add','sub'] if config.get('value_shares') else ['xor']
    if config.get('region_grammar'):rng.shuffle(kinds)
    kinds=kinds[:min(config['ir_banks'],len(kinds))]
    def slot():
        name='_mcp_ir_%x'%rng.randrange(0x7fffffff)
        while name in slots:name+='x'
        slots.append(name);return len(slots)-1
    prefix=[]
    for kind in kinds:
        seed=rng.randrange(257,65536);right=rng.randrange(1,MASK)
        bank=dict(kind=kind,seed=seed,left=slot(),right=slot())
        banks.append(bank)
        left=seed^right if kind=='xor' else seed-right if kind=='add' else seed+right
        prefix += [('LOAD_CONST_VALUE',left),('STORE_FAST',bank['left']),
                   ('LOAD_CONST_VALUE',right),('STORE_FAST',bank['right'])]
    next_slot,decoded_slot=slot(),slot()
    base_cost=unit_cost(prefix)
    allowance=min(budget,config['ir_budget_bytes'])
    if base_cost>=allowance:
        report['skip']='carrier-growth-budget';return None,report
    consts=list(code.co_consts);replacements={};used={};spent=base_cost
    grammar_rows=['bitwise','arithmetic','mixed']
    rng.shuffle(grammar_rows)
    bank_by_region={};grammar_by_region={}
    for offset,index in sites:
        if len(replacements)>=config['ir_sites']:break
        if rng.randrange(100)>=config['ratio']:continue
        value=code.co_consts[index]
        if isinstance(value,types.CodeType) or value is None:continue
        region=regions.get(offset,0)
        if region not in bank_by_region:
            bank_by_region[region]=len(bank_by_region)%len(banks) if config.get('region_grammar') else 0
            grammar_by_region[region]=grammar_rows[len(grammar_by_region)%len(grammar_rows)] if config.get('region_grammar') else 'mixed'
        bank_index=bank_by_region[region];bank=banks[bank_index]
        grammar=grammar_by_region[region]
        carrier=decode(bank)
        # Arithmetic changes apply only to cached exact ints. Every other
        # constant is accessed through its original object in a tuple arena.
        cached=(type(value) is int and -5<=value<=256)
        position=rng.randrange(4)
        desired=value if cached else position
        base=B('xor',C(desired^bank['seed']),carrier)
        transition=[]
        if config.get('dependency_weave'):
            neighbor=banks[(bank_index+1)%len(banks)]
            transition=rotation(bank,neighbor,next_slot,decoded_slot,rng.randrange(1,8192)|1,rng.randrange(1,65536))
        extra=0 if cached else unit_cost([('LOAD_CONST_VALUE',0),('BINARY_SUBSCR',None)])
        available=allowance-spent-unit_cost(transition)-extra
        expr,info=select(base,config,rng,grammar,used,available,unit_cost)
        report['generated_candidates']+=info['candidates']
        for key,count in info['rejected'].items():report['rejection_counts'][key]+=count
        if expr is None:continue
        rows=transition[:]
        if not cached:
            arena=[None,rng.randrange(1,65536),None,rng.randrange(1,65536)]
            arena[position]=value
            rows.append(('LOAD_ARENA',tuple(arena)))
        rows+=instructions(expr)
        if not cached:rows.append(('BINARY_SUBSCR',None))
        cost=unit_cost(rows)
        if spent+cost>allowance:continue
        spent+=cost
        replacements[offset]=rows
        report['proofs_checked']+=1
        report['rotations']+=bool(transition)
        report['grammars'][grammar]=report['grammars'].get(grammar,0)+1
        record=dict(offset=offset,region=region,representation=bank['kind'],
                    kind='cached-int' if cached else 'identity-arena')
        record.update(info);report['recipes'].append(record)
    report.update(sites=len(replacements),banks=len(banks),estimated_bytes=spent,
                  seconds=time.time()-started,representation_kinds=kinds)
    if not replacements:
        report['skip']='no-eligible-sites-or-budget';return None,report
    return dict(prefix=prefix,replacements=replacements,consts=consts,varnames=slots),report
