# -*- coding: utf-8 -*-
"""CPython 3.8 native passes. No Python 2.7 bytes or opcode constants."""
import fnmatch
import hashlib
import random
import types
import opcode
import os
from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import normalize, EMOJI_PRESETS
from MCP_Armor_Src.backends.py38.codeobjects import replace_code, require_py38
from MCP_Armor_Src.backends.py38.wordcode import (
    OP, emit, graph, assemble, decode, validate, TERMINAL, UNCONDITIONAL, Instruction, analysis_session)
from MCP_Armor_Src.backends.py38.transforms import sequence_windows, redirect_edges, shuffle_blocks
from MCP_Armor_Src.backends.py38.audit import simplify_audit
from MCP_Armor_Src.bytecode_obf.SemanticIR.native import apply as apply_semantic_ir
from MCP_Armor_Src.bytecode_obf.SemanticIR import FEATURES as IR_FEATURES, enabled as ir_enabled
from MCP_Armor_Src.backends.py38.metadata import uses_reflection, add_signature_decoys, anonymize_metadata

REFLECTION = frozenset(('locals', 'vars', 'eval', 'exec', 'inspect', '_getframe',
                        'currentframe', '__code__', 'f_locals'))


def _append_const(consts, value, label=None):
    index = len(consts)
    consts.append(value)
    return emit('LOAD_CONST', index, label=label)


def _transform(code, config, rng, report):
    config=dict(config)
    if config.get('strategy_rotation'):
        # Rotate only among wordcode-native transformations already guarded
        # by CFG/stack verification; the build seed determines the per-code
        # choice, so identical input and seed remain reproducible.
        variant=rng.randrange(4)
        report['strategy_rotation_variant']=variant
        if variant==0:
            config['blocks']=True
            config['ratio']=max(config['ratio'],75)
        elif variant==1:
            config['sequences']=True
            config['sequence_limit']=max(config['sequence_limit'],16)
            config['ratio']=100
        elif variant==2:
            config['constants']=True
            config['constant_limit']=max(config['constant_limit'],16)
            config['ratio']=max(config['ratio'],75)
        else:
            config['entry_noise']=max(config['entry_noise'],2)
            config['stack_noise']=True
            config['stack_noise_limit']=max(config['stack_noise_limit'],4)
    facts = graph(code.co_code)
    rows, starts = facts['rows'], facts['starts']
    consts, names, locals_ = list(code.co_consts), list(code.co_names), list(code.co_varnames)
    before, after, replacement = {}, {}, {}
    stack_noise_index = None
    if config['stack_noise']:
        stack_noise_index = len(consts)
        consts.append(True)
    if config['sequences']:
        before,after,statistics=sequence_windows(facts,config,rng)
        report.update(statistics)
    labels = sorted(starts)
    blocks = []
    current = []
    for row in rows:
        if row.offset in starts and current:
            blocks.append(current)
            current = []
        current.append(row)
    if current:
        blocks.append(current)
    report['blocks_seen'] = len(blocks)
    stateful = bool((config['runtime_state'] or config['region_routes']) and
                    facts['complete'] and len(blocks) <= config['max_blocks'] and
                    not code.co_flags & (0x20 | 0x80 | 0x200) and
                    not code.co_freevars and not code.co_cellvars)
    state_slot = len(locals_)
    states = {}
    prefix = []
    if config['entry_noise']:
        noise_index = len(consts)
        consts.append(True)
        for _noise in range(config['entry_noise']):
            prefix.extend((emit('LOAD_CONST', noise_index), emit('POP_TOP')))
        report['entry_noise'] = config['entry_noise']
    if stateful:
        name = '_mcp_s_%x' % rng.randrange(0x7fffffff)
        while name in locals_:
            name += '_'
        locals_.append(name)
        states = dict((offset, rng.randrange(65536, 0x7fffff)) for offset in labels)
        prefix = [_append_const(consts, states[0]), emit('STORE_FAST', state_slot)]
    elif config['runtime_state'] or config['region_routes']:
        report['runtime_fence'] = 'exception-generator-closure-or-block-budget'

    def select():
        return rng.randrange(100) < config['ratio']

    # Schedule only independent unique first writes of immutable constants.
    if config['instruction_schedule']:
        writes, first_reads = {}, {}
        args = code.co_argcount + code.co_kwonlyargcount + bool(code.co_flags & 4) + bool(code.co_flags & 8)
        for row in rows:
            if row.name in ('STORE_FAST', 'DELETE_FAST'):
                writes[row.argument] = writes.get(row.argument, 0) + 1
            if row.name == 'LOAD_FAST':
                first_reads.setdefault(row.argument, row.offset)
        for block in blocks:
            i = 0
            while i + 3 < len(block):
                a, b, c, d = block[i:i + 4]
                if (a.name == c.name == 'LOAD_CONST' and b.name == d.name == 'STORE_FAST' and
                        b.argument != d.argument and min(b.argument, d.argument) >= args and
                        writes[b.argument] == writes[d.argument] == 1 and
                        first_reads.get(b.argument, len(code.co_code)) > d.offset and
                        first_reads.get(d.argument, len(code.co_code)) > d.offset and
                        type(consts[a.argument]) in (int, bool, type(None)) and
                        type(consts[c.argument]) in (int, bool, type(None))):
                    a.argument, c.argument = c.argument, a.argument
                    b.argument, d.argument = d.argument, b.argument
                    report['scheduled_pairs'] += 1
                    i += 4
                else:
                    i += 1

    island_ranges=[]
    exception_islands=[]
    next_island=rng.randrange(max(1,config['interval']))
    invalid_choices=[value for value in range(256) if value not in opcode.opmap.values()]
    instruction_index=0
    for block in blocks:
        state = states.get(block[0].offset)
        for row in block:
            instruction_index+=1
            if row.offset in facts['depths'] and config['stack_noise'] and report.get('stack_noise',0)<config['stack_noise_limit'] and row.name in ('LOAD_CONST','LOAD_FAST','LOAD_GLOBAL'):
                before.setdefault(row.offset,[]).extend((emit('LOAD_CONST',stack_noise_index),emit('POP_TOP')))
                report['stack_noise']=report.get('stack_noise',0)+1
            if row.offset not in facts['depths'] or not select():
                continue
            if (config['semantic'] and row.name.startswith('BINARY_') and
                    report['semantic'] < config['semantic_limit']):
                forms = ([emit('DUP_TOP'), emit('POP_TOP')],
                         [emit('ROT_TWO'), emit('ROT_TWO')],
                         [emit('DUP_TOP'), emit('ROT_TWO'), emit('ROT_TWO'), emit('POP_TOP')])
                before.setdefault(row.offset, []).extend(rng.choice(forms))
                report['semantic'] += 1
            if row.name == 'LOAD_CONST' and row.argument and report['constants'] < config['constant_limit']:
                value = consts[row.argument]
                if isinstance(value, types.CodeType):
                    continue
                if stateful and config['runtime_state'] and type(value) is int and -5 <= value <= 256:
                    replacement[row.offset] = [_append_const(consts, value ^ state),
                                               emit('LOAD_FAST', state_slot), emit('BINARY_XOR')]
                    report['runtime_constants'] += 1
                    report['constants'] += 1
                elif config['constants'] or config['encoded_constants']:
                    if config['encoded_constants'] and type(value) is int and -5 <= value <= 256:
                        salt = rng.randint(257, 65535)
                        replacement[row.offset] = [_append_const(consts, value ^ salt),
                                                   _append_const(consts, salt), emit('BINARY_XOR')]
                    else:
                        # Preserve object identity for arbitrary constant objects.
                        position = rng.randrange(4)
                        arena = [None, rng.randrange(65536), None, rng.randrange(65536)]
                        arena[position] = value
                        replacement[row.offset] = [_append_const(consts, tuple(arena)),
                                                   _append_const(consts, position), emit('BINARY_SUBSCR')]
                    report['constants'] += 1
            if config['call_bridges'] and row.name == 'CALL_FUNCTION' and row.argument <= 8 and report['call_bridges'] < config['sequence_limit']:
                replacement[row.offset] = [emit('BUILD_TUPLE', row.argument)]
                flag = rng.randrange(2)
                if flag:
                    replacement[row.offset].append(emit('BUILD_MAP', 0))
                replacement[row.offset].append(emit('CALL_FUNCTION_EX', flag))
                report['call_bridges'] += 1
            if (config['poison'] and report['islands']<config['island_limit'] and
                    instruction_index>=next_island):
                next_island=instruction_index+rng.randint(max(1,config['interval']//2),max(1,config['interval']*3//2))
                marker = ((config['watermark_text'] if config['watermark'] else '')+' '+
                          rng.choice(tuple(EMOJI_PRESETS)+tuple(config['extra_emoji']))+' %08x'%rng.randrange(0xffffffff))
                end=('island_end',row.offset);body_label=('island_body',row.offset)
                island=[emit('JUMP_FORWARD',target=end)]
                families=tuple(config.get('island_families') or ('imports','returns','emoji','watermark'))
                preset=config['dead_preset']
                family=(families[report['islands']%len(families)] if preset=='storm' else rng.choice(families) if preset=='mixed' else preset)
                reported_family=family
                if family=='invalid':
                    family='watermark'
                if family=='imports':
                    name_index=len(names);names.append(marker)
                    body=[_append_const(consts,0),_append_const(consts,None),emit('IMPORT_NAME',name_index),emit('POP_TOP')]
                elif family=='returns':
                    body=[_append_const(consts,marker),emit('RETURN_VALUE'),_append_const(consts,marker),emit('RETURN_VALUE')]
                elif family=='emoji':
                    body=[_append_const(consts,marker),emit('BUILD_TUPLE',1),emit('POP_TOP')]
                elif family=='calls':
                    body=[_append_const(consts,None),emit('CALL_FUNCTION',0),emit('POP_TOP')]
                elif family=='args':
                    body=[_append_const(consts,None) for _arg in range(min(32,max(1,config['junk_width'])))]
                    body.extend((emit('BUILD_TUPLE',min(32,max(1,config['junk_width']))),emit('POP_TOP')))
                elif family=='exceptions':
                    handler=('island_handler',row.offset)
                    island_end=('island_exception_end',row.offset)
                    body=[emit('SETUP_FINALLY',target=handler),emit('POP_BLOCK'),_append_const(consts,None),emit('END_FINALLY'),emit('JUMP_FORWARD',target=island_end),_append_const(consts,marker,label=handler),emit('POP_TOP'),_append_const(consts,None),emit('END_FINALLY'),emit('NOP',label=island_end)]
                else:
                    name_index=len(names);names.append(marker)
                    body=[_append_const(consts,marker),emit('STORE_NAME',name_index),emit('LOAD_NAME',name_index),emit('POP_TOP')]
                body[0].label=body_label
                for _ in range(config['junk_width']):
                    if config['invalid']:
                        body.append(Instruction(rng.choice(invalid_choices),rng.randrange(256)))
                        report['invalid_instructions']+=1
                        if config.get('include_oparg_poison'):
                            body.append(emit('LOAD_CONST',len(consts)+rng.randrange(1,256)))
                            body.append(emit('LOAD_FAST',65535))
                            report['invalid_operands']=report.get('invalid_operands',0)+2
                    else:body.extend((_append_const(consts,marker),emit('POP_TOP')))
                body.append(emit('RETURN_VALUE'))
                if family=='exceptions':
                    exception_islands.append((body,body_label,island_end))
                else:
                    island.extend(body);island.append(emit('NOP',label=end))
                    before.setdefault(row.offset,[]).extend(island)
                    island_ranges.append((body_label,end))
                report['island_families'][reported_family]=report['island_families'].get(reported_family,0)+1
                report['islands']+=1

    suffix, gateways = [], {}
    if stateful:
        routes = []
        for block in blocks:
            last = block[-1]
            if last.name in TERMINAL:
                continue
            source = block[0].offset
            following = last.offset + last.size
            targets = []
            if last.target is not None:
                targets.append((last.target, True))
            if last.name not in UNCONDITIONAL and following < len(code.co_code):
                targets.append((following, False))
            for target, jumped in targets:
                if target not in states:
                    raise ValueError('state target is not a block leader')
                update = [emit('LOAD_FAST', state_slot), _append_const(consts, states[source] ^ states[target]),
                          emit('BINARY_XOR'), emit('STORE_FAST', state_slot)]
                if jumped:
                    route = ('edge', source, target)
                    last.target = route
                    update[0].label = route
                    routes.append((target, update))
                else:
                    after.setdefault(last.offset, []).extend(update)
                report['runtime_edges'] += 1
        rng.shuffle(routes)
        for target, update in routes:
            if config['region_routes']:
                gateways.setdefault(target, ('gateway', target))
            suffix.extend(update + [emit('JUMP_ABSOLUTE', target=gateways.get(target, target))])
        targets = list(gateways)
        rng.shuffle(targets)
        for target in targets:
            suffix.append(emit('JUMP_ABSOLUTE', label=gateways[target], target=target))
        report['regions'] = (len(targets) + 7) // 8

    output = list(prefix)
    for row in rows:
        chunk = list(before.get(row.offset, []))
        chunk.extend(replacement.get(row.offset, [row]))
        chunk.extend(after.get(row.offset, []))
        if chunk[0] is not row:
            # Labels belong to the first inserted instruction, so original
            # branches cannot enter an island body or bypass a state update.
            chunk[0].label = row.label
            if row in chunk:
                row.label = None
        else:
            chunk[0].label = row.label
        output.extend(chunk)
    output.extend(suffix)
    if config['shuffle']:
        for values, operations, start in ((consts, opcode.hasconst, 1), (names, opcode.hasname, 0)):
            indices = list(range(start, len(values)))
            positions = list(indices)
            rng.shuffle(positions)
            mapping = dict(zip(indices, positions))
            previous = list(values)
            for old, new in mapping.items():
                values[new] = previous[old]
            for row in output:
                if row.opcode in operations and row.argument in mapping:
                    row.argument = mapping[row.argument]
            for body, _body_label, _body_end in exception_islands:
                for row in body:
                    if row.opcode in operations and row.argument in mapping:
                        row.argument = mapping[row.argument]
        report['tables'] = 1
    binary = assemble(output)
    # Every original jump enters the outer jump, never the dead body. Prove
    # branch destinations and fallthrough structure before any block shuffle.
    if island_ranges:
        positions=dict((row.label,row.offset) for row in output if row.label is not None)
        ranges=[(positions[start],positions[end]) for start,end in island_ranges]
        for row in output:
            if row.target is None:
                continue
            target_position=positions[row.target]
            for start,end in ranges:
                if start<=target_position<end and not start<=row.offset<end:
                    raise ValueError('branch enters poison body')
        report['island_entry_proven']=True
    if config['local_edges']:
        binary,report['local_edges'],report['local_edge_fence']=redirect_edges(binary,config,rng)
    if config['blocks']:
        if code.co_flags & (0x20|0x80|0x200):
            report['block_fence']='suspendable-function'
        else:
            binary,report['blocks'],report['block_fence']=shuffle_blocks(binary,config,rng)
    if exception_islands:
        final_rows=decode(binary)
        if final_rows and (final_rows[-1].name in TERMINAL or final_rows[-1].name in UNCONDITIONAL):
            suffix_rows=[]
            for body, body_label, body_end in exception_islands:
                body[0].label=body_label
                suffix_rows.extend(body)
            laid_out=final_rows+suffix_rows
            binary=assemble(laid_out)
            positions=dict((row.label,row.offset) for row in laid_out if row.label is not None)
            ranges=[(positions[start],positions[end]) for _body,start,end in exception_islands]
            for row in laid_out:
                if row.target is None:
                    continue
                target_position=positions[row.target]
                for start,end in ranges:
                    if start<=target_position<end and not start<=row.offset<end:
                        raise ValueError('branch enters exception poison body')
            report['exception_islands_appended']=len(exception_islands)
            report['island_entry_proven']=True
        else:
            report['exception_island_fence']='nonterminal-tail'
    budget = min(config['max_added_bytes'], len(code.co_code) * config['growth_percent'] // 100)
    if len(binary) > config['max_code_bytes'] or len(binary) - len(code.co_code) > budget:
        report['skip'] = 'growth-budget'
        return code
    candidate = replace_code(code, co_code=binary, co_consts=tuple(consts), co_names=tuple(names),
                             co_varnames=tuple(locals_), co_nlocals=len(locals_),
                             co_stacksize=code.co_stacksize + 3, co_lnotab=b'' if binary!=code.co_code else code.co_lnotab)
    checked = validate(candidate,allow_unreachable_invalid=config['invalid'])
    if not checked['valid']:
        report['skip'] = 'validation: ' + checked.get('error', '')
        return code
    report.update(committed=True, added_bytes=len(binary) - len(code.co_code),
                  stack_complete=checked['complete'])
    return candidate


def _audit(code):
    report=simplify_audit(code.co_code,code.co_consts)
    report.pop('normalized',None)
    return report


def harden(code, values=None, reports=None):
    require_py38()
    config=normalize(values)
    reports=[] if reports is None else reports
    nonce=((config['build_nonce'] or (int.from_bytes(os.urandom(4),'little') & 0x7fffffff) or 1)
           if config['randomize_build'] else 0)
    reflection_safe=not uses_reflection(code)
    active=IR_FEATURES+('semantic','constants','encoded_constants','shuffle','poison','runtime_state',
            'call_bridges','instruction_schedule','region_routes','sequences','local_edges','blocks',
            'signature_decoys','metadata_anonymization','entry_noise','stack_noise','poison','include_oparg_poison')
    def walk(co,path):
        children=tuple(walk(value,path+(i,)) if isinstance(value,types.CodeType) else value
                       for i,value in enumerate(co.co_consts))
        original=replace_code(co,co_consts=children)
        report=dict(name=original.co_name,path=list(path),build_nonce=nonce,committed=False,
                    skip=None,constants=0,semantic=0,runtime_constants=0,runtime_edges=0,
                    call_bridges=0,scheduled_pairs=0,regions=0,tables=0,islands=0,
                    sequences=0,sequence_templates={},local_edges=0,blocks=0,
                    invalid_instructions=0,invalid_operands=0,entry_noise=0,island_families={},island_entry_proven=False,
                    metadata_decoys=0,strategy_rotation_variant=None,
                    metadata_anonymization=dict(changed=False,reason='disabled'))
        reports.append(report)
        if REFLECTION.intersection(original.co_names) or any(fnmatch.fnmatchcase(original.co_name,p) for p in config['exclude']):
            report['skip']='reflection-or-excluded'
            if ir_enabled(config):
                report['semantic_ir']=dict(committed=False,skip=report['skip'],sites=0)
            return original
        if not any(config.get(key) for key in active):
            if config['audit']:
                report['audit_before']=_audit(original);report['audit_after']=dict(report['audit_before'])
                report['skip']='audit-only'
            else:report['skip']='disabled'
            return original
        if config['audit']:report['audit_before']=_audit(original)
        seed=int(hashlib.sha256(original.co_code+original.co_name.encode('utf8')+repr(path).encode('ascii')).hexdigest()[:8],16)^config['seed']^nonce
        result=original
        try:
            if ir_enabled(config):
                allowance=min(config['max_added_bytes'],len(original.co_code)*config['growth_percent']//100)
                result,report['semantic_ir']=apply_semantic_ir(original,config,random.Random(seed^0x534952),allowance)
            budget=min(config['max_added_bytes'],len(original.co_code)*config['growth_percent']//100)
            # Each downstream pass consumes the remaining original-function
            # budget; it must not spend a fresh percentage of IR-expanded code.
            local=dict(config,max_added_bytes=max(0,budget-(len(result.co_code)-len(original.co_code))))
            result=_transform(result,local,random.Random(seed),report)
            remaining=max(0,budget-(len(result.co_code)-len(original.co_code)))
            if config['signature_decoys']:
                result,report['metadata_decoys'],report['signature_decoy_fence']=add_signature_decoys(result,config,path,remaining)
            if config['metadata_anonymization']:
                if reflection_safe:
                    result,report['metadata_anonymization']=anonymize_metadata(result,path,config['seed']^nonce)
                else:report['metadata_anonymization']=dict(changed=False,reason='reflection-sensitive-code-tree')
            if len(result.co_code)>config['max_code_bytes'] or len(result.co_code)-len(original.co_code)>budget:
                report['skip']='aggregate-growth-budget';result=original
        except (ValueError,KeyError,IndexError,TypeError) as error:
            report['skip']=type(error).__name__+':'+str(error);result=original
        if result is original and report.get('semantic_ir',{}).get('committed'):
            report['semantic_ir'].update(committed=False,rolled_back=True,
                rollback_reason=report.get('skip') or 'parent-transaction')
        report.update(committed=result is not original,added_bytes=len(result.co_code)-len(original.co_code))
        if config['audit']:report['audit_after']=_audit(result)
        return result
    with analysis_session(config['analysis_cache']) as session:
        result=walk(code,())
        if reports:
            reports[-1]['analysis_cache']=dict(enabled=config['analysis_cache'],hits=session['hits'],misses=session['misses'],bypassed_small=session['bypassed'],min_bytes=session['min_bytes'])
        return result
