# -*- coding: utf-8 -*-
"""Transactional CPython 2.7 live rewrites and unreachable watermark islands.

All manipulation precedes opcode alphabet substitution. Never execute these
bytes on a Python 3 VM. Unsupported functions keep their original code.
"""
import fnmatch
import hashlib
import random
import sys
import types
import os
import time
from MCP_Armor_Src.core import py27_opcode as op
from MCP_Armor_Src.bytecode_obf.model import rebuild_code
from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import normalize, EMOJI_PRESETS
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder import (build_control_flow_graph, decode_instructions, exception_protected_offsets)
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.relocator import relocate_stream, encode_oparg
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.validator import validate_code_object_layout
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.block_shuffle import apply_basic_block_shuffle
from MCP_Armor_Src.utils.encoding import byte_char
from MCP_Armor_Src.bytecode_obf.SequenceTransfer.windows import sequence_windows
from MCP_Armor_Src.bytecode_obf.SequenceTransfer.constants import encode_cached_integer, compact_unused_constants
from MCP_Armor_Src.bytecode_obf.SequenceTransfer.edges import redirect_edges
from MCP_Armor_Src.bytecode_obf.SequenceTransfer.audit import simplify_audit
from MCP_Armor_Src.bytecode_obf.SequenceTransfer.advanced import rewrite as advanced_rewrite
from MCP_Armor_Src.bytecode_obf.SemanticIR.native import apply as apply_semantic_ir
from MCP_Armor_Src.bytecode_obf.SemanticIR import FEATURES as IR_FEATURES, enabled as ir_enabled
from MCP_Armor_Src.bytecode_obf.MetadataTransfer.metadata import (
    add_signature_decoys, anonymize_metadata, build_signature_template,
    code_tree_uses_metadata_reflection)

INVALID_OPS=tuple(v for v in range(148,256) if v not in op.opmap.values())

OP=op.opmap
FORBIDDEN=set(('locals','vars','eval','exec','inspect','_getframe','currentframe','f_locals','func_code','__code__'))
EXCEPTION=set(('SETUP_EXCEPT','SETUP_FINALLY','SETUP_WITH','WITH_CLEANUP','END_FINALLY','BREAK_LOOP','CONTINUE_LOOP'))
UNSUPPORTED_EXCEPTION=set(('SETUP_FINALLY','SETUP_WITH','WITH_CLEANUP','BREAK_LOOP','CONTINUE_LOOP'))
BINARY=set(v for k,v in OP.items() if k.startswith('BINARY_'))
_SIGNATURE_TEMPLATE=None


def _get_signature_template():
    global _SIGNATURE_TEMPLATE
    if _SIGNATURE_TEMPLATE is None:
        _SIGNATURE_TEMPLATE=build_signature_template()
    return _SIGNATURE_TEMPLATE


def _rng(co,config,phase):
    token=co.co_name.encode('utf8','replace')+co.co_code+phase.encode('ascii')
    seed=int(hashlib.sha256(token).hexdigest()[:8],16)^config['seed']^config.get('_build_nonce',0)
    return random.Random(seed)


def _eligible(co, config):
    if not (co.co_flags & 1 and co.co_flags & 2):return 'not-optimized-function'
    if co.co_flags & 0x20 or co.co_cellvars or co.co_freevars:return 'closure-or-generator'
    if any(fnmatch.fnmatchcase(co.co_name,p) for p in config['exclude']):return 'excluded-name'
    if FORBIDDEN.intersection(co.co_names):return 'reflection-sensitive'
    if len(co.co_code)>config['max_code_bytes']:return 'code-size'
    return None


def _budget(co,config):
    origin=config.get('_origin_size',len(co.co_code))
    total=min(config['max_added_bytes'],origin*config['growth_percent']//100)
    return max(0,min(total-(len(co.co_code)-origin),config['max_code_bytes']-len(co.co_code)))


def _candidate(co, code, consts, names, stack, allow_incomplete_stack=False):
    checked=validate_code_object_layout(co,code,consts,names,co.co_varnames,stack)
    if (not checked.valid or
        (not checked.stack_complete and not allow_incomplete_stack) or
        checked.max_stack>stack):
        return None
    return rebuild_code(co,consts=consts,code_bytes=code,names=names,stacksize=stack)


def _apply_metadata_features(co, config, path, signature_template, report):
    result=co
    if config.get('signature_decoys'):
        if signature_template is None:
            report['metadata_decoys']=0
            report['signature_decoy_skip']='template-unavailable'
        else:
            before=result
            result,count,reason=add_signature_decoys(
                result,signature_template,config.get('signature_decoy_limit',1),
                config.get('seed',0),path,config['max_code_bytes'],_budget(result,config))
            # add_signature_decoys proves the original tail is terminal, no
            # branch targets the old end, the generated suffix is in range,
            # and only appends valid table references after that terminal.
            # Re-running the whole CFG/stack validator here was redundant and
            # dominated metadata-mode build time for large projects.
            report['metadata_decoys']=count
            report['signature_decoy_skip']=reason
    if config.get('metadata_anonymization'):
        if not config.get('_metadata_tree_safe',True):
            details=dict(changed=False,reason='reflection-sensitive-code-tree')
        else:
            result,details=anonymize_metadata(result,path,config.get('seed',0))
        report['metadata_anonymization']=details
        report['metadata_anonymized']=bool(details.get('changed'))
    return result


def _shuffle_tables(code,consts,names,rng):
    # Keep slot zero: CPython uses it for a function docstring. Never move
    # argument/fast/cell slots as a side effect of table randomization.
    maps=[];tables=[]
    for values,start in [(consts,1),(names,0)]:
        indices=list(range(start,len(values)));positions=list(indices);rng.shuffle(positions)
        if len(positions)>1 and positions==indices:positions=positions[1:]+positions[:1]
        table=list(values);mapping={i:i for i in range(len(values))}
        for old,new in zip(indices,positions):table[new]=values[old];mapping[old]=new
        maps.append(mapping);tables.append(table)
    output=[]
    for item in decode_instructions(code):
        if item.opcode==OP['LOAD_CONST']:output.append(encode_oparg(item.opcode,maps[0][item.argument]))
        elif item.opcode in op.hasname:output.append(encode_oparg(item.opcode,maps[1][item.argument]))
        else:output.append(item.raw)
    return b''.join(output),tables[0],tables[1]


def _live(co, config, rng, report):
    graph=build_control_flow_graph(co.co_code)
    protected=exception_protected_offsets(graph.instructions,len(co.co_code))
    allowed_offsets=(set(i.offset for i in graph.instructions)-protected)
    if graph.has_exception_flow:
        allowed_offsets.intersection_update(graph.stack_depths)
    names=set(op.opname[i.opcode] for i in graph.instructions)
    if (not graph.stack_safe or
        any(i.opcode==OP['EXTENDED_ARG'] or op.opname[i.opcode] in UNSUPPORTED_EXCEPTION for i in graph.instructions) or
        ('END_FINALLY' in names and 'SETUP_EXCEPT' not in names)):
        report['skip']='unsupported-control-flow';return co
    if graph.has_exception_flow and not allowed_offsets:
        report['skip']='exception-region-has-no-safe-sites';return co
    report['exception_safe_sites']=len(allowed_offsets)
    consts=list(co.co_consts);names=list(co.co_names);before={};after={}
    block_state_by_offset={}
    for block in graph.blocks:
        block_state=((block.start+1)*0x45d9f3b ^ (block.block_id+1)*0x9e37)&0xffff
        for instruction in block.instructions:
            block_state_by_offset[instruction.offset]=block_state
    encoded_states=set()
    # The dynamic-state pass owns cached integer sites when its CFG is safe.
    # Otherwise the earlier static salt would consume every original site.
    defer_runtime=(config.get('runtime_state') and not graph.has_exception_flow and
                   len(graph.blocks)<=config['max_blocks'])

    allowance=_budget(co,config);used=0
    sequence_occupied=set()
    if config.get('sequences'):
        before,after,stats,sequence_occupied=sequence_windows(graph,rng,config['ratio'],
            config['sequence_limit'],allowance,config['template_repeat'],
            allowed_offsets if graph.has_exception_flow else None)
        used=stats['bytes'];report['sequences']=stats['sites'];report['sequence_templates']=stats['templates']
    templates={}
    for item in graph.instructions:
        if graph.has_exception_flow and item.offset not in allowed_offsets:
            continue
        if rng.randrange(100)>=config['ratio']:continue
        if config['semantic'] and item.offset not in sequence_occupied and item.opcode in BINARY and report['semantic']<config['semantic_limit']:
            choices=[byte_char(OP['ROT_TWO'])*2,
                     byte_char(OP['DUP_TOP'])+byte_char(OP['POP_TOP']),
                     byte_char(OP['DUP_TOP'])+byte_char(OP['ROT_THREE'])*3+byte_char(OP['POP_TOP']),
                     byte_char(OP['ROT_TWO'])+byte_char(OP['DUP_TOP'])+byte_char(OP['POP_TOP'])+byte_char(OP['ROT_TWO']),
                     byte_char(OP['DUP_TOP'])+byte_char(OP['DUP_TOP'])+byte_char(OP['POP_TOP'])*2,
                     byte_char(OP['DUP_TOP'])+byte_char(OP['ROT_TWO'])*2+byte_char(OP['POP_TOP'])]
            available=[i for i in range(len(choices)) if templates.get(i,0)<config.get('template_repeat',256)]
            if not available:continue
            chosen=rng.choice(available);prefix=choices[chosen]
            if used+len(prefix)<=allowance:
                templates[chosen]=templates.get(chosen,0)+1
                before[item.offset]=prefix;used+=len(prefix);report['semantic']+=1
        if ((config['constants'] or config.get('encoded_constants')) and item.offset not in sequence_occupied and item.opcode==OP['LOAD_CONST'] and
                report['constants']<config['constant_limit'] and item.argument!=0):
            # Mirror and tuple-arena variants preserve the exact object, not
            # merely its value. A fresh table index is used at each call site.
            mode=rng.randrange(3);value=consts[item.argument]
            if isinstance(value,types.CodeType):continue
            if defer_runtime and type(value) is int and -5<=value<=256:continue
            start=len(consts)
            block_state=block_state_by_offset.get(item.offset,0)
            encoding=encode_cached_integer(value,start,rng,block_state) if config.get('encoded_constants') else None
            if encoding is not None:
                extras,suffix,encoding_mode=encoding
            elif not config['constants']:
                continue
            elif mode==0:
                extras=[value];suffix=b''
            else:
                position=rng.randrange(4)
                arena=[None,rng.randrange(1,65536),None,rng.randrange(1,65536)]
                arena[position]=value
                if mode==1:
                    extras=[tuple(arena),position]
                    suffix=encode_oparg(OP['LOAD_CONST'],start+1)+byte_char(OP['BINARY_SUBSCR'])
                else:
                    salt=rng.randrange(1,65536)
                    extras=[tuple(arena),position^salt,salt]
                    suffix=(encode_oparg(OP['LOAD_CONST'],start+1)+
                            encode_oparg(OP['LOAD_CONST'],start+2)+
                            byte_char(OP['BINARY_XOR'])+byte_char(OP['BINARY_SUBSCR']))
            if used+len(suffix)<=allowance and start+len(extras)<=65535:
                if encoding is not None:
                    report['encoded_constants']=report.get('encoded_constants',0)+1
                    encoded_states.add(block_state)
                consts.extend(extras)
                item.argument=start
                after[item.offset]=suffix;used+=len(suffix);report['constants']+=1
    code,_=relocate_stream(graph,before=before,after=after)
    if config.get('encoded_constants'):
        code,consts=compact_unused_constants(code,consts)
    if config.get('local_edges') and not graph.has_exception_flow:
        code,edges=redirect_edges(code,rng,config['ratio'],config['edge_limit'],max(0,allowance-(len(code)-len(co.co_code))))
        report['local_edges']=edges
    if config['shuffle']:
        code,consts,names=_shuffle_tables(code,consts,names,rng)
        report['tables']=int(tuple(consts)!=co.co_consts or tuple(names)!=co.co_names)
    if config['blocks'] and not graph.has_exception_flow:
        # This existing shuffler uses global random; save/restore state so the
        # opt-in pass never perturbs unrelated build randomness.
        state=random.getstate();random.seed(rng.randrange(0x7fffffff))
        try: shuffled,moved=apply_basic_block_shuffle(co,code,100,config['max_blocks'],consts,co.co_varnames)
        finally:random.setstate(state)
        if len(shuffled)-len(co.co_code)<=allowance:
            code=shuffled;report['blocks']=moved
    candidate=_candidate(co,code,consts,names,co.co_stacksize+2,
                         allow_incomplete_stack=graph.has_exception_flow)
    if candidate is None:report['skip']='validation-failed';return co
    report['semantic_templates']=templates
    report['encoded_block_states']=len(encoded_states)
    return candidate


def _advanced(co,config,rng,report):
    return advanced_rewrite(co,config,rng,_budget(co,config),report)


def _marker(config,rng):
    choices=list(EMOJI_PRESETS)+list(config['extra_emoji'])
    emoji=rng.choice(choices)
    random_text=''.join(rng.choice('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(12))
    text=config['watermark_text'] if config['watermark'] else u''
    raw=(text+u' '+emoji+u' '+random_text).encode('utf8')
    # co_names interns strings on Python 2; explicitly intern once so
    # co_consts/co_names sharing and marshal output are reproducible.
    return intern(raw) if sys.version_info[0]<3 else raw


def _poison(co,config,rng,report):
    if not config['poison'] or not config['island_limit']:return co
    graph=build_control_flow_graph(co.co_code)
    protected=exception_protected_offsets(graph.instructions,len(co.co_code))
    allowed_offsets=(set(i.offset for i in graph.instructions)-protected)
    if graph.has_exception_flow:
        allowed_offsets.intersection_update(graph.stack_depths)
    names=set(op.opname[i.opcode] for i in graph.instructions)
    if (not graph.stack_safe or
        any(i.opcode==OP['EXTENDED_ARG'] or op.opname[i.opcode] in UNSUPPORTED_EXCEPTION for i in graph.instructions) or
        ('END_FINALLY' in names and 'SETUP_EXCEPT' not in names)):
        report['skip']='unsupported-control-flow';return co
    if graph.has_exception_flow and not allowed_offsets:
        report['skip']='exception-region-has-no-safe-sites';return co
    report['exception_safe_sites']=len(allowed_offsets)
    consts=list(co.co_consts);names=list(co.co_names);before={};used=0;allowance=_budget(co,config)
    next_site=rng.randrange(max(1,config['interval']))
    for index,item in enumerate(graph.instructions):
        if graph.has_exception_flow and item.offset not in allowed_offsets:
            continue
        if index<next_site:continue
        next_site=index+rng.randint(max(1,config['interval']//2),max(1,config['interval']*3//2))
        if rng.randrange(100)>=config['ratio']:continue
        if report['islands']>=config['island_limit']:break
        # The fake imports/stores/return are unreachable. All bytes still have
        # well-defined widths, even invalid opcodes, so relocation/mapping can
        # parse the complete stream without losing instruction boundaries.
        marker=_marker(config,rng);ci=len(consts);ni=len(names)
        preset=config['dead_preset']
        families=('imports','returns','emoji','watermark')
        family=(families[report['islands'] % 4] if preset=='storm' else rng.choice(families) if preset=='mixed' else preset)
        load=encode_oparg(OP['LOAD_CONST'],ci)
        if family=='imports':
            body=encode_oparg(OP['IMPORT_NAME'],ni)+encode_oparg(OP['IMPORT_FROM'],ni)+byte_char(OP['POP_TOP'])
        elif family=='returns':
            body=load+byte_char(OP['RETURN_VALUE'])+load+byte_char(OP['RETURN_VALUE'])
        elif family=='emoji':
            body=load+encode_oparg(OP['BUILD_TUPLE'],1)+byte_char(OP['POP_TOP'])
        else:
            body=load+encode_oparg(OP['STORE_NAME'],ni)+encode_oparg(OP['LOAD_NAME'],ni)+byte_char(OP['POP_TOP'])
        for _ in range(config['junk_width']):
            if config['invalid']:
                invalid=rng.choice(INVALID_OPS)
                body+=encode_oparg(invalid,rng.randrange(65536))
            else:body+=load+byte_char(OP['POP_TOP'])
        body+=byte_char(OP['RETURN_VALUE'])
        island=encode_oparg(OP['JUMP_FORWARD'],len(body))+body
        if used+len(island)>allowance or ci>=65535 or ni>=65535:break
        consts.append(marker);names.append(marker);before[item.offset]=island
        used+=len(island);report['islands']+=1
    if not before:return co
    code,layout=relocate_stream(graph,before=before)
    # Prove no original branch enters an island body. Old targets map to
    # island entry (JUMP_FORWARD); sequential control also hits that jump.
    protected=[]
    for old,island in before.items():
        start=layout.entry_offsets[old];end=start+len(island)
        protected.append((start+3,end))
        if code[start:start+3]!=encode_oparg(OP['JUMP_FORWARD'],len(island)-3):raise ValueError('island jump mismatch')
    for item in graph.instructions:
        if item.target is not None:
            target=layout.mapped_target(item.target)
            if any(a<=target<b for a,b in protected):raise ValueError('branch enters poison')
    candidate=_candidate(co,code,consts,names,co.co_stacksize,
                         allow_incomplete_stack=graph.has_exception_flow)
    if candidate is None:report['skip']='poison-validation-failed';return co
    report['invalid_bytes']=bool(config['invalid'])
    return candidate


def _semantic_ir(co,config,rng,report):
    result,details=apply_semantic_ir(co,config,rng,_budget(co,config))
    report['semantic_ir']=details
    return result


def harden_code(co,config,phase='live',reports=None):
    switches=IR_FEATURES+('runtime_state','instruction_schedule','call_bridges','region_routes','semantic','constants','shuffle','blocks','sequences','encoded_constants','local_edges','signature_decoys','metadata_anonymization') if phase=='live' else ('poison',)
    if not any(config.get(k,False) for k in switches):return co
    if sys.version_info[:2]!=(2,7):raise RuntimeError('bytecode hardening requires the CPython 2.7 target worker')
    reports=[] if reports is None else reports
    consts=[harden_code(v,config,phase,reports) if isinstance(v,types.CodeType) else v for v in co.co_consts]
    co=rebuild_code(co,consts=consts)
    report=dict(name=co.co_name,phase=phase,semantic=0,constants=0,tables=0,blocks=0,islands=0,skip=None)
    reports.append(report)
    reason=_eligible(co,config)
    if reason:report['skip']=reason;return co
    # Limits apply independently to each phase; both always have hard caps.
    try:
        result=_semantic_ir(co,config,_rng(co,config,'semantic-ir'),report) if phase=='live' and ir_enabled(config) else co
        result=(_live if phase=='live' else _poison)(result,config,_rng(result,config,phase),report)
        if phase=='live' and any(config.get(k) for k in ('runtime_state','instruction_schedule','call_bridges','region_routes')):
            result=_advanced(result,config,_rng(result,config,'advanced'),report)
        if phase=='live' and (config.get('signature_decoys') or config.get('metadata_anonymization')):
            template=_get_signature_template() if config.get('signature_decoys') else None
            result=_apply_metadata_features(result,config,(),template,report)
    except (ValueError,KeyError,IndexError,TypeError) as error:
        report['skip']='unsupported:'+type(error).__name__;result=co
    report['added_bytes']=len(result.co_code)-len(co.co_code)
    report['committed']=result is not co
    return result


def new_build_nonce():
    value=int.from_bytes(os.urandom(4),'little') if sys.version_info[0]>=3 else int(os.urandom(4).encode('hex'),16)
    return (value & 0x7fffffff) or 1


def harden_pipeline(code,config,reports=None,build_nonce=None):
    """One traversal, per-function budget shared by all new transforms.

    Called after legacy bytecode passes. The baseline includes those passes;
    all new additions share an origin and cannot multiply their growth caps.
    """
    reports=[] if reports is None else reports
    if not any(config.get(k,False) for k in IR_FEATURES+('runtime_state','instruction_schedule','call_bridges','region_routes','semantic','constants','shuffle','blocks','poison','sequences','encoded_constants','local_edges','signature_decoys','metadata_anonymization')):
        return code
    if sys.version_info[:2]!=(2,7):raise RuntimeError('hardening requires CPython 2.7')
    try:signature_template=_get_signature_template() if config.get('signature_decoys') else None
    except (SyntaxError,TypeError,ValueError):signature_template=None
    metadata_tree_safe=(not config.get('metadata_anonymization') or
                        not code_tree_uses_metadata_reflection(code))
    nonce=((config.get('build_nonce') or new_build_nonce()) if build_nonce is None else build_nonce) if config.get('randomize_build') else 0
    def walk(co,path):
        children=[walk(v,path+(i,)) if isinstance(v,types.CodeType) else v for i,v in enumerate(co.co_consts)]
        original=rebuild_code(co,consts=children)
        local=dict(config,_origin_size=len(original.co_code),_build_nonce=nonce,
                   _metadata_tree_safe=metadata_tree_safe)
        reason=_eligible(original,local)
        report=dict(name=original.co_name,path=list(path),original_bytes=len(original.co_code),
                    build_nonce=nonce,seed=config['seed'],skip=reason,phases=[])
        reports.append(report)
        if reason:
            if ir_enabled(config):report['semantic_ir']=dict(committed=False,skip=reason,sites=0)
            return original
        if config.get('audit'):report['audit_before']=_audit_summary(original)
        result=original
        for phase,callback,keys in [('semantic-ir',_semantic_ir,IR_FEATURES),
                                    ('live',_live,('semantic','constants','shuffle','blocks','sequences','encoded_constants','local_edges')),
                                    ('advanced',_advanced,('runtime_state','instruction_schedule','call_bridges','region_routes')),
                                    ('poison',_poison,('poison',))]:
            if not any(local.get(k) for k in keys):continue
            step=dict(phase=phase,semantic=0,constants=0,tables=0,blocks=0,islands=0,skip=None)
            start=time.time();before=result
            try:result=callback(result,local,_rng(result,local,phase),step)
            except (ValueError,KeyError,IndexError,TypeError) as error:step['skip']='unsupported:'+type(error).__name__;result=before
            step.update(committed=result is not before,seconds=time.time()-start,added_bytes=len(result.co_code)-len(before.co_code))
            report['phases'].append(step)
            if phase=='semantic-ir':report['semantic_ir']=step.get('semantic_ir')
        if local.get('signature_decoys') or local.get('metadata_anonymization'):
            step=dict(phase='metadata',metadata_decoys=0,metadata_anonymization=None,
                      signature_decoy_skip=None,skip=None)
            before=result;start=time.time()
            try:result=_apply_metadata_features(result,local,path,signature_template,step)
            except (KeyError,IndexError,TypeError,ValueError) as error:
                result=before;step['skip']='metadata:'+type(error).__name__
            step.update(committed=result is not before,seconds=time.time()-start,
                        added_bytes=len(result.co_code)-len(before.co_code))
            report['phases'].append(step)
            report['metadata_decoys']=step.get('metadata_decoys',0)
            report['metadata_anonymization']=step.get('metadata_anonymization')
            report['metadata_anonymized']=bool(
                (step.get('metadata_anonymization') or {}).get('changed'))
        allowed=min(config['max_added_bytes'],len(original.co_code)*config['growth_percent']//100)
        if len(result.co_code)>config['max_code_bytes'] or len(result.co_code)-len(original.co_code)>allowed:
            report['skip']='aggregate-budget';result=original
            for step in report['phases']:
                step['rolled_back']=bool(step.get('committed'))
                step['committed']=False
            if report.get('semantic_ir'):
                report['semantic_ir'].update(committed=False,rolled_back=True,
                    rollback_reason='aggregate-budget')
        report.update(final_bytes=len(result.co_code),added_bytes=len(result.co_code)-len(original.co_code),
                      committed=result is not original)
        if config.get('audit'):report['audit_after']=_audit_summary(result)
        return result
    return walk(code,())


def _audit_summary(co):
    report=simplify_audit(co.co_code,co.co_consts)
    report.pop('normalized',None)
    return report
