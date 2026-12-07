# -*- coding: utf-8 -*-
"""Opt-in bounded bytecode hardening; defaults never alter previous builds."""
import copy

EMOJI_PRESETS = (
    u'\U0001f600', u'\U0001f47b', u'\U0001f480', u'\U0001f916',
    u'\U0001f608', u'\U0001f4a5', u'\U0001f525', u'\U0001f9e9',
    u'\U0001f512', u'\U0001f6e1', u'\U0001f47e', u'\U0001f9e0')
DEAD_PRESET_NAMES=('mixed','imports','returns','emoji','watermark','storm')
DEFAULTS = dict(synthesis=False,value_shares=False,dependency_weave=False,region_grammar=False,selection_audit=False,
                ir_sites=6,ir_candidates=12,ir_nodes=63,ir_repeat=2,ir_banks=3,ir_budget_bytes=1024,runtime_state=False, instruction_schedule=False, call_bridges=False, region_routes=False, sequences=False, encoded_constants=False, local_edges=False, audit=False, strategy_rotation=False,
                randomize_build=False, analysis_cache=True, sequence_limit=12, template_repeat=4, edge_limit=8,
                signature_decoys=False, metadata_anonymization=False, signature_decoy_limit=1,
                dead_preset='mixed', semantic=False, constants=False, shuffle=False, blocks=False,
                poison=False, invalid=False, watermark=True, ratio=75,
                semantic_limit=16, constant_limit=24, island_limit=8, entry_noise=0, stack_noise=False, stack_noise_limit=6,
                include_oparg_poison=False, island_families=[], interval=12, junk_width=4, growth_percent=300,
                max_added_bytes=4096, max_code_bytes=60000, max_blocks=128,
                seed=0, build_nonce=0, watermark_text=u'MCPArmor', extra_emoji=[],
                exclude=['On*', '*Tick*', '*Update*', '*Render*', '__*__'])
BOUNDS = dict(ir_sites=(0,64),ir_candidates=(1,64),ir_nodes=(7,127),ir_repeat=(1,64),ir_banks=(1,3),ir_budget_bytes=(0,8192),sequence_limit=(0,256), template_repeat=(1,256), edge_limit=(0,128), ratio=(0,100), semantic_limit=(0,256), constant_limit=(0,256),
              island_limit=(0,64), stack_noise_limit=(0,256), interval=(1,1024), junk_width=(1,32),
              signature_decoy_limit=(0,8), entry_noise=(0,64),
              growth_percent=(0,2000), max_added_bytes=(0,32768),
              max_code_bytes=(64,65535), max_blocks=(3,512), seed=(0,2147483647), build_nonce=(0,2147483647))
SWITCHES = ('synthesis','value_shares','dependency_weave','region_grammar','selection_audit','runtime_state','instruction_schedule','call_bridges','region_routes','sequences','encoded_constants','local_edges','audit','strategy_rotation','randomize_build','analysis_cache','semantic','constants','shuffle','blocks','poison','invalid','watermark','signature_decoys','metadata_anonymization','include_oparg_poison','stack_noise')
PRESETS = {'none':{},
           'balanced':dict(semantic=True,constants=True,shuffle=True,ratio=45,semantic_limit=8,constant_limit=12),
           'strong':dict(semantic=True,constants=True,shuffle=True,blocks=True,poison=True,ratio=75),
           'furious':dict(semantic=True,constants=True,shuffle=True,blocks=True,poison=True,
                          invalid=True,dead_preset='storm',ratio=100,semantic_limit=48,constant_limit=64,
                          island_limit=16,interval=6,junk_width=8,growth_percent=600,max_added_bytes=8192)}
for _name in ('strong','furious'):
    PRESETS[_name].update(sequences=True,encoded_constants=True,local_edges=True,randomize_build=True)
PRESETS['furious'].update(sequence_limit=32,edge_limit=16,runtime_state=True,instruction_schedule=True,call_bridges=True,region_routes=True)
PRESETS['woven']=dict(PRESETS['strong'],synthesis=True,value_shares=True,dependency_weave=True,region_grammar=True,selection_audit=True,ir_sites=8,ir_candidates=16,ir_budget_bytes=1536,growth_percent=1000,max_added_bytes=8192,ratio=100)
PRESET_NAMES = ('none','balanced','strong','furious','woven')
try:
    string_types = (basestring,)
except NameError:
    string_types = (str,)


def normalize(values=None):
    result=copy.deepcopy(DEFAULTS)
    for key,value in (values or {}).items():
        if key not in DEFAULTS: raise ValueError('unknown bytecode hardening option: '+key)
        if value is not None: result[key]=value
    if result['dead_preset'] not in DEAD_PRESET_NAMES:raise ValueError('unknown bytecode dead preset')
    for key in SWITCHES:
        if not isinstance(result[key],bool): raise ValueError(key+' must be bool')
    for key,(lo,hi) in BOUNDS.items():
        value=result[key]
        if isinstance(value,bool) or not isinstance(value,int) or not lo<=value<=hi:
            raise ValueError('%s must be integer %d..%d'%(key,lo,hi))
    if not isinstance(result['watermark_text'],string_types) or len(result['watermark_text'])>128:
        raise ValueError('watermark_text must be text up to 128 characters')
    for key,limit in [('extra_emoji',64),('exclude',128),('island_families',8)]:
        value=result[key]
        if not isinstance(value,(list,tuple)) or len(value)>limit: raise ValueError(key+' must be a bounded list')
        if any(not isinstance(v,string_types) or not v or len(v)>128 for v in value):raise ValueError('invalid '+key)
        if key=='island_families' and any(v not in ('imports','returns','emoji','watermark','exceptions','calls','args','invalid') for v in value):raise ValueError('invalid island family')
        result[key]=list(value)
    return result


def from_args(args):
    name=getattr(args,'bytecode_preset','none')
    if name not in PRESETS:raise ValueError('unknown bytecode preset: '+str(name))
    values=copy.deepcopy(PRESETS[name])
    for key in DEFAULTS:
        value=getattr(args,'bc_'+key,None)
        if value is not None:values[key]=value
    return normalize(values)
