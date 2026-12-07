# -*- coding: utf-8 -*-
"""Self-contained 3.8 code graph, 16-field providers and encrypted loader."""
import base64
import hashlib
import hmac
import inspect
import marshal
import os
import pickle
import random
import types
from MCP_Armor_Src.backends.py38.codeobjects import code_to_fields, require_py38
from MCP_Armor_Src.utils import chacha
from MCP_Armor_Src.utils.encoding import obfuscate_reserved_generated_identifiers, encode_payload, random_ident, reserve_short_identifiers


def pack_graph(code, options):
    require_py38()
    nodes, constants, memo = {}, [], {}
    template_delta=bool(getattr(options,'code_template_delta',False))
    field_providers=bool(getattr(options,'code_tuple_fragment_providers',False) or
                         getattr(options,'code_tuple_provider_graph',False) or
                         getattr(options,'code_field_descriptors',False) or
                         getattr(options,'code_provider_context_bind',False))
    const_providers=bool(getattr(options,'code_const_provider_graph',False))
    map_opcodes = bool(getattr(options, 'opcode_replacement', False) or
                       getattr(options, 'runtime_opcode_layer', False) or
                       getattr(options, 'inner_opcode_tunnel', False) or
                       getattr(options, 'code_fused_restore', False))
    document=getattr(options,'opcode_document',None)
    custom_mapping=None
    if document is not None:
        from MCP_Armor_Src.opcodes.package import mapping_from_document
        if document['python']!='3.8':raise ValueError('CPython 3.8 loader requires a 3.8 opcode package')
        custom_mapping=mapping_from_document(document,'std')
    def encode(co):
        identity = id(co)
        if identity in memo:
            return memo[identity]
        identifier = random.randrange(1, 0x7fffffff)
        while identifier in nodes:
            identifier = random.randrange(1, 0x7fffffff)
        memo[identity] = identifier
        nodes[identifier] = None
        fields = list(code_to_fields(co))
        alphabet = list(range(256))
        if map_opcodes and custom_mapping is not None:
            from MCP_Armor_Src.core import py38_opcode
            used=set(custom_mapping.values());remaining=iter(value for value in range(256) if value not in used)
            alphabet=[custom_mapping[value] if value in custom_mapping else next(remaining) for value in range(256)]
        elif map_opcodes:
            random.shuffle(alphabet)
        inverse = [0] * 256
        for old, new in enumerate(alphabet):
            inverse[new] = old
        binary = bytes(alphabet[value] if index % 2 == 0 else value
                       for index, value in enumerate(fields[6]))
        unit_mode = bool(getattr(options, 'code_unit_arena', False) or getattr(options, 'code_operand_graph', False))
        if unit_mode:
            salt = random.randrange(256)
            records = [(index, ((binary[index] ^ salt), (binary[index + 1] ^ salt)))
                       for index in range(0, len(binary), 2)]
            order = [index for index, _value in records]
            random.shuffle(records)
            fields[6] = ('units', salt, order, records, inverse)
        else:
            count = max(1, min(int(getattr(options, 'code_bytes_split_max_chunks', 6)), len(binary) or 1)) if getattr(options, 'code_bytes_split', False) else 1
            width = max(1, (len(binary) + count - 1) // count)
            chunks = [(index, binary[start:start + width]) for index, start in enumerate(range(0, len(binary), width))]
            order = [index for index, _value in chunks]
            for extra in range(int(getattr(options, 'code_bytes_fake_chunks', 0))):
                chunks.append((-extra - 1, os.urandom(8)))
            random.shuffle(chunks)
            fields[6] = ('chunks', order, chunks, inverse)
        packed_constants = []
        for value in fields[7]:
            if isinstance(value, types.CodeType):
                child_id=encode(value)
                if getattr(options,'code_ref_mask_markers',False):
                    mask=random.randrange(1,0x7fffffff)
                    packed_constants.append((3,child_id^mask,mask))
                else:
                    packed_constants.append((1, child_id))
            elif getattr(options, 'code_const_arena', False):
                position = len(constants)
                if const_providers:
                    salt=random.randrange(1,0x7fffffff)
                    seal=(identifier^position^salt^(len(repr(value))*0x45D9F3B))&0x7fffffff
                    constants.append(('MCP38_CONST_PROVIDER_1',identifier,position,salt,value,seal))
                else:
                    constants.append(value)
                packed_constants.append((2, position))
            else:
                packed_constants.append((0, value))
        fields[7] = tuple(packed_constants)
        order = list(range(16))
        if getattr(options, 'code_tuple_field_shuffle', False) or getattr(options, 'code_tuple_fragments', False):
            random.shuffle(order)
        rows = [(position, fields[position]) for position in order]
        if template_delta:
            _mcp_template=(0,0,0,0,0,0,b'',(),(),(),'', '',1,b'',(),())
            rows=[(position,value) for position,value in rows if value!=_mcp_template[position]]
        if field_providers:
            provider_rows=[]
            bind_context=bool(getattr(options,'code_provider_context_bind',False))
            for position,value in rows:
                salt=random.randrange(1,0x7fffffff)
                owner=identifier if bind_context else 0
                seal=(position^owner^salt^(len(repr(value))*0x27D4EB2D))&0x7fffffff
                provider_rows.append((position,('MCP38_FIELD_PROVIDER_1',position,owner,salt,value,seal)))
            rows=provider_rows
        nodes[identifier] = rows
        return identifier
    entry = encode(code)
    for decoy_index in range(max(0, min(4096, int(getattr(options, 'code_const_arena_decoys', 0) or 0)))):
        constants.append(('MCP38_CONST_DECOY', decoy_index, os.urandom(4)))
    count = max(int(getattr(options, 'code_ref_decoys', 0)), int(getattr(options, 'code_global_arena_decoys', 0)))
    template = next(iter(nodes.values()))
    for _ in range(min(count, 128)):
        identifier = random.randrange(1, 0x7fffffff)
        if identifier not in nodes:
            nodes[identifier] = template
    rows = list(nodes.items())
    if getattr(options,'code_ref_wide_rows',False):
        rows=[(node_id,node_rows,'MCP38_WIDE_REF',os.urandom(4)) for node_id,node_rows in rows]
    random.shuffle(rows)
    if (template_delta or field_providers or const_providers or
            getattr(options,'code_ref_wide_rows',False) or
            getattr(options,'code_ref_mask_markers',False)):
        template=(0,0,0,0,0,0,b'',(),(),(),'', '',1,b'',(),())
        flags=dict(template_delta=template_delta,field_providers=field_providers,
                   context_bind=bool(getattr(options,'code_provider_context_bind',False)),
                   const_providers=const_providers,wide_rows=bool(getattr(options,'code_ref_wide_rows',False)))
        return ('MCP38_CODEGRAPH_2',entry,rows,constants,dict(flags=flags,template=template))
    return ('MCP38_CODEGRAPH_1', entry, rows, constants)


GRAPH_RUNTIME = '''
def _mcp_restore(_mcp_graph):
    if _mcp_graph[0]=='MCP38_CODEGRAPH_1':
        _mcp_flags={};_mcp_template=(None,)*16
    elif _mcp_graph[0]=='MCP38_CODEGRAPH_2':
        _mcp_header=_mcp_graph[4];_mcp_flags=_mcp_header['flags'];_mcp_template=_mcp_header['template']
    else:
        raise ValueError('invalid 3.8 code graph')
    _mcp_rows=dict((_mcp_row[0],_mcp_row[1]) for _mcp_row in _mcp_graph[2])
    _mcp_constants=_mcp_graph[3]
    _mcp_cache={}
    def _mcp_field(_mcp_node,_mcp_index,_mcp_value):
        if not _mcp_flags.get('field_providers'):return _mcp_value
        if not (isinstance(_mcp_value,tuple) and len(_mcp_value)==6 and _mcp_value[0]=='MCP38_FIELD_PROVIDER_1'):
            raise ValueError('invalid field provider')
        _mcp_pos,_mcp_owner,_mcp_salt,_mcp_data,_mcp_seal=_mcp_value[1:]
        if _mcp_pos!=_mcp_index or (_mcp_flags.get('context_bind') and _mcp_owner!=_mcp_node):
            raise ValueError('field provider context mismatch')
        if _mcp_seal!=((_mcp_pos^_mcp_owner^_mcp_salt^(len(repr(_mcp_data))*0x27D4EB2D))&0x7fffffff):
            raise ValueError('field provider seal mismatch')
        return _mcp_data
    def _mcp_const(_mcp_node,_mcp_index):
        _mcp_value=_mcp_constants[_mcp_index]
        if not _mcp_flags.get('const_providers'):return _mcp_value
        if not (isinstance(_mcp_value,tuple) and len(_mcp_value)==6 and _mcp_value[0]=='MCP38_CONST_PROVIDER_1'):
            raise ValueError('invalid const provider')
        _mcp_owner,_mcp_pos,_mcp_salt,_mcp_data,_mcp_seal=_mcp_value[1:]
        if _mcp_owner!=_mcp_node or _mcp_pos!=_mcp_index:
            raise ValueError('const provider context mismatch')
        if _mcp_seal!=((_mcp_owner^_mcp_pos^_mcp_salt^(len(repr(_mcp_data))*0x45D9F3B))&0x7fffffff):
            raise ValueError('const provider seal mismatch')
        return _mcp_data
    class _mcp_provider(object):
        def __init__(self,value): self.value=value
        def __get__(self,instance,owner): return self.value
    def _mcp_build(_mcp_id):
        if _mcp_id in _mcp_cache:return _mcp_cache[_mcp_id]
        _mcp_fields=list(_mcp_template) if _mcp_flags.get('template_delta') else [None]*16
        for _mcp_index,_mcp_value in _mcp_rows[_mcp_id]:
            _mcp_value=_mcp_field(_mcp_id,_mcp_index,_mcp_value)
            _mcp_fields[_mcp_index]=_mcp_provider(_mcp_value).__get__(None,None)
        _mcp_values=[]
        for _mcp_record in _mcp_fields[7]:
            _mcp_tag=_mcp_record[0]
            if _mcp_tag==1:_mcp_values.append(_mcp_build(_mcp_record[1]))
            elif _mcp_tag==2:_mcp_values.append(_mcp_const(_mcp_id,_mcp_record[1]))
            elif _mcp_tag==3:_mcp_values.append(_mcp_build(_mcp_record[1]^_mcp_record[2]))
            else:_mcp_values.append(_mcp_record[1])
        _mcp_fields[7]=tuple(_mcp_values)
        _mcp_binary=_mcp_fields[6]
        if _mcp_binary[0]=='units':
            _mcp_records=dict(_mcp_binary[3]);_mcp_salt=_mcp_binary[1]
            _mcp_data=bytes(value^_mcp_salt for key in _mcp_binary[2] for value in _mcp_records[key])
            _mcp_inverse=_mcp_binary[4]
        else:
            _mcp_records=dict(_mcp_binary[2])
            _mcp_data=b''.join(_mcp_records[key] for key in _mcp_binary[1])
            _mcp_inverse=_mcp_binary[3]
        _mcp_fields[6]=bytes(_mcp_inverse[value] if index%2==0 else value for index,value in enumerate(_mcp_data))
        _mcp_code=__import__('types').CodeType(*_mcp_fields)
        _mcp_cache[_mcp_id]=_mcp_code
        return _mcp_code
    return _mcp_build(_mcp_graph[1])
'''


def _outer_decompiler_bait_source(options):
    count=max(0,min(4,int(getattr(options,'outer_decompiler_baits',0) or 0)))
    budget=max(0,min(65536,int(getattr(options,'outer_decompiler_bait_budget',8192) or 0)))
    if count<=0 or budget<=0:return ''
    marker=repr(getattr(options,'taunt_text','MCPArmor'))
    lines=[];used=0
    for index in range(count):
        suffix='%d_%08x'%(index,random.randrange(0x100000000))
        guard='_mcp_bait_gate_'+suffix
        fn='_mcp_outer_bait_'+suffix
        child='_mcp_nested_bait_'+suffix
        shell='_mcp_bait_shell_'+suffix
        relay='_mcp_bait_relay_'+suffix
        rows='_mcp_bait_rows_'+suffix
        item='_mcp_bait_item_'+suffix
        state='_mcp_bait_state_'+suffix
        error='_mcp_bait_error_'+suffix
        seed=random.randrange(0x10000,0x7fffffff)
        impossible=seed^0x5a5a5a5a
        blob=repr(os.urandom(random.randint(24,64)))
        variant=random.randrange(4)
        prefix=[guard+' = 0','if '+guard+':']
        if variant==0:
            body=[
                '    def %s(value=%d):'%(fn,seed),
                '        def %s(%s=()):'%(child,rows),
                '            %s = value ^ %d'%(state,seed),
                '            try:',
                '                for %s in %s:'%(item,rows),
                '                    %s = ((%s << 5) ^ %s ^ (%s >> 2)) & 0x7fffffff'%(state,state,item,state),
                '                return (%s, %s, %s)'%(state,marker,blob),
                '            except (TypeError, ValueError) as %s:'%error,
                '                return (%s, %s)'%(error,state),
                '            finally:',
                '                %s = ()'%rows,
                '        if value == %d:'%impossible,
                '            return %s((value,))'%child,
                '        return (%s, %s, %s)'%(child,marker,blob)]
        elif variant==1:
            body=[
                '    def %s(%s=()):'%(fn,rows),
                '        def %s(%s): return %s ^ %d'%(relay,item,item,seed),
                '        try:',
                '            return tuple(map(%s, %s))'%(relay,rows),
                '        except (TypeError, ValueError) as %s:'%error,
                '            return (%s, %s)'%(error,marker),
                '        finally:',
                '            %s = ()'%rows,
                '        return (%s, %s)'%(marker,blob)]
        elif variant==2:
            body=[
                '    class %s(object):'%shell,
                '        def %s(self, %s=()):'%(relay,rows),
                '            return dict((%s, (%s ^ %d)) for %s in %s)'%(item,item,seed,item,rows),
                '    def %s(%s=()):'%(fn,rows),
                '        return (%s, %s().%s(%s), %s, %s)'%(shell,shell,relay,rows,marker,blob)]
        else:
            body=[
                '    def %s(%s=()):'%(fn,rows),
                '        def %s(%s): return (%s, %s ^ %d)'%(child,item,item,item,seed),
                '        try:',
                '            return tuple(%s(%s) for %s in %s if %s != %d)'%(child,item,item,rows,item,impossible),
                '        except (IndexError, TypeError) as %s:'%error,
                '            return (%s, %s)'%(error,marker),
                '        return (%s, %s)'%(marker,blob)]
        candidate='\n'.join(prefix+body)+'\n'
        candidate_bytes=len(candidate.encode('utf-8'))
        if used+candidate_bytes>budget:break
        lines.append(candidate);used+=candidate_bytes
    return ''.join(lines)



def _py38_anti_debug_guard_source(options):
    """Emit a small native Python 3.8 debugger and optional UUID guard."""
    bind_uuid=bool(getattr(options,'anti_debug',False))
    experimental=bool(getattr(options,'experimental_anti_debug',False))
    if not bind_uuid and not experimental:
        return '', ''
    expected=str(getattr(options,'anti_debug_manifest_uuid','') or '').strip().lower()
    if bind_uuid and not expected:
        raise ValueError('anti_debug requires behavior-pack manifest header.uuid')
    names=dict((key,random_ident(key)) for key in (
        'guard','scope','sysmod','getter','modules','module','pathmod',
        'current','manifest','handle','raw','document','actual','parent',
        'frame_getter','frame','depth','error'))
    rows=[]
    n=names
    rows.append('def %(guard)s(%(scope)s):' % n)
    rows.append('    %(sysmod)s=__import__(\'sys\')' % n)
    rows.append('    for %(getter)s in (\'gettrace\',\'getprofile\'):' % n)
    rows.append('        %(getter)s=getattr(%(sysmod)s,%(getter)s,None)' % n)
    rows.append('        if callable(%(getter)s) and %(getter)s() is not None:' % n)
    rows.append('            raise RuntimeError(\'MCPArmor anti-debug guard\')')
    rows.append('    %(modules)s=getattr(%(sysmod)s,\'modules\',{})' % n)
    rows.append('    for %(module)s in %(debug_modules)r:' % dict(n,debug_modules=(
        'pdb','bdb','pydevd','debugpy','_pydevd_bundle','frida','winpdb','rpdb')))
    rows.append('        if %(module)s in %(modules)s:' % n)
    rows.append('            raise RuntimeError(\'MCPArmor debugger module detected\')')
    if experimental:
        rows.append('    %(frame_getter)s=getattr(%(sysmod)s,\'_getframe\',None)' % n)
        rows.append('    if callable(%(frame_getter)s):' % n)
        rows.append('        %(frame)s=%(frame_getter)s()' % n)
        rows.append('        %(depth)s=0' % n)
        rows.append('        while %(frame)s is not None and %(depth)s<32:' % n)
        rows.append('            if getattr(%(frame)s,\'f_trace\',None) is not None:' % n)
        rows.append('                raise RuntimeError(\'MCPArmor traced frame detected\')')
        rows.append('            %(frame)s=getattr(%(frame)s,\'f_back\',None)' % n)
        rows.append('            %(depth)s+=1' % n)
    if bind_uuid:
        rows.append('    %(pathmod)s=getattr(__import__(\'os\'),\'path\')' % n)
        rows.append('    %(current)s=%(scope)s.get(\'__file__\') or __import__(\'os\').getcwd()' % n)
        rows.append('    %(current)s=%(pathmod)s.abspath(%(current)s)' % n)
        rows.append('    if %(pathmod)s.isfile(%(current)s):' % n)
        rows.append('        %(current)s=%(pathmod)s.dirname(%(current)s)' % n)
        rows.append('    for %(depth)s in range(12):' % n)
        rows.append('        %(manifest)s=%(pathmod)s.join(%(current)s,\'manifest.json\')' % n)
        rows.append('        if %(pathmod)s.isfile(%(manifest)s):' % n)
        rows.append('            %(handle)s=open(%(manifest)s,\'rb\')' % n)
        rows.append('            try: %(raw)s=%(handle)s.read()' % n)
        rows.append('            finally: %(handle)s.close()' % n)
        rows.append('            if %(raw)s.startswith(b\'\\xef\\xbb\\xbf\'):' % n)
        rows.append('                %(raw)s=%(raw)s[3:]' % n)
        rows.append('            try:' )
        rows.append('                %(document)s=__import__(\'json\').loads(%(raw)s.decode(\'utf-8\'))' % n)
        rows.append('                %(actual)s=str(%(document)s.get(\'header\',{}).get(\'uuid\',\'\')).strip().lower()' % n)
        rows.append('            except (ValueError,TypeError,UnicodeError):')
        rows.append('                %(actual)s=\'\'' % n)
        rows.append('            if %(actual)s==%(expected)r: return True' % dict(n,expected=expected))
        rows.append('        %(parent)s=%(pathmod)s.dirname(%(current)s)' % n)
        rows.append('        if not %(parent)s or %(parent)s==%(current)s: break' % n)
        rows.append('        %(current)s=%(parent)s' % n)
        rows.append('    raise RuntimeError(\'MCPArmor behavior-pack UUID mismatch\')')
    else:
        rows.append('    return True')
    return '\n'.join(rows)+'\n', '%s(globals())' % names['guard']


def make_loader(code, options):
    require_py38()
    def reserve_code_names(co):
        reserve_short_identifiers(co.co_names+co.co_varnames+co.co_freevars+co.co_cellvars)
        for child in co.co_consts:
            if isinstance(child,types.CodeType):reserve_code_names(child)
    reserve_code_names(code)
    lazy_entries=[]
    lazy_manager=random_ident('lazy_manager')
    if getattr(options,'lazy_function_capsules',False):
        from MCP_Armor_Src.backends.py38.capsules import extract
        code,lazy_entries=extract(code,options,lazy_manager)
    graph_mode = bool(getattr(options, 'code_tuple_payload', True) or lazy_entries)
    raw = pickle.dumps(pack_graph(code, options), protocol=4) if graph_mode else marshal.dumps(code)
    key = os.urandom(max(1,int(getattr(options,'key_len',16))))
    chacha_key=os.urandom(32) if getattr(options,'payload_cipher','legacy')=='chacha' else None
    encrypted,operations=encode_payload(raw,key,int(getattr(options,'compress_level',6)),chacha_key)
    integrity_enabled=bool(getattr(options,'anti_debug',False) or
                           getattr(options,'experimental_anti_debug',False))
    integrity_key=os.urandom(32) if integrity_enabled else None
    encrypted_seal=hmac.new(integrity_key,encrypted,hashlib.sha256).digest() if integrity_enabled else None
    raw_seal=hmac.new(integrity_key,raw,hashlib.sha256).digest() if integrity_enabled else None
    payload=base64.b64encode(encrypted).decode('ascii')
    pieces=[payload[index:index+120] for index in range(0,len(payload),120)]
    parts=['import sys',"if sys.version_info[:2]!=(3,8):raise RuntimeError('MCPArmor output requires CPython 3.8')"]
    if chacha_key:parts.append(inspect.getsource(chacha))
    if integrity_enabled:
        verify_name=random_ident('seal')
        integrity_key_name=random_ident('key')
        encrypted_seal_name=random_ident('tag')
        raw_seal_name=random_ident('tag')
        parts.append("def %s(_mcp_value,_mcp_key,_mcp_expected):\n    _mcp_actual=__import__('hmac').new(_mcp_key,_mcp_value,__import__('hashlib').sha256).digest()\n    if not __import__('hmac').compare_digest(_mcp_actual,_mcp_expected): raise RuntimeError('MCPArmor payload integrity failure')" % verify_name)
        parts.append('%s=%r\n%s=%r\n%s=%r' % (integrity_key_name,integrity_key,encrypted_seal_name,encrypted_seal,raw_seal_name,raw_seal))
    graph_split=bool(getattr(options,'payload_graph_split',False))
    if graph_split:
        split_count=max(2,min(64,int(getattr(options,'payload_splits',3) or 3)))
        width=max(1,(len(payload)+split_count-1)//split_count)
        fragments=[payload[index*width:(index+1)*width] for index in range(split_count)]
        fragments=[fragment for fragment in fragments if fragment]
        salt=random.randrange(1,256)
        fragment_rows=[];graph_rows=[]
        for index,fragment in enumerate(fragments):
            tag='%x'%random.randrange(1,0x7fffffffffffffff)
            fragment_rows.append((tag,tuple(fragment[pos:pos+120] for pos in range(0,len(fragment),120))))
            checksum=(index*0x45D9F3B+len(fragment)*0x27D4EB2D+
                      sum(bytearray(fragment.encode('ascii')))+salt)&0x7fffffff
            graph_rows.append((tag,index^salt,checksum,salt,1^salt))
        decoys=max(0,min(512,int(getattr(options,'payload_graph_decoys',16) or 0)))
        for index in range(decoys):
            graph_rows.append(('decoy_%x'%random.randrange(1,0x7fffffffffffffff),
                               random.randrange(0x7fffffff)^salt,
                               random.randrange(0x7fffffff),salt,0^salt))
        random.shuffle(fragment_rows);random.shuffle(graph_rows)
        graph=('MCP38_PAYLOAD_GRAPH_1',tuple(graph_rows),tuple(fragment_rows),len(fragments))
        parts.append("_mcp_payload_graph=%r\n_mcp_key=%r\n_mcp_chacha_key=%r"%(graph,key,chacha_key))
        parts.append("""def _mcp_payload_graph_resolve(_mcp_graph):
    if not isinstance(_mcp_graph,tuple) or len(_mcp_graph)!=4 or _mcp_graph[0]!='MCP38_PAYLOAD_GRAPH_1': raise ValueError('invalid payload graph')
    _mcp_parts=dict(_mcp_graph[2]);_mcp_count=_mcp_graph[3];_mcp_order={}
    if _mcp_count<2 or _mcp_count>64 or len(_mcp_parts)!=len(_mcp_graph[2]): raise ValueError('invalid payload graph fragments')
    for _mcp_tag,_mcp_encoded,_mcp_seal,_mcp_salt,_mcp_kind in _mcp_graph[1]:
        if _mcp_kind^_mcp_salt!=1: continue
        _mcp_index=_mcp_encoded^_mcp_salt
        if _mcp_index<0 or _mcp_index>=_mcp_count or _mcp_tag not in _mcp_parts: raise ValueError('invalid payload graph node')
        _mcp_fragment=''.join(_mcp_parts[_mcp_tag])
        _mcp_expected=(_mcp_index*0x45D9F3B+len(_mcp_fragment)*0x27D4EB2D+sum(bytearray(_mcp_fragment.encode('ascii')))+_mcp_salt)&0x7fffffff
        if _mcp_seal!=_mcp_expected or _mcp_index in _mcp_order: raise ValueError('payload graph seal mismatch')
        _mcp_order[_mcp_index]=_mcp_fragment
    if len(_mcp_order)!=_mcp_count or set(_mcp_order)!=set(range(_mcp_count)): raise ValueError('incomplete payload graph')
    return tuple(_mcp_order[_mcp_index] for _mcp_index in range(_mcp_count))
_mcp_payload=_mcp_payload_graph_resolve(_mcp_payload_graph)""")
    else:
        parts.append("_mcp_payload=%r\n_mcp_key=%r\n_mcp_chacha_key=%r" % (pieces,key,chacha_key))
    parts.append("_mcp_data=__import__('base64').b64decode(''.join(_mcp_payload))")
    if integrity_enabled:
        parts.append('%s(_mcp_data,%s,%s)' % (verify_name,integrity_key_name,encrypted_seal_name))
    if chacha_key:parts.append('_mcp_data=chacha8(_mcp_data,_mcp_chacha_key)')
    fake_mirrors = max(0, min(128, int(getattr(options, 'fake_payload_mirrors', 0) or 0)))
    if fake_mirrors:
        parts.append("_mcp_fake_payload_mirrors=tuple((_mcp_payload[index%%len(_mcp_payload)],index^0x35A7) for index in range(%d))" % fake_mirrors)
    fake_tables = max(0, min(32, int(getattr(options, 'fake_mcs_tables', 0) or 0)))
    if fake_tables:
        parts.append("_mcp_fake_opcode_tables=tuple(tuple((opcode,(opcode+table+1)&255) for opcode in range(256)) for table in range(%d))" % fake_tables)
    taunt_refs = max(0, min(128, int(getattr(options, 'taunt_outer_refs', 0) or 0)))
    api_refs = max(0, min(128, int(getattr(options, 'api_decoy_refs', 0) or 0)))
    callable_refs = max(0, min(128, int(getattr(options, 'fake_ref_layers', 0) or 0)))
    callable_refs = max(callable_refs, max(0, min(128, int(getattr(options, 'trampoline_layers', 0) or 0))))
    taunt = repr(getattr(options, 'taunt_text', 'MCPArmor'))
    for index in range(taunt_refs):
        parts.append("def _mcp_taunt_decoy_%d():\n    return (%s,%d)" % (index, taunt, index))
    api_names = ('GetEngineCompFactory','ListenForEvent','UnListenForEvent',
                 'RegisterSystem','BroadcastToAllClient','CreateEngineCompFactory')
    for index in range(api_refs):
        rotated = api_names[index % len(api_names):] + api_names[:index % len(api_names)]
        parts.append("def _mcp_api_decoy_%d():\n    return (%s)" %
                     (index, ','.join(rotated)))
    for index in range(callable_refs):
        parts.append("def _mcp_callable_decoy_%d():\n    return (repr,bytes,%d)" % (index, index))
    junk_count = max(0, min(128, int(getattr(options, 'loader_junk', 0) or 0)))
    junk_count = max(junk_count, max(0, min(128, int(getattr(options, 'opcode_restore_noise', 0) or 0))))
    if junk_count:
        parts.append("_mcp_loader_junk=tuple((index,index^0x5A5A) for index in range(%d))" % junk_count)
        parts.append("if _mcp_loader_junk and len(_mcp_loader_junk)<0: raise RuntimeError('unreachable loader guard')")
    if getattr(options, 'loader_vm', False):
        parts.append("def _mcp_loader_step(_mcp_stage,_mcp_value,_mcp_index):\n    if _mcp_stage==0:return _mcp_value^((_mcp_key[_mcp_index%len(_mcp_key)]+_mcp_index)&255)\n    if _mcp_stage==1:return (_mcp_value-_mcp_key[_mcp_index%len(_mcp_key)])&255\n    return _mcp_value^_mcp_key[_mcp_index%len(_mcp_key)]")
        parts.extend(["_mcp_data=_mcp_data[::-1]",
                      "_mcp_data=bytes(_mcp_loader_step(0,value,index) for index,value in enumerate(_mcp_data))",
                      "_mcp_data=bytes(_mcp_loader_step(1,value,index) for index,value in enumerate(_mcp_data))",
                      "_mcp_data=bytes(_mcp_loader_step(2,value,index) for index,value in enumerate(_mcp_data))"])
    else:
        parts.extend(["_mcp_data=_mcp_data[::-1]",
                      "_mcp_data=bytes(value^((_mcp_key[index%len(_mcp_key)]+index)&255) for index,value in enumerate(_mcp_data))",
                      "_mcp_data=bytes((value-_mcp_key[index%len(_mcp_key)])&255 for index,value in enumerate(_mcp_data))",
                      "_mcp_data=bytes(value^_mcp_key[index%len(_mcp_key)] for index,value in enumerate(_mcp_data))"])
    parts.append("_mcp_raw=__import__('zlib').decompress(_mcp_data)")
    if integrity_enabled:
        parts.append('%s(_mcp_raw,%s,%s)' % (verify_name,integrity_key_name,raw_seal_name))
    if graph_mode:
        parts.append(GRAPH_RUNTIME)
    if graph_mode and getattr(options, 'code_capsule_proxy', False):
        parts.append("def _mcp_capsule_proxy(_mcp_restore_fn,_mcp_graph_value):\n    if %r and _mcp_graph_value[0] not in ('MCP38_CODEGRAPH_1','MCP38_CODEGRAPH_2'): raise ValueError('3.8 capsule protocol mismatch')\n    return _mcp_restore_fn(_mcp_graph_value)" % bool(getattr(options, 'code_capsule_protocol_guard', False)))
        parts.append("_mcp_code=_mcp_capsule_proxy(_mcp_restore,__import__('pickle').loads(_mcp_raw))")
    else:
        parts.append("_mcp_code=_mcp_restore(__import__('pickle').loads(_mcp_raw))" if graph_mode else "_mcp_code=__import__('marshal').loads(_mcp_raw)")
    from MCP_Armor_Src.backends.py38.capsules import loader_source
    def lazy_setup(scope):
        return loader_source(lazy_entries,options,lazy_manager,scope,key,pack_graph)
    facade_enabled=bool(getattr(options,'import_facade_layer',False) or
                        getattr(options,'module_registry_protection',False))
    if facade_enabled:
        facade_name=random_ident('facade')
        module_name=random_ident('module')
        parts.append("%s=__import__('types').ModuleType(%r)" % (facade_name,module_name))
        parts.append('%s.__dict__.update(_mcp_namespace)' % facade_name)
        parts.append("%s.__dict__['__builtins__']=__builtins__" % facade_name)
        parts.append("%s.__name__=_mcp_namespace.get('__name__',%r)" % (facade_name,'__main__'))
        parts.append("%s.__package__=_mcp_namespace.get('__package__')" % facade_name)
        if lazy_entries:parts.append(lazy_setup(facade_name+'.__dict__'))
        registry_enabled=bool(getattr(options,'module_registry_protection',False))
        if registry_enabled:
            sys_name=random_ident('sys')
            registry_name=random_ident('registry')
            registry_key=random_ident('modkey')
            parts.append("%s=__import__('sys')" % sys_name)
            parts.append('%s=%s.modules' % (registry_name,sys_name))
            parts.append('%s[%r]=%s' % (registry_name,registry_key,facade_name))
            parts.append("try:\n    exec(_mcp_code,%s.__dict__,%s.__dict__)\nfinally:\n    if %s.get(%r) is %s: %s.pop(%r,None)" % (facade_name,facade_name,registry_name,registry_key,facade_name,registry_name,registry_key))
        else:
            parts.append('exec(_mcp_code,%s.__dict__,%s.__dict__)' % (facade_name,facade_name))
        key_name=random_ident('key')
        value_name=random_ident('value')
        parts.append("for %s,%s in %s.__dict__.items():\n    if %s not in ('__builtins__','__name__','__package__','__loader__','__spec__'): _mcp_namespace[%s]=%s" % (key_name,value_name,facade_name,key_name,key_name,value_name))
    else:
        if lazy_entries:parts.append(lazy_setup('_mcp_namespace'))
        parts.append('exec(_mcp_code,_mcp_namespace,_mcp_namespace)')
    parts.append("del _mcp_raw,_mcp_key,_mcp_chacha_key,_mcp_data,_mcp_payload")
    body = '\n'.join(parts)
    source = 'def _mcp_bootstrap(_mcp_namespace):\n' + '\n'.join('    ' + line if line else '' for line in body.splitlines())
    if getattr(options,'reflection_metadata_decoy',False):
        source+='\n_mcp_bootstrap.__name__=%r\n_mcp_bootstrap.__qualname__=%r\n_mcp_bootstrap.__module__=%r\n_mcp_bootstrap.__doc__=None\n' % (random_ident('fn'),random_ident('qualified'),random_ident('module'))
    guard_source,guard_call=_py38_anti_debug_guard_source(options)
    if guard_source:
        source+='\n'+guard_source+'\n'+guard_call+'\n'
    bait_source=_outer_decompiler_bait_source(options)
    if bait_source:
        source+='\n'+bait_source
    from MCP_Armor_Src.backends.py38.outer_runtime import dispatch_source
    source += '\n'+dispatch_source(options)
    return obfuscate_reserved_generated_identifiers(source)
