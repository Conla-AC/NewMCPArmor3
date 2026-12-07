# -*- coding: utf-8 -*-
from __future__ import print_function
import os,sys,unittest,types,random,marshal
sys.path.insert(0,os.environ.get('MCPARMOR_TEST_ROOT',os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import normalize,PRESETS

SOURCE='''def run(a,b=3):
    "doc"
    x=a+b
    y=x*7
    if y>20:
        y=y-4
    else:
        y=y+5
    return y, "large identity string", (2, 3), 100
'''


def function(source=SOURCE):
    scope={};eval(compile(source,'<test>','exec'),scope);return scope['run'],scope


class ConfigV2Tests(unittest.TestCase):
    def test_new_controls_exist(self):
        cfg=normalize(PRESETS['furious'])
        self.assertTrue(cfg['sequences'])
        self.assertTrue(cfg['encoded_constants'])
        self.assertTrue(cfg['local_edges'])
        self.assertTrue(cfg['randomize_build'])

    @unittest.skipUnless(sys.version_info[:2]==(2,7),'target bytecode encoding only')
    def test_cached_integer_recipe_depends_on_block_state(self):
        import random
        from MCP_Armor_Src.bytecode_obf.SequenceTransfer.constants import encode_cached_integer
        first=encode_cached_integer(23,4,random.Random(19),0x1234)
        second=encode_cached_integer(23,4,random.Random(19),0x5678)
        self.assertNotEqual(first[0],second[0])
        self.assertNotEqual(first[2],second[2])

    def test_metadata_options_are_opt_in_and_parseable(self):
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        args=build_arg_parser().parse_args([
            '--bc-signature-decoys','--bc-metadata-anonymization',
            '--bc-signature-decoy-limit','3'])
        opts=merge_options(args)
        self.assertTrue(opts.bytecode_hardening['signature_decoys'])
        self.assertTrue(opts.bytecode_hardening['metadata_anonymization'])
        self.assertEqual(opts.bytecode_hardening['signature_decoy_limit'],3)


@unittest.skipUnless(sys.version_info[:2]==(2,7),'target bytecode only')
class BytecodeV2Tests(unittest.TestCase):
    def test_signature_decoys_are_unreachable_and_preserve_defaults(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        from MCP_Armor_Src.core.py27_opcode import opname
        source='''def run(value=5):
    "original documentation"
    local=value+1
    return local*2
'''
        f,scope=function(source)
        cfg=normalize(dict(signature_decoys=True,signature_decoy_limit=2))
        reports=[];co=harden_pipeline(f.func_code,cfg,reports)
        g=types.FunctionType(co,scope,'run',f.func_defaults)
        self.assertTrue(co.co_code.startswith(f.func_code.co_code))
        self.assertEqual([f(),f(8),f(value=11)],[g(),g(8),g(value=11)])
        decoys=[c for c in co.co_consts if isinstance(c,types.CodeType) and
                c.co_name.startswith('_MCPArmor_GenericSignature_')]
        self.assertEqual(len(decoys),2)
        self.assertTrue(any('Optional' in c.co_names and 'User' in c.co_names
                            for c in decoys))
        self.assertTrue(any('Generic[T, U]' in c.co_consts[0] for c in decoys))
        self.assertTrue(any(opname[item.opcode]=='MAKE_FUNCTION'
                            for item in __import__('MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder',fromlist=['decode_instructions']).decode_instructions(co.co_code[len(f.func_code.co_code):])))
        self.assertEqual(reports[0]['metadata_decoys'],2)

    def test_existing_make_function_default_operand_is_not_rewritten(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        from MCP_Armor_Src.core.py27_opcode import opname
        source='''def run():
    def inner(value=9):
        return value+1
    return inner()
'''
        f,scope=function(source)
        cfg=normalize(dict(signature_decoys=True))
        new=harden_pipeline(f.func_code,cfg,[])
        g=types.FunctionType(new,scope,'run')
        self.assertEqual(f(),g())
        self.assertTrue(new.co_code.startswith(f.func_code.co_code))
        self.assertIn('MAKE_FUNCTION',[opname[item.opcode]
            for item in __import__('MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder',fromlist=['decode_instructions']).decode_instructions(f.func_code.co_code)])

    def test_metadata_anonymization_preserves_code_and_call_behavior(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        f,scope=function('''def run(first, second=4):
    "visible docstring"
    temporary=first+second
    return temporary*3
''')
        cfg=normalize(dict(metadata_anonymization=True))
        reports=[];co=harden_pipeline(f.func_code,cfg,reports)
        g=types.FunctionType(co,scope,'run',f.func_defaults)
        self.assertEqual(co.co_code,f.func_code.co_code)
        self.assertEqual(co.co_argcount,f.func_code.co_argcount)
        self.assertEqual(co.co_varnames[:co.co_argcount],f.func_code.co_varnames[:f.func_code.co_argcount])
        self.assertNotEqual(co.co_name,f.func_code.co_name)
        self.assertNotEqual(co.co_filename,f.func_code.co_filename)
        self.assertEqual(co.co_lnotab,'')
        self.assertNotEqual(g.__doc__,f.__doc__)
        self.assertEqual([f(2),f(first=7,second=1)],[g(2),g(first=7,second=1)])
        self.assertTrue(reports[0]['metadata_anonymized'])

    def test_metadata_anonymization_skips_reflection_sensitive_code(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        f,scope=function('def run(value):\n    return locals()\n')
        cfg=normalize(dict(metadata_anonymization=True))
        report=[];co=harden_pipeline(f.func_code,cfg,report)
        self.assertEqual(co.co_code,f.func_code.co_code)
        self.assertEqual(co.co_name,f.func_code.co_name)
        self.assertEqual(co.co_filename,f.func_code.co_filename)
        self.assertEqual(report[0]['skip'],'reflection-sensitive')

    def test_reflection_in_nested_code_disables_tree_anonymization(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        f,scope=function('''def run(value):
    def inspect_locals():
        return locals()
    return value
''')
        reports=[]
        co=harden_pipeline(f.func_code,normalize(dict(metadata_anonymization=True)),reports)
        self.assertEqual(co.co_name,f.func_code.co_name)
        top=[item for item in reports if item.get('path')==[]][0]
        self.assertFalse(top.get('metadata_anonymized'))
        self.assertEqual(top.get('metadata_anonymization',{}).get('reason'),
                         'reflection-sensitive-code-tree')

    def test_variadic_argument_names_are_preserved(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        f,scope=function('def run(first, *args, **kwargs):\n    return first, args, kwargs\n')
        code=harden_pipeline(f.func_code,normalize(dict(metadata_anonymization=True)),[])
        g=types.FunctionType(code,scope,'run',f.func_defaults)
        self.assertEqual(code.co_varnames,f.func_code.co_varnames)
        self.assertEqual(f(1,2,tag=3),g(1,2,tag=3))

    def test_per_code_opcode_dialects_roundtrip_nested_functions(self):
        from MCP_Armor_Src.opcodes.mapping import build_per_code_runtime_opcode_layer, remap_code_bytes
        source='''def run(a):
    def inner(b):
        return b+1
    return inner(a)
'''
        f,_scope=function(source)
        state=random.getstate();random.seed(61)
        try:stored,tables=build_per_code_runtime_opcode_layer(f.func_code,1,'std')
        finally:random.setstate(state)
        nested=[value for value in stored.co_consts if isinstance(value,types.CodeType)]
        original=[value for value in f.func_code.co_consts if isinstance(value,types.CodeType)]
        self.assertEqual(len(nested),1)
        self.assertEqual(len(tables),2)
        self.assertNotEqual(tables[0],tables[1])
        self.assertEqual(remap_code_bytes(stored.co_code,tables[0]),f.func_code.co_code)
        self.assertEqual(remap_code_bytes(nested[0].co_code,tables[1]),original[0].co_code)

    def test_all_new_passes_semantics_identity_budget_and_replay(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        f,scope=function()
        for seed in range(10):
            cfg=normalize(dict(PRESETS['furious'],seed=seed,randomize_build=False,audit=True,max_added_bytes=240,growth_percent=300))
            reports=[];co=harden_pipeline(f.func_code,cfg,reports)
            g=types.FunctionType(co,scope,'run',(3,))
            for i in range(-5,15):
                self.assertEqual(g(i),f(i));self.assertIs(g(i)[1],f(i)[1]);self.assertIs(g(i)[2],f(i)[2]);self.assertIs(g(i)[3],f(i)[3])
            self.assertEqual(g.__doc__,f.__doc__);self.assertEqual(co.co_varnames[:f.func_code.co_nlocals],f.func_code.co_varnames)
            self.assertLessEqual(len(co.co_code)-len(f.func_code.co_code),min(240,len(f.func_code.co_code)*3))
            self.assertEqual(marshal.dumps(co),marshal.dumps(harden_pipeline(f.func_code,cfg,[])))
            self.assertTrue(any(p.get('sequences',0)>0 for p in reports[0]['phases']))
            self.assertTrue(reports[0]['audit_after']['supported'])

    def test_build_nonce_changes_output_and_can_replay(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        f,scope=function();cfg=normalize(PRESETS['furious'])
        a=harden_pipeline(f.func_code,cfg,[],123);b=harden_pipeline(f.func_code,cfg,[],456)
        self.assertNotEqual(marshal.dumps(a),marshal.dumps(b))
        self.assertEqual(marshal.dumps(a),marshal.dumps(harden_pipeline(f.func_code,cfg,[],123)))

    def test_sequence_does_not_reorder_unbound_or_overloaded_operands(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        source='''trace=[]
class Obj(object):
    def __add__(self,b):
        trace.append('add')
        return 7
    def __mul__(self,b):
        trace.append('mul')
        return 11
    def __del__(self):
        trace.append('del')
def run(a,b):
    x=a+b
    y=a*b
    return x,y,tuple(trace)
'''
        f,scope=function(source);cfg=normalize(dict(sequences=True,ratio=100,sequence_limit=20,randomize_build=False))
        co=harden_pipeline(f.func_code,cfg,[]);g=types.FunctionType(co,scope)
        obj=scope['Obj']();scope['trace'][:]=[];expected=f(obj,3)
        scope['trace'][:]=[];self.assertEqual(g(obj,3),expected)
        source='''def run(v):
    if v: x=3
    result=x+v
    return result
'''
        f,scope=function(source);g=types.FunctionType(harden_pipeline(f.func_code,cfg,[]),scope)
        for fn in [f,g]:
            with self.assertRaises(UnboundLocalError):fn(False)

    def test_bounded_differential_matrix(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        operators=('+','-','*','//','%','^','|','&','<<','>>')
        for op in operators:
            source=('def run(a,b):\n    x=a '+op+' b\n    y=x+3\n'
                    '    if y>5:\n        return y-2\n    return y+7\n')
            f,scope=function(source)
            for seed in range(4):
                cfg=normalize(dict(PRESETS['furious'],seed=seed,randomize_build=False))
                co=harden_pipeline(f.func_code,cfg,[]);g=types.FunctionType(co,scope)
                for a,b in [(-5,1),(0,0),(9,2),(20,-1),(999,3)]:
                    def outcome(fn):
                        try:return ('result',fn(a,b))
                        except Exception as error:return ('error',type(error).__name__,str(error))
                    self.assertEqual(outcome(f),outcome(g),(op,seed,a,b))

    def test_unmodeled_functions_remain_unchanged(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        sources=['def run(a,b):\n    try:\n        return a/b\n    finally:\n        a=4\n',
                 'def run(a,b):\n    yield a+b\n',
                 'def run(a,b):\n    return locals()\n']
        for source in sources:
            f,scope=function(source);reports=[]
            co=harden_pipeline(f.func_code,normalize(PRESETS['furious']),reports)
            self.assertEqual(co.co_code,f.func_code.co_code)

    def test_exception_region_keeps_safe_surrounding_code_eligible(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        source='''def run(x):
    before=x+2
    try:
        middle=8//x
    except ZeroDivisionError:
        middle=0
    after=before+middle
    return after*3
'''
        f,scope=function(source)
        scope['events']=[]
        class Weird(object):
            def __add__(self,other):
                scope['events'].append('add')
                return 6
            def __rfloordiv__(self,other):
                scope['events'].append('floor-divide')
                raise ValueError('sentinel')
        cfg=normalize(dict(PRESETS['furious'],seed=13,randomize_build=False,
                           audit=True,max_added_bytes=256,growth_percent=300))
        reports=[];co=harden_pipeline(f.func_code,cfg,reports)
        self.assertNotEqual(co.co_code,f.func_code.co_code)
        g=types.FunctionType(co,scope,'run')
        for value in (-3,-1,0,1,4,17):
            self.assertEqual(g(value),f(value))
        def outcome(fn,value):
            scope['events'][:]=[]
            try:result=('return',fn(value))
            except Exception as error:result=('error',type(error).__name__,str(error))
            return result,tuple(scope['events'])
        self.assertEqual(outcome(g,Weird()),outcome(f,Weird()))
        live=reports[0]['phases'][0]
        self.assertTrue(live['committed'])
        self.assertIsNone(live.get('skip'))
        self.assertGreater(live.get('encoded_block_states',0),0)
        poison=next(row for row in reports[0]['phases'] if row['phase']=='poison')
        self.assertTrue(poison['committed'])
        self.assertGreater(poison['islands'],0)
        self.assertTrue(reports[0]['audit_after']['supported'])

    def test_audit_removes_known_noise_and_folds_constants(self):
        from MCP_Armor_Src.bytecode_obf.SequenceTransfer.audit import simplify_audit
        from MCP_Armor_Src.core.py27_opcode import opmap as op
        from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.relocator import encode_oparg as enc
        code=enc(op['JUMP_FORWARD'],3)+enc(250,555)+enc(op['LOAD_CONST'],1)+chr(op['DUP_TOP'])+chr(op['POP_TOP'])+enc(op['LOAD_CONST'],2)+chr(op['BINARY_XOR'])+chr(op['RETURN_VALUE'])
        result=simplify_audit(code,(None,27,31))
        self.assertTrue(result['supported']);self.assertEqual(result['unreachable'],1)
        self.assertEqual(result['identity_removed'],2);self.assertEqual(result['constant_folds'],1)


if __name__=='__main__':unittest.main()
