# -*- coding: utf-8 -*-
import os,sys,unittest,types,ast,random
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
@unittest.skipUnless(sys.version_info[:2]==(3,8),'CPython 3.8 target only')
class Py38BackendTests(unittest.TestCase):
    def test_code_fields_and_extended_wordcode_roundtrip(self):
        from MCP_Armor_Src.backends.py38.codeobjects import code_to_fields,fields_to_code
        from MCP_Armor_Src.backends.py38.wordcode import decode,assemble,validate
        scope={};exec(compile('def work(a,/,b=4,*,c=5):return a+b+c','<fixture>','exec'),scope)
        original=scope['work'].__code__;clone=fields_to_code(code_to_fields(original))
        self.assertEqual(types.FunctionType(clone,globals(),argdefs=(4,))(2,c=8),14)
        self.assertEqual(assemble(decode(original.co_code)),original.co_code)
        self.assertTrue(validate(original)['valid'])
        source='def work(x):\n' + ''.join('    x += %d\n'%i for i in range(320))+'    return x\n'
        ns={};exec(source,ns);co=ns['work'].__code__
        self.assertEqual(assemble(decode(co.co_code)),co.co_code)
        self.assertTrue(validate(co)['valid'])
    def test_ast_py38_syntax_roundtrip(self):
        from MCP_Armor_Src.ast_obf.emitter import render_source_tree
        source="from __future__ import annotations\nclass Box:\n    size:int=4\n    def calc(self,a,/,b=2,*,c=3):\n        value=(answer:=a+b)\n        return f'{value:.2f}',c\nasync def route(value):\n    return [item async for item in value]\ndef generator():\n    yield from range(3)\ndef call(fn,args,kwargs):\n    return fn(*args,**kwargs)\n"
        rendered=render_source_tree(ast.parse(source,type_comments=True))
        self.assertEqual(ast.dump(ast.parse(source)),ast.dump(ast.parse(rendered)))
    def test_native_features_loops_calls_exceptions_and_identity(self):
        from MCP_Armor_Src.backends.py38.hardening import harden
        source='events=[]\ndef helper(a,b):return a+b\ndef work(value,/,bias=3,*,factor=2):\n    left=3\n    right=4\n    result=helper(left,right)\n    for item in range(value):\n        result += item+bias\n    try:\n        result += 12//factor\n    except ZeroDivisionError:\n        result -= 7\n    return result,(3 is 3)\n'
        for seed in range(6):
            ns={};exec(source,ns);old=ns['work'];reports=[]
            co=harden(old.__code__,dict(semantic=True,constants=True,shuffle=True,poison=True,runtime_state=True,call_bridges=True,region_routes=True,instruction_schedule=True,ratio=100,seed=seed,exclude=[]),reports)
            new=types.FunctionType(co,ns,old.__name__,old.__defaults__);new.__kwdefaults__=old.__kwdefaults__
            self.assertNotEqual(co.co_code,old.__code__.co_code)
            for value in (-2,0,7):
                for factor in (0,2):self.assertEqual(old(value,factor=factor),new(value,factor=factor))
            self.assertEqual(co.co_posonlyargcount,1)
            self.assertEqual(co.co_kwonlyargcount,1)
    def test_vm_posonly_kwonly_default_bindings(self):
        from MCP_Armor_Src.ast_obf.VM.vm import virtualize_source_functions
        source='def work(a,/,b=3,*args,c=4,**kwargs):\n    answer=a+b+c\n    return answer,args,kwargs\n'
        original={};exec(source,original)
        random.seed(422)
        tree,count=virtualize_source_functions(ast.parse(source),100,1,2000,0,profile=dict(dispatch='bucket'))
        self.assertEqual(count,1,tree._mcp_vm_report)
        modified={};exec(compile(ast.fix_missing_locations(tree),'<py38-vm>','exec'),modified)
        for fn in (original['work'],modified['work']):
            self.assertEqual(fn(2,5,7,c=8,x=9),(15,(7,),{'x':9}))
            with self.assertRaises(TypeError):fn(a=2)

    def test_self_contained_loader_graph_and_marshal(self):
        from MCP_Armor_Src.backends.py38.loader import make_loader
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        source='def work(a,/,b=3,*,c=4):\n    return a+b+c\nresult=work(2,c=8)\n'
        for graph_mode,cipher in ((False,'legacy'),(True,'legacy'),(True,'chacha')):
            opts=merge_options(build_arg_parser().parse_args(['--target-python','3.8.x']))
            opts.code_tuple_payload=graph_mode;opts.payload_cipher=cipher
            opts.opcode_replacement=True;opts.code_bytes_split=True;opts.code_bytes_fake_chunks=2
            opts.code_const_arena=True;opts.code_tuple_field_shuffle=True;opts.code_unit_arena=True
            output=make_loader(compile(source,'<py38>','exec'),opts)
            scope={};exec(compile(output,'<loader>','exec'),scope)
            self.assertEqual(scope['result'],13)
            self.assertEqual(scope['work'].__code__.co_posonlyargcount,1)

    def test_ast_presets_on_python38_language(self):
        from MCP_Armor_Src.ast_obf.pipeline import build_source_tree
        from MCP_Armor_Src.ast_obf.PresetUtils.registry import get_preset
        from MCP_Armor_Src.ast_obf.emitter import render_source_tree
        source="from __future__ import annotations\nclass Box:\n    size:int=4\n    def calc(self,a,/,b=2,*,c=3):\n        value=(answer:=a+b)\n        return f'{value:.2f}',c\nasync def route(value):\n    return value+4\ndef work(value,/,*,factor=3):\n    total=value*factor\n    return 'cost=%.2f' % total\nRESULT=(Box().calc(5,c=8),work(4))\n"
        baseline={};exec(source,baseline)
        for name in ('fast','balanced','strong','furious'):
            random.seed(131)
            tree=build_source_tree(source,ast_advanced=get_preset(name),source_vm=True,source_vm_ratio=100,source_vm_min_ops=1,source_vm_max_ops=2000,source_vm_max_functions=0)
            actual={};exec(render_source_tree(tree),actual)
            self.assertEqual(actual['RESULT'],baseline['RESULT'],name)

    def test_pending_features_cannot_disappear_silently(self):
        from MCP_Armor_Src.backends.py38.migration import pending_features,require_migrated,PENDING_OPTIONS
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        opts=merge_options(build_arg_parser().parse_args(['--target-python','3.8.x','--bytecode-preset','furious']))
        self.assertIn('loader_junk',pending_features(opts))
        with self.assertRaises(ValueError):require_migrated(opts)
        for key in PENDING_OPTIONS:setattr(opts,key,0)
        self.assertEqual(pending_features(opts),[])
        opts.no_bytecode_obf=True;opts.bytecode_hardening['invalid']=True
        self.assertEqual(pending_features(opts),[])

    def test_simple_runtime_state_is_really_used(self):
        from MCP_Armor_Src.backends.py38.hardening import harden
        ns={};exec('def work(value):\n    result=value+3\n    if result>8:return result*2\n    return result-1\n',ns)
        reports=[];old=ns['work'];co=harden(old.__code__,dict(runtime_state=True,region_routes=True,ratio=100,exclude=[]),reports)
        new=types.FunctionType(co,ns)
        self.assertEqual([new(x) for x in (-2,5,9)],[0,7,24])
        self.assertGreater(reports[0]['runtime_constants'],0)
        self.assertGreater(reports[0]['runtime_edges'],0)
if __name__=='__main__':unittest.main()
