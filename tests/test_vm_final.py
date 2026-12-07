# -*- coding: utf-8 -*-
from __future__ import print_function
import ast
import json
import os
import random
import sys
import unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.ast_obf.VM.vm import virtualize_source_functions
from MCP_Armor_Src.ast_obf.VM.isa import VM_OPS, validate_mapping, split_operation


def compile_pair(source, dispatch='table', compact=False, **profile):
    random.seed(9441)
    tree=ast.parse(source)
    config=dict(dispatch=dispatch,superops=True,handler_variants=True,
                register_banks=True,call_bridges=True,schedule=True)
    config.update(profile)
    known=config.pop('known_global_names',None)
    tree,count=virtualize_source_functions(tree,known_global_names=known,ratio=100,min_ops=1,max_ops=2000,
        max_functions=0 if compact else 500,allow_loops=True,
        flow_constants=True,encrypt_names=True,profile=config)
    before={};after={}
    eval(compile(source,'<baseline>','exec'),before)
    eval(compile(ast.fix_missing_locations(tree),'<modified>','exec'),after)
    return before,after,tree,count


class VMFinalTests(unittest.TestCase):
    def test_real_superoperators_and_name_isolation(self):
        source='def work(a,b=3):\n    c=a+b\n    return c*2\n'
        before,after,tree,count=compile_pair(source)
        self.assertEqual(count,1)
        report=[r for r in tree._mcp_vm_report if r['status']=='virtualized'][0]
        self.assertTrue(report['audit_roundtrip_equal'])
        self.assertGreater(report['superoperators'],0)
        self.assertLess(report['instructions'],report['original_instructions'])
        for n in (-5,0,19): self.assertEqual(before['work'](n),after['work'](n))

    def test_dispatch_banks_and_exception_edges(self):
        source='''def work(a,b=3):
    c=a+b
    result=0
    for index in range(5):
        if index == 3:
            continue
        result += index+c
    try:
        result += 80//b
    except ZeroDivisionError:
        result -= 17
    finally:
        result += 2
    if a>5:
        return result*2
    return result-3
'''
        for dispatch in ('table','tree','bucket'):
            for compact in (False,True):
                before,after,tree,count=compile_pair(source,dispatch,compact)
                self.assertEqual(count,1,(dispatch,compact,tree._mcp_vm_report))
                for a,b in ((1,3),(-2,0),(8,2)):
                    self.assertEqual(before['work'](a,b),after['work'](a,b),(dispatch,compact,a,b))

    def test_calls_and_argument_plans_preserve_side_effect_order(self):
        source='''events=[]
def target(a,b=3):
    events.append((a,b))
    return a+b
def work(value):
    left=target(value,b=5)
    right=target(*[value,7])
    first,second=(left,right)
    return first*second,list(events)
'''
        for dispatch in ('table','tree','bucket'):
            before,after,tree,count=compile_pair(source,dispatch,True)
            self.assertGreater(count,0)
            self.assertEqual(before['work'](4),after['work'](4),dispatch)

    def test_no_duplicate_operator_invocations(self):
        source='''events=[]
class Number(object):
    def __add__(self,other):
        events.append('add')
        return other+5
def work(obj):
    answer=obj+2
    return answer,list(events)
'''
        before,after,tree,count=compile_pair(source)
        self.assertEqual(before['work'](before['Number']()),after['work'](after['Number']()))

    def test_unbound_local_exception_order(self):
        source='def work(flag):\n    if flag:\n        x=4\n    y=x+2\n    return y\n'
        before,after,tree,count=compile_pair(source)
        for fn in (before['work'],after['work']):
            with self.assertRaises(UnboundLocalError):fn(False)

    def test_mapping_is_data_only_and_strict(self):
        mapping=dict((name,i+1) for i,name in enumerate(VM_OPS))
        self.assertEqual(validate_mapping(mapping),mapping)
        broken=dict(mapping);broken[VM_OPS[1]]=broken[VM_OPS[0]]
        with self.assertRaises(ValueError):validate_mapping(broken)
        broken=dict(mapping);broken[VM_OPS[0]]=True
        with self.assertRaises(ValueError):validate_mapping(broken)
        self.assertEqual(split_operation('ADD_STORE_V2'),('ADD',True,2))

    def test_known_globals_do_not_force_native_fallback(self):
        before,after,tree,count=compile_pair('def work(a):\n    return abs(a)+3\n',known_global_names=set(['abs']))
        self.assertEqual(count,1,tree._mcp_vm_report)
        self.assertEqual(after['work'](-4),7)

    def test_keyword_collision_and_mapping_validation(self):
        source="def target(**kw):\n    return kw\ndef work(extra):\n    return target(x=2,**extra)\n"
        before,after,tree,count=compile_pair(source,'bucket',True)
        for fn in (before['work'],after['work']):
            with self.assertRaises(TypeError):fn({'x':4})
            with self.assertRaises(TypeError):fn([('z',4)])
        self.assertEqual(before['work']({'z':4}),after['work']({'z':4}))

    def test_with_exit_receives_real_traceback_and_none(self):
        source="events=[]\nclass Context(object):\n    def __enter__(self): return 3\n    def __exit__(self,t,v,tb):\n        events.append((t is None,v is None,tb is None))\n        return True\ndef work(flag):\n    with Context() as value:\n        if flag: raise ValueError('test')\n    return list(events)\n"
        before,after,tree,count=compile_pair(source,'tree',True)
        self.assertGreater(count,0)
        for flag in (False,True):self.assertEqual(before['work'](flag),after['work'](flag))

    def test_custom_mapping_executes_and_report_is_json(self):
        import tempfile
        from MCP_Armor_Src.ast_obf.VM.isa import write_mapping,load_mapping
        import uuid
        folder=os.path.join(tempfile.gettempdir(),'vmtest_'+uuid.uuid4().hex);os.mkdir(folder);mapping=os.path.join(folder,'example.vmmcp');report=os.path.join(folder,'audit.json')
        try:
            write_mapping(mapping)
            before,after,tree,count=compile_pair('def work(value):\n    result=value+5\n    return result*3\n',opcode_file=mapping,report_file=report)
            self.assertEqual(before['work'](8),after['work'](8))
            with open(report) as stream:self.assertEqual(json.load(stream)[0]['status'],'virtualized')
            with self.assertRaises(OSError):write_mapping(mapping)
            with open(mapping,'w') as stream:stream.write('{"ADD":1,"ADD":2}')
            with self.assertRaises(ValueError):load_mapping(mapping)
        finally:
            import shutil
            self.assertTrue(os.path.realpath(folder).startswith(os.path.realpath(tempfile.gettempdir())+os.sep))
            shutil.rmtree(folder)

    def test_compatibility_inventory_is_read_only(self):
        from MCP_Armor_Src.core.runtime_capabilities import inspect_runtime
        trace=sys.gettrace();snapshot=inspect_runtime()
        self.assertIs(sys.gettrace(),trace)
        self.assertFalse(snapshot['active_actions'])
        self.assertFalse(snapshot['anti_debug_extension_enabled'])
        self.assertEqual(snapshot['native_bytecode_supported'],sys.version_info[:2]==(2,7))

    def test_every_declared_opcode_has_a_handler(self):
        from MCP_Armor_Src.ast_obf.VM.vm_runtime import _source_vm_handler_source
        slots=dict(op=0,a=1,b=2,c=3,d=4,e=5,next=6)
        for name in VM_OPS:
            function=_source_vm_handler_source(name,'handler',slots,'namespace','sentinel','shift',invoke_name='bridge')
            module=ast.parse('');module.body=[function]
            compile(ast.fix_missing_locations(module),'<opcode-'+name+'>','exec')

    def test_membership_superoperators(self):
        source='def work(value,items):\n    answer=value in items\n    other=value not in items\n    return answer,other\n'
        for dispatch in ('table','tree','bucket'):
            before,after,tree,count=compile_pair(source,dispatch,True)
            self.assertEqual(count,1,tree._mcp_vm_report)
            for value in (-1,2):self.assertEqual(before['work'](value,[1,2]),after['work'](value,[1,2]))

    def test_dispatch_generated_names_cannot_shadow_lookup_parameters(self):
        from MCP_Armor_Src.ast_obf.VM import vm_runtime
        for mode in ('tree','bucket'):
            old=vm_runtime.random_ident
            sequence=iter(['key','lookup_argument'])
            vm_runtime.random_ident=lambda:next(sequence)
            try:nodes=vm_runtime._lookup_source('resolve',[(17,'handler')],mode)
            finally:vm_runtime.random_ident=old
            module=ast.parse('');module.body=nodes
            value=object();namespace={'handler':value}
            eval(compile(ast.fix_missing_locations(module),'<lookup>','exec'),namespace)
            self.assertIs(namespace['resolve'](17),value)

    def test_options_yaml_and_ui(self):
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.cli.config import apply_config,collect_provided_options
        from MCP_Armor_Src.pipeline.options import merge_options
        argv=['--source-vm','--no-source-vm-register-banks','--source-vm-dispatch','bucket']
        args=build_arg_parser().parse_args(argv);args._provided_options=collect_provided_options(argv)
        opts=merge_options(apply_config(args,{'source':{'vm_dispatch':'tree','vm_register_banks':True}}))
        self.assertEqual(opts.source_vm_profile['dispatch'],'bucket')
        self.assertFalse(opts.source_vm_profile['register_banks'])
        if sys.version_info[0]>=3:
            from MCP_Armor_Easy_UI.settings_state import default_settings
            self.assertEqual(default_settings()['vm_dispatch'],'auto')


if __name__=='__main__':unittest.main()
