# -*- coding: utf-8 -*-
from __future__ import print_function
import ast
import os
import sys
import unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import DEFAULTS,PRESETS,EMOJI_PRESETS,normalize
from MCP_Armor_Src.cli.parser import build_arg_parser
from MCP_Armor_Src.cli.config import apply_config,collect_provided_options
from MCP_Armor_Src.pipeline.options import merge_options


class HardeningSettingsTests(unittest.TestCase):
    def test_defaults_and_overrides(self):
        args=build_arg_parser().parse_args([])
        self.assertFalse(merge_options(args).bytecode_hardening['poison'])
        argv=['--bytecode-preset','furious','--no-bc-invalid','--bc-interval','3','--bc-extra-emoji',u'CUSTOM']
        args=build_arg_parser().parse_args(argv);args._provided_options=collect_provided_options(argv)
        opts=merge_options(args)
        self.assertTrue(opts.bytecode_hardening['semantic'])
        self.assertFalse(opts.bytecode_hardening['invalid'])
        self.assertEqual(opts.bytecode_hardening['interval'],3)
        self.assertEqual(opts.bytecode_hardening['extra_emoji'],['CUSTOM'])
        self.assertEqual(len(EMOJI_PRESETS),12)
        with self.assertRaises(ValueError):normalize({'max_added_bytes':-1})

    def test_yaml_nested_settings(self):
        args=build_arg_parser().parse_args([]);args._provided_options=set()
        args=apply_config(args,{'bytecode_preset':'furious','bytecode_hardening':{'extra_emoji':['custom'],'invalid':False,'interval':4}})
        opts=merge_options(args)
        self.assertEqual(opts.bytecode_hardening['extra_emoji'],['custom'])
        self.assertFalse(opts.bytecode_hardening['invalid'])
        self.assertEqual(opts.bytecode_hardening['interval'],4)

    def test_vm_aliases_and_explicit_disable(self):
        for flag in ['--source-vm','--source-vm-ir','--source-vm-extension']:
            opts=merge_options(build_arg_parser().parse_args([flag]))
            self.assertTrue(opts.source_vm)
        argv=['--source-vm-ir','--ast-preset','furious','--no-source-vm']
        args=build_arg_parser().parse_args(argv);args._provided_options=collect_provided_options(argv)
        self.assertFalse(merge_options(args).source_vm)


@unittest.skipUnless(sys.version_info[:2]==(2,7),'real target bytecode only')
class HardeningTargetTests(unittest.TestCase):
    def run_function(self,source,config,inputs):
        import types
        from MCP_Armor_Src.bytecode_obf.hardening import harden_code
        scope={};eval(compile(source,'<case>','exec'),scope)
        fn=scope['run'];co=fn.func_code;reports=[]
        new=harden_code(co,config,'live',reports)
        new=harden_code(new,config,'poison',reports)
        modified=types.FunctionType(new,scope,fn.__name__,fn.func_defaults)
        expected=[fn(*x) for x in inputs];actual=[modified(*x) for x in inputs]
        self.assertEqual(actual,expected)
        self.assertEqual(modified.__doc__,fn.__doc__)
        self.assertEqual(new.co_varnames[:len(co.co_varnames)],co.co_varnames)
        self.assertLessEqual(len(new.co_varnames)-len(co.co_varnames),1)
        return co,new,reports

    def test_furious_executes_with_invalid_unreachable_islands(self):
        source='''def run(a,b=3):
    "doc"
    x=a+b
    if x>5:
        x=x*3
    else:
        x=x-4
    return x,"sample",(2,3)
'''
        for seed in range(12):
            config=normalize(dict(PRESETS['furious'],seed=seed))
            old,new,reports=self.run_function(source,config,[(i,3) for i in range(-10,10)])
            self.assertNotEqual(old.co_code,new.co_code)
            self.assertTrue(any(r.get('islands') and r.get('committed') for r in reports))
            self.assertTrue(any(b'MCPArmor' in n for n in new.co_names))
            self.assertTrue(any(r.get('semantic') or r.get('sequences') for r in reports))
            self.assertTrue(any(r.get('constants') for r in reports))

    def test_skips_exceptions_closures_generators_and_hot_functions(self):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_code
        config=normalize(PRESETS['furious'])
        source='''def run(value):
    try:
        return 12//value
    except ZeroDivisionError:
        return -1
def OnTick(x):
    return x+1
def generator(x):
    yield x+2
def outer(x):
    def inner():
        return x+1
    return inner
'''
        scope={};eval(compile(source,'<skip>','exec'),scope)
        for fn in [scope['run'],scope['OnTick'],scope['generator'],scope['outer'](4)]:
            reports=[];new=harden_code(fn.func_code,config,'live',reports)
            self.assertEqual(new.co_code,fn.func_code.co_code)
            self.assertTrue(reports[-1]['skip'])

    def test_object_identity_and_operator_side_effects(self):
        source='''events=[]
class Obj(object):
    def __add__(self,other):
        events.append('add')
        return 19
    def __del__(self):
        events.append('del')
def run(value):
    events[:]=[]
    x=Obj()+value
    return x,tuple(events),"same" is "same"
'''
        self.run_function(source,normalize(PRESETS['furious']),[(3,)])

    def test_disabled_and_budget(self):
        old,new,reports=self.run_function('def run(x):\n    return x+27\n',normalize(),[(1,)])
        self.assertEqual(old.co_code,new.co_code)
        old,new,reports=self.run_function('def run(x):\n    return x+27\n',normalize(dict(PRESETS['furious'],max_added_bytes=0)),[(1,)])
        self.assertEqual(len(old.co_code),len(new.co_code))


if __name__=='__main__':unittest.main()
