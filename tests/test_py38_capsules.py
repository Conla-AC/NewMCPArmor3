# -*- coding: utf-8 -*-
import ast
import inspect
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

SOURCE = '''
events=[]
def work(a,/,b=3,*args,c=4,**kwargs):
    "capsule doc"
    return a+b+sum(args)+c+sum(kwargs.values())
def outer(seed):
    def inner(step=2):
        nonlocal seed
        seed+=step
        return seed
    return inner
counter=outer(5)
class Base:
    def value(self):return 7
class Child(Base):
    def value(self):return super().value()+3
def generator():
    try:
        try:
            value=yield 1
            yield value+2
        except ValueError:
            yield 17
        return 29
    finally:events.append('closed')
async def coro(value,/,*,extra=4):return value+extra
async def agen():
    try:
        try:
            value=yield 1
            yield value+2
        except ValueError:
            yield 17
    finally:events.append('async-closed')
'''


@unittest.skipUnless(sys.version_info[:2] == (3, 8), 'actual CPython 3.8 only')
class Py38CapsuleTests(unittest.TestCase):
    def options(self):
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        from MCP_Armor_Src.backends.py38.migration import PENDING_OPTIONS
        options = merge_options(build_arg_parser().parse_args([
            '--target-python','3.8.x','--preset','none','--bytecode-preset','none']))
        for name in PENDING_OPTIONS:setattr(options,name,False)
        options.lazy_function_capsules=True
        options.lazy_capsule_ratio=100
        options.lazy_capsule_max_functions=0
        return options

    def load(self, source=SOURCE, options=None):
        from MCP_Armor_Src.backends.py38.loader import make_loader
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        options=self.options() if options is None else options
        apply_loader_adapters(options);require_migrated(options)
        output=make_loader(compile(source,'<capsule-fixture>','exec'),options)
        ns={};exec(compile(output,'<capsule-loader>','exec'),ns)
        managers=[value for value in ns.values() if hasattr(value,'capsule_stats')]
        self.assertEqual(len(managers),1)
        return ns,managers[0],output,options

    def test_signature_defaults_annotations_closure_super_and_laziness(self):
        source=SOURCE+'\ndef annotated(a:int=3,*,b:str="x")->tuple:return a,b\n'
        original={};exec(compile(source,'<before>','exec'),original)
        ns,manager,output,options=self.load(source)
        self.assertGreater(options._py38_capsule_report['selected'],8)
        # outer(5) ran during import; other capsules remain cold.
        self.assertEqual(manager.capsule_stats['restores'],1)
        self.assertEqual(str(inspect.signature(ns['work'])),str(inspect.signature(original['work'])))
        self.assertEqual(ns['work'].__doc__,'capsule doc')
        self.assertEqual(ns['work'](2,5,7,c=8,x=9),31)
        with self.assertRaises(TypeError):ns['work'](a=2)
        self.assertEqual([ns['counter'](),ns['counter'](4)],[7,11])
        self.assertEqual(ns['Child']().value(),10)
        self.assertEqual(ns['annotated'].__annotations__,original['annotated'].__annotations__)
        self.assertEqual(ns['annotated'](),(3,'x'))
        self.assertNotIn('capsule doc',output)
        self.assertIn('capsule doc',ns['work'].__doc__)

    def test_retention_rotation_cross_key_carriers_and_proxy(self):
        source='def work(a,/,*,b=3):return a+b\n'
        for mode,restores,hits in [('call',5,0),('once',1,4),('count',3,2),('adaptive',3,2)]:
            options=self.options();options.lazy_capsule_mode=mode
            options.lazy_capsule_retain_calls=2;options.lazy_capsule_cross_key=True
            options.lazy_capsule_rotate_payload=True;options.lazy_capsule_rotate_max_bytes=1024*1024
            options.lazy_capsule_carrier_swap=True;options.lazy_capsule_manager_proxy=True
            options.lazy_capsule_carrier_route_rotation=True
            ns,manager,_,_=self.load(source,options)
            self.assertEqual(manager.capsule_stats['restores'],0)
            for i in range(5):self.assertEqual(ns['work'](i,b=4),i+4)
            stats=manager.capsule_stats
            self.assertEqual(stats['restores'],restores,(mode,stats))
            self.assertEqual(stats['hits'],hits,(mode,stats))
            self.assertEqual(stats['rotations'],restores)
            self.assertGreater(stats['carriers'],0);self.assertGreater(stats['routes'],0)

    def test_generator_send_throw_close_and_return_value(self):
        ns,_,_,_=self.load()
        self.assertTrue(inspect.isgeneratorfunction(ns['generator']))
        gen=ns['generator']();self.assertEqual(next(gen),1)
        self.assertEqual(gen.send(8),10)
        with self.assertRaises(StopIteration) as cm:next(gen)
        self.assertEqual(cm.exception.value,29)
        gen=ns['generator']();next(gen);self.assertEqual(gen.throw(ValueError),17);gen.close()
        self.assertEqual(ns['events'].count('closed'),2)

    def test_coroutine_and_async_generator_protocols(self):
        import asyncio
        ns,_,_,_=self.load()
        self.assertTrue(inspect.iscoroutinefunction(ns['coro']))
        self.assertTrue(inspect.isasyncgenfunction(ns['agen']))
        scope=dict(ns)
        exec(compile('''async def run():
    result=await coro(7,extra=8)
    gen=agen()
    first=await gen.__anext__()
    second=await gen.asend(8)
    await gen.aclose()
    gen=agen()
    await gen.__anext__()
    thrown=await gen.athrow(ValueError)
    await gen.aclose()
    return result,first,second,thrown
''','<async-driver>','exec'),scope)
        self.assertEqual(asyncio.run(scope['run']()),(15,1,10,17))
        self.assertEqual(ns['events'].count('async-closed'),2)

    def test_filters_ratio_budget_and_tamper_fail_closed(self):
        source='def keep():return 7\ndef skip():return 8\n'
        options=self.options();options.lazy_capsule_include=['keep'];options.lazy_capsule_exclude=['skip']
        ns,manager,_,options=self.load(source,options)
        self.assertEqual(options._py38_capsule_report['selected'],1)
        self.assertEqual(ns['skip'](),8);self.assertEqual(manager.capsule_stats['restores'],0)
        key=next(iter(manager.capsule_records));row=manager.capsule_records[key]
        row['data']=bytes([row['data'][0]^1])+row['data'][1:]
        with self.assertRaisesRegex(RuntimeError,'integrity'):ns['keep']()
        from MCP_Armor_Src.backends.py38.capsules import extract
        options.lazy_capsule_ratio=0
        _,entries=extract(compile(source,'<ratio>','exec'),options,'manager')
        self.assertEqual(entries,[])
        options.lazy_capsule_ratio=100;options.lazy_capsule_include=[];options.lazy_capsule_max_functions=1
        _,entries=extract(compile(SOURCE,'<budget>','exec'),options,'manager')
        self.assertEqual(len(entries),1)

    def test_generated_manager_names_cannot_collide_with_user_arguments_or_globals(self):
        from MCP_Armor_Src.utils import encoding
        names = tuple(encoding.short_ident(encoding._SHORT_IDENT_INDEX + offset)
                      for offset in range(4))
        a, b, c, d = names
        source = '%s=19\n%s=23\ndef work(%s,/,*,%s=4):return %s+%s+%s+%s\n' % (names + names)
        ns,_,_,_=self.load(source)
        self.assertEqual(ns['work'](7),53)
        self.assertEqual(ns['work'](7, **{d:5}),54)
        self.assertEqual(ns[a],19);self.assertEqual(ns[b],23)

    def test_iterable_coroutine_flag_survives_generator_capsule(self):
        from MCP_Armor_Src.backends.py38.capsules import make_wrapper
        def generator():
            yield 7
        original=types.coroutine(generator)
        wrapper=make_wrapper(original.__code__,'manager',123)
        self.assertTrue(wrapper.co_flags & 0x100)


@unittest.skipUnless(sys.version_info[:2] == (3, 8), 'actual CPython 3.8 only')
class Py38OuterRuntimeTests(unittest.TestCase):
    def test_each_outer_carrier_and_combined_including_capsules(self):
        from MCP_Armor_Src.backends.py38.outer_runtime import OUTER_OPTIONS
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import require_migrated,pending_features
        from MCP_Armor_Src.backends.py38.loader import make_loader
        helper=Py38CapsuleTests()
        for group in [(name,) for name in OUTER_OPTIONS]+[OUTER_OPTIONS]:
            for seed in range(3):
                import random
                random.seed(seed)
                options=helper.options()
                for name in group:setattr(options,name,True)
                options.import_facade_layer=True;options.module_registry_protection=True
                adapted=apply_loader_adapters(options);require_migrated(options)
                self.assertEqual(pending_features(options),[])
                self.assertTrue(set(group).issubset(set(row['option'] for row in adapted)))
                output=make_loader(compile('def work(a,/,*,b=3):return a+b\nresult=work(7,b=8)\n','<outer-input>','exec'),options)
                before=set(sys.modules);registry=sys.modules
                namespace={};exec(compile(output,'<outer-output>','exec'),namespace)
                self.assertEqual(namespace['result'],15,(group,seed))
                self.assertIs(sys.modules,registry)
                self.assertEqual(before,set(sys.modules))
                self.assertEqual(namespace['work'](3),6)
                self.assertNotIn('_mcp_',output)

    def test_outer_options_emit_real_descriptor_closure_generator_and_frame_mechanisms(self):
        from MCP_Armor_Src.backends.py38.outer_runtime import OUTER_OPTIONS,dispatch_source
        options=Py38CapsuleTests().options()
        for name in OUTER_OPTIONS:setattr(options,name,True)
        source=dispatch_source(options)
        tree=ast.parse(source)
        attrs=set(node.attr for node in ast.walk(tree) if isinstance(node,ast.Attribute))
        self.assertTrue(set(('__defaults__','__dict__','_getframe','f_locals','gi_frame','send','close')).issubset(attrs))
        self.assertTrue(any(isinstance(node,ast.Yield) for node in ast.walk(tree)))
        self.assertTrue(any(isinstance(node,ast.Raise) for node in ast.walk(tree)))
        self.assertIn('def __get__',source)
        self.assertIn('MethodType',source)


if __name__=='__main__':unittest.main()
