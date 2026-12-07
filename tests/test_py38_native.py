# -*- coding: utf-8 -*-
import os,sys,types,unittest,json
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
@unittest.skipUnless(sys.version_info[:2]==(3,8),'CPython 3.8 only')
class Py38NativeTests(unittest.TestCase):
    def transform(self,source,**options):
        from MCP_Armor_Src.backends.py38.hardening import harden
        scope={};eval(compile(source,'<original>','exec'),scope)
        old=scope['work'];reports=[];options.update(exclude=[],ratio=100,max_added_bytes=8192,growth_percent=2000)
        newcode=harden(old.__code__,options,reports)
        new=types.FunctionType(newcode,scope,'work',old.__defaults__,old.__closure__);new.__kwdefaults__=old.__kwdefaults__
        return old,new,reports[-1],scope
    def test_sequences_have_proven_template_counts_and_preserve_operator_once(self):
        source="events=[]\nclass Number:\n    def __add__(self,other):\n        events.append('add')\n        return other+5\ndef work(value,b=3):\n    answer=value+b\n    result=answer*2\n    return result\n"
        for seed in range(8):
            old,new,report,scope=self.transform(source,sequences=True,seed=seed)
            for value in (1,3,scope['Number']()):
                scope['events'][:]=[];expected=old(value);trace=list(scope['events'])
                scope['events'][:]=[];actual=new(value);self.assertEqual((actual,scope['events']),(expected,trace))
            self.assertGreater(report['sequences'],0)
            self.assertTrue(report['sequence_templates'])
    def test_local_edges_preserve_single_truth_test(self):
        source="events=[]\nclass Truth:\n    def __bool__(self):\n        events.append('bool')\n        return True\ndef work(value):\n    if value:return 7\n    return -3\n"
        old,new,report,scope=self.transform(source,local_edges=True)
        for fn in (old,new):
            scope['events'][:]=[];self.assertEqual(fn(scope['Truth']()),7);self.assertEqual(scope['events'],['bool'])
        self.assertGreater(report['local_edges'],0)
    def test_block_shuffle_handles_backward_loop_and_short_circuit(self):
        source='def work(value):\n    total=0\n    for item in range(value):\n        if item%2:total+=item\n        else:total-=item\n    return total or value\n'
        for seed in range(12):
            old,new,report,_=self.transform(source,blocks=True,seed=seed)
            self.assertGreater(report['blocks'],0,report)
            self.assertEqual([old(i) for i in range(16)],[new(i) for i in range(16)])
    def test_signature_decoys_and_annotations_keep_public_abi(self):
        source="def work(a:'Value',/,b:'Factor'=3,*,c:'Bias'=4)->'Result':\n    return a*b+c\n"
        old,new,report,_=self.transform(source,signature_decoys=True,signature_decoy_limit=2)
        self.assertEqual(new(5,c=2),old(5,c=2))
        self.assertEqual(new.__code__.co_argcount,old.__code__.co_argcount)
        self.assertEqual(new.__code__.co_posonlyargcount,1)
        self.assertEqual(new.__code__.co_kwonlyargcount,1)
        self.assertEqual(report['metadata_decoys'],2)
        self.assertGreater(sum(isinstance(v,types.CodeType) for v in new.__code__.co_consts),0)
    def test_metadata_anonymization_preserves_live_values_and_kw_names(self):
        old,new,report,_=self.transform('def work(a,/,b=3,*,c=4):\n    temporary=a*b+c\n    return temporary,"text"\n',metadata_anonymization=True)
        self.assertEqual(new(5,c=2),old(5,c=2))
        self.assertEqual(new.__code__.co_varnames[:3],old.__code__.co_varnames[:3])
        self.assertNotEqual(new.__code__.co_filename,old.__code__.co_filename)
        self.assertTrue(report['metadata_anonymization']['changed'])
    def test_unreachable_invalid_islands_are_verified_and_never_executed(self):
        from MCP_Armor_Src.backends.py38.wordcode import decode,validate
        old,new,report,_=self.transform('def work(value):\n    if value>3:return value+5\n    return value-2\n',poison=True,invalid=True,dead_preset='storm')
        self.assertEqual([old(i) for i in range(20)],[new(i) for i in range(20)])
        self.assertGreater(report['invalid_instructions'],0)
        self.assertTrue(report['island_entry_proven'])
        self.assertTrue(validate(new.__code__,allow_unreachable_invalid=True)['valid'])
    def test_simplifier_audits_known_noise_and_integer_recipes(self):
        from MCP_Armor_Src.backends.py38.audit import simplify_audit
        from MCP_Armor_Src.backends.py38.wordcode import emit,assemble
        body=[emit('JUMP_FORWARD',target='entry'),emit('NOP'),emit('LOAD_CONST',1,label='entry'),emit('DUP_TOP'),emit('POP_TOP'),emit('LOAD_CONST',2),emit('BINARY_XOR'),emit('RETURN_VALUE')]
        report=simplify_audit(assemble(body),(None,27,31))
        self.assertTrue(report['supported'])
        self.assertGreater(report['unreachable'],0)
        self.assertGreater(report['removed_stack_noise'],0)
        self.assertGreater(report['folded_constants'],0)
        self.assertIn(['CONST','4'],report['normalized'])
    def test_audit_and_random_build_nonce_report_real_behavior(self):
        from MCP_Armor_Src.backends.py38.hardening import harden
        source='def work(value):\n    total=value+3\n    if total>8:return total*2\n    return total-1\n'
        old,a,first,_=self.transform(source,constants=True,audit=True,randomize_build=True,build_nonce=77)
        old,b,second,_=self.transform(source,constants=True,audit=True,randomize_build=True,build_nonce=77)
        old,c,third,_=self.transform(source,constants=True,audit=True,randomize_build=True,build_nonce=78)
        self.assertEqual(a.__code__.co_code,b.__code__.co_code)
        self.assertEqual(a.__code__.co_consts,b.__code__.co_consts)
        self.assertNotEqual(a.__code__.co_consts,c.__code__.co_consts)
        self.assertEqual(first['build_nonce'],77)
        self.assertTrue(first['audit_after']['supported'])
        json.dumps(first)
    def test_furious_composition_and_safe_exception_fences(self):
        from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import PRESETS
        from MCP_Armor_Src.backends.py38.hardening import harden
        source='def work(value):\n    total=value+3\n    for index in range(5):\n        if index%2:total+=index\n        else:total-=index\n    if total>8:total*=2\n    return total\n'
        for seed in range(24):
            options=dict(PRESETS['furious'],seed=seed,build_nonce=seed+1)
            old,new,report,_=self.transform(source,**options)
            self.assertTrue(report['committed'],report)
            self.assertIsNone(report['skip'],report)
            self.assertEqual([old(i) for i in range(-8,12)],[new(i) for i in range(-8,12)])
        source='def work(value):\n    try:\n        result=12//value\n    except ZeroDivisionError:\n        result=-7\n    finally:\n        value+=1\n    return result+value\n'
        old,new,report,_=self.transform(source,blocks=True,local_edges=True,runtime_state=True,sequences=True,constants=True)
        self.assertEqual([old(i) for i in (-2,0,4)],[new(i) for i in (-2,0,4)])
        self.assertEqual(report['block_fence'],'exception-control-flow')
        self.assertEqual(report['runtime_fence'],'exception-generator-closure-or-block-budget')

    def test_reflection_tree_and_variadic_bindings_preserved(self):
        from MCP_Armor_Src.backends.py38.hardening import harden
        source='def work(a,/,b=3,*args,c=4,**kwargs):\n    temp=a+b+c\n    return temp,args,kwargs\n'
        old,new,report,_=self.transform(source,metadata_anonymization=True)
        self.assertEqual(new(2,5,7,c=8,x=9),old(2,5,7,c=8,x=9))
        self.assertEqual(new.__code__.co_varnames[:5],old.__code__.co_varnames[:5])
        scope={};eval(compile('def work(value):\n    return value+3\ndef inspect_other():\n    return work.__code__.co_varnames\n','<reflection>','exec'),scope)
        module=compile('def work(value):\n    return value+3\ndef inspect_other():\n    return work.__code__.co_varnames\n','<reflection>','exec')
        reports=[];result=harden(module,dict(metadata_anonymization=True,exclude=[]),reports)
        report=next(row for row in reports if row['name']=='work')
        self.assertFalse(report['metadata_anonymization']['changed'])
        self.assertEqual(report['metadata_anonymization']['reason'],'reflection-sensitive-code-tree')

    def test_analysis_cache_never_reuses_mutated_rows(self):
        from MCP_Armor_Src.backends.py38.wordcode import analysis_session,graph
        source='def work(value):\n    total=value+3\n    if total>8:return total*2\n    return total-1\n'
        old,new,report,_=self.transform(source,constants=True,audit=True,analysis_cache=True)
        self.assertGreater(report['analysis_cache']['bypassed_small'],0)
        with analysis_session(min_bytes=0) as session:
            first=graph(old.__code__.co_code);first['rows'][0].argument=99999;first['depths'].clear()
            second=graph(old.__code__.co_code)
            self.assertNotEqual(second['rows'][0].argument,99999)
            self.assertTrue(second['depths'])
            self.assertEqual(session['hits'],1)
            readonly=graph(old.__code__.co_code,mutable=False)
            with self.assertRaises(AttributeError):readonly['rows'][0].argument=99999
            with self.assertRaises(TypeError):readonly['depths'][0]=99999
        old,disabled,report,_=self.transform(source,constants=True,audit=True,analysis_cache=False)
        self.assertEqual(report['analysis_cache']['hits'],0)
        self.assertEqual(new.__code__.co_code,disabled.__code__.co_code)
        self.assertEqual(new.__code__.co_consts,disabled.__code__.co_consts)

    def test_audit_only_does_not_rewrite_bytecode(self):
        old,new,report,_=self.transform('def work(value):\n    return value+3\n',audit=True)
        self.assertEqual(old.__code__.co_code,new.__code__.co_code)
        self.assertEqual(old.__code__.co_lnotab,new.__code__.co_lnotab)
        self.assertFalse(report['committed'])
        self.assertEqual(report['skip'],'audit-only')
        self.assertTrue(report['audit_after']['supported'])

    def test_live_make_function_annotations_and_defaults_are_not_rewritten(self):
        from MCP_Armor_Src.backends.py38.hardening import harden
        from MCP_Armor_Src.backends.py38.wordcode import graph
        source="def work(a:'Value',/,b:'Factor'=3,*,c:'Bias'=4)->'Result':\n    return a*b+c\n"
        original=compile(source,'<annotations>','exec');reports=[]
        result=harden(original,dict(signature_decoys=True,signature_decoy_limit=2,exclude=[],growth_percent=2000,max_added_bytes=8192),reports)
        def live_flags(code):
            facts=graph(code.co_code)
            return [row.argument for row in facts['rows'] if row.name=='MAKE_FUNCTION' and row.offset in facts['depths']]
        self.assertEqual(live_flags(original),live_flags(result))
        scope={};eval(result,scope);self.assertEqual(scope['work'](2,c=8),14)
        self.assertEqual(scope['work'].__annotations__,{'a':'Value','b':'Factor','c':'Bias','return':'Result'})
        self.assertEqual(scope['work'].__defaults__,(3,))
        self.assertEqual(scope['work'].__kwdefaults__,{'c':4})
        self.assertTrue(any(row['metadata_decoys']==2 for row in reports))

    def test_invalid_opcode_and_terminal_underflow_validator_rejects_reachable_damage(self):
        from MCP_Armor_Src.backends.py38.wordcode import emit,assemble,validate,Instruction
        old,new,report,_=self.transform('def work(value):\n    return value+3\n')
        broken=old.__code__.replace(co_code=assemble([emit('RETURN_VALUE')]))
        self.assertFalse(validate(broken)['valid'])
        broken=old.__code__.replace(co_code=assemble([Instruction(250),emit('LOAD_CONST',0),emit('RETURN_VALUE')]))
        self.assertFalse(validate(broken,allow_unreachable_invalid=True)['valid'])

    def test_furious_nested_closure_generator_with_and_coroutine_composition(self):
        import asyncio
        from MCP_Armor_Src.backends.py38.hardening import harden
        from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import PRESETS
        source="events=[]\nclass Context:\n    def __enter__(self):events.append('enter');return 3\n    def __exit__(self,t,v,tb):events.append('exit');return False\ndef compute(value):\n    with Context() as bias:\n        try:\n            if value==0:raise ValueError('zero')\n            return value+bias\n        except ValueError:\n            return -7\n        finally:\n            events.append('finally')\ndef outer(value):\n    def inner(item,*,bias=2):return item+value+bias\n    return inner\ndef generator(limit):\n    for item in range(limit):\n        yield item+3\ndef delegate(limit):\n    yield from generator(limit)\nasync def coroutine(value):\n    await __import__('asyncio').sleep(0)\n    return value+5\ndef work(limit):\n    items=[]\n    for item in range(limit):\n        if item==2:continue\n        if item>5:break\n        items.append(compute(item))\n    return items,outer(4)(3),list(delegate(limit)),list(events)\n"
        for seed in range(12):
            code=compile(source,'<composition>','exec');config=dict(PRESETS['furious'],seed=seed,build_nonce=seed+1,exclude=[],growth_percent=2000,max_added_bytes=8192)
            reports=[];modified=harden(code,config,reports)
            before={};after={};eval(code,before);eval(modified,after)
            for value in (0,1,7):
                self.assertEqual(before['work'](value),after['work'](value))
            self.assertEqual(asyncio.run(before['coroutine'](3)),asyncio.run(after['coroutine'](3)))
            self.assertTrue(any(row['committed'] for row in reports))

    def test_legacy_append_metadata_and_index_options_are_real(self):
        from MCP_Armor_Src.backends.py38.legacy import transform_legacy
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        source='def work(a,/,b=3,*args,c=4,**kwargs):\n    temporary=a*b+c\n    second=temporary+5\n    return second,args,kwargs,"text"\n'
        scope={};eval(compile(source,'<legacy>','exec'),scope);old=scope['work']
        opts=merge_options(build_arg_parser().parse_args(['--target-python','3.8.x']))
        flags=dict(const_noise=3,tail_noise=2,ghost_names=3,const_swamp=4,root_const_swamp=2,const_ref_chains=2,bytecode_const_salts=3,bytecode_name_chaff=2,bytecode_stack_pad=8,metadata_poison=True,metadata_name_poison=True,index_pool_shuffle=True,index_pool_mirrors=3,slot_mirage=True,slot_mirage_limit=8,bytecode_delayed_const_access=True,bytecode_delayed_const_limit=4,bytecode_extended_arg_prefix=True,bytecode_extended_arg_limit=4,bytecode_extended_arg_interval=1,fake_code_objects=2)
        for key,value in flags.items():setattr(opts,key,value)
        reports=[];co=transform_legacy(old.__code__,opts,reports)
        new=types.FunctionType(co,scope,old.__name__,old.__defaults__);new.__kwdefaults__=old.__kwdefaults__
        self.assertEqual(new(2,5,7,c=8,x=9),old(2,5,7,c=8,x=9))
        self.assertEqual(co.co_varnames[:5],old.__code__.co_varnames[:5])
        self.assertNotEqual(co.co_code,old.__code__.co_code)
        self.assertNotEqual(co.co_filename,old.__code__.co_filename)
        self.assertGreater(len(co.co_consts),len(old.__code__.co_consts))
        self.assertGreater(len(co.co_names),len(old.__code__.co_names))
        self.assertGreater(co.co_stacksize,old.__code__.co_stacksize)
        report=reports[-1]
        for key in ('tail_rows','fake_code_objects','pool_tables','delayed_constants','extended_arg_prefixes','slot_permutation'):
            self.assertGreater(report[key],0,(key,report))

    def test_split_gate_features_are_admitted_and_skip_invalid_wordcode(self):
        from MCP_Armor_Src.backends.py38.legacy import transform_legacy
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        from MCP_Armor_Src.backends.py38.wordcode import decode,validate
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        source=('def work(value):\n'
                '    total = 0\n'
                '    for index in range(value):\n'
                '        if index == 2:\n'
                '            continue\n'
                '        if index > 7:\n'
                '            break\n'
                '        if index % 2:\n'
                '            total += index + 3\n'
                '        else:\n'
                '            total -= index + 5\n'
                '    return total + 11\n')
        args=build_arg_parser().parse_args(['--target-python','3.8.x',
                                            '--preset','none','--bytecode-preset','none'])
        options=merge_options(args)
        from MCP_Armor_Src.backends.py38.migration import PENDING_OPTIONS
        for name in PENDING_OPTIONS:setattr(options,name,False)
        options.bytecode_split_gates=True;options.bytecode_split_interval=4
        options.bytecode_split_bad_units=2;options.bytecode_split_nop_bloat=1
        options.split_adaptive=True;options.loop_shadow_gates=True
        require_migrated(options)
        options.bytecode_hardening=dict(max_code_bytes=60000,growth_percent=2000,
                                        max_added_bytes=8192,invalid=False)
        reports=[]
        transformed=transform_legacy(compile(source,'<split-gates>','exec'),options,reports)
        report=next(row for row in reports if row['name']=='work')
        self.assertIsNone(report['skip'],report)
        self.assertGreater(report['split_gates'],0,report)
        self.assertGreater(report['split_invalid_units'],0,report)
        self.assertGreater(report['loop_shadow_gates'],0,report)
        self.assertEqual(report['split_interval'],28)
        original_ns={};transformed_ns={}
        exec(compile(source,'<split-original>','exec'),original_ns)
        exec(transformed,transformed_ns)
        for value in range(20):
            self.assertEqual(transformed_ns['work'](value),original_ns['work'](value))
        code=next(value for value in transformed.co_consts
                  if isinstance(value,types.CodeType) and value.co_name=='work')
        self.assertFalse(validate(code)['valid'])
        self.assertTrue(validate(code,allow_unreachable_invalid=True)['valid'])
        self.assertTrue(any(row.name.startswith('<') for row in decode(code.co_code)))

    def test_periodic_split_gates_work_without_adaptive_or_loop_modifiers(self):
        from MCP_Armor_Src.backends.py38.legacy import transform_legacy
        from MCP_Armor_Src.backends.py38.migration import PENDING_OPTIONS,require_migrated
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        body=['    total = value']
        for index in range(18):
            body.append('    total = total + %d' % (index + 1))
        body.append('    return total')
        source='def work(value):\n'+'\n'.join(body)+'\n'
        options=merge_options(build_arg_parser().parse_args([
            '--target-python','3.8.x','--preset','none','--bytecode-preset','none']))
        for name in PENDING_OPTIONS:setattr(options,name,False)
        options.bytecode_split_gates=True;options.bytecode_split_interval=4
        options.bytecode_split_bad_units=1;options.bytecode_split_nop_bloat=0
        options.split_adaptive=False;options.loop_shadow_gates=False
        require_migrated(options)
        options.bytecode_hardening=dict(max_code_bytes=60000,growth_percent=2000,
                                        max_added_bytes=8192,invalid=False)
        reports=[];transformed=transform_legacy(compile(source,'<periodic-split>','exec'),options,reports)
        report=next(row for row in reports if row['name']=='work')
        self.assertIsNone(report['skip'],report)
        self.assertGreater(report['split_gates'],0,report)
        self.assertGreater(report['split_invalid_units'],0,report)
        self.assertEqual(report['loop_shadow_gates'],0)
        self.assertEqual(report['split_interval'],4)
        before={};after={};exec(compile(source,'<periodic-original>','exec'),before);exec(transformed,after)
        for value in range(-4,5):self.assertEqual(before['work'](value),after['work'](value))

    def test_strategy_rotation_option_is_seeded_and_maps_to_native_block_variation(self):
        from MCP_Armor_Src.backends.py38.adapters import apply_legacy_adapters
        from MCP_Armor_Src.backends.py38.hardening import harden
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        source=('def work(value):\n'
                '    base=value+3\n'
                '    total=base*2\n'
                '    for index in range(value):\n'
                '        if index%3==0: total+=index+5\n'
                '        elif index%3==1: total-=index+2\n'
                '        else: total^=index+7\n'
                '    return total\n')
        args=build_arg_parser().parse_args(['--target-python','3.8.x','--preset','none',
            '--bytecode-preset','none','--bytecode-strategy-rotation',
            '--bytecode-strategy-seed','731'])
        options=merge_options(args)
        from MCP_Armor_Src.backends.py38.migration import PENDING_OPTIONS
        for name in PENDING_OPTIONS:setattr(options,name,False)
        require_migrated(options)
        def build(seed):
            options.bytecode_strategy_seed=seed
            config=dict(options.bytecode_hardening)
            adapters=apply_legacy_adapters(options,config)
            reports=[];result=harden(compile(source,'<rotation>','exec'),config,reports)
            report=next(row for row in reports if row['name']=='work')
            return result,report,adapters,config
        original={};exec(compile(source,'<rotation-original>','exec'),original)
        variants=set();previous={}
        for seed in range(32):
            result,report,adapters,config=build(seed)
            variant=report['strategy_rotation_variant'];variants.add(variant)
            self.assertEqual(config['seed'],seed)
            self.assertTrue(config['blocks'])
            self.assertTrue(any(row['option']=='bytecode_strategy_rotation' for row in adapters))
            if variant==0:self.assertGreater(report['blocks'],0,report)
            elif variant==1:self.assertGreater(report['sequences'],0,report)
            elif variant==2:self.assertGreater(report['constants'],0,report)
            else:self.assertGreater(report.get('stack_noise',0),0,report)
            transformed={};exec(result,transformed)
            self.assertEqual([original['work'](i) for i in range(20)],
                             [transformed['work'](i) for i in range(20)])
            if seed==7:previous[7]=(result,report)
        self.assertEqual(variants,set(range(4)))
        same,repeat_report,_,_=build(7)
        self.assertEqual(previous[7][0].co_code,same.co_code)
        self.assertEqual(previous[7][1]['strategy_rotation_variant'],
                         repeat_report['strategy_rotation_variant'])

    def test_each_legacy_adapter_preserves_extended_tables_and_closures(self):
        from MCP_Armor_Src.backends.py38.legacy import transform_legacy,MIGRATED_OPTIONS
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        sources=('def work(a,/,b=3,*,c=4):\n    temp=a*b\n    result=temp+c\n    return result\n',
                 'def outer(v):\n    def work(a,/,b=3,*,c=4):\n        temp=a*b+v\n        return temp+c\n    return work\nwork=outer(5)\n',
                 'def work(a,/,b=3,*,c=4):\n'+''.join('    a += %d\n'%i for i in range(300))+'    return a+b+c\n')
        for source in sources:
            scope={};eval(compile(source,'<legacy-matrix>','exec'),scope);old=scope['work']
            for key in MIGRATED_OPTIONS:
                opts=merge_options(build_arg_parser().parse_args(['--target-python','3.8.x']))
                for flag in MIGRATED_OPTIONS:setattr(opts,flag,0)
                setattr(opts,key,3)
                opts.bytecode_hardening=dict(max_code_bytes=60000,growth_percent=2000,max_added_bytes=8192)
                reports=[];co=transform_legacy(old.__code__,opts,reports)
                fn=types.FunctionType(co,scope,'work',old.__defaults__,old.__closure__);fn.__kwdefaults__=old.__kwdefaults__
                self.assertIsNone(reports[-1]['skip'],(key,reports))
                for value in (-2,0,7):self.assertEqual(old(value,c=8),fn(value,c=8),(key,source[:40]))

    def test_validator_does_not_confuse_exception_handlers_with_dead_islands(self):
        from MCP_Armor_Src.backends.py38.wordcode import decode,assemble,validate
        scope={};eval(compile('def work(value):\n    try:return 12//value\n    except ZeroDivisionError:return -7\n','<handler>','exec'),scope)
        co=scope['work'].__code__;rows=decode(co.co_code)
        target=next(row.target for row in rows if row.name=='SETUP_FINALLY')
        item=next(row for row in rows if row.offset==target);item.opcode=250
        broken=co.replace(co_code=assemble(rows))
        self.assertFalse(validate(broken,allow_unreachable_invalid=True)['valid'])

    def test_redundant_extended_arg_prefix_survives_shared_codec(self):
        from MCP_Armor_Src.backends.py38.wordcode import decode,assemble,emit,OP
        original=bytes((OP['EXTENDED_ARG'],0))+assemble([emit('LOAD_CONST',1),emit('RETURN_VALUE')])
        self.assertEqual(assemble(decode(original)),original)

    def test_legacy_final_stage_retains_features_after_furious_hardening(self):
        from MCP_Armor_Src.backends.py38.legacy import transform_legacy,MIGRATED_OPTIONS
        from MCP_Armor_Src.backends.py38.hardening import harden
        from MCP_Armor_Src.backends.py38.wordcode import decode,validate
        from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import PRESETS
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        source='def work(a,/,b=3,*,c=4):\n    temp=a*b+c\n    if temp>8:temp*=2\n    return temp\n'
        scope={};eval(compile(source,'<layered>','exec'),scope);old=scope['work']
        for seed in range(12):
            opts=merge_options(build_arg_parser().parse_args(['--target-python','3.8.x','--bytecode-preset','furious']))
            opts.bytecode_hardening.update(build_nonce=seed+1,exclude=[],growth_percent=2000,max_added_bytes=16384)
            for key in MIGRATED_OPTIONS:setattr(opts,key,3)
            opts.bytecode_extended_arg_interval=1;opts.bytecode_extended_arg_limit=4
            reports=[];advanced=harden(old.__code__,opts.bytecode_hardening,reports)
            legacy=[];co=transform_legacy(advanced,opts,legacy)
            self.assertIsNone(legacy[-1]['skip'],legacy)
            self.assertGreater(legacy[-1]['extended_arg_prefixes'],0)
            self.assertTrue(any(row.prefixes for row in decode(co.co_code)))
            self.assertTrue(validate(co,allow_unreachable_invalid=True)['valid'])
            fn=types.FunctionType(co,scope,'work',old.__defaults__);fn.__kwdefaults__=old.__kwdefaults__
            for value in (-2,0,5):self.assertEqual(old(value,c=8),fn(value,c=8))

    def test_custom_opmcp_is_applied_then_restored_before_execution(self):
        from MCP_Armor_Src.opcodes.package import make_document
        from MCP_Armor_Src.backends.py38.loader import make_loader,pack_graph
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        source='def work(a,/,*,bias=3):\n    return a+bias\nRESULT=work(5,bias=8)\n'
        code=compile(source,'<opmcp38>','exec')
        doc=make_document('std','3.8')
        for row in doc['entries']:row['target']=(row['standard']+17)%256
        opts=merge_options(build_arg_parser().parse_args(['--target-python','3.8.x']))
        opts.opcode_document=doc;opts.opcode_replacement=True
        graph=pack_graph(code,opts)
        fields=dict(dict(graph[2])[graph[1]])
        stored=fields[6];raw=b''.join(dict(stored[2])[key] for key in stored[1])
        self.assertNotEqual(raw,code.co_code)
        self.assertEqual(raw[0],(code.co_code[0]+17)%256)
        scope={};eval(compile(make_loader(code,opts),'<loader38>','exec'),scope)
        self.assertEqual(scope['RESULT'],13)
        self.assertEqual(scope['work'].__code__.co_posonlyargcount,1)

if __name__=='__main__':unittest.main()
