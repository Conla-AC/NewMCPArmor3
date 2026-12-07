# -*- coding: utf-8 -*-
from __future__ import print_function
import hashlib
import os
import random
import sys
import types
import unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from MCP_Armor_Src.bytecode_obf.SemanticIR.expressions import (
    EquivalenceGraph,constant,local,binary,evaluate,equivalent,verify_chain,normalize,select)
from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import normalize as configuration
from MCP_Armor_Src.bytecode_obf.SemanticIR.native import apply


class IntegerProofTests(unittest.TestCase):
    def test_bounded_equivalence_graph_proves_every_integer_recipe(self):
        base=binary('xor',constant(173),binary('xor',local(0),local(1)))
        rules=set()
        for seed in range(40):
            graph=EquivalenceGraph(base,random.Random(seed),32,63)
            self.assertLessEqual(len(graph.rows),32)
            self.assertGreater(len(graph.rows),3)
            for expr,proof in graph.rows:
                self.assertTrue(equivalent(base,expr))
                self.assertEqual(verify_chain(base,proof),expr)
                rules.update(row[1] for row in proof)
                for a,b in ((0,0),(-7,19),(2**90,-2**72),(17,65535)):
                    self.assertEqual(evaluate(base,{0:a,1:b}),evaluate(expr,{0:a,1:b}))
        self.assertTrue(set(('xor-or-and','xor-add-and','double-invert','add-sub','xor-mask','swap')).issubset(rules),rules)

    def test_bad_proofs_and_foldable_candidates_are_rejected(self):
        base=binary('xor',local(0),constant(7))
        with self.assertRaises(ValueError):verify_chain(base,[((),'xor-mask',4,constant(99))])
        self.assertFalse(equivalent(base,constant(99)))
        cfg=configuration(dict(synthesis=True,selection_audit=True))
        expr,report=select(constant(7),cfg,random.Random(1),'mixed',{},10000,lambda rows:len(rows)*3)
        self.assertIsNone(expr);self.assertGreater(report['rejected']['folded'],0)
        expr,report=select(base,cfg,random.Random(1),'mixed',{},0,lambda rows:len(rows)*3)
        self.assertIsNone(expr);self.assertGreater(report['rejected']['cost'],0)

    def test_share_transitions_have_algebraic_proof_for_each_representation(self):
        from MCP_Armor_Src.bytecode_obf.SemanticIR.planner import decode,encode
        for kind in ('xor','add','sub'):
            bank=dict(kind=kind,left=0,right=1)
            next_value=binary('and',binary('add',local(1),constant(37)),constant(65535))
            original=decode(bank)
            self.assertTrue(equivalent(original,decode(bank,encode(bank,original,next_value),next_value)),kind)


@unittest.skipUnless(sys.version_info[:2] in ((2,7),(3,8)),'actual target runtime only')
class NativeSemanticIRTests(unittest.TestCase):
    def config(self,**overrides):
        values=dict(synthesis=True,value_shares=True,dependency_weave=True,region_grammar=True,
            selection_audit=True,ir_sites=16,ir_candidates=16,ir_budget_bytes=8192,
            ir_repeat=4,ratio=100,growth_percent=2000,max_added_bytes=16384,exclude=[])
        values.update(overrides);return configuration(values)

    def code(self,function):return getattr(function,'__code__',None) or function.func_code

    def build(self,source,seed=7,**overrides):
        original={};eval(compile(source,'<ir-original>','exec'),original)
        old=original['work'];code=self.code(old)
        output,report=apply(code,self.config(**overrides),random.Random(seed),16384)
        defaults=getattr(old,'__defaults__',None) or getattr(old,'func_defaults',None)
        function=types.FunctionType(output,original,'work',defaults)
        if hasattr(old,'__kwdefaults__'):function.__kwdefaults__=old.__kwdefaults__
        return old,function,code,output,report

    def test_all_five_features_are_real_and_preserve_branch_loop_semantics(self):
        source=('def work(value):\n'
                '    result=7\n'
                '    for index in range(value):\n'
                '        if index%2:\n'
                '            result+=3\n'
                '        else:\n'
                '            result-=2\n'
                '        if index>23:break\n'
                '    return result+11\n')
        before,after,old,new,report=self.build(source)
        self.assertTrue(report['committed'],report)
        self.assertGreater(report['sites'],0,report)
        self.assertEqual(report['proofs_checked'],report['sites'])
        self.assertEqual(report['rotations'],report['sites'])
        self.assertEqual(report['banks'],3)
        self.assertGreater(len(report['grammars']),1)
        self.assertGreater(report['generated_candidates'],report['sites'])
        self.assertNotEqual(old.co_code,new.co_code)
        for value in (-3,0,1,2,8,100):self.assertEqual(before(value),after(value))
        self.assertGreater(new.co_nlocals,old.co_nlocals)
        self.assertEqual(new.co_varnames[:old.co_nlocals],old.co_varnames)

    def test_object_identity_evaluation_order_and_overloaded_operations_are_untouched(self):
        source=('events=[]\n'
                'class Number(object):\n'
                '    def __add__(self,other):events.append(("add",other));return other+9\n'
                'def work(value):\n'
                '    a="not-interned long literal 123"\n'
                '    b=a\n'
                '    result=value+7\n'
                '    return result,a is b,a is "not-interned long literal 123",(100000 is 100000)\n')
        before,after,old,new,report=self.build(source)
        self.assertTrue(report['committed'],report)
        box=before.__globals__['Number']() if hasattr(before,'__globals__') else before.func_globals['Number']()
        self.assertEqual(before(box),after(box))
        self.assertTrue(any(row['kind']=='identity-arena' for row in report['recipes']))

    def test_determinism_seed_diversity_budget_and_native_fences(self):
        source='def work(value):\n    a=7\n    b=11\n    return value+a+b+19\n'
        signatures=set()
        for seed in range(12):
            before,after,old,new,report=self.build(source,seed)
            repeat=self.build(source,seed)[3]
            self.assertEqual(new.co_code,repeat.co_code)
            self.assertEqual(new.co_consts,repeat.co_consts)
            signatures.add(hashlib.sha256(new.co_code+repr(new.co_consts).encode('ascii')).hexdigest())
            self.assertEqual(after(5),before(5))
        self.assertGreater(len(signatures),8)
        _,_,old,new,report=self.build(source,ir_budget_bytes=0)
        self.assertEqual(old.co_code,new.co_code);self.assertFalse(report['committed'])
        for unsafe in ('def work(v):return locals()\n',
                       'def work(v):\n    yield v+7\n',
                       'def work(v):\n    try:return 7//v\n    except ZeroDivisionError:return 11\n'):
            _,_,old,new,report=self.build(unsafe)
            self.assertFalse(report['committed'],report)
            self.assertEqual(old.co_code,new.co_code)

    def test_feature_switches_and_repeat_ceiling(self):
        from MCP_Armor_Src.bytecode_obf.SemanticIR import FEATURES
        source='def work(v):\n    a=3\n    b=7\n    c=11\n    return v+a+b+c\n'
        for name in FEATURES:
            flags=dict((key,False) for key in FEATURES);flags[name]=True
            before,after,_,_,report=self.build(source,**flags)
            self.assertTrue(report['committed'],(name,report));self.assertEqual(before(5),after(5))
        before,after,_,_,report=self.build(source,ir_repeat=1)
        shapes=[row['shape'] for row in report['recipes']]
        self.assertEqual(len(shapes),len(set(shapes)));self.assertEqual(before(5),after(5))

    def test_traceback_line_and_cached_integer_identity(self):
        source='def work(v):\n    label="bad integer 123"\n    return int(label)+v+7\n'
        before,after,_,_,report=self.build(source)
        self.assertTrue(report['committed'],report)
        def failure(fn):
            try:fn(0)
            except ValueError:
                tb=sys.exc_info()[2]
                while tb.tb_next:tb=tb.tb_next
                return tb.tb_lineno
        self.assertEqual(failure(before),failure(after))
        _,after,_,_,report=self.build('def work(v):return v is 7\n')
        self.assertTrue(report['committed'],report)
        self.assertTrue(after(7));self.assertFalse(after(8))

    def test_coupled_state_is_used_by_real_indices_not_just_decoy_instructions(self):
        source='def work(v):\n    a="original object"\n    b=7\n    return a,b,v+11\n'
        before,after,old,new,report=self.build(source,ir_repeat=64)
        self.assertTrue(report['committed'],report)
        # Replacing the initialized private mask without adjusting its partner
        # must break a real recovered value/index, rather than only decoy data.
        consts=list(new.co_consts)
        if sys.version_info[:2]==(2,7):
            from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder import decode_instructions
            rows=decode_instructions(new.co_code);index=rows[0].argument
            from MCP_Armor_Src.bytecode_obf.model import rebuild_code
            consts[index]^=1;broken=rebuild_code(new,consts=consts)
        else:
            from MCP_Armor_Src.backends.py38.wordcode import decode
            index=decode(new.co_code)[0].argument;consts[index]^=1
            broken=new.replace(co_consts=tuple(consts))
        fn=types.FunctionType(broken,{},'work')
        try:result=fn(5)
        except (IndexError,TypeError):result=None
        self.assertNotEqual(result,before(5))

    def test_pipeline_preserves_ir_with_shared_growth_budget_and_reports_fences(self):
        from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import PRESETS
        source='def work(v):\n    a=7\n    b=11\n    return v+a+b+19\n'
        values=dict(PRESETS['woven'],randomize_build=False,exclude=[])
        if sys.version_info[:2]==(2,7):
            from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
            transform=lambda co,cfg,report:harden_pipeline(co,configuration(cfg),report)
        else:
            from MCP_Armor_Src.backends.py38.hardening import harden
            transform=harden
        original=compile(source,'<pipeline-ir>','exec');reports=[]
        output=transform(original,values,reports)
        before={};after={};eval(original,before);eval(output,after)
        for value in (-3,0,9,100):self.assertEqual(before['work'](value),after['work'](value))
        work=[row for row in reports if row['name']=='work'][0]
        self.assertTrue(work['semantic_ir']['committed'],work)
        self.assertTrue(work['committed'],work)
        old=self.code(before['work']);new=self.code(after['work'])
        self.assertLessEqual(len(new.co_code)-len(old.co_code),min(values['max_added_bytes'],len(old.co_code)*values['growth_percent']//100))
        fenced=[];transform(compile('def work(v):return locals()\n','<fenced>','exec'),values,fenced)
        self.assertFalse([row for row in fenced if row['name']=='work'][0]['semantic_ir']['committed'])

    def test_parent_rollback_never_reports_ir_as_committed(self):
        # Force a downstream transaction to exceed its budget. The real IR
        # phase must run, then its commit status must follow the parent.
        original=compile('def work(v):return v+7\n','<rollback-ir>','exec')
        seen=[]
        if sys.version_info[:2]==(2,7):
            from MCP_Armor_Src.bytecode_obf import hardening as module
            from MCP_Armor_Src.bytecode_obf.model import rebuild_code
            old=module._live
            def overflow(co,cfg,rng,report):
                seen.append(co);return rebuild_code(co,code_bytes=co.co_code+b'\x09'*32769)
            module._live=overflow
            transform=lambda co,cfg,report:module.harden_pipeline(co,configuration(cfg),report)
        else:
            from MCP_Armor_Src.backends.py38 import hardening as module
            old=module._transform
            def overflow(co,cfg,rng,report):
                seen.append(co);return co.replace(co_code=co.co_code+b'\x09\x00'*32769)
            module._transform=overflow;transform=module.harden
        try:
            reports=[];output=transform(original,self.config(semantic=True),reports)
        finally:
            if sys.version_info[:2]==(2,7):module._live=old
            else:module._transform=old
        work=[row for row in reports if row['name']=='work'][0]
        self.assertTrue(seen)
        self.assertFalse(work['committed'],work)
        self.assertFalse(work['semantic_ir']['committed'],work)
        self.assertTrue(work['semantic_ir']['rolled_back'],work)
        after={};eval(output,after);self.assertEqual(after['work'](5),12)


if __name__=='__main__':unittest.main()
