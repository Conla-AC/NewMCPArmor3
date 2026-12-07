# -*- coding: utf-8 -*-
import sys, os, types, unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import normalize, PRESETS
from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
@unittest.skipUnless(sys.version_info[:2]==(2,7),'CPython 2.7 bytecode only')
class FinalNativeTests(unittest.TestCase):
    def transform(self,source,seed=0,**extra):
        scope={};eval(compile(source,'<native-final>','exec'),scope)
        fn=scope['work'];co=fn.func_code
        config=dict(runtime_state=True,instruction_schedule=True,call_bridges=True,region_routes=True,ratio=100,seed=seed,exclude=[])
        config.update(extra);reports=[]
        modified=harden_pipeline(co,normalize(config),reports)
        return fn,types.FunctionType(modified,scope,'work',fn.func_defaults),reports
    def test_dynamic_state_loops_calls_and_merges(self):
        source='def helper(a,b):\n    return a+b\ndef work(value):\n    left=3\n    right=4\n    result=helper(left,right)\n    for i in range(value):\n        if i%2:\n            result += 5\n        else:\n            result -= 2\n    if value > 4:\n        result += 10\n    return result, (3 is 3)\n'
        for seed in range(12):
            old,new,reports=self.transform(source,seed)
            for i in range(12):self.assertEqual(old(i),new(i))
            step=reports[-1]['phases'][0]
            self.assertGreater(step['runtime_constants'],0)
            self.assertGreater(step['runtime_edges'],0)
            self.assertGreater(step['call_bridges'],0)
            self.assertGreater(step['regions'],0)
            self.assertGreater(step['scheduled_pairs'],0)
    def test_dynamic_constants_are_not_consumed_by_static_pass(self):
        old,new,reports=self.transform('def work(value):\n    total=value+3\n    if total>8:return total*2\n    return total-1\n',encoded_constants=True,constants=True)
        for value in (-2,5,9):self.assertEqual(old(value),new(value))
        advanced=next(row for row in reports[0]['phases'] if row['phase']=='advanced')
        self.assertGreater(advanced['runtime_constants'],0)

    def test_exceptions_and_reflection_are_fenced(self):
        for source in ('def work(x):\n    try: return 5//x\n    except ZeroDivisionError: return -3\n','def work(x):\n    return locals()\n'):
            old,new,reports=self.transform(source)
            self.assertEqual(old.func_code.co_code,new.func_code.co_code)
    def test_budgets_and_presets(self):
        old,new,reports=self.transform('def work(x):\n    return abs(x)+3\n',max_added_bytes=0)
        self.assertEqual(old.func_code.co_code,new.func_code.co_code)
        self.assertTrue(PRESETS['furious']['runtime_state'])
        self.assertFalse(normalize()['runtime_state'])
if __name__=='__main__':unittest.main()
