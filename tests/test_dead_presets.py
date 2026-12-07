# -*- coding: utf-8 -*-
from __future__ import print_function
import ast,os,sys,unittest,random
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.ast_obf.FlowTransfer.dead_code import make_island,inject_dead_code
from MCP_Armor_Src.ast_obf.PresetUtils.dead_presets import DEAD_PRESET_NAMES
from MCP_Armor_Src.ast_obf.SemanticTransfer.replacements import replace_semantics
from MCP_Armor_Src.ast_obf.emitter import render_source_tree


class DeadPresetTests(unittest.TestCase):
    def test_nine_shapes_distinct_and_unreachable(self):
        shapes=set()
        for shape in range(9):
            node=make_island(2,shape)
            shapes.add(ast.dump(node))
            source=render_source_tree(ast.fix_missing_locations(ast.Module(body=[node])))
            scope={};eval(compile(source,'<dead>','exec'),scope)
            self.assertEqual(set(scope),set(['__builtins__']))
        self.assertEqual(len(shapes),9)

    def test_every_dead_preset_preserves_results(self):
        for name in DEAD_PRESET_NAMES:
            tree=ast.parse('"doc"\nfrom __future__ import division\ndef f(x):\n    return x/2\nRESULT=f(3)\n')
            tree,stats=inject_dead_code(tree,8,3,2048,preset=name)
            self.assertLessEqual(stats['nodes'],2048)
            ns={};eval(compile(ast.fix_missing_locations(tree),'<preset>','exec'),ns)
            self.assertEqual(ns['RESULT'],1.5)
            self.assertEqual(ns['__doc__'],'doc')

    def test_integer_templates_and_truth_protocol(self):
        source='''events=[]
class Truth(object):
    def __bool__(self):
        events.append(1)
        return False
    __nonzero__=__bool__
x=Truth()
a=not x
while x:
    pass
RESULT=(a,tuple(events),7,-4,0,1,255)
'''
        baseline={};eval(compile(source,'<original>','exec'),baseline)
        shapes=set()
        for seed in range(12):
            random.seed(seed);tree,count=replace_semantics(ast.parse(source),100,1000)
            shapes.add(ast.dump(tree))
            ns={};eval(compile(ast.fix_missing_locations(tree),'<semantic>','exec'),ns)
            self.assertEqual(ns['RESULT'],baseline['RESULT'])
        self.assertGreater(len(shapes),5)


if __name__=='__main__':unittest.main()
