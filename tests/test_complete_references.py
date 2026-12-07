# -*- coding: utf-8 -*-
from __future__ import print_function
import ast,os,sys,unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.ast_obf.ReferenceTransfer.references import obfuscate_source_references
from MCP_Armor_Src.ast_obf.emitter import render_source_tree

SOURCE='''trace=[]
class Value(object):
    def __iadd__(self, other):
        trace.append('iadd')
        return self
class Desc(object):
    def __get__(self, obj, cls):
        trace.append('get')
        return obj._value
    def __set__(self, obj, val):
        trace.append('set')
        obj._value=val
    def __delete__(self, obj):
        trace.append('del')
class Box(object):
    field=Desc()
b=Box()
b._value=Value()
def owner():
    trace.append('owner')
    return b
def rhs():
    trace.append('rhs')
    return 3
owner().field += rhs()
owner().field = b.other = rhs()
(owner().field, b.other) = (4,5)
for b.other in (7,8):
    pass
del owner().field, b.other
RESULT=tuple(trace)
'''


def execute(source):
    ns={};eval(compile(source,'<references>','exec'),ns);return ns['RESULT']


class CompleteReferenceTests(unittest.TestCase):
    def test_complex_target_order_and_operator(self):
        baseline=execute(SOURCE)
        tree,count=obfuscate_source_references(ast.parse(SOURCE),100,writes=True)
        self.assertGreater(count,0)
        self.assertEqual(execute(render_source_tree(ast.fix_missing_locations(tree))),baseline)
        self.assertFalse(any(isinstance(n,ast.Attribute) and n.attr in ('field','other') for n in ast.walk(tree)))

    def test_chained_assign_evaluates_rhs_once(self):
        source='a=b=[]\na.append(7)\nRESULT=(a is b,a[0])\n'
        self.assertEqual(execute(render_source_tree(ast.parse(source))),(True,7))

    def test_failed_unpack_has_no_early_target_write(self):
        source='''trace=[]
class B(object):
    def __setattr__(self,n,v): trace.append((n,v))
b=B()
try:
    (b.one,b.two)=(1,)
except ValueError:
    pass
RESULT=tuple(trace)
'''
        tree,count=obfuscate_source_references(ast.parse(source),100,writes=True)
        self.assertEqual(execute(render_source_tree(ast.fix_missing_locations(tree))),())


if __name__=='__main__':unittest.main()
