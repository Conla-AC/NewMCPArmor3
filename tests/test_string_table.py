# -*- coding: utf-8 -*-
from __future__ import print_function
import ast,os,sys,unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.ast_obf.pipeline import build_source_tree
from MCP_Armor_Src.ast_obf.emitter import render_source_tree


@unittest.skipUnless(sys.version_info[:2]==(2,7),'target source pipeline')
class StringTableTests(unittest.TestCase):
    def test_shared_cipher_table_and_dedup(self):
        source='''"module doc"
class Box(object):
    def __init__(self):
        self.text="hello secret"
    def read(self):
        return self.text
b=Box()
RESULT=(b.read(),"hello secret","other secret")
'''
        tree=build_source_tree(source,source_string_xor=True,source_string_xor_min_length=1,
                               source_reference_obf=True,source_reference_obf_ratio=100,
                               ast_advanced={'string_table':True,'reference_writes':True})
        tables=[n for n in tree.body if getattr(n,'_mcp_cipher_string_table',False)]
        self.assertEqual(len(tables),1)
        self.assertGreaterEqual(len(tables[0].value.elts),2)
        text=render_source_tree(tree)
        self.assertNotIn('hello secret',text);self.assertNotIn('other secret',text)
        ns={};eval(compile(text,'<table>','exec'),ns)
        self.assertEqual(ns['RESULT'],('hello secret','hello secret','other secret'))
        self.assertEqual(ns['__doc__'],'module doc')
        self.assertIs(ns['RESULT'][0],ns['RESULT'][1])
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name):
                self.assertNotIn(node.func.id,('exec','eval','compile'))

    def test_table_name_allocated_after_project_rename(self):
        from MCP_Armor_Src.utils import encoding
        from MCP_Armor_Src.ast_obf import pipeline
        original_apply=pipeline.apply_global_rename
        class Plan: excluded=False
        class Analysis: global_rename_plan=Plan();module_rename_plan=None
        # Simulate a plan whose reserved name is unknown until rename runs.
        allocated=[]
        def renamed(tree,plan):
            name=encoding.short_ident(encoding._SHORT_IDENT_INDEX)
            allocated.append(name)
            tree.body.insert(0,ast.Assign(targets=[ast.Name(id=name,ctx=ast.Store())],value=ast.Num(n=99)))
            return tree
        original_annotate=pipeline.annotate_source_tree
        pipeline.apply_global_rename=renamed
        pipeline.annotate_source_tree=lambda tree,analysis:None
        try:
            tree=pipeline.build_source_tree('RESULT="hello secret"\n',source_analysis=Analysis(),
                 source_string_xor=True,ast_advanced={'string_table':True})
        finally:
            pipeline.apply_global_rename=original_apply
            pipeline.annotate_source_tree=original_annotate
        table=next(n for n in tree.body if getattr(n,'_mcp_cipher_string_table',False))
        self.assertNotEqual(table.targets[0].id,allocated[0])
        namespace={};eval(compile(render_source_tree(tree),'<rename-table>','exec'),namespace)
        self.assertEqual(namespace['RESULT'],'hello secret')

    def test_no_table_when_no_eligible_literals(self):
        tree=build_source_tree('x=1\n',source_string_xor=True,ast_advanced={'string_table':True})
        self.assertFalse(any(getattr(n,'_mcp_cipher_string_table',False) for n in tree.body))


class UnifiedVMTests(unittest.TestCase):
    def test_one_ui_toggle_and_legacy_migration(self):
        if sys.version_info[0]<3:self.skipTest('Python 3 UI')
        from MCP_Armor_Easy_UI.settings_state import VM_CHECKS,migrate_vm_settings,default_settings,apply_ast_preset
        self.assertEqual([k for k,_,_ in VM_CHECKS],['vm_enabled'])
        migrated=migrate_vm_settings({'vm_ir':True,'vm_extension':False})
        self.assertTrue(migrated['vm_enabled']);self.assertEqual(migrated['vm_ratio'],100)
        self.assertNotIn('vm_ir',migrated)
        self.assertFalse(migrate_vm_settings({'vm_enabled':False,'vm_ir':True})['vm_enabled'])
        self.assertTrue(apply_ast_preset(default_settings(),'furious')['vm_enabled'])


if __name__=='__main__':unittest.main()
