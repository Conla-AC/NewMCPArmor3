# -*- coding: utf-8 -*-
from __future__ import print_function
import ast,io,os,shutil,sys,unittest
sys.path.insert(0,os.path.abspath(os.environ.get('MCPARMOR_TEST_ROOT',os.path.join(os.path.dirname(__file__),'..'))))
from MCP_Armor_Src.ast_obf.RenameTransfer.module_rename import ModuleRenameProject,audit_module_links,ModuleLinkError

class ModuleLinkScopeTests(unittest.TestCase):
    def setUp(self):
        self.root=os.path.join(os.path.dirname(__file__),'_link_fixture_%s'%os.getpid())
        if not os.path.isdir(self.root):os.makedirs(self.root)
        self.write('provider','value=17\nclass Screen: pass\n')
        self.project=ModuleRenameProject(self.root)
    def tearDown(self):
        shutil.rmtree(self.root)
    def write(self,name,text):
        with io.open(os.path.join(self.root,name+'.py'),'w',encoding='utf8') as f:f.write(text if isinstance(text,type(u'')) else text.decode('utf8'))
    def test_local_shadowing_is_not_a_module_attribute(self):
        self.write('consumer','import provider as m\ndef f(m):\n    return m.get("x")\ndef g():\n    m=[]\n    m.append(1)\n    return m\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
    def test_nested_import_does_not_leak_and_real_errors_remain(self):
        self.write('consumer','def f():\n    import provider as m\n    return m.value\ndef g(m):\n    return m.lower()\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
        self.write('consumer','import provider as m\ndef f():\n    return m.missing\n')
        with self.assertRaises(ModuleLinkError):audit_module_links(self.root,self.project)
    def test_local_registration_constants_are_resolved(self):
        self.write('consumer','def register(api):\n    path="provider.Screen"\n    api.RegisterUI("namespace","key",path,"common.base_screen")\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
    def test_reassignment_from_external_module_does_not_keep_old_binding(self):
        self.write('consumer','import provider as m\nimport os as m\nx=m.path\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
    def test_optional_hasattr_links_are_not_required_exports(self):
        self.write('consumer','import provider as m\nif hasattr(m,"optional") and m.optional:\n    m.optional()\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
        self.write('consumer','import provider as m\nif hasattr(m,"optional"):\n    pass\nm.optional()\n')
        with self.assertRaises(ModuleLinkError):audit_module_links(self.root,self.project)
    def test_output_audit_does_not_retain_all_module_trees(self):
        from MCP_Armor_Src.ast_obf.RenameTransfer import module_rename
        self.write('consumer','import provider\nx=provider.value\n')
        self.write('third','import provider\nx=provider.value\n')
        original=module_rename._OutputModule;seen=[];maximum=[0]
        def tracked(*args):
            info=original(*args);seen.append(info)
            maximum[0]=max(maximum[0],sum(item.tree is not None for item in seen))
            return info
        module_rename._OutputModule=tracked
        try:audit_module_links(self.root,self.project)
        finally:module_rename._OutputModule=original
        self.assertLessEqual(maximum[0],1)

if __name__=='__main__':unittest.main()
