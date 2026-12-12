# -*- coding: utf-8 -*-
from __future__ import print_function
import ast,io,importlib,os,shutil,sys,tempfile,unittest
from types import SimpleNamespace
from unittest import mock
sys.path.insert(0,os.path.abspath(os.environ.get('MCPARMOR_TEST_ROOT',os.path.join(os.path.dirname(__file__),'..'))))
from MCP_Armor_Src.ast_obf.RenameTransfer.module_rename import (ModuleRenameProject,audit_module_links,ModuleLinkError,build_module_rename_project,rewrite_module_source)
from MCP_Armor_Src.ast_obf.emitter import render_source_tree
from MCP_Armor_Src.utils.python2_compat import python2_exec_to_call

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
    def test_config_uses_module_group_unless_explicitly_excluded(self):
        self.write('config', 'value=1\n')
        self.write('modMain', 'import config\n')
        project = build_module_rename_project(self.root)
        name = project.module_map['config']
        self.assertRegex(name, r'^II[Il]{30}$')
        self.assertEqual(project.output_rel('config.py'), name + '.py')
        self.assertEqual(project.output_rel('modMain.py'), 'modMain.py')
        self.assertEqual(build_module_rename_project(self.root, ['config.py']).output_rel('config.py'), 'config.py')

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
    @unittest.skipUnless(getattr(ast,'TypeAlias',None) is not None,
                         'PEP 695 aliases require CPython 3.12+')
    def test_pep695_type_alias_is_an_importable_module_export(self):
        self.write('provider','type Answer = int\n')
        self.write('consumer','from provider import Answer\nRESULT: Answer = 42\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
    def test_reassignment_from_external_module_does_not_keep_old_binding(self):
        self.write('consumer','import provider as m\nimport os as m\nx=m.path\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
    def test_optional_hasattr_links_are_not_required_exports(self):
        self.write('consumer','import provider as m\nif hasattr(m,"optional") and m.optional:\n    m.optional()\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
        self.write('consumer','import provider as m\nif hasattr(m,"optional"):\n    pass\nm.optional()\n')
        with self.assertRaises(ModuleLinkError):audit_module_links(self.root,self.project)

    def test_hasattr_guard_tracks_same_module_across_import_aliases(self):
        self.write('consumer',
                   'import provider as guarded\n'
                   'import provider as accessed\n'
                   'if hasattr(guarded, "_cleanup_camera"):\n'
                   '    accessed._cleanup_camera()\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
        self.write('other','value=2\n')
        self.write('consumer',
                   'import provider as guarded\n'
                   'import other as unrelated\n'
                   'if hasattr(unrelated, "_cleanup_camera"):\n'
                   '    guarded._cleanup_camera()\n')
        with self.assertRaises(ModuleLinkError):
            audit_module_links(self.root,self.project)

    def test_python27_exec_print_redirect_and_long_suffix_are_audited(self):
        self.write('provider',
                   'value = 17\n'
                   'code = "value = 17"\n'
                   'exec code in globals()\n'
                   'class Screen: pass\n'
                   'large = 12345678901234567890L\n'
                   'print >>sys.stderr, "audit only"\n')
        self.write('consumer',
                   'import sys\n'
                   'import provider as m\n'
                   'result = m.value\n')
        result=audit_module_links(self.root,self.project)
        self.assertEqual(result['issues'],0)
        self.assertGreaterEqual(result['checked']['imports'],2)

    def test_hasattr_dynamic_string_guard_allows_private_optional_hook(self):
        self.write('consumer',
                   'import provider as m\n'
                   'name = decode_field()\n'
                   'if hasattr(m, name):\n'
                   '    m.optional_hook()\n')
        self.assertEqual(audit_module_links(self.root,self.project)['issues'],0)
        self.write('consumer',
                   'import provider as m\n'
                   'm.optional_hook()\n')
        with self.assertRaises(ModuleLinkError):
            audit_module_links(self.root,self.project)

    def test_python27_syntax_is_normalized_for_emitted_link_audit(self):
        self.write('consumer',
                   'import sys\n'
                   'import provider as m\n'
                   'code = "value = 23"\n'
                   'exec code in globals()\n'
                   'print >>sys.stderr, "audit only"\n'
                   'large = 12345678901234567890L\n'
                   'result = m.value\n')
        result=audit_module_links(self.root,self.project)
        self.assertEqual(result['issues'],0)

    def test_python2_syntax_adapter_handles_supported_constructs_without_touching_literals(self):
        source=('x = "12L; exec code in globals()"\n'
                'large = 12345678901234567890L\n'
                'print >>stream, "value"\n'
                'try:\n    pass\nexcept Exception, error:\n    pass\n'
                'exec code in globals(), locals()\n'
                'comparison = value <> other\n')
        adapted=python2_exec_to_call(source)
        adapted=adapted.replace('12345678901234567890L',
                                 '12345678901234567890')
        adapted=adapted.replace('print >>stream, "value"',
                                 'print("value", file=stream)')
        adapted=adapted.replace('except Exception, error:',
                                 'except Exception as error:')
        adapted=adapted.replace(' <> ',' != ')
        ast.parse(adapted)
        self.assertIn('"12L; exec code in globals()"',adapted)
        self.assertIn('exec(code, globals(), locals())',adapted)

    def test_every_concrete_ast_dead_code_template_is_inert(self):
        from MCP_Armor_Src.ast_obf.FlowTransfer.dead_code import make_island
        from MCP_Armor_Src.ast_obf.PresetUtils.dead_code_templates import (
            DEAD_CODE_TEMPLATE_NAMES)
        for template in DEAD_CODE_TEMPLATE_NAMES:
            node=make_island(2,template)
            tree=ast.Module(body=[node],type_ignores=[])
            ast.fix_missing_locations(tree)
            code=compile(tree,'<dead-template-%s>'%template,'exec')
            exec(code,{})

    def test_nested_package_directories_are_renamed_with_files_and_assets(self):
        source_root=os.path.join(self.root,'nested_source')
        os.makedirs(os.path.join(source_root,'pkg','sub'))
        def write_relative(relative,text):
            path=os.path.join(source_root,*relative.split('/'))
            parent=os.path.dirname(path)
            if not os.path.isdir(parent):os.makedirs(parent)
            with io.open(path,'w',encoding='utf8') as handle:
                handle.write(text)
        write_relative('pkg/__init__.py','from .sub import consumer\n')
        write_relative('pkg/sub/__init__.py','from .provider import value\n')
        write_relative('pkg/sub/provider.py','def value():\n    return 31\n')
        write_relative('pkg/sub/consumer.py',
                       'from .provider import value\nRESULT = value()\n')
        write_relative('pkg/sub/data.json','{"asset": true}\n')
        project=build_module_rename_project(source_root)
        package_directories=sorted(project.directory_map)
        self.assertEqual(package_directories,['pkg','pkg/sub'])
        self.assertNotEqual(project.output_rel('pkg/__init__.py'),'pkg/__init__.py')
        mapped_data=project.output_rel('pkg/sub/data.json')
        self.assertNotEqual(mapped_data,'pkg/sub/data.json')
        output=os.path.join(self.root,'_renamed_output')
        if os.path.isdir(output):shutil.rmtree(output)
        os.makedirs(output)
        try:
            for base,_dirs,files in os.walk(source_root):
                for name in files:
                    source=os.path.join(base,name)
                    relative=os.path.relpath(source,source_root).replace('\\','/')
                    destination=os.path.join(output,*project.output_rel(relative).split('/'))
                    parent=os.path.dirname(destination)
                    if not os.path.isdir(parent):os.makedirs(parent)
                    if name.endswith('.py'):
                        module_path=project.plan_for(source)
                        with open(source,'rb') as source_handle:
                            text=source_handle.read().decode('utf-8-sig')
                        text=rewrite_module_source(text,module_path,render_source_tree)
                        with io.open(destination,'w',encoding='utf8') as handle:
                            handle.write(text)
                    else:
                        shutil.copyfile(source,destination)
            mapped_consumer=project.mapped_module('pkg.sub.consumer')
            mapped_provider=project.mapped_module('pkg.sub.provider')
            self.assertEqual(mapped_consumer.split('.')[:-1],
                             mapped_provider.split('.')[:-1])
            self.assertTrue(os.path.isfile(os.path.join(output,*project.output_rel(
                'pkg/__init__.py').split('/'))))
            self.assertTrue(os.path.isfile(os.path.join(output,*mapped_data.split('/'))))
            self.assertFalse(os.path.exists(os.path.join(output,'pkg')))
            sys.path.insert(0,output)
            try:
                module=importlib.import_module(mapped_consumer)
                self.assertEqual(module.RESULT,31)
            finally:
                sys.path.remove(output)
                for name in list(sys.modules):
                    if name.split('.',1)[0] in set(project.module_map.values()):
                        sys.modules.pop(name,None)
        finally:
            shutil.rmtree(output)

    def test_folder_rename_removes_stale_empty_source_directory_shells(self):
        from MCP_Armor_Src.ast_obf.RenameTransfer.module_rename import (
            rewrite_module_source)
        from MCP_Armor_Src.pipeline import processor
        source_root=os.path.join(self.root,'rename_source')
        output_root=os.path.join(self.root,'rename_output')
        def write_relative(root,relative,text):
            path=os.path.join(root,*relative.split('/'))
            parent=os.path.dirname(path)
            if not os.path.isdir(parent):os.makedirs(parent)
            with io.open(path,'w',encoding='utf8') as handle:
                handle.write(text)
        write_relative(source_root,'pkg/__init__.py','')
        write_relative(source_root,'pkg/sub/__init__.py','')
        write_relative(source_root,'pkg/sub/provider.py','value=7\n')
        write_relative(source_root,'pkg/sub/consumer.py',
                       'from .provider import value\nRESULT=value\n')
        if not os.path.isdir(os.path.join(output_root,'pkg','sub')):
            os.makedirs(os.path.join(output_root,'pkg','sub'))
        write_relative(output_root,'unrelated/keep.txt','keep existing data\n')
        project=build_module_rename_project(source_root)

        def copy_rewritten(_function,source,destination,_opts,_rel,*_args):
            parent=os.path.dirname(destination)
            if not os.path.isdir(parent):os.makedirs(parent)
            with io.open(source,'r',encoding='utf8') as handle:
                text=handle.read()
            text=rewrite_module_source(
                text,project.plan_for(source),render_source_tree)
            with io.open(destination,'w',encoding='utf8') as handle:
                handle.write(text)

        args=SimpleNamespace(
            clean_output=False,include=['*.py'],exclude=[],
            obfuscate_modmain=False,obfuscate_init=False,target_side='all',
            copy_pyc=False,fix_netease_register=False,header_mode='comment',
            package_name='pkg',namespace='pkg')
        opts=SimpleNamespace(
            source_module_rename=True,source_module_rename_exclude=(),
            source_project_analysis=False,source_global_rename=False,
            debug=False,no_bytecode_obf=True,write_rename_mapping=False,
            static_check=False,anti_debug=False,bytecode_hardening={})
        with mock.patch.object(processor,'target_worker_required',
                                return_value=False):
            with mock.patch.object(processor,'run_file_with_progress',
                                    side_effect=copy_rewritten):
                processor.process_folder(
                    source_root,output_root,args,opts)

        self.assertFalse(os.path.exists(os.path.join(output_root,'pkg')))
        self.assertTrue(os.path.isfile(os.path.join(
            output_root,*project.output_rel(
                'pkg/sub/provider.py').split('/'))))
        self.assertTrue(os.path.isfile(os.path.join(
            output_root,'unrelated','keep.txt')))

    def test_folder_rename_preserves_nonempty_old_directory(self):
        from MCP_Armor_Src.pipeline.processor import (
            prune_empty_renamed_source_dirs)
        output_root=os.path.join(self.root,'nonempty_output')
        old_package=os.path.join(output_root,'pkg')
        if not os.path.isdir(old_package):os.makedirs(old_package)
        marker=os.path.join(old_package,'keep.txt')
        with io.open(marker,'w',encoding='utf8') as handle:
            handle.write('keep existing data\n')
        project=ModuleRenameProject(self.root)
        project.directory_map={'pkg':'a'}
        self.assertEqual(prune_empty_renamed_source_dirs(
            output_root,project),[])
        self.assertTrue(os.path.isfile(marker))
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
