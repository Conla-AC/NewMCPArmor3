# -*- coding: utf-8 -*-
import os
import random
import sys
import types
import unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@unittest.skipUnless(sys.version_info[:2]==(3,8),'actual CPython 3.8 only')
class Py38CompatibilityMatrixTests(unittest.TestCase):
    def test_full_source_pipeline_nonlocal_defaults_and_generator_abi(self):
        from MCP_Armor_Src.ast_obf.pipeline import build_source_tree
        from MCP_Armor_Src.ast_obf.emitter import render_source_tree
        from MCP_Armor_Src.ast_obf.PresetUtils.registry import get_preset
        source=('def outer(seed,/,*,step=2):\n'
                '    def inner(value=step):\n'
                '        nonlocal seed\n'
                '        seed+=value\n'
                '        return seed\n'
                '    return inner\n'
                'def defaults(value):\n'
                '    def child(a=value,/,*,b=4):return a+b\n'
                '    return child\n'
                'def generator(a,/,*,b=4):\n'
                '    value=yield a+b\n'
                '    yield value\n'
                'counter=outer(5,step=3)\n'
                'RESULT=(counter(),counter(4),defaults(7)(b=8))\n')
        expected={};exec(compile(source,'<lexical-original>','exec'),expected)
        for seed in range(6):
            random.seed(seed)
            tree=build_source_tree(source,source_vm=True,source_vm_ratio=100,
                source_vm_min_ops=1,source_vm_max_ops=2000,source_vm_max_functions=0,
                ast_advanced=get_preset('furious'))
            ns={};exec(compile(render_source_tree(tree),'<lexical-result>','exec'),ns)
            self.assertEqual(ns['RESULT'],expected['RESULT'])
            gen=ns['generator'](3,b=5)
            self.assertEqual(next(gen),8);self.assertEqual(gen.send(17),17);gen.close()

    def test_string_cipher_modes_cross_key_unicode_and_format_templates(self):
        from MCP_Armor_Src.ast_obf.pipeline import build_source_tree
        from MCP_Armor_Src.ast_obf.emitter import render_source_tree
        source=('title="secret assignment"\n'
                'other="other secret"\n'
                'RESULT=(title,other,"%.2f"%3.25,"{:.2f}".format(4.5),"中文🙂")\n')
        original={};exec(compile(source,'<strings-original>','exec'),original)
        for mode in ('random','text','number','chacha'):
            for seed in range(4):
                random.seed(seed)
                tree=build_source_tree(source,source_string_xor=True,source_string_xor_mode=mode,
                    source_string_xor_min_length=1,
                    ast_advanced=dict(string_table=True,string_cross_key=True))
                text=render_source_tree(tree)
                self.assertNotIn('secret assignment',text)
                self.assertNotIn('import _chacha',text)
                ns={};exec(compile(text,'<strings-result>','exec'),ns)
                self.assertEqual(ns['RESULT'],original['RESULT'],(mode,seed))

    def test_every_ast_preset_preserves_python38_syntax_and_output(self):
        from MCP_Armor_Src.ast_obf.pipeline import build_source_tree
        from MCP_Armor_Src.ast_obf.PresetUtils.registry import PRESET_NAMES,get_preset
        from MCP_Armor_Src.ast_obf.emitter import render_source_tree
        source=('from __future__ import annotations\n'
                'def work(a,/,b=3,*,factor=2):\n'
                '    total=(value:=a+b)*factor\n'
                '    for index in range(3):\n'
                '        total+=index\n'
                '    return "cost=%.2f" % total, f"{total:.2f}"\n'
                'RESULT=work(4,factor=3)\n')
        before={};exec(compile(source,'<matrix-input>','exec'),before)
        for index,name in enumerate(PRESET_NAMES):
            random.seed(700+index)
            preset=get_preset(name)
            tree=build_source_tree(source,ast_advanced=preset,
                source_vm=preset.get('vm_extension',False),
                source_vm_ratio=preset.get('vm_ratio',15),
                source_vm_min_ops=preset.get('vm_min_ops',4),
                source_vm_max_ops=preset.get('vm_max_ops',240),
                source_vm_max_functions=preset.get('vm_max_functions',24),
                source_vm_dialects=preset.get('vm_dialects',2),
                source_vm_allow_loops=preset.get('vm_allow_loops',False),
                source_string_xor=preset.get('string_xor',False),
                source_string_split=preset.get('string_split',False),
                source_constant_pool=preset.get('constant_pool',False),
                source_linearize_calls=preset.get('linearize_calls',False),
                source_schedule=preset.get('schedule',False),
                source_constant_rewrite=preset.get('constant_rewrite',False),
                source_reference_obf=preset.get('reference_obf',False),
                source_reference_obf_ratio=preset.get('reference_obf_ratio',35))
            output=render_source_tree(tree)
            after={};exec(compile(output,'<matrix-ast-'+name+'>','exec'),after)
            self.assertEqual(before['RESULT'],after['RESULT'],name)

    def test_every_bytecode_preset_composes_with_all_new_loader_features(self):
        from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import PRESETS
        from MCP_Armor_Src.backends.py38.hardening import harden
        from MCP_Armor_Src.backends.py38.legacy import transform_legacy,MIGRATED_OPTIONS
        from MCP_Armor_Src.backends.py38.loader import make_loader
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import pending_features,require_migrated
        from MCP_Armor_Src.backends.py38.outer_runtime import OUTER_OPTIONS
        from test_py38_capsules import SOURCE,Py38CapsuleTests
        source=SOURCE+'\nRESULT=(work(2,5,7,c=8,x=9),counter(),counter(4),Child().value())\n'
        original={};exec(compile(source,'<matrix-reference>','exec'),original)
        for name,config in PRESETS.items():
            for seed in range(3):
                random.seed(seed)
                options=Py38CapsuleTests().options()
                for key in OUTER_OPTIONS:setattr(options,key,True)
                for key in MIGRATED_OPTIONS:setattr(options,key,2)
                options.import_facade_layer=True;options.module_registry_protection=True
                options.lazy_capsule_cross_key=True;options.lazy_capsule_rotate_payload=True
                options.lazy_capsule_rotate_max_bytes=1048576
                options.lazy_capsule_carrier_swap=True;options.lazy_capsule_manager_proxy=True
                options.lazy_capsule_carrier_route_rotation=True
                options.code_const_arena=True;options.code_const_provider_graph=True
                options.code_tuple_fragment_providers=True;options.code_provider_context_bind=True
                options.code_template_delta=True;options.code_ref_mask_markers=True
                options.code_ref_wide_rows=True;options.code_unit_arena=True
                options.payload_graph_split=True;options.payload_splits=5
                settings=dict(config,seed=seed,build_nonce=seed+1,exclude=[],growth_percent=2000,max_added_bytes=16384)
                apply_loader_adapters(options,settings);require_migrated(options)
                self.assertEqual(pending_features(options),[])
                code=harden(compile(source,'<matrix-combined>','exec'),settings)
                code=transform_legacy(code,options)
                output=make_loader(code,options)
                actual={};exec(compile(output,'<matrix-output>','exec'),actual)
                self.assertEqual(actual['RESULT'],original['RESULT'],(name,seed))
                self.assertEqual(actual['counter'](1),12)

    def test_all_inventory_options_admitted_only_after_native_adapter_binding(self):
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import PENDING_OPTIONS,pending_features,require_migrated
        from test_py38_capsules import Py38CapsuleTests
        for name in PENDING_OPTIONS:
            options=Py38CapsuleTests().options()
            setattr(options,name,True)
            apply_loader_adapters(options)
            require_migrated(options)
            self.assertEqual(pending_features(options),[],name)

    def test_split_global_refresh_bridge_preserves_names_during_project_rename(self):
        import ast,shutil,tempfile
        from MCP_Armor_Src.ast_obf.FunctionTransfer.function_split import split_project_functions
        from MCP_Armor_Src.ast_obf.RenameTransfer.global_rename import build_global_rename_project,apply_global_rename
        from MCP_Armor_Src.ast_obf.emitter import render_source_tree
        folder=tempfile.mkdtemp(prefix='mcp38_split_rename_')
        try:
            files={'worker.py':'OFFSET=7\ndef work(value,/,*,factor=3):return value*factor+OFFSET\n',
                   'entry.py':'from worker import work\ndef main():return work(5,factor=4)\n'}
            for name,source in files.items():
                with open(os.path.join(folder,name),'w') as stream:stream.write(source)
            self.assertEqual(split_project_functions(folder),1)
            project=build_global_rename_project(folder)
            self.assertNotIn('work',project.global_maps['worker'])
            for path,info in project.infos.items():
                with open(path) as stream:source=stream.read()
                transformed=apply_global_rename(ast.parse(source),project.plan_for(path))
                with open(path,'w') as stream:stream.write(render_source_tree(transformed))
            sys.path.insert(0,folder)
            try:
                import importlib
                module=importlib.import_module('entry')
                self.assertEqual(module.main(),27)
            finally:
                sys.path.remove(folder)
                for key in list(sys.modules):
                    value=sys.modules[key]
                    if str(getattr(value,'__file__','')).startswith(folder):sys.modules.pop(key,None)
        finally:shutil.rmtree(folder)

if __name__=='__main__':unittest.main()
