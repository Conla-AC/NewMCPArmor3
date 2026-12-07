# -*- coding: utf-8 -*-
import ast
import json
import shutil
import tempfile
import os
import sys
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

OPTIONS = ('anti_debug', 'experimental_anti_debug', 'reflection_metadata_decoy', 'loader_junk', 'loader_vm', 'loader_decoy_tuples',
           'fake_mcs_tables', 'fake_payload_mirrors', 'taunt_outer_refs',
           'opcode_restore_noise', 'api_decoy_refs', 'fake_ref_layers',
           'trampoline_layers', 'code_ref_table', 'code_ref_decoys',
           'code_tuple_field_shuffle', 'code_bytes_split',
           'code_bytes_fake_chunks', 'code_unit_arena', 'code_operand_graph',
           'code_const_arena', 'code_const_arena_decoys', 'code_global_arena',
           'loader_reference_cleanup', 'code_tuple_fragments',
           'code_tuple_fragment_providers', 'code_tuple_provider_graph',
           'code_field_descriptors', 'code_provider_context_bind',
           'code_const_provider_graph', 'code_fused_restore',
           'code_block_relocation', 'code_template_delta',
           'code_ref_wide_rows', 'code_ref_mask_markers',
           'payload_graph_split', 'outer_decompiler_baits',
           'code_capsule_proxy', 'code_capsule_protocol_guard',
           'import_facade_layer', 'module_registry_protection')
@unittest.skipUnless(sys.version_info[:2] == (3, 8), 'actual CPython 3.8 only')
class Py38LoaderAdapterTests(unittest.TestCase):
    def _options(self):
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        options = merge_options(build_arg_parser().parse_args([
            '--target-python', '3.8.x', '--preset', 'none',
            '--bytecode-preset', 'none']))
        from MCP_Armor_Src.backends.py38.migration import PENDING_OPTIONS
        for name in PENDING_OPTIONS:
            if hasattr(options, name):
                setattr(options, name, 0)
        return options

    def _run_loader(self, options):
        from MCP_Armor_Src.backends.py38.loader import make_loader
        source = ('import math\nimport sys\n'
                  'MODULES_OBJECT = sys.modules\n'
                  'def work(a,/,b=3,*,c=4):\n'
                  '    return a+b+c\n'
                  'result=work(2,c=8)\n'
                  'result += int(math.sqrt(16))\n')
        output = make_loader(compile(source, '<adapter>', 'exec'), options)
        namespace = {}
        temp = None
        if getattr(options,'anti_debug',False):
            temp=tempfile.mkdtemp(prefix='mcp38_adapter_guard_')
            with open(os.path.join(temp,'manifest.json'),'w') as stream:
                json.dump({'header':{'uuid':options.anti_debug_manifest_uuid}},stream)
            namespace['__file__']=os.path.join(temp,'generated.py')
        try:
            exec(compile(output, '<generated-adapter>', 'exec'), namespace)
            self.assertEqual(namespace['result'], 17)
            self.assertEqual(namespace['work'].__code__.co_posonlyargcount, 1)
        finally:
            if temp:
                shutil.rmtree(temp)
        return output

    def test_native_defaults_are_accepted_without_dropping_enabled_loader_options(self):
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import require_migrated, pending_features
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.pipeline.options import merge_options
        options = merge_options(build_arg_parser().parse_args(['--target-python','3.8.x']))
        adapted = apply_loader_adapters(options)
        require_migrated(options)
        self.assertEqual(pending_features(options), [])
        self.assertTrue(any(row['option']=='fake_mcs_tables' for row in adapted))
        self.assertTrue(any(row['option']=='api_decoy_refs' for row in adapted))

    def test_each_loader_option_is_explicitly_adapted_and_executes(self):
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        for name in OPTIONS:
            options = self._options()
            setattr(options, name, True if name in ('anti_debug','experimental_anti_debug') else 2 if name in ('loader_junk','loader_decoy_tuples','fake_mcs_tables','fake_payload_mirrors','taunt_outer_refs','opcode_restore_noise','api_decoy_refs','fake_ref_layers','trampoline_layers','code_ref_decoys','code_bytes_fake_chunks','code_const_arena_decoys','outer_decompiler_baits') else True)
            if name in ('code_ref_decoys','code_bytes_fake_chunks'):
                options.code_ref_table = True
            if name == 'anti_debug':
                options.anti_debug_manifest_uuid='01234567-89ab-cdef-0123-456789abcdef'
            if name == 'code_capsule_protocol_guard':
                options.code_capsule_proxy = True
            applied = apply_loader_adapters(options)
            self.assertIn(name, [row['option'] for row in applied], name)
            require_migrated(options)
            output = self._run_loader(options)
            self.assertIn('MCP38_CODEGRAPH_1', output)
            if name == 'reflection_metadata_decoy':
                self.assertIn('.__name__=',output)
                self.assertIn('.__qualname__=',output)
                self.assertIn('.__module__=',output)
                self.assertIn('.__doc__=None',output)

    def test_complete_option_inventory_is_adapted_or_remains_gated(self):
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters, MIGRATED_LOADER_OPTIONS
        from MCP_Armor_Src.backends.py38.migration import PENDING_OPTIONS, pending_features, require_migrated
        supported = set(MIGRATED_LOADER_OPTIONS)
        for name in PENDING_OPTIONS:
            options = self._options()
            setattr(options, name, True)
            apply_loader_adapters(options)
            remaining = pending_features(options)
            if name in supported:
                self.assertNotIn(name, remaining, name)
                require_migrated(options)
            else:
                self.assertIn(name, remaining, name)
                with self.assertRaises(ValueError):
                    require_migrated(options)

    def test_next_native_graph_features_are_adapted_and_execute(self):
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        features = ('code_tuple_fragments', 'code_tuple_fragment_providers',
                    'code_field_descriptors', 'code_fused_restore',
                    'code_block_relocation', 'code_tuple_provider_graph',
                    'code_provider_context_bind', 'code_const_provider_graph',
                    'code_template_delta', 'code_ref_wide_rows',
                    'code_ref_mask_markers')
        for name in features:
            options = self._options()
            setattr(options, name, True)
            if name == 'code_tuple_fragment_providers':
                options.code_tuple_fragments = True
            if name in ('code_block_relocation','code_template_delta'):
                options.code_global_arena = True
            if name == 'code_const_provider_graph':
                options.code_const_arena = True
            if name in ('code_ref_wide_rows','code_ref_mask_markers'):
                options.code_ref_table = True
            adapted = apply_loader_adapters(options)
            require_migrated(options)
            self.assertIn(name, [row['option'] for row in adapted], name)
            if name == 'code_block_relocation':
                self.assertTrue(options.bytecode_hardening['blocks'])
                self.assertEqual(options.bytecode_hardening['ratio'], 100)
            from MCP_Armor_Src.backends.py38.loader import pack_graph
            import random
            random.seed(711)
            packed=pack_graph(compile('def f(x): return x+3\n','<native-graph>','exec'),options)
            if name == 'code_fused_restore':
                entry=dict(packed[2])[packed[1]]
                fields=dict(entry)
                inverse=fields[6][3]
                self.assertNotEqual(inverse,list(range(256)))
            if name in ('code_tuple_provider_graph','code_provider_context_bind',
                        'code_const_provider_graph','code_template_delta',
                        'code_ref_wide_rows','code_ref_mask_markers'):
                self.assertEqual(packed[0],'MCP38_CODEGRAPH_2',name)
            if name == 'code_template_delta':
                self.assertTrue(packed[4]['flags']['template_delta'])
                self.assertLess(len(dict(packed[2])[packed[1]]),16)
            if name == 'code_provider_context_bind':
                self.assertTrue(packed[4]['flags']['context_bind'])
            if name == 'code_const_provider_graph':
                self.assertTrue(packed[4]['flags']['const_providers'])
                self.assertTrue(any(isinstance(x,tuple) and x and x[0]=='MCP38_CONST_PROVIDER_1' for x in packed[3]))
            if name == 'code_ref_wide_rows':
                self.assertTrue(all(len(row)>2 for row in packed[2]))
            if name == 'code_ref_mask_markers':
                all_nodes=dict(packed[2])
                self.assertTrue(any(field==7 and any(isinstance(record,tuple) and record and record[0]==3 for record in value)
                                    for rows in all_nodes.values() for field,value in rows if isinstance(value,tuple)))
            self._run_loader(options)

    def test_combined_loader_profile_uses_vm_and_capsule_proxy(self):
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        options = self._options()
        for name in OPTIONS:
            setattr(options, name, 2 if name in ('loader_junk','loader_decoy_tuples','fake_mcs_tables','fake_payload_mirrors','taunt_outer_refs','opcode_restore_noise','api_decoy_refs','fake_ref_layers','trampoline_layers','code_ref_decoys','code_bytes_fake_chunks','code_const_arena_decoys','outer_decompiler_baits') else True)
        options.anti_debug_manifest_uuid='01234567-89ab-cdef-0123-456789abcdef'
        options.code_capsule_proxy = True
        options.code_capsule_protocol_guard = True
        options.code_ref_table = True
        options.code_global_arena = True
        options.code_const_arena = True
        adapted = apply_loader_adapters(options)
        require_migrated(options)
        output = self._run_loader(options)
        self.assertEqual([row['option'] for row in adapted], list(OPTIONS))
        self.assertIn('MCP38_CODEGRAPH_1', output)
        self.assertIn('unreachable loader guard', output)
        self.assertTrue(all(row.get('adapter') for row in adapted))


    def test_import_facade_and_module_registry_are_native_and_scoped(self):
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        from MCP_Armor_Src.backends.py38.loader import make_loader
        options=self._options()
        options.module_registry_protection=True
        adapted=apply_loader_adapters(options)
        require_migrated(options)
        self.assertTrue(options.import_facade_layer)
        self.assertIn('import_facade_layer',[row['option'] for row in adapted])
        self.assertIn('module_registry_protection',[row['option'] for row in adapted])
        source='import sys\nimport math\nMODULES_OBJECT=sys.modules\nMODULE_KEYS_AT_EXEC=set(sys.modules)\ndef value(): return int(math.sqrt(25))\nRESULT=value()\n'
        output=make_loader(compile(source,'<facade>','exec'),options)
        namespace={}
        original_modules=sys.modules
        exec(compile(output,'<facade-output>','exec'),namespace)
        self.assertEqual(namespace['RESULT'],5)
        self.assertIs(namespace['MODULES_OBJECT'],original_modules)
        self.assertIs(sys.modules,original_modules)
        self.assertEqual(len(namespace['MODULE_KEYS_AT_EXEC'].difference(set(sys.modules))),1)
        self.assertIn('.__dict__',output)
        self.assertIn('finally:',output)

    def test_payload_graph_split_reassembles_shuffled_fragments_with_decoys(self):
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        options=self._options()
        options.payload_graph_split=True
        options.payload_splits=5
        options.payload_graph_decoys=9
        adapted=apply_loader_adapters(options)
        require_migrated(options)
        self.assertIn('payload_graph_split',[row['option'] for row in adapted])
        self.assertEqual(options.payload_splits,5)
        output=self._run_loader(options)
        self.assertIn('MCP38_PAYLOAD_GRAPH_1',output)
        minimal=self._options();minimal.payload_graph_split=True;minimal.payload_splits=1
        apply_loader_adapters(minimal)
        self.assertEqual(minimal.payload_splits,2)

    def test_outer_decompiler_baits_are_cold_python38_code_objects_with_budget(self):
        from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
        from MCP_Armor_Src.backends.py38.migration import require_migrated
        from MCP_Armor_Src.backends.py38.loader import make_loader
        options=self._options()
        options.outer_decompiler_baits=2
        options.outer_decompiler_bait_budget=8192
        adapted=apply_loader_adapters(options)
        require_migrated(options)
        self.assertIn('outer_decompiler_baits',[row['option'] for row in adapted])
        source='def work(value):\n    return value+5\nRESULT=work(8)\n'
        output=make_loader(compile(source,'<outer-bait>','exec'),options)
        baseline=make_loader(compile(source,'<outer-base>','exec'),self._options())
        def code_count(code):
            return 1+sum(code_count(value) for value in code.co_consts if isinstance(value,types.CodeType))
        output_code=compile(output,'<outer-bait-loader>','exec')
        baseline_code=compile(baseline,'<outer-base-loader>','exec')
        self.assertGreaterEqual(code_count(output_code)-code_count(baseline_code),4)
        namespace={};exec(output_code,namespace)
        self.assertEqual(namespace['RESULT'],13)
        self.assertFalse(any('outer_bait' in name for name in namespace))
        tiny=self._options();tiny.outer_decompiler_baits=4;tiny.outer_decompiler_bait_budget=1
        tiny_code=compile(make_loader(compile(source,'<tiny-bait>','exec'),tiny),'<tiny-bait-loader>','exec')
        base_code=compile(baseline,'<outer-base-loader>','exec')
        self.assertEqual(code_count(tiny_code),code_count(base_code))

if __name__ == '__main__':
    unittest.main()
