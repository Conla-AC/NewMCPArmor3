# -*- coding: utf-8 -*-
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0,ROOT)
from MCP_Armor_Src.loaders.netease_guard import find_behavior_pack_uuid
from MCP_Armor_Src.backends.py38.loader_adapters import apply_loader_adapters
from MCP_Armor_Src.backends.py38.migration import require_migrated
from MCP_Armor_Src.backends.py38.loader import make_loader
from MCP_Armor_Src.cli.parser import build_arg_parser
from MCP_Armor_Src.pipeline.options import merge_options

@unittest.skipUnless(sys.version_info[:2] == (3,8), 'actual CPython 3.8 only')
class Py38ManifestUuidTests(unittest.TestCase):
    def _probe(self, prefix):
        folder=tempfile.mkdtemp(prefix='mcp38_manifest_')
        try:
            path=os.path.join(folder,'manifest.json')
            payload=json.dumps({'header':{'uuid':'01234567-89ab-cdef-0123-456789abcdef'}}).encode('utf-8')
            with open(path,'wb') as stream:
                stream.write(prefix+payload)
            return find_behavior_pack_uuid(os.path.join(folder,'main.py'))
        finally:
            shutil.rmtree(folder)

    def test_manifest_uuid_is_found_without_bom(self):
        value,path=self._probe(b'')
        self.assertEqual(value,'01234567-89ab-cdef-0123-456789abcdef')
        self.assertTrue(path.endswith('manifest.json'))

    def test_manifest_uuid_is_found_with_utf8_bom(self):
        value,path=self._probe(b'\xef\xbb\xbf')
        self.assertEqual(value,'01234567-89ab-cdef-0123-456789abcdef')
        self.assertTrue(path.endswith('manifest.json'))

    def _options(self, anti_debug=False, experimental=False):
        options=merge_options(build_arg_parser().parse_args([
            '--target-python','3.8.x','--preset','none','--bytecode-preset','none']))
        from MCP_Armor_Src.backends.py38.migration import PENDING_OPTIONS
        for name in PENDING_OPTIONS:
            if hasattr(options,name):
                setattr(options,name,0)
        options.anti_debug=bool(anti_debug)
        options.experimental_anti_debug=bool(experimental)
        options.anti_debug_manifest_uuid='01234567-89ab-cdef-0123-456789abcdef' if anti_debug else None
        apply_loader_adapters(options)
        require_migrated(options)
        return options

    def test_native_loader_anti_debug_runs_and_binds_manifest_uuid(self):
        folder=tempfile.mkdtemp(prefix='mcp38_guard_')
        old_trace=sys.gettrace()
        try:
            manifest=os.path.join(folder,'manifest.json')
            output=os.path.join(folder,'generated.py')
            with open(manifest,'w') as stream:
                json.dump({'header':{'uuid':'01234567-89ab-cdef-0123-456789abcdef'}},stream)
            source='VALUE = 13; print(VALUE)'
            generated=make_loader(compile(source,'<probe>','exec'),self._options(True))
            code=compile(generated,output,'exec')
            namespace={'__file__':output}
            exec(code,namespace)
            self.assertEqual(namespace['VALUE'],13)
            self.assertIn('01234567-89ab-cdef-0123-456789abcdef',generated)
            self.assertIn('compare_digest',generated)
            real_import=__import__
            real_base64=real_import('base64')
            class MutatedBase64(object):
                def __getattr__(self,name):
                    return getattr(real_base64,name)
                def b64decode(self,value,*args,**kwargs):
                    data=real_base64.b64decode(value,*args,**kwargs)
                    return bytes((data[0]^1,))+data[1:]
            def changed_import(name,*args,**kwargs):
                if name=='base64':
                    return MutatedBase64()
                return real_import(name,*args,**kwargs)
            with self.assertRaises(RuntimeError):
                exec(code,{'__file__':output,'__import__':changed_import})
            with open(manifest,'w') as stream:
                json.dump({'header':{'uuid':'ffffffff-ffff-ffff-ffff-ffffffffffff'}},stream)
            with self.assertRaises(RuntimeError):
                exec(code,{'__file__':output})
            sys.settrace(lambda *args: None)
            try:
                with open(manifest,'w') as stream:
                    json.dump({'header':{'uuid':'01234567-89ab-cdef-0123-456789abcdef'}},stream)
                with self.assertRaises(RuntimeError):
                    exec(code,{'__file__':output})
            finally:
                sys.settrace(old_trace)
        finally:
            sys.settrace(old_trace)
            shutil.rmtree(folder)

if __name__=='__main__':
    unittest.main(verbosity=2)
