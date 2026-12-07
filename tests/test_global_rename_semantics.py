import ast
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

from MCP_Armor_Src.ast_obf.RenameTransfer.global_rename import (
    apply_global_rename,
    build_global_rename_project,
)


class RenameSemantics(unittest.TestCase):
    def test_module_object_and_input_modes(self):
        provider = '''
mode = []
def enable_input(): mode.append(True)
def disable_input(): mode.append(False)
def ordinary_export(): return 17
class Box:
    def sqrt(self): return 23
    def ordinary_export(self): return 31
'''
        consumer = '''
import fixture_api as Api
from fixture_api import Box
import math as external
def shadow(Api):
    return (lambda: Api.ordinary_export())()
def local_import():
    import fixture_api as external
    return external.ordinary_export()
def switch(opened):
    for fname in (('enable_input',) if opened else ('disable_input',)):
        getattr(Api, fname)()
switch(True)
switch(False)
result = (external.sqrt(16), Box().sqrt(), Api.ordinary_export(),
          shadow(Api=Box()), local_import(), Api.mode)
'''
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sources = [('fixture_api', provider), ('fixture_gui', consumer)]
            for name, source in sources:
                (root / (name + '.py')).write_text(source)
            project = build_global_rename_project(tmp)
            self.assertIn('sqrt', project.member_map)
            self.assertIn('ordinary_export', project.member_map)
            exports = project.globals_for('fixture_api')
            self.assertIn('ordinary_export', exports)
            self.assertNotIn('enable_input', exports)
            self.assertNotIn('disable_input', exports)
            with patch.dict(sys.modules):
                for name, source in sources:
                    path = str(root / (name + '.py'))
                    tree = apply_global_rename(ast.parse(source), project.plan_for(path))
                    module = sys.modules[name] = types.ModuleType(name)
                    exec(compile(tree, path, 'exec'), module.__dict__)
                result = project.globals_for('fixture_gui').get('result', 'result')
                self.assertEqual(getattr(module, result), (4, 23, 17, 31, 17, [True, False]))
