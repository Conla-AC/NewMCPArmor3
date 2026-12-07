# -*- coding: utf-8 -*-
import os
import sys
import tempfile
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@unittest.skipIf(sys.version_info[0] < 3, 'Easy UI is a Python 3 host')
class EasyPresetTests(unittest.TestCase):
    def test_actual_easy_config_roundtrip_and_ast_off(self):
        from MCP_Armor_Easy_UI.app import EasyApp
        from MCP_Armor_Easy_UI.settings_state import default_settings, default_other, apply_ast_preset
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.cli.config import read_config_file, apply_config
        from MCP_Armor_Src.pipeline.options import merge_options
        class Value:
            def __init__(self, value): self.value = value
            def get(self): return self.value
        class Fixture: pass
        app = Fixture()
        app.settings = apply_ast_preset(default_settings(), 'furious')
        app.other = default_other()
        app.scope = 'folder'; app.target_mode = 'native'; app.volume_level = 'strong'
        app.input_path = Value('input'); app.output_path = Value('output')
        app.python27_path = Value('')
        for enabled in (True, False):
            if not enabled: app.settings['ast_level'] = 'off'
            yaml = EasyApp._build_config(app)
            fd, path = tempfile.mkstemp(suffix='.yml')
            try:
                with os.fdopen(fd, 'w') as stream: stream.write(yaml)
                args = build_arg_parser().parse_args([]); args._provided_options = set()
                args = apply_config(args, read_config_file(path))
                opts = merge_options(args)
            finally:
                os.unlink(path)
            self.assertEqual(opts.ast_advanced['semantic_replace'], enabled)
            self.assertEqual(opts.ast_advanced['dead_code'], enabled)
            self.assertEqual(opts.source_vm_extension, enabled)
            if enabled:
                self.assertEqual(opts.ast_advanced['dead_code_budget'], 8192)
                self.assertEqual(opts.source_vm_ratio, 85)
                self.assertEqual(opts.ast_preset, 'furious')
            else:
                self.assertEqual(opts.ast_preset, 'none')


if __name__ == '__main__': unittest.main()
