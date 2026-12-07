# -*- coding: utf-8 -*-
import os,sys,unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
class TargetVersionTests(unittest.TestCase):
    def options(self,argv):
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.cli.config import collect_provided_options
        from MCP_Armor_Src.pipeline.options import merge_options
        args=build_arg_parser().parse_args(argv);args._provided_options=collect_provided_options(argv)
        return merge_options(args)
    def test_default_and_py38_selection(self):
        self.assertEqual(self.options([]).target_python,'2.7.18')
        selected=self.options(['--target-python','3.8.x','--no-bytecode-obf'])
        self.assertEqual(selected.target_python,'3.8.x')
        self.assertEqual(selected.opcode_runtime,'std')
    def test_explicit_mcs_is_rejected_on_py38(self):
        with self.assertRaises(ValueError):self.options(['--target-python','3.8.x','--opcode-runtime','mcs'])
    def test_config_explicit_cli_precedence(self):
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.cli.config import apply_config,collect_provided_options
        from MCP_Armor_Src.pipeline.options import merge_options
        argv=['--target-python','2.7.18']
        args=build_arg_parser().parse_args(argv);args._provided_options=collect_provided_options(argv)
        options=merge_options(apply_config(args,{'runtime':{'target_python':'3.8.x','python38':'custom.exe'}}))
        self.assertEqual(options.target_python,'2.7.18')
        self.assertEqual(options.python38,'custom.exe')
        rotation_args=build_arg_parser().parse_args([])
        rotation_args._provided_options=set()
        rotation=merge_options(apply_config(rotation_args,{'bytecode_strategy_rotation':True}))
        self.assertTrue(rotation.bytecode_strategy_rotation)
        argv=['--no-bytecode-strategy-rotation']
        rotation_args=build_arg_parser().parse_args(argv)
        rotation_args._provided_options=collect_provided_options(argv)
        rotation=merge_options(apply_config(rotation_args,{'bytecode_strategy_rotation':True}))
        self.assertFalse(rotation.bytecode_strategy_rotation)
    def test_worker_environment_is_not_a_version_bypass(self):
        from MCP_Armor_Src.compat.target_backend import target_worker_required
        class Options:target_python='3.8.x'
        saved=os.environ.get('MCPARMOR_PY27_WORKER');os.environ['MCPARMOR_PY27_WORKER']='1'
        try:self.assertEqual(target_worker_required(Options()),sys.version_info[:2]!=(3,8))
        finally:
            if saved is None:os.environ.pop('MCPARMOR_PY27_WORKER',None)
            else:os.environ['MCPARMOR_PY27_WORKER']=saved
@unittest.skipIf(sys.version_info[0]<3,'Easy UI host only')
class TargetUITests(unittest.TestCase):
    def test_qlearn_inserts_target_selection_in_order(self):
        from MCP_Armor_Easy_UI.app import EasyApp
        class Fixture:
            _qlearn_active=True
            def _set_status(self,text):pass
            def open_input(self,done,cancel):events.append('input');done()
            def open_target_python(self,done,cancel):events.append('target_python');done()
            def open_setting(self,done,cancel):events.append('setting');done()
            def open_loader(self,done,cancel):events.append('loader');done()
            def open_other(self,done,cancel):events.append('other');done()
            def open_obf(self,**kw):events.append('obf')
            def _qlearn_cancel(self):raise AssertionError('unexpected cancel')
            def _qlearn_finish(self,code):pass
            def _qlearn_advance(self,step):EasyApp._qlearn_advance(self,step)
        events=[];Fixture()._qlearn_advance('input')
        self.assertEqual(events,['input','target_python','setting','loader','other','obf'])
    def test_qlearn_prompt_names_target_python_step(self):
        from unittest import mock
        from MCP_Armor_Easy_UI.app import EasyApp
        class Fixture:
            language='English'
            def open_qlearn(self):pass
        with mock.patch('MCP_Armor_Easy_UI.app.messagebox.askyesno',return_value=False) as prompt:
            EasyApp._prompt_qlearn(Fixture())
        self.assertIn('Target Python',prompt.call_args[0][1])
    def test_ui_config_snapshot_preserves_target_and_interpreter(self):
        import tempfile
        from MCP_Armor_Easy_UI.app import EasyApp,_config_snapshot_payload
        from MCP_Armor_Easy_UI.settings_state import default_settings,default_other
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.cli.config import read_config_file,apply_config
        from MCP_Armor_Src.pipeline.options import merge_options
        class Box:
            def get(self):return ''
        class Fixture:pass
        app=Fixture();app.settings=default_settings();app.other=default_other()
        self.assertEqual(app.other['target_python'],'2.7.18')
        app.other.update(target_python='3.8.x',python38='C:/Python38/python.exe')
        app.settings['bc_strategy_rotation']=True
        app.scope='file';app.target_mode='netease';app.volume_level='balanced'
        app.input_path=app.output_path=app.python27_path=Box()
        text=EasyApp._build_config(app);fd,path=tempfile.mkstemp(suffix='.yml')
        try:
            with os.fdopen(fd,'w',encoding='utf8') as stream:stream.write(text)
            args=build_arg_parser().parse_args([]);args._provided_options=set()
            result=merge_options(apply_config(args,read_config_file(path)))
        finally:os.unlink(path)
        self.assertEqual(result.target_python,'3.8.x')
        self.assertEqual(result.python38,'C:/Python38/python.exe')
        self.assertEqual(result.opcode_runtime,'std')
        self.assertTrue(result.bytecode_hardening['strategy_rotation'])
        snapshot=_config_snapshot_payload('','','file','English','balanced','native','',app.settings,app.other)
        self.assertEqual(snapshot['other']['target_python'],'3.8.x')

if __name__=='__main__':unittest.main()
