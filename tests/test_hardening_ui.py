# -*- coding: utf-8 -*-
import os,sys,unittest,tempfile
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@unittest.skipIf(sys.version_info[0]<3,'UI host only')
class HardeningUITests(unittest.TestCase):
    def test_roundtrip_customization_and_disable(self):
        from MCP_Armor_Easy_UI.app import EasyApp
        from MCP_Armor_Easy_UI.settings_state import default_settings,default_other,apply_bytecode_preset,apply_ast_preset
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.cli.config import apply_config,read_config_file
        from MCP_Armor_Src.pipeline.options import merge_options
        class Box:
            def __init__(self,v):self.value=v
            def get(self):return self.value
        class Fixture:pass
        app=Fixture();app.settings=apply_ast_preset(apply_bytecode_preset(default_settings(),'furious'),'furious')
        app.other=default_other();app.scope='folder';app.target_mode='native';app.volume_level='strong'
        app.input_path=Box('input');app.output_path=Box('output');app.python27_path=Box('')
        app.settings.update(vm_dispatch='bucket',vm_opcode_file='custom.vmmcp',vm_report_file='audit.json',vm_register_banks=False)
        app.settings['bc_extra_emoji']=u'custom; \U0001f680'
        app.settings['bc_watermark_text']='BrandX'
        app.settings['bc_interval']=3
        app.settings['bc_signature_decoys']=True
        app.settings['bc_signature_decoy_limit']=3
        app.settings['bc_metadata_anonymization']=True
        for key in ('synthesis','value_shares','dependency_weave','region_grammar','selection_audit'):
            app.settings['bc_'+key]=True
        app.settings['bc_ir_candidates']=24
        for active in (True,False):
            if not active:app.other['no_bytecode_obf']=True;app.settings['ast_level']='off'
            yaml=EasyApp._build_config(app)
            fd,path=tempfile.mkstemp(suffix='.yml')
            try:
                with os.fdopen(fd,'w',encoding='utf8') as f:f.write(yaml)
                args=build_arg_parser().parse_args([]);args._provided_options=set()
                opts=merge_options(apply_config(args,read_config_file(path)))
            finally:os.unlink(path)
            self.assertEqual(opts.source_vm_profile['dispatch'],'bucket')
            self.assertEqual(opts.source_vm_profile['opcode_file'],'custom.vmmcp')
            self.assertEqual(opts.source_vm_profile['report_file'],'audit.json')
            self.assertFalse(opts.source_vm_profile['register_banks'])
            for key in ('runtime_state','instruction_schedule','call_bridges','region_routes'):
                self.assertEqual(opts.bytecode_hardening[key],active)
            self.assertEqual(opts.bytecode_hardening['poison'],active)
            self.assertEqual(opts.bytecode_hardening['invalid'],active)
            self.assertEqual(opts.source_vm,active)
            self.assertEqual(opts.bytecode_hardening['extra_emoji'],['custom',u'\U0001f680'])
            self.assertEqual(opts.bytecode_hardening['watermark_text'],'BrandX')
            self.assertEqual(opts.bytecode_hardening['interval'],3)
            self.assertEqual(opts.bytecode_hardening['signature_decoys'],active)
            self.assertEqual(opts.bytecode_hardening['signature_decoy_limit'],3)
            self.assertEqual(opts.bytecode_hardening['metadata_anonymization'],active)
            for key in ('synthesis','value_shares','dependency_weave','region_grammar','selection_audit'):
                self.assertEqual(opts.bytecode_hardening[key],active)
            self.assertEqual(opts.bytecode_hardening['ir_candidates'],24)


if __name__=='__main__':unittest.main()
