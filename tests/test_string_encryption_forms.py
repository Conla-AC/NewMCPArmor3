# -*- coding: utf-8 -*-
from __future__ import print_function
import ast,os,random,sys,types,unittest
sys.path.insert(0,os.path.abspath(os.environ.get('MCPARMOR_TEST_ROOT',os.path.join(os.path.dirname(__file__),'..'))))
from MCP_Armor_Src.ast_obf.pipeline import build_source_tree
from MCP_Armor_Src.ast_obf.emitter import render_source_tree

SOURCE='''"module doc"
trace=[]
def value(x):
    trace.append(x)
    return x
assigned="single assignment secret"
short="%s" % value("ok")
precision="%.2f" % value(3.14159)
mapping="%(label)s:%(n).2f" % {"label":"item","n":2.5}
formatted="{0}:{amount:.2f}".format(value("price"),amount=value(9.125))
short_format="{}".format(value(7))
unicode_text=u"中文:{:.2f}".format(2.5)
RESULT=(assigned,short,precision,mapping,formatted,short_format,unicode_text)
'''

@unittest.skipUnless(sys.version_info[:2]==(2,7),'target source pipeline')
class StringEncryptionForms(unittest.TestCase):
    def test_registration_path_variable_keeps_literal_origin(self):
        source='CLS="external.engine.Screen"\ndef register(api):\n    api.RegisterUI("ns","key",CLS,"base.screen")\n'
        tree=build_source_tree(source,source_string_xor=True,source_string_split=True,
                              source_constant_pool=True,ast_advanced={'string_table':True})
        self.assertTrue(any(isinstance(n,ast.Str) and n.s=='external.engine.Screen' for n in ast.walk(tree)))
    def test_module_level_hash_lambdas_are_not_public_signatures(self):
        source='value="hello-world"\nRESULT=value=="hello-world"\n'
        tree=build_source_tree(source,source_string_hash_compare=True,
                              source_string_hash_inline=True,
                              source_string_hash_inline_obfuscate=True,
                              source_string_hash_inline_variants=True)
        ns={};eval(compile(render_source_tree(tree),'<hash-module>','exec'),ns)
        self.assertTrue(ns['RESULT'])
    def test_formats_assignment_and_cross_keys(self):
        expected={};eval(compile(SOURCE,'<before>','exec'),expected)
        for cross in (False,True):
            for mode in ('random','number','text'):
                random.seed(74)
                tree=build_source_tree(SOURCE,source_string_xor=True,source_string_xor_mode=mode,
                    ast_advanced={'string_table':True,'string_cross_key':cross})
                output=render_source_tree(tree)
                self.assertNotIn('single assignment secret',output)
                for text in ('%s','%.2f','%(label)s:%(n).2f','{}','{0}:{amount:.2f}'):
                    self.assertFalse(any(isinstance(n,ast.Str) and n.s==text for n in ast.walk(tree)),repr(text))
                actual={};eval(compile(output,'<after>','exec'),actual)
                self.assertEqual(actual['RESULT'],expected['RESULT'])
                self.assertEqual(actual['trace'],expected['trace'])
                self.assertEqual(actual['__doc__'],'module doc')
                table=next(n for n in tree.body if getattr(n,'_mcp_cipher_string_table',False))
                self.assertEqual(any(len(row.elts)==7 for row in table.value.elts),cross)
    def test_cross_key_single_entry_and_limit(self):
        for source in ('RESULT="one literal"\n','RESULT="repeat literal","repeat literal"\n'):
            tree=build_source_tree(source,source_string_xor=True,source_string_xor_limit=1,
                                  ast_advanced={'string_cross_key':True})
            ns={};eval(compile(render_source_tree(tree),'<one>','exec'),ns)
            self.assertIn('RESULT',ns)

    def test_chacha_cross_keys_use_native_parameter_model(self):
        from MCP_Armor_Src.utils.chacha import chacha_crypt
        model=types.ModuleType('_chacha')
        model.create=lambda owner,level,key:(level,key)
        model.get_encrypted_text=lambda h,data,length:chacha_crypt(data,h[1],b'\x00\x00\x00\x00163 NetEase\n',h[0])
        model.destroy=lambda h:None
        old=sys.modules.get('_chacha');sys.modules['_chacha']=model
        try:
            expected={};eval(compile(SOURCE,'<before>','exec'),expected)
            tree=build_source_tree(SOURCE,source_string_xor=True,source_string_xor_mode='chacha',
                                  ast_advanced={'string_cross_key':True})
            actual={};eval(compile(render_source_tree(tree),'<native-model>','exec'),actual)
            self.assertEqual(actual['RESULT'],expected['RESULT'])
            self.assertEqual(actual['trace'],expected['trace'])
        finally:
            if old is None:sys.modules.pop('_chacha',None)
            else:sys.modules['_chacha']=old

class StringCrossKeyConfig(unittest.TestCase):
    def test_cli_yaml_and_optout(self):
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.cli.config import apply_config,collect_provided_options
        from MCP_Armor_Src.pipeline.options import merge_options
        parser=build_arg_parser()
        args=parser.parse_args([]);args._provided_options=set()
        args=apply_config(args,{'source':{'string_cross_key':True,'string_xor':True}})
        self.assertTrue(merge_options(args).ast_advanced['string_cross_key'])
        args=parser.parse_args(['--no-source-string-cross-key'])
        args._provided_options=collect_provided_options(['--no-source-string-cross-key'])
        args=apply_config(args,{'source':{'string_cross_key':True}})
        self.assertFalse(merge_options(args).ast_advanced['string_cross_key'])
        if sys.version_info[0]>=3:
            from MCP_Armor_Easy_UI.settings_state import AST_CHECKS,default_settings
            self.assertIn('string_cross_key',[row[0] for row in AST_CHECKS])
            self.assertFalse(default_settings()['string_cross_key'])

if __name__=='__main__':unittest.main()
