# -*- coding: utf-8 -*-
"""Native-tail regression from nornwave's encrypted Module('time') failure."""
from __future__ import print_function
import os,sys,unittest,types,random,ast
sys.path.insert(0,os.environ.get('MCPARMOR_TEST_ROOT',os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) )
from MCP_Armor_Src.utils.chacha import chacha8,chacha_crypt,WQSWORD_CHACHA_TAIL

NATIVE_TAIL=b'\x00\x00\x00\x00163 NetEase\n'


class NativeChaChaTailTests(unittest.TestCase):
    def test_tail_contains_actual_bytes_not_escape_text(self):
        tail=WQSWORD_CHACHA_TAIL
        if not isinstance(tail,bytes):tail=tail.encode('latin1')
        self.assertEqual(tail,NATIVE_TAIL)
        self.assertEqual(len(tail),16)

    def test_native_parameter_known_answer_and_block_boundary(self):
        key=bytes(bytearray(range(32))) if sys.version_info[0]>2 else ''.join(chr(i) for i in range(32))
        raw=bytes(bytearray(range(130))) if sys.version_info[0]>2 else ''.join(chr(i) for i in range(130))
        import binascii
        self.assertEqual(binascii.hexlify(chacha8(b'time',key)),b'4ac945c3')
        expected=b'3ea12aa5a4aeaa367cc34ddac52ea678f10f8cbc08851c024d69545c1beb91b4b38d4dbebe2f529872b2f8f99323ebee39c11c08dde13edd44e4e635cc70f47671cc35481d29fc3d887f305fe9540254e8a92aee875b543f45ae925e65a35e3df121c6aa456a17bc683d58f05e50cd21af975804d25c5a16b8b4c8358f450a27bc0b'
        self.assertEqual(binascii.hexlify(chacha8(raw,key)),expected)

    @unittest.skipUnless(sys.version_info[:2]==(2,7),'Python 2 source transformation')
    def test_generated_module_arguments_match_native_parameter_decoder(self):
        from MCP_Armor_Src.ast_obf.pipeline import build_source_tree
        from MCP_Armor_Src.ast_obf.emitter import render_source_tree
        module=types.ModuleType('_chacha')
        module.create=lambda owner,level,key:(level,key)
        module.get_encrypted_text=lambda handle,data,length:chacha_crypt(data,handle[1],NATIVE_TAIL,handle[0])
        module.destroy=lambda handle:None
        old=sys.modules.get('_chacha');sys.modules['_chacha']=module
        source="calls=[]\ndef Module(name):\n    calls.append(name)\nModule('time')\nModule('_game_ruler')\nModule('mod.common.eventUtil')\nMESSAGE=u'\\u4e2d\\u6587 message'\n"
        try:
            for table in (False,True):
                random.seed(710)
                tree=build_source_tree(source,source_string_xor=True,source_string_xor_mode='chacha',
                     source_string_xor_min_length=4,source_string_split=True,
                     ast_advanced={'string_table':table,'semantic_replace':True})
                output=render_source_tree(tree);namespace={}
                eval(compile(output,'<native-string-test>','exec'),namespace)
                self.assertEqual(namespace['calls'],['time','_game_ruler','mod.common.eventUtil'])
                self.assertEqual(namespace['MESSAGE'],u'\u4e2d\u6587 message')
        finally:
            if old is None:sys.modules.pop('_chacha',None)
            else:sys.modules['_chacha']=old


if __name__=='__main__':unittest.main()
