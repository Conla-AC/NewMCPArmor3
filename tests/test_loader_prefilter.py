# -*- coding: utf-8 -*-
from __future__ import print_function
import os,sys,unittest
sys.path.insert(0,os.environ.get('MCPARMOR_TEST_ROOT',os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) )
from MCP_Armor_Src.utils import encoding


class LoaderPrefilterTests(unittest.TestCase):
    def test_no_candidate_does_not_tokenize(self):
        original=encoding.tokenize.generate_tokens
        calls=[]
        def capture(*args):calls.append(1);return original(*args)
        encoding.tokenize.generate_tokens=capture
        try:
            source='payload = "'+('YWJjZGVm'*10000)+'"\n'
            self.assertEqual(encoding.obfuscate_reserved_generated_identifiers(source),source)
            self.assertEqual(calls,[])
        finally:encoding.tokenize.generate_tokens=original

    def test_real_name_still_changes_but_strings_and_comments_do_not(self):
        source='_mcp_helper = 3\nresult = _mcp_helper\ntext = "_mcp_helper"\n# _mcp_helper\n'
        out=encoding.obfuscate_reserved_generated_identifiers(source)
        self.assertNotEqual(out,source)
        self.assertIn('"_mcp_helper"',out)
        self.assertIn('# _mcp_helper',out)
        namespace={};eval(compile(out,'<test>','exec'),namespace)
        self.assertEqual(namespace['result'],3)
        self.assertEqual(namespace['text'],'_mcp_helper')


if __name__=='__main__':unittest.main()
