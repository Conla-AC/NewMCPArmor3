# -*- coding: utf-8 -*-
from __future__ import print_function
import os,sys,unittest
sys.path.insert(0,os.environ.get('MCPARMOR_TEST_ROOT',os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) )
from MCP_Armor_Src.utils import encoding


class LoaderPrefilterTests(unittest.TestCase):
    def test_identifier_groups_and_bounds(self):
        for group, prefix in [('module', 'II'), ('symbol', 'Il'), ('local', 'lI'), ('generated', 'll')]:
            self.assertEqual(encoding.unique_ident(group, 0), prefix + 'I' * 30)
            self.assertEqual(encoding.unique_ident(group, 1), prefix + 'I' * 29 + 'l')
            self.assertEqual(encoding.unique_ident(group, (1 << 30) - 1), prefix + 'l' * 30)
            for invalid in (-1, 1 << 30):
                with self.assertRaises(ValueError):
                    encoding.unique_ident(group, invalid)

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
        binding = out.split(' = ', 1)[0]
        self.assertEqual(len(binding), 32)
        self.assertTrue(binding.startswith('ll'))
        self.assertFalse(set(binding) - set('Il'))
        self.assertIn('"_mcp_helper"',out)
        self.assertIn('# _mcp_helper',out)
        namespace={};eval(compile(out,'<test>','exec'),namespace)
        self.assertEqual(namespace['result'],3)
        self.assertEqual(namespace['text'],'_mcp_helper')


if __name__=='__main__':unittest.main()
