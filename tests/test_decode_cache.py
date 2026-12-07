# -*- coding: utf-8 -*-
from __future__ import print_function
import os,sys,unittest
sys.path.insert(0,os.environ.get('MCPARMOR_TEST_ROOT',os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from MCP_Armor_Src.bytecode_obf.analysis_cache import decode_cache
from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.builder import decode_instructions


class DecodeCacheTests(unittest.TestCase):
    def test_cache_hit_does_not_share_mutable_instructions(self):
        data=b'\x64\x01\x00\x53'
        with decode_cache() as state:
            first=decode_instructions(data);first[0].argument=999
            second=decode_instructions(data)
            self.assertEqual(second[0].argument,1)
            self.assertEqual(state['hits'],1);self.assertEqual(state['misses'],1)
            changed=decode_instructions(b'\x64\x02\x00\x53')
            self.assertEqual(changed[0].argument,2)
            self.assertEqual(state['misses'],2)
        with decode_cache() as state:
            decode_instructions(data);self.assertEqual(state['hits'],0)

    def test_size_limit_and_malformed_not_cached(self):
        with decode_cache(max_entries=1,max_bytes=1024) as state:
            decode_instructions(b'\x64\x01\x00\x53')
            decode_instructions(b'\x64\x02\x00\x53')
            self.assertEqual(len(state['rows']),1)
            self.assertLessEqual(state['bytes'],1024)
            with self.assertRaises(ValueError):decode_instructions(b'\x64')
            self.assertNotIn(b'\x64',state['rows'])

    def test_disabled_equivalence(self):
        data=b'\x64\x01\x00\x53'
        def values(items):return [(i.offset,i.opcode,i.argument,i.raw) for i in items]
        with decode_cache(False) as state:
            first=decode_instructions(data);self.assertEqual(state['hits'],0)
        with decode_cache(True):second=decode_instructions(data)
        self.assertEqual(values(first),values(second))


if __name__=='__main__':unittest.main()
