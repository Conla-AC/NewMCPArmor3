# -*- coding: utf-8 -*-
from __future__ import print_function
import copy
import hashlib
import os
import struct
import sys
import unittest
import zlib
import base64
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.opcodes.package import (make_document, validate_document, encode_package,
    decode_package, mapping_from_document, MAX_JSON, MAX_FILE, MAGIC)
from MCP_Armor_Src.opcodes.mapping import load_mcs_opcode_map, remap_code_bytes
from MCP_Armor_Src.opcodes.netease import std_to_netease
from MCP_Armor_Src.cli.parser import build_arg_parser
from MCP_Armor_Src.pipeline.options import merge_options


class OpcodePackageTests(unittest.TestCase):
    def test_roundtrip_and_frozen_py27_metadata(self):
        for runtime, count in [('mcs', 118), ('std', 119)]:
            doc = make_document(runtime)
            data = encode_package(doc, b'x' * 16)
            self.assertEqual(data[:5], b'OPMCP')
            self.assertEqual(decode_package(data), doc)
            self.assertEqual(len(doc['entries']), count)
            self.assertEqual(data, encode_package(doc, b'x' * 16))
        self.assertEqual(mapping_from_document(make_document('mcs')), std_to_netease(1))
        self.assertEqual(load_mcs_opcode_map(1), std_to_netease(1))
        self.assertNotIn('MCP_Armor_Src.netease.modmain_fuser', sys.modules)

    def test_reject_corruption_truncation_trailing_and_bombs(self):
        data = encode_package(make_document('mcs'), b'x' * 16)
        for bad in [b'BAD' + data[3:], data[:5] + b'\x02' + data[6:], data[:-5],
                    data[:26] + b'x' * 32 + data[58:], data + b'junk', b'x' * (MAX_FILE + 1),
                    data[:58] + base64.b64encode(zlib.compress(b'x' * (MAX_JSON + 1)))]:
            with self.assertRaises(ValueError): decode_package(bad)

    def test_reject_incomplete_duplicate_wrong_runtime_and_wrong_version(self):
        mutations = []
        doc = make_document(); doc['entries'].pop(); mutations.append(doc)
        doc = make_document(); doc['entries'][1]['target'] = doc['entries'][0]['target']; mutations.append(doc)
        doc = make_document(); doc['entries'][0]['standard'] = True; mutations.append(doc)
        doc = make_document(); doc['python'] = '3.13'; mutations.append(doc)
        doc = make_document(); doc['entries'][0]['has_argument'] = not doc['entries'][0]['has_argument']; mutations.append(doc)
        doc = make_document('std'); doc['entries'][0]['target'] ^= 1; mutations.append(doc)
        for doc in mutations:
            with self.assertRaises(ValueError): validate_document(doc)
        with self.assertRaises(ValueError): mapping_from_document(make_document(), 'std')

    def test_remap_preserves_operand_bytes(self):
        # LOAD_CONST 0x1234, NOP, RETURN_VALUE. MCS NOP is >= HAVE_ARGUMENT;
        # operand length comes from the standard opcode, never target number.
        raw = b'\x64\x34\x12\x09\x53'
        mapped = remap_code_bytes(raw, std_to_netease(1))
        expected = bytearray([93, 0x34, 0x12, 90, 59])
        self.assertEqual(bytearray(mapped), expected)

    def test_defaults_and_explicit_optout(self):
        args = build_arg_parser().parse_args([])
        opts = merge_options(args)
        self.assertTrue(opts.opcode_replacement)
        self.assertEqual(opts.opcode_runtime, 'mcs')
        self.assertEqual(opts.loader_mode, 'netease-func')
        args = build_arg_parser().parse_args(['--no-opcode-replacement'])
        opts = merge_options(args)
        self.assertFalse(opts.opcode_replacement)
        args = build_arg_parser().parse_args(['--opcode-runtime', 'std', '--loader-mode', 'cpickle'])
        opts = merge_options(args)
        self.assertEqual(opts.loader_mode, 'function')
        self.assertFalse(opts.opcode_replacement)


class Py38OpcodePackageTests(unittest.TestCase):
    def test_py38_table_package_is_versioned_and_does_not_use_host_opcode(self):
        from MCP_Armor_Src.core import py38_opcode
        doc=make_document('std','3.8')
        self.assertEqual(doc['python'],'3.8')
        self.assertEqual(doc['version'],2)
        self.assertEqual(len(doc['entries']),len(py38_opcode.opmap))
        self.assertEqual(doc,decode_package(encode_package(doc,b'y'*16)))
        # Opcode substitutions are stored form only; native ABI remains STD.
        for row in doc['entries']:row['target']=(row['standard']+17)%256
        mapping=mapping_from_document(doc,'std')
        self.assertEqual(len(mapping),len(py38_opcode.opmap))
        self.assertEqual(mapping[py38_opcode.opmap['EXTENDED_ARG']],(144+17)%256)
        doc['entries'][0]['has_argument']=not doc['entries'][0]['has_argument']
        with self.assertRaises(ValueError):validate_document(doc)
    def test_py38_rejects_netease_map_and_incomplete_wordcode(self):
        with self.assertRaises(ValueError):make_document('mcs','3.8')
        doc=make_document('std','3.8');doc['entries'].pop()
        with self.assertRaises(ValueError):validate_document(doc)

    def test_target_option_rejects_mixed_python_package(self):
        import tempfile
        from MCP_Armor_Src.opcodes.package import write_package
        fd,path=tempfile.mkstemp(suffix='.opmcp');os.close(fd);os.unlink(path)
        try:
            write_package(path,make_document('std','3.8'))
            options=merge_options(build_arg_parser().parse_args(['--target-python','3.8.x','--opcode-file',path]))
            self.assertEqual(options.opcode_document['python'],'3.8')
            with self.assertRaises(ValueError):merge_options(build_arg_parser().parse_args(['--target-python','2.7.18','--opcode-runtime','std','--opcode-file',path]))
        finally:
            if os.path.exists(path):os.unlink(path)

if __name__ == '__main__': unittest.main()
