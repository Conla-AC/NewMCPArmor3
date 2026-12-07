# -*- coding: utf-8 -*-
from __future__ import print_function
import importlib
import os
import pkgutil
import sys
import unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class BytecodeLayoutTests(unittest.TestCase):
    def test_all_bytecode_modules_import(self):
        import MCP_Armor_Src.bytecode_obf as package
        modules = list(pkgutil.walk_packages(package.__path__, package.__name__ + '.'))
        self.assertGreater(len(modules), 25)
        for info in modules:
            name = info[1]
            self.assertIsNotNone(importlib.import_module(name))

    def test_canonical_locations(self):
        from MCP_Armor_Src.bytecode_obf.CodeTransfer.code_objects import obfuscate_code_with_options
        from MCP_Armor_Src.bytecode_obf.InstructionTransfer.instructions import read_oparg
        from MCP_Armor_Src.bytecode_obf.DecoyTransfer.decoys import make_fake_code_object
        from MCP_Armor_Src.bytecode_obf.FlowTransfer.bytecode_flow.validator import validate_code_object_layout
        for symbol, part in [(obfuscate_code_with_options, '.CodeTransfer.'),
                             (read_oparg, '.InstructionTransfer.'),
                             (make_fake_code_object, '.DecoyTransfer.'),
                             (validate_code_object_layout, '.FlowTransfer.')]:
            self.assertIn(part, symbol.__module__)


if __name__ == '__main__': unittest.main()
