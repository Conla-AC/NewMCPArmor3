# -*- coding: utf-8 -*-
from __future__ import print_function
import json
import os
import random
import sys
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
from MCP_Armor_Src.cli.parser import build_arg_parser
from MCP_Armor_Src.cli.config import collect_provided_options
from MCP_Armor_Src.pipeline.options import merge_options
from MCP_Armor_Src.pipeline.processor import process_single
HERE = os.path.dirname(os.path.abspath(__file__))
argv = [os.path.join(HERE, 'before.py'), '-o', os.path.join(HERE, 'after.py'),
        '--preset', 'none', '--ast-preset', 'furious', '--resource-profile', 'unlimited',
        '--no-bytecode-obf', '--no-opcode-replacement', '--opcode-runtime', 'std',
        '--header-mode', 'comment', '--no-static-check']
args = build_arg_parser().parse_args(argv)
args._provided_options = collect_provided_options(argv)
opts = merge_options(args)
random.seed(20261206)
print(process_single(args.input, args.output, args, opts))
with open(os.path.join(HERE, 'generation.json'), 'w') as stream:
    json.dump(dict(argv=argv, seed=20261206, ast_preset=opts.ast_preset,
                   advanced=opts.ast_advanced, bytecode=False, runtime='Python 2.7',
                   vm_ratio_requested=opts.source_vm_ratio), stream, indent=2)
