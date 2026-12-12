# -*- coding: utf-8 -*-
from __future__ import print_function
import argparse
import json
import os
from MCP_Armor_Src.opcodes.package import load_package, make_document, write_package


def main():
    parser = argparse.ArgumentParser(description='OPMCP data package utility')
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--export-dir')
    group.add_argument('--inspect')
    parser.add_argument('--python',dest='python_version',
                        choices=['2.7','3.8','3.11','3.12','3.13'],
                        default='2.7')
    args = parser.parse_args()
    if args.inspect:
        document = load_package(args.inspect)
        print(json.dumps(dict(map_id=document['map_id'], runtime=document['runtime'],
                              python=document['python'], entries=len(document['entries'])), sort_keys=True))
    else:
        root = os.path.abspath(args.export_dir)
        if not os.path.isdir(root): os.makedirs(root)
        if args.python_version == '3.8':
            choices=[('std','cpython38_std.opmcp')]
        elif args.python_version in ('3.11','3.12','3.13'):
            choices=[('std','cpython%s_std.opmcp' %
                      args.python_version.replace('.',''))]
        else:
            choices=[('mcs','netease_py27_v1.opmcp'),
                     ('std','cpython27_std.opmcp')]
        for runtime,name in choices:
            path = os.path.join(root, name)
            write_package(path, make_document(runtime,args.python_version))
            print(path)


if __name__ == '__main__': main()
