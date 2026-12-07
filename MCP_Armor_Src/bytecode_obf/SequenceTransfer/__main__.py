# -*- coding: utf-8 -*-
"""Compile (never execute) trusted Python 2 source and emit simplifier audit."""
from __future__ import print_function
import argparse,json,sys,types
from MCP_Armor_Src.bytecode_obf.SequenceTransfer.audit import simplify_audit


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source');parser.add_argument('--output')
    args=parser.parse_args()
    if sys.version_info[:2]!=(2,7):parser.error('use CPython 2.7; this tool does not reinterpret host bytecode')
    with open(args.source,'rb') as stream:source=stream.read()
    code=compile(source,args.source,'exec')
    reports=[]
    def visit(co,path):
        report=simplify_audit(co.co_code,co.co_consts)
        report.update(name=co.co_name,path=path)
        reports.append(report)
        for index,value in enumerate(co.co_consts):
            if isinstance(value,types.CodeType):visit(value,path+[index])
    visit(code,[])
    text=json.dumps(reports,ensure_ascii=True,indent=2)
    if args.output:
        with open(args.output,'wb') as stream:stream.write(text.encode('utf8'))
    else:print(text)


if __name__=='__main__':main()
