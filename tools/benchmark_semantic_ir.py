# -*- coding: utf-8 -*-
"""Native-target benchmark; run separately with CPython 2.7.18 and 3.8.x."""
from __future__ import print_function
import argparse
import json
import os
import sys
import time
from timeit import default_timer
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import normalize,PRESETS


def benchmark(files=80,calls=5000):
    if sys.version_info[:2] not in ((2,7),(3,8)):
        raise RuntimeError('benchmark requires an actual target runtime')
    if sys.version_info[:2]==(2,7):
        from MCP_Armor_Src.bytecode_obf.hardening import harden_pipeline
        transform=lambda co,cfg,rows:harden_pipeline(co,normalize(cfg),rows)
    else:
        from MCP_Armor_Src.backends.py38.hardening import harden
        transform=harden
    clock=default_timer
    sources=['def work(v):\n    a=7\n    b=11\n    if v&1:a+=3\n    else:b-=2\n    return v+a+b+%d\n'%(19+i) for i in range(files)]
    results=[]
    for name,settings in [('baseline',{}),('strong',PRESETS['strong']),('woven',PRESETS['woven'])]:
        reports=[];started=clock();codes=[]
        for i,source in enumerate(sources):
            code=compile(source,'<benchmark-%d>'%i,'exec')
            cfg=dict(settings,randomize_build=False,seed=731+i)
            codes.append(transform(code,cfg,reports))
        build=clock()-started;started=clock();functions=[]
        for code in codes:
            ns={};eval(code,ns);functions.append(ns['work'])
        load=clock()-started
        # Verify branches and results independently of performance sampling.
        for i,fn in enumerate(functions):
            for v in (-3,0,1,8,99):
                expected=v+7+11+(3 if v&1 else -2)+19+i
                if fn(v)!=expected:raise AssertionError((name,i,v))
        started=clock();checksum=0
        for i in range(calls):checksum+=functions[i%len(functions)](i%100)
        elapsed=clock()-started
        ir=[row.get('semantic_ir',{}) for row in reports]
        committed=[row for row in ir if row.get('committed')]
        recipes=[recipe for row in committed for recipe in row.get('recipes',[])]
        shapes=[recipe['shape'] for recipe in recipes]
        results.append(dict(preset=name,files=files,calls=calls,build_seconds=build,
            module_exec_seconds=load,hot_seconds=elapsed,checksum=checksum,
            bytecode_bytes=sum(len(code.co_code)+sum(len(v.co_code) for v in code.co_consts if hasattr(v,'co_code')) for code in codes),
            ir_functions=len(committed),ir_sites=sum(row.get('sites',0) for row in committed),
            candidates=sum(row.get('generated_candidates',0) for row in ir),
            residual_shapes=len(set(shapes)),recipes=len(recipes),
            max_shape_repeats=max([shapes.count(key) for key in set(shapes)]+[0]),
            local_residual_nodes=sum(row.get('residual_nodes',0) for row in recipes),
            rejected=dict((key,sum(row.get('rejection_counts',{}).get(key,0) for row in ir)) for key in ('cost','repeat','folded'))))
    if len(set(row['checksum'] for row in results))!=1:raise AssertionError('benchmark semantic mismatch')
    return dict(target=sys.version,results=results,
        scope='synthetic native compile+hardening, not full addon build; local residual metrics are not security strength')


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--files',type=int,default=80)
    parser.add_argument('--calls',type=int,default=5000);parser.add_argument('--json',default='')
    args=parser.parse_args()
    if not 1<=args.files<=1000 or not 1<=args.calls<=1000000:parser.error('bounded files/calls required')
    report=benchmark(args.files,args.calls);raw=json.dumps(report,sort_keys=True,indent=2)
    if args.json:
        with open(args.json,'wb') as stream:stream.write(raw.encode('utf8'))
    print(raw)


if __name__=='__main__':main()
