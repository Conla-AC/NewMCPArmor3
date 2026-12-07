# -*- coding: utf-8 -*-
"""Build-scoped immutable decode cache. Never share mutable CFG objects."""
from collections import OrderedDict
from contextlib import contextmanager
import threading

_local=threading.local()


@contextmanager
def decode_cache(enabled=True, max_entries=128, max_bytes=4*1024*1024):
    previous=getattr(_local,'cache',None)
    if previous is not None:
        yield previous
        return
    state=dict(rows=OrderedDict(),bytes=0,max_entries=max_entries,max_bytes=max_bytes,
               hits=0,misses=0,enabled=bool(enabled))
    _local.cache=state
    try:yield state
    finally:_local.cache=previous


def cached_decode(code_bytes, parse, instruction_type):
    state=getattr(_local,'cache',None)
    if state is None or not state['enabled']:return parse(code_bytes)
    # bytearray callers are mutable and unhashable: snapshot exactly once.
    key=bytes(code_bytes) if not isinstance(code_bytes,bytes) else code_bytes
    rows=state['rows']
    if key in rows:
        state['hits']+=1
        items=rows.pop(key);rows[key]=items
        return [instruction_type(*row) for row in items]
    state['misses']+=1
    parsed=parse(code_bytes)
    # Include estimated row/object storage, not only bytecode length.
    cost=len(key)+len(parsed)*128
    if cost<=state['max_bytes']:
        while rows and (len(rows)>=state['max_entries'] or state['bytes']+cost>state['max_bytes']):
            old,items=rows.popitem(last=False)
            state['bytes']-=len(old)+len(items)*128
        rows[key]=tuple((i.offset,i.opcode,i.argument,i.size,i.raw,i.target) for i in parsed)
        state['bytes']+=cost
    return parsed
