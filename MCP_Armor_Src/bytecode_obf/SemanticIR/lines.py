# -*- coding: utf-8 -*-
"""Remap legacy address/line deltas after native insertion on both target ABIs."""
import sys
from MCP_Armor_Src.utils.encoding import byte_value,bytes_from_values


def remap_lnotab(code, addresses, end):
    previous=0;original=0;out=[]
    keys=sorted(addresses)
    raw=code.co_lnotab
    for index in range(0,len(raw)-1,2):
        original+=byte_value(raw[index])
        line=byte_value(raw[index+1])
        if sys.version_info[0]>=3 and line>=128:line-=256
        mapped=addresses.get(original)
        if mapped is None:mapped=next((addresses[key] for key in keys if key>=original),end)
        delta=max(0,mapped-previous)
        while delta>255:out.extend((255,0));delta-=255
        if sys.version_info[0]<3:
            while line>255:out.extend((delta,255));delta=0;line-=255
        else:
            while line>127:out.extend((delta,127));delta=0;line-=127
            while line< -128:out.extend((delta,128));delta=0;line+=128
        out.extend((delta,line&255));previous=mapped
    return bytes_from_values(out)
