# -*- coding: utf-8 -*-
"""A module-owned table of encrypted string records, never plaintext values."""
import ast
from MCP_Armor_Src.utils.encoding import random_ident


class CipherStringTable(object):
    def __init__(self, tree):
        used=set(n.id for n in ast.walk(tree) if isinstance(n,ast.Name))
        self.name=random_ident('strings')
        while self.name in used:self.name=random_ident('strings')
        self.rows=[]

    def add(self, row):
        index=len(self.rows)
        self.rows.append(ast.Tuple(elts=list(row),ctx=ast.Load()))
        return index

    def reference(self, index, field=None):
        node=ast.Subscript(value=ast.Name(id=self.name,ctx=ast.Load()),
                           slice=ast.Index(value=ast.Num(n=index)),ctx=ast.Load())
        if field is not None:
            node=ast.Subscript(value=node,slice=ast.Index(value=ast.Num(n=field)),ctx=ast.Load())
        return node

    def declaration(self):
        node=ast.Assign(targets=[ast.Name(id=self.name,ctx=ast.Store())],
                        value=ast.Tuple(elts=self.rows,ctx=ast.Load()))
        node._mcp_cipher_string_table=True
        return node
