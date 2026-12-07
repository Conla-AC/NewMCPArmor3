# -*- coding: utf-8 -*-
import os
import sys
import unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@unittest.skipIf(sys.version_info[0]<3,'Python 3 EasyUI host')
class SymbolPreviewTests(unittest.TestCase):
    def test_py_and_pysee_hide_bodies_defaults_docstrings_and_literal_values(self):
        from MCP_Armor_Easy_UI.symbol_preview import parse_symbols,render_outline
        source=b'''"""PRIVATE_DOC"""
count=123456789
class Box(Base):
    secret="PRIVATE_LITERAL"
    def c7(self,a=987654321,*,flag: bool=True)->int:
        """PRIVATE_FUNCTION_DOC"""
        d=42
        self.value="PRIVATE_ATTRIBUTE"
        def nested(x):
            return "PRIVATE_BODY"
        return a+d
'''
        section=parse_symbols(source);section['name']='fixture.py'
        document=dict(sections=[section],notes=[])
        py=render_outline(document,'py');see=render_outline(document,'pysee')
        self.assertIn('class Box(Base):',py)
        self.assertIn('def c7(self, a=..., *, flag: bool=...) -> int:',py)
        self.assertIn('count = ...  # int',py)
        self.assertIn('public func c7(self, a=..., *, flag: bool=...) -> int:',see)
        self.assertIn('int d',see);self.assertIn('str self.value',see)
        self.assertIn('public func nested(x): ...',see)
        for text in (py,see):
            for secret in ('PRIVATE_','123456789','987654321','return a+d'):
                self.assertNotIn(secret,text)
        compile(py,'<py-outline>','exec')

    def test_python27_encoding_multiline_and_tuple_parameters_without_execution(self):
        from MCP_Armor_Easy_UI.symbol_preview import parse_symbols,render_outline
        source=('# coding: cp1252\nlabel="caf\xe9"\ndef old((a,b),\n c=\'do not show\'):\n    print a\n    value=7L\n    return a\n').encode('latin1')
        section=parse_symbols(source);section['name']='old.py'
        text=render_outline(dict(sections=[section],notes=[]),'pysee')
        self.assertIn('public func old((a,b), c=...):',text)
        self.assertIn('int value',text);self.assertIn('str label',text)
        self.assertNotIn('do not show',text);self.assertNotIn('print',text)

    def test_destructuring_branches_annotation_and_function_order(self):
        from MCP_Armor_Easy_UI.symbol_preview import parse_symbols,render_outline
        raw=b'if True:\n    first=1\nelse:\n    first=2\na,b=(1,2)\nname: str\nasync def call(a,/,**kwargs):\n    result=None\n'
        section=parse_symbols(raw);section['name']='symbols.py'
        text=render_outline(dict(sections=[section],notes=[]),'pysee')
        self.assertEqual(text.count('int first'),1)
        self.assertIn('tuple a',text);self.assertIn('tuple b',text)
        self.assertIn('str name',text);self.assertIn('public async func call(a, /, **kwargs):',text)
        self.assertIn('NoneType result',text)

    def test_folders_limits_pyc_and_incomplete_syntax_are_safe(self):
        import tempfile
        from pathlib import Path
        from MCP_Armor_Easy_UI.symbol_preview import load_outline,render_outline,parse_symbols
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            for i in range(4):(root/('file%d.py'%i)).write_bytes(b'count=42\n')
            (root/'__pycache__').mkdir();(root/'__pycache__/hidden.py').write_bytes(b'hidden=1\n')
            document=load_outline(str(root),max_files=2)
            self.assertEqual(len(document['sections']),2)
            self.assertIn('limited to 2 files',render_outline(document))
            large=root/'large.py';large.write_bytes(b'a=1\n'*10)
            self.assertIn('exceeds preview limit',render_outline(load_outline(str(large),max_bytes=4)))
            bytecode=root/'input.pyc';bytecode.write_bytes(b'not a marshal stream')
            self.assertIn('no execution/decompilation',render_outline(load_outline(str(bytecode))))
            self.assertFalse(load_outline(str(root),cancelled=lambda:True)['sections'])
        partial=parse_symbols(b'a=1\ndef broken(\n')
        self.assertEqual(partial['symbols'][0]['name'],'a');self.assertTrue(partial['notes'])

    def test_real_widget_drop_tree_select_mode_switch_and_readonly(self):
        try:
            import tkinter as tk
            from MCP_Armor_Easy_UI.app import EasyApp
        except ImportError:self.skipTest('target worker has no tkinter')
        import queue
        import tempfile
        import time
        from pathlib import Path
        app=EasyApp.__new__(EasyApp)
        try:tk.Tk.__init__(app)
        except tk.TclError:self.skipTest('Tk display unavailable')
        app.withdraw()
        try:
            app.language='English';app.events=queue.Queue();app._outline_generation=0
            app._outline_path='';app._outline_document=None
            app.input_path=tk.StringVar(app);app.status=tk.StringVar(app)
            parent=tk.PanedWindow(app);app._build_tree(parent);app._build_workspace(parent)
            with tempfile.TemporaryDirectory() as folder:
                first=Path(folder)/'one.py';second=Path(folder)/'two.py'
                first.write_bytes(b'def c7(a):\n    d=7\n    return "BODY_SECRET"\n')
                second.write_bytes(b'class Next:\n    flag=True\n')
                def finish():
                    deadline=time.monotonic()+5
                    while time.monotonic()<deadline:
                        try:event=app.events.get(timeout=.1)
                        except queue.Empty:continue
                        if event[0]=='outline' and event[1]==app._outline_generation:
                            app._outline_document=event[2];app._render_outline();return
                    self.fail('outline worker timeout')
                app._accept_drop(str(first));finish()
                self.assertEqual(app.input_path.get(),str(first))
                text=app.outline_text.get('1.0','end');self.assertIn('def c7(a):',text)
                self.assertNotIn('BODY_SECRET',text)
                self.assertEqual(str(app.outline_text['state']),'disabled')
                app.outline_text.insert('1.0','SHOULD_NOT_INSERT')
                self.assertNotIn('SHOULD_NOT_INSERT',app.outline_text.get('1.0','end'))
                app.outline_mode.set('pysee');app.outline_selector.event_generate('<<ComboboxSelected>>');app.update()
                self.assertIn('public func c7(a):',app.outline_text.get('1.0','end'))
                self.assertIn('int d',app.outline_text.get('1.0','end'))
                app._accept_drop(folder);finish()
                nodes=app.tree.get_children(app.tree.get_children()[0])
                target=next(n for n in nodes if app.tree.item(n,'values')[0]==str(second))
                app.tree.selection_set(target);app._tree_select();finish()
                self.assertIn('public class Next:',app.outline_text.get('1.0','end'))
                self.assertEqual(app.input_path.get(),folder)
        finally:app.destroy()


if __name__=='__main__':unittest.main()
