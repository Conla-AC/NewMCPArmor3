# -*- coding: utf-8 -*-
import os
import sys
import unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@unittest.skipIf(sys.version_info[0]<3,'EasyUI host only')
class EasyGUIRepairTests(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
            from MCP_Armor_Easy_UI.app import EasyApp
            from MCP_Armor_Easy_UI.settings_state import default_settings,default_other
        except ImportError:self.skipTest('tkinter not shipped in target worker')
        self.tk=tk;self.EasyApp=EasyApp
        self.app=EasyApp.__new__(EasyApp)
        try:tk.Tk.__init__(self.app)
        except tk.TclError:self.skipTest('Tk display unavailable')
        app=self.app
        app.attributes('-alpha',0.0);app.geometry('900x560+20+20')
        app.language=u'\u4e2d\u6587';app.settings=default_settings();app.other=default_other()
        app.input_path=tk.StringVar(app,value='input.py');app.output_path=tk.StringVar(app,value='output.py')
        app.python27_path=tk.StringVar(app,value='');app.status=tk.StringVar(app)
        app.scope='file';app.target_mode='native';app.volume_level='balanced';app.running=False
        app._style();app.update()

    def tearDown(self):
        if hasattr(self,'app') and hasattr(self.app,'tk'):
            try:self.app.destroy()
            except self.tk.TclError:pass

    def children(self,parent):
        for child in parent.winfo_children():
            yield child
            for nested in self.children(child):yield nested

    def test_every_backend_switch_has_control_and_dialog_footer_completes(self):
        from MCP_Armor_Src.bytecode_obf.PresetUtils.registry import SWITCHES
        for language in (u'\u4e2d\u6587','English'):
            self.app.language=language
            win=self.app.open_setting();win.attributes('-alpha',0.0);self.app.update()
            self.assertTrue(all('bc_'+key in win.controls for key in SWITCHES))
            self.assertEqual(len(win.footer.winfo_children()),4)
            self.assertEqual(win.controls['bc_include_oparg_poison'].cget('text'),
                u'\u8df3\u8fc7\u533a\u53c2\u6570\u6295\u6bd2' if language!='English' else 'include_oparg_poison')
            for child in self.children(win):
                if 'text' in child.keys():self.assertNotIn('??',str(child.cget('text')))
            win.close()

    def test_other_settings_normalizes_absent_opcode_file(self):
        from unittest import mock
        self.app.language = 'English'
        self.app.other['opcode_file'] = None
        win = self.app.open_other()
        self.assertEqual(win.vars['opcode_file'].get(), '')
        win.vars['opcode_file'].set(' None ')
        with mock.patch('MCP_Armor_Src.opcodes.package.load_package') as load:
            next(w for w in win.footer.winfo_children() if w.cget('text') == 'OK').invoke()
            load.assert_not_called()
        self.assertFalse(win.winfo_exists())
        self.assertEqual(self.app.other['opcode_file'], '')

    def test_missing_future_translation_cannot_hide_actions(self):
        from unittest import mock
        import MCP_Armor_Easy_UI.app as module
        with mock.patch.object(module,'BC_SWITCHES',module.BC_SWITCHES+('future_test_switch',)):
            win=self.app.open_setting();win.attributes('-alpha',0.0);self.app.update()
            self.assertEqual(win.controls['bc_future_test_switch'].cget('text'),'future test switch')
            self.assertEqual(len(win.footer.winfo_children()),4);win.close()

    def test_wrapped_footer_keeps_every_action_visible_after_resize_and_large_buttons(self):
        win=self.app.open_setting();win.attributes('-alpha',0.0)
        buttons=list(win.footer.winfo_children())
        for width,height in ((680,580),(480,320),(360,220),(900,580)):
            win.geometry('%dx%d+20+20'%(width,height));self.app.update()
            for button in buttons:
                self.assertTrue(button.winfo_ismapped())
                self.assertGreaterEqual(button.winfo_x(),0)
                self.assertLessEqual(button.winfo_x()+button.winfo_width(),win.footer.winfo_width())
                self.assertLessEqual(button.winfo_y()+button.winfo_height(),win.footer.winfo_height())
        for button in buttons:button.configure(width=25)
        win.geometry('360x220+20+20');self.app.update()
        self.assertGreater(len(set(button.winfo_y() for button in buttons)),1)
        self.assertTrue(all(button.winfo_ismapped() for button in buttons));win.close()

    def test_previous_apply_ok_cancel_preserve_settings_callbacks(self):
        calls=[]
        win=self.app.open_setting(on_cancel=lambda:calls.append('cancel'));win.attributes('-alpha',0.0)
        original=self.app.settings['bc_include_oparg_poison']
        win.vars['bc_include_oparg_poison'].set(not original)
        buttons=dict((str(w.cget('text')),w) for w in win.footer.winfo_children())
        buttons[u'\u5e94\u7528'].invoke()
        self.assertEqual(self.app.settings['bc_include_oparg_poison'],not original)
        buttons[u'\u4e0a\u4e00\u6b65'].invoke()
        self.assertEqual(win.vars['bc_include_oparg_poison'].get(),original)
        buttons[u'\u53d6\u6d88'].invoke();self.assertEqual(calls,['cancel'])
        win=self.app.open_setting();win.attributes('-alpha',0.0)
        win.vars['bc_ir_candidates'].set('24')
        next(w for w in win.footer.winfo_children() if w.cget('text')==u'\u786e\u5b9a').invoke()
        self.assertFalse(win.winfo_exists());self.assertEqual(self.app.settings['bc_ir_candidates'],24)

    def test_colored_start_keeps_two_confirmation_gate_and_launches_once(self):
        from tkinter import ttk
        launches=[];self.app._launch_obf=lambda:launches.append('launch') or False
        win=self.app._show_obf_confirm();win.attributes('-alpha',0.0);self.app.update()
        start=next(w for w in win.footer.winfo_children() if w.cget('text')=='Start!')
        self.assertEqual(str(start.cget('style')),'Start.TButton')
        style=ttk.Style(self.app)
        self.assertEqual(style.lookup('Start.TButton','background',('!disabled',)),'#15803d')
        self.assertEqual(style.lookup('Start.TButton','background',('active',)),'#1d4ed8')
        self.assertEqual(style.lookup('Start.TButton','background',('pressed',)),'#9a3412')
        self.assertEqual(style.lookup('Start.TButton','background',('disabled',)),'#cbd5e1')
        checks=[w for w in self.children(win.body) if w.winfo_class()=='TCheckbutton']
        start.invoke();self.assertEqual(launches,[])
        checks[-2].invoke();start.invoke();self.assertEqual(launches,[])
        checks[-1].invoke();self.assertEqual(str(start.cget('state')),'normal')
        start.invoke();self.assertEqual(launches,['launch'])
        checks[-1].invoke();self.assertEqual(str(start.cget('state')),'disabled');win.close()

    def test_easyui_source_has_no_destroyed_chinese_placeholders(self):
        import ast
        from pathlib import Path
        for path in (Path(__file__).resolve().parent.parent/'MCP_Armor_Easy_UI').glob('*.py'):
            for node in ast.walk(ast.parse(path.read_text(encoding='utf-8-sig'))):
                if isinstance(node,ast.Constant) and isinstance(node.value,str):
                    self.assertNotIn('??',node.value,'%s:%s'%(path,node.lineno))


if __name__=='__main__':unittest.main()
