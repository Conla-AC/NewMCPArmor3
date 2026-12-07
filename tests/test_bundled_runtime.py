# -*- coding: utf-8 -*-
from __future__ import print_function
import hashlib
import json
import os
import shutil
import sys
import unittest
sys.path.insert(0,os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class BundledRuntimeOptionsTests(unittest.TestCase):
    def options(self,argv,config=None):
        from MCP_Armor_Src.cli.parser import build_arg_parser
        from MCP_Armor_Src.cli.config import collect_provided_options,apply_config
        from MCP_Armor_Src.pipeline.options import merge_options
        args=build_arg_parser().parse_args(argv);args._provided_options=collect_provided_options(argv)
        if config:args=apply_config(args,config)
        return merge_options(args)

    def test_builtin_default_and_explicit_external_override(self):
        self.assertEqual(self.options([]).runtime_mode,'bundled')
        self.assertEqual(self.options([]).target_python,'2.7.18')
        self.assertEqual(self.options([],{'runtime':{'runtime_mode':'external'}}).runtime_mode,'external')
        self.assertEqual(self.options(['--runtime-mode','bundled'],{'runtime':{'runtime_mode':'external'}}).runtime_mode,'bundled')

    def test_environment_cleanup_ignores_case(self):
        from MCP_Armor_Src.compat.bundled_runtime import clean_worker_env
        env=clean_worker_env({'PATH':'kept','PYTHONHOME':'bad','PythonPath':'bad','PYTHONSTARTUP':'bad'})
        self.assertEqual(env['PATH'],'kept')
        self.assertNotIn('PYTHONHOME',env);self.assertNotIn('PythonPath',env)
        self.assertEqual(env['PYTHONIOENCODING'],'utf-8')


@unittest.skipUnless(os.name=='nt' and sys.version_info[0]>=3,'Windows host runtime tests')
class BundledRuntimeTests(unittest.TestCase):
    def test_actual_private_targets_ignore_stale_external_config(self):
        from MCP_Armor_Src.compat.bundled_runtime import require_bundled_runtime
        from MCP_Armor_Src.compat.python27 import require_python27
        from MCP_Armor_Src.compat.python38 import require_python38
        for target,resolver in [('2.7.18',require_python27),('3.8.x',require_python38)]:
            runtime=require_bundled_runtime(target)
            self.assertEqual(resolver('Z:/missing/python.exe'),runtime['executable'])
            self.assertIn('runtimes',runtime['executable'])
            self.assertTrue(os.path.isfile(runtime['worker_archive']))

    def test_missing_pack_never_silently_falls_back_to_system_python(self):
        from MCP_Armor_Src.compat.bundled_runtime import require_bundled_runtime,BundledRuntimeError
        with self.assertRaisesRegex(BundledRuntimeError,'pack missing'):
            require_bundled_runtime('3.8.x',roots=[os.path.join(os.path.dirname(__file__),'not_a_pack')])

    def test_hash_and_path_validation(self):
        from MCP_Armor_Src.compat.bundled_runtime import _contained,_verified_files,BundledRuntimeError
        folder=os.path.dirname(__file__)
        with self.assertRaises(BundledRuntimeError):_contained(folder,'../outside')
        with self.assertRaises(BundledRuntimeError):_contained(folder,'C:/outside')
        path=os.path.join(folder,'test_bundled_runtime.py')
        with open(path,'rb') as stream:raw=stream.read()
        signature=_verified_files(folder,{'test_bundled_runtime.py':hashlib.sha256(raw).hexdigest()})
        self.assertTrue(signature)
        with self.assertRaisesRegex(BundledRuntimeError,'checksum mismatch'):
            _verified_files(folder,{'test_bundled_runtime.py':'0'*64})

    def test_frozen_dispatch_imports_worker_archive_not_host_binaries(self):
        from unittest import mock
        import subprocess
        from MCP_Armor_Src.compat.bundled_runtime import require_bundled_runtime,clean_worker_env
        from MCP_Armor_Src.compat.target_backend import run_target_job
        helper=BundledRuntimeOptionsTests()
        fixture=os.path.join(os.path.dirname(__file__),'bundled_fixture_%d.py'%os.getpid())
        outputs=[]
        try:
            with open(fixture,'w') as stream:stream.write('def work(v):return v*3+7\nprint(work(5))\n')
            for target in ('2.7.18','3.8.x'):
                output=fixture+'.'+target+'.out.py';outputs.append(output)
                options=helper.options(['--target-python',target,'--opcode-runtime','std','--preset','none','--resource-profile','unlimited'])
                with mock.patch.object(sys,'frozen',True,create=True):
                    run_target_job('file',fixture,output,options)
                runtime=require_bundled_runtime(target)
                p=subprocess.run([runtime['executable'],'-E','-s','-S',output],env=clean_worker_env(),capture_output=True)
                self.assertEqual((p.returncode,p.stdout.strip()),(0,b'22'),p.stderr)
        finally:
            for path in [fixture]+outputs+[p+'.compat.json' for p in outputs]:
                if os.path.isfile(path):os.unlink(path)

    def test_easy_ui_defaults_to_bundled_and_keeps_default_target(self):
        from MCP_Armor_Easy_UI.settings_state import default_other
        try:
            from MCP_Armor_Easy_UI.app import EasyApp
        except ImportError:self.skipTest('tkinter is not shipped in target worker runtime')
        self.assertEqual(default_other()['runtime_mode'],'bundled')
        self.assertEqual(default_other()['target_python'],'2.7.18')
        self.assertEqual(EasyApp._find_python27(),'')

    def test_advanced_paths_hidden_until_external_mode_and_ui_serialization(self):
        from unittest import mock
        try:
            from MCP_Armor_Easy_UI.app import EasyApp
        except ImportError:self.skipTest('tkinter is not shipped in target worker runtime')
        from MCP_Armor_Easy_UI.settings_state import default_other
        class Variable:
            def __init__(self,value):self.value=value;self.callback=None
            def get(self):return self.value
            def set(self,value):
                self.value=value
                if self.callback:self.callback()
            def trace_add(self,kind,callback):self.callback=callback
        class Widget:
            visible=False
            def __init__(self,*args,**kwargs):pass
            def pack(self,*args,**kwargs):self.visible=True
            def pack_forget(self):self.visible=False
        class Dialog:
            def __init__(self,*args):self.body=object();self.vars={};self.title=args[1];dialogs.append(self)
            def field(self,parent,key,title,value,choices=None):self.vars[key]=Variable(value)
            def button(self,*args):pass
            def cancel(self):pass
        class Fixture:language='English';other=default_other()
        dialogs=[];panel=Widget()
        with mock.patch('MCP_Armor_Easy_UI.app.ScrollDialog',Dialog),mock.patch('MCP_Armor_Easy_UI.app.ttk.Label',Widget),mock.patch('MCP_Armor_Easy_UI.app.ttk.Button',Widget),mock.patch('MCP_Armor_Easy_UI.app.ttk.LabelFrame',return_value=panel):
            EasyApp.open_target_python(Fixture())
            self.assertFalse(panel.visible)
            dialogs[0].vars['runtime_mode'].set('external')
            self.assertTrue(panel.visible)
            dialogs[0].vars['runtime_mode'].set('bundled')
            self.assertFalse(panel.visible)
            chinese=Fixture();chinese.language='中文'
            EasyApp.open_target_python(chinese)
            self.assertEqual(dialogs[1].title,'Python 目标版本')

if __name__=='__main__':unittest.main()
