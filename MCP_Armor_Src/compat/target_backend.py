# -*- coding: utf-8 -*-
"""Dispatch target-bytecode jobs to bundled isolated CPython workers."""

import io
import base64
import json
import os
import subprocess
import sys
import tempfile

from MCP_Armor_Src.compat.python27 import require_python27
from MCP_Armor_Src.compat.targets import matches_running_target, target_version, normalize_target


WORKER_ENV = 'MCPARMOR_PY27_WORKER'


def in_target_worker():
    return os.environ.get(WORKER_ENV) == '1'


def target_worker_required(options=None):
    # An inherited environment flag cannot authorize a mismatched ABI.
    return (not matches_running_target(options) or
            (getattr(options,'runtime_mode','bundled')=='bundled' and not in_target_worker()))


def _encode_value(value):
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return {'__mcp_bytes__': base64.b64encode(value).decode('ascii')}
    if isinstance(value, (list, tuple, set)):
        return [_encode_value(item) for item in value]
    if isinstance(value, dict):
        output = {}
        for key, item in value.items():
            if isinstance(key, str):
                try:
                    output[key] = _encode_value(item)
                except TypeError:
                    continue
        return output
    raise TypeError('unsupported worker option value: %s' % type(value).__name__)


def _object_state(value):
    output = {}
    for key, item in vars(value).items():
        if key in ('source_project_analyses',):
            continue
        try:
            output[key] = _encode_value(item)
        except TypeError:
            continue
    return output


def _python27_executable(configured=None):
    return require_python27(configured)


def _worker_executable():
    configured = os.environ.get('MCPARMOR_PY27_WORKER_EXE')
    candidates = [configured]
    if getattr(sys, '_MEIPASS', None):
        candidates.append(os.path.join(sys._MEIPASS, 'MCPArmor_Py27_Worker.exe'))
    compiled = globals().get('__compiled__')
    containing_dir = getattr(compiled, 'containing_dir', None)
    if containing_dir:
        candidates.append(os.path.join(containing_dir,
                                       'MCPArmor_Py27_Worker.exe'))
    if getattr(sys, 'frozen', False):
        candidates.append(os.path.join(os.path.dirname(sys.executable),
                                       'MCPArmor_Py27_Worker.exe'))
    candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   'MCPArmor_Py27_Worker.exe'))
    candidates.append(os.path.join(os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))),
        'MCPArmor_Py27_Worker.exe'))
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    raise RuntimeError('Python 2.7 worker executable was not bundled; '
                       'rebuild MCPArmor_Py27_Worker.exe')


def run_target_job(operation, source, output, options, rel=None, args=None):
    """Run one target-code job and return only after its output is verified."""
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    request = {
        'target_python': normalize_target(getattr(options,'target_python',None)),
        'operation': operation,
        'source': os.path.abspath(source),
        'output': os.path.abspath(output),
        'rel': rel,
        'options': _object_state(options),
        'args': _object_state(args) if args is not None else {},
    }
    handle, request_path = tempfile.mkstemp(prefix='mcparmor_py27_', suffix='.json')
    os.close(handle)
    try:
        with io.open(request_path, 'w', encoding='utf-8') as stream:
            json.dump(request, stream, ensure_ascii=True, sort_keys=True)
        env = os.environ.copy()
        env[WORKER_ENV] = '1'
        env['PYTHONDONTWRITEBYTECODE'] = '1'
        # Python 2 otherwise falls back to an ASCII stdio codec in frozen
        # console-less children.  Source diagnostics may legitimately contain
        # NetEase formatting characters such as U+00A7.
        env['PYTHONIOENCODING'] = 'utf-8'
        env['PYTHONPATH'] = root + os.pathsep + env.get('PYTHONPATH', '')
        mode=getattr(options,'runtime_mode','bundled')
        from MCP_Armor_Src.compat.bundled_runtime import clean_worker_env
        env=clean_worker_env(env)
        bootstrap=('import sys;sys.path.insert(0,sys.argv[1]);'
                   'from MCP_Armor_Src.compat.version_worker import main;'
                   'raise SystemExit(main([sys.argv[2]]))')
        frozen=bool(getattr(sys,'frozen',False) or globals().get('__compiled__'))
        if mode=='bundled':
            from MCP_Armor_Src.compat.bundled_runtime import require_bundled_runtime
            runtime=require_bundled_runtime(request['target_python'])
            executable=runtime['executable']
            # Frozen host code is built for its own ABI. Workers import the
            # shipped source archive instead of trying to load host .pyd files.
            worker_root=runtime['worker_archive'] if frozen else root
            command=[executable,'-E','-s','-S','-c',bootstrap,worker_root,request_path]
        elif mode=='external':
            if target_version(options)==(3,8):
                from MCP_Armor_Src.compat.python38 import require_python38
                configured=getattr(args,'python38',None) or getattr(options,'python38',None)
                executable=require_python38(configured,runtime_mode='external')
            else:
                configured=getattr(args,'python27',None) or getattr(options,'python27',None)
                executable=require_python27(configured,runtime_mode='external')
            command=[executable,'-E','-s','-S','-c',bootstrap,root,request_path]
        else:
            raise ValueError('unknown runtime mode: '+str(mode))
        if target_version(options)==(3,8):env['MCPARMOR_PY38_WORKER']='1'
        subprocess.check_call(command, cwd=root, env=env)
        if not os.path.exists(output):
            raise RuntimeError('target %s backend produced no output: %s' % (request['target_python'],output))
    finally:
        try:
            os.remove(request_path)
        except OSError:
            pass
