# -*- coding: utf-8 -*-
"""Resolve the private CPython 3.8 worker; external discovery is opt-in."""
import json
import os
import subprocess
import sys
from MCP_Armor_Src.compat.python27 import _normalize_candidate


class Python38Error(RuntimeError):
    pass


def probe_python38(executable):
    code = ('import json,platform,sys,importlib.util;'
            'print(json.dumps(dict(implementation=platform.python_implementation(),'
            'version=list(sys.version_info[:3]),magic=importlib.util.MAGIC_NUMBER.hex())))')
    try:
        process = subprocess.Popen([executable, '-I', '-c', code],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if sys.version_info[0]>=3:
            stdout, stderr = process.communicate(timeout=15)
        else:
            stdout, stderr = process.communicate()
    except getattr(subprocess,'TimeoutExpired',RuntimeError):
        process.kill()
        process.communicate()
        raise Python38Error('interpreter probe timed out: ' + executable)
    except (OSError, ValueError) as error:
        raise Python38Error('failed to start CPython 3.8: %s' % error)
    try:
        result = json.loads(stdout.decode('utf8'))
    except (ValueError, UnicodeError):
        raise Python38Error('invalid CPython 3.8 probe: %s' % stderr.decode('utf8', 'replace'))
    if (process.returncode or result.get('implementation') != 'CPython' or
            result.get('version', [])[:2] != [3, 8] or result.get('magic') != '550d0d0a'):
        raise Python38Error('expected CPython 3.8 wordcode ABI, received %r' % result)
    return result


def require_python38(configured=None, runtime_mode='bundled'):
    if runtime_mode not in ('bundled','external'):raise Python38Error('unknown runtime mode: '+str(runtime_mode))
    if runtime_mode=='bundled':
        from MCP_Armor_Src.compat.bundled_runtime import require_bundled_runtime
        return require_bundled_runtime('3.8.x')['executable']
    explicit = configured or os.environ.get('MCPARMOR_PY38')
    if explicit:
        path = _normalize_candidate(explicit)
        if not path:
            raise Python38Error('configured Python 3.8 was not found: %s' % explicit)
        probe_python38(path)
        return path
    candidates = []
    if sys.version_info[:2] == (3, 8):
        candidates.append(sys.executable)
    candidates.extend(['python3.8', r'C:\Python38\python.exe',
                       os.path.join(os.environ.get('LOCALAPPDATA', ''),
                                    'Programs', 'Python', 'Python38', 'python.exe')])
    for candidate in candidates:
        path = _normalize_candidate(candidate)
        if path:
            try:
                probe_python38(path)
                return path
            except Python38Error:
                continue
    raise Python38Error('CPython 3.8 target not found; pass --python38 or set MCPARMOR_PY38')
