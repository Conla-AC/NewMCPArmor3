# -*- coding: utf-8 -*-
"""Resolve an explicitly selected CPython 3.11+ target interpreter.

CPython bytecode and marshal streams are minor-version specific.  This helper
never treats a nearby Python 3 interpreter as a compatible target.
"""
import json
import os
import platform
import subprocess
import sys

from MCP_Armor_Src.compat.python27 import _normalize_candidate
from MCP_Armor_Src.compat.targets import normalize_target, target_version


class Python3TargetError(RuntimeError):
    pass


def probe_python3(executable, target):
    target = normalize_target(target)
    expected = target_version(target)
    if expected < (3, 11):
        raise Python3TargetError('CPython 3.11+ resolver cannot target %s' % target)
    code = ('import importlib.util,json,platform,sys;'
            'print(json.dumps(dict(implementation=platform.python_implementation(),'
            'version=list(sys.version_info[:3]),cache_tag=getattr(sys.implementation,'
            '"cache_tag",None),magic=importlib.util.MAGIC_NUMBER.hex())))')
    try:
        process = subprocess.Popen(
            [executable, '-E', '-s', '-S', '-c', code],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if sys.version_info[0] >= 3:
            stdout, stderr = process.communicate(timeout=15)
        else:
            stdout, stderr = process.communicate()
    except getattr(subprocess, 'TimeoutExpired', RuntimeError):
        process.kill()
        process.communicate()
        raise Python3TargetError('interpreter probe timed out: ' + executable)
    except (OSError, ValueError) as error:
        raise Python3TargetError('failed to start CPython target %s: %s' %
                                 (target, error))
    try:
        result = json.loads(stdout.decode('utf-8'))
    except (ValueError, UnicodeError):
        raise Python3TargetError('invalid CPython target probe: ' +
                                 stderr.decode('utf-8', 'replace'))
    observed = tuple(result.get('version', ())[:2])
    if (process.returncode or result.get('implementation') != 'CPython' or
            observed != expected or not result.get('magic')):
        raise Python3TargetError(
            'expected CPython %d.%d target ABI; %s reported %r' %
            (expected[0], expected[1], executable, result))
    result['executable'] = os.path.abspath(executable)
    result['target'] = target
    return result


def require_python3(target, configured=None, runtime_mode='bundled'):
    """Return a probed executable for one exact CPython 3.11+ minor ABI."""
    target = normalize_target(target)
    expected = target_version(target)
    if expected < (3, 11):
        raise Python3TargetError('CPython 3.11+ resolver cannot target %s' % target)
    if runtime_mode not in ('bundled', 'external'):
        raise Python3TargetError('unknown runtime mode: ' + str(runtime_mode))
    if runtime_mode == 'bundled':
        # A source checkout already runs inside CPython. Reuse it only when
        # its exact minor ABI matches; a frozen host executable is not a
        # Python interpreter and must use an integrity-checked runtime pack.
        if (not getattr(sys, 'frozen', False) and
                not globals().get('__compiled__') and
                platform.python_implementation() == 'CPython' and
                sys.version_info[:2] == expected):
            return sys.executable
        from MCP_Armor_Src.compat.bundled_runtime import (
            BundledRuntimeError, require_bundled_runtime)
        try:
            return require_bundled_runtime(target)['executable']
        except BundledRuntimeError as error:
            raise Python3TargetError(
                'bundled CPython %d.%d runtime is unavailable; select '
                'runtime_mode=external and provide --python3 (%s)' %
                (expected[0], expected[1], error))

    suffix = '%d%d' % expected
    env_name = 'MCPARMOR_PYTHON_' + suffix
    explicit = configured or os.environ.get(env_name)
    if explicit:
        path = _normalize_candidate(explicit)
        if not path:
            raise Python3TargetError(
                'configured CPython target interpreter was not found: %s' %
                explicit)
        probe_python3(path, target)
        return path
    candidates = []
    if (platform.python_implementation() == 'CPython' and
            sys.version_info[:2] == expected):
        candidates.append(sys.executable)
    candidates.extend(('python%d.%d' % expected, 'python' + suffix,
                       r'C:\Python%d%d\python.exe' % expected,
                       os.path.join(os.environ.get('LOCALAPPDATA', ''),
                                    'Programs', 'Python',
                                    'Python%d%d' % expected, 'python.exe')))
    seen = set()
    failures = []
    for candidate in candidates:
        path = _normalize_candidate(candidate)
        if not path or path.lower() in seen:
            continue
        seen.add(path.lower())
        try:
            probe_python3(path, target)
            return path
        except Python3TargetError as error:
            failures.append(str(error))
    detail = ('; '.join(failures[-2:]) if failures else
              'no matching interpreter was found')
    raise Python3TargetError(
        'CPython %d.%d target is unavailable; pass --python3 or set %s: %s' %
        (expected[0], expected[1], env_name, detail))
