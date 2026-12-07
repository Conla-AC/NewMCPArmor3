# -*- coding: utf-8 -*-
"""Offline, integrity-checked private target runtimes shipped with MCPArmor."""
import hashlib
import json
import os
import platform
import struct
import subprocess
import sys

from MCP_Armor_Src.compat.targets import normalize_target

try:
    _STRINGS=(basestring,)
except NameError:
    _STRINGS=(str,)

_CACHE = {}
_WORKER_CACHE = {}


class BundledRuntimeError(RuntimeError):
    pass


def distribution_roots():
    roots = []
    for value in (getattr(sys, '_MEIPASS', None),
                  getattr(globals().get('__compiled__'), 'containing_dir', None),
                  os.path.dirname(sys.executable) if getattr(sys, 'frozen', False) or
                  globals().get('__compiled__') else None,
                  os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))):
        if value and os.path.abspath(value) not in roots:
            roots.append(os.path.abspath(value))
    return roots


def clean_worker_env(environment=None):
    """Neither system Python variables nor user-site packages own our worker."""
    env = dict(os.environ if environment is None else environment)
    for name in list(env):
        if name.upper().startswith('PYTHON'):
            env.pop(name, None)
    env['PYTHONIOENCODING'] = 'utf-8'
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    return env


def _contained(root, relative):
    if (not isinstance(relative, _STRINGS) or not relative or
            os.path.isabs(relative) or ':' in relative or
            any(part in ('', '.', '..') for part in relative.replace('\\', '/').split('/'))):
        raise BundledRuntimeError('invalid private runtime path')
    path = os.path.realpath(os.path.join(root, *relative.replace('\\', '/').split('/')))
    base = os.path.normcase(os.path.realpath(root)) + os.sep
    if not os.path.normcase(path).startswith(base):
        raise BundledRuntimeError('private runtime path escapes its distribution')
    return path


def _verified_files(root, records):
    signature = []
    for relative, expected in sorted(records.items()):
        path = _contained(root, relative)
        try:
            info = os.stat(path)
        except OSError:
            raise BundledRuntimeError('bundled runtime file missing: ' + path)
        signature.append((path, info.st_size, getattr(info, 'st_mtime_ns', info.st_mtime),
                          getattr(info, 'st_ctime_ns', info.st_ctime), expected))
    key = tuple(signature)
    if key in _CACHE:
        return key
    for path, size, mtime, ctime, expected in signature:
        digest = hashlib.sha256()
        with open(path, 'rb') as stream:
            while True:
                raw = stream.read(1024 * 1024)
                if not raw:
                    break
                digest.update(raw)
        if digest.hexdigest() != expected:
            raise BundledRuntimeError('bundled runtime checksum mismatch: ' + path)
    _CACHE[key] = True
    return key


def require_bundled_runtime(target, roots=None):
    target = normalize_target(target)
    if os.name != 'nt' or struct.calcsize('P') != 8 or platform.machine().lower() not in ('amd64','x86_64'):
        raise BundledRuntimeError('this runtime pack supports Windows x64 only; install a matching pack or explicitly select external runtime mode')
    root = None
    for candidate in distribution_roots() if roots is None else roots:
        if os.path.isfile(os.path.join(candidate, 'runtimes', 'manifest.json')):
            root = candidate
            break
    if root is None:
        raise BundledRuntimeError('bundled runtime pack missing; keep the runtimes folder beside MCPArmor (no system Python lookup is performed)')
    with open(os.path.join(root, 'runtimes', 'manifest.json'), 'rb') as stream:
        manifest = json.loads(stream.read().decode('utf8'))
    if manifest.get('format') != 'MCPARMOR_RUNTIME_PACK_1' or manifest.get('platform') != 'windows-x64':
        raise BundledRuntimeError('unsupported bundled runtime manifest')
    record = manifest.get('targets', {}).get(target)
    if not record or not record.get('files'):
        raise BundledRuntimeError('bundled runtime target missing: ' + target)
    if record.get('executable') not in record['files']:
        raise BundledRuntimeError('runtime executable is not integrity-covered')
    signature = _verified_files(root, record['files'])
    executable = _contained(root, record['executable'])
    probe_key = (executable, signature)
    if probe_key not in _WORKER_CACHE:
        code = ('import platform,sys,struct,imp,json;'
                'print(json.dumps(dict(implementation=platform.python_implementation(),'
                'version=list(sys.version_info[:3]),bits=struct.calcsize("P")*8,'
                'magic=list(bytearray(imp.get_magic())))))')
        process = subprocess.Popen([executable, '-E', '-s', '-S', '-c', code],
            env=clean_worker_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            if sys.version_info[0] >= 3:
                stdout, stderr = process.communicate(timeout=15)
            else:
                stdout, stderr = process.communicate()
        except getattr(subprocess, 'TimeoutExpired', RuntimeError):
            process.kill();process.communicate()
            raise BundledRuntimeError('bundled runtime probe timed out')
        try:
            observed = json.loads(stdout.decode('utf8'))
        except (ValueError, UnicodeError):
            raise BundledRuntimeError('bundled runtime could not start: ' + stderr.decode('utf8','replace'))
        if (process.returncode or observed.get('implementation') != 'CPython' or
                observed.get('version') != record.get('version') or observed.get('bits') != 64 or
                observed.get('magic') != record.get('magic')):
            raise BundledRuntimeError('bundled runtime ABI mismatch: %r' % observed)
        _WORKER_CACHE[probe_key] = observed
    worker = manifest.get('worker', {})
    worker_path = _contained(root, worker.get('archive', ''))
    _verified_files(root, {worker['archive']: worker['sha256']})
    return dict(executable=executable, version=record['version'], root=root,
                worker_archive=worker_path, target=target)
