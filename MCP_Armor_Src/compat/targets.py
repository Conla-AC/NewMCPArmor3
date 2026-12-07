# -*- coding: utf-8 -*-
"""Target ABI registry. Host version never selects an output ABI implicitly."""
import platform
import sys

DEFAULT_TARGET = '2.7.18'
TARGETS = ('2.7.18', '3.8.x')


def normalize_target(value=None):
    text = str(value or DEFAULT_TARGET).strip().lower()
    if text in ('2.7', '2.7.18', 'py27'):
        return DEFAULT_TARGET
    if text in ('3.8', '3.8.x', 'py38'):
        return '3.8.x'
    # Patch-specific requests belong to the same 3.8 bytecode ABI family.
    if text.startswith('3.8.') and text[4:].isdigit():
        return '3.8.x'
    raise ValueError('unsupported target Python: %s (supported: %s)' % (text, ', '.join(TARGETS)))


def target_version(options=None):
    name = getattr(options, 'target_python', options if isinstance(options, str) else None)
    return (3, 8) if normalize_target(name) == '3.8.x' else (2, 7)


def matches_running_target(options=None):
    return (platform.python_implementation() == 'CPython' and
            sys.version_info[:2] == target_version(options))


def require_running_target(options=None):
    if not matches_running_target(options):
        raise RuntimeError('target %s requires its own CPython worker; running %s %s' %
                           (normalize_target(getattr(options, 'target_python', None)),
                            platform.python_implementation(), sys.version.split()[0]))
