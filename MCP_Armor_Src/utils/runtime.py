# -*- coding: utf-8 -*-
"""Supported host interpreter checks."""


import sys


SUPPORTED_HOSTS = ((3, 11), (3, 12), (3, 13))


def require_py313():
    """Legacy entry point: accept the supported CPython 3.11-3.13 hosts."""
    if sys.implementation.name != 'cpython' or sys.version_info[:2] not in SUPPORTED_HOSTS:
        raise SystemExit('MCP Armor host requires CPython 3.11, 3.12, or 3.13')
    return sys.version_info[:2]
