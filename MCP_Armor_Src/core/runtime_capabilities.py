# -*- coding: utf-8 -*-
"""Read-only runtime inventory for future opt-in compatibility diagnostics.

No tracing changes, debugger actions, native calls, timing checks, exceptions,
process termination or network requests. Not imported into generated output.
"""
import platform
import sys
import types


def inspect_runtime():
    code = (lambda: None).__code__ if hasattr((lambda: None), '__code__') else (lambda: None).func_code
    implementation = platform.python_implementation()
    version = tuple(sys.version_info[:3])
    return dict(implementation=implementation, version=list(version),
                platform=sys.platform, machine=platform.machine(),
                pointer_bits=64 if sys.maxsize > 2147483647 else 32,
                has_gettrace=callable(getattr(sys, 'gettrace', None)),
                has_settrace=callable(getattr(sys, 'settrace', None)),
                has_frame_api=callable(getattr(sys, '_getframe', None)),
                has_code_replace=hasattr(code, 'replace'),
                has_exception_table=hasattr(code, 'co_exceptiontable'),
                native_bytecode_supported=(implementation == 'CPython' and version[:2] == (2, 7)),
                active_actions=False, anti_debug_extension_enabled=False,
                netease_engine_verified=False)


if __name__ == '__main__':
    import json
    sys.stdout.write(json.dumps(inspect_runtime(), sort_keys=True) + '\n')
