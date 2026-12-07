# -*- coding: utf-8 -*-
"""Version-checked IPC entry point for target workers."""
import json
import sys
from MCP_Armor_Src.compat.py27_worker import _state
from MCP_Armor_Src.compat.targets import require_running_target


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 1:
        raise SystemExit('usage: version_worker REQUEST.json')
    with open(argv[0], 'rb') as stream:
        request = json.loads(stream.read().decode('utf8'))
    options = _state(request['options'])
    require_running_target(options)
    from MCP_Armor_Src.pipeline.processor import obfuscate_file, process_folder
    if request['operation'] == 'file':
        obfuscate_file(request['source'], request['output'], options, request.get('rel'))
    elif request['operation'] == 'folder':
        process_folder(request['source'], request['output'], _state(request.get('args', {})), options)
    else:
        raise ValueError('unknown target worker operation: ' + request['operation'])
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
