# -*- coding: utf-8 -*-
"""Repeatable 80-file benchmark for the real Python 2.7 folder pipeline.

Example: python tests/benchmark_obfuscation.py --python27 C:/Python27_64/python.exe
--root can point to a pristine checkout for an equivalent baseline comparison.
This measures the target worker, not UI startup/license checks or deployment.
"""
from __future__ import print_function
import argparse
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import time


def worker(root, request):
    sys.path.insert(0, root)
    os.environ['MCPARMOR_PY27_WORKER'] = '1'
    from MCP_Armor_Src.compat.py27_worker import main
    random.seed(20261206)
    start = time.time()
    cpu = sum(os.times()[:2])
    main([request])
    print('BENCHMARK ' + json.dumps({'worker_seconds': time.time() - start,
                                     'cpu_seconds': sum(os.times()[:2]) - cpu}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument('--python27', default=os.environ.get('MCPARMOR_PY27'))
    parser.add_argument('--files', type=int, default=80)
    parser.add_argument('--runs', type=int, default=3)
    parser.add_argument('--output', help='New directory for fixtures, requests, logs and JSON results')
    args = parser.parse_args()
    if args.files < 1 or args.runs < 1:
        parser.error('--files and --runs must be positive')
    root = os.path.abspath(args.root)
    sys.path.insert(0, root)
    from MCP_Armor_Easy_UI.profiles import build_profile, TARGET_MODE_ORDER
    from MCP_Armor_Src.cli.parser import build_arg_parser
    from MCP_Armor_Src.cli.config import apply_config
    from MCP_Armor_Src.pipeline.options import merge_options
    from MCP_Armor_Src.compat.target_backend import _object_state
    from MCP_Armor_Src.compat.python27 import require_python27
    python27 = require_python27(args.python27)
    if args.output:
        output = os.path.abspath(args.output)
        os.mkdir(output)  # Never overwrite a previous measurement.
    else:
        output = tempfile.mkdtemp(prefix='mcparmor_benchmark_')
    source = os.path.join(output, 'input'); os.mkdir(source)
    for i in range(args.files):
        lines = ['# -*- coding: utf-8 -*-', 'MODULE_ID = %d' % i]
        for j in range(12):
            lines.append('def calculate_%d(value):\n    total = 0\n    for index in range(8):\n        if (value + index) %% 3 == 0:\n            total += (value + index) * 2\n        else:\n            total += index\n    label = "module_%d_function_%d"\n    return total, label\n' % (j, i, j))
        lines.append('RESULT = calculate_0(7)')
        with io.open(os.path.join(source, 'module_%02d.py' % i), 'w', encoding='utf-8') as f:
            f.write(u'\n'.join(lines))
    measurements = []
    env = os.environ.copy(); env['PYTHONDONTWRITEBYTECODE'] = '1'; env['PYTHONIOENCODING'] = 'utf-8'
    for run in range(args.runs):
        destination = os.path.join(output, 'run_%d' % run)
        config = build_profile(input_path=source, output_path=destination,
                               target_mode=TARGET_MODE_ORDER[1], python27=python27)
        options = build_arg_parser().parse_args([]); options._provided_options = set()
        options = apply_config(options, config)
        request = os.path.join(output, 'request_%d.json' % run)
        with io.open(request, 'w', encoding='utf-8') as f:
            f.write(json.dumps(dict(operation='folder', source=source, output=destination,
                                   args=_object_state(options), options=_object_state(merge_options(options)))))
        command = [python27, os.path.abspath(__file__), '--worker', root, request]
        start = time.time()
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        stdout, stderr = process.communicate()
        elapsed = time.time() - start
        for suffix, content in [('stdout', stdout), ('stderr', stderr)]:
            with open(os.path.join(output, 'run_%d.%s.txt' % (run, suffix)), 'wb') as f:
                f.write(content)
        measurement = dict(run=run, command=command, seconds=elapsed, exit=process.returncode)
        measurements.append(measurement)
        print(json.dumps(measurement))
        if process.returncode:
            raise RuntimeError('worker failed; inspect logs in ' + output)
    times = sorted(m['seconds'] for m in measurements)
    count = len(times)
    median = (times[(count - 1) // 2] + times[count // 2]) / 2.0
    report = dict(root=root, files=args.files, runs=measurements, median_seconds=median)
    with io.open(os.path.join(output, 'results.json'), 'w', encoding='utf-8') as f:
        f.write(json.dumps(report, indent=2))
    print('median_seconds=%.6f artifacts=%s' % (median, output))


if __name__ == '__main__':
    if len(sys.argv) > 1 and sys.argv[1] == '--worker':
        worker(*sys.argv[2:])
    else:
        main()
