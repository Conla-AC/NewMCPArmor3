# Native CPython 3.11/3.12/3.13 backend

## ABI boundary

`compat/targets.py` maps each minor ABI to an exact worker: `3.11.x`, `3.12.x`, and `3.13.x` are separate from CPython 2.7 and 3.8. `compat/python3.py` probes implementation, full version, cache tag and magic before an external worker is accepted. `version_worker.py` verifies the live interpreter again; an environment marker cannot authorize the wrong ABI. The worker compiles and marshals inside the selected interpreter, then emits a loader that rejects a mismatched minor version.

The source checkout may use its own CPython executable only for the exact matching minor. A frozen distribution must carry a separately integrity-covered runtime package; this repository currently bundles 2.7.18 and 3.8.10, not 3.11/3.12/3.13. For a different minor use `runtime_mode: external` and `python3: C:/.../python.exe` (CLI: `--python3`).

## Implemented source and bytecode path

- The common AST pipeline parses with the selected native CPython AST and renders modern syntax with that minor version's `ast.unparse` after transformations. This covers `match`/`case`, exception groups, and 3.12+ type aliases; Python-2 output keeps the legacy emitter. Semantic integer/bool/finite-float templates and concrete AST dead-code projection templates run before compilation. The generated tree is recompiled by the target interpreter.
- Native bytecode transforms recursively permute same-width `co_consts` from index 1 onward (preserving CPython's `co_consts[0]` docstring slot) and supported `co_names` indexes in nested code objects, plus (when `shuffle` is enabled) non-argument fast-local slots. The local pass understands CPython 3.11-3.13 direct local operands and the 3.13 packed `LOAD_FAST_LOAD_FAST`, `STORE_FAST_LOAD_FAST`, and `STORE_FAST_STORE_FAST` forms; it keeps argument slots fixed, preserves operand width, and fails closed on closures, locals/frame reflection, or unknown local opcodes. Name-pool rewriting preserves CPython 3.12+ `LOAD_GLOBAL`/`LOAD_ATTR` flag bits and fails closed on unknown name opcodes. Operands are selected from that interpreter's disassembly/opcode metadata; `EXTENDED_ARG` widths are preserved. The transforms keep code length, jumps, inline-cache placement, exception tables, line tables and `co_stacksize`, then validate local-name references and every referenced constant/name index.
- OPMCP v3 is a target-minor-locked native opcode alias map. It records the exact magic number, cache tag, opcode table digest, argument flags and inline-cache shape. The encoder remaps only actual canonical opcode bytes (not tracing-only `INSTRUMENTED_*` overlays), keeps `CACHE` and `EXTENDED_ARG` fixed, and emits per-code-object fixups containing the offset, expected stored byte and original byte in the encrypted marshal payload. The generated loader validates each fixup and restores original opcode bytes before execution. It is not an alternate VM and must never be used across CPython minors.
- The payload uses that interpreter's own `marshal` and a self-contained reversible compression/XOR/add/rolling-XOR loader. `.pyc` output uses the selected interpreter's magic and timestamp header.
- Per-build caches are bounded to 128 code-layout records and 1 MiB. Folder regression covers 80 source files and reports elapsed time.

## Explicit migration fence

This is not a claim that every legacy CPython 2.7/3.8 obfuscator flag is portable. Unadapted opaque loaders, MCS opcode replacement, runtime opcode remapping, anti-debug, and unsupported hardening flags are rejected with their feature names rather than silently interpreted through a foreign opcode table. Cross-minor tests require an exact installed interpreter; the current environment has 3.12 and 3.13 but does not have CPython 3.11, so 3.11 remains not yet runtime-verified.

## Tests

Run under each installed target CPython (for example `py -3.12 -m unittest tests.test_py3x_backend tests.test_python3_target_runtime tests.test_target_versions -v`). Tests exercise exact minor selection, wrong-minor rejection, CLI cross-minor dispatch, source semantics, all concrete dead-code shapes, marshal-loader execution, `.pyc` magic, recursive nested `co_names` and fast-local pool rewrites, 3.13 packed local operands, `EXTENDED_ARG` preservation, bounded layout cache, and the 80-module folder performance case.


## Exact-runtime verification status

CPython 3.12 and 3.13 pass the native backend, AST folder rename, OPMCP v3 package/runtime, and 80-module performance tests. A fresh 80-module `fast` AST/native-pool harness measured 8.204s ordinary / 7.781s with OPMCP v3 on 3.12, and 8.547s / 9.500s on 3.13, under the 60s/90s bounds. CPython 3.11 is registered and uses the same target-isolated code path, but no 3.11 executable is installed in this environment; its runtime compatibility remains explicitly unverified.
