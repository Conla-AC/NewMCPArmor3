# Target backends

Shared AST and register-VM remain in `ast_obf`. `compat/targets.py` selects the output ABI independently of the host. `compat/target_backend.py` dispatches to a matching interpreter. Existing `compat/py27_worker.py` and Python 2.7 transforms are kept in place to avoid a destructive directory-wide migration.

`backends/py38` owns CPython 3.8 wordcode, jump/EXTENDED_ARG layout, stack validation, 16-field CodeType graph and loader runtime. It never imports 2.7 bytecode transformation algorithms. Shared preset names are parameters, not proof of support; `migration.py` rejects enabled features awaiting a verified adapter.

`backends/py3x` is the separate CPython 3.11/3.12/3.13 implementation. It probes and runs the exact minor-version interpreter, builds a native marshal loader, and currently applies a length-preserving constant-pool index permutation. Unsupported legacy bytecode and loader features fail closed through `migration.py`; they are not silently run with Python 2.7/3.8 opcode tables. The available checkout has verified 3.12 and 3.13 runtimes; CPython 3.11 still requires its own installed or bundled interpreter and an actual runtime test.

The bundled AST unparser is derived from CPython v3.9.21 under the included PSF license, with a local 3.8 AST-wrapper adapter. No interpreter module is monkeypatched.
