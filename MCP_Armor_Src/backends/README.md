# Target backends

Shared AST and register-VM remain in `ast_obf`. `compat/targets.py` selects the output ABI independently of the host. `compat/target_backend.py` dispatches to a matching interpreter. Existing `compat/py27_worker.py` and Python 2.7 transforms are kept in place to avoid a destructive directory-wide migration.

`backends/py38` owns CPython 3.8 wordcode, jump/EXTENDED_ARG layout, stack validation, 16-field CodeType graph and loader runtime. It never imports 2.7 bytecode transformation algorithms. Shared preset names are parameters, not proof of support; `migration.py` rejects enabled features awaiting a verified adapter.

The bundled AST unparser is derived from CPython v3.9.21 under the included PSF license, with a local 3.8 AST-wrapper adapter. No interpreter module is monkeypatched.
