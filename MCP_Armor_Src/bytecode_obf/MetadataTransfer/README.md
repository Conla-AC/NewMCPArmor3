# CPython 2.7 metadata decoys

These switches are opt-in and run only in the CPython 2.7 target backend:

- `bc_signature_decoys` appends a bounded nested code object with generic-like
  names/docstring and an unreachable `LOAD_CONST; MAKE_FUNCTION 0; POP_TOP`
  sequence after a terminal opcode. It does not rewrite any reachable
  `MAKE_FUNCTION` or existing constant/name reference.
- `bc_metadata_anonymization` clears `co_lnotab`, changes `co_filename` and
  `co_name`, redacts the docstring and other unreferenced string constants,
  anonymizes unused `co_names`, and renames non-argument locals. Argument names,
  referenced global names, referenced constants, and bytecode operands remain
  unchanged. Reflection-sensitive functions are already excluded by the
  hardening eligibility gate.

Python 2.7 does not support function annotations; `MAKE_FUNCTION`'s operand is
the count of positional defaults. Consequently the Java-style annotation
bitfield technique described in `b.txt` is not a valid Python 2.7 operation.
Changing a live operand would change defaults/stack behavior and is deliberately
not done. The decoy is inert and has a matching zero-default function instead.

Anonymization changes introspection and traceback metadata by design. Keep the
switch off when applications inspect `__doc__`, `__name__`, local-variable
names, source filenames, or line numbers; static eligibility checks cannot
prove that every indirect reflection path is absent. Literal strings and live
globals are program data, not safe metadata to replace; the existing AST
StringTransfer and opcode table shuffles cover their respective
transformations.
