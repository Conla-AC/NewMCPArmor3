# CPython 3.8 native adapters

- `wordcode.py`: 2-byte codec, preserved redundant EXTENDED_ARG, fixed-point labels, structural/stack validator and immutable build cache. Exception reachability and ordinary stack facts are separate.
- `transforms.py`: symbolic stack-proof sequence windows; once-only conditional inversion; loop-safe block layout.
- `metadata.py`: actual 3.8 annotation/default/keyword-only MAKE_FUNCTION suffixes; ABI-aware metadata with tree reflection fence.
- `audit.py`: read-only known-noise elimination and bounded constant recipes. Output is normalized IR, not executable bytecode or a resistance/security score.
- `legacy.py`: append-only decoys, immutable arena access, table/local-slot permutation, redundant prefixes. Private slots never replace argument slots; closures retain their layout.

Hardening and legacy adapters return unchanged input on unsupported control-flow or failed verification with explicit reports. This matches the original per-function safety contract, not a blanket unsupported-feature bypass. `migration.py` still blocks legacy features with no adapter at all; full 3.8 goal remains unfinished.

OPMCP v2 stores a reversible opcode permutation for 3.8, not a new interpreter ABI. Its frozen table is not borrowed from whichever host imports this project. Never execute the stored form directly.


## Native lazy capsules and outer carriers

`capsules.py` extracts independent encrypted/sealed 16-field code graphs, leaving
signature-compatible Python 3.8 wrapper code in the parent. Wrappers retain
positional-only, keyword-only, variadic and keyword binding, default values,
annotations, docstrings, real closure cell identity, `nonlocal`, `__class__` /
`super()`, generator send/throw/close/return, coroutine await, async-generator
asend/athrow/aclose and iterable-coroutine flags. Selection honors include,
exclude, ratio and module-wide function budget. The loader implements call,
once, count and adaptive retention, optional cross-payload keys, bounded payload
rotation, carrier swaps and manager/route proxies. `.compat.json` includes
`lazy_capsules.selected`, selected IDs/names and explicit skip reasons.

`outer_runtime.py` composes the 12 outer options as actual native closure,
index/tuple/default carriers, MethodType, dynamic classes, descriptors, callable
objects, frame-local namespaces, staged generators, generator-frame carriers and
exception-token handoff. These are loader-entry mechanisms, not dummy decoys.

Python 3 AST VM keeps lexical trees with nonlocal writes or unsupported nested
signatures native rather than corrupting them via the Python 2 closure lifter.
Its report names the fence; bytecode hardening and lazy capsules still apply to
these code objects. Native Python 3 generators preserve their protocol instead
of losing arguments in the old generator-desugar path. No arbitrary Python
construct is claimed to be VM-virtualizable.
