# MCPArmor private target runtimes

- Default target: 2.7.18. Additional target: 3.8.x (bundled CPython 3.8.10).
- This pack is Windows x64; it does not require installed Python, PATH, pip,
  registry entries, network access, or user-supplied version interpreter paths.
- Keep this complete directory beside the CLI / EasyUI executables. The loader
  checks manifest format, path containment, file SHA-256 and runtime version,
  architecture and bytecode magic before starting a worker.
- `mcparmor_worker.zip` contains MCP_Armor_Src Python source for target workers.
  It avoids importing host-ABI Nuitka extension binaries under a different ABI.
- PSF licenses are retained in each runtime directory. 2.7 additionally retains
  its supplied VC90 CRT manifest/runtime; 3.8 retains its VC runtime DLLs.
- Provenance is recorded per target in manifest.json. This pack was prepared
  from local CPython 2.7.18 x64 and Python.org 3.8.10 embedded x64 distributions.
- SHA-256 inventory detects damaged/inconsistent files; this is not a signed
  supply-chain trust guarantee. Distribute through a trusted release channel.
- Python 2.7 and 3.8 are end-of-life. These are compatibility build tools, not
  general-purpose servers; do not feed untrusted serialized requests to workers.

## Release maintainers

Create once from trusted local inputs (no downloads or pip):

```powershell
python build/prepare_runtime_pack.py --python27-home C:/Python27_64 --python38-home C:/Trusted/Python38Embed
python build/prepare_runtime_pack.py --refresh-worker --verify
powershell -File build/build_nuitka_three.ps1 -StageOnly
```

The full packaging script refreshes worker source and stages/verifies the pack
for both CLI and EasyUI automatically. Target users do not run these commands.
Only Windows x64 has been physically tested. External interpreters require the
explicit advanced `runtime_mode: external` setting; there is no silent fallback.
