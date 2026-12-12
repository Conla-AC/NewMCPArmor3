# OPMCP v1/v2/v3

`.opmcp` 是数据包，不包含可执行 Python。默认替换目标为网易 Python 2.7 V1。

目录职责：`netease.py` 保存从原代码分离的网易映射；`mapping.py` 执行映射；
`package.py` 负责有界解析与封装；`__main__.py` 提供导出/检查命令。
不再为加载 opcode 导入整个 modmain_fuser，也不执行目录中找到的 opcode_map.py。

## 二进制布局

| 偏移 | 长度 | 内容 |
|---:|---:|---|
| 0 | 5 | ASCII `OPMCP` |
| 5 | 1 | Schema version 1/2/3 (Python 2.7, 3.8 and 3.11+) |
| 6 | 16 | 随机 salt |
| 22 | 4 | 原始 JSON 字节数，大端 |
| 26 | 32 | 原始 JSON 的 SHA-256 |
| 58 | 余下 | Base64(zlib(XOR(UTF-8 JSON))) |

XOR key = SHA256(`MCPArmor.OPMCP.v1` + salt)，循环使用 key 字节。
这是公开算法的可逆混淆封装；SHA-256 检测损坏，不是签名认证，不能防止恶意重新打包。
文件上限 256 KiB，解压后的 JSON 上限 64 KiB；禁止重复 JSON 字段、无效版本、错误 Python 版本、
缺失/重复 opcode、重复目标值及运行模式不匹配。
`entries` 包含名称、标准值、目标值、是否有参数。参数长度按标准 opcode 元数据确定，不能按网易目标值阈值推断。

网易 V1 有 118 条有效映射；原表没有 STOP_CODE，包中明确标记 unsupported，不臆造第 119 条。
STD 包有 119 条恒等映射。历史 V2–V4 仅保留数据兼容，不作为本次验证的导出包。

```text
python -m MCP_Armor_Src.opcodes --export-dir opcode_file
python -m MCP_Armor_Src.opcodes --inspect opcode_file/netease_py27_v1.opmcp
python -m MCP_Armor_Src INPUT -o OUTPUT --opcode-file opcode_file/netease_py27_v1.opmcp
python -m MCP_Armor_Src INPUT -o OUTPUT --opcode-runtime std --opcode-file opcode_file/cpython27_std.opmcp
```

导出不覆盖已有文件。CLI/YAML 字段为 `opcode_file`，也支持 `bytecode.opcode_file`。
Easy UI 的“其他设置”可选择包，自动切换相应目标；空路径使用内置映射。
原生运行必须选择 STD；网易映射输出不能直接交给 CPython 执行。
`--no-opcode-replacement` 可显式关闭替换。包只在配置解析时加载一次，验证后的文档传给目标 worker。


## CPython 3.11+ OPMCP v3

Schema v3 is a data-only opcode alias map for one exact CPython minor (`3.11`, `3.12`, or `3.13`). It contains the interpreter magic number, cache tag, opcode table digest, `HAVE_ARGUMENT`, wordcode width and each opcode's inline-cache count. Mappings are bijective and only exchange canonical opcodes with the same argument/cache shape; `CACHE`, `EXTENDED_ARG`, and tracing-only `INSTRUMENTED_*` overlay opcodes are excluded. At build time the native py3x backend records each changed opcode offset, expected stored byte, and original byte in the encrypted marshal payload. The generated loader validates each fixup and restores original opcode bytes before execution. This is not a custom VM and a package from another minor is rejected.

Generate a package with the matching CPython runtime:

```text
py -3.11 -m MCP_Armor_Src.opcodes --export-dir opcode_file --python 3.11
py -3.12 -m MCP_Armor_Src.opcodes --export-dir opcode_file --python 3.12
py -3.13 -m MCP_Armor_Src.opcodes --export-dir opcode_file --python 3.13
python -m MCP_Armor_Src --target-python 3.12.x --opcode-file opcode_file/cpython312_std.opmcp INPUT -o OUTPUT
```

The 3.11 package must be generated under CPython 3.11 itself. The container's XOR/zlib/Base64 envelope detects accidental corruption but is obfuscation, not authentication.
