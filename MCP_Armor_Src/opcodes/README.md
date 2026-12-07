# OPMCP v1

`.opmcp` 是数据包，不包含可执行 Python。默认替换目标为网易 Python 2.7 V1。

目录职责：`netease.py` 保存从原代码分离的网易映射；`mapping.py` 执行映射；
`package.py` 负责有界解析与封装；`__main__.py` 提供导出/检查命令。
不再为加载 opcode 导入整个 modmain_fuser，也不执行目录中找到的 opcode_map.py。

## 二进制布局

| 偏移 | 长度 | 内容 |
|---:|---:|---|
| 0 | 5 | ASCII `OPMCP` |
| 5 | 1 | 版本 1 |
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
