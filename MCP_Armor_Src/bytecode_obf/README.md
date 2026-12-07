# 字节码层职责目录

```text
bytecode_obf/
├── CodeTransfer/code_objects.py       递归 CodeType 混淆与延迟函数胶囊
├── InstructionTransfer/instructions.py 指令改写、跳转、索引与噪声
├── DecoyTransfer/decoys.py             伪代码对象、常量诱饵
├── FlowTransfer/
│   ├── bytecode_flow/                 当前控制流、抽象栈、语义模板和最终校验
│   └── cfg/                           旧 CFG 实现，保留算法但修正目标 opcode 导入
├── VM/vm.py                           字节码 VM
└── model.py                           公共 CodeType 重建模型
```

本次结构化不合并两套 CFG 算法，不修改其变换策略。29 个迁移文件经过 AST 比对，
仅改变模块导入路径；旧 CFG 的 opcode 元数据也改用固定 Python 2.7 表，避免 Python 3 宿主表污染。
旧扁平导入路径已迁移，外部扩展需要更新。目标 opcode 映射数据与包编解码独立放在 `MCP_Armor_Src/opcodes`。

See PresetUtils/README.md for the opt-in transactional hardening pipeline and bounded unreachable watermark/emoji islands.

V2: `SequenceTransfer/` owns window transforms, constant encoding, edge redirection and a read-only simplification auditor. `analysis_cache.py` contains build-scoped immutable decode caching. See `SequenceTransfer/README.md`.
