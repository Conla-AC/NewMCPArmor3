# AST 混淆目录

按职责组织实际实现，不使用重复实现或只转发的空壳模块。

```text
ast_obf/
├── pipeline.py                 # 阶段编排、校验、编译入口
├── analysis.py                 # 项目分析、热路径与调用组
├── emitter.py                  # AST 输出为 Python 源码
├── StringTransfer/             # 字符串、字面量保护分析
│   ├── literals.py             # XOR、字符串拆分、辅助代码
│   └── string_compare.py       # 字符串比较哈希
├── ConstantTransfer/
│   └── constants.py            # 常量池、整数常量改写
├── FlowTransfer/
│   ├── flatten.py              # 状态机平坦化
│   ├── scheduling.py           # 调用线性化、表达式调度
│   ├── exceptions.py           # 已有异常块改写
│   ├── dead_flow.py            # 不可达分支、相关辅助逻辑
│   └── predicates.py           # 内部调用组隐藏谓词
├── RenameTransfer/
│   ├── global_rename.py
│   ├── module_rename.py
│   └── names.py
├── FunctionTransfer/
│   ├── function_split.py       # 跨文件提取函数、方法
│   └── identity.py             # 函数身份编织、诱饵载体
├── ReferenceTransfer/
│   └── references.py           # 加密属性、方法引用
└── VM/                         # 原有 AST VM
```

## 使用与迁移

- 原 `ast_obf.control_flow` 的构建、校验、编译接口改由 `ast_obf.pipeline` 导入。
- 平坦化实现改由 `ast_obf.FlowTransfer.flatten` 导入。
- 原 `ast_obf.structure` 的输出器改由 `ast_obf.emitter` 导入；调度器改由 `ast_obf.FlowTransfer.scheduling` 导入。
- 原 `ast_obf.literals` 拆分为字符串、常量与异常三个职责，见上表。
- 重命名、函数、引用等使用所属分类中的模块路径。旧扁平模块路径不保留；外部扩展需要同步导入。
- 分类包的 `__init__.py` 不加载全部变换；调用方显式导入需要的模块。
- UI 开关、配置字段、变换执行顺序不变。只维护 `MCP_Armor_Easy_UI`，不调整旧 UI。

## 验证

目标 AST 组合变换在 Python 2.7 worker 上验证；Python 3.12/3.13 验证模块导入和宿主支持的校验接口。
`tests/test_ast_layout.py` 验证目录归属、全模块导入，以及目标运行时的组合变换结果。

## New modules

`SemanticTransfer/replacements.py`: single-evaluation rewrites.
`FlowTransfer/dead_code.py`: bounded late dead-code islands.
`PresetUtils/registry.py`: named presets and 81 combinations; see PresetUtils/README.md.
`ReferenceTransfer/README.md`: pure-source encrypted reference read/write rules.
# Build performance and string keys

AST smoke validation fuses coordinate repair with signature/docstring collection;
every changed stage still compiles for validation. Helper insertion repairs only
new subtrees. Output module-link auditing respects lexical shadowing and positive
`hasattr` guards, and retains contracts/source bytes rather than all expanded ASTs.

String encryption supports assignment values, `%s`, `%.2f`, mapping placeholders,
and `.format()` templates including short `%s`/`{}` below the general length
threshold. Formatting itself is not evaluated or rewritten during encryption.
Docstrings, identity-sensitive literals and SDK registration paths stay protected.

Optional `source.string_cross_key: true` / `--source-string-cross-key` (EasyUI:
Cross-string ciphertext keys) implies the shared encrypted string table. Each key
row is XOR-masked with a different record's ciphertext; reconstruction happens
before the existing decoder call. It adds obfuscation coupling, not authenticated
encryption or secrecy against a debugger. Single-record modules fall back safely.
It is off by default and never introduces recursive plaintext dependencies.

