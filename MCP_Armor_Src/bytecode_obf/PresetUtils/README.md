# 强力字节码层（显式启用）

配置入口 `--bytecode-preset none|balanced|strong|furious`。默认 none 保持旧构建行为。
实现：`bytecode_obf/hardening.py`，预设与 12 个默认 emoji 在 `PresetUtils/registry.py`。

- 语义模板：对二元操作前的栈做六种等价排列/复制消除；不重复操作数求值，不改变二元运算顺序。
- 常量访问：独立镜像槽、元组容器索引、XOR 索引三种形式，返回原来的常量对象。
- 表乱序：重排 co_consts（保留文档字符串槽 0）和 co_names，更新全部相关操作数。
- 块重排：复用现有经过验证的基本块重排器。参数/fast-local/闭包槽位不参与“完全打乱”。
- 跳过区：原指令前加无条件 JUMP_FORWARD；其中放 LOAD_CONST、STORE_NAME、IMPORT_NAME、RETURN_VALUE、随机操作数和可选非法 opcode。
- 水印：跳过区常量和伪名称为 MCPArmor + emoji + 随机串。不会真的执行导入、赋值或提前返回。
- 默认 12 个 emoji，可追加自定义 Unicode 文本；不是图片文件或运行时表情资源。

### 配置

```yaml
bytecode_preset: furious
bytecode_hardening:
  semantic: true
  constants: true
  shuffle: true
  blocks: true
  poison: true
  invalid: true
  watermark: true
  watermark_text: MCPArmor
  extra_emoji: [自定义表情, 我的标记]
  ratio: 100
  interval: 6
  junk_width: 8
  island_limit: 16
  semantic_limit: 48
  constant_limit: 64
  growth_percent: 600
  max_added_bytes: 8192
  max_code_bytes: 60000
  max_blocks: 128
  seed: 77
  exclude: [On*, '*Tick*', '*Update*', '*Render*', '__*__']
```

CLI 同名开关使用 `--bc-` 前缀，例如 `--bc-interval 4`、`--no-bc-invalid`、`--bc-extra-emoji 自定义`。
所有显式值覆盖预设。Easy UI 提供对应开关、数值与文本项；关闭字节码层时强制停用这些阶段。

### 边界和验证

两阶段分别有增长预算，最终均受 max_code_bytes 限制；先变形真实指令，旧流水线处理后再插入跳过区。
闭包、生成器、复杂异常处理、EXTENDED_ARG、反射局部变量及排除的热函数会跳过，并记录原因。
每阶段验证所有可达指令、栈以及目标索引；无法证明时回退该阶段。不能把“选中100%”理解为所有函数必定修改。
调试输出 `[MCP_HARDENING]` 显示每个函数的命中、提交及回退。

非法 opcode 仍可能令第三方扫描器/反汇编器报错，这正是实验干扰的目标；只能保证检查过的跳过区不被正常执行，不能保证所有外部工具或网易版本兼容。
原生 CPython 2.7 执行测试与网易映射生成分开验证；真实网易客户端仍需现场测试。
构建和运行都有成本：猛烈档不承诺更快，也不是不可逆保护。

## 跳过区内容预设

独立字段 bc_dead_preset / bytecode_hardening.dead_preset：mixed、imports、returns、emoji、watermark、storm。storm 循环交替四类布局，减少连续模板雷同；其余预设针对指定内容或随机混合。均仅在无条件跳过区生效。

V2 settings and audit details: ../SequenceTransfer/README.md. strong/furious enable sequence windows, bounded integer encoding, local edges and per-build randomization.
