# 共享密文字符串表

开启 `source.string_table: true` 或 `--source-string-table`。
与 `source.string_xor`、`source.reference_obf` 配合使用。balanced/strong/furious AST 预设默认打开。

每模块生成一张只含数据的 tuple 表：
- 字符串记录：解码器索引、token、密文、加密参数、Unicode 标记。
- 引用记录：加密属性名、site、seal、noise。

调用点读取表槽，不再内联这些密文和参数。原字符串加密器按值和 str/unicode 类型去重；
引用记录保留各调用点的 salt/flow 语义，不强行去重。
表名在全局 Rename 之后分配，避免与 Rename 结果碰撞。

这不是“所有字符都消失”：文档字符串、必须保留字面量的注册项、运行库自用字符串、
未选中的字符串和 AST VM 自身的内部名字表保留原有语义与布局。
仍采用现有字符串解码器的缓存/初始化机制，不引入 eval/exec/compile。
未启用字符串加密或引用混淆时，不会仅凭表开关收集普通明文。

## 统一 AST VM

Easy UI 只有 `vm_enabled` 一个 AST VM 开关，输出标准 `source.vm` 配置。
原 `vm_ir`/`vm_full` 配置仍可加载并迁移到高覆盖参数；`vm_extension` 迁移为普通 VM 开关。
CLI 的旧别名保留兼容。`--no-source-vm` 显式关闭全部 VM 别名；覆盖率、循环与方言参数保留。
