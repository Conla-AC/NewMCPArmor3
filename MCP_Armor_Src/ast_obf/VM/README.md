# VM 最后一批（2026-12-07）

## 已接入主流水线

- 68 个基础操作；27 个 `*_STORE` 融合操作（真正减少 IR 指令及分派次数，保留临时寄存器写入顺序）。
- 每个逻辑操作有原型、V1、V2，共 285 个映射槽。V1 改寄存器读取形式，V2 交换物理 B/C 字段并对应改变处理器。不是 285 种独立算法。
- table / tree / bucket 三种分派，auto 按方言随机选择；块 handler 和 compact handler 均支持。
- 块入口物理寄存器置换，异常边使用逻辑寄存器。超过 128 个寄存器或单块时不建立置换表，避免无意义开销。
- 只调度无副作用、不同目标的不可变常量加载；不交换用户运算符和可能抛错的局部读取。
- 三种调用桥外形；Python 2.7 / 宿主 Python 3 的调用 AST 分开处理。重复关键字保留 TypeError。
- IR 审计实际执行去别名、拆融合、恢复跳转索引，并与调度后的原 IR 比较；不等则拒绝该变换。此检查不是不可逆性或抗反编译证明。
- 修复生成名与用户参数冲突、分桶初始化先后、全局名检查的提前回退、with 临时局部收集/退出参数。

## 自定义 .vmmcp

`opcode_file/vm_default.vmmcp` 是无加密、无文件头、只有名称到整数的 JSON 映射。
必须包含全部 285 个槽，值互异且在 1..0x6fffffff；拒绝重复 JSON 键、布尔值、超过 64 KiB 和未知槽。

```text
python -m MCP_Armor_Src.ast_obf.VM.isa new.vmmcp
--source-vm --source-vm-full --source-vm-opcode-file opcode_file/vm_default.vmmcp
--source-vm-dispatch bucket --source-vm-flow-constants
--source-vm-report-file vm_report.json
```

导出拒绝覆盖已存在文件。默认不指定映射时仍使用随机 opcode。
映射不是原生 Python opcode，不替代网易 `.opmcp`。VM 解释器与自己的 IR 是同一个主流程；旧 `bytecode_obf/VM` 不应冒充已接入的主 VM。

布尔开关：`--[no-]source-vm-superops`、`handler-variants`、`register-banks`、`schedule`、`call-bridges`。
Easy UI 已同步，旧 MCP_Armor_UI 未修改。
报告是单次源文件变换的 JSON 列表：虚拟化的指令数/融合数/变体/分派/审计，以及原生回退原因。目录构建请为各模块指定独立报告路径，否则同一路径保留最后一次写入。

## 全局范围与边界

full 的含义是全模块遍历所有**合格函数**，不是所有 Python 语法无条件 VM 化。
热函数、宿主 ABI/dunder、私有名称改写、不可表示的闭包/生成器形态、复杂 finally 退出、多重调用解包、超预算及不安全全局引用仍可回退原生。报告保留原因，不把回退算作已虚拟化。
模块导入/类定义仍原生执行。不得宣称整个解释器、所有语法已被替换。
AST VM 样本没有 exec/eval/compile，也没有原生字节码替换。

## 性能

消除每条 handler 的位置修复和插入 helper 后的重复修复；只在模块收尾修复一次。
仅生成模板实际使用的临时名，非调用操作不做调用桥遍历。所有缓存/变换均不复用可变用户 AST。
80 个小模块的同功能候选前后基准及 cProfile 存在验收目录；不能把该微基准换算为真实 80 文件工程的耗时承诺。
