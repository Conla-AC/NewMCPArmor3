# 整数语义 IR / woven

支持 CPython **2.7.18** 与 **3.8.x**，各自独立编码、修复跳转和验证栈。
沿用内置运行时；不是把某一版本的字节码直接搬到另一版本执行。

## 五项功能

1. `synthesis`：在有界等价图中生成片段，记录每一步规则；选中后独立重放证明链。
2. `value_shares`：私有整数状态使用 XOR / 加法 / 减法三种表示。
3. `dependency_weave`：真实常量/索引访问前更新状态，掩码依赖相邻状态；循环和分支任意访问次数均保持解码不变量。不是单纯死代码。
4. `region_grammar`：按已验证 CFG 区域分配表示和 bitwise / arithmetic / mixed 规则，限制函数内残余模板重复。
5. `selection_audit`：按局部简化残余形、重复次数和目标指令成本选择，拒绝可完全折叠或超预算候选。**不是完整 e-graph，也不是破解强度评分。**

这套变换只对编译器自有的精确整数状态运算。原有用户运算、操作数求值顺序不变，不重写任意对象的 `__add__` 等协议。缓存小整数可重建，其他常量保留原对象并通过 tuple arena 取回；不把字符串重新构造为可能改变身份的副本。

## 使用

EasyUI 的字节码强化预设选择 `woven`，或 CLI：

```text
python main.py input.py -o output.py --target-python 2.7.18 --loader-mode function --opcode-runtime std --bytecode-preset woven
python main.py input.py -o output.py --target-python 3.8.x --bytecode-preset woven
```

从仓库根目录运行上述入口。2.7 的纯源码 loader 路径本来不运行字节码变换；不要将其误当成字节码输出。网易目标沿用项目原来的 opcode 配置，不应照搬示例的 `std`。

五项均可独立开关（`--bc-synthesis` 等），并可用 `--bc-ir-sites`、`--bc-ir-candidates`、`--bc-ir-nodes`、`--bc-ir-repeat`、`--bc-ir-banks`、`--bc-ir-budget-bytes` 控制。旧预设和默认开关不变。默认排除 `On* / *Tick* / *Update* / *Render* / __*__` 热点。

## 安全边界与报告

- 只处理可证明的优化函数区域；模块体、异常区域、闭包、生成器/协程、反射敏感函数及无法验证的 CFG 保留原指令并报告 fence。
- 所有阶段共享原函数增长预算；最终失败整函数回退时，IR 报告也标记 `committed=false / rolled_back=true`，不能把尝试次数当成实际应用量。
- `.hardening.json` 记录实际应用函数/站点、证明、规则、残余形、耗时、拒绝原因和回退；3.8 仍保留 `.compat.json`。
- 密钥和状态都在客户端产物中，可以被更强的静态/动态分析恢复；本模块不承诺不可还原，也不提供密码学保护。
- 有运行开销和构建开销，`woven` 不适合无差别套用逐帧热点。降低站点/候选数可控制成本。

## 可复现实测

用实际目标解释器运行 `tools/benchmark_semantic_ir.py --files 80 --calls 5000 --json report.json`。
比较 baseline / strong / woven 的编译+强化时间、模块执行时间、热调用时间、输出校验和、字节数、候选拒绝和残余形重复数。
这是合成原生模块基准，不包含整个 AddOn 的 AST、资源复制或打包时间；不能用其秒数承诺真实项目构建耗时。微小值应增加调用量后复测。

本机单次 80 模块 / 100000 次调用结果（不能当作性能保证）：

| 目标 | strong 构建 | woven 构建 | 原始热调用 | woven 热调用 |
| --- | ---: | ---: | ---: | ---: |
| 2.7.18 | 0.868 s | 7.632 s | 0.070 s | 0.580 s |
| 3.8.10 | 0.647 s | 4.095 s | 0.072 s | 0.337 s |

三种配置的输出校验和均为 12650000。该短函数样本下 woven 的运行代价明显，应按热点排除和预算做取舍。证明边增量校验及单次证明内子表达式缓存减少了重复构建工作，未取消最终独立证明链和字节码验证。
