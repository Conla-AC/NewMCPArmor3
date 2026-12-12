# AST 预设

预设位于 `registry.py`，不是 VM 指令表，也不是 81 套独立 VM 引擎。
当前源码只有 1–8 个 VM 方言的配置，没有发现原有的“81 个 VM 预设”。
本次新增 81 个组合预设（`mix-01` 到 `mix-81`），加上 4 个命名预设及 `none`，共 86 个选择。

| 名称 | 语义替换比例 | 每个目标作用域死代码块上限 | 块宽度 | 每模块新增死代码 AST 节点预算 | VM 选择比例 |
|---|---:|---:|---:|---:|---:|
| fast | 25% | 1 | 2 | 512 | 默认关闭 |
| balanced | 50% | 2 | 3 | 2048 | 25% |
| strong | 75% | 4 | 4 | 4096 | 50% |
| furious | 100% | 8 | 8 | 8192 | 85% |

组合预设采用四个三档维度：语义比例 25/60/100，死块数 1/3/6，宽度 2/4/6，VM 比例 15/40/70。
VM 仍按可支持语法、热路径、函数规模和已有资源预算筛选，比例不是覆盖保证。
`furious` 另启用加密引用读写、整数改写；balanced/strong/furious 还提供字符串与调度选项。
显式 CLI/YAML 参数覆盖预设；既有 Easy UI 配置不自动升级为猛烈档。

## CLI / YAML

```text
python -m MCP_Armor_Src INPUT -o OUTPUT --folder --ast-preset furious
```

```yaml
source:
  ast_preset: furious
  semantic_replace: true
  semantic_ratio: 100
  semantic_limit: 512
  dead_code: true
  dead_code_blocks: 8
  dead_code_width: 8
  dead_code_budget: 8192
  reference_obf: true
  reference_writes: true
  reference_limit: 512
  reference_variants: 3
```

语义替换只反转 if/条件表达式的分支与单次真假判断，以及单个 is/is not 比较。
不把任意对象的 == 替换成 !=，不重复求值函数调用，不假设重载算术等价。
死代码有 if、while、嵌套 if 三种模板，只含不可达表达式，不引入用户局部变量或字段。
模板放在 VM 与辅助函数插入之后，避免对新死代码再做 VM 分析；保留文档字符串和 future 导入顺序。
热回调和合成函数被跳过。猛烈档会增加输出体积、构建时间及潜在运行开销，应按项目测试。

## 性能

XOR、字符串拆分、常量池仅在实际修改 AST 时执行该阶段的完整 smoke 校验。
初始校验、真正变换后的签名/文档字符串/编译校验不变；未关闭任何选定的混淆层。
新功能默认关闭，选择猛烈预设不是“同时更强且零成本”的承诺。

## 死代码与语义模板扩展

source.dead_code_preset：classic、branch、loop、exception、data、mixed、storm，共7个内容预设、9种 AST 结构。storm 轮换全部形态；和密度、块宽度、总节点预算独立配置。

语义替换新增4种缓存区间整数字面量改写（-5..256），以及 not 和 while 条件的单次真假协议变形。身份比较中的常量不改写；不对任意对象做算术代数替换。

UI label: Dead code projection. Existing dead_code/dead_code_preset keys remain backward compatible.


## Concrete template catalog (not mode presets)

- `dead_code_templates.py`: 144 individually named templates, formed from 9 AST skeletons, 4 always-false guards, and 4 dead payload shapes. These names can be selected as template IDs; legacy labels are compatibility groupings.
- `SemanticTransfer/semantic_templates.py`: 29 individually named recipes (13 integer, 5 boolean, 11 finite-float). The integer catalog includes zero/identity, bit-mask, shift, and multiply/divide shapes; finite-float candidates are admitted only when exact round-trip equality holds. Python 2 integer recipes are filtered when an intermediate would promote `int` to `long`.
- UI mode presets remain a small set of convenience bundles; they do not replace or enumerate the concrete template IDs.
