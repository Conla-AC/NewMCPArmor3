# Bytecode V2：片段、审计与构建优化

这是现有 hardening 的增量，不是一个新的虚拟机，也不保证不可还原。

## 新开关

| CLI / YAML 名称 | 作用 |
|---|---|
| bc_sequences | 装载—装载—二元运算—存储窗口变形，保留求值顺序 |
| bc_sequence_limit | 每函数片段数量上限 |
| bc_template_repeat | 同一模板每函数重复上限 |
| bc_encoded_constants | 编码 CPython 2.7 缓存区间整数；其他类型保留对象访问变体 |
| bc_local_edges / bc_edge_limit | 条件跳转反转 + 显式桥接边 |
| bc_audit | 输出简化审计、命中数量、各阶段耗时和回退原因 |
| bc_randomize_build | 每次项目构建使用新 nonce，使布局随机变化 |
| bc_build_nonce | 非零时重放指定 nonce；0 使用新随机数 |
| bc_seed | 模板种子；和 nonce 一起决定新 hardening 阶段 |
| bc_analysis_cache | 构建内缓存不可变的解码记录，返回新指令对象 |

字段也可写为 bytecode_hardening 下不带 bc_ 的键；显式开关优先于预设。
strong / furious 默认开启新片段、整数编码、局部边和构建随机化；审计默认关闭。
Easy UI 已同步对应开关和上限。

## 顺序与预算

旧流水线先运行，新 hardening 的 live/poison 阶段随后在同一次递归中完成。
新增预算以进入新 hardening 时的每函数字节数为基准：
min(max_added_bytes, 原长度 × growth_percent/100)，两个新阶段共享这一个上限。
max_code_bytes 另作最终硬上限。旧流水线本身的增长不计入新增预算，不能宣称限制整个产品的输出文件大小。

局部条件边重写只处理 POP_JUMP_IF_FALSE/TRUE；复杂异常边、闭包、生成器和不支持的指令仍保守跳过。
审计和报告使用函数递归路径区分同名函数；报告中的 committed 和最终回退结果优先于候选数量。
固定 seed/nonce 只承诺本阶段可重放；若要重放整个旧流水线，仍需固定其他旧算法所用的随机状态。

## 简化验收

SequenceTransfer/audit.py 生成只读的归一化 IR，不直接写回可执行字节码。
可识别简单栈恒等模板、新片段模板、确定不可达区、纯整数/元组常量折叠和跳板链。
对复杂异常控制流返回 unsupported；它只是可消除结构的下界，不是专业反编译器或破解难度评分。

```text
C:\Python27_64\python.exe -m MCP_Armor_Src.bytecode_obf.SequenceTransfer SOURCE.py --output audit.json
```

该工具仅编译 SOURCE.py 后检查代码对象，不执行输入；检查最终变换后的代码用 bc_audit 构建报告。

## 常量的保守边界

不把任意字符串或非缓存整数解密成“值相同的新对象”。这可能改变 is、intern、字典键或引用生命周期的可观察行为。
本轮编码范围是精确 int 且 -5..256；字符串加密继续使用已有 AST StringTransfer/密文表。
无法静态证明安全的常量，不因开启 furious 而绕过此限制。

## 构建速度

- 解码缓存按精确输入字节索引；条目/字节数有界，每次构建结束释放；不缓存可变 CFG。
- CFG 广度遍历使用 deque。
- loader 没有任何待改名候选时，不再整文件分词；存在候选则保留原有精确 token 逻辑。
- ChaCha quarter-round 使用局部字变量、XOR 使用整数 bytearray；轮数、密钥、加密层完全不变，并与旧实现逐字节对比。

不要关闭校验换速度。基准必须同样本、同开关、固定随机状态，并同时验证输出字节和目标运行结果。
