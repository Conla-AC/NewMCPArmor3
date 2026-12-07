# 原生字节码最后一批

四个独立开关（none 默认关闭，furious 开启，Easy UI 同步）：

* `--bc-runtime-state`：新增一个私有 FAST 槽，入口初始化；每条已证明的 CFG 边用 XOR 差值更新，合流与循环均更新。缓存小整数 LOAD_CONST 由运行时状态恢复，保留 CPython 2.7 的小整数身份。
* `--bc-instruction-schedule`：仅交换块内两个独立、首次且唯一写入、非参数局部的不可变常量赋值。拒绝覆盖对象/析构/依赖读取。
* `--bc-call-bridges`：已求值的有限位置参数组装为 tuple，转为 CALL_FUNCTION_VAR 或带空 dict 的 VAR_KW。关键字调用不重写；不复制用户函数调用。
* `--bc-region-routes`：有栈证明的跳转边拆成状态更新跳板和共享目标网关；按最多 8 个原块分组排布网关，打乱区域与组内物理顺序。不是完整 CFG 全平坦化。

advanced 阶段在 live 后、不可达投射前执行。异常区域、生成器、闭包、反射函数、BREAK/CONTINUE/EXTENDED_ARG、不完整栈证明均保守跳过此阶段，不影响已有安全周边变换。
分支目标、表索引、栈深、总增长预算及 16 位参数必须验证，通过才提交；失败返回原阶段输入。
它只支持目标 CPython 2.7 指令语义，必须先于网易 opcode 映射。不可在 Python 3 原生解释器运行这些指令。
