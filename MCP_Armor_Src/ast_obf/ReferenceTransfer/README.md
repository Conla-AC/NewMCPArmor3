# 引用混淆（纯源码）

参考仓库 b.txt 的字段/方法引用隐藏思路，扩展已有加密解析器。
读取通过解码后的名称调用 getattr；普通单目标属性赋值通过 setattr；单目标删除通过 delattr。
方法仍按 Python 原始绑定规则调用。缓存仅存解码名称，不缓存字段值或绑定方法，支持后续修改与描述符。

赋值按“右值 → owner → 写入”执行，不重复计算 owner。私有/双下划线属性、复合赋值、
解包和多目标写入不改写。类/模块 owner 仍是原来的对象表达式，不声称像 Java invokedynamic 那样隐藏所有类身份。

生成代码只用源码函数、普通导入与 getattr/setattr/delattr；不生成 exec/eval/compile、marshal、CodeType 或 FunctionType 动态执行。
构建阶段的 AST 编译校验不是生成代码。引用 helpers 使用真实 builtins，避免用户覆盖 getattr/len 等名字导致错误。

开关 `source.reference_obf`；可选 `source.reference_writes`；数量上限 `source.reference_limit`（0 不限）及 `source.reference_variants`（2–6）。
Easy UI 已提供开关与预算；furious 默认打开读写，但显式配置仍优先。

## 复杂目标支持

引用写入开启后，复合赋值、链式赋值、解包赋值、批量删除、for/with 绑定目标可使用加密名称的下标代理。保留 Python 自己对 RHS、owner、getter、原位运算、setter 的执行顺序，不用手写临时局部变量模拟。

简单属性写入仍走较轻的 setter；复杂写入会产生短命代理对象，存在额外调用开销。私有/双下划线名称、动态反射字符串与未知元编程边界保持不改写，不声称消除所有明文。
