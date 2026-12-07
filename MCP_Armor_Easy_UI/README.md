# MCP Armor Easy UI

轻量档位界面：AST 与字节码独立调节，网易模式/原生模式，以及多文件夹/单个 PY 输入。

启动时会居中显示 `assets/Logo.png` 无边框加载画面 3 秒；较小屏幕自动等比例缩小，随后切换到主界面。

Splash 显示期间会并行执行 HWID 授权验证。验证通过后进入主界面；未授权、到期、Gitee 授权服务器或淘宝时间 API 异常时显示具体原因和 HWID，自动复制 HWID 后结束 Easy UI。运行混淆时 CLI 后端仍会再次验证。

## 档位

AST：关闭、低强度、中强度、高强度。可选 Rename、字符串 XOR/分割、调用链拆分、常量池、轻量噪声和 AST VM。低档关闭 VM；中档默认虚拟化约 12%；高档约 28%，并限制函数规模与数量以控制启动性能。VM 已支持闭包/嵌套函数、lambda、with、try/finally、生成器（按排除规则跳过热路径）；界面可直接调整 VM 比例；完整 VM 与实验性反调试仍不进入 Easy UI。

字节码层始终开启，只有低/中/高三个档位：

| 档位 | ByteCode_Flow 与结构 |
| --- | --- |
| 低强度 | CFG 25%，最多 2 条边；栈等价噪声、条件跳转反转；低密度 JMP 花指令和 oparg 错位 |
| 中强度 | CFG 50%，块种子 35%；双段跳板、不透明谓词、冷函数诱饵岛、分片和引用表 |
| 高强度 | CFG 75%，块种子/块重排；实块重排、索引池洗牌、延迟常量、槽位幻象和多层跳板 |

“JMP 花指令”由 taken-jump poison 实现：跳转落到可跳过的非法 opcode 行；`oparg_poison` 同时写入错位/越界操作数。密度在档位中递增，便于在性能和强度间选择。

界面会直接显示 ByteCode_Flow 密度滑块、最大边数、块种子、块重排和循环分发选项；JMP 花指令与 oparg 错位固定开启。

网易模式使用 cPickle loader 与 V1 opcode 映射；原生模式仍保留字节码 loader，但使用标准 opcode/function loader，不启用网易映射。

## 排除与 AntiDebug

- “附加排除”支持逗号、分号或换行分隔，可填写 `importer.py`、`ui/*.py` 等路径模式；内置的 `modMain.py`、`config.py`、`__init__.py` 排除仍保留。
- 网易模式可开启 `AntiDebug（原生 _chacha + manifest UUID）`，它会启用 ChaCha payload，并将解密绑定到网易原生 `_chacha` 行为和最近行为包 `manifest.json` 的 `header.uuid`。
- 开始运行前会校验 manifest UUID；原生模式自动关闭该项。

## 启动

```text
python -m MCP_Armor_Easy_UI
```

运行配置写入 `%LOCALAPPDATA%\\MCPArmor\\easy_run_config.yml`。
“Python 2.7” 可选择解释器的 `python.exe`；路径会写入配置的
`runtime.python27`，下次启动会自动恢复。

“构建前静态检查”默认关闭，调试期间可跳过网易模块白名单检查；
正式构建前勾选后，配置中的 `static_check.enabled` 会恢复为 `true`。

## 冒烟测试

```text
python tests\\run_easy_ui_profiles.py
python tests\\run_easy_ui_profile_obfuscation.py
```

## 本地 HWID 策略（`isFree`）

程序启动时会优先读取可执行文件旁的 `i.txt`/`hwid.json`；也可以通过
`MCPARMOR_HWID_FILE` 指定策略文件。策略中的顶层 `isFree` 控制授权路径：

```json
{ "isFree": true, "hwid": {} }
```

`isFree: true` 直接进入免费模式，不采集或校验 HWID，也不请求网络时间；
`isFree: false`（或缺失）继续执行 HWID 表和到期时间检查。CLI、Full UI、
Easy UI 使用同一套策略。Nuitka 发布目录会自动复制 `i.txt`，无需重新编译即可
更新策略。\n

## 后端构建性能

Easy UI 自动使用优化后的 `MCP_Armor_Src`，不需要额外开关，也不会降低混淆档位。
AST 阶段保留签名、文档字符串和编译校验，仅合并重复的位置修复遍历；
旧版 payload 编码合并多次扫描，保持存储字节和解码器格式不变。
后续 UI 功能只同步此目录，`MCP_Armor_UI` 不在维护范围内。

仓库根目录提供可重复的目标 worker 基准：80 文件、960 函数、原生模式、
AST/字节码中档、固定随机种子。

```text
python tests/benchmark_obfuscation.py --python27 C:/Python27_64/python.exe --files 80 --runs 3
```

使用 `--root BASELINE_CHECKOUT` 可在同一机器对比原版工作副本。
结果是合成样本测量，不代表真实插件的固定提速比例；此基准不含 UI 启动、
授权检查、控制端审计和部署。应使用真实项目和实际档位再次验收。

## AST 目录维护

AST 实现已按 StringTransfer、ConstantTransfer、FlowTransfer、RenameTransfer、FunctionTransfer、ReferenceTransfer 分类；VM 保持独立。此调整不改变界面开关或配置字段。开发导航见 MCP_Armor_Src/ast_obf/README.md。

## 新增 AST 与 opcode 设置

混淆设置提供 AST 预设（fast/balanced/strong/furious、mix-01 至 mix-81）、语义等价替换、死代码投射和加密引用读写；可调比例与节点预算。AST 关闭时这些功能和 VM 均关闭。猛烈档需手动启用。

其他设置提供 .opmcp 文件选择；默认网易 opcode 替换。空路径使用内置网易 V1，原生模式使用 STD 包。选包时自动识别目标并校验；保存、加载配置会保留 opcode_file。

## 字节码猛烈强化与统一 VM

混淆设置新增独立字节码预设和所有 bc_* 密度/预算项、自定义水印及额外 emoji。默认包含12个 emoji。非法 opcode 仅在无条件跳过区域，实验档需目标引擎验证。

AST VM 合并为一个开关，旧 VM-IR/扩展配置兼容迁移。新增共享密文字符串表开关，集中字符串和引用密文记录；不引入动态执行。

## Bytecode V2

Hardening settings now expose sequences, encoded_constants, local_edges, audit, randomize_build, analysis_cache, sequence_limit, template_repeat, edge_limit and build_nonce. New phases share one per-function growth budget. Build nonce 0 selects a new nonce; a nonzero value replays that hardening layout with the same seed. See MCP_Armor_Src/bytecode_obf/SequenceTransfer/README.md for boundaries.


## 内置构建运行时

默认 `runtime_mode: bundled`，随包自带 Windows x64 CPython 2.7.18 和 3.8.10。
QLearn 只需选择目标版本，无需安装 Python、联网下载或填写解释器路径。
必须保留发行包的 `runtimes` 目录；缺失或校验失败会明确报错，不自动切换系统 Python。
旧的 `python27` / `python38` 路径仍可保存，但仅在 `runtime_mode: external` 时生效。
外部路径默认隐藏；默认目标仍为 2.7.18。
# Symbol outline workspace

After choosing or dropping a file/folder, the centre drop hint becomes a read-only
symbol outline. Select a file in the left tree to preview that file; the build
input remains unchanged. The top-right selector switches between:

- `py`: Python-style class/function signatures and `name = ...` variable entries.
- `pysee`: display-only pseudo-syntax such as `public func c7(a):` and `int d`.

Only declarations are shown: no function bodies, docstrings, literal values or
default-value expressions. Local variables and methods are nested by scope.
Types are hints inferred from annotations or simple literals, not a type checker;
`public` is presentation syntax, not an inferred Python access modifier.

Preview tokenizes source without importing/executing it, including Python 2 print
and tuple-argument syntax. Bytecode inputs are not executed or decompiled. Reads
run in a background worker, mode changes reuse the parsed outline, and stale
results cannot overwrite a newly selected file. Folder previews cap at 80 files,
1 MiB per file and 4000 symbols; choose an individual file for a focused outline.

# Dialog repair

Restored the damaged Chinese VM/bytecode labels and opcode-package hint.
All bytecode switches have display labels; unknown future switches fall back
to a readable key instead of aborting the settings dialog before its buttons
are created. Footer actions wrap at narrow widths and remain outside the
scrolling options area.

The final confirmation `Start!` button is green when enabled, blue on hover,
orange while pressed and grey when disabled. Both source-backup and config-review
checkboxes are still required. These changes affect EasyUI only.

