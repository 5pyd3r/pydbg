# pydbg 代码审查存档（2026-11-27）

一次全仓审查的记录：发现了什么、当时的实现是什么样子、以及此后每个发现落到了哪个 PR。
存档用途——**它描述的是审查当时的代码**（`1b85272`），不是现在的 `master`。

| 项 | 值 |
|---|---|
| 审查对象 | `master` @ `1b85272`（PR #118 `feat/analysis-phase6` 合并后的 tip） |
| 审查时间 | 2026-11-27 22:24 起 |
| 范围 | `src/pydbg` 23,355 行（102 个 `.py` + Cython `.pxi/.pxd/.pyx` + LLVM 后端 C++）、`tests/` 24,825 行（75 个 `test_*.py`）、构建脚本；仓库共 467 次提交 |
| 方法 | 12 个分区并行评审（每区完整通读其文件）+ 主评审人手工复核跨区不变量 + 关键结论逐条回到源码验证 |
| 工具面 | `flake8 src/ tests/ --max-line-length=120` = **0 问题**（CI 的 lint 门槛干净，故以下全是 lint 看不到的问题） |
| 结果 | 44 条硬性发现（7 组）+ 约 18 处判断性气味（10 组）；后续拆成 22 个 PR（#119–#140）全部合并 |
| 处置后状态 | `master` @ `1763f7f`，CI 全绿；无扩展环境下套件 `1281 passed / 457 skipped / 0 failed` |

## 1. 依据与判据

审查使用的"标准"来自仓库自己的文档，排序即优先级：

1. **`README.md` §开发**：`flake8 src/ tests/ --max-line-length=120`（CI 强制执行）。
2. **`CLAUDE.md`**：分支与 PR 流程、CI 失败分类、决策分级。
3. **`docs/architecture.md`**：分层与依赖方向、ADR-0001 导入边界、ADR-0002 门面边界、ADR-0004
   生命周期（`teardown()`/`discard()` 契约与固定撤销顺序）、单一真相表、事件循环与 `HandleOutcome`、
   "模式按次判定不锁存"、内部一律 RVA、`file_layout` 是布局的唯一计算点。
4. **`docs/analysis-coverage.md`**：诚实性原则（覆盖率与重叠成对报告、不可判定显式呈现、降级不静默）、
   各族完成判据、Phase 1–6 的验收条款。
5. **`docs/KNOWN_ISSUES.md`**：已记录的现状与已接受的限制（审查中不作为发现重复提出）、
   skip 的三族声明规则（`optional dependency:` / `environment:` / `target not built:`）、
   版本三处一致由 `tests/test_packaging.py` 强制。
6. **Fowler 气味基线**（*Refactoring* 第 3 章）：仓库文档覆盖基线；基线项一律为"判断性"，
   且"可能"字样必须出现。

工具已经能抓的（行长、未用导入、空白）不作为发现；结构性、契约性、跨文件一致性的问题才在范围内。

## 2. 标准轴：44 条硬性发现

每条给"位置 — 问题 — 违反的依据"。位置是审查当时（`1b85272`）的路径与行号。

### A. 内存安全与缓冲（Cython 层，7 条）

1. `cython/_symbol.pxi:35,66` — `malloc(sizeof(SYMBOL_INFOW) + MAX_SYM_NAME)` 只给名字区 2000 **字节**，
   而 `MaxNameLen = 2000` 是 WCHAR **计数**；dbghelp 最多可写约 4000 字节 → 堆越界写。
   同文件 `:53,:86` 按 `NameLen * 2` 回读同域越界。
2. `cython/_symbol.pxi:16,34,101` — 交给 `*W` API 的 `utf-16-le` 字节串未补双 NUL；CPython 只保证
   单字节 NUL，dbghelp 按 `WCHAR*` 读到对象尾之外。
3. `cython/_dump.pxi:75-91` — `context_bytes` 任意长度直接 `memcpy` 后交给 `StackWalk64`，
   既不校验长度也不校验 `machine_type`；`_thread.pxi:146` 有校验，此处没有。StackWalk64 会回写该缓冲。
4. `cython/_process.pxi:458-484`、`_thread.pxi:281-300` — Toolhelp 快照句柄只在成功路径关闭；
   构造返回列表时抛异常即泄漏。三处 `CloseHandle` 结果被丢弃。
5. `cython/_win32types.pxd:361,363-368` — `MiniDumpReadDumpStream` 被声明两次（一次是 `DWORD` 变量、
   一次是函数）；`MINIDUMP_DIRECTORY` 声明成 28 字节并杜撰 `*_high` 字段，真实布局是 12 字节。
   （当时只作出参、不解引用，属潜在错误。）
6. `cython/_bp.pxi:88` — 写 `Dr6 = 0` 清掉**所有**槽的命中位；四个槽与 `MemoryWatch`、`FunctionProbe`
   共享，互相踩。
7. `cython/_ui.pxi:65` — `EnumChildWindows` 返回值不检查，失败被汇报成"没有子窗口"。

### B. 已文档化的不变量被打破（10 条）

8. `analysis/scan.py:212` — 末条指令跨过 `end` 时直接 `break`，不记 `Undecodable` 也不置 `truncated`。
   于是 `unaccounted_bytes()`（文档写明"应为 0"）非 0，而 `instructions()` 的拒绝信息仍说
   "0 undecodable run(s)"。x86 代码节几乎必然以半条指令结尾，不是边角。
9. `core/debugger.py:910` — `handle_ss_manual` 不经 `_dispatch_exception`，把非 `HANDLED` 折成 `False`；
   `architecture.md` 明说 DEGRADED 在三条路径上都抛 `BreakpointError`。
10. `instrument/instrumenter.py:192-253` — 直接 `from .. import _pydbg` 调 `virtual_alloc/_ex/free`
    并重写就近分配，而 `memory/manager.py:166` 已有 `alloc_near`；违反"调用方不必自己碰 `_pydbg`"。
    另 `_free_rwx(addr, size)` 的 `size` 参数完全没用。
11. `patch/assembler.py:12-18` — 模式缺省取**宿主**指针宽度并在构造时锁存，`Debugger` 构造时也不传
    session：WOW64 目标会按 x64 汇编。单点真相应是 `session.pid_arch`。
12. `analysis/decompile/structure.py:625-635` — 只按 `table.count` 建 switch，不读 `SlotTable.truncated`；
    `model.py:113` 明令"截断的表不得当作表长"。全仓对 `truncated` 零消费点。
13. `analysis/engine.py:503-515` — 按节 overlap 只遍历可执行节，而解码器的重叠计数是全局的，
    "各节之和 = `stats.overlap_bytes`"这条文档不变量可被打破。
14. `analysis/values.py:415,410,417` — 守卫区间交集为空时返回 `Bound.NONE`，而 `NONE` 的语义是
    "没见过任何 writer"，`contains()` 因此对一切值答 False（把"该路径排除"说成"不可能"）；
    收窄后的 SET/RANGE 又丢掉 `unresolved_writes`。
15. `core/process.py:64-65` — 严格路径在目标句柄未打开时返回 `None`，`None` 一路交给扩展。
16. `analysis/decompile/ir.py:708-713` — 映像外指令把 **VA** 存进文档声明为 RVA 的 `Opaque.rva`。
17. `analysis/decompile/structure.py:967+` — 区域递归深度随 CFG 嵌套增长，`done` 只防重复不防栈深；
    数百层嵌套让 `RecursionError` 从公开入口抛出，而 `decompile/__init__.py:25` 声明
    "失败是返回值，不是异常"。

### C. 恶意/伪造输入（PE 解析器，5 条）

18. `pe/parser.py:390,396,900-909` — 导出表 `NumberOfFunctions/NumberOfNames` 直接作循环上界，
    无上限、不按 `dd.size` 裁剪，且经会抛的 `Source.read`；伪造计数让 `PE()` 构造抛错，
    而兄弟目录都是"不可读即停"。
19. `pe/parser.py:452,463-473` — 导入 thunk 双层上界 4096×65536 相乘且不以 `dd.size` 定界，
    多个描述符指向同一段即可放大到上亿次读取。
20. `pe/writer.py:120-133,177` — `SizeOfHeaders`/`virtual_size` 原样取文件头就用于 `ljust`/
    `bytearray` 分配，伪造 `0xFFFFFF00` 即 GB 级分配或 `MemoryError`。
21. `pe/parser.py:797-798` — 回退时把 `pointer_to_raw_data`（文件偏移）当镜像偏移读，
    `LoadedView` 下静默读到无关字节。
22. `pe/source.py:95` — `read` 只查 `offset+size > len`，负 offset/size 走 Python 负索引静默返回尾部字节。

### D. ADR-0004 撤销契约（8 条）

共同形态是**先丢记录、再写目标**：写失败时记录已经没了，目标却还带着补丁，对象坚称自己干净。

23. `breakpoint/software.py:86-93` — `remove()` 先 `del` 记录再写回原字节。
24. `hook/iat.py:41-56` — `restore()` 先 `pop` 后写；key 不存在又无 `original_addr` 时静默返回成功。
25. `hook/inline.py:78-80` — `restore()` 先 `del` 后 `_free`，与自己 docstring"可重试"相反；
    `set()` 在 `build_abs_jmp`/写目标失败时泄漏已分配 trampoline。
26. `breakpoint/hardware.py:121-124` — 把 `open_thread` 的任何 `OSError` 当作"线程已消失"，
    活性线程上没清掉的 Dr 槽被吞，`remove`/`teardown` 仍报成功。
27. `instrument/bbl.py:458-515` — install 循环只捕 `(PydbgError, OSError)` 且记录在末尾才提交；
    别的异常逃出时已装 detour 无任何记录，`close()` 无从撤销。
28. `symbol/resolver.py:39-45` — `teardown()` 只捕 `PydbgError`。
29. `core/trace_registry.py:45-75` — teardown 后不清 `_attached`，二次 `close()` 重跑全部 tracer。
30. `inject/api.py:285-302` — `queue_apc` 带 data 时，`open_thread`/`queue_user_apc` 失败都不释放
    远端 `parameter` 缓冲。

### E. 单点真相与跨进程归属（3 条）

31. `breakpoint/software.py:176` — `find(addr)` 不带进程：父子同址各一个断点时，按插入序取到错的
    `h_process`，用错误进程句柄写回 `original`。
32. `breakpoint/hardware.py:168-219` — 槽位检查、`clear()`、`find()` 都不带 pid。
33. `instrument/instrumenter.py:101` — `getattr(session, 'target_arch', 64)` 缺属性时静默当 x64。

### F. 构建与 LLVM 后端（4 条）

34. `meson.build:3` — 声明 `meson_version: '>=0.60'`，但选项写在 `meson.options`（Meson 1.1 才认识
    这个文件名）；0.60–1.0 上 configure 因未知选项失败。
35. `llvm_backend/target_codegen.cpp:168-170` — 用 "TargetMachine not initialized" 覆写构造期记录的
    真实原因（"Unknown target '…'"）；`hook_compiler.cpp:84-88` 又从不检查。
36. `llvm_backend/target_codegen.cpp:229-237` — `getName()`/`getFlags()` 出错直接 `continue`，
    不计入 unresolved、不设错；配合 `return patched > 0`，含 `E8 00 00 00 00` 占位的 `.text`
    可被当成功返回。
37. `tests/meson.build:135-171` — 硬编 `<source_root>/tests/target/*.exe`（产物不入库），meson 既不构建
    也不校验存在；同一默认值又在 `tests/test_wow64.py:11-13` 重写一遍。

### G. 测试诚实性（套件自身的门禁，7 条）

38. `tests/test_symbol.py:16` — `skipUnless` 标在 `setUp` 上。（**审查后的更正**：这在 Python 3.13 上
    其实生效——`skip()` 把函数换成抛 `SkipTest` 的包装器，unittest 把 setUp 里的 `SkipTest` 记为 skip。
    仍然移到类级，因为类级是文档规定的位置、不依赖这条间接机制。）
39. `tests/test_comprehensive.py:502-510` — `test_set_options_delegates` 零断言，且用 `if _has_cython:`
    把唯一调用包在测试体内 → 无扩展时记 PASS 而没跑任何检查，conftest 钩子看不见。
40. `tests/test_analysis_strings.py:323` — skip 点名 `simple_target_x64.exe`，而构建脚本从不产它。
41. `tests/test_analysis_runtime.py:221` — `target not built: no test target on disk` 既无路径也无命令。
42. `tests/test_analysis_types.py:242` — 裸读 `TEST_TARGET_PATH` 不回落 `tests/__init__.py` 的默认值，
    并把配置缺失谎报成 `target not built:`。
43. `tests/test_instrument.py:322` — 缺 `instrument_target.exe` 是构建产物，却归入 `optional dependency:`。
44. `tests/conftest.py:155` — `hasattr(report, "wasxfail")` 让 xfail 绕过 skip 家族校验。

## 3. 标准轴：约 18 处判断性气味（10 组）

均为启发式，非违规；仓库文档覆盖基线。

- **Duplicated Code**：四个 tracer 各一份 `dbg.run` 外壳与 summary 构造、`attach_trace` 握手复制四份；
  `debugger.py:832-875` 的 `run_until` 复制 `run` 骨架；`memory/manager.py:100-124` 与 `233-255`
  四对同形方法；`test_comprehensive.py` 里 50 次 loader 断点 drain 仪式。
- **Repeated Switches**：`render.py` 与 `expr.py` 对同一套 Expr/Stmt 类型各写一遍 cascade；
  后继边 `kind` 在 `structure.py`、`render.py`、`decompile/__init__.py` 三处各 cascade 一次。
- **Divergent Change**：`structure.py`（1264 行）六种无关编辑理由；`test_comprehensive.py`（1671 行）
  文件头列 10 类、实际混 22 个主题。
- **Mysterious Name**：`stub.py::build_stub`（112B prologue）与 `templates.py::build_stub`（5B detour）
  同名不同契约；三处测试名承诺"检查选项/委托/容忍"，实际只断言"不抛异常"。
- **Primitive Obsession / Data Clumps**：签名用裸字符串承载（`int *p` 生成 `log(*p)`）；
  `session.foreign_handles`/`foreign_access` 两个永远同增同删的 dict；`pending_single_step` 四元组。
- **单份常量被抄第二份**：`trace/step.py` 自建异常码、`trace/watch.py:57` 硬编码 `0x80000004`。
- **Speculative Generality**：LLVM 后端四个全仓零调用的导出函数；`conftest.py` 六个零引用 fixture。
- **静默兜底**：`render.py` 未知表达式打 `?`、未知语句整行消失而 `complete` 仍可为 True；
  `expr.py:265-281` 未建模语句保留旧事实。
- **测试确定性**：`test_wow64.py:692-701` 靠等 3 秒证明"没命中"；`test_inject.py:453-470` 超时仍返回
  "稳定"。
- **审计边界的诚实性**：`scan.py`/`strings.py` 对"不可读"给出两种不同诚实度（一个静默 `continue`、
  一个保留 `None`）。

## 4. 实现总结轴（审查当时的形状）

**定位**：单进程（宿主恒 x64）同时驱动动态调试与静态分析的 Windows 二进制工具箱；Meson + Cython 构建
`_pydbg` 薄绑定，LLVM 插桩后端可选。公共面靠 `__getattr__` 惰性解析 60 余个名字，`import pydbg` 与
`pydbg.analysis` 不需要扩展（ADR-0001）。

| 域 | 主要入口 | 审查时的成熟度 |
|---|---|---|
| 调试核心 | `Debugger`（47 个公开方法）、`DebugSession`、`ExceptionPolicy`、`WindowProbe` | 成熟；缺口在手动事件路径与句柄口径 |
| 内存/线程/断点 | `MemoryManager`（含 `alloc_remote`/`alloc_near`）、`ThreadManager`、软硬断点 | 成熟；跨进程归属缺失 |
| 钩子/补丁 | `IATHook`、`InlineHook`、`Assembler`、`DisasmEngine` | 可用；还原路径有"先删记录"型缺陷 |
| 追踪 | 四个 tracer + v1 记录格式（`format.py` 单点定义 36 字节记录） | 成熟；四份复制的外壳是欠账 |
| 插桩 | `BblInstrumenter`（E9 detour + 目标侧 stub + 环形缓冲）、`Instrumenter`（LLVM） | 可用且自 v0.2 冻结；仅 x64 |
| 静态分析 | `analyze_file/bytes/pe/process`、PE 读写、MSF/PDB、反编译器、dump/重建 | 面最广；诚实性原则大体落实，破口在 B/C 组 |
| 注入/反调试 | `inject_*`、`antidebug.detect` | Phase 6 新增；仅 x64，WOW64 一律拒绝 |

**质量基建**：测试与源码几乎 1:1；`conftest.py:122-175` 把未声明族别的 skip 变成红会话；
`test_teardown.py` 用枚举测试保证"新 manager 不入链即变红"；`pe_builder`/`pdb_builder` 合成 PE/MSF。
`docs/analysis-coverage.md` 的 real/partial/stub 表已推进到 Phase 6，`KNOWN_ISSUES` 与 §14 准确描述未做项。

**已知边界**（当时）：instrument 冻结、x64 专属的栈回溯与插桩细节、`MEM_READ` 不产生、
`MemoryWatch` 只观察写、宿主恒 x64、CI 只测 3.13。

## 5. 后续处置（22 个 PR）

| 波次 | PR | 内容 | 对应的发现 |
|---|---|---|---|
| 一 | #119 | Cython 缓冲与句柄：符号分配算术、宽字符串终止、CONTEXT 长度校验、快照句柄 `try/finally`、`MINIDUMP_DIRECTORY`、`Dr6` 只清本槽、`EnumChildWindows` | A1–A7 |
| 一 | #120 | assembler 按会话架构每次解析 + keystone 引擎随模式重建；`Instrumenter` 去掉静默 64 位默认 | B11、E33 |
| 一 | #121 | 测试门禁：`TEST_TARGET_PATH` 单一来源、`set_options` 真断言、三处弱 skip 理由、`wasxfail` 豁免、4 个类的扩展声明 | G38–G44（部分） |
| 二 | #122 | 32 位模块表：`enum_process_modules_ex` + `enumerate(arch=…)`，默认路径不变、架构错配在调 Win32 前拒绝 | 能力前置 |
| 二 | #123 | 断点按 (进程, 地址) 归属；硬件槽位按进程记账；严格句柄路径抛错而非返回 `None` | B15、E31、E32 |
| 二 | #124 | 撤销契约八处：先写目标再丢记录、bbl 异常逃逸、trace 注册表重跑、APC 缓冲泄漏 | D23–D30 |
| 三 | #125 | 反编译边界：拒绝截断跳表、区域递归深度预算、越界指令存 RVA、三处静默回退变可见 | B12、B16、B17 |
| 三 | #126 | 分析诚实性：跨 `end` 的尾指令记账、按节 overlap 一次计算、值集三处静默收窄 | B8、B13、B14 |
| 三 | #127 | 构建与 LLVM：`meson_version` 下限、保留具体错误原因、未解析符号计失败、`target32_dir` 单点 | F34–F37 |
| 三 | #128 | PE 恶意输入：导出/导入按 `dd.size` 定界、writer 分配前钳制、`LoadedView` 拒绝文件偏移、负范围 | C18–C22 |
| 四 | #129 | 重构：`file_layout` 单一布局 + 唯一 `align_up` | 判断性（Duplicated/Divergent） |
| 四 | #130 | 重构：异常码单一来源、`PendingSingleStep`、`build_stub` 重名消除 | 判断性（Constants/Primitive） |
| 四 | #131 | 重构：四个 tracer 共享 run 外壳与 attach 握手 | 判断性（Duplicated Code） |
| 四 | #132 | 重构：`structure.py` 六接缝拆分（1264 → 583 行 + 5 个新模块） | 判断性（Divergent Change） |
| 尾巴 | #133 | probe 清理复查与其它 tracer 统一（判定改为按 `bp_id`）+ 三处文档漂移 | 判断性 |
| 尾巴 | #134 | `_memory.pxi` 路径缓冲倍增重试、写入长度改 `Py_ssize_t` | A 组遗留项 |
| 尾巴 | #135 | `foreign_handles`/`foreign_access` 合成一个值类型 | 判断性（Data Clumps） |
| 尾巴 | #136 | 32 个装饰器覆盖 64 个扩展依赖用例；修 module 级导入阻断 | G（全套） |
| 加固 | #137 | `module_base` 按名匹配 + `entry_point` 等待镜像可读 + MZ 校验 | CI flake 根治 |
| 能力 | #138 | 规范：解除 instrument 冻结（仅 32 位 BBL）+ 注入范围扩到 WOW64 | 用户决定 |
| 能力 | #139 | WOW64 注入：<4 GiB 分配、目标内 32 位 `LoadLibraryW`、APC、`inject_host32`/`inject_target32.dll` | §13.2/§13.8(7) |
| 能力 | #140 | 32 位 BBL 插桩：两套尾跳与 prologue、EIP 窗口、`loop_target32` 验收 | §12.5(6) |

## 6. 审查过程中被修正的判断

记下来是因为它们说明了"审查结论也要被审查"。

1. **`tests/test_symbol.py` 的 `setUp` skip 并非失效**。审查先说它"完全无效"，实际在 Python 3.13 上
   `skip()` 会把 setUp 换成抛 `SkipTest` 的包装器，unittest 记为 skip。改动仍保留（移到类级是文档规定
   的位置），但"修好了失效门禁"这个说法是错的，PR #121 里已改成"规范化"。
2. **`#123` 的归属解析一度在热路径抛错**。审查要求"pid 解析不出时应报错"，实现后在
   `_dispatch_exception` 上把一个未被会话打开的 tid 变成 `run()` 中断——CI 抓到，改为降级到记录自带句柄。
3. **`#140` 的 CI 失败不是布局假设**。我判断"导出 RVA 不保证落在基本块起点"，但 CI 日志显示上一行
   "断点被复用"是通过的（该警告只在已计划地址上出现），真因是 CRT 启动扫环境块耗尽事件预算
   （本地 3.3 KB → 约 2.7 万事件；CI 约 30 KB → 约 18 万事件，超过默认 100k）。
4. **PE 的 `MAX_IMPORTS_TOTAL` 不能由 `dd.size` 推导**。审查建议按目录尺寸定界，实测真实镜像单 DLL
   导入可达目录尺寸的约 9.7 倍，按目录定界会截断真实文件；最终保留常数并写明理由。

## 7. 遗留（截至 `1763f7f`）

- **WOW64 上的 APC 受 Windows 限制**：`QueueUserAPC` 跨位数不被支持。库只校验并下发 32 位地址，
  函数体必须与两种位数都兼容。记录在 `KNOWN_ISSUES` §注入 与 `analysis-coverage.md` §13.2。
- `render.py` / `expr.py` 的两套 Expr/Stmt cascade 未合并成一张 dispatch 表（行为等价性难证明，
  收益小于已经完成的重构）。
- 32 位 BBL 没有 1e6 块的规模预算测试（§12.5(6) 只要求重复 x64 的验收）。
- `ff 25` 尾跳依赖内联指针，使 stub 不可搬运；将来要做 stub 缓存需重新设计。
- `MAX_IMPORTS_TOTAL` 仍是启发式常数（见 §6.4）。
- 32 位 kernel32 实测有 7 个空洞（loader 丢弃 `.reloc` 等），整块读会 `ERROR_PARTIAL_COPY`；
  `ProcessSource` 按目录需求读正是为此，但这是一条容易忘的实现前提。

## 8. 可复现

```powershell
# lint（CI 门槛）
python -m flake8 src/ tests/ --max-line-length=120 --jobs=1

# 无扩展环境下跑整个套件（每个调用要单独一行执行，powerShell 管道里跑会因捕获子进程失败）
$env:PYTHONPATH = '<checkout>\src'
$env:MESONPY_EDITABLE_SKIP = '<checkout>\build\cp313'   # 绕开 editable loader
python -m pytest tests -q -rs -p no:cacheprovider
```

审查当时的基线（无扩展）：`50 failed + 1 collection error`；处置后在 `1763f7f` 上重测：
`1281 passed, 457 skipped, 131 subtests, 0 failed`（exit 0）。
