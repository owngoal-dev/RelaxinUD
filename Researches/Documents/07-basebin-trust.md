# Stage 07：BaseBin 信任发布（`RLXEngineStageBaseBinTrust`）

## 阶段定位与元信息

| 属性 | 取值 |
| --- | --- |
| **阶段序号** | Jailbreak 序列第 7 步（共 12 步）；总注册表第 8 项（位于 Removal 专属阶段之后） |
| **阶段枚举** | `RLXEngineStageBaseBinTrust`（`RelaxinEngine/Engine/RLXEngineTaskUpdate.h`） |
| **展示名称** | `"BaseBin trust"`（`RelaxinEngine/Engine/RLXEngineStageRegistry.m:80`） |
| **Task 类** | `RLXBaseBinTrustTask`（继承自 `RLXEngineTask`） |
| **所属分支** | 仅 `RLXEngineStageBranchJailbreak`（Removal 分支不执行本阶段，改为在 `RLXBootstrapRemover` 中使用可逆临时信任路径） |
| **前置依赖** | Stage 04/05 已激活内核访问与 bootstrap 身份（`kernelAccess.isActive == YES` 且 `isBootstrapIdentityActive == YES`）；Stage 06 已创建并写入 `gSystemInfo.jailbreakInfo.rootPath`、`jbrand` 且已将 `basebin` 目录解包落地；XPF 已解析 `ppl_trust_cache_rt`（PPL）或 `txm_trustcache_root`（SPTM/TXM）及 `trustcache` 节点布局 |
| **核心产出** | `<rootPath>/basebin` 下全部合法 Mach-O 完成 `jbrand` 嵌入、`CS_ADHOC` 策略规范化与第 0 页哈希重算；全部 CDHash 写入内核/TXM 可加载 trust cache 链表中的一个系统已签名载体（Singleton 状态，带 `RLTC` 元数据标记）；通过链表二分查找验证核心启动组件（`jbctl`、`opainject`、`launchdhook.dylib`，iOS 19.0+ 另含 `hookd`）均已可查 |
| **错误码** | `RLXEngineErrorCodeBaseBinTrustFailed`（`RLXEngineErrorDomain`） |
| **日志分类** | `BaseBinTrust`（Engine 层）、`[trustcache]` / `JBLogError`（`libjailbreak` 层） |
| **核心源码** | `RelaxinEngine/Stages/Bootstrap/RLXBaseBinTrustTask.h/.m`、`Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m`、`recdhash.m`、`signature_policy.c`、`trustcache_runtime.c`、`trustcache_nokcall_*.c` |

> 上下文说明：RelaxinBase 面向虚拟化运行环境，内核与物理内存读写原语（KRW / phyrw）由 `iphone-cli` 虚拟机的 `phyrw` 提供（见 [Stage 04](04-kernel-access-acquisition.md) 第 5.1 节），本阶段直接使用 `gPrimitives` 已就绪的读写能力。

---

## 1. 阶段职责与设计目标

在 RelaxinBase 的 12 步引导流水线中，Stage 07（`RLXEngineStageBaseBinTrust`）承接 Stage 06（`RLXBootstrapPreparationTask`，解包 BaseBin 与根目录）并直接服务于 Stage 08（`RLXLaunchdHandoffTask`，执行 `jbctl` 与 `opainject` 并将 `launchdhook.dylib` 注入 PID 1）。其核心职责可以概括为两个互相耦合的目标：

1. **BaseBin 签名归一化与每实例 CDHash 随机化**：
   - 将 `<rootPath>/basebin` 下所有 ad-hoc 签名的 Mach-O 二进制与动态库与当前实例的 64 位 `jbrand` 绑定（写入首个 `__TEXT` section 头部保留字节），避免不同实例或原始分发包共享固定 CDHash。
   - 根据运行环境是否启用 SPTM/TXM 以及二进制是否携带 Team ID，统一规范化 `CS_CodeDirectory.flags` 中的 `CS_ADHOC` 位，并重算受影响的第 0 页哈希，确保其满足内核、PPL 与 TXM 的代码目录一致性要求。
2. **无 kcall 约束下的可信缓存发布与启动链验真**：
   - RelaxinBase 移除了全部内核函数调用（kcall）与动态内核内存分配路径（兼容接口 `trustcache_list_insert`、`trustcache_file_upload`、`trustcache_file_upload_with_uuid` 在 `trustcache_compat.c` 中均显式返回 `ENOTSUP`）。
   - 本阶段仅依赖内核/物理内存读写原语，定位 PPL 或 TXM 维护的运行时可加载 trust cache 链表，选择容量足够且已由系统加载的 Cryptex Boot OS（type `13`）或 Boot App（type `14`）签名信任缓存作为载体（carrier），通过受保护的 32 位比较替换写回（compare-and-replace）发布排序后的全量 BaseBin CDHash，并标记为 `RLTC` Singleton 节点，等待 Stage 08 注入 PID 1 后由常驻 owner 恢复原系统载体并切换为 A/B 双缓冲增量管理。
   - 发布完成后，立即以独立读取扫描验证核心组件（`jbctl`、`opainject`、`launchdhook.dylib`，iOS 19.0+ 包含 `hookd`）的 CDHash 均可被链表二分查找命中，确保 Stage 08 启动子进程与库注入时不会触发代码签名拦截。

---

## 2. 端到端执行流程

### 2.1 全链路流程总览

```mermaid
flowchart TD
    A["RLXBaseBinTrustTask execute"] --> B{"校验前置条件: kernelAccess/bootstrapIdentity/rootPath/jbrand"}
    B -- "不满足" --> E1["返回 RLXEngineErrorCodeBaseBinTrustFailed (ENXIO / EINVAL)"]
    B -- "通过" --> C{"检查 rootPath/basebin 目录存在"}
    C -- "不存在或非目录" --> E2["返回 locate_basebin 错误 (ENOENT)"]
    C -- "存在" --> D["调用 randomizeAndBootstrapBasebinTrustcache(baseBinPath)"]
    D --> F["递归枚举 basebin 常规文件 (iOS < 19 跳过顶层 hookd)"]
    F --> G["ensure_randomized_cdhash: 只读探测 Mach-O 与 CodeDirectory"]
    G --> H{"签名是否已就绪? (jbrand/CS_ADHOC/page0 hash)"}
    H -- "已就绪 (快速路径)" --> J["直接计算 20B CDHash 收集入表"]
    H -- "需要改写" --> I["重新以 O_RDWR 打开: 写 jbrand、规范 flags、更新 page0 哈希并立即关闭 FD"]
    I --> J
    J --> K["单独重算核心启动链 requiredHashes (3 项或 iOS 19+ 4 项)"]
    K --> L["trustcache_bootstrap_append_entries (禁止 PID 1 调用)"]
    L --> M["tcnk_kernel_create + prepare: 锚定 ppl_trust_cache_rt 或 txm_trustcache_root"]
    M --> N["tcnc_scan: 遍历可加载 trustcache 链表并解码节点与模块"]
    N --> O{"筛选最大容量的 type 13/14 合法载体且容量足够"}
    O -- "无满足条件载体" --> E3["打印 bootstrap.source_candidate 诊断并返回 ENOSPC"]
    O -- "选中载体" --> P["tcnc_make_payload: 升序去重 + 前置零填充右对齐"]
    P --> Q["live 32 位 compare-replace 写回: payload → RLTC marker → node.type=2"]
    Q --> R["循环 tcnc_query 校验所有 requiredHashes 命中"]
    R -- "任一失败" --> E4["输出 bootstrap.critical_hash 并返回错误"]
    R -- "全部命中" --> S["Stage 07 成功返回 nil"]
```

### 2.2 分步代码顺序拆解

#### 步骤 1：Task 入口与前置条件检查（`RLXBaseBinTrustTask.m:46-83`）
1. 记录 verbose 日志，打印 `kernel_access_active`、`bootstrap_identity_active` 以及 `kconstant(kernel_el)`。
2. 校验 `self.context.kernelAccess.isActive` 与 `self.context.kernelAccess.isBootstrapIdentityActive`；任一为假时以 phase `"precondition"`、状态 `ENXIO` 立即中止。
3. 校验 `gSystemInfo.jailbreakInfo.rootPath` 非空字符串且 `gSystemInfo.jailbreakInfo.jbrand != 0`；不满足时以 phase `"precondition"`、状态 `EINVAL` 中止。
4. 拼接 `<rootPath>/basebin` 并通过 `NSFileManager -fileExistsAtPath:isDirectory:` 验证其为真实目录；缺失时以 phase `"locate_basebin"`、状态 `ENOENT` 中止。

#### 步骤 2：遍历 BaseBin 目录并随机化 CDHash（`roothider/common.m:364-466`）
1. `randomizeAndBootstrapBasebinTrustcache` 调用共享内部函数 `randomize_and_publish_basebin_trustcache(basebinPath, /*bootstrap=*/true)`（Stage 08+ 的在线更新路径 `randomizeAndAppendBasebinTrustcache` 则传入 `bootstrap=false`，改走常驻 owner 追加）。
2. 通过 `__builtin_available(iOS 19.0, *)` 决定 `requiresHookd`。
3. 使用 `NSFileManager -enumeratorAtURL:...` 递归扫描 `basebin` 内所有常规文件：
   - 跳过目录与非常规文件（`NSURLIsRegularFileKey`）。
   - 若 `!requiresHookd` 且位于顶层目录（`directoryEnumerator.level == 1`）且文件名为 `"hookd"`，跳过该文件。
   - 对其余文件调用 `ensure_randomized_cdhash(filePath, cdhash)`：若返回 `0`，将 20 字节 CDHash 追加进 `baseBinCDHashes`；非 Mach-O 文件（如 plist、图标、资源文件）会在 `recdhash.m` 内被识别并跳过（返回 `-1`），不影响继续遍历。
4. 若整个目录未收集到任何有效 CDHash，返回 `ENOEXEC`。
5. 将全部收集到的 CDHash 转换为 `trustcache_entry_v1` 数组，统一设置 `hash_type = 2`（SHA-256）、`flags = 0`。

#### 步骤 3：单文件签名探测与按需原位更新（`roothider/recdhash.m:208-477`）
`ensure_randomized_cdhash_for_slice(inputPath, offset, cdhashOut)` 实现了严格的**只读优先双通（two-pass）路径**：
1. **第一通（只读快速路径）**：
   - 以只读模式打开 `FileStream`，先通过 `memory_stream_is_known_non_macho` 读取前 4 字节校验是否属于 Mach-O/Fat 魔数（`MH_MAGIC`、`MH_CIGAM`、`MH_MAGIC_64`、`MH_CIGAM_64`、`FAT_MAGIC`、`FAT_CIGAM`、`FAT_MAGIC_64`、`FAT_CIGAM_64`）；非 Mach-O 立即返回 `ENOEXEC`。
   - 调用 `prepare_signature_in_fat(fat, inputPath, offset, /*mayWrite=*/false, cdhashOut)`：
     - 定位目标架构 slice（`offset == UINT64_MAX` 时调用 `fat_find_preferred_slice`，否则按偏移匹配）。
     - 遍历 Load Commands，找到首个 `LC_SEGMENT_64` 为 `"__TEXT"` 时的首个 `section_64`（`firstSection`）及 `LC_CODE_SIGNATURE`（`linkedit`）。
     - 读取并验证 `CS_SuperBlob`（`code_signature_superblob_is_valid`）及 ad-hoc 封装属性（`csd_superblob_is_adhoc_signed`），选择最优 `CodeDirectory` 并校验头部版本、槽位边界与哈希长度一致性。
     - 判定三项就绪条件（`roothide_signature_is_prepared`）：
       1. `firstSection.segname[8..15]` 等于 `jbinfo(jbrand)`；
       2. `codeDir.flags` 等于 `roothide_signature_normalize_code_directory_flags(flags, usesSPTM, hasTeamID)`；
       3. 第 0 页实时计算的哈希等于 `CodeDirectory` 中存储的第 0 页槽位哈希。
     - 若三项全满足，直接读取当前 `CodeDirectory` 并计算 `cdhashOut`，返回 `SIGNATURE_PREPARATION_READY`，全程无需 `O_RDWR` 打开文件。
2. **第二通（按需写回路径）**：
   - 当第一通返回 `SIGNATURE_PREPARATION_NEEDS_WRITE` 时，先释放只读 `Fat` 句柄，再以 `fat_init_for_writing`（先校验 `access(W_OK)`，再以 `FILE_STREAM_FLAG_WRITABLE` 打开）进入 `prepare_signature_in_fat(..., /*mayWrite=*/true, cdhashOut)`：
     - 写入 `jbrand` 到 `firstSection.segname + 8` 并重算第 0 页预期哈希；
     - 必要时按大端序回写规范化后的 `CS_CodeDirectory.flags`；
     - 必要时回写更新后的第 0 页哈希到 `codeDirectoryOffset + codeDir.hashOffset`；
     - 再次校验 `roothide_signature_is_prepared`，读取最新 `CodeDirectory` 字节流计算最终 20 字节 CDHash；
     - 立刻 `fat_free(fat)` 关闭可写文件描述符。

#### 步骤 4：关键启动组件强集合构造（`roothider/common.m:424-454`）
在 `bootstrap == true` 分支下，对关键启动链文件名列表逐一再次执行 `ensure_randomized_cdhash`：
- 固定前 3 项：`jbctl`、`opainject`、`launchdhook.dylib`；
- iOS 19.0+ 增加第 4 项：`hookd`。

此处与目录遍历不同：关键组件中**任何一项缺失或签名准备失败都会立即终止整个 Stage 07** 并透传错误码（不会静默跳过）。

#### 步骤 5：Bootstrap 信任缓存发布与强验真（`trustcache_runtime.c:165-194` → `trustcache_nokcall_controller.c:1007-1102`）
1. `trustcache_bootstrap_append_entries` 首先阻止 PID 1 调用（`getpid() == 1` 返回 `EPERM`），校验全部 `entries` 非空且不含全零哈希。
2. 构造临时控制器：`tcnk_kernel_create(NULL, NULL, &kernel)` → `tcnk_kernel_prepare` → `tcnc_controller_create`。注意此处不注册 `reload_signed_source` 回调（重载留待 Stage 08 的 PID 1 owner 完成）。
3. `tcnc_bootstrap_append_internal`（`restoreOut = NULL`）执行以下原子化序列：
   - **规范化输入**：`tcnm_entries_normalize` 对条目按 `(hash, hash_type, flags)` 排序并按 20 字节 `hash` 去重。
   - **拓扑扫描**：`tcnc_scan` 读取 `listSlot` 链表头，沿 `next` 指针遍历所有节点，执行防环校验（`ELOOP`）、指针规范化与对齐检查、解码 `tcnl_node_view` 及 24 字节文件头，校验模块大小并解析 `RLTC` marker。
   - **载体遴选**：在快照中寻找满足 `tcnc_source(candidate)`（`type == 13` 或 `type == 14` 且几何结构可写）且 `candidate->file.length >= normalizedCount` 的节点，优先选取容量（`file.length`）最大者。
   - **负载构建**：`tcnc_make_payload(..., fullCapacity=true, ...)` 生成总长为 `capacity * stride` 的全容量缓冲区，前端 `(capacity - usedCount)` 槽位清零，后端存放严格升序的有效条目。
   - **在线发布**：依次通过 `tcnc_write_live_bytes` 覆写模块条目区、`tcnc_write_live_marker` 写入 `RLTC` 元数据（`peerNodeLow32 = 0`、`usedCount`、`sourceKind`）、`tcnc_write_type` 将节点类型由 `13`/`14` 改为 `sharedType = 2`。
   - **强校验回查**：释放快照后，对 `requiredHashes` 中每一项调用 `tcnc_query`（重新 `tcnc_scan` 并跨模块二分查找），全部命中方返回 `0`。
4. 销毁临时控制器与内核上下文。`RLXBaseBinTrustTask` 记录 info 日志并成功结束。

---

## 3. 核心机制与底层原理

### 3.1 无 kcall 信任缓存体系的分层架构

传统越狱方案通常通过内核函数调用分配受保护内存、构造 `trustcache_file_v1` 并直接向链表头部插入新节点。在无 PAC bypass、无 kcall 且无内核内存分配器的约束下，RelaxinBase 将 trust cache 子系统重构为 6 个职责分离的内部模块（位于 `Vendor/Dopamine/BaseBin/libjailbreak/src/`）：

| 模块 | 核心职责 | 关键接口/数据结构 |
| --- | --- | --- |
| `trustcache_nokcall_layout` | 屏蔽 XNU 版本间的 `trustcache` 节点结构体偏移差异与动态大小推导 | `tcnl_layout`、`tcnl_node_view`、`tcnl_node_decode`、`tcnl_resolve_module_size` |
| `trustcache_nokcall_model` | 定义 v0/v1/v2 条目编码、排序去重、前零右对齐合并、子集判定及 16 字节 `RLTC` marker 编解码 | `tcnm_entry`、`tcnm_marker`、`tcnm_entries_merge`、`tcnm_marker_encode/decode` |
| `trustcache_nokcall_word32` | 在无 kcall 条件下实现 4 字节对齐的比较替换写回与 D-Cache 内存屏障同步 | `tcn_word32_environment_status`、`tcn_word32_compare_replace` |
| `trustcache_nokcall_kernel` | 适配 PPL 与 SPTM/TXM 架构，锚定并校验运行时列表槽位 `listSlot`，提供后端读写/随机/重载回调 | `tcnk_kernel_create`、`tcnk_kernel_prepare`、`tcnk_resolve_list_slot` |
| `trustcache_nokcall_controller` | 实现拓扑扫描、Bootstrap 首次征用（含可逆/不可逆模式）、Singleton 升格 A/B Pair、乒乓追加、扩容与故障隔离 | `tcnc_bootstrap_append`、`tcnc_bootstrap_append_reversible`、`tcnc_append`、`tcnc_query` |
| `trustcache_nokcall_owner` | 供 Stage 08+ 的 PID 1（`launchdhook`）持有全局互斥锁托管控制器，并触发 `boot_os_tc_loaded` / `boot_app_tc_loaded` 载体再生 | `tcno_start`、`tcno_append`、`tcno_query`、`tcno_copy_info` |

### 3.2 PPL vs SPTM/TXM 架构锚定与结构体适配

#### 1. 运行时锚点（`listSlot`）解析

`tcnk_resolve_list_slot`（`trustcache_nokcall_kernel.c:369-380`）依据 `system_info_uses_sptm()`（即 `gSystemInfo.kernelSymbol.sptm_args != 0`）在两条路径之间切换：

- **PPL / 非 SPTM 设备**：读取 `ksymbol(ppl_trust_cache_rt)`。
  - 在 PPL 设备上，XPF（`Vendor/Dopamine/BaseBin/XPF/src/ppl.c:129-151`）先解析 `pmap_query_trust_cache_safe`，搜索其内部的 PAC 鉴别常数 `0x6653`，向前定位 `add x0, ...` 指令并还原 `adrp/add` 引用地址。
  - 在非 PPL 设备上，由 `XPF/src/non_ppl.c` 定位 `ppl_trust_cache_rt`。
- **SPTM/TXM 设备（iOS 17+ 对应芯片）**：读取 `ksymbol_txm(txm_trustcache_root)`（以 `txmBase - staticTxmBase` 计算真实运行时虚拟地址）。
  - XPF（`Vendor/Dopamine/BaseBin/XPF/src/txm.c:13-77`）在 TXM 字符串段搜索 `"/chosen/memory-map"` 定位解析设备树 trust cache 区间的函数，再沿调用点回溯该调用方在初始化期间写入的全局对象地址 `txm_trustcache_root`。

两者解析到的目标均指向同一个五字（40 字节）运行时头结构体 `runtime[5]`，`tcnk_runtime_candidate`（`trustcache_nokcall_kernel.c:302-367`）对其进行严格的结构性验证，防止偏移错配导致误写：

| 偏移 | 字段 | 验证规则 |
| --- | --- | --- |
| `+0x00` | `runtime[0]` | 必须非零 |
| `+0x08` | `runtime[1]` | 配置掩码位，必须满足 `(runtime[1] & ~0x00010101) == 0` |
| `+0x10` | `runtime[2]` | 静态 trustcache 节点指针 `staticNodeAddress`，规范化后需 8 字节对齐且 `>= 0xFFFF000000000000`，节点 `type` 必须为 `0`（Static）且模块头合法 |
| `+0x18` | `runtime[3]` | 可选 engineering 节点指针：为 `0` 或合法对齐内核指针 |
| `+0x20` | `runtime[4]` | **`listSlot`**（可加载 trustcache 链表头指针槽位地址），若所指头节点非空，则头节点 `type` 必须位于 `[2, 0x1B]` 且模块头合法 |

指针规范化（`tcnk_canonical_pointer`）统一采用 `kernel_pointer_mask()`（由 `T1SZ_BOOT` 生成：`UINT64_MAX << (64 - T1SZ_BOOT)`）与符号位 `0x0080000000000000`，兼容带 PAC 标签的内核/TXM 指针。

#### 2. 跨 iOS 版本的 `trustcache` 节点布局演进

`Vendor/Dopamine/BaseBin/libjailbreak/src/info.c` 按 Darwin / XNU 版本维护 `kernelStruct.trustcache` 偏移，由 `tcnl_layout` 统一解码：

| iOS / XNU 版本区间 | `nextptr` | `prevptr` | `type` | `size` | `fileptr` | `struct_size` | 备注 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| iOS 15.x | `0x0` | `0x0`（无） | `0x0`（无） | `0x0`（无） | `0x8` | `0x10` | 最小化单链表；无法通过 `tcnl_layout_validate`（要求 `typeOffset != 0`） |
| iOS 16.0 – 18.1b4 | `0x0` | `0x8` | `0x10` | `0x18` | `0x20` | `0x28` | 双向链表，显式记录模块字节大小 `size` |
| iOS 18.1b5+（XNU >= 11215.40.59，含 iOS 26/27） | `0x0` | `0x0`（移除） | `0x8` | `0x10` | `0x18` | `0x20` | 移除 `prevptr`，其后字段前移 `0x8`；PPL 与 TXM 相同（18.1.1 – 27.3.1 实测） |

### 3.3 右对齐零填充模型与 `RLTC` 元数据标记

#### 1. 为什么采用「固定 `file.length` + 前置零填充右对齐」布局

每个 trustcache 模块头部固定为 24 字节（`version: uint32_t`、`uuid[16]`、`length: uint32_t`），紧随 `length` 个固定步长条目（v0 为 20B，v1 为 22B，v2 为 24B）：

```text
+0x00                  +0x04                   +0x14      +0x18
+----------------------+-----------------------+----------+-----------------------------------------+
| version (0/1/2) [4B] | uuid / RLTC marker    | length   | [ 0x00... 填充槽 ] | [ 升序有效条目 ] |
|                      | [16B]                 | (固定)   | (capacity - used)  | (used 条)        |
+----------------------+-----------------------+----------+-----------------------------------------+
```

`trustcache_nokcall_model.c:167` 明确揭示了背后的内核/TXM 约束：**TXM 在二分查找时固定以模块头部的 `file.length` 作为上界**。因此控制器严禁修改 `file.length`（否则可能触发模块尺寸不匹配或损坏既有校验），而是：
- 将未使用的 `(capacity - usedCount)` 个槽位全部清零并放在数组最前端；
- 将 `usedCount` 个严格按 20 字节 CDHash 字典序升序排列且非零的有效条目整体后移至数组末尾。
- 由于全零字节串在无符号字节比较中严格小于任何合法非零 CDHash，整个 `[0, length)` 区间保持全局有序：内核/TXM 对任意非零 CDHash 执行二分查找时，遇到前半区全零项会自动向右收敛，精准命中后半区有效条目，且绝不会误判全零槽。

#### 2. `uuid[16]` 复用为 `RLTC` 状态标记

为在不分配额外内核内存的情况下持久化节点归属与双缓冲拓扑，`tcnm_marker` 复用 16 字节 `uuid` 字段：

| 字节区间 | 字段名 | 语义 |
| --- | --- | --- |
| `0..3` | `magic` | 小端魔数 `0x43544c52`（ASCII `"RLTC"`） |
| `4..7` | `peerNodeLow32` | 互指配对伙伴节点内核地址的低 32 位；Stage 07 初始 Singleton 为 `0` |
| `8..11` | `usedCount` | 实际有效条目数（须 `<= file.length`） |
| `12` | `version` | 固定为 `1`（`TCNM_MARKER_VERSION`） |
| `13` | `sourceKind` | 原载体类型：`13`（`TCNM_SOURCE_OS`）或 `14`（`TCNM_SOURCE_APP`） |
| `14..15` | `reserved` | 必须为 `0x00, 0x00` |

同时，只有满足 `node->raw.type == sharedType (2)` 且 `tcnm_marker_decode == 0` 的节点才被视为控制器自有节点（`tcnc_own`）。写入 marker 时始终**先写 `bytes[4..15]`、最后写 `bytes[0..3]`（`"RLTC"`）**（detached 写还会先清零 `bytes[0..3]`），确保任何中途失败都不会留下半初始化但带合法魔数的损坏节点。

### 3.4 32 位受保护原子写与批量读加速

在 `trustcache_nokcall_word32.c` 与 `trustcache_nokcall_kernel.c` 中，控制器按写目标是否在线分为两类通道：

1. **在线（Live）字段修改 — `tcnc_write_live_bytes` → `tcn_word32_compare_replace`**：
   - 将任意地址/长度的写入拆分为 4 字节对齐的 read-modify-write 事务，要求物理地址同样 4 字节对齐且不跨页。
   - **优先通道（`gPrimitives.protectedKwrite32`）**：VM 模式下由 `kernel_access.c:20-58` 绑定为 `source_protected_kwrite32` → `kwritebuf_protected`。写入前先经 `kvtophys` + `physreadbuf` 回读确认 `observed == expected`（若并发变更返回 `EAGAIN`），值相等时直接短路返回 `0`，否则写回并执行 `dsb sy`。
   - **回退通道（`gPrimitives.physaccess_mapped`）**：在映射回调内比较 `*word == expected`，依次执行 `dmb ish`、`tcn_word32_store_leaf`、`dsb ishst`、`sys_dcache_flush` 与 `dsb sy`，显式保障核间与数据缓存一致性。
2. **脱离（Detached）模块写入 — `tcnc_write_detached_bytes`**：
   - 当模块已通过指针折叠暂时脱离在线链表（仅在 Stage 08+ 的 Pair/Expand 流程中出现）时，无需逐字 compare-replace，直接经 `kwritebuf_protected` 整段写入。
3. **批量读优化（`tcnk_backend_read_bulk`）**：
   - 条目表读取优先检查 `rlx_internal_scattered_read_enabled()` 并尝试 `rlx_internal_scattered_kreadbuf`，失败时自动回退至常规 `tcnk_read_kernel`（优先 `gPrimitives.kreadbuf`，否则按 `vm_real_kernel_page_size` 分页 `kvtophys` + `physreadbuf`）。

### 3.5 CDHash 嵌入策略与 PPL / SPTM 签名标志差异

`roothider/recdhash.m` 与 `roothider/signature_policy.c` 的签名归一化设计包含四项精细约束：

1. **`jbrand` 锚点位置**：写入首个 `__TEXT` 段第一个 `section_64` 的 `segname[8..15]`。由于标准段名 `"__TEXT\0"` 仅占前 7 字节，剩余 8 字节在 Mach-O 加载时不被语义解读，但位于第 0 页（offset `< 4096`）内。修改该 8 字节仅使 CodeDirectory 第 0 页哈希变化，从而以最小磁盘改动让每个实例获得全局唯一的 CDHash，无需重新哈希整文件全部代码页。
2. **SPTM/TXM 与 PPL 的 `CS_ADHOC` 标志规则**（`signature_policy.c:45-50`）：
   ```c
   uint32_t roothide_signature_normalize_code_directory_flags(uint32_t flags, bool usesSPTM, bool hasTeamID) {
       if (usesSPTM && hasTeamID) {
           return flags & ~ROOTHIDE_CODE_DIRECTORY_FLAG_ADHOC;
       }
       return flags | ROOTHIDE_CODE_DIRECTORY_FLAG_ADHOC;
   }
   ```
   - 在 SPTM/TXM 环境下，TXM 校验证书目录时会检查 `flags`（`CS_ADHOC = 0x2`）与 `teamID` 是否自洽；若二进制为 ad-hoc 封装但携带非空 `teamID`（CodeDirectory 版本 `>= 0x20200` 且 `teamOffset` 指向有效非空 C 字符串），必须清除 `CS_ADHOC` 位，否则 TXM 会以 flags/team 不一致直接拒绝执行。
   - 在 PPL 或无 `teamID` 场景下，强制置位 `CS_ADHOC`。
3. **只读优先防 `EBADMACHO` 与死锁**：iOS 16+ 内核在可执行文件存在活跃映射或 `O_RDWR` 打开句柄时，会拒绝新的 `execve`/`posix_spawn`（`EBADMACHO`）或触发读写死锁。因此 `recdhash.m` 先只读判定 `roothide_signature_is_prepared`，仅当确需改写时短暂打开 `O_RDWR`，写完立刻 `fat_free` 关闭句柄。
4. **可卸载系统 App 保护**：在 `prepare_signature_in_fat` 与 `fat_collect_untrusted_cdhashes` 中，对 `/private/var/containers/Bundle/Application/<UUID>/...` 路径下的文件，若 `jbrand` 不匹配且不存在 `_TrollStoreLite` 标记（`isRemovableBundlePath && !hasTrollstoreLiteMarker`），则拒绝改写（`EPERM`）或跳过收集，避免破坏原生可卸载应用签名。

### 3.6 与 Stage 08+ 的衔接：载体恢复（`boot_os_tc_loaded` / `boot_app_tc_loaded`）与 A/B 双缓冲生命周期

Stage 07 在 App 进程中**直接覆写**了一个系统 Boot OS（type `13`）或 Boot App（type `14`）已签名载体，并将其节点类型改写为 `2`（`sharedType`）。这一步仅解决「启动 `jbctl` / `opainject` / `launchdhook.dylib` / `hookd`」的冷启动鸡生蛋问题；被消耗的系统原载体以及后续无限扩容需求，在 Stage 08 将 `launchdhook.dylib` 注入 PID 1 后完成闭环：

```mermaid
sequenceDiagram
    participant App as "Stage 07 (App 进程)"
    participant List as "PPL/TXM TrustCache 链表"
    participant PID1 as "Stage 08+ (PID 1 launchdhook)"
    participant AMFI as "AMFI / Kernel"

    App->>List: "1. 扫描链表，选取最大容量 type 13/14 载体"
    App->>List: "2. live 写回 BaseBin payload + RLTC(peer=0) + type=2 (Singleton)"
    App->>List: "3. tcnc_query 校验 jbctl/opainject/launchdhook/hookd"
    Note over App,PID1: "Stage 08 启动 jbctl + opainject 注入 launchdhook.dylib"
    PID1->>PID1: "4. trustcache_owner_start(firstLoad=true)"
    PID1->>AMFI: "5. 清零 boot_os_tc_loaded / boot_app_tc_loaded 并调用 amfi_load_trust_cache"
    AMFI->>List: "6. 内核重新挂入原版已签名 OS(13) / App(14) 节点"
    Note over PID1,List: "系统原 Cryptex 信任条目完整恢复，且新增可用 carrier"
    PID1->>List: "7. 后续追加: 折叠同高32位源节点 → 脱离写入 → 原子切回，升格为互指 A/B Pair"
```

其关键机制如下：
1. **内核单次加载门控复位（`Vendor/Dopamine/BaseBin/launchdhook/src/signed_trustcache_restore.c`）**：
   - XNU 的 AMFI 子系统在加载 Boot OS（type `13`）与 Boot App（type `14`）trustcache 后，会置位一对相邻内核布尔标志 `boot_os_tc_loaded` 与 `boot_app_tc_loaded`（由 `XPF/src/common.c:476-550` 通过 `"com.apple.private.pmap.load-trust-cache"` 字符串与 `appGate == osGate + 1` 语义匹配定位），防止重复加载。
   - `launchd_reload_boot_trustcache` 打开 `/private/preboot/cryptex1/current/`，定位该目录下**唯一**匹配的 `apticket.*.im4m` 与对应的 `os.dmg.trustcache` / `app.dmg.trustcache`；检查原标志值为 `1` 后用 `kwritebuf_protected` 将其清 `0`，再通过 `amfi_load_trust_cache`（弱符号不可用时直接通过 `__mac_syscall("AMFI", 0x65, &arguments)` 发起 56 字节参数调用）触发内核合法重验并重新挂入完整原始载体，最后校验标志已被内核恢复为 `1`。
2. **A/B 双缓冲无撕裂更新与高 32 位同窗约束（`trustcache_nokcall_controller.c:865-983`）**：
   - `tcnc_append` 仅对单次 32 位原子比较替换（`tcnc_publish_module`）修改节点 `fileptr` 的低 32 位，因此要求配对或折叠的两个模块满足 `tcnc_same_high32(left->module, right->module)`（位于同一 4 GiB 地址窗口内）。
   - **Singleton → A/B Pair（`tcnc_pair_singleton`）**：先用 `tcnc_convert_source` 改写同 `sourceKind`、同几何结构、同高 32 位的新签名 carrier 的 UUID 为随机值、type 改为 `2` 并立刻通过 `reload_signed_source` 补载新源；随后把该源节点的 `fileptr` 低 32 位原子折叠到 `singleton->module`，使其原模块完全脱离在线查询路径；通过 `kwritebuf_protected` 安全写入合并后的新表与 `RLTC` marker，更新 `singleton` 的 `peerNodeLow32`，最后单次原子写把源节点 `fileptr` 切回新模块，形成互指 A/B 双缓冲对。
   - **Pair 乒乓追加（`tcnc_append_pair`）**：以 `usedCount` 区分 `latest` 与 `target`（且强制验证 `target ⊆ latest`）；先把 `target` 折叠至 `latest->module`，离线更新 `target` 原模块后原子发布切回。整个过程中并发的内核/TXM 查询始终至少看到一份完整的最新快照，无空窗、无撕裂。
   - **扩容（`tcnc_expand`）**：当已有组写满时，以任意未隔离的自有节点作为锚点，寻找同高 32 位的最大签名 carrier 折叠清零为新的空 Singleton，随后再进入配对与追加流程。
   - **异窗新建（`tcnc_seed_singleton`）**：签名 carrier 由内核选址，可能落在所有自有模块之外的 4 GiB 窗口（A13 27.0.1 实测约每 3 次出现 1 次）。此时不改任何 `fileptr`：先经 `tcnc_convert_source` 补载一份新的签名源，使旧 carrier 成为重复副本，再把新条目写进旧 carrier 并写入 `RLTC` marker，在它自己的窗口里建立新的 Singleton；之后的追加可在该窗口内正常配对。

### 3.7 对比：Stage 07（不可逆 Bootstrap）vs Removal 分支（可逆临时 Bootstrap）

`trustcache_runtime.h` 为两类流程提供了不同语义的 bootstrap 入口：

| 对比维度 | Jailbreak 分支 Stage 07 (`RLXBaseBinTrustTask`) | Removal 分支 (`RLXBootstrapRemover` on iOS 18.4+) |
| --- | --- | --- |
| **调用 API** | `trustcache_bootstrap_append_entries` | `trustcache_bootstrap_append_entries_reversible` |
| **信任对象** | 全量 `<rootPath>/basebin`（强制校验 3 或 4 个核心启动文件） | 临时解包的 `jbctl`、`libjailbreak.dylib`、`libchoma.dylib` |
| **原载体备份** | **不备份**（`restoreOut == NULL`），由 Stage 08 PID 1 通过 `amfi_load_trust_cache` 重载恢复 | 写入前经 `tcnc_read_bulk` 完整快照原 `payload`、`uuid`、`type` 与几何信息 |
| **退出后恢复** | 移交给常驻 PID 1 owner 接管，不回滚 | 清理完成后调用 `trustcache_bootstrap_restore_source` 原样写回，并按 4 KiB 分块回读逐字节校验 |
| **失败脏状态处理** | 失败时建议直接重启设备（`recoverySuggestion`） | 若恢复失败设置 `restoreFailureOut = YES`，在诊断中显式标记 `kernel_state_may_be_dirty=true` |

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 `RLXBaseBinTrustTask` 错误阶段与状态码映射

本阶段所有错误统一封装为 `RLXEngineErrorCodeBaseBinTrustFailed`，附带固定描述 `"BaseBin could not be published to the trust cache."`、恢复建议 `"Reboot the device before retrying the jailbreak."` 及结构化 `RLXEngineDiagnostic`（`phase`、`status`、附加详情键值对）：

| 失败 `phase` | 常见 `status`（errno） | 触发条件 | 附加诊断上下文 |
| --- | --- | --- | --- |
| `precondition` | `ENXIO` | `kernelAccess.isActive` 或 `isBootstrapIdentityActive` 为假 | `kernel_access_active`、`bootstrap_identity_active` |
| `precondition` | `EINVAL` | `rootPath` 为空或 `jbrand == 0` | `root_path`、`jbrand` |
| `locate_basebin` | `ENOENT` | `<rootPath>/basebin` 不存在或不是目录 | `basebin` 路径 |
| `randomize_and_bootstrap` | `ENOENT` / `ENOEXEC` / `ENOTSUP` / `EPERM` | `basebin` 枚举失败、无有效 Mach-O、关键组件（`jbctl`/`opainject`/`launchdhook.dylib`/`hookd`）缺失或签名非法、非 ad-hoc 封装、无 `O_RDWR` 写权限、或 `tcnk_kernel_create` 锚点/原语缺失 | `basebin` 路径、`kernel_el` |
| `randomize_and_bootstrap` | `EFAULT` / `EPROTO` / `ELOOP` | `ppl_trust_cache_rt` 或 `txm_trustcache_root` 结构体校验失败、链表指针未对齐/越界、模块头损坏或链表成环 | 底层 stderr/JBLog 输出 `[trustcache] phase=...` |
| `randomize_and_bootstrap` | `ENOSPC` | 链表中不存在满足几何可写且 `file.length >= normalizedCount` 的 type `13`/`14` 签名载体 | stderr 逐条打印 `bootstrap.source_missing` 与 `bootstrap.source_candidate`（含 `node`、`type`、`capacity`、`stride`、`required` 等） |
| `randomize_and_bootstrap` | `EAGAIN` / `ENXIO` / `EIO` | `tcn_word32_compare_replace` 遇到并发修改、地址翻译失败或物理内存写回异常 | stderr 输出 `bootstrap.consume` 及出错节点地址 |
| `randomize_and_bootstrap` | `ENOENT`（后验） | 写入看似成功，但 `tcnc_query` 回查任一 `requiredHashes` 未命中 | stderr 输出 `bootstrap.critical_hash` |

### 4.2 脏状态（Dirty Kernel State）与回滚语义分析

1. **Stage 07 无自动内核回滚**：
   - 在 `tcnc_bootstrap_append_internal` 中，`restoreOut` 为 `NULL`。若 `tcnc_write_live_bytes` 在覆写载体中途失败，或 `tcnc_write_live_marker` / `tcnc_write_type` / `bootstrap.critical_hash` 失败，已写入该系统 OS/App 载体的部分字节**不会被自动还原**。
   - 此时该 Cryptex OS/App 载体可能处于半覆盖状态，因此 `RLXBaseBinTrustTask` 的 `recoverySuggestion` 强制要求用户**先重启设备再重试**。
2. **TaskQueue 级联清理与诊断保留（`RLXEngineTaskQueue.m:99-157`）**：
   - Stage 07 失败退出循环后，`RLXEngineTaskQueue` 会自动执行 `[context finalizeKernelAccessReturningStatus:&status]` 关闭内核访问句柄。
   - 注释（`RLXEngineTaskQueue.m:113-116`）特别指出：内核访问终结只清理自身持有的资源，不会撤销 Stage 07 等后续阶段已写入的独立内核改动；只有 `RLXEngineErrorCodeKernelAccessUnavailable` 与 `RLXEngineErrorCodePrivilegeEscalationFailed` 在终结成功时才会重置 `kernel_state_may_be_dirty=NO`。
   - 若终结本身失败，队列会在原错误诊断尾部追加 `phase=kernel_access_finalize`、`cleanup_status=<status>` 和 `kernel_state_may_be_dirty=YES`。
3. **运行期 Pair 写入失败的隔离机制（`tcnc_quarantine`）**：
   - 进入 Stage 08+ 的常驻 owner 后，对于 `tcnc_convert_source` 失败（尚未折叠模块）会调用 `tcnc_restore_source` 回滚源节点 UUID 和 type；对于**折叠之后（`collapsed == true`）**才失败的场景，控制器调用 `tcnc_quarantine(left, right)` 将受损节点对标记为隔离（只读 `EROFS`），避免再次写入破坏在线可读内容，并把状态通过 `trustcache_copy_info`（XPC 诊断字典中的 `groups` 数组：`state="quarantined"` / `"collapsed"` / `"malformed"`）完整暴露给 `jbctl`。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

结合 `iphone-cli` 的直接启动器、固件补丁集与 Guest 签名/RootFS 实现，可以清晰还原 Stage 07 在虚拟化 iOS 设备中的真实运行边界。

### 5.1 `iphone-cli` VM 启动期 TrustCache 与 TXM 内存布局实证

在 `iphone-cli/Engine/devices_apple/boot/apple-direct-boot.c` 与 `apple-direct-boot-tree.c` 中，VM 的直接启动流程真实构造了与物理设备一致的 trust cache 内存拓扑：

1. **静态 TrustCache 与 `daemon.trustcache` 合并机制（`apple-direct-boot.c:548-659`）**：
   - `join_trust_cache` 解包 IPSW 原生的 `StaticTrustCache`（`APPLE_BOOT_TRUST_CACHE`；restore 模式下为 `RestoreTrustCache`）。
   - 在非 restore 模式下，`add_trust` 将 `PatchedFirmware.daemonTrustCacheFile`（`"daemon.trustcache"`，格式为 v1 信任缓存，收录 `iphone-cli-daemon`、`vmapplekrw`、`libkrw-vmapplekrw.dylib` 以及经 `RootFSPatcher` 修改的 `launchd.plist.sig` 等 SHA-256 CDHash）**按 20 字节哈希字典序归并到第一个静态模块内部**，并按目标模块版本自动适配 22 字节（v1）或 24 字节（v2）步长。
   - 代码注释解释了为何不附加独立第二模块：`A module of their own would not do: some kernels take only the first one, and pass over the others without a word.`
   - 最终添加 8 字节封装头（`count = 1`, `offset = 8`）并页对齐。
2. **PPL vs SPTM/TXM 物理布局与 DeviceTree 锚点（`apple-direct-boot.c:662-797`、`apple-direct-boot-tree.c:929-937`）**：
   - **PPL 机型**（`boot->own_guard == true`，`place_segments`）：紧邻内核代码段下方布局为 `DeviceTree | TrustCache | Kernel`，全部落入 `entry.read_only_first .. read_only_last`。
   - **SPTM/TXM 机型**（`place_images`）：布局为 `TXM ro/rs/rx/bx | TrustCache | Kernel rx/bx/ro/rs | DeviceTree | SPTM ...`，其中 `TrustCache` 位于 TXM 代码区与内核代码区之间，同样属于 SPTM 只读范围。
   - `apple-direct-boot-tree.c:929-937` 将 `(boot->trust_cache.pa, boot->trust_cache.size)` 写入 `/chosen/memory-map` 节点的 `"TrustCache"` 属性——这正是 RelaxinBase `Vendor/Dopamine/BaseBin/XPF/src/txm.c:13-32` 搜索 `"/chosen/memory-map"` 以定位 `txm_trustcache_root` 的对应内核输入源。
3. **Host 合成票据与 Cryptex Boot OS/App TrustCache 挂载（`KernelImage4Patches.swift`、`TXMImage4Patches.swift`）**：
   - VM 使用宿主机签发的 Image4 票据启动，因此即使是最小补丁集（`group: .minimal`），`iphone-cli` 也会启用：
     - `KernelImage4Patches.swift`：`kernel.image4_manifest_trusted`（iOS 15/16/17/18/27）、`kernel.img4_firmware_ok`（iOS 16/17/18/27）、iOS 26 的 `kernel.img4_chain_anchor` / `kernel.img4_leaf_constraints` / `kernel.img4_signature_verify` 以及 iOS 27 的 `kernel.image4_anti_replay_ok` / `kernel.image4_payload_tolerated` / `kernel.image4_trust_tolerated`；
     - `TXMImage4Patches.swift`：`txm.image4_manifest_trusted`（iOS 17+）、`txm.image4_trust_tolerated`（iOS 27）、`txm.img4_firmware_ok`（iOS 17/18），确保 TXM 自身的 `libimg4` 接受宿主机票据，使 OS/App Cryptex 及其 trustcache（`Cryptex1,SystemTrustCache` / `Cryptex1,AppTrustCache`，tag `trcs` / `trca`，见 `FirmwarePreparation.swift:4`）在启动期间正常加载到可加载 trust cache 链表中。

### 5.2 `minimal`（准原生）vs `regular`（已放宽签名）VM 预设对照

`iphone-cli/Sources/IPhoneHostFirmware/Patches/FirmwarePatch.swift` 将全部内核与 TXM 补丁划分为 `minimal`（仅启动所需）和 `regular`（默认，额外放开代码签名、调试与可写系统卷）两个预设组。两者对 Stage 07 语义和验证价值截然不同：

| 机制维度 | `iphone-cli` `minimal` 预设（准原生校验） | `iphone-cli` `regular` 预设（默认放宽） | 对 RelaxinBase Stage 07 的意义 |
| --- | --- | --- | --- |
| **默认启动参数**（`MachineLaunch.swift:101`） | 空字符串 `""` | `amfi_get_out_of_my_way=1 cs_enforcement_disable=1 launchd_unsecure_cache=1 dataprotect_policy_enable=0` | `regular` 下内核与 AMFI 已在启动参数层放行未签名/ad-hoc 代码 |
| **AMFI TrustCache 查表**（`KernelPolicyPatches.swift:41-46, 246-278`） | 原生执行 `AMFIIsCDHashInTrustCache` 查表 | `kernel.amfi_cdhash_in_trustcache` 直接改写为返回 `1`；并放宽 `post_validation` 哈希类型与 `launch_constraints` | 仅在 `minimal` 下 AMFI 才会真正依赖 Stage 07 注入的链表条目 |
| **PPL 签名与信任检查**（`KernelCodeSigningPatches.swift:9-35`） | 原生执行 `pmap_cs` 信任缓存查表与页哈希校验 | `kernel.cs_invalid_page_tolerated`、`kernel.pmap_cs_modified_page_tolerated`、`kernel.pmap_cs_trustcache_miss_tolerated`（未命中视同已加载 trustcache） | 无 TXM 的 `minimal` VM 中，Stage 07 是 BaseBin 绕过 PPL 拦截的必需步骤 |
| **TXM 签名与 flags/team 检查**（`TXMCodeSigningPatches.swift:13-45`） | 原生执行 TXM trustcache 查表、页哈希校验与 flags/team 一致性检查 | `txm.code_page_hash_tolerated`、`txm.cs_hash_flags_pass`、`txm.trustcache_miss_tolerated`、`txm.unregistered_code_tolerated` | `txm.cs_hash_flags_pass` 注释印证了 `signature_policy.c` 在 SPTM+TeamID 下清除 `CS_ADHOC` 的必要性；真实有效性只能在 `minimal` 下检验 |
| **Guest ad-hoc 签名与安装策略**（`RootFSDaemon.swift`、`RootFSCodeSignature.swift`、`GuestSigner.swift`、`GuestAPI+Install.swift`） | 仅允许 Apple 签名或已合并进 `daemon.trustcache` 的 SHA-256 ad-hoc 程序；`GuestAPI.installApp` 经 `MISValidateSignatureAndCopyInfo` 拒绝任意 ad-hoc App | `GuestSigner.swift` 现场为未签名/缺 entitlements 的 App 生成 ad-hoc 签名（团队前缀 `IPHONECLI0`）并按系统应用注册；内核接受任意已签名程序 | 精准解释 `RelaxinBase/README.md:70`：**`"An ad hoc signature works only where the kernel accepts it. iOS on an iPhone does not."`** |

从上表可得出两项关键工程结论：
1. **关于 `Relaxin.ipa` 本身的启动前提**：`make app` 产出的 `Relaxin.ipa` 采用 ad-hoc 签名（`README.md:62, 70`）。在 `regular` 预设 VM 中，由于内核/PPL/TXM 已启用 `.regular` 补丁，ad-hoc 签名的 `Relaxin.app` 可直接被 `GuestSigner` / 系统接受并运行；在 `minimal` 预设 VM 中，若要启动 `Relaxin.app` 测试完整无补丁代码签名链路，则需要通过 `daemon.trustcache` 预置其 CDHash 或使用系统可信签名。
2. **关于 Stage 07 的双层验证定位**：
   - 在 **`regular` VM** 中运行 Stage 07，可验证 XPF 锚点（`ppl_trust_cache_rt` / `txm_trustcache_root`）、链表遍历、`RLTC` 载体覆写、`tcn_word32_compare_replace`、核心哈希 `tcnc_query` 回查以及 Stage 08 的 `boot_os_tc_loaded`/`boot_app_tc_loaded` 重载全流程的**内存操作正确性**，但无法检验「是否真正满足原生 AMFI/PPL/TXM 校验」（因为补丁本身已容忍 miss 与 flags/team 差异）。
   - 要证明 Stage 07 的 CDHash 计算、`CS_ADHOC` 规范化与无 kcall 载体注入满足原生 iOS 代码签名策略，必须在 **`minimal` VM**（同样以 `--enable-feature phyrw` 启动）中执行端到端实测；目前的验证都在 `regular` 预设上，未覆盖这一点。

### 5.3 VM 实证边界与核查清单

Stage 07 已随全流程在 A12Z（`iPad8,9`）与 A13（`iPhone12,1`）的 `iphone-cli` 虚拟机上跑通（iOS / iPadOS 26.6.2 与 27.0.1，`regular` 预设），下列各项在这几台机器上没有阻断流程。更换机型、系统版本或预设时，仍按此表核查：

| 编号 | 核查项 | 源码依据 | 潜在风险 / 失败表现 |
| --- | --- | --- | --- |
| 1 | **VM 物理写通道能否直接覆写 PPL/TXM 托管的 trustcache 物理页并保持缓存一致** | `kernel_access.c:20-58`（`protectedKwrite32` → `kwritebuf_protected`）、`trustcache_nokcall_word32.c:76-98` | 若底层物理写通道受 guest 缓存一致性或写保护页映射影响，可能出现 `EAGAIN`、写入未生效导致 `bootstrap.critical_hash` 返回 `ENOENT`，或触发数据访问异常 |
| 2 | **目标 VM 固件中 Cryptex1 OS/App TrustCache（type 13/14）的存在性与容量** | `trustcache_nokcall_controller.c:1032-1046`、`FirmwarePreparation.swift:4` | 若 VM 未加载 Cryptex1（或 `os.dmg.trustcache` / `app.dmg.trustcache` 总条目数小于 BaseBin 文件数），Stage 07 在 `bootstrap.source_missing` 返回 `ENOSPC` |
| 3 | **SPTM/TXM 动态载体跨 4 GiB 窗口约束（`tcnc_same_high32`）** | `trustcache_nokcall_controller.c:415, 725, 1296` | Stage 07 原地覆写不受限，Stage 08+ 升格 A/B Pair 或扩容时若新旧模块不在同一 4 GiB 窗口内，改由 `tcnc_seed_singleton` 在签名源所在窗口新建一组；仅当签名源无法补载时才失败（`append.seed`）。回归测试：`DevKit/Helpers/check-trustcache-append.c` |
| 4 | **高版本（iOS 18.4+ / 26 / 27）节点布局与 XPF 锚点兼容性** | `info.c:434-456`、`XPF/src/txm.c:34-77`、`XPF/src/common.c:408-550` | 若新版本 XNU/TXM 改变 `trustcache` 节点偏移、`/chosen/memory-map` 引用形态或 `boot_os_tc_loaded` 指令序列，将导致 `tcnk_kernel_create` 或 Stage 08 载体恢复失败 |
| 5 | **VM 内 `/private/preboot/cryptex1/current/` 目录结构唯一性** | `signed_trustcache_restore.c:18-20, 129-160` | 要求该目录下恰好存在 1 个 `apticket.*.im4m` 及 `os.dmg.trustcache` / `app.dmg.trustcache`；缺失或多于 1 个会分别导致 `ENOENT` / `EEXIST`，影响 Stage 08 恢复被 Stage 07 消耗的原系统载体 |

---

## 6. 核心源码索引

### 6.1 RelaxinBase 源码索引

| 仓库相对路径 | 关键行号范围 | 核心符号与职责 |
| --- | --- | --- |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | `L43-L110` | 定义 `stages[]` 执行顺序，将 `RLXEngineStageBaseBinTrust` 注册在 Jailbreak 分支第 7 位并绑定 `RLXBaseBinTrustTask` |
| `RelaxinEngine/Engine/RLXEngineTaskUpdate.h` | `L17-L32` | 声明 `RLXEngineStageBaseBinTrust` 阶段枚举 |
| `RelaxinEngine/Engine/RLXEngine.h` | `L38-L53` | 声明 `RLXEngineErrorCodeBaseBinTrustFailed` 错误码 |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | `L99-L162` | 阶段失败后终结内核访问并保留独立内核脏状态诊断语义 |
| `RelaxinEngine/Stages/Bootstrap/RLXBaseBinTrustTask.h` | `L1-L16` | Stage 07 Task 接口声明 |
| `RelaxinEngine/Stages/Bootstrap/RLXBaseBinTrustTask.m` | `L22-L107` | 前置条件检查、定位 `<rootPath>/basebin`、调用 `randomizeAndBootstrapBasebinTrustcache`、统一构造失败诊断与完成日志 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m` | `L364-L470` | `randomize_and_publish_basebin_trustcache`、递归扫描 BaseBin（iOS < 19 跳过 `hookd`）、组装核心 `requiredHashes` 并触发 bootstrap/append |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/recdhash.m` | `L62-L90, L208-L477` | `calc_cdhash`、`prepare_signature_in_fat`、`ensure_randomized_cdhash_for_slice`：只读探测优先、嵌入 `jbrand`、按策略归一化 `CS_ADHOC`、重算第 0 页哈希 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/signature_policy.c` | `L11-L119` | `roothide_signature_has_macho_magic`、`roothide_signature_normalize_code_directory_flags`（SPTM+TeamID 清除 `CS_ADHOC`）、CodeDirectory 布局与 Team ID 状态校验 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/signatures.c` | `L105-L355` | `code_signature_superblob_is_valid`、`csd_superblob_is_adhoc_signed`、`macho_calculate_adhoc_cdhash`、`fat_collect_untrusted_cdhashes` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_types.h` | `L1-L18` | 定义 `cdhash_t`（20B）与 `trustcache_entry_v1`（22B packed） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_runtime.h/.c` | `L146-L327` | 公共运行时入口：`trustcache_owner_start`、`trustcache_bootstrap_append_entries`、Removal 可逆接口、`trustcache_append_entries`/`query`/`copy_info` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_compat.c` | `L19-L152` | 旧版兼容封装，显式禁用 kcall/直接挂链接口（返回 `ENOTSUP`），并将 append/query 路由到新 runtime |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_fs.c` | `L18-L192` | 文件与目录级递归扫描收集未信任 Mach-O CDHash 并发布（供运行期使用） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_layout.c` | `L16-L78` | `tcnl_layout_validate`、`tcnl_node_decode`、`tcnl_resolve_module_size`（适配 iOS 16–26+ 节点布局变化） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_model.c` | `L26-L268` | `tcnm_entry_stride`、`tcnm_entries_normalize`、`tcnm_entries_merge`（前置零填充右对齐）、`tcnm_entries_is_subset`、`tcnm_marker_encode/decode`（`RLTC`） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_word32.c` | `L22-L99` | `tcn_word32_translate`、`tcn_word32_compare_replace`（`protectedKwrite32` 优先，`physaccess_mapped` + 屏障 + `sys_dcache_flush` 回退） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_kernel.c` | `L97-L441` | `tcnk_kernel_create/prepare`、`tcnk_runtime_candidate`、`tcnk_resolve_list_slot`（PPL vs TXM）、后端读写与 `scattered_read` 适配 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_controller.c` | `L184-L1752` | 核心无 kcall 状态机：`tcnc_scan`、`tcnc_bootstrap_append_internal`、`tcnc_bootstrap_restore_source`、`tcnc_pair_singleton`、`tcnc_append_pair`、`tcnc_expand`、`tcnc_quarantine`、`tcnc_copy_info` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_owner.c` | `L36-L145` | PID 1 互斥保护常驻 owner（`tcno_start` 首次加载自动重载 OS/App 源） |
| `Vendor/Dopamine/BaseBin/launchdhook/src/signed_trustcache_restore.c` | `L58-L279` | `launchd_reload_boot_trustcache`：暂清 `boot_os_tc_loaded` / `boot_app_tc_loaded`，通过 `amfi_load_trust_cache` 或 `__mac_syscall("AMFI", 0x65)` 重载原版 Cryptex 载体 |
| `Vendor/Dopamine/BaseBin/XPF/src/txm.c`、`ppl.c`、`common.c` | `txm.c:L13-L77`, `ppl.c:L129-L207`, `common.c:L408-L550` | XPF 静态解析 `txm_trustcache_root`、`ppl_trust_cache_rt`、`boot_os_tc_loaded`、`boot_app_tc_loaded` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info.c`、`kernel_access.c` | `info.c:L205-L455`, `kernel_access.c:L20-L60` | 跨版本 `trustcache` 结构体偏移表及 VM 物理读写到 `protectedKwrite32` 的绑定 |

### 6.2 `iphone-cli` VM 只读实证参考索引

| 仓库相对路径 | 关键行号范围 | 实证对照要点 |
| --- | --- | --- |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot.c` | `L548-L797` | `add_trust` 将 `daemon.trustcache` 归并进 `StaticTrustCache` 单模块；`place_segments`（PPL）与 `place_images`（SPTM/TXM）只读区排布 |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-tree.c` | `L929-L937` | 向 `/chosen/memory-map` 写入 `"TrustCache"` 物理范围，与 XPF `txm.c` 查找源对应 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/FirmwarePatch.swift` | `L27-L86` | `minimal` 与 `regular` 补丁分组定义及 `leftToTXM` 分派规则 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelCodeSigningPatches.swift` | `L7-L309` | 无 TXM 时的 PPL 签名/trustcache 放宽补丁（`kernel.pmap_cs_trustcache_miss_tolerated` 等，仅 `regular` 生效） |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/TXMCodeSigningPatches.swift` | `L13-L269` | iOS 17+ TXM 页哈希、flags/team 一致性（`txm.cs_hash_flags_pass`）及 trustcache miss 补丁（仅 `regular` 生效） |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelPolicyPatches.swift` | `L6-L65, L246-L305` | AMFI `AMFIIsCDHashInTrustCache` 查表与后置哈希/启动约束补丁（仅 `regular` 生效） |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelImage4Patches.swift`、`TXMImage4Patches.swift` | 全文 | 宿主机合成票据在内核与 TXM `libimg4` 中的放行机制（`minimal` 即启用，保障 Cryptex OS/App trustcache 加载） |
| `iphone-cli/Sources/IPhoneFirmwareAnalysis/RootFS/RootFSCodeSignature.swift`、`RootFSDaemon.swift` | 全文 | 离线重算 CodeDirectory 页哈希、提取 20B SHA-256 CDHash 并生成 `daemon.trustcache` 的原生兼容模式 |
| `iphone-cli/Guest/Sources/IPhoneGuestProtocol/GuestSigner.swift`、`Guest/Sources/IPhoneCLIDaemon/GuestAPI+Install.swift` | 全文 | `regular` 下为 App 生成 ad-hoc 签名 vs `minimal` 下 `MISValidateSignatureAndCopyInfo` 原生拦截对照 |
| `iphone-cli/Sources/IPhoneHostMachines/MachineLaunch.swift` | `L82-L102` | `minimal`（空 boot-args）与 `regular`（`amfi_get_out_of_my_way=1 cs_enforcement_disable=1 ...`）启动参数对照 |
