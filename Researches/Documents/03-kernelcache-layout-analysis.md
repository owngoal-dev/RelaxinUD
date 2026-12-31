# Stage 03：内核缓存布局分析（`RLXEngineStageKernelCacheLayoutAnalysis`）

| 属性 | 说明 |
| :--- | :--- |
| **阶段序号** | 总顺序第 3 步（Jailbreak 分支 3/12，Removal 分支 3/6） |
| **阶段枚举名** | `RLXEngineStageKernelCacheLayoutAnalysis`（显示名 `"kernelcache layout analysis"`） |
| **Task 类** | `RLXKernelCacheLayoutAnalysisTask` |
| **所属分支** | `RLXEngineStageBranchAll`（Jailbreak 与 Removal 双分支共用） |
| **诊断阶段标识** | `stage=analyze_kernelcache`（Stage 03 前置门禁与延迟调用的 `RLXXPFSession` 共用） |
| **依赖输入** | `RLXEngineRunContext.confirmedTarget`（Stage 01 产出）；`RLXEngineRunContext.kernelOffsetProfile` 或 `RLXEngineRunContext.kernelcachePath`（Stage 02 互斥二选一产出）；延迟分析时额外依赖 `resourceBundle` 内的 `libchoma.dylib` / `libxpf.dylib`，以及 SPTM 设备的运行时提取镜像 `sptm.runtime.release` / `txm.runtime.release` |
| **产出输出** | Stage 03 本身不修改上下文与内核状态，仅完成前置校验并输出数据源日志（`source=table` 或 `source=kernelcache`）；延迟执行的 `RLXXPFSession` 产出以 `libjailbreak/info_fields.h` 字段名组织键值的 `xpc_object_t` 偏移字典，供 `kernel_access_init` 与 `jbinfo_build` 填充全局 `gSystemInfo` |
| **错误码** | Stage 03 门禁失败：`RLXEngineErrorCodeInvalidAction`；延迟的 `RLXXPFSession` 失败：内部为 `RLXKernelAccessFailureKindAccessUnavailable`，经 `failureByFoldingIntoKernelAccessBuild` 折叠后在 Stage 04 映射为 `RLXEngineErrorCodeKernelAccessUnavailable` |
| **核心源码文件** | `RelaxinEngine/Stages/Preflight/RLXKernelCacheLayoutAnalysisTask.{h,m}`、`RelaxinEngine/KernelAccess/Analysis/RLXKernelOffsetTable.{h,m}`、`RelaxinEngine/KernelAccess/Analysis/RLXXPFSession.{h,m}`、`RelaxinEngine/KernelAccess/Access/RLXKernelAccess.m`、`Vendor/Dopamine/BaseBin/XPF/src/{xpf.h,xpf.c,common.c,ppl.c,non_ppl.c,txm.c,decompress.c}`、`Vendor/Dopamine/BaseBin/ChOma/src/{MachO.c,PatchFinder.c,PatchFinder_arm64.c}`、`Vendor/Dopamine/BaseBin/libjailbreak/src/{info_fields.h,info.c,info_profile.c,kernel_access.c}` |

---

## 1. 阶段职责与设计目标

`RLXEngineStageKernelCacheLayoutAnalysis` 位于 Preflight 阶段的最后一环（紧接 Stage 01 目标确认与 Stage 02 内核缓存获取之后、Stage 04 内核访问获取之前）。从代码实现上看，RelaxinBase 对“内核缓存布局分析”采用了极具工程针对性的**“Stage 03 前置门禁 + Stage 04 延迟两趟自举分析”**解耦设计：

1. **Stage 03 充当纯只读 Preflight 门禁（`RLXKernelCacheLayoutAnalysisTask`）**
   Stage 03 并不直接启动 XPF 解析器，而是严格验证进入内核访问阶段前布局数据源的合法性：确认 `confirmedTarget` 已就绪，并在未命中离线偏移表（`kernelOffsetProfile == nil`）时，校验 `kernelcachePath` 指向一个存在的、非空的普通文件（`NSFileTypeRegular` 且 `NSFileSize > 0`）。一旦前置条件不完备，立即在接触任何内核访问接口之前快速失败。
2. **为何将实际 XPF 执行（`RLXXPFSession`）延迟到 Stage 04（`RLXKernelAccess -build`）？**
   源码注释明确写道：`/* The analysis itself belongs to the kernel access stage, which is the first to need it. */`。背后有三个根本原因：
   - **SPTM + TXM 设备的两趟自举依赖**：在搭载 SPTM（Secure Page Table Monitor）与 TXM（Trusted Execution Monitor）的 arm64e 设备上，内核镜像本身不再包含 `__PPLTEXT` 段，信任缓存根节点 `kernelSymbol.txm_trustcache_root` 与开发模式存储 `kernelSymbol.txm_developer_mode_storage` 均位于独立的 TXM Mach-O 镜像中，无法从磁盘上的 `kernelcache` 单文件解析得到。系统必须先做一次轻量级 **Pass 1 XPF** 解析出地址翻译与 `sptm_args` 符号，结合 VM 提供的底层内核访问能力初始化地址翻译与内存读取，再通过 `sptm_args` 从运行态内存中重建落盘 `sptm.runtime.release` 与 `txm.runtime.release`，最终执行 **Pass 2 XPF** 解析全部符号集并交由 `jbinfo_build` 完成验证。
   - **为离线预计算偏移表（`RLXKernelOffsetTable`）预留零解析快速路径**：`RLXEngineRunContext` 将 `kernelOffsetProfile` 与 `kernelcachePath` 设计为严格互斥的二选一数据源。当未来资源包内嵌了覆盖目标设备与构建号的预计算表时，Stage 02 跳过文件获取，Stage 03 直接放行（不触碰文件系统），Stage 04 直接将 `offsetProfile.offsets` 注入 `kernel_access_init` 与 `jbinfo_build`，彻底省略运行期 XPF 扫描。在当前代码库中，`RLXKernelOffsetTable` 为空桩实现（`profileForDeviceIdentifier:osBuild:` 恒返回 `nil`，`coverageCount` 恒为 `0`），因此所有运行稳定进入磁盘 `kernelcache` 动态分析路径。
   - **错误契约与清理语义收敛**：`RLXXPFSession` 只读取镜像文件、不改写 `gSystemInfo` 或内核状态；它由 `RLXKernelAccess -build` 单点调用，其失败虽然保留诊断阶段名 `stage=analyze_kernelcache`，但通过 `RLXKernelAccessFailure` 的 `-failureByFoldingIntoKernelAccessBuild` 统一收敛到 `RLXEngineErrorCodeKernelAccessUnavailable`，保证同一调用方与同一清理语义不产生分裂的引擎错误码。

---

## 2. 端到端执行流程

完整的布局分析链路横跨 Stage 03 的前置验证与 Stage 04 的延迟两趟解析。

### 2.1 Stage 03 Preflight 门禁流程（`RLXKernelCacheLayoutAnalysisTask`）

执行入口为 `RLXKernelCacheLayoutAnalysisTask -execute`（`RelaxinEngine/Stages/Preflight/RLXKernelCacheLayoutAnalysisTask.m`）：

1. **读取上下文输入**：从 `self.context` 取出 `kernelcachePath`、`kernelOffsetProfile` 和 `confirmedTarget`。
2. **条件化检查磁盘文件属性**：仅在 `!offsetProfile && kernelcachePath` 成立时，通过 `[NSFileManager.defaultManager attributesOfItemAtPath:kernelcachePath error:&fileError]` 获取文件元数据，并判定 `usableKernelcache` 为 `NSFileType == NSFileTypeRegular && NSFileSize > 0`。当 `offsetProfile != nil` 时完全跳过磁盘 `stat`，因为 Stage 02 命中偏移表时不会拉取或落盘 `kernelcache`。
3. **准入门禁判断**：若 `!target || !(offsetProfile || usableKernelcache)`，构造以 `stage=analyze_kernelcache` 开头的 `RLXEngineDiagnostic`（依次记录 `confirmed_target`、`offset_table`、`kernelcache`、`usable`），返回 `RLXEngineErrorCodeInvalidAction`。
4. **就绪放行**：校验通过后通过 `rlx_engine_log` 输出 `INFO` 日志 `kernelcache layout preflight ready source=table` 或 `source=kernelcache`，返回 `nil`，任务队列推进到 Stage 04。

### 2.2 Stage 04 延迟分析与两趟自举流程（`RLXKernelAccess` → `RLXXPFSession`）

Stage 04（`RLXKernelAccessAcquisitionTask`）实例化 `RLXKernelAccess` 并调用 `[kernelAccess build]`（`RelaxinEngine/KernelAccess/Access/RLXKernelAccess.m`），在通过 VM 后端 `kernel_access_open_vmapple(&source)` 拿到基础内核访问来源后（见 [Stage 04](04-kernel-access-acquisition.md)），进入布局解析与初始化主流程：

1. **快速路径（`hasProfile == YES`）**：直接使用 `_offsetProfile.offsets` 同时作为 `initialOffsets` 与 `fullOffsets`，完全跳过 `RLXXPFSession` 和运行时固件提取，直接执行 `kernel_access_init` 与 `jbinfo_build`。
2. **常规路径（`hasProfile == NO`，当前所有 VM 运行默认路径）**：
   - **Pass 1：初始翻译集分析**
     调用 `[RLXXPFSession offsetsOfKernelcacheAtPath:_kernelcachePath SPTMPath:nil TXMPath:nil sets:@[@"translation"] resourceBundle:_resourceBundle failure:&sessionFailure]`。
     - XPF 内部会隐式优先解析 `base` 集（`kernel_el`、`allproc`）；
     - 若 XPF 检测到目标内核为 SPTM 设备（`gXPF.isSPTMDevice == true`），`RLXXPFSession` 自动追加 `@"sptm"`（`sptm_args`）与 `@"sptm_physmap"`（`libsptm_frame_table`）；
     - 额外附加 `kernelConstant.staticBase`（来自 `gXPF.kernelBase`）以及 best-effort 的 `IOSurface` 集。
   - **建立地址翻译与内核读写（`kernel_access_init`）**
     将 `initialOffsets` 传入 `kernel_access_init(&source, initialOffsets, &failedField)`。内部经 `jbinfo_begin` 加载 `ORIGIN_FOUND` 字段，验证 `staticBase` 与 `T1SZ_BOOT` 合法性，计算 `slide = kernelBase - staticBase`，并与 VM 源上报的 `source->kernelSlide` 一致性核对，随后初始化页表翻译层级（`translation_init_levels`）并在 `source->kernelBase` 读回校验 `MH_MAGIC_64`。
   - **SPTM / TXM 运行时固件提取（仅 SPTM 设备）**
     检查 `initialOffsets` 中 `kernelSymbol.sptm_args` 是否非零。若非零，调用 `rlx_extract_runtime_firmware_images(sptmArgs, _dataDirectoryURL, ...)`（`RelaxinEngine/KernelAccess/Access/RLXRuntimeFirmwareExtraction.m`）：
     - 先检查 `dataDirectoryURL` 下是否已有可用的 `sptm.runtime.release` 与 `txm.runtime.release`（或同前缀的常规文件）；
     - 若缺失或损坏，调用 `jbinfo_read_firmware_bases` 沿运行态指针链 `kconstant(slide) + sptm_args -> arguments (+0x60) -> debugHeader (+0x10 SPTM 基址, +0x20 TXM 基址)` 读出运行态虚拟地址；
     - `rlx_runtime_macho` 读取 `mach_header_64` 与全部加载命令，从文件偏移为 0 的 `__TEXT` 段获取 `staticBase`，计算 `slide = liveAddress - staticBase`，遍历全部 `LC_SEGMENT_64` 将各段从运行态地址 `segment->vmaddr + slide` 拷贝回 `segment->fileoff` 位置重建标准 Mach-O 镜像，并原子写入 `dataDirectoryURL`。
   - **Pass 2：全量布局集分析**
     再次调用 `RLXXPFSession`，此次传入 `_kernelcachePath` 以及提取出的 `firmwareImages.SPTMPath` 与 `firmwareImages.TXMPath`（PPL 设备上两者为 `nil`），请求全量集合 `rlx_full_xpf_sets()`：
     `translation`、`physmap`、`struct`、`trustcache`、`sandbox`、`devmode`、`namecache`（SPTM 设备同样自动追加 `sptm` 与 `sptm_physmap`）。
     会话成功后额外合并：
     - Best-effort `IOSurface` 集合（`IOSurface.ranges`、`IOSurface.rangeCount`）；
     - 若加载了 TXM，best-effort 解析单条目 `kernelSymbol.txm_developer_mode_storage`；
     - 注入静态基址常量 `kernelConstant.staticBase`、以及（当对应镜像已加载时）`kernelConstant.staticSptmBase` 与 `kernelConstant.staticTxmBase`。
   - **全局信息构建与跨字段校验（`jbinfo_build`）**
     将 `fullOffsets` 传入 `jbinfo_build(fullOffsets, &failedField)`（`Vendor/Dopamine/BaseBin/libjailbreak/src/info_profile.c`）：
     1. 重新加载所有 `ORIGIN_FOUND` 字段并验证类型范围（32 位结构体偏移不超过 `UINT32_MAX`）；
     2. 核对 Pass 2 产出的 `staticBase` 与 Pass 1 已确立的 `kconstant(staticBase)` 完全相等；
     3. 调用 `jbinfo_set_fixed_fields` 依据 `uname`（Darwin/XNU 版本）与 `hw.cpufamily` 填充所有版本相关的 `ORIGIN_FIXED` 偏移与常量；
     4. 依次执行 `check_translation`、`check_fields(ORIGIN_FOUND | ORIGIN_FIXED)`、`check_layout` 与 `read_live_fields`（读回运行时 `gVirtBase`、`gPhysBase`、`gPhysSize` 及 SPTM/TXM 运行基址，校验无整数溢出且运行基址不小于静态基址）；
     5. 全部通过后一次性覆盖全局 `gSystemInfo`，标记 `RLXKernelAccess._active = YES`。

### 2.3 `RLXXPFSession` 单次分析生命周期

由于底层 XPF 将镜像句柄、节缓存、已注册查找项链表与错误串保存在全局结构体 `gXPF` 中，`RLXXPFSession` 采用严格的“加载 → 打开 → 求解 → 清理卸载”短生命周期模式，且**同一时刻只允许运行一个分析会话**：

1. **定位动态库**：在 `resourceBundle` 内查找 `libchoma.dylib` 与 `libxpf.dylib`（由 `DevKit/Helpers/build-basebin-resources.sh` 与 `stage-app-resources.sh` 统一打包，其中 `libxpf.dylib` 依赖 `@loader_path/libchoma.dylib`）。
2. **有序动态加载**：先 `dlopen(libchoma, RTLD_NOW | RTLD_LOCAL)`，再 `dlopen(libxpf, RTLD_NOW | RTLD_LOCAL)`。
3. **启动 XPF 上下文**：调用 `xpf_start_with_image_paths(kernelcachePath, SPTMPath, TXMPath)`，映射/解压内核并按需加载 SPTM/TXM Mach-O、初始化所有 `PFSection` 并注册全部架构相关的查找器。
4. **架构门禁**：检查 `gXPF.kernelIsArm64e`，非 `arm64e` 内核直接拒绝（Relaxin 仅运行于 `arm64e`）。
5. **构造 XPC 字典与引用所有权接管**：调用 `xpf_construct_offset_dictionary(names)`，并立即通过 `rlx_xpf_take`（内部调用 `CFBridgingRelease`）将 C 层创建的 XPC 对象所有权移交 ARC 管理，防止内存泄漏。
6. **确定性清理**：无论成功或失败，工厂方法 `+offsetsOfKernelcacheAtPath:...` 在返回前均调用 `[session stopAndClose]`——先调 `xpf_stop()` 释放 `mmap`/解压缓冲/全部 `PFSection`/`Fat`/`XPFItem` 链表并清零 `gXPF` 与错误字符串，再按逆序 `dlclose(_xpfHandle)`、`dlclose(_chomaHandle)`；`dealloc` 亦作兜底。

### 2.4 端到端流程图与调用时序图

```mermaid
flowchart TD
    S2["Stage 02 输出: confirmedTarget + (kernelOffsetProfile 或 kernelcachePath)"] --> S3Check{"Stage 03 Preflight: target 存在且 (offsetProfile 非空 或 kernelcache 为非空常规文件)?"}
    S3Check -- "否" --> S3Fail["返回 RLXEngineErrorCodeInvalidAction (stage=analyze_kernelcache)"]
    S3Check -- "是" --> S3Log["记录 preflight ready 日志 (source=table 或 kernelcache), 进入 Stage 04"]

    S3Log --> S4Open["Stage 04: 打开 VM 内核访问源 (kernel_access_open_vmapple)"]
    S4Open --> HasProfile{"offsetProfile.offsets 非空?"}

    HasProfile -- "是 (离线表快速路径)" --> InitKA["kernel_access_init(source, initialOffsets)"]
    HasProfile -- "否 (当前默认路径)" --> Pass1["Pass 1 RLXXPFSession: sets=[translation] (+ sptm, sptm_physmap 若为 SPTM)"]
    Pass1 --> Pass1OK{"Pass 1 成功?"}
    Pass1OK -- "否" --> FailFold["关闭 source, 折叠为 RLXEngineErrorCodeKernelAccessUnavailable (dirty=false)"]
    Pass1OK -- "是" --> InitKA

    InitKA --> InitOK{"kernel_access_init 成功?"}
    InitOK -- "否" --> FailKA["返回 phase=kernel_access_init 失败"]
    InitOK -- "是" --> NeedPass2{"!hasProfile?"}

    NeedPass2 -- "否" --> JBBuild["jbinfo_build(fullOffsets)"]
    NeedPass2 -- "是" --> IsSPTM{"initialOffsets.sptm_args != 0?"}
    IsSPTM -- "否 (PPL 内核)" --> Pass2["Pass 2 RLXXPFSession: full_xpf_sets + IOSurface + staticBase"]
    IsSPTM -- "是 (SPTM+TXM 内核)" --> ExtractFW["rlx_extract_runtime_firmware_images: 重建 sptm/txm.runtime.release"]
    ExtractFW --> ExtractOK{"提取成功?"}
    ExtractOK -- "否" --> DeinitExtract["kernel_access_deinit, 返回 phase=runtime_firmware_extraction 失败"]
    ExtractOK -- "是" --> Pass2SPTM["Pass 2 RLXXPFSession: full_xpf_sets + sptm/sptm_physmap + IOSurface + txm_developer_mode_storage + 3 个 staticBase"]

    Pass2 --> Pass2OK{"Pass 2 成功?"}
    Pass2SPTM --> Pass2OK
    Pass2OK -- "否" --> DeinitP2["kernel_access_deinit, 折叠为 RLXEngineErrorCodeKernelAccessUnavailable (dirty=false)"]
    Pass2OK -- "是" --> JBBuild

    JBBuild --> BuildOK{"jbinfo_build 校验与 live 字段读取通过?"}
    BuildOK -- "否" --> DeinitJB["kernel_access_deinit, 返回 phase=kernel_layout 失败"]
    BuildOK -- "是" --> Ready["gSystemInfo 就绪, RLXKernelAccess 激活"]
```

```mermaid
sequenceDiagram
    participant Queue as "RLXEngineTaskQueue"
    participant S3 as "RLXKernelCacheLayoutAnalysisTask"
    participant S4 as "RLXKernelAccess"
    participant Session as "RLXXPFSession"
    participant XPF as "libxpf + libchoma"
    participant JB as "libjailbreak (kernel_access / info)"

    Queue->>S3: "execute (Stage 03)"
    S3->>S3: "检查 confirmedTarget 与 offsetProfile / kernelcache 文件属性"
    S3-->>Queue: "nil (preflight ready)"

    Queue->>S4: "Stage 04 触发 build"
    S4->>JB: "kernel_access_open_vmapple(&source)"
    S4->>Session: "Pass 1: offsetsOfKernelcacheAtPath(..., sets=[translation])"
    Session->>XPF: "dlopen libchoma/libxpf + xpf_start_with_image_paths(kc, nil, nil)"
    Session->>XPF: "xpf_construct_offset_dictionary([translation, sptm?, sptm_physmap?])"
    XPF-->>Session: "initialOffsets (含 base + translation + sptm? + staticBase)"
    Session->>XPF: "xpf_stop() + dlclose"
    Session-->>S4: "initialOffsets"

    S4->>JB: "kernel_access_init(&source, initialOffsets)"
    JB->>JB: "jbinfo_begin + slide 校验 + translation_init_levels + 校验 MH_MAGIC_64"
    JB-->>S4: "status == 0"

    alt "SPTM 设备 (sptm_args != 0)"
        S4->>JB: "jbinfo_read_firmware_bases(sptm_args)"
        S4->>S4: "kreadbuf 重建 sptm.runtime.release 与 txm.runtime.release"
    end

    S4->>Session: "Pass 2: offsetsOfKernelcacheAtPath(kc, sptmPath, txmPath, full_xpf_sets)"
    Session->>XPF: "xpf_start_with_image_paths(kc, sptmPath, txmPath)"
    Session->>XPF: "xpf_construct_offset_dictionary(full_sets) + IOSurface + txm_developer_mode_storage"
    XPF-->>Session: "fullOffsets (+ staticBase / staticSptmBase / staticTxmBase)"
    Session->>XPF: "xpf_stop() + dlclose"
    Session-->>S4: "fullOffsets"

    S4->>JB: "jbinfo_build(fullOffsets)"
    JB->>JB: "load_found_fields + jbinfo_set_fixed_fields + check_layout + read_live_fields"
    JB-->>S4: "status == 0 (gSystemInfo 就绪)"
```

---

## 3. 核心机制与底层原理

### 3.1 镜像解包、Mach-O 切片选择与元信息提取

`xpf_start_with_image_paths`（`Vendor/Dopamine/BaseBin/XPF/src/xpf.c`）负责将磁盘上的内核缓存与可选的 SPTM/TXM 固件转化为可寻址的 ChOma `MachO` 对象：

1. **零拷贝映射与多格式解压**：以只读 `mmap(..., PROT_READ, MAP_PRIVATE, ...)` 映射 kernelcache。若文件头为 `MH_MAGIC_64` 或 `FAT_CIGAM`，直接以 `buffered_stream_init_from_buffer_nocopy` 构建内存流；否则调用 `kdecompress`（`decompress.c`）解析 ASN.1 DER 外壳（兼容 `IMG4` 包装与裸 `IM4P` 的 `krnl` 负载）：
   - 若负载头部携带魔数 `comp`（`0x636F6D70`）与类型 `lzss`（`0x6C7A7373`），执行内置 `decompress_lzss` 解压；
   - 否则读取紧随 `OCTET STRING` 后的压缩参数序列 `{ algorithm == 1, uncompressed_size }`，调用系统 `compression_decode_buffer(..., COMPRESSION_LZFSE)` 解压。
2. **arm64e 与 A20 Pro `arm64e.x1` 切片识别**：通过 `fat_find_slice` 依次探测 `CPU_SUBTYPE_ARM64_ALL`、`CPU_SUBTYPE_ARM64E`、`0xC0000002`（带指针认证标志位的 arm64e）以及近期新增的 `0xC000000C`（`arm64e.x1`，对应 A20 Pro）。除 `CPU_SUBTYPE_ARM64_ALL` 外均置 `gXPF.kernelIsArm64e = true`。
3. **静态基址与入口点**：
   - `gXPF.kernelBase = macho_get_base_address(gXPF.kernel)`：在 `ChOma/src/MachO.c` 中遍历所有 `LC_SEGMENT_64`，跳过前缀为 `__PRELINK`、`__PLK`、`__PAGEZERO` 的辅助段后，取其余段中最小的 `vmaddr`；
   - `gXPF.kernelEntry`：遍历加载命令定位 `LC_UNIXTHREAD`，解析 `flavor == 6`（`XPF_ARM_THREAD_STATE64`）线程状态结构体中的 `pc` 字段；
   - `gXPF.sptmBase` / `gXPF.txmBase`：由 `xpf_load_firmware_image` 对可选 SPTM/TXM Mach-O 镜像执行相同的 `mmap` + `fat_get_single_slice` + `macho_get_base_address` 获取。
4. **内核与操作系统版本解析**：
   - 在 `__TEXT.__const` 搜索 `"Darwin Kernel Version "` 并按 `Darwin Kernel Version %[^:]: %*[^;]; root:xnu-%[^/]/%s` 提取 `darwinVersion`、`xnuBuild`、`xnuPlatform`；
   - 在 Fileset 内核中从 `com.apple.security.AppleImage4` 的 `__TEXT.__info_plist` 读取 `DTPlatformVersion`（缺失时回退 `DTSDKName` 中的数字版本号）；在旧式 Prelinked 内核中则从 `__PRELINK_INFO.__info` 解析对应 XML 键值，用于驱动 XPF 集合的 `supported()` 版本条件。

### 3.2 ChOma 底层能力：Fileset 抽象、Chained Fixups 解码与 arm64e Auth Stubs

ChOma（`Vendor/Dopamine/BaseBin/ChOma/src/`）为 XPF 提供了与具体二进制封装解耦的 Mach-O 分析与 ARM64 反汇编引擎：

- **Fileset 与 Prelinked 双格式统一抽象**：
  `macho_parse_fileset_machos`（`MachO.c`）识别 `MH_FILESET` 后遍历全部 `LC_FILESET_ENTRY`，对每个内嵌镜像通过 `memory_stream_softclone` 与 `memory_stream_trim(subStream, filesetCommand->fileoff, 0)` 创建轻量级子 `MachO`。XPF 的 `xpf_pfsec_init(filesetEntryId, segName, sectName)` 在 Fileset 内核中按 bundle ID 精确切出 `com.apple.kernel`、`com.apple.driver.AppleMobileFileIntegrity`、`com.apple.security.sandbox`、`com.apple.iokit.IOSurface` 与 `com.apple.security.AppleImage4` 的各节（如 `__TEXT_EXEC.__text`、`__PPLTEXT.__text`、`__TEXT.__cstring`、`__DATA_CONST.__const`、`__DATA.__data`、`__TEXT.__os_log`），在非 Fileset 内核中则忽略 `filesetEntryId` 并额外映射 `__PRELINK_*` / `__PLK_TEXT_EXEC`。每个 `PFSection` 都调用 `pfsec_set_cached(section, true)`（若底层内存流已有原始指针则直接复用零拷贝指针）并挂载指针解码回调 `xpfsec_decode_pointer`。
- **Chained Fixups 指针解码**：
  `xpfsec_decode_pointer`（`xpf.c`）处理内核静态镜像中的数据指针编码：当 64 位值的高 16 位不全为 `1`（`(value & 0xffff000000000000) != 0xffff000000000000`）时，说明其为 chained fixup 或相对偏移编码，解码器屏蔽高 32 位并加上 `gXPF.kernelBase` 还原为完整静态虚拟地址。
- **函数起始定位（含 `PACIBSPPC` 支持）**：
  `pfsec_find_function_start`（`PatchFinder.c`）优先遍历 Mach-O 的 `LC_FUNCTION_STARTS` ULEB128 增量表；当内核裁剪了该表时回退启发式回溯——在 `arm64e` 与 `arm64e.x1`（`rawSubtype == CPU_SUBTYPE_ARM64E || rawSubtype == 0x0c`）上向前回溯直到匹配 `PACIBSP`（`0xd503237f`）或 `PACIBSPPC`（`0xdac1a7fe`），解决了 A20 Pro 新指令序言无法定位函数入口的问题。
- **交叉引用与数据流验证**：
  `pfsec_arm64_enumerate_xrefs`（`PatchFinder_arm64.c`）对可执行节按 4 字节步进解码 `B`/`BL`、`ADR`、`B.cond`/`BC.cond`、`CBZ`/`CBNZ`、`TBZ`/`TBNZ` 以及 `ADRP + ADD/LDR/STR` 组合（回溯窗口 `ADRP_SEEK_BACK = 8` 条指令），并通过 `pfsec_arm64_scan_register_write` 验证 `ADRP` 与后续指令之间没有其他 `ADD`/`MOV`/`LDR`/`LDRS` 覆写同一基址寄存器。`pfsec_arm64_resolve_adrp_ldr_str_add_reference_auto` 还专门支持三指令序列 `adrp xA; ...; add xA, xA, #off1; ...; ldr/str xB, [xA, #off2]`，自动累加两段偏移。
- **arm64e `__auth_stubs` 跨节解析修复**：
  在 Sandbox kext 调用内核符号 `proc_get_syscall_filter_mask_size` 时，编译器可能生成指向 kext `__auth_stubs` 节的跳板调用。旧版 `pfsec_arm64_resolve_stub` 仅读取当前 `PFSection` 内的 3 指令 `x16` stub，在 iOS 27 上导致 `sandbox` 集合全部失败。修订后的 `pfsec_arm64_resolve_stub`（`PatchFinder_arm64.c`）实现了三项关键增强：
  1. 新增 `pfsec_read_vmaddr_anywhere`，当 `stubAddr` 或 GOT 槽位超出当前 `PFSection` 边界时自动回退到所属 `MachO`（`macho_read_at_vmaddr`）或 `DyldSharedCache`；
  2. 严格使用逻辑与 `&&` 匹配经典 3 指令 stub（`adrp x16; ldr x16, [x16, #off]; br x16`），并新增识别 4 指令 `arm64e` `__auth_stubs` 形态：`adrp x17, #page; add x17, x17, #off; ldr x16, [x17]; braa x16, x17`（`0xd71f0a11`）；
  3. 从计算出的 GOT 地址 `ptrAddr` 读出 64 位目标指针后，调用 `section->pointerDecoder` 解码 chained fixup，从而直接返回真实的内核函数静态地址。

### 3.3 PPL 与 SPTM+TXM 架构判定及 `XPFSet` 集合体系

XPF 在初始化 `PFSection` 时通过一行极其简洁的规则完成 PPL 与 SPTM+TXM 架构分流（`xpf.c:429-431`）：

```c
gXPF.kernelPPLTextSection = xpf_pfsec_init("com.apple.kernel", "__PPLTEXT", "__text");
if (gXPF.kernelIsArm64e == true && gXPF.kernelPPLTextSection == NULL)
    gXPF.isSPTMDevice = true;
```

在此基础上，`xpf_ppl_init()`、`xpf_non_ppl_init()`、`xpf_txm_init()` 与 `xpf_common_init()` 按架构向全局单链表 `gXPF.firstItem` 注册带记忆化缓存（`item->cached` / `item->cache`）的按需查找器。`gSets` 定义了所有可请求集合（同名集合通过 `supported()` 互斥分派）：

| 集合名（`XPFSet`） | `supported()` 条件 | 包含的 XPF 查找项（`info_fields.h` 键名） | 请求时机 |
| :--- | :--- | :--- | :--- |
| `base`（隐式必加） | 始终 | `kernelConstant.kernel_el`、`kernelSymbol.allproc` | Pass 1 & Pass 2 隐式包含 |
| `translation` | 始终 | `kernelSymbol.gVirtBase`、`gPhysBase`、`gPhysSize`、`ptov_table`、`kernelConstant.T1SZ_BOOT` | Pass 1 & Pass 2 |
| `sptm` | `gXPF.isSPTMDevice` | `kernelSymbol.sptm_args` | SPTM 设备 Pass 1 & Pass 2 自动追加 |
| `sptm_physmap` | `gXPF.isSPTMDevice` | `kernelSymbol.libsptm_frame_table` | SPTM 设备 Pass 1 & Pass 2 自动追加 |
| `physmap` | 始终 | `kernelSymbol.vm_first_phys`、`vm_last_phys`、`pv_head_table`、`ptov_table`、`kernelConstant.PT_INDEX_MAX` | Pass 2 |
| `struct`（Legacy） | `darwinVersion < "25.0.0"` 或 `xnuBuild == "12377.0.81.0.3~311"` | `kernelStruct.proc.struct_size`、`task.itk_space`、`vm_map.pmap` | Pass 2 |
| `struct`（iOS 26+） | 非 Legacy（即 `darwinVersion >= "25.0.0"` 且非过渡构建） | 上述 3 项 + `kernelStruct.task.security_config` | Pass 2 |
| `trustcache`（PPL） | `darwinVersion >= "22.0.0"` 且 `!isSPTMDevice` | `kernelSymbol.ppl_trust_cache_rt`、`boot_os_tc_loaded`、`boot_app_tc_loaded` | Pass 2 |
| `trustcache`（SPTM+TXM） | `darwinVersion >= "22.0.0"` 且 `isSPTMDevice` 且 `gXPF.txm != NULL` | `kernelSymbol.txm_trustcache_root`、`boot_os_tc_loaded`、`boot_app_tc_loaded` | Pass 2 |
| `sandbox` | `darwinVersion >= "21.0.0"` | `kernelConstant.nsysent`、`kernelConstant.mach_trap_count`、`kernelSymbol.mach_kobj_count` | Pass 2 |
| `devmode` | `darwinVersion >= "22.0.0"` | `kernelSymbol.developer_mode_enabled` | Pass 2 |
| `namecache` | 始终 | `kernelSymbol.nchashtbl`、`kernelSymbol.nchashmask` | Pass 2 |
| `IOSurface`（补充项） | 始终（缺失仅记 Warning） | `kernelStruct.IOSurface.ranges`、`kernelStruct.IOSurface.rangeCount` | Pass 1 & Pass 2 best-effort 追加 |
| TXM 补充项（单符号） | `gXPF.txm != NULL`（缺失仅记 Warning） | `kernelSymbol.txm_developer_mode_storage` | Pass 2 best-effort 追加 |

下表对照 PPL 与 SPTM+TXM 在底层符号定位路径上的核心差异：

| 解析目标 | PPL 架构（`arm64e` 且存在 `__PPLTEXT`） | SPTM+TXM 架构（`arm64e` 且无 `__PPLTEXT`） |
| :--- | :--- | :--- |
| `arm_vm_init` | 优先搜索 `"use_contiguous_hint"`，缺失回退 `"Unsupported memory configuration %lx @%s:%d"` | 直接搜索 `"Unsupported memory configuration %lx @%s:%d"` |
| `PT_INDEX_MAX` 扫描节 | `gXPF.kernelPPLTextSection`（`__PPLTEXT.__text`） | `gXPF.kernelTextSection`（`__TEXT_EXEC.__text`） |
| `vm_first_phys` / `vm_last_phys` | 从 `"pmap_pin_kernel_pages"` 函数内过滤非 `x0` 的前两次 `ldr` | 从 `"phys_attribute_clear(...)"` 函数内前两组 `adrp+ldr` |
| `pv_head_table` | 从 `__PPLTEXT` 中 `"pmap_enter_pv"` 的首个 `ldr` | 从 `"pmap %p (pte %p): wired count underflow @%s:%d"` 的第 2 组 `adrp+ldr` |
| `ptov_table` | `phystokv` 中第 2 条 `ldr`（通过 `arm_vm_init` 内第 1/2 条 `bl` 定位） | 以 `sptm_get_page_table_refcnt` 为锚点的 `±0x8000` 步长循环匹配（详见 3.4） |
| TrustCache 根指针 | `__PPLTEXT` 内 `ppl_handler_table[41]` → `pmap_query_trust_cache_safe` → `0x6653` PAC 锚点定位 `ppl_trust_cache_rt` | 在运行时提取的 TXM `__TEXT_EXEC.__text` 中锚定 `"/chosen/memory-map"` 定位 `txm_trustcache_root` |
| 固件参数与页帧表 | 不存在 | `sptm_args`（锚定 `"TXM load address: %p\n"` 且强制全局唯一）与 `libsptm_frame_table` |

### 3.4 面向 iOS 18 / 26.4+ / 27 与 SPTM 的核心查找器演进

RelaxinBase 针对近期 XNU 编译器优化与结构体布局变迁，对 XPF 的多个关键查找器进行了语义级重构：

1. **SPTM `ptov_table` 循环特征与相邻槽位验证（`xpf_sptm_find_ptov_table`，`common.c`）**
   在 SPTM 内核中，传统沿 `phystokv` 查找 `ptov_table` 的路径失效，因为物理-虚拟地址转换逻辑迁入了与 `sptm_get_page_table_refcnt` 相邻的 `libsptm` 辅助函数。新实现首先通过 `"sptm_get_page_table_refcnt"` 字符串定位锚点函数，随后在 `[getRefcount - 0x8000, getRefcount + 0x8000]` 窗口内搜索 24 字节 `ptov_table_entry` 遍历循环指令对：`add x?, x?, #0x18`（`0x91006000`）紧跟 `subs x?, x?, #0x1`（`0xf1000400`）。命中后向前回溯至多 6 条 64 位 `ldr` 指令，解析各自的 `adrp+ldr` 静态全局地址，寻找一对满足 `slots[a] + 8 == slots[b]`（分别对应 `countSlot` 与 `tableSlot`）且在 `addrs[a]` 后 1–4 条指令内对 `regs[a]` 执行 32 位解引用 `ldr w?, [xCntReg]`（`0xb9400000 | (cntReg << 5)`）的匹配。算法严格校验全局匹配唯一性（`ptovSlot && !ambiguous`），返回 `countSlot`。
2. **iOS 18 与 iOS 17/26+ `libsptm_frame_table` 双指令序列适配（`xpf_sptm_find_frame_table`，`ppl.c`）**
   `libsptm` 按 `&frame_table[(pa - first_phys) >> 14]` 索引 16 字节帧表项。在 `sptm_get_page_table_refcnt` 起始 `0x120` 字节内：
   - iOS 17 与 iOS 26+ 编译器生成 3 指令序列：`lsr xIdx, xDiff, #0xa`、`and xOff, xIdx, #0x3ffffffffffff0`、`add xOut, xBase, xOff`；
   - iOS 18.0–18.6 则生成 2 指令移位加法：`lsr xIdx, xDiff, #0xe`、`add xOut, xBase, xIdx, lsl #0x4`。
   查找器先尝试 3 指令模板，未命中则回退 2 指令模板，并对寄存器数据流（`andRn == lsrRd`、识别基址寄存器 `baseRegNum`）做严格约束，再向前回溯 10 条指令内加载 `X(baseRegNum)` 的 `adrp+ldr`，最后断言结果 8 字节对齐。
3. **iOS 26.4+ / 27 Boot TrustCache Gates 语义匹配（`xpf_decode_boot_tc_gate` & `xpf_find_boot_tc_loaded`，`common.c`）**
   通过 `"com.apple.private.pmap.load-trust-cache"` 定位所有引用函数（每个函数扫描上限 `0x800` 字节），解码相邻的一对信任缓存类型守卫：
   - 比较指令接受写入任意 `W` 寄存器且置标志位的 `subs wD, wS, #expectedType`（支持 iOS 26.4+/27 生成的如 `subs w20, w0, #0xd`，其中类型 `13` 对应 OS、`14` 对应 App）；
   - 容忍 XNU 11417 编译器在 `subs` 与 `b.cond` 之间插入最多 6 条寄存器间 `mov` 参数搬移指令；
   - `b.cond` 之后要求严格匹配 `adrp xP` → `ldrb wL, [xP, #off]` → `tbz`/`tbnz wL, #0, target`（放宽 `tbz`/`tbnz` 极性但保持 bit 0 与寄存器一致）；
   - 最终强约束 `appGate == osGate + 1` 且在全内核范围内仅有唯一匹配（`matchCount == 1`），兼顾向后兼容与极低误报率。
4. **iOS 27 结构体偏移重构——基于 PAC 鉴别码与 Zone 校验的多数投票（`common.c`）**
   - **`kernelStruct.task.itk_space`**：在 arm64e 内核上优先调用 `xpf_task_itk_space_from_discriminator()`。因 `task.itk_space` 为 PAC 签名指针，其字符串鉴别码 `ptrauth_string_discriminator("task.itk_space") == 0x8280` 跨版本恒定，代码访问处稳定呈现 `add xA, xTask, #itk_space; mov xD, xA; movk xD, #0x8280, lsl #48`。查找器全局扫描 `movk ?, #0x8280, lsl #48`，沿 `mov` 链向前最多回溯 12 条指令提取 `add` 立即数，通过 `XPFOffsetVotes`（覆盖 `0..0x1000` 内 8 字节对齐槽位）选取绝对多数（`> count / 2`）的偏移；仅在非 arm64e 或投票无胜出时回退 `task_collect_crash_info` 传统路径。
   - **`kernelStruct.proc.struct_size`**：自 iOS 27 起内核不再导出 `proc_struct_size` 变量，但 `proc_task` zone 仍以合并大小创建（`movz w1, #(proc + task); bl zone_create`），且验证 `task` 归属时会从 `xTask` 减去 `sizeof(proc)` 再加上 `elementSize` 检查边界（支持带内存标签 `orr xT, xP, #imm` 的新芯片）。`xpf_find_proc_struct_size` 在 `"proc_task"` 引用后 `0x20` 字节内的 `bl` 前捕获 `movz w1, #elementSize`，调用 `xpf_proc_struct_size_from_zone_checks(elementSize)` 全局扫描 `adds xE, xT, #elementSize`，向前 4 条指令穿透可选的 `orr` 追踪到 `sub xP, xTask, #proc` 并做多数投票（且要求 `procSize < elementSize`）；若无 `movz w1`（iOS 16–26），回退读取引用前的 `proc_struct_size` 全局变量；iOS ≤15 则扫描 `__BOOTDATA.__init`。
   - **`kernelStruct.task.security_config`**：在 `darwinVersion >= 25.0.0`（排除过渡构建 `12377.0.81.0.3~311`）时纳入 `struct` 集合，通过 `"com.apple.security.hardened-process.platform-restrictions"` 引用后 `50` 条指令内的掩码指令（`0x121a7000`）向前回溯 3 条指令定位 `ldrb`/`ldrh` 偏移。
   - **TXM 符号提取（`txm.c`）**：
     - `txm_trustcache_root`：搜索 `"/chosen/memory-map"` 定位函数 `txm_deviceTreeTrustCacheRange`，找其调用点 `caller`，向前 100 条指令找 `strb wzr, [x?, #imm]`，再向后 10 条指令找紧随的 64 位 `str` 并解析 `adrp+str` 地址；
     - `txm_developer_mode_storage`：搜索 `"research.com.apple.license-to-operate"` 交叉引用，找距离其最近的跳转源 `afterLoad`，向前 20 条指令找 `ldrb` 并解析 `adrp+ldrb` 地址。
5. **无 `kcall` 约束下的纯静态 + 纯读内存原则与防御性校验**
   整个布局分析子系统（Stage 03 + Pass 1/Pass 2 XPF + 运行时固件重建 + `jbinfo_build`）完全在**无内核任意代码执行（无 `kcall`）**的约束下运行：
   - 所有符号地址与结构体偏移均来自两处无执行开销的来源：静态反汇编解析（`ORIGIN_FOUND`）与按 XNU/Darwin 版本和 CPU Family 分段维护的固定偏移表（`ORIGIN_FIXED`，`libjailbreak/src/info.c`）；
   - 所有运行态值（`virtBase`、`physBase`、`physSize`、`sptmBase`、`txmBase`）与 SPTM/TXM Mach-O 镜像均仅依赖纯内存读取原语（`kreadbuf`/`kread64`）；
   - `info_profile.c` 的 `jbinfo_build` 建立了严格的结构化护栏：所有 `kernelStruct.*` 偏移必须 `< 0x2000`（`STRUCT_OFFSET_LIMIT`）且满足 `info_fields.h` 声明的字节对齐；`T1SZ_BOOT < 64 - ARM_16K_TT_L1_SHIFT`；`sptm_args` 与 `staticSptmBase`/`staticTxmBase`/`txm_trustcache_root` 必须全有或全无（非 SPTM 则必须具备 `ppl_trust_cache_rt`）；`trustcache` 各子字段偏移与尺寸不得越出 `trustcache.struct_size`；`physBase + physSize` 不得溢出且 `sptmBase >= staticSptmBase`、`txmBase >= staticTxmBase`。任何一项不合法都在写入全局 `gSystemInfo` 前即拦截报错。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 失败路径与诊断字段汇总

| 触发位置 | 触发条件 | 引擎错误码 | 诊断 `stage` / `phase` 与关键字段 |
| :--- | :--- | :--- | :--- |
| `RLXKernelCacheLayoutAnalysisTask -execute` | `!confirmedTarget` 或既无 `offsetProfile` 又无可读非空常规文件 `kernelcachePath` | `RLXEngineErrorCodeInvalidAction` | `stage=analyze_kernelcache`、`confirmed_target`、`offset_table`、`kernelcache`、`usable` |
| `RLXXPFSession -init...` | `resourceBundle` 缺少 `libchoma.dylib` 或 `libxpf.dylib` | 折叠为 `RLXEngineErrorCodeKernelAccessUnavailable` | `stage=analyze_kernelcache`、`bundle`、`libchoma`、`libxpf`、`kernel_state_may_be_dirty=false` |
| `RLXXPFSession -init...` | `dlopen(libchoma)` 或 `dlopen(libxpf)` 失败 | 折叠为 `RLXEngineErrorCodeKernelAccessUnavailable` | `stage=analyze_kernelcache`、`library`、`path`、`kernel_state_may_be_dirty=false` |
| `RLXXPFSession -init...` | `xpf_start_with_image_paths` 返回非 0（打开/解压/解析 Mach-O/版本/TXM 节失败） | 折叠为 `RLXEngineErrorCodeKernelAccessUnavailable` | `stage=analyze_kernelcache`、`kernelcache`、`sptm`、`txm`、`xpf_start=false`、`kernel_state_may_be_dirty=false` |
| `RLXXPFSession -offsetsForSets:` | `!gXPF.kernelIsArm64e`（非 arm64e 内核） | 折叠为 `RLXEngineErrorCodeKernelAccessUnavailable` | `stage=analyze_kernelcache`、`arm64e=false`、`xnu`、`kernel_state_may_be_dirty=false` |
| `RLXXPFSession -offsetsForSets:` | `xpf_construct_offset_dictionary` 返回 `NULL`（某必选 `XPFSet` 或其成员符号解析失败） | 折叠为 `RLXEngineErrorCodeKernelAccessUnavailable` | `stage=analyze_kernelcache`、`sets`（逗号拼接）、`failureReason` 为 `xpf_get_error()`、`kernel_state_may_be_dirty=false` |
| `RLXXPFSession -offsetsForSets:`（降级项） | `IOSurface` 集合或 `txm_developer_mode_storage` 缺失 | **不报错**（记 `RLX_ENGINE_LOG_WARNING`） | 日志分类 `RLXKernelAccess`，记录 `"<name> unavailable: <xpf_error>"`，继续执行 |
| `RLXKernelAccess -build`（衔接点） | `kernel_access_init` / `rlx_extract_runtime_firmware_images` / `jbinfo_build` 任一步失败 | `RLXEngineErrorCodeKernelAccessUnavailable` | `stage=acquire_kernel_access`，`phase` 分别为 `kernel_access_init`、`runtime_firmware_extraction`、`kernel_layout`，附 `field` 或 `operation` 及 `kernel_state_may_be_dirty=false` |

### 4.2 资源回滚与内核脏状态语义

1. **Stage 03 自身零副作用**：`RLXKernelCacheLayoutAnalysisTask` 仅读取内存上下文与文件属性，失败时不留任何临时文件或全局状态。
2. **`RLXXPFSession` 的确定性局部回滚**：
   - 若 `libxpf` 加载失败，立即调用 `[self closeLibraries]` 释放已加载的 `libchoma`；
   - 若 `xpf_start_with_image_paths` 失败，立即调用 `[self stopAndClose]` 执行 `xpf_stop()` 并卸载两份动态库；
   - 若 `offsetsForSets:` 成功或失败，类工厂 `+offsetsOfKernelcacheAtPath:...` 都在返回前执行 `[session stopAndClose]`，保证不会遗留未释放的 `mmap` 区域或污染下一次 Pass 2 调用的全局 `gXPF` 状态。
3. **Stage 04 跨步骤清理与零脏状态保证**：
   - Pass 1 失败时调用 `source.close()` 关闭 VM 内核访问句柄；
   - 运行时固件提取、Pass 2 或 `jbinfo_build` 失败时调用 `kernel_access_deinit()` 清零 `gPrimitives` 并释放 VM 内核访问句柄，且 `jbinfo_build` 采用栈上局部 `struct system_info info` 完成全部校验后才一次性赋值给 `gSystemInfo`，失败时不会留下半初始化的全局结构体；
   - 由于整个布局分析与 `RLXKernelAccess -build` 过程**从不向内核内存执行任何写操作**，所有错误均携带 `kernel_state_may_be_dirty=false` 及非重启恢复建议（`"Use a device that provides kernel access, with a matching kernelcache."`）。即便进入任务队列尾部的 `errorByFinalizingKernelAccessForContext:error:`，只要清理状态为 `0` 或 `EALREADY`，亦不会将其升级为脏状态。

---

## 5. VM 专用环境分析与 iphone-cli VM 实证对照

RelaxinBase 专为提供底层内核/物理内存读写能力的 Apple 虚拟机环境（如 `iphone-cli` 驱动的 iOS VM）设计。结合 `iphone-cli` 的真实源码，可以从四个核心维度对照验证本阶段在 VM 中的实际运行条件与边界。

### 5.1 PPL（`__PPLTEXT`）与 SPTM+TXM 双架构判定实证

在 `iphone-cli` 的 direct-boot 加载器中，划分传统 PPL 内核与现代 SPTM+TXM 内核的判据与 RelaxinBase 的 XPF 高度一致：

- `iphone-cli/Engine/devices_apple/boot/apple-direct-boot.c`（`open_inputs` 与 `open_images`）先依据固件输入中是否同时缺省 `APPLE_BOOT_SPTM` 与 `APPLE_BOOT_TXM` 设置 `boot->own_guard`：
  - 当 `boot->own_guard == true`（PPL 机型），走 `boot_ppl_open`（`iphone-cli/Engine/devices_apple/boot/apple-direct-boot-ppl.c`），其以 `static const char guard[16] = "__PPLTEXT"` 在解包后的内核中执行 `memmem` 核验内核确实包含 `__PPLTEXT` 页表守卫段（缺失则报错拒绝启动），并直接以 `place_segments` 将 `DeviceTree | TrustCache | Kernel` 排布到 DRAM；
  - 当 `boot->own_guard == false`（SPTM+TXM 机型），依次通过 `boot_image_open`（`iphone-cli/Engine/devices_apple/boot/apple-direct-boot-image.c`）读取 IM4P `PAYP` 负载属性（`kcep`、`kclo`、`kc?f`/`kc?z` 等分段描述），再由 `place_images` 按 SPTM 强校验的内存顺序排布：`TXM (ro/rs/rx/bx) | TrustCache | Kernel (rx/bx/ro/rs) | DeviceTree | SPTM (ro/rs/rx/bx) | SPTM (rw/le) | TXM (rw/le) | Kernel (rw/le)`。
- 对照 RelaxinBase 的 `Vendor/Dopamine/BaseBin/XPF/src/xpf.c`，XPF 正是以 `xpf_pfsec_init("com.apple.kernel", "__PPLTEXT", "__text") == NULL`（配合 `kernelIsArm64e`）作为 `gXPF.isSPTMDevice = true` 的唯一判据。两者在结构语义上严格等价，确保了同一套 VM 固件在 Host direct-boot 侧与 Guest XPF 侧对架构模式的判定永远一致。

### 5.2 Direct-Boot EL1 指令改写与磁盘/运行态镜像的交互实证

在公共 `Hypervisor.framework` 上，Guest vCPU 仅运行于 EL1，无法原生执行 Apple 专有的 guarded 模式转换（`GENTER`/`GEXIT`）、TXM `SVC`、WKdm 压缩指令或 EL2/EL12 系统寄存器访问。因此 `iphone-cli/Engine/devices_apple/boot/apple-direct-boot.c` 的 `rewrite()` 会在加载阶段对**内存副本**中的 `SPTM`（`OHV_EL1_SPTM`）、`TXM`（`OHV_EL1_TXM`）与 `BootKC`（`OHV_EL1_KERNEL`）执行原地指令改写：

- **通用 EL1 重写（`ohv_el1_rewrite` + `apple-el1-policy.c`）**：将 `GENTER`/`GEXIT`、`WKdm`、TXM `SVC #n`、EL2/banked 系统寄存器等替换为指定范围的 `HVC` 立即数（如 `0x4800..0x4fff` 对应 TXM `SVC`、`0x1400..0x145f` 对应 `GENTER`/`GEXIT`）或等效 EL1 指令（如 `ACNTVCT_EL0` → `CNTVCTSS_EL0`）；对 T8030 PPL 内核则在 `boot_ppl_leave_out`（`apple-direct-boot-ppl.c`）中刻意将 `__PPLTEXT` 段从部分后续改写范围剔除。
- **内核定向补丁（`apple-direct-boot-kernel.c`）**：`boot_kernel_at_el1` 改写 AMX 异常处理（`refuse_amx`）、页解压尺寸比较（`compare_packed_size`）及 commpage 时钟与 JIT cage 字节（`set_user_clock`、`no_jit_cage`）；在 T8030/T8027 上还会执行 `boot_kernel_t8030_ave_ctrr` 或 `boot_kernel_without_gpu`。

这对 RelaxinBase Stage 03 及其延迟两趟 XPF 产生了**截然不同的两层影响**：

1. **磁盘 `kernelcache`（Pass 1 & Pass 2 的主输入）完全不受 Direct-Boot EL1 重写影响**
   `iphone-cli/Vendor/OpenHypervisor/el1/include/openhyp/ohv_el1_rewrite.h` 明确要求“每次加载时在内存中重写，绝不回写存储重写后的镜像”。Guest 文件系统内 `/private/preboot/<boot-manifest-hash>/System/Library/Caches/com.apple.kernelcaches/kernelcache`（以及 App Bundle / Documents 内的副本）始终是未经过 HVC 替换的原始镜像。因此 XPF 对 `kernelcache` 的全部指令扫描——包括 `xpf_find_kernel_el` 检查 `start_first_cpu + 16` 是否为 `mrs x0, CurrentEL`、`xpf_sptm_find_ptov_table`、`xpf_find_boot_tc_loaded`、`xpf_find_proc_struct_size` 等——完全不会受 EL1 HVC 重写干扰。
2. **运行态提取的 `sptm.runtime.release` 与 `txm.runtime.release`（Pass 2 的辅助输入）包含内存重写字节，但经核查与 `txm.c` 扫描链无冲突**
   在 SPTM+TXM VM 中，Pass 2 传给 XPF 的 SPTM/TXM 镜像不是来自磁盘静态文件，而是由 `RLXRuntimeFirmwareExtraction.m` 从**运行态 Guest 内存**直接按 `LC_SEGMENT_64` dump 重建的。这意味着导出的 `txm.runtime.release` 的 `__TEXT_EXEC.__text` 同时包含两类 VM 修改：
   - **Direct-Boot `OHV_EL1_TXM` 改写**：核查 `apple-el1-policy.c` 与 `ohv_el1_rewrite.h`，重写仅针对 `SVC`、`ERET`、特权系统寄存器、`ACNTVCT_EL0` 及 `GENTER`/`GEXIT` 等指令；而 `Vendor/Dopamine/BaseBin/XPF/src/txm.c` 依赖的指令完全是普通加载/存储、分支与序言指令：`"/chosen/memory-map"` 的 `ADRP+ADD` + `PACIBSP`、`BL` 调用点 + `STRB WZR` + `STR` + `ADRP+STR`（`txm_trustcache_root`），以及 `"research.com.apple.license-to-operate"` 的 `ADRP+ADD` + 跳转源 + `LDRB` + `ADRP+LDRB`（`txm_developer_mode_storage`）。上述所有模式均不在 EL1 重写集内，故天然免疫 HVC 替换。
   - **Host 预打补丁目录（`FirmwarePatchCatalog.swift`）**：当 VM 以 `PatchedFirmwareBuilder` 的 `regular` 预设启动时（`iphone-cli/Sources/IPhoneHostFirmware/PatchSelection.swift` 区分仅含启动必需项的 `minimal` 与全量补丁的 `regular`），`TXMCodeSigningPatches.swift`、`TXMDebugPatches.swift` 与 `TXMImage4Patches.swift` 会在启动前就地修改 TXM 二进制：
     - 特别值得关注的是，`TXMDebugPatches.invalidCodeQuestion` 与 XPF 的 `xpf_find_txm_developer_mode_storage` 锚定了**同一字符串** `"research.com.apple.license-to-operate"`；但实证核查显示，`invalidCodeQuestion` 仅改写其后 `"get-task-allow"` 权限检查处的 `bl has_entitlement` 为 `mov w0, #1`，而 `developerModePolicy` 仅改写 `"developer mode enabled due to system policy configuration"` 附近的分支指令（`cbz`→`b` 或 `tbnz`→`nop`）；`TXMCodeSigningPatches` 的 4 个补丁仅作用于页哈希校验、签名标志检查、缺失信任分支与无区域状态码返回。上述补丁均不破坏 `xpf_find_txm_trustcache_root` 与 `xpf_find_txm_developer_mode_storage` 依赖的字符串交叉引用、前向 `strb wzr`/`str` 或前向 `ldrb`。
   - **SPTM 镜像的滑移与静态段头一致性**：`apple-direct-boot.c` 的 `place_images` 按 32 MiB `LINK_BLOCK` 计算 `boot->slide` 映射镜像，但不改写 `MH_FILESET` 或 SPTM/TXM Mach-O 头部中的原始静态 `vmaddr`（`boot_macho_slide` 仅在非 `MH_FILESET` 的 PPL 内核上执行）。因此 `rlx_runtime_macho` 读取运行时 `LC_SEGMENT_64` 获得的 `staticBase` 始终等于未滑移基址，与 XPF 从重建文件中读出的 `gXPF.sptmBase` / `gXPF.txmBase` 及 `jbinfo_build` 中的 `sptmBase >= staticSptmBase`、`txmBase >= staticTxmBase` 校验完全契合。

### 5.3 静态 Kernelcache/Fileset 分析架构对照（ChOma+XPF vs `MachOImage.swift`）

`iphone-cli/Sources/IPhoneFirmwareAnalysis/Image/MachOImage.swift` 是 Host 侧分析同一批 stock iOS kernelcache / fileset / 固件的参考实现，将其与 RelaxinBase 的 ChOma + XPF 对照可清晰看出两套工程方案的取舍：

| 对比维度 | RelaxinBase（ChOma + XPF） | iphone-cli（`IPhoneFirmwareAnalysis/MachOImage.swift`） |
| :--- | :--- | :--- |
| **Fileset 入口定位** | `macho_parse_fileset_machos` 枚举 `LC_FILESET_ENTRY` 构造子 `MachO`，按 `(bundleID, segName, sectName)` 精确打开目标节 | `init(_:)` 使用顶层合并的 `LC_SEGMENT_64` 建地址映射，仅在解析指令范围与字符串范围时展开 `LC_FILESET_ENTRY`（`0x8000_0035`） |
| **区分代码与字符串防误扫** | 直接按节名隔离（`__TEXT_EXEC.__text` vs `__TEXT.__cstring` / `__TEXT.__const` / `__TEXT.__os_log`） | 显式处理 iOS 16.0 `MH_FILESET` 将 `com.apple.kernel:__TEXT` 混入顶层 `r-x` `__TEXT_EXEC` 及 Prelinked `MH_EXECUTE` 将 `__TEXT` 标为可执行的特例，按节标志位 `0x8000_0400`（`S_ATTR_PURE/SOME_INSTRUCTIONS`）与 `0x2`（`S_CSTRING_LITERALS`）精确切分 `instructionRanges()` 与 `filesetStringSegments` |
| **指针与跳板解析** | `xpfsec_decode_pointer` 解码 chained fixups；`pfsec_arm64_resolve_stub` 支持经典 3 指令与 arm64e 4 指令 `__auth_stubs` 跨节解引用 | 面向全镜像 `ImageIndex` 索引，直接建立静态分支/交叉引用表并通过 `FirmwarePatchCatalog` 强唯一性约束定位补丁点 |
| **运行位置与约束** | 运行在 Guest iOS App 进程内（`dlopen` 动态库），受移动端内存和沙盒文件可见性限制，需两趟自举提取 SPTM/TXM | 运行在 macOS Host 侧，直接读取完整 IPSW 内的解密 KernelCache 与 TXM，无需运行时提取 |

### 5.4 已验证范围与待验证边界

- **已验证条件**：
  - XPF 与 ChOma 的近期修复（`arm64e` `__auth_stubs`、iOS 26.4+/27 `boot_os/app_tc_loaded`、iOS 18 `libsptm_frame_table`、iOS 27 `task.itk_space` / `proc.struct_size`、SPTM `ptov_table`、A20 Pro `arm64e.x1`）已在覆盖 iOS 17 / 18 / 26 / 27 与多代 Apple Silicon SoC 的 kernelcache + SPTM + TXM 组合上完成验证；
  - `iphone-cli` 的 EL1 direct-boot 重写与 `FirmwarePatchCatalog` 中的 TXM 补丁均已被源码级核实不破坏 `txm.c` 与磁盘 `kernelcache` 的 XPF 锚点。
- **待验证与需持续关注边界**：
  - **离线偏移表仍为桩实现**：`RLXKernelOffsetTable` 当前返回空表，虽然 Stage 03 与 Stage 04 已完整编写 `offsetProfile` 快速路径，但当未来实际生成并打包离线偏移表时，仍需对 SPTM 设备上 `staticSptmBase` / `staticTxmBase` / `txm_trustcache_root` 等依赖 TXM 镜像的字段如何离线预填进行端到端验收；
  - **磁盘与加载态 KernelCache 一致性边界**：当 VM 通过 `PatchedFirmwareBuilder` 仅应用原地指令补丁（`FirmwarePatchCatalog`）时，内核各段布局与符号虚拟地址不变，磁盘 stock `kernelcache` 与运行态内核的 `slide` 和偏移保持一致；但若未来启用会向加载态 KernelCache 追加新 kext/新段的构建选项，须验证顶层 `macho_get_base_address`、段顺序以及 `kernel_access_init` 的 `source->kernelSlide == kconstant(slide)` 校验是否仍保持一致；
  - **新版本 TXM 补丁演进回归风险**：由于 `TXMDebugPatches.invalidCodeQuestion` 与 XPF `xpf_find_txm_developer_mode_storage` 共享 `"research.com.apple.license-to-operate"` 锚点函数，后续 `iphone-cli` 针对新 iOS 版本调整 TXM 补丁落点时，仍需关注是否影响运行态 dump 后 TXM 的前向 `ldrb` 模式。

---

## 6. 核心源码索引

| 仓库相对路径 | 行号范围 | 关键类 / 函数 / 职责说明 |
| :--- | :--- | :--- |
| `RelaxinEngine/Stages/Preflight/RLXKernelCacheLayoutAnalysisTask.m` | L17–L55 | Stage 03 Task 主体：检查 `confirmedTarget` 与 `offsetProfile` / 磁盘 `kernelcache` 合法性并输出 preflight 日志 |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | L43-L110 | 定义 13 个阶段执行顺序与双分支归属，将第 3 步映射到 `RLXKernelCacheLayoutAnalysisTask` |
| `RelaxinEngine/Engine/RLXEngineRunContext.h` | L24–L35 | 定义 Stage 02/03/04 共享的互斥布局数据源属性 `kernelcachePath` 与 `kernelOffsetProfile` |
| `RelaxinEngine/KernelAccess/Analysis/RLXKernelOffsetTable.h` | L15–L48 | `RLXKernelOffsetProfile` 与 `RLXKernelOffsetTable` 接口契约 |
| `RelaxinEngine/KernelAccess/Analysis/RLXKernelOffsetTable.m` | L14–L33 | 离线偏移表当前空桩实现（`profileForDeviceIdentifier:osBuild:` 返回 `nil`，`coverageCount` 为 `0`） |
| `RelaxinEngine/KernelAccess/Analysis/RLXXPFSession.m` | L18–L257 | `rlx_xpf_take` XPC 引用接管、`dlopen`/`dlclose` 生命周期、arm64e 门禁、SPTM 集合自动追加、best-effort 补充项与错误构建 |
| `RelaxinEngine/KernelAccess/Access/RLXKernelAccess.m` | L20–L259 | `rlx_initial_xpf_sets` / `rlx_full_xpf_sets` 与两趟自举编排（Pass 1 → `kernel_access_init` → 运行时固件提取 → Pass 2 → `jbinfo_build`） |
| `RelaxinEngine/KernelAccess/Access/RLXRuntimeFirmwareExtraction.m` | L42–L321 | `rlx_runtime_macho` 与 `rlx_extract_runtime_firmware_images`：经 `sptm_args` 从运行态内存重建 SPTM/TXM Mach-O 镜像 |
| `RelaxinEngine/KernelAccess/RLXKernelAccessFailure.m` | L39–L74 | `failureByFoldingIntoKernelAccessBuild` 与 `rlx_kernel_access_failure`：统一折叠 XPF 错误与非脏状态语义 |
| `Vendor/Dopamine/BaseBin/XPF/src/xpf.h` | L38–L107 | `XPF` 全局状态结构体 `gXPF`（含内核/SPTM/TXM 节指针与 `isSPTMDevice` 标志） |
| `Vendor/Dopamine/BaseBin/XPF/src/xpf.c` | L164–L846 | `gSets` 集合注册与版本谓词、`xpf_start_with_image_paths`（含 `arm64e.x1` 与 `__PPLTEXT` 判定）、`xpfsec_decode_pointer`、`xpf_construct_offset_dictionary`、`xpf_stop` |
| `Vendor/Dopamine/BaseBin/XPF/src/common.c` | L203–L1567 | `xpf_sptm_find_ptov_table`、`xpf_decode_boot_tc_gate` / `xpf_find_boot_tc_loaded`、`xpf_task_itk_space_from_discriminator`、`xpf_proc_struct_size_from_zone_checks`、`xpf_find_task_security_config`、`IOSurface` 查找器与 `xpf_common_init` |
| `Vendor/Dopamine/BaseBin/XPF/src/ppl.c` | L305–L686 | `xpf_sptm_find_get_page_table_refcnt`、`xpf_sptm_find_frame_table`（iOS 17/18/26+ 双模板）、`xpf_sptm_find_pv_head_table`、`xpf_sptm_find_args` 与 `xpf_ppl_init` |
| `Vendor/Dopamine/BaseBin/XPF/src/txm.c` | L13–L132 | `xpf_find_txm_device_tree_trust_cache_range`、`xpf_find_txm_trustcache_root`、`xpf_find_txm_developer_mode_storage` 与 `xpf_txm_init` |
| `Vendor/Dopamine/BaseBin/XPF/src/decompress.c` | L85–L146 | `kdecompress`：IMG4/IM4P `krnl` DER 解包与 LZSS/LZFSE 解压 |
| `Vendor/Dopamine/BaseBin/ChOma/src/MachO.c` | L517–L760 | `macho_get_base_address`、`macho_enumerate_function_starts`、`macho_parse_fileset_machos` |
| `Vendor/Dopamine/BaseBin/ChOma/src/PatchFinder.c` | L88–L475 | `pfsec_init_from_macho`、`pfsec_find_function_start`（含 `PACIBSP` / `PACIBSPPC` 回溯）与 Metric 执行引擎 |
| `Vendor/Dopamine/BaseBin/ChOma/src/PatchFinder_arm64.c` | L164–L434 | `pfsec_read_vmaddr_anywhere`、`pfsec_arm64_resolve_stub`（含 4 指令 arm64e `__auth_stubs` 与 chained fixups 解码）与 `pfsec_arm64_enumerate_xrefs` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info_fields.h` | L35–L305 | 全量 `FOUND` / `LIVE` / `FIXED` / `SETTING` 字段唯一声明表 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info_profile.c` | L116–L280 | `check_fields`、`check_layout`、`check_translation`、`jbinfo_begin`、`jbinfo_read_firmware_bases`、`jbinfo_build` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/kernel_access.c` | L24–L78 | `kernel_access_init` 与 `kernel_access_deinit`（地址翻译激活、slide 一致性检查与 `MH_MAGIC_64` 验证） |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-ppl.c` | L20–L121 | 实证对照：`boot_ppl_open` 以 `__PPLTEXT` 识别 PPL 内核、`boot_ppl_leave_out` 排除 `__PPLTEXT` 重写范围 |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-image.c` | L447–L756 | 实证对照：`boot_macho_open`、`boot_macho_slide`、`boot_image_open` 解析 SPTM/TXM/Kernel PAYP 属性与段边界 |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-kernel.c` | L36–L685 | 实证对照：`boot_kernel_at_el1` 对加载态内核内存副本执行的 EL1 定向指令改写 |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot.c` | L240–L830 | 实证对照：`rewrite()`、`open_images`、`place_segments`（PPL）与 `place_images`（SPTM+TXM）DRAM 布局 |
| `iphone-cli/Engine/devices_apple/boot/apple-el1-policy.c` | L20–L60 | 实证对照：`OHV_EL1_TXM` 与 `OHV_EL1_KERNEL` 的 EL1 重写策略表 |
| `iphone-cli/Sources/IPhoneFirmwareAnalysis/Image/MachOImage.swift` | L12–L295 | 实证对照：Host 侧 `MH_FILESET` 与 `LC_FILESET_ENTRY` 的代码/字符串范围切分策略 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/FirmwarePatchCatalog.swift` | L4–L24 | 实证对照：Host 预打补丁目录汇总（含 TXM CodeSigning / Debug / Image4 补丁组） |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/TXMDebugPatches.swift` | L5–L85 | 实证对照：`txm.developer_mode_on` 与 `txm.invalid_code_allowed` 补丁位置与 `txm.c` 锚点的非冲突性 |
