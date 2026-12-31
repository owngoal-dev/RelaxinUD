# Stage 04：内核访问建立（Kernel Access Acquisition）

## 阶段定位与元信息

| 属性 | 内容 |
| --- | --- |
| 阶段序号 | 04（总执行序第 4 步，位于 Preflight 之后、Kernel 后利用之前） |
| 枚举名称 | `RLXEngineStageKernelAccessAcquisition`（显示名称 `kernel access acquisition`，诊断阶段名 `acquire_kernel_access`） |
| Task 类 | `RLXKernelAccessAcquisitionTask`（继承 `RLXEngineTask`） |
| 所属分支 | `RLXEngineStageBranchAll`（**Jailbreak 与 Removal 双分支共用**） |
| 上游依赖输入 | `RLXEngineRunContext.kernelcachePath` 或 `RLXEngineRunContext.kernelOffsetProfile`（二选一，profile 优先）；`RLXRuntimeEnvironment.resourceBundle`（加载 `libchoma.dylib` / `libxpf.dylib`）；`RLXRuntimeEnvironment.dataDirectoryURL`（SPTM 设备缓存运行时提取的 SPTM/TXM 镜像） |
| 阶段核心产出 | 激活的 `RLXKernelAccess` 实例写入 `RLXEngineRunContext.kernelAccess`；初始化 `libjailbreak` 全局原语表 `gPrimitives` 与完整经校验的全局内核事实表 `gSystemInfo`；SPTM 走运行时分析路径时同步落盘 `sptm.runtime.release` 与 `txm.runtime.release` |
| 发布错误码 | `RLXEngineErrorCodeInvalidAction`（缺少前置输入）、`RLXEngineErrorCodeKernelAccessUnavailable`（所有内核访问与内核布局构建失败，含 XPF 失败折叠） |
| 写内核承诺 | **严格只读（Zero Kernel Writes）**——本阶段任何路径均不向内核内存写入数据，所有失败均标记 `kernel_state_may_be_dirty=false` |
| 核心源码文件 | `RelaxinEngine/Stages/Kernel/RLXKernelAccessAcquisitionTask.m`、`RelaxinEngine/Stages/Kernel/RLXKernelAccessFailureError.m`、`RelaxinEngine/KernelAccess/Access/RLXKernelAccess.m`、`RelaxinEngine/KernelAccess/Access/RLXRuntimeFirmwareExtraction.m`、`RelaxinEngine/KernelAccess/Analysis/RLXXPFSession.m`、`Vendor/Dopamine/BaseBin/libjailbreak/src/kernel_access.c`、`Vendor/Dopamine/BaseBin/libjailbreak/src/translation.c`、`Vendor/Dopamine/BaseBin/libjailbreak/src/info_fields.h`、`Vendor/Dopamine/BaseBin/libjailbreak/src/info.c`、`Vendor/Dopamine/BaseBin/libjailbreak/src/info_profile.c` |

---

## 1. 阶段职责与设计目标

Stage 04 是整个 RelaxinBase 引擎流水线中**首次接触运行中内核**的关卡，也是 `Preflight`（静态目标与文件准备）与 `Kernel/Bootstrap/Runtime`（内核态提权、信任缓存、BaseBin 注入与移除）之间的架构分界线。

在 `RLXEngineStageRegistry.m` 中，Stage 04 位于 `RLXEngineStageKernelCacheLayoutAnalysis`（Stage 03）之后、`RLXEngineStagePrivilegeEscalation`（Stage 05）之前。Stage 03 仅做前置文件/偏移表存在性校验，真正的 kernelcache 解析与运行态内核对接**全部收敛在 Stage 04**。其核心设计目标可以归纳为五点：

1. **屏蔽底层物理读写来源**：由 Stage 04 独占后端接入（当前为 Apple VM 物理访问接口 `kernel_access_open_vmapple`）。下游 Stage 05 及之后的所有阶段只依赖 `RLXEngineRunContext.kernelAccess`、`gPrimitives` 与 `gSystemInfo`，绝不感知底层物理访问来源。
2. **两阶段渐进式建立地址翻译**：在 SPTM 设备上，磁盘 `kernelcache` 不包含 SPTM/TXM 固件镜像，必须先具备内核虚拟地址读取能力，才能从内核内存中提取运行中的 SPTM/TXM 镜像，再交由 XPF 解析 TXM 符号（如 `txm_trustcache_root`）。因此本阶段采用“轻量翻译符号解析 → 建立虚拟/物理地址翻译 → 运行时提取 SPTM/TXM → 全量符号解析”的两阶段闭环。
3. **运行态内核与磁盘布局强一致性验证**：在开放读写原语之前，交叉校验运行中内核的 `kernelSlide` 与内核基址处的 64 位 Mach-O 魔数（`MH_MAGIC_64`），并在全量构建 `gSystemInfo` 时核对 `staticBase`、结构偏移范围、对齐约束与架构相关必填项，防止错配 kernelcache 导致后续静默损坏内核。
4. **单一事实源驱动全局内核状态**：`libjailbreak` 内所有内核符号、常量、结构体偏移与运行态字段均以 `info_fields.h` 为唯一定义源（Single Source of Truth），通过 `jbinfo_build` 事务式填充 `gSystemInfo`——任何字段校验失败均不污染全局状态。
5. **只读构建与确定的失败回滚**：本阶段在任何成功或失败路径下都**不修改运行中内核**；任一步骤失败都立即执行反向资源关闭（`source.close()` 或 `kernel_access_deinit()`），将 `gPrimitives` 清零并释放句柄，同时通过 `RLXEngineTaskQueue` 建立贯穿整次运行的收尾生命周期契约。

---

## 2. 端到端执行流程

### 2.1 总体执行时序与分支

`RLXKernelAccessAcquisitionTask -execute` 是 Stage 04 的引擎入口，其主体委托给 `RLXKernelAccess -build`。完整流程可拆解为 **前置检查 + 四步初始化序列**：

1. **Task 前置检查（`RLXKernelAccessAcquisitionTask.m:29-41`）**：
   - 读取 `self.context.kernelcachePath` 与 `self.context.kernelOffsetProfile`。
   - 若两者皆为 `nil`，直接返回 `RLXEngineErrorCodeInvalidAction`，不创建 `RLXKernelAccess`。
   - 构造 `RLXKernelAccess` 实例并**立即挂入 `self.context.kernelAccess`**（`RLXKernelAccessAcquisitionTask.m:48`），随后调用 `[kernelAccess build]`。
   - 之所以在 `build` 前即赋值 `context.kernelAccess`，是为了与 `RLXEngineTaskQueue` 队尾统一收尾机制对齐；若 `build` 失败，`_active` 为 `NO`，队尾调用 `finalizeAccess` 会返回 `EALREADY` 并被静默放行，不掩盖原始错误。

2. **Step 0 — `RLXKernelAccess -build` 前置条件检查（`RLXKernelAccess.m:83-116`）**：
   - 若 `_active == YES`，直接返回 `EALREADY`（phase=`precondition`）。
   - 检查布局来源：`hasProfile = (_offsetProfile.offsets != nil)`，`hasKernelcache = (_kernelcachePath.length > 0)`，`hasResourceBundle = (_resourceBundle != nil)`。当 `!hasProfile && (!hasKernelcache || !hasResourceBundle)` 时返回 `EINVAL`（phase=`kernel_layout_source`）。注意当 `offsetProfile` 与 `kernelcachePath` 同时存在时，**`offsetProfile` 优先胜出**。

3. **Step 1 — 打开 VM 物理访问源（`RLXKernelAccess.m:118-131`）**：
   - 调用 `kernel_access_open_vmapple(&source)`，从 VM 宿主机取得物理读写回调与运行中内核基址、根页表及 KASLR 滑移值（详见 3.1 节）。
   - 若返回非 0（在非 VM 设备或未启用 VM `phyrw` 时为 `ENOTSUP`），记录 phase=`kernel_access_source` 失败并立即返回。

4. **Step 2 — 阶段一偏移准备与地址翻译建立（`RLXKernelAccess.m:133-181`）**：
   - **快速路径（`hasProfile == YES`）**：直接复用 `profileOffsets` 作为 `initialOffsets`，跳过 XPF 加载。
   - **运行时路径（`hasProfile == NO`）**：调用 `[RLXXPFSession offsetsOfKernelcacheAtPath:_kernelcachePath SPTMPath:nil TXMPath:nil sets:@[@"translation"] resourceBundle:_resourceBundle failure:&sessionFailure]`。
     - `RLXXPFSession` 通过 `dlopen` 动态加载 `libchoma.dylib` 与 `libxpf.dylib`，调用 `xpf_start_with_image_paths(kernelcache, NULL, NULL)`。
     - 校验 `gXPF.kernelIsArm64e`（非 arm64e 直接拒绝）。
     - 若 `gXPF.isSPTMDevice == true`（判断依据：`kernelIsArm64e && __PPLTEXT/__text 缺失`），自动追加 `@[@"sptm", @"sptm_physmap"]` 集合。
     - XPF 在内部始终先解析 `base` 集合，再解析请求集合，最后由 `RLXXPFSession` 补写 `kernelConstant.staticBase`（及可选补项 `IOSurface`）。完成后立即 `xpf_stop()` 并 `dlclose`。
     - 若阶段一 XPF 失败，**主动调用 `source.close()`**（此时 `source` 尚未移交给 `kernel_access.c`），并将 `sessionFailure` 通过 `-failureByFoldingIntoKernelAccessBuild` 折叠后返回。
   - 调用 `kernel_access_init(&source, initialOffsets, &failedField)`：
     - **所有权移交**：从进入 `kernel_access_init` 起，`source` 归属 `kernel_access.c` 管理；若内部任意校验失败，`kernel_access_init` 自行调用 `kernel_access_deinit()` 关闭 `source` 并清空 `gPrimitives`。
     - 内部依次完成：`TTBR1_EL1` 掩码剥离 → `jbinfo_begin`（加载 `FOUND` 字段、校验 `staticBase`/`T1SZ_BOOT`、计算 `slide`、记录 `cpuTTEP`）→ 交叉核验 `source->kernelSlide` → `translation_init_levels()` 校验 16KB 页大小并构造 4 级页表描述符 → 装配 `gPrimitives` → 读取 `source->kernelBase` 处 4 字节校验 `MH_MAGIC_64`。

5. **Step 3 — 运行时 SPTM/TXM 固件提取与全量 XPF 解析（`RLXKernelAccess.m:183-249`）**：
   - 若 `hasProfile == YES`，直接令 `fullOffsets = initialOffsets`，**完全跳过本步**。
   - 若 `hasProfile == NO`：
     - 检查 `sptmArgs = xpc_dictionary_get_uint64(initialOffsets, "kernelSymbol.sptm_args")`。
     - **仅当 `sptmArgs != 0`（SPTM 设备）时**：校验 `_dataDirectoryURL != nil`，调用 `rlx_extract_runtime_firmware_images(sptmArgs, _dataDirectoryURL, &extractOperation, &extractStatus)`。优先复用数据目录中已存在的有效 SPTM/TXM 镜像；缺失部分通过刚建立的 `kreadbuf` 从内核内存中读取 Mach-O 头与各 `LC_SEGMENT_64` 段，还原镜像并原子写入 `sptm.runtime.release` / `txm.runtime.release`。若失败，调用 `kernel_access_deinit()` 后返回。
     - 调用第二轮 `[RLXXPFSession offsetsOfKernelcacheAtPath:_kernelcachePath SPTMPath:firmwareImages.SPTMPath TXMPath:firmwareImages.TXMPath sets:rlx_full_xpf_sets() ...]`。
       - 请求集合为 7 组：`translation`、`physmap`、`struct`、`trustcache`、`sandbox`、`devmode`、`namecache`；若为 SPTM 设备仍自动追加 `sptm`、`sptm_physmap`；随后追加可选补充项 `IOSurface` 集合与（当 `gXPF.txm != NULL` 时）`kernelSymbol.txm_developer_mode_storage`；最后补写 `staticBase`、`staticSptmBase`、`staticTxmBase`。
       - 若全量 XPF 失败，调用 `kernel_access_deinit()`，折叠 `sessionFailure` 后返回。

6. **Step 4 — 全量构建并验证 `gSystemInfo`（`RLXKernelAccess.m:251-278`）**：
   - 调用 `jbinfo_build(fullOffsets, &failedField)`：
     - 在栈上临时结构体 `struct system_info info` 中完成：加载全量 `FOUND` 字段 → 检查 `gPrimitives.kreadbuf` 与 `cpuTTEP` → 核对二次解析的 `staticBase` 与一阶段一致 → `jbinfo_set_fixed_fields(&info)` 填充版本相关 `FIXED` 偏移 → `check_translation` → `check_fields(ORIGIN_FOUND | ORIGIN_FIXED)` → `check_layout`（跨字段依赖规则）→ `read_live_fields`（从运行内核读取 `gVirtBase`/`gPhysBase`/`gPhysSize` 及 SPTM/TXM 实基址并做 `ORIGIN_LIVE` 校验）。
     - 全部通过后才整体提交 `gSystemInfo = info`；任一环节失败则保持 `gSystemInfo` 不变，外层 `RLXKernelAccess -build` 调用 `kernel_access_deinit()` 并返回 `field` 诊断。
   - 置 `_active = YES`，返回 `0`。
   - 返回到 `RLXKernelAccessAcquisitionTask -execute`：打印 `kbase=0x...` 与 `kernel access ready` 日志，返回 `nil`（阶段成功）。

### 2.2 端到端流程图

```mermaid
flowchart TD
    Start["Stage 04: RLXKernelAccessAcquisitionTask execute"] --> CheckCtx{"kernelcachePath 或 kernelOffsetProfile 存在?"}
    CheckCtx -- "均为空" --> ErrInvalid["返回 RLXEngineErrorCodeInvalidAction"]
    CheckCtx -- "至少其一有效" --> NewKA["创建 RLXKernelAccess 并写入 context.kernelAccess"]
    NewKA --> OpenVM["Step 1: kernel_access_open_vmapple"]
    OpenVM -- "失败 (如 ENOTSUP)" --> FailSrc["记录 kernel_access_source 失败 (kernel_state_may_be_dirty=false)"]
    OpenVM -- "成功 (kc_base / ttbr1_el1 / physrw)" --> HasProfile{"使用预计算 offsetProfile?"}

    HasProfile -- "是 (快速路径)" --> UseProfile["initialOffsets = profileOffsets"]
    HasProfile -- "否 (运行时路径)" --> XPF1["Step 2a: RLXXPFSession 阶段一 (sets: translation + sptm/sptm_physmap)"]
    XPF1 -- "失败" --> CloseSrc["调用 source.close() 并折叠为 AccessUnavailable"]
    XPF1 -- "成功" --> KAInit

    UseProfile --> KAInit["Step 2b: kernel_access_init (jbinfo_begin / slide 核验 / 16KB 页表 / gPrimitives / MH_MAGIC_64)"]
    KAInit -- "失败 (内部自动 kernel_access_deinit)" --> FailInit["记录 kernel_access_init 失败"]
    KAInit -- "成功 (内核虚拟内存可读)" --> ProfileSkip{"使用预计算 offsetProfile?"}

    ProfileSkip -- "是" --> FullReady["fullOffsets = initialOffsets"]
    ProfileSkip -- "否" --> CheckSPTM{"initialOffsets 含 sptm_args != 0?"}

    CheckSPTM -- "否 (PPL 设备)" --> XPF2
    CheckSPTM -- "是 (SPTM 设备)" --> ExtractFW["Step 3a: rlx_extract_runtime_firmware_images (复用 Documents 或按 LC_SEGMENT_64 重建 SPTM/TXM)"]
    ExtractFW -- "失败" --> Deinit1["调用 kernel_access_deinit() 并返回 runtime_firmware_extraction 失败"]
    ExtractFW -- "成功" --> XPF2["Step 3b: RLXXPFSession 阶段二 (7 组必选集 + sptm/sptm_physmap + IOSurface + TXM DevMode)"]
    XPF2 -- "失败" --> Deinit2["调用 kernel_access_deinit() 并折叠为 AccessUnavailable"]
    XPF2 -- "成功" --> FullReady

    FullReady --> BuildInfo["Step 4: jbinfo_build(fullOffsets) (FOUND + FIXED + 布局核验 + LIVE 读取后原子提交 gSystemInfo)"]
    BuildInfo -- "失败" --> Deinit3["调用 kernel_access_deinit() 并记录 kernel_layout 与失败 field"]
    BuildInfo -- "成功" --> Active["置 _active = YES，输出 kbase 与 kernel access ready"]
```

---

## 3. 核心机制与底层原理

### 3.1 VM 物理访问输入契约（底层获取已省略）

在 RelaxinBase 中，物理内存读写原语与运行中内核引导信息由 `iphone-cli` 虚拟机的 `phyrw` 特性提供（见 5.1），客户机一侧的 `Vendor/libvmapplephyrw` 用 `HVC` 调用它，再经 `Vendor/Dopamine/BaseBin/libjailbreak/src/kernel_access_vmapple.c` 封装为 `struct kernel_access_source` 交付给 `kernel_access_init`。

`kernel_access_open_vmapple` 调用 `vmapplephyrw_get_info(&info)` 获取 `vmapplephyrw_info_t`（定义于 `Vendor/libvmapplephyrw/include/vmapplephyrw/vmapplephyrw.h:30-45`），要求 `info.kc_base` 与 `info.ttbr1_el1` 均非零，否则返回 `ENOTSUP`。其对外接口契约如下：

| `struct kernel_access_source` 字段 | VM 来源字段 / 回调 | 语义与约束 |
| --- | --- | --- |
| `kernelBase` | `info.kc_base` | 外层 kernelcache Mach-O 头部的运行态虚拟地址（已加滑移） |
| `kernelTTEP` | `info.ttbr1_el1` | Guest 真实 `TTBR1_EL1`（内核页表物理根，可能带高位 ASID 与 bit 0 `CnP` 位） |
| `kernelSlide` | `info.kernel_slide` | 运行时 KASLR 滑移值；非零时参与与 `kernelBase - staticBase` 的一致性核对，0 表示未知并跳过交叉校验 |
| `physreadbuf` | `vmapple_physreadbuf` | 转发至 `vmapplephyrw_physread(pa, out, size, 0)`；`granule=0` 时按对齐自动切分，对齐的 4/8 字节访问须为单次原子访问 |
| `physwritebuf` | `vmapple_physwritebuf` | 转发至 `vmapplephyrw_physwrite(pa, in, size, 0)`；同样要求 4/8 字节对齐写为单次访问，绕过 Guest 页表、PPL、SPTM 与 KTRR |
| `close` | `NULL` | VM 后端无持久会话资源需要释放，指针为空 |

> **关键设计细节——为何使用 `info.kc_base` 而非 `info.kernel_base`**：
> 在现代 iOS `MH_FILESET` 格式 kernelcache 中，外层 fileset 头部与内嵌 `com.apple.kernel` 入口的虚拟基址不同。XPF 的 `gXPF.kernelBase`（进而成为 `kernelConstant.staticBase`）取自外层 kernelcache 的 `macho_get_base_address(gXPF.kernel)`。如 `kernel_access_vmapple.c:26-30` 注释所明示：`info.kernel_base` 指向内嵌 `com.apple.kernel`，虽然同样是合法 Mach-O 头，但若拿它减 `staticBase` 会算出错误的 `slide`。因此必须以 `info.kc_base` 作为 `source.kernelBase`。

### 3.2 两阶段地址翻译与一致性校验

Stage 04 建立虚拟地址到物理地址翻译的过程跨越 `RLXXPFSession`、`jbinfo_begin`、`kernel_access_init` 与 `translation.c` 四个模块，精确分为两个阶段：

#### 1. 阶段一 XPF 解析与 `jbinfo_begin`
阶段一通过 `RLXXPFSession` 解析 `@[@"translation"]`（SPTM 设备自动附加 `sptm`、`sptm_physmap`），实际上 XPF 的 `xpf_construct_offset_dictionary`（`xpf.c:716-745`）**总是无条件先解析 `gBaseSet`**，因此阶段一产出的 `initialOffsets` 实际包含：
- `base` 集：`kernelConstant.kernel_el`、`kernelSymbol.allproc`
- `translation` 集：`kernelSymbol.gVirtBase`、`kernelSymbol.gPhysBase`、`kernelSymbol.gPhysSize`、`kernelSymbol.ptov_table`、`kernelConstant.T1SZ_BOOT`
- 若为 SPTM 设备附加：`kernelSymbol.sptm_args`（`sptm` 集）、`kernelSymbol.libsptm_frame_table`（`sptm_physmap` 集）
- 可选补充项：`IOSurface` 集（失败仅记录警告）与 `RLXXPFSession` 手动写入的 `kernelConstant.staticBase`。

随后 `kernel_access_init` 执行以下严密校验：
1. **防重入互斥**：全局布尔锁 `gOpen` 拦截重复打开；若已打开，立刻调用新传入的 `source->close()` 并返回 `EBUSY`，不破坏已有活动原语。
2. **剥离 `TTBR1_EL1` 控制位**：用 `TTBR_TABLE_MASK = 0x0000FFFFFFFFFFFEULL`（`kernel_access.c:11`）清除高 16 位 ASID（bits 63:48）与 bit 0 的 `CnP`（Common not Private），还原 48 位对齐物理页表基址 `kernelTTEP`。
3. **`jbinfo_begin` 校验（`info_profile.c:191-214`）**：
   - 将 `initialOffsets` 中的 `FOUND` 字段载入临时 `struct system_info`。
   - 调用 `check_translation` 验证：
     - `staticBase != 0`（否则 `ENOTSUP`）
     - `T1SZ_BOOT != 0`（否则 `ENOTSUP`）
     - `T1SZ_BOOT < 64 - ARM_16K_TT_L1_SHIFT`（即 `T1SZ_BOOT < 64 - 36 = 28`，否则 `ERANGE`），确保在 16KB 页粒度下内核虚拟地址空间至少保留 L1 索引位。
   - 核验 `kernelBase >= staticBase`（否则 `ERANGE` 于 `kernelConstant.slide`），计算 `slide = kernelBase - staticBase` 并写入 `cpuTTEP = kernelTTEP`，提交至 `gSystemInfo`。
4. **Slide 交叉验证（`kernel_access.c:43-47`）**：若 `source->kernelSlide != 0` 且 `source->kernelSlide != kconstant(slide)`，说明提供的 kernelcache 与当前运行内核不是同一份镜像（`staticBase` 不匹配），返回 `EPROTO` 并将 `failedField` 精确指向 `"kernelConstant.slide"`。
5. **16KB 四级页表描述符初始化（`translation.c:238-276`）**：
   - `translation_init_levels()` 首先硬性校验 `vm_real_kernel_page_size == ARM_16K_TT_L3_SIZE`（`0x4000`），非 16KB 页大小直接返回 `ENOTSUP`。
   - 按 ARMv8 16KB granule 填充 `arm_tt_level[0..3]`：

| 页表层级 | 移位 `shift` | 索引掩码 `indexMask` | 块内偏移掩码 `offMask` | 有效/叶块判定 |
| --- | --- | --- | --- | --- |
| L0 | `47` | `0x0000800000000000` | `0x00007fffffffffff` | `validMask=0x1`, `typeBlock=0x0` |
| L1 | `36` | `kernel_l1_index_mask()`（`~kernel_pointer_mask() & ~((1ULL<<36)-1)`） | `0x0000000fffffffff` | `validMask=0x1`, `typeBlock=0x0` |
| L2 | `25` | `0x0000000ffe000000` | `0x0000000001ffffff` | `validMask=0x1`, `typeBlock=0x0` |
| L3 | `14` | `0x0000000001ffc000` | `0x0000000000003fff` | `validMask=0x1`, `typeBlock=0x2` (`ARM_TTE_TYPE_L3BLOCK`) |

   其中 L1 索引掩码动态依赖 `T1SZ_BOOT`：`kernel_pointer_mask() = UINT64_MAX << (64 - T1SZ_BOOT)`（例如 `T1SZ_BOOT = 25` 时掩码为 `0xffffff8000000000`，对应 L1 索引位为 bits 38:36，共 8 个 L1 槽）。
6. **Mach-O 魔数活体探针（`kernel_access.c:59-62`）**：
   - 装配 `gPrimitives` 后，立即经由新建的虚拟地址通道读取 `source->kernelBase` 处的 4 字节魔数，强制等于 `MH_MAGIC_64`（`0xfeedfacf`）；任何翻译错误、物理读错误或魔数不符均返回非零状态（魔数不符为 `EPROTO`），触发 `kernel_access_deinit()` 回滚。

#### 2. 页表遍历机制与 `libjailbreak_translation_init()` 的阶段边界
`vtophys_lvl`（`translation.c:123-197`）从 `ROOT_LEVEL = PMAP_TT_L1_LEVEL`（L1）起逐级下探至 `LEAF_LEVEL = PMAP_TT_L3_LEVEL`（L3）：
- 通过检查根地址高 4 位 `!(tte_ttep & 0xf000000000000000)` 自动区分物理页表根与虚拟页表根。在 Stage 04 中，`source_kvtophys` 传入物理地址 `kconstant(cpuTTEP)`，走**纯物理路径**（`physread64_checked`），每级提取下一级表物理基址 `tteEntry & ARM_TTE_TABLE_MASK & ~vm_real_kernel_page_mask`，遇到块映射或 L3 页项即拼出最终物理地址。
- 当跨页读写时，`_kreadbuf_phys` / `_kwritebuf_phys`（`primitives.c:29-63`）利用 `enumerate_pages` 按 16KB 页边界自动切分，逐页调用 `kvtophys` 再执行物理读写。

**需要特别注意的架构边界**：
- Stage 04 的 `kernel_access_init` **仅调用 `translation_init_levels()`，并不调用 `libjailbreak_translation_init()`**。
- 这意味着 Stage 04 结束时：`gPrimitives.phystokv` 仍为 `NULL`，`translation.c` 中的 `gTranslationContext`（包括 PPL/SPTM 的 `ptov_table` 缓存与 SPTM `kernelRootPa` 回退根）尚未初始化。
- 经源码检索确认，`libjailbreak_translation_init()` 推迟到 **Stage 08（`RelaxinEngine/Stages/Runtime/RLXLaunchdHandoffTask.m:160`）** 以及注入后各 BaseBin 进程启动初始化（`Vendor/Dopamine/BaseBin/libjailbreak/src/main.c:55`）时才执行。Stage 04—07 的内核访问均只依赖 `kconstant(cpuTTEP)` 的物理页表遍历，不需要反向 `phystokv` 映射，保持了 Stage 04 的最小依赖面。

### 3.3 SPTM 设备的运行时固件镜像提取与缓存策略

在采用 SPTM/TXM 的设备（例如 iOS 17+ 的现代芯片或支持 SPTM 的高版本固件）上，`trustcache` 集合不再解析内核中的 `ppl_trust_cache_rt`，而是依赖 `gTrustcacheSPTMSet`（`xpf.c:236-241`），其要求 `gXPF.txm != NULL`，以便从 TXM Mach-O 的 `__TEXT_EXEC/__text` 与 `__TEXT/__cstring` 中定位 `kernelSymbol.txm_trustcache_root` 与可选的 `kernelSymbol.txm_developer_mode_storage`（`txm.c:13-132`）。

由于宿主 App 仅获取了 `kernelcache`，未持有磁盘上的 SPTM/TXM 固件文件，Stage 04 在 `RLXKernelAccess.m:184-230` 与 `RLXRuntimeFirmwareExtraction.m` 中实现了**运行态固件镜像重构与同步缓存机制**：

#### 1. SPTM/TXM 实基址定位链（`jbinfo_read_firmware_bases`）
一阶段 XPF 通过 `"TXM load address: %p\n"` panic 字符串的唯一交叉引用（`Vendor/Dopamine/BaseBin/XPF/src/ppl.c:558-615`），在 `__DATA_CONST/__const` 中定位静态符号 `kernelSymbol.sptm_args`。随后 `jbinfo_read_firmware_bases`（`info_profile.c:216-227`）通过刚建立的 `kreadbuf` 执行三次指针解引用：

```
kconstant(slide) + kernelSymbol.sptm_args
    ──(kread64)──▶ arguments (非 0，否则 EPROTO)
arguments + 0x60
    ──(kread64)──▶ debugHeader (非 0，否则 EPROTO)
debugHeader + 0x10 ──(kread64)──▶ SPTMLoadAddress (live VA)
debugHeader + 0x20 ──(kread64)──▶ TXMLoadAddress  (live VA)
```

#### 2. 内存态 Mach-O 重建算法（`rlx_runtime_macho`，`RLXRuntimeFirmwareExtraction.m:109-214`）
获得 `liveAddress`（`SPTMLoadAddress` 或 `TXMLoadAddress`）后，按以下步骤将运行在内核虚拟地址空间中的固件还原为标准磁盘布局的原始 Mach-O 字节流：

1. **读取并验证头部**：经 `gPrimitives.kreadbuf` 读取 `struct mach_header_64`，校验 `magic == MH_MAGIC_64`、`ncmds > 0`、`sizeofcmds > 0`、`ncmds <= sizeofcmds / sizeof(struct load_command)` 且 `liveAddress + sizeof(header) + sizeofcmds` 无 64 位溢出（违背则报错 `validate_mach_header` / `EPROTO`）。
2. **解析 Load Commands 计算静态基址与文件总长**：读取 `header.sizeofcmds` 字节，顺序扫描每条 `load_command`（校验 `cmdsize` 下界与剩余缓冲区边界，且最终游标必须精确抵达 `end`）：
   - 对每条 `LC_SEGMENT_64`：
     - 若 `fileoff == 0` 且 `segname` 为 `"__TEXT"`，记录 `staticBase = segment->vmaddr`；
     - 以 `max(fileoff + filesize)` 计算重建后的镜像总字节数 `fileSize`（防溢出 `EOVERFLOW`）。
   - 扫描结束后校验 `staticBase != 0`、`liveAddress >= staticBase`、`0 < fileSize <= SIZE_MAX`（否则 `validate_load_commands` / `EPROTO`）。
3. **逐段按滑移回填字节**：
   - 分配零填充的 `NSMutableData`（长度 `fileSize`），计算 `slide = liveAddress - staticBase`。
   - 再次遍历所有 `LC_SEGMENT_64`，对每个 `filesize > 0` 的段，校验 `vmaddr + slide` 无溢出，从内核地址 `segment->vmaddr + slide` 读取 `segment->filesize` 字节，直接拷贝到输出缓冲区的 `fileoff` 偏移处。
   - 该设计使得即便各段在运行态内存中的相对虚拟布局或物理布局因对齐/保护区被拉远，重建结果仍严格还原 Mach-O 的磁盘文件偏移布局，可供 ChOma/XPF 直接 `mmap` 解析。

#### 3. Documents 目录查找与同步原子缓存策略
`rlx_extract_runtime_firmware_images` 与 Stage 02 的 kernelcache 查找策略保持一致：
- **优先复用现有镜像（`rlx_find_firmware_image`，`RLXFirmwareImageFile.m` L38-62）**：
  1. 先检测固定运行态文件名：`sptm.runtime.release`（SPTM）与 `txm.runtime.release`（TXM）。
  2. 可用性判定（`rlx_firmware_image_status`，同文件 L16-36）：要求 `stat()` 成功、为普通文件（`S_ISREG`）、`st_size > 0` 且实际 `open(O_RDONLY|O_CLOEXEC)` + `read` 1 字节成功。若首选路径存在但不可用（状态不是 `ENOENT`），打印警告并回退重建。
  3. 若首选路径不可用，按字典序扫描 `dataDirectoryURL` 下全部条目，选取首个以 `"sptm"` 或 `"txm"` 为前缀且**排除瞬态/元数据后缀**（`.identity.plist`、含 `.partial-`、含 `.next`）的可用文件。
  4. 若 SPTM 与 TXM 均已命中现有文件，**完全跳过内存读取与重建**，直接返回路径。
- **按需单侧重建与原子落盘（`rlx_store_runtime_image`，L216-247）**：
  - 仅对缺失的一侧（`needsSPTM` / `needsTXM`）从内核内存重建；创建 `dataDirectoryURL` 目录后使用 `NSDataWritingAtomic` 同步写入 `sptm.runtime.release` / `txm.runtime.release`。
  - 写入前与写入失败后均再次检查目标文件是否已变为可用（容忍并发/只读命中场景）；无额外后台异步发布或临时目录 fallback。

### 3.4 全量符号解析、单一事实源校验与双轨分叉

#### 1. `info_fields.h` 单一事实源（X-Macro 架构）
`Vendor/Dopamine/BaseBin/libjailbreak/src/info_fields.h` 采用经典 X-Macro 模式，用单一宏调用列出系统关于内核与越狱的全部事实：

```c
KFIELD(type, group, name, origin, need, alignment)
```

同一个 `info_fields.h` 被多处包含并展开为不同的代码产物：
1. **`info.h:17-25`**：生成 `struct system_info` 嵌套结构体（含 `xnuVersion`、`kernelConstant`、`jailbreakInfo`、`jailbreakSettings`、`kernelSymbol`、`kernelStruct`）。
2. **`info_profile.c:38-50`**：借助 C11 `_Generic` 自动推导类型，生成元数据表 `static const struct field gFields[]`，记录每个字段的字符串名、结构体字节偏移、类型枚举、来源 `origin`、必选性 `need`、对齐 `alignment` 及跨 launchd 移交标记 `handedOver`。
3. **`libjailbreak/tools/generate_info_profile.c`**：编译期生成 BaseBin 迁移契约文件（头标识 `relaxin-system-info-profile-v3`，逐行输出所有 `handedOver == true` 字段的 `"uint64 group.name"`）。
4. **`DevKit/Helpers/check-kernel-info.c`**：自动驱动覆盖每一个 `FOUND` 字段的缺失/越界/未对齐单元测试。

四类 `origin` 的职责边界与移交属性清晰划分：

| `origin` | 值来源 | 写入时机 | 是否跨 launchd/BaseBin 移交 (`JBINFO_IS_HANDED_OVER_*`) |
| --- | --- | --- | --- |
| `FOUND` | 静态 kernelcache（及 SPTM/TXM）分析字典 | `jbinfo_begin` / `jbinfo_build` 从 XPC 字典加载 | **是（1）**——userspace reboot 后无法再次离线分析 |
| `LIVE` | 当前 boot 运行中内核或已安装环境 | `jbinfo_begin`（`slide`、`cpuTTEP`）与 `read_live_fields`（`virtBase`、`physBase`、`physSize`、`sptmBase`、`txmBase`） | **是（1）**——与本次启动绑定 |
| `FIXED` | 按 Darwin/XNU 版本与 CPU family 推导的已知偏移与常量 | `jbinfo_set_fixed_fields`（`info.c:52-502`） | **否（0）**——目标进程加载迁移 profile 后会重新按自身 `info.c` 计算 |
| `SETTING` | 用户或引擎配置（`rootPath`、`markAppsAsDebugged`、`jetsamMultiplier`） | 各配置持有者设置 | **否（0）**——由每次 launchd 重设 |

#### 2. `jbinfo_set_fixed_fields` 的版本推导（`info.c:52-502`）
在 `FOUND` 字段载入之后、`check_fields` 之前，`jbinfo_set_fixed_fields` 通过 `uname()` 与 `sysctlbyname("hw.cpufamily", ...)` 推导全部 `FIXED` 字段：
- **XNU 版本解析（`jbinfo_parse_xnu_version`）**：兼容三段式（如 `xnu-10002.62.3~1`，将 `~revision` 填入 `components[3]`）与五段式（如 `xnu-11215.0.31.522.1~...`，保留全部五段并独立记录 `revision`）。
- **依赖 `FOUND` 字段的联动调整**：
  - `pmapEl2Adjust = (kernel_el == 2 ? 8 : 0)` 调整 `pmap.pmap_cs_main` / `sw_asid` / `wx_allowed`；
  - `pt_desc.ptd_info = pt_desc.va + PT_INDEX_MAX * sizeof(uint64_t)`；
  - 若 `kernelSymbol.libsptm_frame_table != 0`（iOS 17+ SPTM），按版本覆盖 `PVH_HIGH_FLAGS`（高 16 位：17.0 `0x7400`、17.4 `0x7440`、18.4 `0x74C0`、27.0 `0x64C0`）与 `SPTM_NESTED_TYPES` / `SPTM_MAPPING_TYPES`（26.4 起页表类型编号后移），并设置 `sptm_frame.{type,level,nested_refcnt,mapping_refcnt}` 及 `pt_desc.{pmap,va}`；
  - 对 `xnuMajor == 10002 || 10063`（iOS 17 系列）填充 `txm_address_space` / `txm_region` / `txm_code_signature` / `vnode` / `ubc_info` / `cs_blob` 偏移，支撑 `system_info_supports_txm_exec_trust_lease()` 判定。
- **跨版本阶梯演进**：按 Darwin 版本号逐档覆写（`21.0.0` iOS 15 → `21.2.0` iOS 15.2 `proc_ro` 引入 → `22.0.0` iOS 16 `proc.task` 移除、SMR 指针 → `22.1.0` / `22.3.0` / `22.4.0` → `23.0.0` iOS 17 → `23.4.0` → `24.0.0` iOS 18 → `24.1.0` iOS 18.1b5+ 新 trustcache 布局 → `24.4.0` iOS 18.4 `p_orig_ppid` 移入 `proc_ro` 整体 +0x8 → `25.0.0` iOS 26.0 `TFRO_PLATFORM=0x80`、`ipc_space.table=0x48` → `25.5.0` iOS 26.5 `proc_ro.task_tokens` 移到 `task.task_tokens`（`0x318`），其后字段回退 -0x28），并结合 A15/A16/A17 `hasJitbox` 调整 `task` 字段偏移。

#### 3. `jbinfo_build` 的事务式 6 步核验链（`info_profile.c:251-277`）
`jbinfo_build(found, &failedField)` 绝不直接边解析边修改 `gSystemInfo`，而是在栈上构造新的 `struct system_info info`（仅继承现有 `jailbreakInfo`、`jailbreakSettings` 及一阶段确立的 `slide`、`cpuTTEP`），按严格顺序执行校验：

1. **`load_found_fields`**：确认 `found` 是非空 `XPC_TYPE_DICTIONARY`，加载所有 `ORIGIN_FOUND` 字段；对 `TYPE_UINT32` 字段校验值 `<= UINT32_MAX`（否则 `ERANGE`）。
2. **前提与跨阶段一致性校验**：
   - `gPrimitives.kreadbuf != NULL && kconstant(cpuTTEP) != 0`（否则 `ENXIO`）；
   - `info.kernelConstant.staticBase == kconstant(staticBase)`（否则 `ERANGE` 于 `kernelConstant.staticBase`，防止第二阶段与第一阶段输入来自不同 kernelcache）。
3. **填充固定字段**：调用 `jbinfo_set_fixed_fields(&info)`。
4. **单字段规则检查（`check_translation` + `check_fields(ORIGIN_FOUND | ORIGIN_FIXED)`）**：
   - `need == NEEDED` 的字段必须非零（否则 `ENOTSUP`）；
   - 字段值必须满足 `value % field->alignment == 0`（否则 `ERANGE`，如 `sptm_args` 8 字节对齐、`proc.pid` 4 字节对齐）；
   - 所有 `kernelStruct.*` 偏移必须 `< STRUCT_OFFSET_LIMIT`（`0x2000`，否则 `ERANGE`）。
5. **跨字段布局检查（`check_layout`，`info_profile.c:145-173`）**：
   - **SPTM 与 PPL 互斥完备性**：
     - 若 `sptm_args != 0`（SPTM）：必须同时具备 `staticSptmBase`、`staticTxmBase`、`txm_trustcache_root`（缺失任意一项即报 `ENOTSUP` 并指出具体字段名）；
     - 若 `sptm_args == 0`（PPL）：不得出现 `staticSptmBase` 或 `staticTxmBase`（否则归因 `kernelSymbol.sptm_args` 报 `ENOTSUP`），且必须具备 `ppl_trust_cache_rt`。
   - **任务标志位二选一**：`proc_ro.t_flags_ro` 与 `task.flags` 至少存在其一。
   - **边界内嵌检查**：`label.sandbox + 8 <= 0x20`；`trustcache` 的 `prevptr`/`type`/`size`/`fileptr` 各自加上字段宽度均不得超过 `trustcache.struct_size`。
6. **运行态内核字段读取与校验（`read_live_fields`，`info_profile.c:229-249`）**：
   - 用 `kread64` 读取 `virtBase`（`slide + gVirtBase`）、`physBase`（`slide + gPhysBase`）、`physSize`（`slide + gPhysSize`），验证 `physBase + physSize` 无无符号溢出；
   - 若 `sptm_args != 0`，调用 `jbinfo_read_firmware_bases` 写入实基址 `sptmBase`、`txmBase`，并校验 `sptmBase >= staticSptmBase`、`txmBase >= staticTxmBase`（否则 `ERANGE`）；
   - 执行 `check_fields(info, ORIGIN_LIVE)` 确认 `virtBase`/`physBase`/`physSize`/`cpuTTEP` 均非零。
   - 全部通过后执行一次性赋值 `gSystemInfo = info`。

#### 4. 双轨偏移源架构：`RLXKernelOffsetProfile` vs 运行时 XPF
RelaxinBase 在 Stage 02—04 保留了完整的双轨接口设计：
- **轨道 A（预计算偏移表快速路径）**：若 `context.kernelOffsetProfile` 非空且 `.offsets` 有效，Stage 04 直接跳过两轮 `RLXXPFSession` 与 `rlx_extract_runtime_firmware_images`，直接将预计算的 `xpc_object_t` 交给 `kernel_access_init` 与 `jbinfo_build`（`RLXKernelAccess.m:134-135, 183-184`）。注意即便走轨道 A，`jbinfo_build` 仍会在运行内核上完整读取 `LIVE` 字段并校验所有 `FOUND`/`FIXED`/`LIVE` 约束。
- **轨道 B（运行时 XPF 路径）**：动态 `dlopen` 资源包内的 `libchoma.dylib` 与 `libxpf.dylib`，执行阶段一与阶段二两轮分析，并在 SPTM 设备上按需提取并缓存 SPTM/TXM 镜像。
- **当前仓库实态**：经查 `RelaxinEngine/KernelAccess/Analysis/RLXKernelOffsetTable.m:14-31`，当前 `RLXKernelOffsetTable` 为空实现 stub（`profileForDeviceIdentifier:osBuild:` 恒返回 `nil`，`coverageCount` 恒为 `0`），且 `Relaxin/Resources/` 中不含 `KernelOffsets.plist`。因此当前 RelaxinBase 的每一次运行均走**轨道 B（运行时 XPF + 按需 SPTM/TXM 提取）**，而轨道 A 的代码路径保持完整可接入状态。

#### 5. 静态与单元测试护栏（`DevKit/Helpers/check-kernel-info.py`）
为保证 `info_fields.h`、XPF 查找器与 `RLXXPFSession.m` 三方永不漂移，`DevKit/Helpers/check-kernel-info.py` 在开发/CI 阶段执行双层校验：
- **源码静态集合核对（`list_problems`）**：用正则提取 `info_fields.h` 的 `FOUND` 集合、XPF 所有 `.c` 中的 `xpf_item_register` / `xpf_item_resolve` / `XPFSet` 指标集合，以及 `RLXXPFSession.m` 手动 `xpc_dictionary_set_uint64` 写入的键，严查五类失配：
  1. `info_fields.h` 重复字段；
  2. `FOUND` 字段既无 XPF 注册也无 `RLXXPFSession` 写入；
  3. XPF Set 要求了未在 `info_fields.h` 标为 `FOUND` 的字段；
  4. XPF 内部 `xpf_item_resolve` 引用了未注册的 finder；
  5. 注册了 XPF finder 却既非 `FOUND` 也未被其他 finder 消费。
- **双架构 ASan/UBSan 动态单测（`test_passes`）**：分别以无 `__arm64e__` 与 `-D__arm64e__=1` 编译并运行：
  - `check-kernel-info.c`（配合 `generate_info_profile.c` 生成的 `requirements`）：遍历剔除每一个 `FOUND` 字段验证 `ENOTSUP` 归因，测试非法对齐/越界/`T1SZ_BOOT`/错配 `staticBase`/不可读内核/无原语状态，验证 `jbinfo_set_fixed_fields` 不越界触碰非 `FIXED` 字段，并验证完整 `jbinfo_get_serialized` → `jbinfo_initialize_migrated_profile` → `jbinfo_validate_profile_requirements` 迁移链路；
  - `check-kernel-access.c`：基于 4 页 16KB 模拟物理内存与手工构造的 L1→L2→L3 页表，验证 `kernel_access_init` 针对 `NULL` source、`TTBR1_EL1` ASID/CnP 掩码、错误 `kernelSlide`、错误 `MH_MAGIC_64`、重入 `EBUSY`、对齐检查 `protectedKwrite32`、以及失败/关闭时零写入与 `gPrimitives` 全清零契约。

### 3.5 无 `kcall` 约束下的原语装配与只读承诺

Stage 04 结束后，`gPrimitives` 中被填充与留空的字段非常明确（`kernel_access.c:51-57`）：

| `gPrimitives` 槽位 | Stage 04 赋值 | 底层行为说明 |
| --- | --- | --- |
| `physreadbuf` / `physwritebuf` | `source->physreadbuf` / `source->physwritebuf` | 直接委派 VM 物理内存读写 |
| `vtophys` | `vtophys` | 16KB 三级页表遍历（L1→L2→L3） |
| `kvtophys` | `source_kvtophys` | 固定以 `kconstant(cpuTTEP)` 调用 `vtophys` |
| `kreadbuf` / `kwritebuf` | `kreadbuf_protected` / `kwritebuf_protected` | 按 16KB 页切分 `kvtophys` + 物理读写，天然绕过 PPL/SPTM/KTRR 页保护 |
| `protectedKwrite32` | `source_protected_kwrite32` | 校验 4 字节对齐后调用 `kwritebuf_protected`，供后续无 `kcall` 信任缓存/内核数据原子 32 位改写使用 |
| `kcall` / `kexec` / `kalloc_*` / `kfree_global` / `kmap` / `phystokv` | **保持 `NULL`** | 本阶段无须也绝不尝试建立任意内核函数调用；`phystokv` 延后至 Stage 08 `libjailbreak_translation_init()` |

全阶段只读承诺在设计上贯穿每一层：`kernel_access_init` 仅做页表读取与 `MH_MAGIC_64` 4 字节读取，`rlx_extract_runtime_firmware_images` 仅读取 SPTM debug header 与固件段，`jbinfo_build` 仅读取 `gVirtBase`/`gPhysBase`/`gPhysSize` 及固件实基址。`check-kernel-access.c` 中以 `gWriteCount == 0` 明确对该只读不变量进行了回归断言。

### 3.6 生命周期与 `RLXEngineTaskQueue` 收尾契约

Stage 04 激活的 `RLXKernelAccess` 实例跨越整个引擎运行期，其释放遵循“**单点归还、至多关闭一次、异常保底**”的生命周期契约：

```mermaid
sequenceDiagram
    participant Q as "RLXEngineTaskQueue"
    participant S4 as "Stage 04 (KernelAccessAcquisition)"
    participant Ctx as "RLXEngineRunContext"
    participant KA as "RLXKernelAccess"
    participant S12 as "Stage 12 (UserspaceReboot)"
    participant LB as "libjailbreak (kernel_access.c)"

    Q->>S4: execute()
    S4->>Ctx: context.kernelAccess = kernelAccess
    S4->>KA: [kernelAccess build]
    KA->>LB: kernel_access_init() / jbinfo_build()
    alt 正常到达 UserspaceReboot (Jailbreak 分支)
        Q->>S12: execute()
        Note over S12: 启动 jbctl --waitfor 3 并等待就绪
        S12->>Ctx: finalizeKernelAccessReturningStatus(&status)
        Ctx->>KA: [kernelAccess finalizeAccess]
        KA->>LB: kernel_access_deinit()
        KA-->>Ctx: status = 0 (_active = NO)
        S12->>Ctx: discardKernelAccess (kernelAccess = nil)
        Note over S12: 写入 release 字节放行 jbctl 执行重启
        Q->>Ctx: 队尾 finalizeKernelAccessReturningStatus (返回 NO)
    else 任意阶段失败 或 Removal 分支正常结束
        Q->>Ctx: errorByFinalizingKernelAccessForContext:error:
        Ctx->>KA: [kernelAccess finalizeAccess]
        alt Stage 04 自身构建失败 (_active == NO)
            KA-->>Ctx: 返回 EALREADY (不重复 deinit)
            Ctx->>Ctx: discardKernelAccess
            Q-->>Q: 保留原始错误不变
        else Stage 05+ 失败 或 Removal 成功 (_active == YES)
            KA->>LB: kernel_access_deinit()
            LB-->>KA: 清空 gPrimitives，关闭 source
            KA-->>Ctx: status = 0 (_active = NO)
            Ctx->>Ctx: discardKernelAccess
            Note over Q: 若存在失败错误，追加 phase=kernel_access_finalize 与 cleanup_status=0
        end
    end
```

关键契约要点：
1. **常规队尾收尾（`RLXEngineTaskQueue.m:82-84, 97-164`）**：`executeTasks:updateHandler:completion:` 在循环结束（无论正常跑完所有 Stage 还是中途某 Stage 返回错误中断）后，必然调用 `errorByFinalizingKernelAccessForContext:error:`：
   - 调用 `[context finalizeKernelAccessReturningStatus:&status]`，再调用 `[context discardKernelAccess]` 置空引用；
   - `RLXKernelAccess -finalizeAccess` 若 `_active == NO` 返回 `EALREADY`；若 `_active == YES` 则调用 `kernel_access_deinit()` 并置 `_active = NO` 返回 `0`。
   - 注意：`kernel_access_deinit()` 仅清空 `gPrimitives`（条件是 `gPrimitives.kvtophys == source_kvtophys`）、重置 `gOpen`/`gClose` 并调用 `closeSource()`；**不会**修改或还原进程凭证（`RLXKernelAccess.h:25-27` 明确声明），也不会清除 `gSystemInfo`。
2. **Stage 12 提前交还路径（`RLXUserspaceRebootTask.m:219-243`）**：在 Jailbreak 分支末段，`RLXUserspaceRebootTask` 先通过 socketpair 拉起挂起等待的 `jbctl reboot_userspace --waitfor 3`，确认就绪后**在放行重启前主动调用 `[self.context finalizeKernelAccessReturningStatus:&status]` 与 `discardKernelAccess`**。这使得内核访问一定在用户态重启启动前安全退场；之后 `RLXEngineTaskQueue` 队尾再次检查时，`context.kernelAccess` 已为 `nil`，直接返回 `NO` 跳过二次收尾。
3. **`-dealloc` 兜底（`RLXKernelAccess.m:315-319`）**：若调用方绕过队列直接持有 `RLXKernelAccess` 并释放，`-dealloc` 检查 `_active` 后仍会调用 `kernel_access_deinit()` 防止原语泄漏。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 两层错误词汇与 XPF 失败折叠

RelaxinBase 严格区分下层 `KernelAccess` 与上层 `Engine` 的错误模型：
- `KernelAccess` 层（`RLXKernelAccessFailure.h/.m`）不引用 `RLXEngineErrorCode`，而是构造不可变的 `RLXKernelAccessFailure`，通过 `RLXKernelAccessFailureKind` 仅区分两类契约失败：`RLXKernelAccessFailureKindAccessUnavailable` 与 `RLXKernelAccessFailureKindPrivilegeEscalation`。
- Stage 04 的 `RLXKernelAccessFailureError.m` 是两层词汇唯一汇合处，一对一映射为 `RLXEngineErrorCodeKernelAccessUnavailable` 与 `RLXEngineErrorCodePrivilegeEscalationFailed`。
- **XPF 失败折叠语义**：`RLXXPFSession` 自身只陈述事实（`stage=analyze_kernelcache`、`status=0`、**不携带 `kernel_state_may_be_dirty`**），因为离线解析文件本身不涉及内核状态。当它返回给 `RLXKernelAccess -build` 时，由 `-failureByFoldingIntoKernelAccessBuild`（`RLXKernelAccessFailure.m:40-54`）统一折叠：
  - 将 `kernel_state_may_be_dirty` 设为 `false`（若已存在则就地重写，否则追加）；
  - 统一恢复建议为 `rlx_kernel_access_recovery_suggestion(NO)`（`"Use a device that provides kernel access, with a matching kernelcache."`）；
  - 保留原始 `description`、`failureReason` 与 `diagnostic` 详情，并统一归类为 `RLXKernelAccessFailureKindAccessUnavailable`。

### 4.2 Stage 04 全路径失败与回滚对照表

| 触发点 | `RLXEngineErrorCode` | Diagnostic `stage` / `phase` | `status`（`jbstatus_string`） | 关键诊断字段 | 自动回滚动作 | `kernel_state_may_be_dirty` |
| --- | --- | --- | --- | --- | --- | --- |
| Task 前置无输入 | `InvalidAction` | `acquire_kernel_access` / 无 | 无 | `kernelcache=false`, `offset_table=false` | 无资源已打开 | 未附带（未触碰内核） |
| 重复调用 `-build` | `KernelAccessUnavailable` | `acquire_kernel_access` / `precondition` | `EALREADY` | `access=true` | 保留原活动访问 | `false` |
| 缺少布局源或 bundle | `KernelAccessUnavailable` | `acquire_kernel_access` / `kernel_layout_source` | `EINVAL` | `kernelcache`, `offset_table`, `resource_bundle` | 无资源已打开 | `false` |
| VM 物理访问打开失败 | `KernelAccessUnavailable` | `acquire_kernel_access` / `kernel_access_source` | `ENOTSUP` / errno | `access=false` | `source` 未打开 | `false` |
| 阶段一 XPF 失败（缺库/`dlopen`/非 arm64e/解析失败） | `KernelAccessUnavailable` | `analyze_kernelcache`（折叠） | `0`（返回码默认 `ENOTSUP`） | `bundle`/`library`/`kernelcache`/`arm64e`/`sets` | 显式调用 `source.close()` | `false` |
| `kernel_access_init` 失败（缺字段/滑移错配/非 16KB 页/魔数错/重入） | `KernelAccessUnavailable` | `acquire_kernel_access` / `kernel_access_init` | `EINVAL`/`EBUSY`/`ENOTSUP`/`ERANGE`/`EPROTO` | `field`（可选）, `kernel_base`, `kernel_slide` | 内部自动 `kernel_access_deinit()` | `false` |
| SPTM 缺 `dataDirectoryURL` | `KernelAccessUnavailable` | `acquire_kernel_access` / `runtime_firmware_extraction` | `EINVAL` | `sptm_args`, `data_directory=false` | `kernel_access_deinit()` | `false` |
| SPTM/TXM 运行时提取失败（头/段/写盘失败） | `KernelAccessUnavailable` | `acquire_kernel_access` / `runtime_firmware_extraction` | `EPROTO`/`EOVERFLOW`/`EIO`/errno | `operation`（如 `read_sptm_debug_header`, `sptm_read_mach_header`, `txm_validate_load_commands`, `write_txm_documents_image`）, `sptm_args` | `kernel_access_deinit()` | `false` |
| 阶段二全量 XPF 失败 | `KernelAccessUnavailable` | `analyze_kernelcache`（折叠） | `0`（返回码默认 `ENOTSUP`） | `sets`, `sptm`, `txm` | `kernel_access_deinit()` | `false` |
| `jbinfo_build` 校验失败（缺字段/对齐/布局/实基址读失败） | `KernelAccessUnavailable` | `acquire_kernel_access` / `kernel_layout` | `EINVAL`/`ENXIO`/`ENOTSUP`/`ERANGE`/`EPROTO` | `field`（精确到具体 `group.name`）, `offset_table` | `gSystemInfo` 保持原样 + `kernel_access_deinit()` | `false` |
| `-build` 返回异常且无 `buildFailure`（防御兜底） | `KernelAccessUnavailable` | `acquire_kernel_access` / 无 | `status` | `kernelcache`, `offset_table`, `access` | 无 | `false` |

### 4.3 队列收尾诊断修订规则

`RLXEngineTaskQueue -errorByFinalizingKernelAccessForContext:error:`（`RLXEngineTaskQueue.m:97-164`）在运行末尾根据清理结果对诊断日志做结构化修订（`RLXEngineDiagnostic` 允许保留重复键以记录事件时间线）：

- **若 Stage 04 自身失败**：`build` 内部已回滚且 `_active == NO`，队尾 `finalizeAccess` 返回 `EALREADY`，队列直接原样透传 Stage 04 错误，不追加多余的 `kernel_access_finalize` 行。
- **若后续 Stage 失败且队尾清理成功（`status == 0`）**：
  - 仅当原错误码属于 `KernelAccessUnavailable` 或 `PrivilegeEscalationFailed` 时，才将已有 `kernel_state_may_be_dirty` 覆写为 `false`；其他阶段（如 trustcache 载体恢复失败）的脏状态声明被完整保留；
  - 随后追加 `phase=kernel_access_finalize` 与 `cleanup_status=0`。
- **若队尾清理失败（`status != 0 && status != EALREADY`）**：
  - 若原运行无错误，则构造新的 `RLXEngineErrorCodeKernelAccessUnavailable`（`kernel_state_may_be_dirty=true`）；
  - 若原运行已有错误，则**追加**（而非覆写）`phase=kernel_access_finalize`、`cleanup_status=<status>`、`kernel_state_may_be_dirty=true`，并将恢复建议升级为要求重启设备。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

RelaxinBase 的 Stage 04 当前面向 Apple Silicon 虚拟化环境构建。结合 `iphone-cli` 仓库中的真实引导代码与虚拟机核心实现，可以逐项验证本阶段各项假设在 VM 中的真实成立条件与边界。

### 5.1 物理访问启动开关

物理内存访问由 `iphone-cli` 的特性开关 `phyrw` 提供（`iphone-cli/Sources/IPhoneHostMachines/MachineFeature.swift:5-10`），默认关闭：
- **开启**：`iphone-cli vm launch NAME --enable-feature phyrw`，或用 `vm config NAME --enable-feature phyrw` 从下次启动起生效。设置会保存在虚拟机里，以后每次启动都有效；`--enable-feature none` 关闭。
- **关闭时**：Stage 04 调用 `kernel_access_open_vmapple` 立即以 `ENOTSUP` 安全失败，不会使进程崩溃（`vmapplephyrw_probe` 带 `SIGILL` 保护）。
- **与 `--krw` 无关**：`vm create --krw` 把 `libvmapplekrw` 链接进内核，RelaxinBase 不使用它，也不需要它。

### 5.2 Direct Boot 内存布局、页粒度与 PPL vs SPTM/TXM 实证

对照 `iphone-cli/Engine/devices_apple/boot/apple-direct-boot.c`、`apple-direct-boot-ppl.c`、`apple-direct-boot-image.c`、`apple-direct-boot-tree.c`、`apple-platform-manifests.h` 与 `iphone-cli/Sources/IPhoneMachineInterface/MachineModel.swift`，VM 中决定 Stage 04 成败的底层内存与固件布局实证如下：

| 维度 | RelaxinBase Stage 04 假设 / 逻辑 | `iphone-cli` VM 实证源码与真实数值 |
| --- | --- | --- |
| 页粒度 | `translation_init_levels()` 硬性要求 `vm_real_kernel_page_size == 0x4000`（16KB） | `apple-direct-boot-internal.h:14` 定义 `BOOT_PAGE = 0x4000ull`；所有镜像段、DeviceTree、TrustCache、BootArgs 及 DRAM 容量均强制按 16KB 对齐 |
| DRAM 基址与初始虚拟映射 | `jbinfo_build` 读取 `gVirtBase`/`gPhysBase`/`gPhysSize`，且 `physBase + physSize` 不溢出 | `apple-platform-manifests.h:18,29,40` 中三款机型（`d16ap`/`n104ap`/`j417ap`）`DRAM_BASE` 均为 `0x800000000ULL`；`apple-t8110/t8030/t8027-direct-boot.c` 中 `virt_base = 0xfffffff024000000ULL`、`kernel_pa = 0x804ad8000ULL`；`write_boot_args`（`apple-direct-boot.c:1279-1281`）按标准 XNU `boot_args`（iOS 17+ rev 3 / iOS <17 rev 2）向内核传递 `virtBase`/`physBase`/`memSize` |
| `kc_base` vs `kernel_base` 与 `slide` | `kernel_access_vmapple.c:30` 取 `info.kc_base` 而非 `info.kernel_base` 以匹配 XPF `staticBase` | `apple-direct-boot.c:407-458`（`extract_kernel_info`）解析 `MH_FILESET` 时分别提取外层 `__TEXT` 为 `unslid_kc_base`、内嵌 `com.apple.kernel` 为 `unslid_kernel_base`，并经 `apple-iphone-direct-boot.c:481-494` 通过 `vmm_hv_vm_set_kernel_info` 送入 VM；`place_images`（L809-813）与 `place_segments`（L675-687）分别计算 32 MiB `LINK_BLOCK` 或段偏移对应的 `boot_slide` |
| PPL 机型判定与驻留 | XPF 检测到 `__PPLTEXT/__text` 时 `isSPTMDevice = false`，跳过 SPTM/TXM 提取，要求 `ppl_trust_cache_rt` | `apple-direct-boot.c:1349-1350` 当未提供 SPTM 与 TXM 镜像时置 `boot->own_guard = true`；`apple-direct-boot-ppl.c:22-91`（`boot_ppl_open`）校验镜像必含 `"__PPLTEXT"` 段，`place_segments`（`apple-direct-boot.c:630-693`）仅按 `DeviceTree \| TrustCache \| Kernel segments` 线性排布（对应 `MachineModel.swift:28-49` 中 `d16` iOS <17、`t8030` iOS <27、`j417` 全版本） |
| SPTM/TXM 机型判定与驻留 | XPF 检测到 `arm64e && __PPLTEXT 缺失` 时 `isSPTMDevice = true`，依赖 `sptm_args` -> `+0x60` debug header -> `+0x10`/`+0x20` 提取并重建 Mach-O | `MachineModel.swift:31,38` 标明 `d16` 自 iOS 17 起、`t8030` 自 iOS 27 起启用 SPTM/TXM（`monitorSince`）；`apple-direct-boot-image.c:657-756`（`boot_image_open`）按 IM4P `PAYP` 属性切分 `ro/rm/rs/rx/bx/rw/le`，验证每个 part 对应完整连续段（`next->va - base == offset`）；`place_images`（`apple-direct-boot.c:695-808`）严格遵循 SPTM 期望的物理次序 `TXM(ro/rs/rx/bx) \| TrustCache \| Kernel(rx/bx/ro/rs) \| DeviceTree \| SPTM(ro/rs/rx/bx/rw/le) \| TXM(rw/le) \| Kernel(rw/le)` 装入内存并经 `map_images`（`apple-direct-boot-tree.c:882-907`）写入 `/chosen/memory-map`（含 `SPTM-*`/`TXM-*`/`BootKC-*` 与 `SPTM-uuid-offset`）。VM 从真实 SPTM 入口启动（`set_entry` L1303），SPTM 自身按 Apple 原生协议构建传给内核的 `sptm_args` 与 debug header，且驻留的 SPTM/TXM 镜像保持完整 `mach_header_64` 与 `LC_SEGMENT_64` 映射，确保 `rlx_runtime_macho` 能够逐段无损重建 |

> **指令重写与 XPF 匹配兼容性的细微注意点**：
> `apple-direct-boot.c:242-327`（`rewrite`）在 VM 加载 SPTM、TXM 与 BootKC 到物理内存之前，会对三者可执行代码段做 EL1 折叠所需的指令重写（`ohv_el1_rewrite`、`boot_kernel_at_el1` 等）。对 **kernelcache**，Stage 04 的 XPF 读取的是磁盘上未经 VM 运行时改写的原始 kernelcache 文件，因此不受重写影响；但对 **SPTM/TXM**，当 `Documents` 中未预置原始镜像时，`RLXRuntimeFirmwareExtraction.m` 是从运行态内存重建 Mach-O 后交给 XPF 分析。当前 TXM XPF 查找器（`Vendor/Dopamine/BaseBin/XPF/src/txm.c`）依赖的是 `"/chosen/memory-map"` 与 `"research.com.apple.license-to-operate"` 字符串交叉引用及普通 `STRB`/`STR`/`LDRB` 与 `ADRP+ADD/LDR` 寻址指令，不依赖被 EL1 折叠改写的特权系统寄存器指令，因此对重建的 TXM 镜像天然鲁棒。

### 5.3 VM 页表影子与 TLB 同步语义对内核访问的影响

核查 `iphone-cli/Engine/core/hv_vm.cpp` 与 `iphone-cli/Engine/core/el1_bridge.cpp`，Hypervisor.framework 在折叠 EL1 模式下存在两项直接关系到 Stage 04 与下游内核访问的底层机制：

1. **真实 `TTBR1_EL1` vs 影子页表池（`shadow_hole_ipa`）**：
   - 在 `hv_vm.cpp:708-785`，当存在 `folded_el1` 核心且配置了 `shadow_hole_ipa` 时，VM 创建 `VmmEl1Bridge`（影子页表池，默认容量 `VMM_SHADOW_PAGES_DEFAULT`）及覆盖 DRAM 的 `VmmStage2Watch`（`hv_vm.cpp:693-703`），用来拦截与镜像 Guest 页表写操作。
   - 若直接把硬件当前加载的 `TTBR1_EL1` 交给 Guest，可能指向 `shadow_hole_ipa` 区间内的影子页表而非 Guest DRAM 中的真实页表。为此 `el1_bridge.cpp:1778-1787` 的 `vmm_el1_bridge_guest_ttbr1` 显式判断：当 `ttbr1_el1 & kTtbrAddressMask` 落在 `[hole_ipa, end_ipa)` 内时，返回 `bridge->cpus[cpu_index].el1.ttbr1`（即 Guest 真实根页表物理地址）。这直接对应 `vmapplephyrw.h:20` 的契约说明（`real guest root, not a shadow copy`），保证了 Stage 04 中 `vtophys(kconstant(cpuTTEP), va)` 始终遍历真实 Guest DRAM 物理页表。
2. **TLB 同步与只读/写入语义边界**：
   - `hv_vm.cpp:103-112, 569-574, 787-835` 在宿主机支持时优先通过 `dlsym` 动态解析 `hv_vcpu_invalidate_tlb` 同步各 vCPU TLB；在缺少该符号的宿主机上（仅 T8030 SPRR v1 配置允许回退），在 `shadow_hole_ipa` 末尾额外映射一页 16KB 的 EL1 TLBI trampoline（内含 `tlbi vmalle1is` / `vae1is` / `aside1is` / `vaae1is` + `dsb ish; isb`）。
   - **对 Stage 04 的影响**：由于 Stage 04 严格只读（零物理写入、不改写任何 PTE/页表页），既不会触发 `VmmStage2Watch` 写保护同步，也不存在改写内核页表后的 TLB/影子页表一致性风险。
   - **对下游阶段的边界提示**：当 Stage 05+ 经由 `kwritebuf_protected` 绕过 Guest 页表直接写物理 DRAM 修改内核数据结构时，若修改目标仅是普通数据页（如 `ucred`、`csflags`、trustcache 链表）则由普通缓存一致性保障；若涉及修改 Guest 页表项本身，则绕过 Guest 正常 `GEXIT`/SPTM 路径可能导致与 `VmmEl1Bridge` 影子页表产生延迟同步边界（`hv_vm.cpp:740-742` 提供 `no-skip-sync` 调试开关用于核查此类页表比对）。

### 5.4 已验证与待验证边界汇总

| 边界项 | 当前状态 | 源码实证与说明 |
| --- | --- | --- |
| 16KB 页表遍历、`TTBR1_EL1` 掩码、Slide 交叉校验、只读与失败回滚 | **已静态 + 单测验证** | `DevKit/Helpers/check-kernel-info.py` + `check-kernel-access.c` 在 arm64 与 arm64e 双架构 ASan/UBSan 下验证通过 |
| `info_fields.h` ↔ XPF ↔ `RLXXPFSession` ↔ `info_profile.c` 一致性 | **已静态 + 单测验证** | `check-kernel-info.py` 强制校对全量 `FOUND` 字段与迁移清单 `relaxin-system-info-profile-v3` |
| VM `phyrw` 开启后 `kc_base` / `ttbr1_el1` / 真实 Guest 页表根供给 | **已在虚拟机验证** | A12Z（`iPad8,9`）与 A13（`iPhone12,1`），iOS / iPadOS 26.6.2 与 27.0.1；`kernel_access_vmapple.c` 与 `apple-direct-boot.c` + `el1_bridge.cpp`（`vmm_el1_bridge_guest_ttbr1`）语义完全对齐 |
| SPTM/TXM 内存重建与 TXM XPF 锚点提取 | **已在虚拟机验证（A13，iOS 27.0.1）** | `d16ap` 尚未验证。`apple-direct-boot.c` 保持标准 SPTM 启动链与 Mach-O 段结构；若未来新版本 iOS 改变 `sptm_args + 0x60` / debug header `+0x10/+0x20` 偏移或 TXM 字符串/指令模板，需在对应固件 VM 上实测并更新 `jbinfo_read_firmware_bases` 与 `txm.c` |
| `RLXKernelOffsetProfile` 预计算偏移表路径 | **框架就绪，当前未启用** | `RLXKernelOffsetTable.m` 为 stub 且未打包 `KernelOffsets.plist`；待未来接入实表时需确保离线表同样包含 SPTM/TXM 静态基址与 `txm_trustcache_root` |
| 新 XNU 主版本的 `FIXED` 偏移 | **已覆盖到 iOS 27.x** | `info.c` 含 iOS 26.4、26.5 与 27.0 的分支，并与 iPhone14,4、iPhone12,1、iPad8,9 的正式版内核（iOS 17.3.1 至 27.3.1）核对过；更新的系统须重新核对 `proc`/`proc_ro`/`task`/`vm_map`/`pmap` |

---

## 6. 核心源码索引

### 6.1 RelaxinBase 源码索引

| 仓库相对路径 | 行号范围 | 关键类 / 函数与职责 |
| --- | --- | --- |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | L43-L110 | 定义 Stage 04 位于总执行序第 4 位，属 `RLXEngineStageBranchAll`（双分支共用） |
| `RelaxinEngine/Stages/Kernel/RLXKernelAccessAcquisitionTask.m` | L22-66 | Stage 04 引擎入口：校验输入、构造并挂载 `RLXKernelAccess`、调用 `-build`、转换错误并记录 `kbase` |
| `RelaxinEngine/Stages/Kernel/RLXKernelAccessFailureError.m` | L14-30 | 将 `RLXKernelAccessFailureKind` 一对一映射为 `RLXEngineErrorCode` |
| `RelaxinEngine/KernelAccess/RLXKernelAccess.h` | L21-56 | `RLXKernelAccess` 公开契约（含只保留 `gSystemInfo` 单副本与不回滚凭证说明） |
| `RelaxinEngine/KernelAccess/RLXKernelAccess.h` | L28-54 | 初始化器（含 `offsetProfile`）、`buildFailure`、`-finalizeAccess`、读写包装 |
| `RelaxinEngine/KernelAccess/Access/RLXKernelAccess.m` | L21-35, L72-293 | 四步构建编排（打开源 → 阶段一 XPF + `kernel_access_init` → SPTM/TXM 提取 + 阶段二 XPF → `jbinfo_build`）、失败回滚、`-finalizeAccess` 与 `-dealloc` |
| `RelaxinEngine/KernelAccess/RLXKernelAccessFailure.m` | L40-74 | `failureByFoldingIntoKernelAccessBuild` 折叠 XPF 失败、`rlx_kernel_access_failure` 工厂与恢复建议 |
| `RelaxinEngine/KernelAccess/Access/RLXRuntimeFirmwareExtraction.m` | L40-321 | Documents 现有固件查找、瞬态文件过滤、`rlx_runtime_macho` 按 `LC_SEGMENT_64` 重建 Mach-O、原子落盘 |
| `RelaxinEngine/KernelAccess/Analysis/RLXXPFSession.m` | L53-255 | `dlopen` 加载 `libchoma`/`libxpf`、arm64e 校验、SPTM 集合自动追加、`IOSurface`/TXM DevMode 补项与清理 |
| `RelaxinEngine/KernelAccess/Analysis/RLXKernelOffsetTable.m` | L10-33 | 预计算偏移表 stub（当前恒返回 `nil`，运行恒走 XPF 路径） |
| `RelaxinEngine/Engine/RLXEngineRunContext.m` | L25-40 | `finalizeKernelAccessReturningStatus:` 与 `discardKernelAccess` 生命周期管理 |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | L46-164 | 串行调度所有 Stage 并在运行末尾统一收尾内核访问与修订诊断信息 |
| `RelaxinEngine/Stages/Runtime/RLXUserspaceRebootTask.m` | L215-239 | 在 `jbctl` 执行用户态重启前主动调用 `finalizeKernelAccessReturningStatus:` 提前退场 |
| `Vendor/libvmapplephyrw/include/vmapplephyrw/vmapplephyrw.h` | L30-99 | VM 物理内存读写与 `vmapplephyrw_info_t` 输入契约声明 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/kernel_access_vmapple.c` | L16-38 | 将 `vmapplephyrw_get_info` 适配为 `struct kernel_access_source`（选用 `kc_base`） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/kernel_access.c` | L11-78 | `kernel_access_init`（TTBR 掩码、`jbinfo_begin`、slide 核验、16KB 页表初始化、`gPrimitives` 装配、`MH_MAGIC_64` 校验）与 `kernel_access_deinit` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/translation.c` | L123-290 | `vtophys_lvl`/`vtophys`/`kvtophys`、`translation_init_levels`（Stage 04 调用）与 `libjailbreak_translation_init`（Stage 08 延后调用） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/primitives.c` | L16-133 | `enumerate_pages` 跨页切分、`_kreadbuf_phys`/`_kwritebuf_phys`、`kreadbuf_protected`/`kwritebuf_protected` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info_fields.h` | L1-305 | 全量内核事实单一事实源（X-Macro 定义 `FOUND`/`LIVE`/`FIXED`/`SETTING`） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info.c` | L9-534 | `jbinfo_parse_xnu_version` 与跨 iOS 15—26.5+ 的 `jbinfo_set_fixed_fields` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info_profile.c` | L38-373 | `gFields[]`、`check_fields`、`check_layout`、`check_translation`、`jbinfo_begin`、`jbinfo_read_firmware_bases`、`read_live_fields`、`jbinfo_build` 与序列化/迁移校验 |
| `Vendor/Dopamine/BaseBin/XPF/src/xpf.c` | L179-277, L367-600, L716-745 | XPF 集合定义、`xpf_start_with_image_paths`（`isSPTMDevice` 判定与 SPTM/TXM 加载）、`xpf_construct_offset_dictionary` |
| `Vendor/Dopamine/BaseBin/XPF/src/ppl.c` | L558-615, L649-659 | `xpf_sptm_find_args`（通过 `"TXM load address: %p\n"` 定位 `sptm_args`）与 SPTM 项注册 |
| `Vendor/Dopamine/BaseBin/XPF/src/txm.c` | L13-132 | TXM 映像中的 `txm_trustcache_root` 与 `txm_developer_mode_storage` 查找器 |
| `DevKit/Helpers/check-kernel-info.py` | L1-92 | 源码三方集合静态一致检查与双架构 ASan/UBSan 单测驱动 |
| `DevKit/Helpers/check-kernel-info.c` / `check-kernel-access.c` | 全文 | `jbinfo_build` 与 `kernel_access_init` 回归测试（含零写入与回滚断言） |

### 6.2 `iphone-cli` VM 实证源码索引

| 仓库相对路径 | 行号范围 | 实证要点 |
| --- | --- | --- |
| `iphone-cli/Sources/IPhoneHostMachines/MachineFeature.swift` | L5-10 | 特性开关 `phyrw` 的定义：默认关闭，开启后保存在虚拟机设置中 |
| `iphone-cli/Sources/IPhoneMachineInterface/MachineModel.swift` | L28-49, L128-132 | `d16`/`t8030`/`j417` 机型元数据与 SPTM/TXM 启用版本边界 `monitorSince` |
| `iphone-cli/Engine/devices_apple/boot/apple-platform-manifests.h` | L18, L29, L40 | 三款平台统一 `DRAM_BASE = 0x800000000ULL` |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-internal.h` | L14, L149-160 | 16KB `BOOT_PAGE = 0x4000ull` 与 `BootImage`/`BootPart` 布局结构 |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot.c` | L330-458, L630-821, L1264-1350 | `extract_kernel_info` 区分 `unslid_kc_base`/`unslid_kernel_base`、`place_segments`（PPL）与 `place_images`（SPTM/TXM）内存排布、`write_boot_args` |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-ppl.c` | L22-121 | PPL 内核 `__PPLTEXT` 识别与段式加载 |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-image.c` | L465-560, L657-756 | SPTM/TXM/BootKC Mach-O 校验与 IM4P `PAYP` 分段完整性校验 |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-tree.c` | L850-960 | `/chosen/memory-map` 中 `SPTM-*`/`TXM-*`/`BootKC-*` 与 `SPTM-uuid-offset` 写入 |
| `iphone-cli/Engine/devices_apple/boot/apple-iphone-direct-boot.c` | L479-495 | 将 `AppleBootKernelInfo` 通过 `vmm_hv_vm_set_kernel_info` 交付给 VM |
| `iphone-cli/Engine/core/hv_vm.cpp` | L103-112, L693-835 | `VmmStage2Watch`、`VmmEl1Bridge` 影子页表池配置、`hv_vcpu_invalidate_tlb` 动态解析与 16KB EL1 TLBI trampoline 回退 |
| `iphone-cli/Engine/core/el1_bridge.cpp` | L1778-1787 | `vmm_el1_bridge_guest_ttbr1` 将影子页表 `TTBR1_EL1` 还原为 Guest 真实根页表物理地址 |
