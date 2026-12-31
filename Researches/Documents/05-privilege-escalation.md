# Stage 05：进程提权与 Bootstrap 身份切换（`RLXEngineStagePrivilegeEscalation`）

## 阶段定位与元信息

| 属性 | 内容 |
| --- | --- |
| **阶段序号** | Stage 05（Jailbreak 分支第 5 / 12 步；Removal 分支第 5 / 6 步） |
| **Stage 枚举** | `RLXEngineStagePrivilegeEscalation`（`RLXEngineStageRegistry.m:68-71` 显示名：`@"privilege escalation"`） |
| **Task 实现类** | `RLXPrivilegeEscalationTask`（`RelaxinEngine/Stages/Kernel/RLXPrivilegeEscalationTask.m`） |
| **所属分支** | `RLXEngineStageBranchAll`（Jailbreak 与 Removal 双分支共用，位于两分支分流前的最后一步） |
| **前置依赖** | Stage 04 产出活跃的 `RLXEngineRunContext.kernelAccess`（`kernelAccess.active == YES`），且 `gSystemInfo` 已完整填充 `proc_ro`、`task`、`ucred`、`ucred_rw` 结构偏移；底层物理/内核读写由 VM 宿主机直接提供 |
| **阶段产出** | 当前引导 App 进程获得 `CS_PLATFORM_BINARY | CS_INSTALLER` 标志、`task_can_transfer_memory_ownership = 1`，以及一个由 XNU 正规派生并持有真实引用计数的非 `kerncred` root 凭证（`uid/euid/gid/egid == 0`，具备 `/var` 访问权与无沙盒上下文）；`kernelAccess.bootstrapIdentityActive == YES` |
| **错误码** | `RLXEngineErrorCodeInvalidAction`（code `1`，前置 `kernelAccess.active == NO` 时）；`RLXEngineErrorCodePrivilegeEscalationFailed`（code `5`，通过 `RLXKernelAccessFailureKindPrivilegeEscalation` 映射） |
| **核心源码** | `RelaxinEngine/Stages/Kernel/RLXPrivilegeEscalationTask.{h,m}`、`RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+PrivilegeEscalation.{h,m}`、`RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+BootstrapIdentity.{h,m}`、`RelaxinEngine/Stages/Kernel/RLXKernelAccessFailureError.m` |

---

## 1. 阶段职责与设计目标

Stage 04 严格恪守只读承诺，仅建立了内核结构体元数据（`jbinfo`）与访问原语，此时 Relaxin App 仍运行在普通移动用户（`mobile`，`uid=501`）与 App 沙盒上下文内。无论是后续 Jailbreak 分支需要读写 `/private/var/containers/Bundle/Application/`、安装 BaseBin、向 `launchd` 移交原语，还是 Removal 分支需要删除 `.jbroot-*` 根目录与注销系统应用，都必须先让当前引导进程自身切换到具备平台身份与完整文件系统访问权的 root 执行上下文。

Stage 05 的核心设计目标有三点：
1. **在无 `kcall` / 无 PAC 绕过的 `arm64e` 约束下完成平台身份标记与 root 凭证切换**：由于 RelaxinBase 仅依赖 VM 提供的内存读写而不调用任意内核函数（无 `kauth_cred_create` / `proc_set_ucred` 直接调用能力），且现代 XNU 将 `proc_ro` 与 `ucred` 置于只读区（RO-zone）并采用弱/长双引用计数与 SMR（Safe Memory Reclamation）回收机制，直接覆写 `proc_ro.ucred = kernproc.ucred` 会导致引用计数失衡或触发 Sandbox `"shenanigans!"` 检查。本阶段通过**跨 `fork()` 短暂借用 + 子进程经标准 POSIX 系统调用派生独立凭证 + 双槽位原子互换 + 子进程正常退出完成 SMR 回收**的协议，全程保持 XNU 内核对象所有权不变量成立。
2. **与 `DeveloperMode` 解耦**：虽然 `RLXKernelAccess+DeveloperMode.{h,m}` 位于同一 `PostExploitation/` 目录下，但 Stage 05 **不调用** `enableDeveloperMode`；启用 Developer Mode（写入 `developer_mode_enabled` 与 TXM `txm_developer_mode_storage`）被安排在仅属于 Jailbreak 分支的 Stage 06（`RLXBootstrapPreparer.m`）中执行，从而避免 Removal 分支做多余的内核状态改动。
3. **严格的写后回读校验与不可恢复时 fail-closed**：所有对 `proc_ro.csflags`、`task.task_can_transfer_memory_ownership` 与 `proc_ro.ucred` 的写入都附带立即回读校验；若验证失败且回滚写入也失败，进程直接 `abort()`，防止携带不一致的内核对象状态继续执行或退出引发更难排查的内核崩溃。

---

## 2. 端到端执行流程

`RLXPrivilegeEscalationTask -execute` 本身是一个薄调度外壳（`RLXPrivilegeEscalationTask.m:24-44`）：检查 `self.context.kernelAccess.active`（若未激活则返回 `RLXEngineErrorCodeInvalidAction`），随后委托 `[kernelAccess escalatePrivileges]` 执行全部逻辑，并将返回的 `RLXKernelAccessFailure` 经 `rlx_engine_error_from_kernel_access_failure` 转为 `RLXEngineError`。

### 2.1 `escalatePrivileges` 总体状态流转

```mermaid
flowchart TD
    Start["RLXPrivilegeEscalationTask -execute"] --> CheckActive{"kernelAccess.active?"}
    CheckActive -- "NO" --> ErrAction["返回 RLXEngineErrorCodeInvalidAction (stage=privilege_escalation, kernel_access=false)"]
    CheckActive -- "YES" --> CheckDup{"bootstrapIdentityActive?"}
    CheckDup -- "YES" --> ErrDup["phase=validate_identity_state, status=EALREADY"]
    CheckDup -- "NO" --> Plat["1. 平台化当前进程 (arm64e: rlx_platformize_self)"]
    Plat --> PlatOK{"写入 csflags 与 memoryOwnership 成功?"}
    PlatOK -- "NO" --> ErrPlat["phase=platformize_process (已回滚或 abort)"]
    PlatOK -- "YES" --> VerifyCs["2. 外层复检 csops(CS_OPS_STATUS) 含 CS_PLATFORM_BINARY"]
    VerifyCs -- "NO" --> RestorePlat["rlx_restore_platform_self() 并返回 phase=verify_platform_identity"]
    VerifyCs -- "YES" --> Adopt["3. 切换 Bootstrap 身份 ([self adoptBootstrapIdentity])"]
    Adopt --> AdoptOK{"status == 0?"}
    AdoptOK -- "NO" --> ErrAdopt["phase=adopt_bootstrap_identity"]
    AdoptOK -- "YES" --> VerifyID["4. 终态校验: uid/euid/gid/egid == 0 且 open('/var', O_RDONLY|O_DIRECTORY) 成功"]
    VerifyID -- "NO" --> ErrVerify["phase=verify_adopted_identity"]
    VerifyID -- "YES" --> Done["Stage 05 成功返回 nil"]
```

### 2.2 阶段一步骤：`rlx_platformize_self()`（`arm64e` 平台身份标记）

位于 `RLXKernelAccess+PrivilegeEscalation.m:110-189`，按顺序完成以下操作：
1. **前置与布局校验**：确认 `gPrimitives.kreadbuf` 与 `gPrimitives.kwritebuf` 就绪，调用 `rlx_platform_post_layout_resolve()` 核验 `proc_ro.exists` 及 6 个核心结构偏移（`proc.proc_ro`、`proc_ro.ucred`、`proc_ro.csflags`、`task.task_can_transfer_memory_ownership`、`ucred.audit_session`、`ucred.svgid`）全部非零、对齐合规且 `< 0x1000`，同时确认尚未重复标记（`!gRLXPlatformCsflagsChanged && !gRLXPlatformMemoryOwnershipChanged`）。
2. **置位 `CS_PLATFORM_BINARY | CS_INSTALLER`**：通过 `proc_self()` 定位当前进程内核结构，读取并去签名（`UNSIGN_PTR`）得到 `proc_ro` 地址，读出原始 `originalCsflags`，将 `originalCsflags | CS_PLATFORM_BINARY | CS_INSTALLER` 写入 `proc_ro + layout.procRoCsflags`。
3. **双层校验与回滚**：立即回读内核内存确认目标位均已置位，并调用用户态系统调用 `csops(getpid(), CS_OPS_STATUS, &csopsFlags, sizeof(csopsFlags))` 确认内核代码签名子系统可见 `CS_PLATFORM_BINARY`。任一失败即尝试写回 `originalCsflags`（回滚失败则 `abort()`）并返回 `EIO`。
4. **开启跨任务内存所有权转移位**：经 `proc_task(proc)` 读取 `task + layout.taskMemoryOwnership`，记录原始字节 `originalOwnership` 后写入 `1` 并回读确认。若失败则回滚 `proc_ro.csflags`（回滚失败则 `abort()`）并返回 `EIO`。
5. **记录可逆状态**：将原始值与内核地址缓存到文件作用域静态变量，供外层 `verify_platform_identity` 失败时由 `rlx_restore_platform_self()` 精确还原。

### 2.3 阶段二步骤：`rlx_adopt_root_credential_self()`（`arm64e` 凭证派生与槽位互换）

位于 `RLXKernelAccess+BootstrapIdentity.m:203-432`，这是整个 Stage 05 最核心的协议，交互时序如下：

```mermaid
sequenceDiagram
    participant Parent as "Relaxin 父进程 (uid=501)"
    participant Kernel as "XNU 内核 (proc_ro / kauth_cred)"
    participant Child as "临时子进程 (fork)"

    Parent->>Kernel: 解析 self/kernproc 的 proc_ro.ucred 槽位
    Parent->>Kernel: 校验 audit_session 一致性 (memcmp == 0)
    Parent->>Kernel: 临时写入 selfSlot = kernelUcredRaw
    Parent->>Child: raw fork()（内核 kauth_cred_set 为子进程生成合法 weak/long 引用）
    Note over Parent,Kernel: fork 返回后禁止任何系统调用或日志，立即还原 selfSlot = originalUcredRaw
    Parent->>Kernel: 立即恢复 selfSlot = originalUcredRaw（失败则 abort）
    Child->>Kernel: setgid(origGID) -> setregid(0, origGID) -> setegid(0)
    Note over Child,Kernel: XNU kauth_cred_alloc 派生独立非 kerncred root 凭证（svgid=origGID, uid/euid/gid/egid=0）
    Child-->>Parent: 经 readyPipe 回传状态与 ID，随后阻塞等待 releasePipe
    Parent->>Kernel: proc_find(child) 校验 childUcred != kernelUcred 且 svgid == origGID
    Parent->>Kernel: 互换已持有所有权的槽位: selfSlot = childUcredRaw, childSlot = originalUcredRaw
    Parent->>Kernel: 父进程执行 setegid(origGID) -> setegid(0) 规范化并复检 finalUcred
    Parent-->>Child: 经 releasePipe 写入 release=1
    Child->>Kernel: _exit(0)（携带 originalUcredRaw 退出，由 XNU 正常执行 SMR 回收）
    Parent->>Child: waitpid(child) 回收子进程
```

关键边界细节：
- **通道构造**：使用单向 `pipe(readyPipe)` 接收子进程派生结果，使用带 `SO_NOSIGPIPE` 的 `socketpair(AF_UNIX, SOCK_STREAM, 0, releasePipe)` 向子进程发送放行字节，避免子进程异常早退触发 `SIGPIPE` 击杀父进程。
- **审计会话一致性前置检查**：在触碰任何内核槽位之前，读取 `originalUcred` 与 `kernelUcred` 的 `ucred.audit_session`（`auditInfoAddress` 与 `auditMask` 共 16 字节）并要求逐字节相等（`memcmp == 0`），不匹配则直接返回 `EINVAL` 退出，避免跨审计会话上下文互换引发内核审计状态异常。
- **非 `arm64e` 回退代码**：`RLXKernelAccess+BootstrapIdentity.m:438-475` 与 `RLXKernelAccess+PrivilegeEscalation.m:248-252` 保留了 `#else` 非 `arm64e` 直接写 `proc/ucred` 字段与 `mac_label_set(label, 1, UINT64_MAX)` 的历史路径；但 `RelaxinBase` 当前仅构建 `arm64e` 切片（见 `Configuration/Base.xcconfig`），实际运行恒走 `#if defined(__arm64e__)` 路径。

---

## 3. 核心机制与底层原理

### 3.1 为什么不能直接覆写 `proc_ro.ucred = kernproc.ucred`

现代 `arm64e` iOS（iOS 16–27）上的 XNU 对进程凭证引入了三道强保护：
1. **RO-zone 隔离**：`proc_ro` 与 `ucred` 结构位于内核只读分配区，普通内核虚地址写无法修改，但在 VM 提供的物理读写路径下（跳过底层 phyrw 细节）可以直接对映射的物理页执行修改。
2. **双引用计数与 SMR 生命周期**：`ucred` 拆分为只读部分（含 `ucred.ref` 长引用计数）与读写伴生结构 `ucred_rw`（含 `ucred_rw.weak_ref` 弱引用计数，代码中由 `rlx_adopt_credential_snapshot` 采样打印）。直接把某个 `ucred` 指针塞进另一个 `proc_ro.ucred` 槽位不会增加其合法持有引用；进程退出时 XNU 会递减引用并触发 SMR 回收，轻则引用计数下溢 panic，重则释放正在使用的内核凭证。
3. **Sandbox 对字面 `kerncred` 的排斥**：Sandbox 策略引擎在评估系统调用时，若发现被评估凭证指针严格等于内核凭证（`kernproc->ucred`），但当前上下文并非合法内核调用路径（或用户检查不符），会直接拒绝或触发 `"shenanigans!"` panic。

### 3.2 “借用 `fork` + `svgid` 防去重 + 槽位互换”如何同时满足全部不变量

`RLXKernelAccess+BootstrapIdentity.m` 的核心巧思在于**完全不手工伪造引用计数，而是让 XNU 自己完成全部引用计数与 SMR 生命周期管理**：
1. **为何不能直接调用 `libjailbreak` 现有的 `kauth_cred_ref()` / `kauth_cred_unref()`（`Vendor/Dopamine/BaseBin/libjailbreak/src/kernel.c:207-293`）**：
   - 核查 `kernel.c` 可见，`kauth_cred_ref()` / `kauth_cred_unref()` 底层走 `kauth_cred_adjust32` / `kauth_cred_adjust64`，依赖 `kaccess_mapped()`（要求 `gPrimitives.physaccess_mapped != NULL` 以映射物理页执行 `_Atomic` CAS）；但在 Stage 05 时仅由 Stage 04 装配了基础物理读写原语，`physaccess_mapped` 尚未建立（且 `vmapple` 直接访问后端不映射页表窗口）；
   - 更关键的是，`kernel.c:276` 明确注释：`// A raw 1 -> 0 weak release would bypass kauth_cred_retire().`，因此 `kauth_cred_reference_adjust` 显式禁止 `1 -> 0` 递减（遇 `current == 1` 直接返回 `ERANGE`），即使拥有原子 CAS 也无法凭空完成旧凭证的 SMR 退役，必须经由内核自身路径回收。
2. **借用窗口极短且无并发副作用**：父进程仅在调用 `fork()` 前把 `selfSlot` 临时指向 `kernelUcredRaw`，`fork()` 在内核内调用 `kauth_cred_set()` 拷贝父凭证时，会为子进程正规申请一对全新的 `weak_ref` / `long_ref` 所有权。`fork()` 返回后的第一条语句（在任何系统调用或日志之前，见 `RLXKernelAccess+BootstrapIdentity.m:312` 注释）父进程立刻把 `selfSlot` 恢复为 `originalUcredRaw`，此时父进程恢复原有所有权，而子进程合法持有一份 `kerncred` 的进程级所有权。
3. **三步 `setgid` 打破 `kauth_cred_alloc` 哈希去重**：XNU 的 `kauth_cred_alloc()` 会对拥有完全相同 POSIX 字段的凭证进行哈希表去重。如果子进程把所有 ID 改回全 0，内核会直接去重并再次返回字面 `kerncred`。因此子进程依次调用（`RLXKernelAccess+BootstrapIdentity.m:295-300`）：
   - `setgid(originalGroupID)`（将 `rgid/egid/svgid` 设为原 `mobile` 组 ID，如 `501`）；
   - `setregid(0, originalGroupID)`（将 `rgid` 置 `0`、`egid` 保持 `501`、`svgid` 保持 `501`）；
   - `setegid(0)`（将 `egid` 置 `0`，但保留 `svgid = 501`）。
   最终产物是一个 `uid=0, euid=0, gid=0, egid=0, svgid=501`、继承 `kerncred` 无沙盒 MAC 标签、但指针严格不同于 `kerncred` 的正规内核分配 `ucred` 对象。
4. **等权槽位互换与自然退役**：此时父、子进程各自合法持有一个 `proc_ro.ucred` 槽位所有权。交换 `selfSlot` 与 `childSlot` 中的指针后，全局引用计数总和精确守恒；随后父进程执行 `setegid(originalGroupID)` → `setegid(0)` 强制走一遍 XNU 自身凭证同步路径，再放行携带 `originalUcredRaw` 的子进程 `_exit(0)`，由内核在 `proc_exit` 中自然完成原凭证的引用递减与 SMR 释放。

### 3.3 跨版本内核结构体布局演进（`libjailbreak/src/info.c`）与偏移护栏

Stage 05 同时在 `RLXKernelAccess+PrivilegeEscalation.m:78-100`（`rlx_platform_post_layout_resolve`）和 `RLXKernelAccess+BootstrapIdentity.m:64-86`（`rlx_adopt_post_layout_resolve`）中强制校验 6 个偏移字段：要求 `proc_ro.exists == true`、偏移非零、`< 0x1000` 且符合指针/4 字节对齐。这些偏移在 Stage 04 的 `jbinfo_set_fixed_fields()`（`Vendor/Dopamine/BaseBin/libjailbreak/src/info.c:52-502`）中按 `uname().release`（Darwin 版本）与 `hw.cpufamily`（A15/A16/A17 `taskJitboxAdjust`）静态推导，跨版本演进如下：

| 结构体字段 | iOS 15.2–15.8 (`21.2+`) | iOS 16.0–17.6 (`22.0–23.x`) | iOS 18.0–18.3 (`24.0–24.3`) | iOS 18.4–18.7 (`24.4+`) | iOS 26.0+ (`25.0+`) | 关键变化说明 |
| --- | --- | --- | --- | --- | --- | --- |
| `proc.proc_ro` | `0x20` | `0x18` | `0x18` | `0x18` | `0x18` | iOS 16 起移除 `proc.task`，改为 `proc + sizeof(proc)`（`kernel.c:59-67`） |
| `proc_ro.csflags` | `0x1C` | `0x1C` | `0x1C` | **`0x24`** | **`0x24`** | iOS 18.4 在 `csflags` 前新增 `p_orig_ppid`/`p_orig_ppidversion`，整体后移 `+0x8` |
| `proc_ro.ucred` | `0x20` | `0x20` | `0x20` | **`0x28`** | **`0x28`** | 随 `proc_ro` 字段整体后移 `+0x8` |
| `task.task_can_transfer_memory_ownership` (`arm64e`) | `0x580 + adj` | `0x548 + adj` | `0x568 + adj` | `0x588 + adj` | `0x560 + adj` | A15/A16/A17 的 `adj` 在 iOS 15 为 `0x10`，iOS 16+ 为 `0x18`；其余 SoC 为 `0` |
| `ucred.svgid` | `0x6C` (`0x18+0x54`) | `0x6C` | `0x6C` | `0x6C` | `0x6C` | 全系列稳定，供 `rlx_adopt_read_saved_group_id` 校验防去重结果 |
| `ucred.audit_session` | `0x80` | `0x80` | `0x80` | `0x80` | `0x80` | 16 字节快照（`auditInfoAddress` + `auditMask`），供 `memcmp` 前置门禁 |
| `ucred_rw.weak_ref` | `0x18` | `0x18`（iOS 16） / **`0x0`**（iOS 17+） | `0x0` | `0x0` | `0x0` | 仅用于 `rlx_adopt_log_credential` 可观测性采样，不参与写入 |

> 细节对照：`RLXKernelAccess+PrivilegeEscalation.m:198-202` 的注释仍提及“iOS 16 与 iOS 17 上 `proc_ro::p_csflags` 在 `+0x1c`”，但其运行时对齐检查写作 `(gRLXPlatformCsflagsAddress & 3ULL) != 0` 且对 `gRLXPlatformCsflagsAddress & ~7ULL` 做内核地址有效性校验，因此对 iOS 18.4+ 后移至 `+0x24` 的 `p_csflags` 依然完全兼容。

### 3.4 与运行期托管机制（`credential_escrow` / `setid_donor`）的架构分工

RelaxinBase 代码库中存在两套不同阶段的凭证切换设施，各自面向不同前提：
- **Stage 05 一次性引导态（本阶段，`RLXKernelAccess+BootstrapIdentity.m`）**：此时 PID 1 尚未加载 `launchdhook`，无任何常驻越狱服务端，因此由引导 App 在本进程内直接用临时 `fork()` 子进程完成一次性自举切换，仅发生一次（再次调用会被 `bootstrapIdentityActive` 检查以 `EALREADY` 拒绝）。
- **Stage 08+ 稳态运行期（`jbdomain_root.c:30-56`、`credential_escrow.h`、`setid_donor.h`）**：激活 `launchdhook` 后，PID 1 通过 `JBS_DOMAIN_ROOT` 暴露 `JBS_ROOT_STEAL_UCRED`（四步托管：`begin` / `commit` / `cancel` / `finish`）及 `JBS_ROOT_SET_MAC_LABEL`，并配合 `systemhook` 入口对 `__RELAXIN_CREDENTIAL_ESCROW_V2__` 与 `__RELAXIN_SETID_DONOR_V2__` 短命宿主进程的早退逻辑，为后续需要临时切换身份的工具（如 `RLXPostJailbreak` 维护动作与 `jbctl`）提供可复用的受控凭证托管服务。

### 3.5 为什么需要同时设置 `CS_PLATFORM_BINARY | CS_INSTALLER` 与 `task_can_transfer_memory_ownership`

- **`CS_PLATFORM_BINARY`**：在 XNU `task_conversion_eval()` 等安全检查中，非平台进程无法操作平台二进制（如 PID 1 `launchd`）的任务端口；同时 Stage 06–08 期间引导进程需要调用受平台限制的私有接口与子进程派生能力。
- **`CS_INSTALLER`**：标记安装器代码签名标志，配合后续 Bootstrap 准备与系统目录操作。
- **`task_can_transfer_memory_ownership = 1`**：允许当前任务向其他进程或内核子系统转移内存对象所有权，为后续跨进程交互与 BaseBin 引导提供必要前提。
- **对比 `libjailbreak/src/kernel.c`**：`RLXKernelAccess+PrivilegeEscalation.m` 在 `arm64e` 上直接使用 `kreadbuf`/`kwritebuf`（不经过 `proc_csflags_set` 的 `kwritebuf_protected` 封装），并显式将原值缓存到静态全局变量以支持外层 `verify_platform_identity` 失败时的精确回滚（`rlx_restore_platform_self`）。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 两层错误映射与诊断字段规范

Stage 05 的错误传递经过两层边界：
1. **前置检查（Task 层直出）**：`RLXPrivilegeEscalationTask.m:25-33` 校验 `self.context.kernelAccess.active == NO` 时，直接构造 `RLXEngineErrorCodeInvalidAction`（code `1`），诊断仅含 `stage=privilege_escalation` 与 `kernel_access=false`，不经过 `RLXKernelAccessFailure`。
2. **执行期失败（KernelAccess → Engine 映射）**：`RLXKernelAccess+PrivilegeEscalation.m:31-52` 通过 `rlx_privilege_escalation_failure(phase, status, details)` 构造 `RLXKernelAccessFailureKindPrivilegeEscalation`，统一填充 `stage=privilege_escalation`、`phase=<phase>`、`status=<jbstatus_string>` 与 `kernel_state_may_be_dirty=true` 并同步打印至 `RLXKernelAccess` 日志分类；返回 `RLXPrivilegeEscalationTask` 后由 `rlx_engine_error_from_kernel_access_failure`（`RelaxinEngine/Stages/Kernel/RLXKernelAccessFailureError.m:14-29`）一对一映射为 `RLXEngineErrorCodePrivilegeEscalationFailed`（code `5`），恢复建议固定为 `"Reboot before retrying with a supported device, OS build, and runtime profile."`。

### 4.2 全路径失败、局部回滚与 `abort()` 触发点对照

| 失败 `phase` | 代码位置 | 典型 `status` | 触发条件与附加诊断键 | 局部回滚行为 | `abort()` 触发条件 |
| --- | --- | --- | --- | --- | --- |
| （前置检查） | `RLXPrivilegeEscalationTask.m:25-33` | — | `kernelAccess.active == NO`（`kernel_access=false`） | 无内核修改 | 无 |
| `validate_kernel_access` | `RLXKernelAccess+PrivilegeEscalation.m:244-247` | `ENXIO` | `self.active == NO`（`kernel_access=false`） | 无内核修改 | 无 |
| `validate_identity_state` | `RLXKernelAccess+PrivilegeEscalation.m:248-254` | `EALREADY` | `self.bootstrapIdentityActive == YES`（`bootstrap_identity_active=true`） | 无内核修改 | 无 |
| `platformize_process` | `RLXKernelAccess+PrivilegeEscalation.m:110-189, 273-277` | `ENOTSUP` / `EFAULT` / `EIO` | 偏移布局不合法、读 `proc_ro` 失败、`csflags` 或 `memoryOwnership` 写后校验失败（`platform_identity_active=false`） | `csflags` 校验失败时写回 `originalCsflags`；`memoryOwnership` 失败时亦写回 `originalCsflags` | 写回 `originalCsflags` 或读回比对失败时直接 `abort()`（L151、L174） |
| `verify_platform_identity` | `RLXKernelAccess+PrivilegeEscalation.m:280-303` | `EACCES` / `errno` | 外层 `csops(CS_OPS_STATUS)` 失败或未见 `CS_PLATFORM_BINARY`（附带 `csops_status`/`csops_errno`/`csflags`/`platform_restored=true`） | 调用 `rlx_restore_platform_self()`（L191-238）还原 `memoryOwnership` 与 `csflags` | `rlx_restore_platform_self()` 任一还原/回读失败（L225）或外层返回非 0（L291）均 `abort()` |
| `adopt_bootstrap_identity` | `RLXKernelAccess+BootstrapIdentity.m:203-432`、`+PrivilegeEscalation.m:311-319` | `ENOTSUP` / `EFAULT` / `EINVAL` / `EIO` / `EPERM` / `EAGAIN` | `pipe`/`socketpair`/`SO_NOSIGPIPE` 失败、`audit_session` 不等（`EINVAL`）、借用发布失败、`fork` 失败、子进程三步 `setgid` 或 `svgid` 校验失败、双槽位互换失败、父进程规范化失败或 `waitpid` 异常（附带 `csflags`/`identity_committed`） | `borrow_publish` 失败回写 `originalUcredRaw`；`fork` 返回后第一句恢复 `selfSlot`；`slot_transfer` 失败双向回滚 `selfSlot` 与 `childSlot` 并放行 `waitpid` 回收子进程 | `borrow_publish` 回滚失败（L272）、`fork` 后父槽恢复失败（L314）、`slot_transfer` 任一侧回滚失败（L367）均 `abort()` |
| `verify_adopted_identity` | `RLXKernelAccess+PrivilegeEscalation.m:322-347` | `EPERM` / `errno` | `uid/euid/gid/egid` 非全 `0` 或 `open("/var", O_RDONLY | O_DIRECTORY)` 失败（附带 `uid`/`euid`/`gid`/`egid`/`/var_access`） | 不再回滚（新凭证已提交且原凭证子进程已退出） | 无 |

### 4.3 运行期可观测日志与 `RLXEngineTaskQueue` 收尾语义冲突分析

1. **凭证快照采样（`RLXKernelAccess+BootstrapIdentity.m:142-176`）**：在 `before`（`original` / `kernproc`）、`child_ready`（`child`）与 `parent_normalized`（`parent`）三个节点，`rlx_adopt_log_credential` 均会只读采样并打印 `raw`、`credential`（去签名后）、`refs_available`、`weak`（`ucred_rw.weak_ref`）与 `long`（`ucred.ref`），便于实机/VM 排障时核验引用计数守恒。
2. **`RLXEngineTaskQueue` 队尾覆写脏标记的细微差异（`RLXEngineTaskQueue.m:118-127`）**：
   - 当 Stage 05 失败返回 `RLXEngineErrorCodePrivilegeEscalationFailed` 后，`RLXEngineTaskQueue` 在队尾执行 `[context finalizeKernelAccessReturningStatus:&status]`；一旦 `finalizeAccess` 返回 `0`（正常关闭内核访问原语），队列会将错误诊断中全部 `kernel_state_may_be_dirty` 改写为 `false` 并追加 `phase=kernel_access_finalize` / `cleanup_status=0`。
   - **重要工程注意**：`RLXKernelAccess.h:25-27` 明确声明 `finalizeAccess` **仅回收内核访问原语，不会还原已生效的 `csflags`、`task_can_transfer_memory_ownership` 或已提交的 `ucred`**。因此如果 Stage 05 失败于 `adopt_bootstrap_identity` 或 `verify_adopted_identity`（此时 `rlx_platformize_self` 已永久写入且未撤销），尽管队列收尾后报告 `kernel_state_may_be_dirty=false`，当前进程的实际内核态标志仍可能残留改动，重试前仍应遵循恢复建议重启 VM。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

> 注：按约定跳过 VM 底层物理内存读写（`phyrw`/`krw`）的获取细节，聚焦 Stage 05 在 `iphone-cli` 虚拟机内核、Sandbox、AMFI/TXM 与 PPL/SPTM 模型中的真实运行条件与源码实证。

### 5.1 `KernelSandboxPatches.swift` 对 `"shenanigans!"` 机制与无沙盒执行边界的实证

`iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelSandboxPatches.swift:28-46` 在定位 Sandbox 平台策略评估函数（`onlyEvaluation`）时，以字符串 `"\"shenanigans!\" @%s:%d"` 作为唯一锚点，完整揭示了 XNU Sandbox 评估路径：
- 评估函数首先调用 `<credential of the kernel>` 取出内核凭证并与待评估凭证比对；命中 `b.eq kernel` 后继续校验调用上下文的用户身份，不符则直接走 `panic: "\"shenanigans!\" @%s:%d"`；
- 这一底层逻辑与 `RLXKernelAccess+BootstrapIdentity.m:289-294` 的设计完全互证：RelaxinBase 刻意保留 `svgid = originalGroupID` 防止 `kauth_cred_alloc()` 把派生凭证去重回字面 `kerncred`，从而在**未打 Sandbox 补丁的 `minimal` VM** 上也能安全避开字面 `kerncred` 触发的 `"shenanigans!"` 检查；
- 同时对照 `KernelSandboxPatches.swift:7-25` 可见：在 `regular` preset 下，`kernel.sandbox_platform_profile`（放行无独立沙盒 profile 进程的平台策略限制）与 `kernel.sandbox_maps_code`（放行映射 `/private/var` 下代码页）均生效；而在 `minimal` preset 下这些补丁关闭，Stage 05 之后 `verify_adopted_identity` 以 `open("/var", O_RDONLY | O_DIRECTORY)` 验收当前进程具备完整根访问与去沙盒能力，是后续 Stage 06/07/08 在 `minimal` VM 下得以推进的必要前提。

### 5.2 `KernelTaskPatches.swift`、`KernelPolicyPatches.swift` 与 `CS_PLATFORM_BINARY` 约束对照

- **平台二进制任务端口门禁（`iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelTaskPatches.swift:19-25, 57-91`）**：源码详细记录了 iOS 15.7.1–26+ 各代 XNU 在 `task_conversion_eval(caller, victim)` 中检查 `TF_PLATFORM`（bit 10 / `is_platform`）的演进——非平台调用方一律无法使用平台二进制（如 PID 1 `launchd`）的任务端口。RelaxinBase Stage 05 通过 `rlx_platformize_self()` 主动置位 `CS_PLATFORM_BINARY | CS_INSTALLER` 并置 `task_can_transfer_memory_ownership = 1`，与该内核门禁精准对应；
- **Persona 与 AMFI 策略背景（`KernelTaskPatches.swift:26-34`、`KernelPolicyPatches.swift:24-40`）**：`iphone-cli` 实证显示，iOS 17.6+ 非 root 进程即使持有 persona 权限仍无法以 root 派生辅助进程（`kernel.spawn_persona_as_root`），且 iOS 16+ AMFI 还会检查 launch constraints 与 dyld 策略（`kernel.dyld_policy`、`kernel.launch_constraints_pass`）。RelaxinBase 通过 Stage 05 让引导进程自身先转为 `uid/euid/gid/egid == 0` 的平台根进程，避免在后续阶段触发非 root 派生限制。

### 5.3 `KernelSetIDPatches.swift`、`TXMDebugPatches.swift` 与 `GuestAPI+DeveloperMode.swift` 分工对照

- **Set-UID 缺失与非 `setuid` 自举（`iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelSetIDPatches.swift:6-36`）**：iOS 数据卷挂载为 `nosuid` 且 XNU 未启用 macOS `CONFIG_SETUID`，因此 `iphone-cli` 的 `regular` preset 通过 `kernel.set_id_programs` 补丁在 `exec_handle_sugid` 中插入补全指令恢复 `S_ISUID`/`S_ISGID` 以支持 `sudo`。RelaxinBase 则完全不依赖 `setuid` 完成初始提权，由 Stage 05 直接走跨 `fork` 凭证派生完成自举。
- **Developer Mode 边界与 TXM 独立决策（`KernelTaskPatches.swift:8-18`、`TXMDebugPatches.swift:6-55`、`GuestAPI+DeveloperMode.swift:9-53`）**：
  - `iphone-cli` 实证确认：iOS 15 无 Developer Mode；iOS 16–17 由内核 AMFI 决定；iOS 18+ 由 TXM 独立决策且忽略内核状态（`txm.developer_mode_on`）；在未打补丁的客户机里，`GuestAPI+DeveloperMode.swift` 只能调用 `icli_amfi_developer_mode_json(arm: true)` 向 `amfid` 申请预置（`armed`）并要求整机重启后由用户确认；
  - RelaxinBase 虽把 `RLXKernelAccess+DeveloperMode.m`（同时写 `developer_mode_enabled` 与 TXM `txm_developer_mode_storage`）放在 `PostExploitation/` 目录下，但**不在 Stage 05 调用它**，而是延后到仅属于 Jailbreak 分支的 Stage 06（`RLXBootstrapPreparer.m`）执行，既避免了 Removal 分支修改 Developer Mode，也在不重启 VM 的前提下直接满足了 iOS 18+ TXM 的 Developer Mode 要求。

### 5.4 VM 保护模式（PPL vs SPTM / EL1 折叠）与待验证边界

- **PPL 与 SPTM/EL1 折叠环境（`iphone-cli/Engine/devices_apple/boot/apple-direct-boot-ppl.c`、`apple-el1-policy.c:21-158`）**：`iphone-cli` 同时支持 PPL（含 `__PPLTEXT` 段，如 `n104ap` iOS 15–26、`j417ap`）与 SPTM+TXM（如 `d16ap` iOS 17+、`n104ap` iOS 27+），并在 EL1 折叠策略中用断点/观察点与 `SCXTNUM_EL1` 替代 `TPIDR_GL2`/`CURRENTG`/`PMC0`、保留 `APRR` 原位退出；Stage 05 写 `proc_ro.csflags` 与 `proc_ro.ucred` 走物理写绕过 RO-zone，不依赖 EL1 指令替换细节。
- **尚未上机实测的边界清单（对齐 `RelaxinBase/README.md` 现状）**：
  1. `RelaxinBase/README.md` 明确注明：“*Privilege escalation and bootstrap identity were built, but never run.*”；
  2. **`audit_session` 一致性前提**：`RLXKernelAccess+BootstrapIdentity.m:254-265` 要求 App 初始凭证的 `audit_session`（`auditInfoAddress` + `auditMask`）与 `kernproc` 逐字节相等，否则返回 `EINVAL` 拒绝继续；在真实 `iphone-cli` VM（特别是 iOS 18/26/27）上，普通 UI App 进程与 `kernproc` 的 `audit_session` 是否恒一致需首次实测验证；
  3. **VM 影子页表与 TLB 同步窗口**：`borrow_publish` → `fork()` → 立即还原 `selfSlot` 仅间隔一次 `fork` 系统调用，需实测确认在 `iphone-cli` 的 `VmmEl1Bridge` 影子页表与多核 TLB 同步下，内核态 `fork` 读取的 `proc_ro.ucred` 与还原后的读回均无脏缓存竞态；
  4. **iOS 26.5 / 27 `task_can_transfer_memory_ownership` 偏移覆盖**：`info.c:480-501` 已更新至 Darwin `25.4.0`（iOS 26.5）的 `proc_ro` 偏移，但 `task.task_can_transfer_memory_ownership` 停留在 iOS 26.0 的 `0x560 + taskJitboxAdjust`，在 iOS 27（Darwin 26.x）VM 上需结合内核符号/运行日志实测确认该偏移是否偏移或漂移。

---

## 6. 核心源码索引

| 文件（仓库相对路径） | 行号范围 | 关键函数 / 符号 | 职责说明 |
| --- | --- | --- | --- |
| `RelaxinEngine/Stages/Kernel/RLXPrivilegeEscalationTask.m` | `19-41` | `-execute` | Stage 05 入口：校验 `kernelAccess.active` 并委托 `[kernelAccess escalatePrivileges]` |
| `RelaxinEngine/Stages/Kernel/RLXKernelAccessFailureError.m` | `14-29` | `rlx_engine_error_from_kernel_access_failure` | 将 `RLXKernelAccessFailureKindPrivilegeEscalation` 映射为 `RLXEngineErrorCodePrivilegeEscalationFailed` |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+PrivilegeEscalation.m` | `31-100` | `rlx_privilege_escalation_failure` / `rlx_platform_post_layout_resolve` | 构造失败诊断与校验 6 项 `proc_ro`/`task`/`ucred` 偏移合法性 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+PrivilegeEscalation.m` | `110-238` | `rlx_platformize_self` / `rlx_restore_platform_self` | `arm64e` 写入并校验 `CS_PLATFORM_BINARY | CS_INSTALLER` 与 `task_can_transfer_memory_ownership = 1`，含精确回滚与 `abort()` 保护 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+PrivilegeEscalation.m` | `242-358` | `-escalatePrivileges` | 串联平台化、`csops` 外层复检、身份切换与 `uid/gid + open("/var")` 终态验证 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+BootstrapIdentity.m` | `142-176` | `rlx_adopt_credential_snapshot` / `rlx_adopt_log_credential` | 只读采样打印 `ucred.ref` 与 `ucred_rw.weak_ref` 便于核验引用计数守恒 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+BootstrapIdentity.m` | `203-432` | `rlx_adopt_root_credential_self` | `arm64e` 跨 `fork` 借用 `kerncred`、三步 `setgid` 防去重派生、双槽位互换与子进程退场 SMR 回收 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+BootstrapIdentity.m` | `436-481` | `-adoptBootstrapIdentity` / `-isBootstrapIdentityActive` | 分发 `arm64e` 身份切换（保留非 `arm64e` 历史路径）与检查全 `0` 身份状态 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+DeveloperMode.m` | `15-61` | `-enableDeveloperMode` | 同目录能力但由 Stage 06 调用（非 Stage 05），同步写内核与 TXM Developer Mode 标志 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/kernel.c` | `15-135, 185-295` | `proc_find` / `proc_task` / `proc_ucred` / `proc_csflags_*` / `kauth_cred_reference_adjust` | `libjailbreak` 进程/凭证辅助原语，实证 `kauth_cred_unref` 需 `kaccess_mapped` 且禁止 `1->0` 绕过 `kauth_cred_retire()` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info.c` | `52-502` | `jbinfo_set_fixed_fields` | 跨 iOS 15.0–26.5+ 静态推导 `proc_ro`、`ucred`、`ucred_rw` 与 `task_can_transfer_memory_ownership` 偏移 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/{credential_escrow,setid_donor}.h` & `launchdhook/src/jbserver/jbdomain_root.c` | 全文 / `30-56` | `JBS_ROOT_STEAL_UCRED` / `root_ucred_escrow_*` | 对照稳态运行期 PID 1 托管式凭证切换与 Stage 05 一次性引导态自举的架构分工 |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | `97-164` | `-errorByFinalizingKernelAccessForContext:error:` | 队尾释放 `kernelAccess` 并对 `RLXEngineErrorCodePrivilegeEscalationFailed` 改写 `kernel_state_may_be_dirty` 的联动语义 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/{KernelSandboxPatches,KernelTaskPatches,KernelSetIDPatches,KernelPolicyPatches,TXMDebugPatches}.swift` | 相关条目 | `onlyEvaluation` / `platformTaskRules` / `setIDPrograms` / `dyldPolicyQuestions` / `developerModePolicy` | 实证 `"shenanigans!"` 检查、`TF_PLATFORM` 限制、`nosuid` 背景、AMFI/dyld 策略与 iOS 18+ TXM Developer Mode 独立决策 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+DeveloperMode.swift` & `Engine/devices_apple/boot/{apple-direct-boot-ppl,apple-el1-policy}.c` | `1-54` / `1-160` | `requestDeveloperMode` / `boot_ppl_open` / `apple_el1_cpu_policy` | 实证未打补丁 guest 开启 Developer Mode 流程与 PPL/SPTM EL1 折叠运行环境特征 |
