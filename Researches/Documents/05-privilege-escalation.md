# Stage 05：进程提权与 Bootstrap 身份切换（`RLXEngineStagePrivilegeEscalation`）

## 阶段定位与元信息

| 属性 | 内容 |
| --- | --- |
| **阶段序号** | Stage 05（Jailbreak 分支第 5 / 12 步；Removal 分支第 5 / 6 步） |
| **Stage 枚举** | `RLXEngineStagePrivilegeEscalation`（`RLXEngineTask.m` 显示名：`@"privilege escalation"`） |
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
1. **借用窗口极短且无并发副作用**：父进程仅在调用 `fork()` 前把 `selfSlot` 临时指向 `kernelUcredRaw`，`fork()` 在内核内调用 `kauth_cred_set()` 拷贝父凭证时，会为子进程正规申请一对全新的 `weak_ref` / `long_ref` 所有权。`fork()` 返回后的第一条语句（在任何系统调用或日志之前）父进程立刻把 `selfSlot` 恢复为 `originalUcredRaw`，此时父进程恢复原有所有权，而子进程合法持有一份 `kerncred` 的进程级所有权。
2. **三步 `setgid` 打破 `kauth_cred_alloc` 哈希去重**：XNU 的 `kauth_cred_alloc()` 会对拥有完全相同 POSIX 字段的凭证进行哈希表去重。如果子进程把所有 ID 改回全 0，内核会直接去重并再次返回字面 `kerncred`。因此子进程依次调用：
   - `setgid(originalGroupID)`（将 `rgid/egid/svgid` 设为 `501`）；
   - `setregid(0, originalGroupID)`（将 `rgid` 置 `0`、`egid` 保持 `501`、`svgid` 保持 `501`）；
   - `setegid(0)`（将 `egid` 置 `0`，但保留 `svgid = 501`）。
   最终产物是一个 `uid=0, euid=0, gid=0, egid=0, svgid=501`、继承 `kerncred` 无沙盒 MAC 标签、但指针严格不同于 `kerncred` 的正规内核分配 `ucred` 对象。
3. **等权槽位互换与自然退役**：此时父、子进程各自合法持有一个 `proc_ro.ucred` 槽位所有权。交换 `selfSlot` 与 `childSlot` 中的指针后，全局引用计数总和精确守恒；随后父进程执行 `setegid(originalGroupID)` → `setegid(0)` 强制走一遍 XNU 自身凭证同步路径，再放行携带 `originalUcredRaw` 的子进程 `_exit(0)`，由内核在 `proc_exit` 中自然完成原凭证的引用递减与 SMR 释放。

### 3.3 为什么需要同时设置 `CS_PLATFORM_BINARY | CS_INSTALLER` 与 `task_can_transfer_memory_ownership`

- **`CS_PLATFORM_BINARY`**：在 XNU `task_conversion_eval()` 等安全检查中，非平台进程无法操作平台二进制（如 PID 1 `launchd`）的任务端口；同时 Stage 06–08 期间引导进程需要调用受平台限制的私有接口与子进程派生能力。
- **`CS_INSTALLER`**：标记安装器代码签名标志，配合后续 Bootstrap 准备与系统目录操作。
- **`task_can_transfer_memory_ownership = 1`**：允许当前任务向其他进程或内核子系统转移内存对象所有权，为后续跨进程交互与 BaseBin 引导提供必要前提。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

Stage 05 的错误通过 `RLXKernelAccessFailure`（`RLXKernelAccessFailureKindPrivilegeEscalation`）向引擎层抛出，并由 `RLXKernelAccessFailureError.m` 映射为 `RLXEngineErrorCodePrivilegeEscalationFailed`（code `5`）；唯一的例外是前置 `kernelAccess.active == NO` 时，任务直接返回 `RLXEngineErrorCodeInvalidAction`（code `1`）。

| 失败 `phase` | 典型 `status` | 触发条件 | 局部回滚行为 | `kernel_state_may_be_dirty` |
| --- | --- | --- | --- | --- |
| （前置检查） | — | `self.context.kernelAccess.active == NO` | 无内核修改 | 未标记（无脏状态） |
| `validate_kernel_access` | `ENXIO` | `RLXKernelAccess` 未激活 | 无内核修改 | `true`（队尾可修正，见下） |
| `validate_identity_state` | `EALREADY` | 当前进程已处于 `uid/euid/gid/egid == 0` | 无内核修改 | `true`（同上） |
| `platformize_process` | `ENOTSUP` / `EFAULT` / `EIO` | 偏移布局非法、读 `proc_ro` 失败或写/校验 `csflags`/`memoryOwnership` 失败 | 自动回滚 `originalCsflags`；回滚失败触发 `abort()` | `true` |
| `verify_platform_identity` | `EACCES` / `errno` | `csops(CS_OPS_STATUS)` 失败或未见 `CS_PLATFORM_BINARY` | 调用 `rlx_restore_platform_self()` 还原 `csflags` 与 `memoryOwnership`；失败则 `abort()` | `true`（携带 `platform_restored=true`） |
| `adopt_bootstrap_identity` | `ENOTSUP` / `EFAULT` / `EINVAL` / `EIO` / `EPERM` | `audit_session` 不匹配、借用写失败、`fork` 失败、子进程派生失败或槽位互换失败 | `borrow_publish` 写后立即恢复原槽位；`slot_transfer` 任一侧失败即双向回滚；回滚失败均 `abort()` | `true`（携带 `identity_committed=true/false`） |
| `verify_adopted_identity` | `EPERM` / `errno` | 凭证切换后 ID 非全 `0` 或 `open("/var", O_RDONLY | O_DIRECTORY)` 失败 | 不再回滚（已提交） | `true`（附带 `uid/euid/gid/egid` 与 `/var_access`） |

**与 `RLXEngineTaskQueue` 收尾的联动细节（值得注意的语义差异）**：
- `RLXEngineTaskQueue.m:118-127` 在队尾调用 `finalizeKernelAccessReturningStatus:` 成功（返回 `0`）后，针对 `RLXEngineErrorCodeKernelAccessUnavailable` 与 `RLXEngineErrorCodePrivilegeEscalationFailed` 两类错误，会把诊断中的 `kernel_state_may_be_dirty` 统一重写为 `false` 并追加 `phase=kernel_access_finalize` / `cleanup_status=0`；
- **边界提醒**：`kernel_access_deinit()` 只关闭内核访问原语，**不会撤销**已经成功的 `rlx_platformize_self()`（例如 `adopt_bootstrap_identity` 失败时，已置位的 `csflags` 与 `memoryOwnership` 仍留在当前进程）或已提交的凭证切换（`RLXKernelAccess.h:25-27` 已明确注明这一点）。因此虽然队列会给出统一清理结果，若 `adopt_bootstrap_identity` 之后才报错，仍建议重启 VM 再试。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

> 注：按约定跳过 VM 底层物理内存读写（`phyrw`/`krw`）的获取细节，聚焦 Stage 05 在 `iphone-cli` 虚拟机内核与用户态安全模型中的真实运行条件与对照证据。

### 5.1 `KernelSandboxPatches.swift` 对 `"shenanigans!"` 机制的直接实证

`iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelSandboxPatches.swift:28-46` 在定位平台策略评估函数（`onlyEvaluation`）时，直接以字符串 `"\"shenanigans!\" @%s:%d"` 为唯一锚点，完整还原了 XNU Sandbox 评估路径的汇编逻辑：
- 评估函数首先调用 `<credential of the kernel>` 取出内核凭证并与当前凭证比对；命中 `b.eq kernel` 分支后进一步核查调用方合法性，不符则直接走 `panic: "\"shenanigans!\" @%s:%d"`；
- 这一内核行为与 `RLXKernelAccess+BootstrapIdentity.m:289-294` 的注释完全互证：RelaxinBase 刻意保留 `svgid = originalGroupID` 防止 `kauth_cred_alloc()` 将子进程凭证去重回字面 `kerncred`，正是为了在**未打任何 Sandbox 补丁的纯净 VM（`minimal` preset）**下也能安全绕过上述检查。
- 同时，在 `iphone-cli` 的 `regular` preset 下，`KernelSandboxPatches.swift` 启用了 `kernel.sandbox_platform_profile`（无独立沙盒 profile 的进程不受平台 profile 限制）与 `kernel.sandbox_maps_code`（允许映射 `/private/var` 下可执行代码）；而在 `minimal` preset 下这些补丁关闭，此时 Stage 05 将进程迁移到继承自 `kerncred` 的无沙盒 `ucred` 尤为关键，否则后续在 `/var` 下执行与映射 BaseBin 都会被平台 profile 拦截。

### 5.2 `KernelTaskPatches.swift` 与 `CS_PLATFORM_BINARY` 约束对照

`iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelTaskPatches.swift:19-25, 57-91` 详细记录了 XNU 各版本（iOS 15.7.1–26+）中 `task_conversion_eval(caller, victim)` 的平台二进制校验规则（`TF_PLATFORM` / `is_platform`）：
- 在未打 `kernel.task_port_of_platform_binary` 补丁的 `minimal` VM 中，只有自身具备平台二进制身份的调用方才能使用另一个平台二进制（特别是 PID 1 `launchd`）的任务端口；
- RelaxinBase Stage 05 在 `rlx_platformize_self()` 中主动置位 `CS_PLATFORM_BINARY | CS_INSTALLER` 并开启 `task_can_transfer_memory_ownership = 1`，与 `KernelTaskPatches.swift` 揭示的内核门禁一一对应。

### 5.3 `KernelSetIDPatches.swift`、`TXMDebugPatches.swift` 与 `DeveloperMode` 分工对照

- **Set-UID 机制差异（`iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelSetIDPatches.swift:6-13`）**：iOS 数据卷默认 `nosuid` 且 XNU 未启用 macOS 的 `CONFIG_SETUID`，因此 `iphone-cli` 的 `regular` preset 通过 `kernel.set_id_programs` 补丁恢复 `S_ISUID`/`S_ISGID` 以支持包管理器中的 `sudo`。RelaxinBase 则完全不依赖 `setuid` 二进制完成初始提权，而是由 Stage 05 直接通过跨 `fork` 凭证派生把引导进程自身转为 `uid=0`（后续 `jbctl` 等工具也由 `jailbreakd`/BaseBin 托管）。
- **Developer Mode 归属边界（`KernelTaskPatches.swift:8-18`、`TXMDebugPatches.swift`、`GuestAPI+DeveloperMode.swift`）**：`iphone-cli` 实证表明 iOS 16–17 由内核控制 Developer Mode，iOS 18+ 改由 TXM 独立决策。RelaxinBase 虽将 `RLXKernelAccess+DeveloperMode.m` 放在 `PostExploitation/` 中且同时支持写入 `developer_mode_enabled` 与 `txm_developer_mode_storage`，但并未在 Stage 05 调用它，而是延迟到 Stage 06 执行。

### 5.4 VM 保护模式（PPL vs SPTM）与待验证边界

- **PPL / SPTM 内存写入特征**：如 `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-ppl.c` 与 `apple-el1-policy.c` 所示，`iphone-cli` 同时支持 PPL 内核（`__PPLTEXT`）与 SPTM+TXM 内核；Stage 05 通过 `kwritebuf` 修改位于 RO-zone 的 `proc_ro.csflags` 与 `proc_ro.ucred` 依赖底层 VM 物理写绕过页表只读保护。
- **尚未实测的边界（对应 `README.md` 现状声明）**：
  1. `RelaxinBase/README.md` 明确记录：“*Privilege escalation and bootstrap identity were built, but never run.*” 因此在真实 `iphone-cli` VM 上，`audit_session` 比较（`memcmp(&originalAudit, &kernelAudit)`）在目标 iOS 版本是否恒相等、`fork()` 后立即恢复 `selfSlot` 是否与 VM 页表镜像/TLB 缓存同步存在窗口竞争，仍需首次上机实测确认；
  2. `rlx_platform_post_layout_resolve()` 要求 `gSystemInfo.kernelStruct.proc_ro.exists` 且全部 6 个偏移非零，若未来 iOS 构建中 `ucred.audit_session` 或 `task.task_can_transfer_memory_ownership` 偏移变动或超出 `0x1000`，Stage 05 会在未写内核前安全返回 `ENOTSUP`。

---

## 6. 核心源码索引

| 文件（仓库相对路径） | 行号范围 | 关键函数 / 符号 | 职责说明 |
| --- | --- | --- | --- |
| `RelaxinEngine/Stages/Kernel/RLXPrivilegeEscalationTask.m` | `20-45` | `-execute` | Stage 05 入口：校验 `kernelAccess.active` 并调用 `[kernelAccess escalatePrivileges]` |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+PrivilegeEscalation.m` | `78-100` | `rlx_platform_post_layout_resolve` | 校验 `proc_ro`/`task`/`ucred` 6 项偏移合法性与边界 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+PrivilegeEscalation.m` | `110-189` | `rlx_platformize_self` | `arm64e` 写 `CS_PLATFORM_BINARY | CS_INSTALLER` 与 `task_can_transfer_memory_ownership = 1` 并双层校验 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+PrivilegeEscalation.m` | `191-238` | `rlx_restore_platform_self` | 外层 `csops` 校验失败时精确还原平台标志与内存所有权位 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+PrivilegeEscalation.m` | `242-358` | `-escalatePrivileges` | 串联平台化、`csops` 复检、身份切换与 `uid/gid + open("/var")` 终态验证 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+BootstrapIdentity.m` | `203-432` | `rlx_adopt_root_credential_self` | `arm64e` 跨 `fork` 借用 `kerncred`、三步 `setgid` 防去重派生、双槽位互换与子进程退场 SMR 回收 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+BootstrapIdentity.m` | `436-481` | `-adoptBootstrapIdentity` / `-isBootstrapIdentityActive` | 分发 `arm64e` 身份切换与检查当前进程是否为全 `0` 身份 |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+DeveloperMode.m` | `17-63` | `-enableDeveloperMode` | 同目录能力但由 Stage 06 调用（非 Stage 05），同步写内核与 TXM Developer Mode 标志 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelSandboxPatches.swift` | `28-46` | `platformProfile` / `onlyEvaluation` | 实证 XNU Sandbox 对字面 `kerncred` 的 `"shenanigans!"` 检查与 `regular`/`minimal` 预设差异 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelTaskPatches.swift` | `19-25, 57-91` | `platformTaskRules` | 实证 `task_conversion_eval` 对 `TF_PLATFORM` 平台二进制的跨进程端口限制 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelSetIDPatches.swift` | `6-36` | `setIDPrograms` | 对照说明 iOS 数据卷 `nosuid` / 无 `CONFIG_SETUID` 背景与 RelaxinBase 非 `setuid` 提权路径 |
