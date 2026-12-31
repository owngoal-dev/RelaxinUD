# Stage 08：launchd 控制面交接（`RLXEngineStageLaunchdHandoff`）

## 阶段定位与元信息

| 属性 | 取值 |
| --- | --- |
| **阶段序号** | Jailbreak 分支第 8 步（共 12 步）；总注册表 `stages[]` 第 9 项（前序 Stage 07 `RLXEngineStageBaseBinTrust`，后继 Stage 09 `RLXEngineStageJailbreakdCheckin`） |
| **阶段枚举** | `RLXEngineStageLaunchdHandoff`（`RelaxinEngine/Engine/RLXEngineTaskUpdate.h:26`） |
| **展示名称** | `"launchd handoff"`（`RelaxinEngine/Engine/RLXEngineStageRegistry.m:81`） |
| **Task 类** | `RLXLaunchdHandoffTask`（继承自 `RLXEngineTask`） |
| **所属分支** | 仅 `RLXEngineStageBranchJailbreak`（`RelaxinEngine/Engine/RLXEngineStageRegistry.m:81`；Removal 分支不执行本阶段） |
| **依赖输入** | 1. Stage 04/05 已激活内核访问与根引导身份（`kernelAccess.isActive == YES` 且 `isBootstrapIdentityActive == YES`），`gPrimitives` 6 项必需函数指针已就绪<br>2. Stage 06 已设置 `gSystemInfo.jailbreakInfo.rootPath` 与 `jbrand`，并在 `<rootPath>/basebin` 落盘 `jbctl`、`opainject`、`launchdhook.dylib`（iOS 19.0+ 另含 `hookd`）<br>3. Stage 07 已将 BaseBin 全部合法 Mach-O 的随机化 CDHash 发布至运行时 trust cache（Singleton 载体）并通过核心启动链验真<br>4. `self.context.manifest` 可选提供 `RLXEngineManifestAppJITEnabledKey` 与 `RLXEngineManifestJetsamMultiplierKey` |
| **产出输出** | 1. PID 1（`launchd`）加载 `launchdhook.dylib` 并完成首轮初始化（`firstLoad = true`）<br>2. PID 1 经 Boomerang 协议接收迁移后的 `gSystemInfo` 与内核访问原语，初始化自身地址翻译上下文（`libjailbreak_translation_init()`）<br>3. PID 1 启动常驻无 kcall trust cache owner（`trustcache_owner_start`），并尝试重载 OS/App 签名 boot trust cache 恢复系统载体<br>4. PID 1 安装双轨 IPC 拦截器（5 域 XPC `gGlobalServer` + 原始 Mach 快速通道）以及 `daemon` / `spawn` / `ipc` / `jetsam` / `sysctlbyname` / `bind`（iOS 16+）钩子<br>5. PID 1 写入跨 Userspace Reboot 环境变量（`DYLD_INSERT_LIBRARIES`、`RELAXIN_INITIALIZED=1`、`LAUNCHD_UUID`），保持 `gLaunchdHookFirstLoad = true` 暂缓全局 SystemHook 注入，并异步派生 `jailbreakd` 供 Stage 09 校验报到 |
| **错误码** | `RLXEngineErrorCodeLaunchdHandoffFailed`（域 `RLXEngineErrorDomain`，`RelaxinEngine/Engine/RLXEngine.h:46`） |
| **日志分类** | `LaunchdHandoff`（Engine 层）、`JBLogError` / `JBLogDebug`（`launchdhook` 与 `libjailbreak` 层） |
| **核心源码** | `RelaxinEngine/Stages/Runtime/RLXLaunchdHandoffTask.h/.m`<br>`Vendor/Dopamine/BaseBin/jbctl/src/internal.m`<br>`Vendor/Dopamine/BaseBin/launchdhook/src/main.m`、`boomerang.c`、`xpc_hook.c`、`spawn_hook.c`、`daemon_hook.m`、`ipc_hook.c`、`jetsam_hook.c`、`signed_trustcache_restore.c`、`hookd_provider.c`、`update.m`、`roothider/roothider.m`<br>`Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbserver_global.c`、`jbserver_mach.c`、`jbdomain_systemwide.c`、`jbdomain_platform.c`、`jbdomain_watchdog.c`、`jbdomain_root.c`、`jbdomain_roothide.c`、`jbsettings.c`<br>`Vendor/Dopamine/BaseBin/libjailbreak/src/jbserver_boomerang.h/.c`、`jbserver.h/.c`、`jbserver_domains.h`、`jbclient_xpc.c`、`jbclient_mach.c`、`info.h/.c`、`info_fields.h`、`info_profile.h/.c`、`translation.c`、`main.c`、`trustcache_runtime.c`、`trustcache_nokcall_owner.c`、`trustcache_nokcall_kernel.c`、`roothider/jailbreakd.c`、`roothider/common.m` |

> 上下文说明：RelaxinBase 面向虚拟化运行环境，内核与物理内存读写原语（KRW / phyrw）由 `iphone-cli` 虚拟机的 `phyrw` 提供（见 [Stage 04](04-kernel-access-acquisition.md) 第 5.1 节），本阶段直接使用 `gPrimitives` 已就绪的能力并移交运行期状态。

---

## 1. 阶段职责与设计目标

在 RelaxinBase 的 12 步 Jailbreak 引导流水线中，Stage 08（`RLXEngineStageLaunchdHandoff`）是从「宿主应用主导的一次性引导态」跃迁到「PID 1 主导的系统级常驻控制面」的转折点。

宿主进程（Relaxin 应用）生命周期受前台会话、内存回收与任务队列结束清理（`finalizeKernelAccessReturningStatus:`）约束，不可能长期向全系统进程提供信任查询、进程报到或凭证托管服务；相反，PID 1（`launchd`）是操作系统唯一的根初始化守护进程，既常驻内存，又是所有受沙盒限制进程默认拥有 bootstrap 通信能力的唯一系统枢轴。因此，Stage 08 承担四项核心架构目标：

1. **完成跨进程状态与运行期原语的确定性交接（Boomerang 协议）**：将宿主进程内存中的 `gSystemInfo`（内核常量、符号、结构偏移、运行期设置）与访问能力，经受控的 Mach 端口中继与 `gBoomerangServer` 同步移交给 PID 1，并在交接完成后立即关闭宿主侧临时服务线程。
2. **在 PID 1 建立多域权限隔离的常驻服务总线**：通过挂钩 `xpc_receive_mach_msg`，将 PID 1 原生事件循环扩展为「原始 Mach 快速通道 + 5 域 XPC 服务端（`gGlobalServer`）」双轨架构，使不同权限等级的调用方（任意进程、平台二进制、`watchdogd`、root 进程与 RootHide 组件）各得其所。
3. **实现“首次活体加载 vs Userspace Reboot”双模态状态机**：首次加载（`firstLoad = true`）发生于仍在运行的系统 `launchd` 中，此时 bootstrap 尚未定型、SystemHook 尚未发布，必须通过 `gLaunchdHookFirstLoad` 屏障阻止向普通子进程过早注入动态库，仅拉起 `jailbreakd` 并准备后续阶段；待 Stage 12 触发 Userspace Reboot 后，同一份 `launchdhook.dylib` 经由 `DYLD_INSERT_LIBRARIES` 再次随新 `launchd` 启动（`firstLoad = false`），才真正切换为全系统运行态。
4. **在无 kcall 约束下接管 Trust Cache 所有权并恢复系统签名载体**：承接 Stage 07 写入的 Singleton 临时 trust cache，在 PID 1 内启动互斥保护的常驻 owner（`tcno_start`），并在首次加载时主动触发 AMFI 重载系统 Cryptex Boot OS/App 签名 trust cache，为后续全系统按需增量信任（A/B 切换）腾出干净载体；同时以 `relaxin-system-info-profile-v3` 契约守护跨 Userspace Reboot 与 BaseBin 在线更新的字段兼容性。

---

## 2. 端到端执行流程

### 2.1 跨进程交互全链路时序

```mermaid
sequenceDiagram
    participant Task as "RLXLaunchdHandoffTask (宿主)"
    participant Server as "rlx_boomerang_server 线程"
    participant Jbctl as "jbctl internal launchd_stash_port"
    participant Helper as "opainject (黑盒命令行工具)"
    participant PID1 as "launchd / PID 1 (launchdhook.dylib)"
    participant JBD as "jailbreakd"

    Task->>Task: "1. 校验 kernelAccess / gPrimitives / rootPath / jbrand"
    Task->>Task: "2. 写入 markAppsAsDebugged 与 jetsamMultiplier"
    Task->>Task: "3. 校验 jbctl / opainject / launchdhook.dylib (iOS 19+ 含 hookd)"
    Task->>Task: "4. libjailbreak_translation_init() 解析 ptov_table"
    Task->>Server: "5. 分配 serverPort 并启动 Boomerang 监听线程"
    Task->>Jbctl: "6. posix_spawn (registeredPorts[2] = serverPort)"
    Jbctl->>PID1: "task_for_pid(1) + mach_ports_register 写入 launchdInitPorts[2]"
    Jbctl-->>Task: "exit(0)"
    Task->>Task: "7. exec_set_patch(false) 禁止向未就绪服务发起子进程准备"
    Task->>Helper: "rlx_run_command: opainject 1 <launchdhook.dylib>"
    Helper->>PID1: "将 launchdhook.dylib 加载进 PID 1 并触发 constructor"

    Note over PID1: "launchdhook_initialize() 开始执行 (firstLoad=true)"
    PID1->>PID1: "crashreporter_start + roothide_launchd_preinit + dladdr 推导 rootPath"
    PID1->>PID1: "检测 RELAXIN_INITIALIZED 缺失 -> firstLoad=true, gInEarlyBoot=false"
    PID1->>PID1: "提取 registeredPorts[2] 并置 NULL 恢复"
    PID1->>Server: "XPC(JBS_DOMAIN_ROOT): JBS_ROOT_GET_SYSINFO"
    Server-->>PID1: "返回 jbinfo_get_serialized() 全量字典"
    PID1->>PID1: "jbinfo_initialize_migrated_profile() 校验并重算 FIXED 偏移"
    PID1->>Server: "XPC(JBS_DOMAIN_ROOT): JBS_ROOT_GET_PHYSRW (singlePTE=true)"
    Server-->>PID1: "完成内核访问通道交接"
    PID1->>PID1: "libjailbreak_translation_init() + standby 准备"
    PID1->>Server: "XPC(JBS_DOMAIN_ROOT): JBS_BOOMERANG_DONE (42)"
    Server-->>PID1: "reply(result=0)"
    Server->>Task: "dispatch_semaphore_signal(done) 并退出监听循环"

    PID1->>PID1: "trustcache_owner_start(true) -> 重载 OS/App boot trustcache"
    PID1->>PID1: "cs_allow_invalid(proc_self(), false)"
    PID1->>PID1: "iOS 19.0+: hookd_provider_init + litehook 适配"
    PID1->>PID1: "安装 XPC / Daemon / Spawn / IPC / Jetsam / sysctlbyname 钩子"
    PID1->>PID1: "setenv DYLD_INSERT_LIBRARIES / RELAXIN_INITIALIZED / LAUNCHD_UUID"
    PID1->>PID1: "roothide_launchd_postinit(true): gLaunchdHookFirstLoad=true, exec_set_patch(true)"
    PID1->>JBD: "initJailbreakd(true): 注册 HOST_LAUNCHCTL_PORT 并异步 posix_spawn"
    Helper-->>Task: "opainject 返回 0"
    Task->>Task: "8. semaphore wait 完成 -> rlx_stop_boomerang_server -> 返回 nil"
```

### 2.2 宿主侧执行步骤拆解（`RLXLaunchdHandoffTask.m`）

`RLXLaunchdHandoffTask -execute`（`RelaxinEngine/Stages/Runtime/RLXLaunchdHandoffTask.m:92-260`）按严格线性顺序推进以下 8 个步骤，任意步骤失败立即清理已分配的 Boomerang 资源并返回 `RLXEngineErrorCodeLaunchdHandoffFailed`：

#### 步骤 1：前置条件与原语完备性检查（`RLXLaunchdHandoffTask.m:95-128`）
1. 校验 `self.context.kernelAccess.isActive` 与 `self.context.kernelAccess.isBootstrapIdentityActive`；任一为假时返回 phase `"precondition"`、状态 `ENXIO`。
2. 校验 `gSystemInfo.jailbreakInfo.rootPath` 非空、`jbrand != 0`，以及 `gPrimitives` 的 6 项必需函数指针均非空：
   - `kreadbuf`、`kwritebuf`
   - `physreadbuf`、`physwritebuf`
   - `protectedKwrite32`、`kvtophys`
3. 任一缺失时以 phase `"precondition"`、状态 `ENOTSUP` 中止，并在诊断中输出 `protection`（`"sptm"` 或 `"ppl"`）、`kernel_el`、`root_path`、`jbrand` 与上述全部原语（附带 `vtophys`、`mapped_access`）的布尔就绪表。

#### 步骤 2：发布运行期用户设置（`RLXLaunchdHandoffTask.m:130-139`）
从 `self.context.manifest` 读取两项运行期开关并直接写入 `gSystemInfo.jailbreakSettings`，随后通过 Boomerang 序列化传递到 PID 1：
- `markAppsAsDebugged`：取 `RLXEngineManifestAppJITEnabledKey`，键缺失或空串时默认 `true`（启用 App JIT 调试标记）。
- `jetsamMultiplier`：取 `RLXEngineManifestJetsamMultiplierKey`，键缺失或空串时默认 `0`（不覆写系统默认 Jetsam 倍率）。

#### 步骤 3：校验 BaseBin 可执行产物（`RLXLaunchdHandoffTask.m:141-161`）
在 `<rootPath>/basebin` 下检查：
- `jbctl`、`opainject` 必须满足 `isExecutableFileAtPath:`；
- `launchdhook.dylib` 必须满足 `fileExistsAtPath:`；
- 当运行系统满足 `__builtin_available(iOS 19.0, *)` 时，额外要求 `hookd` 满足 `isExecutableFileAtPath:`。
缺失任意项以 phase `"locate_basebin"`、状态 `ENOENT` 中止。

#### 步骤 4：初始化地址翻译上下文（`RLXLaunchdHandoffTask.m:163-166`）
调用 `libjailbreak_translation_init()`（`Vendor/Dopamine/BaseBin/libjailbreak/src/translation.c:277-290`）：
- 调用 `translation_init_levels()` 验证内核页大小为 `16 KB`（`ARM_16K_TT_L3_SIZE`），并按 `T1SZ_BOOT` 初始化 L0–L3 页表项掩码与移位；
- 绑定 `gPrimitives.phystokv = phystokv`、`gPrimitives.vtophys = vtophys`；
- 按 `ksymbol(sptm_args)` 是否非零分流：
  - **SPTM 路径**（`translation_init_sptm_context`）：从 `ptov_table` 指针槽间接读出表项计数地址 `countKva` 与表地址 `tableKva`（最多 32 项，每项 `len` 以页为单位左移 `ARM_16K_TT_L3_SHIFT`），并沿 `proc_find(0) -> task -> vm_map -> pmap` 提取内核页表根物理地址 `kernelRootPa`；
  - **PPL 路径**（`translation_init_ppl_context`）：直接从 `ptov_table` 连续读取最多 8 项 `{pa, va, len}` 字节区间。
- 返回 `false` 时以 phase `"translation"`、状态 `ENOTSUP` 中止。

#### 步骤 5：分配 Mach 端口并拉起 Boomerang 服务端线程（`RLXLaunchdHandoffTask.m:168-193`）
1. 初始化 `RLXBoomerangServerContext`（包含 `serverPort`、初值为 0 的 `dispatch_semaphore_t done` 与原子停止位 `stop`）。
2. `mach_port_allocate(..., MACH_PORT_RIGHT_RECEIVE, &serverPort)` 分配接收权，并用 `mach_port_insert_right(..., MACH_MSG_TYPE_MAKE_SEND)` 添加发送权。
3. 创建 POSIX 线程 `rlx_boomerang_server`：在循环中阻塞调用 `xpc_pipe_receive(context->serverPort, &message)`，将每条 XPC 消息交给 `jbserver_received_boomerang_xpc_message(&gBoomerangServer, message)` 处理；一旦返回 `JBS_BOOMERANG_DONE`（`42`），立即 `dispatch_semaphore_signal(context->done)` 并退出线程循环。

#### 步骤 6：经 `jbctl` 向 PID 1 暂存 Boomerang 端口（`RLXLaunchdHandoffTask.m:195-237`）
由于宿主进程本身未必直接执行端口注册操作，任务通过 setuid/特权辅助工具 `jbctl` 完成跨进程端口中转：
1. 调用 `posix_spawnattr_set_registered_ports_np(&spawnAttributes, {MACH_PORT_NULL, MACH_PORT_NULL, serverPort}, 3)`，将 `serverPort` 置于子进程注册端口表的第 2 号槽位（`registeredPorts[2]`）。
2. `posix_spawn` 执行 `<basebin>/jbctl internal launchd_stash_port` 并通过 `cmd_wait_for_exit` 同步等待退出。
3. `jbctl` 侧（`Vendor/Dopamine/BaseBin/jbctl/src/internal.m:296-335`）从自身 `mach_ports_lookup(mach_task_self(), ...)` 读出 `selfInitPorts[2]`，调用 `task_for_pid(mach_task_self(), 1, &launchdTaskPort)` 获取 PID 1 的 task port，查询 PID 1 的 `launchdInitPorts` 后覆盖 `launchdInitPorts[2] = selfInitPorts[2]` 并调用 `mach_ports_register` 写回 PID 1。

#### 步骤 7：关闭本地子进程准备并调用 `opainject`（`RLXLaunchdHandoffTask.m:239-258`）
1. 调用 `exec_set_patch(false)`（`Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m:551-553`）。`rlx_run_command` 底层通过 `exec_cmd_roothide_spawn` 派生子进程，当 `execPatchEnabled == true` 时会尝试向 PID 1 的 `jbclient_trust_executable_recurse` 与 `jailbreakd` 的 `jbdSpawnPatchChild` 发起 IPC；而此刻 PID 1 尚未加载 `launchdhook.dylib`、`jailbreakd` 尚未存在，因此必须临时关闭该开关（直到 Stage 10 `RLXSystemHookActivationTask.m:62` 才重新打开 `exec_set_patch(true)`）。
2. 调用黑盒辅助命令行工具 `opainject 1 <rootPath>/basebin/launchdhook.dylib`（由 `rlx_run_command` 捕获合并后的 stdout/stderr 输出），将 `launchdhook.dylib` 加载进 PID 1 并等待命令退出。若返回非零，立即停止 Boomerang 服务线程并以 phase `"opainject"` 返回带 `opainject_output` 的错误。

#### 步骤 8：等待 Boomerang 握手收尾并回收线程（`RLXLaunchdHandoffTask.m:260-263`）
调用 `dispatch_semaphore_wait(serverContext.done, DISPATCH_TIME_FOREVER)` 确认 PID 1 已完成状态拉取并发回 `JBS_BOOMERANG_DONE`，随后调用 `rlx_stop_boomerang_server` 置位 `stop = true`、释放 `serverPort` 的接收权与发送权、`pthread_join` 回收监听线程，Stage 08 成功返回 `nil`。

---

### 2.3 PID 1 侧初始化流程拆解（`launchdhook/src/main.m`）

当 `launchdhook.dylib` 被加载入 PID 1 时，构造函数 `launchdhook_initialize()`（`Vendor/Dopamine/BaseBin/launchdhook/src/main.m:119-246`）按如下顺序执行：

1. **崩溃捕获与预初始化（`main.m:120-123`）**：调用 `crashreporter_start()` 与 `roothide_launchd_preinit()`（在 PID 1 侧先置 `exec_set_patch(false)`）。
2. **早期根目录推导（`main.m:125-143`）**：通过 `dladdr(&launchdhook_initialize, &imageInfo)` 获取自身路径 `<JBROOT>/basebin/launchdhook.dylib`，连续两次 `stringByDeletingLastPathComponent` 得到 `<JBROOT>` 并赋给 `gSystemInfo.jailbreakInfo.rootPath`，使 `JBROOT_PATH(...)` 宏在 `boomerang_recover_primitives` 之前即可工作。（注：当前源码 `main.m:127-134` 与 `136-143` 存在两段完全相同的 `dladdr` 代码块，属于历史合并冗余，语义上第二次 `strdup` 覆盖了前值。）
3. **启动模式判定（`main.m:145-174`）**：
   - 检查环境变量 `RELAXIN_INITIALIZED`：
     - **不存在（Stage 08 首次活体注入路径）**：置 `gInEarlyBoot = false`、`firstLoad = true`。
     - **已存在（Stage 12 Userspace Reboot 再次加载路径）**：保持全局初值 `gInEarlyBoot = true`、`firstLoad = false`；清理两个在 Userspace Reboot 后因 boot time 未变而残留的 NanoRegistry 易失性 plist（修复 Apple Watch 相关守护进程无法加载的系统问题）；绘制 `<JBROOT>/basebin/bootlogo.jp2` 并置 `gFreeBootLogoBeforeBackboardd = true`。
4. **Boomerang 状态与原语恢复（`main.m:176-192`）**：调用 `boomerang_recover_primitives(firstLoad)`：
   - 从 PID 1 自身 `mach_ports_lookup` 取出 `registeredPorts[2]`，绑定为 `jbclient_xpc_set_custom_port(boomerangPort)`，随即把该槽位清回 `MACH_PORT_NULL` 并 `mach_ports_register`（避免干扰 `launchd` 自身端口假设）；
   - 读取并清除 `BOOMERANG_PID`（仅 Userspace Reboot 路径存在）；
   - 调用 `jbclient_initialize_kernel_access_internal(firstLoad)` 完成 `sysinfo` 迁移校验、内核访问通道交接与 `libjailbreak_translation_init()`；
   - 发送 `jbclient_boomerang_done()` 通知发送端收尾；若存在 `boomerangPid` 则 `waitpid` 回收僵尸进程。
   - 若任一步失败，立即通过 `abort_with_reason`（在 `main.m:35` 被宏定义为 `launchd_panic`）中止并重启，其中在 BaseBin 更新期间遇到 `ENOTSUP` 会输出明确的 profile 不兼容提示。
5. **BaseBin 热更新第二阶段收尾（`main.m:193-197`）**：若存在 `JBUPDATE_PREV_VERSION` 与 `JBUPDATE_NEW_VERSION`，执行 `jbupdate_finalize_stage2()`（修复 mobile 目录权限）并清除两项环境变量。
6. **接管无 kcall Trust Cache 所有权（`main.m:199-202`）**：调用 `trustcache_owner_start(firstLoad, launchd_reload_signed_source, NULL)`；首次加载时同步尝试重载 OS/App 签名 boot trust cache。
7. **放宽 PID 1 自身代码签名页约束（`main.m:204-208`）**：调用 `cs_allow_invalid(proc_self(), false)`，为随后对 `launchd` 代码页打 inline hook 扫清障碍。
8. **iOS 19.0+ `hookd` 代理初始化（`main.m:210-222`）**：在 iOS 19.0 及以上系统，调用 `hookd_provider_init()` 构造回复端口并挂接 `hookd_send_msg`，切换 `litehook_hook_memory = litehook_hook_memory_hookd`，同时通过 `litehook_hook_function` 修正 `mach_vm_protect` 并初始化外部 `hookd` 支持。
9. **安装 6 组核心运行期钩子（`main.m:224-229`）**：依次调用 `init_xpc_hooks()`、`init_daemon_hooks()`、`init_spawn_hooks(firstLoad)`、`init_ipc_hooks()`、`init_jetsam_hook()`，并 `MSHookFunction` 挂钩 `sysctlbyname`（用于拦截 `kern.willuserspacereboot` 绘制过渡 Logo，以及 arm64e iOS < 16 上屏蔽 `vm.shared_region_pivot`）。
10. **发布跨 Userspace Reboot 环境变量（`main.m:231-240`）**：
    - `DYLD_INSERT_LIBRARIES=<JBROOT>/basebin/launchdhook.dylib`（确保 Userspace Reboot 重新 `posix_spawn("/sbin/launchd")` 时自动重新加载自身）；
    - `RELAXIN_INITIALIZED=1`（标记后续启动进入 Userspace Reboot 分支）；
    - `LAUNCHD_UUID=<UUID>`（标识本次用户态启动会话）。
11. **RootHide 后初始化与 `jailbreakd` 启动（`main.m:242-244` → `roothider.m:158-203`）**：
    - 设置全局状态 `gLaunchdHookFirstLoad = firstLoad` 并恢复 `exec_set_patch(true)`；
    - 首次加载时令 `gHookDylibPath = ""`（尚不向系统子进程发布 `systemhook.dylib`）；非首次加载时处理 `systemhook` 的代数化重命名（`systemhook-<jbrand>[-<gen>].dylib`）并通过 `unsandbox("/usr/lib", ...)` 映射可见；
    - iOS 16+ 挂钩 `bind` 规避端口 0 绑定异常；
    - 调用 `assert(initJailbreakd(firstLoad) == 0)` 预分配 `gJailbreakdPort`、写入 `HOST_LAUNCHCTL_PORT` 并异步派生 `<JBROOT>/basebin/jailbreakd`（绝不阻塞等待 `jailbreakd` 报到，防止与 `opainject` 挂起 PID 1 线程产生死锁）。

---

## 3. 核心机制与底层原理

### 3.1 Boomerang 双向交接协议（`jbserver_boomerang.c` / `boomerang.c` / `libjailbreak/src/main.c`）

Boomerang 是一套**角色对称**的短生命周期跨进程交接协议，在 RelaxinBase 中服务于两个完全对称的场景：

| 交接场景 | 发送方（运行 `gBoomerangServer`） | 端口中继方式 | 接收方（调用 `jbclient_initialize_kernel_access_internal`） | `usePTETransport` 参数 |
| --- | --- | --- | --- | --- |
| **Stage 08 首次注入** | 宿主进程 `RLXLaunchdHandoffTask`（独立 pthread `rlx_boomerang_server`） | `jbctl internal launchd_stash_port` 将端口写入 PID 1 `registeredPorts[2]` | 活体 PID 1 `launchdhook_initialize` → `boomerang_recover_primitives(true)` | `true`（强制单 PTE 轻量交接） |
| **Stage 12 Userspace Reboot 前暂存** | 旧 PID 1 `boomerang_stash_primitives`（主队列 `DISPATCH_SOURCE_TYPE_MACH_RECV`） | 旧 PID 1 通过 `posix_spawnattr_set_registered_ports_np` 传给 `<basebin>/boomerang` 的 `registeredPorts[2]` | `<basebin>/boomerang` 守护进程 | `false`（按 SoC 策略决定） |
| **Userspace Reboot 后新 PID 1 恢复** | `<basebin>/boomerang` 守护进程（主队列 `DISPATCH_SOURCE_TYPE_MACH_RECV`） | `boomerang` 通过 `task_for_pid(1)` 将自身 `serverPort` 写入新 PID 1 `registeredPorts[2]` | 新 PID 1 `launchdhook_initialize` → `boomerang_recover_primitives(false)` | `false`（按 SoC 策略决定） |

协议的几个关键设计要点：

1. **最小域暴露与对称权限守卫**：`gBoomerangServer`（`Vendor/Dopamine/BaseBin/libjailbreak/src/jbserver_boomerang.c:83-90`）在 4 个域槽位中前 3 个均指向空的 `gUnusedDomain`，仅第 4 槽位（`JBS_DOMAIN_ROOT = 4`）绑定 `gBoomerangDomain`，且只暴露两个动作：
   - 动作 1（`JBS_ROOT_GET_PHYSRW`）→ `boomerang_get_physrw`
   - 动作 2（`JBS_ROOT_RESERVED_2`）→ `JBSERVER_RESERVED_ACTION`（占位防编号漂移，返回 `ENOTSUP`）
   - 动作 3（`JBS_ROOT_GET_SYSINFO`）→ `boomerang_get_sysinfo`
   - 外加在 `jbserver_received_boomerang_xpc_message` 中特殊拦截的 `action == JBS_BOOMERANG_DONE (42)`，回复 `result = 0` 后返回 `JBS_BOOMERANG_DONE` 触发发送方结束等待。
   权限校验函数 `boomerang_domain_allowed`（`jbserver_boomerang.c:15-19`）仅允许通信双方至少一端为 PID 1：`audit_token_to_pid(clientToken) == 1 || getpid() == 1`。这既防住了第三方进程窃取 Boomerang 端口，又让同一份代码同时覆盖「宿主 ↔ PID 1」与「PID 1 ↔ `boomerang`」双向拓扑。
2. **传输模式策略选择**：接收方 `jbclient_initialize_kernel_access_internal(bool usePTETransport)`（`libjailbreak/src/main.c:13-66`）计算 `singlePTE = usePTETransport || !physrw_full_handoff_enabled()`。其中 `physrw_full_handoff_enabled()`（`libjailbreak/src/physrw.c:19-46`）首先检查 `system_info_uses_sptm()`，**凡是 SPTM 内核（含 iOS 27+ 上的 A13/A14/M1 及 iOS 17+ 上的 A15+）一律禁止全量映射、强制走 Single-PTE 代际传输**；在 PPL 内核上按 `hw.cpufamily` 判定：A10–A14/M1 默认允许全量传输，A15 及更新架构由编译宏 `RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW` 控制。Stage 08 活体注入传入 `firstRetrieval = true`，确保活体 PID 1 走短平快的单 PTE 交接，并在 `libjailbreak_translation_init()` 完成后调用 `physrw_pte_prepare_standby_generation()` 预备备用代次。
3. **跨 Userspace Reboot 的 PID 1 挂起接力**：在 `roothider.m:340-346` 中，当 PID 1 执行 `posix_spawn("/sbin/launchd", ...)` 触发 Userspace Reboot 时，前置钩子会给新 `launchd` 附加 `POSIX_SPAWN_START_SUSPENDED`；随后 `boomerang/src/main.c:99-107` 在取回原语并收到 `DONE` 后，先对新 PID 1 执行 `unrestrict(1, roothide_patch_proc, true)` 再通过 `ensure_launchd_resumed()` 检查 `suspend_count == 1` 并调用 `task_resume` 唤醒新 `launchd`，确保新 PID 1 带完整补丁启动。

---

### 3.2 `system_info` 元数据驱动状态交接与版本校验（`info_fields.h` / `info_profile.c` / `info.c`）

RelaxinBase 将所有内核与越狱运行期事实集中于 `struct system_info gSystemInfo`，并利用 X-Macro 头文件 `Vendor/Dopamine/BaseBin/libjailbreak/src/info_fields.h` 作为唯一事实源，同时驱动结构体定义、XPC 序列化、字段类型/对齐/边界校验以及跨进程迁移检查。

#### 四类字段来源（`origin`）与交接语义

`info_profile.h:11-15` 与 `info_fields.h:8-15` 定义了四种字段来源：

| 来源标签 | 宏 `JBINFO_IS_HANDED_OVER_*` | 代表字段 | 生命周期与交接策略 |
| --- | --- | --- | --- |
| `FOUND` | `1`（必须交接） | `staticBase`、`staticSptmBase`、`staticTxmBase`、`kernel_el`、`T1SZ_BOOT`、`ptov_table`、`ppl_trust_cache_rt`、`txm_trustcache_root`、`boot_os_tc_loaded`、`boot_app_tc_loaded`、`sptm_args`、`proc.struct_size`、`task.itk_space`、`vm_map.pmap` | 来自内核缓存静态分析，Userspace Reboot 后无法重算，必须原样交接且全量强检 |
| `LIVE` | `1`（必须交接） | `slide`、`sptmBase`、`txmBase`、`virtBase`、`physBase`、`physSize`、`cpuTTEP`、`jailbreakInfo.jbrand` | 本次冷启动的动态地址或实例标识，必须原样交接且全量强检 |
| `FIXED` | `0`（不依赖远端校验，本地重算） | `xnuVersion.*`、`smrBase`、`PVH_HIGH_FLAGS`、`SPTM_NESTED_TYPES`、`SPTM_MAPPING_TYPES`、`TFRO_PLATFORM`、`proc.*`、`proc_ro.*`、`ucred.*`、`pmap.*`、`trustcache.*`、`sptm_frame.*`、`txm_*` | 由目标进程基于 `uname()` 与 `hw.cpufamily` 在 `jbinfo_set_fixed_fields()` 中按 XNU 版本矩阵现场计算 |
| `SETTING` | `0`（随字典附带加载） | `jailbreakInfo.rootPath`、`jailbreakSettings.markAppsAsDebugged`、`jailbreakSettings.jetsamMultiplier` | 运行期可调配置，随 `jbinfo_get_serialized()` 一并传给 PID 1，接收方直接装载 |

#### 序列化与反序列化校验流程（`info_profile.c:292-373`）

1. **发送端序列化（`jbinfo_get_serialized`）**：遍历 `gFields[]` 静态元数据表，按 `_Generic` 推导出的类型（`UINT64`/`UINT32`/`BOOL`/`DOUBLE`/`STRING`）以 `"<group>.<name>"` 键名写入空 XPC 字典。
2. **接收端迁移校验（`jbinfo_initialize_migrated_profile`）**：
   - 第一遍扫描：遍历全部 `field->handedOver == true` 的字段（即全部 `FOUND` 与 `LIVE` 字段），调用 `jbinfo_validate_profile_field` 确认该键存在且 XPC 类型严格为 `XPC_TYPE_UINT64`。任一缺失或类型不符立刻返回 `ENOTSUP` 并通过 `invalidFieldOut` 输出精确字段名；
   - 第二遍装载：调用 `field_load` 将全部字段读入本地 `gSystemInfo`（其中 `TYPE_UINT32` 额外校验值不超过 `UINT32_MAX`，否则返回 `ERANGE`；`TYPE_STRING` 深拷贝替换）；
   - 第三步重算：调用 `jbinfo_set_fixed_fields(&gSystemInfo)`，按 `uname()` 提取的 Darwin/XNU 版本（涵盖 iOS 15.0 至 iOS 26.5，包括 iOS 18.1b5 取消 `trustcache.prevptr`、iOS 18.4 `proc_ro` 偏移后移 `+0x8`、iOS 26.0 `TFRO_PLATFORM` 改为 `0x80`、iOS 26.5 把 `proc_ro.task_tokens` 移到 `task.task_tokens` 等）刷新全部 `FIXED` 字段。
3. **跨版本 BaseBin 热更新契约校验（`JBINFO_PROFILE_HEADER` + `jbinfo_validate_profile_requirements`）**：
   - BaseBin 更新包内嵌 `basebin/system-info-profile` 清单文件，首行必须精确匹配 `"relaxin-system-info-profile-v3\n"`（`info_profile.h:9`），其后每行格式为 `"uint64 <group>.<name>\n"`。
   - 在 `launchdhook/src/update.m` 的 `jbupdate_stage_basebin`（暂存阶段）与 `jbupdate_basebin`（Userspace Reboot 替换前）两次调用 `jbinfo_validate_profile_requirements`，用旧 PID 1 当前的 `jbinfo_get_serialized()` 逐行比对新包所需的每个字段。只要新 BaseBin 依赖旧 PID 1 尚未采集的 `FOUND`/`LIVE` 字段，就会在替换磁盘文件前以 `ENOTSUP`（格式错误则为 `EPROTO`）干净拒绝更新，避免 Userspace Reboot 后新 `launchdhook` 因缺字段触发 `launchd_panic`。

---

### 3.3 PID 1 双轨事件循环与 5 域服务注册（`xpc_hook.c` / `jbserver.c` / `jbserver_global.c` / `jbserver_mach.c`）

`launchdhook` 不在 PID 1 中另起独立 Mach 监听端口服务全系统，而是直接挂钩 `libxpc` 的核心收包入口 `xpc_receive_mach_msg`（`launchdhook/src/xpc_hook.c:21-49`），零额外线程开销地复用 `launchd` 主事件循环并向所有已拥有 bootstrap 端口的进程提供双轨通信：

```mermaid
flowchart TD
    A["PID 1 收到 Mach 消息 -> xpc_receive_mach_msg_hook"] --> B{"读取 dispatch_mach_msg_get_msg 检查 size 与 magic == 0x444F50414D494E45?"}
    B -- "命中 (轨道一: 原始 Mach 快速通道)" --> C["从 round_msg 尾部定位 mach_msg_context_trailer_t 提取 msgh_audit"]
    C --> D["jbserver_received_mach_message(&trailer->msgh_audit, msg)"]
    D --> E["同步发送 Mach reply (msgh_id + 100) 并置 wasProcessed = true"]
    E --> F["仍调用 xpc_receive_mach_msg_orig 让 libxpc 释放原始消息并返回"]
    B -- "未命中" --> G["调用 xpc_receive_mach_msg_orig 解包为 *objectOut"]
    G --> H{"result == 0 且 *objectOut 非空?"}
    H -- "否" --> I["直接透传 result 给 launchd 原逻辑"]
    H -- "是" --> J["jbserver_received_xpc_message(&gGlobalServer, *objectOut)"]
    J --> K{"返回 0? (确认含 jb-domain/action 并已回复)"}
    K -- "是 (轨道二: XPC 5 域通道)" --> L["xpc_release(*objectOut) 并返回 22 (EINVAL) 令 launchd 丢弃"]
    K -- "否 (普通系统 XPC 或拒权)" --> I
```

#### 轨道一：原始 Mach 快速通道（`jbserver_mach.c` & `jbclient_mach.c`）

专为高频调用、早期初始化阶段（`libxpc` 尚未就绪）或极端沙盒进程设计：
- **WebContent 沙盒兼容**：客户端 `jbclient_mach_send_msg`（`libjailbreak/src/jbclient_mach.c:30-75`）将 `msgh_id` 固定设为 `0x40000000 | 206`（这是 WebContent 沙盒策略唯一放行给 `launchd` 的 Mach 消息 ID），并通过 `mig_get_reply_port()` 与 `jbclient_mach_get_launchd_port()`（优先 `task_get_bootstrap_port`，失败时回退 `registeredPorts[0]`）完成同步收发。
- **单次复合调用防页权限竞态**：发送 `JBSERVER_MACH_HOOKD_SEND_MSG` 时，客户端显式改用 `mach_msg_overwrite(..., MACH_SEND_MSG | MACH_RCV_MSG, ...)` 在单次内核陷入中完成收发，避免 `hookd` 临时修改可执行页权限期间返回用户态执行指令。
- **改代码前先让线程离开、再暂停目标进程**：`hookd` 每次写入前调用 `client_pause_begin`（`hookd/src/client_pause.c`），解决两个问题。其一，写入期间整页（16 KB）短暂不可执行，目标的其他线程在该页执行即触发访问异常；因此用 `task_suspend2` / `task_resume2` 暂停目标，`hookd` 中途退出时内核随令牌释放自动恢复。其二，`opainject` 从加载 `launchdhook` 起到全部钩子装完为止一直用 `thread_suspend` 冻住 `launchd` 的其他线程；若某线程正处于 `__posix_spawn` 等被挂钩的系统调用中，其返回地址是函数的第 3 条指令，恢复后会落入新跳转代码的中间而崩溃，目标是 `launchd` 时即为整机 panic。因此发现有线程停在将被替换的指令中间时，先按其挂起计数逐层放行、等它离开后再冻回，最多重试 1000 次。
- **服务端动作表**：`jbserver_received_mach_message`（`jbserver_mach.c:44-209`）支持 7 项动作：
  - `JBSERVER_MACH_CHECKIN (0)`：进程报到，返回 `jbRootPath`、`bootUUID`、`sandboxExtensions`（最多 2000 字节）、`fullyDebugged`、`usesSPTM`；
  - `JBSERVER_MACH_FORK_FIX (1)`、`FORK_FIX_PREPARE (3)`、`FORK_FIX_RESTORE (4)`：`fork` 子进程页表与签名状态修复；
  - `JBSERVER_MACH_TRUST_FILE (2)`：按文件描述符与可选 `struct siginfo` 动态信任二进制；
  - `JBSERVER_MACH_HOOKD_SEND_MSG (5)`（iOS 19.0+）：强制用内核审计令牌覆盖 `clientPid` 与 `clientPidVersion` 后转发至本地 `hookd_send_msg`；
  - `JBSERVER_MACH_RECONCILE_TXM_TRUST (6)`：SPTM/TXM 自定义信任级别校准。

#### 轨道二：通用 XPC 5 域服务端（`jbserver.c` & `jbserver_global.c`）

`jbserver_received_xpc_message`（`libjailbreak/src/jbserver.c:12-156`）首先对所有经过 `launchd` 的字典顺带执行 `unmount_developer_disk_before_userspace_reboot(xmsg)`，随后解析 `jb-domain`（1 基索引）与 `action`（1 基索引），通过 `xpc_dictionary_get_audit_token` 提取内核签发、不可伪造的 `audit_token_t` 并交由对应域的 `permissionHandler` 鉴权。

参数编组采用最多 8 槽位的声明式描述表（`jbserver_arg`）：输入参数按类型自动解包（`JBS_TYPE_DATA` 占用连续两个槽位传递 `(buf, len)`，`JBS_TYPE_FD` 经 `xpc_dictionary_dup_fd` 并在调用后自动 `close`，`JBS_TYPE_CALLER_TOKEN` 注入 `&clientToken`），输出参数自动写入 `xreply` 并回收临时内存，最后填入 `result` 通过 `xpc_pipe_routine_reply` 回包。已移除的历史动作使用 `JBSERVER_RESERVED_ACTION` 占位并返回 `ENOTSUP`，保证外部二进制硬编码的动作编号 ABI 永不漂移。

5 个注册域（`jbserver_global.c:9-17`）与权限隔离矩阵如下：

| 域索引与宏 | 全局表 | 权限校验 (`permissionHandler`) | 核心功能覆盖 |
| --- | --- | --- | --- |
| `1` (`JBS_DOMAIN_SYSTEMWIDE`) | `gSystemwideDomain` | `NULL`（全系统进程可达） | `GET_JBROOT`、`GET_BOOT_UUID`、`TRUST_FILE`、`PROCESS_CHECKIN`、`FORK_FIX`、`CS_REVALIDATE`、`JBSETTINGS_GET`、`PERSONA_FIX` |
| `2` (`JBS_DOMAIN_PLATFORM`) | `gPlatformDomain` | `csops_audittoken(..., CS_OPS_STATUS)` 检查 `CS_PLATFORM_BINARY` | `SET_PROCESS_DEBUGGED`、`JBSETTINGS_SET`、`TRUSTCACHE_QUERY_CDHASH`、`TRUSTCACHE_OWNER_STATUS`、`STAGE_JAILBREAK_UPDATE`（`SET_SYSTEMWIDE_DOMAIN_ENABLED` 在 RootHide 下返回 `-1`） |
| `3` (`JBS_DOMAIN_WATCHDOG`) | `gWatchdogDomain` | 持有布尔型 entitlement `com.apple.private.iowatchdog.user-access` | `INTERCEPT_USERSPACE_PANIC`（记录崩溃报告、写 `.safe_mode`、写 `WATCHDOG_PANIC_MESSAGE`）、`GET_LAST_USERSPACE_PANIC` |
| `4` (`JBS_DOMAIN_ROOT`) | `gRootDomain` | `audit_token_to_euid(clientToken) == 0` | `GET_PHYSRW`、`GET_SYSINFO`、`STEAL_UCRED` 三段式托管（`BEGIN`/`COMMIT`/`CANCEL`/`FINISH`）、`SET_MAC_LABEL`、`TRUSTCACHE_INFO`、`TRUSTCACHE_APPEND_ENTRIES`、`TRUSTCACHE_QUERY_CDHASH`、`TRUSTCACHE_OWNER_STATUS` |
| `5` (`JBS_DOMAIN_ROOTHIDE`) | `gRootHideDomain` | `NULL`（动作级自校验，如 `JAILBREAKD_CHECKIN` 要求 `euid == 0`） | `JAILBROKEN_CHECK`、`BLACKLIST_CHECK`、`JAILBREAKD_LOOKUP`、`JAILBREAKD_CHECKIN`（移交 `gJailbreakdPort` 接收权并置原子位 `jailbreakdCheckedIn = true`）、`TRUST_LIBRARY_RECURSE`、`TRUST_EXECUTABLE_RECURSE`、`JAILBREAKD_CHECKIN_STATUS`（Stage 09 轮询目标） |

---

### 3.4 首次加载状态机与 PID 1 钩子协同体系

`launchdhook` 通过三个正交状态变量协调从 Stage 08 到 Stage 12 再到稳态运行的全生命周期转换：`firstLoad`（局部构造参数，保存至 `gLaunchdHookFirstLoad`）、`gInEarlyBoot`（全局，默认 `true`）以及环境变量 `RELAXIN_INITIALIZED`。

```mermaid
stateDiagram-v2
    [*] --> LiveFirstLoad: "Stage 08 活体注入 (无 RELAXIN_INITIALIZED)"
    state LiveFirstLoad {
        [*] --> ActiveFirstLoad: "firstLoad=true, gInEarlyBoot=false, gLaunchdHookFirstLoad=true, gHookDylibPath=\"\""
    }
    LiveFirstLoad --> PreRebootTransition: "Stage 12 触发 posix_spawn(/sbin/launchd)"
    state PreRebootTransition {
        [*] --> Stashing: "gInEarlyBoot=true, hookd_provider_teardown, boomerang_stash_primitives, 卸载 Developer 镜像, 可选 jbupdate_basebin"
    }
    PreRebootTransition --> PostRebootEarlyBoot: "新 PID 1 经 DYLD_INSERT_LIBRARIES 加载 (有 RELAXIN_INITIALIZED=1)"
    state PostRebootEarlyBoot {
        [*] --> WaitingXpcproxy: "firstLoad=false, gInEarlyBoot=true, gLaunchdHookFirstLoad=false, 发布代数化 systemhook 路径"
    }
    PostRebootEarlyBoot --> SteadyState: "首次派生 /usr/libexec/xpcproxy -> early_boot_done() 置 gInEarlyBoot=false"
    SteadyState --> PreRebootTransition: "后续再次触发 Userspace Reboot"
```

#### 四层 `posix_spawn` 钩子流水线（`roothider.m` + `spawn_hook.c`）

`init_spawn_hooks(firstLoad)`（`spawn_hook.c:171-175`）在首次加载时先扫描运行中进程缓存 `backboardd` PID（供 Userspace Reboot 前终止其旋转菊花动画），随后把 `__posix_spawn` 直接挂钩至 `roothide_launchd___posix_spawn_prehook`，形成四层清晰管线：

1. **前置决策层（`roothider.m:314-442`）**：
   - 若 `desc` 或 `desc->attrp` 缺失，则分配临时 `posix_spawnattr_t` 递归调用 `posix_spawn` 确保属性结构始终合法。
   - 首次派生可移除 App Bundle 时经 `dispatch_once` 执行 `fix_iosurface_connection()` 重建 `launchd` 的 IOSurface 连接。
   - 若目标为 `/sbin/launchd`，附加 `POSIX_SPAWN_START_SUSPENDED` 并转入 `__posix_spawn_hook`（由 `boomerang` 在补丁完成后唤醒）。
   - 若目标为 Relaxin 应用自身且仍处于 `gLaunchdHookFirstLoad == true`，直接调用 `launchd_panic("reboot device due to jailbreak failure!")`——防止越狱中途崩溃后用户重新打开 App 进入不可预测的半初始化内核状态；正常态则检查 `<path>.roothide` 标记文件。
   - 若目标为 `/basebin/jailbreakd` 或 `/basebin/hookd`，直接透传 `__posix_spawn_orig_wrapper`（绕过所有注入与追踪，防递归死锁）。
   - 命中 RootHide 黑名单或 Choicy 禁用规则时，剥离 `_SafeMode`/`_MSSafeMode`；若存在 TrollStore Lite 标记则预先信任其 Bundle，并在子进程挂起态调用 `process_custom_trust_apply_to_pid` 施加 `jb.pmap_cs.custom_trust` 后再恢复运行。
   - **关键状态门控**：若 `gLaunchdHookFirstLoad == true`，其余所有子进程直接透传 `__posix_spawn_orig_wrapper`，**绝不启用全系统注入**，将系统级 SystemHook 严格推迟到 Userspace Reboot 之后。
2. **引导期与 Userspace Reboot 路由层（`spawn_hook.c:94-169`）**：
   - 当 `path` 等于 PID 1 自身路径（`/sbin/launchd`）时，置 `gInEarlyBoot = true`、停止 `hookd`（iOS 19+）、执行 `boomerang_stash_primitives()`、强制卸载 `/System/Developer`（iOS 17+）或 `/Developer`（修复重启后 Xcode 调试失效）、若有 `STAGED_JAILBREAK_UPDATE` 则现场执行 `jbupdate_basebin`，最后**刻意传入 `environ` 而非 `envp`**（因为前面的 `setenv`/`unsetenv` 可能已重新分配全局环境数组）。
   - 若处于 `gInEarlyBoot == true`，仅当派生 `/usr/libexec/xpcproxy` 时调用 `early_boot_done()` 解除早期引导屏障（标志 `launchd` XPC 服务已就绪），此前的早期守护进程全部透传，防止在 `launchd` XPC 尚未可用时注入子进程导致卡死。
   - 遇到 `backboardd` 派生且 `gFreeBootLogoBeforeBackboardd == true` 时释放 boot logo 绘制上下文并记录其新 PID。
3. **共享注入构造层（`posix_spawn_hook_shared`）**：为目标子进程构建包含 `gHookDylibPath` 与 Jetsam 倍率的环境变量，并递归信任目标可执行文件（`roothide_launchd_trust_executable`）。
4. **后置挂起准备层（`roothider.m:255-312`）**：
   - 对非 DriverKit（`POSIX_SPAWN_PROC_TYPE_DRIVER`）进程临时附加 `POSIX_SPAWN_START_SUSPENDED`，在调用 `__posix_spawn_orig_wrapper`（期间暂停 `crashreporter` 防止子进程继承 `launchd` 异常端口）前后，通过 `jbdSpawnPrepare` 与 `jbdSpawnComplete` 协同 `jailbreakd` 完成 TXM exec trust lease 登记与子进程代码签名/沙盒准备。
   - 当环境变量含 `DYLD_INSERT_LIBRARIES` 时，强制注入 `DYLD_IN_CACHE=0`（iOS 18.4+ 另补 `DYLD_SHARED_REGION=use`），确保原生 dyld 不跳过动态库插入。

#### 其余运行期钩子职责一览

| 模块文件 | 挂钩目标 | 核心架构作用 |
| --- | --- | --- |
| `daemon_hook.m` | `xpc_dictionary_get_value` | 1. 键 `"LaunchDaemons"`：遍历 `<JBROOT>/basebin/LaunchDaemons/*.plist`，通过 `xpc_create_from_plist` 注入缓存字典，并删除 `/System/Library/LaunchDaemons/com.apple.mtmergeprops.plist`（防 Userspace Reboot 后换屏设备触摸失灵）；<br>2. 键 `"Paths"`：追加 `<JBROOT>/basebin/LaunchDaemons`；<br>3. 键 `"com.apple.private.xpc.launchd.userspace-reboot"`：当原值非真时回退检查 `com.apple.private.iowatchdog.user-access`，赋予 `watchdogd` 执行安全模式 Userspace Reboot 的权限 |
| `ipc_hook.c` | `sandbox_check_by_audit_token` | 对操作为 `"mach-lookup"` 且服务名以 `"cy:"` 或 `"lh:"` 开头的请求直接返回 `0`（放行插件框架 Mach 服务查找） |
| `jetsam_hook.c` | `memorystatus_control` | 初始化时对 PID 1 自身将 `TASK_LIMIT` 与 `HIGH_WATER_MARK` 设为 `-1`（取消限制），并拦截后续 `MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT` 直接返回 `0`，避免物理内存访问映射页表计入 PID 1 footprint 触发 Jetsam 误杀 |
| `roothider.m` | `bind`（iOS 16+） | 拦截指定端口为 `0` 的 IPv4/IPv6 `bind` 调用，在 `IPPORT_HIFIRSTAUTO..IPPORT_HILASTAUTO` 范围显式探寻可用端口，修复 iOS 16+ 某些网络监听失败问题 |
| `hookd_provider.c` | `hookd_send_msg`（iOS 19.0+） | 构造 `MPO_REPLY_PORT`，按需懒启动 `<JBROOT>/basebin/hookd`（通过 `registeredPorts[2]` 传 checkin 端口并等待 5 秒收执，`envp` 置 `_SafeMode=1`），使用内联系统调用 `waitpid_inline` 与 `mach_msg2_overwrite_inline` 避免钩子路径递归 |

---

### 3.5 无 kcall 约束下的 Trust Cache Owner 接管与 PPL / SPTM / TXM 适配

Stage 07 在宿主进程中只能将所有 BaseBin CDHash 覆写进系统已加载的一个 Cryptex Boot OS（type `13`）或 Boot App（type `14`）载体并标记为 `RLTC` Singleton 节点。进入 Stage 08 的 PID 1 后，Trust Cache 管理完成关键的架构升级：

1. **所有权唯一化与无 kcall 链表锚定（`trustcache_runtime.c:150-166`、`trustcache_nokcall_owner.c:36-83`、`trustcache_nokcall_kernel.c:360-370`）**：
   - `trustcache_owner_start` 强制检查 `getpid() == 1`（非 PID 1 返回 `EPERM`），随后由 `tcnk_resolve_list_slot` 根据 `system_info_uses_sptm()` 锚定运行时链表根：
     - **PPL 平台**：取 `ksymbol(ppl_trust_cache_rt)`；
     - **SPTM/TXM 平台**：取 `ksymbol_txm(txm_trustcache_root)`。
   - 读取运行时结构前 5 个 64 位字，校验 `runtime[0]` 非零、`runtime[1]` 配置掩码合法、`runtime[2]` 静态节点（type `0`）合法、`runtime[3]` 可选工程节点合法、`runtime[4]` 即为可加载链表头指针槽 `listSlot`。
   - 对 PPL 且 `moduleSizeOffset == 0` 的旧变体还会自动探测 40 字节无 `prevptr` 布局兼容，随后以进程内 `pthread_mutex_t` 封装为唯一常驻 `tcno_owner`。此后一切进程（含 `jailbreakd` 与宿主）均不再直接写内核 trust cache，统一经 `JBS_DOMAIN_ROOT` / `JBS_DOMAIN_PLATFORM` IPC 委托给 PID 1 串行执行。
2. **首次加载时重载签名 Boot Trust Cache（`trustcache_nokcall_owner.c:75-80`、`signed_trustcache_restore.c:167-279`）**：
   - 当 `firstLoad == true` 时，`tcno_start` 依次调用 `reload_signed_source(TCNM_SOURCE_OS)` 与 `reload_signed_source(TCNM_SOURCE_APP)`，最终路由至 `launchd_reload_boot_trustcache(13)` 与 `launchd_reload_boot_trustcache(14)`。
   - 具体执行机制完全绕开内核函数调用（kcall），仅借助标准用户态 AMFI 接口配合单字节状态位写回：
     1. 打开 `/private/preboot/cryptex1/current`，查找目录内唯一满足 `apticket.*.im4m` 命名模式的签名清单（若不存在返回 `ENOENT`，存在多个返回 `EEXIST`），并将其与 `os.dmg.trustcache` 或 `app.dmg.trustcache` 以 `O_RDONLY | O_CLOEXEC | O_NOFOLLOW` + `mmap(PROT_READ)` 映射进内存；
     2. 解析内核全局标志位地址 `ksymbol(boot_os_tc_loaded)` 或 `ksymbol(boot_app_tc_loaded)`，通过 `kreadbuf_protected` 确认原值为 `1`（非 `1` 则返回 `EBUSY` 拒绝操作）；
     3. 通过 `kwritebuf_protected` 将该标志位清零并回读校验确认为 `0`；
     4. 调用弱链接符号 `amfi_load_trust_cache`；在将其作为局部符号的旧系统（如 iOS 16.5）上，退化为直接构造 56 字节（经 `_Static_assert` 锁定）的 `signed_trustcache_load_arguments`（初始化填充 `0xAA`）并调用 `__mac_syscall("AMFI", 0x65, &arguments)`；
     5. 让内核/TXM 原生走完签名验证、分配内核节点并挂入可加载 trust cache 链表的完整流程，随后回读标志位确认内核已将其重新置 `1`（否则返回 `EPROTO`）；若重载任一步失败且原值为 `1`，立即将原值 `1` 写回内核完成回滚。
   - 借助这一机制，PID 1 无需任何动态内核内存分配原语或 kcall，即可让内核自动补回被 Stage 07 占用的系统原版载体，并释放出一个额外的同类载体用于后续 A/B 双缓冲原子切换增量追加。

#### PPL 与 SPTM / TXM 架构适配差异汇总

| 架构维度 | PPL（iOS 15–16 / 无 TXM 机型） | SPTM / TXM（iOS 17+ / 含 TXM 机型） | 源码依据 |
| --- | --- | --- | --- |
| **地址翻译 `ptov_table`** | `ptov_table` 直接存储最多 8 项 `{pa, va, len(bytes)}`；`kvtophys` 回退至 `kconstant(cpuTTEP)` | `ptov_table` 存 `{countKva, tableKva}` 二级指针，最多 32 项且 `len` 为页数；另从 `proc_find(0)` 解析 `kernelRootPa` | `libjailbreak/src/translation.c:44-110, 206-222` |
| **固件基址解析** | `sptm_args == 0`，要求 `staticSptmBase == 0` 且 `staticTxmBase == 0` | `sptm_args != 0`，需 `staticSptmBase`/`staticTxmBase` 非零，运行期经 `debugHeader` 读出 `sptmBase`/`txmBase` | `libjailbreak/src/info_profile.c:139-151, 206-218` |
| **Trust Cache 链表锚点** | `ksymbol(ppl_trust_cache_rt)` | `ksymbol_txm(txm_trustcache_root)` | `libjailbreak/src/trustcache_nokcall_kernel.c:360-370` |
| **子进程派生信任准备** | `jbdSpawnPrepare` 跳过 TXM lease，仅在 `SETEXEC` 时通知 `jailbreakd` | `jbdSpawnPrepare` 在 `usesSPTM == true` 时先发 `JBD_MSG_TXM_EXEC_TRUST_BEGIN`，派生后经 `JBD_MSG_TXM_EXEC_TRUST_END` 收尾 | `libjailbreak/src/roothider/jailbreakd.c:390-427` |
| **代码页挂钩代理（iOS 19+）** | 不适用（直接 `MSHookFunction`） | iOS 19.0+ 启动常驻代理 `hookd`（`hookd_provider_init`），重定向 `litehook_hook_memory` 并通过 `JBSERVER_MACH_HOOKD_SEND_MSG` 转发 | `launchdhook/src/main.m:210-222`、`hookd_provider.c` |

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

Stage 08 跨越宿主进程与 PID 1 两个独立地址空间，因此其错误模型天然分为**宿主侧可捕获的 `RLXEngineError`** 与 **PID 1 构造器内的致命 `launchd_panic`** 两个层次。

### 4.1 宿主侧 `RLXLaunchdHandoffTask` 失败矩阵

宿主侧所有失败均经 `rlx_launchd_handoff_error(phase, status, detail)`（`RLXLaunchdHandoffTask.m:42-56`）统一封装为 `RLXEngineErrorCodeLaunchdHandoffFailed`（域 `RLXEngineErrorDomain`，code `9`），恢复建议固定为 `"Reboot the device before retrying the jailbreak."`，并将 `phase=<phase>`、`status=<jbstatus_string>` 与明细行写入 `RLXEngineDiagnostic` 与 `LaunchdHandoff` 日志分类：

| 失败 `phase` | 代码位置 | 典型 `status` | 触发原因 | 局部清理行为 | 脏状态风险与队尾行为 |
| --- | --- | --- | --- | --- | --- |
| `precondition` | `RLXLaunchdHandoffTask.m:97-104` | `ENXIO` | `kernelAccess.isActive` 或 `isBootstrapIdentityActive` 为假 | 直接返回 | 无新增系统状态修改；若持有 `kernelAccess`，由 `RLXEngineTaskQueue` 队尾调用 `finalizeKernelAccessReturningStatus:` 释放 |
| `precondition` | `RLXLaunchdHandoffTask.m:105-128` | `ENOTSUP` | `rootPath` 为空、`jbrand == 0`，或 6 项必需原语缺失（诊断列全 `protection`/`kernel_el`/`kread`..`mapped_access` 布尔矩阵） | 直接返回 | 无新增 PID 1 修改 |
| `locate_basebin` | `RLXLaunchdHandoffTask.m:147-161` | `ENOENT` | `jbctl`、`opainject`、`launchdhook.dylib` 或 iOS 19.0+ `hookd` 不存在/不可执行 | 直接返回（此时已写入进程内 `gSystemInfo.jailbreakSettings`） | 无 PID 1 修改 |
| `translation` | `RLXLaunchdHandoffTask.m:163-166` | `ENOTSUP` | `libjailbreak_translation_init()` 返回 `false`（16 KB 页检查失败、PPL `ptov_table` 为空或 SPTM `countKva`/`tableKva`/`kernelRootPa` 校验失败） | 直接返回 | 无 PID 1 修改 |
| `boomerang_port_allocate` | `RLXLaunchdHandoffTask.m:173-177` | `jbstatus_from_mach(kr)` | `mach_port_allocate(MACH_PORT_RIGHT_RECEIVE)` 失败 | 无已分配资源 | 无 PID 1 修改 |
| `boomerang_port_insert` | `RLXLaunchdHandoffTask.m:179-187` | `jbstatus_from_mach(kr)` | `mach_port_insert_right(MAKE_SEND)` 失败 | `rlx_stop_boomerang_server(&serverContext, NULL)` 回收接收权 | 无 PID 1 修改 |
| `boomerang_thread` | `RLXLaunchdHandoffTask.m:190-194` | `pthread_create` 返回值 | 创建 `rlx_boomerang_server` 线程失败 | `rlx_stop_boomerang_server(&serverContext, NULL)` 销毁端口 | 无 PID 1 修改 |
| `stash_port_attributes` | `RLXLaunchdHandoffTask.m:196-214` | `errno` | `posix_spawnattr_init` 或 `posix_spawnattr_set_registered_ports_np` 失败 | 销毁 `spawnAttributes`，调用 `rlx_stop_boomerang_server` 停线程并释放端口 | 无 PID 1 修改 |
| `stash_port_spawn` | `RLXLaunchdHandoffTask.m:224-230` | `posix_spawn` 返回值 | 派生 `jbctl internal launchd_stash_port` 失败 | 销毁 `spawnAttributes`，停止 Boomerang 线程与端口 | 无 PID 1 修改 |
| `stash_port` | `RLXLaunchdHandoffTask.m:233-236` | `cmd_wait_for_exit` 状态 | `jbctl` 内部 `mach_ports_lookup`、`task_for_pid(1)` 或 `mach_ports_register` 返回非零 | 停止 Boomerang 线程与端口 | 低（仅端口写入 PID 1 失败时基本无残留） |
| `opainject` | `RLXLaunchdHandoffTask.m:248-258` | `rlx_run_command` 退出码/信号 | `opainject 1 <launchdhook.dylib>` 返回非零；诊断附带完整 `opainject_output` | 停止 Boomerang 线程与端口；注意此前已执行 `exec_set_patch(false)` | **高**：PID 1 的 `registeredPorts[2]` 可能残留失活端口，且 `launchdhook.dylib` 可能已部分加载，需重启 VM |

### 4.2 PID 1 构造器内的失败与防重入护栏

一旦 `launchdhook.dylib` 进入 PID 1 地址空间并执行 `launchdhook_initialize()`，宿主侧不再拥有回滚权，失败语义遵循 fail-fast 原则：
1. **原语与 Profile 恢复失败（`launchdhook/src/main.m:177-192`）**：`boomerang_recover_primitives(firstLoad)` 返回非零时（例如 `registeredPorts[2]` 为空、XPC 传输失败、`jbinfo_initialize_migrated_profile` 发现缺失 `FOUND`/`LIVE` 字段返回 `ENOTSUP`），PID 1 直接调用 `abort_with_reason`（宏映射至 `launchd_panic`）中止系统，避免半残状态继续调度服务。
2. **Trust Cache Owner 与 `cs_allow_invalid` 降级差异（`main.m:199-208`）**：
   - `trustcache_owner_start` 失败仅打印 `JBLogError` 并继续执行（注意 `launchd_reload_boot_trustcache` 若单步失败且原 `boot_*_tc_loaded == 1`，会在 `signed_trustcache_restore.c` 内部立即写回 `1` 完成回滚）；
   - `cs_allow_invalid(proc_self(), false)` 失败则直接 `return` 提前退出构造器，不会安装后续 XPC/Spawn 钩子与 `jailbreakd`，使 Stage 09 Check-in 超时暴露问题；
   - iOS 19.0+ 上 `hookd_provider_init()` 失败则直接 `launchd_panic`（`main.m:213-216`）。
3. **重入防呆与半态崩溃保护（`roothider.m:350-355`）**：若 Stage 08 完成后、Stage 12 尚未执行 Userspace Reboot 之前（即 `gLaunchdHookFirstLoad == true`）应用崩溃并再次被启动，`launchdhook` 的 `roothide_launchd___posix_spawn_prehook` 会立即触发 `launchd_panic("reboot device due to jailbreak failure!")`，强制整机重启清理脏状态。
4. **无限期信号量等待边界（`RLXLaunchdHandoffTask.m:261`）**：`dispatch_semaphore_wait(serverContext.done, DISPATCH_TIME_FOREVER)` 未设超时上限；正常情况下 `opainject` 同步返回前构造器已完成 `boomerang_recover_primitives` 并唤醒信号量，但在异常路径下若 `opainject` 返回 `0` 却未触发 `JBS_BOOMERANG_DONE`，将表现为挂起直至 `EngineSession` 后台任务租约过期。
5. **与 `RLXEngineTaskQueue` 队尾收尾的交互**：由于 `RLXEngineErrorCodeLaunchdHandoffFailed` 不属于 `RLXEngineTaskQueue.m:121-125` 自动清除 `kernel_state_may_be_dirty` 的两类错误，队尾调用 `finalizeKernelAccessReturningStatus:` 只释放宿主侧 `kernelAccess`，不会抹去本阶段对 PID 1 的影响记录。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

> 注：`phyrw` 见 [Stage 04](04-kernel-access-acquisition.md) 第 5.1 节。以下实证全部来自 `iphone-cli` 仓库中与 `launchd`、签名/任务端口策略及注入框架直接相关的源码。

### 5.1 `task_for_pid(1)` 在 `minimal` 与 `regular` 两种 VM 预设下的通行条件

Stage 08 步骤 6 的 `jbctl internal launchd_stash_port`（`Vendor/Dopamine/BaseBin/jbctl/src/internal.m:296`）依赖 `task_for_pid(mach_task_self(), 1, &launchdTaskPort)` 获取 PID 1 任务端口。结合 `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelTaskPatches.swift` 与 `TXMDebugPatches.swift` 的实证分析：

| 内核/TXM 门禁 | `iphone-cli` `minimal` 预设（近原生内核） | `iphone-cli` `regular` 预设（全补丁内核） | RelaxinBase 自身如何满足 |
| --- | --- | --- | --- |
| **Developer Mode（iOS 16+）** | 未打 `kernel.developer_mode_on` / `txm.developer_mode_on`，未开启时 AMFI 拒绝 `task_for_pid` | 由 `KernelTaskPatches.swift:8-18`（iOS 16–17）与 `TXMDebugPatches.swift:7-16`（iOS 18+）强制放行 | Stage 06 已通过无 `kcall` 写入 `developer_mode_enabled` 与 TXM `txm_developer_mode_storage` 提前开启 |
| **`TF_PLATFORM` 平台二进制检查** | 未打 `kernel.task_port_of_platform_binary`，`task_conversion_eval` 拒绝非平台进程获取 `launchd` 端口 | 由 `KernelTaskPatches.swift:19-25, 57-91` 绕过平台位比对 | Stage 07 已将 `jbctl` 写入动态 trust cache 获得平台级信任，且 Stage 05 已平台化宿主进程 |
| **TXM `get-task-allow` 附加校验（iOS 17+）** | 未打 `txm.invalid_code_allowed`（`TXMDebugPatches.swift:17-24`），由 TXM 校验调试权限 | 由 `TXMDebugPatches.swift:66-76` 放行 `get-task-allow` 校验 | 依赖 `jbctl` 自身 entitlements 与 Stage 07 信任载体状态（需在 `minimal` SPTM VM 上实测回归） |

### 5.2 与 `iphone-cli` 离线 `launchd` 注入及 `iphone-cli-daemon` 的架构对照与边界

对比 `iphone-cli` 客户机组件源码，可见两套体系在 PID 1 侧的实现完全不同，共存与冲突边界十分明确：

1. **`iphone-cli-daemon` 的离线共生（`iphone-cli/Sources/IPhoneFirmwareAnalysis/RootFS/RootFSDaemon.swift:1-95`）**：
   - `iphone-cli` 在恢复阶段将 `iphone-cli-daemon` 写入系统卷，把任务字典合并进 `/System/Library/xpc/launchd.plist` 并用 `signJobs` 重签 `launchd.plist.sig`，CDHash 归入 Direct Boot 的 `StaticTrustCache`；
   - Stage 08 的 `daemon_hook.m` 仅在运行时拦截 `xpc_dictionary_get_value("LaunchDaemons")` 增量合并 `<JBROOT>/basebin/LaunchDaemons/*.plist`，不触碰系统卷上的 `xpc/launchd.plist` 或 `iphone-cli-daemon`，两者端口与生命周期完全正交。
2. **`regular` 预设下 `iphone-cli-injection.dylib` 的双钩子风险（`RootFSInjection.swift:1-95`、`Guest/Sources/GuestInjection/injection.c:1-155`）**：
   - 在 `regular` 预设中，`RootFSInjection.swift` 通过给 `/sbin/launchd` 离线追加 `LC_LOAD_WEAK_DYLIB /icl -> /usr/lib/iphone-cli-injection.dylib`（空间不足时移除 `LC_SOURCE_VERSION` 并重签）让 `launchd` 静态加载注入库；
   - `Guest/Sources/GuestInjection/injection.c:90-140` 通过 `__DATA,__interpose` 挂钩 `posix_spawn`/`posix_spawnp`，并在检测到 `/var/jb/usr/lib/TweakLoader.dylib` 或 `/var/containers/Bundle/Application/.jbroot-000114514191980C/usr/lib/TweakLoader.dylib` 时向下游传播 `DYLD_INSERT_LIBRARIES` 与沙盒令牌；
   - **关键兼容结论**：如果 `regular` VM 中**没有安装** `iphone-cli` 自带的 Rootless/RootHide 包环境，`injection.c` 的 `root_with_loader(F_OK)` 返回 `NULL`，所有 `posix_spawn` 原样透传，与 RelaxinBase Stage 08 无直接冲突；但若两者同时存在（且 `.jbroot-000114514191980C` 还会与 Stage 06 扫描器冲突），会造成双重 `posix_spawn` 钩子叠加。因此验证 RelaxinBase 时应保持 VM 未安装 `iphone-cli` 侧包环境。
3. **代码页挂钩与签名策略验证价值（`KernelCodeSigningPatches.swift`、`TXMCodeSigningPatches.swift`、`KernelPolicyPatches.swift`）**：
   - `launchdhook_initialize` 在 PID 1 中调用 `cs_allow_invalid(proc_self(), false)` 后对 `launchd` 原生函数执行 `MSHookFunction` / `litehook`（iOS 19+ 走 `hookd`）。
   - 在 `iphone-cli` 的 `regular` 预设下，`kernel.cs_invalid_page_tolerated`、`kernel.pmap_cs_modified_page_tolerated`、`txm.code_page_hash_tolerated`、`txm.unregistered_code_tolerated`、`kernel.dyld_policy` 与 `kernel.launch_constraints_pass` 等补丁会放宽代码页哈希、未注册代码页与 dyld 策略校验；
   - 因此，在 `regular` VM 中适合先验证 Stage 08 的 Boomerang 端口移交、XPC 5 域总线、`ptov_table` 翻译与 `trustcache_owner` 接管逻辑；在 `minimal` VM 中则可进一步验证无补丁环境下 `cs_allow_invalid`、AMFI `0x65` 重载与 iOS 19+ `hookd` 代理是否全部闭环。
4. **已知待实测边界**：
   - `signed_trustcache_restore.c` 在首次加载时依赖 `/private/preboot/cryptex1/current` 存在唯一 `apticket.*.im4m` 与 `os.dmg.trustcache`/`app.dmg.trustcache`，且内核中 `boot_os_tc_loaded`/`boot_app_tc_loaded` 初值为 `1`；在 `iphone-cli` 合成票据与 Direct Boot 环境下，需实测确认 `amfi_load_trust_cache` / `__mac_syscall("AMFI", 0x65)` 对 Cryptex 载体的重加载返回值；
   - `RLXLaunchdHandoffTask.m:261` 的 `DISPATCH_TIME_FOREVER` 等待尚无超时兜底，在新机型或新系统上测试时应同步观察 `iphone-cli` 串行控制台与 `LaunchdHandoff` 日志以防挂起。

---

## 6. 核心源码索引

| 文件（仓库相对路径） | 行号范围 | 关键函数 / 符号 | 职责说明 |
| --- | --- | --- | --- |
| `RelaxinEngine/Stages/Runtime/RLXLaunchdHandoffTask.m` | `42-88` | `rlx_launchd_handoff_error` / `rlx_boomerang_server` / `rlx_stop_boomerang_server` | 错误诊断封装、宿主侧 Boomerang XPC 监听线程与资源回收 |
| `RelaxinEngine/Stages/Runtime/RLXLaunchdHandoffTask.m` | `92-260` | `-execute` | Stage 08 全流程主控（8 步顺序执行与错误早退） |
| `Vendor/Dopamine/BaseBin/jbctl/src/internal.m` | `296-335` | `launchd_stash_port` | 通过 `task_for_pid(1)` 与 `mach_ports_register` 将 `serverPort` 写入 PID 1 `registeredPorts[2]` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/translation.c` | `44-115, 277-290` | `translation_init_ppl_context` / `translation_init_sptm_context` / `libjailbreak_translation_init` | 解析 PPL/SPTM `ptov_table`、绑定 `phystokv`/`vtophys` 与提取 SPTM `kernelRootPa` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbserver_boomerang.c` | `15-103` | `boomerang_domain_allowed` / `boomerang_get_physrw` / `boomerang_get_sysinfo` / `jbserver_received_boomerang_xpc_message` | 双向限定 PID 1 参与的 Boomerang XPC 服务端与 `JBS_BOOMERANG_DONE` 握手 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info_profile.c` | `139-218, 292-373` | `jbinfo_get_serialized` / `jbinfo_initialize_migrated_profile` / `jbinfo_validate_profile_requirements` | `relaxin-system-info-profile-v3` 序列化、迁移校验与跨版本更新契约检查 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/main.c` | `13-66` | `jbclient_initialize_kernel_access_internal` | PID 1 侧接收 `sysinfo`、选择单 PTE / 全量交接并初始化翻译上下文 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/main.m` | `119-246` | `launchdhook_initialize` | PID 1 构造函数：`firstLoad` 判定、Boomerang 恢复、trust cache owner、`hookd` 与全部钩子安装 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/boomerang.c` | `12-96` | `boomerang_stash_primitives` / `boomerang_recover_primitives` | Stage 08 首次恢复与 Stage 12 跨 Userspace Reboot 暂存/恢复对称实现 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/xpc_hook.c` | `18-53` | `xpc_receive_mach_msg_hook` / `init_xpc_hooks` | 挂钩 `xpc_receive_mach_msg` 实现原始 Mach 快速通道与 5 域 XPC 总线复用 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbserver_global.c` & `jbserver_mach.c` | 全文 | `gGlobalServer` / `jbserver_received_mach_message` | 注册 5 个权限隔离 XPC 域与 7 项 Raw Mach 快速动作 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/spawn_hook.c` & `roothider/roothider.m` | `spawn_hook.c:94-175`、`roothider.m:154-442` | `init_spawn_hooks` / `__posix_spawn_hook` / `roothide_launchd_postinit` / `roothide_launchd___posix_spawn_prehook` | `gLaunchdHookFirstLoad` 门控、四层 `posix_spawn` 管线与 `initJailbreakd` 异步派生 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/signed_trustcache_restore.c` | `167-279` | `launchd_reload_boot_trustcache` | 无 `kcall` 暂清 `boot_os/app_tc_loaded` 并借 AMFI `0x65` 重载 Cryptex 签名载体 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/{daemon_hook.m,ipc_hook.c,jetsam_hook.c,hookd_provider.c,update.m}` | 全文 | `init_daemon_hooks` / `init_ipc_hooks` / `init_jetsam_hook` / `hookd_provider_init` / `jbupdate_*` | LaunchDaemons 合并、Mach 查找放行、PID 1 Jetsam 豁免、iOS 19+ `hookd` 代理与热更新校验 |
| `iphone-cli/Sources/IPhoneFirmwareAnalysis/RootFS/{RootFSDaemon,RootFSInjection}.swift` | `1-100` | `installDaemon` / `signJobs` / `installInjection` | 实证 `iphone-cli-daemon` 离线共存与 `regular` 预设下 `/sbin/launchd` 静态注入边界 |
| `iphone-cli/Guest/Sources/GuestInjection/injection.c` | `1-155` | `spawn_with` / `load_tweaks` | 实证 `iphone-cli-injection.dylib` 在无自带包环境时零副作用透传及混装双钩子冲突风险 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/{KernelTaskPatches,TXMDebugPatches,KernelCodeSigningPatches,TXMCodeSigningPatches,KernelPolicyPatches}.swift` | 相关条目 | `platformTaskRules` / `developerModePolicy` / `invalidCodeQuestion` / `invalidPageCall` / `pageHashComparison` | 实证 `minimal` 与 `regular` 预设下 `task_for_pid(1)`、代码页哈希与 dyld 策略的差异对照 |
