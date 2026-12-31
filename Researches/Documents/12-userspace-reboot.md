# Stage 12：Userspace Reboot（`RLXEngineStageUserspaceReboot`）深度技术分析

## 阶段定位与元信息

| 属性 | 取值 / 说明 |
| :--- | :--- |
| **阶段序号** | Stage 12（Jailbreak 分支第 12 / 12 步，越狱主线最终阶段） |
| **枚举名** | `RLXEngineStageUserspaceReboot`（显示名 `@"userspace reboot"`） |
| **Task 类** | `RLXUserspaceRebootTask`（继承自 `RLXEngineTask`） |
| **所属分支** | 仅 `RLXEngineStageBranchJailbreak`（Removal 分支不执行本阶段） |
| **前置依赖输入** | 1. Stage 04–05 建立的活跃 `RLXKernelAccess`（挂载于 `context.kernelAccess`）<br>2. Stage 06–07 已部署并加入 trust cache 的 `<JBROOT>/basebin/`（含 `jbctl`、`boomerang`、`launchdhook.dylib`、`systemhook.dylib`、`LaunchDaemons/*.plist`）<br>3. Stage 08 已注入 PID 1 的 `launchdhook.dylib`（首载态 `gLaunchdHookFirstLoad = true`）与已移交的 `gSystemInfo`/内核访问原语<br>4. Stage 09 已完成 check-in 的 `jailbreakd`<br>5. Stage 10 已启用的 `exec_set_patch(true)` 与 stock-dyld 注入环境<br>6. Stage 11 已落盘的 Bootstrap 与 `iDownload` 服务开关策略<br>7. `context.manifest[RLXEngineManifestBootLogoDarkAppearanceKey]` 与 `context.runtimeEnvironment.resourceBundle`（用于生成 Boot Logo） |
| **产出输出** | 1. 渲染并落盘的 `<JBROOT>/basebin/bootlogo.jp2`<br>2. 宿主进程已执行 `finalizeKernelAccessReturningStatus:` 并 `discardKernelAccess`（释放宿主侧内核访问句柄）<br>3. 由 `jbctl reboot_userspace --waitfor 3` 触发 `reboot3(RB2_USERREBOOT)` 启动完整用户态重启<br>4. 经 Boomerang 跨重启恢复后的新 PID 1（`RELAXIN_INITIALIZED=1`、新 `LAUNCHD_UUID`、重新建立的 trust cache 控制器、新 `jailbreakd`、iOS 19+ 新 `hookd`）<br>5. 发布至 `/usr/lib/systemhook-<jbrand>[-<gen>].dylib` 的全局 SystemHook 与加载后的 BaseBin/Bootstrap `LaunchDaemons`（含 `jbctl internal startup`） |
| **错误域与错误码** | `RLXEngineErrorDomain` / `RLXEngineErrorCodeUserspaceRebootFailed`（`RLXEngine.h` 枚举值 `13`） |
| **核心源码文件** | `RelaxinEngine/Stages/Runtime/RLXUserspaceRebootTask.{h,m}`、`RelaxinEngine/Engine/RLXEngineRunContext.{h,m}`、`RelaxinEngine/Engine/RLXEngineTaskQueue.m`、`RelaxinPostJailbreak/BootLogo/RLXBootLogo{Writer,Renderer}.{h,m}`、`RelaxinPostJailbreak/Actions/RLXRestartUserspaceAction.m`、`Vendor/Dopamine/BaseBin/jbctl/src/{main.m,wait_for_parent.c,internal.m}`、`Vendor/Dopamine/BaseBin/boomerang/src/main.c`、`Vendor/Dopamine/BaseBin/launchdhook/src/{main.m,boomerang.c,spawn_hook.c,daemon_hook.m,hookd_provider.c,roothider/roothider.m}`、`Vendor/Dopamine/BaseBin/libjailbreak/src/{main.c,jbserver_boomerang.c,display.m,info_profile.c,trustcache_runtime.c,trustcache_nokcall_owner.c,roothider/unsandbox2.m}` |

---

## 1. 阶段职责与设计目标

`RLXEngineStageUserspaceReboot` 是 RelaxinBase 越狱执行流水线中 **唯一负责将系统从“引导期受限首载态”切换为“完整全局激活态”** 的阶段。理解本阶段的设计目标，需从以下四个核心问题出发：

1. **突破首载态注入限制，拉起完整越狱用户态**
   在 Stage 08 中，`launchdhook.dylib` 是通过 `opainject` 热注入到正在运行的 PID 1 中的。此时 `RELAXIN_INITIALIZED` 环境变量尚未设置，`launchdhook_initialize()` 将 `firstLoad` 置为 `true`。在首载态下：
   - `roothide_launchd_postinit(true)` 刻意将 `gHookDylibPath` 置为空串 `""`，不向 `/usr/lib` 发布 `systemhook-<jbrand>.dylib`。
   - `roothide_launchd___posix_spawn_prehook` 检测到 `gLaunchdHookFirstLoad == true` 时，对常规进程直接回落至 `__posix_spawn_orig_wrapper`，**刻意抑制系统级 SystemHook 注入**，避免在引导尚未完成时影响既有进程树。
   - 既有的系统服务（`SpringBoard`、`backboardd`、各守护进程）均已在注入前启动，BaseBin 的 `LaunchDaemons`（尤其是触发 `jbctl internal startup` 的启动守护任务）尚未被 `launchd` 加载。
   因此，只有触发一次 Userspace Reboot（`reboot3(RB2_USERREBOOT)`），让 PID 1 携带 `DYLD_INSERT_LIBRARIES=<JBROOT>/basebin/launchdhook.dylib` 与 `RELAXIN_INITIALIZED=1` 原地 `exec` 重建整个用户态进程树，全系统注入、BaseBin 守护进程加载、Bootstrap 服务启动与图标缓存刷新才能完整生效。

2. **在保持内核持续运行的前提下完成宿主进程的有序退场**
   Stage 12 运行于引导 App 进程内，此时 `RLXEngineRunContext` 仍持有 Stage 04 获取的 `RLXKernelAccess`。如果直接在宿主进程尚未释放内核访问资源时触发 userspace reboot，PID 1 很快会向所有用户态进程发送终止信号，导致宿主来不及调用 `kernel_access_deinit()`；反之，如果在拉起重启载体进程之前就释放内核访问，一旦载体启动或初始化失败，错误路径会更加脆弱。为此，`RLXUserspaceRebootTask` 设计了基于 `AF_UNIX` `socketpair` 的 **两阶段同步握手（Two-Phase Carrier Handoff）**，确保“载体已就绪 → 宿主释放内核访问 → 放行载体发起重启”的严格偏序关系。

3. **通过 Boomerang（回旋镖）跨越 PID 1 地址空间重建**
   Userspace Reboot 不会重启 XNU 内核，但会让 PID 1 重新 `exec` `/sbin/launchd`，导致原 `launchd` 用户态内存中的 `gSystemInfo`、物理地址读写映射窗口与控制器状态全部清空。本阶段触发的重启链条依赖 `launchdhook` 与独立辅助进程 `boomerang` 协同，在 PID 1 重建窗口期把运行时上下文暂存于进程外，并在新 PID 1 恢复执行后原样交还。

4. **提供可观测、无干扰的过渡视觉反馈（Boot Logo）**
   在触发重启前由宿主 App 按当前界面外观渲染设备原生分辨率的 JPEG 2000 图像至 `<JBROOT>/basebin/bootlogo.jp2`，并在 `launchd` 发起重启（`kern.willuserspacereboot`）及重启后早期启动阶段通过 `IOMobileFramebuffer` 接管帧缓冲绘制，避免 `backboardd` 退出动画覆盖自定义 Logo，直至新 `backboardd` 启动前再释放绘制上下文。

---

## 2. 端到端执行流程

### 2.1 宿主引擎与 Carrier 握手流程（Stage 12 主体）

`RLXUserspaceRebootTask -execute` 按严格顺序执行 5 个步骤：

```mermaid
flowchart TD
    A["RLXUserspaceRebootTask execute"] --> B["RLXBootLogoWriter writeBootLogoForDarkAppearance"]
    B -->|"失败"| E1["返回 boot_logo_* 错误"]
    B -->|"成功"| C["解析 JBROOT_PATH /basebin/jbctl"]
    C -->|"路径为空"| E2["返回 reboot_path ENOENT"]
    C -->|"有效"| D["rlx_begin_userspace_reboot_handoff: socketpair + dup2 FD 3 + exec_cmd_roothide_spawn jbctl"]
    D -->|"spawn 失败"| E3["清理描述符/子进程 返回 reboot_spawn"]
    D -->|"成功"| F["rlx_await_userspace_reboot_handoff: 阻塞读取 1 字节 ready"]
    F -->|"EOF 或 IO 错误"| E4["rlx_cancel_userspace_reboot_handoff + 返回 reboot_ready"]
    F -->|"收到 ready=1"| G["context finalizeKernelAccessReturningStatus"]
    G -->|"返回 NO"| E5["取消 handoff 返回 kernel_access_finalize ENXIO"]
    G -->|"status != 0 且 != EALREADY"| E6["取消 handoff 返回 kernel_access_finalize"]
    G -->|"status == 0 或 EALREADY"| H["context discardKernelAccess"]
    H --> I["rlx_release_userspace_reboot_handoff: 写入 release=1 并关闭 FD"]
    I -->|"写入失败"| E7["取消 handoff 返回 reboot_release"]
    I -->|"写入成功"| J["记录 pid 返回 nil 交由 TaskQueue 收尾"]
```

逐步拆解如下：

1. **渲染并写入 Boot Logo**（`RLXUserspaceRebootTask.m:186-195`）
   从 `self.context.manifest[RLXEngineManifestBootLogoDarkAppearanceKey].boolValue` 读取深/浅色外观开关，调用 `[RLXBootLogoWriter writeBootLogoForDarkAppearance:resourceBundle:]` 将渲染好的 JPEG 2000 图像写入 `<JBROOT>/basebin/bootlogo.jp2`。在 Stage 12 中，任意 Boot Logo 错误都会立即中止阶段并返回 `boot_logo_<phase>` 错误码。

2. **解析 `jbctl` 路径并启动重启载体**（`RLXUserspaceRebootTask.m:197-211`）
   解析 `JBROOT_PATH("/basebin/jbctl")`。随后 `rlx_begin_userspace_reboot_handoff()` 创建一对 `AF_UNIX` `SOCK_STREAM` 描述符：
   - 用 `fcntl(..., F_DUPFD_CLOEXEC, 4)` 将父/子两端描述符均挪到 `> 3` 的槽位，避免后续 `dup2(..., 3)` 与原描述符冲突，同时确保除显式继承槽位外均带 `FD_CLOEXEC`。
   - 为两端均开启 `SO_NOSIGPIPE`，防止对端提前关闭导致父进程收到 `SIGPIPE` 异常终止。
   - 通过 `posix_spawn_file_actions_t` 将 `childDescriptor` 复制到子进程的 **FD 3**（`RLXUserspaceRebootWaitDescriptor = 3`），并在子进程中关闭原 `childDescriptor` 与 `parentDescriptor`。
   - 调用 `exec_cmd_roothide_spawn()` 拉起 `jbctl reboot_userspace --waitfor 3`。由于 Stage 10 已设置 `exec_set_patch(true)`，该包装函数会先确保可执行文件受 trust cache 信任（非 PID 1 场景调用 `jbclient_trust_executable_recurse`），以 `POSIX_SPAWN_START_SUSPENDED` 启动后交由 `jailbreakd`（`jbdSpawnPatchChild`）打标并恢复运行。

3. **等待载体就绪确认**（`RLXUserspaceRebootTask.m:213-223`）
   - 子进程 `jbctl` 启动后（`jbctl/src/main.m:227-244`），先完成 `setuid(0)` / `setgid(0)` 的 root 身份归一化，再进入 `jbctl_wait_for_parent(&argc, argv)`（`wait_for_parent.c:10-43`）。
   - `jbctl_wait_for_parent` 识别尾部的 `--waitfor 3`，将 `*argc -= 2` 后向 FD 3 写入单字节 `ready = 1`，随后阻塞在 `read(3, &release, 1)` 上等待父进程放行。
   - 父进程在 `rlx_await_userspace_reboot_handoff()` 中读取到 `ready = 1`，确认 `jbctl` 已成功跨越 dyld 加载、签名校验与 root 归一化。

4. **提前释放并丢弃宿主 `RLXKernelAccess`**（`RLXUserspaceRebootTask.m:225-249`）
   - 调用 `[self.context finalizeKernelAccessReturningStatus:&status]`，底层触发 `[RLXKernelAccess finalizeAccess]` → `kernel_access_deinit()` 并置 `_active = NO`。
   - 仅当返回 `YES` 且 `status == 0 || status == EALREADY` 时视为成功，随即调用 `[self.context discardKernelAccess]` 将 `self.context.kernelAccess` 置为 `nil`。
   - 随后 `RLXEngineTaskQueue` 在整个任务数组执行完毕后调用 `errorByFinalizingKernelAccessForContext:error:` 时，因 `context.kernelAccess` 已被清空，`finalizeKernelAccessReturningStatus:` 直接返回 `NO`，队列平稳完成回调而不会重复释放。

5. **放行载体提交 `reboot3(RB2_USERREBOOT)`**（`RLXUserspaceRebootTask.m:251-264`）
   - `rlx_release_userspace_reboot_handoff()` 向 `handoffDescriptor` 写入单字节 `release = 1` 并关闭描述符。
   - `jbctl` 解除阻塞、关闭 FD 3、调用 `jbclient_get_jbroot()`（非致命，仅填充 `gSystemInfo`），随后命中 `command == "reboot_userspace"` 分支执行 `reboot3(RB2_USERREBOOT)`（`0x2000000000000000llu`）。
   - 宿主 `RLXUserspaceRebootTask` 返回 `nil`，主队列按正常路径收到完成回调（`HomeViewController+Actions.swift:62-65` 对非卸载分支直接返回，等待系统 userspace reboot 终止并重建用户态）。

### 2.2 跨越 Userspace Reboot 的 PID 1 与 Boomerang 协作时序

当 `jbctl` 调用 `reboot3(RB2_USERREBOOT)` 后，请求通过 XPC 发往 PID 1（`launchd`），触发完整的重启、暂存、自举替换与恢复链路：

```mermaid
sequenceDiagram
    participant App as "Relaxin App (Stage 12)"
    participant JBCTL as "jbctl (carrier)"
    participant L1 as "Old launchd (PID 1)"
    participant BM as "boomerang"
    participant L2 as "New launchd (PID 1)"

    App->>JBCTL: spawn reboot_userspace --waitfor 3 (FD 3)
    JBCTL->>App: write ready=1 (FD 3)
    Note over App: finalizeKernelAccess + discardKernelAccess
    App->>JBCTL: write release=1 & close FD
    JBCTL->>L1: reboot3(RB2_USERREBOOT)
    Note over L1: xpc_receive_mach_msg_hook -> unmount /Developer (iOS 15-16)
    Note over L1: sysctlbyname_hook(kern.willuserspacereboot) -> draw_boot_logo
    Note over L1: prehook(/sbin/launchd): add POSIX_SPAWN_START_SUSPENDED
    Note over L1: __posix_spawn_hook: gInEarlyBoot=true, hookd_provider_teardown
    L1->>BM: posix_spawn(registeredPorts[2]=L1_serverPort)
    BM->>L1: task_for_pid(1) + mach_ports_register(BM_serverPort)
    BM->>L1: JBS_ROOT_GET_SYSINFO + JBS_ROOT_GET_PHYSRW
    BM->>L1: JBS_BOOMERANG_DONE
    Note over L1: setenv(BOOMERANG_PID), unmount /System/Developer, optional jbupdate_basebin
    L1->>L2: __posix_spawn_orig_wrapper(/sbin/launchd, ..., environ)
    Note over L2: PID 1 exec 完成但处于 SSTOP (START_SUSPENDED)
    BM->>L2: unrestrict(1, roothide_patch_proc, true)，此后每 100 ms launchd_release_if_suspended()
    Note over L2: dyld 加载 launchdhook.dylib -> launchdhook_initialize()
    Note over L2: RELAXIN_INITIALIZED 存在 -> 清理 NanoRegistry plist + draw_boot_logo(early-boot)
    L2->>BM: boomerang_recover_primitives(false): GET_SYSINFO + GET_PHYSRW + DONE
    BM-->>BM: exit(0)
    Note over L2: waitpid(BOOMERANG_PID), trustcache_owner_start(false), hookd_provider_init
    Note over L2: roothide_launchd_postinit(false): 发布 /usr/lib/systemhook-*.dylib + 拉起 jailbreakd
    Note over L2: 启动 xpcproxy -> gInEarlyBoot=false; 启动 backboardd 前 free_boot_logo()
    Note over L2: 加载 BaseBin LaunchDaemons -> jbctl internal startup
```

### 2.3 其他触发路径与分支对照

除 Stage 12 首次越狱主线外，代码库中还存在三条触发 Userspace Reboot 的路径，均复用 `launchdhook` + `boomerang` 的核心机制，但在前置动作上有所区分：

| 触发路径 | 入口源码 | 触发条件与差异 |
| :--- | :--- | :--- |
| **Stage 12 首次激活** | `RLXUserspaceRebootTask.m` | 必须先关闭宿主 `RLXKernelAccess`；使用 `--waitfor 3` 两阶段握手；Boot Logo 失败会中止重启；重启前 `firstLoad = true`，重启后变为 `firstLoad = false`。 |
| **Post-Jailbreak 手动重启** | `RLXRestartUserspaceAction.m` (`RLXPostJailbreakRestartUserspace`) | 在已越狱态运行，宿主不持有 `RLXKernelAccess`；经 `RLXPostJailbreakRunPrivileged` 提权去沙盒后写 Boot Logo（**失败仅打 Warning 日志，不阻断重启**），直接以 `exec_cmd_suspended` + `kill(pid, SIGCONT)` 拉起 `jbctl reboot_userspace`（不带 `--waitfor`）。 |
| **BaseBin 热更新重启** | `jbctl/src/main.m` (`update basebin`) + `launchdhook/src/update.m` | 先经 `jbclient_platform_stage_jailbreak_update` 校验 `basebin/system-info-profile` 兼容性并设置 `STAGED_JAILBREAK_UPDATE`，再调用 `reboot3(RB2_USERREBOOT)`。旧 `launchd` 在 `__posix_spawn_hook` 暂存 primitives 之后执行 `jbupdate_basebin()` 解包、追加新版 trust cache、覆盖文件并设置 `JBUPDATE_PREV_VERSION`/`JBUPDATE_NEW_VERSION`；新 `launchd` 恢复原语后调用 `jbupdate_finalize_stage2()` 修复权限。 |
| **Watchdog Panic 拦截重启** | `watchdoghook/src/main.m` + `jbdomain_watchdog.c` + `daemon_hook.m` | `watchdoghook` 拦截 `IOWatchdog` 的 selector `2` 调用，通过 `jbclient_watchdog_intercept_userspace_panic` 落盘崩溃报告、写入 `.safe_mode`、设置 `WATCHDOG_PANIC_MESSAGE` 并调用 `reboot3(RB2_USERREBOOT)` 将整机 panic 降级为安全模式 userspace reboot；重启后 `jbctl internal startup` 弹窗告知用户。`daemon_hook.m:56-67` 专门将 `com.apple.private.iowatchdog.user-access` 映射放行给 `com.apple.private.xpc.launchd.userspace-reboot` 权限检查。 |

---

## 3. 核心机制与底层原理

### 3.1 Carrier 两阶段同步握手与内核访问提前释放

#### 为什么不能复用 Post-Jailbreak 的“启动即放行”模式

对比 `RLXRestartUserspaceAction.m:42-56` 与 `RLXUserspaceRebootTask.m:69-264` 可见显著差异：
- Post-Jailbreak 场景下 App 进程不持有内核访问句柄，只需 `exec_cmd_suspended` 拉起 `jbctl reboot_userspace` 再 `SIGCONT` 即可。
- Stage 12 场景下，宿主进程仍持有 `RLXKernelAccess`（见 `RLXEngineRunContext.h:39-47` 注释：`The task queue handles ordinary run completion. The userspace-reboot stage calls this early while its carrier is still suspended.`）。若不通过两阶段握手把 `finalizeKernelAccessReturningStatus:` 夹在“carrier 已拉起并自检就绪”与“carrier 真正发起 `reboot3`”之间，就会陷入两难：
  1. 若先释放再 spawn，则 `jbctl` 执行前宿主已失去内核访问，且一旦失败无法在原上下文诊断；
  2. 若先发 `reboot3` 再等 `TaskQueue` 结束时释放，PID 1 触发的 userspace teardown 可能在 `TaskQueue` 走到收尾清理前强杀宿主 App。

#### 描述符隔离与失败自动中止设计

`rlx_begin_userspace_reboot_handoff()`（`RLXUserspaceRebootTask.m:69-142`）的细节非常严谨：
- **避让 FD 3**：`socketpair` 返回的描述符可能是任意空闲值（如 3、4），代码立即调用 `fcntl(descriptors[i], F_DUPFD_CLOEXEC, RLXUserspaceRebootWaitDescriptor + 1)` 强制迁移到 `>= 4` 并加上 `O_CLOEXEC`，再关闭原描述符。随后通过 `posix_spawn_file_actions_adddup2(&fileActions, childDescriptor, 3)` 精确映射子进程 FD 3，并关闭子进程中的 `childDescriptor` 与 `parentDescriptor`。这样既避免 `dup2` 覆盖源描述符，也杜绝父进程 socket 泄漏到子进程。
- **反 `SIGPIPE`**：对父子两端均设置 `SO_NOSIGPIPE`，确保任一端意外退出时对端仅收到 `EPIPE` 而非进程被信号终止。
- **零显式取消协议**：`jbctl_wait_for_parent()`（`wait_for_parent.c:36-41`）在写出 `ready=1` 后阻塞读 1 字节。只要父进程在 `finalizeKernelAccessReturningStatus:` 或任何前置阶段出错，调用 `rlx_cancel_userspace_reboot_handoff()` 直接 `close(parentDescriptor)` 而不写 `release=1`，子进程 `read()` 返回 `0`（EOF）并立即返回 `ECANCELED` 退出，从协议层保证绝不会“取消失败却意外触发重启”。

#### 与 `RLXEngineTaskQueue` 收尾阶段及 `EALREADY` 的衔接

`RLXEngineTaskQueue.m:79-144` 在所有任务循环退出（无论全部成功还是中途失败）后，都会统一调用 `errorByFinalizingKernelAccessForContext:error:`：
1. **Stage 12 正常路径**：`RLXUserspaceRebootTask` 调用 `finalizeKernelAccessReturningStatus:`（底层调用 `RLXKernelAccess -finalizeAccess`，执行 `kernel_access_deinit()` 并将 `_active` 置为 `NO`），随后调用 `[self.context discardKernelAccess]` 将 `context.kernelAccess` 置为 `nil`。当控制流回到 `RLXEngineTaskQueue` 时，`[context finalizeKernelAccessReturningStatus:&status]` 因 `self.kernelAccess == nil` 直接返回 `NO`，队列直接原样返回 `nil`，不做任何重复清理。
2. **`EALREADY` 幂等兜底路径**：`RLXKernelAccess -finalizeAccess`（`RLXKernelAccess.m:303-310`）在 `_active == NO` 时返回 `EALREADY`。无论是 `RLXUserspaceRebootTask`（第 239 行）还是 `RLXEngineTaskQueue`（第 97–105 行），都将 `status == EALREADY` 视为合法的“访问已处于非活跃状态”：
   - 在 Stage 12 中，允许 `status == EALREADY` 继续执行 `discardKernelAccess` 与 `rlx_release_userspace_reboot_handoff`，不会因内核访问早已被关闭而误拦重启；
   - 在 `RLXEngineTaskQueue` 中，若未调用 `discardKernelAccess` 但收到 `EALREADY`，队列记录 `"kernel access was already inactive at run end"` 日志，并直接返回原 `error`，不会往既有错误诊断里重复附加 `phase=kernel_access_finalize` / `cleanup_status=0` 字段。

### 3.2 Boomerang（回旋镖）跨 Userspace Reboot 持久化机制

#### 为什么 `launchd` 必须依赖 Boomerang

在 XNU 中，Userspace Reboot 通过 PID 1 对 `/sbin/launchd` 发起带 `POSIX_SPAWN_SETEXEC` 语义的 `posix_spawn` 实现。此次 `exec` 保留了 PID 1、XNU 内核态内存（含内核链表、trust cache、namecache）、进程 `environ` 以及 Mach 任务注册端口表（`task_set_special_port` / `mach_ports_register`），但会 **完全销毁并重建 PID 1 的用户态虚拟地址空间**。

这意味着两类核心运行时状态无法自动跨越 `exec`：
1. **结构化内核信息档案（`gSystemInfo`）**：由 `Vendor/Dopamine/BaseBin/libjailbreak/src/info_fields.h` 统一定义，分为四类来源：
   - `FOUND`：由 kernelcache/SPTM/TXM 静态分析发现的基址、常量、符号偏移与结构尺寸（如 `staticBase`、`T1SZ_BOOT`、`allproc`、`ptov_table`、`ppl_trust_cache_rt`、`sptm_args`、`txm_trustcache_root`、`nchashtbl` 等）。
   - `LIVE`：本次内核启动期动态解析的值（`slide`、`virtBase`、`physBase`、`physSize`、`cpuTTEP`、`sptmBase`、`txmBase`、`jbrand`）。
   - `FIXED`：按 XNU 版本在 `jbinfo_set_fixed_fields()` 中推导的固定结构体偏移。
   - `SETTING`：用户态运行时配置（`rootPath`、`markAppsAsDebugged`、`jetsamMultiplier`）。
   如 `info_fields.h:14-15` 所注释，**`FOUND` 与 `LIVE` 值在 userspace reboot 后无法再从零重新分析获取**，必须通过 `jbinfo_get_serialized()` 完整序列化为 XPC 字典经 Boomerang 转交，再由新 `launchd` 调用 `jbinfo_initialize_migrated_profile()` 校验并重建。
2. **用户态物理读写原语映射（`physrw` / `physrw_pte`）**：进程页表与映射窗口在 `exec` 后清零，必须由仍持有物理访问能力的进程（即 `boomerang`）通过 `JBS_ROOT_GET_PHYSRW` 为新 `launchd` 的新 `pmap` 重新安装物理访问窗口。

#### 双向交接状态机与 Mach 端口接力

`launchdhook/src/boomerang.c` 与 `boomerang/src/main.c` 共享同一套基于 `registeredPorts[2]` 与 `gBoomerangServer`（`libjailbreak/src/jbserver_boomerang.c`）的对称协议：

- **鉴权约束**：`gBoomerangDomain` 的权限回调 `boomerang_domain_allowed()` 校验 `(audit_token_to_pid(clientToken) == 1) || (getpid() == 1)`，保证通信双方必有一端为 PID 1。它仅暴露 3 个动作：`JBS_ROOT_GET_PHYSRW`、`JBS_ROOT_GET_SYSINFO` 与结束信号 `JBS_BOOMERANG_DONE`。
- **暂存阶段（旧 `launchd` → `boomerang`）**：
  1. `roothide_launchd___posix_spawn_prehook` 拦截 `path == "/sbin/launchd"`（`roothider.m:349-354`），强制向 `posix_spawnattr` 注入 `POSIX_SPAWN_START_SUSPENDED`。
  2. `__posix_spawn_hook` 检测到目标路径与当前可执行文件一致（`spawn_hook.c:97-136`），依次执行：
     - 置 `gInEarlyBoot = true`，防止后续拉起 `boomerang` 时进入常规 hook 引发死锁；
     - 在 iOS 19+ 上调用 `hookd_provider_teardown()` 停止并回收 `hookd`；
     - 调用 `boomerang_stash_primitives()`：创建带 `RECEIVE` + `SEND` 权限的临时 `serverPort` 并挂在主队列 `DISPATCH_SOURCE_TYPE_MACH_RECV` 上，通过 `posix_spawnattr_set_registered_ports_np` 存入 `registeredPorts[2]`，拉起 `<JBROOT>/basebin/boomerang`，随后在 `wait_for_boomerang()` 中等待 `boomerangDone` 信号量；若 `boomerang` 启动失败、提前退出或 60 秒内没有接管，以 `launchd_panic` 写明原因，而不是无限等待；
     - 收到 `JBS_BOOMERANG_DONE` 后释放临时端口，调用 `setenv("BOOMERANG_PID", ...)` 将 PID 存入 `environ`；
     - 强制卸载 `/System/Developer`（iOS 17+）或 `/Developer`（iOS 15–16），并在存在 `STAGED_JAILBREAK_UPDATE` 时完成 BaseBin 替换；
     - 调用 `__posix_spawn_orig_wrapper(pid, path, desc, argv, environ)` 完成 `exec`。此处**显式传入 `environ` 而非原始 `envp` 参数**，因为 `boomerang_stash_primitives` 内部调用了 `setenv`，可能触发 `environ` 数组重新分配，直接传旧 `envp` 会导致环境变量丢失或读到无效内存。
- **暂存进程驻留与 RootHide PID 1 补丁（`boomerang/src/main.c`）**：
  1. `boomerang` 调用 `setsid()` 脱离旧会话，避免在 userspace reboot 清理进程组时被提前终结。
  2. 分配自身的 `serverPort` 并挂载 `DISPATCH_SOURCE_TYPE_MACH_RECV` 事件源，从 `registeredPorts[2]` 读取旧 `launchd` 的端口并设为 `jbclient` 自定义目标端口。
  3. 凭借 `task_for_pid-allow` 与 `com.apple.system-task-ports` entitlement 调用 `task_for_pid(mach_task_self(), 1, &launchdTaskPort)`，并通过 `mach_ports_register(launchdTaskPort, {NULL, NULL, serverPort}, 3)` 把自身 `serverPort` **预埋进 PID 1 的 `registeredPorts[2]`**。
  4. 调用 `jbclient_initialize_kernel_access()` 拉取序列化 `gSystemInfo` 并获取物理读写能力，随后调用 `jbclient_boomerang_done()` 放行旧 `launchd` 执行 `exec`。
  5. **RootHide 专属补丁与恢复**（`boomerang/src/main.c:96-108`）：旧 `launchd` `exec` 成为新 `launchd` 后，因先前被强制附加了 `POSIX_SPAWN_START_SUSPENDED` 而停在入口点。`boomerang` 调用 `unrestrict(1, roothide_patch_proc, true)`：循环检查 `proc_paused(1)` 直到 PID 1 进入 `SSTOP`，等待 `100ms` 确保新 task IPC 与内核 `csflags` 初始化就绪，通过物理读写为 PID 1 加上 `CS_GET_TASK_ALLOW`（使 stock dyld 允许加载 `DYLD_INSERT_LIBRARIES`），再发 `SIGCONT` 唤醒 PID 1；随后在主队列启动 100 ms 定时器调用 `launchd_release_if_suspended()`（`boomerang/src/launchd_release.c`）：只要 PID 1 连续两次仍为 `SSTOP` 或其 task 的 `suspend_count != 0`，就重新打标志并补发 `SIGCONT` / `task_resume`，直到新 `launchd` 取回上下文、`boomerang` 退出。标志连续约 2 秒打不上时不带标志放行（越狱失效，但设备不会卡死）。最后进入 `dispatch_main()` 等待新 `launchd` 来取回上下文。
- **恢复阶段（`boomerang` → 新 `launchd`）**：
  1. 新 `launchd` 恢复执行，dyld 依据继承的 `DYLD_INSERT_LIBRARIES` 载入 `launchdhook.dylib`，执行构造函数 `launchdhook_initialize()`。
  2. 函数先经 `dladdr` 从自身 dylib 路径反推 `<JBROOT>` 填入 `gSystemInfo.jailbreakInfo.rootPath`，检测 `getenv("RELAXIN_INITIALIZED") != 0` 确认本次为 userspace reboot（`firstLoad = false`）。
  3. 调用 `boomerang_recover_primitives(false)`：从 `registeredPorts[2]` 取出 `boomerang` 的 `serverPort` 并立即写回 `MACH_PORT_NULL` 清理槽位；读取并清除 `BOOMERANG_PID`；调用 `jbclient_initialize_kernel_access_internal(false)` 取回完整 `gSystemInfo` 并重建物理访问；发送 `jbclient_boomerang_done()` 让 `boomerang` 取消事件源并 `exit(0)`；最后 `waitpid(boomerangPid, ...)` 回收僵尸进程。

#### PPL / SPTM / TXM 与无 kcall 约束下的传输策略适配

在无 kcall 架构下，所有 Boomerang 交接（无论是 Stage 08 的首次移交，还是 Stage 12 的跨 userspace reboot 移交）均纯靠物理页表修改与直接内存访问完成，并根据 SoC 与保护架构动态选择传输模式（`libjailbreak/src/main.c:38-63`、`physrw.c:19-43`、`physrw_pte.c:130-165`）：

| 维度 | Full PhysRW 映射模式（`singlePTE = false`） | Single-PTE 窗口模式（`singlePTE = true`） |
| :--- | :--- | :--- |
| **启用条件** | 非首载（`usePTETransport == false`）且 `physrw_full_handoff_enabled() == true`（仅 PPL 内核：A10–A14/M1，或 PPL 下 `RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW == 0`） | 首次活体注入（`firstLoad == true`）、任意 SPTM 内核（含 iOS 27+ 上的 A13/A14/M1），或 PPL A15+ 默认禁用全映射时强制启用 |
| **交接动作** | 服务端 `physrw_handoff(pid)` 通过 `pmap_map_in` 将整段 `[physBase, physBase + physSize)` 映射到目标进程 `PPLRW_USER_MAPPING_OFFSET` | 客户端先调 `physrw_pte_preseed()` 分配对齐的 32MB L2 区域并在末尾写入 `PRESEED_SENTINEL`；服务端 `physrw_pte_handoff()` 校验哨兵后在 L3 表槽 0/1 安装表页自身与 `pmap::sw_asid` 的用户态读写映射，返回 `swAsidPtr` |
| **PPL vs SPTM 差异** | 仅用于 PPL 架构；SPTM 架构由 `physrw_full_handoff_enabled()` 拒绝全映射，服务端返回 `ENOTSUP` | **PPL 模式**：按固定槽位分组循环复用，通过 `vm_protect` 保护页组触发 TLB 回收（常规 `ppl-65+63`，A12 因非 range-TLBI 使用 `ppl-a12-257+63`）；<br>**SPTM 模式**：`gUsesSPTMGenerations = true`，采用代际轮转且绝不复用单代内叶槽位，用完后清除手动项并释放末尾哨兵槽位让 XNU 回收整张 L3 表并广播 32MB range TLBI；初始化后必须调用 `physrw_pte_prepare_standby_generation()` 预备下一代 |

此外，`jbinfo_initialize_migrated_profile()`（`info_profile.c:309-333`）会在加载前逐一验证全部 `handedOver` 字段（即 `FOUND` 与 `LIVE` 来源字段）是否存在且类型为 `XPC_TYPE_UINT64`。若因 BaseBin 热更新导致 profile 不兼容（返回 `ENOTSUP`），`launchdhook_initialize()` 会直接调用 `abort_with_reason` 明确提示需要完整重越狱，避免携带残缺偏移继续启动。

### 3.3 跨 Userspace Reboot 的内核持久态、Trust Cache 与兼容性修补

由于 XNU 内核在整个 Stage 12 期间不重启，若干内核持久结构与系统组件需要专门的跨重启衔接处理：

1. **No-kcall Trust Cache 控制器重建**（`launchdhook/src/main.m:196-199`、`trustcache_runtime.c:150-169`、`trustcache_nokcall_owner.c:36-85`）
   - 内核中的动态/借用签名载体 trust cache 链表节点在 userspace reboot 后保持完整，已信任的 BaseBin 与 Bootstrap CDHash 依然有效，但 `launchd` 用户态的 `tcno_owner` 单例随着进程 `exec` 清零。
   - 新 `launchd` 恢复物理读写后调用 `trustcache_owner_start(false, launchd_reload_signed_source, NULL)`，重新解析内核 trust cache 链表并重建 `tcnc_controller`。
   - 关键区别在于 `firstLoad == false`：**不会**再次执行 `reload_signed_source`（`launchd_reload_boot_trustcache`），因为 `os.dmg.trustcache` 与 `app.dmg.trustcache` 的签名源重加载仅需在首载阶段完成一次，避免重复改写 `boot_os_tc_loaded` / `boot_app_tc_loaded` 标志位。

2. **内核 Namecache 留存与 SystemHook 代际发布**（`roothider.m:166-204`、`unsandbox2.m:97-118`、`systemhook_generation.h`）
   - XNU 的 VFS namecache 跨越 userspace reboot 保留。RootHide 通过操作内核 namecache 哈希桶（`nchashtbl`/`nchashmask`）将 `<JBROOT>/basebin/systemhook-*.dylib` 无挂载地别名为 `/usr/lib/systemhook-<jbrand>[-<gen>].dylib`。
   - 为避免对已存在的冲突路径重复篡改无锁 namecache 链表，`unsandbox2()` 在打开目标别名路径已存在时，先比对 `st_dev` 与 `st_ino`：仅当指向同一源 vnode 时直接复用，否则返回 `EEXIST`。
   - 配合该约束，`roothide_launchd_postinit(false)` 扫描 `<JBROOT>/basebin` 确定当前最新代际号 `latestGeneration`：
     - 若存在尚未改名的 `systemhook.dylib`（例如首次从首载态重启进入完整激活态，或 BaseBin 热更新解包了新版 dylib），当初始名 `systemhook-<jbrand>.dylib` 与 `/usr/lib` 对应位置均空闲且 `latestGeneration == 0` 时使用第 0 代文件名；否则通过 `systemhook_next_update_path()` 分配递增的新代际名 `systemhook-<jbrand>-<gen>.dylib` 并移入。
     - 随后执行 `unsandbox("/usr/lib", systemhookFilePath)` 并将 `/usr/lib/<filename>` 赋给全局 `gHookDylibPath`，此后所有非黑名单子进程在 `xpcproxy` 启动后均注入该路径。

3. **`jailbreakd` 与 `hookd`（iOS 19+）重建及服务接管**
   - **`hookd`（iOS 19+）**：旧 `launchd` 在重启前调用 `hookd_provider_teardown()` 终止 `hookd` 并销毁 `server_port`/`reply_port`；新 `launchd` 在 `launchdhook_initialize()` 中重新调用 `hookd_provider_init()`、将 `litehook_hook_memory` 指向 `litehook_hook_memory_hookd` 并安装 `mach_vm_protect` 修正 hook 与 `init_hookd_external_support()`。
   - **`jailbreakd`**：`roothide_launchd_postinit(false)` 调用 `initJailbreakd(false)`（`libjailbreak/src/roothider/jailbreakd.c:130-143`），重新分配 `gJailbreakdPort` 并注册到内核 `HOST_LAUNCHCTL_PORT` 以便客户端快速查找，随后拉起 `<JBROOT>/basebin/jailbreakd`（因 `firstLoad == false` 传入环境变量 `RESPAWN_REQUIRED=1`，`jailbreakd` 初始化完成后清除该变量并完成 check-in），同时通过 `set_jailbreakd_process()` 回收环境变量 `JAILBREAKD_PID` 记录的旧 `jailbreakd` 僵尸进程。
   - **BaseBin LaunchDaemons 与 `startup` 任务**：新 `launchd` 加载守护进程字典时，`daemon_hook.m:35-55` 将 `<JBROOT>/basebin/LaunchDaemons/*.plist` 动态并入 `LaunchDaemons` 字典与 `Paths` 数组，从而自动拉起 `com.aapl.relaxin.startup.plist`（执行 `jbctl internal startup`：`internal.m:336-370`）。该任务检查是否存在 `WATCHDOG_PANIC_MESSAGE` 需弹窗提醒，随后执行 `icli svc bootstrap <JBROOT>/Library/LaunchDaemons`、自动 `uicache`（除非存在 `/.disable_auto_uicache`）并修复包管理器网络权限。

4. **IOKit / IOSurface 与系统级兼容修补（含 `gIORegistryLastID` 代码实态核查）**
   - **源码实态核查**：经检索 RelaxinBase 全仓 `Vendor/Dopamine/BaseBin/launchdhook/src/` 与 `libjailbreak/src/`，当前代码库中 **不存在** 历史实现中的 `gIORegistryLastID` 符号或相关 IORegistry ID 缓存 hook。
   - 与 IOKit / IOSurface 及跨 userspace reboot 兼容性相关的实际实现如下：
     - **`fix_iosurface_connection()`**（`roothider.m:215-242`、`342-347`）：在首个可移除应用包（`isRemovableBundlePath`）由新 `launchd` 拉起时，通过 `dispatch_once` 解析 `IOSurface.framework` 内部符号 `__iosService` 与 `__iosConnect`，若旧连接非零则通过 `IOServiceOpen` 重建连接并关闭旧句柄，修复跨重启后的 IOSurface IOKit 连接状态。
     - **清理 NanoRegistry 易失偏好**（`launchdhook/src/main.m:154-167`）：因 userspace reboot 不改变内核 boot time，系统不会自动清理 `com.apple.NanoRegistry.NRRootCommander.volatile.plist` 与 `NRLaunchNotificationController.volatile.plist`，`launchdhook` 在检测到 `RELAXIN_INITIALIZED` 时主动删除二者，防止关联守护进程无法加载。
     - **屏蔽 `com.apple.mtmergeprops.plist`**（`daemon_hook.m:49-51`）：在 `LaunchDaemons` 字典中移除该项，避免触控固件在 userspace reboot 后重复下发导致部分屏幕触控失灵。
     - **卸载开发者磁盘镜像**：`jbserver.c:16` → `unmount_developer_disk_before_userspace_reboot()` 在收到带 `RB2_USERREBOOT` 标志的平台进程 XPC 消息时立即强制卸载 `/Developer`（兼容 iOS 15）；`spawn_hook.c:119-123` 在 `exec` 前再次按版本卸载 `/System/Developer`（iOS 17+）或 `/Developer`（iOS 15–16），防止 Xcode 调试会话在重启后失效。
     - **iOS 16+ `bind()` 端口 0 修正**（`roothider.m:119-160, 206-208`）：对临时端口 `0` 显式遍历 `IPPORT_HIFIRSTAUTO..IPPORT_HILASTAUTO`，避免重启后网络绑定异常。
     - **新 `LAUNCHD_UUID` 生成**（`launchdhook/src/main.m:241`）：每次 userspace reboot 生成新的 UUID 写入环境变量，供 `JBS_SYSTEMWIDE_GET_BOOT_UUID` 区分不同的用户态启动周期。

### 3.4 Boot Logo 全链路渲染与显示接管

Boot Logo 横跨 App 渲染、文件落盘与 PID 1 帧缓冲绘制三个环节：

1. **App 侧渲染与落盘**（`RLXBootLogoWriter.m`、`RLXBootLogoRenderer.m`）
   - 在 `RLXUserspaceRebootTask`（及 `RLXRestartUserspaceAction`）中，根据 `darkAppearance` 构造 `UITraitCollection` 加载 `BootLogoMark` 资产，并在主线程同步获取 `UIScreen.mainScreen.nativeBounds.size` 与 `nativeScale`。
   - 标志最大像素边长取 `round(128.0 * nativeScale)`，校验像素尺寸有限且大于 0 且无乘法溢出。
   - `RLXBootLogoRenderer` 创建 sRGB 32bpp `CGBitmapContext`（`kCGImageAlphaNoneSkipFirst`），按深/浅色填充纯黑（`0.0`）或纯白（`1.0`）背景，设置 `kCGInterpolationNone` 保留块状图形的锐利边缘并将标志居中绘制。
   - 通过 `ImageIO` 以 `public.jpeg-2000` 格式、质量 `1.0` 编码，先 `unlink` 旧文件再写入 `<JBROOT>/basebin/bootlogo.jp2`。

2. **PID 1 双阶段显示接管与防覆盖**（`launchdhook/src/main.m:48-117, 169-170`、`spawn_hook.c:41-72, 151-155`、`libjailbreak/src/display.m`）
   - **触发点 1（重启发起瞬间）**：`sysctlbyname_hook` 在系统执行 `sysctlbyname("kern.willuserspacereboot", ...)` 后调用 `draw_boot_logo(JBROOT_PATH("/basebin/bootlogo.jp2"), "reboot-request")`。
   - **触发点 2（新 `launchd` 早期启动）**：`launchdhook_initialize()` 检测到 `RELAXIN_INITIALIZED` 后立即调用 `draw_boot_logo(..., "early-boot")`，并设置 `gFreeBootLogoBeforeBackboardd = true`。
   - **防止 `backboardd` 抢占屏幕**：首载时 `init_spawn_hooks(true)` 通过 `cache_running_backboardd()` 缓存运行中的 `backboardd` PID（之后每次由 `xpcproxy` 拉起 `com.apple.backboardd` 时更新 `gBackboarddPID`）。`draw_boot_logo()` 在绘制前调用 `terminate_backboardd()` 发送 `SIGTERM`，防止 `backboardd` 退出时的系统菊花动画覆盖 Boot Logo。
   - **临时关闭 ASL 日志**：`exec_with_asl_disabled()` 暂时将 `OS_ALLOC_ONCE_KEY_LIBSYSTEM_PLATFORM_ASL` 结构体中的 `aslEnabled` 置为 `false`，避免 IOKit 在 `launchd` 极早期初始化阶段触发 ASL/os_log 提前建立导致后续日志子系统异常。
   - **帧缓冲创建与 DCP 缓存回退**：`drawctx_create()` 通过 `IOMobileFramebufferGetMainDisplay`（失败回退 Secondary）获取主显示句柄，创建 `ARGB`（`0x42475241`）格式的 `IOSurface`。首次默认以 `kIOMapWriteCombineCache` 创建并尝试一次 `drawctx_update()`（即 `IOMobileFramebufferSwapBegin` → `SwapSetLayer` → `SwapEnd`）；若内核/DCP 返回 `kIOReturnBadMedia`，自动以组合标志 `kIOMapWriteCombineCache | kIOMapInhibitCache | kIOMapWriteThruCache | kIOMapCopybackCache` 重试（适配 DCP 显示管线要求）。`drawctx_draw_image_path()` 解码 JP2 并按 `get_main_screen_rotation()` 旋转缩放后拷贝至 `IOSurface` 并提交 Swap。
   - **归还帧缓冲控制权**：当新 `launchd` 的 `__posix_spawn_hook` 拦截到 `xpcproxy com.apple.backboardd` 启动时，检测到 `gFreeBootLogoBeforeBackboardd == true`，立即调用 `free_boot_logo()` 释放 `gBootLogoDrawContext` 与其持有的 `IOSurface` 引用，确保新的 `backboardd` 顺利接管屏幕。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 `RLXUserspaceRebootTask` 失败阶段与诊断字段

所有由 `RLXUserspaceRebootTask` 返回的错误均由 `rlx_userspace_reboot_error()`（`RLXUserspaceRebootTask.m:44-56`）构造，统一使用：
- 错误域：`RLXEngineErrorDomain`
- 错误码：`RLXEngineErrorCodeUserspaceRebootFailed`
- 描述：`@"The userspace reboot could not be started."`
- 恢复建议：`@"Reboot the device before retrying the jailbreak."`
- 诊断内容（`RLXEngineDiagnosticKey`）：按序输出 `phase=<phase>\nstatus=<jbstatus_string(status)>`。

各失败点完整清单如下：

| 诊断 `phase` | 典型 `status` | 触发条件 | 资源清理与载体状态 |
| :--- | :--- | :--- | :--- |
| `boot_logo_asset` | `ENOENT` | `resourceBundle` 中缺少 `BootLogoMark` 图像资产 | 尚未拉起 `jbctl`；`context.kernelAccess` 仍有效（交由 `TaskQueue` 收尾释放） |
| `boot_logo_dimensions` | `EINVAL` | `UIScreen.mainScreen.nativeBounds` / `nativeScale` 非法或越界 | 同上 |
| `boot_logo_render` | `EIO` | `RLXBootLogoRenderer` 位图渲染或 JPEG 2000 编码失败 | 同上 |
| `boot_logo_path` | `ENOENT` | `JBROOT_PATH(@"/basebin/bootlogo.jp2")` 返回 `nil` | 同上 |
| `boot_logo_write` | POSIX `errno` / `EIO` | 写入 `<JBROOT>/basebin/bootlogo.jp2` 失败 | 同上 |
| `boot_logo_update` | `EIO` | `bootLogoError.userInfo[RLXBootLogoWriterFailurePhaseErrorKey]` 缺失时的默认回退 phase | 同上 |
| `reboot_path` | `ENOENT` | `JBROOT_PATH("/basebin/jbctl")` 返回 `NULL` | 尚未拉起 `jbctl` |
| `reboot_spawn` | `errno` / spawn 状态码 | `socketpair`、`fcntl`、`setsockopt`、`posix_spawn_file_actions_*` 或 `exec_cmd_roothide_spawn` 失败 | 立即关闭已打开的描述符；若已有 `pid > 0` 则调用 `rlx_discard_spawned_process()` 发送 `SIGKILL` 并 `waitpid` 回收 |
| `reboot_ready` | `EIO` / `errno` | `rlx_await_userspace_reboot_handoff()` 在读到 `ready=1` 前遭遇 EOF 或 I/O 错误（如 `jbctl` 崩溃、信任校验失败或 `setuid/setgid` 归一化失败） | 调用 `rlx_cancel_userspace_reboot_handoff()` 关闭 FD 并通过 `cmd_wait_for_exit()` 回收载体，把载体退出状态记录进 `failureReason` |
| `kernel_access_finalize` | `ENXIO` 或非 0 / 非 `EALREADY` | `context.kernelAccess == nil`（`ENXIO`），或 `[kernelAccess finalizeAccess]` 返回除 `0`/`EALREADY` 外的错误 | 调用 `rlx_cancel_userspace_reboot_handoff()` 关闭 FD，令等待中的 `jbctl` 读到 EOF 并以 `ECANCELED` 退出，阻止发起重启 |
| `reboot_release` | `EPIPE` / `EIO` / `errno` | 向 `handoffDescriptor` 写入 `release=1` 失败（通常说明载体在 `ready` 与 `release` 窗口期异常死亡） | 调用 `rlx_cancel_userspace_reboot_handoff()` 回收载体 |

> **与 Post-Jailbreak 路径的失败策略差异**：在 `RelaxinPostJailbreak/Actions/RLXRestartUserspaceAction.m:24-49` 中，Boot Logo 写入失败仅输出 `WARNING` 日志并继续执行 userspace reboot，其硬错误 phase 为外层的 `root_enter_*`/`unsandbox_enter`/`jailbreak_root` 及本层的 `userspace_reboot_path`、`userspace_reboot_spawn`、`userspace_reboot_resume`（其中 `SIGCONT` 失败时会 `SIGKILL` 并回收子进程）。

### 4.2 回滚语义、半激活态与 `RLXEngineTaskQueue` 收尾协同

1. **载体侧零泄漏、零误触**：只要在写入 `release=1` 之前发生任何错误，`rlx_cancel_userspace_reboot_handoff()` 会先关闭 `parentDescriptor` 再 `cmd_wait_for_exit()` 回收 `jbctl`。`jbctl_wait_for_parent()` 收到 EOF 后返回 `ECANCELED` 退出，绝对不会调用 `reboot3`。
2. **`TaskQueue` 兜底清理与 `kernel_state_may_be_dirty` 语义**：
   - 若 Stage 12 在 `boot_logo_*`、`reboot_path`、`reboot_spawn`、`reboot_ready` 任一阶段失败，此时 `context.kernelAccess` 尚未丢弃，`RLXEngineTaskQueue` 会在循环中断后调用 `errorByFinalizingKernelAccessForContext:error:` 兜底执行 `finalizeKernelAccessReturningStatus:`：
     - 兜底成功（`status == 0`）：在既有 `RLXEngineDiagnostic` 末尾追加 `phase=kernel_access_finalize` 与 `cleanup_status=0`，但**不会**篡改任何前置阶段可能写入的脏状态标记（仅 `KernelAccessUnavailable` / `PrivilegeEscalationFailed` 错误码会清零 `kernel_state_may_be_dirty`）。
     - 兜底失败：在既有诊断末尾追加 `phase=kernel_access_finalize`、`cleanup_status=<status>` 及 `kernel_state_may_be_dirty=true`，并将恢复建议改写为 `"Reboot the device before starting another jailbreak run."`。
   - 若 Stage 12 在 `reboot_release` 失败，因为前一步已成功 `finalizeAccess` 并调用 `discardKernelAccess`，`TaskQueue` 检查到 `context.kernelAccess == nil` 直接原样返回 `reboot_release` 错误。
3. **前置阶段不可回滚与防重入保护**：
   - 到达 Stage 12 时，Stage 07（BaseBin Trust Cache）、Stage 08（`launchdhook` 已驻留 PID 1）、Stage 09（`jailbreakd` 运行中）、Stage 11（Bootstrap 已部署）均已生效，Stage 12 失败不会对这些状态执行反向回滚，因此所有错误均要求**重启整机后再试**。
   - 同时，`launchdhook/src/roothider/roothider.m:356-364` 设置了硬性护栏：只要 PID 1 仍处于首载态（`gLaunchdHookFirstLoad == true`，即 Stage 12 未完成 userspace reboot），若 Relaxin App 进程退出后被重新启动，PID 1 会在 `roothide_launchd___posix_spawn_prehook` 中直接调用 `launchd_panic("reboot device due to jailbreak failure!")` 触发 `reboot_np(RB_QUICK | RB_PANIC, ...)`，强制整机重启以避免用户在不确定的半激活态中二次运行。
4. **Userspace Reboot 已提交后的 `launchd` 侧失败兜底**：
   - 一旦 `jbctl` 执行 `reboot3(RB2_USERREBOOT)`，控制权彻底移交 PID 1 与 `boomerang`。
   - 若 `boomerang` 自身在 `registeredPorts` 查找、`task_for_pid(1)`、`mach_ports_register`、原语交接中失败退出，旧 `launchd` 的 `wait_for_boomerang()` 会调用 `launchd_panic`；若新 `launchd` 的 `boomerang_recover_primitives(false)` 返回非零错误（含热更新不兼容 `ENOTSUP`），`launchdhook_initialize()` 会调用 `abort_with_reason`（宏定义为 `launchd_panic`，即 `reboot_np(RB_QUICK | RB_PANIC, ...)` 后接 `brk #0x1234`），由内核 panic 重启设备回到干净未越狱态。
   - 若 `trustcache_owner_start(false, ...)` 失败，则仅打错误日志继续初始化；但若 iOS 19+ 上 `hookd_provider_init()` 失败，同样立即触发 `launchd_panic`。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

> 注：在 `iphone-cli` 虚拟机中，App 进程的物理内存读写来自 `phyrw`（见 [Stage 04](04-kernel-access-acquisition.md) 第 5.1 节）；App 侧的 `finalizeKernelAccessReturningStatus:` 在 VM 环境中对应调用 `kernel_access_deinit()` 关闭 VM 访问源句柄，而跨 userspace reboot 的 `launchd` ↔ `boomerang` 原语交接则完全复用 BaseBin 的 `physrw` / `physrw_pte` 机制。

以下对照 `iphone-cli` 的真实实现，逐项分析 Stage 12 Userspace Reboot 在虚拟化 iPhone 环境中的实际行为与交互边界：

### 5.1 Hypervisor / VMM 生命周期边界：Userspace Reboot 不触发整机 Reset

- **源码实证**：
  - 在 `iphone-cli/Engine/devices_apple/boot/apple-iphone-machine.c` 中，所有模拟外设的重置回调均通过 `vmm_hv_vm_register_reset(...)` 注册（包括 `dcp_reset_cb`、`disp_v4_reset_cb`、`usb_bridge_reset_cb`、`nvme_reset_cb`、`aic_reset_cb`、`apple_iphone_sep_reset`、`apple_iphone_agx_reset` 及 `watchdog_reset` 等）。
  - 在 `iphone-cli/Engine/devices_apple/boot/apple-iphone-stop.c:588-615` 中，关机拦截器 `stop_ask()` 仅处理宿主信号/UI 关机、Guest 硬件级复位（`VMM_SHUTDOWN_GUEST_RESET`）和 Guest Panic（`VMM_SHUTDOWN_GUEST_PANIC`）。
- **对 Stage 12 的影响**：
  - `reboot3(RB2_USERREBOOT)` 是完全在 Guest XNU 与 PID 1 之间完成的用户态重建，**不会触发硬件复位信号或 `VMM_SHUTDOWN_GUEST_RESET`**。
  - 因此，整个 Stage 12 执行期间 VMM 进程不重启、虚拟物理内存持续有效、`serial.log` 连续记录、虚拟 PCI/MMIO/DART 外设状态保持在线。
  - 只有当 Stage 12 失败并触发 `launchd_panic`（`reboot_np(RB_QUICK | RB_PANIC)`）时，Guest 内核走 panic 路径触发虚拟 watchdog 复位（`apple-iphone-direct-boot.c:582-588` 与 `apple-wdt.h:46` 识别 `panb`/`pane` 标记），VMM 才会以 `VMM_EXIT_GUEST_PANICKED` 退出并保留崩溃日志（且 `apple-iphone-stop.c:597-600` 会明确禁止 panic 后静默重启掩盖崩溃）。

### 5.2 启动参数对 Userspace Reboot 与 Watchdog 的直接影响

- **源码实证**：`iphone-cli/Engine/devices_apple/boot/apple-iphone-direct-boot.c:47-66` 定义了常驻 Guest 内核启动参数：
  - `MACHINE_BOOT_ARGS` 包含 `ml-timeout-global-scale=64` 与 `wdt=-1`（禁用用户态 watchdog 因 `SpringBoard` 超过约 3 分钟未 check-in 触发 panic）。
  - `SYSTEM_BOOT_ARGS` 包含 `launchd_disable_all_timeouts=1`（注释明确说明：在已安装系统上取消 `launchd` 的应用扩展 5 秒检查超时，并**取消整次 shutdown/重启过程的全局超时上限**，仅保留单个服务超时）。
- **对 Stage 12 的影响**：
  - 在虚拟化环境中，全用户态终止与重建（叠加 `boomerang` 同步、`jailbreakd` 重建、`unsandbox2`、`startup` 引导与 `uicache`）耗时普遍长于真机；`launchd_disable_all_timeouts=1` 与 `wdt=-1` 从内核与 `launchd` 侧直接消除了大部分因虚拟化慢速 I/O 导致的假阳性超时 panic。
  - 同时需要注意：在 `wdt=-1` 下，真机上依赖 `IOWatchdog` 超时触发 `watchdoghook` 降级重启的机制默认处于静默状态；若调试卡死，需按 `apple-iphone-direct-boot.c:40-44` 注释通过 `--boot-args wdt=0` 启用内核锁/核间中断看门狗。

### 5.3 Guest Daemon（`iphone-cli-daemon`）与宿主机通信中断/恢复

- **源码实证**：
  - `iphone-cli/Guest/Sources/IPhoneCLIDaemon/main.swift:5-89` 显示 `iphone-cli-daemon` 由 `launchd` 从 `/System/Library/LaunchDaemons`（经 `iphone-cli patch --rootfs-daemon` 并入 `xpc/launchd.plist`）拉起，配置了 `KeepAlive`，默认监听 `127.0.0.1:1339`，供宿主机经 usbmux 连接。
  - `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Apps.swift:211-212` 与 `iphone-cli/Tests/RepoContractTests/test_guest_daemon_signature.py:39` 证实该 daemon 自身也签有 `com.apple.private.xpc.launchd.userspace-reboot` entitlement 并实现了 `system.reboot`（支持 `userspace: true`）。
  - `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI.swift:70-89` 为每次 daemon 进程启动生成唯一的 `GuestAPI.instance` UUID 并在 `GET /v1/health` 中连同 `pid` 一并返回（注释：`New each time the daemon starts, so a host can tell a restart from a dropped connection`）。
  - `iphone-cli/Sources/IPhoneHostGuest/GuestCommands.swift:93-97` 与 `iphone-cli/Engine/devices_apple/boot/apple-iphone-stop.c:172-177, 839-842` 表明：若请求发出后连接在回复前断开，`iphone-cli guest call` 返回退出码 `3`（`CALL_UNANSWERED`），宿主引擎将 `stop.answers` 置为 `false`，随后通过 `apple_iphone_look()` 周期性探测 `GET /v1/health` 恢复在线标记。
- **对 Stage 12 的影响**：
  - Userspace reboot 期间，旧 `launchd` 会终止 `iphone-cli-daemon`，导致所有活跃的宿主机 RPC、`/v1/events` WebSocket、`/v1/pty` 会话及端口转发短暂中断。
  - 新 `launchd` 启动完毕后会自动重新拉起 `iphone-cli-daemon`（产生新的 `pid` 与 `instance` UUID），并按 `main.swift:48-84` 顺序重新执行：
    1. `GuestAPI.startBootstrapServices()`（若启用 `regular` preset 且存在包环境则重新加载其服务并启动 `GuestAPI+RootHide.swift` 的目录监听）；
    2. `DaemonIdentity.settle()`；
    3. 重新绑定 `127.0.0.1:1339` 监听；
    4. `DaemonNetwork.start()`（向 `configd` 确认默认网络配置集存在）；
    5. `DaemonSettings.start()` 与 `DaemonTouchscreen.start()`（对需要虚拟触屏的机型重新通过 `IOHIDUserDeviceCreate` 注册虚拟触控设备，其 `SerialNumber` 取自新 `getpid()`）。

### 5.4 虚拟显示帧缓冲与 Boot Logo 链路实证

- **源码实证**：
  - **设备树发现**：`iphone-cli/Engine/devices_apple/boot/apple-direct-boot-tree.c:3099-3120`（`is_display`）表明 `IOMobileFramebuffer.framework` 通过统计设备树中的 `display-subsystem` / `ext-display-subsystem` 节点识别帧缓冲数量；隐藏未使用节点时必须一并移除 `device_type`，否则 `IOMobileFramebuffer` 会阻塞等待 30 秒。
  - **DCP 机型路径（如 t8110）**：`iphone-cli/Engine/devices_apple/boot/apple-iphone-machine.c:5647, 6802-6880` 默认启用虚拟 DCP（`opts->dcp = true`）。Guest 侧 `IOMobileFramebufferSwapBegin/SwapSetLayer/SwapEnd` 最终经 RTKit/AFK 发往 `apple-dcp-afk.c:1152` 注册的 `A408` (`swap_submit_dcp`) → `apple-dcp-vsync.c:1109` (`apple_dcp_a408_swap_submit`)，通过 `dart-disp0`（`apple_dcp_translate_disp_iova`）读取 Guest `IOSurface` 对应物理页并交由 `apple-dcp-scanout.c` / `display_surface.cpp` / `display_window.mm` 呈现在 macOS 窗口中。
  - **DisplayPipe v4 机型路径（如 t8030）**：`iphone-cli/Engine/devices_apple/display/apple-displaypipe-v4.c:1-120` 模拟 M3 共享内存、APT mailbox、PIODMA v1（经 `dart-disp0`）与 VFTG，直接 CPU 合成至 `VmmDisplaySurface`（BGRA8）。
- **对 Stage 12 的影响**：
  - `launchdhook` 的 `draw_boot_logo()` → `drawctx_create()` → `drawctx_draw_image_path()` 走的是标准 `IOMobileFramebuffer` + `IOSurface` 提交流程，在 `iphone-cli` 模拟的 DCP 与 DisplayPipe v4 两条显示管线上均存在对应的完整硬件/固件模拟接收端，且 `display.m` 对 `kIOReturnBadMedia` 的 DCP 缓存标志重试逻辑可直接兼容 DCP 机型要求。
  - 由于 userspace reboot 期间虚拟 DCP/DisplayPipe 不会收到 VM reset，当 `backboardd` 被 `terminate_backboardd()` 终止后，`launchd` 通过 `drawctx_update()` 提交的新 `IOSurface` 帧可直接接替显示扫描输出；待新 `backboardd` 启动前 `free_boot_logo()` 释放 `IOSurface` 后，新 `backboardd` 即可无缝接回窗口合成。

### 5.5 虚拟 USB / usbmux / 网络 / 触控转发影响

- **源码实证**：
  - `iphone-cli/Engine/devices_apple/soc/apple-iphone-usb-i2c.c:1239-1305`（`apple_iphone_usbhost_init`）与 `iphone-cli/Sources/IPhoneHostGuest/USBAttachment.swift:1-64` 展示虚拟 USB 控制器（`AppleDwc3State`）、NCM 网络设备（`AppleNcmState`）及 `<run>/usbmuxd.sock` / USB/IP 桥接均位于设备模拟层与 Guest 内核驱动层，仅在整机 reset 时重置。
  - `iphone-cli/Engine/devices_apple/soc/vphone-touch.c:24-60, 899` 实现的宿主窗口触控转发通过 `usbmux_sock` 连接 Guest 的 `1339` 端口，内置 `VPHONE_TOUCH_RETRY_US = 500000`（500ms）断线重试逻辑。
- **对 Stage 12 的影响**：
  - Userspace reboot 期间，底层 DWC3 USB 枚举、`usbip.txt` 挂载状态与 NCM 内核网卡不重置；但运行于 Guest 用户态的 `usbmuxd`、`lockdownd`、`configd`、`iphone-cli-daemon` 会随进程树重启，因此在重启窗口期内宿主机与 Guest 间的 usbmux 连接和触控转发会短暂断开，随后在 `iphone-cli-daemon` 重新监听 `127.0.0.1:1339` 后自动重连恢复（无需重新执行 `iphone-cli usb` 挂载）。

### 5.6 源码实证与待实测验证边界对照表

| 观察项 | 当前状态 | 依据与说明 |
| :--- | :--- | :--- |
| Userspace Reboot 不触发 VMM 整机 Reset、保留物理内存与虚拟外设状态 | **源码实证确认** | `apple-iphone-machine.c` 仅在 `vmm_hv_vm_register_reset` 绑定外设重置；`apple-iphone-stop.c` 仅拦截 `VMM_SHUTDOWN_GUEST_RESET` / `PANIC`。 |
| VM 默认关闭 `launchd` 全局超时与用户态 watchdog 超时 | **源码实证确认** | `apple-iphone-direct-boot.c` 注入 `launchd_disable_all_timeouts=1` 与 `wdt=-1`。 |
| `iphone-cli-daemon` 重启后重建监听、更新 `instance` UUID、恢复网络配置集与虚拟触屏 | **源码实证确认** | `main.swift`、`GuestAPI.swift`、`DaemonNetwork.swift`、`DaemonTouchscreen.swift`、`apple-iphone-stop.c` 均清晰定义了重启后恢复路径。 |
| `IOMobileFramebuffer` / `IOSurface` 具有 DCP (`A408`) 与 DisplayPipe v4 模拟接收端 | **源码实证确认** | `apple-dcp-vsync.c`、`apple-dcp-scanout.c`、`apple-displaypipe-v4.c`、`display_window.mm`。 |
| `launchdhook` 绘制的 `bootlogo.jp2` 在具体目标 iOS 版本的虚拟 DCP/DisplayPipe 窗口上的实际视觉呈现（含暗/浅色、iPad 旋转与 `kIOReturnBadMedia` 缓存模式命中情况） | **待实测验证** | 取决于具体 iOS 版本 `IOMobileFramebuffer` 提交的 `IOSurface` 格式/stride 与 `apple-dcp` `swap_layout` 匹配细节，需在对应 VM 镜像运行 Stage 12 实景截屏确认。 |
| `boomerang` + RootHide `unrestrict(1)` + `launchd_release_if_suspended()` 在各目标 iOS/SPTM/PPL VM 镜像上的端到端耗时与 `usbmux`/`vphone-touch` 断连恢复时延 | **待实测验证** | `unrestrict` 含 100ms 固定等待，不同 VM CPU 负载下 `launchd` 重建与 `jbctl internal startup` 耗时需实测记录。 |
| `iphone-cli` `regular` preset 注入机制与 RelaxinBase RootHide `launchdhook`/`systemhook` 并存行为 | **待实测验证** | `GuestAPI+Bootstrap.swift:162-165` 注释指出 `iphone-cli` 的 `regular` preset 自身带加载器，而 RelaxinBase 目标 VM 镜像若启用完整越狱需核实二者是否互斥或分属不同 preset。 |

---

## 6. 核心源码索引

### 6.1 RelaxinBase 仓库源码

| 仓库相对路径 | 关键行号 | 核心符号 / 职责说明 |
| :--- | :--- | :--- |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | `43-110` | `stages[]`：定义 `RLXEngineStageUserspaceReboot` 为 Jailbreak 分支第 12 步，映射至 `RLXUserspaceRebootTask` |
| `RelaxinEngine/Engine/RLXEngineTaskUpdate.h` | `17-32` | 声明 `RLXEngineStageUserspaceReboot` 枚举 |
| `RelaxinEngine/Engine/RLXEngine.h` | `35, 50` | 声明 `RLXEngineManifestBootLogoDarkAppearanceKey` 与 `RLXEngineErrorCodeUserspaceRebootFailed` |
| `RelaxinEngine/Stages/Runtime/RLXUserspaceRebootTask.m` | `44-263` | Stage 12 完整实现：Boot Logo 写入、`socketpair`/FD 3 两阶段握手（`rlx_begin/await/release/cancel_userspace_reboot_handoff`）、提前释放与丢弃 `RLXKernelAccess` |
| `RelaxinEngine/Engine/RLXEngineRunContext.h` / `.m` | `.h:39-49`, `.m:25-39` | `finalizeKernelAccessReturningStatus:` 与 `discardKernelAccess` |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | `79-165` | `errorByFinalizingKernelAccessForContext:error:`：队列收尾兜底释放及 `EALREADY` / `kernel_state_may_be_dirty` 诊断处理 |
| `RelaxinEngine/KernelAccess/Access/RLXKernelAccess.m` | `292-293` | `-finalizeAccess`：调用 `kernel_access_deinit()` 置 `_active = NO`，已关闭时返回 `EALREADY` |
| `RelaxinPostJailbreak/BootLogo/RLXBootLogoWriter.m` | `47-129` | `+writeBootLogoForDarkAppearance:resourceBundle:`：读取主屏原生分辨率/缩放、调用渲染器并写入 `<JBROOT>/basebin/bootlogo.jp2` |
| `RelaxinPostJailbreak/BootLogo/RLXBootLogoRenderer.m` | `25-129` | `+jpeg2000DataWithMark:...`、`+renderBootLogoWithMark:...`、`+encodeJPEG2000:` |
| `RelaxinPostJailbreak/Actions/RLXRestartUserspaceAction.m` | `19-52` | `RLXPostJailbreakRestartUserspace`：已越狱态手动重启入口（Boot Logo 非致命、`exec_cmd_suspended` + `SIGCONT`） |
| `Relaxin/Interface/Home/HomeViewController+Actions.swift` | `22-27, 60-66` | App 侧经 `JailbreakConfiguration.manifest(…)` 写入 `bootLogoDarkAppearance` manifest 键并启动引擎会话 |
| `Vendor/Dopamine/BaseBin/jbctl/src/main.m` | `40-41, 227-244, 357-359` | root 权限归一化、调用 `jbctl_wait_for_parent`、`reboot_userspace` 执行 `reboot3(RB2_USERREBOOT)` |
| `Vendor/Dopamine/BaseBin/jbctl/src/wait_for_parent.c` | `10-43` | `jbctl_wait_for_parent`：`--waitfor <fd>` 发送 `ready=1`、阻塞等待 `release=1`、遇 EOF 返回 `ECANCELED` |
| `Vendor/Dopamine/BaseBin/jbctl/src/internal.m` | `296-370` | `launchd_stash_port`（Stage 08 对比）与 `startup`（userspace reboot 后由 LaunchDaemon 触发的启动收尾） |
| `Vendor/Dopamine/BaseBin/boomerang/src/main.c` | `8-115` | Boomerang 独立进程：`setsid()`、双向 `registeredPorts[2]` 接力、原语暂存/交还、`unrestrict(1, roothide_patch_proc, true)` 与恢复新 `launchd` 的定时器 |
| `Vendor/Dopamine/BaseBin/boomerang/src/launchd_release.c` | 全文件 | `launchd_release_if_suspended()`：新 `launchd` 仍挂起时重新打标志并恢复；测试见 `DevKit/Helpers/check-launchd-release.c` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/boomerang.c` | `11-96` | `boomerang_stash_primitives()` 与 `boomerang_recover_primitives(bool firstRetrieval)` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/main.m` | `48-246` | `draw_boot_logo`、`exec_with_asl_disabled`、`sysctlbyname_hook("kern.willuserspacereboot")`、`launchdhook_initialize()` 跨重启检测与恢复总控 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/spawn_hook.c` | `41-176` | `terminate_backboardd`、`__posix_spawn_hook` 拦截 PID 1 自举重启（`gInEarlyBoot`、`hookd_provider_teardown`、`boomerang_stash_primitives`、卸载 `/System/Developer`、热更新、`environ` 传递）及 `free_boot_logo` 时机 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/roothider/roothider.m` | `150-242, 342-442` | `roothide_launchd_postinit`（SystemHook 代际发布、`new_bind`、`initJailbreakd`）、`fix_iosurface_connection()`、`roothide_launchd___posix_spawn_prehook`（对 `/sbin/launchd` 加 `POSIX_SPAWN_START_SUSPENDED` 与首载防重入保护） |
| `Vendor/Dopamine/BaseBin/launchdhook/src/daemon_hook.m` | `32-76` | 注入 `<JBROOT>/basebin/LaunchDaemons`、移除 `com.apple.mtmergeprops.plist`、为 `watchdogd` 映射 userspace-reboot 权限 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/hookd_provider.c` | `176-204` | iOS 19+ `hookd_provider_init()` 与 `hookd_provider_teardown()` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/update.m` | `44-145` | `jbupdate_stage_basebin`、`jbupdate_basebin`、`jbupdate_finalize_stage2` 跨 userspace reboot 热更新流程 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/signed_trustcache_restore.c` | `258-279` | `launchd_reload_boot_trustcache`（首载期重载，userspace reboot 后跳过） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbserver_boomerang.c` | `15-104` | `gBoomerangServer` / `gBoomerangDomain`：`boomerang_get_physrw`、`boomerang_get_sysinfo`、`JBS_BOOMERANG_DONE` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/main.c` | `13-73` | `jbclient_initialize_kernel_access_internal()`：profile 迁移校验与 Full/Single-PTE 传输初始化 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info_profile.c` & `info_fields.h` | `info_profile.c:285-333` | `jbinfo_get_serialized()` 与 `jbinfo_initialize_migrated_profile()` 定义跨 userspace reboot 移交的全部 `FOUND`/`LIVE` 字段 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/physrw.c` & `physrw_pte.c` | `physrw.c:41-43, 216-278`; `physrw_pte.c:130-165, 916-1128` | `physrw_full_handoff_enabled()`、Full PhysRW 交接及 PPL/SPTM Single-PTE 窗口预置与代际交接 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/display.m` | `35-190, 480-505` | `drawctx_create()`（含 `kIOReturnBadMedia` DCP 标志回退）、`drawctx_draw_image_path()`、`drawctx_update()` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_runtime.c` & `trustcache_nokcall_owner.c` | `runtime.c:150-169`; `owner.c:36-85` | `trustcache_owner_start()` 与 `tcno_start()` 在 `firstLoad == false` 时重建 no-kcall trust cache 控制器 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/unsandbox2.m` | `76-118` | 跨 userspace reboot 内核 namecache 别名安全复用（`st_dev`/`st_ino` 一致性校验） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m` | `132-167, 558-671` | `unrestrict()`、`roothide_patch_proc()`、`exec_cmd_roothide_spawn()`、`unmount_developer_disk_before_userspace_reboot()` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/jailbreakd.c` | `64-143` | `set_jailbreakd_process()`、`spawn_jailbreakd()`（传 `RESPAWN_REQUIRED=1`）、`initJailbreakd()` |
| `Vendor/Dopamine/BaseBin/jailbreakd/src/main.m` | `21-81` | 重启后 `jailbreakd` 通过 `registeredPorts[2]` 恢复内核访问、清除 `RESPAWN_REQUIRED` 并完成 check-in |
| `Vendor/Dopamine/BaseBin/watchdoghook/src/main.m` & `launchdhook/src/jbserver/jbdomain_watchdog.c` | 全文 | Userspace panic 拦截转安全模式 `reboot3(RB2_USERREBOOT)` |
| `Vendor/Dopamine/BaseBin/_external/basebin/LaunchDaemons/com.aapl.relaxin.startup.plist` | `1-28` | 重启后由 `launchd` 自动拉起的 `jbctl internal startup` 守护描述 |

### 6.2 `iphone-cli` 参考仓库实证源码

| 仓库相对路径 | 关键行号 | 实证要点 |
| :--- | :--- | :--- |
| `iphone-cli/Engine/devices_apple/boot/apple-iphone-stop.c` | `1-44, 408-430, 588-735, 839-842, 1068-1275` | 宿主关机拦截器、仅对硬件 reset/panic 生效、`CALL_UNANSWERED (3)` 容错与 `apple_iphone_look()` 健康重探 |
| `iphone-cli/Engine/devices_apple/boot/apple-iphone-direct-boot.c` | `18-67, 582-588, 833, 910` | `MACHINE_BOOT_ARGS`（`wdt=-1`、`ml-timeout-global-scale=64`）与 `SYSTEM_BOOT_ARGS`（`launchd_disable_all_timeouts=1`） |
| `iphone-cli/Engine/devices_apple/boot/apple-iphone-machine.c` | `5433-5497, 6802-7455` | 各虚拟外设 reset 回调绑定在 VM 级 reset，不因 Guest userspace reboot 重置 |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-tree.c` | `3099-3128` | `IOMobileFramebuffer` 基于设备树 `display-subsystem` / `ext-display-subsystem` 的帧缓冲发现约束 |
| `iphone-cli/Engine/devices_apple/display/apple-dcp-vsync.c` & `apple-dcp-scanout.c` | `vsync.c:1109-1200`; `scanout.c:60-160` | 虚拟 DCP `A408` (`swap_submit_dcp`) 接收 Guest `IOSurface` 经 `dart-disp0` 扫描输出 |
| `iphone-cli/Engine/devices_apple/display/apple-displaypipe-v4.c` | `1-120` | t8030 DisplayPipe v4 经 PIODMA + `VmmDisplaySurface` 合成输出 |
| `iphone-cli/Engine/display/display_window.mm` & `display_surface.cpp` | `display_window.mm:1-180` | macOS AppKit / CoreAnimation 虚拟显示窗口与帧缓冲呈现 |
| `iphone-cli/Engine/devices_apple/soc/apple-iphone-usb-i2c.c` & `vphone-touch.c` | `usb-i2c.c:1239-1305`; `vphone-touch.c:24-60, 899` | 虚拟 DWC3/NCM/USB-IP 桥接独立于 Guest 用户态；触控转发内置 500ms 断线重连 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/main.swift` | `1-89` | `iphone-cli-daemon` 由 `launchd` 以 `KeepAlive` 拉起监听 `127.0.0.1:1339`，重启后依次恢复 Bootstrap 服务、网络配置集与虚拟触屏 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI.swift` & `GuestAPI+Apps.swift` | `GuestAPI.swift:70-106`; `GuestAPI+Apps.swift:206-218` | 每次重启生成新 `instance` UUID；实现 `system.reboot`（支持 `userspace` 标志） |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/DaemonNetwork.swift` & `DaemonTouchscreen.swift` | 全文 | 重启后 `configd` 默认网络集守护与 `IOHIDUserDeviceCreate` 虚拟触屏重建 |
| `iphone-cli/Sources/IPhoneHostGuest/GuestClient.swift` & `GuestCommands.swift` | `GuestClient.swift:1-160`; `GuestCommands.swift:93-97` | 宿主机 usbmux/TCP 短连接客户端与断连退出码 `3` 协议 |
| `iphone-cli/Tests/RepoContractTests/test_guest_daemon_signature.py` | `16-49` | 验证 `iphone-cli-daemon` 签有 `com.apple.private.xpc.launchd.userspace-reboot` 等 entitlement |
