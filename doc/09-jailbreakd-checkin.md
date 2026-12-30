# Stage 09：`jailbreakd` 报到握手（`RLXEngineStageJailbreakdCheckin`）

## 阶段定位与元信息

| 属性 | 说明 |
| --- | --- |
| 阶段序号 | 第 9 步（Jailbreak 分支共 12 个阶段中的第 9 步；前序为 Stage 08 `RLXEngineStageLaunchdHandoff`，后继为 Stage 10 `RLXEngineStageSystemHookActivation`） |
| 阶段枚举 | `RLXEngineStageJailbreakdCheckin`（`RelaxinEngine/Engine/RLXEngineTaskUpdate.h:28`；注意枚举声明顺序与 `kStageTable` 实际执行顺序刻意解耦） |
| Task 名称 | `"jailbreakd check-in"`（`RelaxinEngine/Engine/RLXEngineTask.m:41-42`） |
| Task 类 | `RLXJailbreakdCheckinTask`（`RelaxinEngine/Stages/Runtime/RLXJailbreakdCheckinTask.h/.m`） |
| 所属分支 | 仅 `RLXEngineStageBranchJailbreak`（`RelaxinEngine/Engine/RLXEngineStageRegistry.m:56`；Removal 分支不执行本阶段） |
| 依赖输入 | 1. Stage 07 已将 `<JBROOT>/basebin/jailbreakd` 等 BaseBin 成员的随机化 CDHash 发布到运行时 trust cache<br>2. Stage 08 已将 `launchdhook.dylib` 注入 PID 1（`launchd`）并完成 Boomerang 交接，PID 1 已安装 `xpc_receive_mach_msg_hook`、`roothide_launchd___posix_spawn_prehook` 等全部钩子<br>3. PID 1 已在 `roothide_launchd_postinit(true)` 末尾通过 `initJailbreakd(true)` 创建预分配端口 `gJailbreakdPort`（并注册至 `HOST_LAUNCHCTL_PORT`），异步 `posix_spawn` 启动 `<JBROOT>/basebin/jailbreakd` 且将专属引导端口置于子进程 `registeredPorts[2]`<br>4. 当前进程可通过 `jbclient_mach_get_launchd_port()` 获取 PID 1 的 bootstrap 端口并发起同步 XPC 请求 |
| 产出输出 | 1. **跨进程就绪屏障（Readiness Barrier）**：确认 PID 1 中 `jbdomain_roothide.c` 的原子状态位 `jailbreakdCheckedIn` 已跃迁为 `true`<br>2. **隐含服务就绪保证**：证明 `jailbreakd` 已完成崩溃捕获初始化、Jetsam 软水位配置、引导端口提取与清理、内核读写上下文继承（VM 场景底层能力由 VM 直接提供，接入细节略）、`RLX_P_MEMSTAT_SKIP` 免杀标记，以及通过 `JBS_ROOTHIDE_JAILBREAKD_CHECKIN` 接管 `gJailbreakdPort` 的接收权（`MACH_PORT_RIGHT_RECEIVE`）<br>3. **放行后续执行**：保证 Stage 10 开启 `exec_set_patch(true)` 后，面向 `jailbreakd` 的 `JBD_MSG_*` 协议请求可被稳定消费<br>4. 不修改 `RLXEngineRunContext` 属性，成功即返回 `nil` |
| 错误码 | `RLXEngineErrorCodeJailbreakdCheckinFailed`（域 `RLXEngineErrorDomain`，`RelaxinEngine/Engine/RLXEngine.h:47`） |
| 核心源码 | `RelaxinEngine/Stages/Runtime/RLXJailbreakdCheckinTask.h/.m`<br>`Vendor/Dopamine/BaseBin/jailbreakd/src/main.m`、`server.m`、`txm_exec_trust.h/.m`<br>`Vendor/Dopamine/BaseBin/jailbreakd/entitlements.plist`<br>`Vendor/Dopamine/BaseBin/launchdhook/src/main.m`、`xpc_hook.c`、`spawn_hook.c`、`roothider/roothider.m`<br>`Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbserver_global.c`、`jbdomain_roothide.c`、`jbdomain_systemwide.c`、`jbdomain_platform.c`、`jbdomain_root.c`、`jbdomain_watchdog.c`、`jbserver_mach.c`<br>`Vendor/Dopamine/BaseBin/libjailbreak/src/jbserver.h/.c`、`jbserver_domains.h`、`jbclient_xpc.h/.c`、`jbclient_mach.h/.c`、`jbclient_roothide.c`、`stock_fixes.h/.c`、`main.c`、`roothider/jailbreakd.h/.c`、`roothider/exec_patch.m`、`roothider/exec_trace.m`、`roothider/common.m` |

---

## 1. 阶段职责与设计目标

Stage 09（`RLXEngineStageJailbreakdCheckin`）在代码体积上看似只是一个轻量级轮询 Task（`RLXJailbreakdCheckinTask.m` 共 78 行），但从整体运行时架构视角看，它是**将 PID 1（`launchd`）控制面与独立守护进程 `jailbreakd` 服务面正式汇合的关键同步点**。

在进入本阶段之前，Stage 08（`RLXLaunchdHandoffTask`）已经把 `launchdhook.dylib` 注入到运行中的 PID 1，并在 PID 1 内部拉起了 `jailbreakd`；在离开本阶段之后，Stage 10（`RLXSystemHookActivationTask`）会立刻执行 `exec_set_patch(true)`，使后续由引擎派生的子进程（含 Stage 11 的 Bootstrap 定型命令与 Stage 12 的 Userspace Reboot 过渡工具）依赖 `jailbreakd` 执行 `CS_GET_TASK_ALLOW` 进程准备。因此，Stage 09 承担四项核心架构职责：

1. **解耦注入期死锁，将异步启动收束为同步屏障**：`Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/jailbreakd.c:121` 明确指出，PID 1 在 `spawn_jailbreakd()` 中**绝对不能**同步等待 `jailbreakd` 初始化完成，因为 `opainject` 注入动态库期间会挂起 PID 1 的其他线程。若 `launchdhook` 构造函数在 PID 1 内部阻塞等待 `jailbreakd` 发来 Check-in XPC，而处理该 XPC 的 `launchd` 线程正处于挂起状态，就会直接死锁。将等待逻辑外置为 Stage 09，保证了 `opainject` 先行退出并恢复 PID 1 全部调度线程，再由 RelaxinEngine 确认 `jailbreakd` 真正接管服务端口。
2. **完成“PID 1 轻量总控 + `jailbreakd` 重型守护”的双进程职责切分**：`launchd` 是全系统根进程，所有受沙盒限制的进程默认只能联系它，因此由 `launchdhook` 承接全局 5 域 `jbserver`、快速 Mach 通道以及 trust cache 所有权；而需要 `kqueue(EVFILT_PROC)` 事件循环、`ptrace(PT_ATTACHEXC)` 进程追踪、Mach 异常端口接管、Fat Mach-O 签名解析与 TXM trust lease 状态机的重型操作则下沉给独立的 `jailbreakd` 进程，避免阻塞或拖垮 PID 1。
3. **验证预分配 Mach 端口的接收权移交闭环**：PID 1 在派生 `jailbreakd` 之前就预先分配了 `gJailbreakdPort` 并发布到 `HOST_LAUNCHCTL_PORT`，但此时接收权仍在 PID 1 手中。只有当 `jailbreakd` 启动、初始化内核读写并主动发起 `JBS_ROOTHIDE_JAILBREAKD_CHECKIN` 取走 `MACH_PORT_RIGHT_RECEIVE` 后，该端口才真正拥有消费者。Stage 09 轮询的 `jailbreakdCheckedIn` 标志正是这一所有权交接完成的权威信号。
4. **为失败排障提供显式时序边界与错误码**：通过有界轮询（100 次 × 100 ms）与状态变化去重日志，区分「PID 1 通信不可达」与「PID 1 正常但 `jailbreakd` 启动/初始化超时（`ETIMEDOUT`）」两类根因，避免流程无声挂死在 Stage 10 的首次 `jbdSpawnPatchChild` 调用上。

---

## 2. 端到端执行流程

Stage 09 涉及三个并发执行实体的时序协作：**PID 1（`launchdhook`）**、**`jailbreakd` 守护进程**与 **RelaxinEngine 宿主进程（`RLXJailbreakdCheckinTask`）**。其完整交互时序如下：

```mermaid
sequenceDiagram
    participant Engine as "RelaxinEngine (Stage 08 -> 09)"
    participant Launchd as "launchd / PID 1 (launchdhook)"
    participant JBD as "jailbreakd"

    Note over Engine,Launchd: "Stage 08 尾声: opainject 注入 launchdhook.dylib 并完成 Boomerang 同步"
    Launchd->>Launchd: "init_xpc_hooks / init_daemon_hooks / init_spawn_hooks / init_ipc_hooks / init_jetsam_hook"
    Launchd->>Launchd: "roothide_launchd_postinit(firstLoad=true) -> initJailbreakd(true)"
    Launchd->>Launchd: "register_server_port(): 分配 gJailbreakdPort 并写入 HOST_LAUNCHCTL_PORT"
    Launchd->>Launchd: "spawn_jailbreakd(): 创建 bootstrapPort 与 MACH_RECV 源"
    Launchd->>JBD: "posix_spawn(/basebin/jailbreakd, registeredPorts[2]=bootstrapPort)"
    Launchd-->>Engine: "Boomerang DONE; opainject 退出并恢复 PID 1 全部线程"

    par "jailbreakd 异步自举与 Check-in"
        JBD->>JBD: "crashreporter_start() + set_jetsam_limit(50MB, high-water)"
        JBD->>JBD: "mach_ports_lookup(self) 取 registeredPorts[2] 并清零写回"
        JBD->>JBD: "jbclient_xpc_set_custom_port(bootstrapPort)"
        JBD->>Launchd: "XPC(JBS_DOMAIN_ROOT): JBS_ROOT_GET_SYSINFO + JBS_ROOT_GET_PHYSRW"
        Launchd-->>JBD: "返回迁移 sysinfo 与内核访问通道"
        JBD->>JBD: "proc_set_memorystatus_skip(getpid()) 置 RLX_P_MEMSTAT_SKIP"
        JBD->>Launchd: "XPC(JBS_DOMAIN_ROOTHIDE): JBS_ROOTHIDE_JAILBREAKD_CHECKIN"
        Launchd->>Launchd: "校验 euid==0; xpc_mach_recv_create(gJailbreakdPort)"
        Launchd->>Launchd: "atomic_store(jailbreakdCheckedIn = true, release)"
        Launchd-->>JBD: "reply(result=0, port=MACH_PORT_RIGHT_RECEIVE)"
        JBD->>JBD: "xpc_mach_recv_extract_right -> dispatch_source(MACH_RECV) -> dispatch_main()"
    and "RelaxinEngine Stage 09 轮询等待"
        loop "attempt = 1 .. 100 (间隔 100 ms)"
            Engine->>Launchd: "jbserver_xpc_send_dict_fresh(JBS_DOMAIN_ROOTHIDE, JBS_ROOTHIDE_JAILBREAKD_CHECKIN_STATUS)"
            Launchd->>Launchd: "atomic_load(jailbreakdCheckedIn, acquire)"
            Launchd-->>Engine: "reply(result=0, checked-in=false/true)"
            alt "status == 0 && checkedIn == true"
                Engine->>Engine: "日志记录 attempt 并返回 nil (进入 Stage 10)"
            else "未就绪且 attempt < 100"
                Engine->>Engine: "usleep(100000)"
            end
        end
    end
```

### 2.1 前序衔接：PID 1 侧的端口预分配与非阻塞拉起

在 Stage 08 注入 `launchdhook.dylib` 后，构造函数 `launchdhook_initialize()`（`Vendor/Dopamine/BaseBin/launchdhook/src/main.m:121-246`）按以下顺序为 Stage 09 铺设前置条件：

1. **前置标志清理与路径推导**：调用 `roothide_launchd_preinit()` 暂关 `exec_set_patch(false)`，借助 `dladdr` 解析当前动态库路径以填充 `gSystemInfo.jailbreakInfo.rootPath`。
2. **首次加载 vs Userspace Reboot 判定**：检查环境变量 `RELAXIN_INITIALIZED`。Stage 08 首次注入活跃 `launchd` 时该变量不存在，因此 `firstLoad = true`、`gInEarlyBoot = false`；而在 Stage 12 Userspace Reboot 之后重新执行的 `launchd` 中该变量为 `"1"`，进入 `firstLoad = false` 分支。
3. **完成 Boomerang 同步与核心 Hook 装载**：经 `boomerang_recover_primitives(firstLoad)` 从宿主（或 `boomerang` 过渡进程）继承系统信息与内核读写能力，启动 `trustcache_owner_start`，解除 PID 1 代码签名页校验（`cs_allow_invalid`），在 iOS 19.0+ 初始化 `hookd_provider_init()`，随后依次装载 `init_xpc_hooks()`、`init_daemon_hooks()`、`init_spawn_hooks(firstLoad)`、`init_ipc_hooks()`、`init_jetsam_hook()` 与 `sysctlbyname` 钩子。
4. **RootHide 后初始化与 `initJailbreakd()`**（`Vendor/Dopamine/BaseBin/launchdhook/src/roothider/roothider.m:157-206`）：
   - `gLaunchdHookFirstLoad = firstLoad`、`exec_set_patch(true)`；
   - 当 `firstLoad == true` 时将 `gHookDylibPath` 置为空串 `""`（延迟全系统 SystemHook 注入至 Userspace Reboot 之后）；当 `firstLoad == false` 时将 `<JBROOT>/basebin/systemhook.dylib` 迁移为带 `jbrand` 与递增代号的唯一文件名并经 `unsandbox("/usr/lib", ...)` 发布；
   - 最终执行 `assert(initJailbreakd(firstLoad) == 0)`。
5. **预分配与派生流程**（`Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/jailbreakd.c:28-143`）：
   - `register_server_port()`：断言 `getpid() == 1`，释放旧端口（如有），在 PID 1 分配 `gJailbreakdPort`（同时拥有 `MACH_PORT_RIGHT_RECEIVE` 和 `MACH_MSG_TYPE_MAKE_SEND`），并调用 `host_set_special_port(mach_host_self(), HOST_LAUNCHCTL_PORT, gJailbreakdPort)` 注册全局快捷入口。
   - `spawn_jailbreakd()`：通过 `dispatch_once` 创建 PID 1 专用引导端口 `bootstrapPort`（Receive + Send 权），并在全局并发队列挂载 `DISPATCH_SOURCE_TYPE_MACH_RECV` 事件源；随后构造 `posix_spawnattr_t`，通过 `posix_spawnattr_set_registered_ports_np` 将 `bootstrapPort` 放入子进程 `registeredPorts[2]`，直接 `posix_spawn("<JBROOT>/basebin/jailbreakd")`。
   - **启动参数与环境变量差异**：`argv` 固定为 `{"jailbreakd", NULL}`；`envp` 在首次注入（`gFirstLoad == true`）时为 `NULL`，在 Userspace Reboot 后（`gFirstLoad == false`）时传入 `{"RESPAWN_REQUIRED=1", NULL}`。
   - **注入拦截豁免**：`roothide_launchd___posix_spawn_prehook`（`roothider.m:354-356`）识别到路径以 `/basebin/jailbreakd` 或 `/basebin/hookd` 结尾时，直接绕过 SystemHook 注入与 `jbdSpawnPrepare`，调用 `__posix_spawn_orig_wrapper`（后者调用前会暂停 PID 1 的 crash reporter 防止异常端口被子进程继承），避免 `launchd` 在拉起 `jailbreakd` 时自锁。
   - **进程记录与僵尸回收**：`set_jailbreakd_process(pid)` 读取旧的 `JAILBREAKD_PID` 环境变量执行 `waitpid` 回收旧进程残余，再将新 PID 写入 `setenv("JAILBREAKD_PID", ...)`。

### 2.2 `jailbreakd` 守护进程自举与 Check-in 握手

`jailbreakd` 入口函数 `main()`（`Vendor/Dopamine/BaseBin/jailbreakd/src/main.m:21-81`）按严格线性顺序完成 9 个启动动作：

1. **启动崩溃报告器**：调用 `crashreporter_start()` 挂载信号/异常捕获。
2. **设置 Jetsam 软高水位**：调用 `set_jetsam_limit(50, false)`，经 `memorystatus_control(MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK, getpid(), 50, NULL, 0)` 将软水位设为 50 MB（非致命限制）。若系统调用失败则写错误日志并 `exit(status)`。
3. **提取并擦除引导端口**：调用 `mach_ports_lookup(mach_task_self(), &registeredPorts, &registeredPortsCount)` 读取 PID 1 传入的 `registeredPorts[2]` 作为 `bootstrapPort`。若查找失败或槽位数 `< 3` 返回退出码 `1`；若端口无效返回退出码 `2`。提取成功后立刻将 `registeredPorts[2]` 置为 `MACH_PORT_NULL` 并写回 `mach_ports_register`，避免被后续逻辑误用或泄露。
4. **绑定自定义 XPC 端口**：调用 `jbclient_xpc_set_custom_port(bootstrapPort)`（`jbclient_xpc.c:35-40`），使 `jailbreakd` 进程内所有 `jbserver_xpc_send()` 调用均通过该私有管道直连 PID 1，而不依赖全局 bootstrap 查找（尤其在 Userspace Reboot 早期阶段 PID 1 标准 bootstrap 尚未对外开放时至关重要）。
5. **继承内核读写上下文**：调用 `jbclient_initialize_kernel_access()`（`libjailbreak/src/main.c:13-70`），校验 `getuid() == 0`，依次向 PID 1 的 `JBS_DOMAIN_ROOT` 发起 `JBS_ROOT_GET_SYSINFO`（迁移并校验 `gSystemInfo`）与 `JBS_ROOT_GET_PHYSRW`（按当前平台传输策略建立物理读写通道与地址翻译上下文；VM 环境下底层内核读写能力由 VM 直接支撑，此处略去底层细节）。任一步失败均返回退出码 `3`。
6. **豁免 Jetsam 强杀**：调用 `proc_set_memorystatus_skip(getpid())`（`libjailbreak/src/kernel.c:35-52`），定位当前进程 `proc` 结构，向 `proc + koffsetof(proc, memstat_state)` 按位或写入 `RLX_P_MEMSTAT_SKIP`（`0x00080000U`）并读回核验。失败返回退出码 `4`。
7. **清理过渡环境变量**：若存在 `RESPAWN_REQUIRED`，执行 `unsetenv("RESPAWN_REQUIRED")`。
8. **执行 Check-in 接管服务端口**：调用 `jbclient_jailbreakd_checkin()`（`jbclient_roothide.c:26-40`）发送 `{jb-domain: 5, action: 5}` 到 PID 1：
   - PID 1 中 `roothide_jailbreakd_checkin()`（`jbdomain_roothide.c:141-153`）先校验调用方 `audit_token_to_euid(*callerToken) == 0`；
   - 通过 `xpc_mach_recv_create(jailbreakdServerPort())` 封装 `gJailbreakdPort` 的接收权并写入回复字典的 `"port"` 字段；
   - 执行 `atomic_store_explicit(&jailbreakdCheckedIn, true, memory_order_release)`，发布就绪状态；
   - `jailbreakd` 收到回复后调用 `xpc_mach_recv_extract_right(portobj)` 拿到 `serverPort` 接收权；若无效则返回退出码 `6`。
9. **进入常驻事件循环**：在主队列（`dispatch_get_main_queue()`）创建 `DISPATCH_SOURCE_TYPE_MACH_RECV` 监听 `serverPort`，事件回调指向 `jailbreakd_received_message(serverPort)`，调用 `dispatch_resume(source)` 并永久驻留于 `dispatch_main()`。

### 2.3 RelaxinEngine 侧轮询判定逻辑

Stage 08 返回后，`RLXEngineTaskQueue` 立即串行调度 `RLXJailbreakdCheckinTask -execute`（`RelaxinEngine/Stages/Runtime/RLXJailbreakdCheckinTask.m:46-75`）：

```mermaid
flowchart TD
    Start["RLXJailbreakdCheckinTask execute"] --> LogStart["记录日志: waiting for jailbreakd check-in"]
    LogStart --> Init["attempt = 1, lastStatus = 0"]
    Init --> Poll["调用 jbclient_jailbreakd_checkin_status(&checkedIn)"]
    Poll --> Fresh["经 jbserver_xpc_send_dict_fresh 新建到 PID 1 的 xpc_pipe"]
    Fresh --> LogCond{"attempt == 1 或 status != lastStatus?"}
    LogCond -- "是" --> LogPending["记录日志: jailbreakd check-in pending attempt=... status=..."]
    LogCond -- "否" --> SaveStatus["lastStatus = status"]
    LogPending --> SaveStatus
    SaveStatus --> CheckDone{"lastStatus == 0 && checkedIn == true?"}
    CheckDone -- "是" --> LogOK["记录日志: jailbreakd check-in completed attempt=..."]
    LogOK --> RetOK["返回 nil (Stage 09 成功)"]
    CheckDone -- "否" --> More{"attempt < 100?"}
    More -- "是" --> Sleep["usleep(100000) (100 ms); attempt++"]
    Sleep --> Poll
    More -- "否" --> ErrCode["finalStatus = (lastStatus == 0) ? ETIMEDOUT : lastStatus"]
    ErrCode --> RetErr["返回 RLXEngineErrorCodeJailbreakdCheckinFailed"]
```

流程中的两个关键工程细节：
- **日志去重防刷屏**：仅在首次尝试（`attempt == 1`）或错误码发生变化（`status != lastStatus`）时写入 `INFO` 日志，既保留了状态演进轨迹（例如从 `-1` 变为 `0`），又避免最多 100 次轮询污染日志缓冲。
- **新鲜管道策略**：`jbclient_jailbreakd_checkin_status()` 刻意调用 `jbserver_xpc_send_dict_fresh()` 而非普通的 `jbserver_xpc_send()`，规避了当前进程中可能残留的 `gJBServerCustomPort` 或 `libxpc` 缓存管道 `globalData->xpc_bootstrap_pipe`，确保每次探测都直达运行中的 PID 1。

---

## 3. 核心机制与底层原理

### 3.1 PID 1 双通道 IPC 架构与 5 域权限分发

`launchdhook` 通过 `init_xpc_hooks()`（`Vendor/Dopamine/BaseBin/launchdhook/src/xpc_hook.c:21-54`）挂钩 PID 1 内的 `xpc_receive_mach_msg`，在单一入口点上同时支撑**原生 Mach 快速通道**与**XPC 域分发通道**两套协议：

```mermaid
flowchart LR
    Client["客户端进程 / jailbreakd / Engine"] --> Entry["PID 1: xpc_receive_mach_msg_hook"]
    Entry --> CheckMach{"magic == JBSERVER_MACH_MAGIC?"}
    CheckMach -- "是" --> MachPath["jbserver_received_mach_message()"]
    MachPath --> MachReply["jbserver_send_mach_reply()"]
    MachReply --> OrigDispose["透传给 xpc_receive_mach_msg_orig 销毁缓冲"]

    CheckMach -- "否" --> OrigParse["调用 xpc_receive_mach_msg_orig 解析 XPC 字典"]
    OrigParse --> CheckJBS{"jbserver_received_xpc_message(&gGlobalServer, dict) == 0?"}
    CheckJBS -- "是" --> Consume["xpc_release + 返回 22 (launchd 丢弃该消息)"]
    CheckJBS -- "否" --> StockLaunchd["原样交还 launchd 处理常规系统 XPC"]
```

1. **原生 Mach 快速通道（`jbserver_mach.c` + `jbclient_mach.c`）**：
   - 使用魔数 `JBSERVER_MACH_MAGIC`（`0x444F50414D494E45`）标识，客户端（`jbclient_mach_send_msg`）将 `msgh_id` 固定设为 `0x40000000 | 206`（源码注释明确指出 `206` 是 WebContent 沙盒唯一放行的消息 ID），无需构建 `xpc_object_t` 即可直通 PID 1。
   - 承载 7 个动作：`JBSERVER_MACH_CHECKIN (0)`、`JBSERVER_MACH_FORK_FIX (1)`、`JBSERVER_MACH_TRUST_FILE (2)`、`JBSERVER_MACH_FORK_FIX_PREPARE (3)`、`JBSERVER_MACH_FORK_FIX_RESTORE (4)`、`JBSERVER_MACH_HOOKD_SEND_MSG (5, iOS 19+)` 与 `JBSERVER_MACH_RECONCILE_TXM_TRUST (6)`。其中 `HOOKD_SEND_MSG` 使用单次 `mach_msg_overwrite(MACH_SEND_MSG | MACH_RCV_MSG)` 原子往返，确保在 `hookd` 临时变更可执行页权限期间调用线程停留在内核态 RPC 内。
   - 服务端处理并回复后仍把原消息传给 `xpc_receive_mach_msg_orig` 以复用系统释放路径，并靠 `wasProcessed = true` 防止重复进入 XPC 分发器。

2. **XPC 域分发器（`jbserver.c` + `jbserver_global.c`）**：
   - `jbserver_received_xpc_message()` 先顺带调用 `unmount_developer_disk_before_userspace_reboot(xmsg)` 检查是否为发往 `launchd` 的 userspace reboot 请求（若是且 `/Developer` 挂载，则提前 `MNT_FORCE` 卸载以防调试镜像失效），随后检查 `"jb-domain"` 与 `"action"`（均从 1 开始索引）。
   - 找到目标 `jbserver_domain` 后，通过 `xpc_dictionary_get_audit_token` 提取不可伪造的内核审令牌 `audit_token_t`，调用 `domain->permissionHandler(clientToken)` 鉴权（不通过返回 `-2`）。
   - 声明式参数编组器最多支持 8 个槽位（`args[8]` / `argsOut[8]`），支持 9 种类型（`JBS_TYPE_BOOL`、`UINT64`、`STRING`、`DATA` 占双槽、`ARRAY`、`DICTIONARY`、`FD` 自动 dup/close、`CALLER_TOKEN` 自动注入 `&clientToken`、`XPC_GENERIC`），调用 `handler` 后自动将所有 `out == true` 参数与 `int64` 类型的 `"result"` 装填进回复字典并调用 `xpc_pipe_routine_reply`。
   - **巧妙拦截 `spawn_jailbreakd` 的 `bootstrapPort`**：`jailbreakd.c:89-99` 为 `jailbreakd` 专属引导端口注册了 `DISPATCH_SOURCE_TYPE_MACH_RECV` 事件源，其回调在 `xpc_pipe_receive(bootstrapPort, &message)` 返回 `0` 时会直接 `abort()`。这是因为 `libxpc` 内部的 `xpc_pipe_receive` 会调用已被挂钩的 `xpc_receive_mach_msg`；只要发来的是合法 `jbserver` 请求，`xpc_receive_mach_msg_hook` 就会处理完毕、释放对象并返回 `22`（`EINVAL`），使 `xpc_pipe_receive` 返回非零，从而精确跳过兜底分支。只有异常非 `jbserver` XPC 落到该私有端口时才会触发断言暴露协议违例。

3. **PID 1 `gGlobalServer` 的 5 大权限域全景**：

| 域 ID | 结构体与文件 | 权限守卫（`permissionHandler`） | 注册 Action 与核心职责 |
| --- | --- | --- | --- |
| `1` (`JBS_DOMAIN_SYSTEMWIDE`) | `gSystemwideDomain`<br>`jbdomain_systemwide.c` | `NULL`（所有进程可达；个别动作内自检 entitlement） | `GET_JBROOT`、`GET_BOOT_UUID`、`TRUST_FILE`、`PROCESS_CHECKIN`（签发沙盒扩展、允许无效页、修复 setuid/Protobox/消息过滤、应用 TXM custom trust）、`FORK_FIX`、`CS_REVALIDATE`、`JBSETTINGS_GET`、`PERSONA_FIX`（校验 `com.apple.private.persona-mgmt`） |
| `2` (`JBS_DOMAIN_PLATFORM`) | `gPlatformDomain`<br>`jbdomain_platform.c` | `platform_domain_allowed`：校验 `CS_PLATFORM_BINARY` | `SET_PROCESS_DEBUGGED`、`JBSETTINGS_SET`、`SET_SYSTEMWIDE_DOMAIN_ENABLED`（RootHide 中映射为 `roothide_unsupported_request`）、`TRUSTCACHE_QUERY_CDHASH`、`TRUSTCACHE_OWNER_STATUS`、`STAGE_JAILBREAK_UPDATE` |
| `3` (`JBS_DOMAIN_WATCHDOG`) | `gWatchdogDomain`<br>`jbdomain_watchdog.c` | `watchdog_domain_allowed`：校验 `com.apple.private.iowatchdog.user-access` | `INTERCEPT_USERSPACE_PANIC`（记录崩溃报告、写入 `.safe_mode` 与清理 `present` 依赖）、`GET_LAST_USERSPACE_PANIC` |
| `4` (`JBS_DOMAIN_ROOT`) | `gRootDomain`<br>`jbdomain_root.c` | `root_domain_allowed`：校验 `audit_token_to_euid == 0` | `GET_PHYSRW`、`GET_SYSINFO`（复用 `jbserver_boomerang.c` 实现）、`STEAL_UCRED` 四步事务（`BEGIN/COMMIT/CANCEL/FINISH`）、`SET_MAC_LABEL`、`TRUSTCACHE_INFO`、`TRUSTCACHE_APPEND_ENTRIES`、`TRUSTCACHE_QUERY_CDHASH`、`TRUSTCACHE_OWNER_STATUS`、(`DEBUG`: `CRASHREPORTER_TEST`) |
| `5` (`JBS_DOMAIN_ROOTHIDE`) | `gRootHideDomain`<br>`jbdomain_roothide.c` | `NULL`（域级放行；特权动作内部自鉴权） | `JAILBROKEN_CHECK`、`BLACKLIST_CHECK`（按 `pid`/`path`/`bundle`）、`JAILBREAKD_LOOKUP`、`JAILBREAKD_CHECKIN`（内部强检 `euid == 0`）、`TRUST_LIBRARY_RECURSE`、`TRUST_EXECUTABLE_RECURSE`、`JAILBREAKD_CHECKIN_STATUS`（Stage 09 轮询目标）；槽位 2/8/9 为 `JBSERVER_RESERVED_ACTION`（返回 `ENOTSUP` 以维持外部 ABI 编号稳定） |

### 3.2 预分配端口、接收权移交与两级客户端发现

`jailbreakd` 的端口模型围绕 **“PID 1 预创建、全局先发布、守护进程后接管”** 三步展开：

1. **端口所有权分离与零丢包缓冲**：
   - `register_server_port()` 在 PID 1 创建 `gJailbreakdPort` 后，PID 1 同时持有其 Receive 权与 Send 权，并将 Send 权登记到内核主机特殊端口槽 `HOST_LAUNCHCTL_PORT`。
   - 当 `jailbreakd` 调用 `jbclient_jailbreakd_checkin()` 时，PID 1 通过私有 XPC API `xpc_mach_recv_create(jailbreakdServerPort())` 将 Receive 权打包发送给 `jailbreakd`，后者通过 `xpc_mach_recv_extract_right()` 取出。
   - **关键状态跃迁**：`jbdomain_roothide.c:151` 紧随 `xpc_mach_recv_create` 成功后以 `memory_order_release` 写入 `jailbreakdCheckedIn = true`。即使 Stage 09 立刻观测到 `true` 并在 `jailbreakd` 调用 `dispatch_resume(source)` 前的微秒级窗口内有客户端向 `gJailbreakdPort` 发消息，Mach 端口的内核消息队列也会先缓冲该消息，待 `jailbreakd` 启动 `DISPATCH_SOURCE_TYPE_MACH_RECV` 后顺序投递，不会发生端口不存在或消息丢失。
   - 需要注意的是，Receive 权是一次性移交资源：PID 1 移交后自身仅剩 Send 权。若 `jailbreakd` 后续崩溃导致接收权销毁，PID 1 的 Send 权会变成 dead name。

2. **客户端两级寻址与故障策略（`jailbreakdClientPort()`，`jailbreakd.c:145-232`）**：
   - **PID 1 内调用**：直接对 `gJailbreakdPort` 调用 `mach_port_mod_refs(..., MACH_PORT_RIGHT_SEND, 1)` 复用本地 Send 权。一旦端口死亡，进入 `reactivate_jailbreakd_port()`：
     - **Release 构建（`#if !DEBUG`）**：直接 `abort()`（注释说明重启会丢失 `jailbreakd` 维护的进程追踪与状态表，不适合静默恢复）；
     - **DEBUG 构建**：加互斥锁二次确认后 `sleep(5)` 使崩溃可感知，再重新调用 `register_server_port()` 与 `spawn_jailbreakd()` 尝试拉起。
   - **非 PID 1 客户端调用**：因默认开启 `JAILBREAKD_CLIENT_PORT_FAST_GET`，先走零 XPC 往返的 `host_get_special_port(mach_host_self(), HOST_LOCAL_NODE, HOST_LAUNCHCTL_PORT, &port)` 快速获取 Send 权；若失败（如特殊权限或策略受限），自动回退到 `jbclient_jailbreakd_lookup()` 向 PID 1 发起 `JBS_ROOTHIDE_JAILBREAKD_LOOKUP`，由 PID 1 通过 `xpc_mach_send_create(jailbreakdClientPort())` 下发 Send 权拷贝。

3. **匿名端口传递与 `stock_fixes.c` 的 iOS 18+ 兼容边界**：
   - 从 Stage 08 到 Stage 09，PID 1 与 `boomerang`、`jailbreakd`、`hookd` 之间传递引导端口全部复用 `posix_spawnattr_set_registered_ports_np(..., {NULL, NULL, port}, 3)` 与子进程 `mach_ports_lookup` 读取 `registeredPorts[2]` 的约定。
   - `Vendor/Dopamine/BaseBin/libjailbreak/src/stock_fixes.c:8-55` 揭示了一个 iOS 18.0+ 系统缺陷：苹果在 iOS 18 用 `_kernelrpc_mach_ports_lookup3` 重写了用户态 `mach_ports_lookup`，但错误地在 `target_task` 而非 `mach_task_self()` 中执行 `vm_allocate`。当跨任务调用（如 Stage 08 的 `jbctl internal launchd_stash_port` 传入 `launchdTaskPort`）时会失效，故 `jbctl/src/internal.m:10` 与 `jbctl/src/main.m:7` 引入 `stock_fixes.h` 将 `mach_ports_lookup` 宏重定向为 `mach_ports_lookup_fixed`（通过 `dlsym` 检测 `_kernelrpc_mach_ports_lookup3`，若存在则先在本地任务 `vm_allocate(mach_task_self(), ...)` 再调用内核 RPC）。
   - 对照实证：`jailbreakd/src/main.m:31`、`launchdhook/src/boomerang.c:61` 与 `jbclient_mach_get_launchd_port()`（`jbclient_mach.c:19`）均未包含 `stock_fixes.h`，但它们调用 `mach_ports_lookup` 时 `target_task` 均为 `mach_task_self()`，本地任务与目标任务重合，因此不受该跨任务分配 bug 影响。

### 3.3 `jailbreakd` RPC 服务协议与核心能力

完成 Check-in 后，`jailbreakd` 在主队列持续处理 `jailbreakd_received_message()`（`Vendor/Dopamine/BaseBin/jailbreakd/src/server.m:48-197`），通过 `xpc_pipe_receive` 收包、提取 `audit_token_t` 解析 `clientPID`，并按消息键 `"id"`（`JBD_MESSAGE_ID`）分发至以下动作：

| 消息 ID | 枚举名 | 调用方 | 核心执行机制与安全约束 |
| --- | --- | --- | --- |
| `1001` | `JBD_MSG_SPAWN_PATCH_CHILD` | `launchdhook`、`systemhook`、`exec_cmd_roothide_spawn` | 校验 `proc_get_ppid(pid) == clientPID`（仅允许父进程修补直接子进程，否则返回 `-1`）；当 `parentPID == 1 && !resume` 时调用 `proc_patch_csflags(pid)` 置 `CS_GET_TASK_ALLOW`；否则调用 `roothide_patch_proc(pid)` 并按 `resume` 发送 `SIGCONT`，确保原生 `dyld` 尊重 `DYLD_INSERT_LIBRARIES` 等注入变量 |
| `1002` | `JBD_MSG_SPAWN_EXEC_START` | `jbdSpawnPrepare`（携带 `POSIX_SPAWN_SETEXEC` 时） | 调用 `spawnExecPatchAdd(clientPID, resume, txm_exec_trust_complete_exec, requestID)`（`exec_patch.m:88-124`），向专用 `kqueue` 注册 `EVFILT_PROC`（`EV_ONESHOT`, `NOTE_EXEC \| NOTE_EXIT`）；事件触发后在独立串行队列完成 `roothide_patch_proc`、回调 TXM trust 结束并按需 `SIGCONT`（失败则 `SIGQUIT`+`SIGKILL`） |
| `1003` | `JBD_MSG_SPAWN_EXEC_CANCEL` | `jbdSpawnComplete`（`POSIX_SPAWN_SETEXEC` 失败返回时） | 调用 `spawnExecPatchDel(clientPID)` 删除 `kqueue` 监听与 `gExecPatchRecords` 记录 |
| `1101` | `JBD_MSG_TXM_EXEC_TRUST_BEGIN` | `jbdSpawnPrepare`（仅 SPTM 平台） | 校验 `preferred-types`/`preferred-subtypes`（最多 4 组架构偏好），调用 `txm_exec_trust_begin()` 解析目标 Mach-O 切片与 XML entitlements，若声明 `jb.pmap_cs.custom_trust = PMAP_CS_APP_STORE` 则创建带引用计数的 TXM trust lease 并返回随机 64 位 `request-id`；若回复客户端失败（`jailbreakd_reply_message != 0`），立即同步调用 `txm_exec_trust_end(..., 0)` 回收租约防泄漏 |
| `1102` | `JBD_MSG_TXM_EXEC_TRUST_END` | `jbdSpawnComplete`（仅 SPTM 平台） | 调用 `txm_exec_trust_end(clientPID, pidversion, requestID, spawnedPID)`，若 `spawnedPID > 0` 则校验父子关系、`textvp == record->vnode`、`mainTrustAddress` 匹配且 `pmapTrust == TXM_LOCAL_SIGNING_TRUST_LEVEL`，随后递减引用计数并在归零时调用 `cs_trust_restore()` 恢复 |
| `1004` | `JBD_MSG_EXEC_TRACE_START` | `roothide_systemhook___execve_posthook`（仅允许 `execve` 不允许 `posix_spawn(SETEXEC)` 的进程） | **异步派发至全局并发队列**以规避死锁链（`jbd -> ptrace -> kernel -> amfid -> launchd -> spawn amfid -> jbd`）；经 `task_for_pid` + `task_set_exception_ports(EXC_MASK_SOFTWARE)` + `ptrace(PT_ATTACHEXC)` 捕获 `SIGSTOP` 后 `vm_write` 置客户端 `traced = true` 并 `PT_CONTINUE`，待 `execve` 产生 `SIGTRAP` 后对新镜像执行 `roothide_patch_proc`、恢复原异常端口并 `PT_DETACH` |
| `1005` | `JBD_MSG_EXEC_TRACE_CANCEL` | `roothide_systemhook___execve_posthook`（`execve` 失败时） | 标记 `trace_data->cancelled = true` 并向客户端发 `SIGTRAP`，由异常服务线程写 `detached = true` 并安全 `PT_DETACH` |
| `101` | `JBD_MSG_TEST_CALL`（仅 `#if DEBUG`） | `jbctl jailbreakd_crashreporter_test` | 强检 `audit_token_to_euid == 0`，支持触发 `abort` / 非法访存 / 断点 / 非法指令 / 未捕获 ObjC 异常，用于崩溃报告链路自检 |

为支撑上述能力，`Vendor/Dopamine/BaseBin/jailbreakd/entitlements.plist` 为 `jailbreakd` 赋予了完整的系统级特权集合：`platform-application`、`task_for_pid-allow`、`com.apple.system-task-ports` / `.control`、`com.apple.private.set-exception-port`、`com.apple.security.get-movable-control-port`、`com.apple.private.thread-set-state`、`com.apple.private.security.no-sandbox` 及 `AppBundles` / `AppDataContainers` 存储访问权限。

### 3.4 PPL / SPTM / TXM 适配与无 kcall 约束下的设计取舍

1. **无 kcall（纯内存读写 + 原生系统调用）约束**：
   - 整个 `jailbreakd` 初始化与运行时补丁链不依赖任意内核函数调用：`proc_set_memorystatus_skip`、`proc_patch_csflags`、`proc_cantrace` 与 `txm_exec_trust_validate_association` 均通过结构化内核对象偏移读写结合标准 BSD/Mach API（`proc_pidinfo`、`kqueue`、`ptrace`、`task_for_pid`、`fcntl(F_ADDFILESIGS)`）完成。
   - 在权限继承层面，`jailbreakd` 通过 `JBS_ROOT_GET_SYSINFO` 与 `JBS_ROOT_GET_PHYSRW` 复用 PID 1 发布的传输策略（PPL 分组页表窗口 vs SPTM 不可复用代际 L3 淘汰机制，见 `libjailbreak/src/main.c:36-64` 与 `physrw_pte.c:72-84`；VM 场景下底层访问能力由 VM 提供，此处不展开底层实现）。由于映射操作可能计入物理内存 footprint，`jailbreakd` 在初始化完内核访问后立即置位 `RLX_P_MEMSTAT_SKIP`，与 PID 1 侧 `launchdhook/src/jetsam_hook.c` 屏蔽 `MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT` 形成双保险。

2. **SPTM / TXM 执行信任租约（Exec Trust Lease）的版本边界**：
   - 在采用 SPTM/TXM 的平台上，带 `jb.pmap_cs.custom_trust = PMAP_CS_APP_STORE` 的可执行文件在 `posix_spawn` 期间需要临时信任租约，并在进程启动后由 `process_custom_trust.c` 协调 `TXM_LOCAL_SIGNING_TRUST_LEVEL`。
   - 源码 `Vendor/Dopamine/BaseBin/libjailbreak/src/info.h:39-57` 揭示了一道清晰的版本分水岭：`system_info_supports_txm_exec_trust_lease()` 仅在 XNU 主版本为 `10002` 或 `10063`（iOS 17 系列）且全部 TXM/vnode 结构体偏移完备时返回 `true`；注释明确指出，自 `xnu-11215.0.31.522.1`（iOS 18+）起内核新增 `validate_main_binary_check()`，会拒绝通过普通 `F_ADDFILESIGS` 为带 `CS_EXECSEG_MAIN_BINARY` 的 CodeDirectory 挂接签名。因此在新版 XNU 上 `txm_exec_trust_prepare_target()` 会直接返回 `0`（`address == 0`，无租约操作），优雅降级而不阻塞 `posix_spawn`。
   - 为防调用方在 `BEGIN` 与 `END` 之间异常死亡导致内核信任对未恢复，`txm_exec_trust.m:302-324` 为每条租约记录绑定了 `DISPATCH_SOURCE_TYPE_PROC (DISPATCH_PROC_EXIT)` 退出监视源，并在注册后复查 `ownerUniqueID` 与 `ownerPIDVersion` 关闭进程退出竞态窗口。

3. **iOS 19.0+ 上 `jailbreakd` 与 `hookd` 的正交协同**：
   - 自 iOS 19.0 起，`launchdhook` 在 `main.m:215-225` 还会按需通过 `hookd_provider.c` 拉起 `<JBROOT>/basebin/hookd`（同样经 `registeredPorts[2]` 传回引导端口，并在 `roothide_launchd___posix_spawn_prehook` 中与 `jailbreakd` 一同豁免注入）。二者职责完全正交：`hookd` 专职代理可执行页挂钩写入与 `mach_vm_protect`（走 `JBSERVER_MACH_HOOKD_SEND_MSG`），`jailbreakd` 专职 `spawn`/`exec` 补丁、`execTrace` 与 TXM trust lease（走 `HOST_LAUNCHCTL_PORT`）。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 Stage 09 错误分类与诊断载荷

当 100 次轮询（约 9.9 秒等待窗口 + 同步 XPC 耗时）仍未观测到 `lastStatus == 0 && checkedIn == true` 时，`RLXJailbreakdCheckinTask.m:25-42, 74` 构造并返回一个 `RLXEngineErrorCodeJailbreakdCheckinFailed` 错误：

- **错误域与错误码**：`RLXEngineErrorDomain`（`com.aapl.relaxin.engine`） / `RLXEngineErrorCodeJailbreakdCheckinFailed`
- **面向用户的固定文案**：
  - `description`：`"jailbreakd did not complete its launchd check-in."`
  - `failureReason`：`"The launchd hook did not observe jailbreakd taking over its server port."`
  - `recoverySuggestion`：`"Inspect the jailbreakd startup log before retrying."`
- **结构化诊断字段（`RLXEngineDiagnosticKey`）**：
  ```text
  phase=checkin
  status=<jbstatus_string(lastStatus == 0 ? ETIMEDOUT : lastStatus)>
  attempts=100
  poll_interval_us=100000
  ```

根据 `lastStatus` 的实际取值，可将故障收敛为三类明确根因：

| Stage 09 观测到的 `status` | 含义 | 对应排查方向 |
| --- | --- | --- |
| `Operation timed out (errno 60)`（由 `lastStatus == 0` 转换） | PID 1 的 `launchdhook` XPC 服务在线且正常返回 `checkedIn = false`，但 `jailbreakd` 在约 10 秒内未完成 Check-in | 检查 `jailbreakd` 是否根本未拉起（信任缓存缺失/签名拒载）、在 `main.m` 某一步提前退出，或在 `jbclient_initialize_kernel_access()` 内阻塞/超时 |
| `no reason given`（`lastStatus == -1`） | `jbclient_jailbreakd_checkin_status()` 无法建立或完成到 PID 1 的 XPC 往返（`xreply == NULL`） | 检查 `jbclient_mach_get_launchd_port()` 是否成功、PID 1 是否正常存活、`xpc_receive_mach_msg_hook` 是否生效，或 PID 1 的 `roothide_jailbreakd_checkin_status` 返回异常 |
| 其他非零 `errno` / `status` | PID 1 `jbserver` 返回了具体错误码 | 对照 `jbserver_received_xpc_message` 路由错误与 `launchd` 日志 |

### 4.2 `jailbreakd` 进程侧退出码与日志定位

`Vendor/Dopamine/BaseBin/libjailbreak/src/log.c:42-69` 规定了 `JBLogError` 的落盘路径：

- Release / 常规错误日志：`/var/log/jailbreakd-<sec>.<usec>-<pid>-error.log`
- Debug 构建附加调试日志：`/var/log/jailbreakd-<sec>.<usec>-<pid>.log`

`Vendor/Dopamine/BaseBin/jailbreakd/src/main.m` 的全部提前失败出口一一对应下表：

| 退出码 | 触发位置 | 对应错误日志关键词 | 典型根因 |
| --- | --- | --- | --- |
| 负值（`memorystatus_control` 返回值） | `main.m:14-18` | `jailbreakd: memorystatus_control failed` | `MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK` 调用失败或权限异常 |
| `1` | `main.m:31-37` | `mach_ports_lookup failed count=...` | `registeredPorts` 槽位数 `< 3` 或 Mach 调用失败 |
| `2` | `main.m:39-42` | `Invalid bootstrap port.` | PID 1 未成功将 `bootstrapPort` 写入 `registeredPorts[2]` |
| `3` | `main.m:48-52` | `Failed to initialize jailbreak kernel access: ...` | `getuid() != 0`、`JBS_ROOT_GET_SYSINFO` profile 迁移失败（如 `ENOTSUP`）、`JBS_ROOT_GET_PHYSRW` 或 `libjailbreak_translation_init()` 失败 |
| `4` | `main.m:53-57` | `Failed to mark jailbreakd as memorystatus-skip: ...` | `proc_find(getpid())` 返回 0、`proc.memstat_state` 偏移无效或内核读写校验不通过 |
| `6` | `main.m:62-66` | `Failed to check in server port` | `JBS_ROOTHIDE_JAILBREAKD_CHECKIN` 被拒（非 root）、`gJailbreakdPort` Receive 权已被消费过或 XPC 管道中断 |
| （无日志） | 内核 `exec` / AMFI 拦截 | 无 `/var/log/jailbreakd-*-error.log` 生成 | Stage 07 trust cache 未涵盖 `jailbreakd` 二进制、签名/entitlement 校验被 AMFI/TXM 拒绝 |

### 4.3 回滚与脏状态语义

Stage 09 失败后的系统状态具有**不可逆的半激活脏态特征**，必须与队列清理行为联合理解：

1. **Stage 09 本身不执行任何回滚**：`RLXJailbreakdCheckinTask -execute` 直接返回错误，`RLXEngineTaskQueue` 中断后续 Stage 10（SystemHook）、Stage 11（Bootstrap 定型）与 Stage 12（Userspace Reboot）。
2. **任务队列的内核访问收尾（`RelaxinEngine/Engine/RLXEngineTaskQueue.m:79-160`）**：
   - 循环中断后，队列调用 `errorByFinalizingKernelAccessForContext:error:` 释放引擎宿主进程自身的 `context.kernelAccess`。
   - 若宿主收尾成功（`status == 0`），队列向错误诊断追加 `phase=kernel_access_finalize` 与 `cleanup_status=0`，但**刻意保留非内核访问类阶段的脏状态语义**（只有 `KernelAccessUnavailable` 与 `PrivilegeEscalationFailed` 会清除 `kernel_state_may_be_dirty`）。
   - 若宿主收尾失败，队列追加 `kernel_state_may_be_dirty=true` 并将 `recoverySuggestion` 覆写为 `"Reboot the device before starting another jailbreak run."`。
3. **PID 1 已处于不可安全重入的驻留态**：
   - Stage 08 已经把 `launchdhook.dylib` 永久注入到 PID 1，`gLaunchdHookFirstLoad == true`，`gJailbreakdInitialized == true`，且 `HOST_LAUNCHCTL_PORT` 已指向预分配端口。
   - **重入保护触发 panic**：见 `Vendor/Dopamine/BaseBin/launchdhook/src/roothider/roothider.m:338-347`——当 `gLaunchdHookFirstLoad == true` 时，如果 Relaxin App 退出后被再次启动，`roothide_launchd___posix_spawn_prehook` 会直接调用 `launchd_panic("reboot device due to jailbreak failure!")` 强制重启设备，防止在未知的半激活状态上二次运行引擎。
   - 同时 `initJailbreakd()` 内部带有 `assert(gJailbreakdInitialized == false)`，无法在不重启 PID 1 的前提下重新初始化。
   - **工程结论**：Stage 09 失败后，应先在当前存活会话中提取 `/var/log/jailbreakd-*-error.log` 与引擎日志做排障分析；**下一次重试越狱之前必须完整重启设备（或冷启动 VM）**，不能依赖单次重试恢复。

---

## 5. VM 专用环境分析与 iphone-cli VM 实证对照

在开发者自有的 Apple silicon iOS 虚拟机中，KRW 与物理读写能力由 VM 直接提供，RelaxinBase 的 Stage 09 运行在带有 `iphone-cli-daemon` 宿主机控制面的 Guest 系统之上。结合只读参考仓库 `iphone-cli` 的真实实现，下面从**守护进程共存架构**、**服务裁剪 profile 影响**与**带外观测/派生态**三个维度展开实证对照。

### 5.1 `iphone-cli-daemon` 与 `jailbreakd` 在 VM `launchd` 下的共存关系

对照 `iphone-cli/Sources/IPhoneFirmwareAnalysis/RootFS/RootFSDaemon.swift`、`iphone-cli/Guest/Resources/com.iphone-cli.daemon.plist`、`iphone-cli/Guest/Sources/IPhoneCLIDaemon/main.swift` 与 RelaxinBase 的 `jailbreakd` 实现，两个核心守护进程在 VM 内形成清晰的层次隔离：

| 对比维度 | `iphone-cli-daemon`（VM 基础设施控制面） | `jailbreakd`（RelaxinBase 运行时服务面） | 共存结论 |
| --- | --- | --- | --- |
| **落盘与注册机制** | 离线固件修补期由 `RootFSPatcher.installDaemon` 写入 `/usr/local/bin/iphone-cli-daemon` 与 `/System/Library/LaunchDaemons/com.iphone-cli.daemon.plist`，并将作业字典合并进 `/System/Library/xpc/launchd.plist`（同步由 `RootFSPatcher.signJobs` 重签 `.sig`） | 无 LaunchDaemon plist（`BaseBin/LaunchDaemons/` 仅含 `startup` 与 `idownloadd`），不改动系统卷；运行时由注入 PID 1 的 `launchdhook` 在 `initJailbreakd()` 直接 `posix_spawn("<JBROOT>/basebin/jailbreakd")` | 装载路径零交集；`xpc/launchd.plist` 与 `<JBROOT>/basebin` 互不覆盖 |
| **代码签名与信任机制** | ad-hoc 签名（单 SHA-256 CodeDirectory），其 CDHash 连同 `launchd.plist.sig` 的 CDHash 一并编入 VM 启动时加载的 `RootFSPatcher.trustCache(of:)` 模块（`RootFSDaemon.swift:136-158`） | Stage 07 对 `<JBROOT>/basebin/jailbreakd` 执行 CDHash 随机化并动态追加进运行时 trust cache | 各自独立受信任；两者信任缓存互不干扰 |
| **IPC 端点与命名空间** | 默认监听 TCP `127.0.0.1:1339`（经 usbmux Connect 与宿主机通信，非 loopback 要求 `--token`，见 `main.swift:44-65`）；不触碰 `HOST_LAUNCHCTL_PORT`，不挂钩 PID 1 的 `xpc_receive_mach_msg` | 经 PID 1 `register_server_port()` 独占 `HOST_LAUNCHCTL_PORT` 与 `JBS_DOMAIN_ROOTHIDE`（`jbdomain_roothide.c`） | Mach 端口与 TCP 监听完全隔离，零命名空间冲突 |
| **插件注入隔离** | `com.iphone-cli.daemon.plist:12-15` 显式配置 `DISABLE_TWEAKS=1`；`ProcessType=Interactive`、`KeepAlive=true`、`ThrottleInterval=5` | `roothide_launchd___posix_spawn_prehook`（`roothider.m:354-356`）对 `/basebin/jailbreakd` 与 `/basebin/hookd` 显式豁免 SystemHook 注入 | 即使在 Stage 12 Userspace Reboot 之后，`iphone-cli-daemon` 仍跳过插件加载，保证 VM 控制面高可用 |
| **Jetsam 内存保护** | 启动入口 `DaemonMemory.raiseLimit()`（`DaemonMemory.swift:26-36`）调用 `memorystatus_control(MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT, getpid(), 128, nil, 0)` 设为 128 MB 上限 | 先设 `MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK = 50 MB`，初始化内核访问后再向 `proc.memstat_state` 置入 `RLX_P_MEMSTAT_SKIP` 免杀 | 两者均主动规避未列入 `jetsamproperties` 导致默认 6 MB 被杀的问题 |

**需要高度警惕的 Preset 冲突边界——`regular` Preset 的 `iphone-cli-injection.dylib`**：
- 在 `iphone-cli/Sources/IPhoneHostFirmware/PatchedFirmwareBuilder.swift:984-993` 与 `PatchSelection.swift:14-16` 中，`iphone-cli` 提供 `minimal` 与 `regular` 两个预置构建方案。仅在 `regular` preset 下，`RootFSPatcher.installInjection`（`RootFSInjection.swift:19-74`）会为 `/sbin/launchd` 静态注入 `LC_LOAD_WEAK_DYLIB /icl -> /usr/lib/iphone-cli-injection.dylib`。
- 实证代码 `iphone-cli/Guest/Sources/GuestInjection/injection.c:36-154` 表明：`iphone-cli-injection.dylib` 通过 `__DATA,__interpose` 拦截 `posix_spawn` / `posix_spawnp`，在每次派生进程前探测两个固定路径是否存在 `TweakLoader.dylib`：`/var/jb/usr/lib/TweakLoader.dylib`（rootless）或 `/var/containers/Bundle/Application/.jbroot-000114514191980C/usr/lib/TweakLoader.dylib`（固定 brand 的 roothide）。
- **共存判定**：
  - 若 VM 中**未通过** `iphone-cli-daemon` 的 `bootstrap.install`（`GuestAPI+Bootstrap.swift`）安装自带包环境，则 `root_with_loader(F_OK)` 返回 `NULL`，`injection.c` 的 `spawn_with` 直接无副作用透传，与 Stage 08/09 的 `launchdhook` 及 `jailbreakd` 和平共存；
  - 若 VM 中**同时安装**了 `iphone-cli` 的包环境，不仅 RelaxinBase 的随机 `jbrand` 目录与固定路径冲突（且 Stage 06 会先拒绝已存在的 `/var/jb` 或第三方环境），PID 1 内同时存在 `__DATA,__interpose` 与 `MSHookFunction(&__posix_spawn, ...)` 两套注入钩子也会污染 `DYLD_INSERT_LIBRARIES`。因此用于验证 RelaxinBase 的 VM 镜像应保持未启用 `iphone-cli` 内置包环境（或采用 `minimal` preset 搭配 `RootFSPatcher.installVMAppleKRW`）。

### 5.2 `GuestAPI+ServiceProfile` 裁剪对 Stage 09 的影响分析

`iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+ServiceProfile.swift` 与 `iphone-cli/Guest/Sources/IPhoneGuestProtocol/GuestServiceProfile.swift` 实现了面向 VM 的 `services.profile` / `services.profile.apply` 裁剪机制：

1. **工作原理与保护白名单**：
   - `trimmed` profile 通过与 `launchctl disable` 同源的 `launchd` override 禁用 7 个默认分组（`telemetry`、`advertising`、`absent_hardware`、`watch`、`system_updates`、`apple_intelligence`、`media_analysis`）及可选 `find_my`，并将状态持久化在 `/private/var/db/iphone-cli-daemon/service-profile.json`；同时扫描 `/System/Library/LaunchDaemons/com.apple.jetsamproperties.*.plist` 跳过 `DisableAllowed == false` 的强启服务（iOS 27 特性）。
   - `GuestServiceProfile.neverDisable`（`GuestServiceProfile.swift:71-86`）强制保护了 `com.iphone-cli.daemon`、`com.apple.MobileFileIntegrity`、`com.apple.ReportCrash`、`com.apple.SpringBoard`、`com.apple.backboardd`、`com.apple.containermanagerd`、`com.apple.logd`、`com.apple.notifyd`、`com.apple.runningboardd`、`com.apple.securityd` 等核心系统守护进程。
2. **对 Stage 09 零负面影响**：
   - `jailbreakd` 由 `launchdhook` 直接 `posix_spawn` 派生，不在 `launchd` 作业表与 override 机制管辖范围内，永远不会被 service profile 意外禁用。
   - `jailbreakd` 运行所依赖的内核签名子系统（`MobileFileIntegrity`）、容器与路径解析（`containermanagerd`）、崩溃日志与系统日志（`ReportCrash`、`logd`）全部位于 `neverDisable` 集合中。
3. **对 Stage 09 轮询成功率的显著正向收益**：
   - `iphone-cli/Sources/IPhoneFirmwareAnalysis/RootFS/RootFSPatcher.swift:41` 记录了真实的 VM 启动负载对比：未裁剪蓝牙音频驱动等无效组件时，iOS 27.0 在启动后 2 分钟内系统总 CPU 消耗达 4.3–5.2 核，无 `ProcessType` 的早期任务排队启动耗时长达 2 分钟；清理后降至 0.4 核与 20 秒。
   - `iphone-cli/Guest/Sources/IPhoneCLIDaemon/DaemonIdentity.swift:12-14` 同样实测证实：iOS 27.3 启动竞争期，普通优先级线程执行一次 `AccessibilityUtilities` 初始化可能耗费 16–43 秒，而在 `QOS_CLASS_USER_INTERACTIVE` 下不到 0.5 秒。
   - 对照 Stage 09 的固定轮询预算（`100 × 100 ms ≈ 9.9 s`，且 `RLXJailbreakdCheckinTask.m:20` 留有 `// todo: test these consts.` 注释），在未裁剪、高争用冷启动的 VM 中，`jailbreakd` 默认优先级下可能因 CPU 饥饿逼近 10 秒超时线；开启 `trimmed` service profile 能够大幅压低后台无关服务争抢，使 Stage 09 的 Check-in 握手稳定落在早期轮询窗口内完成。

### 5.3 借助 `GuestAPI+Spawn` 的带外诊断与测试交互

`iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Spawn.swift` 为 VM 提供了不依赖 SSH、也不依赖 `jailbreakd` 是否存活的带外进程派生与采集能力：

- `GuestAPI.run()` 使用标准 `posix_spawn` 配合 `POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF`，将子进程 `stdin/stdout/stderr` 重定向到非阻塞管道并异步限额抽取输出（超限落盘至 `/var/root/Library/Caches/iphone-cli-daemon-spool`），且配备 `DaemonChildReaper` 在单条串行队列上以 `WNOHANG` 异步回收卡在不可中断内核态睡眠的子进程，防止阻塞守护进程工作线程。
- 当 Stage 09 在 VM 中出现超时或 Check-in 失败时，宿主机可直接经 `iphone-cli-daemon` 读取 `/var/log/jailbreakd-*-error.log`、调用 `services.list` / `processes.list` / `launchd.getenv`（例如检查 `JAILBREAKD_PID`、`RELAXIN_INITIALIZED`、`LAUNCHD_UUID`），在不必触发 `launchd_panic` 重启之前完整保全现场证据。
- `iphone-cli/Guest/Sources/IPhoneCLIDaemon/main.swift:48-49` 的启动顺序同样提供了跨进程鉴权视角：`iphone-cli-daemon` 在开始监听前会先调用 `DaemonIdentity.settle()` 消化 `AccessibilityUtilities` 短暂 `seteuid(501)` 导致的 `EPERM` 窗口（`DaemonIdentity.swift:4-9`），确保所有发往 `launchd` 的管理请求均以 `euid == 0` 稳定发出。

### 5.4 VM 环境已验证事实与待验证边界对照

| 关注项 | 状态 | 实证依据与说明 |
| --- | --- | --- |
| `iphone-cli-daemon` 与 `jailbreakd` 的 `launchd` 装载与端口命名空间隔离 | **源码已证实** | `RootFSDaemon.swift`（`xpc/launchd.plist` + TCP `127.0.0.1:1339`）与 `jailbreakd.c`（运行时 `posix_spawn` + `HOST_LAUNCHCTL_PORT`）完全独立 |
| `trimmed` service profile 不影响 `jailbreakd` 且能显著降低启动期 CPU 争用 | **源码与 VM 实测数据已证实** | `GuestServiceProfile.swift` 未禁用任何 `jailbreakd` 依赖服务；`RootFSPatcher.swift:41` 与 `DaemonIdentity.swift:12-14` 记录了实测 CPU 与调度延迟收益 |
| `regular` preset 未安装自带包环境时 `iphone-cli-injection.dylib` 零副作用透传 | **源码已证实** | `GuestInjection/injection.c:48-96` 仅在检测到固定路径 `TweakLoader.dylib` 时修改环境变量 |
| `jailbreakd` 在 iOS 18+ 上自查 `registeredPorts[2]` 不受 `mach_ports_lookup` 跨任务缺陷影响 | **源码已证实** | `jailbreakd/src/main.m:31` 仅对 `mach_task_self()` 调用；跨任务调用方 `jbctl` 已通过 `stock_fixes.h/.c` 修复 |
| `txm_exec_trust` 租约在 XNU `11215+`（iOS 18+）上的静默降级策略 | **源码已证实** | `libjailbreak/src/info.h:39-57` 显式限定仅 XNU `10002`/`10063` 启用 `F_ADDFILESIGS` 租约路径 |
| Stage 09 的 `100 × 100 ms`（约 10 s）轮询阈值在多版本高负载 VM（如 iOS 26/27 冷启动）下是否足够 | **待运行态实测验证** | `RLXJailbreakdCheckinTask.m:20` 仍有 `// todo: test these consts.` 标记，需结合是否开启 `trimmed` profile 实测 P99 Check-in 耗时 |
| Stage 12 Userspace Reboot 后 `iphone-cli-daemon` 与 `launchdhook` / `jailbreakd` 的二次拉起交互（含 `RESPAWN_REQUIRED=1` 路径） | **待运行态实测验证** | `iphone-cli-daemon` 由 `launchd` 随 `xpc/launchd.plist` 重新拉起且带 `DISABLE_TWEAKS=1`，需实测二次启动期间 `startBootstrapServices()`（若有）与 `jailbreakd` 启动时序及 `HOST_LAUNCHCTL_PORT` 访问稳定性 |
| iOS 19.0+ VM 中 `hookd` 与 `jailbreakd` 并行启动对 Stage 09 耗时的叠加影响 | **待运行态实测验证** | `launchdhook/src/main.m:215-225` 先同步等待 `hookd_provider_init()`（实际懒启动在首次 RPC 时最多阻塞 5 s），需实测在 iOS 19+ VM 上是否存在首次 `hookd_start()` 抢占窗口 |

---

## 6. 核心源码索引

### 6.1 RelaxinBase 仓库

| 文件路径（仓库相对路径） | 关键行号 | 核心符号与职责 |
| --- | --- | --- |
| `RelaxinEngine/Engine/RLXEngineTaskUpdate.h` | `17-32` | 定义 `RLXEngineStageJailbreakdCheckin` 枚举值 |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | `42-60` | `kStageTable` 定义 Stage 09 位于 `RLXEngineStageLaunchdHandoff` 与 `RLXEngineStageSystemHookActivation` 之间，仅归属 `RLXEngineStageBranchJailbreak` |
| `RelaxinEngine/Engine/RLXEngine.h` | `38-52` | 定义错误码 `RLXEngineErrorCodeJailbreakdCheckinFailed` |
| `RelaxinEngine/Engine/RLXEngineTask.m` | `41-42` | 映射 Stage 09 任务名称 `"jailbreakd check-in"` |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | `51-160` | 串行执行各 Stage；任意阶段失败后调用 `errorByFinalizingKernelAccessForContext:error:` 清理宿主内核访问并修订诊断字段 |
| `RelaxinEngine/Stages/Runtime/RLXJailbreakdCheckinTask.h/.m` | `1-18` / `1-78` | Stage 09 实现主体：100 次 × 100 ms 轮询 `jbclient_jailbreakd_checkin_status`、状态去重日志与超时/错误包装 |
| `RelaxinEngine/Stages/Runtime/RLXLaunchdHandoffTask.m` | `180-265` | Stage 08 尾声：通过 `jbctl` 寄存 Boomerang 端口、`opainject` 注入 `launchdhook.dylib` 并等待 Boomerang 同步完成 |
| `RelaxinEngine/Stages/Runtime/RLXSystemHookActivationTask.m` | `41-83` | Stage 10 入口：启用 `exec_set_patch(true)` 并配置原生 `dyld` 注入环境变量，直接依赖 Stage 09 就绪 |
| `Vendor/Dopamine/BaseBin/jailbreakd/src/main.m` | `1-81` | `jailbreakd` 入口：崩溃捕获、50 MB 软水位、提取并清零 `registeredPorts[2]`、`jbclient_initialize_kernel_access()`、`proc_set_memorystatus_skip()`、`jbclient_jailbreakd_checkin()`、挂载 `DISPATCH_SOURCE_TYPE_MACH_RECV` 并进入 `dispatch_main()` |
| `Vendor/Dopamine/BaseBin/jailbreakd/src/server.m` | `1-197` | `jailbreakd_received_message()` RPC 分发器：处理 `JBD_MSG_SPAWN_PATCH_CHILD`、`SPAWN_EXEC_*`、`TXM_EXEC_TRUST_*`、`EXEC_TRACE_*` 与 `DEBUG` 下的 `TEST_CALL` |
| `Vendor/Dopamine/BaseBin/jailbreakd/src/txm_exec_trust.h/.m` | `1-17` / `1-402` | SPTM/TXM 临时执行信任租约管理器：引用计数 lease、退出监听防泄漏、`textvp` 与 `TXM_LOCAL_SIGNING_TRUST_LEVEL` 校验及恢复 |
| `Vendor/Dopamine/BaseBin/jailbreakd/entitlements.plist` | `1-31` | `jailbreakd` 权限清单（`platform-application`、`task_for_pid-allow`、`set-exception-port`、`no-sandbox` 等） |
| `Vendor/Dopamine/BaseBin/launchdhook/src/main.m` | `121-246` | `launchdhook_initialize()` 构造函数：初始化 XPC/Daemon/Spawn/IPC/Jetsam 钩子、iOS 19+ `hookd` 提供者，并调用 `roothide_launchd_postinit(firstLoad)` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/roothider/roothider.m` | `157-206`, `240-442` | `roothide_launchd_postinit` 触发 `assert(initJailbreakd(firstLoad) == 0)`；`roothide_launchd___posix_spawn_prehook`/`posthook` 豁免 `jailbreakd`/`hookd`、在 `gLaunchdHookFirstLoad` 下防 App 重入 panic 并桥接 `jbdSpawnPrepare`/`Complete` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/xpc_hook.c` | `21-54` | `xpc_receive_mach_msg_hook` 拦截 PID 1 双通道消息（Mach 快速通道 + XPC 域分发通道） |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbserver_global.c` | `1-17` | 定义 `gGlobalServer` 并将 5 个权限域按固定槽位顺序注册 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_roothide.c` | `134-238` | 实现 `JBS_DOMAIN_ROOTHIDE`：含 `roothide_jailbreakd_lookup`、`roothide_jailbreakd_checkin`（移交接收权并置原子位 `jailbreakdCheckedIn`）与 `roothide_jailbreakd_checkin_status` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbserver_mach.c` | `13-209` | PID 1 原生 Mach 消息分发与回复实现（含 `CHECKIN`、`FORK_FIX`、`TRUST_FILE`、`HOOKD_SEND_MSG` 等） |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_root.c` | `15-226` | `JBS_DOMAIN_ROOT` 鉴权与实现（`GET_PHYSRW`、`GET_SYSINFO`、`STEAL_UCRED`、trust cache 写入等） |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_systemwide.c` | `289-490`, `1389-1462` | `JBS_DOMAIN_SYSTEMWIDE` 实现（`PROCESS_CHECKIN`、`TRUST_FILE`、`FORK_FIX`、`PERSONA_FIX` 等） |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_platform.c` | `11-85` | `JBS_DOMAIN_PLATFORM` 鉴权（`CS_PLATFORM_BINARY`）与配置/调试/热更新动作 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_watchdog.c` | `10-68` | `JBS_DOMAIN_WATCHDOG` 鉴权与 userspace panic 截获 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/hookd_provider.c` | `46-204` | iOS 19.0+ `hookd` 懒启动与引导端口握手（与 `jailbreakd` 正交共存） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/jailbreakd.h/.c` | `1-53` / `1-454` | `register_server_port`、`spawn_jailbreakd`、`initJailbreakd`、`reactivate_jailbreakd_port`、`jailbreakdClientPort`（`HOST_LAUNCHCTL_PORT` 快速查找 + 回退）与全部 `jbd*` 客户端 RPC 封装 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/exec_patch.m` | `1-147` | `jailbreakd` 侧基于 `kqueue(EVFILT_PROC)` 的 `POSIX_SPAWN_SETEXEC` 补丁状态机 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/exec_trace.m` | `1-358` | `jailbreakd` 侧基于 `ptrace(PT_ATTACHEXC)` 与 Mach 异常端口的 `execve` 追踪补丁机 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbserver.h/.c` | `1-129` / `1-156` | `jbserver` 协议头、Mach 消息布局与声明式 XPC 参数解包/路由/回复框架 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbserver_domains.h` | `1-80` | 全部 5 个域编号与 Action 枚举 ABI 定义 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbclient_xpc.h/.c` | `1-73` / `1-617` | XPC 客户端封装，含 `jbclient_xpc_set_custom_port`、`jbserver_xpc_send_dict` 与新鲜管道 `jbserver_xpc_send_dict_fresh` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbclient_mach.h/.c` | `1-23` / `1-232` | `jbclient_mach_get_launchd_port`（`task_get_bootstrap_port` + `registeredPorts[0]` 回退）与原生 Mach 客户端 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbclient_roothide.c` | `1-214` | `jbclient_jailbreakd_lookup`、`jbclient_jailbreakd_checkin` 与 `jbclient_jailbreakd_checkin_status` 客户端封装 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/stock_fixes.h/.c` | `1-20` / `1-55` | iOS 18.0+ `_kernelrpc_mach_ports_lookup3` 跨任务 `vm_allocate` 缺陷修复（`mach_ports_lookup_fixed`） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/main.c` | `13-70` | `jbclient_initialize_kernel_access_internal()`：由 `jailbreakd` 与 `boomerang` 共用的内核访问上下文初始化 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/kernel.c` | `33-52` | `proc_set_memorystatus_skip()`：置入并校验 `RLX_P_MEMSTAT_SKIP` (`0x00080000U`) |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/log.c` | `39-101` | `JBLogError` / `JBLogDebug` 在 `/var/log/<proc>-<ts>-<pid>[-error].log` 的落盘规则 |

### 6.2 `iphone-cli` VM 实证参考仓库

| 文件路径（仓库相对路径） | 关键行号 | 实证要点 |
| --- | --- | --- |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/main.swift` | `1-89` | `iphone-cli-daemon` 入口：`DaemonMemory.raiseLimit()`、`QOS_CLASS_USER_INTERACTIVE`、`GuestAPI.startBootstrapServices()`、`DaemonIdentity.settle()` 与 `127.0.0.1:1339` TCP 监听 |
| `iphone-cli/Guest/Resources/com.iphone-cli.daemon.plist` | `1-33` | LaunchDaemon 作业定义：`/usr/local/bin/iphone-cli-daemon`、`DISABLE_TWEAKS=1`、`RunAtLoad=true`、`KeepAlive=true`、`UserName=root`、`ProcessType=Interactive` |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/DaemonMemory.swift` | `20-38` | 通过 `MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT` 将 `iphone-cli-daemon` 内存限制提升至 128 MB（对比 `jailbreakd` 的 `RLX_P_MEMSTAT_SKIP`） |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/DaemonIdentity.swift` | `1-59` | 解释 `AccessibilityUtilities` 临时 `seteuid(501)` 竞态及 iOS 27.3 启动期低优先级线程 16–43 秒调度延迟实证 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+ServiceProfile.swift` | `1-136` | `services.profile` / `services.profile.apply` 服务端实现、原子落盘记录及 `com.apple.jetsamproperties.*.plist` 强启过滤 |
| `iphone-cli/Guest/Sources/IPhoneGuestProtocol/GuestServiceProfile.swift` | `10-90` | `trimmed` 裁剪分组清单与 `neverDisable` 系统核心服务保护白名单 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Spawn.swift` | `1-278` | 带外 `processes.spawn`、`posix_spawn` 隔离策略、输出 spool 分页与 `DaemonChildReaper` 防挂死回收器 |
| `iphone-cli/Sources/IPhoneFirmwareAnalysis/RootFS/RootFSDaemon.swift` | `24-253` | 离线写入 `iphone-cli-daemon`、合并 `/System/Library/xpc/launchd.plist`、重签 `.sig` 及构建独立 trust cache 模块 |
| `iphone-cli/Sources/IPhoneFirmwareAnalysis/RootFS/RootFSInjection.swift` | `18-75` | `regular` preset 下向 `/sbin/launchd` 追加 `LC_LOAD_WEAK_DYLIB /icl -> /usr/lib/iphone-cli-injection.dylib` |
| `iphone-cli/Guest/Sources/GuestInjection/injection.c` | `36-155` | `iphone-cli-injection.dylib` 的 `__DATA,__interpose` 透传条件与潜在双注入冲突边界 |
| `iphone-cli/Sources/IPhoneFirmwareAnalysis/RootFS/RootFSPatcher.swift` | `40-41` | VM 启动期未裁剪与裁剪后的 CPU 占用（4.3–5.2 核 vs 0.4 核）与任务排队耗时实测记录 |
| `iphone-cli/Sources/IPhoneHostFirmware/PatchedFirmwareBuilder.swift` | `981-1005` | 串联 `RootFSPatcher.installDaemon`、`installInjection`（仅 `isRegular`）、`installVMAppleKRW` 与 `signJobs` 的完整构建链 |
