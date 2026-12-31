# Stage 10：SystemHook 执行环境激活（`RLXEngineStageSystemHookActivation`）

## 阶段定位与元信息

| 属性 | 取值 |
| --- | --- |
| **阶段序号** | Jailbreak 序列第 10 步（共 12 步）；总注册表 `stages[]` 第 11 项（跳过 Removal 专属阶段后按执行顺位为第 10 步） |
| **阶段枚举** | `RLXEngineStageSystemHookActivation`（`RelaxinEngine/Engine/RLXEngineTaskUpdate.h`） |
| **展示名称** | `"SystemHook activation"`（`RelaxinEngine/Engine/RLXEngineStageRegistry.m:86-89`） |
| **Task 类** | `RLXSystemHookActivationTask`（继承自 `RLXEngineTask`） |
| **所属分支** | 仅 `RLXEngineStageBranchJailbreak`（Removal 分支不执行本阶段） |
| **前置依赖** | Stage 06 已解包 BaseBin（含 `<JBROOT>/basebin/systemhook.dylib`）并落盘 `tweakInjectionEnabled` 对应的 `.safe_mode` / `present` 状态；Stage 07 已随机化并发布 BaseBin CDHash 至运行时 trust cache；Stage 08 已将 `appJITEnabled`（`markAppsAsDebugged`）与 `jetsamMultiplier` 经 boomerang 发布给 PID 1 的 `launchdhook.dylib`（处于 `firstLoad == true` 态），并在注入 `opainject` 前临时调用 `exec_set_patch(false)`；Stage 09 已确认 `jailbreakd` 完成端口 check-in（`JBS_ROOTHIDE_JAILBREAKD_CHECKIN_STATUS`） |
| **核心产出** | 验证 `<JBROOT>/basebin/systemhook.dylib` 可读；调用 `exec_set_patch(true)` 恢复当前引导进程子进程的 stock-dyld 预备修补策略（通过 `jailbreakd` 授予 `CS_GET_TASK_ALLOW`）；为当前进程配置 `DYLD_SHARED_REGION=use`（iOS 18.4+，不覆盖已有值）、`DYLD_IN_CACHE=0`、`DISABLE_TWEAKS=1` 与 `DYLD_INSERT_LIBRARIES=<JBROOT>/basebin/systemhook.dylib` 供 Stage 11/12 子进程继承；向 `/System/Library/CoreServices/iconservicesagent` 发送 `SIGKILL` 刷新图标缓存；全系统范围的 `launchd` 侧注入则延后至 Stage 12 Userspace Reboot 后由 `launchdhook` 在 `firstLoad == false` 路径下正式激活 |
| **错误码** | `RLXEngineErrorCodeSystemHookActivationFailed`（`RLXEngineErrorDomain`） |
| **日志分类** | `SystemHookActivation`（Engine 层）、`SYSTEMHOOK_LOG_ERROR` / `SYSTEMHOOK_LOG_DEBUG`（`systemhook.dylib` syslog 后端）、`JBLogError` / `JBLogDebug`（`launchdhook` / `jailbreakd` / `libjailbreak`） |
| **核心源码** | `RelaxinEngine/Stages/Runtime/RLXSystemHookActivationTask.h/.m`、`Vendor/Dopamine/BaseBin/systemhook/src/*`、`Vendor/Dopamine/BaseBin/launchdhook/src/*`、`Vendor/Dopamine/BaseBin/jailbreakd/src/*`、`Vendor/Dopamine/BaseBin/hookd/src/main.c`、`Vendor/Dopamine/BaseBin/forkfix/src/main.c`、`Vendor/Dopamine/BaseBin/roothidehooks/*`、`Vendor/Dopamine/BaseBin/watchdoghook/src/main.m` |

> 上下文说明：RelaxinBase 面向虚拟化运行环境，底层内核与物理内存读写原语（KRW / phyrw）由 `iphone-cli` 虚拟机的 `phyrw` 提供（见 [Stage 04](04-kernel-access-acquisition.md) 第 5.1 节），本阶段及下层 `launchdhook` / `jailbreakd` / `systemhook` 直接基于已就绪的原语与无 kcall 运行时设施工作。

---

## 1. 阶段职责与设计目标

在 RelaxinBase 的 12 步引导流水线中，Stage 10（`RLXEngineStageSystemHookActivation`）位于 Stage 09（`RLXJailbreakdCheckinTask`）与 Stage 11（`RLXBootstrapFinalizationTask`）之间，承担着**切换运行模式、打通 stock-dyld 动态库注入链路**的关键转折职责。

要准确理解 Stage 10，必须先澄清一个架构层面的核心事实：**RelaxinBase 采用“两段式 SystemHook 激活模型”，而非由 Stage 10 直接向 PID 1 发送开启全系统注入的 XPC 命令**。

1. **为什么没有 `SET_SYSTEM_HOOK_ENABLED` 类 XPC 激活命令？**
   - 在 `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_platform.c`（第 52-58 行）中，历史遗留动作 `JBS_PLATFORM_SET_SYSTEMWIDE_DOMAIN_ENABLED` 被显式绑定到 `roothide_unsupported_request`（打印错误日志并返回 `-1`）。
   - 在 `Vendor/Dopamine/BaseBin/launchdhook/src/roothider/roothider.m`（第 163-164 行及第 435-438 行）中，当 `launchdhook.dylib` 于 Stage 08 被动态注入运行中的 PID 1 时，全局变量 `gLaunchdHookFirstLoad` 为 `true`：`gHookDylibPath` 保持为空字符串 `""`，且 `roothide_launchd___posix_spawn_prehook` 显式绕过所有常规注入逻辑直接调用 `__posix_spawn_orig_wrapper`，确保 **Userspace Reboot 完成之前绝不触发全系统进程的 SystemHook 注入**。
2. **Stage 10 的直接职责（Pre-Userspace-Reboot 引导期作用域）**：
   - 在 Stage 09 确认 `jailbreakd` 接管服务器端口之后，立即为**当前引导进程（Relaxin 主程序）即将派生的子进程**激活 SystemHook 运行环境。
   - 恢复 `exec_set_patch(true)`（此前 Stage 08 为避免 `opainject` 在 `jailbreakd` 就绪前挂死而调用了 `exec_set_patch(false)`），使得 Stage 11 的 `rlx_run_icli`、`exec_cmd_trusted`（执行 `icli`、`dash`、`updatelinks.sh`）以及 Stage 12 的 `exec_cmd_roothide_spawn`（启动 `jbctl reboot_userspace`）所派生的子进程均由 `jailbreakd` 在挂起窗口内授予 `CS_GET_TASK_ALLOW`，促使未修改的原生 `dyld`（stock dyld）尊重 `DYLD_INSERT_LIBRARIES` 等环境变量。
   - 配置 `DYLD_IN_CACHE=0`、`DYLD_SHARED_REGION=use`（iOS 18.4+）、`DISABLE_TWEAKS=1` 与 `DYLD_INSERT_LIBRARIES=<JBROOT>/basebin/systemhook.dylib`，令 Stage 11/12 的引导工具链在加载 `systemhook.dylib` 获得沙盒扩展、信任缓存、路径重定向、`hookd` 与 `forkfix` 支持的同时，**严格禁止加载第三方 Tweak（`TweakLoader.dylib`）**，防止插件干扰 bootstrap 包安装或触发死锁。
   - 重启 `iconservicesagent`，清理旧图标服务缓存，为 Stage 11 安装/更新包管理器应用后的图标注册做好准备。
3. **Stage 10 之后的延展生命周期（Post-Userspace-Reboot 全系统作用域）**：
   - 当 Stage 12 触发 Userspace Reboot 后，PID 1 带着 `RELAXIN_INITIALIZED=1` 与 `DYLD_INSERT_LIBRARIES=<JBROOT>/basebin/launchdhook.dylib` 重新启动自身，此时 `firstLoad == false`。`launchdhook` 将 `<JBROOT>/basebin/systemhook.dylib` 重命名为代际化的 `systemhook-<jbrand>.dylib`，通过 `unsandbox("/usr/lib", ...)` 映射到 `/usr/lib/` 命名空间并更新 `gHookDylibPath`，随后通过 `posix_spawn` 钩子将 `systemhook` 递归传播到整个用户空间进程树，正式串联起 ElleKit / Tweak 加载、`hookd`、`forkfix`、`roothidehooks`、`watchdoghook` 与 `idownloadd` 的完整运行时体系。

---

## 2. 端到端执行流程

### 2.1 两段式 SystemHook 激活全景流程

```mermaid
flowchart TD
    S08["Stage 08: RLXLaunchdHandoffTask\n发布 appJIT/jetsamMultiplier, exec_set_patch(false)\nopainject 注入 launchdhook (firstLoad=true)"] --> S09["Stage 09: RLXJailbreakdCheckinTask\n轮询 JBS_ROOTHIDE_JAILBREAKD_CHECKIN_STATUS\n等待 jailbreakd 接管服务端口"]
    S09 --> S10A["Stage 10: RLXSystemHookActivationTask execute"]
    S10A --> S10B{"access(JBROOT/basebin/systemhook.dylib, R_OK) == 0?"}
    S10B -- "否" --> E1["返回 RLXEngineErrorCodeSystemHookActivationFailed\nphase=locate_systemhook"]
    S10B -- "是" --> S10C["exec_set_patch(true)\n启用 exec_cmd_roothide_spawn 子进程 CS_GET_TASK_ALLOW 预备"]
    S10C --> S10D["setenv 配置当前引导进程环境:\niOS 18.4+ DYLD_SHARED_REGION=use (不覆盖)\nDYLD_IN_CACHE=0, DISABLE_TWEAKS=1\nDYLD_INSERT_LIBRARIES=JBROOT/basebin/systemhook.dylib"]
    S10D --> S10E["killall(/System/Library/CoreServices/iconservicesagent, SIGKILL)"]
    S10E --> S11["Stage 11: RLXBootstrapFinalizationTask\n通过 exec_cmd_roothide_spawn / rlx_run_icli 派生子进程\n继承 envp -> jailbreakd 授予 CS_GET_TASK_ALLOW -> 加载 systemhook (无 Tweaks)"]
    S11 --> S12["Stage 12: RLXUserspaceRebootTask\n启动 jbctl reboot_userspace -> PID 1 重新 posix_spawn /sbin/launchd"]
    S12 --> PR1["Post-Reboot PID 1: launchdhook (firstLoad=false)\n重命名为 systemhook-JBRAND(-GEN).dylib 并 unsandbox 至 /usr/lib"]
    PR1 --> PR2{"是否已派生 /usr/libexec/xpcproxy?"}
    PR2 -- "尚未 (gInEarlyBoot=true)" --> PR3["直接放行 __posix_spawn_orig_wrapper"]
    PR2 -- "已到达 (early_boot_done)" --> PR4["全系统 posix_spawn 注入 /usr/lib/systemhook-JBRAND.dylib\n按规则启用 Tweaks / hookd / forkfix / roothidehooks / watchdoghook"]
```

### 2.2 Stage 10 本地执行顺序逐行拆解

`RLXSystemHookActivationTask` 实现于 `RelaxinEngine/Stages/Runtime/RLXSystemHookActivationTask.m`（第 39-81 行），执行过程高度线性且无分支回退：

1. **定位与可读性校验（第 46-56 行）**：
   - 通过 `JBROOT_PATH("/basebin/systemhook.dylib")` 解析出运行期有效路径 `systemHookPath`（其底层读取 Stage 06 发布的 `gSystemInfo.jailbreakInfo.rootPath`）。
   - 记录日志 `"activating SystemHook with stock dyld"`，随后调用 `access(systemHookPath, R_OK)` 验证动态库文件存在且可读。
   - 若不可读，取 `errno ?: ENOENT`，记录错误日志并调用 `rlx_systemhook_activation_error(@"locate_systemhook", status)` 立即返回失败。
2. **启用 stock-dyld 子进程预备修补（第 60-65 行）**：
   - 调用 `exec_set_patch(true)`（定义于 `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m:551-553`，将文件内静态标志 `execPatchEnabled` 置为 `true`）。
   - 其直接作用对象是当前引导进程中所有通过 `exec_cmd_roothide_spawn` 派生子进程的路径（包括 `RLXCommand.m:83` 的 `rlx_run_command` / `rlx_run_icli`、`libjailbreak/src/util.c:1052` 的 `exec_cmd` / `exec_cmd_trusted`，以及 Stage 12 `RLXUserspaceRebootTask.m:129` 启动 `jbctl`）：
     - 在 `exec_cmd_roothide_spawn`（`common.m:555-611`）中，若本进程尚未加载 `systemhook.dylib`（`dlopen("systemhook.dylib", RTLD_NOLOAD) == NULL`）且 `execPatchEnabled == true`，则先调用 `jbclient_trust_executable_recurse(path, NULL)` 递归信任目标可执行文件及其依赖库。
     - 接着向 `posix_spawnattr_t` 追加 `POSIX_SPAWN_START_SUSPENDED` 标志以挂起态创建子进程。
     - 创建成功后调用 `jbdSpawnPatchChild(pid, shouldResume)` 发送 `JBD_MSG_SPAWN_PATCH_CHILD` 给 `jailbreakd`。
     - `jailbreakd/src/server.m:66-85` 校验 `proc_get_ppid(pid) == clientPID` 后调用 `roothide_patch_proc(pid)` -> `proc_patch_csflags(pid)`，为挂起的子进程内核 `csflags` 写入 `CS_GET_TASK_ALLOW`，随后若 `shouldResume == true` 则发送 `SIGCONT` 恢复子进程执行。
     - 这一设计解释了阶段间严格的时序耦合：Stage 08 必须在调用 `opainject` 前调用 `exec_set_patch(false)`（因为当时 PID 1 尚未注入 `launchdhook`，`jailbreakd` 尚未启动）；Stage 09 必须等待 `jailbreakd` check-in 成功；Stage 10 才能安全开启 `exec_set_patch(true)`。
3. **配置当前引导进程的动态链接器环境变量（第 67-76 行）**：
   - `if (__builtin_available(iOS 18.4, *)) { setenv("DYLD_SHARED_REGION", "use", 0); }`：仅在未预设 `DYLD_SHARED_REGION` 时写入 `"use"`（`overwrite = 0`），避免在 iOS 18.4+ 关闭 `DYLD_IN_CACHE` 时意外脱离共享区域映射。
   - `setenv("DYLD_IN_CACHE", "0", 1)`：强制子进程使用独立 `/usr/lib/dyld` 而非 dyld shared cache 内联的 dyld，确保原生 dyld 在具备 `CS_GET_TASK_ALLOW` 时解析 `DYLD_INSERT_LIBRARIES`，并规避 dsc `__DATA_CONST:__const` 区域 `vm_protect(R|W)` 保护失败问题。
   - `setenv("DISABLE_TWEAKS", "1", 1)`：屏蔽子进程内 `systemhook.dylib` 加载 `TweakLoader.dylib`，使 Stage 11 的包安装与脚本工具处于纯净引导态。
   - `setenv("DYLD_INSERT_LIBRARIES", systemHookPath, 1)`：将 `<JBROOT>/basebin/systemhook.dylib` 写入当前进程 `environ`，由 `rlx_run_command` / `exec_cmd` / `exec_cmd_roothide_spawn` 透传给后续所有子进程。
4. **重启 `iconservicesagent`（第 78 行）**：
   - 调用 `killall("/System/Library/CoreServices/iconservicesagent", SIGKILL)`（实现于 `libjailbreak/src/util.c:1903-1943`，遍历 `CTL_KERN/KERN_PROC_ALL` 并通过 `KERN_PROCARGS2` 精确匹配可执行路径发送 `SIGKILL`），促使 `launchd` 按需重新拉起图标服务代理。
   - 打印 `"SystemHook activation completed policy=stock-dyld"` 并返回 `nil`。

### 2.3 Userspace Reboot 后 PID 1 的全系统激活序列

Stage 12 发起 Userspace Reboot 时，PID 1 捕获自我派生 `posix_spawn("/sbin/launchd", ...)`（`launchdhook/src/spawn_hook.c:94-137`）：

1. **重启前清理与交接**：设置 `gInEarlyBoot = true`，在 iOS 19.0+ 上执行 `hookd_provider_teardown()` 终止旧 `hookd` 实例，调用 `boomerang_stash_primitives()` 暂存原语，强制卸载 `/System/Developer`（iOS 17+）或 `/Developer`，若有待生效的 `STAGED_JAILBREAK_UPDATE` 则调用 `jbupdate_basebin`，最后使用 `environ`（其中已包含 Stage 08 写入的 `DYLD_INSERT_LIBRARIES=<JBROOT>/basebin/launchdhook.dylib` 与 `RELAXIN_INITIALIZED=1`）以 `POSIX_SPAWN_START_SUSPENDED` 启动新 `launchd`（`roothider.m:344-349`），由 `boomerang` 通过 `unrestrict(1, roothide_patch_proc, true)` 完成新 PID 1 的 `CS_GET_TASK_ALLOW` 注入并恢复运行。
2. **新 PID 1 加载 `launchdhook.dylib`（`firstLoad == false`）**：
   - `launchdhook/src/main.m:142-167` 检测到环境变量 `RELAXIN_INITIALIZED` 存在，判定 `firstLoad = false`、`gInEarlyBoot = true`，恢复原语并启动 trust cache owner 与 `hookd_provider_init()`（iOS 19.0+），安装 XPC/Daemon/Spawn/IPC/Jetsam 钩子。
   - `roothide_launchd_postinit(false)`（`launchdhook/src/roothider/roothider.m:158-205`）执行全系统 SystemHook 发布：
     - 扫描 `<JBROOT>/basebin` 确定当前最高代际号 `latestGeneration`（规则由 `systemhook_generation.h` 定义：初代为 `systemhook-%016llX.dylib`，后续更新代际为 `systemhook-%016llX-%llu.dylib`）。
     - 若存在未品牌化文件 `<JBROOT>/basebin/systemhook.dylib`：若初代名称尚未占用则移动到初代名，否则递增到首个未被本地和 `/usr/lib/` 占用的代际名 `systemhook_next_update_path()`。这是因为内核 namecache 别名可跨 Userspace Reboot 存活，保持旧 source vnode 不变而仅为新载荷分配新 basename 可防止别名陈旧冲突。
     - 调用 `unsandbox("/usr/lib", systemhookFilePath)`（iOS 16.4+ 走 `unsandbox2`，更早走 `unsandbox1`）将该文件暴露为 `/usr/lib/systemhook-<jbrand>[-<gen>].dylib`，并写入 `gHookDylibPath`。
     - 在 iOS 16.0+ 上额外挂钩 `bind`（解决临时端口 0 绑定异常），随后调用 `initJailbreakd(false)` 拉起携带 `RESPAWN_REQUIRED=1` 的新 `jailbreakd`。
3. **跨过 `gInEarlyBoot` 门控并接管全系统 `posix_spawn`**：
   - `spawn_hook.c:142-151` 保持放行所有早于 `/usr/libexec/xpcproxy` 的进程，一旦检测到 `launchd` 派生 `/usr/libexec/xpcproxy`，立即调用 `early_boot_done()`（`gInEarlyBoot = false`），自此包括该 `xpcproxy` 在内的全部非黑名单进程都会被 `posix_spawn_hook_shared` 注入 `gHookDylibPath` 并向上下游递归传播。

### 2.4 目标进程内 `systemhook.dylib` 构造器执行时序

每当一个进程经由 Stage 10/11 引导路径或 Post-Reboot `launchd`/子进程 `posix_spawn` 路径加载 `systemhook.dylib` 时，`__attribute__((constructor)) initializer()`（`Vendor/Dopamine/BaseBin/systemhook/src/main.c:1015-1186`）按以下严格顺序执行：

```mermaid
sequenceDiagram
    participant Child as "目标进程 (dyld 加载 systemhook.dylib)"
    participant SH as "systemhook initializer()"
    participant PID1 as "PID 1 (launchdhook jbserver)"
    participant Hookd as "hookd (iOS 19.0+)"
    participant Loader as "辅助库与 TweakLoader"

    Child->>SH: "进入 constructor initializer()"
    SH->>SH: "1. 检查 credential_escrow / setid_donor 协议 (命中则 _exit)"
    SH->>SH: "2. roothide_init(): 清理 DYLD_IN_CACHE/DYLD_SHARED_REGION, 记录 gHookDylibPath"
    alt "WebKit WebContent / CaptivePortal"
        SH->>PID1: "3a. JBSERVER_MACH_CHECKIN (直连 Mach 绕过沙盒 XPC 限制)"
    else "其他普通/系统进程"
        SH->>PID1: "3b. JBS_SYSTEMWIDE_PROCESS_CHECKIN (XPC)"
    end
    PID1-->>SH: "返回 JB_RootPath, JB_BootUUID, 3条沙盒扩展, gFullyDebugged, gUsesSPTM\n(并完成 cs_allow_invalid / setid / Protobox 过滤清除 / TXM custom trust)"
    alt "check-in 失败"
        SH->>Child: "若为 setid/混合身份则 _exit(126); 否则 return 退出注入"
    else "check-in 成功"
        SH->>SH: "4. consume_tokenized_sandbox_extensions()"
        SH->>SH: "5. SPTM+PMAP_CS_APP_STORE 进程: txm_trust_runtime_init() 重绑定 vm_remap"
        SH->>SH: "6. 若 DYLD_INSERT_LIBRARIES 仅含自身则 unsetenv 隐藏痕迹"
        opt "iOS 19.0+ 且无 com.apple.private.cs.debugger"
            SH->>PID1: "7. 初始化 hookd 传输层 (8槽位 reply port) 并挂钩 mach_vm_protect / _vm_protect"
            SH->>Hookd: "后续代码写入经 PID 1 转发 JBSERVER_MACH_HOOKD_SEND_MSG"
            SH->>SH: "注册 image_loaded 回调 (为 ElleKit 注入 EKHookMemoryRaw) 与 jb_memory_hooks"
        end
        SH->>SH: "8. 挂钩 __posix_spawn / __execve (iOS 15 用 *_with_filter), 重定向 __fcntl 到 dyld"
        SH->>SH: "9. PAC 重签名挂钩 dyld dlsym -> 拦截 sandbox_apply 补消费沙盒扩展"
        SH->>Loader: "10. roothide_init_with_checkin(): 挂钩 dlopen*, 重定向路径, 加载 roothideinit.dylib"
        SH->>Loader: "11. 按需加载 forkfix / roothidehooks / watchdoghook / debugserver ptrace / arm64 csops+necp"
        SH->>Loader: "12. roothide_init_with_executable() 加载 roothidepatch.dylib"
        opt "should_enable_tweaks() == true"
            SH->>Loader: "13. dlopen(JBROOT/usr/lib/TweakLoader.dylib, RTLD_NOW) 后 dlclose"
        end
    end
```

---

## 3. 核心机制与底层原理

### 3.1 `DYLD_INSERT_LIBRARIES` 递归传播、`envbuf` 与子进程准备协议

`systemhook.dylib` 与 `launchdhook.dylib` 共享同一套核心传播引擎 `spawn_exec_hook_common()`（`Vendor/Dopamine/BaseBin/systemhook/src/common.c:103-393`）和环境变量缓冲区库 `envbuf.c`（`envbuf_mutcopy`、`envbuf_getenv`、`envbuf_setenv`、`envbuf_unsetenv`、`envbuf_free`），仅在外层 prehook / posthook 委托上区分 PID 1 与普通进程：

1. **三层拦截调用链**：
   - **PID 1（`launchdhook`）**：`roothide_launchd___posix_spawn_prehook` -> `__posix_spawn_hook` -> `posix_spawn_hook_shared` -> `spawn_exec_hook_common` -> `roothide_launchd___posix_spawn_posthook` -> `__posix_spawn_orig_wrapper`（在调用 `SYS_posix_spawn` 前后暂停/恢复 `launchd` 的 crashreporter 异常端口，防止异常端口被子进程继承）。
   - **普通已注入进程（`systemhook`）**：`__posix_spawn_hook`（或 iOS 15 的 `__posix_spawn_hook_with_filter`）-> `roothide_systemhook___posix_spawn_prehook` -> `posix_spawn_hook_shared` -> `spawn_exec_hook_common` -> `roothide_systemhook___posix_spawn_posthook` -> `__posix_spawn_orig`。
   - **`execve` 双轨兼容（`roothider_main.c:325-397`）**：优先把 `execve` 转换为带 `POSIX_SPAWN_SETEXEC` 标志的 `posix_spawn` 以复用全部信任与准备逻辑；若目标进程因沙盒仅允许 `execve` 而拒绝 `posix_spawn`（返回 `EPERM`，例如 iOS 15 `configd`）且具备 `process-fork` 权限，则回退到 `execve_hook_shared` + `roothide_systemhook___execve_posthook`，通过 `jbdExecTraceStart` / `jbdExecTraceCancel` 令 `jailbreakd` 以追踪方式在 `execve` 完成瞬间执行 `roothide_patch_proc`。

2. **注入豁免与双黑名单机制**：
   - **系统稳定性硬编码黑名单**（`common.c:66-80`，`spawn_config_for_executable` 返回 `0`，跳过注入、信任与修补）：
     - `/System/Library/Frameworks/GSS.framework/Helpers/GSSCred`
     - `/System/Library/PrivateFrameworks/DataAccess.framework/Support/dataaccessd`
     - `/System/Library/PrivateFrameworks/IDSBlastDoorSupport.framework/XPCServices/IDSBlastDoorService.xpc/IDSBlastDoorService`
     - `/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesAirlockService.xpc/MessagesAirlockService`
     - `/System/Library/PrivateFrameworks/MessagesBlastDoorSupport.framework/XPCServices/MessagesBlastDoorService.xpc/MessagesBlastDoorService`
   - **基础设施直通**（`roothider.m:367-369`）：PID 1 对 `/basebin/jailbreakd` 与 `/basebin/hookd` 直接放行 `__posix_spawn_orig_wrapper`，杜绝递归依赖死锁。
   - **DriverKit 豁免**：`posix_spawnattr_getprocesstype_np(&attr, &proctype)` 检测到 `POSIX_SPAWN_PROC_TYPE_DRIVER`（`0x700`）时，既不插入 `DYLD_INSERT_LIBRARIES`，也不做挂起修补。
   - **Choicy / SafeMode 环境变量协同**（`common.c:154-174` 与 `roothider_common.c:83-109`）：检测到 `_SafeMode=1` 或 `_MSSafeMode=1` 时调用 `allow_inject_with_safe_mode(path)`；仅当调用者为 PID 1 且目标是普通可移除 App（不含 `_TrollStoreLite` 标记）或位于根分区 `/` 的系统进程时，才阻止注入并主动清理环境变量中的 `gHookDylibPath`、`_SafeMode`、`_MSSafeMode`；对其派生的子进程或 TrollStore Lite 应用仍保持注入。
   - **RootHide 应用黑名单**（`libjailbreak/src/roothider/blacklist.m:73-110` 与 `launchdhook/src/roothider/roothider.m:380-433`）：读取 `<JBROOT>/var/mobile/Library/RootHide/RootHideConfig.plist` 中的 `appconfig[bundleID]`（`builtin_apps()` 强制豁免 `com.aapl.relaxin` 及 `<JBROOT>/basebin/.AppIdentifier`）。命中黑名单时 PID 1 跳过 SystemHook 注入并清理 `_SafeMode`/`_MSSafeMode`；但若该黑名单应用带有 `_TrollStoreLite` 标记，PID 1 仍会预先执行 `trustcache_add_directory` 信任整个 App bundle，并在挂起启动窗口中调用 `apply_trollstore_lite_spawn_custom_trust(pid, path)` 补施 `jb.pmap_cs.custom_trust`，避免其在无 `systemhook` check-in 的情况下因 TXM/PMAP_CS 校验失败崩溃。

3. **Suspend-Prepare-Complete 原子准备与 TXM Exec 信任租约**：
   - 在 `posthook` 中（`roothider_main.c:218-323` 及 `roothider.m:254-308`），所有非 DriverKit 进程在真正调用 `SYS_posix_spawn` 前都会被强制附加 `POSIX_SPAWN_START_SUSPENDED` 标志并调用 `jbdSpawnPrepare`：
     - 若处于 SPTM 环境且目标可执行文件携带 `jb.pmap_cs.custom_trust == "PMAP_CS_APP_STORE"`，`jailbreakd` 的 `txm_exec_trust_begin`（`jailbreakd/src/txm_exec_trust.m`）会为该 vnode 的 trust pair 申请一个引用计数的临时信任租约（`cs_trust_prepare`），并挂接 `DISPATCH_SOURCE_TYPE_PROC / DISPATCH_PROC_EXIT` 监视器确保调用者意外退出时自动归还租约。
     - 若带有 `POSIX_SPAWN_SETEXEC` 标志，向 `jailbreakd` 发送 `JBD_MSG_SPAWN_EXEC_START`，由 `exec_patch.m` 注册 `kqueue(EVFILT_PROC, NOTE_EXEC | NOTE_EXIT)`，等待内核完成 `exec` 映射后再异步执行 `roothide_patch_proc`、回调 `txm_exec_trust_complete_exec` 并 `SIGCONT`。
     - 环境变量拷贝中若存在 `DYLD_INSERT_LIBRARIES`，强制写入 `DYLD_IN_CACHE=0`（iOS 18.4+ 若未设置再写入 `DYLD_SHARED_REGION=use`），并在普通进程侧额外调用 `trust_insert_libraries(envc)` 递归信任用户自定义插入的其他动态库。
   - `SYS_posix_spawn` 返回后立即恢复调用方传入的原始 `attr` flags，并调用 `jbdSpawnComplete`：通过 `JBD_MSG_TXM_EXEC_TRUST_END` 校验目标进程的 `textvp`、主信任对地址和 `TXM_LOCAL_SIGNING_TRUST_LEVEL` 后归还租约，再经 `JBD_MSG_SPAWN_PATCH_CHILD` 授予 `CS_GET_TASK_ALLOW` 并 `SIGCONT`（若调用者原本即要求 `POSIX_SPAWN_START_SUSPENDED`，则保持挂起且由 `posix_spawn_hook_shared` 额外调用 `set_process_debugged(*pid, false)` 以兼容 Frida 等调试器附着）。

4. **iOS 17.6+ 非 root Persona 提权修复与 Relaxin 自持 Saved Root**：
   - `common.c:212-286` 与 `jbdomain_systemwide.c:1244-1378`：针对 iOS 17.6+ 禁止非 root 进程使用 `persona 99` 覆写为 `uid=0`/`gid=0` 的限制，`spawn_exec_hook_common` 截获此类请求（拒绝 `SETEXEC`、纯 gid=0 请求或无 SystemHook 环境），临时把 `pspi_uid`/`pspi_gid` 改写为 `501` 并挂起启动子进程，随后调用 `jbclient_persona_fix` 由 PID 1 校验调用者的 `com.apple.private.persona-mgmt` entitlement 与直系父子关系（`pptr == callerProc`），经 `proc_ucred_update_content` 写入目标身份、更新 `svuid`/`svgid`、清除 `P_SUGID` 并恢复子进程。
   - `common.c:288-293`：当 PID 1 派生 Relaxin 主程序自身（经 `is_removable_bundle_path` 与 `is_relaxin_executable_path` 双重匹配 bundle 路径与 `.AppIdentifier`）时，自动附加 `persona 99` 的 `uid=0, gid=0` 覆写，使 Relaxin 启动后可降权 euid 同时保留 saved root 供越狱后管理操作使用；并在 check-in 阶段由 PID 1 授予 `CS_PLATFORM_BINARY | CS_INSTALLER`。

### 3.2 Tweak 加载门控（`should_enable_tweaks`）、ElleKit 接入与 `hookd` 架构

#### 1. `should_enable_tweaks()` 决策逻辑（`systemhook/src/main.c:903-956`）

只有当全部 6 项门控条件均通过时，`systemhook.dylib` 才会在构造器末尾执行 `dlopen(JBROOT_PATH("/usr/lib/TweakLoader.dylib"), RTLD_NOW)` 并随即 `dlclose`（TweakLoader 自身仅负责扫描并加载 Tweak 列表，被加载的 Tweak 镜像会留在进程地址空间内）：

| 判定顺序 | 检查项 | 命中结果 | 设计目的 |
| --- | --- | --- | --- |
| 1 | `access(JBROOT_PATH("/basebin/.safe_mode"), F_OK) == 0` | 返回 `false` | 响应 Manifest `tweakInjectionEnabled == NO`、用户运行期切换或 `watchdoghook` 自动触发的安全模式 |
| 2 | `getenv("DISABLE_TWEAKS") == "1"` | 返回 `false` | Stage 10 为引导期子进程显式注入；`idownloadd.plist` 及 CLI 用户亦可按进程关闭 Tweak |
| 3 | `getenv("_SafeMode") == "1"` 或 `getenv("_MSSafeMode") == "1"` | 返回 `false` | 兼容 Choicy / SafeMode 环境变量控制 |
| 4 | `gExecutablePath` 后缀为 `/usr/libexec/xpcproxy` | 返回 `false` | `xpcproxy` 仅负责透传 `DYLD_INSERT_LIBRARIES` 并立即 `exec` 目标服务，绝不加载 Tweak |
| 5 | `is_relaxin_executable_path(gExecutablePath)` | 返回 `false` | 防止越狱检测绕过类 Tweak 破坏 Relaxin 自身功能 |
| 6 | iOS 16.0+ 精确匹配 `/usr/libexec/logd`、`/usr/libexec/logd_helper`、`/usr/sbin/notifyd`、`/usr/libexec/usermanagerd` | 返回 `false` | 避免 dyld 在加载 `TweakLoader` 时卡死或引发 `logd -> logd_helper -> TweakLoader -> CFBundleGetMainBundle -> logd` 循环死锁 |

#### 2. iOS 19.0+ `hookd` 代理写代码页与 ElleKit 集成机制

在 iOS 19.0+（SPTM/TXM 强约束）上，不具备 `com.apple.private.cs.debugger` entitlement 的进程无法直接以本地 `vm_protect(VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)` 修改可执行页并切回 `VM_PROT_EXECUTE`。RelaxinBase 通过 **PID 1 中继 + 独立高权限守护进程 `hookd`** 解决该问题，全程不依赖内核函数调用（kcall）：

```mermaid
flowchart LR
    EK["ElleKit / litehook / jb_memory_hooks\n调用 EKHookMemoryRaw 或 patch_code"] --> SH["systemhook (目标进程)\n8槽位原子 reply port 池\ninline mach_msg2_overwrite_inline"]
    SH -- "JBSERVER_MACH_HOOKD_SEND_MSG\n(直连 launchd 端口)" --> P1["PID 1 (launchdhook)\njbserver_mach.c 写入权威 clientPid + pidVersion\nlaunchd_hookd_send_msg (互斥锁 + waitpid_inline 保活)"]
    P1 -- "Mach RPC (仅 callerPid==1 允许)" --> HD["hookd 守护进程\nEntitlements: platform-application,\ncom.apple.private.cs.debugger, task_for_pid-allow"]
    HD --> OP["task_for_client 校验 pid+pidVersion\nvm_protect(R|W|COPY) -> vm_write -> vm_protect(R|X)"]
    OP --> IC["返回结果 -> 目标进程执行 sys_icache_invalidate"]
```

关键实现细节：
- **权限与生命周期隔离**：`hookd` 具备 `task_for_pid-allow` 与 `com.apple.private.cs.debugger`（`hookd/entitlements.plist`），由 `launchdhook/src/hookd_provider.c` 懒启动；启动时显式传入 `_SafeMode=1` 避免递归加载 Tweak，并经 `registered_ports[2]` 向 PID 1 报到其 `server_port`；`ensure_hookd_running_locked` 使用内联系统调用 `waitpid_inline(..., WNOHANG)` 检测存活，避免触发被 hook 的常规 libc 符号导致重入。
- **防伪造身份校验**：`systemhook_hookd_send_msg` 将请求封装进 `jbserver_mach_msg_hookd_send_msg` 发往 PID 1；`jbserver_mach.c:168-171` 强制使用内核签发的 Mach audit trailer 覆盖 `hookdMessage->clientPid` 与 `clientPidVersion`；`hookd/src/main.c:127-146` 严格校验 `callerPid == 1` 且 `task_for_client()` 对获取到的 task port 重新比对 `TASK_AUDIT_TOKEN` 的 `pid` 与 `pidVersion`，彻底杜绝 PID 复用的 TOCTOU 竞争与跨进程越权。
- **对 ElleKit 与外部 Hook 框架的无侵入桥接**：
  - `systemhook/src/main.c:1066-1071` 将 `litehook_hook_memory` 指向 `litehook_hook_memory_hookd`，并将进程及 dyld 内部的 `mach_vm_protect`/`_vm_protect` 重定向到 `mach_vm_protect_fixed`（仅在请求包含 `VM_PROT_EXECUTE` 或 `VM_PROT_COPY` 时转发至 `hookd_vm_protect`，普通读写保护仍走原生 trap）。
  - `systemhook/src/hookd_external.c:131-162` 注册 `_dyld_register_func_for_add_image(image_loaded)`：每当非 dyld shared cache 镜像加载时，查找符号 `EKHookMemoryRaw`，命中后直接写入 `litehook_hook_memory_hookd`，使 ElleKit 无需感知底层传输即可在 iOS 19.0+ 上安全写代码页。
  - `systemhook/src/memory_hooks.c`（在默认构建标志 `RELAXIN_LEGACY_FRIDA_HOOKS=0` 下启用，见 `systemhook/Makefile:4`）对外导出标准 ABI `jb_get_memory_hooks(JB_MEMORY_HOOKS_VERSION)`，提供按消息载荷上限分块（4 字节对齐）的 `patch_code` 与 `protect` 回调，替代老旧的扫描内联 `svc #0x80` 跳板方案。

### 3.3 `dyld` VTable 挂钩、`sandbox_apply` 重消费与 `dlopen` 递归信任

由于系统进程在 `systemhook.dylib` 构造器执行完毕之后仍可能调用 `sandbox_apply` 收紧自身沙盒，或动态 `dlopen` 未入 trust cache 的第三方库，`systemhook` 采用 **PAC 感知的 `dyld4` 虚表原地替换**（`main.c:756-796` 与 `roothider_main.c:437-504`）：

1. 在 `libdyld.dylib` 中定位 `dyld4::gDyld`（新版本）或 `dyld4::gAPIs`（旧版本），以盐值 `0x63FA` 通过 `ptrauth_auth_data` 验证虚表基址指针。
2. 短暂 `vm_protect(..., VM_PROT_READ | VM_PROT_WRITE)` 放开对应槽位（这也是必须设置 `DYLD_IN_CACHE=0` 的关键技术动因之一，见 `roothider_main.c:290-291` 注释），使用对应 PAC salt（`dlsym`: `0x839D`、`dlopen`: `0xBF31`、`dlopen_preflight`: `0xB1B6`、`dlopen_from`: `0xD48C`、`dlopen_audited`: `0xD2A5`）完成 `ptrauth_auth_and_resign`，替换后立即恢复为 `VM_PROT_READ`。
3. 所有 `dyld_*_hook` 均使用 `__attribute__((musttail))` 尾调用原始函数，保证调用栈帧和 `LR` 还原，使 dyld 内部的 `__builtin_return_address(0)` 准确指向真实调用库而非 `systemhook.dylib`（对解析 `@loader_path` 至关重要）。
4. `dyld_dlsym_hook` 精确拦截 `libsandbox.1.dylib` 对 `sandbox_apply` 的查找并返回 `sandbox_apply_hook`，在原 `sandbox_apply` 完成后立即再次调用 `consume_tokenized_sandbox_extensions(JB_SandboxExtensions)` 重新打通 `<JBROOT>` 沙盒通道。
5. `dlopen` / `dlopen_from` / `dlopen_audited` / `dlopen_preflight` 钩子在每次实际加载前（非 `RTLD_NOLOAD`）调用 `jbclient_trust_library_recurse` 将目标 dylib 及其递归依赖追加进内核/TXM trust cache。

### 3.4 `forkfix.dylib` 跨 SPTM/PPL 的分叉页表与信任同步原理

在 `arm64e` 设备上，被 `systemhook` 或 Tweak 改写过可执行页的进程如果直接执行 `fork()`，子进程会因父子页权限位/调试位或 SPTM/TXM 信任状态不匹配而崩溃。`systemhook/src/main.c:1121-1126` 在确认 `sandbox_check(getpid(), "process-fork", SANDBOX_CHECK_NO_REPORT, NULL) == 0` 后自动加载 `forkfix.dylib`：

1. **原始系统调用隔离**：`forkfix/src/main.c` 通过 `dlsym` 从已加载的 `systemhook.dylib` 获取 `litehook_hook_function` 与 `systemhook_uses_sptm`，将 `__fork` 挂钩到 `forkfix___fork` -> `forkfix_pipe_fork`；关键的 `fork`、`read`、`write`、`close` 全部走汇编封装 `ffsys_*`（`forkfix/src/syscall.S`），避免在父子同步窗口触发动态符号解析或库状态竞争。
2. **SPTM 信任租约保护窗口**：当 `gUsesSPTM == true` 时，`ffsys_fork()` 前先通过 `JBSERVER_MACH_FORK_FIX_PREPARE` 在 PID 1 建立引用计数的 `fork_trust_lease`（调用 `cs_fork_trust_prepare`）；`ffsys_fork()` 返回后父进程第一时间调用 `JBSERVER_MACH_FORK_FIX_RESTORE` 归还租约（引用计数归零时调用 `cs_trust_restore`）。
3. **双管道同步与 `vm_map_entry` 增量对齐**：
   - 子进程向 `childToParentPipe` 写 1 字节后阻塞在 `parentToChildPipe` 的 `ffsys_read`。
   - 父进程收到通知后发送 `JBSERVER_MACH_FORK_FIX` 携带 `childPID`。PID 1 的 `systemwide_fork_fix`（`jbdomain_systemwide.c`）先单趟扫描 `allproc` 定位父子 `proc` 并校验 `childProc->pptr == parentProc`，然后调用 `cs_allow_invalid(childProc, false)`，再以双指针遍历父子 `vm_map_entry` 链表（步数上限 `16384`，遇并发变化最多重试 4 轮）：对每个区间覆盖一致的子表项，仅按字节差异写回 `PROT`、`MAXPROT`、`USED_FOR_TPRO`（arm64e）与 `XNU_USER_DEBUG`（iOS 16+），并进行读回校验（`fork_fix_write_changed_flag_bytes`）。
   - **iOS 27+ `hookd` 可执行页重保护（`fork_fix_reprotect.c`）**：在 iOS 27（`xnu-13432+`）上，仅靠直接写回 `vm_map_entry` 标志位仍会在子进程首次执行已改写 COW 代码页时触发 `EXC_BAD_ACCESS` / `SIGBUS (0x32 / KERN_CODESIGN_ERROR)`。`fork_fix_pass()` 在同步标志位的同时收集所有带 `XNU_USER_DEBUG` 且具备可执行权限与可写上限的子表项区间（自动合并相邻同权限区间），随后经 PID 1 的 `hookd` 通道按 `HOOKD_MSG_MAX_SIZE` 分批对子进程执行 `RW -> 原可执行权限` 过渡，使 XNU `vm_map_protect()` 完整建立子进程的页保护状态。
   - 修复成功后父进程写 1 字节唤醒子进程；任意环节失败则写入 `/var/log/forkfix-failures.log` 并 `SIGKILL` 回收子进程。

### 3.5 专项系统组件协同：`roothidehooks`、`watchdoghook` 与 `idownloadd`

| 组件 | 注入/加载时机 | 目标进程 | 核心职责与实现机制 |
| --- | --- | --- | --- |
| `roothidehooks.dylib` | `systemhook` 按路径加载（`main.c:1129-1134`）；或通过 `load_path_hook()` 按需调用 `pathhook()` | `cfprefsd`、`lsd`、`SpringBoard`、`runningboardd` 及可改 EUID 的 jbroot 进程 / Relaxin 主程序 | `cfprefsd`：hook `__CFPrefsGetPathForTriplet` 将非系统/非白名单偏好 plist 重定向到 `jbroot`。<br>`lsd`：hook `__LSGetInboxURLForBundleIdentifier` 重定向容器 Inbox；hook `__LSServer_RebuildApplicationDatabases` 异步运行 `icli sb uicache` 自动保活越狱 App 图标（支持 `/.disable_auto_uicache` 关闭）。<br>`SpringBoard`：hook `XBSnapshotContainerIdentity.snapshotContainerPath` 与 `fcntl(F_SETPROTECTIONCLASS)` 重定向非 Apple 应用启动快照。<br>`runningboardd`：hook `-[RBProcess _allowedLockedFilePaths]` 为越狱进程放行主/共享 `.jbroot-<jbrand>` 文件锁，防止后台挂起遭 RunningBoard 强杀。<br>`pathhook()`：hook `__CFCopyHomeDirURLForUser` 重定向用户主目录。 |
| `watchdoghook.dylib` | `systemhook` 按路径加载（`main.c:1135-1137`），受 `/var/log/.disable_watchdoghook` 开关控制 | `/usr/libexec/watchdogd` | hook `IOServiceOpen` 记录 `IOWatchdog` 连接端口；hook `IOConnectCallStructMethod` 拦截 `selector == 2` 的 userspace panic 上报，转而调用 `jbclient_watchdog_intercept_userspace_panic` 写崩溃日志、保存 `WATCHDOG_PANIC_MESSAGE`、自动创建 `<JBROOT>/basebin/.safe_mode` 并解除 `basebin/present` 符号链接，随后调用 `reboot3(RB2_USERREBOOT)`（依赖 `daemon_hook.m:57-67` 放开权限检查），将整机重启降级为安全模式 Userspace Reboot。 |
| `idownloadd` | 非 `systemhook` 注入；其 plist 经 `launchdhook/src/daemon_hook.m` 注入 PID 1 `LaunchDaemons` 字典，由 Stage 11 与运行期 `icli svc` 控制启停 | 独立 root LaunchDaemon（`com.aapl.relaxin.idownloadd`） | 模板 `Vendor/Dopamine/BaseBin/_external/basebin/LaunchDaemons/idownloadd.plist` 默认 `Disabled=true` 且自带 `DISABLE_TWEAKS=1`；启动后依次执行 `bypass_jetsam_for_process`、`jbclient_initialize_primitives()`、`chdir("/")` 与 `launch_iDownload(...)`，在越狱态下提供本地调试/内核读写服务。 |

### 3.6 四个关键 Manifest 运行时选项的端到端联动

| Manifest Key | 默认值 | 写入/生效阶段 | 运行期消费位置 | 越狱后动态切换入口 |
| --- | --- | --- | --- | --- |
| `tweakInjectionEnabled` (`RLXEngineManifestTweakInjectionEnabledKey`) | `YES`（空串视为 `YES`） | **Stage 06**（`RLXBootstrapPreparer.m:196-204`）：关闭时创建 `<JBROOT>/basebin/.safe_mode` 并执行 `setBasebinDependency(false)`（删除 `<JBROOT>/basebin/present` 符号链接）；**Stage 10** 临时对引导子进程强制设 `DISABLE_TWEAKS=1` | Post-Reboot 后 `systemhook/src/main.c:903-956` 的 `should_enable_tweaks()` 检查 `.safe_mode`；`watchdoghook` 触发 panic 拦截时也会写 `.safe_mode` 并解除 `present` | `RLXPostJailbreakController -setTweakInjectionEnabled:`（增删 `.safe_mode` 并调用 `setBasebinDependency:`） |
| `appJITEnabled` (`RLXEngineManifestAppJITEnabledKey`) | `YES`（空串视为 `YES`） | **Stage 08**（`RLXLaunchdHandoffTask.m:132-135`）：写入 `gSystemInfo.jailbreakSettings.markAppsAsDebugged`，随 boomerang 传入 PID 1 | `jbdomain_systemwide.c:366-379`：可移除 App 或 `<JBROOT>/Applications` 进程 check-in 时按 `jbsetting(markAppsAsDebugged)` 决定 `fullyDebugged`，为 `true` 时 `cs_allow_invalid(proc, true)` 清除 `CS_KILL \| CS_HARD`、置 `CS_DEBUGGED`、置 `vm_map.flags.switch_protect=false` 与 `cs_debugged=true` 并允许 `pmap_cs` 无效页 | `RLXPostJailbreakController -setAppJITEnabled:` -> `jbclient_platform_jbsettings_set_bool("markAppsAsDebugged", enabled)` 实时修改 PID 1 内存 |
| `jetsamMultiplier` (`RLXEngineManifestJetsamMultiplierKey`) | `0`（消费端兜底为 `3.0x`） | **Stage 08**（`RLXLaunchdHandoffTask.m:133-135`）：写入 `gSystemInfo.jailbreakSettings.jetsamMultiplier`，随 boomerang 传入 PID 1 | `launchdhook/src/spawn_hook.c:166` 直接读取，`systemhook/src/main.c:973,990` 通过 `JBS_SYSTEMWIDE_JBSETTINGS_GET` 查询；`common.c:195-210` 在注入 SystemHook 且倍率 `> 1` 时按偏移 `+0x48` / `+0x4C` 倍增 `posix_spawnattr` 的 active/inactive Jetsam 内存上限（非 `-1` 时） | `JBS_PLATFORM_JBSETTINGS_SET` 支持运行时更新 `jetsamMultiplier`（`jbsettings.c:23-25`） |
| `idownloadEnabled` (`RLXEngineManifestIDownloadEnabledKey`) | `NO` | **Stage 11**（`RLXBootstrapFinalizationTask.m:41-52`）：依托 Stage 10 激活的 SystemHook 环境执行 `rlx_run_icli(@[@"svc", enabled ? @"enable" : @"disable", label])` | Stage 12 Userspace Reboot 后，PID 1 依据 `daemon_hook.m` 注入的 `idownloadd.plist` 与 `/var/db/com.apple.xpc.launchd/disabled.plist` 决定是否随 `RunAtLoad` 启动 `idownloadd` | `RLXPostJailbreakController -setIDownloadEnabled:`（通过 `icli svc enable/load` 或 `unload/disable` 即时启停） |

### 3.7 PPL / SPTM / TXM 与跨架构适配矩阵

| 维度 | `arm64e` + SPTM / TXM（iOS 19.0+） | `arm64e` + SPTM / TXM（iOS 17–18） | `arm64e` + PPL | 非 `arm64e`（arm64） |
| --- | --- | --- | --- | --- |
| **代码页修改路径** | 非调试器进程必须经 PID 1 转发至 `hookd`（`litehook_hook_memory_hookd` + `mach_vm_protect_fixed` + `EKHookMemoryRaw`） | 本地 `litehook` / `vm_protect(R\|W\|COPY)` 直接生效 | 本地 `litehook` / `vm_protect(R\|W\|COPY)` 直接生效 | 本地 `litehook`；写代码页会清除 `CS_VALID`，需额外挂钩 `csops`、`csops_audittoken` 与 iOS 16+ 五个 `necp_*` 系统调用并定期 `jbclient_cs_revalidate()` |
| **无效代码页授权（`cs_allow_invalid`）** | `emulateFully == false` 时仅 `pmap_cs_allow_invalid(pmap)`；App 开启 `appJITEnabled` 时完整设置 `CS_DEBUGGED` 与 `vm_map.flags` | 同左 | 同左 | 始终完整模拟（清除 `CS_KILL \| CS_HARD`、设置 `CS_DEBUGGED` 与 `vm_map.flags`，无 `pmap_cs`） |
| **自定义信任等级（`jb.pmap_cs.custom_trust`）** | `jbdSpawnPrepare` 申请 `txm_exec_trust` 租约；check-in 调用 `proc_set_txm_local_signing_trust`；`txm_trust.c` 拦截 `vm_remap` 实时协调 | 同左（若启用 SPTM 租约支持） | 直接更新 `pmap_cs_code_directory.trust` 或 `proc_set_pmap_cs_custom_trust` | 不适用（`#ifdef __arm64e__` 编译跳过） |
| **`forkfix.dylib` 机制** | 加载 `forkfix`，在 `ffsys_fork()` 前后执行 SPTM `prepare`/`restore` 信任租约并同步 `vm_map_entry` 标志 | 同左 | 加载 `forkfix`，跳过 SPTM 租约（直接返回 `0`），执行 `vm_map_entry` 同步 | 不编译/不加载（`#ifdef __arm64e__` 门控） |
| **stock-dyld 环境变量策略** | `DYLD_IN_CACHE=0` + `DYLD_SHARED_REGION=use` + `CS_GET_TASK_ALLOW` | iOS 18.4+ 同左；更早版本无需 `DYLD_SHARED_REGION=use` | `DYLD_IN_CACHE=0` + `CS_GET_TASK_ALLOW` | 同左（iOS 15 走 `*_with_filter` 免指令改写） |

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 Stage 10 本地失败点与错误诊断结构

在 `RLXSystemHookActivationTask.m` 中，仅存在一处显式返回 `NSError` 的失败点：

| 失败阶段（`phase`） | 触发条件 | 返回状态码（`status`） | 错误码与恢复建议 |
| --- | --- | --- | --- |
| `locate_systemhook` | `access(JBROOT_PATH("/basebin/systemhook.dylib"), R_OK) != 0`（文件缺失、路径解析异常或无读权限） | `errno ?: ENOENT` | `RLXEngineErrorCodeSystemHookActivationFailed`；`recoverySuggestion`: `"Reboot the device before retrying the jailbreak."` |

附带说明：
- `exec_set_patch(true)` 为内存布尔位设置，不会失败。
- `setenv(...)` 与 `killall("/System/Library/CoreServices/iconservicesagent", SIGKILL)` 未检查返回值，即使 `iconservicesagent` 当时未运行或已被系统终止，Stage 10 仍视为激活成功。

### 4.2 引擎清理与脏状态语义（`RLXEngineTaskQueue.m`）

当 Stage 10（或紧随其后的 Stage 11/12）失败中止流水线时，`RLXEngineTaskQueue`（`RelaxinEngine/Engine/RLXEngineTaskQueue.m:83-166`）会在任务循环结束后调用 `errorByFinalizingKernelAccessForContext:error:`：

1. **仅回收本地 Kernel Access，不撤销已有系统级副作用**：
   - 若 kernel access 成功关闭（`status == 0`），队列会在错误诊断中追加 `phase=kernel_access_finalize` 与 `cleanup_status=0`，但**刻意保留非 KernelAccess/PrivilegeEscalation 阶段的脏状态声明**（见第 118-126 行注释）。
   - 若 kernel access 关闭本身失败，队列追加 `cleanup_status=<status>` 与 `kernel_state_may_be_dirty=true`，并覆盖恢复建议为要求重启设备。
2. **为什么 Stage 10 失败后必须重启设备而非原地重试？**
   - 到达 Stage 10 时，Stage 07 已覆写运行时 trust cache 载体，Stage 08 已将 `launchdhook.dylib`（`gLaunchdHookFirstLoad == true`）注入 PID 1，Stage 09 已启动 `jailbreakd`，系统已经处于半激活态。
   - 更重要的是，`launchdhook/src/roothider/roothider.m:351-360` 设有显式防重入护栏：只要 `gLaunchdHookFirstLoad == true`（即尚未完成 Stage 12 Userspace Reboot），一旦用户再次启动 Relaxin 主程序，PID 1 会直接调用 `launchd_panic("reboot device due to jailbreak failure!")` 强制重启设备，防止用户在未知半引导状态下重复执行引导流水线。
   - 若 Stage 10 本身成功但 Stage 11 失败，当前引导进程已通过 `exec_set_patch(true)` 和 `setenv` 修改了自身全局环境（`DYLD_INSERT_LIBRARIES`、`DYLD_IN_CACHE`、`DISABLE_TWEAKS`），这些修改无自动回滚逻辑，会随引导进程终止或重启而清空。

### 4.3 运行期（Stage 11+ 与 Post-Reboot）SystemHook 常见异常语义

| 运行环节 | 失败表现与错误码 | 系统处置语义 |
| --- | --- | --- |
| `jbdSpawnPrepare` / `jbdSpawnComplete`（`libjailbreak/src/roothider/jailbreakd.c:377-419`） | 返回专属错误码：`201`（TXM exec trust begin 失败）、`202`（`SETEXEC` 监听注册失败）、`203`（TXM exec trust end 校验失败）、`204`（`jbdSpawnPatchChild` 失败） | 返回 `203` 或 `204` 且目标已生成时，立即对子进程发送 `SIGQUIT` + `SIGKILL` 避免未受控进程继续执行 |
| `perform_process_checkin()`（`systemhook/src/main.c:1024-1037`） | XPC 或 WebKit Mach check-in 返回非零 | 若 `setid_should_fail_closed_after_checkin_error()` 为真（存在 ruid/euid 差异、`issetugid() != 0` 或可执行文件带 `S_ISUID \| S_ISGID`），立即 `_exit(126)` fail-closed，防止半构建身份进入 `main`；普通进程则 `return` 退回无注入态继续运行 |
| iOS 19.0+ `systemhook_hookd_transport_init()`（`main.c:1060-1065`） | 获取 launchd 端口失败 | 清空 `hookd_send_msg` 并提前从 `initializer()` 返回；目标进程不会安装后续 spawn/dyld/tweak 钩子 |
| `forkfix` 异常（`forkfix/src/main.c:59-83, 173-220`） | 失败源分类为 `pipe-open`、`prepare`、`raw-fork`、`restore`、`server-fix`、`child-sync` | 使用无分配、纯 syscall 写入 `/var/log/forkfix-failures.log`，父进程 `SIGKILL` 并 `waitpid` 回收子进程后返回 `-1` |
| Post-Reboot 发布 SystemHook 失败（`roothider.m:177-190`） | 移动 `systemhook.dylib` 或 `unsandbox("/usr/lib", ...)` 失败 | 直接调用 `launchd_panic`，防止 PID 1 在缺少注入载荷的情况下继续运行 |

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

RelaxinBase 的目标运行平台是虚拟化 iOS 环境。Stage 10 激活的 SystemHook 生态能否在 VM 中真正跑通（特别是 ElleKit 改写可执行代码页、`appJITEnabled` 动态代码执行、arm64/arm64e 进程混跑以及沙盒内加载 `TweakLoader.dylib`），在很大程度上取决于虚拟 CPU、异常转发与安全子系统的行为。下文结合 `iphone-cli` 中的真实 VM 引擎与客户机验证代码进行逐项实证对照。

### 5.1 实证一：用户态 `SPRR_PERM_EL0` / `APRR_SHADOW` 指令仿真与动态代码页/JIT 可行性

- **源码实证位置**：
  - `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-user.c`（第 1-11 行注释，第 288-317 行 `boot_user_undef`）
  - `iphone-cli/Engine/core/el1_bridge.cpp`（第 103-107 行掩码定义，第 1381-1600 行 `Branch A` 用户未定义指令处理）
  - `iphone-cli/Vendor/OpenHypervisor/el1/src/cpu.c`（第 1413-1444 行 `ohv_el1_execute_for_user`）
  - `iphone-cli/Guest/Tests/Programs/copied.c`（第 1-27 行）
- **底层机制实证**：
  - 在 Apple Silicon 硬件上，用户态 JIT（例如 `pthread_jit_write_protect_np`）及运行时代码页权限切换直接依赖 Apple 私有系统寄存器 `SPRR_PERM_EL0`（A12 上为 `APRR_SHADOW`）。但在 macOS 公共 Hypervisor.framework vCPU 上，EL0 执行该 `MSR`/`MRS` 会触发未定义指令异常（`kExcBadInstruction = 2`），异常先落入 XNU EL1 处理器而非直接退出到 VMM。
  - `iphone-cli` 在引导阶段通过 `boot_user_undef()` 精确定位内核未定义指令异常处理函数末尾的 `bl exception_triage` 并替换为专属拦截指令，同时记录保存寄存器帧偏移（`x0`、`pc`、`cpsr`、`state` 寄存器）以及内核重签名函数地址 `state.sign`。
  - 当用户态执行匹配 `(user_insn & 0xffdfffe0) == (aprr ? 0xd51cf2e0 : 0xd51ef1a0)` 的 `SPRR_PERM_EL0` / `APRR_SHADOW` 读写时，`el1_bridge.cpp` 将指令与目标通用寄存器值交给 `ohv_el1_execute_for_user()`：
    - `MRS`（读）直接返回虚拟寄存器当前权限值；
    - `MSR`（写）对 `SPRR_PERM_EL0` 按 `SPRR_UMPRR`（A13 为 `SPRR_PMPRR`）掩码约束更新空间权限（`set_space`），对 `APRR_SHADOW` 则通过 `user_shadow` 更新影子值；
    - 随后推进用户态 `saved_pc += 4`，并跳转至内核自身的 `state.sign` 对修改后的异常保存帧重新签名，最后无缝返回 EL0 继续执行。
  - 在客户机用户态侧，`iphone-cli/Guest/Tests/Programs/copied.c` 通过实际测试验证了标准 Hook 改写序列在 VM 中完全畅通：`vm_protect(mach_task_self(), f, 16384, 0, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)` -> 原地写入 `0x52800040`（`mov w0, #2`）-> `vm_protect(..., VM_PROT_READ | VM_PROT_EXECUTE)` -> `sys_icache_invalidate` -> 调用改写后的函数成功返回 `2`。
- **对 Stage 10 / SystemHook 的直接结论**：
  - 实证表明 VM 完整支持用户态 `SPRR_PERM_EL0` / `APRR_SHADOW` 权限切换语义以及 `VM_PROT_COPY -> 写入 -> VM_PROT_EXECUTE -> sys_icache_invalidate` 的代码页原地修改闭环。因此 RelaxinBase 的 `appJITEnabled`（`CS_DEBUGGED` + `vm_map.flags`）、`litehook`、`hookd` 的 `apply_hook()` 以及 ElleKit 函数 Hook 在 VM 中均具备坚实的硬件仿真基础。

### 5.2 实证二：用户态指针认证（User PAC）隔离与 `arm64`/`arm64e` 混跑兼容性

- **源码实证位置**：
  - `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-user.c`（第 319-356 行 `boot_user_pauth`）
  - `iphone-cli/Vendor/OpenHypervisor/el1/include/openhyp/ohv_el1_user_pauth.h`（第 1-93 行）
  - `iphone-cli/Engine/core/el1_bridge.cpp`（第 1221 行 `slot.el1_cfg.user_pauth = kSysDbgbvr3El1`）
- **底层机制实证**：
  - 在 EL1 折叠虚拟化架构中，内核与用户态共享 `SCTLR_EL1` 的四个 PAC 使能位（bit 13, 27, 30, 31）。当运行未启用 PAC 的用户态二进制（例如普通 `arm64` 编译的越狱 CLI 工具或老旧 Tweak）时，不能像真机 EL2 那样直接关闭内核态 PAC。
  - `boot_user_pauth()` 调用 `ohv_el1_install_user_pauth()` 在内核 `__TEXT_EXEC` 的 2 KiB 对齐填充区（`ohv_el1_macho_padding`）植入一套专用用户态异常向量表，并在内核唯一的 `ERET` 出口前插桩：读取只读标志寄存器 `DBGBVR3_EL1`（由虚拟监视器在加载无 PAC 进程页表根时置位），在返回 EL0 前关闭 `SCTLR_EL1` 的 PAC 位并切换 `VBAR_EL1` 到备用向量表；任意异常重返 EL1 时，备用向量表全部 16 个入口槽第一时间重新打开 PAC 并切回主向量表，全程零 VMM 退出开销。
- **对 Stage 10 / SystemHook 的直接结论**：
  - `systemhook.dylib` 中大量面向 `arm64e` 系统进程的 PAC 操作（如 `dyld_hook_routine` 对 `dyld4::gDyld` / `gAPIs` 函数指针执行 `ptrauth_auth_and_resign`）与引导期及运行期可能存在的无 PAC 第三方二进制/插件可以在同一 VM 实例中安全共存，不会因为 EL1 折叠引起内核 PAC 签名失效或用户态异常。

### 5.3 实证三：`iphone-cli` 自身动态库注入与 ElleKit Hook 端到端实测对照

`iphone-cli` 自身内置了一套面向 `regular` 预设的轻量级注入实现（`iphone-cli/Guest/Sources/GuestInjection/`）与端到端验收脚本（`iphone-cli/Guest/Tests/check-regular.py` + `HookTest.c`），与 RelaxinBase Stage 10 激活的 SystemHook 体系形成了极佳的镜像实证：

| 对比维度 | RelaxinBase（Stage 10 + `launchdhook` + `systemhook`） | `iphone-cli` 实证（`GuestInjection` + `HookTest` + `check-regular.py`） | 实证启示 |
| --- | --- | --- | --- |
| **初始注入入口** | 运行时动态注入：`opainject` 注入 PID 1 -> Stage 10 设 `exec_set_patch(true)` + 环境变量激活引导子进程 -> Stage 12 Userspace Reboot 后 PID 1 发布 `/usr/lib/systemhook-<jbrand>.dylib` | 静态补丁预设：`launchd` 通过 Load Command 加载 `/usr/lib/iphone-cli-injection.dylib`，利用 `__DATA,__interpose` 拦截 `posix_spawn` / `posix_spawnp`（`injection.c:130-137`） | 两条路线均以 PID 1 -> `xpcproxy` -> 目标进程通过 `DYLD_INSERT_LIBRARIES` 传播作为全系统注入主干 |
| **沙盒访问与代码映射** | `JBS_SYSTEMWIDE_PROCESS_CHECKIN`（WebKit 走 Mach 回退）签发 3 条沙盒令牌（含 `com.apple.sandbox.executable`），并挂钩 `sandbox_apply` 防止二次收紧 | PID 1 调用 `sandbox_extension_issue_file("com.apple.app-sandbox.read", root)` 经环境变量 `IPHONE_CLI_JB_ACCESS` 透传，配合内核补丁 `kernel.sandbox_maps_code`（`KernelSandboxPatches.swift:16-24`）放行沙盒进程映射 `/private/var` 代码 | 实证了在 VM 沙盒进程（如 SpringBoard、Preferences）中加载 `/private/var` 下 RootHide/Rootless 动态库必须同时解决“文件可读扩展”与“代码可执行映射授权”两大约束 |
| **系统 Daemon 注入稳定性** | `systemhook/src/main.c:936-949` 对 iOS 16+ 排除 `logd`、`logd_helper`、`notifyd`、`usermanagerd` 及 `xpcproxy` 加载 `TweakLoader.dylib` | `injection.c:20-23` 注释明确记录：向全部进程加载 ElleKit `TweakLoader.dylib` 会导致 iOS 17/18 上约 50 个服务（含 `notifyd`、`configd`）卡死，故 `injection_has_tweaks()` 仅对 `.app/` 与环境内二进制加载 TweakLoader | 跨实现共同证实：向核心系统守护进程无差别加载 TweakLoader 存在真实死锁风险，RelaxinBase 的白/黑名单排除列表具有强必要性 |
| **ElleKit 函数 Hook 实测** | `systemhook` 加载 `TweakLoader.dylib`，iOS 19.0+ 自动为 ElleKit 注入 `EKHookMemoryRaw = litehook_hook_memory_hookd` | `HookTest.c` + `HookTest.plist` 分别针对 `com.apple.springboard`、`com.apple.Preferences` 与 `uname` 等加载 `libsubstrate.dylib` 调用 `MSHookFunction(uname, ...)` 改写 `nodename` 为 `"hooked"`；`check-regular.py:293-312` 在 `rootless` 与 `roothide` 布局下实测 SpringBoard、Preferences 与 `uname` 全部命中 | 证实 VM 内 `roothide` 布局（含 `.jbroot` 符号链接）与 ElleKit `MSHookFunction` 可在 SpringBoard、普通 App 与 CLI 进程中稳定生效 |
| **`DISABLE_TWEAKS=1` 抑制验证** | Stage 10 为引导进程设置 `DISABLE_TWEAKS=1`；`should_enable_tweaks()` 据此跳过 `TweakLoader.dylib` | `check-regular.py:310-311` 实测 `uname -n; DISABLE_TWEAKS=1 uname -n`，断言首次返回 `"hooked"` 且关闭后不再命中（`environment.h:29-35` 同时检查 `DISABLE_TWEAKS=1`、`_SafeMode=1`、`_MSSafeMode=1`） | 实证了环境变量关闭 Tweak 加载的语义在 VM 与 ElleKit 链路中行为一致 |
| **调试与凭据能力对照** | `systemhook` 挂钩 `debugserver` 的 `ptrace`、支持 iOS 17.6+ `persona_fix` 与 `setid_donor` | `check-regular.py:165-190` 借助 `debug.c`、`persona.c`、`setid.c`、`spawn.c` 实测 Developer Mode、`task_for_pid` 读 SpringBoard、`ptrace(PT_ATTACHEXC)` 附加 `mDNSResponder`、mobile 提权 root 与 setuid/setgid 权限位 | 为 RelaxinBase 在 VM 中运行调试器、特权工具与 setid 命令提供了独立基线验证 |

### 5.4 已验证结论与 VM 待验证边界

| 类别 | 具体项 | 当前状态与说明 |
| --- | --- | --- |
| **已通过 `iphone-cli` 实证验证** | EL0 `SPRR_PERM_EL0`/`APRR_SHADOW` 仿真、`VM_PROT_COPY` 原地写代码页、User PAC 与无 PAC 混跑、RootHide 布局下 ElleKit 对 SpringBoard/App/CLI 的 `MSHookFunction`、`DISABLE_TWEAKS=1` 抑制、`DYLD_INSERT_LIBRARIES` 传播 | 已有真实 VM 源码与自动化测试（`copied.c`、`HookTest.c`、`check-regular.py`）闭环佐证 |
| **需按目标 iOS 版本持续验证的 RelaxinBase 特有边界** | 1. **iOS 19.0+ `hookd` 并发与重连边界**：`systemhook/src/hookd_transport.c` 采用 8 槽位非阻塞 reply port，PID 1 侧 `launchd_hookd_send_msg` 采用单互斥锁串行 RPC，需在多进程并发加载大量 Tweak（高密 `EKHookMemoryRaw` 调用）场景下确认不耗尽槽位或引发启动超时。<br>2. **iOS 18.4+ / 新版 dyld 虚表槽位稳定性**：`systemhook` 硬编码了 `dyld4::gDyld`（slot 14/17/18/97/98）与 `gAPIs`（slot 13/16/17/92/93）索引及 PAC salt（`0x63FA`/`0x839D`/`0xBF31`/`0xB1B6`/`0xD48C`/`0xD2A5`），新版本 dyld 升级后必须回归核验。<br>3. **`roothidehooks` 私有符号兼容性**：`__CFPrefsGetPathForTriplet`、`__LSServer_RebuildApplicationDatabases`、`-[RBProcess _allowedLockedFilePaths]` 与 `XBSnapshotContainerIdentity` 均依赖系统私有符号，需随新 iOS 版本 VM 镜像同步验证。<br>4. **SPTM/TXM 组合下的 `forkfix` 与 `txm_exec_trust` 租约**：在启用完整 SPTM/TXM 的 VM 目标上，需重点回归 `PMAP_CS_APP_STORE` 进程 `posix_spawn`/`SETEXEC`/`vm_remap` 及多线程 `fork` 路径下的租约归还与 `vm_map_entry` 重试上限。 | 属于 RelaxinBase 独有运行时机制，未被 `iphone-cli` 静态 `regular` 预设直接覆盖，须在目标版本 VM 上开展专项端到端测试 |

---

## 6. 核心源码索引

### 6.1 RelaxinBase 源码索引

| 仓库相对路径 | 关键行号 | 核心符号 / 函数与职责 |
| --- | --- | --- |
| `RelaxinEngine/Stages/Runtime/RLXSystemHookActivationTask.h/.m` | `.m:24-85` | `RLXSystemHookActivationTask -execute`、`rlx_systemhook_activation_error`：Stage 10 入口，校验 `systemhook.dylib`、开启 `exec_set_patch(true)`、配置 stock-dyld 环境变量并重启 `iconservicesagent` |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | `43-110` | `stages[]`：定义 Stage 10 在 Jailbreak 分支的第 10 顺位 |
| `RelaxinEngine/Engine/RLXEngine.h/.m` | `.h:28-52` | 定义 4 个运行时 Manifest 键与错误码 `RLXEngineErrorCodeSystemHookActivationFailed` |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | `83-166` | `errorByFinalizingKernelAccessForContext:error:`：阶段失败后的 kernel access 清理与脏状态保留语义 |
| `RelaxinEngine/Engine/RLXCommand.m` | `59-111` | `rlx_run_command`、`rlx_run_icli`：通过 `exec_cmd_roothide_spawn(..., environ)` 继承 Stage 10 环境 |
| `RelaxinEngine/Stages/Runtime/RLXLaunchdHandoffTask.m` | `128-137, 236` | 发布 `appJITEnabled` / `jetsamMultiplier` 至 PID 1；注入 `opainject` 前临时调用 `exec_set_patch(false)` |
| `RelaxinEngine/Stages/Runtime/RLXJailbreakdCheckinTask.m` | `45-73` | Stage 09 轮询等待 `jailbreakd` check-in，为 Stage 10 启用 `exec_set_patch(true)` 提供前置保证 |
| `RelaxinEngine/Stages/Bootstrap/RLXBootstrapFinalizationTask.m` | `24-53` | Stage 11 在已激活的 SystemHook 环境下执行 bootstrap 终结，并按 `idownloadEnabled` 启用/禁用 `idownloadd` |
| `RelaxinEngine/Bootstrap/RLXBootstrapPreparer.m` | `197-206` | Stage 06 按 `tweakInjectionEnabled` 落盘 `basebin/.safe_mode` 并调用 `setBasebinDependency` |
| `RelaxinPostJailbreak/Controller/RLXPostJailbreakController.m` | `185-275` | 运行期读取/热切换 `tweakInjectionEnabled`、`appJITEnabled`、`iDownloadEnabled` |
| `Vendor/Dopamine/BaseBin/systemhook/src/main.c` | `665-1186` | `initializer()`、`perform_process_checkin()`、`dyld_hook_routine()`、`should_enable_tweaks()`、`__posix_spawn_hook()`、`ptrace_hook()`、`csops_hook()`、`necp_*_hook()` |
| `Vendor/Dopamine/BaseBin/systemhook/src/common.c` | `66-561` | `spawn_config_for_executable()`、`spawn_exec_hook_common()`（Jetsam 倍增、persona 修复、envp 注入/剥离）、`posix_spawn_hook_shared()`、`execve_hook_shared()`、`litehook_hook_memory_hookd()`、`mach_vm_protect_fixed()` |
| `Vendor/Dopamine/BaseBin/systemhook/src/envbuf.c` | `1-119` | `envbuf_mutcopy`、`envbuf_getenv`、`envbuf_setenv`、`envbuf_unsetenv`、`envbuf_free` |
| `Vendor/Dopamine/BaseBin/systemhook/src/roothider/roothider_main.c` | `183-545` | `roothide_systemhook___posix_spawn_prehook`/`posthook`、`roothide_systemhook___execve_prehook`/`posthook`、`init_dyld_hooks()`、`roothide_init*()` |
| `Vendor/Dopamine/BaseBin/systemhook/src/roothider/roothider_common.c` | `83-110` | `allow_inject_with_safe_mode()`（Choicy 与 TrollStore Lite 交互规则） |
| `Vendor/Dopamine/BaseBin/systemhook/src/hookd_external.c` | `131-162, 260-307` | `image_loaded()` 自动注入 ElleKit `EKHookMemoryRaw`、`init_hookd_external_support()` |
| `Vendor/Dopamine/BaseBin/systemhook/src/hookd_transport.c` | `1-132` | 8 槽位非阻塞 reply port 池与 `systemhook_hookd_send_msg()` |
| `Vendor/Dopamine/BaseBin/systemhook/src/memory_hooks.c` | `1-51` | `jb_get_memory_hooks()` 分块 `patch_code` 与 `protect` 接口 |
| `Vendor/Dopamine/BaseBin/systemhook/src/txm_trust.c` | `1-106` | `txm_trust_runtime_init()` 重绑定 `vm_remap` / `mach_vm_remap` 执行 TXM 信任协调 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/main.m` | `116-246` | `launchdhook_initialize()` 区分 `firstLoad` 与 Userspace Reboot，初始化 `hookd_provider` 与各子系统钩子 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/spawn_hook.c` | `87-176` | `__posix_spawn_hook()` 处理 Userspace Reboot、`gInEarlyBoot` 门控与全系统注入分发 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/roothider/roothider.m` | `154-442` | `roothide_launchd_postinit()` 代际化发布 `/usr/lib/systemhook-<jbrand>.dylib`、`roothide_launchd___posix_spawn_prehook`/`posthook` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/systemhook_generation.h` | `1-66` | `rlx_systemhook_format_filename` / `parse_generation` / `consider_filename` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/hookd_provider.c` | `1-204` | `hookd_provider_init`、`hookd_start`、`launchd_hookd_send_msg`、`hookd_provider_teardown` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/daemon_hook.m` | `1-76` | 向 PID 1 注入 `<JBROOT>/basebin/LaunchDaemons/*.plist`（含 `idownloadd`）与 `watchdogd` userspace-reboot 授权 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jetsam_hook.c` | `1-26` | 阻止对 PID 1 设置 Jetsam 任务内存限制 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/xpc_hook.c` | `1-54` | `xpc_receive_mach_msg_hook()` 拦截并分发 `jbserver` Mach 与 XPC 消息 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbserver_mach.c` | `44-209` | 处理 `CHECKIN`、`FORK_FIX*`、`RECONCILE_TXM_TRUST`、`TRUST_FILE`、`HOOKD_SEND_MSG` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_systemwide.c` | `322-1462` | `systemwide_process_checkin()`、`systemwide_fork_fix*()`、`systemwide_persona_fix()`、`systemwide_cs_revalidate()` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_platform.c` | `1-85` | `platform_set_process_debugged()`、`jbsettings_set()`，显式禁用 `JBS_PLATFORM_SET_SYSTEMWIDE_DOMAIN_ENABLED` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_watchdog.c` | `1-68` | `watchdog_intercept_userspace_panic()` 自动落盘 `.safe_mode` 并关闭 `basebin/present` |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_roothide.c` | `1-238` | 黑名单查询、`jailbreakd` check-in 与递归信任 RPC |
| `Vendor/Dopamine/BaseBin/launchdhook/src/process_custom_trust.c` | `1-207` | `process_custom_trust_apply*()` 与 SPTM `reconcile_sptm_custom_trust()` |
| `Vendor/Dopamine/BaseBin/jailbreakd/src/server.m` | `47-197` | 处理 `JBD_MSG_SPAWN_PATCH_CHILD`、`SPAWN_EXEC_*`、`TXM_EXEC_TRUST_*`、`EXEC_TRACE_*` |
| `Vendor/Dopamine/BaseBin/jailbreakd/src/txm_exec_trust.m` | `1-402` | `txm_exec_trust_begin`/`end`/`complete_exec` 引用计数信任租约与退出回收 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m` | `28-170, 322-363, 551-611, 676-682` | `proc_patch_csflags`、`roothide_patch_proc`、`generate_sandbox_extensions`、`exec_set_patch`、`exec_cmd_roothide_spawn`、`setBasebinDependency` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/blacklist.m` | `1-110` | `isBlacklistedApp`、`isBlacklistedPath`、`isBlacklistedPid` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/jailbreakd.c` | `281-419` | `jbdSpawnPatchChild`、`jbdSpawnPrepare`、`jbdSpawnComplete` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/exec_patch.m` | `1-147` | `kqueue(EVFILT_PROC, NOTE_EXEC)` 驱动的 `SETEXEC` 异步修补 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/kernel.c` | `1044-1087` | `cs_allow_invalid()`（`emulateFully` 与 `pmap_cs_allow_invalid` 分流） |
| `Vendor/Dopamine/BaseBin/hookd/src/main.c` | `1-294` | `hookd` Mach 服务循环、`task_for_client` 校验、`apply_hook`、`apply_fixup` |
| `Vendor/Dopamine/BaseBin/forkfix/src/main.c` | `1-240` | `forkfix_pipe_fork()`、SPTM prepare/restore 协调与 `/var/log/forkfix-failures.log` 记录 |
| `Vendor/Dopamine/BaseBin/roothidehooks/*.m` | 全文件 | `cfprefsd`、`lsd`、`SpringBoard`、`runningboardd` 与 `pathhook()` 运行时适配 |
| `Vendor/Dopamine/BaseBin/watchdoghook/src/main.m` | `1-69` | 拦截 `IOWatchdog` panic 并转为安全模式 Userspace Reboot |
| `Vendor/Dopamine/BaseBin/idownloadd/Sources/main.swift` | `1-32` | `idownloadd` 守护进程启动入口 |

### 6.2 `iphone-cli` VM 实证参考索引

| 仓库相对路径 | 关键行号 | 核心符号 / 函数与实证意义 |
| --- | --- | --- |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-user.c` | `1-356` | `boot_user_undef()`（改写内核未定义异常出口以转发用户态 `SPRR_PERM_EL0`/`APRR_SHADOW`）与 `boot_user_pauth()`（安装无 PAC 用户态向量表） |
| `iphone-cli/Engine/core/el1_bridge.cpp` | `103-107, 1221, 1381-1600` | `kSprrPermEl0Match` / `kAprrShadowMatch` 匹配、调用 `ohv_el1_execute_for_user` 并经内核 `state.sign` 返回 EL0；`user_pauth` 寄存器配置 |
| `iphone-cli/Vendor/OpenHypervisor/el1/src/cpu.c` | `1413-1444` | `ohv_el1_execute_for_user()` 按 `SPRR_UMPRR`/`SPRR_PMPRR` 掩码仿真用户态权限切换 |
| `iphone-cli/Vendor/OpenHypervisor/el1/include/openhyp/ohv_el1_user_pauth.h` | `1-93` | EL1 折叠架构下基于备用向量表与 `ERET` 插桩实现无 PAC 用户进程隔离的规范设计 |
| `iphone-cli/Guest/Sources/GuestInjection/injection.c` | `1-155` | `iphone-cli` 客户机动态库注入与 `posix_spawn` interpose 实现，实证系统 daemon 排除策略与沙盒令牌传递 |
| `iphone-cli/Guest/Sources/GuestInjection/environment.h` & `access.h` | 全文件 | `injection_has_tweaks`、`injection_is_off`、`injection_issue_access` / `injection_take_access` |
| `iphone-cli/Guest/Tests/Programs/HookTest.c` & `HookTest.plist` | 全文件 | 基于 ElleKit `libsubstrate.dylib` 的 `MSHookFunction(uname, ...)` 测试 Tweak |
| `iphone-cli/Guest/Tests/Programs/copied.c` | `1-27` | VM 用户态 `vm_protect(R\|W\|COPY)` -> 写指令 -> `vm_protect(R\|X)` -> `sys_icache_invalidate` 代码自修改实证 |
| `iphone-cli/Guest/Tests/Programs/debug.c` & `spawn.c` | 全文件 | Developer Mode、`task_for_pid`、`ptrace(PT_ATTACHEXC)` 与 `DYLD_INSERT_LIBRARIES` 传播验证程序 |
| `iphone-cli/Guest/Tests/check-regular.py` | `133-320` | VM 端到端自动化验收脚本（验证 RootHide/Rootless 布局、ElleKit 加载、`HookTest` 命中与 `DISABLE_TWEAKS=1` 抑制） |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelSandboxPatches.swift` | `1-186` | `kernel.sandbox_maps_code` 补丁，佐证沙盒进程映射 `/private/var` 下代码库的核心约束 |
