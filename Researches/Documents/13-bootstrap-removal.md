# Stage 13：引导环境移除（`RLXEngineStageBootstrapRemoval`）

| 属性 | 说明 |
| :--- | :--- |
| **阶段序号** | Removal 分支专属终结阶段：总计 6 步中的第 6 步（`6/6`）；在 `removeJailbreakEnabled` 为真时取代 Jailbreak 分支的 Stage 06–12 执行 |
| **阶段枚举名** | `RLXEngineStageBootstrapRemoval`（声明枚举值为 8，不代表执行顺序；显示名 `"bootstrap removal"`） |
| **Task 类** | `RLXBootstrapRemovalTask` |
| **所属分支** | `RLXEngineStageBranchRemoval`（仅当 Manifest 中 `RLXEngineManifestRemoveJailbreakEnabledKey` 为真时选入） |
| **诊断阶段标识** | 致命恢复失败：`stage=bootstrap_removal`、`phase=signed_carrier_restore`；目录删除失败日志：`stage=remove_bootstrap` |
| **依赖输入** | Stage 01–05 完成后的运行态前提：已建立激活的 `RLXEngineRunContext.kernelAccess`（用于无 kcall 可逆信任缓存写入与还原）与 Stage 05 赋予当前进程的 root / 去沙盒文件系统权限；iOS 18.4+ 路径额外依赖主 Bundle 内的 `basebin.tar`（从中提取 `jbctl`、`libjailbreak.dylib`、`libchoma.dylib`） |
| **产出输出** | 注销已发现 `.jbroot-*` 下的 LaunchServices 应用记录；将 `/var/mobile/Library/Preferences/com.apple.springboard.plist` 中的 `SBShowNonDefaultSystemApps` 重置为 `false`；删除主容器与 AppGroup 副容器中所有通过品牌校验的 `.jbroot-*` 目录；若启用了临时信任载体，则逐字节还原该签名信任缓存载体并读回校验；不修改 `RLXEngineRunContext` 属性，不触发系统重启 |
| **错误码** | 仅当签名信任缓存载体还原失败时返回 `RLXEngineErrorDomain` 下的 `RLXEngineErrorCodeBootstrapRemovalFailed`（错误码 `14`，UI 失败报告显示 `STOP CODE RLX_ENGINE_14`），并标记 `kernel_state_may_be_dirty=true`；其余子步骤失败按 best-effort 记录错误日志并继续清理 |
| **核心源码文件** | `RelaxinEngine/Stages/Removal/RLXBootstrapRemovalTask.{h,m}`、`RelaxinEngine/Bootstrap/RLXBootstrapRemover.{h,m}`、`RelaxinEngine/Bootstrap/RLXBootstrapRootScanner.{h,m}`、`RelaxinEngine/Engine/RLXEngineStageRegistry.m`、`RelaxinEngine/Engine/RLXEngineTaskQueue.m`、`Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot_removal.{h,m}`、`Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_runtime.{h,c}`、`Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_controller.{h,c}`、`Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_kernel.c`、`Vendor/Dopamine/BaseBin/libjailbreak/src/util.m`、`Vendor/Dopamine/BaseBin/jbctl/src/internal.m`、`RelaxinPostJailbreak/Actions/RLXRemoveJailbreakAction.m` |

---

## 1. 阶段职责与设计目标

`RLXEngineStageBootstrapRemoval` 是 RelaxinBase 引擎专为**非越狱态（未激活 RootHide 运行时）**设计的卸载收尾阶段。在 Relaxin 的双模式架构中，“移除越狱（Remove Jailbreak）”存在两条面向不同系统状态的执行路径：

1. **未激活态 Removal 分支（本阶段，Engine Stage 01–05 + Stage 13）**
   设备重启后尚未重新激活越狱运行时，或此前激活中止导致磁盘遗留 `.jbroot-*` 目录时，App 界面展示主页面（`HomeViewController`）。用户通过 `Maintenance Tools -> Remove Jailbreak -> Execute: Remove Jailbreak` 触发 `startEngine(removesJailbreak: true)`。此时进程运行在普通 App 沙盒内，无活跃的 `jailbreakd` 与 `systemhook.dylib`，也没有操作 `/var/containers/Bundle/Application/` 或注销系统级 App 记录的权限。因此必须先复用 Stage 01–05 完成目标确认、内核布局解析、内核访问获取（底层读写能力由 VM 直接提供）与本进程提权去沙盒，再进入 Stage 13 完成彻底清理，并在退出引擎前还原一切临时内核态变更，无需整机重启。
2. **已激活态 Post-Jailbreak 通道（`RLXRemoveJailbreakAction.m`）**
   当设备已处于活跃 RootHide 越狱态时，App 经 `RLXPostJailbreakController -isAvailable` 检测确认 `jbclient_roothide_jailbroken()` 且本进程带有 `CS_PLATFORM_BINARY`，界面切换为 `PostJailbreakHomeViewController`。用户通过 `Advanced Options -> Reset & Remove -> Remove Jailbreak` 调用 `RLXPostJailbreakRemove`：它不运行 `RLXEngine` 阶段流水线，而是通过 `RLXPostJailbreakRunPrivileged`（经 `jbclient_root_set_mac_label` 临时去沙盒）直接拉起已安装的 `JBROOT_PATH("/basebin/jbctl") internal remove_jailbreak`，由 `jbctl` 完成注销、重置可见性、删除所有主/副 `.jbroot-*` 目录并立即调用 `reboot3(RB2_FULLREBOOT, 0)` 执行整机重启。

### 1.1 分支切换逻辑（`RLXEngineStageRegistry`）

`RelaxinEngine/Engine/RLXEngineStageRegistry.m` 是全引擎唯一定义阶段执行顺序与分支归属的事实源：

- 通过位掩码枚举 `RLXEngineStageBranch` 划分 `RLXEngineStageBranchJailbreak`（`1 << 0`）、`RLXEngineStageBranchRemoval`（`1 << 1`）以及 `RLXEngineStageBranchAll`（两者按位或）。
- 阶段表 `stages[]` 将前 5 个通用阶段（Stage 01–05）归入 `RLXEngineStageBranchAll`；紧随其后将 `RLXEngineStageBootstrapRemoval` 归入 `RLXEngineStageBranchRemoval`；最后将 Stage 06–12 归入 `RLXEngineStageBranchJailbreak`。
- `+[RLXEngineStageRegistry tasksForContext:]` 读取 `context.manifest[RLXEngineManifestRemoveJailbreakEnabledKey].boolValue`（由 `JailbreakConfiguration.swift` 序列化为 `"true"` 或 `"false"`）：
  - 若为 `NO`：筛选出 12 个阶段（Stage 01–05 + Stage 06–12）；
  - 若为 `YES`：筛选出 6 个阶段（Stage 01–05 + Stage 13），任务进度条呈现为 `[1/6]` 至 `[6/6]`。

### 1.2 核心设计目标

- **零残留与最小侵入**：不安装任何 BaseBin，不注入 `launchd`，不启动 `jailbreakd`，仅为了完成卸载操作做最小限度的系统交互；在 iOS 18.4+ 上即使不得不借用签名信任缓存载体临时运行 `jbctl`，也在删除目录后立即逐字节恢复原载体并验证。
- **幂等与容错（Best-Effort 清理）**：即使系统上根本不存在任何 `.jbroot-*` 目录、目录残留了 `UF_IMMUTABLE` / `SF_NOUNLINK` / 扩展 ACL / 只读权限、或者 LaunchServices 注销偶发失败，移除流程都不因单一非致命故障提前放弃后续清理，力求尽可能多地清除用户态越狱残留。
- **严格的脏状态契约**：只有“临时改写的签名信任缓存载体无法还原”或“运行末尾内核访问清理失败”会向上抛出错误，并显式通过 `kernel_state_may_be_dirty=true` 告知调用方与用户必须完全重启设备。

---

## 2. 端到端执行流程

### 2.1 Removal 分支总控与 Stage 13 内部流程

```mermaid
flowchart TD
    A["HomeViewController 确认 Remove Jailbreak\n构造 Manifest: removeJailbreakEnabled=true"] --> B["RLXEngineStageRegistry tasksForContext:\n筛选 RLXEngineStageBranchRemoval (共 6 步)"]
    B --> C["RLXEngineTaskQueue 串行执行 Stage 01-05\n目标确认 / 缓存布局 / 内核访问 / 进程提权去沙盒"]
    C --> D["Stage 13 (6/6): RLXBootstrapRemovalTask -execute"]
    D --> E["RLXBootstrapRemover\nremoveBootstrapReportingRestoreFailure:"]

    E --> F{"系统版本 >= iOS 18.4 ?"}
    F -- "是 (iOS 18.4+)" --> G1["扫描主容器 .jbroot-*\n查找含 LaunchServices 记录的 Applications 目录"]
    G1 --> G2{"存在已注册的\n越狱 App 目录 ?"}
    G2 -- "否" --> I["重置 SpringBoard 非默认系统应用可见性\nJBSetNonDefaultSystemAppsVisible(false)"]
    G2 -- "是" --> G3["rlx_stage_jbctl:\n在首个主 jbroot 下创建 .rlx-jbctl-XXXXXX\n从 basebin.tar 解出 jbctl + libjailbreak + libchoma"]
    G3 --> G4["rlx_trust_staged_jbctl:\n收集未信任 CDHash 并调用\ntrustcache_bootstrap_append_entries_reversible"]
    G4 --> G5["rlx_run_staged_jbctl:\nposix_spawn 执行 jbctl internal unregister_apps\n管道捕获输出并等待退出"]
    G5 --> G6["清理临时目录 .rlx-jbctl-XXXXXX\n(任一步失败仅记录错误日志并继续)"]
    G6 --> I

    F -- "否 (iOS 18.4 以下)" --> H1["rlx_unregister_jailbreak_root_applications:\n进程内直接调用 LSApplicationWorkspace\n-unregisterApplication:"]
    H1 --> H2{"unregisteredCount > 0 ?"}
    H2 -- "是" --> H3["sleep(5) 等待 LaunchServices 落盘稳定"]
    H2 -- "否" --> I
    H3 --> I

    I --> J["rlx_remove_jailbreak_roots:\n删除主容器 /var/containers/Bundle/Application/.jbroot-*"]
    J --> K["rlx_remove_jailbreak_roots:\n删除副容器 /var/mobile/Containers/Shared/AppGroup/.jbroot-*"]
    K --> L{"restore 句柄非空 ?"}
    L -- "否" --> N["返回 nil (Stage 13 成功)"]
    L -- "是" --> M["trustcache_bootstrap_restore_source(restore)\n并 dispose 句柄"]
    M --> M1{"载体还原且\n读回校验成功 ?"}
    M1 -- "是" --> N
    M1 -- "否" --> O["restoreFailureOut = YES\n封装 RLXEngineErrorCodeBootstrapRemovalFailed\n附加 kernel_state_may_be_dirty=true"]

    N --> P["RLXEngineTaskQueue 收尾:\nfinalizeKernelAccess + discardKernelAccess"]
    O --> P
    P --> Q["HomeViewController 回调:\n成功弹出完成提示并挂起 App / 失败展示 Failure Report"]
```

### 2.2 按代码执行顺序逐步拆解

#### 步骤 1：App 入口与引擎调度（`HomeViewController+Actions.swift` → `RLXEngine.m` → `RLXEngineTaskQueue.m`）
1. 用户在未激活态 `HomeViewController` 选择 `Maintenance Tools -> Remove Jailbreak -> Execute: Remove Jailbreak`，触发 `startEngine(removesJailbreak: true)`。
2. `JailbreakConfiguration.manifest(for:removesJailbreak:)` 将 `RLXEngineManifestRemoveJailbreakEnabledKey` 设为 `"true"`；同时不启用 autorun 自动密码参数（`!removesJailbreak` 守卫）。
3. `EngineSession.start(...)` 获取 `IdleTimerLease` 防锁屏并申请 `UIBackgroundTaskIdentifier`（`com.aapl.relaxin.engine`），随后调用 `RLXEngine -runWithManifest:updateHandler:completion:`。
4. `RLXEngineStageRegistry` 产出 6 个任务并在 `RLXEngineTaskQueue` 串行队列（`com.aapl.relaxin.engine.tasks`）依次执行。Stage 01–05 成功后，当前进程已具备 VM 提供的活跃内核访问能力以及 root + 去沙盒权限，进入位置 `[6/6]` 的 `RLXBootstrapRemovalTask`。

#### 步骤 2：Task 包装与 Remover 入口（`RLXBootstrapRemovalTask.m` → `RLXBootstrapRemover.m`）
1. `RLXBootstrapRemovalTask -execute` 初始化 `BOOL restoreFailed = NO`，调用 `[RLXBootstrapRemover removeBootstrapReportingRestoreFailure:&restoreFailed]`。
2. `RLXBootstrapRemover` 首先输出 `INFO` 日志 `"Removing Jailbreak"`，并初始化 `trustcache_bootstrap_restore *restore = NULL`。

#### 步骤 3：注销 LaunchServices 越狱应用记录（版本双分支）
- **分支 A：iOS 18.4 及以上（`if (__builtin_available(iOS 18.4, *))`）**
  1. `rlx_jailbreak_application_directories_with_records()` 枚举 `/var/containers/Bundle/Application/`，经 `RLXBootstrapRootScanner -rootName:containsBrand:` 筛选合法 `.jbroot-<16位十六进制>` 根目录。
  2. 对每个根目录调用 `rlx_matching_jailbreak_apps(root, &matches)`：读取 `<root>/Applications` 子项，统一做 `rlx_normalized_application_path`（标准化路径并将 `/private/var/` 规整为 `/var/`），再通过私有类 `LSApplicationWorkspace.defaultWorkspace.allApplications` 交集匹配出当前仍在 LaunchServices 数据库中登记的应用 URL。只有 `matches.count > 0` 的 `<root>/Applications` 才会加入 `directories`。
  3. **零记录快速路径**：若 `directories.count == 0`（没有越狱 App 注册记录，或根本无 `.jbroot-*` 目录），完全跳过 `jbctl` 解包、临时信任缓存写入与子进程启动，`restore` 保持为 `NULL`。
  4. **暂存辅助工具（`rlx_stage_jbctl`）**：在 `directories.firstObject` 的父目录（即首个主 `.jbroot-*` 根目录）下用 `mkdtemp` 创建 `.rlx-jbctl-XXXXXX` 临时目录；使用 `libarchive_read_entry_allocated` 从主 Bundle 的 `basebin.tar` 中提取 3 个文件并写入（`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`）：
     - `basebin/jbctl`（权限 `0700`）
     - `basebin/libjailbreak.dylib`（权限 `0600`）
     - `basebin/libchoma.dylib`（权限 `0600`）
     注释明确指出两个动态库通过 `@loader_path` 加载，因此必须与 `jbctl` 并排放在同一目录。任一文件提取或写入失败立即删除该临时目录。
  5. **可逆信任缓存挂载（`rlx_trust_staged_jbctl`）**：对上述 3 个暂存文件依次调用 `file_collect_untrusted_cdhashes_by_path` 收集未受信任的 ad-hoc 签名 CDHash（`hash_type = 2`，SHA-256）。若收集到非零条目，构造 `trustcache_entry_v1` 数组并调用 `trustcache_bootstrap_append_entries_reversible(entries, hashCount, hashes, hashCount, &restore)`。注意即使此步骤在部分写入后失败，只要 `restore` 非空，函数末尾仍会执行载体还原。
  6. **执行特权注销（`rlx_run_staged_jbctl`）**：构造参数 `[staged_jbctl, "internal", "unregister_apps", dir_0, dir_1, ...]`，建立匿名管道将子进程 `stdout`/`stderr` 重定向到读端，调用 `posix_spawn` 继承 `environ` 启动 `jbctl`。父进程持续读取最多 64 KiB 输出打入引擎 `INFO` 日志，并经 `cmd_wait_for_exit(pid)` 等待退出。
     - `jbctl` 的 `main.m` 校验 `getuid() == 0`（否则退出码 41），分发给 `jbctl_handle_internal("unregister_apps", ...)`。
     - `internal.m` 对传入的每个 `Applications` 目录调用 `unregister_applications` 执行 `[workspace unregisterApplication:applicationURL]`，若有任意 App 被注销（`unregisteredCount > 0`），执行 `sleep(5)` 等待 LaunchServices 数据库落盘。
  7. **清理暂存目录**：无论前序 `stage`/`trust`/`run` 是否成功，只要 `stagedDirectory` 非空，立即将其删除；若失败仅打日志（稍后删除整个 `.jbroot-*` 根目录时还会连带清除）。

- **分支 B：iOS 18.4 以下（`else` 路径）**
  - 不需要提取 `jbctl` 也不接触信任缓存，直接在当前已提权去沙盒的 App 进程内调用 `rlx_unregister_jailbreak_root_applications(RLXPrimaryRootDirectory, &unregisteredCount)`。
  - 遍历所有合法 `.jbroot-*`，查出匹配 URL 后直接调用 `[[NSClassFromString(@"LSApplicationWorkspace") defaultWorkspace] unregisterApplication:url]`。
  - 若 `unregisteredCount > 0`，调用 `sleep(RLXApplicationUnregistrationSettleSeconds)`（5 秒）等待 LaunchServices 稳定。

#### 步骤 4：隐藏非默认系统应用（`rlx_reset_system_app_visibility`）
调用 `JBSetNonDefaultSystemAppsVisible(false)`（`Vendor/Dopamine/BaseBin/libjailbreak/src/util.m`），将 Stage 06（`RLXBootstrapPreparer`）此前开启的 `SBShowNonDefaultSystemApps` 恢复为 `false`。若返回非零，仅记录错误日志并继续卸载。

#### 步骤 5：删除主容器与副容器全部越狱根目录（`rlx_remove_jailbreak_roots`）
按固定顺序清理两个目录：
1. 主容器：`/var/containers/Bundle/Application/`（记录 `primaryRemovedCount`）
2. AppGroup 副容器：`/var/mobile/Containers/Shared/AppGroup/`（记录 `secondaryRemovedCount`）

对目录中每个通过 `RLXBootstrapRootScanner -rootName:containsBrand:` 校验的子项，调用 `JBRemoveJailbreakRoot(path, &error)` 执行带元数据修复重试的删除操作。单个目录删除失败时记录结构化诊断日志并继续尝试下一个目录。

#### 步骤 6：可逆签名信任缓存载体还原
若 `restore != NULL`：
1. 调用 `trustcache_bootstrap_restore_source(restore)` 将先前覆盖的内核签名信任缓存载体（payload + UUID + node type）恢复为原始快照并执行全量读回校验。
2. 调用 `trustcache_bootstrap_restore_dispose(restore)` 释放用户态快照内存。
3. 若 `status != 0`：置 `*restoreFailureOut = YES`，返回封装了 `jbstatus_errno(status)` 的 `NSPOSIXErrorDomain` 错误。`RLXBootstrapRemovalTask` 据此构建 `RLXEngineErrorCodeBootstrapRemovalFailed` 并附加 `kernel_state_may_be_dirty=true`。

#### 步骤 7：引擎级收尾与 UI 完成态（`RLXEngineTaskQueue.m` → `HomeViewController+Actions.swift`）
1. `RLXEngineTaskQueue` 在任务循环结束后必定调用 `errorByFinalizingKernelAccessForContext:error:`，触发 `[context.kernelAccess finalizeAccess]`（调用 `kernel_access_deinit()` 关闭 VM 内核访问句柄并释放资源）及 `[context discardKernelAccess]`。
2. 若无错误：`EngineSession` 刷新 `postJailbreakSession` 可用性（应为不可用），置 `phase = .finished`，回调 `onSuccess()`；`HomeViewController` 弹出 `Alert.jailbreakRemovalComplete`（`"Jailbreak removal is complete. Tap OK to close Relaxin."`），用户点击 OK 后调用 `suspendApplication()` 挂起应用，**无需整机重启**。

### 2.3 iOS 18.4+ 可逆卸载协作时序图

```mermaid
sequenceDiagram
    participant App as "Relaxin App (Stage 13)"
    participant TC as "trustcache_nokcall (Kernel/TXM)"
    participant FS as "APFS (/var/containers & AppGroup)"
    participant JBC as "staged jbctl (UID 0 + LS Entitlements)"
    participant LS as "LaunchServices / SpringBoard Prefs"

    App->>FS: "枚举 /var/containers/Bundle/Application/.jbroot-*"
    App->>LS: "LSApplicationWorkspace allApplications 匹配越狱 App"
    alt "存在匹配记录且 OS >= 18.4"
        App->>FS: "创建 jbroot/.rlx-jbctl-XXXXXX 并解压 jbctl + dylibs"
        App->>App: "计算 3 个文件的 ad-hoc CDHash"
        App->>TC: "扫描已加载 OS/App 签名载体并备份完整原始快照"
        App->>TC: "覆写载体 payload + RLTC 标记 + node.type=2"
        App->>JBC: "posix_spawn: jbctl internal unregister_apps dirs..."
        JBC->>LS: "unregisterApplication: + sleep(5)"
        JBC-->>App: "stdout/stderr 管道输出与退出码"
        App->>FS: "删除 .rlx-jbctl-XXXXXX"
    end
    App->>LS: "JBSetNonDefaultSystemAppsVisible(false) + cfprefsd 同步"
    App->>FS: "JBRemoveJailbreakRoot 删除主容器 .jbroot-*"
    App->>FS: "JBRemoveJailbreakRoot 删除 AppGroup 副容器 .jbroot-*"
    opt "曾覆写签名载体 (restore != NULL)"
        App->>TC: "校验载体几何信息并写回原始 payload / UUID / type"
        App->>TC: "分块读回比对全部字节与头部字段"
    end
    App->>App: "TaskQueue 执行 finalizeKernelAccess 并弹出完成提示"
```

---

## 3. 核心机制与底层原理

### 3.1 `.jbroot-<brand>` 品牌校验与双容器根目录拓扑

RootHide 架构没有采用传统的固定路径 `/var/jb`，而是通过随机 64 位整数 `brand` 生成隐蔽目录名 `.jbroot-%016llX`，并在**两个受保护的系统容器路径**下建立成对的根目录拓扑（创建逻辑见 `RelaxinEngine/Bootstrap/RLXBootstrapPreparer.m`）：

- **主根目录（Primary Root）**：`/var/containers/Bundle/Application/.jbroot-<16位十六进制>`，存放 `Applications/`、`basebin/`、`usr/`、`Library/` 等主要文件树，其中 `var` 符号链接指向 `private/var`，`private/var` 符号链接指向副根目录下的 `var`。
- **副根目录（Secondary Root）**：`/var/mobile/Containers/Shared/AppGroup/.jbroot-<16位十六进制>`，实际承载 `var/` 与 `var/tmp/`（便于受沙盒约束或共享容器路径的数据访问），内含 `.jbroot` 符号链接反指主根目录。

为防止移除阶段误删系统中碰巧以 `.jbroot-` 命名的无关目录，RelaxinBase 在 `RLXBootstrapRootScanner.m`（`rlx_brand_checksum`）、`jbroot_removal.m`（`JBIsJailbreakBrand`）和 `jbctl/src/internal.m`（`is_jailbreak_brand`）三处维护了完全一致的 64 位品牌校验规则：

1. 目录名长度必须严格等于 `strlen(".jbroot-") + 16 = 24` 字符，且前缀为 `.jbroot-`。
2. 后 16 个字符必须能被 `strtoull(..., 16)` 完整解析为 `uint64_t value`（`errno == 0 && *end == '\0'`）。
3. 最低字节（bit 0..7）必须等于高 7 个字节的按位异或校验和：
   $$\text{checksum}(v) = \bigoplus_{k=1}^{7} \left(\lfloor v / 2^{8k} \rfloor \bmod 256\right) \stackrel{?}{=} (v \bmod 256)$$

值得注意的是，与 Stage 06 `RLXBootstrapRootScanner -scanJailbreakRootsWithInstalledRoot:error:` 不同，Stage 13 的移除逻辑**不检查 `.installed_relaxin` 标记，也不排斥 `.bootstrapped` / `.thebootstrapped` 或多根目录并存状态**——只要名称通过品牌 XOR 校验，主容器与副容器中的所有 `.jbroot-*` 实例都会被一并扫描、注销和清除。这使得 Removal 分支既能卸载完整安装的 Relaxin，也能清理中途失败的半成品残留甚至同品牌体系的其他 RootHide 目录。

### 3.2 iOS 18.4+ 为何必须临时暂存并运行 `jbctl`？

对比 `RLXBootstrapRemover.m` 中的版本分叉可以清楚看到 iOS 18.4 的权限收紧边界：

- 在 **iOS < 18.4** 上，经过 Stage 05 提权去沙盒后，Relaxin App 进程本身即可直接调用私有 API `LSApplicationWorkspace.defaultWorkspace.unregisterApplication:` 通知 `lsd` 注销 `.jbroot-*/Applications` 下的应用图标与注册记录。
- 从 **iOS 18.4** 起，LaunchServices / `installcoordinationd` / `mobileinstallationd` 对注销请求加强了调用方进程签名中的私有 entitlements 核验，普通侧载/重签的 Relaxin App 即使已在内核层面提权并去除沙盒，也缺失关键私有授权项，直接调用会被拒绝。
- 而打包在 `basebin.tar` 中的 `jbctl`（构建授权配置见 `Vendor/Dopamine/BaseBin/jbctl/entitlements.plist`）携带了完整的系统级与 LaunchServices 管理授权：
  - `platform-application`、`com.apple.private.security.no-sandbox`、`com.apple.private.security.no-container`
  - `com.apple.private.security.storage.AppBundles`、`com.apple.private.security.storage.AppDataContainers`
  - `com.apple.private.coreservices.lsaw`、`com.apple.private.coreservices.canmaplsdatabase`、`com.apple.private.coreservices.can-register-install-results`、`com.apple.private.coreservices.can-send-install-notifications`、`com.apple.private.coreservices.can-perform-rebuild-registration`、`com.apple.private.coreservices.canforcedatabasegc`
  - `com.apple.private.installcoordinationd.daemon`、`com.apple.private.MobileContainerManager.delete`
  - `com.apple.private.mobileinstall.allowedSPI = ["UninstallForLaunchServices"]`

因此，Stage 13 必须在执行删除前临时把 `jbctl` 及其 `@loader_path` 依赖库 `libjailbreak.dylib`、`libchoma.dylib` 解压到主 `.jbroot-*` 内的临时目录 `.rlx-jbctl-XXXXXX` 中，借助可逆信任缓存让内核将其作为平台级代码执行，完成 `jbctl internal unregister_apps` 后立刻删除临时目录并撤回信任缓存修改。

这里有一个值得注意的实现细节：`rlx_trust_staged_jbctl` 调用 `file_collect_untrusted_cdhashes_by_path`（`signatures.c`），其内部对每个可映射 Mach-O 切片都会执行两件事：
1. `ensure_randomized_cdhash_for_slice`（`roothider/recdhash.m`）：检查签名状态并在需要时为切片准备随机化 CDHash。
2. `trustcache_query_cdhash(cdhash, &found)`：由于此时处于未激活态、不存在 PID 1 的 `jbserver` XPC 通道，该查询在 `getpid() != 1` 时转发给 `jbclient_platform_trustcache_query_cdhash` 会返回通信错误；`signatures.c` 明确做了保守兜底（`action=append-conservatively`），即使查询失败也会把该 CDHash 加入待写入列表，从而保证三个暂存二进制的 CDHash 必然被纳入临时信任缓存。

### 3.3 无 kcall 约束下的可逆信任缓存载体机制（PPL 与 SPTM/TXM 适配）

在没有内核任意函数调用（no-kcall）能力的环境下，用户态无法直接调用内核分配器新建信任缓存节点并挂链，更不能在卸载流程结束后在内核内存中遗留半个越狱态信任缓存节点。RelaxinBase 在 `trustcache_runtime.c`、`trustcache_nokcall_controller.c`、`trustcache_nokcall_kernel.c` 与 `trustcache_nokcall_word32.c` 中实现了一套精密的**“借壳覆写 + 快照还原”**机制：

#### 1. 统一抽象 PPL 与 SPTM/TXM 信任缓存链表根
`tcnk_resolve_list_slot`（`trustcache_nokcall_kernel.c`）自动屏蔽两代安全监控器的差异：
- **PPL 设备**（`!system_info_uses_sptm()`）：锚点符号为 `ksymbol(ppl_trust_cache_rt)`，节点布局与 TXM 相同，并用静态信任缓存节点（type 0）校验。
- **SPTM + TXM 设备**（`system_info_uses_sptm()`）：锚点符号为 `ksymbol_txm(txm_trustcache_root)`（由 Stage 04 运行时固件提取与二趟 XPF 解析得到）。

两者指向的运行时结构前 5 个 `uint64_t` 均符合 `tcnk_runtime_shape_is_valid`：`runtime[2]` 为静态信任缓存节点，`runtime[3]` 为可选工程节点，`runtime[4]`（`+0x20` 处）即为动态信任缓存单链表的头指针槽位 `listSlot`。

#### 2. 筛选可覆写的签名载体与全量快照备份
调用 `trustcache_bootstrap_append_entries_reversible`（底层进入 `tcnc_bootstrap_append_internal`）后：
1. **归一化输入**：`tcnm_entries_normalize` 将待信任的 CDHash 按字典序排序、去重，并拒绝全零哈希。
2. **遍历链表选壳**：`tcnc_scan` 沿 `listSlot` 遍历所有已加载的动态信任缓存节点，检查 `tcnc_source(candidate)`：
   - 节点类型必须为系统已加载的签名信任缓存源：`TCNM_SOURCE_OS`（`13`）或 `TCNM_SOURCE_APP`（`14`）；
   - 几何合法（`tcnc_writable_geometry`）：`24 + file.length * stride <= moduleSize`，支持 v0（20B）、v1（22B）、v2（24B）步长；
   - 容量充足：`file.length >= normalizedCount`。
   在所有符合条件的候选中选择**容量最大**的一个作为临时载体 `source`。
3. **构造前导零填充载荷（兼容 TXM 二分查找）**：`tcnc_make_payload` 调用 `tcnm_entries_merge` 生成长度等于载体固定 `file.length * stride` 的完整载荷。因为 TXM/内核始终按固定头部字段 `file.length` 做二分查找，空闲槽位必须全部清零并**排在数组最前方**，有效有序 CDHash 条目紧贴数组末尾存放，避免更改 `file.length` 导致结构校验破坏。
4. **先备份再覆写**：在修改内核内存前，分配柔性数组结构 `tcnc_bootstrap_restore`，记录载体的 `node` 地址、`module` 地址、`moduleSize`、`version`、`length`、原始 16 字节 `uuid`、原始节点 `type`，并通过 `tcnc_read_bulk` 将整个原始条目表（`payloadSize` 字节）完整拷贝至用户态 `restore->payload`，立即写入 `*restoreOut`。这意味着**即使后续写入中途失败，调用方依然持有有效快照以便回滚**。

#### 3. 32 位受保护比较替换写入（`protected_compare_replace32`）
由于 PPL / SPTM+TXM 的信任缓存模块位于受保护物理页中，不能用普通非受保护写入直接改写。`tcnc_write_live_bytes` 将每次写入按 4 字节对齐切片，先读出当前 32 位字作为 `expected`，拼装修改后的 `desired`，调用 `tcn_word32_compare_replace`：
- 若 VM 内核访问原语提供 `protectedKwrite32`：先经 `physreadbuf` 验证当前物理内存值仍等于 `expected`（不等返回 `EAGAIN`），再通过 `protectedKwrite32` 写入并执行 `dsb sy`。
- 否则回退到 `physaccess_mapped` 映射写路径：映射物理页、比较 `expected`、`dmb ish`、调用独立叶函数 `tcn_word32_store_leaf` 执行 32 位写入、`dsb ishst`、`sys_dcache_flush` 刷数据缓存、`dsb sy`。

覆写按严格顺序执行：
1. 覆写 `source->module + 24`（完整条目表 payload）；
2. 覆写 `source->module + 4`（16 字节 `uuid` 写入 `RLTC` 标记头：魔数 `0x43544c52`、对端节点低 32 位 `0`、`usedCount`、版本 `1`、`sourceKind`；先写后 12 字节，最后写魔数前 4 字节）；
3. 覆写 `source->node + typeOffset` 为 `TCNK_SHARED_CARRIER_TYPE`（`2`）；
4. 逐一调用 `tcnc_query` 对 `requiredHashes` 做真实链表二分查找，确保 3 个暂存文件的每个 CDHash 均已对内核可见。

#### 4. 精确还原与逐块读回验证（`tcnc_bootstrap_restore_source`）
`jbctl` 退出并删除主/副 `.jbroot-*` 后，执行还原：
1. **并发防篡改前置检查**：重读 `restore->node` 的 `module`、`moduleSize`、`type` 与 `restore->module` 头的 `version`、`length`。若 `module` 指针、`moduleSize`、`version`、`length` 任一发生变化，或 `type` 既不是原始 `restore->type` 也不是 `sharedType(2)`，立即返回 `EBUSY` 拒绝盲写（防止载体已被系统卸载重用）。
2. **逆向写回**：依次通过 `tcnc_write_live_bytes` 写回原始条目表 `restore->payload`、原始 16 字节 `restore->uuid` 与原始节点 `restore->type`。
3. **全量读回校验**：以 4096 字节为窗口循环调用 `tcnc_read_bulk` 读回整个条目表并与 `restore->payload` 逐字节 `memcmp`，再重读 `uuid` 与 `type` 核对一致；任一字节不匹配即返回 `EIO`，上抛为致命错误。

### 3.4 `JBRemoveJailbreakRoot` 的安全边界与物理元数据修复原理

`Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot_removal.m` 被 Stage 06（丢弃不完整根目录）、Stage 13（未激活态卸载）与 `jbctl internal remove_jailbreak`（已激活态卸载）三处共享，是全仓最关键的破坏性文件系统操作封装。

#### 1. 三重路径与类型安全守卫
在接触任何删除 API 前，`JBRemoveJailbreakRoot` 强制校验：
- **标准路径等值校验**：`[path isEqualToString:path.stringByStandardizingPath]`，拒绝任何包含 `..`、多余斜杠或非规范形式的路径。
- **父目录白名单**：`path.stringByDeletingLastPathComponent` 必须精确等于 `/var/containers/Bundle/Application` 或 `/var/mobile/Containers/Shared/AppGroup`。
- **品牌校验 + 非符号链接校验**：校验 `.jbroot-<16位十六进制>` XOR 校验和，并以 `lstat`（不跟随符号链接）确认目标存在且 `S_ISDIR(metadata.st_mode)` 为真；若目标是符号链接，直接返回 `ENOTDIR` 防止符号链接重定向攻击。

#### 2. 快速删除 + 权限错误触发单趟物理修复重试
```mermaid
flowchart LR
    A["路径白名单 + 品牌校验 + lstat(S_ISDIR)"] --> B["首次尝试:\nNSFileManager removeItemAtPath:"]
    B -- "成功" --> Z["返回 YES"]
    B -- "失败" --> C{"JBShouldRepairJailbreakRoot?\nCocoa NSFileWriteNoPermissionError\n或 POSIX EACCES / EPERM / ENOTEMPTY\n(沿 NSUnderlyingErrorKey 链检测)"}
    C -- "否" --> E["返回 NO + 原始错误"]
    C -- "是" --> D["JBRepairJailbreakRoot:\nfts_open(FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV)"]
    D --> D1["逐节点 lstat:\n1. lchflags 清除不可变/不可删标志\n2. 非符号链接清空 ACL_TYPE_EXTENDED\n3. lchmod 补齐 u+w (目录补齐 u+rwx)"]
    D1 --> D2{"fts_info == FTS_DNR ?"}
    D2 -- "是且未重访" --> D3["fts_set(FTS_AGAIN) 标记重访子目录"]
    D3 --> D1
    D2 -- "否" --> D4["遍历结束释放 ACL 与 FTS"]
    D4 --> F["第二次尝试:\nNSFileManager removeItemAtPath:"]
    F -- "成功" --> Z
    F -- "失败" --> G["返回 NO + 重试错误"]
```

核心工程细节：
- **防跨卷与防符号链接逃逸**：`fts_open` 使用 `FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV`，保证绝不跟随符号链接（例如 RootHide 内部指向 `/` 的 `/rootfs` 或指向副容器的 `private/var`），也绝不跨越挂载点边界（防误伤挂载到 jbroot 内的其他文件系统）。
- **清除 5 类阻塞删除的 BSD 文件标志**：`UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND | SF_NOUNLINK`，通过 `lchflags` 清除（对符号链接本身也生效）。
- **清除扩展 ACL 与修复 POSIX 模式位**：对非符号链接节点用 `acl_init(0)` 构造空 ACL 并调用 `acl_set_file(..., ACL_TYPE_EXTENDED, emptyACL)`（忽略 `ENOTSUP`/`EOPNOTSUPP`）；随后用 `lchmod` 为文件补齐 `S_IWUSR`，为目录补齐 `S_IRUSR | S_IWUSR | S_IXUSR`。
- **处理不可读目录（`FTS_DNR`）**：当某个子目录因缺少读/执行权限首次遍历时产生 `FTS_DNR`，修复该目录权限后通过 `entry->fts_number` 做单次防死循环标记并调用 `fts_set(stream, entry, FTS_AGAIN)` 立即重新深入该目录修复其子孙节点。

### 3.5 `JBSetNonDefaultSystemAppsVisible(false)` 双轨恢复机制

Stage 06 在引导时会将 `com.apple.springboard` 偏好中的 `SBShowNonDefaultSystemApps` 设为 `true`（以便非默认系统级注册的越狱 App 图标可见），因此 Stage 13 必须将其恢复为 `false`。`Vendor/Dopamine/BaseBin/libjailbreak/src/util.m` 实现了双轨策略：

1. **iOS 17.4+ 主路径（直接原子改写 plist + `cfprefsd` 缓存同步）**：
   - `JBSetNonDefaultSystemAppsVisibleInPlist(false)` 用 `lstat` 检查 `/var/mobile/Library/Preferences/com.apple.springboard.plist` 为普通文件（或不存在），反序列化为可变字典并更新 `SBShowNonDefaultSystemApps = @NO`。
   - 将新二进制 plist 写入同目录随机临时文件 `com.apple.springboard.plist.relaxin.<UUID>`（`NSDataWritingWithoutOverwriting`），随后 `open(..., O_RDWR | O_CLOEXEC | O_NOFOLLOW)`，依次执行 `fchown(fd, 501, 501)`、`fchmod(fd, 0600)`、`fsync(fd)`，再 `rename` 原子替换目标文件。
   - 重新打开目标文件验证元数据（普通文件、属主 `501:501`、权限 `0600`）并读回字典核对 `SBShowNonDefaultSystemApps == @NO`。
   - 成功后额外调用 `JBSetNonDefaultSystemAppsVisibleWithPreferences(false)` 同步 `cfprefsd` 内存缓存，避免系统后续将旧缓存刷回磁盘覆盖掉新值（此处若同步失败仅记录日志，仍返回 `0`）。
2. **iOS < 17.4 主路径及 iOS 17.4+ 失败回退（`CFPreferences` 私有接口）**：
   - `JBSetNonDefaultSystemAppsVisibleWithPreferences(false)` 先将当前进程有效身份临时切换为 `mobile`（`setegid(501)` + `seteuid(501)`），源码注释明确解释：*`CFPreferences` 向 `cfprefsd` 发送进程的 audit token，而提权后 root 凭证会刷新该 token，因此必须切换回 `mobile` 身份操作用户域偏好*。
   - 依次调用 `_CFPreferencesSetValueWithContainer`、`_CFPreferencesSynchronizeWithContainer` 与 `_CFPreferencesCopyMultipleWithContainer`（使用 `kCFPreferencesNoContainer`、`userName = "mobile"`、`hostName = kCFPreferencesAnyHost`）并验证读回值，最后恢复原始 `euid`/`egid`。

### 3.6 两条卸载通道的深度对比：Stage 13（未激活态）vs `RLXRemoveJailbreakAction`（已激活态）

| 对比维度 | 未激活态 Removal 分支（Stage 01–05 + Stage 13） | 已激活态 Post-Jailbreak 通道（`RLXRemoveJailbreakAction.m`） |
| :--- | :--- | :--- |
| **适用系统状态** | 设备重启后未越狱态，或先前越狱中断留下残留目录 | RootHide 运行时已激活（`jbclient_roothide_jailbroken() == true` 且本进程含 `CS_PLATFORM_BINARY`） |
| **UI 入口** | `HomeViewController`: `Maintenance Tools -> Remove Jailbreak` | `PostJailbreakHomeViewController`: `Advanced Options -> Reset & Remove -> Remove Jailbreak` |
| **调度引擎** | `RLXEngine`（Manifest `removeJailbreakEnabled="true"`）经 `RLXEngineStageRegistry` 构造 6 步任务队列 | `RLXPostJailbreakController -performAction:RLXPostJailbreakActionRemoveJailbreak`（也可经 `RLXEngine+Actions` 委托转入），串行队列 `com.aapl.relaxin.post-jailbreak.actions` |
| **前置依赖与提权方式** | 必须先运行 Stage 01–05 获取内核访问并将当前 App 进程提权去沙盒 | 依赖已运行的 `jailbreakd`；通过 `RLXPostJailbreakLoadRoot` 加载 `jbroot`，再通过 `seteuid(0)/setegid(0)` 与 `jbclient_root_set_mac_label(1, UINT64_MAX, &orig)` 临时提权去沙盒 |
| **核心执行者** | 引擎进程内的 `RLXBootstrapRemover`（iOS 18.4+ 仅在需要注销 App 时临时提取并运行 `jbctl`） | 直接 `exec_cmd_nowait` 启动已安装的 `JBROOT_PATH("/basebin/jbctl") internal remove_jailbreak` |
| **LaunchServices App 注销** | iOS 18.4+ 仅在检测到实际注册记录时暂存 `jbctl` 并执行 `unregister_apps`；iOS < 18.4 进程内直接注销并 `sleep(5)` | 直接在 `jbctl` 进程内遍历主容器 `.jbroot-*` 执行 `unregister_jailbreak_root_applications`（天然拥有全部 LS entitlements），有注销则 `sleep(5)` |
| **信任缓存交互** | iOS 18.4+ 且存在已注册越狱 App 时临时覆写一个 OS/App 签名载体，卸载末尾必须精确字节级还原；否则零触碰 | **完全不修改信任缓存**（已安装的 `/basebin/jbctl` 早已处于活跃越狱信任缓存中） |
| **SpringBoard 可见性恢复** | `JBSetNonDefaultSystemAppsVisible(false)`（失败仅记日志继续） | 同左：`JBSetNonDefaultSystemAppsVisible(false)`（失败仅记日志继续） |
| **根目录清理范围** | 顺序清理主容器 `/var/containers/Bundle/Application/.jbroot-*` 与副容器 `/var/mobile/Containers/Shared/AppGroup/.jbroot-*`（调用 `JBRemoveJailbreakRoot`） | 同左，共用完全相同的 `JBRemoveJailbreakRoot` 实现 |
| **结束行为（是否重启）** | **不重启设备**；退出引擎前由 `RLXEngineTaskQueue` 关闭并清理内核访问，弹出完成对话框后挂起 App | **强制整机重启**：`jbctl` 末尾执行 `reboot3(RB2_FULLREBOOT, 0)`（原因：活跃越狱态的 `launchd`、`systemhook`、`jailbreakd` 与动态信任缓存仍驻留内存，必须通过完整重启回归纯净态） |
| **失败报告机制** | 仅载体还原失败返回 `RLXEngineErrorCodeBootstrapRemovalFailed`（含 `kernel_state_may_be_dirty=true`）；TaskQueue 追加 `kernel_access_finalize` 诊断 | 若 `jbctl` 路径缺失（`removal_helper_path`）、提权/去沙盒失败（`root_enter_*`/`unsandbox_enter`）、拉起失败（`removal_helper_spawn`）或非零退出（`removal_helper_exit`，含 `reboot3` 失败），返回 `RLXPostJailbreakErrorDomain` 错误 |

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 故障分层：Best-Effort 非致命日志 vs 唯一致命错误

Stage 13 刻意将“磁盘/用户态清理故障”与“内核态信任缓存污染风险”做了严格隔离：

| 故障发生点 | 行为策略 | 日志/诊断输出 | 是否中止阶段 |
| :--- | :--- | :--- | :--- |
| 枚举/匹配越狱 App 记录失败 | 记录错误，跳过该根目录 | `RLXBootstrapRemoval`: `application discovery failed path=... status=...` | 否 |
| iOS 18.4+ `stage` / `trust` / `run` 暂存 `jbctl` 任一步失败 | 记录错误，**若 `stagedDirectory` 已创建则尝试删除**，继续后续清理 | `RLXBootstrapRemoval`: `bundled jbctl unregister failed status=...; continuing removal` | 否（但若 `restore != NULL`，末尾仍强制执行载体还原） |
| 清理 `.rlx-jbctl-XXXXXX` 失败 | 记录错误，继续后续删除整个 `.jbroot-*` | `RLXBootstrapRemoval`: `staged jbctl cleanup failed path=... error=...` | 否 |
| iOS < 18.4 单个 App 注销被拒或异常 | 记录错误，继续下一个 App/根目录 | `RLXBootstrapRemoval`: `application unregister rejected` / `application unregistration failed` | 否 |
| `JBSetNonDefaultSystemAppsVisible(false)` 失败 | 记录错误，继续删除根目录 | `RLXBootstrapRemoval`: `failed to hide or verify non-default system apps status=...; continuing removal` | 否 |
| 枚举主/副容器或 `JBRemoveJailbreakRoot` 失败（含物理修复后重试仍失败） | 记录多行结构化诊断，继续下一个 `.jbroot-*` 目录 | `stage=remove_bootstrap`、`phase=enumerate_jailbreak_roots` 或 `remove_jailbreak_root`、`path`、`error_domain`、`error_code`、`reason`、`reported_path` 及可选 `underlying_*` | 否 |
| `trustcache_bootstrap_restore_source(restore)` 返回非零（如 `EBUSY`/`EIO`/`EAGAIN`） | 释放快照，置 `*restoreFailureOut = YES`，**中止并返回引擎错误** | `RLXEngineErrorCodeBootstrapRemovalFailed`（code `14`）；诊断：`stage=bootstrap_removal`、`phase=signed_carrier_restore`、`status=<errno>`、`kernel_state_may_be_dirty=true` | **是（致命）** |

> 关键健壮性细节：在 `RLXBootstrapRemover.m` 的 `+removeBootstrapReportingRestoreFailure:` 中，若 `rlx_trust_staged_jbctl` 在覆写签名载体中途失败（例如写入了部分 payload 后遇到 `EAGAIN` 或后续 `tcnc_query` 验证失败），`tcnc_bootstrap_append_internal` 早在写盘前就已完成快照备份并设置了 `*restoreOut`。因此即使 `rlx_run_staged_jbctl` 根本未执行，Stage 13 末尾的 `if (restore)` 依然会被触发，尽最大努力将部分覆写的签名载体还原回原始字节。

### 4.2 `RLXEngineTaskQueue` 收尾与 `kernel_state_may_be_dirty` 语义保护

当 `RLXBootstrapRemovalTask` 返回错误（载体还原失败）后，`RLXEngineTaskQueue -errorByFinalizingKernelAccessForContext:error:`（`RelaxinEngine/Engine/RLXEngineTaskQueue.m` 第 96–164 行）的处理逻辑非常考究：

1. 调用 `[context finalizeKernelAccessReturningStatus:&status]`（即 `kernel_access_deinit()`）并丢弃 `kernelAccess` 引用。
2. **情况 A：内核访问收尾成功（`status == 0`）**
   - 代码显式注释说明：*Finalization restores only kernel-access-owned state. Other stages may have left independent mutations, such as a signed trust cache carrier that failed restoration, so preserve their dirty reports.*
   - 因此，只有当错误码属于 `RLXEngineErrorCodeKernelAccessUnavailable` 或 `RLXEngineErrorCodePrivilegeEscalationFailed` 时，队列才会把 `kernel_state_may_be_dirty` 改写为 `false`；对于 `RLXEngineErrorCodeBootstrapRemovalFailed`，队列**完整保留** `kernel_state_may_be_dirty=true`，并仅在其后追加两行记录：
     - `phase=kernel_access_finalize`
     - `cleanup_status=0`
3. **情况 B：Stage 13 成功返回 `nil`，但内核访问收尾失败（`status != 0 && status != EALREADY`）**
   - 队列合成新的 `RLXEngineErrorCodeKernelAccessUnavailable` 错误，附加 `phase=kernel_access_finalize`、`cleanup_status=<status>`、`kernel_state_may_be_dirty=true`，恢复建议为 `"Reboot the device before starting another jailbreak run."`。
4. **情况 C：Stage 13 失败且内核访问收尾也失败**
   - 在保留原 Stage 13 诊断行的基础上，向后追加新的 `phase=kernel_access_finalize`、`cleanup_status=<status>` 与第二条 `kernel_state_may_be_dirty=true`（利用 `RLXEngineDiagnostic` 允许同名键按时序并存的设计），并统一覆盖恢复建议为要求整机重启。
5. **后台断言过期保护（`EngineSession.swift`）**
   - 即使 Stage 13 与 `finalizeKernelAccess` 正常返回，若期间 `UIBackgroundTaskIdentifier` 过期，App 层仍会拦截为 `com.aapl.relaxin.background-task` 错误（`code = 2`）并附带 `kernel_state_may_be_dirty=true`，提示用户重启设备。

最终，上述错误对象均经 `EngineSession+FailureReport.swift` 渲染为统一诊断报告（`STOP CODE RLX_ENGINE_14`、设备架构/系统信息、最后失败日志行及完整 `DIAGNOSTICS` 键值对）供导出排查。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

在 VM 专用环境中，RelaxinBase 直接运行在 `vmapple` 虚拟 iOS 客户机内，底层物理/虚拟内核读写原语由 VM 直接提供（Stage 04 通过 `kernel_access_open_vmapple` 建立访问）。对照私有参考仓库 `iphone-cli` 中的真实 VM 固件补丁与常驻守护进程 `iphone-cli-daemon` 实现，可以精准界定 Stage 13 在 VM 环境中的交互边界、兼容性与潜在冲突点。

### 5.1 `.jbroot-*` 命名与品牌校验的惊人交集（实证确认）

查阅 `iphone-cli/Guest/Sources/IPhoneGuestProtocol/GuestBootstrap.swift`（第 10–25 行）与 `iphone-cli/Guest/Sources/GuestInjection/injection.c`（第 42–46 行）：

- `iphone-cli` 的 `regular` 预设支持两种包环境布局（`GuestBootstrap.Layout`）：
  - `.rootless`：固定路径 `/var/jb`；
  - `.roothide`：固定路径 `/private/var/containers/Bundle/Application/.jbroot-000114514191980C`。
- `GuestBootstrap.swift` 注释指出该固定品牌号满足 RootHide 规范：最后 1 字节为前 7 字节的 XOR 校验和。实算校验：
  `0x00 ^ 0x01 ^ 0x14 ^ 0x51 ^ 0x41 ^ 0x91 ^ 0x98 = 0x0C`，恰好等于最低字节 `0x0C`！

**实证推论**：
- 若 VM 中通过 `iphone-cli guest bootstrap install roothide` 安装了 `iphone-cli` 自建的 RootHide 包环境，随后在 VM 内运行 RelaxinBase Removal 分支（Stage 13），`RLXBootstrapRootScanner -rootName:containsBrand:` 与 `JBIsJailbreakBrand` **会将 `.jbroot-000114514191980C` 判定为合法越狱根目录并执行应用注销与整树删除**。
- 反之，若 VM 安装的是 `iphone-cli` 的 `.rootless` 布局（`/var/jb`），Stage 13 **完全不会触碰 `/var/jb`**（因为 Stage 13 只扫描 `/var/containers/Bundle/Application/` 与 `/var/mobile/Containers/Shared/AppGroup/` 下的 `.jbroot-*`；删除 `/var/jb` 仅出现在 Stage 06 `RLXBootstrapPreparer -removeIncompatibleFilesystemResidue:` 中）。

### 5.2 RelaxinBase Stage 13 vs `iphone-cli` `bootstrap.uninstall` 实证对照

对照 `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Bootstrap.swift`（`bootstrap.uninstall` / `removeBootstrap`）、`GuestAPI+RootHide.swift`（`startPasses` / `stopPasses`）、`GuestAPI+Apps.swift`、`Sources/IPhoneHostGuest/PhoneBootstrap.swift` 以及自动化测试 `Guest/Tests/check-regular.py`：

| 维度 | RelaxinBase Stage 13（`RLXBootstrapRemover`） | `iphone-cli` VM 卸载（`GuestAPI+Bootstrap.swift` + `PhoneBootstrap.swift`） |
| :--- | :--- | :--- |
| **执行主体与权限** | 未激活态 Relaxin App 经 Stage 04/05 临时获取内核访问与 root 权限；iOS 18.4+ 需临时提取并信任 `jbctl` 执行注销 | 系统卷常驻守护进程 `/usr/local/bin/iphone-cli-daemon`（`UserName=root`，静态信任缓存信任，自带 `com.apple.private.coreservices.can-register-install-results`、`com.apple.private.security.storage.AppBundles` 等 entitlements，见 `iphone-cli/Guest/Resources/iphone-cli-daemon.entitlements`） |
| **后台监控与 LaunchDaemons 处理** | 处于未激活态，假定无活跃越狱守护进程，不停止任何目录监控或 LaunchDaemon | `removeBootstrap(_ layout:)`（第 229–242 行）首先调用 `stopPasses()` 取消 `GuestAPI+RootHide.swift` 对 `Library/dpkg` 的 `DispatchSourceFileSystemObject` 写监听（注释明确说明：*a new link would keep its folder*），再逐一调用 `loadServices([plist], load: false, override: false)` 卸载 `layout.services`（`<root>/Library/LaunchDaemons/*.plist`） |
| **LaunchServices App 注销** | 匹配 `<root>/Applications` 与 `LSApplicationWorkspace.allApplications`，iOS 18.4+ 走 `jbctl internal unregister_apps`（注销后 `sleep(5)`）；iOS < 18.4 进程内注销后 `sleep(5)` | 在 `kind(layout.applications) == S_IFDIR` 时直接调用 `unregisterAppsInDirectory(layout.applications, force: true)`（同样通过 `GuestAPI+Apps.swift` 的 `apps.unregister_dir` 暴露给宿主）；另外 `GuestAPI+Apps.swift` 第 131–133 行在 `apps.list` 分类中明确用 `!path.contains("/.jbroot-")` 区分普通用户 App 与 RootHide 包环境 App |
| **文件系统删除方式与范围** | 遍历删除主容器与 AppGroup 副容器下的**所有**合法 `.jbroot-*` 目录；经 `JBRemoveJailbreakRoot` 做标志/ACL/权限单趟物理修复重试 | 仅删除当前检测到的单一 `layout.root`（`FileManager.default.removeItem(atPath: layout.root)`），不扫描也不清理 AppGroup 副容器；注释提醒删除不会跟随指向 `/` 的符号链接 |
| **SpringBoard 系统应用可见性** | 主动将 `SBShowNonDefaultSystemApps` 复位为 `false` | `removeBootstrap` 不修改 `SBShowNonDefaultSystemApps`（该项通过独立 RPC `system.system_apps` 按需读取/设置，见 `GuestAPI+Apps.swift` 第 98–99 行） |
| **重启策略差异** | 卸载成功不触发重启，仅挂起 Relaxin App | 守护进程 `bootstrap.uninstall` 默认 `reboot=true`（延后 1 秒调用 `requestReboot(userspace: false, force: true)`）；但宿主机 CLI `PhoneBootstrap.swift` 第 100–106 行显式传入 `["force": true, "reboot": false]`，注释点出 VM 关键特性：**iOS 客户机内部发起的重启会导致虚拟机进程直接终止退出**（*a restart that iOS begins ends the machine*），因此必须由宿主机窗口来重启 VM，同时提醒用户当前存活进程仍加载着旧的 tweak loader |

### 5.3 保留 `iphone-cli-daemon` 与 VM 基础设施不受破坏的边界分析

在 VM 中运行 RelaxinBase Stage 13（或直接删掉 `.jbroot-*`）是否会破坏 `iphone-cli-daemon` 与宿主机控制链路？基于 `iphone-cli` 源码实证，两者存在清晰的隔离边界：

1. **系统卷资产完全隔离（只读/不同路径，绝不受 Stage 13 影响）**：
   - `RootFSDaemon.swift` 将 `iphone-cli-daemon` 安装在系统卷 `/usr/local/bin/iphone-cli-daemon` 与 `/System/Library/LaunchDaemons/com.iphone-cli.daemon.plist`，并将作业合并进 `/System/Library/xpc/launchd.plist`（重签 `.sig`），其 CDHash 由 VM 启动器加载到独立内存信任缓存模块中。
   - `RootFSInjection.swift` 在 `regular` 预设下把 tweak 注入库置于系统卷 `/usr/lib/iphone-cli-injection.dylib`（配根目录符号链接 `/icl`）并以 `LC_LOAD_WEAK_DYLIB` 挂入 `/sbin/launchd`。
   - `com.iphone-cli.daemon.plist` 为守护进程显式配置了 `EnvironmentVariables: { DISABLE_TWEAKS = "1" }`；`GuestInjection/injection.c` 会在每次 `posix_spawn` 前动态检查 `access(root->loader, F_OK)`，当 `.jbroot-*` 被删除后自动退化为无注入直通，且对 `DISABLE_TWEAKS=1` 进程永不加载 `TweakLoader.dylib`。
2. **数据卷 `/var` 持久化状态互不侵犯**：
   - `iphone-cli-daemon` 的配置、服务画像、系统应用备份与日志位于 `/private/var/db/iphone-cli-daemon/`（如 `static-names.plist`、`service-profile.json`、`removed-system-apps`）、`/var/log/com.iphone-cli.daemon.log` 及 `/var/root/Library/Caches/iphone-cli-daemon-clipboard-image`。
   - Stage 13 的 `JBRemoveJailbreakRoot` 仅允许删除位于 `/var/containers/Bundle/Application/.jbroot-*` 与 `/var/mobile/Containers/Shared/AppGroup/.jbroot-*` 的目录，且强制 `FTS_XDEV` 与 `FTS_PHYSICAL`，绝不会误删上述任何 `/var` 系统或守护进程文件。
3. **跨环境并发竞争边界（重要注意事项）**：
   - 若 VM 使用 `regular` 预设并已通过 `iphone-cli` 激活了 `.jbroot-000114514191980C`，`iphone-cli-daemon` 中的 `GuestAPI+RootHide.swift` 正在后台持有一个对 `<root>/Library/dpkg` 的 `O_EVTONLY` 文件描述符监听，并在写事件后 1 秒重新执行 `GuestBootstrap.linkPrograms` 创建 `.jbroot` 符号链接。此时若不先调用 `bootstrap.uninstall` 停止 `stopPasses()` 就直接由 RelaxinBase Stage 13 删除该目录，可能出现边删边补链的竞争（导致首次删除报 `ENOTEMPTY` 触发修复重试或遗留空目录）；同样，若 `.jbroot-000114514191980C/Library/LaunchDaemons` 内仍有已加载服务（如 `wiki.qaq.irisind`、`openssh-server`），它们在未重启前仍可能持有已删除路径下的句柄。
   - 若已激活态走 `RLXRemoveJailbreakAction`（`jbctl internal remove_jailbreak`），其末尾的 `reboot3(RB2_FULLREBOOT, 0)` 在 `iphone-cli` VM 中会直接触发客户机关机/VM 退出（与 `PhoneBootstrap.swift` 第 100 行注释一致），需要宿主机重新拉起 VM；而未激活态 Stage 13 不执行 `reboot3`，不会意外终止 VM。

### 5.4 已实证确认 vs 待实测验证边界

- **已通过源码实证确认**：
  - `RLXEngineStageRegistry` 精确按 `removeJailbreakEnabled` 切分 6 步 Removal 分支与 12 步 Jailbreak 分支；
  - `iphone-cli` RootHide 固定目录 `.jbroot-000114514191980C` 满足 RelaxinBase 的品牌 XOR 校验公式，而 rootless 目录 `/var/jb` 不在 Stage 13 扫描范围内；
  - `iphone-cli-daemon` 的二进制、launchd 配置、信任缓存项与 `/private/var/db/iphone-cli-daemon/` 数据目录与 Stage 13 删除白名单完全无交集，且 `DISABLE_TWEAKS=1` 使其免疫注入库影响；
  - `iphone-cli` 的 `check-regular.py` 已在真实 VM 回归中验证了“安装 RootHide/rootless → 加载 `TweakLoader.dylib` → `bootstrap.uninstall(reboot=false)` 删除根目录”的闭环流程。
- **待按具体 iOS 构建实测验证的边界**：
  - 在搭载 SPTM/TXM 的较新 iOS（≥ 18.4，含 iOS 26.x / 27.x VM 镜像）中，系统默认是否已加载至少一个满足容量要求的 `TCNM_SOURCE_OS`（13）或 `TCNM_SOURCE_APP`（14）签名信任缓存载体；若某个精简 VM 镜像未加载这两类载体，`tcnc_bootstrap_append_internal` 将返回 `ENOSPC`（此时 Stage 13 会记录错误日志并继续执行目录删除，但已注册越狱 App 的 LaunchServices 缓存图标可能需重启/刷新后才消失）；
  - 在启用 `regular` 预设且同时存在 `iphone-cli` RootHide 环境与 Relaxin 安装环境时，两者的 `SBShowNonDefaultSystemApps` 与 LaunchServices 缓存刷新交互效果需在目标 OS 构建上实测确认。

---

## 6. 核心源码索引

| 仓库相对路径 | 行号范围 | 关键类 / 函数与职责 |
| :--- | :--- | :--- |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | L43-L110 | `RLXEngineStageBranch`、`stages[]`、`+[RLXEngineStageRegistry tasksForContext:]`：定义 Removal 分支（Stage 01–05 + Stage 13）与 Jailbreak 分支的切换逻辑 |
| `RelaxinEngine/Engine/RLXEngineTaskUpdate.h` | L18–L32 | `RLXEngineStage` 枚举定义（声明顺序独立于执行顺序） |
| `RelaxinEngine/Engine/RLXEngine.h` / `.m` | L32–L52 / L24–L61 | `RLXEngineManifestRemoveJailbreakEnabledKey`、`RLXEngineErrorCodeBootstrapRemovalFailed`（code 14）及引擎启动入口 |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | L44–L165 | `-executeTasks:updateHandler:completion:`、`-errorByFinalizingKernelAccessForContext:error:`：串行推进阶段、收尾释放内核访问，并保护 Stage 13 的 `kernel_state_may_be_dirty=true` 报告不被清零 |
| `RelaxinEngine/Stages/Removal/RLXBootstrapRemovalTask.h` / `.m` | L1–L18 / L1–L39 | `RLXBootstrapRemovalTask -execute`：调用 `RLXBootstrapRemover`，仅在 `restoreFailed == YES` 时封装 `RLXEngineErrorCodeBootstrapRemovalFailed` 与脏状态诊断 |
| `RelaxinEngine/Bootstrap/RLXBootstrapRemover.h` / `.m` | L1–L18 / L1–L169 | `RLXBootstrapRemover` 核心实现：版本分叉（iOS 18.4+ 走 `RLXStagedJbctl.m` 的 `rlx_stage_jbctl` / `rlx_trust_staged_jbctl` / `rlx_run_staged_jbctl`，旧版走 `RLXJailbreakApplications.m` 的进程内注销）、`rlx_reset_system_app_visibility`、`rlx_remove_jailbreak_roots` 与可逆信任缓存还原 |
| `RelaxinEngine/Bootstrap/RLXBootstrapRootScanner.h` / `.m` | L1–L39 / L1–L139 | `rlx_brand_checksum`、`-rootName:containsBrand:`、主/副容器路径命名规范 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot_removal.h` / `.m` | L1–L20 / L1–L219 | `JBRemoveJailbreakRoot`、`JBIsJailbreakRootPath`、`JBShouldRepairJailbreakRoot`、`JBRepairJailbreakRoot`：路径安全校验、单趟 `FTS_PHYSICAL \| FTS_NOCHDIR \| FTS_XDEV` 元数据修复（flags/ACL/mode + `FTS_AGAIN`）与删除重试 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_runtime.h` / `.c` | L24–L40 / L196–L270 | `trustcache_bootstrap_append_entries_reversible`、`trustcache_bootstrap_restore_source`、`trustcache_bootstrap_restore_dispose` 对外接口封装 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_controller.c` | L1076–L1265 | `tcnc_bootstrap_append_internal`、`tcnc_bootstrap_append_reversible`、`tcnc_bootstrap_restore_source`：签名载体挑选、全量快照备份、受保护覆写与逐 4 KiB 读回校验 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_kernel.c` | L347–L417 | `tcnk_resolve_list_slot`、`tcnk_backend_protected_compare_replace32`：PPL（`ppl_trust_cache_rt`）与 SPTM/TXM（`txm_trustcache_root`）链表根解析与受保护写后端 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/trustcache_nokcall_word32.c` | L44–L99 | `tcn_word32_compare_replace`、`tcn_word32_write_mapped`：32 位比较替换写入与缓存一致性屏障 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/util.m` | L85–L226 | `JBSetNonDefaultSystemAppsVisible`、`-InPlist`、`-WithPreferences`：iOS 17.4+ 原子 plist 覆写与切换 `mobile(501:501)` 身份同步 `cfprefsd` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/signatures.c` | L251–L355 | `fat_collect_untrusted_cdhashes`、`file_collect_untrusted_cdhashes_by_path`：收集暂存 `jbctl` 及依赖库的未信任 ad-hoc CDHash |
| `Vendor/Dopamine/BaseBin/jbctl/src/main.m` & `internal.m` | L397–L404 / L74–L262 | `jbctl internal unregister_apps`（服务于 Stage 13 iOS 18.4+）与 `jbctl internal remove_jailbreak`（服务于已激活态移除并触发 `reboot3(RB2_FULLREBOOT, 0)`） |
| `Vendor/Dopamine/BaseBin/jbctl/entitlements.plist` | L1–L67 | `jbctl` 携带的 LaunchServices、`installcoordinationd` 与容器存储私有授权清单 |
| `RelaxinPostJailbreak/Actions/RLXRemoveJailbreakAction.m` | L1–L40 | `RLXPostJailbreakRemove`：已激活越狱态移除入口，以 `RLXPostJailbreakRunPrivileged` 调起已安装 `jbctl` |
| `RelaxinPostJailbreak/Execution/RLXPostJailbreakExecution.m` & `Controller/RLXPostJailbreakController.m` | L62–L135 / L138–L165 | 已激活态可用性判定（`isAvailable`）、有效 root 切换及经 `jbclient_root_set_mac_label` 临时去沙盒机制 |
| `Relaxin/Backend/JailbreakConfiguration/JailbreakConfiguration.swift` & `Interface/Home/HomeViewController+Actions.swift` | L72–L83 / L11–L67 | 未激活态 Removal Manifest 构造、引擎启动及成功后弹窗挂起应用流程 |
| `Relaxin/Backend/EngineSession/EngineSession.swift` & `+FailureReport.swift` | L121–L179 / L1–L69 | 后台执行断言租约、错误聚合与 `STOP CODE RLX_ENGINE_14` 失败报告格式化 |
| `iphone-cli/Guest/Sources/IPhoneGuestProtocol/GuestBootstrap.swift` | L10–L80 | VM 包环境布局定义（含 `.jbroot-000114514191980C` 固定品牌路径与 `/var/jb`）及 `linkPrograms` |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Bootstrap.swift` | L16–L62, L229–L242 | VM 守护进程 `bootstrap.uninstall` 与 `removeBootstrap` 实现（停监控、卸服务、注销应用、删目录、可选重启） |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+RootHide.swift` | L13–L79 | RootHide 包变更监听与 `stopPasses()` 清理前置步骤 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Apps.swift` | L85–L147 | `apps.unregister_dir`、`system.system_apps` 及 `apps.list` 中对 `/.jbroot-` 路径的分类区分 |
| `iphone-cli/Sources/IPhoneHostGuest/PhoneBootstrap.swift` | L98–L107 | 宿主机 CLI 调用 `bootstrap.uninstall(force=true, reboot=false)` 的策略与 VM 内部重启会终止机器的约束说明 |
| `iphone-cli/Sources/IPhoneFirmwareAnalysis/RootFS/RootFSDaemon.swift` & `RootFSInjection.swift` | L1–L253 / L1–L129 | `iphone-cli-daemon` 与 `iphone-cli-injection.dylib` 在系统卷、launchd 缓存与独立静态信任缓存中的部署隔离实证 |
