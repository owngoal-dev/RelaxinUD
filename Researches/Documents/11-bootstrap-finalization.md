# Stage 11：`RLXEngineStageBootstrapFinalization`（Bootstrap 最终初始化）深度技术分析

## 阶段定位与元信息

| 属性 | 取值 / 说明 |
| --- | --- |
| **阶段序号** | 第 11 步（Jailbreak 分支共 12 个 Stage 中的第 11 步；枚举 `RLXEngineStage` 声明索引 11） |
| **阶段枚举名** | `RLXEngineStageBootstrapFinalization`（UI 展示名：`"bootstrap finalization"`） |
| **Task 实现类** | `RLXBootstrapFinalizationTask`（核心执行器：`RLXBootstrapFinalizer`） |
| **所属分支** | 仅 `RLXEngineStageBranchJailbreak`（卸载分支 `RLXEngineStageBranchRemoval` 不执行本阶段） |
| **前置依赖输入** | Stage 06（`root.tar` 解包、`/basebin` 落盘、`@JBROOT@` plist 回写、`jbroot` 路径与环境变量发布）；Stage 07（`basebin.tc` 静态 trustcache 注入）；Stage 08–09（`launchdhook` jbserver 接管 PID 1、`jailbreakd` check-in 就绪）；Stage 10（`exec_set_patch(true)`、`DYLD_INSERT_LIBRARIES=<jbroot>/basebin/systemhook.dylib` 与 `DYLD_IN_CACHE=0`/`DISABLE_TWEAKS=1` 注入环境就绪）；上下文输入 `manifest`（`skipInitialPrompts`、`defaultPassword`、`iDownloadEnabled`）、`runtimeEnvironment`（`resourceBundle`、`temporaryDirectoryURL`）与 `additionalBootstrapPackageResourceNames` |
| **核心产出输出** | `<jbroot>/Library/dpkg/status` 写入当前 iOS 虚拟 `firmware` 包；首次路径安装 `irisin.deb`、写入 `default-list-managed.plist` 并清理 Irisin 启动快照；更新路径修复 `/bin/sh`、`/usr/bin/sh` 相对符号链接并按需运行 `/usr/libexec/updatelinks.sh`；工具齐备时执行 `/prep_bootstrap.sh` 初始化账户与密码并自删；按版本比对安装/升级 `libkrw-relaxin.deb`、`basebin-link.deb` 与额外内置 `.deb`；提取并刷新 `<jbroot>/usr/lib/libroot.dylib`；写入 `<jbroot>/.installed_relaxin`（版本 `"2"`）完成提交；通过 `icli svc enable\|disable` 配置 `idownloadd` 持久化服务策略 |
| **错误域与错误码** | `RLXEngineErrorDomain` / `RLXEngineErrorCodeBootstrapFinalizationFailed`（枚举值 `12`） |
| **核心源码文件** | `RelaxinEngine/Stages/Bootstrap/RLXBootstrapFinalizationTask.{h,m}`、`RelaxinEngine/Bootstrap/RLXBootstrapFinalizer.{h,m}`、`RelaxinEngine/Bootstrap/RLXDebianVersion.{h,c}`、`RelaxinEngine/Engine/RLXCommand.{h,m}`、`Vendor/Dopamine/BaseBin/bootstrapper/src/main.m`、`Vendor/Dopamine/BaseBin/jbctl/src/{main,internal}.m`、`DevKit/Bootstrap/Root/prep_bootstrap.sh`、`RelaxinPostJailbreak/Actions/RLXResetPasswordAction.m` |

---

## 1. 阶段职责与设计目标

在 RelaxinBase 的 12 阶段越狱管线中，Stage 06–10 已经完成了「骨架落盘（`root.tar` + `basebin.tar`）→ 静态信任注入（`basebin.tc`）→ `launchdhook` 接管与 `jailbreakd` 驻留 → `SystemHook` 子进程执行环境激活」这一整套底层运行时基础设施搭建。然而此时 `<jbroot>` 仅仅是一个**尚未提交（uncommitted）、没有包管理器、没有完整系统工具链、没有 `firmware` 虚拟包记录、也尚未配置服务持久化开关**的最小骨架目录。

Stage 11（`RLXEngineStageBootstrapFinalization`）承担 **用户态 Bootstrap 环境的最终收口与提交**，其核心设计目标可以归纳为以下五点：

1. **极简骨架之上的无 Shell 原生初始化**：
   RelaxinBase 彻底移除了传统庞大的 Procursus bootstrap 归档与 Sileo/Umbra 预装包。根据 `DevKit/Helpers/build-root-archive.py`（L1–L135）与 `DevKit/Helpers/check-bootstrap.py`（L1–L157），`root.tar` 仅包含基础目录树、`roothide.deb`（提供 `libroothide.dylib`、`libvrootapi.dylib`、`roothideinit.dylib`）、仅登记 `roothide` 的初始 `/Library/dpkg/status`、`/prep_bootstrap.sh` 以及各核心目录的 `.jbroot` 相对符号链接——**既没有 `dash`/`sh`，也没有 `dpkg` 或 `uikittools`**。因此 Stage 11 依赖打包进 BaseBin 的原生命令行工具 `/basebin/icli` 完成 `.deb` 安装/提取与 launchd 持久化服务开关配置，避免任何早期 shell 依赖。
2. **双路线统一收敛（首次越狱 `initial` vs 重越狱 `update`）**：
   以 `<jbroot>/.installed_relaxin` 是否存在作为分水岭：
   - **首次路线（`initial`）**：补齐 `firmware` 包记录后直接安装 `irisin.deb` 并下发托管源配置 `default-list-managed.plist`；
   - **更新路线（`update`）**：因 Stage 06 刚对已有 `.jbroot-XXXXXXXXXXXXXXXX` 执行了目录重随机化（re-randomization），本阶段负责先抢修 `/bin/sh`、`/usr/bin/sh` 的旧路径软链，再在基础工具已安装时运行 `/usr/libexec/updatelinks.sh` 刷新整个 RootHide 根内的链接。
3. **原子提交点（Commit Point）与可恢复性**：
   只有当 `firmware` 记录、包管理器/符号链接、内置补丁包（`libkrw-relaxin`、`basebin-link`）、额外包及 `libroot.dylib` 全部成功落地后，Stage 11 才在末尾写入 `<jbroot>/.installed_relaxin`。若在此之前任一步骤失败，下次运行 Stage 06 时 `RLXBootstrapRootScanner` 会识别出缺少 `.installed_relaxin` 的目录并将其自动清除（`discarded incomplete root`），避免半残 bootstrap 污染系统。
4. **明确划分 Stage 11、Stage 12 与 Post-Jailbreak 维护动作的边界**：
   - **`bootstrapper` 的历史遗留与职责迁移**：在 `Vendor/Dopamine/BaseBin/bootstrapper/src/main.m`（L1–L8）中，独立的 `bootstrapper` 二进制虽仍被 `Vendor/Dopamine/BaseBin/Makefile` 编译、赋予特权 entitlements（`platform-application`、`com.apple.private.security.no-sandbox`、`AppBundles`/`AppDataContainers`）并编入 `basebin.tc` 与 `basebin.tar`，但其 `main()` 实际是一个 **仅含 8 行代码的空桩（stub）**，唯一注释说明其预留用途是「当越狱 App 通过证书签名安装且缺乏写入 `.jbroot-*` 权限时代理落盘」。在 RelaxinBase 中，越狱进程在 Stage 05 已完成提权与脱沙盒，因此全部 finalization 操作均直接在引擎进程内由 `RLXBootstrapFinalizer` 协同 `icli` 完成，不调用 `bootstrapper`。
   - **Boot Logo 渲染不归 Stage 11**：`RLXBootLogoRenderer` 与 `RLXBootLogoWriter`（将 `BootLogoMark` 渲染编码为 JPEG 2000 写入 `/basebin/bootlogo.jp2`）由 Stage 12 的 `RLXUserspaceRebootTask`（`RelaxinEngine/Stages/Runtime/RLXUserspaceRebootTask.m` L181–L188）及越狱后动作 `RLXRestartUserspaceAction`（`RelaxinPostJailbreak/Actions/RLXRestartUserspaceAction.m` L23–L31）调用，不属于 Stage 11。
   - **服务全量引导与全量 App 刷新延后至 Userspace Reboot 后**：Stage 11 仅在结束时通过 `icli svc enable|disable` 写入 `idownloadd` 的持久化状态；真正的 `/Library/LaunchDaemons` 引导、全量 `icli sb uicache` 与 Irisin 网络策略修复由 Stage 12 userspace reboot 后 `launchdhook` 启动的 `com.aapl.relaxin.startup.plist` → `jbctl internal startup` 完成。
   - **与 `RelaxinPostJailbreak` 共享能力与状态**：`RLXResetPasswordAction` 共享 `RLXPostJailbreakPasswordToolsInstalled()` 并在检测到 `/prep_bootstrap.sh` 尚存时调用 `jbctl internal prep_bootstrap`；`RLXRefreshAppsAction` 复用 `icli sb uicache`；`RLXReinstallPackageManagerAction` 直接复用 `RLXBundledPackages` 的类方法安装 `irisin.deb` 并覆写推荐源，随后手动 `icli svc unload/load wiki.qaq.irisind.plist`。
5. **免交互自动化兼容**：
   通过 `manifest` 中的 `RLXEngineManifestSkipInitialPromptsKey` 与 `RLXEngineManifestDefaultPasswordKey`（来自 `ColdLaunchAutorun` 解析的 `autorun.json`），在不破坏手动交互路径的前提下支持无人值守自动设置 `mobile` 密码或跳过密码弹窗。

---

## 2. 端到端执行流程

### 2.1 Stage 11 内部控制流全景

```mermaid
flowchart TD
    Start["Stage 11 入口: RLXBootstrapFinalizationTask.execute"] --> Init["构造 RLXBootstrapFinalizer 并校验 defaultPassword"]
    Init --> Resolve["get_jbroot() 解析当前 jbroot 路径"]
    Resolve -->|"失败"| ErrRoot["返回 resolve_jbroot 错误"]
    Resolve -->|"成功"| CheckMarker{"检查 /.installed_relaxin 是否存在"}
    CheckMarker -->|"不存在: initial 路线"| Firmware["recordFirmwareVersion: 幂等写入 firmware 包记录"]
    CheckMarker -->|"存在: update 路线"| Firmware
    Firmware -->|"失败"| ErrFW["返回 read/record_firmware_version 错误"]
    Firmware -->|"成功"| Route{"firstFinalization?"}

    Route -->|"YES: initial"| InstallIrisin["installPackageManager: icli pkg install irisin.deb"]
    InstallIrisin --> WriteRepos["writeIrisinRecommendations: 覆写 default-list-managed.plist (0644, 0:0)"]
    WriteRepos --> CleanSnap["清理 /var/mobile/Library/SplashBoard/Snapshots/wiki.qaq.irisin"]
    CleanSnap --> PrepAcc

    Route -->|"NO: update"| FixSh["updateBootstrapLinks: fixBootstrapSymlink 修复 /bin/sh 与 /usr/bin/sh"]
    FixSh --> CheckTools{"/bin/sh 与 /usr/bin/find 均存在?"}
    CheckTools -->|"否: 快速跳过"| PrepAcc
    CheckTools -->|"是"| RunUpdateLinks["exec_cmd_trusted: /bin/sh /usr/libexec/updatelinks.sh"]
    RunUpdateLinks --> PrepAcc

    PrepAcc{"prepareAccounts: /prep_bootstrap.sh 存在 且 五件套工具齐备?"}
    PrepAcc -->|"否: 延迟等待"| Bundled
    PrepAcc -->|"是"| RunPrep["exec_cmd_trusted: dash 执行 /prep_bootstrap.sh (含本地化与免提示变量)"]
    RunPrep -->|"非零退出"| WarnPrep["记录 WARNING 日志, 不阻断越狱"] --> Bundled
    RunPrep -->|"成功并自删"| Bundled

    Bundled["updateBundledPackages: 对比 /var/lib/dpkg/status"]
    Bundled --> CheckLibkrw{"libkrw0-dopamine < 0:2.0.6:compat?"}
    CheckLibkrw -->|"是"| InstLibkrw["icli pkg install libkrw-relaxin.deb"] --> CheckBasebin
    CheckLibkrw -->|"否"| CheckBasebin
    CheckBasebin{"dopamine-basebin-link < 1.0.0?"}
    CheckBasebin -->|"是"| CleanOldLinks["清理 4 个遗留路径并 icli pkg install basebin-link.deb"] --> ExtraPkgs
    CheckBasebin -->|"否"| ExtraPkgs

    ExtraPkgs["installAdditionalPackages: 遍历 additionalBootstrapPackageResourceNames 逐一 icli pkg install"]
    ExtraPkgs --> RefreshLibroot["refreshLibroot: 删旧 libroot.dylib -> icli pkg extract libroot.deb -> 拷贝并清临时目录"]
    RefreshLibroot --> WriteMarker["原子写入 /.installed_relaxin = '2' (提交点)"]
    WriteMarker --> IDownloadPolicy["读取 idownloadd.plist Label 并执行 icli svc enable/disable"]
    IDownloadPolicy -->|"成功或失败"| LogDone["记录 INFO/WARNING 日志并返回 nil, 进入 Stage 12"]
```

### 2.2 逐步代码级执行拆解

#### 步骤 1：Task 入口与参数消毒
`RLXBootstrapFinalizationTask.execute`（`RLXBootstrapFinalizationTask.m` L29–L40）从 `self.context` 提取：
- `manifest[RLXEngineManifestSkipInitialPromptsKey].boolValue`
- `manifest[RLXEngineManifestDefaultPasswordKey]`
- `self.context.runtimeEnvironment.resourceBundle` 与 `temporaryDirectoryURL`
- `self.context.additionalBootstrapPackageResourceNames`（由 `RLXEngine` 初始化器注入，默认为空数组 `@[]`）

`RLXBootstrapFinalizer` 构造函数（`RLXBootstrapFinalizer.m` L48–L64）立即对 `defaultPassword` 做严格安全过滤：仅当非空、UTF-8 编码长度 `<= 1024` 字节且不包含任何 `NSCharacterSet.controlCharacterSet`（换行、NUL、控制符等）时才保留 `_defaultPassword`，否则置为 `nil`。

#### 步骤 2：解析 `jbroot` 与确定路由
`finalizeBootstrap`（`RLXBootstrapFinalizer.m` L66–L107）调用 `get_jbroot()`（来自 `libjailbreak/jbroot.c`，读取 Stage 06 发布的 `gSystemInfo.jailbreakInfo.rootPath`），校验非空且以 `'/'` 开头，否则返回 `phase=resolve_jbroot`（`ENOENT`）。随后检测 `<jbroot>/.installed_relaxin` 是否存在，设定 `firstFinalization`（`route=initial` 或 `route=update`）。

#### 步骤 3：记录虚拟 `firmware` 包（`+recordFirmwareVersionInRoot:`）
`RLXPackageDatabase.m` L18–L57 在**两条路线中都会执行**：
1. 读取 `/System/Library/CoreServices/SystemVersion.plist` 中的 `ProductVersion` 与 `<jbroot>/Library/dpkg/status` 全文；任一缺失即返回 `phase=read_firmware_version`。
2. 以 `"\n\n"` 拆分段落扫描 `Package: firmware\n`：
   - 若已存在且段落中已包含 `Version: <ProductVersion>`，直接快速路径返回 `nil`（幂等无写入）；
   - 若版本号变化（例如系统升级后重越狱），丢弃旧段落，保留其他全部段落。
3. 在文件尾部追加标准 Debian 控制段落（`Essential: yes`、`Status: install ok installed`、`Priority: required`、`Section: System`、`Architecture: all`、`Version: <ProductVersion>`、`Description: iOS itself`），并以 `atomically:YES` 写回 `<jbroot>/Library/dpkg/status`。

> **设计背景**：源码注释明确指出，`darwintools` 提供的 `/usr/libexec/firmware` 通常负责生成该条目，但在首次越狱时 `irisin.deb` 必须在 `darwintools` 之前安装，而 `irisin.deb` 及其后续依赖包均声明依赖 `firmware`，因此 Stage 11 必须先由引擎代为登记。

#### 步骤 4A（`initial` 路线）：安装 Irisin 与托管源（`installPackageManager`）
`RLXBootstrapFinalizer.m` L109–L125 仅在 `firstFinalization == YES` 时执行：
1. 调用 `+installPackageNamed:@"irisin" resourceBundle:_resourceBundle`：在 `resourceBundle` 中定位 `irisin.deb`，通过 `rlx_run_icli(@[ @"pkg", @"install", package ], &output)` 原生解包、写 `dpkg/status` 与 `info/wiki.qaq.irisin.*` 并尝试注册 `irisin.app` 到 LaunchServices。
2. 调用 `+writeIrisinRecommendationsWithResourceBundle:_resourceBundle`（`RLXBundledPackages.m` L36–L87）：
   - 定位目标 `<jbroot>/Applications/irisin.app/default-list-managed.plist`；
   - 通过 `lstat()` 确认目标**已经存在且必须是普通文件**（`S_ISREG`，防止符号链接劫持或未安装 Irisin 误写）；
   - 读取 App Bundle 中的 `irisin-default-list-managed.plist`（包含 7 个托管源，首位即 `deb https://stripe.owngoal.dev/ 1900 main`）以 `NSDataWritingAtomic` 原子覆盖，再通过 `NSFileManager` 将权限与属主设为 `0644`、`0:0`（`root:wheel`）。
3. 删除 `/var/mobile/Library/SplashBoard/Snapshots/wiki.qaq.irisin`（忽略错误），避免旧启动图缓存导致界面残影。

#### 步骤 4B（`update` 路线）：修复重随机化后的符号链接（`updateBootstrapLinks`）
`RLXBootstrapFinalizer.m` L170–L193 仅在 `firstFinalization == NO` 时执行：
1. 先对 `@"/bin/sh"` 和 `@"/usr/bin/sh"` 依次调用 `fixBootstrapSymlink:`（`RLXBootstrapFinalizer.m` L269–L310）：
   - `lstat()` 不存在（`ENOENT`）或非符号链接均视为无需修复返回 `0`；
   - `readlink()` 若目标已是相对路径（首字节非 `'/'`）直接返回 `0`；
   - 若目标是绝对路径，则标准化后以正则 `^(?:/private)?/var/containers/Bundle/Application/\.jbroot-[0-9A-Z]{16}(/.+)$` 提取后缀 `<suffix>`（不匹配则返回 `EINVAL`）；
   - 解除原软链并重建为相对路径 `.jbroot/<suffix>`，再用 `access(..., F_OK)` 校验新软链可解析且目标存在。
2. 检查 `<jbroot>/bin/sh` 与 `<jbroot>/usr/bin/find` 是否均存在：若用户自首次越狱后尚未在 Irisin 中安装基础命令行包，则记录 `phase=update_symlinks skipped, no shell or find yet` 后平滑返回 `nil`。
3. 工具齐备时，通过 `exec_cmd_trusted(JBROOT_PATH("/bin/sh"), "/usr/libexec/updatelinks.sh", NULL)` 批量刷新整个 jbroot 内残留的旧随机根绝对链接；非零退出则返回 `phase=updatelinks`。

#### 步骤 5：延迟账户与默认密码初始化（`prepareAccounts`）
`RLXBootstrapFinalizer.m` L129–L167 在两条路线都会检查，但存在双重前置守卫：
1. `<jbroot>/prep_bootstrap.sh` 必须存在（执行成功后该脚本末尾会 `rm -f /prep_bootstrap.sh` 自删，因此至多成功执行一次）；
2. `RLXPostJailbreakPasswordToolsInstalled()`（`RelaxinPostJailbreak/Execution/RLXPostJailbreakExecution.m` L147–L162）必须返回 `YES`，即以下 5 个文件全部存在于 `<jbroot>` 内：
   - `/etc/master.passwd`（来自 `base`）
   - `/usr/bin/dash`（来自 `dash`）
   - `/usr/bin/sed`（来自 `sed`）
   - `/usr/bin/uialert`（来自 `uikittools`）
   - `/usr/sbin/pw`（来自 `system-cmds`）
3. 首次越狱时上述 5 个包尚未安装，故打印 `phase=prep_bootstrap waits for its packages` 直接返回。
4. 一旦条件满足（通常在用户在 Irisin 安装完基础包后的下一次重越狱），从 `_resourceBundle` 读取 5 条本地化弹窗文案，并通过 `exec_cmd_trusted(JBROOT_PATH("/usr/bin/dash"), "-c", ..., "relaxin-prep", $1..$8, NULL)` 以位置参数安全导出 `RELAXIN_PASSWORD_*`、`NO_PASSWORD_PROMPT`（由 `_skipsInitialPrompts` 控制）与 `RELAXIN_DEFAULT_PASSWORD` 后 `exec /usr/bin/dash /prep_bootstrap.sh`。
5. `DevKit/Bootstrap/Root/prep_bootstrap.sh`（L1–L33）依次完成：
   - 运行 `/usr/libexec/firmware` 与 `/usr/sbin/pwd_mkdb -p /etc/master.passwd`；
   - 触发 `debianutils`、`apt`、`dash`、`zsh`、`bash`、`vi` 的 `postinst configure 999999`；
   - 再次刷新 `pwd_mkdb`；若 `/usr/bin/zsh` 可执行，则将 `mobile` 与 `root` 的登录 shell 切换为 `/usr/bin/zsh`；
   - 密码策略三分支：若设置了 `RELAXIN_DEFAULT_PASSWORD` 则直接采用；否则若未设置 `NO_PASSWORD_PROMPT` 则循环调用 `/usr/bin/uialert` 弹出双安全输入框直至两次非空密码一致；若有有效密码则经 `pw usermod mobile -h 0` 写入（失败则原样退出，保留 `/prep_bootstrap.sh`）；
   - 执行 `rm -f /prep_bootstrap.sh` 自删。
6. 若该命令返回非零状态，**Stage 11 仅记录 WARNING 日志而不中止越狱**。

#### 步骤 6：按版本按需安装内置核心包（`updateBundledPackages`）
`RLXBootstrapFinalizer.m` L195–L231 通过 `+[RLXPackageDatabase shouldInstallPackage:bundledVersion:inRoot:]`（L59–L84）解析 `<jbroot>/var/lib/dpkg/status`（经由 `root.tar` 中 `var/lib/dpkg -> .jbroot/Library/dpkg` 符号链接指向同一数据库），利用 `rlx_compare_debian_versions()` 判断是否缺失、状态非 `" ok installed"`、版本解析失败或已装版本严格小于内置版本：
1. `libkrw0-dopamine` vs `"0:2.0.6:compat"`：需要时通过 `icli pkg install` 安装 `libkrw-relaxin.deb`（内含 `usr/lib/libkrw/libkrw-relaxin.dylib`，为越狱工具提供 `libkrw` 后端插件）。
2. `dopamine-basebin-link` vs `"1.0.0"`：需要时先用 `lstat()` 检查并移除 4 个可能存在旧文件或旧软链的路径（`/usr/bin/opainject`、`/usr/bin/jbctl`、`/usr/lib/libjailbreak.dylib`、`/usr/bin/libjailbreak.dylib`），防止替换冲突或残留错误路径，再通过 `icli pkg install` 安装 `basebin-link.deb`（创建指向 `../../basebin/{jbctl,opainject,libjailbreak.dylib}` 的相对符号链接）。

#### 步骤 7：安装额外附加包（`installAdditionalPackages`）
`RLXBootstrapFinalizer.m` L344–L361 按顺序遍历 `_additionalPackageResourceNames`，逐个调用 `+installPackageNamed:resourceBundle:`（`icli pkg install`）。在当前主 App（`Relaxin/Backend/EngineSession/EngineSession.swift` L103）中该列表默认为空，该扩展点供衍生宿主按需挂载额外 `.deb` 资源。

#### 步骤 8：提取并覆盖刷新 `libroot.dylib`（`refreshLibroot`）
`RLXBootstrapFinalizer.m` L233–L267 **刻意不走 `icli pkg install`**，而是采用「提取 + 精准拷贝」：
1. 若 `<jbroot>/usr/lib/libroot.dylib` 存在（含断链），先移除；
2. 定位 `resourceBundle` 内的 `libroot.deb`；
3. 创建 `_temporaryDirectoryURL` 下的随机 UUID 暂存目录；
4. 调用 `rlx_run_icli(@[ @"pkg", @"extract", package, unpackedPath ], &output)` 解包 `DEBIAN/` 与负载文件；
5. 将 `<unpackedPath>/var/jb/usr/lib/libroot.dylib` 拷贝至 `<jbroot>/usr/lib/libroot.dylib`；
6. 删除暂存目录 `unpackedPath`（删除失败也会报错 `remove_libroot_staging`）。

#### 步骤 9：写入已提交标记 `/.installed_relaxin`
`RLXBootstrapFinalizer.m` L168–L170 将字符串 `"2"`（`RLXBootstrapInstallVersion = 2`）原子写入 `<jbroot>/.installed_relaxin`，标志着本套 jbroot 已经完整提交，后续重越狱将走 `update` 路线而非被 Stage 06 回收。

#### 步骤 10：应用 `iDownload` 持久化服务策略
返回 `RLXBootstrapFinalizationTask.execute`（`RLXBootstrapFinalizationTask.m` L40–L56）后，若 `finalizeBootstrap` 返回 `nil`：
1. 读取 `manifest[RLXEngineManifestIDownloadEnabledKey].boolValue`（默认 `false`）；
2. 调用 `RLXPostJailbreakInstalledIDownloadLabel(NULL)` 读取 `<jbroot>/basebin/LaunchDaemons/com.aapl.relaxin.idownloadd.plist` 的 `Label`；
3. 若 `label` 存在，执行 `rlx_run_icli(@[ @"svc", enabled ? @"enable" : @"disable", label ], &output)` 写入 launchd 持久化覆盖状态（`idownloadd.plist` 自身默认携带 `<key>Disabled</key><true/>`）；
4. 根据返回码打印 `RLX_ENGINE_LOG_INFO` 或 `RLX_ENGINE_LOG_WARNING` 日志（**不因失败而阻断越狱**），最后输出 `bootstrap finalization complete`。

### 2.3 跨阶段延续：Stage 11 → Stage 12 → Userspace Reboot 后启动闭环

Stage 11 完成后，Stage 12（`RLXUserspaceRebootTask`）会渲染写入 `/basebin/bootlogo.jp2`、优雅回收引擎持有的内核访问句柄，再放行 `jbctl reboot_userspace` 触发用户态重启。重启后 `launchdhook`（`Vendor/Dopamine/BaseBin/launchdhook/src/daemon_hook.m` L37–L56）拦截 launchd 配置加载，注入 `<jbroot>/basebin/LaunchDaemons/*.plist`：
- `com.aapl.relaxin.idownloadd.plist` 依据 Stage 11 写入的 `enable/disable` 持久化覆盖决定是否随 `RunAtLoad` 启动；
- `com.aapl.relaxin.startup.plist` 启动 `jbctl internal startup`（`Vendor/Dopamine/BaseBin/jbctl/src/internal.m` L301–L333）：先上报可能存在的 userspace watchdog panic 弹窗，随后依次执行：
  1. `icli svc bootstrap <jbroot>/Library/LaunchDaemons`（启动 `wiki.qaq.irisind.plist` 及后续通过 Irisin 安装的所有越狱守护进程）；
  2. 若不存在 `<jbroot>/.disable_auto_uicache`，执行 `icli sb uicache` 刷新 `<jbroot>/Applications` 下所有越狱 App 在 LaunchServices 中的注册；
  3. 调用 `fix_app_network(@[ @"wiki.qaq.irisin" ])` 通过 CoreTelephony 私有接口放行 Irisin 的 Wi-Fi 与蜂窝数据权限。
- 此外，系统运行期间一旦 `lsd` 触发 `__LSServer_RebuildApplicationDatabases`，`Vendor/Dopamine/BaseBin/roothidehooks/lsd.m`（L27–L46）会异步再次拉起 `icli sb uicache`，防止越狱 App 图标因系统重建数据库而消失。

```mermaid
sequenceDiagram
    participant Engine as RelaxinEngine Stage 11
    participant JBServer as launchdhook PID 1
    participant JBD as jailbreakd
    participant Child as icli / dash / sh
    participant Reboot as Stage 12 Userspace Reboot
    participant Startup as jbctl internal startup

    Engine->>JBServer: jbclient_trust_executable_recurse 写入动态 trustcache
    Engine->>Child: posix_spawn 挂起启动并携带 DYLD_INSERT_LIBRARIES=systemhook
    Engine->>JBD: JBD_MSG_SPAWN_PATCH_CHILD 请求注入 CS_GET_TASK_ALLOW
    JBD->>JBD: proc_csflags_set 写 proc_ro 后 kill SIGCONT 唤醒
    JBD-->>Engine: result = 0
    Child->>JBServer: systemhook check-in 并消费 sandbox extensions
    Child->>Child: 执行 pkg install / pkg extract / svc enable|disable / prep_bootstrap.sh
    Child-->>Engine: 返回合并 stdout/stderr 与 waitpid 退出状态
    Engine->>Engine: 原子写入 /.installed_relaxin = 2 完成提交
    Engine->>Reboot: 进入 Stage 12 写 bootlogo、释放内核访问并触发 userspace reboot
    Reboot->>Startup: daemon_hook 加载 /basebin/LaunchDaemons 下的 idownloadd 与 startup
    Startup->>Child: icli svc bootstrap /Library/LaunchDaemons
    Startup->>Child: icli sb uicache 刷新越狱 App 注册
    Startup->>Startup: fix_app_network 修复 wiki.qaq.irisin 网络策略
```

---

## 3. 核心机制与底层原理

### 3.1 子进程拉起、无 kcall 信任链与 PPL/SPTM/TXM 适配

Stage 11 并非运行在已经历 userspace reboot 的完整越狱环境中，而是运行在**原生的、未加载 `systemhook.dylib` 的 Relaxin App 进程**内（此时进程虽已被提权，但 `posix_spawn` 尚未被 `systemhook` hook）。为此，`RLXCommand.m`、`libjailbreak`、`launchdhook` 与 `jailbreakd` 协作建立了一套**完全不依赖内核函数调用（no-kcall）**的受控子进程执行管线：

1. **管道捕获与防 fd 冲突**（`RelaxinEngine/Engine/RLXCommand.m` L19–L98）：
   `rlx_open_output_pipe` 创建匿名管道后，立即使用 `fcntl(fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1)` 将两端移动到 `fd >= 3` 且开启 `CLOEXEC`，随后通过 `posix_spawn_file_actions_adddup2` 将写端复制到子进程的 `STDOUT_FILENO` 与 `STDERR_FILENO`。这保证了即便子进程的标准描述符原本被关闭，也不会与管道 fd 碰撞，同时将 stdout 与 stderr 合并捕获后写入诊断字段 `icli_output=`。
2. **四步受控派生协议**（`Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m` L551–L615）：
   由于 Stage 10 已执行 `exec_set_patch(true)` 并将 `DYLD_INSERT_LIBRARIES=<jbroot>/basebin/systemhook.dylib`、`DYLD_IN_CACHE=0`、`DISABLE_TWEAKS=1`（iOS 18.4+ 附带 `DYLD_SHARED_REGION=use`）注入引擎环境变量，当 `rlx_run_command` 或 `exec_cmd_trusted` 调用 `exec_cmd_roothide_spawn` 时：
   - **前置递归信任**：因 `dlopen("systemhook.dylib", RTLD_NOLOAD)` 返回 `NULL` 且 `execPatchEnabled == true`，调用 `jbclient_trust_executable_recurse(path, NULL)` 向 PID 1 发送 `JBS_ROOTHIDE_TRUST_EXECUTABLE_RECURSE`；`launchdhook` 内的 `roothide_trust_executable_recurse`（`jbdomain_roothide.c` L23–L74）递归遍历 Mach-O 及其全部依赖动态库，提取尚未受信任的 CDHash，经 `trustcache_append_cdhashes` → `tcno_append` 写入**无 kcall 动态 trustcache**（通过保护页内存写操作更新 A/B 双 bank 载体，不调用任何内核代码）。注：`exec_cmd_trusted` 宏（`util.h` L107–L117）还会额外前置一次单文件 `jbclient_trust_file_by_path(x)`。
   - **挂起派生**：强制附加 `POSIX_SPAWN_START_SUSPENDED` 标志位调用 `posix_spawn`，使内核加载镜像但暂停在用户态第一条指令（`dyld` 尚未读取环境变量）。
   - **无 kcall `csflags` 注入与恢复**：调用 `jbdSpawnPatchChild(pid, shouldResume)` 向 `jailbreakd` 发送 `JBD_MSG_SPAWN_PATCH_CHILD`。`jailbreakd`（`jailbreakd/src/server.m` L67–L85）校验 `proc_get_ppid(pid) == clientPID` 防止越权，随后调用 `roothide_patch_proc(pid)` → `proc_patch_csflags(pid)` → `proc_csflags_set(proc, CS_GET_TASK_ALLOW)`。在具备 `proc_ro`（PPL/SPTM 保护只读结构体）的内核上，`proc_csflags_update`（`libjailbreak/src/kernel.c` L113–L123）直接通过受保护写原语 `kwritebuf_protected(proc_ro + offset, ...)` 修改 `csflags`（VM 底层由直接物理内存写支持，此处不展开细节），赋予子进程 `CS_GET_TASK_ALLOW`，随后 `kill(pid, SIGCONT)` 唤醒。原生 `dyld` 见 `CS_GET_TASK_ALLOW` 置位后便不再剥离 `DYLD_INSERT_LIBRARIES`，成功加载 `systemhook.dylib` 完成 check-in 与沙盒扩展消费。
3. **SPTM / TXM 与 iOS 19+ `hookd` 兼容路径**：
   - 在启用 SPTM/TXM 的平台上，对于声明了 `jb.pmap_cs.custom_trust = PMAP_CS_APP_STORE` 的目标可执行文件，`systemhook` 的 `roothide_systemhook___posix_spawn_posthook` 与 `jailbreakd` 的 `txm_exec_trust.m`（L243–L402）协同通过租约机制（`JBD_MSG_TXM_EXEC_TRUST_BEGIN` / `END` + 监控属主退出的 `DISPATCH_SOURCE_TYPE_PROC`）临时将 vnode 信任级别提升为 `TXM_LOCAL_SIGNING_TRUST_LEVEL` 并在 exec 完成后恢复，保证子进程执行不破坏 TXM 校验。
   - 在 iOS 19+ 上，`systemhook/src/main.c`（L1052–L1069）检测到不具备 `com.apple.private.cs.debugger` entitlement 的进程时，会经由 `hookd` 守护进程代管代码页保护与 hook 写入，规避直接 `vm_protect` 限制。
   - 在 Stage 11 启动子进程期间，环境变量中设置了 `DISABLE_TWEAKS=1`，`systemhook` 的 `should_enable_tweaks()`（`systemhook/src/main.c` L908–L914）据此跳过 `TweakLoader.dylib`，防止用户在旧越狱中装入的第三方 tweak 干扰 Stage 11 维护命令执行。

### 3.2 RootHide 路径双轨语义：`icli`（真实路径）vs `dash`/`sh`（虚拟根路径）

研读 `RLXCommand.h` 与 `RLXBootstrapFinalizer.m` 时，一个极易混淆的关键架构差异在于参数路径空间：
- **为什么 `dash` 和 `/bin/sh` 接收 `/prep_bootstrap.sh`、`/usr/libexec/updatelinks.sh`（不带 `<jbroot>` 前缀）？**
  位于 `<jbroot>/usr/bin/dash` 与 `<jbroot>/bin/sh` 的 RootHide 二进制在启动时，被 `systemhook`（`roothider_main.c` L531–L537）加载 `<jbroot>/usr/lib/roothideinit.dylib`（同时依赖 `libvrootapi.dylib`），把进程文件系统的逻辑 `/` 映射到 `<jbroot>`，真实系统根目录重映射至 `/rootfs`。因此在 `dash`/`sh` 视角内，`/prep_bootstrap.sh`、`/etc/master.passwd`、`/usr/sbin/pw` 等均自动指向 `<jbroot>` 内部文件。
- **为什么 `icli` 必须传入真实绝对路径（`RLXCommand.h` L19 注释："It takes real paths, not paths inside the root"）？**
  `icli` 并非专为 RootHide 链接 `libvrootapi` 编译，而是一个**跨 rootful / rootless / roothide 统一通用的单一 Mach-O 工具**。根据同源上游源码 `IcliSystemPrivate/Runtime.m`（L39–L82），`icli` 运行时通过 5 级降级链自主探测当前布局与真实 `jbroot` 路径：
  1. 动态 `dlopen` `libroot.dylib`（调用 `libroot_get_jbroot_prefix`）；
  2. 动态 `dlopen` `libroothide.dylib`（调用 `jbroot("/")`）；
  3. 解析 `@executable_path/.jbroot` 相对符号链接的 `realpath`；
  4. 检测已加载的 `systemhook.dylib` 并调用 `get_jbroot()`；
  5. 扫描 `/private/var/containers/Bundle/Application/` 下唯一符合 `.jbroot-<16HEX>` 且低字节等于高 7 字节异或校验的真实目录（`RootHideRoot.c` L9–L37）。
  由于 `icli` 进程本身处于真实根 `/` 视角，它既能直接读取宿主 App Bundle 中的 `irisin.deb`、`/private/var/...` 暂存目录，又能在内部通过 `installPrefix`（在 roothide 下等于真实 `jbroot`）把解包目标、dpkg 数据库路径精确拼入 `<jbroot>`。

### 3.3 `icli` 原生包安装、容器/LaunchServices 注册与 launchd XPC 机制

#### （1）`icli pkg install` 与 `pkg extract` 的内部事务
根据与 RelaxinBase 打包二进制（`icli 1.2.1`，见 `DevKit/Bootstrap/resources.txt` L5）同源的 `IcliKit/Host/Packages.swift` 与 `IcliPrivate/Deb.m` 实现：
- **架构与依赖强校验**：在 `roothide` 布局下，`installDebFile` 仅允许 `Architecture` 为 `all` 或 `iphoneos-arm64e`；并按 `Pre-Depends` / `Depends`（含 `|` 或关系及 `Provides` 虚拟包）校验 `dpkg/status` 中已安装包版本（这就是为何 `recordFirmwareVersion` 必须排在 `installPackageManager` 之前）。
- **并发加锁**：使用进程内 `NSLock` + 跨进程 `fcntl(F_SETLK, F_WRLCK)` 锁定 `<dpkg>/lock`（`Packages.swift` L122–L135）。
- **两层流式解压与原子文件替换**：`Deb.m` 使用 `libarchive` 外层读 `ar`（校验 `debian-binary == 2.0`）、内层流式读 `control.tar.*` 与 `data.tar.*`；每个常规文件/软链/硬链均先写入 `<dst>.dpkg-new`、`fsync`、应用原始权限与属主后 `rename` 原子覆盖目标；对已存在的 `conffiles` 跳过覆盖；遇到目录项时若目标为指向目录的软链（如 `/var`）则沿用而不破坏。
- **元数据落盘与脚本策略**：清理升级前的孤立旧文件（`removed_stale_files`），写入 `info/<pkg>.list`、计算缺失的 `md5sums`、将 `preinst`/`postinst`/`prerm`/`postrm` 写入 `info/` 并赋 `0755`，但**绝不执行任何 maintainer script**（在输出 JSON 的 `scripts_not_run` 中报告）。最后备份 `status-old` 并原子 `rename` 更新 `status`，并回读验证目标版本已为 `install ok installed`。
- **自动 App 注册**：扫描本次安装的 `.app` 列表并逐一调用 `registerApp()`；注册失败不会回滚包安装，而是记录在 `registration_failed`（Stage 12 userspace reboot 后的 `jbctl internal startup` 还会执行 `icli sb uicache` 兜底）。

#### （2）为何 `refreshLibroot` 使用 `pkg extract` 而非 `pkg install`
对照 `Vendor/Dopamine/Packages/libroot/control`（L1–L9）与 `Makefile`（L20–L25）可见：
- `libroot.deb` 的控制字段为 `Architecture: iphoneos-arm64`（Rootless 架构），且包内负载路径硬编码在 `/var/jb/usr/lib/libroot.dylib`；
- 若调用 `icli pkg install`，一方面会被 RootHide 架构校验直接拒绝，另一方面其文件前缀 `/var/jb/...` 也不匹配 RootHide 的 `/usr/lib/libroot.dylib`。
- 因此 `RLXBootstrapFinalizer.refreshLibroot` 先用 `icli pkg extract` 无校验解包到临时 UUID 目录，再单独提取其中的 `/var/jb/usr/lib/libroot.dylib` 覆盖到 `<jbroot>/usr/lib/libroot.dylib`，既为依赖 `libroot` 的兼容插件提供 `libroot_get_jbroot_prefix() -> jbclient_get_jbroot()`（`Vendor/Dopamine/Packages/libroot/src/paths.c` L1–L16），又保持 RootHide `dpkg` 数据库纯净。

#### （3）`icli svc` 的原生 launchd XPC 控制与 RootHide plist 重写
`IcliSystemPrivate/Launchd.m` 通过 `__attribute__((used, section("__TEXT,__launchctl")))` 声明使 `libxpc` 启用与 `/bin/launchctl` 相同的客户端初始化路径，直接经由 `_os_alloc_once_table[1]->xpc_bootstrap_pipe` 调用 `_xpc_pipe_interface_routine`：
- `icli svc enable|disable <label>`：向 `DomainSystem`（`type=1, handle=0`）发送 `REnable (808)` / `RDisable (809)`，随后通过 `RPrint (828)` + 1 MiB 共享内存（`xpc_shmem_create`）回读系统的 disabled overrides 列表验证目标状态确已变更；
- `icli svc bootstrap|load`（用于启动后的 `jbctl internal startup` 及 `RLXReinstallPackageManagerAction`）：在 RootHide 布局下，先经 `patchRootHidePlists` 将 plist 内的程序路径、工作目录、环境变量与 socket 路径原位重写至 `<jbroot>`（`replaceKeepingOwnership` 使用 `mkstemp` + `fchown`/`fchmod`/`fsync` + `rename` 保留原始属主与权限，避免 launchd 拒绝非 root 或组/全局可写 plist），再发 `RLoad (800)` 并在遇到 `134 (LaunchdWrongSession)` 时自动跨 user/system domain 重试。

### 3.4 RootHide 重随机化链接修复与 Debian 版本比较器

- **链接修复的因果闭环**：Stage 06 在每次重越狱时都会将 `.jbroot-<OLD>` 重命名为新随机品牌 `.jbroot-<NEW>`（同时同步移动次级目录 `/var/mobile/Containers/Shared/AppGroup/.jbroot-<NEW>` 并更新 `private/var` 与 `.jbroot` 软链）。由于部分第三方包在安装或配置脚本中可能产生指向旧绝对路径 `/var/containers/Bundle/Application/.jbroot-<OLD>/...` 的符号链接，其中若 `/bin/sh` 或 `/usr/bin/sh` 断链，连 `/usr/libexec/updatelinks.sh` 自身都无法启动。`RLXBootstrapFinalizer.fixBootstrapSymlink:`（L439–L479）因此先以 C/Foundation 原生逻辑精确匹配旧品牌格式并将两个 `sh` 改写为相对路径 `.jbroot/<suffix>`，验证 `access(..., F_OK)` 可达后，再交由 `/bin/sh /usr/libexec/updatelinks.sh` 完成全根扫描。
- **自包含 Debian 版本比较器**（`RelaxinEngine/Bootstrap/RLXDebianVersion.c` L1–L221）：完整遵循 dpkg 规范解析 `[epoch:]upstream[-revision]`，严格校验字符集与前导数字，对非数字段按「`~` 最小（`-1`）→ 结束/数字（`0`）→ ASCII 字母 → 其他标点（`+256`）」排序，对数字段剥离前导零后按数值大小比较。这让 `shouldInstallPackage:` 无需外部 `dpkg --compare-versions` 即可准确判断 `libkrw0-dopamine`（`0:2.0.6:compat`）与 `dopamine-basebin-link`（`1.0.0`）是否需要安装或升级。

### 3.5 `prep_bootstrap.sh` 与 `RLXResetPasswordAction` 的跨阶段协作

由于初次越狱的 `root.tar` 不含基础命令行包，账户初始化在架构上被设计为**双入口、单次自删状态机**：
1. **入口一（越狱后手动触发）**：用户在 Irisin 完成基础包安装后，在 Relaxin App 点击「Reset Mobile Password」（`RLXResetPasswordAction.m` L19–L91）。该动作先检查 `RLXPostJailbreakPasswordToolsInstalled()`，若缺失五件套则直接提示先去 Irisin 安装 `base, dash, sed, system-cmds, uikittools`；齐备后先检测 `/prep_bootstrap.sh` 是否仍存在，若存在则调用 `jbctl internal prep_bootstrap`（设置 `NO_PASSWORD_PROMPT=1` 执行一次 `/prep_bootstrap.sh` 完成 `pwd_mkdb`、`postinst` 与 `chsh` 并自删脚本），随后由 App 自身派生 `dash` + `uialert` + `pw usermod mobile -h 0` 交互设置密码。
2. **入口二（重越狱 Stage 11 自动触发）**：若用户在 Irisin 安装完五件套后尚未点击改密便执行了重越狱，下一次 Stage 11 的 `prepareAccounts` 检测到 `/prep_bootstrap.sh` 与五件套同时存在，即根据 `manifest` 自动应用 `autorun.json` 提供的 `defaultPassword`（或跳过弹窗，或弹 `uialert`）并完成账户初始化与脚本自删。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 失败 Phase 与错误诊断全表

Stage 11 中 `RLXBootstrapFinalizer` 发生致命错误时统一由 `rlx_finalization_error()`（`RLXBootstrapFinalizationError.m` L19–L41）封装为 `RLXEngineErrorCodeBootstrapFinalizationFailed`（`RLXEngineErrorDomain` 错误码 `12`），在 `userInfo[RLXEngineDiagnosticKey]` 中以 `key=value` 逐行记录 `phase=`、`status=<jbstatus_string>` 与可选上下文明细：

| 失败 `phase` | 触发点与条件 | `status` 来源 | 附加诊断明细 | 是否致命 |
| --- | --- | --- | --- | --- |
| `resolve_jbroot` | `get_jbroot()` 返回空或非绝对路径 | `ENOENT` | 无 | 是 |
| `read_firmware_version` | `SystemVersion.plist` 缺 `ProductVersion` 或无法读取 `/Library/dpkg/status` | `ENOENT` 或 POSIX errno / `EIO` | `<jbroot>/Library/dpkg/status` | 是 |
| `record_firmware_version` | 原子写回 `/Library/dpkg/status` 失败 | POSIX errno / `EIO` | `<jbroot>/Library/dpkg/status` | 是 |
| `locate_package` | `resourceBundle` 找不到 `<name>.deb`（`irisin`、`libkrw-relaxin`、`basebin-link` 或附加包） | `ENOENT` | `package=<name>` | 是 |
| `install_package` | `rlx_run_icli(@[@"pkg", @"install", ...])` 返回非零（如 trust 失败、架构不符、依赖缺失、dpkg 锁冲突） | `jbstatus`（errno / 退出码 / 信号） | `package=<name>\nicli_output=<输出>` | 是 |
| `locate_repos` | `JBROOT_PATH` 无效或 Bundle 中缺 `irisin-default-list-managed.plist` | `ENOENT` | `irisin-default-list-managed` | 是 |
| `read_repos` | 读取 Bundle 内 `irisin-default-list-managed.plist` 失败 | POSIX errno / `EIO` | 源文件路径 | 是 |
| `write_repos` | 目标 `default-list-managed.plist` 不存在（`lstat` 失败）、非常规文件（`EINVAL`）或原子写入失败 | `errno` / `EINVAL` / `EIO` | 目标文件路径 | 是 |
| `set_repo_attrs` | 设置 `default-list-managed.plist` 为 `0644 root:wheel` 失败 | POSIX errno / `EIO` | 目标文件路径 | 是 |
| `fix_bootstrap_symlink` | `lstat`/`readlink` 失败、绝对路径不匹配 `.jbroot-<16HEX>` 正则（`EINVAL`）、`unlink`/`symlink`/`access` 失败 | `errno` / `EINVAL` / `EIO` | `path=/bin/sh` 或 `/usr/bin/sh` | 是 |
| `updatelinks` | `exec_cmd_trusted(JBROOT_PATH("/bin/sh"), "/usr/libexec/updatelinks.sh", NULL)` 失败 | `jbstatus` | 无 | 是 |
| `locate_libroot_package` | Bundle 找不到 `libroot.deb` | `ENOENT` | 无 | 是 |
| `create_libroot_staging` | 创建 `_temporaryDirectoryURL` 失败 | POSIX errno / `EIO` | 无 | 是 |
| `unpack_libroot` | `rlx_run_icli(@[@"pkg", @"extract", package, unpackedPath])` 失败 | `jbstatus` | `icli` 输出文本 | 是 |
| `install_libroot` | 拷贝 `<unpackedPath>/var/jb/usr/lib/libroot.dylib` 至 `<jbroot>/usr/lib/libroot.dylib` 失败 | POSIX errno / `EIO` | 无 | 是 |
| `remove_libroot_staging` | 删除临时解包目录失败 | POSIX errno / `EIO` | 无 | 是 |

### 4.2 非致命降级路径与源码边界观察

1. **`prepareAccounts` 失败仅告警（非致命）**：若 `/prep_bootstrap.sh` 执行失败（如 `uialert` 或 `pw` 异常），仅写入 `RLX_ENGINE_LOG_WARNING`（`RLXBootstrapFinalizer.m` L273–L277），脚本保留在磁盘上等待下次重越狱或用户通过 `RLXResetPasswordAction` 重试。
2. **`iDownload` 策略失败仅告警（非致命）**：`RLXBootstrapFinalizationTask.m`（L42–L54）中若 `idownloadd.plist` 缺失（`status = ENOENT`）或 `icli svc enable|disable` 失败，仅按 `RLX_ENGINE_LOG_WARNING` 记录并输出 `icli` 返回内容，随后依然判定 Stage 11 成功并推进至 Stage 12。
3. **`/.installed_relaxin` 写错误未检查（源码边界提示）**：`RLXBootstrapFinalizer.m` L168–L170 写入提交标记时使用了 `error:nil` 且忽略了 `BOOL` 返回值。在磁盘空间耗尽等极端场景下，若标记未实际落盘，本次越狱虽会继续完成，但下次重越狱时 Stage 06 的 `RLXBootstrapRootScanner` 将因找不到 `.installed_relaxin` 而把整个 jbroot 误判为未提交残留并删除。

### 4.3 回滚语义与脏状态分析

Stage 11 **不包含阶段内文件系统事务回滚**，其状态恢复语义严格取决于执行路线与内核清理机制：

- **文件系统层面（由 `/.installed_relaxin` 划分提交边界）**：
  - **首次越狱失败**：只要失败发生在写入 `/.installed_relaxin` 之前，遗留在主/次根目录下的半成品文件（已写 `firmware` 的 `status`、部分解包的包文件、临时 `libroot` 目录等）虽然不会当场清理，但在下次设备重启并重跑 Stage 06 时，`RLXBootstrapRootScanner.scanJailbreakRootsWithInstalledRoot:error:`（`RLXBootstrapRootScanner.m` L60–L78）会因缺失 `.installed_relaxin` 自动调用 `JBRemoveJailbreakRoot` 将主根目录与次级 AppGroup 目录一并彻底回收，**保证下次初次越狱从干净状态重新开始**。
  - **更新路线失败**：因 `/.installed_relaxin` 在进入 Stage 11 前已存在，失败后 Stage 06 不会自动清除该 jbroot（保护用户数据与已安装包），但可能残留局部脏状态：例如 `updateBundledPackages` 在安装 `basebin-link.deb` 前已先删除了 `/usr/bin/{opainject,jbctl}` 与 `libjailbreak.dylib`；`refreshLibroot` 在 `pkg extract` 前已删除了原有 `/usr/lib/libroot.dylib` 且若中途失败会在 `_temporaryDirectoryURL` 留下未清理的 UUID 目录。
- **内核与运行时层面（`RLXEngineTaskQueue` 尾处理）**：
  Stage 11 失败后，任务队列（`RLXEngineTaskQueue.m` L62–L84）跳过 Stage 12 并立即调用 `errorByFinalizingKernelAccessForContext:error:` 释放引擎持有的内核访问句柄，并在错误诊断中追加 `phase=kernel_access_finalize` 与 `cleanup_status=0`（若释放本身也失败则追加 `kernel_state_may_be_dirty=true` 并提示重启设备）。需要强调的是：**由于 Stage 07–10 已经将 `basebin.tc` 载入内核、`launchdhook` 注入 PID 1 并拉起了 `jailbreakd`，即使引擎侧内核访问句柄成功关闭（`cleanup_status=0`），操作系统和 PID 1 也已经处于不可逆的越狱半激活态**；同时 `rlx_finalization_error()` 未像 Stage 06 那样显式附带 `kernel_state_may_be_dirty=true`，因此运维与排障时一旦 Stage 11 报错，应始终先整机重启再重试。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

### 5.1 RelaxinBase 的 VM 专用定位与环境边界

如 `README.md`（L1–L45）所明确阐述，RelaxinBase 是专为自有 iOS 虚拟机打造的 RootHide 越狱环境：底层物理内存与内核读写由 VM 直接通过 `Vendor/libvmapplephyrw` 提供（底层机制不在此展开），上层应用采用 ad-hoc 签名并依赖 VM 内核允许运行未由 Apple 正式签名的二进制。对照真实源码与 `README.md` 的现状记录，当前 RelaxinBase 在 VM 环境下的关键条件与边界包括：

1. **已验证 vs 待验证边界**：`README.md` L37–L39 明确记载，目前内核访问层仅针对模拟物理内存完成了验证，内核缓存分析已针对真实 kernelcache 验证，而**完整的虚拟机关机态到用户态提权、Stage 11 bootstrap finalization 与 Stage 12 userspace reboot 全流程尚未在真 VM 中跑通闭环**。
2. **无基带环境对网络权限修复的影响**：Stage 12 重启后的 `jbctl internal startup` 会调用 `fix_app_network(@[ @"wiki.qaq.irisin" ])`（通过 `_CTServerConnectionCreate` / `_CTServerConnectionSetCellularUsagePolicy`）。在无蜂窝基带的 VM 中，`CommCenter` 并不运行，该调用会失败并输出 WARNING，但不会阻塞 `icli svc bootstrap` 与 `icli sb uicache` 的结果。
3. **`iDownload` 在 VM 调试中的策略控制**：`idownloadd.plist` 默认 `Disabled = true`，由 `IDownloadPreference`（默认关闭）经 `RLXEngineManifestIDownloadEnabledKey` 在 Stage 11 通过 `icli svc enable|disable` 持久化配置，供 VM 环境下按需启用 `idownloadd` 调试服务。

### 5.2 `iphone-cli` VM 真实实现对照与实证证据

在同体系的 `iphone-cli` 虚拟机工程中（`iphone-cli/Sources/IPhoneHostGuest/` 与 `iphone-cli/Guest/Sources/IPhoneCLIDaemon/`），已经存在一套在真实 iOS VM（含 iOS 15–18、26、27）上长期运行验证的、同样以 **Irisin + `icli`（`IcliKit` / `IcliSystem` / `IcliPrivate`）** 为核心的 Bootstrap 方案。将其源码与 RelaxinBase Stage 11 逐项对照，能够为 Stage 11 的设计选择和潜在风险提供直接的实证依据：

#### 实证 1：无 Shell / 无 dpkg 安装 Irisin 与基础包的同源架构对比

| 维度 | RelaxinBase（Stage 11） | `iphone-cli` VM（实证实现） | 对照结论与风险提示 |
| --- | --- | --- | --- |
| **Irisin 包来源与校验** | 构建期 `DevKit/Helpers/fetch-resources.sh` 拉取最新 `irisin.deb` 静态打入 App Bundle，Stage 11 离线安装 | `iphone-cli/Sources/IPhoneHostGuest/ManagerPackage.swift`（L14–L92）由宿主机拉取 `Lakr233/Irisin/releases/latest` 并按 GitHub `digest` 校验 SHA-256 缓存，`PhoneBootstrap.swift`（L72–L98）上传至 guest `/private/var/tmp/<UUID>.deb` 后调 `bootstrap.install` | 两者均不依赖设备侧 dpkg/shell，完全依托 `IcliKit.installDebFile` 原生解包落库。 |
| **虚拟 `firmware` 包写入** | `+[RLXPackageDatabase recordFirmwareVersionInRoot:]` 直接重写 `<jbroot>/Library/dpkg/status`，**未加 `dpkg/lock` 锁，也未创建 `info/firmware.list` 与 `info/firmware.md5sums`** | `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Bootstrap.swift`（L243–L274）先对 `<database>/lock` 加 `fcntl(F_WRLCK)` 锁，使用 `GuestBootstrap.status(_:firmware:)` 写入 `status`（含 `Installed-Size: 0` 与 `Maintainer`），并**显式创建空的 `info/firmware.list` 与 `info/firmware.md5sums`** | `GuestAPI+Bootstrap.swift` L267 明确注释：*"Without lists that say so, dpkg takes it for damaged."* RelaxinBase 仅在初次安装 `irisin` 阶段有效，后续安装 `dpkg` 后若未及时跑 `/usr/libexec/firmware` 可能触发 `dpkg` 缺失文件列表警告，建议后续补齐空列表文件。 |
| **RootHide 根路径与 `.jbroot` 符号链接维护** | Stage 06 每次重随机化 `.jbroot-<16HEX>`；`root.tar` 预置 8 个目录的 `.jbroot` 软链；重越狱在 Stage 11 `updateBootstrapLinks` 先修 `/bin/sh`、`/usr/bin/sh` 再跑 `/usr/libexec/updatelinks.sh` | `iphone-cli/Guest/Sources/IPhoneGuestProtocol/GuestBootstrap.swift`（L18–L25, L192–L240）使用固定 XOR 合法根 `.jbroot-000114514191980C`；`GuestAPI+RootHide.swift`（L14–L79）通过 `DispatchSourceFileSystemObject` 监听 `Library/dpkg` 写入，防抖 1 秒后扫描全根所有 Mach-O 所在目录自动补建 `.jbroot` 软链并将 `/tmp` 强制 `chmod 01777` | `GuestBootstrap.swift` L197–L198 揭示：RootHide 二进制通过 `@loader_path/.jbroot/usr/lib/...` 寻址依赖库，但常规 deb 包和包管理器本身不会自动创建该目录链接；`RelaxinBase` 仅在 `root.tar` 预置了 8 个目录，且安装 `base` 后 `/tmp` 权限亦需留意保持 `01777`。 |
| **基础工具与账户初始化** | 初次越狱不装基础包，用户进 Irisin 后自选 Bootstrap Install；账户 `pwd_mkdb` 与密码延后至 `/prep_bootstrap.sh` 或 `RLXResetPasswordAction` | `GuestAPI+Bootstrap.swift`（L278–L327）在 `bootstrap.packages` 阶段调用 `irisin-cli install -y --bootstrap-install` 安装 `GuestBootstrap.basePackages`（29 个核心包），完成后立即执行 `makeAccounts`（若 `/etc/pwd.db` 不存在则直接运行 `pwd_mkdb -p /etc/master.passwd`）并逐个加载 `LaunchDaemons` | `GuestAPI+Bootstrap.swift` L317 实证：`base` 包不会自动生成 `/etc/pwd.db`，缺少它会导致 SSH 无法识别 `root` 账户甚至无法生成主机密钥。RelaxinBase 依靠 `prep_bootstrap.sh` 的两处 `pwd_mkdb` 调用满足同一需求，但用户首次在 Irisin 装完包后必须触发改密或重越狱才会生成 `pwd.db`。 |
| **软件源与 iOS 26+ 兼容** | `Relaxin/Resources/irisin-default-list-managed.plist` 首条即 `deb https://stripe.owngoal.dev/ 1900 main` | `GuestBootstrap.swift`（L68–L73, L161–L178）实证：roothide 基础源主机为 `roothide.github.io` 与 `stripe.owngoal.dev`；而 rootless 在 iOS 26+ 因 iOS 18 源中的 `launchctl 1.1.1` 依赖已移除符号 `launch_active_user_switch` 会令所有含 `launchctl` 的包脚本失败，必须回落至 iOS 16 源 | 验证了 RelaxinBase 选择 `stripe.owngoal.dev` 作为 RootHide 首选托管源以及使用原生 `icli svc` 替代传统 `launchctl` 二进制的必要性。 |

#### 实证 2：新版 iOS 26 / 27 下传统 `uicache` 与 `icli` / LaunchServices 注册 API 的关键差异

`iphone-cli` 源码对 iOS 26/27 下的 LaunchServices、launchd、SpringBoard 与图标渲染机制留下了大量第一手实证，直接解释了 RelaxinBase 为何彻底用 `icli` 取代传统 `uicache` 与 `launchctl`：

1. **LaunchServices 注册 API 的代际断裂（iOS 27 拒绝旧接口）**：
   - 传统 `uicache` 仅调用 `LSApplicationWorkspace` 的 `-registerApplication:` 或 `-registerApplicationDictionary:`，在 iOS 27 上已不再可靠。
   - `iphone-cli/Guest/Sources/GuestSystemApps/vphoned_apps.m`（L96–L156）明确记录了三段式降级实证（注释：*"The bundle alone; its Info.plist as that of a removable system app, which iOS 27 turns down; the same with its container."*）：当 `-registerApplication:` 与 `-registerApplicationDictionary:` 均被拒绝时，必须调用新私有选择器：
     `-[LSApplicationWorkspace registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:]`，并补充 `CodeInfoIdentifier`、`BundleContainer`、`CompatibilityState = 0`、`SignerIdentity` 与 `SignerOrganization`。
   - 与 RelaxinBase BaseBin 打包二进制同源的 `icli` 在 `IcliPrivate/Containers.m`（L54–L62）、`IcliPrivate/AppRegistration.m`（L111–L121）及 `IcliPrivate/RegistrationInternal.h`（L3）中进一步实证了两个 iOS 27 专属陷阱：
     - **返回值陷阱**：`registerContainerizedApplicationWithInfoDictionaries:...` 在 iOS 27 上**即使注册成功也会返回 `NO`**，因此判定成功的唯一依据是 `regErr == nil`；
     - **PlugIns 展平要求**：旧接口接受嵌套的 `_LSBundlePlugins` 字典，而新接口会直接忽略嵌套字段，必须把 `_LSBundlePlugins` 拆出并按 key 排序作为兄弟字典紧跟主 App 字典放入 `infos` 数组一并提交；
     - **强一致回读校验**：`IcliKit/Apps/AppRegistration.swift`（L121–L165）在注册完成后以 100ms 间隔最多轮询 10 次 `LSApplicationProxy`，逐字段校验 `bundle_id`、`CFBundleVersion`、`CFBundleShortVersionString`、`applicationType`、`hasSettingsBundle`、`path`、`entitlements`、`isContainerized`、`dataContainerURL`、`groupContainers` 与全部 `.appex` 插件完全一致，杜绝传统 `uicache` 静默漏注册问题。
2. **签名类型与 `regular` vs `minimal` VM preset 的注册约束**：
   - `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Install.swift`（L10–L34）实证：只有具备 `/usr/lib/iphone-cli-injection.dylib` 的 `regular` preset 内核允许运行非 Apple 签名代码；此时未获 Apple 签名的 App **必须注册为 `System`（`.system`）类型**，因为 SpringBoard 在启动 `.user` 类型 App 前仍会强制校验证书签名。而在 `minimal` preset 下，内核强制签名检查且 `GuestAPI+Install.swift` 需经 `libmis.dylib` 的 `MISValidateSignatureAndCopyInfo` 校验，`GuestAPI+Bootstrap.swift`（L21）则直接拒绝创建包环境。
   - 对应地，`icli` 的 `registrationPlan()`（`AppRegistration.swift` L21–L45）对位于 `<jbroot>/Applications` 下的 RootHide App（包括 Stage 11 安装的 `Irisin`）自动判定 `user = false`，将其作为 `ApplicationType = "System"` 注册，确保 SpringBoard 放行 ad-hoc 签名的 `Irisin`。
3. **iOS 27 LaunchDaemons 加载与 `respring` 权限收缩**：
   - `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Bootstrap.swift`（L151–L156, L323–L325）实证：在 iOS 27 上，launchd 仅接受具备特定 launchd 权限 entitlement 的程序加载服务（普通包 maintainer script 内调 `launchctl` 会被拒绝），并且批量传入 plist 列表时只要其中单个 plist 有误，launchd 会拒绝整批加载，因此必须逐个 plist 单独加载。对照 RelaxinBase：`icli` 自身经过 `ldid -e` 保留完整 entitlements 并由 `basebin.tc` 信任，满足权限条件；但 `jbctl internal startup` 是一次性传入目录 `icli svc bootstrap <jbroot>/Library/LaunchDaemons`（`internal.m` L324），若目录中混入单个损坏 plist 可能导致其余守护进程被整批拒载，这是后续在 iOS 27 VM 实测时需重点观察的差异点！
   - `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Apps.swift`（L10–L29）与 `iphone-cli/Sources/IPhoneHostGuest/IconRedraw.swift`（L117）实证：iOS 27 会拒绝无 Apple 专属 entitlement 的守护进程发起 FrontBoard relaunch 与 `launchd stop` 两种 `respring` 方式（`GuestAPI.restartSpringBoard()` 必须回退到直接 `SIGKILL` SpringBoard）。对照 `RelaxinPostJailbreak/Actions/RLXRestartSpringBoardAction.m`（调用 `icli sb respring`），在 `icli` 侧需依赖其已具备的 entitlements 或后续回退策略。
4. **iOS 27 图标缓存结构与 `iconservicesagent` 2 秒超时实证**：
   - `iphone-cli/Sources/IPhoneHostGuest/IconRedraw.swift`（L7–L205）完整揭示了 VM 场景下图标不显示/变白网格的根因：`iconservicesagent` 对每个图标仅有 2 秒绘制超时，在 VM 首次启动或宿主机 GPU 繁忙编译 shader 时极易超时并生成 `ExcUserFault_iconservicesagent` 崩溃报告，随后将空白或白网格**永久持久化**在 `/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.lsd.iconscache/Library/Caches/com.apple.IconsCache`（iOS 18.6 与 27.0 将 `.isdata` 存于子目录中）。更关键的是，**iOS 27 将图标服务自编译的着色器也保存在同一目录下，一旦删除 `__cache_info__`，服务重启时会清空全部着色器并重新编译数百个 shader，导致大面积图标再次超时**。
   - 对照 RelaxinBase：Stage 10 仅重启 `iconservicesagent`（不删缓存目录），Stage 11 仅清理 `/var/mobile/Library/SplashBoard/Snapshots/wiki.qaq.irisin`（不动 `com.apple.IconsCache` 与 `__cache_info__`），与上述 iOS 27 约束高度兼容；若在 VM 实测中发现 `Irisin` 首次注册后出现白网格图标，应仅清除 `.isdata` 图标文件并重启 `iconservicesagent`/`SpringBoard`，切忌清空整个 `com.apple.IconsCache` 目录。
5. **无基带 VM 下 CoreTelephony 网络策略接口失效**：
   - `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Apps.swift`（L93–L99）实证捕获 `CoreTelephony policy` 失败并明确说明无基带机器不运行 `CommCenter`。这与 RelaxinBase `jbctl internal startup` 末尾 `fix_app_network` 的非致命告警行为完全印证。

### 5.3 已验证与待验证边界汇总

| 验证项 | `iphone-cli` VM 状态 | RelaxinBase VM 状态 | 说明 / 建议 |
| --- | --- | --- | --- |
| `icli` 原生 `pkg install`（无 shell/无 dpkg 安装 Irisin） | **已在真实 VM 验证** | 待真 VM 端到端实测 | 同源 `IcliKit` 代码路径，逻辑高度一致 |
| iOS 26/27 LaunchServices `registerContainerizedApplication...` 注册 | **已在真实 iOS 26/27 VM 验证** | 待真 VM 端到端实测 | `icli` 已内建双路径降级、PlugIns 展平与回读验证 |
| `firmware` 虚拟包记录与后续 `dpkg` 兼容性 | **已验证**（带锁 + 空 `.list`/`.md5sums`） | 待验证（缺空 `.list`/`.md5sums`） | 建议在 VM 实测安装 `dpkg` 前核查是否报 `firmware` 文件列表缺失警告 |
| 无 kcall 动态 trustcache + `JBD_MSG_SPAWN_PATCH_CHILD` 拉起 `icli`/`dash`/`sh` | 不适用（VM 内核直接放行签名） | **尚未在真 VM 跑通**（仅模拟物理内存单测） | 需重点验证 Stage 10→11 子进程在真 VM 内核下 `proc_ro` 写 `CS_GET_TASK_ALLOW` 与 `systemhook` 注入 |
| Stage 11 写入 `idownloadd` override → Stage 12 重启按策略启停 | `services.enable`/`disable` 已验证 | 待真 VM 端到端实测 | 需实测 `daemon_hook` 加载 `/basebin/LaunchDaemons` 与 disabled override 协同 |
| `jbctl internal startup` 批量 `icli svc bootstrap /Library/LaunchDaemons` | `iphone-cli` 实证需逐 plist 加载防整批失败 | 待真 VM 端到端实测 | 建议在 iOS 27 VM 中测试存在异常 plist 时的降级隔离能力 |
| `prep_bootstrap.sh` 延迟触发（首次跳过 → Irisin 装包 → 二次/手动触发） | `makeAccounts`（`pwd_mkdb`）已验证 | 待真 VM 端到端实测 | 需验证 `autorun.json` 注入 `defaultPassword` 路径与 `RLXResetPasswordAction` 路径 |

---

## 6. 核心源码索引

### 6.1 RelaxinBase 仓库索引

| 仓库相对路径 | 行号范围 | 关键类 / 函数与职责 |
| --- | --- | --- |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | L43-L110 | 定义 `stages[]` 中 `RLXEngineStageBootstrapFinalization` 位于 Jailbreak 分支第 11 位及任务队列构造 |
| `RelaxinEngine/Engine/RLXEngine.h` | L21–L53 | 声明 `RLXEngineManifestIDownloadEnabledKey`、`SkipInitialPromptsKey`、`DefaultPasswordKey` 及 `RLXEngineErrorCodeBootstrapFinalizationFailed` |
| `RelaxinEngine/Stages/Bootstrap/RLXBootstrapFinalizationTask.m` | L24–L54 | Stage 11 Task 入口：创建并运行 `RLXBootstrapFinalizer`，成功后通过 `rlx_run_icli` 应用 `iDownload` 持久化启用/禁用策略 |
| `RelaxinEngine/Bootstrap/RLXBootstrapFinalizationError.m` | L19–L41 | `rlx_finalization_error()`：构造带 `phase`/`status`/明细的诊断错误对象 |
| `RelaxinEngine/Bootstrap/RLXBundledPackages.m` | L21–L97 | `+writeIrisinRecommendationsWithResourceBundle:`：校验普通文件后原子写入 `default-list-managed.plist` 并设 `0644 0:0` |
| `RelaxinEngine/Bootstrap/RLXBootstrapFinalizer.m` | L48–L107 | `initWithResourceBundle:...` 与 `finalizeBootstrap`：密码过滤、路由判定、主流程编排与 `/.installed_relaxin` 提交标记写入 |
| `RelaxinEngine/Bootstrap/RLXPackageDatabase.m` | L18–L84 | `+recordFirmwareVersionInRoot:`：幂等维护 `/Library/dpkg/status` 中的 `Package: firmware` 段落；`+shouldInstallPackage:bundledVersion:inRoot:`：比较已装与内置版本 |
| `RelaxinEngine/Bootstrap/RLXBootstrapFinalizer.m` | L109–L193 | `installPackageManager`、`prepareAccounts`、`updateBootstrapLinks`：首次装 Irisin、条件执行 `prep_bootstrap.sh`、重随机化符号链接修复 |
| `RelaxinEngine/Bootstrap/RLXBootstrapFinalizer.m` | L195–L310 | `updateBundledPackages`、`installAdditionalPackages`、`refreshLibroot`、`fixBootstrapSymlink:` |
| `RelaxinEngine/Bootstrap/RLXDebianVersion.c` | L1–L221 | `rlx_compare_debian_versions()`：无外部依赖的 dpkg 语义版本号解析与比较实现 |
| `RelaxinEngine/Engine/RLXCommand.m` | L19–L112 | `rlx_run_command()` 与 `rlx_run_icli()`：合并 stdout/stderr 管道、调用 `exec_cmd_roothide_spawn` 并等待退出状态 |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | L49–L164 | 阶段循环调度、失败中断后调用 `errorByFinalizingKernelAccessForContext:error:` 释放内核访问并修订诊断 |
| `RelaxinEngine/Bootstrap/RLXBootstrapRootScanner.m` | L29–L99 | 依据 `/.installed_relaxin` 区分已提交 jbroot 与未提交残余目录并自动清除后者 |
| `RelaxinEngine/Stages/Runtime/RLXSystemHookActivationTask.m` | L40–L79 | Stage 10：启用 `exec_set_patch(true)`、配置 `DYLD_INSERT_LIBRARIES`/`DYLD_IN_CACHE`/`DISABLE_TWEAKS` 并重启 `iconservicesagent` |
| `RelaxinEngine/Stages/Runtime/RLXUserspaceRebootTask.m` | L175–L262 | Stage 12：调用 `RLXBootLogoWriter`、与 `jbctl reboot_userspace --waitfor 3` 握手并在释放内核访问后放行重启 |
| `RelaxinEngine/Actions/RLXReinstallPackageManagerAction.m` | L18–L53 | 复用 `RLXBundledPackages` 类方法重装 Irisin，并手动 `icli svc unload/load wiki.qaq.irisind.plist` |
| `RelaxinPostJailbreak/Controller/RLXPostJailbreakController.m` | L228–L277 | 经 `RLXPostJailbreakInstalledIDownloadLabel()`（`Execution/RLXPostJailbreakExecution.m`）取得标签，越狱后实时开关 `iDownload`（`enable+load` / `unload+disable`） |
| `RelaxinPostJailbreak/Actions/RLXResetPasswordAction.m` | L19–L91 | 越狱后改密（含按需补跑 `jbctl internal prep_bootstrap`） |
| `RelaxinPostJailbreak/Actions/RLXRefreshAppsAction.m` | L16–L33 | 越狱后手动触发 `icli sb uicache` |
| `RelaxinPostJailbreak/BootLogo/RLXBootLogo{Renderer,Writer}.m` | L1–L131 | 渲染编码 JPEG 2000 启动图至 `/basebin/bootlogo.jp2`（由 Stage 12 与 `RLXRestartUserspaceAction` 调用） |
| `Vendor/Dopamine/BaseBin/bootstrapper/src/main.m` | L1–L8 | `bootstrapper` 8 行空桩实现及保留说明 |
| `Vendor/Dopamine/BaseBin/jbctl/src/{main,internal}.m` | `main.m` L199–L408; `internal.m` L224–L339 | `jbctl` 提权归一化、子命令分发及 `internal startup`（`svc bootstrap`、`sb uicache`、`fix_app_network`）与 `internal prep_bootstrap` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m` | L28–L45, L160–L171, L551–L615 | `proc_patch_csflags`、`roothide_patch_proc` 与 `exec_cmd_roothide_spawn` 受控子进程派生核心 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/util.{h,c}` | `util.h` L99–L117; `util.c` L1011–L1115 | `exec_cmd_trusted`、`exec_cmd`、`cmd_wait_for_exit` |
| `Vendor/Dopamine/BaseBin/jailbreakd/src/{server,txm_exec_trust}.m` | `server.m` L67–L150; `txm_exec_trust.m` L243–L402 | `JBD_MSG_SPAWN_PATCH_CHILD` 处理器与 SPTM/TXM exec 信任租约机制 |
| `Vendor/Dopamine/BaseBin/launchdhook/src/daemon_hook.m` | L33–L76 | 拦截 `LaunchDaemons`/`Paths` 注入 `/basebin/LaunchDaemons/*.plist`（含 `startup` 与 `idownloadd`） |
| `Vendor/Dopamine/BaseBin/launchdhook/src/jbserver/jbdomain_roothide.c` | L23–L75, L156–L238 | `JBS_ROOTHIDE_TRUST_EXECUTABLE_RECURSE` 递归收集并追加动态 trustcache |
| `Vendor/Dopamine/BaseBin/roothidehooks/lsd.m` | L27–L46 | Hook `__LSServer_RebuildApplicationDatabases` 异步补刷 `icli sb uicache` |
| `DevKit/Bootstrap/Root/prep_bootstrap.sh` | L1–L33 | 延迟账户初始化脚本（`firmware`、`pwd_mkdb`、`postinst`、`chsh`、密码设置与自删） |
| `DevKit/Helpers/build-root-archive.py` | L1–L135 | 构造极简 `root.tar`（目录骨架、`roothide.deb`、初始 `dpkg/status`、`.jbroot` 软链与 `prep_bootstrap.sh`） |
| `DevKit/Helpers/build-basebin-resources.sh` | L493–L585, L730–L775 | 解包并重签 `icli`、`bootstrapper`、`idownloadd` 及验证 `basebin.tar` 清单与 daemon plist |
| `Relaxin/Backend/{AutorunConfiguration,ColdLaunchAutorun}.swift` & `Relaxin/Interface/Home/HomeView+Actions.swift` | `HomeView+Actions.swift` L25–L41 | `autorun.json` 解析与向 `manifest` 注入 `skipInitialPromptsKey`、`defaultPasswordKey` |

### 6.2 `iphone-cli` 实证仓库索引（只读参考）

| 仓库相对路径 | 行号范围 | 关键符号与实证要点 |
| --- | --- | --- |
| `iphone-cli/Sources/IPhoneHostGuest/PhoneBootstrap.swift` | L47–L212 | 宿主机侧 `PhoneBootstrap.install`/`uninstall`、轮询 `bootstrap.status` 与先装 Irisin 再装 `bootstrap.packages` 流程 |
| `iphone-cli/Sources/IPhoneHostGuest/ManagerPackage.swift` | L14–L107 | 宿主机拉取最新 `Irisin` Release 并校验 SHA-256 的缓存管理 |
| `iphone-cli/Sources/IPhoneHostGuest/IconRedraw.swift` | L7–L226 | iOS 27 `iconservicesagent` 2 秒渲染超时、`ExcUserFault_iconservicesagent`、`com.apple.IconsCache` 子目录与 `__cache_info__` shader 保留实证 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Bootstrap.swift` | L16–L382 | VM 内 `bootstrap.install`、`writeFirmware`（加锁 + 空 `.list`/`.md5sums`）、`installBasePackages`、`makeAccounts`（`pwd_mkdb`）与 iOS 27 逐 plist 服务加载实证 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+RootHide.swift` | L1–L80 | `DispatchSourceFileSystemObject` 监听 `dpkg` 变更、自动补建 `.jbroot` 软链与维护 `/tmp 01777` |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Apps.swift` | L10–L273 | iOS 27 `respring` 权限回退（直接 `SIGKILL` SpringBoard）、无基带下 `apps.network_policy` 缺失 `CommCenter` 实证与 `services.*` 桥接 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Install.swift` | L10–L62 | `regular`（ad-hoc + `.system` 注册）vs `minimal`（`MISValidateSignatureAndCopyInfo` 强校验）preset 实证 |
| `iphone-cli/Guest/Sources/IPhoneGuestProtocol/GuestBootstrap.swift` | L9–L241 | `Layout` 定义、`basePackages`（29 包）、iOS 26+ `launchctl` 源兼容回落与 `linkPrograms(in:)` Mach-O 扫描 |
| `iphone-cli/Guest/Sources/GuestSystemApps/vphoned_apps.m` | L96–L166 | iOS 27 LaunchServices 三段式注册降级实证（`registerApplication:` → `registerApplicationDictionary:` → `registerContainerizedApplicationWithInfoDictionaries:...`） |
| `iphone-cli/Guest/.build/checkouts/icli/Sources/IcliKit/Host/Packages.swift` | L1–L342 | 同源 `icli pkg install`/`extract` 事务逻辑（架构/依赖校验、文件锁、不执行脚本、自动 App 注册） |
| `iphone-cli/Guest/.build/checkouts/icli/Sources/IcliKit/Apps/AppRegistration.swift` & `IcliPrivate/{Containers,AppRegistration}.m` | `AppRegistration.swift` L21–L324; `AppRegistration.m` L111–L121 | `icli` 注册计划构建、MCM 容器创建、iOS 27 返回 `NO` 陷阱处理、`_LSBundlePlugins` 展平与 10 次回读校验 |
| `iphone-cli/Guest/.build/checkouts/icli/Sources/IcliKit/Services.swift` & `IcliSystemPrivate/Launchd.m` | `Services.swift` L29–L232; `Launchd.m` L1–L254 | `icli svc` 原生 XPC 例程（`800/801/808/809/828`）、`__TEXT,__launchctl` 节标记与 RootHide plist 原位重写 |
| `iphone-cli/Guest/.build/checkouts/icli/Sources/IcliSystemPrivate/{Runtime.m,RootHideRoot.c}` | `Runtime.m` L39–L138; `RootHideRoot.c` L9–L43 | `icli` 5 级 jbroot 自动探测链与 `.jbroot-<16HEX>` XOR 校验 |
