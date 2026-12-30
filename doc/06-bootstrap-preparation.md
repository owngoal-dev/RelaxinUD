# Stage 06：Bootstrap 准备（`RLXEngineStageBootstrapPreparation`）

## 阶段定位与元信息

| 属性 | 说明 |
| --- | --- |
| 阶段序号 | 第 6 步（Jailbreak 分支共 12 个阶段中的第 6 步；前序为 Stage 05 `RLXEngineStagePrivilegeEscalation`，后继为 Stage 07 `RLXEngineStageBaseBinTrust`） |
| 阶段枚举 | `RLXEngineStageBootstrapPreparation`（`RelaxinEngine/Engine/RLXEngineTaskUpdate.h:24`） |
| Task 名称 | `"bootstrap preparation"`（`RelaxinEngine/Engine/RLXEngineTask.m:32-34`） |
| Task 类 | `RLXBootstrapPreparationTask`（`RelaxinEngine/Stages/Bootstrap/RLXBootstrapPreparationTask.h/.m`） |
| 所属分支 | 仅 `RLXEngineStageBranchJailbreak`（`RelaxinEngine/Engine/RLXEngineStageRegistry.m:53`；Removal 分支不执行本阶段） |
| 依赖输入 | 1. `context.kernelAccess`（Stage 04 提供的活跃内核读写上下文，VM 环境下直接由 VM 能力提供，底层接入细节略；Stage 05 已完成提权与去沙盒）<br>2. `gSystemInfo.kernelSymbol.developer_mode_enabled` 与（SPTM/TXM 平台可选）`txm_developer_mode_storage`<br>3. `context.manifest[RLXEngineManifestTweakInjectionEnabledKey]`（缺省或空串视为启用）<br>4. `context.runtimeEnvironment.resourceBundle`（内含 `root.tar`、`basebin.tar` 及宿主 `bundleIdentifier`） |
| 产出输出 | 1. 全新安装或重随机化后的 RootHide 双根目录：<br>   - 主根目录 `/var/containers/Bundle/Application/.jbroot-<16HEX>`<br>   - 副根目录 `/var/mobile/Containers/Shared/AppGroup/.jbroot-<16HEX>`<br>2. 进程内发布状态：`gSystemInfo.jailbreakInfo.rootPath` 与 `gSystemInfo.jailbreakInfo.jbrand`<br>3. 已解包、修补 LaunchDaemon plist（`@JBROOT@` 替换）、剔除静态 `basebin.tc`、写入 `.AppIdentifier`、设定 `jbctl` 为 `04755` 的 `<root>/basebin/`<br>4. 已开启的内核（及 SPTM/TXM 平台下的 TXM）Developer Mode 标志位<br>5. 插件注入控制状态：禁用时写入 `<root>/basebin/.safe_mode`，并按开关维护 `<root>/basebin/present` 符号链接<br>6. 已配置的进程环境变量（`HOME`、`CFFIXED_USER_HOME`、`TMPDIR`、`PATH`、`TERM`）<br>7. 已清理的不兼容遗留路径（`/var/jb` 等）与尽力设置的 `SBShowNonDefaultSystemApps = true`<br>8. **刻意不产出** `/.installed_relaxin` 提交标记（延后至 Stage 11）与 BaseBin 信任缓存（延后至 Stage 07） |
| 错误码 | `RLXEngineErrorCodeBootstrapPreparationFailed`（域 `RLXEngineErrorDomain`，`RelaxinEngine/Engine/RLXEngine.h:44`） |
| 核心源码 | `RelaxinEngine/Stages/Bootstrap/RLXBootstrapPreparationTask.h/.m`<br>`RelaxinEngine/Bootstrap/RLXBootstrapPreparer.h/.m`<br>`RelaxinEngine/Bootstrap/RLXBootstrapRootScanner.h/.m`<br>`RelaxinEngine/Bootstrap/RLXBootstrapRootPublisher.h/.m`<br>`RelaxinEngine/Bootstrap/RLXBaseBinInstaller.h/.m`<br>`RelaxinEngine/Bootstrap/RLXBootstrapPreparationError.h/.m`<br>`RelaxinEngine/Bootstrap/RLXDebianVersion.h/.c`<br>`RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+DeveloperMode.h/.m`<br>`Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot.h/.c`<br>`Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot_removal.h/.m`<br>`Vendor/Dopamine/BaseBin/libjailbreak/src/carboncopy.h/.m`<br>`Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m`<br>`Vendor/Dopamine/BaseBin/libjailbreak/src/util.c/.m`<br>`DevKit/Helpers/build-root-archive.py`、`DevKit/Helpers/check-bootstrap.py`、`DevKit/Bootstrap/resources.txt`、`DevKit/Bootstrap/Root/prep_bootstrap.sh` |

---

## 1. 阶段职责与设计目标

`RLXBootstrapPreparer.h` 用一句话精准界定了本阶段的边界：

> Prepares one RootHide bootstrap up to, but not including, BaseBin trust.

Stage 06 是 Jailbreak 主线中**从内核态提权向用户态 RootHide 文件系统与 BaseBin 运行时过渡的第一个落盘阶段**。进入本阶段时，Stage 04 已提供可用的 `RLXKernelAccess`（内核虚拟地址读写，VM 场景由 VM 直供），Stage 05 已将当前进程凭证提升为 `root` 并解除沙盒限制；离开本阶段时，所有文件树、跨容器符号链接、BaseBin 可执行文件、Daemon 配置模板与环境变量都已就位，只待 Stage 07（`RLXBaseBinTrustTask`）将 BaseBin 成员的 CDHash 随机化并注入 trust cache 后即可执行 `jbctl` / `opainject` 等组件并交接给 `launchd`。

本阶段围绕四项核心设计目标构建：

1. **前置冲突隔离与环境净化**：在向磁盘写入任何目录之前，先通过 `isOtherJailbreakActive(true)` 排除已激活的第三方越狱（Rootless Dopamine、Palera1n、RootHide Bootstrap/NathanLR、Dopamine 1.x 等），再清理 `/var/jb` 及传统遗留符号链接，避免双环境混叠或路径劫持。
2. **极简无 Shell / 无 dpkg 的 RootHide 初始根目录**：与传统越狱把数百 MB 的 `procursus` 基础包（`dash`/`zsh`/`dpkg`/`apt`/`sudo`/`coreutils`）打进 `bootstrap.tar` 不同，RelaxinBase 的 `root.tar` 只打包 **RootHide 最小运行时（`roothide.deb`）+ 基础目录骨架 + 最小 `dpkg/status` 占位 + 延迟执行的 `prep_bootstrap.sh`**。所有包安装能力直接由 `basebin.tar` 中内置的 `basebin/icli` 承接，用户态包管理器（Irisin）及后续 CLI 工具均延后至 Stage 11 及 Irisin 内部安装。
3. **带提交语义的双分支生命周期（首次安装 vs 每次启动重随机化）**：以主根目录下的 `/.installed_relaxin` 文件作为事务提交标记。若尚未提交，说明上次运行中途失败，本阶段在扫描期直接调用 `JBRemoveJailbreakRoot` 回收半成品并走全新安装；若已提交，则在保留既有用户数据的前提下生成全新 64 位带校验和的 `brand`，原子迁移主/副根目录并刷新跨目录符号链接，实现 RootHide 的每次重启路径随机化。
4. **每次启动全量刷新 BaseBin 并解耦信任缓存**：无论首次安装还是重随机化，都先删除旧 `<root>/basebin` 并完整解包 App Bundle 内置的最新 `basebin.tar`，实时替换 LaunchDaemon plist 中的 `@JBROOT@` 占位符，并刻意删除打包时生成的静态 `basebin/basebin.tc`，把 CDHash 随机化与 trust cache 发布完整交给 Stage 07。

---

## 2. 端到端执行流程

本阶段入口为 `RLXBootstrapPreparationTask -execute`（`RelaxinEngine/Stages/Bootstrap/RLXBootstrapPreparationTask.m:22-34`）：读取 `manifest[RLXEngineManifestTweakInjectionEnabledKey]`（字符串为空或未配置时默认 `YES`），实例化 `RLXBootstrapPreparer`（其内部组合 `RLXBootstrapRootScanner`、`RLXBaseBinInstaller` 与 `RLXBootstrapRootPublisher`），并同步调用 `[preparer prepare]`。

以下按 `RLXBootstrapPreparer -prepare`（`RelaxinEngine/Bootstrap/RLXBootstrapPreparer.m:96-211`）的真实源码顺序拆解全部 13 个步骤：

```mermaid
flowchart TD
    S0["Stage 06 入口: RLXBootstrapPreparationTask execute"] --> S1["1. 设置初期环境变量: HOME/CFFIXED_USER_HOME/TMPDIR"]
    S1 --> S2{"2. isOtherJailbreakActive(true)?"}
    S2 -- "true" --> E1["失败: detect_active_jailbreak (EBUSY)"]
    S2 -- "false" --> S3["3. JBSetNonDefaultSystemAppsVisible(true) (非致命, 失败仅记错)"]
    S3 --> S4{"4. kernelAccess enableDeveloperMode == 0?"}
    S4 -- "非 0" --> E2["失败: enable_developer_mode"]
    S4 -- "0" --> S5{"5. removeIncompatibleFilesystemResidue == 0?"}
    S5 -- "非 0" --> E3["失败: remove_incompatible_residue"]
    S5 -- "0" --> S6["6. RLXBootstrapRootScanner 扫描主容器目录"]
    S6 --> S6C{"扫描结果"}
    S6C -- "发现 .bootstrapped/.thebootstrapped 或多个有效根或清理残缺根失败" --> E4["失败: reject_bootstrap_app_jbroot / reject_multiple_jbroots / discard_incomplete_jbroot"]
    S6C -- "installedRoot == nil (首次安装)" --> A1["7A. installBootstrapWithBrand: 生成新 brand 并创建主根 (0755, 0:0)"]
    A1 --> A2["libarchive_unarchive(root.tar, root)"]
    A2 --> A3["validateMetadataAtRoot: 校验 libroothide.dylib / tmp / var/mobile"]
    A3 --> A4["configureBootstrapAtRoot: 建副根、迁移 var 与 tmp、建立双向符号链接、确保 mobile Preferences"]
    S6C -- "installedRoot != nil (已安装)" --> B1["7B. rerandomizeRoot: 解析旧 brand 并 lstat 校验主/副目录均为 S_IFDIR"]
    B1 --> B2["生成新 brand, 依次 moveItemAtPath 迁移主根与副根"]
    B2 --> B3["更新 private/var 与 secondary/.jbroot 两条跨根符号链接"]
    A4 --> S8["8. RLXBootstrapRootPublisher: 写入 gSystemInfo.jailbreakInfo.rootPath 与 jbrand"]
    B3 --> S8
    S8 --> S9["9. RLXBaseBinInstaller: 删旧 basebin, 解包 basebin.tar, 修补 LaunchDaemons @JBROOT@, 删 basebin.tc, 写 .AppIdentifier"]
    S9 --> S10["10. JBFixMobilePermissions() + chmod(basebin/jbctl, 04755) + 校验 jbctl 元数据"]
    S10 --> S11["11. 设置 PATH 与 TERM 环境变量"]
    S11 --> S12["12. 禁用插件时写 basebin/.safe_mode; 调用 setBasebinDependency(tweakInjectionEnabled)"]
    S12 --> DONE["Stage 06 成功返回 nil -> 进入 Stage 07 BaseBin Trust"]
```

### 逐步骤源码拆解

1. **配置初期用户态环境变量（`RLXBootstrapPreparer.m:102-105`）**
   - 调用 `setenv` 覆写 `HOME=/var/root`、`CFFIXED_USER_HOME=/var/root`、`TMPDIR=/var/tmp`，使后续 `Foundation` / `CoreFoundation` 与子库调用不再落入原 App 沙盒容器目录。
2. **检测第三方已激活越狱（`RLXBootstrapPreparer.m:107-111`）**
   - 调用 `isOtherJailbreakActive(true)`（`Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m:474-527`），依次执行 6 项探测：
     1. 若 `!jbclient_roothide_jailbroken()` 但 `jbclient_get_jbroot()` 返回非空路径 → 判定存在活跃的 Rootless Dopamine 2.x（即便隐藏也生效）；
     2. `statfs("/usr/lib", &fs)` 成功且挂载点为 `"/usr/lib"` → 判定存在 Rootless Dopamine 的 `/usr/lib` 挂载覆盖；
     3. `access("/dev/md0", F_OK) == 0` 或 `access("/dev/rmd0", F_OK) == 0` → 判定存在 Palera1n 内存盘设备；
     4. `proc_pidpath(1, pathbuf, ...)` 返回的路径不等于 `"/sbin/launchd"` → 判定存在 RootHide Bootstrap 或 NathanLR；若 `proc_pidpath` 失败，在 `postExploit == true` 模式下直接触发 `assert(!postExploit)`（因为 Stage 05 应已完全去沙盒）；
     5. `bootstrap_look_up(bootstrap_port, "com.opa334.jailbreakd", &port) == KERN_SUCCESS` → 判定存在 RootHide Dopamine 1.x；
     6. 遍历 `_dyld_image_count()`，若任一已加载镜像路径以 `"/usr/lib/systemhook-"` 开头 → 判定进程已被 Dopamine 1.x 注入。
   - 任一命中立即返回 `detect_active_jailbreak`（`EBUSY`）。
3. **开启非默认系统应用可见性（`RLXBootstrapPreparer.m:113-119`）**
   - 调用 `JBSetNonDefaultSystemAppsVisible(true)`（`Vendor/Dopamine/BaseBin/libjailbreak/src/util.m:207-226`），写入 `SBShowNonDefaultSystemApps = true` 以便 SpringBoard 显示后续注册在 RootHide 容器中的系统级 App（如 Irisin）。
   - **非致命容错分支**：若返回非 0，仅记录 `RLX_ENGINE_LOG_ERROR` 并继续执行，不阻断越狱。
4. **开启内核与 TXM Developer Mode（`RLXBootstrapPreparer.m:121-125`）**
   - 调用 `[kernelAccess enableDeveloperMode]`（`RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+DeveloperMode.m:17-63`），无 kcall 直接改写内核（以及 SPTM/TXM 平台下的 TXM）Developer Mode 存储字节并回读验证。失败则返回 `enable_developer_mode`。
5. **清除不兼容的文件系统残留（`RLXBootstrapPreparer.m:127-133, 491-535`）**
   - 调用 `removeIncompatibleFilesystemResidue:`：
     - **强制清理 `/var/jb`**：先用 `[_rootPublisher deleteSymlinkAtPath:@"/var/jb" error:&error]` 删除符号链接；若其不是符号链接（例如真实的 rootless 目录），进入 `fileExistsAtPath:` 分支尝试 `removeItemAtPath:@"/var/jb"`。任一失败均中断并返回 `remove_incompatible_residue`。
     - **尽力清理历史符号链接与遗留文件**：遍历 35 项历史 `/var/*` 符号链接清单（如 `/var/apt`、`/var/dpkg`、`/var/bin`、`/var/Library`、`/var/usr`、`/var/log/dpkg` 等，其中 `/var/suid_profile` 与 `/var/sy` 在数组中出现两次）逐个 `deleteSymlinkAtPath:error:nil`，再对 `/var/lib`、`/var/master.passwd`、`/var/.keep_symlinks` 若存在则 `removeItemAtPath:error:nil`，此批清理忽略错误。
6. **扫描并裁决现有 `.jbroot-*` 目录（`RLXBootstrapPreparer.m:135-147` → `RLXBootstrapRootScanner.m:28-92`）**
   - 枚举 `/var/containers/Bundle/Application`，仅处理通过 `rootName:containsBrand:` 校验的 `.jbroot-<16HEX>` 目录：
     - 若目录内存在 `.bootstrapped` 或 `.thebootstrapped` → 判定为不兼容的 Bootstrap App 根目录，立即返回 `reject_bootstrap_app_jbroot`（`EEXIST`）；
     - 若目录内存在 `.installed_relaxin` → 视为已提交的有效安装，加入 `installedRoots`；
     - 否则视为**未提交的残缺安装** → 调用 `JBRemoveJailbreakRoot` 先删对应副根目录（若存在）再删主根目录；删除失败返回 `discard_incomplete_jbroot`。
   - 扫描结束后若 `installedRoots.count > 1` → 拒绝多根目录歧义，返回 `reject_multiple_jbroots`（`EEXIST`）；否则输出唯一的 `installedRoot` 或 `nil`。
7. **双路径分支：首次安装 vs 重随机化复用（`RLXBootstrapPreparer.m:149-154`）**
   - **分支 A：`installedRoot == nil`（`installBootstrapWithBrand:error:`，`RLXBootstrapPreparer.m:213-260`）**
     1. 调用 `[_rootScanner generateBrand]` 生成新 64 位带校验和的 `brand`。
     2. `mkdir(root, 0755)` 并 `chown(root, 0, 0)` 创建主根目录；失败返回 `create_primary_jbroot`。
     3. 调用 `libarchive_unarchive("<bundle>/root.tar", root)` 解包极简根目录；失败返回 `extract_bootstrap`（`EBADEXEC`）。
     4. 调用 `validateMetadataAtRoot:` 校验 `RLXExtractedBootstrapMetadata` 三项关键元数据（`usr/lib/libroothide.dylib` 为 `S_IFREG 0755 0:0`、`tmp` 为 `S_IFDIR 01777 0:0`、`var/mobile` 为 `S_IFDIR 0755 501:501`）；失败返回 `validate_extracted_bootstrap_permissions`。
     5. 调用 `configureBootstrapAtRoot:brand:`（`RLXBootstrapPreparer.m:350-427`）：
        - 创建副根目录 `/var/mobile/Containers/Shared/AppGroup/.jbroot-<brand>`（`0755 0:0`）；
        - 将 `<root>/var` 迁移至 `<secondary>/var`；
        - 建立 `<root>/var -> private/var` 与 `<root>/private/var -> <secondary>/var`；
        - 移除 `<secondary>/var/tmp`（若存在——由 `roothide.deb` 带入的占位目录/链接），将 `<root>/tmp`（保留 `01777` sticky bit）移至 `<secondary>/var/tmp`；
        - 建立 `<root>/tmp -> var/tmp` 与 `<secondary>/.jbroot -> <root>`；
        - 确保 `<secondary>/var/mobile/Library/Preferences` 存在且属性为 `0755 501:501`。
        - 任一步失败返回 `configure_jbroot`。
   - **分支 B：`installedRoot != nil`（`rerandomizeRoot:brand:error:`，`RLXBootstrapPreparer.m:262-348`）**
     1. 从现有主目录名解析 `previousBrand`（失败返回 `resolve_existing_jbrand`）。
     2. 通过 `rlx_validate_directory_at_path` 使用 `lstat` 分别校验主目录与对应 `previousSecondary` 均存在且类型为 `S_IFDIR`（失败返回 `validate_existing_jbroot_topology`）。
     3. 生成 `newBrand`，依次用 `NSFileManager moveItemAtPath:toPath:` 重命名主根目录（失败返回 `rerandomize_primary_jbroot`）与副根目录（失败返回 `rerandomize_secondary_jbroot`）。
     4. 调用 `[_rootPublisher replaceExistingSymlinkAtPath:target:]` 依次更新 `<newRoot>/private/var -> <newSecondary>/var` 与 `<newSecondary>/.jbroot -> <newRoot>`（失败返回 `update_rerandomized_links`）。
8. **发布活动根目录到进程全局信息（`RLXBootstrapPreparer.m:156-163` → `RLXBootstrapRootPublisher.m:20-32`）**
   - `publishJailbreakRoot:brand:` 复制路径字符串写入 `gSystemInfo.jailbreakInfo.rootPath`，并赋值 `gSystemInfo.jailbreakInfo.jbrand = brand`。从这一行起，`get_jbroot()`、`JBROOT_PATH(...)` 及 `ROOTFS_PATH(...)` 在本进程内全部解析到本次选定的新根目录。
9. **覆盖安装 BaseBin 并修补 LaunchDaemon 配置（`RLXBootstrapPreparer.m:165-173` → `RLXBaseBinInstaller.m:27-102`）**
   - 若 `<root>/basebin` 已存在，先递归删除；
   - 调用 `libarchive_unarchive("<bundle>/basebin.tar", root)` 全量解压至 `<root>/basebin/`；
   - 调用 `patchBaseBinDaemonPlistsAtRoot:` 遍历 `<root>/basebin/LaunchDaemons/` 下所有 plist，将其 `ProgramArguments` 数组中的 `@JBROOT@` 占位符替换为真实 `root` 路径并写回；
   - 删除打包时内嵌的静态 `<root>/basebin/basebin.tc`；
   - 将 `_resourceBundle.bundleIdentifier` 写入 `<root>/basebin/.AppIdentifier`。
10. **修复 mobile 权限与校验 `jbctl` SetUID 位（`RLXBootstrapPreparer.m:175-190`）**
    - 调用 `JBFixMobilePermissions()`（`util.m:67-75`）修正 `<root>/var/mobile`、`/var/mobile/Library`（非递归）以及 `SplashBoard`、`Application Support`、`Preferences`（递归）的归属为 `501:501`；
    - 调用 `chmod("<root>/basebin/jbctl", S_ISUID | 0755)` 赋予 `04755` 权限（失败返回 `set_jbctl_permissions`）；
    - 调用 `validateMetadataAtRoot:` 严格校验 `basebin/jbctl` 为 `S_IFREG`、`04755`、`0:0`（失败返回 `validate_prepared_basebin`）。
11. **配置命令搜索路径与终端类型（`RLXBootstrapPreparer.m:192-194`）**
    - 设置 `PATH=/sbin:/bin:/usr/sbin:/usr/bin:/rootfs/sbin:/rootfs/bin:/rootfs/usr/sbin:/rootfs/usr/bin` 与 `TERM=xterm-256color`，为后续阶段执行系统与 RootHide 命名空间命令铺路。
12. **落地插件注入开关与安全模式策略（`RLXBootstrapPreparer.m:196-203`）**
    - 若 `!_tweakInjectionEnabled`，原子创建空标记文件 `<root>/basebin/.safe_mode`；
    - 调用 `setBasebinDependency(_tweakInjectionEnabled)`（`roothider/common.m:676-682`）：启用时建立符号链接 `<root>/basebin/present -> <root>/Library/Frameworks`，禁用时执行 `unlink("<root>/basebin/present")`。
13. **阶段完成（`RLXBootstrapPreparer.m:205-210`）**
    - 记录包含 `root`、`brand` 与 `tweak_injection` 的汇总日志并返回 `nil`，引擎顺序流转至 Stage 07（`RLXBaseBinTrustTask`）。

---

## 3. 核心机制与底层原理

### 3.1 `.jbroot-<brand>` 命名规范与 XOR 校验和

`RLXBootstrapRootScanner` 持有 `.jbroot-<brand>` 的持久化命名契约（`RLXBootstrapRootScanner.h:13-20`、`RLXBootstrapRootScanner.m:17-24, 94-137`）：

- **编码结构**：`brand` 为 64 位无符号整数，高 56 位由两次 `arc4random()` 拼装，低 8 位（bit 0–7）定义为高 7 个字节的按位异或：
  ```c
  checksum = (uint8_t)(value >> 8)  ^ (uint8_t)(value >> 16) ^ (uint8_t)(value >> 24)
           ^ (uint8_t)(value >> 32) ^ (uint8_t)(value >> 40) ^ (uint8_t)(value >> 48)
           ^ (uint8_t)(value >> 56);
  ```
- **字符串格式**：固定 24 字节，前缀 `".jbroot-"` 后接 16 位大写十六进制数（`%016llX`）。解析时通过 `strtoull(text, &end, 16)` 检查完整消耗且无溢出，再验证 `rlx_brand_checksum(value) == (uint8_t)value`。
- **共享校验闭环**：同样的 XOR 校验逻辑在 `Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot_removal.m:25-49`（`JBIsJailbreakBrand` / `JBIsJailbreakRootPath`）中独立再实现了一遍，确保危险的递归删除接口 `JBRemoveJailbreakRoot` 绝不会因调用方传错路径而误删正常 App 容器或系统目录。

### 3.2 双根目录拓扑与 RootHide 符号链接图谱

RootHide 将一个完整的文件系统根拆分为**主根目录（Primary Root）**与**副根目录（Secondary Root）**两部分：
- **主根目录**：`/var/containers/Bundle/Application/.jbroot-<brand>`，承载程序、库、`basebin/`、`Applications/`、`Library/`、`etc/` 及所有根级入口链接。
- **副根目录**：`/var/mobile/Containers/Shared/AppGroup/.jbroot-<brand>`，承载高频读写的 `var/`（含 `var/mobile` 与 `var/tmp`），与标准 AppGroup 共享容器的访问属性保持一致。

结合 `DevKit/Helpers/build-root-archive.py` 在打包期写入的相对符号链接与 `RLXBootstrapPreparer -configureBootstrapAtRoot:brand:` 在安装期建立的跨容器链接，完整目录拓扑如下：

```mermaid
flowchart LR
    subgraph Primary["主根目录: /var/containers/Bundle/Application/.jbroot-BRAND"]
        P_ROOT[".jbroot -> ."]
        P_DEV["dev -> /dev"]
        P_ROOTFS["rootfs -> /"]
        P_VAR["var -> private/var"]
        P_PVAR["private/var"]
        P_TMP["tmp -> var/tmp"]
        P_LIB["usr/lib/.jbroot -> ../../.jbroot (及 bin/sbin/usr/bin/usr/libexec/usr/sbin/var/lib 共 7 处相对链)"]
        P_DPKG["Library/dpkg (status 仅含 roothide)"]
        P_BASEBIN["basebin/ (icli, jbctl 04755, LaunchDaemons, .AppIdentifier, fallback/, present)"]
    end

    subgraph Secondary["副根目录: /var/mobile/Containers/Shared/AppGroup/.jbroot-BRAND"]
        S_VAR["var/"]
        S_TMP["var/tmp/ (01777, 0:0)"]
        S_MOBILE["var/mobile/Library/Preferences (0755, 501:501)"]
        S_VLD["var/lib/dpkg -> .jbroot/Library/dpkg"]
        S_JBROOT[".jbroot"]
    end

    P_PVAR -- "符号链接指向" --> S_VAR
    S_JBROOT -- "符号链接指向" --> Primary
    P_BASEBIN -. "启用插件时 basebin/present 指向" .-> P_FW["Primary/Library/Frameworks"]
```

#### `JBROOT_PATH` 与 `RLXBootstrapRootPublisher` 的实现细节

- `Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot.h` 与 `jbroot.c` 定义了 `get_jbroot()`，直接返回 `gSystemInfo.jailbreakInfo.rootPath`。宏 `JBROOT_PATH(path)` 与 `ROOTFS_PATH(path)` 借助 Clang `__attribute__((__overloadable__))` 与 `__builtin_choose_expr` 自动区分 C 字符串（在调用栈上 `alloca(PATH_MAX)`）与 Objective-C `NSString *`（使用局部栈缓冲），完成 `<rootPath> + <path>` 的拼接。
- 值得注意的是，`RLXBootstrapRootPublisher.h:12-13` 的类注释仍沿用了传统越狱表述（“replacing the well-known symlinks that point at it”），但实际实现（`RLXBootstrapRootPublisher.m:20-32`）**并不创建任何 `/var/jb` 类的全局路径符号链接**——相反，前置步骤刚把 `/var/jb` 彻底移除。真正的“发布”仅在进程内存中写入 `gSystemInfo.jailbreakInfo.rootPath` 与 `jbrand`（随后在 Stage 08 通过 `jbinfo_get_serialized()` 序列化移交给 `launchdhook`），而 `RLXBootstrapRootPublisher` 的另外三个方法则专门服务于根目录内部符号链接的增删改。

### 3.3 无 kcall 约束下的 Developer Mode 开启与 PPL / SPTM / TXM 适配

Stage 06 的第 4 步需要开启系统的 Developer Mode，以满足后续 AMFI/TXM 对调试、未签名/自定义签名代码加载与 `dyld` 策略的要求。在 RelaxinBase 的无 kcall 架构约束下，`RLXKernelAccess+DeveloperMode.m`（第 17–63 行）完全仅依靠内核虚拟地址读写原语完成操作：

1. **内核侧存储地址解引用（所有受支持平台：PPL 与 SPTM/TXM）**
   - 前置阶段由 XPF（`Vendor/Dopamine/BaseBin/XPF/src/common.c:1188-1284`）定位 `kernelSymbol.developer_mode_enabled`。需要注意该符号位于内核 `__DATA_CONST` 段，存放的是**指向单字节布尔存储的指针**而非布尔值本身。
   - 因此 `[kernelAccess enableDeveloperMode]` 先对 `ksymbol(developer_mode_enabled)` 执行 `readKernelAtAddress:` 读出 8 字节指针 `developerModeStorage`（为 0 则报 `EFAULT`），再向 `developerModeStorage` 写入 1 字节 `uint8_t enabled = 1`。
2. **SPTM/TXM 侧独立存储改写（iOS 17+ SPTM/TXM 设备）**
   - 通过 `system_info_uses_sptm()`（检查 `gSystemInfo.kernelSymbol.sptm_args != 0`，`libjailbreak/src/info.h:31-33`）判断当前是否运行于 SPTM/TXM 架构。
   - 若为 SPTM 平台，额外取 `ksymbol_txm(txm_developer_mode_storage)`（按 `kconstant(txmBase) - kconstant(staticTxmBase) + offset` 重定位）。与内核符号不同，XPF 的 `xpf_find_txm_developer_mode_storage`（`Vendor/Dopamine/BaseBin/XPF/src/txm.c:78-124`）通过锚定 `"research.com.apple.license-to-operate"` 附近加载标志位的 `ldrb` 指令直接解析出**目标存储字节的地址本身**，因此无需二次解引用。
   - 代码将两个候选地址放入长度为 2 的数组并自动去重（跳过为 0 或与前者相同的项），逐一执行 `writeKernelAtAddress:` 写 `1` → `readKernelAtAddress:` 回读确认 `enabled == 1`（不一致则报 `EIO`）。
3. **无 kcall 原理小结**：传统方案可能借助 `amfid` XPC 或内核函数调用启用 Developer Mode；在无 kcall 约束下，直接修改内核与 TXM 数据段中的已映射开关字节并做读后写校验，既规避了 PAC/kcall 依赖，又能在一趟 Stage 06 中同时覆盖 PPL 与 SPTM/TXM 两代安全架构。

### 3.4 极简 RootHide 根目录构成：为何没有 Shell / dpkg / sudo

结合构建链路（`DevKit/Bootstrap/resources.txt`、`DevKit/Helpers/build-root-archive.py`、`DevKit/Helpers/check-bootstrap.py`、`DevKit/Helpers/build-basebin-resources.sh`、`DevKit/Helpers/stage-app-resources.sh`）可以彻底厘清 RelaxinBase 的资产拆分哲学：

| 资产归属 | 落盘/消费时机 | 实际包含内容 | 关键校验与设计意图 |
| --- | --- | --- | --- |
| `root.tar`（由 `build-root-archive.py` 从 `roothide.deb` + `DevKit/Bootstrap/Root` 生成） | Stage 06 首次安装解包至 `<root>/` | 1. 20 个基础目录骨架（`Applications`、`Library/LaunchDaemons`、`Library/dpkg/{alternatives,info,parts,updates}`、`etc/apt/*`、`tmp`、`var/*`、`var/mobile/Documents/wiki.qaq.irisin` 等）<br>2. `roothide.deb`（`roothide_0.1.0-5_iphoneos-arm64e.deb`）内的运行时库：`usr/lib/libroothide.dylib`、`usr/lib/libvrootapi.dylib`、`usr/lib/roothideinit.dylib` 等（打包时把目标含 `/rootfs/` 前缀的符号链接剥离回系统路径）<br>3. 合成的最小 `Library/dpkg/{status,available,info/roothide.list,info/roothide.md5sums}`<br>4. `prep_bootstrap.sh`<br>5. 内部相对符号链接（`dev`、`rootfs`、`var/lib/dpkg` 及 8 个目录下的 `.jbroot`） | `check-bootstrap.py` 在 macOS 构建期强制检查：<br>- 10 项必选路径的权限与属主；<br>- **严禁出现任何 setuid/setgid 文件**（`mode & 0o6000`）；<br>- `Library/dpkg/status` **仅包含 `["roothide"]`** 单个包；<br>- 所有 Mach-O 均通过 `codesign --verify --strict`、平台为 iOS（`PLATFORM_IOS = "2"`）且依赖库在 RootHide `.jbroot` 规则下全部可解析。 |
| `basebin.tar`（由 `build-basebin-resources.sh` + `BaseBin/Makefile` 构建） | Stage 06 每次运行均覆盖解包至 `<root>/basebin/` | 严格锁定 28 项成员（`build-basebin-resources.sh:524-552`）：`boomerang`、`bootstrapper`、`forkfix.dylib`、`hookd`、`icli`（提取自 `com.icli.icli_1.2.1_iphoneos-arm64e.deb` 并保留 entitlements 重签）、`idownloadd`、`jailbreakd`、`jbctl`、`launchdhook.dylib`、`libchoma.dylib`、`libjailbreak.dylib`、`libxpf.dylib`、`opainject`、`roothidehooks.dylib`、`systemhook.dylib`、`watchdoghook.dylib`、`fallback/CydiaSubstrate.framework`（内置 ElleKit）、`LaunchDaemons/{startup,idownloadd}.plist`、`system-info-profile`、`.version`、`.AppIdentifier`、`basebin.tc`（解包后即删） | 将全套越狱基础设施与**免 dpkg/免 shell 包安装器 `icli`** 集中收纳到 `basebin/`，使其随 App 更新原子替换，不污染用户的 `dpkg` 包域。 |
| `irisin.deb`、`libroot.deb`、`libkrw-relaxin.deb`、`basebin-link.deb`（打进 App Bundle 资源） | **不在 Stage 06 处理**，由 Stage 11（`RLXBootstrapFinalizer`）消费 | `irisin.deb`（GUI 包管理器）、`libroot.deb`（提取 `/usr/lib/libroot.dylib`）、`libkrw-relaxin.deb`、`basebin-link.deb`（将 `opainject`/`jbctl`/`libjailbreak.dylib` 链接到 `/usr/bin` 与 `/usr/lib`） | 此时 `launchdhook`/`jailbreakd`/`systemhook` 已在 Stage 08–10 激活，Stage 11 直接通过 `rlx_run_icli(@[@"pkg", @"install", ...])` 完成离线装包并注册 Irisin 图标，同时把当前 iOS 版本写成虚拟 `firmware` 包记录。 |

#### 为何可以没有 Shell / dpkg / sudo，以及 `prep_bootstrap.sh` 与 `RLXDebianVersion` 的真实角色

1. **零 Shell / 零 dpkg 闭环**：传统 bootstrap 必须在越狱流程里自带完整的 `dash`/`dpkg`/`tar`/`gzip` 才能在首次越狱时把包管理器装进去。RelaxinBase 将原生二进制工具 `icli` 直接内置到 `basebin/icli` 并随 `basebin.tar` 在 Stage 06 落盘、在 Stage 07 进入 trust cache；到 Stage 11 时，`RLXCommand.m` 中的 `rlx_run_icli` 直接通过 `exec_cmd_roothide_spawn` 启动 `<root>/basebin/icli`，无需任何 POSIX shell 或 `dpkg` 二进制即可完成 `.deb` 解包安装（`icli pkg install` / `icli pkg extract`）与服务控制（`icli svc`）。shell、dpkg、apt、sudo 等重型组件全部延后由用户在 Irisin 中自行安装，从而极大缩减了 App 体积、冷启动解包耗时与签名信任面。
2. **`DevKit/Bootstrap/Root/prep_bootstrap.sh` 的延迟执行机制**：该脚本虽然随 `root.tar` 在 Stage 06 落盘到 `<root>/prep_bootstrap.sh`（内部调用 `/usr/libexec/firmware`、`/usr/sbin/pwd_mkdb`、`*.postinst`、`chsh`、`uialert`、`pw usermod mobile` 并最终 `rm -f /prep_bootstrap.sh`），但 **Stage 06 完全不运行它**。在 Stage 11 的 `RLXBootstrapFinalizer -prepareAccounts`（`RLXBootstrapFinalizer.m:227-269`）中，只有当 `RLXPostJailbreakPasswordToolsInstalled()` 返回真（即用户已在 Irisin 中安装好 `dash`、`pw`、`uialert` 等依赖包）后，才会在后续运行中调用 `exec_cmd_trusted(JBROOT_PATH("/usr/bin/dash"), ...)` 执行并自毁。
3. **`RLXDebianVersion.h/.c` 的定位**：该文件虽位于 `RelaxinEngine/Bootstrap/` 目录下，完整实现了 `dpkg` 版本的 `[epoch:]upstream[-revision]` 语法解析与比较（包括 `~` 小于字符串结束符、非数字段按字符序、数字段剥离前导零比大小等完整 `dpkg` 规则），但它**并不在 Stage 06 中调用**，而是供同目录的 Stage 11 `RLXBootstrapFinalizer -shouldInstallPackage:bundledVersion:`（`RLXBootstrapFinalizer.m:412-437`）在读取 `<root>/var/lib/dpkg/status` 后比较已装版本与 App 内置版本（`libkrw0-dopamine`、`dopamine-basebin-link`）之用。
4. **`carboncopy.h/.m` 的定位**：`Vendor/Dopamine/BaseBin/libjailbreak/src/carboncopy.h/.m` 提供了保留可写 `NSFileManager` 属性列表的递归文件树复制工具 `carbon_copy()`，当前主线 Stage 06 解包完全由 `libarchive_unarchive`（`util.c:2062-2122`，启用 `ARCHIVE_EXTRACT_TIME | PERM | ACL | FFLAGS | OWNER`）和 `NSFileManager moveItemAtPath:` 完成，未直接调用 `carbon_copy()`，后者作为 `libjailbreak` 的遗留通用原语保留。

### 3.5 BaseBin 运行时联动：`.AppIdentifier`、`.safe_mode`、`basebin/present` 与删除 `basebin.tc`

Stage 06 在解包 `basebin.tar` 后进行的五项精细收尾操作，每一项都与后续阶段的运行态机制紧密咬合：

1. **修补 LaunchDaemon plist（`RLXBaseBinInstaller.m:69-100`）**：将 `basebin/LaunchDaemons/` 下 `com.aapl.relaxin.startup.plist`（启动 `jbctl internal startup`）与重命名后的 `idownloadd` plist 中 `ProgramArguments` 的 `@JBROOT@` 替换为本次随机化后的真实主根目录绝对路径（注意循环采用 `reverseObjectEnumerator` + `indexOfObject:` 替换并 `atomically:NO` 写回）。
2. **删除内嵌 `basebin/basebin.tc`（`RLXBaseBinInstaller.m:61-62`）**：`BaseBin/Makefile:193-198` 在构建期对所有二进制生成了静态 `basebin.tc`，但 RootHide 为避免静态 CDHash 指纹，在 Stage 07 调用 `randomizeAndBootstrapBasebinTrustcache`（`roothider/common.m:360-467`）对 `basebin/` 下所有常规 Mach-O 文件（iOS < 19 跳过 `hookd`）原地随机化 CDHash 后重新构造 trust cache 注入内核/TXM。因此静态 `basebin.tc` 已无用且具误导性，在 Stage 06 即予删除。
3. **写入 `basebin/.AppIdentifier`（`RLXBaseBinInstaller.m:64-66`）**：写入当前运行宿主 App 的 `bundleIdentifier`（覆写构建期预填值，兼容用户重签改包名场景）。该文件被两处核心运行时代码读取：
   - `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/blacklist.m:60-72`：将宿主 App 加入内建白名单 `builtin_apps()`，确保其不被 RootHide 黑名单屏蔽；
   - `Vendor/Dopamine/BaseBin/systemhook/src/relaxin_executable_path.h:45-86`：在 `systemhook` 中结合 `Info.plist` 验证宿主 App 的真实身份。
4. **`jbctl` SetUID 赋权与元数据复检（`RLXBootstrapPreparer.m:176-190`）**：`basebin.tar` 打包时按 `root:wheel` 归档，但为保证权限准确，Stage 06 在 `JBFixMobilePermissions()` 之后显式执行 `chmod(jbctl, S_ISUID | 0755)` 并用 `lstat` 严格校验 `S_IFREG | 04755 | 0:0`，确保非 root 提权入口可控。
5. **`.safe_mode` 与 `basebin/present` 双 RPATH 联动（`RLXBootstrapPreparer.m:196-203`）**：
   - 当插件注入禁用时创建 `<root>/basebin/.safe_mode`，后续任意进程启动时 `systemhook/src/main.c:903-906` 的 `should_enable_tweaks()` 检测到该文件即返回 `false`，跳过用户插件加载。
   - `launchdhook`、`watchdoghook` 与 `roothidehooks` 在编译链接期统一配置了双搜索路径：`-rpath @loader_path/present -rpath @loader_path/fallback`（见各子工程 `Makefile`）。当 `setBasebinDependency(true)` 建立 `<root>/basebin/present -> <root>/Library/Frameworks` 符号链接时，`dyld` 优先加载用户安装的 ElleKit/Substrate 框架（若尚未安装则自动降级到第二个 rpath `basebin/fallback/CydiaSubstrate.framework`）；当禁用插件（或 `jbdomain_watchdog.c:30` 触发 watchdog 保护）调用 `setBasebinDependency(false)` 删除 `basebin/present` 时，强制锁定使用内置 `fallback` 框架，彻底隔离用户侧损坏的框架。

### 3.6 SpringBoard 系统应用可见性的跨版本兼容（`JBSetNonDefaultSystemAppsVisible`）

`Vendor/Dopamine/BaseBin/libjailbreak/src/util.m:85-226` 针对 iOS 17.4 前后的 `cfprefsd` 行为差异实现了双轨写入策略：

- **iOS 17.4 及以上**：先走 `JBSetNonDefaultSystemAppsVisibleInPlist(visible)`，以 `O_RDWR | O_CLOEXEC | O_NOFOLLOW` 创建带 UUID 后缀的临时 plist，通过 `fchown(501, 501)` + `fchmod(0600)` + `fsync` + `rename` 原子替换 `/var/mobile/Library/Preferences/com.apple.springboard.plist`，并再次 `open` + `fstat` + 回读字典校验键值与权限；成功后紧接着调用 `JBSetNonDefaultSystemAppsVisibleWithPreferences(visible)` 同步刷新 `cfprefsd` 内存缓存，防止 `cfprefsd` 在用户空间重启前把旧值回写覆盖磁盘。
- **iOS 17.4 以下（或直接写 plist 失败时回退）**：执行 `JBSetNonDefaultSystemAppsVisibleWithPreferences(visible)`。由于 Stage 05 已将当前进程提权为 root 并刷新了任务 audit token，而 `cfprefsd` 会校验调用方的有效 UID/GID 与目标用户 `mobile` 的一致性，函数在调用私有 `_CFPreferencesSetValueWithContainer` / `_CFPreferencesSynchronizeWithContainer` / `_CFPreferencesCopyMultipleWithContainer` 前先临时 `setegid(501)` 与 `seteuid(501)`，完成后立即恢复原有效凭证。

### 3.7 抗阻塞强力清理机制（`JBRemoveJailbreakRoot`）

Stage 06 在清理未提交残缺根目录（以及 Removal 分支清除全部根目录）时调用 `JBRemoveJailbreakRoot`（`Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot_removal.m:175-219`）。除前述路径与 XOR 校验和白名单外，其针对磁盘上可能带有 `chflags` 不可变位、ACL 限制或只读目录权限的异常树，设计了**两阶段自适应删除**：
1. 首次直接尝试 `[NSFileManager removeItemAtPath:]`；
2. 若失败且错误链包含 `NSFileWriteNoPermissionError`、`EACCES`、`EPERM` 或 `ENOTEMPTY`，进入 `JBRepairJailbreakRoot`：以 `fts_open(..., FTS_PHYSICAL | FTS_NOCHDIR | FTS_XDEV)` 不跨文件系统且不跟随符号链接地遍历全树，逐节点清除 `UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND | SF_NOUNLINK`，对非符号链接清空扩展 ACL（`acl_set_file(..., ACL_TYPE_EXTENDED, emptyACL)`，兼容 `ENOTSUP`/`EOPNOTSUPP`）并补齐 `S_IWUSR`（目录再加 `S_IRUSR | S_IXUSR`）；若遇到原先不可读目录（`FTS_DNR`），修复权限后通过 `fts_set(stream, entry, FTS_AGAIN)` 原地重访一次确保子节点全部修复，随后再执行二次删除。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

本阶段所有致命错误统一由 `rlx_bootstrap_preparation_error()`（`RelaxinEngine/Bootstrap/RLXBootstrapPreparationError.m:25-56`）封装为 `RLXEngineErrorCodeBootstrapPreparationFailed`，并在 `userInfo[RLXEngineDiagnosticKey]` 中渲染标准诊断键值：`stage=bootstrap_preparation`、`phase=<phase>`、`status=<errno/jbstatus>`、`filesystem_state_may_be_partial=<true|false>`、`kernel_state_may_be_dirty=true` 以及具体 `detail`。

### 4.1 全部失败 Phase 清单

| 阶段子步骤 (`phase`) | 触发位置 | 典型状态码 | `filesystem_state_may_be_partial` | 诊断详情 (`detail`) 与触发原因 |
| --- | --- | --- | --- | --- |
| `detect_active_jailbreak` | `RLXBootstrapPreparer.m:109` | `EBUSY` | `false` | `other_jailbreak_active=true`；命中 6 项第三方越狱探测之一 |
| `enable_developer_mode` | `RLXBootstrapPreparer.m:123` | `ENXIO` / `ENOTSUP` / `EFAULT` / `EIO` / 读写错误 | `false` | `developer_mode_enabled=false`；内核访问未激活、缺少符号、解引用为空或写后回读校验失败 |
| `remove_incompatible_residue` | `RLXBootstrapPreparer.m:131` | `rlx_status_for_error` (`errno` 或 `EIO`) | `true` | `/var/jb_removed=false` 或 `/var/jb_symlink_removed=false`；无法移除 `/var/jb` |
| `reject_bootstrap_app_jbroot` | `RLXBootstrapRootScanner.m:49` | `EEXIST` | `true` | `root=<path>` + `marker=.bootstrapped\|.thebootstrapped`；发现第三方 Bootstrap App 根目录 |
| `discard_incomplete_jbroot` | `RLXBootstrapRootScanner.m:72` | `rlx_status_for_error` | `true` | `root=<primary>` + `secondary_root=<secondary>`；`JBRemoveJailbreakRoot` 清理残缺根目录失败 |
| `reject_multiple_jbroots` | `RLXBootstrapRootScanner.m:87` | `EEXIST` | `true` | `roots=<r1,r2,...>`；主容器中存在多个带 `.installed_relaxin` 的根目录 |
| `create_primary_jbroot` | `RLXBootstrapPreparer.m:219` | `errno` / `EIO` | `true` | `root=<path>`；`mkdir(0755)` 或 `chown(0,0)` 失败 |
| `extract_bootstrap` | `RLXBootstrapPreparer.m:233` | `EBADEXEC` | `true` | `archive=<path>/root.tar` + `libarchive_status=<int>`；`libarchive_unarchive` 返回非 0 |
| `validate_extracted_bootstrap_permissions` | `RLXBootstrapPreparer.m:246` | `errno` / `EPERM` | `true` | 失败路径及期望/实测的 `type`/`mode`/`uid`/`gid`；`libroothide.dylib`、`tmp`、`var/mobile` 任一元数据不匹配 |
| `configure_jbroot` | `RLXBootstrapPreparer.m:255` | `errno` / `rlx_status_for_error` | `true` | 副根创建、`var`/`tmp` 迁移、内部符号链接建立或 `mobile/Library/Preferences` 创建失败 |
| `resolve_existing_jbrand` | `RLXBootstrapPreparer.m:273` | `EINVAL` | `true` | `root=<path>`；已扫描出的目录名无法再解析出有效 `brand`（防御性校验） |
| `validate_existing_jbroot_topology` | `RLXBootstrapPreparer.m:289` | `errno` / `ENOTDIR` | `true` | 主根或对应副根不存在或非目录（**触发特殊恢复建议**） |
| `rerandomize_primary_jbroot` | `RLXBootstrapPreparer.m:304` | `rlx_status_for_error` | `true` | `old=<oldPrimary>` + `new=<newPrimary>`；主根重命名失败 |
| `rerandomize_secondary_jbroot` | `RLXBootstrapPreparer.m:315` | `rlx_status_for_error` | `true` | `old=<oldSecondary>` + `new=<newSecondary>`；副根重命名失败（此时主根已改名！） |
| `update_rerandomized_links` | `RLXBootstrapPreparer.m:336` | `errno` / `rlx_status_for_error` | `true` | `root=<newPrimary>` + `secondary_root=<newSecondary>`；跨根两条符号链接重写失败 |
| `publish_jbroot` | `RLXBootstrapPreparer.m:160` | `ENOMEM` | `true` | `root_path_allocation=false`；`strdup` 分配内存失败 |
| `install_basebin` | `RLXBootstrapPreparer.m:171` | `rlx_status_for_error` / `EBADEXEC` | `true` | `existing_basebin=<path>` 或 `archive=<path>/basebin.tar` + `libarchive_status`；删除旧 `basebin` 或解包失败 |
| `set_jbctl_permissions` | `RLXBootstrapPreparer.m:179` | `errno` / `EIO` | `true` | `path=<root>/basebin/jbctl`；`chmod(04755)` 失败 |
| `validate_prepared_basebin` | `RLXBootstrapPreparer.m:188` | `errno` / `EPERM` | `true` | `jbctl` 元数据校验不满足 `S_IFREG 04755 0:0` |

### 4.2 脏状态语义、回滚机制与隐性风险边界

1. **`filesystem_state_may_be_partial` 精确划分（`RLXBootstrapPreparationError.m:29-30`）**
   - 仅当 `phase` 为 `detect_active_jailbreak` 或 `enable_developer_mode` 时标记为 `NO`；其余所有阶段一律标记为 `YES`。注意即便在扫描期拒绝（`reject_bootstrap_app_jbroot` / `reject_multiple_jbroots`），由于此前已经执行过 `removeIncompatibleFilesystemResidue:` 且扫描循环中可能已删除过其他残缺目录，因此保守地标记为 `YES` 符合实际磁盘状态。
2. **`kernel_state_may_be_dirty` 与任务队列收尾交互（`RLXEngineTaskQueue.m:104-169`）**
   - 本阶段所有错误均写入 `kernel_state_may_be_dirty=YES`。任务队列在阶段失败退出后调用 `[context finalizeKernelAccessReturningStatus:&status]` 回收内核访问状态；但队列明确仅对 `RLXEngineErrorCodeKernelAccessUnavailable` 与 `RLXEngineErrorCodePrivilegeEscalationFailed` 覆写 `kernel_state_may_be_dirty=NO`，对 `RLXEngineErrorCodeBootstrapPreparationFailed` **完整保留 `YES`**（因 Developer Mode 等内核/TXM 状态可能已被改写），并在收尾成功时追加 `phase=kernel_access_finalize` 与 `cleanup_status=0`。
3. **无原地事务回滚，依赖“下次启动自动回收”或“Remove Jailbreak”**
   - **首次安装中断（可完全自愈）**：由于 `/.installed_relaxin` 要到 Stage 11 末尾才写入，无论在 Stage 06 的解包、配链、BaseBin 安装，还是 Stage 07–10 中途失败，磁盘上留下的主/副目录均不含提交标记。用户重启重试后，Stage 06 的扫描器会自动识别并调用 `JBRemoveJailbreakRoot` 将半成品彻底清除，随后重新执行干净安装。
   - **重随机化中断（需要 Remove Jailbreak）**：在 `rerandomizeRoot:` 中，若主目录已经 `moveItemAtPath:` 改名为新 `newBrand`，但紧接着副目录移动（`rerandomize_secondary_jbroot`）失败，此时磁盘会出现**主/副目录 brand 失配**——主目录仍带有 `.installed_relaxin`，但对应新 `brand` 的副目录并不存在。下一次运行时扫描器会找到新主目录，并在进入 `rerandomizeRoot:` 时于 `rlx_validate_directory_at_path(previousSecondary)` 失败并上报 `validate_existing_jbroot_topology`（`ENOENT`）。正因如此，`RLXBootstrapPreparationError.m:47-50` 专门为 `validate_existing_jbroot_topology` 返回定向恢复提示：“Use Remove Jailbreak to delete the existing bootstrap, then install it again with this version of Relaxin.”（触发 Removal 分支 `RLXBootstrapRemover`，分别扫描主、副两个父容器独立清除所有合法 `.jbroot-*` 目录，解除失配死锁）。
4. **未检查返回值的非致命路径**
   - 除显式日志降级的 `JBSetNonDefaultSystemAppsVisible(true)` 与遗留路径清理外，源码中还有几处落盘操作未检查错误码：`patchBaseBinDaemonPlistsAtRoot:` 写回 plist、删除 `basebin.tc`、写入 `basebin/.AppIdentifier`、写入 `basebin/.safe_mode` 以及 `setBasebinDependency(_tweakInjectionEnabled)`。其中若 `.safe_mode` 写入失败或 `setBasebinDependency(false)` 失败，会导致用户在关闭插件开关时未能彻底阻断插件加载；若 `LaunchDaemons/*.plist` 的 `@JBROOT@` 替换静默跳过，则会导致后续 `jbctl startup` 或 `idownloadd` 启动路径失效。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

结合 `iphone-cli` 仓库中的真实 VM 固件补丁与 Guest 端代码，可以对 RelaxinBase Stage 06 在 iOS VM 环境下运行的实际前置条件、交互边界与潜在冲突做出精确验证与对照。

### 5.1 APFS 卷挂载模型与写权限条件（对照 `KernelFileSystemPatches.swift`）

在 `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelFileSystemPatches.swift` 中，针对 VM 文件系统的 3 个内核补丁全部归属 `group: .regular`（而非基础启动所需的 `.minimal`）：
- `kernel.apfs_root_live_volume`（`KernelFileSystemPatches.swift:12-22`）：仅作用于 iOS 15–17.3（17.4 起内核不再从还原快照挂载 `/`），将 `apfs_vfsop_mount` 读取的根快照 XID 置 0 以挂载 live 系统卷；
- `kernel.apfs_root_writable`（`KernelFileSystemPatches.swift:23-30`）：NOP 掉 APFS 检查 `MNT_ROOTFS` 拒绝只读转读写的分支；
- `kernel.mount_root_writable`（`KernelFileSystemPatches.swift:31-38`）：绕过 `__mac_mount` 对非只读更新挂载 `/` 的 `EPERM` 拦截。

**与 RelaxinBase Stage 06 的实证对照**：
- 上述 3 个补丁解决的均为 **APFS 系统卷 (`/`)** 的 `mount -uw /` 写权限问题；
- 反观 RelaxinBase Stage 06 的全部文件系统操作——主根目录 `/var/containers/Bundle/Application/.jbroot-*`、副根目录 `/var/mobile/Containers/Shared/AppGroup/.jbroot-*`、SpringBoard 偏好 `/var/mobile/Library/Preferences/com.apple.springboard.plist` 以及 `/var/jb` 清理——**全部位于 APFS 数据卷 (`/private/var`) 之上**，对系统卷 `/` 零写入。
- **已验证结论**：即使 VM 使用 `minimal` preset（即未打 `KernelFileSystemPatches`，系统卷 `/` 维持原厂只读密封，与真实无补丁设备一致），只要 Stage 05 完成了 root 提权与去沙盒，Stage 06 在 VM 数据卷上的全部目录创建、跨容器移动、符号链接建立、`chmod`/`chown` 及 `lchflags`/`acl_set_file` 清理均可原生通行，**不依赖系统卷可写补丁**。

### 5.2 Developer Mode 在 VM 中的双轨机制对照

对照 `iphone-cli` 中与 Developer Mode 相关的三份源码：
- `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelTaskPatches.swift:10-18`（`kernel.developer_mode_on`，`group: .regular`，iOS 16–17）与 `iphone-cli/Sources/IPhoneHostFirmware/Patches/TXMDebugPatches.swift:8-15`（`txm.developer_mode_on`，`group: .regular`，iOS 18+）分别在内核 AMFI 与 TXM 策略层静态强制开启 Developer Mode（注释明确指出：“From 18 on a TXM decides and does not listen to the kernel”）；
- `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+DeveloperMode.swift:10-53` 则在未静态启用时，通过 `icli_amfi_developer_mode_json(arm:)` 向 `amfid` 发起 arm 请求，且明确需要重启由用户在系统弹窗确认（`restart_required: !mode.enabled`）。

**与 RelaxinBase Stage 06 的实证对照**：
- 在 `minimal` preset（带 VM KRW，模拟真实未越狱固件）下，AMFI 与 TXM 均未被打上 `.regular` 强制开启补丁，因此 Stage 06 调用 `[kernelAccess enableDeveloperMode]` **同时置位内核 `developer_mode_enabled` 指向的存储与 TXM `txm_developer_mode_storage`** 是完全必要的——这与 `TXMDebugPatches.swift` 注释中“iOS 18+ TXM 独立决策、不听内核”的实证事实完全一致，实现了在纯净 VM 中免重启即时开启 Developer Mode。
- 若在 `regular` preset 的 VM 中执行 Stage 06，内核与 TXM 已静态允许 Developer Mode，Stage 06 的双写操作依然会通过 XPF 符号写入合法存储字节并回读验证通过（无冲突，属于幂等置 1）。

### 5.3 RelaxinBase Stage 06 与 `iphone-cli` 自管理 RootHide Bootstrap 的架构对照

`iphone-cli` 自身通过宿主机 `PhoneBootstrap.swift` 与 Guest 守护进程 `GuestAPI+Bootstrap.swift`、`GuestAPI+RootHide.swift`、`GuestBootstrap.swift` 实现了一套面向 `regular` preset VM 的 RootHide/Rootless 包环境管理器。二者采用同源工具链（Irisin + `icli`）但在架构设计上形成鲜明对照：

| 对比维度 | RelaxinBase Stage 06（`RLXBootstrapPreparer`） | `iphone-cli` RootHide Bootstrap（`GuestAPI+Bootstrap.swift` + `GuestAPI+RootHide.swift`） |
| --- | --- | --- |
| 运行前提 | 无固件签名/文件系统补丁的纯净环境（`minimal` + VM KRW），依赖运行时提权与 Stage 07 trust cache | 严格限定 `preset == .regular`（`GuestAPI+Bootstrap.swift:20` 检查 `/usr/lib/iphone-cli-injection.dylib` 存在性，依赖内核/TXM 代码签名放行） |
| 目录布局与 Brand 策略 | **双根目录**（`Bundle/Application/.jbroot-<rand>` + `Shared/AppGroup/.jbroot-<rand>`）；每次安装/重越狱生成全新 64 位 XOR 校验随机 `brand` | **单根目录**固定路径 `/private/var/containers/Bundle/Application/.jbroot-000114514191980C`（`GuestBootstrap.swift:22`，高 7 字节异或 `0x00^0x01^0x14^0x51^0x41^0x91^0x98 == 0x0C` 满足校验和），内部直接建 `var/` 与 `var/mobile/` |
| 零 Shell / 零 dpkg 引导方式 | Stage 06 铺设仅含 `roothide` 包记录的 `root.tar` 与内嵌 `basebin/icli` 的 `basebin.tar`；Stage 11 由 `basebin/icli pkg install` 离线安装 `irisin.deb` 并写入 `firmware` 虚拟包 | 宿主机 `PhoneBootstrap.swift` 上传（或 Guest 下载）`wiki.qaq.irisin` `.deb`，直接由 `IcliKit`（`installDebFile`）零 shell 解包并写入 `firmware` 虚拟包（`GuestAPI+Bootstrap.swift:175-225`），再调用 `irisin-cli install -y --bootstrap-install` 安装基础包 |
| `.jbroot` 相对符号链接维护 | 构建期由 `build-root-archive.py` 预生成根目录与 7 个子目录（含 `var/lib`）的 `.jbroot` 相对链接；运行期不常驻监听 | `GuestAPI+RootHide.swift:20-58` 预建 `firstFolders`（7 个目录，含 `usr/lib/pam`）后，通过 `DispatchSourceFileSystemObject` 监听 `Library/dpkg` 目录写入事件（1 秒防抖），触发 `GuestBootstrap.linkPrograms` 动态扫描全部 Mach-O 目录补建 `.jbroot` 链接 |
| `/tmp` 权限处理 | `root.tar` 带 `tmp` (`01777`)，Stage 06 迁移至 `<secondary>/var/tmp` 并建 `tmp -> var/tmp` 链接，同时 `lstat` 强校验 `01777` | `GuestAPI+RootHide.swift:72-78` 在每次 `completePackages` 扫描时显式 `chmod(root + "/tmp", 0o1777)`，对抗 `base` 包覆盖 `/tmp` 权限 |
| 数据保护类（File Protection） | 使用 POSIX `mkdir(0755)` 创建主/副根目录，继承父容器默认数据保护属性 | `GuestAPI+Bootstrap.swift:180-183` 创建根目录时显式指定 `.protectionKey: FileProtectionType.none`，注释指出确保首次解锁（First Unlock）前可访问且不继承父目录 group |
| 安装失败清理 | 依赖 `.installed_relaxin` 提交标记缺失，在下一次运行 Stage 06 扫描时由 `JBRemoveJailbreakRoot` 自动清除 | 在 `installBootstrap` 的 `catch` 块中同步调用 `removeBootstrap(layout)` 原地回滚（`GuestAPI+Bootstrap.swift:222-225`） |
| 账户数据库（`pwd.db`） | `prep_bootstrap.sh` 落盘后等待用户在 Irisin 中安装依赖包，于后续 Stage 11 中由 `dash` 延迟触发 `pwd_mkdb` 与密码设定 | `GuestAPI+Bootstrap.swift:318-328` 在 `bootstrap.packages` 完成后立即调用 `<root>/usr/sbin/pwd_mkdb -p /etc/master.passwd` 生成 `/etc/pwd.db`（保障 `openssh-server` 能解析 `root`） |

### 5.4 VM 环境下已验证与待验证边界

1. **已确认的跨工具共存冲突（高危边界）**
   - **与 `iphone-cli` RootHide bootstrap 互斥**：`iphone-cli` 创建的固定目录 `.jbroot-000114514191980C` 在名称格式与 XOR 校验和（`0x0C`）上**完全符合** `RLXBootstrapRootScanner -rootName:containsBrand:` 的判定标准，且其内部既没有 `.installed_relaxin` 也没有 `.bootstrapped`/`.thebootstrapped`。因此，若在已通过 `iphone-cli guest bootstrap` 安装过 RootHide 环境的 VM 中运行 RelaxinBase Stage 06，**扫描器会直接将其判定为“未提交的残缺 Relaxin 根目录”并调用 `JBRemoveJailbreakRoot` 彻底删除**！
   - **与 `iphone-cli` Rootless bootstrap 互斥**：`iphone-cli` 的 Rootless 环境位于 `/var/jb`（`GuestBootstrap.Layout.rootless.root`），Stage 06 的 `removeIncompatibleFilesystemResidue:` 会直接将其整目录移除。
   - **工程准则**：测试 RelaxinBase 的 VM 实例必须保持干净的数据卷（不要执行 `vm create --bootstrap` 或 `guest bootstrap`），且优先使用 `minimal` preset + `--krw`。
2. **与 `iphone-cli` `regular` preset 的 `isOtherJailbreakActive` 交互**
   - `isOtherJailbreakActive(true)` 检测的 6 项指标（`jbserver` XPC、`/usr/lib` 独立挂载点、`/dev/md0`、PID 1 非 `/sbin/launchd`、`com.opa334.jailbreakd`、`/usr/lib/systemhook-*`）均不会命中 `iphone-cli` `regular` preset 注入的 `/usr/lib/iphone-cli-injection.dylib`。这意味着在 `regular` preset 下运行 RelaxinBase 不会在 Stage 06 第 2 步被拦截，但两套注入机制会在 Stage 08–10 产生未定义叠加行为，故仍应严格在非 `regular`（`minimal` + VM KRW）环境下验收 Stage 06 及后续链路。
3. **待实机/VM 专项回归验证边界**
   - **首次解锁前（Before First Unlock）的数据保护类继承**：`iphone-cli` 特意为 `.jbroot-*` 显式设置了 `FileProtectionType.none`；RelaxinBase 仅使用 POSIX `mkdir` 继承父容器属性，在 VM 锁屏重启且尚未解锁前，`launchd` 加载 `basebin/LaunchDaemons` 下的 `startup` / `idownloadd` 是否完全不受 Data Protection 类阻塞，应在带密码锁屏的 VM 镜像上做专项验证。
   - **iOS 17.4+ 至 26/27 的 `SBShowNonDefaultSystemApps` 同步**：`util.m:209-222` 注释明确说明 `iOS 17.4` 仅是保守安全边界、精确过渡版本未知；在最新 iOS VM 镜像上执行 Stage 06 后需实测 `com.apple.springboard.plist` 写入与 `cfprefsd` 同步日志，确认不会在用户空间重启前被 `cfprefsd` 冲刷覆盖。
   - **重随机化半失败路径（`rerandomize_secondary_jbroot`）**：当前代码对主/副目录两次 `moveItemAtPath:` 未做逆向补偿回滚，依赖下次进入 `validate_existing_jbroot_topology` 提示走 Remove Jailbreak；若未来需要提升抗断电/空间不足鲁棒性，可在副目录迁移失败时尝试将主目录迁回原路径。

---

## 6. 核心源码索引

### 6.1 RelaxinBase 仓库索引

| 仓库相对路径 | 行号范围 | 核心符号 / 职责说明 |
| --- | --- | --- |
| `RelaxinEngine/Engine/RLXEngineTaskUpdate.h` | `18-33` | `RLXEngineStage` 枚举定义（含 `RLXEngineStageBootstrapPreparation`） |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | `44-114` | 权威执行顺序表 `kStageTable`，注册 Stage 06 归属 `RLXEngineStageBranchJailbreak` 并绑定 `RLXBootstrapPreparationTask` |
| `RelaxinEngine/Engine/RLXEngine.h` | `37-52` | `RLXEngineErrorCodeBootstrapPreparationFailed` 错误码与 Manifest 键定义 |
| `RelaxinEngine/Engine/RLXEngineTask.m` | `12-56` | 将 `RLXEngineStageBootstrapPreparation` 映射为任务名 `"bootstrap preparation"` |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | `104-169` | `errorByFinalizingKernelAccessForContext:error:`；任务失败后的内核访问收尾与 `kernel_state_may_be_dirty` 保留策略 |
| `RelaxinEngine/Stages/Bootstrap/RLXBootstrapPreparationTask.h/.m` | `1-36` | Stage 06 Task 封装：解析 `tweakInjectionEnabled` 并驱动 `RLXBootstrapPreparer -prepare` |
| `RelaxinEngine/Bootstrap/RLXBootstrapPreparer.h/.m` | `1-537` | 阶段主编排器：`prepare`（96–211）、`installBootstrapWithBrand:error:`（213–260）、`rerandomizeRoot:brand:error:`（262–348）、`configureBootstrapAtRoot:brand:detail:underlying:`（350–427）、`validateMetadataAtRoot:expectations:count:detail:`（429–489）、`removeIncompatibleFilesystemResidue:underlying:`（491–535） |
| `RelaxinEngine/Bootstrap/RLXBootstrapRootScanner.h/.m` | `1-139` | `.jbroot-<brand>` XOR 校验和生成/解析、`scanJailbreakRootsWithInstalledRoot:error:` 冲突拒绝与残缺根回收 |
| `RelaxinEngine/Bootstrap/RLXBootstrapRootPublisher.h/.m` | `1-64` | `publishJailbreakRoot:brand:detail:` 更新 `gSystemInfo.jailbreakInfo`；符号链接创建/替换/条件删除工具 |
| `RelaxinEngine/Bootstrap/RLXBaseBinInstaller.h/.m` | `1-104` | `installBaseBinAtRoot:detail:underlying:` 解包 `basebin.tar`、删 `basebin.tc`、写 `.AppIdentifier`；`patchBaseBinDaemonPlistsAtRoot:` 替换 `@JBROOT@` |
| `RelaxinEngine/Bootstrap/RLXBootstrapPreparationError.h/.m` | `1-57` | `rlx_status_for_error` 与 `rlx_bootstrap_preparation_error`：统一诊断构造、`filesystem_state_may_be_partial` 判别及定向恢复建议 |
| `RelaxinEngine/Bootstrap/RLXDebianVersion.h/.c` | `1-221` | `rlx_compare_debian_versions`：dpkg 语义版本比较器（由 Stage 11 `RLXBootstrapFinalizer` 消费） |
| `RelaxinEngine/Bootstrap/RLXBootstrapFinalizer.m` | `131-180`, `227-269`, `412-437` | 下游消费端：写入 `/.installed_relaxin` 提交标记、通过 `basebin/icli` 离线装包、条件执行 `prep_bootstrap.sh` 与调用 `rlx_compare_debian_versions` |
| `RelaxinEngine/Bootstrap/RLXBootstrapRemover.m` | `348-457` | Removal 分支双容器清理实现（对应 `validate_existing_jbroot_topology` 恢复建议） |
| `RelaxinEngine/KernelAccess/PostExploitation/RLXKernelAccess+DeveloperMode.h/.m` | `1-65` | 无 kcall 开启内核与 SPTM/TXM Developer Mode 并执行写后回读校验 |
| `RelaxinEngine/Stages/Bootstrap/RLXBaseBinTrustTask.m` | `46-109` | Stage 07 消费端：校验 `gSystemInfo.jailbreakInfo` 与 `<root>/basebin` 后触发 CDHash 随机化与 trust cache 发布 |
| `RelaxinEngine/Engine/RLXCommand.m` | `100-112` | `rlx_run_icli`：通过 `JBROOT_PATH("/basebin/icli")` 零 shell 执行包管理与服务管理命令 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot.h/.c` | `1-44` / `1-5` | `get_jbroot()`、`JBROOT_PATH` 与 `ROOTFS_PATH` 重载路径转换宏 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/jbroot_removal.h/.m` | `1-219` | `JBRemoveJailbreakRoot`：路径白名单校验与 `fts` 全树清除 flags/ACL/权限的自适应删除 |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/carboncopy.h/.m` | `1-104` | `carbon_copy`：保留可写属性的递归拷贝工具（`libjailbreak` 通用组件，Stage 06 未直接调用） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/common.m` | `360-527`, `676-682` | `randomize_and_publish_basebin_trustcache`、`isOtherJailbreakActive` 与 `setBasebinDependency` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/util.m` | `42-226` | `JBFixMobilePermissions` 与 `JBSetNonDefaultSystemAppsVisible`（含 iOS 17.4+ 原子写 plist + `cfprefsd` 降权同步） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/util.c` | `2062-2122` | `libarchive_unarchive`（还原时间、权限、ACL、fflags 与属主） |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/info.h` & `info_fields.h` | `1-135` / `65-96` | `gSystemInfo.jailbreakInfo`、`system_info_uses_sptm()`、`ksymbol_txm()`、`developer_mode_enabled` 与 `txm_developer_mode_storage` |
| `Vendor/Dopamine/BaseBin/XPF/src/common.c` & `txm.c` | `1188-1284` / `78-132` | XPF 定位内核 `developer_mode_enabled` 指针槽与 TXM `txm_developer_mode_storage` 字节地址 |
| `Vendor/Dopamine/BaseBin/systemhook/src/main.c` & `relaxin_executable_path.h` | `903-906` / `45-86` | 运行时消费 `basebin/.safe_mode` 与 `basebin/.AppIdentifier` |
| `Vendor/Dopamine/BaseBin/libjailbreak/src/roothider/blacklist.m` | `60-72` | 运行时读取 `basebin/.AppIdentifier` 加入内建白名单 |
| `Vendor/Dopamine/BaseBin/Makefile` & `LaunchDaemons/*.plist` | `140-210` | `basebin.tar`、`basebin.tc` 构建及 `@JBROOT@` 模板 plist |
| `DevKit/Helpers/build-root-archive.py` | `1-135` | 极简 `root.tar` 打包脚本（目录骨架、`roothide.deb`、单包 `dpkg/status`、内部 `.jbroot` 相对链） |
| `DevKit/Helpers/check-bootstrap.py` | `1-157` | `root.tar` 构建期完整性、权限、无 setuid、单包数据库与 Mach-O 签名/依赖校验 |
| `DevKit/Helpers/build-basebin-resources.sh` & `stage-app-resources.sh` | `515-565`, `730-785` / `1-19` | `icli.deb` 拆包并入 `basebin.tar`、28 项成员校验及 App 资源拷贝流程 |
| `DevKit/Bootstrap/resources.txt` & `Root/prep_bootstrap.sh` | `1-8` / `1-33` | 外部资源清单（`roothide.deb`、`icli.deb`、`irisin.deb`、`trustcache`）与延迟账户配置脚本 |

### 6.2 `iphone-cli` 参考仓库实证索引

| 仓库相对路径 | 行号范围 | 实证要点说明 |
| --- | --- | --- |
| `iphone-cli/Sources/IPhoneHostGuest/PhoneBootstrap.swift` | `1-212` | 宿主机侧 `bootstrap` 编排：推送或通知下载 Irisin `.deb`、轮询进度、`bootstrap.install` / `bootstrap.packages` / `bootstrap.uninstall` 流程 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Bootstrap.swift` | `1-382` | Guest 端 `regular` preset 校验、单根 `.jbroot` 创建（含 `FileProtectionType.none`）、`writeFirmware`、`IcliKit` 零 shell 安装 Irisin、失败即时回滚与 `pwd_mkdb` 建账 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+RootHide.swift` | `1-80` | `startPasses` 监听 `Library/dpkg` 写入动态维护 `.jbroot` 相对符号链接与周期性修正 `/tmp` 为 `01777` |
| `iphone-cli/Guest/Sources/IPhoneGuestProtocol/GuestBootstrap.swift` | `1-241` | 固定合法校验和路径 `.jbroot-000114514191980C`、`firstFolders` 与 `linkPrograms` Mach-O 目录发现算法 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+DeveloperMode.swift` | `1-54` | 用户态通过 `amfid` 触发 Developer Mode（需重启），与 Stage 06 免重启内核/TXM 直写形成对照 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelFileSystemPatches.swift` | `1-168` | `.regular` 组 3 项 APFS 系统卷 `/` 可写补丁，实证数据卷 `/private/var` 不依赖系统卷补丁 |
| `iphone-cli/Sources/IPhoneHostFirmware/Patches/KernelTaskPatches.swift` & `TXMDebugPatches.swift` | `1-50` / `1-85` | `.regular` 组 `kernel.developer_mode_on`（iOS 16–17）与 `txm.developer_mode_on`（iOS 18+）实证对照 |
