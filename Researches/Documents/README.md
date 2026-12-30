# RelaxinBase 引擎阶段（Stage）架构分析文档

[返回 Researches 总索引](../README.md) · [项目总览](../../README.md)

本目录系统梳理了 **RelaxinBase** 在 Apple silicon iOS 虚拟机（VM）中构建与维护 RootHide 越狱运行环境的完整流水线。全套文档基于当前仓库源码（`Relaxin/`、`RelaxinEngine/`、`RelaxinPostJailbreak/`、`Vendor/Dopamine/BaseBin/`、`DevKit/`）逐阶段拆解，并结合 `iphone-cli` 虚拟机源码补充了 VM 运行条件、Direct Boot、固件补丁、PPL / SPTM / TXM 与 Guest 环境的实证对照。

> **设计前提说明**：RelaxinBase 面向开发者自有 iOS 虚拟机，**不包含任何内核漏洞利用或 PAC 绕过**。底层物理内存读写与内核基础启动参数（`phyrw` / `krw`）由 VM 宿主机直接提供（例如 `iphone-cli` 的 `--enable-feature phyrw`），因此本套文档跳过底层 `phyrw`/`krw` 获取细节，聚焦在获得内存访问能力之上，各 Stage 如何完成内核信息解析、身份切换、极简 RootHide 引导、无 `kcall` 信任缓存发布、PID 1 交接、`jailbreakd` / `SystemHook` 激活、最终化以及跨 Userspace Reboot 维持运行态。

---

## 1. 引擎总体架构与两分支调度

引擎由 Swift 应用层（`Relaxin/Backend/EngineSession/EngineSession.swift`）通过 `RLXEngine` 驱动，核心编排位于 `RelaxinEngine/Engine/`：

- **`RLXEngine`（`RLXEngine.h/.m`）**：接收不可变 `manifest` 快照与 `RLXRuntimeEnvironment`（资源包、Documents、Caches、tmp 路径），创建本次运行专属的 `RLXEngineRunContext`，向 `RLXEngineStageRegistry` 索取有序任务列表并投递到 `RLXEngineTaskQueue`。
- **`RLXEngineStageRegistry`（`RLXEngineStageRegistry.m`）**：以静态表 `kStageTable[]` 作为全仓**唯一执行顺序事实源**（明确区别于 `RLXEngineStage` 枚举声明顺序），依据 `manifest[RLXEngineManifestRemoveJailbreakEnabledKey].boolValue` 切换两条执行分支：
  - **Jailbreak 主线分支（`RLXEngineStageBranchJailbreak`，共 12 步）**：Stage 01–05 → Stage 06–12。
  - **Removal 移除分支（`RLXEngineStageBranchRemoval`，共 6 步）**：Stage 01–05 → Stage 13（`RLXBootstrapRemovalTask`）。
- **`RLXEngineTaskQueue`（`RLXEngineTaskQueue.m`）**：使用单串行 GCD 队列（`com.aapl.relaxin.engine.tasks`，启用 `DISPATCH_QUEUE_SERIAL_WITH_AUTORELEASE_POOL`）按序执行每个 `RLXEngineTask -execute`：
  - 每步前后向主线程发布 `RLXEngineTaskUpdate`（`Running` / `Succeeded` / `Failed`）；
  - 任一 Stage 返回非 `nil` 的 `NSError` 即刻短路中断循环；
  - 循环结束后（无论成败）必然执行 `errorByFinalizingKernelAccessForContext:error:` 兜底回收 `context.kernelAccess`（若 Stage 12 已提前释放并 `discardKernelAccess`，则跳过；若遇到 `EALREADY`，保留原错误；若释放失败，则附加 `phase=kernel_access_finalize` 与 `kernel_state_may_be_dirty=true`）。
- **App 层保活与自动运行（`EngineSession.swift` / `AutorunConfiguration.swift`）**：启动前同时申请 `IdleTimerLease` 防锁屏与 `UIBackgroundTaskIdentifier`（`com.aapl.relaxin.engine`）防后台挂起；支持经 `autorun.json` 倒计时无人值守触发。

```mermaid
flowchart TD
    App["Relaxin App (EngineSession.swift + JailbreakConfiguration)"] --> Manifest["构造 Manifest 快照 (12 个 RLXEngineManifestKey)"]
    Manifest --> Engine["RLXEngine -runWithManifest:updateHandler:completion:"]
    Engine --> Registry["RLXEngineStageRegistry (依据 removeJailbreakEnabled 分流)"]

    subgraph Shared["公共前置与内核阶段 (Stage 01 - 05)"]
        S01["01 TargetConfirmation"] --> S02["02 KernelCacheAcquisition"]
        S02 --> S03["03 KernelCacheLayoutAnalysis"]
        S03 --> S04["04 KernelAccessAcquisition"]
        S04 --> S05["05 PrivilegeEscalation"]
    end

    Registry --> S01
    S05 --> Branch{"removeJailbreakEnabled?"}

    subgraph JB["Jailbreak 主线分支 (Stage 06 - 12)"]
        S06["06 BootstrapPreparation"] --> S07["07 BaseBinTrust"]
        S07 --> S08["08 LaunchdHandoff"]
        S08 --> S09["09 JailbreakdCheckin"]
        S09 --> S10["10 SystemHookActivation"]
        S10 --> S11["11 BootstrapFinalization"]
        S11 --> S12["12 UserspaceReboot"]
    end

    subgraph RM["Removal 移除分支 (Stage 13)"]
        S13["13 BootstrapRemoval"]
    end

    Branch -- "false (12 步)" --> S06
    Branch -- "true (6 步)" --> S13
    S12 --> Finalize["RLXEngineTaskQueue 收尾 (Stage 12 已提前释放 kernelAccess)"]
    S13 --> Finalize2["RLXEngineTaskQueue 收尾 (finalizeKernelAccessReturningStatus)"]
```

---

## 2. 阶段文档导航（按 `kStageTable` 执行顺序）

| 序号 | Stage 枚举 | Task 类 | 分支 | 错误码 | 文档 | 状态 |
| --- | --- | --- | --- | --- | --- | --- |
| 01 | `RLXEngineStageTargetConfirmation` | `RLXTargetConfirmationTask` | Both | `RLXEngineErrorCodeInvalidTarget` (2) | [01-target-confirmation.md](01-target-confirmation.md) | 已完成 |
| 02 | `RLXEngineStageKernelCacheAcquisition` | `RLXKernelCacheAcquisitionTask` | Both | `RLXEngineErrorCodeKernelcacheUnavailable` (3) | [02-kernelcache-acquisition.md](02-kernelcache-acquisition.md) | 已完成 |
| 03 | `RLXEngineStageKernelCacheLayoutAnalysis` | `RLXKernelCacheLayoutAnalysisTask` | Both | `RLXEngineErrorCodeKernelcacheUnavailable` (3) | [03-kernelcache-layout-analysis.md](03-kernelcache-layout-analysis.md) | 已完成 |
| 04 | `RLXEngineStageKernelAccessAcquisition` | `RLXKernelAccessAcquisitionTask` | Both | `RLXEngineErrorCodeKernelAccessUnavailable` (4) | [04-kernel-access-acquisition.md](04-kernel-access-acquisition.md) | 已完成 |
| 05 | `RLXEngineStagePrivilegeEscalation` | `RLXPrivilegeEscalationTask` | Both | `RLXEngineErrorCodePrivilegeEscalationFailed` (5) | [05-privilege-escalation.md](05-privilege-escalation.md) | 已完成 |
| 06 | `RLXEngineStageBootstrapPreparation` | `RLXBootstrapPreparationTask` | Jailbreak | `RLXEngineErrorCodeBootstrapPreparationFailed` (7) | [06-bootstrap-preparation.md](06-bootstrap-preparation.md) | 已完成 |
| 07 | `RLXEngineStageBaseBinTrust` | `RLXBaseBinTrustTask` | Jailbreak | `RLXEngineErrorCodeBaseBinTrustFailed` (8) | [07-basebin-trust.md](07-basebin-trust.md) | 已完成 |
| 08 | `RLXEngineStageLaunchdHandoff` | `RLXLaunchdHandoffTask` | Jailbreak | `RLXEngineErrorCodeLaunchdHandoffFailed` (9) | [08-launchd-handoff.md](08-launchd-handoff.md) | 已完成 |
| 09 | `RLXEngineStageJailbreakdCheckin` | `RLXJailbreakdCheckinTask` | Jailbreak | `RLXEngineErrorCodeJailbreakdCheckinFailed` (10) | [09-jailbreakd-checkin.md](09-jailbreakd-checkin.md) | 已完成 |
| 10 | `RLXEngineStageSystemHookActivation` | `RLXSystemHookActivationTask` | Jailbreak | `RLXEngineErrorCodeSystemHookActivationFailed` (11) | [10-systemhook-activation.md](10-systemhook-activation.md) | 已完成 |
| 11 | `RLXEngineStageBootstrapFinalization` | `RLXBootstrapFinalizationTask` | Jailbreak | `RLXEngineErrorCodeBootstrapFinalizationFailed` (12) | [11-bootstrap-finalization.md](11-bootstrap-finalization.md) | 已完成 |
| 12 | `RLXEngineStageUserspaceReboot` | `RLXUserspaceRebootTask` | Jailbreak | `RLXEngineErrorCodeUserspaceRebootFailed` (13) | [12-userspace-reboot.md](12-userspace-reboot.md) | 已完成 |
| 13 | `RLXEngineStageBootstrapRemoval` | `RLXBootstrapRemovalTask` | Removal | `RLXEngineErrorCodeBootstrapRemovalFailed` (14) | [13-bootstrap-removal.md](13-bootstrap-removal.md) | 已完成 |

---

## 3. 跨阶段共享状态与 Manifest 契约

### 3.1 `RLXEngineRunContext` 数据流

| 属性 | 写入阶段 | 消费阶段 | 语义说明 |
| --- | --- | --- | --- |
| `manifest` | `RLXEngine` 初始化 | Stage 01, 06, 08, 10, 11, 12, 13 | 不可变运行配置快照 |
| `runtimeEnvironment` | `RLXEngine` 初始化 | Stage 02, 04, 06, 11, 12, 13 | Bundle、Documents、Caches 与 tmp 目录 |
| `confirmedTarget` | Stage 01 | Stage 02, 03 | 经实时 `sysctl` 核验后的 4 项设备/系统标识 |
| `kernelcachePath` | Stage 02 | Stage 03, 04 | 本地或拉取到的 kernelcache 路径（与 `kernelOffsetProfile` 互斥） |
| `kernelOffsetProfile` | Stage 02 | Stage 03, 04 | 预计算偏移表档案（当前为 stub，默认恒走 `kernelcachePath`） |
| `kernelAccess` | Stage 04 | Stage 05–13, `RLXEngineTaskQueue` | 只读建立的内核访问句柄；Stage 12 提前释放并置空，其他路径由队尾收尾 |

### 3.2 `RLXEngineManifestKey` 全量键表

| 常量（`RLXEngine.h/.m`） | 字符串键 | 主要消费阶段 |
| --- | --- | --- |
| `RLXEngineManifestTargetDeviceIdentifierKey` | `targetDeviceIdentifier` | Stage 01, 02 |
| `RLXEngineManifestTargetCPUFamilyKey` | `targetCPUFamily` | Stage 01, 02 |
| `RLXEngineManifestTargetOSVersionKey` | `targetOSVersion` | Stage 01 |
| `RLXEngineManifestTargetOSBuildKey` | `targetOSBuild` | Stage 01, 02 |
| `RLXEngineManifestTweakInjectionEnabledKey` | `tweakInjectionEnabled` | Stage 08, 10 |
| `RLXEngineManifestAppJITEnabledKey` | `appJITEnabled` | Stage 08, 10 |
| `RLXEngineManifestIDownloadEnabledKey` | `idownloadEnabled` | Stage 11 |
| `RLXEngineManifestJetsamMultiplierKey` | `jetsamMultiplier` | Stage 08, 10 |
| `RLXEngineManifestRemoveJailbreakEnabledKey` | `removeJailbreakEnabled` | `RLXEngineStageRegistry`（分流） |
| `RLXEngineManifestSkipInitialPromptsKey` | `skipInitialPrompts` | Stage 11（`autorun.json` 无人值守） |
| `RLXEngineManifestDefaultPasswordKey` | `defaultPassword` | Stage 11（首次初始化 `mobile` 密码） |
| `RLXEngineManifestBootLogoDarkAppearanceKey` | `bootLogoDarkAppearance` | Stage 12（Userspace Reboot Boot Logo 外观） |

---

## 4. `iphone-cli` 虚拟机实证要点总览

各阶段文档的第 5 章均结合 `iphone-cli` 源码做了第一手对照，以下为跨阶段最关键的 VM 环境实证结论与已知边界：

1. **支持硬件与页表保护代际**：`iphone-cli` 覆盖 `d16ap`（`iPhone14,4` / A15，PPL 与 iOS 17+ SPTM/TXM）、`n104ap`（`iPhone12,1` / A13，PPL 与 iOS 27+ SPTM/TXM）和 `j417ap`（`iPad8,9` / A12Z，PPL），与 RelaxinBase 的 arm64e PPL + SPTM/TXM 双路径完全对齐。
2. **KernelCache 来源与加密边界**：`iphone-cli/Platforms/FirmwareReleases.json` 中 98.4%（253/257）为带 KBAG 加密的 IPSW，而 `XPF` 的 `kdecompress()` 无法解密 KBAG；依赖 `iphone-cli` Direct Boot 写入的 `/chosen/boot-manifest-hash`（`CC_SHA384(ticket.im4m)`）与还原阶段注入 Preboot 的已解密镜像，Stage 02 可优先走本地系统路径命中；同时需注意 iOS 16+ `--krw` 模式经 `kmutil` 重链接整个 Fileset 会改变内核全局偏移，切勿混用原版 IPSW kernelcache。
3. **RootHide 目录冲突预警**：`iphone-cli` 自带 `.roothide` 引导使用的固定目录 `.jbroot-000114514191980C` 恰好通过 RelaxinBase 的品牌 XOR 校验（`0x00^0x01^0x14^0x51^0x41^0x91^0x98 = 0x0C`）且不含 `/.installed_relaxin`，在同一台 VM 中运行 RelaxinBase Stage 06 或 Stage 13 时会被识别并清理；同时应避免与 `iphone-cli` 自带注入框架混装产生双 `posix_spawn` 钩子冲突。
4. **守护进程共存与 `trimmed` 优势**：`iphone-cli-daemon` 驻留在系统卷 `/usr/local/bin/iphone-cli-daemon`、数据位于 `/private/var/db/iphone-cli-daemon/` 且带 `DISABLE_TWEAKS=1`，与 Stage 06/13 目录操作及 Stage 09 `jailbreakd` 完全隔离；开启 `trimmed` service profile 既保留了全部关键依赖，也能显著降低冷启动 CPU 争抢，提高 Stage 09 在 10 秒窗口内完成 Check-in 的成功率。
5. **Userspace Reboot 与图形显示**：`iphone-cli` 默认注入 `launchd_disable_all_timeouts=1` 与 `wdt=-1`，且 VMM 关机/复位拦截不响应 userspace reboot；重启后 `iphone-cli-daemon` 会由 `launchd` `KeepAlive` 自动拉起并重建监听与虚拟触控通道，虚拟显示管线亦可承接 Boot Logo 的 `IOMobileFramebuffer`/`IOSurface` 渲染。
