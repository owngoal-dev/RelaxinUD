# Stage 01：目标确认（Target Confirmation）

## 阶段定位与元信息

| 属性 | 说明 |
| --- | --- |
| 阶段序号 | Stage 01（Jailbreak 分支第 `[1/12]` 步；Removal 分支第 `[1/6]` 步） |
| 阶段枚举名 | `RLXEngineStageTargetConfirmation`（`RLXEngineTaskUpdate.h` 枚举值 `0`；执行顺位由 `kStageTable[0]` 唯一定义） |
| 阶段显示名 | `"target confirmation"`（`RLXEngineTask.m`） |
| Task 实现类 | `RLXTargetConfirmationTask`（继承自 `RLXEngineTask`） |
| 所属执行分支 | `RLXEngineStageBranchAll`（`RLXEngineStageBranchJailbreak \| RLXEngineStageBranchRemoval`，Jailbreak 与 Removal 双分支共用） |
| 依赖输入 | 1. `RLXEngineRunContext.manifest` 中的 4 个必填目标身份键：`targetDeviceIdentifier`、`targetCPUFamily`、`targetOSVersion`、`targetOSBuild`<br>2. 运行时只读内核接口：`uname(3)`、`sysctlbyname(3)`（`hw.cpufamily`、`kern.osproductversion`、`kern.osversion`）及回退源 `NSProcessInfo.operatingSystemVersion` |
| 产出输出 | 1. 写入 `RLXEngineRunContext.confirmedTarget`（经实时内核复核的四键值 `NSDictionary<RLXEngineManifestKey, NSString *> *` 副本）<br>2. 输出 1 条 `RLX_ENGINE_LOG_INFO` 级别的确认日志 |
| 错误域与错误码 | `RLXEngineErrorDomain`（`"com.aapl.relaxin.engine"`） / `RLXEngineErrorCodeInvalidTarget`（枚举值 `2`，失败报告停止码 `RLX_ENGINE_2`）；App 侧预检错误为 `JailbreakTarget.ConfirmationError` |
| 核心源码文件 | `RelaxinEngine/Stages/Preflight/RLXTargetConfirmationTask.{h,m}`、`RelaxinEngine/Stages/Preflight/RLXSysctl.{h,m}`、`RelaxinEngine/Engine/RLXEngine.{h,m}`、`RelaxinEngine/Engine/RLXEngineRunContext.{h,m}`、`RelaxinEngine/Engine/RLXEngineStageRegistry.m`、`RelaxinEngine/Engine/RLXEngineTaskQueue.m`、`Relaxin/Application/DeviceInfo.swift`、`Relaxin/Backend/JailbreakConfiguration/JailbreakTarget.swift`、`Relaxin/Backend/JailbreakConfiguration/JailbreakConfiguration.swift` |

---

## 1. 阶段职责与设计目标

### 1.1 在双分支流水线中的门禁定位

`RLXEngineStageTargetConfirmation` 是 RelaxinEngine 整个执行管线的第一道门禁，归属于 Preflight 阶段组（Stage 01–03）。在 `RelaxinEngine/Engine/RLXEngineStageRegistry.m` 静态表 `kStageTable` 中，它被注册在首位并标记为 `RLXEngineStageBranchAll`，因此在两条运行分支中均无条件首先执行：

- **Jailbreak 分支**（`removeJailbreakEnabled` 为 `false` 或未设置）：共 12 个阶段，Stage 01 对应位置 `[1/12]`。
- **Removal 分支**（`removeJailbreakEnabled` 为 `true`）：共 6 个阶段（Stage 01–05 + `RLXEngineStageBootstrapRemoval`），Stage 01 对应位置 `[1/6]`。

在上下文数据流中，Stage 01 是 `RLXEngineRunContext.confirmedTarget` 的**唯一生产者**。紧随其后的两个 Preflight 阶段——Stage 02（`RLXKernelCacheAcquisitionTask`）和 Stage 03（`RLXKernelCacheLayoutAnalysisTask`）——在 `execute` 入口处均强制断言 `self.context.confirmedTarget != nil`，否则直接返回 `RLXEngineErrorCodeInvalidAction` 拒绝继续执行。因此，Stage 01 承担了“为整条流水线锁定可信目标身份”的起点职责。

### 1.2 核心语义：运行时身份一致性确认，而非静态白名单拦截

阅读 `RLXTargetConfirmationTask.m` 可以确认一个关键架构事实：**Stage 01 不包含任何机型白名单、CPU 家族白名单、iOS 版本上下限表或支持矩阵校验。**

这一设计与 RelaxinBase 面向虚拟机环境的定位直接一致：

1. **架构与最低系统版本约束前置到编译/加载层**：`Configuration/Base.xcconfig` 明确设定 `SUPPORTED_PLATFORMS = iphoneos`、`TARGETED_DEVICE_FAMILY = 1,2`、`ARCHS = arm64e` 与 `IPHONEOS_DEPLOYMENT_TARGET = 16.0`。任何非 `arm64e` 或低于 iOS 16.0 的环境在系统加载二进制阶段即已被拦截，无需在 Stage 01 维护静态版本表。
2. **内核布局解析与物理内存访问后置到 Stage 02–04**：RelaxinBase 移除了按机型/版本硬编码偏移与漏洞范围的静态表，转而在 Stage 02 获取对应 `kernelcache`（或未来由 `RLXKernelOffsetTable` 提供预计算 profile），并在 Stage 04 通过虚拟机直接提供的物理/内核读写能力配合 XPF 动态分析建立内核访问。当前宿主是否处于提供物理内存访问的虚拟机中，交由 Stage 04（`RLXKernelAccessAcquisitionTask`）探测并给出 `ENOTSUP` 判定，不在 Stage 01 提前拒绝。
3. **Stage 01 专注解决“声明目标与运行宿主一致”问题**：它强制校验调用方在 `manifest` 中声明的 4 个目标身份字段（设备型号、CPU 家族、系统版本、系统构建号）全部合法且与当前内核实时汇报的值逐字节相等，避免过期缓存、错误构造的 manifest、测试/自动化脚本错配参数或异常宿主状态流入后续的 kernelcache 检索与内核读写阶段。

### 1.3 双层防线设计（App 预检 + Engine 权威核验）

Relaxin 将目标确认拆分为两道串联防线：

- **第一道防线（Swift App 层预检）**：`Relaxin/Backend/JailbreakConfiguration/JailbreakTarget.swift` 与 `JailbreakConfiguration.swift` 在用户触发越狱或移除操作前，先基于进程期快照 `JailbreakTarget.current` 组装 `manifest`。若设备型号、CPU 家族或构建号缺失，立即在 UI 层弹出 `"Unsupported Target"` 警告，不切换至 `.engine` 视图，也不占用后台任务租约或启动引擎队列。
- **第二道防线（Objective-C Framework 层权威核验）**：`RLXTargetConfirmationTask` 运行在独立的 `RelaxinEngine.framework` 内，不信任上层传入的 `manifest`，也不依赖 Swift 层的 `DeviceInfo` 缓存，而是在引擎任务队列线程中实时调用 POSIX/BSD 系统接口重新采样并与 `manifest` 精确比对。这确保了即便未来由命令行工具、测试框架或其他宿主直接调用 `RLXEngine.runWithManifest:`，引擎入口依然具备自洽的输入契约校验能力。

---

## 2. 端到端执行流程

### 2.1 跨层调用时序

App 层所有触发引擎运行的入口均收敛至 `HomeView.startEngine(removesJailbreak:autorunConfiguration:)`（`Relaxin/Interface/Home/HomeView+Actions.swift`）：

1. 主界面手动点击越狱（`HomeView+Menu.swift:52`）
2. 维护/确认界面手动点击移除越狱（`HomeView+Menu.swift:82`）
3. 主屏幕快捷方式 `com.aapl.relaxin.jailbreak`（`HomeView.swift:256`）
4. 自动运行：环境变量 `RELAXIN_AUTORUN_JAILBREAK`（`"1"` 越狱 / `"2"` 预移除，`HomeView.swift:216,222`）或 `autorun.json` / `autorun` 倒计时（`HomeView.swift:272`）

完整的跨层交互时序如下：

```mermaid
sequenceDiagram
    participant App as "RelaxinApp / HomeView"
    participant Cfg as "JailbreakConfiguration / JailbreakTarget"
    participant Sess as "EngineSession"
    participant Eng as "RLXEngine / RLXEngineStageRegistry"
    participant Q as "RLXEngineTaskQueue"
    participant T1 as "RLXTargetConfirmationTask"
    participant XNU as "XNU Kernel (uname / sysctl)"
    participant T2 as "Stage 02 (RLXKernelCacheAcquisitionTask)"

    Note over App: "进程启动时 RelaxinApp.init() 访问 JailbreakTarget.current 并固化静态快照"
    App->>Cfg: "configuration.manifest(for: JailbreakTarget.current, removesJailbreak:)"
    Cfg->>Cfg: "target.confirmedManifest() 检查 deviceIdentifier / cpuFamily / osBuild"
    alt "预检失败（缺失字段）"
        Cfg-->>App: "throw JailbreakTarget.ConfirmationError"
        App->>App: "记录错误日志并弹窗 Unsupported Target（不启动引擎）"
    else "预检通过"
        Cfg-->>App: "返回含 4 个 target* 键与运行选项的 manifest 字典"
        App->>Sess: "engineSession.start(manifest:)"
        Sess->>Sess: "申请 IdleTimerLease 与 UIBackgroundTask，绑定 AppLog 桥接"
        Sess->>Eng: "engine.run(manifest:update:completion:)"
        Eng->>Eng: "构造 RLXEngineRunContext，按 removeJailbreakEnabled 组装任务表"
        Eng->>Q: "enqueueTasks:tasks（串行队列 com.aapl.relaxin.engine.tasks）"
        Q-->>Sess: "主队列通知 RLXEngineTaskStatusRunning [1/12 或 1/6]"
        Q->>T1: "[task execute]"
        T1->>XNU: "uname() + sysctlbyname(hw.cpufamily / kern.osproductversion / kern.osversion)"
        XNU-->>T1: "返回实时运行时身份 4 字段"
        T1->>T1: "confirmedTargetForManifest:error: 全量校验 4 字段"
        alt "4 字段全部匹配"
            T1->>T1: "写入 self.context.confirmedTarget = target"
            T1-->>Sess: "rlx_engine_log(INFO, target confirmed ...)"
            T1-->>Q: "return nil"
            Q-->>Sess: "主队列通知 RLXEngineTaskStatusSucceeded"
            Q->>T2: "进入 Stage 02（消费 context.confirmedTarget）"
        else "存在缺失/类型错误/值不匹配"
            T1-->>Q: "return NSError(RLXEngineErrorCodeInvalidTarget, diagnostic)"
            Q-->>Sess: "主队列通知 RLXEngineTaskStatusFailed 并 break 中断队列"
            Q->>Q: "errorByFinalizingKernelAccessForContext（kernelAccess 为 nil 直接返回）"
            Q-->>Sess: "主队列回调 completion(runError)"
            Sess->>Sess: "生成 RELAXIN FAILURE REPORT (RLX_ENGINE_2)"
        end
    end
```

### 2.2 Stage 01 内部执行决策流

```mermaid
flowchart TD
    Start["RLXTargetConfirmationTask execute"] --> CallConfirm["confirmedTargetForManifest:self.context.manifest"]
    CallConfirm --> ProbeMachine["uname(&systemInfo) 读取 systemInfo.machine"]
    ProbeMachine --> ProbeCPU["sysctlbyname hw.cpufamily 读取 uint32_t 并格式化 0x%08X"]
    ProbeCPU --> ProbeVer["rlx_sysctl_string kern.osproductversion"]
    ProbeVer --> CheckVer{"version.length > 0 ?"}
    CheckVer -- "是（快速路径）" --> ProbeBuild["rlx_sysctl_string kern.osversion"]
    CheckVer -- "否（回退路径）" --> FallbackVer["NSProcessInfo.operatingSystemVersion 拼接 M.m 或 M.m.p"]
    FallbackVer --> ProbeBuild
    ProbeBuild --> BuildObserved["构造 observed 四键字典"]
    BuildObserved --> LoopStart["按固定顺序遍历 4 个 requiredKeys"]
    LoopStart --> CheckType{"expectedValue 是非空 NSString ?"}
    CheckType -- "否" --> AddMissing["problems 追加 '{key} is missing'"]
    CheckType -- "是" --> CheckEqual{"expectedValue == observedValue ?"}
    CheckEqual -- "否" --> AddMismatch["problems 追加 '{key} expected=... observed=...'"]
    CheckEqual -- "是" --> NextKey{"还有下一个 key ?"}
    AddMissing --> NextKey
    AddMismatch --> NextKey
    NextKey -- "是" --> LoopStart
    NextKey -- "否" --> CheckProblems{"problems.count == 0 ?"}
    CheckProblems -- "是" --> SaveCtx["self.context.confirmedTarget = observed"]
    SaveCtx --> LogInfo["rlx_engine_log INFO 'target confirmed device=... cpu_family=... ios=... build=...'"]
    LogInfo --> ReturnOK["返回 nil（Stage 01 成功）"]
    CheckProblems -- "否" --> BuildDiag["构造 RLXEngineDiagnostic stage=confirm_target"]
    BuildDiag --> AppendFields["追加 device / cpu_family / ios / build / problems"]
    AppendFields --> ReturnErr["返回 RLXEngineErrorCodeInvalidTarget"]
```

### 2.3 分步拆解（按真实代码顺序）

#### Step A：App 侧静态快照采集与 manifest 构造

1. 应用初始化时，`RelaxinApp.init()`（`Relaxin/Application/RelaxinApp.swift:32`）即调用 `JailbreakTarget.current.logDescription`，触发 Swift `static let` 的一次性懒加载，从 `DeviceInfo` 读取并缓存以下 4 项值（`Relaxin/Application/DeviceInfo.swift`）：
   - `DeviceInfo.modelIdentifier`：调用 `uname(&systemInfo)`，按首个 `\0` 截断并解码 `systemInfo.machine`。
   - `DeviceInfo.cpuFamily`：调用 `sysctlbyname("hw.cpufamily", &value, &size, nil, 0)`，要求返回值 `0` 且 `size == 4`。
   - `DeviceInfo.osVersion`：调用 `sysctlString(named: "kern.osproductversion")`，返回 `nil` 时回退到 `ProcessInfo.processInfo.operatingSystemVersion`。
   - `DeviceInfo.osBuild`：调用 `sysctlString(named: "kern.osversion")`。
2. 当用户或自动流程调用 `HomeView.startEngine(removesJailbreak:autorunConfiguration:)` 时（`HomeView+Actions.swift:26-40`），通过 `configuration.manifest(for: target, removesJailbreak:)` 调用 `target.confirmedManifest()`（`JailbreakConfiguration.swift:87-104`）：
   - 校验 `!deviceIdentifier.isEmpty`、`cpuFamily != nil`、`osBuild != nil && !osBuild.isEmpty`；任一失败即抛出 `JailbreakTarget.ConfirmationError`。
   - 格式化 `cpuFamily` 为 `String(format: "0x%08X", cpuFamily)`，写入 4 个目标身份键：`.targetDeviceIdentifierKey`、`.targetCPUFamilyKey`、`.targetOSVersionKey`、`.targetOSBuildKey`。
   - 继续合并配置键：`tweakInjectionEnabled`、`appJITEnabled`、`idownloadEnabled`、`jetsamMultiplier`、`removeJailbreakEnabled`，随后由 `HomeView+Actions.swift` 补充 `bootLogoDarkAppearance` 及（自动运行非移除模式下）`skipInitialPrompts` 与 `defaultPassword`。
3. 预检通过后，App 层打印 `"target confirmed \(target.logDescription)"`，切换至 `.engine` 界面，并通过 `EngineSession.start(manifest:)` 申请屏幕常亮租约 `IdleTimerLease`、后台执行任务 `EngineBackgroundTaskLease`（`com.aapl.relaxin.engine`），绑定 `AppLog.setEngineOutputHandler`，最终调用 `engine.run(manifest:update:completion:)`。

#### Step B：引擎初始化、分支装配与串行队列派发

1. `RLXEngine.runWithManifest:updateHandler:completion:`（`RelaxinEngine/Engine/RLXEngine.m:49-59`）以传入的 `manifest`（深拷贝保存）、`runtimeEnvironment` 与 `additionalBootstrapPackageResourceNames` 初始化 `RLXEngineRunContext`。
2. `RLXEngineStageRegistry.tasksForContext:`（`RLXEngineStageRegistry.m:102-112`）读取 `context.manifest[RLXEngineManifestRemoveJailbreakEnabledKey].boolValue` 决定执行分支（`RLXEngineStageBranchRemoval` 或 `RLXEngineStageBranchJailbreak`），遍历 `kStageTable` 按表顺序实例化对应的 `RLXEngineTask` 子类；由于 `kStageTable[0]` 标记为 `RLXEngineStageBranchAll`，`RLXTargetConfirmationTask` 总是任务数组索引 `0`（`position = 1`）。
3. `RLXEngineTaskQueue.enqueueTasks:updateHandler:completion:` 将任务列表拷贝后提交到串行队列 `"com.aapl.relaxin.engine.tasks"`（属性为 `DISPATCH_QUEUE_SERIAL_WITH_AUTORELEASE_POOL`、`QOS_CLASS_DEFAULT`）。
4. 循环执行第 1 个任务前，队列构造 `RLXEngineTaskUpdate(stage: RLXEngineStageTargetConfirmation, message: @"target confirmation", position: 1, count: taskCount, status: RLXEngineTaskStatusRunning)` 并异步派发到主队列，UI 立即渲染 `[1/12] target confirmation`（或 `[1/6]`）处于运行态。

#### Step C：实时宿主身份采集（含回退路径）

`RLXTargetConfirmationTask.execute` 调用 `[self confirmedTargetForManifest:self.context.manifest error:&error]`，其内部先调用 `-currentTarget`（`RLXTargetConfirmationTask.m:70-85`）实时探测 4 项运行时信息：

1. **设备型号**：零初始化 `struct utsname systemInfo = {0}`，调用 `uname(&systemInfo)`，以 `[NSString stringWithUTF8String:systemInfo.machine] ?: @""` 转换。
2. **CPU 家族**：以 4 字节 `uint32_t cpuFamily = 0` 调用 `sysctlbyname("hw.cpufamily", &cpuFamily, &cpuFamilySize, NULL, 0)`；仅当返回 `0` 且 `cpuFamilySize == sizeof(cpuFamily)` 时格式化为 `[NSString stringWithFormat:@"0x%08X", cpuFamily]`，否则置为 `""`。
3. **系统版本号**（`-currentOSVersion`，`RLXTargetConfirmationTask.m:54-68`）：
   - **快速路径**：调用 `rlx_sysctl_string("kern.osproductversion")`，若返回字符串 `length > 0` 则直接采用。
   - **回退路径**：若 `kern.osproductversion` 不可读或为空字符串，回退至 `NSProcessInfo.processInfo.operatingSystemVersion`：当 `patchVersion > 0` 时拼为 `"%ld.%ld.%ld"`，否则拼为 `"%ld.%ld"`。
4. **系统构建号**：调用 `rlx_sysctl_string("kern.osversion") ?: @""`。

#### Step D：四字段全量非短路校验

`confirmedTargetForManifest:error:`（`RLXTargetConfirmationTask.m:87-129`）按固定顺序遍历 `requiredKeys`：

1. `RLXEngineManifestTargetDeviceIdentifierKey`（`"targetDeviceIdentifier"`）
2. `RLXEngineManifestTargetCPUFamilyKey`（`"targetCPUFamily"`）
3. `RLXEngineManifestTargetOSVersionKey`（`"targetOSVersion"`）
4. `RLXEngineManifestTargetOSBuildKey`（`"targetOSBuild"`）

对每个键逐一执行检查且**不提前返回**：
- 若 `expectedValue` 不是 `NSString` 实例或 `expectedValue.length == 0`，向 `problems` 添加 `"<key> is missing"`。
- 否则若 `![expectedValue isEqualToString:observedValue]`，向 `problems` 添加 `"<key> expected=<expected> observed=<observed>"`。

#### Step E：上下文固化、日志桥接与移交下游

若 `problems.count == 0`：
1. 返回 `observed` 字典，由 `execute` 赋值给 `self.context.confirmedTarget`（`@property(nonatomic, copy, nullable)`，保证不可变快照）。
2. 调用 `rlx_engine_log(RLX_ENGINE_LOG_INFO, "RLXEngine", "target confirmed device=... cpu_family=... ios=... build=...")`。由于 `AppLog+EngineBridge.swift` 将 `level >= RLX_ENGINE_LOG_INFO` 的引擎日志转发给 `EngineSession.recordEngineOutput(_:)`，该确认摘要会自动挂载到终端 UI 当前运行行 `[1/12] target confirmation` 的 `details` 中。
3. `execute` 返回 `nil`，任务队列记录 `"[1/12] target confirmation"`（该格式化行头会被 `EngineSession.recordEngineOutput` 去重过滤）并派发 `RLXEngineTaskStatusSucceeded`，随即推进至 Stage 02（`RLXKernelCacheAcquisitionTask`）与 Stage 03（`RLXKernelCacheLayoutAnalysisTask`），两者分别从中读取：
   - Stage 02：`target[RLXEngineManifestTargetDeviceIdentifierKey]` 与 `target[RLXEngineManifestTargetOSBuildKey]`（用于查询 `RLXKernelOffsetTable`、映射 `osName` `"iOS"`/`"iPadOS"` 及下载参数），并复用同目录工具 `rlx_sysctl_string("hw.target")`。
   - Stage 03：验证 `self.context.confirmedTarget != nil` 作为内核布局分析前置条件。

---

## 3. 核心机制与底层原理

### 3.1 数据结构与跨边界 ABI 契约

#### 1. Manifest 键与值契约（`RelaxinEngine/Engine/RLXEngine.{h,m}`）

Stage 01 消费的 4 个键采用 `NS_TYPED_EXTENSIBLE_ENUM` 定义的强类型字符串常量：

| Objective-C 常量名 | Swift 桥接名 | 实际键值字符串 | 值格式契约 | 示例（d16ap / iOS 27.3） |
| --- | --- | --- | --- | --- |
| `RLXEngineManifestTargetDeviceIdentifierKey` | `.targetDeviceIdentifierKey` | `"targetDeviceIdentifier"` | `utsname.machine` 原始设备型号字符串 | `"iPhone14,4"` |
| `RLXEngineManifestTargetCPUFamilyKey` | `.targetCPUFamilyKey` | `"targetCPUFamily"` | `"0x%08X"`（小写 `0x` + 8 位大写零填充十六进制） | `"0xDA33D83D"` |
| `RLXEngineManifestTargetOSVersionKey` | `.targetOSVersionKey` | `"targetOSVersion"` | 点分版本号字符串（`"M.m"` 或 `"M.m.p"`） | `"27.3"` |
| `RLXEngineManifestTargetOSBuildKey` | `.targetOSBuildKey` | `"targetOSBuild"` | XNU `kern.osversion` 构建号字符串 | `"24C69"` |

> **契约敏感点**：由于比对采用 Objective-C 严格字符串等值判定 `[expectedValue isEqualToString:observedValue]`，`targetCPUFamily` 对大小写和前导零极其敏感。例如 A12Z 的 `0x07D34B9F` 若被调用方写作 `"0x7D34B9F"` 或 `"0x07d34b9f"`，均会触发不匹配错误。

#### 2. 队列独占上下文（`RLXEngineRunContext`）

`RLXEngineRunContext`（`RLXEngineRunContext.{h,m}`）的文档注释明确声明其为 **Queue-confined**（队列独占）：所有阶段任务在 `RLXEngineTaskQueue` 的单一串行 GCD 队列中顺序运行，因此 `confirmedTarget` 读写天然无数据竞争，且属性声明为 `copy` 防止外部持有可变字典意外篡改。

#### 3. 线性有序诊断模型（`RLXEngineDiagnostic`）

`RLXEngineDiagnostic`（`RelaxinEngine/Diagnostic/RLXEngineDiagnostic.{h,m}`）刻意不采用字典存储，而是维护 `NSMutableArray<RLXEngineDiagnosticEntry *>` 有序行数组，渲染为无尾换行的 `key=value\n...` 文本，经 `RLXEngineDiagnosticKey`（`"RLXEngineDiagnostic"`）跨越 Framework ABI 进入 `EngineSession+FailureReport.swift`。在 Stage 01 中，它顺序写入 `stage`、`device`、`cpu_family`、`ios`、`build`、`problems` 6 行。

### 3.2 内核/用户态交互机制与双端实现细节对比

#### 1. `uname(3)` 与 `sysctlbyname(3)` 的底层路径

Stage 01 的全部探测均经由标准 libSystem / BSD sysctl 接口向 XNU 只读查询，不涉及任何私有 entitlement 或内核内存访问：

- `uname(&systemInfo)`：libSystem 内部通过 `CTL_HW` / `HW_MACHINE`（`hw.machine`）填充 `utsname.machine`；在 XNU ARM64 上该值源于启动时 IODeviceTree 根节点 `/` 的 `model` 属性。
- `sysctlbyname("hw.cpufamily", ...)`：XNU 启动期间根据处理器 `MIDR_EL1` 寄存器的 Implementer/PartNum 经 `cpuid_get_cpufamily()` 映射为 `CPUFAMILY_ARM_*` 32 位常量并缓存，供用户态读取 4 字节整型。
- `sysctlbyname("kern.osversion", ...)`：返回内核编译及启动元数据中的构建号（例如 `24C69`、`23A341`、`22G100`）。
- `sysctlbyname("kern.osproductversion", ...)`：返回营销版本号（例如 `27.3`、`26.0`、`18.6.2`），由系统初始化注入内核并同步反映 `/System/Library/CoreServices/SystemVersion.plist`。

#### 2. `rlx_sysctl_string` 的安全读取模式（`RelaxinEngine/Stages/Preflight/RLXSysctl.m`）

```c
size_t size = 0;
if (sysctlbyname(name, NULL, &size, NULL, 0) != 0 || size == 0) {
    return nil;
}
char *buffer = calloc(size, sizeof(char));
if (!buffer) {
    return nil;
}
if (sysctlbyname(name, buffer, &size, NULL, 0) != 0) {
    free(buffer);
    return nil;
}
NSString *value = [[NSString alloc] initWithBytes:buffer
                                           length:strnlen(buffer, size)
                                         encoding:NSUTF8StringEncoding];
free(buffer);
return value;
```

该实现遵循严格的内存安全惯例：先空指针探测 `size`、用 `calloc` 清零分配避免未初始化残留、第二次读取失败立即释放、最后使用 `strnlen(buffer, size)` 兼顾 NUL 截断与缓冲区上界防护。该函数同时被 Stage 01（读取 `kern.osproductversion`、`kern.osversion`）和 Stage 02（读取 `hw.target`）复用。

#### 3. App 侧（Swift）与 Engine 侧（ObjC）采集逻辑的 4 处细微差异

尽管两端查询的是同一组内核字段，逐行比对 `DeviceInfo.swift` / `JailbreakConfiguration.swift` 与 `RLXTargetConfirmationTask.m` / `RLXSysctl.m` 可以发现 4 处细微行为差异：

| 对比维度 | App 侧（`DeviceInfo.swift` + `JailbreakConfiguration.swift`） | Engine 侧（`RLXTargetConfirmationTask.m` + `RLXSysctl.m`） | 实际影响 |
| --- | --- | --- | --- |
| 采样时机 | `DeviceInfo.*` 与 `JailbreakTarget.current` 均为 `static let`，进程内首次访问即永久缓存 | 每次执行 `RLXTargetConfirmationTask.execute` 均实时重新查询内核 | 正常运行时四项静态属性不变，两端一致；若出现异常缓存陈旧或跨上下文传入，Engine 侧可捕获漂移 |
| `osVersion` 空串回退 | `sysctlString("kern.osproductversion") ?? fallbackOSVersion`：仅当 sysctl 失败返回 `nil` 时回退；若返回长度 1 仅含 `'\0'` 的空串，不触发回退 | `if (version.length > 0) return version;`：无论是 `nil` 还是 `""` 均触发 `NSProcessInfo` 回退 | 若 `kern.osproductversion` 罕见返回空串，App 侧将送入 `""`，Engine 侧会回退得到 `"M.m"` 并以 `targetOSVersion is missing` 拒绝 |
| `osVersion` 预检覆盖 | `JailbreakTarget.confirmedManifest()` 仅对 `deviceIdentifier`、`cpuFamily`、`osBuild` 做 `guard`，**未**对 `osVersion.isEmpty` 做 `guard` | `confirmedTargetForManifest:` 对全部 4 个键统一检查 `length == 0` | 若 `osVersion` 为空串，不会在 Gate 1 拦截，而是进入引擎在 Stage 01 报 `RLXEngineErrorCodeInvalidTarget` |
| 非法 UTF-8 处理 | `String(decoding:bytes.prefix(while: { $0 != 0 }), as: UTF8.self)` 对非法字节做 U+FFFD 替换 | `initWithBytes:length:encoding:NSUTF8StringEncoding` 与 `stringWithUTF8String:` 遇非法 UTF-8 返回 `nil`（转为 `""`） | 合法 ASCII/UTF-8 硬件与版本串无差异；异常二进制字节下 Engine 侧表现为缺失/空串 |

### 3.3 PPL / SPTM / TXM 与无 kcall 约束下的适配分析

- **零特权与零页表保护依赖**：Stage 01 全程运行在普通未提权 App 进程的用户态（EL0），只调用沙盒允许的只读 `uname`/`sysctlbyname` 接口，完全不触及内核地址空间、页表或签名缓存。因此无论目标设备采用 APRR（如 A12Z）、PPL（如 A13 iOS 16–26 / A15 iOS 16）还是 SPTM+TXM（如 A15 iOS 17+ / A13 iOS 27+），Stage 01 均无分支差异、无适配负担。
- **与 VM 物理/内核读写及无 kcall 架构的关系**：RelaxinBase 运行在无内核任意函数调用（no kcall）约束下，底层物理内存与内核读写（phyrw/KRW）由虚拟化环境直接提供，但该接入通道直到 Stage 04（`RLXKernelAccessAcquisitionTask`）才会被打开。Stage 01 的存在正是为了在碰触任何 kernelcache 文件、XPF 偏移解析或物理内存读写之前，确保待匹配的设备型号与构建号 100% 属于当前运行内核，防止在无 kcall 保护网的环境下将错误版本的偏移用于后续内核数据结构修改。

### 3.4 关键设计取舍

1. **为何不短路而是全量聚合 `problems`**：当自动化脚本或外部宿主手工构造 `manifest` 出错（例如同时填错了 `targetCPUFamily` 格式与 `targetOSBuild`）时，一次性报告全部差异（以 `"; "` 分隔）可以避免排查人员修一处错再跑一轮的往返成本。
2. **为何对 `manifest[key]` 执行 `isKindOfClass:NSString.class` 运行时类型检查**：虽然 Objective-C 头文件用轻量泛型标注了 `NSDictionary<RLXEngineManifestKey, NSString *> *`，但 Objective-C 运行时不强制泛型擦除后的实际对象类型。显式类型检查可以防止调用方传入 `NSNumber`（如直接把 `hw.cpufamily` 的整型塞进字典）引发 `unrecognized selector sent to instance` 崩溃。
3. **为何未将 `hw.target`（Board Configuration）纳入 Stage 01**：`RLXTargetConfirmationTask` 仅确认 4 项跨平台稳定的核心身份标识，而把 `hw.target` 留到 Stage 02 的网络下载回退分支按需读取（`RLXKernelCacheAcquisitionTask.m:198`）。这一取舍在真实手机上很合理，但在 direct-boot 虚拟机环境下引入了需要关注的跨阶段边界（详见第 5.4 节）。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 失败触发矩阵

#### Gate 1：App 侧预检失败（未进入 `RLXEngine`）

触发位置：`Relaxin/Backend/JailbreakConfiguration/JailbreakConfiguration.swift:87-104`、`Relaxin/Interface/Home/HomeView+Actions.swift:41-55`。

| 失败条件 | 抛出错误 | 用户界面表现 |
| --- | --- | --- |
| `DeviceInfo.modelIdentifier.isEmpty` | `JailbreakTarget.ConfirmationError.missingDeviceIdentifier` | 弹窗标题 `"Unsupported Target"`，文案 `"The exact device identifier could not be read."`，保持在原界面 |
| `DeviceInfo.cpuFamily == nil` | `JailbreakTarget.ConfirmationError.missingCPUFamily` | 弹窗标题 `"Unsupported Target"`，文案 `"The device CPU family could not be read."`，保持在原界面 |
| `DeviceInfo.osBuild == nil` 或为空串 | `JailbreakTarget.ConfirmationError.missingBuild` | 弹窗标题 `"Unsupported Target"`，文案 `"The exact iOS build number could not be read."`，保持在原界面 |

#### Gate 2：Engine Stage 01 核验失败

触发位置：`RelaxinEngine/Stages/Preflight/RLXTargetConfirmationTask.m:87-129`。所有失败均统一产出 `RLXEngineErrorDomain` / `RLXEngineErrorCodeInvalidTarget`（code = `2`）：

| 触发场景 | `problems` 条目格式 | `observed` 对应字段值 |
| --- | --- | --- |
| `manifest` 缺少某必填键、值为 `""` 或非 `NSString`（如 `NSNumber`/`NSNull`） | `"<key> is missing"` | 当前内核实际读到的值（若探测失败则为 `""`） |
| `manifest[key]` 与内核实时观测值不完全相等（含大小写或前导零差异） | `"<key> expected=<expected> observed=<observed>"` | 当前内核实际读到的值 |
| Engine 侧 `uname()` 或 `sysctlbyname()` 异常失败导致 `observed[key]` 为 `""`，而 `manifest[key]` 非空 | `"<key> expected=<expected> observed="` | `""` |
| 多项同时异常 | 按 `targetDeviceIdentifier` → `targetCPUFamily` → `targetOSVersion` → `targetOSBuild` 顺序以 `"; "` 拼接 | 全部 4 项观测值均附在诊断块中 |

### 4.2 错误结构、诊断载荷与失败报告格式

失败时，`RLXTargetConfirmationTask` 组装 `RLXEngineDiagnostic` 并通过 `RLXEngineError` 构造 `NSError`：

- `domain`：`@"com.aapl.relaxin.engine"`
- `code`：`RLXEngineErrorCodeInvalidTarget`（`2`）
- `NSLocalizedDescriptionKey`：`@"The runtime target could not be confirmed."`
- `NSLocalizedFailureReasonErrorKey`：`[problems componentsJoinedByString:@"; "]`
- `NSLocalizedRecoverySuggestionErrorKey`：`@"Verify the device, CPU family, iOS version, and build before trying again."`
- `RLXEngineDiagnosticKey`（`"RLXEngineDiagnostic"`）渲染样例：

```text
stage=confirm_target
device=iPhone14,4
cpu_family=0xDA33D83D
ios=27.3
build=24C69
problems=targetCPUFamily expected=0xda33d83d observed=0xDA33D83D; targetOSBuild expected=24C68 observed=24C69
```

`RLXEngineTaskQueue` 捕获该错误后，在主队列将其回调给 `EngineSession`，由 `EngineSession+FailureReport.swift` 渲染为完整失败报告并写入持久化日志：

```text
RELAXIN FAILURE REPORT
======================
STOP CODE    RLX_ENGINE_2
DOMAIN       com.aapl.relaxin.engine
MESSAGE      The runtime target could not be confirmed.
REASON       targetCPUFamily expected=0xda33d83d observed=0xDA33D83D; targetOSBuild expected=24C68 observed=24C69
RECOVERY     Verify the device, CPU family, iOS version, and build before trying again.

DEVICE
app          ...
architecture arm64e
os           27.3 (24C69)
host         iPhone14,4

ENGINE LOG
[1/12] target confirmation [failed]

DIAGNOSTICS
stage=confirm_target
device=iPhone14,4
cpu_family=0xDA33D83D
ios=27.3
build=24C69
problems=targetCPUFamily expected=0xda33d83d observed=0xDA33D83D; targetOSBuild expected=24C68 observed=24C69
```

### 4.3 队列级收尾、下游防御与零脏状态语义

1. **零内核访问清理（无额外脏状态字段）**：当 Stage 01 失败导致 `RLXEngineTaskQueue` 循环 `break` 后，队列仍会执行 `errorByFinalizingKernelAccessForContext:error:`（`RLXEngineTaskQueue.m:82-84, 96-102`）。由于 Stage 01 尚未进入 Stage 04，`context.kernelAccess` 为 `nil`，`[context finalizeKernelAccessReturningStatus:&status]` 立即返回 `NO`，队列直接透传原始 `RLXEngineErrorCodeInvalidTarget` 错误，**不会**附加 `phase=kernel_access_finalize`、`cleanup_status` 或 `kernel_state_may_be_dirty` 字段。
2. **上下文与系统零污染**：Stage 01 在核验通过前绝不修改 `self.context.confirmedTarget`（失败时保持 `nil`）；整个阶段无任何文件创建、无偏好写入、无内核读写、无进程/服务状态改变。因此失败后**不需要任何回滚动作，也无需重启设备**，修正 `manifest` 后即可直接重试。
3. **下游前置守卫**：如果未来有自定义队列错误地跳过了 Stage 01 直接调度 Stage 02 或 Stage 03，两者均会因 `self.context.confirmedTarget == nil` 立即中止并返回 `RLXEngineErrorCodeInvalidAction`（附诊断 `confirmed_target=false`）。

---

## 5. VM 专用环境分析与 iphone-cli VM 实证对照

本节对照同组织私有虚拟化项目 `iphone-cli` 的真实源码（平台定义、DeviceTree 构造、vCPU `MIDR_EL1` 注入与 Guest 实测探针），逐项验证 Stage 01 在虚拟机环境中的实际输入来源、运行条件与潜在边界。

### 5.1 iphone-cli 模拟平台与固件矩阵对照

根据 `iphone-cli/Platforms/{d16ap,n104ap,j417ap}.json`、`iphone-cli/Engine/devices_apple/boot/apple-platform-manifests.h`、`iphone-cli/Engine/devices_apple/chips/{t8110,t8030,t8027}.cpp`、`iphone-cli/Sources/IPhoneMachineInterface/MachineModel.swift` 及 `iphone-cli/Guest/Tests/check-hw.py`，`iphone-cli` 当前定义了 3 个完整的模拟硬件平台：

| 平台配置 (`Platforms/*.json`) | 引擎 `model` / SoC | `targetDeviceIdentifier` (`hw.machine` / `uname.machine`) | `chip_id` / `board_id` | AP 核心拓扑 (`E` + `P`) | 注入 `MIDR_EL1`（E 核 / P 核） | `targetCPUFamily`（`hw.cpufamily` 格式化值） | 页表保护演进 (`MachineModel.monitorSince`) | `FirmwareReleases.json` 覆盖范围 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `d16ap.json`（iPhone 13 mini） | `d16` / A15 (`t8110`) | `"iPhone14,4"` | `0x8110` / `0x08` | 4E (Blizzard) + 2P (Avalanche) | `0x611f0301` / `0x611f0311` | `"0xDA33D83D"` (`CPUFAMILY_ARM_BLIZZARD_AVALANCHE`) | iOS 17 起为 SPTM+TXM；15–16 为 PPL | 87 条：`15.0 (19A346)` 至 `27.3.1 (24C101)`；免密条目：`18.6.2 (22G100)`、`26.0 (23A341)`、`27.0 (24A437)` |
| `n104ap.json`（iPhone 11） | `t8030` / A13 (`t8030`) | `"iPhone12,1"` | `0x8030` / `0x04` | 4E (Thunder) + 2P (Lightning) | `0x611f0131` / `0x611f0121` | `"0x462504D2"` (`CPUFAMILY_ARM_LIGHTNING_THUNDER`) | iOS 27 起为 SPTM+TXM；15–26 为 PPL | 87 条：`15.0 (19A346)` 至 `27.3.1 (24C101)`；免密条目：`27.0 (24A437)` |
| `j417ap.json`（iPad Pro 11" 2nd gen，实验性） | `j417` / A12Z (`t8027`) | `"iPad8,9"` | `0x8027` / `0x3c` | 4E (Tempest) + 4P (Vortex) | `0x611f0110` / `0x611f0100` | `"0x07D34B9F"` (`CPUFAMILY_ARM_VORTEX_TEMPEST`) | `nil`（全版本 APRR/内核自管理，无 SPTM/TXM） | 83 条：`15.0 (19A346)` 至 `27.3.1 (24C101)`；无免密条目 |

### 5.2 从 VM 启动注入到 XNU sysctl：Stage 01 四字段的真实来源链

在 `iphone-cli` 引擎中，Stage 01 读取的 4 个字段分别沿以下三条硬件/固件注入链进入 XNU 并暴露给用户态：

1. **`targetDeviceIdentifier`（`uname().machine` / `hw.machine`）**：
   - `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-tree.c` 在 `boot_tree_edit()` 入口先调用 `is_the_board()`（第 3819–3835 行），使用 `strncasecmp` 校验加载自 IPSW 的原始 DeviceTree 根节点 `/` 的 `compatible` 与 `boot->machine->board`（`d16ap` / `n104ap` / `j417ap`）一致，防止错配固件与主板模型。
   - 原始 IPSW `DeviceTree.<board>.im4p` 根节点 `/` 已自带 `model`（即 `iPhone14,4` / `iPhone12,1` / `iPad8,9`，如各 `Platforms/*.json` 的 `product_type_source` 字段所记录），`boot_tree_edit()` 全程**不覆写**根节点 `model` 属性。
   - 随后 `edit_chosen()`（第 683–790 行）写入 `/platform-name`（`t8110`/`t8030`/`t8027`）、`/chosen/chip-id`、`/chosen/board-id`、`boot-manifest-hash` 等节点属性，并由 `resolve_recipes()`（第 253–347 行）将 `Mod#`/`Regn`/`RMd#` 等 `syscfg` 配方填充进根节点。XNU 启动后读取 `/` 的 `model`，最终由 `uname(&systemInfo).machine` 与 `hw.machine` 原样返回 `iPhone14,4`、`iPhone12,1` 或 `iPad8,9`。

2. **`targetCPUFamily`（`hw.cpufamily`）**：
   - `iphone-cli/Engine/devices_apple/boot/apple-iphone-machine.c:5999-6016` 在创建每个 AP vCPU 时调用 `apple_machine_configure_ap_cpu(vms->chip_id, n, cc)`（定义于 `Engine/devices_apple/common/apple_t8030_kind.c:47-63`）。
   - 该函数依据 `apple_chip_ap_midr()`（cluster 0 为 E 核，cluster 1 为 P 核，与 `apple-direct-boot-tree.c:977-1019` `edit_cpus()` 解析 `/cpus/cpuN` 的 `cluster-type` 顺序完全一致）向 vCPU 配置注入精确的 `MIDR_EL1` 和 `ID_AA64*` 特征寄存器上限（见 `t8110.cpp:144-166`、`t8030.cpp:173-195`、`t8027.cpp:192-214` 的核验注释，均直接对照了真实内核缓存中的 `cpuid_get_cpufamily` 表）。
   - XNU 启动时读取 vCPU 的 `MIDR_EL1`，经内核 `cpuid_get_cpufamily()` 映射出对应的 32 位 `CPUFAMILY_ARM_*` 常量并通过 `hw.cpufamily` 暴露。Stage 01 以 `"0x%08X"` 格式化后精确得到 `"0xDA33D83D"`、`"0x462504D2"` 或 `"0x07D34B9F"`。

3. **`targetOSVersion`（`kern.osproductversion`）与 `targetOSBuild`（`kern.osversion`）**：
   - 直接来源于虚拟机实际加载运行的 IPSW 内核镜像（`kernelcache` 编译期 `osversion`）与根文件系统 `/System/Library/CoreServices/SystemVersion.plist`，`iphone-cli` 不在 DeviceTree 中伪造这两个内核 sysctl，因此它们真实反映当前 VM 正在运行的 iOS/iPadOS 版本与 Build 号（例如 `27.3` 与 `24C69`）。

### 5.3 Guest 内实证读取对照

`iphone-cli/Guest/` 中的守护进程与硬件回归测试套件已实际验证了上述所有字段在 VM guest 内的可读性与值形态：

- **`iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Device.swift` 与 `GuestAPI.swift`**：
  - `GuestAPI.executeDevice` 处理 `device.info` 请求时（`GuestAPI+Device.swift:33-48`），将 `info["ios_build"] = systemBuildVersion ?? ""` 填入结果；`GuestAPI.systemBuildVersion`（`GuestAPI.swift:125-133`）以与 `RLXSysctl.m` 完全相同的两段式 `sysctlbyname("kern.osversion", ...)` 读取运行中构建号。
  - `GuestAPI.health()`（`GuestAPI.swift:78-89`）同时汇报 `ProcessInfo.processInfo.operatingSystemVersion` 与 `systemBuildVersion`。
- **`iphone-cli/Guest/Sources/IPhoneCLIDaemon/DaemonTouchscreen.swift:34-38` 与 `GuestPanel.swift:15-23`**：
  - 虚拟触控面板选择逻辑直接通过 `uname(&system)` 解码 `system.machine`（与 `DeviceInfo.modelIdentifier` 完全一致），并直接 `switch` 匹配 `"iPhone12,1"`、`"iPad8,9"` 与默认的 `"iPhone14,4"`。
- **`iphone-cli/Guest/Sources/GuestBenchmark/vphoned_benchmark.m:856-864`**：
  - 性能基准汇报结构体直接通过 `sysctlbyname` 采集 `hw.machine`、`kern.osproductversion` 与 `kern.osversion`。
- **`iphone-cli/Guest/Tests/Programs/hw.m:208-365` 与 `iphone-cli/Guest/Tests/check-hw.py:42-215`**：
  - 硬件校验套件在 guest 内通过 `launchd` 运行 `hw` 探针，明确断言三大平台上的：
    - `hw.machine` 与 `hw.product`（`iPhone14,4` / `iPhone12,1` / `iPad8,9`）
    - `hw.cpufamily`（`0xDA33D83D` / `0x462504D2` / `0x07D34B9F`）
    - `hw.cputype == 0x0100000C`（`CPU_TYPE_ARM64`）与 `hw.cpusubtype == 2`（`CPU_SUBTYPE_ARM64E`）
    - `hw.optional.arm.FEAT_PAuth == 1`
    - `kern.hv_vmm_present == 0`（虚拟机有意对外隐去 VMM 标记，与物理设备一致）

### 5.4 VM 环境中的已验证边界与需关注事项

1. **已验证完全兼容项**：
   - 三大模拟平台在 guest 内均稳定暴露非空且符合真实硬件规范的 `uname().machine`、`hw.cpufamily`、`kern.osproductversion` 与 `kern.osversion`，且均具备 `arm64e` + `FEAT_PAuth` 支持（满足 `Configuration/Base.xcconfig` 的 `ARCHS = arm64e` 要求）。
   - 对于 `iphone-cli` 提供的 `16.0` 至 `27.3.1` 固件镜像，Stage 01 的四字段读取与精确比对逻辑不存在已知兼容障碍（`15.x` 固件低于 Relaxin 的 `IPHONEOS_DEPLOYMENT_TARGET = 16.0`，会在 App 加载前被系统拒绝）。

2. **关键跨阶段边界：`name_board()` 改写 `compatible` / `hw.target` 为 `*DEV`**：
   - 在 `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-tree.c:3144-3173, 3367` 中，`edit_machine()` 无条件调用 `name_board(boot)`，将 DeviceTree 根节点 `/` 的 `compatible` 首项末尾由 `"AP"` 改写为 `"DEV"`（例如 `D16AP` → `D16DEV`、`N104AP` → `N104DEV`、`J417AP` → `J417DEV`），以满足无工厂数据环境下 `restored` 对 `hw.target` 以 `"DEV"` 结尾的要求。
   - **对 Stage 01 的影响**：**无影响**。Stage 01 仅采集 `uname().machine`（源于根节点 `model`）、`hw.cpufamily`、`kern.osproductversion`、`kern.osversion`，完全不读取也不校验 `hw.target`。
   - **对下游 Stage 02 的潜在影响（边界提醒）**：Stage 02（`RLXKernelCacheAcquisitionTask.m:198`）在本地 preboot、系统目录、App Bundle 与 Documents 均未找到可用 `kernelcache` 且 `RLXKernelOffsetTable` 未命中时，会通过 `rlx_sysctl_string("hw.target")` 获取 `boardConfiguration` 并调用 `grab_kernelcache_for_with_error`。由于该调用向 `Vendor/libgrabkernel2/src/grabkernel.m:514-530` 传入 `chipID = nil, boardID = nil`，`kernelcacheIdentityFromManifest` 会回退到 `[identity[@"Info"][@"DeviceClass"] isEqualToString:boardconfig.lowercaseString]`（`grabkernel.m:130-132`）。在 direct-boot VM 中 `hw.target` 为 `D16DEV`/`N104DEV`/`J417DEV`，而 Apple 正式 IPSW 的 `DeviceClass` 为 `d16ap`/`n104ap`/`j417ap`——若 VM 中缺失本地 preboot kernelcache 而被迫走网络下载路径，该差异将导致 Stage 02 匹配失败（通常 VM 内可经 `/private/preboot/<boot-manifest-hash>/...` 或打包 kernelcache 命中而绕过，详述见 Stage 02 文档）。

3. **待实机 VM 验证项**：
   - 如仓库根 `README.md` 所声明，RelaxinBase 尚未在真实虚拟机中完成全流程端到端运行验证。尽管 Stage 01 为纯用户态 POSIX/sysctl 逻辑且所有依赖字段已在 `iphone-cli` 的 `check-hw.py` 中得到单独验证，但在冷启动 `autorun` 极早触发的场景下，`kern.osproductversion` 与 `NSProcessInfo.operatingSystemVersion` 之间是否存在短暂不一致导致 App 侧快照与 Engine 侧复核分歧，仍建议在首次 VM 联调时通过 `AppLog` 验证确认。

---

## 6. 核心源码索引

### 6.1 RelaxinBase 源码索引

| 仓库相对路径 | 行号范围 | 关键符号 / 函数 | 职责说明 |
| --- | --- | --- | --- |
| `RelaxinEngine/Stages/Preflight/RLXTargetConfirmationTask.h` | `1-18` | `RLXTargetConfirmationTask` | Stage 01 Task 类接口声明，继承 `RLXEngineTask` |
| `RelaxinEngine/Stages/Preflight/RLXTargetConfirmationTask.m` | `30-51` | `-initWithContext:` / `-execute` | 绑定 `RLXEngineStageTargetConfirmation`，执行校验、写入 `context.confirmedTarget` 并输出 `INFO` 日志 |
| `RelaxinEngine/Stages/Preflight/RLXTargetConfirmationTask.m` | `53-85` | `-currentOSVersion` / `-currentTarget` | 实时调用 `uname()`、`sysctlbyname("hw.cpufamily")`、`rlx_sysctl_string()` 及 `NSProcessInfo` 回退采集 4 字段 |
| `RelaxinEngine/Stages/Preflight/RLXTargetConfirmationTask.m` | `87-129` | `-confirmedTargetForManifest:error:` | 非短路遍历 4 个必填键、校验类型与等值性，失败时构建 `RLXEngineDiagnostic` 与 `RLXEngineErrorCodeInvalidTarget` |
| `RelaxinEngine/Stages/Preflight/RLXSysctl.h` / `.m` | `1-15` / `1-33` | `rlx_sysctl_string()` | 两段式 `sysctlbyname` + `calloc` + `strnlen` 安全字符串读取工具（Stage 01 与 Stage 02 共用） |
| `RelaxinEngine/Engine/RLXEngine.h` / `.m` | `22-54` / `14-59` | `RLXEngineManifestTarget*Key`、`RLXEngineErrorCodeInvalidTarget`、`-runWithManifest:updateHandler:completion:` | 声明 manifest 键常量、错误码及引擎入口调度 |
| `RelaxinEngine/Engine/RLXEngineRunContext.h` / `.m` | `19-56` / `12-40` | `RLXEngineRunContext.confirmedTarget`、`-finalizeKernelAccessReturningStatus:` | 队列独占运行上下文；保存 Stage 01 产出的 `confirmedTarget` 并在失败收尾时判定是否持有内核访问 |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | `28-114` | `kStageTable`、`rlx_task_class_for_stage()`、`+tasksForContext:` | 定义双分支阶段顺序表，将 `RLXEngineStageTargetConfirmation` 置于所有分支第 1 步 |
| `RelaxinEngine/Engine/RLXEngineTask.m` | `13-65` | `-initWithStage:context:` | 映射 `RLXEngineStageTargetConfirmation` 到显示名 `"target confirmation"` |
| `RelaxinEngine/Engine/RLXEngineTaskQueue.m` | `46-174` | `-executeTasks:updateHandler:completion:`、`-errorByFinalizingKernelAccessForContext:error:` | 串行执行任务、派发 Running/Succeeded/Failed 进度更新、失败中断及运行结束收尾 |
| `RelaxinEngine/Engine/RLXEngineError.h` / `.m` | `1-63` / `1-59` | `RLXEngineError` | 统一构造带描述、原因、恢复建议和诊断文本的 `RLXEngineErrorDomain` 错误 |
| `RelaxinEngine/Diagnostic/RLXEngineDiagnostic.h` / `.m` | `1-85` / `1-132` | `RLXEngineDiagnostic` | 线性有序 `key=value` 诊断文本构造与渲染器 |
| `RelaxinEngine/Log/RLXEngineLog.h` / `.m` | `1-42` / `1-29` | `rlx_engine_log()`、`rlx_engine_set_log_handler()` | 线程安全 C 层引擎日志通道 |
| `Relaxin/Application/DeviceInfo.swift` | `11-110` | `DeviceInfo` | App 侧静态缓存 `modelIdentifier`、`cpuFamily`、`osVersion`、`osBuild` |
| `Relaxin/Backend/JailbreakConfiguration/JailbreakTarget.swift` | `11-61` | `JailbreakTarget`、`ConfirmationError` | 不可变设备身份快照、日志格式化与 Gate 1 错误枚举 |
| `Relaxin/Backend/JailbreakConfiguration/JailbreakConfiguration.swift` | `72-105` | `manifest(for:removesJailbreak:)`、`confirmedManifest()` | 执行 Gate 1 预检并组装传入 `RLXEngine` 的完整 `manifest` 字典 |
| `Relaxin/Interface/Home/HomeView+Actions.swift` | `13-75` | `startEngine(removesJailbreak:autorunConfiguration:)` | 收敛 4 种启动入口，拦截 Gate 1 异常弹窗并在通过后调用 `EngineSession.start` |
| `Relaxin/Backend/EngineSession/EngineSession.swift` | `124-212` | `start(manifest:after:onSuccess:)`、`recordTaskUpdate(_:)`、`recordEngineOutput(_:)` | 管理后台租约、日志桥接、任务进度行更新与失败处理 |
| `Relaxin/Backend/EngineSession/EngineSession+FailureReport.swift` | `11-69` | `makeFailureReport(for:)` | 渲染包含 `STOP CODE RLX_ENGINE_2` 与 `DIAGNOSTICS` 的结构化失败报告 |
| `RelaxinEngine/Stages/Preflight/RLXKernelCacheAcquisitionTask.m` | `47-93, 196-209` | `-execute`、`-downloadedKernelcacheForTarget:offsetTable:error:` | Stage 02 对 `confirmedTarget` 与 `rlx_sysctl_string("hw.target")` 的下游消费 |
| `RelaxinEngine/Stages/Preflight/RLXKernelCacheLayoutAnalysisTask.m` | `23-58` | `-execute` | Stage 03 对 `confirmedTarget != nil` 的前置门禁检查 |
| `Configuration/Base.xcconfig` | `11-17` | `ARCHS`、`IPHONEOS_DEPLOYMENT_TARGET` | 编译期限定 `iphoneos`、`arm64e` 与最低 iOS 16.0 |

### 6.2 iphone-cli VM 实证源码索引（只读参考）

| 仓库相对路径 | 行号范围 | 关键符号 / 字段 | 实证要点 |
| --- | --- | --- | --- |
| `iphone-cli/Platforms/d16ap.json` | `1-45` | `identity`、`topology` | `iPhone14,4` / `t8110`（`0x8110` / board `0x08`），2P+4E |
| `iphone-cli/Platforms/n104ap.json` | `1-35` | `identity`、`topology` | `iPhone12,1` / `t8030`（`0x8030` / board `0x04`），2P+4E |
| `iphone-cli/Platforms/j417ap.json` | `1-35` | `identity`、`topology` | `iPad8,9` / `t8027`（`0x8027` / board `0x3c`），4P+4E，APRR |
| `iphone-cli/Platforms/FirmwareReleases.json` | `1-2228` | `productVersion`、`build`、`model`、`needsKeys` | 三大平台 `15.0 (19A346)` 至 `27.3.1 (24C101)` 完整固件与免密清单 |
| `iphone-cli/Sources/IPhoneMachineInterface/MachineModel.swift` | `8-53, 129-133` | `MachineModel`、`monitorSince` | 定义三平台元数据及 SPTM+TXM 引入版本（d16: 17、t8030: 27、j417: nil） |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-tree.c` | `683-790, 977-1019, 3144-3173, 3365-3368, 3819-3852` | `edit_chosen()`、`edit_cpus()`、`name_board()`、`is_the_board()`、`boot_tree_edit()` | 校验并保留根 `model`、注入 `/chosen` 与 `/cpus` 属性，以及 `name_board()` 将根 `compatible` 从 `*AP` 改写为 `*DEV` |
| `iphone-cli/Engine/devices_apple/common/apple_t8030_kind.c` | `32-63` | `apple_chip_ap_midr()`、`apple_machine_configure_ap_cpu()` | 按芯片与 E/P 核索引填充 vCPU `MIDR_EL1` 与特征上限 |
| `iphone-cli/Engine/devices_apple/chips/t8110.cpp` | `133-166` | `apple_chip_t8110.cpu` | A15 `midr_e=0x611f0301`、`midr_p=0x611f0311`，对应 `hw.cpufamily = 0xDA33D83D` |
| `iphone-cli/Engine/devices_apple/chips/t8030.cpp` | `163-195` | `apple_chip_t8030.cpu` | A13 `midr_e=0x611f0131`、`midr_p=0x611f0121`，对应 `hw.cpufamily = 0x462504D2` |
| `iphone-cli/Engine/devices_apple/chips/t8027.cpp` | `180-214` | `apple_chip_t8027.cpu` | A12Z `midr_e=0x611f0110`、`midr_p=0x611f0100`，对应 `hw.cpufamily = 0x07D34B9F` |
| `iphone-cli/Engine/devices_apple/boot/apple-iphone-machine.c` | `5997-6021` | AP vCPU 初始化循环 | 为每个 AP 核心应用 `apple_machine_configure_ap_cpu()` |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI+Device.swift` | `33-48` | `executeDevice("device.info")` | Guest 守护进程对外上报 `ios_build` 与设备快照 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/GuestAPI.swift` | `78-89, 125-133` | `health()`、`systemBuildVersion` | 两段式 `sysctlbyname("kern.osversion")` 读取运行构建号 |
| `iphone-cli/Guest/Sources/IPhoneCLIDaemon/DaemonTouchscreen.swift` | `34-38` | `DaemonTouchscreen.panel` | Guest 内直接经 `uname(&system).machine` 识别机型 |
| `iphone-cli/Guest/Tests/check-hw.py` | `42-215` | `DEVICE_EXPECTATIONS` | 三大平台 `hw.machine`、`hw.cpufamily`、`hw.cpusubtype`、`FEAT_PAuth`、`kern.hv_vmm_present` 实测断言基准 |
