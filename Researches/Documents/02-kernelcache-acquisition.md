# Stage 02：KernelCache 获取（`RLXEngineStageKernelCacheAcquisition`）

## 阶段定位与元信息

| 属性 | 取值 |
| --- | --- |
| 阶段序号 | Stage 02（总执行顺序第 2 步，Preflight 阶段第 2 步；Jailbreak 分支 12 步中的第 2 步，Removal 分支 6 步中的第 2 步） |
| 阶段枚举名 | `RLXEngineStageKernelCacheAcquisition`（`RelaxinEngine/Engine/RLXEngineTaskUpdate.h`） |
| Task 实现类 | `RLXKernelCacheAcquisitionTask`（继承自 `RLXEngineTask`，展示名称 `"kernelcache acquisition"`，诊断阶段名 `stage=obtain_kernelcache`） |
| 所属分支 | `RLXEngineStageBranchAll`（`RLXEngineStageBranchJailbreak \| RLXEngineStageBranchRemoval`，双分支共用） |
| 前置依赖（输入） | `context.confirmedTarget`（由 Stage 01 `RLXTargetConfirmationTask` 填充，含 `targetDeviceIdentifier`、`targetCPUFamily`、`targetOSVersion`、`targetOSBuild`）；`context.runtimeEnvironment`（`resourceBundle` 与 `dataDirectoryURL`）；运行时只读系统信息（`IODeviceTree:/chosen` 的 `boot-manifest-hash` 与 `sysctlbyname("hw.target")`） |
| 阶段产出（输出） | 互斥二选一写入 `RLXEngineRunContext`：`context.kernelcachePath`（可用 kernelcache 本地文件路径）**或** `context.kernelOffsetProfile`（预计算偏移配置；当前 `RLXKernelOffsetTable` 为空桩实现，恒不命中） |
| 关联错误码 | `RLXEngineErrorCodeInvalidAction`（`1`，前置 `confirmedTarget` 缺失）；`RLXEngineErrorCodeKernelcacheUnavailable`（`3`，本地源、偏移表与网络局部抓取全部失败） |
| 核心源码文件 | `RelaxinEngine/Stages/Preflight/RLXKernelCacheAcquisitionTask.h/.m`、`RelaxinEngine/KernelAccess/Access/RLXKernelcacheStaging.h/.m`、`RelaxinEngine/KernelAccess/Analysis/RLXKernelOffsetTable.h/.m`、`RelaxinEngine/Engine/RLXRuntimeEnvironment.h/.m`、`RelaxinEngine/Stages/Preflight/RLXSysctl.h/.m`、`Vendor/libgrabkernel2/`、`Vendor/partial/` |

---

## 1. 阶段职责与设计目标

`RLXKernelCacheAcquisitionTask` 位于 `RLXTargetConfirmationTask`（Stage 01）之后、`RLXKernelCacheLayoutAnalysisTask`（Stage 03）与 `RLXKernelAccessAcquisitionTask`（Stage 04）之前，是越狱安装分支（`RLXEngineStageBranchJailbreak`）与越狱卸载分支（`RLXEngineStageBranchRemoval`）共同依赖的前置资源准备阶段。

在 RelaxinBase 的架构中，底层物理内存读写与内核基址由虚拟化环境直接提供，但即便如此，上层仍必须在无任意内核函数调用（无 `kcall`）的约束下精确掌握运行中内核的符号地址与结构体布局（例如页表翻译所需的 `gVirtBase`、`gPhysBase`、`gPhysSize`、`ptov_table`、`T1SZ_BOOT`，权限提升与凭证切换所需的 `allproc`、`proc.struct_size`、`task.itk_space`、`vm_map.pmap`，以及 `trustcache`、`sandbox`、`devmode`、`sptm_args` 等——统一声明于 `Vendor/Dopamine/BaseBin/libjailbreak/src/info_fields.h` 的 `FOUND` 类字段）。因此，无论是安装还是卸载，Stage 04 都必须拥有匹配的内核布局数据源。

Stage 02 的核心设计目标可以归纳为五点：

1. **本地优先、最小网络依赖**：按「系统路径 → App 资源包 → App 可写数据目录」顺序优先复用设备上已有的可用 `kernelcache`，避免不必要的网络传输。
2. **文件与预计算表的双轨契约**：在 `RLXEngineRunContext` 中通过 `kernelcachePath` 与 `kernelOffsetProfile` 提供互斥的布局数据源。按 `RLXKernelCacheAcquisitionTask.m` 注释设计，当所有本机文件源均未命中时，优先查询随包分发的 `RLXKernelOffsetTable` 以跳过网络下载；仅在查表也未命中时才触发联网抓取。
3. **局部 HTTP Range 抓取与强完整性校验**：网络路径基于 `Vendor/libgrabkernel2` 与 `Vendor/partial`，通过 AppleDB 定位公开 IPSW/OTA 链接，仅利用 HTTP `Range` 请求从多 GB 远端 ZIP 中提取 `BuildManifest.plist` 与匹配的单一 `KernelCache` 成员，并在落盘前校验其密码学摘要与 `BuildManifest` 一致。全量下载兜底已被刻意移除。
4. **原子落盘防止半截文件污染**：网络下载先写入带随机 UUID 的 `.partial-<UUID>` 临时文件，经摘要与可读性校验后再以 `rename(2)` 原子发布至 `<dataDirectory>/kernelcache`；目录扫描阶段同步屏蔽 `.partial-`、`.next`、`.identity.plist` 等中间或伴随文件。
5. **纯用户态、零内核副作用**：本阶段只执行文件系统探测、IOKit 只读查询、`sysctl` 读取及可选 HTTPS/HTTP 请求，不触发任何内核写操作，失败时不产生内核脏状态。

---

## 2. 端到端执行流程

在 `RLXEngineStageRegistry.m` 中，`stages[]` 明确声明 `RLXEngineStageKernelCacheAcquisition` 属于 `RLXEngineStageBranchAll` 并固定排在索引 1（位置 `[2/N]`）。`RLXEngineTaskQueue` 在串行队列 `com.aapl.relaxin.engine.tasks` 上调用 `[task execute]`。

### 2.1 执行步骤拆解

按 `RLXKernelCacheAcquisitionTask.m`（第 47–107 行）真实代码顺序，阶段执行分为六个决策层级：

1. **前置目标校验（第 48–57 行）**
   - 读取 `self.context.confirmedTarget`（由 Stage 01 校验 `manifest` 与 `uname`/`hw.cpufamily`/`kern.osproductversion`/`kern.osversion` 一致后写入）。
   - 若为 `nil`，构造 `stage=obtain_kernelcache`、`confirmed_target=false` 诊断信息并直接返回 `RLXEngineErrorCodeInvalidAction`。

2. **源 1：系统路径探测 `systemKernelcachePath`（第 63、149–174 行）**
   - **优先 Preboot 哈希路径**：调用 `IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/chosen")` 打开设备树 `/chosen` 节点，读取 `boot-manifest-hash` 属性（`NSData`）。若非空，按逐字节大写十六进制 `%02X` 拼接出：
     `/private/preboot/<HEX_BOOT_MANIFEST_HASH>/System/Library/Caches/com.apple.kernelcaches/kernelcache`
     并调用 `rlx_firmware_image_status()` 校验可用性。
   - **次选经典系统路径**：若 `chosen` 节点不可用、`boot-manifest-hash` 缺失或 Preboot 路径不可用，回退检测 `/System/Library/Caches/com.apple.kernelcaches/kernelcache`。
   - **可用性判定 `rlx_firmware_image_status()`（`RLXFirmwareImageFile.m` 第 16–36 行）**：
     1. `stat(2)` 成功，且满足 `S_ISREG(st_mode)`（普通文件，沿符号链接解析后为常规文件）且 `st_size > 0`；
     2. `open(path, O_RDONLY | O_CLOEXEC)` 成功；
     3. `read(fd, &byte, 1) == 1` 实测至少可读出首字节（确保穿透权限/沙盒/TCC 限制，而非仅目录项可见）。

3. **源 2：App 资源包目录扫描（第 64–66、126–147 行）**
   - 对 `resourceBundle.bundlePath` 调用 `rlx_find_firmware_image()`（与 SPTM/TXM 镜像共用）：
     1. 先精确探测 `<dir>/kernelcache`；
     2. 若不可用，获取目录内容列表并按 `compare:` 字典序排序，依次筛选满足以下全部条件的条目：
        - 不等于 `"kernelcache"`（已测过）；
        - 以 `"kernelcache"` 为前缀（如 `kernelcache.release.iphone14`）；
        - 不以 `".identity.plist"` 结尾；
        - 不包含 `".partial-"` 或 `".next"` 子串；
     3. 返回首个通过 `rlx_firmware_image_status()` 的候选完整路径。

4. **源 3：可写数据目录扫描（第 67–69 行）**
   - 以相同逻辑对 `runtimeEnvironment.dataDirectoryURL.path` 调用 `rlx_find_firmware_image()`。
   - 在原生 Relaxin App 中，`RLXRuntimeEnvironment.defaultEnvironment` 将 `dataDirectoryURL` 指向沙盒 `Documents/`（见 `RLXRuntimeEnvironment.m` 第 27–37 行），且 `Relaxin/Resources/Info.plist` 启用了 `UIFileSharingEnabled = true`，因此可复用前次运行下载的 `Documents/kernelcache` 或用户通过文件共享预先投放的 `kernelcache*` 文件。

5. **源 4：预计算偏移表查询（第 78–93 行）**
   - 仅当源 1–3 全部未命中时，使用 `target[RLXEngineManifestTargetDeviceIdentifierKey]` 与 `target[RLXEngineManifestTargetOSBuildKey]` 查询 `RLXKernelOffsetTable`。
   - 若返回非空 `RLXKernelOffsetProfile`：
     - 将其写入 `self.context.kernelOffsetProfile`（此时不设置 `self.context.kernelcachePath`）；
     - 记录 INFO 日志 `kernelcache offsets from table device=... build=... xnu=... kernelcache=...`；
     - 立即返回 `nil`（成功退出，跳过网络下载）。
   - **当前实现说明**：`RLXKernelOffsetTable.m` 为编译期保留的空桩实现（`profileForDeviceIdentifier:osBuild:` 恒返回 `nil`，`coverageCount` 为 `0`），因此在当前代码基线上必然落入源 5。

6. **源 5：网络局部抓取与原子发布（第 96–106、186–248 行）**
   - 调用 `downloadedKernelcacheForTarget:offsetTable:error:`：
     1. 确保 `dataDirectoryURL` 存在（`createDirectoryAtURL:withIntermediateDirectories:YES`）；失败时记录 `directoryError` 并置 `dataDirectoryURL = nil`。
     2. 收集目标标识参数：
        - `deviceIdentifier` ← `target[RLXEngineManifestTargetDeviceIdentifierKey]`
        - `build` ← `target[RLXEngineManifestTargetOSBuildKey]`
        - `boardConfiguration` ← `rlx_sysctl_string("hw.target")`
        - `osName` ← `osNameForDeviceIdentifier:`（前缀 `"iPhone"` → `"iOS"`，前缀 `"iPad"` → `"iPadOS"`，其余返回 `nil`）
     3. 拼接目标路径 `downloadPath = <dataDirectory>/kernelcache` 与唯一临时路径 `temporaryPath = <dataDirectory>/kernelcache.partial-<UUID>`。
     4. 仅当 `temporaryPath`、`osName`、`build`、`boardConfiguration` 全部非空时，调用 `grab_kernelcache_for_with_error(osName, build, deviceIdentifier, boardConfiguration, temporaryPath, &downloadError)`。
     5. 若返回成功且 `rlx_firmware_image_status(temporaryPath)` 为 0，调用 POSIX `rename(temporaryPath, downloadPath)` 原子切换并返回 `downloadPath`；若 `rename` 失败则记录 `NSPOSIXErrorDomain(errno)`。
     6. 失败路径均执行 `removeItemAtPath:temporaryPath` 清理临时文件，并构造 `RLXEngineErrorCodeKernelcacheUnavailable`。
   - 任一文件源（源 1/2/3/5）成功后，将最终路径写入 `self.context.kernelcachePath`，打印 `kernelcache ready path=<path>` 并返回 `nil`。

### 2.2 阶段决策流程图

```mermaid
flowchart TD
    Start["Stage 02 启动: execute()"] --> CheckTarget{"context.confirmedTarget 是否存在?"}
    CheckTarget -- "否" --> ErrInvalid["返回 RLXEngineErrorCodeInvalidAction (1)"]
    CheckTarget -- "是" --> SysPreboot["源 1a: 读取 IODeviceTree:/chosen boot-manifest-hash 探测 /private/preboot/HASH/.../kernelcache"]
    SysPreboot --> SysPrebootOK{"文件常规、非空且首字节可读?"}
    SysPrebootOK -- "是" --> SavePath["设置 context.kernelcachePath 并返回成功"]
    SysPrebootOK -- "否" --> SysLegacy["源 1b: 探测 /System/Library/Caches/com.apple.kernelcaches/kernelcache"]
    SysLegacy --> SysLegacyOK{"可用?"}
    SysLegacyOK -- "是" --> SavePath
    SysLegacyOK -- "否" --> BundleScan["源 2: 扫描 resourceBundle.bundlePath (精确名 kernelcache 或前缀 kernelcache*)"]
    BundleScan --> BundleOK{"可用?"}
    BundleOK -- "是" --> SavePath
    BundleOK -- "否" --> DataScan["源 3: 扫描 runtimeEnvironment.dataDirectoryURL (排除 .identity.plist / .partial- / .next)"]
    DataScan --> DataOK{"可用?"}
    DataOK -- "是" --> SavePath
    DataOK -- "否" --> TableLookup["源 4: 查询 RLXKernelOffsetTable (deviceIdentifier, osBuild)"]
    TableLookup --> TableHit{"命中 Profile? (当前实现恒为否)"}
    TableHit -- "是" --> SaveProfile["设置 context.kernelOffsetProfile 并返回成功"]
    TableHit -- "否" --> DownloadPrep["源 5: 准备 dataDirectory, 读取 hw.target, 映射 osName (iOS / iPadOS)"]
    DownloadPrep --> GrabCall["调用 grab_kernelcache_for_with_error() 写入 kernelcache.partial-UUID"]
    GrabCall --> GrabOK{"下载成功且首字节可读?"}
    GrabOK -- "否" --> CleanupFail["删除 partial 临时文件 并返回 RLXEngineErrorCodeKernelcacheUnavailable (3)"]
    GrabOK -- "是" --> AtomicRename["POSIX rename(partial, dataDirectory/kernelcache)"]
    AtomicRename --> RenameOK{"rename == 0?"}
    RenameOK -- "是" --> SavePath
    RenameOK -- "否" --> CleanupFail
```

### 2.3 远程局部抓取交互时序图

```mermaid
sequenceDiagram
    participant Task as "RLXKernelCacheAcquisitionTask"
    participant GK as "libgrabkernel2 (grabkernel.m / appledb.m)"
    participant ADB as "api.appledb.dev"
    participant Part as "Vendor/partial (Partial)"
    participant CDN as "Apple Firmware CDN"
    participant FS as "Local FileSystem"

    Task->>GK: "grab_kernelcache_for_with_error(osName, build, device, board, partialPath)"
    GK->>FS: "deleteCachedHSTS() 删除 Library/Caches/{bundleID}/HSTS.plist"
    GK->>ADB: "GET /ios/{osName};{build}.json (ephemeral session)"
    alt "直查失败或无可用链接"
        GK->>ADB: "GET /ios/main.json.xz"
        ADB-->>GK: "LZMA 压缩的全量固件索引"
    end
    GK->>GK: "linksFromSources(): 过滤 deviceMap / ipsw|ota / 非 delta / 非 auth 域名 / active==true"

    loop "遍历候选链接 (每候选最多重试 3 次, 间隔 1s)"
        GK->>Part: "partialZipWithURL(zipURL)"
        Part->>CDN: "HEAD zipURL"
        CDN-->>Part: "200 OK, Accept-Ranges: bytes, Content-Length"
        Part->>CDN: "GET Range: 末尾 42 字节 (ZIP64 Locator + EOCD)"
        opt "检测到 ZIP64 Locator (0x07064b50)"
            Part->>CDN: "GET Range: ZIP64 EOCD (56 字节)"
        end
        Part->>CDN: "GET Range: Central Directory 全表"
        Part-->>GK: "返回已建索引的 Partial 实例"

        GK->>Part: "getFileForPath(BuildManifest.plist 或 AssetData/boot/BuildManifest.plist)"
        Part->>CDN: "GET Range: Local Header (30B) + 压缩数据段"
        Part-->>GK: "返回解压后的 BuildManifest.plist"
        GK->>GK: "校验 ProductBuildVersion / SupportedProductTypes, 按 DeviceClass 定位 KernelCache 路径与 Digest"

        GK->>Part: "getFileForPath(kernelCachePath)"
        Part->>CDN: "GET Range: Local Header (30B) + KernelCache 载荷"
        Part-->>GK: "返回解压后的 KernelCache 字节流"
        GK->>GK: "CC_SHA1 / CC_SHA256 / CC_SHA384 校验实际摘要 == Manifest Digest"
        GK->>FS: "writeToFile(partialPath, NSDataWritingAtomic)"
    end

    GK-->>Task: "返回 true"
    Task->>FS: "rlx_firmware_image_status(partialPath) + rename(partialPath, Documents/kernelcache)"
```

---

## 3. 核心机制与底层原理

### 3.1 运行时目录抽象与暂存设施（`RLXRuntimeEnvironment` 与 `RLXKernelcacheStaging`）

`RLXRuntimeEnvironment`（`RelaxinEngine/Engine/RLXRuntimeEnvironment.h/.m`）把宿主拥有的只读资源与可写目录封装为不可变对象，包含四个标准化文件 URL：`resourceBundle`、`dataDirectoryURL`、`cacheDirectoryURL` 与 `temporaryDirectoryURL`。原生应用通过 `RLXRuntimeEnvironment.defaultEnvironment` 自动绑定 `NSBundle.mainBundle`、`Documents/`、`Library/Caches/` 与 `NSTemporaryDirectory()`，同时也允许测试或外部宿主注入隔离路径。值得注意的是，`Relaxin/Backend/Utilities/RelaxinReset.swift` 在执行“重置 Relaxin”时只清空 `cacheDirectory`、`temporaryDirectory` 和 `UserDefaults`，**不会删除 `dataDirectory`（`Documents/`）**，因此已落盘的 `Documents/kernelcache` 在重置后仍可复用。

在同一模块体系下，`RelaxinEngine/KernelAccess/Access/RLXKernelcacheStaging.h/.m` 实现了一套专用的原子暂存组件：

- `stagedKernelcachePath` 唯一固定定义为 `<dataDirectoryURL>/kernelcache`。
- `stageKernelcacheAtPath:failureOperation:` 执行严格的状态机操作：
  1. `mkdir(dataDir, 0755)`（忽略 `EEXIST`）→ 失败标为 `create_data_directory`；
  2. `stat(dataDir)` 且检查 `S_ISDIR` → 失败标为 `inspect_data_directory`（非目录返回 `ENOTDIR`）；
  3. 若 `sourcePath` 已等于 `stagedKernelcachePath`，直接返回 `0`（no-op）；
  4. 调用 `copyfile(source, "<stagedPath>.next-<UUID>", NULL, COPYFILE_DATA | COPYFILE_EXCL)` → 失败清理并标为 `copy_kernelcache_data`；
  5. 调用 `rename(nextPath, stagedPath)` 原子发布 → 失败清理并标为 `publish_kernelcache`。

**源码实证的架构现状**：通过全仓符号检索确认，`RLXKernelcacheStaging` 虽然经 Xcode 同步文件组（`PBXFileSystemSynchronizedRootGroup`）编入 `RelaxinEngine.framework`，但在当前代码库中**没有任何活跃调用方**。Stage 02 在命中系统路径或 App Bundle 时直接将原路径写入 `context.kernelcachePath`，仅网络下载路径会落盘到 `<dataDirectory>/kernelcache`。尽管如此，Stage 02 的目录扫描器（`RLXKernelCacheAcquisitionTask.m:136–137`）与 SPTM/TXM 运行时固件扫描器（`RLXRuntimeFirmwareExtraction.m:97–98`）均保留了对 `.next`、`.partial-` 与 `.identity.plist` 的过滤规则，保持与暂存文件命名规范的向后兼容。

这一实现现状在 UI 层带来一个可观察行为：`Relaxin/Interface/Home/HomeViewController+Maintenance.swift`（第 27–35 行）的菜单导出功能 `kernelcacheExportURL` 固定检查 `runtime.dataDirectory/kernelcache` 是否可读。因此，若运行期间 Stage 02 命中了 `/private/preboot/.../kernelcache` 或 `Relaxin.app/kernelcache` 而未触发下载，且此前未向 `Documents/` 写入过 `kernelcache`，导出按钮将处于不可用状态（`canExportKernelcache == false`）。

### 3.2 `Vendor/libgrabkernel2` 的固件发现、身份匹配与摘要强校验

根据 `Vendor/libgrabkernel2/RELAXIN_PATCHES.md` 与 `Vendor/libgrabkernel2/src/` 源码，Relaxin 在集成上游 `alfiecg24/libgrabkernel2` 时做了多项针对性工程强化：

1. **HSTS 与传输策略管理**
   - `grabKernelcacheForIdentity()` 启动前调用 `deleteCachedHSTS()`（`grabkernel.m:57–73`），删除 `Library/Caches/<bundleID>/HSTS.plist`。
   - `appledb.m:31–54` 使用 `NSURLSessionConfiguration.ephemeralSessionConfiguration` 并设 `NSURLRequestReloadIgnoringLocalCacheData`，防止缓存和持久化 HSTS 污染元数据查询。
   - 配合 `Relaxin/Resources/Info.plist` 中的 `NSAppTransportSecurity.NSAllowsArbitraryLoads = true`，确保对 Apple CDN 明文 HTTP 固件链接的 Range 请求不被 ATS 或历史 HSTS 拦截。

2. **AppleDB 双级元数据检索与候选筛选（`appledb.m`）**
   - 第一级直查：`https://api.appledb.dev/ios/<osStr>;<build>.json`。
   - 第二级兜底：当直查网络报错、JSON 无法解析或无可用链接时，下载 `https://api.appledb.dev/ios/main.json.xz`，在内存中通过 `NSDataCompressionAlgorithmLZMA` 解压后遍历匹配 `osStr` 与 `build`。
   - `linksFromSources()`（第 59–99 行）执行五项严格过滤，并保留原始源优先级顺序返回全部候选：
     - `deviceMap` 必须包含请求的 `modelIdentifier`；
     - `type` 仅接受 `"ota"` 或 `"ipsw"`；
     - 丢弃携带 `prerequisiteBuild` 的增量（delta）OTA（Relaxin 补丁通过 `[prerequisiteBuild description]` 兼容字符串与数组两种 JSON 形态）；
     - 丢弃 `hostsNeedingAuth()` 中的开发者认证域名（`adcdownload.apple.com`、`download.developer.apple.com`、`developer.apple.com`）；
     - 仅接受 `[link[@"active"] boolValue]` 为真的活跃链接。

3. **`BuildManifest.plist` 目标校验与硬件身份匹配（`grabkernel.m:75–147`）**
   - 依据候选类型确定归档内前缀：OTA 为 `"AssetData/boot"`，IPSW 为 `""`。
   - 解析 `BuildManifest.plist` 后，先校验顶层 `ProductBuildVersion == expectedBuild` 与 `SupportedProductTypes` 包含 `expectedModelIdentifier`，阻断 AppleDB 元数据错配导致的跨版本下载。
   - 遍历 `BuildIdentities`：
     - 跳过 `Info.Variant` 以 `"Research"` 开头的研发配置（与 `libgrabkernel2.h` 声明的“不支持 research kernel”一致）；
     - Stage 02 调用的 `grab_kernelcache_for_with_error` 走 `DeviceClass == boardconfig.lowercaseString` 匹配路径（库内另提供 `grab_kernelcache_for_hardware_with_error` 支持按 `ApChipID`/`ApBoardID` 整数匹配）；
     - 提取 `Manifest.KernelCache.Info.Path` 与 `Manifest.KernelCache.Digest`，缺失任一项均视为不可验证并跳过。

4. **落盘前密码学摘要验证与全量回退禁用（`grabkernel.m:149–327, 419–470`）**
   - `kernelcacheDigest()` 按 `expectedDigest.length` 动态分派 CommonCrypto 哈希算法：`20` 字节 → `CC_SHA1`，`32` 字节 → `CC_SHA256`，`48` 字节 → `CC_SHA384`；同时限定输入文件大小在 `(0, UINT32_MAX]` 内以防 `CC_LONG` 截断。
   - 仅当下载字节流的实际摘要与 `BuildManifest` 登记值完全相等时，才以 `NSDataWritingAtomic` 写入 `outPath`（即 `.partial-<UUID>`）。
   - 每个候选链接最多执行 3 次 Range 重试（重试前 `sleep(1)`）；所有候选均失败后直接返回终端错误，**绝不触发整包 IPSW/OTA 下载**（`RELAXIN_PATCHES.md` 明确说明已刻意删除上游 robust-download 的全量下载回退）。
   - 所有库内日志通过 `Vendor/libgrabkernel2/src/utils.m` 路由至 `rlx_engine_log(..., "libgrabkernel2", ...)`，单次 Range 失败记为 `WARNING`，全部候选耗尽记为 `ERROR`，并通过 `NSError` 跨过框架边界回传至引擎诊断系统。

### 3.3 `Vendor/partial` 局部 ZIP 解析与 HTTP Range 协议机制

`Vendor/partial`（`partial.h`、`partial_private.h`、`partial.m`）实现了面向远端大 ZIP 的最小字节读取器，使 Relaxin 只需传输数 MB 至数十 MB 即可从 8–12 GB 固件包中精准提取 `BuildManifest.plist` 与 `KernelCache`：

| 阶段 | HTTP 方法与 Range | 核心结构与魔数校验 | 关键实现细节 |
| --- | --- | --- | --- |
| 1. 元数据探测 (`_getMetadata`) | `HEAD` | 要求 HTTP `200`、`Accept-Ranges: bytes`、`expectedContentLength > 0` | 确定远端归档总字节数 `_size` |
| 2. 尾部目录定位 (`_fetchEndOfCentralDirectory`) | `GET` 末尾 42 字节（`22 + 20`）；若为 ZIP64 再读 `eocd_offset` 处 56 字节 | `zip_end_of_central_directory` (`0x06054B50`)、`zip64_end_of_central_directory_locator` (`0x07064b50`)、`zip64_end_of_central_directory` (`0x06064b50`) | 现代 iOS IPSW 均大于 4 GiB，必须依赖 ZIP64 64 位偏移定位 Central Directory |
| 3. 中央目录索引 (`_fetchCentralDirectory`) | `GET` `[cd_offset, cd_offset + cd_size - 1]` | 逐项校验 `zip_central_directory_file_header` (`0x02014B50`) | 将每个文件名映射至内存指针构建 `_fileHeaders` 字典 |
| 4. 单文件提取 (`getFileForPath:`) | `GET` Local Header (30B) + `GET` 压缩载荷区 | `zip_local_file_header` (`0x04034B50`)；`_processZip64` 解码 Extra Field `0x0001` | 按实际 local header 变长文件名与 extra field 计算精确载荷起点；支持 `STORE (0)` 与 raw `DEFLATE (8)`（`inflateInit2(&stream, -MAX_WBITS)`） |

源码层面的几个关键工程约束与边界：
- **协议限制**：`_fetchCompressedFile` 明确拒绝设置了 `ZIP_FLAG_ENCRYPTED`（位 0）或 `ZIP_FLAG_DATA_DESCRIPTOR`（位 3）的成员；`_fetchEndOfCentralDirectory` 假设 ZIP 末尾无非零 comment（见 `partial.m:142` TODO 注释）。
- **会话差异**：`Partial` 使用 `NSURLSessionConfiguration.defaultSessionConfiguration`（而 `appledb.m` 使用 ephemeral 配置），这正是 `grabkernel.m` 必须在每次抓取前调用 `deleteCachedHSTS()` 清除持久化 HSTS 缓存的直接原因。
- **同步阻塞模型**：`appledb.m` 与 `partial.m` 均使用 `dispatch_semaphore_t` 等待 `NSURLSessionDataTask` 完成，由于 Stage 02 运行在 `RLXEngineTaskQueue` 专属后台串行队列 `com.aapl.relaxin.engine.tasks` 上，不会阻塞主线程 UI；但未设置自定义超时的默认 `NSURLSession` 在弱网环境下需受 `EngineSession` 的后台任务租约（`EngineBackgroundTaskLease`）时长约束。

### 3.4 镜像格式兼容、PPL / SPTM / TXM 架构衔接与偏移表定位

#### Stage 02 不解析 Mach-O，格式兼容由下游 XPF 承接

Stage 02 仅交付一个本地可读的非空常规文件路径（`context.kernelcachePath`），既不验证文件头魔数也不做解压。真正的格式识别在 Stage 04 的 `RLXXPFSession` → `Vendor/Dopamine/BaseBin/XPF/src/xpf.c`（第 344–391 行）完成：

- **裸 Mach-O / Fat 镜像**：文件首 4 字节为 `MH_MAGIC_64` 或 `FAT_CIGAM` 时直接只读 `mmap` 零拷贝分析。
- **IMG4 / IM4P 封装镜像**：调用 `Vendor/Dopamine/BaseBin/XPF/src/decompress.c` 中的 `kdecompress()`，剥离 DER 编码的 `IMG4`（可选外层）与 `IM4P`（4 字符类型必须为 `"krnl"`），然后按载荷特征自动分派：
  - 载荷首 8 字节为 `comp` + `lzss`：走内置 `decompress_lzss()`；
  - 附带 DER 压缩记录 `SEQUENCE { 1, uncompressed_size }`：走 Apple `libcompression` 的 `COMPRESSION_LZFSE` 解压。
- **关键限制（无解密能力）**：`kdecompress()` **不支持解开携带 AES Keybag（KBAG）的加密 IM4P**。如果 Stage 02 获得的 `kernelcache` 仍处于加密态，Stage 02 本身不会报错，但下游 XPF 解压将返回 `NULL` 并以 `Failed to load kernel macho` 终止。
- **架构门禁**：XPF 仅查找 `arm64e` 切片（含 `CPU_SUBTYPE_ARM64E`、`0xC0000002` 与 `0xC000000C`），且 `RLXXPFSession.m:142` 明确拒绝非 `arm64e` 内核。

#### PPL 与 SPTM / TXM 设备的统一处理：为何 Stage 02 只需获取 KernelCache

从 `RLXKernelAccess.m`（第 127–246 行）与 `RLXRuntimeFirmwareExtraction.m` 可以看出 RelaxinBase 的一项精巧设计取舍：**Stage 02 既不需要识别当前设备是 PPL 还是 SPTM/TXM，也不需要从 IPSW 中额外下载 SPTM 或 TXM 镜像**。原因在于下游 Stage 04 采用了「两阶段 XPF + 运行时内存提取」流水线：

1. **第一轮 XPF**：仅传入 Stage 02 提供的 `kernelcachePath`（`SPTMPath=nil, TXMPath=nil`），解析 `translation` 集合。在 `xpf.c:398–401`，XPF 通过检查 `arm64e` 内核是否缺少 `__PPLTEXT` 段自动判定 `gXPF.isSPTMDevice`；若为 SPTM 设备，`RLXXPFSession` 自动追加 `sptm` 与 `sptm_physmap` 集合，从而解析出 `kernelSymbol.sptm_args`。
2. **建立基础内核读写**：利用第一轮偏移初始化 `kernel_access_init()`（结合 VM 提供的物理读写与内核基址）。
3. **按需提取 SPTM / TXM**：若 `sptm_args != 0`（SPTM/TXM 设备），`rlx_extract_runtime_firmware_images()` 优先复用 `Documents/sptm.runtime.release` 与 `Documents/txm.runtime.release`，不存在时通过 `jbinfo_read_firmware_bases()` 读取运行态 SPTM/TXM 基址并直接从内核内存重建完整 Mach-O 镜像写入 `Documents/`；PPL 设备（`sptm_args == 0`）则完全跳过此步。
4. **第二轮全量 XPF**：联合 `kernelcache` +（可选的）`sptm`/`txm` 镜像解析全部 7 个核心集合（`translation`、`physmap`、`struct`、`trustcache`、`sandbox`、`devmode`、`namecache`）及补充项 `IOSurface`、`txm_developer_mode_storage`。

#### `RLXKernelOffsetTable`（预计算偏移表）的设计边界

`RLXKernelOffsetTable.h/.m` 与 `RLXEngineRunContext.h:28–34` 完整保留了预计算偏移表的架构契约：若未来在资源包中内置按 `(deviceIdentifier, osBuild)` 索引的 `RLXKernelOffsetProfile`（内含与 `info_fields.h` 键名一致的 `xpc_object_t offsets`），Stage 02 在本地文件源全部未命中时可直接产出 `context.kernelOffsetProfile` 并跳过网络抓取，Stage 03/04 也将跳过文件读取、XPF 分析与 SPTM/TXM 提取。但依据当前仓库源码（`RLXKernelOffsetTable.m:14–33`），该类仅为无条目的空桩，所有运行均走 `kernelcachePath` 路径。

---

## 4. 失败路径、诊断信息与回滚/脏状态语义

### 4.1 失败模式与错误契约汇总

Stage 02 产生的所有错误均通过 `RLXEngineError` 封装在 `RLXEngineErrorDomain`（`"com.aapl.relaxin.engine"`）下，并由 `RLXEngineDiagnostic` 以保序 `key=value` 多行文本写入 `userInfo[RLXEngineDiagnosticKey]`，跨框架边界送入 Swift 层的 `EngineSession+FailureReport.swift` 渲染为 `STOP CODE RLX_ENGINE_<code>` 报告。

| 失败场景 | 错误码 | 触发位置 | 诊断字段 (`RLXEngineDiagnostic`) | 恢复建议 / 说明 |
| --- | --- | --- | --- | --- |
| 缺少 `confirmedTarget` | `RLXEngineErrorCodeInvalidAction` (`1`) | `RLXKernelCacheAcquisitionTask.m:49–57` | `stage=obtain_kernelcache`, `confirmed_target=false` | 必须先执行 Stage 01 |
| `dataDirectory` 创建失败 | `RLXEngineErrorCodeKernelcacheUnavailable` (`3`) | `RLXKernelCacheAcquisitionTask.m:191–195, 224–246` | `stage=obtain_kernelcache`, `bundle=...`, `documents=unavailable`, `device=...`, `build=...`, `board=...`, `downloaded=false`, `offset_table_entries=0`, `failure=<directoryError>` | 底层 `directoryError` 优先于 `downloadError` 透传 |
| 无法映射 `osName` 或读取 `hw.target` | `RLXEngineErrorCodeKernelcacheUnavailable` (`3`) | `RLXKernelCacheAcquisitionTask.m:198–207` | 同上，`downloaded=false`, `failure=unavailable` | 短路跳过 `grab_kernelcache_for_with_error`；`failureReason` 回退默认文案 `"No local kernelcache was found and the download failed."` |
| AppleDB 查询失败 / 无活跃公开链接 | `RLXEngineErrorCodeKernelcacheUnavailable` (`3`) | `appledb.m:167–202`, `grabkernel.m:489–502` | 同上，`downloaded=false`, `failure=<libgrabkernel2 error>` | 常见于离线环境、未收录的新 build、或仅有需认证链接 |
| HTTP Range 失败 / ZIP 结构不兼容 / `BuildManifest` 不匹配 / Digest 不一致 | `RLXEngineErrorCodeKernelcacheUnavailable` (`3`) | `partial.m`, `grabkernel.m:202–377, 419–470` | 同上，`downloaded=false`, `failure=The kernelcache could not be downloaded without fetching the full firmware archive.` | `NSUnderlyingErrorKey` 携带最后一次候选失败的 `libgrabkernel2` 错误链 |
| `rename(partial, kernelcache)` 失败 | `RLXEngineErrorCodeKernelcacheUnavailable` (`3`) | `RLXKernelCacheAcquisitionTask.m:213–219` | 同上，`downloaded=true`, `failure=<NSPOSIXErrorDomain>` | `downloaded=true` 但发布失败，便于区分网络失败与文件系统原子重命名失败 |

### 4.2 延迟暴露的隐性失败（跨 Stage 传导）

由于本地文件探测（源 1/2/3）仅通过 `rlx_firmware_image_status()` 验证“非空常规文件且首字节可读”，**不做文件头解析、不做摘要校验、也不校验与当前运行内核的匹配性**，以下三类异常会在 Stage 02 表现为成功（甚至在 Stage 03 `RLXKernelCacheLayoutAnalysisTask` 同样通过，因为 Stage 03 只再次检查 `NSFileTypeRegular` 与 `NSFileSize > 0`），直到 Stage 04 才暴露：

1. **错误设备/版本的旧 `kernelcache` 滞留在 `Documents/` 或 Bundle**：由于源 2/3 优先于网络下载，旧文件会屏蔽重新抓取；直至 Stage 04 `kernel_access_init()` 校验 `source.kernelSlide != kconstant(slide)`（报 `EPROTO`）或 `source.kernelBase` 处魔数非 `MH_MAGIC_64` 或 `jbinfo_build()` 校验失败时才中断。
2. **携带 AES Keybag（KBAG）的加密 IM4P**：无论来自本地投放还是 `libgrabkernel2` 下载，Stage 02 都会接受它；直至 Stage 04 `RLXXPFSession` 调用 `xpf_start_with_image_paths()`，内部 `kdecompress()` 解压失败并报错 `"Failed to load kernel macho"`。
3. **非 `arm64e` 或损坏截断的本地文件**：Stage 04 报错 `"The kernelcache does not fit this device."` 或 `"The kernelcache could not be opened by XPF."`。

### 4.3 回滚与脏状态语义

- **文件系统回滚**：网络下载写入独立临时文件 `<dataDirectory>/kernelcache.partial-<UUID>`；只要下载、校验、首字节可读性或 `rename(2)` 任一环节失败，第 220–222 行立即将其删除，确保已有的 `<dataDirectory>/kernelcache` 不会被截断或部分覆盖。即使进程在下载中途被强杀，遗留的 `.partial-*` 文件也会被下次运行时的 `rlx_find_firmware_image()` 主动跳过。
- **内核脏状态语义**：Stage 02 执行时尚未进入 Stage 04，`self.context.kernelAccess` 恒为 `nil`。当 Stage 02 失败并退出 `RLXEngineTaskQueue` 主循环后，`errorByFinalizingKernelAccessForContext:error:` 调用 `[context finalizeKernelAccessReturningStatus:]` 直接返回 `NO`，不会附加 `kernel_access_finalize` 或 `kernel_state_may_be_dirty=true`。因此，**Stage 02 失败完全不污染内核状态，用户修正网络或投放正确文件后可直接重试，无需重启设备或虚拟机**。

---

## 5. VM 专用环境分析与 `iphone-cli` VM 实证对照

RelaxinBase 的目标运行环境是由宿主机提供物理内存读写与内核定位的 iOS 虚拟机（`README.md`）。结合只读参考仓库 `iphone-cli` 的真实启动、固件修补与系统还原实现，可以精确还原 Stage 02 在真实 VM 中面临的运行时条件、关键交互与潜在一致性陷阱。

### 5.1 实证一：VM 目标机型、`hw.target` 映射与安全架构分布

在 `iphone-cli/Platforms/` 下定义了三个虚拟硬件平台，其身份字段与 Stage 02 所需标识严格对应：

| 平台配置文件 | `product_type` (`deviceIdentifier`) | `platform` (`DeviceClass` / `hw.target`) | SoC / `chip_id` / `board_id` | Stage 02 `osName` 映射 | 内核保护架构（按版本） |
| --- | --- | --- | --- | --- | --- |
| `iphone-cli/Platforms/d16ap.json` | `iPhone14,4`（iPhone 13 mini） | `d16ap` | A15 / `0x8110` / `0x08` | `"iOS"` | iOS 15–16：PPL；iOS 17+：SPTM + TXM |
| `iphone-cli/Platforms/n104ap.json` | `iPhone12,1`（iPhone 11） | `n104ap` | A13 / `0x8030` / `0x04` | `"iOS"` | PPL（`boot_ppl_open` / `boot_ppl_leave_out`） |
| `iphone-cli/Platforms/j417ap.json` | `iPad8,9`（iPad Pro 11-inch 2nd gen） | `j417ap` | A12Z / `0x8027` / `0x3c` | `"iPadOS"` | PPL + APRR（`apple_el1_cpu_policy_aprr`） |

这三款机型的设备标识符均以 `iPhone` 或 `iPad` 开头，与 `RLXKernelCacheAcquisitionTask.m:176–184` 的 `osNameForDeviceIdentifier:` 完全匹配；`hw.target` 转为小写后亦精确对应各 IPSW `BuildManifest.plist` 中的 `Info.DeviceClass`。

### 5.2 实证二：Direct Boot 加载模型、`/chosen/boot-manifest-hash` 与 Preboot 命中分析

与真机经 SecureROM → LLB → iBoot 从 NAND Preboot 读取并验签 kernelcache 不同，`iphone-cli` 在宿主引擎层直接完成内存加载：

1. **宿主机直接加载与内存映射**：在 `iphone-cli/Engine/devices_apple/boot/apple-iphone-direct-boot.c`（`load()` 第 325–536 行）与 `apple-direct-boot.c` 中，VM 每次启动/复位时直接从宿主机 `--patched` 目录（`boot-images=<dir>`）读取 `KernelCache.im4p`、`DeviceTree.im4p`、`StaticTrustCache.im4p`、`ticket.im4m` 以及（SPTM 设备上的）`Ap_SecurePageTableMonitor.im4p`、`Ap_TrustedExecutionMonitor.im4p`，解包 LZFSE 后直接按物理布局写入客户机 DRAM，并直接配置 vCPU 入口寄存器跳转到 SPTM 或内核入口。
2. **`/chosen/boot-manifest-hash` 的精确注入**：
   - 在 `iphone-cli/Engine/devices_apple/boot/apple-direct-boot.c:1376`，VM 对 `ticket.im4m` 计算 48 字节 SHA-384 摘要存入 `boot->ticket_hash[48]`（定义于 `apple-direct-boot-internal.h:440`）；
   - 在 `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-tree.c:752`，`edit_chosen()` 将这 48 字节写入客户机设备树 `/chosen` 节点的 `"boot-manifest-hash"` 属性：
     `put(boot, chosen, "boot-manifest-hash", boot->ticket_hash, sizeof(boot->ticket_hash));`
3. **系统还原（Restore）阶段的 Preboot 关联**：
   - 在 `iphone-cli/Sources/IPhoneHostFirmware/PatchedFirmwareBuilder.swift:357–368, 976–993` 中，宿主机用修补后的组件哈希改写 `BuildManifest.plist`（其中 `KernelCache` 的 `ManifestPath` 被改写为 `"Patched/KernelCache.im4p"`，`Digest` 被替换为修补后 IM4P 的 SHA-384），并基于该改写清单合成 `ticket.im4m`。
   - 在 `iphone-cli/Sources/IPhoneHostRestore/PatchedRestore.swift:28–60` 中，系统还原通过 APFS `clonefile(2)` 构造 `patched-view` 视图，将这份改写后的 `BuildManifest.plist`、`Patched/KernelCache.im4p` 与 `ticket.im4m` 交给还原管线，且 `Sources/IPhoneHostCLI/BootCommand.swift:599–604` 强制要求后续启动所用的 `--patched` 目录与还原时的固件目录一致。
4. **对 RelaxinBase Stage 02 源 1 的实际含义**：
   - `Relaxin/Resources/Relaxin.entitlements` 已声明 `platform-application`、`com.apple.private.security.no-sandbox`、`com.apple.private.security.storage-exempt.heritable` 与 `kTCCServiceSystemPolicyAllFiles`（在允许 ad-hoc 签名与私有 entitlement 的 VM 内核中直接生效）。
   - 因此，当系统卷通过 `PatchedRestore` 正常完成还原并在 Preboot 分区写入个性化 boot 对象时，客户机设备树中的 `/chosen/boot-manifest-hash` 与 `/private/preboot/<HEX_HASH>/` 目录名对应同一份 `ticket.im4m` 的 SHA-384。只要该路径下存在可读的 `System/Library/Caches/com.apple.kernelcaches/kernelcache`，Stage 02 的**源 1（`systemKernelcachePath`）将直接命中，且拿到的正是经宿主机解密、修补后的匹配镜像**，无需访问网络！
   - 反之，若特定 VM 磁盘镜像未生成该 Preboot 文件或文件权限不可读，Stage 02 会无缝向下探测 App Bundle、Documents，最终回落到 `libgrabkernel2` 网络抓取。

### 5.3 实证三：`FirmwareReleases.json` 的加密现状（`needsKeys`）与 AppleDB 匹配风险

对 `iphone-cli/Platforms/FirmwareReleases.json`（覆盖 iOS/iPadOS 15.0 `19A346` 至 27.3.1 `24C101`）进行统计实证，得出关键数据：

- 总条目数：**257** 条（`d16` 87 条、`t8030` 87 条、`j417` 83 条）。
- `"needsKeys": false` 的条目：**仅 4 条**（占 1.6%），分别是 `d16` 的 `24A437`（27.0）、`t8030` 的 `24A437`（27.0）、`d16` 的 `23A341`（26.0）与 `d16` 的 `22G100`（18.6.2）。
- `"needsKeys": true` 的条目：**253 条**（占 **98.4%**）。

结合 `PatchedFirmwareBuilder.swift:891–915`（`opened()` 使用 `--keys` 去除 AP Keybag 的 AES-CBC 加密层）以及 `apple-direct-boot-image.c:290–294`（`boot_payload_unpack()` 明确拒绝 `payload->encrypted`），当 Stage 02 未能在本地命中而触发 `libgrabkernel2` 从 Apple CDN 抓取原版 IPSW `KernelCache` 时，面临三类现实风险：

1. **加密镜像不可用风险**：虽然 `needsKeys: true` 覆盖了整包中任意带 KBAG 的引导镜像（并非每条记录的 `KernelCache` 本身都加密），但只要目标版本的原版 IPSW `KernelCache` 携带 KBAG，由于 `libgrabkernel2` 不解密且下游 XPF 的 `kdecompress()` 不含 AES 解密逻辑，下载虽能通过 `BuildManifest` 摘要验证并使 Stage 02 返回成功，最终会在 Stage 04 失败。
2. **新版本/测试版与 AppleDB 收录延迟**：`FirmwareReleases.json` 已包含 iOS 26.x 及 27.x 系列（如 `23E246`、`24A437`、`24C69`、`24C101`）。若目标 build 在 `api.appledb.dev` 尚未入库、所有链接被标为 `active: false` 或仅存在 `hostsNeedingAuth()` 中的开发者链接，`libgrabkernel2` 会直接返回无可用候选错误。
3. **离线隔离 VM 网络不可达**：在无外网权限的隔离测试 VM 中，源 5 必然失败；此时依赖 Preboot 命中，或提前将宿主机 `--patched/KernelCache.im4p` 放入 `Relaxin.app/kernelcache` 或 `Documents/kernelcache` 是最稳定的运行方式。

### 5.4 实证四：VM 修补 / 重链接 / 内存重写与原版 IPSW KernelCache 的一致性深度剖析

宿主机 `iphone-cli` 在将原版 IPSW 的 `KernelCache` 送入 VM 运行前，最多会经过**三层加工**。这三层加工对 Stage 02 产物（若拿到原版 IPSW 镜像 vs 拿到宿主修补后镜像）与下游 Stage 04 XPF 分析的一致性影响截然不同：

| 加工层级 | 触发位置与源码依据 | 对 KernelCache 的修改性质 | 与原版 IPSW 镜像的布局/符号一致性 | 对 Stage 02 → Stage 04 (XPF) 的影响 |
| --- | --- | --- | --- | --- |
| **层级 1：Host 离线指令补丁** | `PatchedFirmwareBuilder.swift:696–798`、`FirmwarePatchCatalog.swift`（12 组内核补丁，如 `KernelCodeSigningPatches.swift` 原地将 `bl cs_invalid_page` 改为 `mov w0, #0`） | 仅原地覆写少量 4 字节 ARM64 指令字；不改动 Mach-O 段表、符号 VA 或结构体大小 | 虚拟地址与结构体偏移 **100% 一致** | 使用原版镜像时所有偏移精确匹配且无模式干扰；使用 Preboot 中 patched 镜像时偏移一致，但若某条补丁恰好改写了 XPF 某条 pattern 锚点指令，存在局部匹配失败的潜在风险 |
| **层级 2A：`--krw` 注入（`MH_FILESET`，iOS 16+）** | `PatchedFirmwareBuilder.swift:662–685`、`KernelKRW/FilesetKextLinker.swift`、`KernelKRW/Builder/KernelCollectionBuilder.swift` | 将原版 `MH_FILESET` 解包为 KDK，合入 `libvmapplekrw.kext` 后调用 `kmutil create --compress --img4-encode` **重新链接整个 Kernel Collection**，改写 `__auth_stubs` 并写入 `gVMAppleKRWAnchor` | **全局布局漂移（不一致）**：重链接后的段边界、kext 顺序与符号静态 VA 与原版 IPSW 存在系统性偏移差异 | **强不一致陷阱**：若 VM 以 `--krw` 重链接启动，Stage 02 **严禁**使用从 Apple CDN 下载的原版 IPSW kernelcache（或基于原版构建的 `RLXKernelOffsetTable`），否则 Stage 04 算出的符号偏移与运行态内核失配，导致 `kernel_access_init()`/`jbinfo_build()` 失败甚至错误访存；必须使用重链接后的同一份 `KernelCache.im4p`（来自 Preboot、App Bundle 或 `Documents/`） |
| **层级 2B：`--krw` 注入（`MH_EXECUTE`，iOS 15）** | `PatchedFirmwareBuilder.swift:686–687`、`KernelKRW/MHExecutePrelinkInjector.swift:1–20` | 原有段原地不动（保留 `__PPLTEXT` 1 MiB `ADR` 范围与 `apple-direct-boot-ppl.c` 段校验），将 kext 塞入 `__PLK_TEXT_EXEC` / `__PRELINK_DATA` 等空闲段 | 原有核心内核段与符号 VA **保持不变** | 远低于 `MH_FILESET` 重链接风险，但仍以使用同一份 patched 镜像为最佳实践 |
| **层级 3：Direct Boot 运行前内存动态重写** | `apple-direct-boot.c:236–305` (`rewrite()`)、`apple-el1-policy.c`、`apple-direct-boot-kernel.c` | 在 DRAM 载入前于宿主机内存中对 `SPTM`/`TXM`/`BootKC` 原地替换特权寄存器指令（如 `TPIDR_GL2`/`CURRENTG`/`PMC0` 替换为 standin）、AMX 拒绝分支与 commpage 代码 | **仅内存原地等长指令替换**，不改磁盘文件，不改变 `kernelBase`、`boot_slide` 或数据段/符号偏移 | 对 Stage 02 提供的 `kernelcache` 偏移无漂移影响；需注意下游 Stage 04 `RLXRuntimeFirmwareExtraction.m` 从运行态内存提取的 `sptm.runtime.release`/`txm.runtime.release` 包含层级 3 重写指令，可能影响 TXM 代码模式匹配 |

### 5.5 实证五：已证实结论与待 VM 实地验证边界

正如 `RelaxinBase/README.md` 第 40–41 行所记录，截至当前源码状态，内核访问仅在模拟物理内存上验证过，布局分析仅对静态 kernelcache 测试过，尚未完成全流程 VM 实地跑通。因此需明确区分已证实事实与待实地验证边界：

| 类别 | 具体条目 | 依据 / 验证要点 |
| --- | --- | --- |
| **源码已证实** | Stage 02 五级获取顺序、`.partial-<UUID>` 原子落盘、禁用整包下载、`BuildManifest` 摘要强校验 | `RLXKernelCacheAcquisitionTask.m`、`grabkernel.m`、`partial.m` |
| **源码已证实** | `RLXKernelOffsetTable` 为空桩、`RLXKernelcacheStaging` 暂无调用方、`RelaxinReset` 保留 `Documents/` | `RLXKernelOffsetTable.m`、`RLXKernelcacheStaging.m`、`RelaxinReset.swift` |
| **源码已证实** | `iphone-cli` 写入 `/chosen/boot-manifest-hash = SHA384(ticket.im4m)` 且 `PatchedRestore` 用 `Patched/KernelCache.im4p` 替换还原视图 | `apple-direct-boot.c:1376`、`apple-direct-boot-tree.c:752`、`PatchedRestore.swift:54–56` |
| **源码已证实** | `FirmwareReleases.json` 中 253/257（98.4%）固件标记 `needsKeys: true`；`--krw` 在 `MH_FILESET` 上会用 `kmutil` 重链接 kernelcache | `FirmwareReleases.json`、`FilesetKextLinker.swift`、`PatchedFirmwareBuilder.swift` |
| **待 VM 实地验证** | 经 `iphone-cli` 完成还原的各版本（iOS 18 / 26 / 27）guest 磁盘中，`/private/preboot/<HEX>/System/Library/Caches/com.apple.kernelcaches/kernelcache` 是否稳定存在且对 Relaxin 进程可读 | 需在目标 VM 上检查文件实际存在性、UID/权限与 MAC 策略放行效果 |
| **待 VM 实地验证** | 当 Stage 02 命中 Preboot（或预置）的 `Patched/KernelCache.im4p`（含层级 1 指令补丁与层级 2A `kmutil` 重链接）时，XPF 全量集合（含 `sandbox`/`trustcache`/`devmode`）是否全部无误匹配 | 重点核查 `KernelCodeSigningPatches`、`KernelSandboxPatches` 等是否覆盖 XPF 搜索特征 |
| **待 VM 实地验证** | Stage 04 从经过层级 3 `ohv_el1_rewrite` 重写的内存中提取的 `txm.runtime.release`，是否影响 XPF 解析 `txm_trustcache_root` 与 `txm_developer_mode_storage` | 需在 SPTM/TXM 机型（`d16ap` iOS 17+/26/27）上实地验证 |

---

## 6. 核心源码索引

### 6.1 RelaxinBase 仓库源码

| 仓库相对路径 | 行号范围 | 核心类型 / 函数与职责 |
| --- | --- | --- |
| `RelaxinEngine/Stages/Preflight/RLXKernelCacheAcquisitionTask.h` | 1–16 | Stage 02 任务接口定义 |
| `RelaxinEngine/Stages/Preflight/RLXKernelCacheAcquisitionTask.m` | 39–105 | `execute`：前置校验 + 5 级优先获取链 + 写入 `context.kernelcachePath` / `kernelOffsetProfile` |
| `RelaxinEngine/Stages/Preflight/RLXKernelCacheAcquisitionTask.m` | 107–142 | `systemKernelcachePath`、`osNameForDeviceIdentifier:` |
| `RelaxinEngine/Stages/Preflight/RLXKernelCacheAcquisitionTask.m` | 144–206 | `downloadedKernelcacheForTarget:offsetTable:error:`：`.partial-<UUID>` 下载、原子 `rename(2)` 与错误诊断装配 |
| `RelaxinEngine/KernelAccess/Access/RLXKernelcacheStaging.h/.m` | 1–37 / 1–83 | `RLXKernelcacheStaging`：基于 `copyfile(COPYFILE_DATA \| COPYFILE_EXCL)` + `.next-<UUID>` + `rename` 的原子暂存器（当前无活跃调用方） |
| `RelaxinEngine/KernelAccess/Analysis/RLXKernelOffsetTable.h/.m` | 1–50 / 1–33 | `RLXKernelOffsetProfile` 与 `RLXKernelOffsetTable` 预计算偏移表接口及空桩实现 |
| `RelaxinEngine/Engine/RLXRuntimeEnvironment.h/.m` | 1–32 / 1–67 | 不可变运行时目录封装（`resourceBundle`、`dataDirectoryURL`、`cacheDirectoryURL`、`temporaryDirectoryURL`） |
| `RelaxinEngine/Engine/RLXEngineRunContext.h/.m` | 18–35 | `confirmedTarget`、`kernelcachePath` 与 `kernelOffsetProfile` 跨 Stage 共享契约 |
| `RelaxinEngine/Engine/RLXEngineStageRegistry.m` | 43-110 | `stages[]` 与 `tasksForContext:`：将 Stage 02 绑定到 `RLXEngineStageBranchAll` 位置 2 |
| `RelaxinEngine/Stages/Preflight/RLXSysctl.h/.m` | 1–15 / 1–33 | `rlx_sysctl_string()`：读取 `hw.target` 等字符串型 sysctl |
| `RelaxinEngine/Stages/Preflight/RLXKernelCacheLayoutAnalysisTask.m` | 19–54 | 下游 Stage 03 对 Stage 02 产出的存在性与常规文件预检 |
| `RelaxinEngine/KernelAccess/Access/RLXKernelAccess.m` | 86–239 | 下游 Stage 04 两阶段 XPF 调用、SPTM/TXM 内存提取与 `jbinfo_build` 消费链 |
| `RelaxinEngine/KernelAccess/Access/RLXRuntimeFirmwareExtraction.m` | 186–321 | `rlx_extract_runtime_firmware_images`：运行时从内存重建 SPTM/TXM |
| `RelaxinEngine/KernelAccess/Analysis/RLXFirmwareImageFile.m` | 16–62 | `rlx_firmware_image_status` 与 `rlx_find_firmware_image`：kernelcache、SPTM、TXM 共用的可用性判定与目录查找 |
| `RelaxinEngine/KernelAccess/Analysis/RLXXPFSession.m` | 56–198 | 动态加载 `libchoma`/`libxpf`，调用 `xpf_start_with_image_paths` 解析各偏移集合 |
| `Vendor/libgrabkernel2/RELAXIN_PATCHES.md` | 1–25 | Relaxin 相对上游 `libgrabkernel2` 的定制改造说明（禁用全量下载、摘要校验、错误回传、日志路由） |
| `Vendor/libgrabkernel2/src/appledb.m` | 31–202 | `makeSynchronousRequest`、`linksFromSources`、`firmwareCandidatesFromDirect`、`firmwareCandidatesFromAll`、`getFirmwareURLCandidatesFor` |
| `Vendor/libgrabkernel2/src/grabkernel.m` | 57–377, 419–565 | `deleteCachedHSTS`、`kernelcacheIdentityFromManifest`、`kernelcacheDigest`、`downloadKernelcacheRange`、`downloadKernelcacheWithRetries`、`grabKernelcacheWithCandidates`、`grab_kernelcache_for_with_error` |
| `Vendor/libgrabkernel2/src/utils.m` | 11–39 | 将 `libgrabkernel2` 日志统一接入 `rlx_engine_log` |
| `Vendor/partial/RELAXIN_PATCHES.md` | 1–10 | Relaxin 对 `partial` 的头文件命名空间与日志静音改造 |
| `Vendor/partial/src/partial.m` | 26–529 | `Partial`：`HEAD` 探测、ZIP/ZIP64 EOCD 与 Central Directory 局部 Range 拉取、单文件定位与 `STORE`/`DEFLATE` 解压 |
| `Vendor/Dopamine/BaseBin/XPF/src/xpf.c` | 344–425 | `xpf_start_with_image_paths`：Mach-O/IM4P 加载、`arm64e` 切片筛选与 `__PPLTEXT`/SPTM 自动识别 |
| `Vendor/Dopamine/BaseBin/XPF/src/decompress.c` | 94–146 | `kdecompress()`：IMG4/IM4P("krnl") DER 解析与 LZSS/LZFSE 解压（不含 KBAG 解密） |
| `Relaxin/Resources/Relaxin.entitlements` | 1–32 | App 沙盒豁免与全文件访问权限声明（支撑源 1 访问 `/private/preboot/...`） |
| `Relaxin/Resources/Info.plist` | 1–33 | `NSAllowsArbitraryLoads=true`（允许 HTTP Range CDN 访问）与 `UIFileSharingEnabled=true` |
| `Relaxin/Interface/Home/HomeViewController+Maintenance.swift` | 27–35 | `kernelcacheExportURL`：仅当 `Documents/kernelcache` 存在且可读时开放导出 |
| `Relaxin/Backend/Utilities/RelaxinReset.swift` | 10–51 | 重置仅清理 Caches/tmp/Defaults，保留 `Documents/` |

### 6.2 `iphone-cli` VM 实证参考源码

| 仓库相对路径 | 行号范围 | 关键符号与实证要点 |
| --- | --- | --- |
| `iphone-cli/Engine/devices_apple/boot/apple-iphone-direct-boot.c` | 325–536 | `load()`：从 `--patched` 目录直接加载 `KernelCache.im4p`、`ticket.im4m` 及各组件写入 DRAM |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot.c` | 236–305, 502–537, 1376–1428 | `rewrite()`、`open_images()`、`open_inputs()`：EL1 动态指令重写与 `CC_SHA384(ticket) -> ticket_hash` |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-image.c` | 183–337 | `boot_payload_open()`、`boot_payload_unpack()`：IM4P/LZFSE 解包及拒绝加密 KBAG |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-tree.c` | 751–786 | `edit_chosen()`：向设备树 `/chosen` 写入 48 字节 `boot-manifest-hash` |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-ppl.c` | 1–121 | `boot_ppl_open()`、`boot_ppl_leave_out()`：无 SPTM/TXM 时对 `__PPLTEXT` 内核的段级加载 |
| `iphone-cli/Engine/devices_apple/boot/apple-direct-boot-kernel.c` | 1–160 | `refuse_amx()` 等 Direct Boot 内核指令级适配 |
| `iphone-cli/Engine/devices_apple/boot/apple-el1-policy.c` | 1–90 | `apple_el1_cpu_policy` 与 `apple_el1_standins`：特权寄存器重写策略 |
| `iphone-cli/Platforms/FirmwareReleases.json` | 1–2228 | 257 条支持固件清单统计（仅 4 条 `needsKeys: false`，253 条 `needsKeys: true`） |
| `iphone-cli/Platforms/d16ap.json` / `n104ap.json` / `j417ap.json` | 头部身份块 | 3 款 VM 平台 `product_type`、`chip_id`、`board_id` 与架构实证 |
| `iphone-cli/Sources/IPhoneHostFirmware/PatchedFirmwareSource.swift` | 1–115 | 从本地 IPSW 或解压目录读取原版固件成员及 `__TEXT_EXEC` 解析 |
| `iphone-cli/Sources/IPhoneHostFirmware/PatchedFirmwareBuilder.swift` | 88–103, 357–370, 662–798, 891–931 | 宿主机解密 (`opened`)、可选 `--krw` 注入 (`linkVMAppleKRW`)、指令修补 (`patchedOutputs`)、改写 `BuildManifest` 与合成 `ticket.im4m` |
| `iphone-cli/Sources/IPhoneHostFirmware/PatchedFirmware.swift` | 242–389 | `manifestPaths`、`directBootComponents`、`checkDirectBoot` |
| `iphone-cli/Sources/IPhoneHostFirmware/KernelKRW/FilesetKextLinker.swift` | 1–153 | `MH_FILESET`（iOS 16+）通过 `kmutil` 重链接整个 Kernel Collection 导致布局漂移 |
| `iphone-cli/Sources/IPhoneHostFirmware/KernelKRW/MHExecutePrelinkInjector.swift` | 1–100 | `MH_EXECUTE`（iOS 15）原地保留原有段并在空闲预链接段注入 kext |
| `iphone-cli/Sources/IPhoneHostRestore/PatchedRestore.swift` | 1–74 | 通过 APFS `clonefile(2)` 构造 `patched-view`，向还原流程注入改写 `BuildManifest` 与 `Patched/KernelCache.im4p` |
