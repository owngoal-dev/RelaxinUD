# 内置 kernelcache / SPTM / TXM 偏移表

Relaxin 在设备上要从 kernelcache、SPTM、TXM 里读的静态值，都是对应镜像的纯函数。
这里的工具把这件事提前做完，
把结果打包成 `Relaxin/Resources/KernelOffsets.plist`，让 Task02 在本地 kernelcache
来源全部落空后、开始真实下载之前查表——命中时下载、拷贝与解析都不再发生。

查不到就继续原来的下载路径：表缺失、schema 不认识、本机的设备与 build 不在表内，
或条目不适配当前 CPU family 时，Task02 才调用 libgrabkernel2。

## 组成

| 路径 | 作用 |
| --- | --- |
| `dump-kernel-offsets.c` | 单个 kernelcache 或 kernel/SPTM/TXM 镜像组的提取器，输出 JSON |
| `build-offset-table.py` | 遍历语料库、去重、汇总成 XML plist |
| `audit-offset-table.py` | 横向比对生成结果，找出偏离预期的条目 |
| `Makefile` | 用 macOS 版 ChOma / XPF 构建提取器 |

提取器**编译的是引擎自己的源码**——`Rocket/Profile/StaticProfile.c`、
`Rocket/Backend/GFX/Patterns.c`、`Rocket/Profile/XNUVersion.c`。这是整套方案成立的
前提：表不是对设备端逻辑的第二种实现，它就是设备端逻辑，只是提前跑了一遍。

## 表里有什么

`RocketStaticKernelProfile`（见 `StaticProfile.h`）的全部字段，加上交给
`jbinfo_initialize_dynamic_offsets` 的那本偏移字典：

- 静态内核基址、arm64e / SPTM / fileset / PPL `__TEXT` 标志、XNU build 与 OS 版本；
  A10/A11 的 arm64 profile 会明确记录为非 arm64e、非 PPL、非 SPTM；
- Rocket 建立地址翻译要用的十个 XPF 项（`cpu_ttep`、`gVirtBase`、`gPhysBase`、
  `gPhysSize`、`ptov_table`、`allproc`、`vm_map.pmap`、`ARM_TT_L1_INDEX_MASK`、
  `T1SZ_BOOT`、`kernel_el`）；
- SPTM 设备的 `sptm_args` 静态地址，以及稳定态 Full physrw 分配页表时维护
  frame type/refcount/level 所需的 `libsptm_frame_table`；
- 独立 SPTM/TXM 的静态基址，以及从 TXM 精确解析的 `txm_trustcache_root`；能解析时
  额外缓存可选的 `txm_developer_mode_storage`，与原内核 Developer Mode 路径一起写入；
- iOS 26 beta 2+ 的 `task.security_config`；首个 beta 没有该字段，因此不生成；
- 生成该 SPTM profile 所用的 kernelcache、SPTM、TXM 三份 SHA-256；
- GFX pattern recovery 的 15 个结果（DMAFail 后端不需要，A12 kernelcache 也没有
  AGXG fileset，这类 profile 记为“无 GFX 偏移”而不是失败）；
- `xpf_construct_offset_dictionary` 对本 kernelcache 支持的那组 set 的完整输出，
  外加引擎会补上的 `kernelConstant.staticBase`。
- `ioregistry` 集合中的 `kernelSymbol.gIORegistryLastID`；它由
  `IORegistryEntry::attachToParent` 的 ID 分配数据流定位，供首启快照及后续 userspace
  reboot 的 boomerang 交接使用。

**表里没有的**：一切来自运行中内核的东西——slide、`cpu_ttep` 指向的实际值、ptov
表内容、kernel roots、stage-1 VM range。这些从来就不在文件里，仍然在设备上现读。

## 编码约定

内核地址超过 `Int64` 上限，而 plist 的整数是有符号的，所以生成器写入二进制补码，
`RLXKernelOffsetTable.m` 用 `-unsignedLongLongValue` 取回同样的位模式。表的
`schema` 与 `profileVersion` 两个版本号必须同时被生成器和读取器认识，否则整张表被
拒绝——读取器宁可让所有设备回落到读 kernelcache，也不交出半张表。

## 重新生成

需要一份本地三镜像语料库，默认 `~/Projects/kernelcaches`，带 `index.json`
（`DevKit/Helpers/KernelCaches/fetch-kernelcaches.py` 的产物）。

```sh
make kernel-offsets
```

或者手工分两步、并指定参数：

```sh
make -C DevKit/Helpers/KernelOffsets
DevKit/Helpers/KernelOffsets/build-offset-table.py \
    --corpus ~/Projects/kernelcaches \
    --min-version 16.5 --max-version 26.0.1
```

只验证单个 finder、不要求 SPTM/TXM 配套镜像时，可直接对任意 kernelcache 运行：

```sh
build/KernelOffsets/rlx-dump-kernel-offsets \
    --resolve kernelSymbol.gIORegistryLastID /path/to/kernelcache
```

默认收录抓取器已写入 `index.json` 的 arm64/arm64e 镜像组。产品范围由抓取器统一
裁剪，实际发布范围来自固件清单。
非 PPL 与 PPL profile 只需要 kernelcache；SPTM profile 必须同时
存在正确配对的 SPTM/TXM。arm64e 产品矩阵为：iOS 16.5–17.3.1 的 A12–A17，
以及 iOS 17.4–18.7.1、26.0–26.0.1 的 A12/A12X/A12Z/A13。抓取脚本会排除
19–25 和新范围里的 A14+；`build-offset-table.py` 只复核 XPF 提取结果与索引架构
一致，必要时可用 `--min-version` / `--max-version` 主动收窄本次出表范围。

kernelcache 内建的版本字段只到次版本：20F75 是 iOS 16.5.1 的产品 build 却报
`16.5`，16.7 / 16.7.1 / 16.7.2 的 20H19、20H30、20H115 三个 build 都报 `16.7`。
偏移表保留该原始元数据，并以产品 build 作为真实支持边界；不应把表内 `osVersion`
文本改写成产品版本号。查表的键是 `<设备>|<Build>`，不受这个字段影响；审计在同一
`osVersion` 内按 build 号排序，否则同版本多 build 会被误判成版本倒退。

`--report` 只打印覆盖率不写文件，`-j` 控制并发。

若出厂预装 build 没有预计算条目，运行时仍走原 kernelcache 路径；Rocket 建立稳定 KRW
后从 SPTM debug header 取当前 boot 的 SPTM/TXM load address，重建缺失的 Mach-O 并让 XPF
精确解析 TXM 锚点。运行时优先复用 Documents 下已有的
`sptm.runtime.release` / `txm.runtime.release`，再按字母序查找可用的 `sptm*` / `txm*`；
与 kernelcache 一样排除 `.identity.plist`、`.partial-` 与 `.next`。只从内存重建缺失的镜像，
并同步写回固定的 runtime 文件名。
写入和 kernelcache 一样在 engine 后台任务中同步完成，不另建异步发布或临时目录 fallback。

`make kernel-offsets` 在生成之后会自动跑一遍审计。

语料库服务器上的完整重跑命令如下；把目录和并发数按服务器实际情况替换：

```sh
cd /path/to/Relaxin
DevKit/Helpers/KernelCaches/fetch-kernelcaches.py \
    --corpus /path/to/kernelcaches \
    --min-version 16.5 --max-version 26.0.1 \
    --refresh-catalog --no-ui -j 16
make -C DevKit/Helpers/KernelOffsets clean all
DevKit/Helpers/KernelOffsets/build-offset-table.py \
    --corpus /path/to/kernelcaches \
    --min-version 16.5 --max-version 26.0.1 -j 16
DevKit/Helpers/KernelOffsets/audit-offset-table.py \
    --corpus /path/to/kernelcaches \
    --table Relaxin/Resources/KernelOffsets.plist
```

## 审计在查什么

XPF 与 GFX pattern recovery 是模式匹配。`xpf_construct_offset_dictionary` 只保证
每个 metric 解析出了非零值，`physrw_gfx_resolve_patterns` 只保证每个候选通过
对应的结构约束——两者都可能在某个没验证过的内核上给出一个“看起来合理”的错值。重算一遍
只会得到同样的错值，所以审计做的是横向比对：

- 同一个 iOS build 上，所有机型的 `nsysent`、`mach_trap_count`、`proc.struct_size`、
  `task.itk_space`、`vm_map.pmap`、`IOSurface.ranges`、`IOSurface.rangeCount` 必须逐位相同；
- 每条 profile 都必须包含 `IOSurface` 集合，且 ranges/rangeCount 的相对位置、对齐和
  大小必须落在 IOSurface 内核对象的合理范围内；
- 每条 SPTM profile 都必须包含 `sptm_physmap` 集合、非零 frame table、三镜像摘要、
  SPTM/TXM 静态基址和位于 TXM 映像窗口内的 trust-cache 锚点；可选的 Developer Mode
  锚点如存在也必须位于该窗口内；PPL profile 不得携带这些 SPTM 专用数据；
- `pointer_mask` 必须与 `T1SZ_BOOT` 一一对应，`PT_INDEX_MAX` 必须在同一台设备的各
  个 build 间稳定；
- 同一台设备在同一大版本内，保护模式、T1SZ、EL 必须稳定；GFX 只在该版本实际选择
  direct-GFX 后端时才是必需项；
- 同一 build、同一代 GPU 的 12 个 GFX 结构偏移必须完全一致；
- 每个符号地址必须落在这份 kernelcache 的地址窗口内。
- `pp_attr_table` 必须位于 `pv_head_table` 前一个 8 字节指针槽；生成器和审计器都会检查。
- 每条 profile 必须包含 `ioregistry` 集合；`gIORegistryLastID` 必须位于内核映像窗口
  内并按 8 字节对齐。

还有一条不属于横向比对：**内核归属**。上面那些检查都假定每条 profile 本身算得对，
再看彼此是否自洽，因此抓不到“把内核安错设备”——同一个 build 上两份内核的结构体偏移、
`nsysent`、`T1SZ`、保护模式完全相同，差别只在符号地址，而符号地址只按各自的地址窗口
逐条查，从不跨机型比；错发的那份是个真实且自洽的 kernelcache，于是一路绿灯。

所以这条换用一个外部事实：语料库 `manifests/` 里缓存的包内 BuildManifest 写明了哪个
`DeviceClass`（boardconfig）使用哪组 kernel/SPTM/TXM。相同镜像组的设备必须落在
同一条 profile 上，不同镜像组的设备必须落在不同 profile 上。`iPad_Pro_A12X_A12Z_*.ipsw`
这类合并包同时装着 iPad Pro 三代和四代两份内核，正是它要盯的情形。语料库没有
`manifests/` 时这条跳过并记一条说明。

## iOS 16 GFX 偏移

Relaxin 额外的 `IOMobileFramebufferUserClient` finder 曾把 OSMetaClass 大小指令写死为
iOS 17 的立即数，导致 iOS 16 的 direct-gfx 条目全部生成为
`hasGFXOffsets = false`。现在 finder 保留同一 class string、引用和构造路径，但改为校验
`MOVZ W3` 的角色、对齐与合理范围；已用 iOS 16.4 和 16.6 的本地 kernelcache 验证可以完整
恢复 15 个 GFX 值。

A12/A12X/A12Z 在全部支持范围默认走 Coruna DMAFail，不要求 GFX 偏移；
iOS 16.5–17.3.1 的其余目标走 direct-GFX，表项必须带完整 GFX 数据。iOS 17.4+ 的 A13
走 momentarius，也不要求 direct-GFX 的 15 个偏移。缺少某条后端真正需要的数据时，Task02
才把表项当作未命中并回落到运行时 kernelcache。旧表中的 SPTM profile 因为没有 TXM
精确锚点和镜像摘要，也会按未命中处理；完整语料库应在提交后由服务器重抓并出表。

## 覆盖范围会过期

新的 iOS build 发布后，表不会自动包含它。那些设备会静默回落到下载 kernelcache 的
旧路径——功能正常，只是慢。要扩大覆盖，先补齐语料库再重新生成。
