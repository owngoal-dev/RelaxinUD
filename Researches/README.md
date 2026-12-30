# Researches

[项目总览](../README.md) · [引擎阶段分析文档](Documents/README.md)

本目录收录 **RelaxinBase** 的架构研究与技术文档，组织方式对齐 `vphone-cli` 的研究文档库结构：根目录 `Researches/README.md` 负责全局导航与仓库模块映射，各阶段专题文档统一沉淀在 [`Researches/Documents/`](Documents/README.md)。

---

## 仓库核心模块

| 路径 | 职责 |
| --- | --- |
| [`Relaxin/`](../Relaxin/) | Swift 应用壳层、`EngineSession` 会话保活、`JailbreakConfiguration`、`AutorunConfiguration` 与主界面 |
| [`RelaxinEngine/`](../RelaxinEngine/) | 越狱/移除两分支状态机引擎：`Engine/`、`Stages/`、`KernelAccess/`、`Bootstrap/`、`Diagnostic/` |
| [`RelaxinPostJailbreak/`](../RelaxinPostJailbreak/) | 激活态维护动作（Respring、Userspace Reboot、刷新 App、重置密码、移除越狱、Boot Logo 渲染） |
| [`Vendor/Dopamine/BaseBin/`](../Vendor/Dopamine/BaseBin/) | 无 PAC 绕过 / 无 `kcall` 的 BaseBin 生态（`libjailbreak`、`launchdhook`、`jailbreakd`、`systemhook`、`boomerang`、`hookd`、`forkfix`、`jbctl`、`roothidehooks`、`XPF`、`ChOma` 等） |
| [`Vendor/libvmapplephyrw/`](../Vendor/libvmapplephyrw/) | 面向 Apple silicon iOS 虚拟机的物理内存访问与内核信息客户端接口 |
| [`DevKit/`](../DevKit/) | 构建、打包、极简 `root.tar` 装配与 `make check` 静态护栏脚本 |

---

## 快速开始

1. 先阅读 [引擎总览与两分支调度架构](Documents/README.md)，了解 `RLXEngineStageRegistry` 唯一执行顺序表、`RLXEngineRunContext` 跨阶段状态流与 12 个 Manifest 键。
2. 按实际执行顺序查阅 13 篇阶段专题文档（Jailbreak 分支 Stage 01–12，Removal 分支 Stage 01–05 + Stage 13）。

---

## 按主题索引

### Preflight 预检与内核缓存分析（双分支共用）

- [Stage 01：目标确认（Target Confirmation）](Documents/01-target-confirmation.md)
- [Stage 02：KernelCache 获取（KernelCache Acquisition）](Documents/02-kernelcache-acquisition.md)
- [Stage 03：内核缓存布局分析（KernelCache Layout Analysis）](Documents/03-kernelcache-layout-analysis.md)

### Kernel 内核访问与进程身份切换（双分支共用）

- [Stage 04：内核访问建立（Kernel Access Acquisition）](Documents/04-kernel-access-acquisition.md)
- [Stage 05：进程提权与 Bootstrap 身份切换（Privilege Escalation）](Documents/05-privilege-escalation.md)

### Bootstrap 根目录装配与签名信任（Jailbreak 分支）

- [Stage 06：Bootstrap 准备（Bootstrap Preparation）](Documents/06-bootstrap-preparation.md)
- [Stage 07：BaseBin 信任发布（BaseBin Trust）](Documents/07-basebin-trust.md)
- [Stage 11：Bootstrap 最终初始化（Bootstrap Finalization）](Documents/11-bootstrap-finalization.md)

### Runtime 守护进程激活与跨重启接力（Jailbreak 分支）

- [Stage 08：launchd 原语交接（Launchd Handoff）](Documents/08-launchd-handoff.md)
- [Stage 09：jailbreakd 报到握手（Jailbreakd Check-in）](Documents/09-jailbreakd-checkin.md)
- [Stage 10：SystemHook 执行环境激活（SystemHook Activation）](Documents/10-systemhook-activation.md)
- [Stage 12：用户态重启与 Boomerang 交接（Userspace Reboot）](Documents/12-userspace-reboot.md)

### Removal 环境清理（Removal 分支）

- [Stage 13：引导环境移除（Bootstrap Removal）](Documents/13-bootstrap-removal.md)
