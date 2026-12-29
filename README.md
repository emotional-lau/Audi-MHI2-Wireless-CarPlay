# Audi MHI2 原生无线 CarPlay

[English](README_EN.md) | **简体中文**

[![Release](https://img.shields.io/github/v/release/emotional-lau/Audi-MHI2-Wireless-CarPlay?label=Release)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/emotional-lau/Audi-MHI2-Wireless-CarPlay/total?label=Downloads)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases)
[![License: GPLv3](https://img.shields.io/github/license/emotional-lau/Audi-MHI2-Wireless-CarPlay)](LICENSE)

> [!WARNING]
> **免费开源防坑提示 & 刷写自担风险声明 / 开源协议**
>
> - **本项目完全免费开源（GPLv3），官方从未授权任何个人或商家收费售卖刷机包、卡包或代刷服务 —— 请勿花钱购买（Free & Open Source — Do not pay for this）！**
> - 本项目及文档按 **GPLv3** “按原样（AS IS）”提供，仅供车载电子系统、QNX 架构及无线 CarPlay 协议研究与交流。对车机系统进行任何修改、刷写、安装或卸载操作均存在固有风险（包括但不限于系统异常、功能失效、数据丢失或主机故障）。**作者（GitHub: `@emotional-lau` / 微博・汽车之家: `@emotional_lau`）不对任何因参考、使用、安装、刷写或卸载本项目内容所产生的直接或间接风险与损失承担任何责任。一旦您决定进行任何刷写或安装操作，即视为您已充分知晓并同意自行承担全部风险；操作前请务必通过 M.I.B. 完成原厂完整备份。**
> - 本项目原创源码及构建/安装脚本基于 **GNU General Public License v3.0 ([LICENSE](LICENSE))** 开源；第三方编解码与算法声明详见 [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt)。

---

本项目面向奥迪经典 **Harman MHI2（NVIDIA Tegra，QNX 6.5 ARM32）** 车机平台，复用车载蓝牙、车载 Wi‑Fi 热点（`uap0`）与原厂 `libairplay.so (210.81)` 实现原生无线 Apple CarPlay——支持**零原厂二进制车机端现场打补丁、拔卡冷启动开机自启、按 SHA-1 逐字节还原原厂核心程序并清理全部自有文件与菜单项**，同时 `100%` 保留原厂有线 USB CarPlay 与原厂蓝牙通话/音频通路。

> [!IMPORTANT]
> **正式版 [`v1.1.0`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/v1.1.0) 现已发布（4 合 1 统一多固件安装器）**
>
> - **完整技术实现与使用手册**：👉 **[点击查看中文 Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)**（[English Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Home-EN) · [安装与原厂还原](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Installation-and-Uninstall) · [GEM 绿菜单](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/GEM-Control-Menu) · [第三方 VC 扩展钩子](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Third-Party-VC-Hooks) · [常见问题 FAQ](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/FAQ)）。
> - **本版统一安装包（`MHI2-Wireless-CarPlay-v1.1.0.zip`）正式支持 4 套经实车验证的固件**：国行 **`MHI2_CN_AU37x_P0916` / `P1003`（MU0916）**、国行 **`MHI2_CN_AUG22_K0730`（MU0729 / `052PROD`）**、欧版 **`MHI2_ER_AU57x_K3663` / `K3663_1`（MU1425）** 与国行 **`MHI2_CN_AU57x_K1006_2`（MU1005）**。安装器在车机端按 `CachedTrain.txt` 与三份原厂核心程序 SHA-1 自动唯一路由，严格遵循**零原厂二进制分发**原则，默认 `ACTION.txt=INSTALL`（内置完整只读预检 `CHECK` 硬锁）。
> - **社区实验测试包（Field-Test Pre-releases）**：欧版 **`MHI2_ER_AUG22_K3344 / K3346`（MU1438）**（[`aug22-mu1438-test1`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/aug22-mu1438-test1)）、欧版/RoW **`MHI2_ER_AU57x_P3634`（MU0910）**（[`au57x-p3634-test1`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/au57x-p3634-test1)）与欧版/RoW **`MHI2_ER_AU43x_P5098`（MU1339，TT 8S）**（[`au43x-p5098-test1`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/au43x-p5098-test1)）当前以独立测试包发布（默认 `ACTION.txt=CHECK` 只读预检），待社区首车实测回传后合入后续正式版。仓库已提供声明式 **`profiles/`** 接口与 **`tools/probe_firmware.py`** 离线预检脚本，欢迎社区开发者 Fork 或提交 PR 共同适配更多经典 Tegra MHI2 固件！
> - **其他固件适配与社区交流**：如需其他经典 Tegra `MHI2_*` 固件适配、参与测试或日常交流，欢迎前往 **[GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions)** 留言车型与完整 `Train` / `MU` 版本号（暂无需公开上传任何备份文件）；Bug 反馈请提交至 [Issues](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues)。

---

## 一、支持固件与 Release 下载对照表

| 固件 Train（MU） | 车型平台 | 当前状态 | 安装包 / Release 入口 |
| :--- | :--- | :--- | :--- |
| **`MHI2_CN_AU37x_P0916`**（MU0916）<br>同源白名单 **`MHI2_CN_AU37x_P1003`**（MU0916） | 国行 A3 / S3 / RS3（8V） | ✅ **正式支持（实车全线验收）** | [`v1.1.0`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/v1.1.0) · `MHI2-Wireless-CarPlay-v1.1.0.zip`<br>（4 合 1 自动精准路由） |
| **`MHI2_CN_AUG22_K0730`**（MU0729 / `052PROD`） | 国行 B9 A4L / A5 / Q5、4M Q7（经典 MHI2） | ✅ **正式支持（实车验证；不含 `053PROD`）** | 同上（单包自动匹配 `k0730_052prod`） |
| **`MHI2_ER_AU57x_K3663` / `K3663_1`**（MU1425，HW 50 & 70） | 欧版 C7.5 A6 / A7 | ✅ **正式支持（实车验证）** | 同上（单包自动匹配 `au57x_k3663`） |
| **`MHI2_CN_AU57x_K1006_2`**（MU1005，HW 50 & 70） | 国行 C7.5 A6L / A7 | ✅ **正式支持（双车友实车验证转正）** | 同上（单包自动匹配 `au57x_k1006_2`） |
| **`MHI2_ER_AUG22_K3344 / K3346`**（MU1438，HW 50 & 70） | 欧版 B9 A4 / A5 / Q5 / Q7 | 🧪 **实验测试中**（待首车实测回传） | [前往测试包 Release (`aug22-mu1438-test1`)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/aug22-mu1438-test1) |
| **`MHI2_ER_AU57x_P3634`**（MU0910，HW 50 & 70） | 欧版/RoW C7.5 A6 / A7 | 🧪 **实验测试中**（已同步 `v1.1.0` 修复，待首车回传） | [前往测试包 Release (`au57x-p3634-test1`)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/au57x-p3634-test1) |
| **`MHI2_ER_AU43x_P5098`**（MU1339，HW 50 & 70） | 欧版/RoW TT（8S，虚拟座舱主屏） | 🧪 **实验测试中**（已同步 `v1.1.0` 修复，待首车回传） | [前往测试包 Release (`au43x-p5098-test1`)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/au43x-p5098-test1) |
| 其他经典 Tegra `MHI2_*` 固件 | 经典 Harman MHI2（需带原厂 Wi‑Fi 热点与有线 CarPlay） | 💬 欢迎前往 [GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions) 登记车型与 `Train` 申请适配 | — |
| 高通 `MHI2Q_*`、`MHIG_*`、`MST2_*`、`MH2P_*` | 非经典 Tegra MHI2 平台 | ❌ **不支持（架构不同）** | — |

> **零成本平滑升级与默认 `ACTION.txt=INSTALL`**：此前已安装 `v0.1.0-beta.1`、`v0.1.0-beta.2`、`v1.0.0` 或既往 `k0730-052prod-test*` / `au57x-k3663-test1` / `au57x-k1006_2-test*` 的车主**无需先卸载还原**，只需先删除 SD 卡上旧的 `mod/mhi2_wcp/` 整目录（切勿合并旧文件），再拷入新版 `mod/custom.sh` 与 `mod/mhi2_wcp/` 运行 `v1.1.0` 即可。本版默认 `ACTION.txt=INSTALL`，其首行内置完整的只读预检（`CHECK`）——仅当 `manifest.txt` 完整性、固件 `Train` 与三份原厂核心程序 SHA-1 唯一命中全部通过后才会写盘（未命中或冲突零写盘，中途异常自动回滚），同时保留旧 `.orig` 备份与配对数据并自动无损迁移 `/mnt/ota/p0916_wcp -> /mnt/ota/mhi2_wcp`。

---

## 二、总体架构思路（概念示意图）

整套方案围绕**极小触点运行时扩展与原厂组件复用**展开（完整拆解见 [GitHub Wiki · 总体架构](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Architecture-Overview)）：

```mermaid
flowchart LR
    iPhone["iPhone (iOS CarPlay)"] <-->|"蓝牙 RFCOMM (iAP2 鉴权与 Wi-Fi 交接)"| BTHook["车载蓝牙服务扩展层"]
    iPhone <-->|"Wi-Fi Control / Event (HAP + ChaCha20)"| AirPlayHook["原厂 AirPlay 210.81 运行时扩展层"]
    iPhone -->|"H.264 视频流 / AAC-LC & Opus 音频流"| AirPlayHook
    BTHook -->|"拉起与会话触发"| SI["系统集成管理层 (SI / DIO)"]
    AirPlayHook -->|"解密并转为原厂 PCM / 裸帧"| StockMMI["原厂显示与 nvaudio 音频通路"]
    StockMMI -->|"MMI 旋钮 / 屏幕 / 车载音响"| User["实车交互输出"]
```

---

## 三、`v1.1.0` 核心更新亮点与已验证能力

- **`v1.1.0` 重点更新**：
  - **4 合 1 统一多固件自动路由安装器**：单包内置 `profiles/<fw_id>/profile.tsv`（`p0916`、`k0730_052prod`、`au57x_k3663`、`au57x_k1006_2`），按 `Train` 与三份原厂 ELF SHA-1 唯一命中路由，装机落盘 `/mnt/ota/mhi2_wcp/installed_profile.tsv` 并在 GEM `Status` 页只读显示 `Profile : <id>`；默认 `ACTION.txt=INSTALL`（首行自动运行完整只读 `CHECK`）。
  - **声明式多固件适配接口与离线探测工具**：引入 `profiles/_schema.json` 与单目录 `profiles/<fw_id>/profile.json` 单一事实源（构建期由 `tools/wcp_profiles.py` 自动发现、校验并派生 `.h` / `.ld`），并开源 `tools/probe_firmware.py` 自动从原厂备份预填约 80% 偏移/指纹草稿；新增经典 MHI2 固件适配无需改动核心 C/ASM/安装器源码，仅需新增单目录 `profiles/<fw_id>/`，对既有固件零侵入，也便于社区按需协助适配。
  - **无线音频 `/info` 能力表收敛修复**：收敛 8 项 `audioFormats` 并对齐 `audioLatencies`（维持 `102/media=600000`），解决 iOS 15 / iOS 16 主屏点亮但未发起音频流建连、声音仅走手机外放的问题（媒体、导航、Siri/通话三路均已实车通过）。
  - **SIM 卡 / 4G 外网（`ecm0` / `mlan0` / `ppp0`）PF 防火墙共存**：重定向 `connectionmanager` 防火墙配置至 `/tmp/pf.*.conf` 并预生成含无线放行规则的 4 份配置，保留车机 SIM 车联网且不覆写无线规则。
  - **原厂裸 `Channel=0` 热点单次开机自愈**：当检测到 `uaputl.cfg` 裸写 `Channel=0` 且实时 SSID 未匹配时，以单次开机熔断切换 `Channel=0,1` 触发 20 MHz ACS（失败回退信道 6）并实时刷新信道（仍建议固定为 `1 / 6 / 11` 并冷重启 MMI）。
  - **`btstack` 稳定性全系对齐**：统一补齐全部 4 套配置的 `priority=2` 调度修复，并新增鉴权前早期 RFCOMM 秒断自动重试（最多 2 次，退避 `6 s -> 16 s`）。
  - **统一 QNX 符号链接目录防护（`ensure_dir()`）**：修复 QNX 精简 `mkdir -p` 在已存在符号链接目录（如 `/tmp`）上返回非零导致的回退问题。
  - **兼容性与配对提示**：主机需具备硬件 MFi 鉴权芯片（后装缺失硬件 MFi 的主机无法完成鉴权）；建议优先通过 iPhone「设置 -> 蓝牙」完成经典蓝牙配对（避免直接从「CarPlay 车载」入口配对丢失原厂蓝牙开关）；**已知底层冲突**：`libcarplay_cluster.so`（`mib2h-cluster-map` / `altscreen111-gen2`）与本项目冲突（致黑屏或秒断），安装前须清理 `/etc/eso/production/smartphone_integrator.json` 中残留的 `LD_PRELOAD` 与 `ALTSCREEN111_*` 并冷重启 MMI。
- **脱卡自启、防砖护栏与运维工具链**：
  - 三业务薄包装 + 三道防砖护栏（SWDL 自动旁路、`mhi2_wcp_disable` 外插应急禁用、缺失自降级），`/ramdisk` 稳态占用约 **`~2%`**，支持按 SHA-1 逐字节还原三份原厂程序并清理全部自有文件与 GEM 菜单；
  - **按需增量抓取崩溃核心转储（默认关闭）**：常规 `Export Logs` 严禁混入 core dump；仅当 SD 根目录存在 `MHI2_WCP_GRAB_CORES.TXT` 时才对比装机基线按白名单增量拷出新增 core 至 `MHI2_WCP_CORES/grab-NN/`（附 `DO_NOT_UPLOAD_PUBLICLY.txt` 警示）并自动删触发文件；
  - **第三方 VC 仪表补丁 `hooks.d/` 开放接口**：后台守护进程在 `boot` / `session_start` / `session_stop` 三个时机非阻塞调用 `/mnt/ota/mhi2_wcp/hooks.d/*.sh`（无脚本时零侵入），详见 [第三方 VC 扩展钩子约定](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Third-Party-VC-Hooks)；
  - **GEM 绿菜单内置开源防骗声明**：纯 ASCII 防截断排版，零侵入常规 MMI HMI。
- **完整实车验证的无线 CarPlay 体验**：
  - 多台 iPhone 通用调度、真实 UTF-8 设备名（`<设备名> (WiFi)`）、主动/被动断连分离、**USB 有线 CarPlay 自动无复位优先避让**；
  - HAP `Pair-Setup`/`Pair-Verify` 持久化免重配、`ChaCha20-Poly1305` 加密、主屏投影与旋钮控制、大灯夜间模式同步、无 SIM 卡弹窗抑制（保留手机 4G/5G 蜂窝上网）；
  - **无线全路音频零欠载**：48 kHz AAC-LC（`FAAD2 2.11.4` 纯 C 定点解码）+ 16 kHz Opus 双向语音/Siri/导航分离中继；
  - **Audi Virtual Cockpit 仪表全套件**（搭配 `chefranov/mhi2-au37x-carplay` `v1.1.15 ~ v1.1.17`，单次 **3 小时 23 分**全负载长测零掉线）。

### 附：与 `chefranov/mhi2-au37x-carplay`（推荐 `v1.1.15 ~ v1.1.17`）仪表项目的无线适配进度

> [!NOTE]
> **关于 `chefranov v1.2.x` 及以上版本的共存提醒**：`chefranov/mhi2-au37x-carplay` 自 `v1.2.x` 起已内置实验性原生无线 CarPlay，与本项目无线链路存在功能重叠且尚未验证共存兼容性。如需与本项目搭配使用，请停留在 **`v1.1.15 ~ v1.1.17`**，切勿同时启用两套无线 CarPlay（请二选一）。

| 功能模块 | 适配状态 | 说明 |
| :--- | :--- | :--- |
| **仪表全屏地图 / 导航副屏投屏** | **✅ 已实车验证通过** | 链式共存原仪表补丁，画面清晰流畅、主副屏切换稳定，并发音频零欠载 |
| **仪表来电 / 通话信息与双向控话** | **✅ 已实车验证通过** | 实车完整弹出来电、去电与通话中状态卡片、跳过原厂提示，并支持虚拟座舱侧接听/挂断/静音/保持双向控制 |
| **仪表盘无线音频曲目与 1 Hz 平滑进度** | **✅ 已实车验证通过** | 冷启动直入 Apple CarPlay 来源，完整显示歌名/歌手/专辑三行，1 Hz 本地平滑与时长取整一致 |
| **仪表顶部手机信号格显示** | **✅ 已实车验证通过** | 顶部信号格随手机端实时变化，断开无线 CarPlay 时干净恢复原厂态 |
| **仪表专辑封面显示** | **✅ 已实车验证通过** | 无线文件传输接入虚拟座舱，连切多首曲目每首封面实时同步刷新 |
| **仪表 3D 转向箭头卡片（RGI）** | **✅ 已实车验证通过** | 20 分钟+ 连续导航实测流畅接近有线，取消导航干净复位 |
| **仪表电话列表 / 回拨与动态时区** | **✅ 已实车验证通过** | 最近通话列表、仪表拨号、来去电后自动刷新，以及跨时区与夏令时实时自动校准均已实车通过 |

---

## 四、仓库目录结构与离线构建 / 测试指引

本仓库**不包含任何奥迪/大众/哈曼原厂二进制、固件镜像或 QNX 专有 SDK 库**；仅包含全部开源实现源码、多固件 Profile 配置、安装/控制脚本、离线审计工具与测试套件：

| 目录 / 文件 | 说明 |
| :--- | :--- |
| `profiles/` | 声明式固件 Profile 单一事实源（`_schema.json` + 4 套 `profiles/<fw_id>/profile.json`），构建时自动派生 `.h` / `.ld`，方便社区 PR 新增固件零侵入核心源码 |
| `native/` | 全部原生 C / ARM32 汇编扩展源码与 `native/profiles/wcp_profile.h` 统一入口（`btstack` 蓝牙生命周期与 iAP2 交接、`smartphone_integrator` 无线挂接与有线避让、`libp0916_wcp_hook.so` AirPlay `210.81` / HAP / 音频 / 副屏 / VC 总线、`wcp_wifi_cfg` / `wcp_mfi_*` / `wcp_patch` 独立 QNX 工具） |
| `native/third_party/` | 第三方开源音频编解码器：`faad2/`（FAAD2 `2.11.4` AAC-LC 定点解码子集，GPL-2.0-or-later）与 `opus/`（libopus `1.5.x`，BSD-3-Clause） |
| `mib/wcp-installer/` | M.I.B. 入口 `custom.sh`、多固件自动路由现场补丁安装器 `wcp_installer.sh`、3 业务薄 Wrapper、运行时守护脚本（含 `hooks.d/` 派发）、GEM 绿菜单控制页（`y_mhi2_wcp.esd` + 5 个菜单脚本）及统一发布说明 `release/README.txt` |
| `tools/` | 声明式 Profile 加载/校验/代码生成器 `wcp_profiles.py`、新固件离线预检与草稿生成脚本 `probe_firmware.py`、QNX ARM32 交叉构建脚本（`build_*.py`）、离线原厂 ELF/EFS 只读审计工具（`verify.py` / `p0916_*.py`）、安装器打包器（`stage_wcp_installer.py` / 五门禁发布封包器 `package_prerelease.py`）、主机单测与 Unicorn ARM32 回归套件（`test_*.py`）及纯数学合成音频测试夹具（`tools/fixtures/`） |
| `LICENSE` / `THIRD_PARTY_NOTICES.txt` | GNU GPLv3 完整许可证全文，以及第三方开源组件版权、专利与商标声明 |
| **[GitHub Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)** | 中英双语技术实现文档、安装手册、GEM 指南与第三方 VC 扩展钩子约定 |

### 离线从源码复现构建与验证（外部依赖）

开发者从源码复现构建或运行全部离线回归时，需自行准备以下外部本地环境（均通过环境变量或 CLI 参数传入，仓库内不含任何本机绝对路径）：

- **`Zig 0.14.1`**（通过 `P0916_ZIG` / `ZIG` 或 `--zig` 指定）：交叉编译 QNX ARM32 ELF 与主机单元测试 DLL；
- **用户自备份的原厂固件目录**（通过 `P0916_APPIMG` 或命令行参数指定含 `eso/bin/apps` 与 `eso/lib/libairplay.so` 或平铺 ELF 的目录）；
- **QNX 6.5 ARM32 链接底座**（通过 `P0916_QNX_SDK` 或 `--sdk-lib` 指定，仅构建独立工具 `wcp_wifi_cfg`/`mfi_cert`/`mfi_signer`/`wcp_patch` 时需要 `crt*.o`、`libc.so.3` 与头文件）；
- **Python 3.12 + Unicorn (`pip install unicorn` 或设置 `PYTHONPATH`)** + **POSIX `sh`**（用于运行 ARM32 严格对齐 `SCTLR.A=1` 仿真与安装器模拟根目录回归）。

```sh
# 选用目标 profile：p0916 / k0730_052prod / au57x_k3663 / au57x_k1006_2
PROFILE=p0916

# 0. 可选：为新固件生成 profile.json 草稿，或校验现有声明式 Profile
python3 tools/probe_firmware.py "$P0916_APPIMG" --id my_new_fw --out draft.json
python3 tools/test_wcp_profiles.py

# 1. 构建 libp0916_wcp_hook.so 与独立 QNX 工具（输出至 WCP_BUILD_DIR 或 local/）
python3 tools/build_wcp_hook_so.py --profile "$PROFILE"
python3 tools/build_wcp_wifi_cfg.py
python3 tools/build_wcp_mfi_tools.py

# 2. 基于原厂备份合成候选与 WCPATCH1 增量补丁
python3 tools/build_btstack_probe.py "$P0916_APPIMG/eso/bin/apps/btstack" --profile "$PROFILE" --zig "$P0916_ZIG" --iap2-carplay-start-trial --out local/btstack.patched
python3 tools/build_si_wireless_candidate.py "$P0916_APPIMG/eso/bin/apps/smartphone_integrator" --profile "$PROFILE" --out local/smartphone_integrator.patched
python3 tools/build_cm_nosim_candidate.py "$P0916_APPIMG/eso/bin/apps/connectionmanager" --profile "$PROFILE" --out local/connectionmanager.patched
python3 tools/build_wcp_patch.py "$P0916_APPIMG" --profile "$PROFILE"

# 3. 暂存单/多固件安装包、运行离线回归，或执行五门禁封包（4 合 1 正式包）
python3 tools/stage_wcp_installer.py --profiles all --out dist/mhi2_wcp
python3 tools/test_wcp_audio_relay.py
python3 tools/test_wcp_crypto_and_pairing.py
python3 tools/test_wcp_iap_channel.py
python3 tools/test_wcp_patch.py "$P0916_APPIMG" --profile "$PROFILE"
python3 tools/test_wcp_installer_offline.py --profiles all
python3 tools/package_prerelease.py --profiles p0916,k0730_052prod,au57x_k3663,au57x_k1006_2 --version v1.1.0 --out dist/MHI2-Wireless-CarPlay-v1.1.0.zip
```

### 协助适配新固件（声明式 Profile 接口）

本项目已将经典 Tegra `MHI2_*` 固件适配解耦为单目录声明式配置（`profiles/<fw_id>/profile.json`），无需改动核心 C / ARM32 源码或安装脚本。如需适配尚未收录的经典 Tegra MHI2 固件，**以下 3 种方式可按自身情况自行选择**：

1. **普通车主（直接提适配需求）**：沿用既有方式，直接前往 **[GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions)** 留言车型与完整 `Train` / `MU` 版本号即可（无需运行任何脚本或上传备份文件）；
2. **有动手能力的技术车友（运行脚本提供脱敏草稿）**：对自己的原厂固件备份运行 `python3 tools/probe_firmware.py "$P0916_APPIMG" --id <fw_id> --out draft.json`（可用 `--compare p0916 "$P0916_APPIMG"` 参考对照），将自动生成的约 80% 脱敏草稿发至 **GitHub Discussions**，由作者核验补齐剩余点位、构建测试包并在 Release Notes 致谢；
3. **硬核开发者（自行补齐并验证）**：也可按 `profiles/_schema.json` 自行反汇编复核剩余少量点位、跑通 `test_wcp_profiles.py`、四件套构建、Unicorn ARM32 严格对齐回归（`test_*_arm.py`、`test_wcp_patch.py`、`test_wcp_installer_offline.py --profile <fw_id>`）与 `package_prerelease.py --profile <fw_id>` 五门禁，随后在 Discussions 分享或提交仅含 `profiles/<fw_id>/` 目录的 PR 供作者复核参考。

> **安全与合规红线**：无论采用哪种方式，**严禁公开上传任何原厂二进制、固件镜像、本机绝对路径或个人隐私信息（MAC/SSID/密码/VIN/配对文件）**。

---

## 五、参考项目与致谢

本项目在前期协议分析与技术架构调研过程中主要参考了以下 6 个开源项目（已分别注明具体参考方向）：

1. **[joeyQuery/MHI2-wirelessCarPlay](https://github.com/joeyQuery/MHI2-wirelessCarPlay)**
   - **参考内容**：经典 MHI2 平台的蓝牙 iAP2 / DIO / AirPlay 边界追踪分析与固件对照研究记录。
2. **[korhojoa/mib2-extenders](https://github.com/korhojoa/mib2-extenders)**
   - **参考内容**：MIB2 High（QNX）平台蓝牙服务生命周期管理、Wi‑Fi 热点接入与系统扩展架构实践。
3. **[luka-dev/mib2q-carplay-rgi](https://github.com/luka-dev/mib2q-carplay-rgi)**
   - **参考内容**：无线 CarPlay 完整协议阶段设计（iAP2 认证与 Wi‑Fi 交接参数、Bonjour 控制发现与连接触发、系统集成管理器架构、原厂 AirPlay `210.81` 配对与流媒体交互边界，以及 GEM 绿菜单独立控制页与幂等清单化无痕卸载思路）。
4. **[congobg/MHI2Q_WiFi_CarPlay](https://github.com/congobg/MHI2Q_WiFi_CarPlay)**
   - **参考内容**：基于原厂 `libairplay.so (210.81)` 的无线音频中继思路（无线 `/info` 音频能力声明、媒体流类型兼容映射、UDP 解码并结合原厂抖动缓冲播放进度限速回喂 PCM、麦克风上行编码方案，以及 `/dev/ooc/startup` SWDL 旁路与应急禁用防砖护栏思路）。
5. **[chefranov/mhi2-au37x-carplay](https://github.com/chefranov/mhi2-au37x-carplay)**
   - **参考内容**：面向奥迪 MHI2 AU37x 虚拟座舱的仪表 CarPlay 副屏投屏与扩展项目；本项目已与其 `v1.1.15 ~ v1.1.17` 实现无线共存并打通全部仪表扩展功能。
6. **[Mr-MIBonk/M.I.B._More-Incredible-Bash](https://github.com/Mr-MIBonk/M.I.B._More-Incredible-Bash)**
   - **参考内容**：MIB2 社区维护与绿菜单自定义脚本扩展框架（自定义脚本安装入口与备份工具生态基础）。

同时特别致谢 **Antigravity（AI 协作伙伴）**：在本项目的协议研究、QNX/ARM32 离线构建与仿真测试设计、音频与协议架构打磨，以及文档梳理维护全过程中提供持续深度的技术协作。

> 以上参考均仅限公开协议规范与工程架构思路调研；本项目全部原创代码均为洁净室（clean-room）独立开发，所包含的第三方开源代码仅限于 [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) 中明确声明的 `FAAD2`（GPL-2.0-or-later）与 `libopus`（BSD-3-Clause）。

> **商标声明**：文中提及的 Audi、Volkswagen Group、Virtual Cockpit、Apple、CarPlay、iPhone、Siri、QNX、Harman、NVIDIA、Marvell 等均为其各自权利人的商标或注册商标；本项目为独立个人技术研究项目，与上述公司无任何隶属、授权或赞助关系。

---

**支持项目（纯自愿）**：本项目永久免费开源，无任何收费版本。如果它在你的爱车上带来了不错的体验，欢迎通过 [Ko-fi](https://ko-fi.com/emotionalau) 或 [爱发电](https://afdian.com/a/emotional-lau)（亦可见页面顶部 **Sponsor** 按钮）请作者喝杯咖啡；所有赞赏均为纯自愿，不与任何功能、安装包获取或固件适配排期挂钩。
