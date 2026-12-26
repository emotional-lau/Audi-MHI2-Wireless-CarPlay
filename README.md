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
> **正式版 [`v1.0.0`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/v1.0.0) 现已发布（CN 国行多固件首发）**
>
> - **完整技术实现与使用手册**：👉 **[点击查看中文 Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)**（[English Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Home-EN) · [安装与原厂还原](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Installation-and-Uninstall) · [GEM 绿菜单](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/GEM-Control-Menu) · [第三方 VC 扩展钩子](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Third-Party-VC-Hooks) · [常见问题 FAQ](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/FAQ)）。
> - **本版正式支持固件**：国行 **`MHI2_CN_AU37x_P0916`（MU0916）**（含逐字节同源白名单 **`MHI2_CN_AU37x_P1003`**）与国行 **`MHI2_CN_AUG22_K0730`（MU0729 / `052PROD`）**，安装包严格遵循**零原厂二进制分发**原则，全部补丁均在车机端核验原厂 SHA-1 后现场合成。
> - **后续版本规划**：EU 欧版固件（如 `MHI2_ER_AU57x_K3663`、`MHI2_ER_AUG22_K3344 / K3346`，当前实验测试中）及国行 `AU57x K1006_2` 测试版**待社区实车测试结束后将在后续正式版本中加入**；**单一包多固件支持**也将随后续版本**视实际情况而定**评估加入。欢迎社区开发者 Fork 或提交 PR 共同适配更多经典 Tegra MHI2 固件！
> - **其他固件适配与社区交流**：如需其他经典 Tegra `MHI2_*` 固件适配、参与测试或日常交流，欢迎前往 **[GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions)** 留言车型与完整 `Train` / `MU` 版本号（暂无需公开上传任何备份文件）；Bug 反馈请提交至 [Issues](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues)。

---

## 一、支持固件与 `v1.0.0` 下载对照表

| 固件 Train（MU） | 车型平台 | 当前状态 | `v1.0.0` 安装包文件名 |
| :--- | :--- | :--- | :--- |
| **`MHI2_CN_AU37x_P0916`**（MU0916）<br>同源白名单 **`MHI2_CN_AU37x_P1003`**（MU0916） | 国行 A3 / S3 / RS3（8V） | ✅ **正式支持（实车全线验收）** | `MHI2-Wireless-CarPlay-v1.0.0-P0916-P1003.zip` |
| **`MHI2_CN_AUG22_K0730`**（MU0729 / `052PROD`） | 国行 B9 A4L / A5 / Q5、4M Q7（经典 MHI2） | ✅ **正式支持（实车点亮验收；不含 `053PROD`）** | `MHI2-Wireless-CarPlay-v1.0.0-K0730-052PROD.zip` |
| **`MHI2_CN_AU57x_K1006_2`**（MU1005） | 国行 C7.5 A6L / A7 | 🧪 实验测试中（见独立 Pre-release，待测试收口后合入） | — |
| **`MHI2_ER_AU57x_K3663`**（MU1425）<br>**`MHI2_ER_AUG22_K3344 / K3346`**（MU1438） | 欧版 C7 A6/A7、欧版 B9 A4/A5/Q5/Q7 | 🧪 实验测试中（待测试结束后于后续正式版加入 EU 支持） | — |
| 其他经典 Tegra `MHI2_*` 固件 | 经典 Harman MHI2（需带原厂 Wi‑Fi 热点与有线 CarPlay） | 💬 欢迎前往 [GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions) 登记车型与 `Train` 申请适配 | — |
| 高通 `MHI2Q_*`、`MHIG_*`、`MST2_*`、`MH2P_*` | 非经典 Tegra MHI2 平台 | ❌ **不支持（架构不同）** | — |

> **零成本平滑升级**：此前已安装 `v0.1.0-beta.1`、`v0.1.0-beta.2` 或 `k0730-052prod-test1/test2` 的车主**无需先卸载还原**，直接运行 `v1.0.0` 的 `CHECK -> INSTALL` 即可自动完成 `/mnt/ota/p0916_wcp -> /mnt/ota/mhi2_wcp` 无损迁移（保留原有 `.orig` 备份、配对与开关状态）并自动清理旧目录与旧绿菜单文件。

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

## 三、`v1.0.0` 核心能力与更新亮点

- **全平台核心稳定性与多固件底座**：
  - 修复 `btstack` `EVM_Process` 优先级 1 `MoveList` 竞态崩溃（`priority = 1 -> 2`），消除偶发冷启 `dio_manager : stopped`；
  - 正式合并国行 **`MHI2_CN_AUG22_K0730 (052PROD)`** 完整多固件 Profile 支持（中控 `1024×480` 30fps 主屏、全路音频、旋钮、有线切换、脱卡自启与无痕还原），并带入 `uap_bss_started` 优先热点冷启恢复逻辑；
  - 统一品牌与车机/SD 卡路径为 **`MHI2 Wireless CarPlay`** / **`mhi2_wcp`**（GEM 绿菜单 **`=>MHI2_WCP<=`**、`mod/mhi2_wcp/`、`/mnt/app/mhi2_wcp/`、`/mnt/ota/mhi2_wcp/`），提供旧版无损原地迁移与双路径回退清理。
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
| `native/` | 全部原生 C / ARM32 汇编扩展源码与 `native/profiles/` 多固件链接脚本/偏移头文件（`btstack` 蓝牙生命周期与 iAP2 交接、`smartphone_integrator` 无线挂接与有线避让、`libp0916_wcp_hook.so` AirPlay `210.81` / HAP / 音频 / 副屏 / VC 总线、`wcp_wifi_cfg` / `wcp_mfi_*` / `wcp_patch` 独立 QNX 工具） |
| `native/third_party/` | 第三方开源音频编解码器：`faad2/`（FAAD2 `2.11.4` AAC-LC 定点解码子集，GPL-2.0-or-later）与 `opus/`（libopus `1.5.x`，BSD-3-Clause） |
| `mib/wcp-installer/` | M.I.B. 入口 `custom.sh`、原子化现场补丁安装器 `wcp_installer.sh`、3 业务薄 Wrapper、运行时守护脚本（含 `hooks.d/` 派发）、GEM 绿菜单控制页（`y_mhi2_wcp.esd` + 5 个菜单脚本）及各固件发布说明 `release/README*.txt` |
| `tools/` | 多固件注册表 `wcp_profiles.py`、QNX ARM32 交叉构建脚本（`build_*.py`）、离线原厂 ELF/EFS 只读审计工具（`verify.py` / `p0916_*.py`）、安装器打包器（`stage_wcp_installer.py` / 五门禁发布封包器 `package_prerelease.py`）、主机单测与 Unicorn ARM32 回归套件（`test_*.py`）及纯数学合成音频测试夹具（`tools/fixtures/`） |
| `LICENSE` / `THIRD_PARTY_NOTICES.txt` | GNU GPLv3 完整许可证全文，以及第三方开源组件版权、专利与商标声明 |
| **[GitHub Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)** | 中英双语技术实现文档、安装手册、GEM 指南与第三方 VC 扩展钩子约定 |

### 离线从源码复现构建与验证（外部依赖）

开发者从源码复现构建或运行全部离线回归时，需自行准备以下外部本地环境（均通过环境变量或 CLI 参数传入，仓库内不含任何本机绝对路径）：

- **`Zig 0.14.1`**（通过 `P0916_ZIG` / `ZIG` 或 `--zig` 指定）：交叉编译 QNX ARM32 ELF 与主机单元测试 DLL；
- **用户自备份的原厂固件目录**（通过 `P0916_APPIMG` 或命令行参数指定含 `eso/bin/apps` 与 `eso/lib/libairplay.so` 或平铺 ELF 的目录）；
- **QNX 6.5 ARM32 链接底座**（通过 `P0916_QNX_SDK` 或 `--sdk-lib` 指定，仅构建独立工具 `wcp_wifi_cfg`/`mfi_cert`/`mfi_signer`/`wcp_patch` 时需要 `crt*.o`、`libc.so.3` 与头文件）；
- **Python 3.12 + Unicorn (`pip install unicorn` 或设置 `PYTHONPATH`)** + **POSIX `sh`**（用于运行 ARM32 严格对齐 `SCTLR.A=1` 仿真与安装器模拟根目录回归）。

```sh
# 选用目标 profile：p0916 或 k0730_052prod
PROFILE=p0916

# 1. 构建 libp0916_wcp_hook.so 与独立 QNX 工具（输出至 WCP_BUILD_DIR 或 local/）
python3 tools/build_wcp_hook_so.py --profile "$PROFILE"
python3 tools/build_wcp_wifi_cfg.py
python3 tools/build_wcp_mfi_tools.py

# 2. 基于原厂备份合成候选与 WCPATCH1 增量补丁
python3 tools/build_btstack_probe.py "$P0916_APPIMG/eso/bin/apps/btstack" --profile "$PROFILE" --zig "$P0916_ZIG" --iap2-carplay-start-trial --out local/btstack.patched
python3 tools/build_si_wireless_candidate.py "$P0916_APPIMG/eso/bin/apps/smartphone_integrator" --profile "$PROFILE" --out local/smartphone_integrator.patched
python3 tools/build_cm_nosim_candidate.py "$P0916_APPIMG/eso/bin/apps/connectionmanager" --profile "$PROFILE" --out local/connectionmanager.patched
python3 tools/build_wcp_patch.py "$P0916_APPIMG" --profile "$PROFILE"

# 3. 暂存安装包、运行核心离线回归或执行五门禁封包
python3 tools/stage_wcp_installer.py --profile "$PROFILE" --out dist/mhi2_wcp
python3 tools/test_wcp_audio_relay.py
python3 tools/test_wcp_crypto_and_pairing.py
python3 tools/test_wcp_iap_channel.py
python3 tools/test_wcp_patch.py "$P0916_APPIMG" --profile "$PROFILE"
python3 tools/test_wcp_installer_offline.py "$P0916_APPIMG" --profile "$PROFILE"
python3 tools/package_prerelease.py --profile "$PROFILE" --version v1.0.0 --app-image "$P0916_APPIMG" --out dist/release.zip
```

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
