# Audi MHI2 CN P0916 原生无线 CarPlay

[English](README_EN.md) | **简体中文**

> [!WARNING]
> **免费开源防坑提示 & 刷写自担风险声明 / 开源协议**
>
> - **本项目完全免费开源（GPLv3），官方从未授权任何个人或商家收费售卖刷机包、卡包或代刷服务 —— 请勿花钱购买（Free & Open Source — Do not pay for this）！**
> - 本项目及文档按 **GPLv3** “按原样（AS IS）”提供，仅供车载电子系统、QNX 架构及无线 CarPlay 协议研究与交流。对车机系统进行任何修改、刷写、安装或卸载操作均存在固有风险（包括但不限于系统异常、功能失效、数据丢失或主机故障）。**作者（GitHub: `@emotional-lau` / 微博・汽车之家: `@emotional_lau`）不对任何因参考、使用、安装、刷写或卸载本项目内容所产生的直接或间接风险与损失承担任何责任。一旦您决定进行任何刷写或安装操作，即视为您已充分知晓并同意自行承担全部风险；操作前请务必通过 M.I.B. 完成原厂完整备份。**
> - 本项目原创源码及构建/安装脚本基于 **GNU General Public License v3.0 ([LICENSE](LICENSE))** 开源；第三方编解码与算法声明详见 [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt)。

---

本项目在奥迪经典 **MHI2（`MHI2_CN_AU37x_P0916` / MU0916，NVIDIA Tegra，QNX 6.5 ARM32）** 车机平台上，复用车载蓝牙、车载 Wi‑Fi 热点（`uap0`）与原厂 `libairplay.so (210.81)` 实现原生无线 Apple CarPlay——支持**极小触点、按 SHA-1 逐字节还原原厂核心程序并清理全部自有文件与菜单项的脱卡冷启动开机自启形态**，完整保留原厂有线 USB CarPlay 与蓝牙通话/音频通路。

> [!IMPORTANT]
> **当前进度、Wiki 技术路径文档与开源/发布说明**
>
> - **完整技术实现路径已上线 GitHub Wiki**：包含系统架构、蓝牙多机交接、AirPlay `210.81` 运行时扩展、全路音频、Virtual Cockpit 全套件适配与脱卡自启与原厂还原机制 —— 👉 **[点击查看中文技术实现 Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)**（[English Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Home-EN)）。
> - **实车验证已完成**：本项目已于 **2026 年 12 月 6–7 日**完成整体功能、脱卡冷启动自启、Virtual Cockpit 仪表全套件与多设备通用化的完整实车测试（含 **3 小时 23 分**连续高负载长测），并于 **2026 年 12 月 16 日**完成**零原厂二进制车机端现场补丁安装器**、独立 MFi 组件及 **`FAAD2 2.11.4`（GPLv2+ 纯 C 定点 AAC-LC）替换**的实车全闭环验证。
> - **GPLv3 完整源码现已公开，`v0.1.0-beta.2` Pre-release 现已发布**：本仓库包含全部原生 C/ASM 扩展源码、GEM 控制菜单与安装脚本、第三方合规组件（`FAAD2` + `libopus`）及完整离线构建/ARM32 Unicorn 回归测试套件；最新公开 Pre-release **[v0.1.0-beta.2](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/v0.1.0-beta.2)**（修复全新安装无 `tr` 导致无法生成配对 ID 的 [#11](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues/11)、加固并发拆流稳定性，并开放离线逐字节同源固件 `MHI2_CN_AU37x_P1003` 白名单）现已开放下载（使用前请先阅读 [安装与原厂还原](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Installation-and-Uninstall) 与 [常见问题 FAQ](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/FAQ)）。
> - **维护边界**：作者本人仅维护国行 **`MHI2_CN_AU37x_P0916`**（及经离线核验核心二进制 100% 逐字节一致的同源固件 **`MHI2_CN_AU37x_P1003`**）；**其余经典 MHI2 固件适配计划未定（无 ETA），欢迎社区开发者 Fork 或提交 PR 共同适配！** 安装包严格遵循**零原厂二进制分发**原则，全部补丁均在车机端核验原厂 SHA-1 后现场合成。

---

## 一、总体架构思路（概念示意图）

整套方案的核心思路围绕**极小触点运行时扩展与原厂组件复用**展开（完整拆解见 [GitHub Wiki · 总体架构](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Architecture-Overview)）：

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

## 二、当前实车验证进度（2026-12-21）

- **已实车验证通过的完整能力（2026-12-06 ~ 12-07 完成整体验收）**：
  - **脱卡冷启动开机自启与原厂还原**：仅通过三个业务入口薄包装与独立隔离目录实现拔卡冷启动自启（`/ramdisk` 常驻占用约 **`~2%`**），内置三道防砖护栏（包含 SWDL 刷机模式自动旁路与外插介质应急禁用），支持按 SHA-1 逐字节还原三份原厂程序并清除全部项目自有目录与 GEM 菜单（MMI 连接管理器已记住的设备条目可能保留，重装可直接复用）；
  - **GEM 绿菜单独立控制页**：不修改原厂工程菜单、拔卡仍可直接访问，集成运行状态总览（含 `/ramdisk` 用量与子系统状态）、无线/原厂有线模式切换、一键导出脱敏日志至 SD 卡，以及带自动备份保护的清除配对功能；
  - **蓝牙多机通用化与运行时动态发现**：取消单台手机白名单约束，在保留经典蓝牙配对与加密 ACL 强安全门控的前提下过滤非 CarPlay 外设并实现“最后连接 iPhone 优先 + 12 秒宽限回退”；运行时动态读取车载 Wi‑Fi 凭据（经 PBKDF2-HMAC-SHA1 交叉校验）与热点状态、动态采集本机蓝牙地址与配件身份参数、自动选用空闲 Vendor IE 槽位，并在热点关闭时静默等待、重开后自动拉起；
  - **HAP 加密与主屏交互**：完成蓝牙 iAP2/MFi 硬件签名与无线交接、Bonjour 发现、`Pair-Setup`/`Pair-Verify` 持久化免重配、`ChaCha20-Poly1305` 控制与事件通道加密、`800×480` H.264 主屏投影、MMI 旋钮流畅交互、冷启动大灯夜间模式同步，以及重连状态自动恢复与热点无 SIM 卡弹窗抑制（完整保留手机 4G/5G 蜂窝上网）；
  - **无线全路音频零欠载**：语音/导航通道（16 kHz Opus 双向，含车载麦克风上行与 Siri）与主媒体通道（48 kHz AAC-LC）严格分离声明，结合预充缓冲、缓冲阻塞恢复与实时线程优先级调度，在不改动原厂 Wi‑Fi 驱动的前提下实现媒体↔导航↔通话反复切流零欠载；
  - **长时驾驶稳定性验证**：在多轮全负荷并发验证之外，后续已完成单次 **3 小时 23 分**高负载连续长测（主屏 + 虚拟座舱副屏地图 + RGI 导航箭头 + 无线曲目与封面 + 双向电话与动态时区 + 信号格 + 全路音频），全程零掉线；
  - **Audi Virtual Cockpit 仪表全套件适配**：搭配 `chefranov/mhi2-au37x-carplay`（`v1.1.15 ~ v1.1.17`）实车打通副屏地图、曲目/1 Hz 平滑进度、顶部手机信号格、专辑封面、3D 转向箭头卡片（RGI）、通话列表/弹窗/仪表拨号/双向控话以及全球动态时区与夏令时自动校准。
- **欧版固件评估与后续收尾**：
  - **欧版同源固件可行性评估（均未开始移植，无 ETA）**：已完成欧版 **`MHI2_ER_AU37x_P5089` (MU1326)** 与 **`MHI2_ER_AUG22_K3346 / K3344` (MU1438)** 的离线只读可行性评估——`P5089` 与国行 `P0916` 高度同源；`K3346 / K3344` 同样共享经典 Tegra MHI2、`uap0` 与 AirPlay `210.81` 底座且两者核心二进制一致，但属较早分支，系统集成层需额外适配；目前均未开始正式移植与实车验证。
  - **最新收尾与发包前进展**：
    - **已实车验收（2026-12-14）**：完成安装器原地升级事务回滚与清单强校验加固、蓝牙停机异步资源生命周期收口与 ARM32 严格对齐加固，并通过**多轮整夜休眠冷启与 45 分钟连续行驶回归**（零新增蓝牙停机核心转储）；完成接收端内存日志 `512 KiB` 容量轮转与 60 秒高频加密请求汇总降噪实车验证（日志体积缩减约 **85%**、稳态增速约 **`~61 KiB/h`**、`/ramdisk` 占用 **`~2%`**、全路音频零欠载）；
    - **已实车验收（2026-12-15）**：完成 MMI 连接管理器真实 UTF-8 设备名称显示（`<设备名> (WiFi)`，冷启首次插入直达、缺失回落 `Wireless CarPlay` 并支持空闲换机自动刷新）、主动断开与被动断连状态边界重构（连接管理器取消勾选后零抢连、重新勾选秒连恢复，被动断连保留自动恢复），以及 **USB 有线 CarPlay 优先避让**（无线运行中插线无复位主动让位给原厂有线，拔线防抖冷却后自动恢复无线并保留插线前原有手动断开状态），实车全程 `/ramdisk ~2%`、零新增核心转储、稳态全路音频零欠载；至此国行 `P0916` 全部规划核心无线功能与稳定性收尾均已实车通过；
    - **已实车验收（2026-12-16）**：完成**零原厂二进制车机端现场补丁安装引擎**、纯原创独立 MFi 辅助组件、**`FAAD2 2.11.4`（GPLv2+ 纯 C 定点 AAC-LC）解码替换**，以及 GEM 日志导出增补 `certprep.log` 的本地构建、离线仿真及自车闭环实测——完整通过原地升级、USB 有线插拔切换、按 SHA-1 还原三份原厂程序并移除自有目录与 GEM 菜单、纯原厂态初装与拔卡冷启直连，以及 48 kHz AAC 实车播放零欠载复核（整包约 **~804 KB**、零原厂二进制、`/ramdisk ~2%`、零新增核心转储）；
    - **已实车验收并发布 `v0.1.0-beta.2` Pre-release（2026-12-21，适配国行 `MHI2_CN_AU37x_P0916` 并纳入同源 `MHI2_CN_AU37x_P1003` 白名单）**：
      - 针对 [#11](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues/11)（全新安装 / `Clear Pair` 后缺失 `tr` 命令致无法生成配对 ID），新增 `wcp_wifi_cfg --gen-uuid` 原生直读 `/dev/urandom` 生成 RFC 4122 v4 UUID 并自动清理 `beta.1` 遗留孤儿 `identity.v1`，确保全新安装与原地升级一次可用；
      - 修复并发 `AirPlayReceiverSessionTearDown` 竞态死锁（`TIMEOUT_SHUTDOWN`）与 `mdnsd` 退出后 `-65563` 无效重拨熔断停拨，补充 `WCP_CONN_CLOSE` 轻量诊断埋点，并修复音频中继极端 OOM 路径 2 个 socket FD 回收；
      - 客观开放国行同源固件 **`MHI2_CN_AU37x_P1003`（MU0916）** 安装器 `CachedTrain.txt` 白名单（离线逐字节核验 5 份核心业务程序与原厂依赖均与 `P0916` 100% 一致，底层仍严格执行 3 份原厂 ELF SHA-1 门禁；作者本人暂无 `P1003` 实车，欢迎做好 M.I.B. 完整备份后实车测试反馈）；
      - 同步对齐 GEM `disable.sh` 屏幕提示文案、兼容验证 `chefranov/mhi2-au37x-carplay`（推荐 `v1.1.15 ~ v1.1.17`），并优化 `tools/p0916_mmx_efs_audit.py` 动态扫描 F3S 磨损均衡卷位置；
      - 已完成原地升级、全新配对（`Clear Pair`）、冷启直连、USB 切换与音频全路零欠载实车全线验收，并通过五门禁打包终检，最新 Pre-release **[v0.1.0-beta.2](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/v0.1.0-beta.2)** 现已发布（安装包 `428,945 B`，ZIP SHA-256 `57aabc1a3f38a38a5a8a775022e10c3e43f876618cee213d17d0d1a60a4c93d9`，Manifest SHA-1 `57a8b63500c0153f5b58c3d11c2bba98c3ade24f`）。
  - **社区固件摸底（无 ETA，个人业余项目）**：如果你使用的是配备原厂车载 Wi‑Fi（`uap0`）、原厂有线 CarPlay 及 M.I.B. 的经典 **Harman MHI2（NVIDIA Tegra，`MHI2_*` 固件，不含高通 `MHI2Q_*`）**，欢迎前往 [GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions) 回复登记你的车型与完整 `Train` 版本号（暂无需上传任何文件）。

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

## 三、仓库目录结构与离线构建 / 测试指引

本仓库**不包含任何奥迪/大众/哈曼原厂二进制、固件镜像或 QNX 专有 SDK 库**；仅包含全部开源实现源码、安装/控制脚本、离线审计工具与测试套件：

| 目录 / 文件 | 说明 |
| :--- | :--- |
| `native/` | 全部原生 C / ARM32 汇编扩展源码（`btstack` 蓝牙生命周期与 iAP2 交接、`smartphone_integrator` 无线挂接与有线避让、`libp0916_wcp_hook.so` AirPlay `210.81` / HAP / 音频 / 副屏 / VC 总线、`wcp_wifi_cfg` / `wcp_mfi_*` / `wcp_patch` 独立 QNX 工具） |
| `native/third_party/` | 第三方开源音频编解码器：`faad2/`（FAAD2 `2.11.4` AAC-LC 定点解码子集，GPL-2.0-or-later）与 `opus/`（libopus `1.5.x`，BSD-3-Clause） |
| `mib/wcp-installer/` | M.I.B. 入口 `custom.sh`、原子化现场补丁安装器 `wcp_installer.sh`、3 业务薄 Wrapper、运行时守护脚本、GEM 绿菜单控制页（`y_p0916_wcp.esd` + 5 个菜单脚本）及发布包说明 `release/README.txt` |
| `tools/` | QNX ARM32 交叉构建脚本（`build_*.py`）、离线原厂 ELF/EFS 只读审计工具（`verify.py` / `p0916_*.py`）、安装器打包器（`stage_wcp_installer.py` / 五门禁发布封包器 `package_prerelease.py`）、主机单测与 Unicorn ARM32 回归套件（`test_*.py`）及纯数学合成音频测试夹具（`tools/fixtures/`） |
| `LICENSE` / `THIRD_PARTY_NOTICES.txt` | GNU GPLv3 完整许可证全文，以及第三方开源组件版权、专利与商标声明 |
| **[GitHub Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)** | 中英双语技术实现文档（总体架构、蓝牙与 Wi‑Fi 交接、AirPlay 与音频、Virtual Cockpit、脱卡自启与原厂还原） |

### 离线从源码复现构建与验证（外部依赖）

开发者从源码复现构建或运行全部离线回归时，需自行准备以下外部本地环境（均通过环境变量或 CLI 参数传入，仓库内不含任何本机绝对路径）：

- **`Zig 0.14.1`**（通过 `P0916_ZIG` / `ZIG` 或 `--zig` 指定）：交叉编译 QNX ARM32 ELF 与主机单元测试 DLL；
- **用户自备份的原厂 P0916 文件**（通过 `P0916_APPIMG` 指定含 `eso/bin/apps` 与 `eso/lib/libairplay.so` 的 M.I.B. 应用目录；可选 `P0916_MMX_FS0` 指定 `MU0916-MMX_fs0.bin`）；
- **QNX 6.5 ARM32 链接底座**（通过 `P0916_QNX_SDK` 或 `--sdk-lib` 指定，仅构建独立工具 `wcp_wifi_cfg`/`mfi_cert`/`mfi_signer`/`wcp_patch` 时需要 `crt*.o`、`libc.so.3` 与头文件）；
- **Python 3.12 + Unicorn (`pip install unicorn` 或设置 `PYTHONPATH`)** + **POSIX `sh`**（用于运行 ARM32 严格对齐 `SCTLR.A=1` 仿真与安装器模拟根目录回归）。

```sh
# 1. 构建 libp0916_wcp_hook.so 与独立 QNX 工具（输出至 WCP_BUILD_DIR 或 local/）
python3 tools/build_wcp_hook_so.py
python3 tools/build_wcp_wifi_cfg.py
python3 tools/build_wcp_mfi_tools.py

# 2. 基于原厂 appimg 审计锚点并合成候选与 WCPATCH1 增量补丁
python3 tools/verify.py "$P0916_APPIMG"
python3 tools/build_btstack_probe.py "$P0916_APPIMG/eso/bin/apps/btstack" --zig "$P0916_ZIG" --iap2-carplay-start-trial --out local/btstack.patched
python3 tools/build_si_wireless_candidate.py "$P0916_APPIMG/eso/bin/apps/smartphone_integrator" --out local/smartphone_integrator.patched
python3 tools/build_cm_nosim_candidate.py "$P0916_APPIMG/eso/bin/apps/connectionmanager" --out local/connectionmanager.patched
python3 tools/build_wcp_patch.py "$P0916_APPIMG"

# 3. 暂存安装包并运行核心离线测试
python3 tools/stage_wcp_installer.py --out dist/wcp_p0916
python3 tools/test_wcp_audio_relay.py
python3 tools/test_wcp_crypto_and_pairing.py
python3 tools/test_wcp_iap_channel.py
python3 tools/test_wcp_patch.py "$P0916_APPIMG"
python3 tools/test_wcp_installer_offline.py "$P0916_APPIMG"
```

---

## 四、参考项目与致谢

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
