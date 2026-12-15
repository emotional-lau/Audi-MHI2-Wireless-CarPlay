# Audi MHI2 CN P0916 原生无线 CarPlay 研究展示

[English](README_EN.md) | **简体中文**

> [!WARNING]
> **免责与自担风险声明 / 版权声明**
>
> 本项目及文档仅供车载电子系统、QNX 架构及无线 CarPlay 协议的**个人学习与技术研究交流**。对车机系统进行任何修改、刷写、安装或卸载操作均存在固有风险（包括但不限于系统异常、功能失效、数据丢失或主机故障）。**作者（GitHub: `@emotional-lau` / 微博・汽车之家: `@emotional_lau`）不对任何因参考、使用、安装、刷写或卸载本项目内容所产生的直接或间接风险与损失承担任何责任。一旦您决定进行任何刷写或安装操作，即视为您已充分知晓并同意自行承担全部风险；操作前请务必通过 M.I.B. 完成原厂完整备份。**
>
> 本项目全部原创研究成果、文档与代码版权均归作者 `@emotional-lau` 所有，保留一切权利。**严禁任何未经本人书面授权的商业化行为**（包括但不限于倒卖源码或二进制包、打包售卖、收费代安装/刷机、集成至商用工具箱或盈利性二次分发）。详见 [LICENSE](LICENSE)。

---

本项目旨在探索奥迪经典 **MHI2（`MHI2_CN_AU37x_P0916` / MU0916，NVIDIA Tegra，QNX 6.5 ARM32）** 车机平台上，如何在复用车载蓝牙、车载 Wi‑Fi 热点（`uap0`）与原厂 `libairplay.so (210.81)` 的前提下实现原生无线 Apple CarPlay——目前已演进为**极小触点、100% 逐字节可逆无痕还原原厂的脱卡冷启动开机自启形态**，并完整保留原厂有线 USB CarPlay 与蓝牙通话/音频通路。

> [!IMPORTANT]
> **当前进度、Wiki 技术路径文档与 Release 状态说明**
>
> - **完整技术实现路径已上线 GitHub Wiki**：包含系统架构、蓝牙多机交接、AirPlay `210.81` 运行时扩展、全路音频、Virtual Cockpit 全套件适配与脱卡自启/无痕卸载机制 —— 👉 **[点击查看中文技术实现 Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)**（[English Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Home-EN)）。
> - **实车验证已完成**：本项目已于 **2026 年 12 月 6–7 日**完成整体功能、脱卡冷启动自启、Virtual Cockpit 仪表全套件与多设备通用化的完整实车测试，随后并完成 **3 小时 23 分**连续高负载长测（全程零掉线）。
> - **Release 状态**：**目前 Release 仍在进一步调试与完善中，暂未发布；当前 Release 仅适配国行 `MHI2_CN_AU37x_P0916`，其余固件适配计划未定（无 ETA）。**
> - **公开仓库代码边界**：为防止商业倒卖与复刻包装，本公开仓库当前仅提供通用无固件依赖的纯 C 密码学基础库（`src/crypto/`）与架构文档；核心运行时实现与构建工具链仍在私有仓库打磨中。未来发布安装包将遵循**零原厂二进制分发**原则，在车机端核验原厂 SHA-1 后现场合成。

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

## 二、当前实车验证进度（2026-12-15）

- **已实车验证通过的完整能力（2026-12-06 ~ 12-07 完成整体验收）**：
  - **脱卡冷启动开机自启与无痕还原**：仅通过三个业务入口薄包装与独立隔离目录实现拔卡冷启动自启（`/ramdisk` 常驻占用约 **`~2%`**），内置三道防砖护栏（包含 SWDL 刷机模式自动旁路与外插介质应急禁用），支持按 SHA-1 100% 逐字节无痕还原原厂状态；
  - **GEM 绿菜单独立控制页**：不修改原厂工程菜单、拔卡仍可直接访问，集成运行状态总览（含 `/ramdisk` 用量与子系统状态）、无线/原厂有线模式切换、一键导出脱敏日志至 SD 卡，以及带自动备份保护的清除配对功能；
  - **蓝牙多机通用化与运行时动态发现**：取消单台手机白名单约束，在保留经典蓝牙配对与加密 ACL 强安全门控的前提下过滤非 CarPlay 外设并实现“最后连接 iPhone 优先 + 12 秒宽限回退”；运行时动态读取车载 Wi‑Fi 凭据（经 PBKDF2-HMAC-SHA1 交叉校验）与热点状态、动态采集本机蓝牙地址与配件身份参数、自动选用空闲 Vendor IE 槽位，并在热点关闭时静默等待、重开后自动拉起；
  - **HAP 加密与主屏交互**：完成蓝牙 iAP2/MFi 硬件签名与无线交接、Bonjour 发现、`Pair-Setup`/`Pair-Verify` 持久化免重配、`ChaCha20-Poly1305` 控制与事件通道加密、`800×480` H.264 主屏投影、MMI 旋钮流畅交互、冷启动大灯夜间模式同步，以及重连状态自动恢复与热点无 SIM 卡弹窗抑制（完整保留手机 4G/5G 蜂窝上网）；
  - **无线全路音频零欠载**：语音/导航通道（16 kHz Opus 双向，含车载麦克风上行与 Siri）与主媒体通道（48 kHz AAC-LC）严格分离声明，结合预充缓冲、缓冲阻塞恢复与实时线程优先级调度，在不改动原厂 Wi‑Fi 驱动的前提下实现媒体↔导航↔通话反复切流零欠载；
  - **长时驾驶稳定性验证**：在多轮全负荷并发验证之外，后续已完成单次 **3 小时 23 分**高负载连续长测（主屏 + 虚拟座舱副屏地图 + RGI 导航箭头 + 无线曲目与封面 + 双向电话与动态时区 + 信号格 + 全路音频），全程零掉线；
  - **Audi Virtual Cockpit 仪表全套件适配**：搭配 `chefranov/mhi2-au37x-carplay >= v1.1.15` 实车打通副屏地图、曲目/1 Hz 平滑进度、顶部手机信号格、专辑封面、3D 转向箭头卡片（RGI）、通话列表/弹窗/仪表拨号/双向控话以及全球动态时区与夏令时自动校准。
- **欧版固件评估与后续收尾**：
  - **欧版同源固件可行性评估（均未开始移植，无 ETA）**：已完成欧版 **`MHI2_ER_AU37x_P5089` (MU1326)** 与 **`MHI2_ER_AUG22_K3346 / K3344` (MU1438)** 的离线只读可行性评估——`P5089` 与国行 `P0916` 高度同源；`K3346 / K3344` 同样共享经典 Tegra MHI2、`uap0` 与 AirPlay `210.81` 底座且两者核心二进制一致，但属较早分支，系统集成层需额外适配；目前均未开始正式移植与实车验证。
  - **最新收尾与发包前进展**：
    - **已实车验收（2026-12-14）**：完成安装器原地升级事务回滚与清单强校验加固、蓝牙停机异步资源生命周期收口与 ARM32 严格对齐加固，并通过**多轮整夜休眠冷启与 45 分钟连续行驶回归**（零新增蓝牙停机核心转储）；完成接收端内存日志 `512 KiB` 容量轮转与 60 秒高频加密请求汇总降噪实车验证（日志体积缩减约 **85%**、稳态增速约 **`~61 KiB/h`**、`/ramdisk` 占用 **`~2%`**、全路音频零欠载）；
    - **已实车验收（2026-12-15）**：完成 MMI 连接管理器真实 UTF-8 设备名称显示（`<设备名> (WiFi)`，冷启首次插入直达、缺失回落 `Wireless CarPlay` 并支持空闲换机自动刷新）、主动断开与被动断连状态边界重构（连接管理器取消勾选后零抢连、重新勾选秒连恢复，被动断连保留自动恢复），以及 **USB 有线 CarPlay 优先避让**（无线运行中插线无复位主动让位给原厂有线，拔线防抖冷却后自动恢复无线并保留插线前原有手动断开状态），实车全程 `/ramdisk ~2%`、零新增核心转储、稳态全路音频零欠载；至此国行 `P0916` 全部规划核心无线功能与稳定性收尾均已实车通过；
    - **下一步（首个公开 Pre-release 前最后一步）**：进入**零原厂二进制车机端现场补丁安装引擎**及纯原创独立 MFi 辅助组件的本地构建与离线仿真验证（在车机端核验原厂 SHA-1 后现场合成目标文件，分发包内零原厂二进制）；自车完成新安装器安装/还原闭环实测与合规复核后，将发布仅锁国行 `P0916` 原厂 SHA-1 的首个公开 `Pre-release`。
  - **社区固件摸底（无 ETA，个人业余项目）**：如果你使用的是配备原厂车载 Wi‑Fi（`uap0`）、原厂有线 CarPlay 及 M.I.B. 的经典 **Harman MHI2（NVIDIA Tegra，`MHI2_*` 固件，不含高通 `MHI2Q_*`）**，欢迎前往 [GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions) 回复登记你的车型与完整 `Train` 版本号（暂无需上传任何文件）。

### 附：与 `chefranov/mhi2-au37x-carplay`（建议 `>= v1.1.15`）仪表项目的无线适配进度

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

## 三、本公开仓库目录说明

本公开仓库代码区仅保留通用 C 密码学基础实现与 QNX 基础 ABI 类型头（共 3 个文件），**无任何目标固件偏移或车机进程 Hook 代码**；完整技术实现路径请查阅 **[GitHub Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)**：

| 文件 / 入口 | 说明 |
| :--- | :--- |
| `src/crypto/wcp_crypto.h` / `wcp_crypto.c` | 纯 C 实现的通用密码学原语（SRP-6a、X25519、Ed25519、SHA-512、HKDF-SHA-512、ChaCha20-Poly1305；其中有限域运算与 Poly1305 结构参考公有领域实现 TweetNaCl / RFC 8439） |
| `src/crypto/qnx65_abi.h` | QNX 6.5 基础数据结构与 POSIX/Socket 常量声明 |
| **[GitHub Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)** | 中英双语技术实现文档（总体架构、蓝牙与 Wi‑Fi 交接、AirPlay 与音频、Virtual Cockpit、脱卡自启与无痕还原） |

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
   - **参考内容**：面向奥迪 MHI2 AU37x 虚拟座舱的仪表 CarPlay 副屏投屏与扩展项目；本项目已与其 `v1.1.15+` 实现无线共存并打通全部仪表扩展功能。
6. **[Mr-MIBonk/M.I.B._More-Incredible-Bash](https://github.com/Mr-MIBonk/M.I.B._More-Incredible-Bash)**
   - **参考内容**：MIB2 社区维护与绿菜单自定义脚本扩展框架（自定义脚本安装入口与备份工具生态基础）。

同时特别致谢 **Antigravity（AI 协作伙伴）**：在本项目的协议研究、QNX/ARM32 离线构建与仿真测试设计、音频与协议架构打磨，以及文档梳理维护全过程中提供持续深度的技术协作。

> 以上参考均仅限公开协议规范与工程架构思路调研；本仓库全部代码均为独立原创实现，未复制或直接引用任何第三方 GPLv3 源码。

> **商标声明**：文中提及的 Audi、Volkswagen Group、Virtual Cockpit、Apple、CarPlay、iPhone、Siri、QNX、Harman、NVIDIA、Marvell 等均为其各自权利人的商标或注册商标；本项目为独立个人技术研究项目，与上述公司无任何隶属、授权或赞助关系。
