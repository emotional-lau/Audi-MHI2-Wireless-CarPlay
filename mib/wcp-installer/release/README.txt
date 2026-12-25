================================================================================
Audi MHI2 Wireless CarPlay - v1.0.0 (CN AU37x P0916 / P1003)
================================================================================

[简体中文说明在前 | English Instructions Follow Below]

--------------------------------------------------------------------------------
重要声明 / 免费开源防坑提示（务必先读）
--------------------------------------------------------------------------------
1. 免费开源（GNU GPLv3）—— 请勿花钱购买：
   - 本项目及所有构建/安装/发布文件均遵循 GNU GPLv3（见 LICENSE）免费开源。
   - 作者（emotional-lau）从未授权任何个人或商家收费售卖刷机包、SD 卡包或代刷服务。
   - 官方仓库：https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay
   - 任何二次分发必须严格遵守 GNU GPLv3（保留版权与许可证声明，并提供对应完整源码）。

2. 免责与自担风险声明：
   - 本软件及文档按“原样（AS IS）”提供，不提供任何明示或暗示的担保。
   - 对车机系统进行任何修改、刷写、安装或卸载操作均存在固有风险（包括但不限于系统异常、功能失效、
     数据丢失或主机故障）。作者不对任何直接或间接风险与损失承担责任。
   - 一旦继续操作，即视为您已知晓并同意自行承担全部风险。
   - 安装前请务必通过 M.I.B. 对车机进行完整原厂备份！

3. 适用固件与后续规划：
   - 本发布包适配国行奥迪经典 Harman MHI2（NVIDIA Tegra / QNX 6.5 ARM32）：
     * 主线实车验证固件：MHI2_CN_AU37x_P0916（MU0916）；
     * 同源白名单固件：MHI2_CN_AU37x_P1003（MU0916）—— 经离线逐字节核验，其 5 份核心业务
       程序与原厂依赖均与 P0916 100% 逐字节一致，已纳入安装器 CachedTrain.txt 白名单
       （底层仍严格执行三份原厂程序 SHA-1 门禁，使用前请先完成 M.I.B. 完整备份）。
   - 安装器启动时严格校验 CachedTrain.txt 白名单与三份原厂程序 SHA-1，其余固件将自动拒绝安装。
   - 后续版本待社区实车测试结束后，将逐步加入 EU 欧版固件支持（如 AU57x K3663、AUG22 K3344/K3346）
     以及单一包多固件支持（视实际情况而定）。不支持高通 MHI2Q_*、MHIG_*、MST2_* 与 MH2P_*。

--------------------------------------------------------------------------------
一、前置条件
--------------------------------------------------------------------------------
1. 车机具备原厂车载 Wi-Fi 热点硬件（uap0），且 MMI 中可正常开启 Wi-Fi 热点；
2. 原厂有线 USB Apple CarPlay 已开通并可正常使用；
3. 车机已安装 M.I.B.（More Incredible Bash），并已完成事前完整备份；
4. iPhone 已与车机完成原厂经典蓝牙（HFP / A2DP）配对；
5. 如需 Audi Virtual Cockpit（虚拟座舱）仪表地图、曲目/1 Hz 进度、专辑封面、信号格、
   3D 转向箭头（RGI）与双向控话，推荐搭配 chefranov/mhi2-au37x-carplay v1.1.15 ~ v1.1.17
   （切勿与 chefranov v1.2.x 及以上版本的内置无线 CarPlay 同时启用；未装仪表补丁时中控主屏
   无线 CarPlay 与全路音频照常工作）。

--------------------------------------------------------------------------------
二、压缩包内容与完整性校验（共 28 个文件，零原厂二进制）
--------------------------------------------------------------------------------
- README.txt                     本使用说明（中英双语）
- LICENSE                        GNU General Public License v3.0 全文
- THIRD_PARTY_NOTICES.txt        第三方开源编解码器（FAAD2 / libopus）与商标声明
- SHA256SUMS.txt                 包内全部其余 27 个文件的 SHA-256 校验清单
- mod/custom.sh                  M.I.B. Run Custom Script 独立入口脚本
- mod/mhi2_wcp/                  现场补丁安装器（默认 ACTION.txt 为只读 CHECK）

解压后请先核对 SHA256SUMS.txt（或核对下载 ZIP 的 .sha256 文件）：
- Windows PowerShell: Get-FileHash -Algorithm SHA256 <文件路径>
- macOS / Linux:      sha256sum -c SHA256SUMS.txt

--------------------------------------------------------------------------------
三、M.I.B. 绿菜单标准安装与旧版无损升级流程
--------------------------------------------------------------------------------
1. 准备 FAT32 格式 SD 卡：
   - 若您的 SD 卡原本已有 mod/custom.sh，请先自行备份。
   - 将本压缩包内的 mod/custom.sh 与 mod/mhi2_wcp/ 复制到 SD 卡根目录（即 mod/custom.sh
     与 mod/mhi2_wcp/ 位于 SD 卡第一级 mod/ 目录下）。
   - 若此前安装过 v0.1.0-beta.1 / beta.2，无需先卸载还原：直接按本流程执行 CHECK -> INSTALL
     即可原地无损升级，安装器会自动把旧 /mnt/ota/p0916_wcp 下的配对与开关状态迁移至
     /mnt/ota/mhi2_wcp，并在成功后自动清理旧 /mnt/app/p0916_wcp 与旧菜单文件。
   - 请保留压缩包默认的 mod/mhi2_wcp/ACTION.txt（第一行为 CHECK）。

2. 运行只读环境预检（CHECK）：
   - 插入 SD 卡到车机 SD1 卡槽，进入绿菜单 M.I.B. -> Advanced Settings -> Run Custom Script。
   - 等待屏幕输出并确认出现 "MHI2 WCP CHECK: PASS"（日志保存在 SD 卡 MHI2_WCP_DIAG/）。
   - 若预检失败，请勿强行安装，可查看 MHI2_WCP_DIAG/wcp-installer-XX.log 排查原因。

3. 修改为 INSTALL 并执行车机端现场安装：
   - 用纯文本编辑器将 SD 卡 mod/mhi2_wcp/ACTION.txt 第一行从 CHECK 改为 INSTALL（纯 LF 换行）。
   - 再次进入 M.I.B. -> Run Custom Script 执行安装。
   - 安装器会自动将三份原厂程序备份到 SD 卡 MHI2_WCP_BACKUP/stock/，校验原厂 SHA-1 后
     通过内置 wcp_patch 在车机端现场合成目标程序，写入 /mnt/app/mhi2_wcp/、部署薄包装入口
     与独立 GEM 菜单页 =>MHI2_WCP<=，并自动恢复 /mnt/app 只读挂载。
   - 确认输出 "MHI2 WCP INSTALL: PASS"。

4. 拔出 SD 卡并重启 MMI：
   - 安全退出 SD 卡并长按 MMI 组合键重启车机。
   - 重启后约十余秒即可拔卡冷启动自启：确认车机 Wi-Fi 热点已开启，已配对的 iPhone 将自动
     完成蓝牙交接并接入无线 CarPlay。

--------------------------------------------------------------------------------
四、拔卡绿菜单控制页、扩展接口、应急旁路与原厂还原（RESTORE）
--------------------------------------------------------------------------------
- 拔卡 GEM 绿菜单控制页：安装后可在绿菜单直接进入 =>MHI2_WCP<=（无需插卡）：
  1) Show Wireless CarPlay Status       查看开关、服务、Daemon、/ramdisk 占用与配对状态
  2) Enable Wireless CarPlay            启用无线自启（重启生效）
  3) Disable Wireless CarPlay           停用无线并切回纯原厂有线（重启生效；三项服务均回落原厂）
  4) Export RAM Logs to SD Card         一键导出脱敏运行日志（含 certprep.log）至 MHI2_WCP_LOGS/
  5) Clear Wireless Pairing Data        清除无线配对与优先记录（插卡时自动先备份至 SD 卡）
- 按需增量抓取崩溃核心转储（可选，默认关闭）：
  常规 Export Logs 严禁包含 core dump。仅当排障需要抓取新增白名单核心转储时，可在 SD 卡根目录
  放置空文件 MHI2_WCP_GRAB_CORES.TXT 后再运行 Export Logs，脚本会对比装机基线仅将新增的
  白名单 core 拷至独立目录 MHI2_WCP_CORES/grab-NN/（附 DO_NOT_UPLOAD_PUBLICLY.txt 警告，
  切勿公开发布）并自动删除触发文件。
- 第三方 VC 仪表补丁扩展接口（hooks.d/）：
  后台守护进程在 boot / session_start / session_stop 三个时机非阻塞调用
  /mnt/ota/mhi2_wcp/hooks.d/*.sh（具体约定见 GitHub Wiki），无脚本时完全零侵入。
- 免拆应急禁用：在任意 FAT32 格式 SD 卡或 U 盘根目录放置空文件 mhi2_wcp_disable（亦兼容旧名
  p0916_wcp_disable）后重启，包装入口将立即旁路全部扩展并放行原厂程序；进入 SWDL 刷机模式时
  亦会自动旁路。
- 完整还原原厂程序与清理自有文件（RESTORE）：
  将 SD 卡 mod/mhi2_wcp/ACTION.txt 改为 RESTORE 并运行 M.I.B. -> Run Custom Script：
  安装器会按 SHA-1 逐字节还原三份原厂业务程序并移除 /mnt/app/mhi2_wcp、/mnt/ota/mhi2_wcp
  （含旧版残留目录）与独立 GEM 菜单项 y_mhi2_wcp.esd。
- 应急 RAM 诊断导出（DUMP）：
  在 SD 卡根目录放置空文件 MHI2_WCP_DUMP.TXT 或将 ACTION.txt 设为 DUMP，运行自定义脚本
  即可在 MHI2_WCP_DIAG/wcp-ram-dump-XX.txt 生成脱敏快照。

--------------------------------------------------------------------------------
五、已知低危事项与技术支持
--------------------------------------------------------------------------------
- 已知低危项：部分第三方音乐 App（如网易云音乐）在部分曲目分包下偶发仪表总时长归零，Apple Music
  等标准曲目显示正常；无线运行中插入原厂有线 CarPlay 数据线会自动无复位让位，拔线冷却后自动恢复。
- 完整手册与 FAQ：https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki
- 问题反馈（请附 GEM 导出的 MHI2_WCP_LOGS/ 脱敏日志，切勿上传原厂私有备份或 core dump）：
  https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues

================================================================================
English Guide
================================================================================

1. FREE & OPEN SOURCE (GNU GPLv3) / DO NOT PAY FOR THIS:
   - This project is 100% Free & Open Source Software under GNU GPLv3 (see LICENSE).
   - The author (emotional-lau) has NEVER authorized any paid bundle, SD card pack,
     or paid flashing service. Do not pay anyone for this software.
   - Official repository: https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay
   - Any redistribution must strictly comply with GNU GPLv3 (preserve notices and
     provide full corresponding source code).

2. DISCLAIMER & ASSUMPTION OF RISK:
   - Provided "AS IS" without warranty of any kind. Modifying, patching, installing,
     or uninstalling software on a vehicle head unit carries inherent risk. The author
     assumes zero liability for any direct or indirect damage or loss. By proceeding,
     you assume all risk. Always create a full M.I.B. OEM backup beforehand.

3. TARGET FIRMWARE, PREREQUISITES & ROADMAP:
   - Strictly locked via CachedTrain.txt allowlist and OEM ELF SHA-1 hashes to CN Audi
     classic Harman MHI2 (NVIDIA Tegra, QNX 6.5 ARM32):
     * Real-vehicle-verified target: MHI2_CN_AU37x_P0916 (MU0916);
     * Byte-identical sibling target: MHI2_CN_AU37x_P1003 (MU0916) — offline comparison
       confirmed all 5 core OEM binaries and dependencies match P0916 100% byte-for-byte
       (all three OEM ELF SHA-1 locks remain strictly enforced; back up via M.I.B. first).
   - Roadmap: EU firmware support (e.g. AU57x K3663, AUG22 K3344/K3346) will be added in
     future official releases once field testing completes, along with single-package
     multi-firmware support (subject to practical evaluation). MHI2Q_*, MHIG_*, MST2_*,
     and MH2P_* are NOT supported.
   - Prerequisites: (a) Factory onboard Wi-Fi AP (uap0) working, (b) OEM wired USB
     CarPlay activated and working, (c) M.I.B. installed with a stock backup,
     (d) iPhone already paired via OEM Classic Bluetooth, (e) optional:
     chefranov/mhi2-au37x-carplay v1.1.15 ~ v1.1.17 for full Virtual Cockpit integration
     (do NOT combine with chefranov v1.2.x+ built-in wireless CarPlay).

4. VERIFY ARCHIVE & INSTALL / UPGRADE VIA M.I.B.:
   - Verify SHA256SUMS.txt before copying:
       Windows PowerShell: Get-FileHash -Algorithm SHA256 <file>
       macOS / Linux:      sha256sum -c SHA256SUMS.txt
   - Copy mod/custom.sh and mod/mhi2_wcp/ to the root of a FAT32 SD card (back up
     any pre-existing mod/custom.sh first). Keep ACTION.txt as CHECK initially.
   - Upgrading from v0.1.0-beta.1 / beta.2: run CHECK -> INSTALL directly without
     restoring first. Pairing data and settings are migrated automatically from
     /mnt/ota/p0916_wcp to /mnt/ota/mhi2_wcp and legacy directories/menus are cleaned.
   - Run M.I.B. -> Advanced Settings -> Run Custom Script in SD1 and verify
     "MHI2 WCP CHECK: PASS" (logs saved in MHI2_WCP_DIAG/wcp-installer-XX.log).
   - Change the first line of mod/mhi2_wcp/ACTION.txt from CHECK to INSTALL (pure LF)
     and run Run Custom Script again. Verify "MHI2 WCP INSTALL: PASS".
   - Eject the SD card and reboot the MMI. Ensure onboard Wi-Fi AP is enabled; bonded
     iPhones connect automatically after cold boot without the SD card.

5. CARDLESS GEM MENU, HOOKS, OPT-IN CORE GRAB & OEM RESTORE:
   - Open =>MHI2_WCP<= in the Green Engineering Menu (works with SD card removed):
     Status / Enable / Disable (reverts all three services to stock .orig on reboot) /
     Export RAM Logs (to MHI2_WCP_LOGS/) / Clear Pairing (auto-backs up to SD).
   - Opt-in core grab (off by default): regular Export Logs never includes core dumps.
     For private crash triage, place an empty MHI2_WCP_GRAB_CORES.TXT on SD root before
     running Export Logs; new allowlisted cores are copied to MHI2_WCP_CORES/grab-NN/
     with a DO_NOT_UPLOAD_PUBLICLY.txt warning and the trigger file is removed.
   - Third-party VC hooks: /mnt/ota/mhi2_wcp/hooks.d/*.sh is invoked non-blockingly on
     boot / session_start / session_stop (see GitHub Wiki; zero impact when empty).
   - Fail-safe bypass: place an empty file named mhi2_wcp_disable (legacy
     p0916_wcp_disable also recognized) on any FAT32 SD/USB root and reboot (SWDL
     boot mode also bypasses automatically).
   - Full stock restore: set mod/mhi2_wcp/ACTION.txt to RESTORE and run Run Custom
     Script. All three OEM binaries are restored by SHA-1 and owned directories plus
     y_mhi2_wcp.esd are removed.
   - Emergency RAM dump: place MHI2_WCP_DUMP.TXT on SD root or set ACTION.txt=DUMP.

6. KNOWN LOW-SEVERITY NOTES & LINKS:
   - Some third-party music apps (e.g. NetEase Cloud Music) may occasionally report
     zeroed total track duration on the cluster, while standard Apple Music tracks
     display normally. Plugging in wired USB CarPlay yields wireless cleanly and
     resumes wireless after unplugging.
   - Wiki Guides: https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki
   - Issues (attach sanitized logs from MHI2_WCP_LOGS/, never OEM backups or cores):
     https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues
