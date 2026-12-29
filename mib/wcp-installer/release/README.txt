================================================================================
Audi MHI2 Wireless CarPlay - v1.1.0 (Multi-Firmware Unified Package)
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

3. 适用固件范围（4 合 1 统一自动匹配安装器）：
   - 本正式包为单一多固件合包，适配以下 4 套经实车验证的奥迪经典 Harman MHI2（NVIDIA Tegra /
     QNX 6.5 ARM32）固件配置：
     1) p0916         : MHI2_CN_AU37x_P0916 与同源逐字节一致的 MHI2_CN_AU37x_P1003（MU0916）
     2) k0730_052prod : MHI2_CN_AUG22_K0730（MU0729 / CLU7_MMX2_AU_CN_G22_052PROD，
                        不适用于 053PROD）
     3) au57x_k3663   : MHI2_ER_AU57x_K3663 / MHI2_ER_AU57x_K3663_1（MU1425 /
                        CLU7_MMX2_AU_ER_G11_302PROD，HW 50 与 HW 70）
     4) au57x_k1006_2 : MHI2_CN_AU57x_K1006_2（MU1005 / CLU8P_MMX2_AU_CN_G11_013PROD，
                        HW 50 与 HW 70）
   - 自动精准匹配与防误刷门禁：安装器启动时自动读取车机 CachedTrain.txt 与三份原厂核心程序
     （btstack / smartphone_integrator / connectionmanager）SHA-1，并对照包内受 manifest.txt
     保护的 mod/mhi2_wcp/profiles/<profile_id>/profile.tsv 唯一命中对应配置；0 命中或存在冲突时
     自动安全拒装且零 Flash 写盘。
   - 不支持高通 MHI2Q_*、MHIG_*、MST2_*、MH2P_* 及未收录的固件版本（如 K0730 053PROD 等）。

--------------------------------------------------------------------------------
一、v1.1.0 核心更新亮点
--------------------------------------------------------------------------------
1. 4 合 1 统一多固件安装器：单包内置上述 4 套已实车验证配置，按 Train 与三份原厂 ELF SHA-1 自动
   唯一路由，装机后落盘 /mnt/ota/mhi2_wcp/installed_profile.tsv 供还原校验，并在 GEM 状态页
   只读显示当前命中的 Profile : <id>。
2. 默认 ACTION.txt=INSTALL（内置只读预检硬锁）：正式版默认即可直接运行安装；INSTALL 首行会自动
   执行完整的只读预检（CHECK），仅当 manifest 完整性、固件 Train 与三份原厂 SHA-1 唯一命中全部
   通过后才执行原厂备份与现场打补丁（任一步异常均自动回滚）。如需先纯只读预检，仍可手动将
   ACTION.txt 首行改为 CHECK。
3. 无线音频能力表收敛修复：收敛 /info 上报的 8 项 audioFormats 并对齐 audioLatencies 延迟表，
   修复 iOS 15 / iOS 16 上主屏点亮但未发起音频流建连、声音仅走手机外放的问题（媒体、导航、
   Siri/通话三路均已实车验证）。
4. SIM 卡 / 4G 外网（ecm0 / mlan0 / ppp0）PF 防火墙共存：将 connectionmanager 防火墙配置重定向
   至 /tmp/pf.*.conf 并预生成含无线放行规则的 4 份配置，保留车机 SIM 在线功能且不再覆盖无线规则。
5. 原厂裸 Channel=0 热点单次开机自愈：检测到原厂 uaputl.cfg 裸写 Channel=0 且实时热点未正确加载
   时，自动以单次开机熔断执行 20 MHz ACS（Channel=0,1，失败回退信道 6）自愈并实时刷新信道；
   仍建议在 GEM 中将车机热点设为固定信道（1 / 6 / 11）并冷重启 MMI。
6. 蓝牙稳定性全系对齐：统一补齐全部 4 套配置的 btstack 调度优先级修复（priority=2），并新增
   鉴权前早期 RFCOMM 秒断自动重试（最多 2 次，退避 6 s -> 16 s），减少开机首连偶发停摆。
7. 统一 QNX 符号链接目录防护：在全部安装器、包装入口、运行时与 GEM 脚本中统一使用 ensure_dir()，
   修复 QNX 精简 mkdir -p 对已存在符号链接目录（如 /tmp）返回非零导致的回退问题。

--------------------------------------------------------------------------------
二、前置条件与兼容性提示
--------------------------------------------------------------------------------
1. 车机具备原厂车载 Wi-Fi 热点硬件（uap0），且 MMI 中可正常开启 Wi-Fi 热点（若冷启初见
   bss=stopped，在 MMI 手动开启一次热点后约 10 秒内会自动恢复）。
2. 原厂有线 USB Apple CarPlay 已开通并可正常使用，且主机具备硬件 MFi 鉴权芯片（后装缺失硬件
   MFi 芯片的主机无法完成 CarPlay 鉴权）。
3. 车机已安装 M.I.B.（More Incredible Bash），并已完成事前完整原厂备份；安装与使用前请先拔除
   任何外置无线 CarPlay 盒子。
4. iPhone 蓝牙配对建议：推荐优先通过 iPhone「设置 -> 蓝牙」完成原厂经典蓝牙（HFP / A2DP）配对
   （如有旧记录建议先删除后再配对），而非直接从 iPhone「CarPlay 车载」入口配对，以完整保留
   原厂蓝牙联系人/通知等开关并同时启用无线 CarPlay。
5. 虚拟座舱（VC）与第三方副屏 Hook 兼容性：
   - 搭配 Audi Virtual Cockpit 仪表地图/曲目/封面/RGI 时，推荐 chefranov/mhi2-au37x-carplay
     v1.1.15 ~ v1.1.17（切勿与 chefranov v1.2.x 及以上版本的内置无线 CarPlay 同时启用）。
   - 已知底层冲突：libcarplay_cluster.so（mib2h-cluster-map / altscreen111-gen2）与本无线方案
     存在底层冲突（会导致黑屏或立即断连）。安装前请务必彻底清理 /etc/eso/production/
     smartphone_integrator.json 中残留的 LD_PRELOAD 与 ALTSCREEN111_* 环境变量并冷重启 MMI。
   - 无虚拟座舱的 C7.5 翻转屏车型（如 K3663 / K1006_2）覆盖中控主屏无线 CarPlay、全路音频
     （48 kHz AAC-LC 媒体 + 16 kHz Opus 导航/Siri/通话）、MMI 旋钮按键、拔卡冷启自动连接及
     有线无缝切换。

--------------------------------------------------------------------------------
三、压缩包内容与完整性校验（共 44 个文件，零原厂二进制）
--------------------------------------------------------------------------------
- README.txt                     本使用说明（中英双语）
- LICENSE                        GNU General Public License v3.0 全文
- THIRD_PARTY_NOTICES.txt        第三方开源编解码器（FAAD2 / libopus）与商标声明
- SHA256SUMS.txt                 包内全部其余 43 个文件的 SHA-256 校验清单
- mod/custom.sh                  M.I.B. Run Custom Script 独立入口脚本
- mod/mhi2_wcp/                  4 合 1 现场补丁安装器（默认 ACTION.txt 为 INSTALL，内置
                                 profiles/{p0916,k0730_052prod,au57x_k3663,au57x_k1006_2}/）

解压后请先核对 SHA256SUMS.txt（或核对下载 ZIP 的 .sha256 文件）：
- Windows PowerShell: Get-FileHash -Algorithm SHA256 <文件路径>
- macOS / Linux:      sha256sum -c SHA256SUMS.txt

--------------------------------------------------------------------------------
四、M.I.B. 绿菜单安装与旧版无损升级流程
--------------------------------------------------------------------------------
1. 准备 FAT32 格式 M.I.B. SD 卡（保留卡上原有的 apps/sbin/sha1sum）：
   - 若您的 SD 卡原本已有 mod/custom.sh，请先自行备份。
   - 将本压缩包内的 mod/custom.sh 与 mod/mhi2_wcp/ 复制到 SD 卡第一级 mod/ 目录下。
   - 如需原地无损升级（适用于 v0.1.0-beta.1 / beta.2、v1.0.0 及既往 k0730-052prod-test* /
     au57x-k3663-test1 / au57x-k1006_2-test*），无需先还原卸载：请先删除 SD 卡上旧的
     mod/mhi2_wcp/ 整目录（切勿合并旧文件），再复制新版 mod/custom.sh 与 mod/mhi2_wcp/ 并执行
     INSTALL 即可，安装器会自动保留原厂 .orig 备份与配对数据、无损迁移旧 /mnt/ota/p0916_wcp
     状态至 /mnt/ota/mhi2_wcp，并在成功后清理旧目录与旧菜单文件。
   - 压缩包默认 mod/mhi2_wcp/ACTION.txt 首行为 INSTALL（内置完整只读预检，未通过绝不写盘）。
     若您希望先做一次纯只读预检，也可先用纯文本编辑器将其改为 CHECK（纯 LF 换行），确认输出
     "MHI2 WCP CHECK: PASS" 后再改回 INSTALL。

2. 执行车机端自动匹配与现场安装：
   - 插入 SD 卡到车机 SD1 卡槽，进入绿菜单：
       M.I.B. -> Advanced Settings -> Run Custom Script
   - 安装器会自动运行只读预检，唯一匹配当前车机固件配置，随后将三份原厂程序备份到 SD 卡
     MHI2_WCP_BACKUP/stock/，校验原厂 SHA-1 后通过内置 wcp_patch 在车机端现场合成目标程序，
     写入 /mnt/app/mhi2_wcp/、部署薄包装入口与独立 GEM 菜单页 =>MHI2_WCP<=，落盘
     /mnt/ota/mhi2_wcp/installed_profile.tsv，并自动恢复 /mnt/app 只读挂载。
   - 确认屏幕输出 "MHI2 WCP INSTALL: PASS"（日志保存在 SD 卡 MHI2_WCP_DIAG/）。
   - 若屏幕提示失败或固件未命中，安装器不会改动车机 Flash，请查看 MHI2_WCP_DIAG/wcp-installer-XX.log。

3. 拔出 SD 卡并重启 MMI：
   - 安全退出 SD 卡并长按 MMI 组合键重启车机。
   - 重启后约十余秒即可拔卡冷启动自启：确认车机 Wi-Fi 热点已开启，已配对的 iPhone 将自动
     完成蓝牙交接并接入无线 CarPlay。

--------------------------------------------------------------------------------
五、拔卡绿菜单控制页、扩展接口、应急旁路与原厂还原（RESTORE）
--------------------------------------------------------------------------------
- 拔卡 GEM 绿菜单控制页：安装后可在绿菜单直接进入 =>MHI2_WCP<=（无需插卡）：
  1) Show Wireless CarPlay Status       查看开关、当前 Profile、服务、Daemon、/ramdisk 与配对状态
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
  将 SD 卡 mod/mhi2_wcp/ACTION.txt 首行改为 RESTORE（纯 LF）并运行 M.I.B. -> Run Custom Script：
  安装器会依据 installed_profile.tsv 与原厂 SHA-1 逐字节还原三份原厂业务程序，并彻底移除
  /mnt/app/mhi2_wcp、/mnt/ota/mhi2_wcp（含旧版残留目录）与独立 GEM 菜单项 y_mhi2_wcp.esd。
- 应急 RAM 诊断导出（DUMP）：
  在 SD 卡根目录放置空文件 MHI2_WCP_DUMP.TXT 或将 ACTION.txt 设为 DUMP，运行自定义脚本
  即可在 MHI2_WCP_DIAG/wcp-ram-dump-XX.txt 生成脱敏快照。

--------------------------------------------------------------------------------
六、已知低危事项与技术支持
--------------------------------------------------------------------------------
- 已知低危项：部分第三方音乐 App（如网易云音乐）在部分曲目分包下偶发仪表总时长归零，Apple Music
  等标准曲目显示正常；无线运行中插入原厂有线 CarPlay 数据线会自动无复位让位，拔线冷却后自动恢复。
- 完整手册与 FAQ：https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki
- 问题反馈（请附脱敏后的 MHI2_WCP_DIAG/wcp-installer-*.log 与 MHI2_WCP_LOGS/，切勿上传
  MHI2_WCP_BACKUP/ 原厂备份、MHI2_WCP_PAIR/ 配对隐私文件或 core dump）：
  https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues

================================================================================
English Guide
================================================================================

1. FREE & OPEN SOURCE (GNU GPLv3) / DO NOT PAY FOR THIS:
   - This project and all release packages are 100% Free & Open Source Software
     under GNU GPLv3 (see LICENSE).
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

3. SUPPORTED FIRMWARE PROFILES (4-IN-1 UNIFIED AUTO-ROUTING INSTALLER):
   - This single release archive supports four real-vehicle-verified classic Audi
     Harman MHI2 (NVIDIA Tegra, QNX 6.5 ARM32) firmware profiles:
     1) p0916         : MHI2_CN_AU37x_P0916 & byte-identical MHI2_CN_AU37x_P1003
                        (MU0916)
     2) k0730_052prod : MHI2_CN_AUG22_K0730 (MU0729 / CLU7_MMX2_AU_CN_G22_052PROD;
                        NOT for 053PROD)
     3) au57x_k3663   : MHI2_ER_AU57x_K3663 / MHI2_ER_AU57x_K3663_1 (MU1425 /
                        CLU7_MMX2_AU_ER_G11_302PROD, HW 50 & HW 70)
     4) au57x_k1006_2 : MHI2_CN_AU57x_K1006_2 (MU1005 / CLU8P_MMX2_AU_CN_G11_013PROD,
                        HW 50 & HW 70)
   - Strict auto-routing safety lock: the installer reads CachedTrain.txt and the
     three stock ELF SHA-1 hashes (btstack, smartphone_integrator, connectionmanager)
     and requires an exact, unique match against one manifest-verified
     mod/mhi2_wcp/profiles/<profile_id>/profile.tsv entry. Unmatched or conflicting
     firmware is refused safely with zero Flash writes.
   - NOT supported: MHI2Q_*, MHIG_*, MST2_*, MH2P_*, and unlisted firmware variants
     (such as K0730 053PROD).

4. WHAT'S NEW IN v1.1.0:
   - Unified 4-in-1 multi-firmware installer with automatic profile routing,
     /mnt/ota/mhi2_wcp/installed_profile.tsv persistence, and read-only
     "Profile : <id>" display in GEM Show Wireless CarPlay Status.
   - Default ACTION.txt set to INSTALL: INSTALL automatically executes the full
     read-only pre-flight CHECK first, backs up stock ELFs, and rolls back cleanly
     on any error. Users who prefer a read-only dry run first can still set
     ACTION.txt to CHECK.
   - Wireless audio /info convergence fix (8 audioFormats + aligned audioLatencies),
     resolving missing audio stream setup on iOS 15 / iOS 16 across media,
     navigation, and Siri/voice.
   - SIM / 4G (ecm0 / mlan0 / ppp0) PF firewall coexistence via /tmp/pf.*.conf,
     preserving onboard SIM connectivity without overwriting wireless rules.
   - Factory bare Channel=0 single-shot boot Wi-Fi AP ACS self-heal (Channel=0,1;
     fallback Channel=6) and live channel refresh (setting a fixed channel 1 / 6 / 11
     in GEM and cold-rebooting MMI is still recommended).
   - Bluetooth stability aligned across all 4 profiles: unified btstack scheduler
     priority fix (priority=2) plus early pre-auth RFCOMM disconnect auto-retry
     (up to 2 retries, 6 s -> 16 s backoff).
   - Unified QNX symlink-safe directory guard (ensure_dir()) across all installer,
     wrapper, runtime, and GEM scripts.

5. PREREQUISITES & COMPATIBILITY NOTES:
   - Factory onboard Wi-Fi AP (uap0) working and enabled in MMI (if cold boot starts
     with bss=stopped, toggling the hotspot once in MMI triggers auto-recovery
     within ~10 s).
   - OEM wired USB Apple CarPlay activated and working, including a hardware MFi
     authentication chip (retrofitted units without hardware MFi cannot authenticate).
   - M.I.B. installed with a full stock backup; unplug any external wireless dongle.
   - iPhone Bluetooth pairing tip: pair via iPhone Settings -> Bluetooth first
     (remove stale head-unit pairing entry if needed) rather than directly from
     iPhone's CarPlay menu, so native Bluetooth toggles (contacts/notifications)
     remain intact alongside Wireless CarPlay.
   - Virtual Cockpit & third-party cluster hooks:
     * chefranov/mhi2-au37x-carplay v1.1.15 ~ v1.1.17 is supported for VC map,
       track, cover art, and RGI integration (do NOT combine with chefranov
       v1.2.x+ built-in wireless CarPlay).
     * Known conflict: libcarplay_cluster.so (mib2h-cluster-map / altscreen111-gen2)
       conflicts with Wireless CarPlay (causes black screen / immediate disconnect).
       Remove any residual LD_PRELOAD and ALTSCREEN111_* entries from
       /etc/eso/production/smartphone_integrator.json and cold-reboot MMI first.
     * C7.5 flip-screen models without VC (K3663 / K1006_2) cover center-screen
       Wireless CarPlay, full audio (48 kHz AAC-LC media + 16 kHz Opus nav/Siri/call),
       MMI knob/buttons, cardless cold-boot auto-connect, and wired USB switching.

6. ARCHIVE CONTENTS & INTEGRITY CHECK (44 FILES TOTAL, ZERO OEM BINARIES):
   - README.txt, LICENSE (GNU GPLv3), THIRD_PARTY_NOTICES.txt (FAAD2 / libopus),
     SHA256SUMS.txt (covers the other 43 files), mod/custom.sh, and mod/mhi2_wcp/
     (default ACTION.txt=INSTALL, containing profiles/{p0916,k0730_052prod,
     au57x_k3663,au57x_k1006_2}/).
   - Verify SHA256SUMS.txt (or the ZIP .sha256 file) before copying:
       Windows PowerShell: Get-FileHash -Algorithm SHA256 <file>
       macOS / Linux:      sha256sum -c SHA256SUMS.txt

7. INSTALL & SEAMLESS IN-PLACE UPGRADE VIA M.I.B.:
   - Copy mod/custom.sh and mod/mhi2_wcp/ to the root mod/ folder of a FAT32 M.I.B.
     SD card (keep apps/sbin/sha1sum and back up any pre-existing mod/custom.sh;
     when upgrading from an earlier release, delete the old mod/mhi2_wcp/ folder
     on the SD card completely first instead of merging).
   - Upgrading from v0.1.0-beta.1 / beta.2, v1.0.0, or earlier k0730-052prod-test* /
     au57x-k3663-test1 / au57x-k1006_2-test* builds: run INSTALL directly without
     restoring first. Existing OEM .orig backups and pairing data are preserved,
     legacy /mnt/ota/p0916_wcp state is migrated to /mnt/ota/mhi2_wcp, and legacy
     directories/menus are cleaned automatically.
   - Insert SD card into SD1 and run M.I.B. -> Advanced Settings -> Run Custom Script.
     With default ACTION.txt=INSTALL, the installer runs read-only CHECK first,
     matches your firmware profile uniquely, backs up OEM binaries to
     MHI2_WCP_BACKUP/stock/, patches locally via wcp_patch, deploys /mnt/app/mhi2_wcp/
     and GEM =>MHI2_WCP<=, writes /mnt/ota/mhi2_wcp/installed_profile.tsv, and
     remounts /mnt/app read-only. Confirm "MHI2 WCP INSTALL: PASS".
   - Optional dry run: edit mod/mhi2_wcp/ACTION.txt to CHECK (pure LF) first, verify
     "MHI2 WCP CHECK: PASS" in MHI2_WCP_DIAG/wcp-installer-XX.log, then set INSTALL.
   - Eject the SD card and reboot the MMI. Ensure onboard Wi-Fi AP is enabled; bonded
     iPhones connect automatically after cold boot without the SD card.

8. CARDLESS GEM MENU, HOOKS, OPT-IN CORE GRAB & OEM RESTORE:
   - Open =>MHI2_WCP<= in the Green Engineering Menu (works with SD card removed):
     Status (includes Profile : <id>) / Enable / Disable (reverts all three services
     to stock .orig on reboot) / Export RAM Logs (to MHI2_WCP_LOGS/) / Clear Pairing.
   - Opt-in core grab (off by default): regular Export Logs never includes core dumps.
     Place an empty MHI2_WCP_GRAB_CORES.TXT on SD root before running Export Logs to
     copy new allowlisted cores to MHI2_WCP_CORES/grab-NN/ (with DO_NOT_UPLOAD_PUBLICLY.txt
     warning; trigger file is auto-removed).
   - Third-party VC hooks: /mnt/ota/mhi2_wcp/hooks.d/*.sh is invoked non-blockingly on
     boot / session_start / session_stop (see GitHub Wiki; zero impact when empty).
   - Fail-safe bypass: place an empty mhi2_wcp_disable (legacy p0916_wcp_disable
     also recognized) on any FAT32 SD/USB root and reboot (SWDL also bypasses).
   - Full stock restore: set mod/mhi2_wcp/ACTION.txt to RESTORE (pure LF) and run
     Run Custom Script. All three OEM binaries are restored by SHA-1 using
     installed_profile.tsv and owned directories plus y_mhi2_wcp.esd are removed.
   - Emergency RAM dump: place MHI2_WCP_DUMP.TXT on SD root or set ACTION.txt=DUMP.

9. KNOWN LOW-SEVERITY NOTES & LINKS:
   - Some third-party music apps (e.g. NetEase Cloud Music) may occasionally report
     zeroed total track duration on the cluster, while standard Apple Music tracks
     display normally. Plugging in wired USB CarPlay yields wireless cleanly and
     resumes wireless after unplugging.
   - Wiki Guides: https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki
   - Issues (attach sanitized MHI2_WCP_DIAG/wcp-installer-*.log and MHI2_WCP_LOGS/;
     never upload MHI2_WCP_BACKUP/, MHI2_WCP_PAIR/, or core dumps):
     https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues
