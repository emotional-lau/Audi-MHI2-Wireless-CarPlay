================================================================================
Audi MHI2 CN P0916 Native Wireless CarPlay - v0.1.0-beta.2 (Pre-release)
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

3. 适用固件与维护边界：
   - 本发布包适配国行奥迪经典 Harman MHI2（NVIDIA Tegra / QNX 6.5 ARM32）：
     * 主线维护与实车验证固件：MHI2_CN_AU37x_P0916（MU0916）；
     * 同源白名单固件：MHI2_CN_AU37x_P1003（MU0916）—— 经离线逐字节核验，其 5 份核心业务
       程序与原厂依赖均与 P0916 100% 逐字节一致，已纳入安装器 CachedTrain.txt 白名单（作者
       本人暂无 P1003 实车，尚未完成实车验证；底层仍严格执行三份原厂程序 SHA-1 门禁，欢迎
       P1003 车主先完成 M.I.B. 完整原厂备份后实车测试反馈）。
   - 安装器启动时严格校验 CachedTrain.txt 白名单与三份原厂程序 SHA-1，其余固件将自动拒绝安装。
   - 作者仅维护国行 MHI2_CN_AU37x_P0916（及核心二进制 100% 同源的 MHI2_CN_AU37x_P1003）；
     其余经典 MHI2 固件暂无适配计划（无 ETA），欢迎社区开发者 Fork 或提交 PR。不支持高通
     MHI2Q_*、MHIG_*、MST2_* 与 MH2P_*。

--------------------------------------------------------------------------------
一、前置条件
--------------------------------------------------------------------------------
1. 车机具备原厂车载 Wi-Fi 热点硬件（uap0），且 MMI 中可正常开启 Wi-Fi 热点；
2. 原厂有线 USB Apple CarPlay 已开通并可正常使用；
3. 车机已安装 M.I.B.（More Incredible Bash），并已完成事前完整备份；
4. iPhone 已与车机完成原厂经典蓝牙（HFP / A2DP）配对；
5. 如需 Audi Virtual Cockpit（虚拟座舱）仪表地图、曲目/1 Hz 进度、专辑封面、信号格、
   3D 转向箭头（RGI）与双向控话，建议提前安装 chefranov/mhi2-au37x-carplay v1.1.15 ~ v1.1.17
   （可选，未装仪表补丁时中控主屏无线 CarPlay 与全路音频照常工作；注意 chefranov v1.2.x 及
   以上版本已内置实验性原生无线 CarPlay 且尚未验证共存，搭配本项目请停留在 v1.1.15 ~ v1.1.17，
   切勿同时启用两套无线 CarPlay，请二选一）。

--------------------------------------------------------------------------------
二、压缩包内容与完整性校验（共 28 个文件，零原厂二进制）
--------------------------------------------------------------------------------
- README.txt                     本使用说明（中英双语）
- LICENSE                        GNU General Public License v3.0 全文
- THIRD_PARTY_NOTICES.txt        第三方开源编解码器（FAAD2 / libopus）与商标声明
- SHA256SUMS.txt                 包内全部其余 27 个文件的 SHA-256 校验清单
- mod/custom.sh                  M.I.B. Run Custom Script 独立入口脚本
- mod/wcp_p0916/                 现场补丁安装器（默认 ACTION.txt 为只读 CHECK）

解压后请先核对 SHA256SUMS.txt（或核对下载 ZIP 的 .sha256 文件）：
- Windows PowerShell: Get-FileHash -Algorithm SHA256 <文件路径>
- macOS / Linux:      sha256sum -c SHA256SUMS.txt

--------------------------------------------------------------------------------
三、M.I.B. 绿菜单标准安装流程（4 个操作）
--------------------------------------------------------------------------------
1. 准备 FAT32 格式 SD 卡：
   - 若您的 SD 卡原本已有 mod/custom.sh，请先自行备份。
   - 将本压缩包内的 mod/custom.sh 与 mod/wcp_p0916/ 复制到 SD 卡根目录（即 mod/custom.sh
     与 mod/wcp_p0916/ 位于 SD 卡第一级 mod/ 目录下）。
   - 请保留压缩包默认的 mod/wcp_p0916/ACTION.txt（第一行为 CHECK）。

2. 运行只读环境预检（CHECK）：
   - 插入 SD 卡到车机 SD1 卡槽，进入红/绿工程菜单 M.I.B. -> Run Custom Script。
   - 等待屏幕输出并确认出现 "P0916 CHECK: PASS"（日志保存在 SD 卡 P0916_DIAG/）。
   - 若预检失败，请勿强行安装，可查看 P0916_DIAG/wcp-installer-XX.log 排查原因。

3. 修改为 INSTALL 并执行车机端现场安装：
   - 用纯文本编辑器将 SD 卡 mod/wcp_p0916/ACTION.txt 第一行从 CHECK 改为 INSTALL（纯换行）。
   - 再次进入 M.I.B. -> Run Custom Script 执行安装。
   - 安装器会自动将三份原厂程序备份到 SD 卡 P0916_WCP_BACKUP/stock/，校验原厂 SHA-1 后
     通过内置 wcp_patch 在车机端现场合成目标程序，写入 /mnt/app/p0916_wcp/、部署薄包装入口
     与独立 GEM 菜单页，并自动恢复 /mnt/app 只读挂载（原地升级会保留 .orig 与已有配对）。
   - 确认输出 "P0916 INSTALL: PASS"。

4. 拔出 SD 卡并重启 MMI：
   - 安全退出 SD 卡并长按 MMI 组合键重启车机。
   - 重启后约十余秒即可拔卡冷启动自启：确认车机 Wi-Fi 热点已开启，已配对的 iPhone 将自动
     完成蓝牙交接并接入无线 CarPlay。

--------------------------------------------------------------------------------
四、拔卡绿菜单控制页、应急旁路与原厂还原（RESTORE）
--------------------------------------------------------------------------------
- 拔卡 GEM 绿菜单控制页：安装后可在绿菜单直接进入 =>P0916_WCP<=（无需插卡）：
  1) Show Wireless CarPlay Status       查看开关、服务、Daemon、/ramdisk 占用与配对状态
  2) Enable Wireless CarPlay            启用无线自启（重启生效）
  3) Disable Wireless CarPlay           停用无线并切回纯原厂有线（重启生效；三项服务均回落原厂）
  4) Export RAM Logs to SD Card         一键导出脱敏运行日志（含 certprep.log）至 P0916_WCP_LOGS/
  5) Clear Wireless Pairing Data        清除无线配对与优先记录（插卡时自动先备份至 SD 卡）
- 免拆应急禁用：在任意 FAT32 格式 SD 卡或 U 盘根目录放置空文件 p0916_wcp_disable 后重启，
  包装入口将立即旁路全部扩展并放行原厂程序；进入 SWDL 刷机模式时亦会自动旁路。
- 完整还原原厂程序与清理自有文件（RESTORE）：
  将 SD 卡 mod/wcp_p0916/ACTION.txt 改为 RESTORE 并运行 M.I.B. -> Run Custom Script：
  安装器会按 SHA-1 逐字节还原三份原厂业务程序并移除 /mnt/app/p0916_wcp、/mnt/ota/p0916_wcp
  与独立 GEM 菜单项（MMI 连接管理器先前记住的无线设备条目可能保留，重装可直接复用）。
- 应急 RAM 诊断导出（DUMP）：
  在 SD 卡根目录放置空文件 P0916_WCP_DUMP.TXT 或将 ACTION.txt 设为 DUMP，运行自定义脚本
  即可在 P0916_DIAG/wcp-ram-dump-XX.txt 生成脱敏快照。

--------------------------------------------------------------------------------
五、已知低危事项与技术支持
--------------------------------------------------------------------------------
- 已知低危项：部分第三方音乐 App（如网易云音乐）在部分曲目分包下偶发仪表总时长归零，Apple Music
  等标准曲目显示正常；无线运行中插入原厂有线 CarPlay 数据线会自动无复位让位，拔线冷却后自动恢复。
- 完整手册与 FAQ：https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki
- 问题反馈（请附 GEM 导出的 P0916_WCP_LOGS/ 脱敏日志，切勿上传原厂私有备份）：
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

3. TARGET FIRMWARE & PREREQUISITES:
   - Strictly locked via CachedTrain.txt allowlist and OEM ELF SHA-1 hashes to CN Audi
     classic Harman MHI2 (NVIDIA Tegra, QNX 6.5 ARM32):
     * Primary real-vehicle-verified target: MHI2_CN_AU37x_P0916 (MU0916);
     * Sibling allowlisted target: MHI2_CN_AU37x_P1003 (MU0916) — offline byte-for-byte
       comparison confirmed its 5 core OEM binaries and factory dependencies match P0916
       100% byte-for-byte. Not yet real-vehicle tested by the author; all three OEM ELF
       SHA-1 locks remain strictly enforced (create a full M.I.B. backup first; feedback
       from P1003 owners is welcome).
   - Maintainer scope: only CN P0916 (and byte-identical sibling P1003) is maintained;
     other classic Tegra MHI2 trains have no ETA (community Forks/PRs are welcome).
     MHI2Q_*, MHIG_*, MST2_*, and MH2P_* are NOT supported.
   - Prerequisites: (a) Factory onboard Wi-Fi AP (uap0) working, (b) OEM wired USB
     CarPlay activated and working, (c) M.I.B. installed with a stock backup,
     (d) iPhone already paired via OEM Classic Bluetooth, (e) optional but recommended:
     chefranov/mhi2-au37x-carplay v1.1.15 ~ v1.1.17 for full Virtual Cockpit integration
     (note: chefranov v1.2.x+ includes experimental built-in wireless CarPlay and is
     untested for coexistence; stay on v1.1.15 ~ v1.1.17 when pairing with this project
     and do not enable both wireless CarPlay implementations together — choose one).

4. VERIFY ARCHIVE & INSTALL VIA M.I.B. (4 ACTIONS):
   - Verify SHA256SUMS.txt before copying:
       Windows PowerShell: Get-FileHash -Algorithm SHA256 <file>
       macOS / Linux:      sha256sum -c SHA256SUMS.txt
   - Copy mod/custom.sh and mod/wcp_p0916/ to the root of a FAT32 SD card (back up
     any pre-existing mod/custom.sh first). Keep ACTION.txt as CHECK initially.
   - Run M.I.B. -> Run Custom Script in SD1 and verify "P0916 CHECK: PASS"
     (install logs are saved in P0916_DIAG/wcp-installer-XX.log).
   - Change the first line of mod/wcp_p0916/ACTION.txt from CHECK to INSTALL and run
     M.I.B. -> Run Custom Script again. The installer backs up stock binaries to
     P0916_WCP_BACKUP/stock/, verifies stock SHA-1 hashes, patches locally via
     wcp_patch (zero OEM binaries shipped), installs wrappers and the GEM menu, and
     restores read-only mounts. Verify "P0916 INSTALL: PASS".
   - Eject the SD card and reboot the MMI. Ensure onboard Wi-Fi AP is enabled; bonded
     iPhones connect automatically after cold boot without the SD card.

5. CARDLESS GEM MENU, FAIL-SAFE BYPASS & OEM RESTORE:
   - Open =>P0916_WCP<= in the Green Engineering Menu (works with SD card removed):
     Status / Enable / Disable (reverts all three services to stock .orig on reboot) /
     Export RAM Logs (includes certprep.log) / Clear Pairing (auto-backs up to SD).
   - Fail-safe bypass: place an empty file named p0916_wcp_disable on the root of any
     FAT32 SD/USB drive and reboot (SWDL boot mode also bypasses automatically).
   - Full stock restore: set mod/wcp_p0916/ACTION.txt to RESTORE and run M.I.B. ->
     Run Custom Script. All three OEM binaries are restored by SHA-1 in reverse order
     and owned directories plus y_p0916_wcp.esd are removed (remembered Wi-Fi entries
     in MMI Connection Manager may persist and are cleanly reused on reinstall).
   - Emergency RAM dump: place P0916_WCP_DUMP.TXT on SD root or set ACTION.txt=DUMP.

6. KNOWN LOW-SEVERITY NOTES & LINKS:
   - Some third-party music apps (e.g. NetEase Cloud Music) may occasionally report
     zeroed total track duration on the cluster, while standard Apple Music tracks
     display normally. Plugging in wired USB CarPlay yields wireless cleanly and
     resumes wireless after unplugging.
   - Wiki Guides: https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki
   - Issues (attach sanitized logs from P0916_WCP_LOGS/, never private OEM backups):
     https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues
