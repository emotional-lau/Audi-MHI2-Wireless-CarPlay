================================================================================
Audi MHI2 CN AUG22 K0730 (052PROD) Native Wireless CarPlay - k0730-052prod-test2
================================================================================

[简体中文说明在前 | English Instructions Follow Below]

--------------------------------------------------------------------------------
重要声明 / 免费开源防坑提示（务必先读）
--------------------------------------------------------------------------------
1. 免费开源（GNU GPLv3）—— 请勿花钱购买：
   - 本项目及所有构建/安装/测试文件均遵循 GNU GPLv3（见 LICENSE）免费开源。
   - 作者（emotional-lau）从未授权任何个人或商家收费售卖刷机包、SD 卡包或代刷服务。
   - 官方仓库：https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay
   - 任何二次分发必须严格遵守 GNU GPLv3（保留版权与许可证声明，并提供对应完整源码）。

2. 免责与自担风险声明：
   - 本定向测试包按“原样（AS IS）”提供，不提供任何明示或暗示的担保。
   - 对车机系统进行任何修改、刷写、安装或卸载操作均存在固有风险（包括但不限于系统异常、功能失效、
     数据丢失或主机故障）。作者不对任何直接或间接风险与损失承担责任。
   - 一旦继续操作，即视为您已知晓并同意自行承担全部风险。
   - 安装前请务必通过 M.I.B. 对车机进行完整原厂备份！

3. 严格固件锁与首版测试范围：
   - 本包为定向实车测试包（k0730-052prod-test2），仅适配国行奥迪经典 Harman MHI2：
     * CachedTrain.txt 唯一放行：MHI2_CN_AUG22_K0730（MU0729 / CLU7_MMX2_AU_CN_G22_052PROD）；
     * 三份原厂程序严格 SHA-1 门禁（不匹配将自动拒绝安装）：
       - btstack               : 836a0e7c137e17d624a2a60fbff1ebb384c01b19
       - smartphone_integrator : c4ac9fcf5d04bae5ef5251035150ee7a565f70c1
       - connectionmanager     : f981f14a4f6da84616c74cacc0bd7c8a759ad89a
   - 不适用于 P0916、P1003、K0730 053PROD 或其他任何固件；不适用于 MHI2Q_*、MHIG_*、MST2_*、MH2P_*。
   - 首版测试聚焦核心功能：中控主屏原生无线 CarPlay、全路音频（48 kHz AAC-LC 媒体 + 16 kHz Opus
     导航/Siri/通话语音）、MMI 旋钮与按键控制、拔卡冷启自动连接、以及无痕原厂还原（RESTORE）。
     Audi Virtual Cockpit（虚拟座舱）仪表扩展待主屏稳定后再行推进。
   - 内部目录与提示命名说明：为与上游运行时和安装框架保持零分叉，包内与车机侧目录、绿菜单项及屏幕
     日志前缀沿用既有命名（mod/wcp_p0916/、/mnt/app/p0916_wcp/、=>P0916_WCP<=、P0916_DIAG/、
     P0916_WCP_LOGS/、P0916_WCP_BACKUP/stock/、p0916_wcp_disable，以及屏幕上的
     "P0916 CHECK: PASS" / "P0916 INSTALL: PASS" 提示），底层 Train 锁与三份原厂程序 SHA-1
     均已严格锁定为 K0730 052PROD，看到上述前缀属正常现象。

--------------------------------------------------------------------------------
一、前置条件
--------------------------------------------------------------------------------
1. 车机具备原厂车载 Wi-Fi 热点硬件（uap0），且 MMI 菜单中车载 Wi-Fi 热点已开启
   （若冷启初期热点尚未拉起并记录 bss=stopped，在 MMI 中手动开启一次 Wi-Fi 热点后约 10 秒内
   会自动恢复并完成初始化）；
2. 原厂有线 USB Apple CarPlay 已开通并可正常使用；
3. 车机已安装 M.I.B.（More Incredible Bash），且已完成完整原厂备份；
4. iPhone 已与车机完成原厂经典蓝牙（HFP / A2DP）配对。

--------------------------------------------------------------------------------
二、压缩包内容与完整性校验（共 28 个文件，零原厂二进制）
--------------------------------------------------------------------------------
- README.txt                     本定向测试说明（中英双语）
- LICENSE                        GNU General Public License v3.0 全文
- THIRD_PARTY_NOTICES.txt        第三方开源编解码器（FAAD2 / libopus）与商标声明
- SHA256SUMS.txt                 包内其余 27 个文件的 SHA-256 校验清单
- mod/custom.sh                  M.I.B. Run Custom Script 独立入口脚本
- mod/wcp_p0916/                 现场补丁安装器（默认 ACTION.txt 为只读 CHECK）

解压后请先核对 SHA256SUMS.txt（或核对下载 ZIP 的 .sha256 文件）：
- Windows PowerShell: Get-FileHash -Algorithm SHA256 <文件路径>
- macOS / Linux:      sha256sum -c SHA256SUMS.txt

--------------------------------------------------------------------------------
三、闭环实车测试流程（CHECK -> INSTALL -> 冷启导日志 -> RESTORE）
--------------------------------------------------------------------------------
1. 准备 FAT32 格式 M.I.B. SD 卡（保留卡上原有的 apps/sbin/sha1sum）：
   - 若您的 SD 卡原本已有 mod/custom.sh，请先自行备份。
   - 将本压缩包内的 mod/custom.sh 与 mod/wcp_p0916/ 复制到 SD 卡第一级 mod/ 目录下。
   - 保持压缩包默认的 mod/wcp_p0916/ACTION.txt（第一行为 CHECK，纯只读不写车机 Flash）。

2. 运行只读环境预检（CHECK）：
   - 插入 SD 卡到车机 SD1 卡槽，进入绿菜单 M.I.B. -> Advanced Settings -> Run Custom Script。
   - 确认屏幕依次输出：
       Firmware train lock : PASS (MHI2_CN_AUG22_K0730 ...)
       P0916 CHECK: PASS
   - 预检日志保存在 SD 卡 P0916_DIAG/wcp-installer-01.log。
   - 若预检失败，请立即停止，切勿强行安装，将 P0916_DIAG/wcp-installer-01.log 发回排查。

3. 修改为 INSTALL 并执行车机端现场安装：
   - 用纯文本编辑器将 SD 卡 mod/wcp_p0916/ACTION.txt 第一行从 CHECK 改为 INSTALL（纯 LF 换行）。
   - 若车机此前已安装过 k0730-052prod-test1，无需先还原卸载，直接用本包覆盖 SD 卡目录并将 ACTION.txt
     设为 INSTALL 原地升级即可（已有原厂备份会自动保留）。
   - 再次进入 M.I.B. -> Advanced Settings -> Run Custom Script 执行安装。
   - 安装器会自动将三份原厂程序备份到 SD 卡 P0916_WCP_BACKUP/stock/，校验原厂 SHA-1 后
     通过内置 wcp_patch 在车机端现场合成目标程序，写入 /mnt/app/p0916_wcp/、部署薄包装入口
     与独立 GEM 菜单页，并自动恢复 /mnt/app 只读挂载。
   - 确认输出 "P0916 INSTALL: PASS"。

4. 拔卡重启、实车功能验证与导出脱敏日志：
   - 安全退出 SD 卡，长按 MMI 组合键重启车机。
   - 观察冷启动自启与中控主屏无线 CarPlay 连接情况，建议依次体验：
     * 中控主屏画面显示与 MMI 旋钮/按键操作；
     * 音乐播放、导航播报、Siri 与蓝牙/CarPlay 语音；
     * 断开再重连（以及可选的有线 USB CarPlay 插拔切换恢复）。
   - 测试完成后插回 SD 卡，进入绿菜单 =>P0916_WCP<= -> Export RAM Logs to SD Card
     （若绿菜单不可见，也可在 SD 卡根目录放置空文件 P0916_WCP_DUMP.TXT 或将 ACTION.txt 设为
     DUMP 后运行 Run Custom Script），将 SD 卡生成的脱敏日志目录 P0916_WCP_LOGS/ 与
     P0916_DIAG/wcp-installer-*.log 一并回传至 Issue #10。

5. 应急旁路与无痕原厂还原（RESTORE）：
   - 拔卡 GEM 控制页 =>P0916_WCP<= 提供：
     1) Show Wireless CarPlay Status       查看开关、服务、Daemon、/ramdisk 占用与配对状态
     2) Enable Wireless CarPlay            启用无线自启（重启生效）
     3) Disable Wireless CarPlay           停用无线并切回纯原厂有线（重启生效）
     4) Export RAM Logs to SD Card         一键导出脱敏运行日志至 P0916_WCP_LOGS/
     5) Clear Wireless Pairing Data        清除无线配对与优先记录（插卡时自动先备份）
   - 免拆应急禁用：在任意 FAT32 格式 SD 卡或 U 盘根目录放置空文件 p0916_wcp_disable 后重启，
     包装入口将立即旁路全部扩展并放行原厂程序；进入 SWDL 刷机模式时亦会自动旁路。
   - 完整还原原厂程序（RESTORE）：
     将 SD 卡 mod/wcp_p0916/ACTION.txt 改为 RESTORE 并运行 M.I.B. -> Run Custom Script，
     安装器会按 SHA-1 逐字节还原三份原厂业务程序并移除 /mnt/app/p0916_wcp、/mnt/ota/p0916_wcp
     与独立 GEM 菜单项 y_p0916_wcp.esd。

--------------------------------------------------------------------------------
四、反馈要求（Issue #10）
--------------------------------------------------------------------------------
- 请在 GitHub Issue #10 附上脱敏后的 P0916_DIAG/wcp-installer-*.log 与 P0916_WCP_LOGS/；
- 切勿上传 P0916_WCP_BACKUP/ 原厂备份或 P0916_WCP_PAIR/ 配对隐私文件。
- 反馈入口：https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues/10

================================================================================
English Guide
================================================================================

1. FREE & OPEN SOURCE (GNU GPLv3) / DO NOT PAY FOR THIS:
   - This project and all test packages are 100% Free & Open Source Software under
     GNU GPLv3 (see LICENSE).
   - The author (emotional-lau) has NEVER authorized any paid bundle, SD card pack,
     or paid flashing service. Do not pay anyone for this software.
   - Official repository: https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay
   - Any redistribution must strictly comply with GNU GPLv3 (preserve notices and
     provide full corresponding source code).

2. DISCLAIMER & ASSUMPTION OF RISK:
   - This targeted field-test package is provided "AS IS" without warranty of any
     kind. Modifying, patching, installing, or uninstalling software on a vehicle
     head unit carries inherent risk. The author assumes zero liability for any
     direct or indirect damage or loss. By proceeding, you assume all risk.
     Always create a full M.I.B. OEM backup beforehand.

3. STRICT FIRMWARE LOCK & TEST SCOPE:
   - Targeted test build (k0730-052prod-test2), strictly locked to CN Audi classic
     Harman MHI2:
     * CachedTrain.txt allowlist: MHI2_CN_AUG22_K0730 (MU0729 / CLU7_MMX2_AU_CN_G22_052PROD)
     * Exact OEM ELF SHA-1 locks (any mismatch is refused automatically):
       - btstack               : 836a0e7c137e17d624a2a60fbff1ebb384c01b19
       - smartphone_integrator : c4ac9fcf5d04bae5ef5251035150ee7a565f70c1
       - connectionmanager     : f981f14a4f6da84616c74cacc0bd7c8a759ad89a
   - NOT for P0916, P1003, K0730 053PROD, or any other train. MHI2Q_*, MHIG_*,
     MST2_*, and MH2P_* are NOT supported.
   - Initial test focus: center-screen Wireless CarPlay, full audio channels
     (48 kHz AAC-LC media + 16 kHz Opus navigation/Siri/voice), MMI rotary/button
     control, cardless cold-boot auto-start, and clean stock RESTORE. Audi Virtual
     Cockpit (VC) cluster extensions are deferred until center-screen stability is
     verified.
   - Internal naming note: To keep the upstream runtime and installer unified,
     internal paths, menu names, and screen prefixes (mod/wcp_p0916/,
     /mnt/app/p0916_wcp/, =>P0916_WCP<=, P0916_DIAG/, P0916_WCP_LOGS/,
     P0916_WCP_BACKUP/stock/, p0916_wcp_disable, and "P0916 CHECK: PASS" /
     "P0916 INSTALL: PASS") remain unchanged, while the Train lock and all three
     OEM SHA-1 locks are strictly pinned to K0730 052PROD. Seeing those prefixes
     on screen is expected.

4. PREREQUISITES:
   - Factory onboard Wi-Fi AP (uap0) present and MMI Wi-Fi hotspot enabled
     (if cold boot initially observes bss=stopped, enabling Wi-Fi hotspot once in
     MMI triggers automatic recovery within ~10 seconds);
   - OEM wired USB Apple CarPlay activated and working;
   - M.I.B. installed with a full stock backup completed;
   - iPhone already paired via OEM Classic Bluetooth (HFP / A2DP).

5. ARCHIVE VERIFICATION & CLOSED-LOOP TEST FLOW (CHECK -> INSTALL -> LOGS -> RESTORE):
   - Verify SHA256SUMS.txt (28 files total, zero OEM binaries) before copying:
       Windows PowerShell: Get-FileHash -Algorithm SHA256 <file>
       macOS / Linux:      sha256sum -c SHA256SUMS.txt
   - Copy mod/custom.sh and mod/wcp_p0916/ to the root of a FAT32 M.I.B. SD card
     (keep apps/sbin/sha1sum and back up any pre-existing mod/custom.sh first).
     Keep ACTION.txt set to CHECK initially.
   - Run M.I.B. -> Advanced Settings -> Run Custom Script in SD1 and verify:
       Firmware train lock : PASS (MHI2_CN_AUG22_K0730 ...)
       P0916 CHECK: PASS
     Stop immediately if CHECK fails and send P0916_DIAG/wcp-installer-01.log.
   - Change the first line of mod/wcp_p0916/ACTION.txt from CHECK to INSTALL
     (pure LF) and run Run Custom Script again. If k0730-052prod-test1 is already
     installed, you can upgrade in-place directly with INSTALL without restoring
     first (existing OEM backups are preserved). The installer backs up the 3 stock
     binaries to P0916_WCP_BACKUP/stock/, verifies stock SHA-1 hashes, patches
     locally via wcp_patch, installs wrappers and the GEM menu, and restores
     /mnt/app read-only. Verify "P0916 INSTALL: PASS".
   - Eject the SD card and reboot the MMI. Verify cold-boot auto-connect, center
     screen display, music/navigation/Siri audio, MMI knob control, disconnect and
     reconnect (plus optional wired USB switch). Re-insert the SD card and run
     GEM =>P0916_WCP<= -> Export RAM Logs to SD Card (or set ACTION.txt=DUMP /
     place P0916_WCP_DUMP.TXT on SD root).
   - Fail-safe & Full Stock Restore:
     * Place an empty file named p0916_wcp_disable on any FAT32 SD/USB root and
       reboot to bypass all extensions immediately (SWDL also bypasses).
     * Set mod/wcp_p0916/ACTION.txt to RESTORE and run Run Custom Script to
       restore all three OEM binaries by SHA-1 and remove owned directories plus
       y_p0916_wcp.esd.

6. FEEDBACK (ISSUE #10):
   - Attach sanitized P0916_DIAG/wcp-installer-*.log and P0916_WCP_LOGS/ to:
     https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues/10
   - Never upload P0916_WCP_BACKUP/ OEM backups or P0916_WCP_PAIR/ pairing files.
