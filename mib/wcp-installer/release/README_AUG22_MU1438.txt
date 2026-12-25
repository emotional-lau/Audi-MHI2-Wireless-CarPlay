================================================================================
Audi MHI2 EU AUG22 K3344 / K3346 (MU1438) Native Wireless CarPlay - aug22-mu1438-test1
================================================================================

[English Instructions First | 简体中文说明在后]

--------------------------------------------------------------------------------
1. FREE & OPEN SOURCE (GNU GPLv3) / DO NOT PAY FOR THIS
--------------------------------------------------------------------------------
- This project and all build/install/test packages are 100% Free & Open Source
  Software under GNU GPLv3 (see LICENSE).
- The author (emotional-lau) has NEVER authorized any individual or vendor to
  sell flashing packages, SD card packs, or paid installation services. Do not
  pay anyone for this software.
- Official repository:
  https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay
- Any redistribution must strictly comply with GNU GPLv3 (preserve copyright
  and license notices, and provide the full corresponding source code).

--------------------------------------------------------------------------------
2. DISCLAIMER & ASSUMPTION OF RISK
--------------------------------------------------------------------------------
- This targeted field-test package is provided "AS IS" without warranty of any
  kind, express or implied.
- Modifying, patching, installing, or uninstalling software on a vehicle head
  unit carries inherent risk (including system malfunction, feature loss, data
  loss, or head-unit damage). The author assumes zero liability for any direct
  or indirect damage or loss.
- By proceeding, you acknowledge and agree that you assume all risk.
- Always create a full M.I.B. OEM backup before installing!

--------------------------------------------------------------------------------
3. STRICT FIRMWARE LOCK & TEST SCOPE
--------------------------------------------------------------------------------
- This is a targeted field-test build (aug22-mu1438-test1), strictly locked to
  EU Audi classic Harman MHI2 (A4/A5/Q5/Q7 B9; HW 50 and HW 70 share
  byte-identical stock binaries, and stock K3344 & K3346 share 100%
  byte-identical MMX2 images):
  * CachedTrain.txt allowlist:
      MHI2_ER_AUG22_K3346
      MHI2_ER_AUG22_K3344
    (MU1438 / CLU6_MMX2_AU_ER_G22_314PROD)
  * Exact OEM ELF SHA-1 locks (any mismatch is refused automatically):
      - btstack               : 19fb88cad03a1f6e94019fd749ecf79044ce47e8
      - smartphone_integrator : f83670221327adcb1a2df6b54bb237fa0864691b
      - connectionmanager     : 938774fa1884a505026fa741698a424f8e4204ef
- NOT for P0916, P1003, K0730, K1006, K3663, P5089, or any other firmware train.
  NOT for MHI2Q_*, MHIG_*, MST2_*, or MH2P_*.
- Internal naming note: To keep the upstream runtime and installer unified
  without forking, internal paths, GEM menu names, and screen log prefixes
  (mod/wcp_p0916/, /mnt/app/p0916_wcp/, =>P0916_WCP<=, P0916_DIAG/,
  P0916_WCP_LOGS/, P0916_WCP_BACKUP/stock/, p0916_wcp_disable, and
  "P0916 CHECK: PASS" / "P0916 INSTALL: PASS") remain unchanged, while the
  Train lock and all three OEM SHA-1 locks are strictly pinned to AUG22 MU1438.
  Seeing those prefixes on screen is expected.

--------------------------------------------------------------------------------
4. PREREQUISITES & RECOMMENDED INITIAL TEST ISOLATION (DISCUSSION #8)
--------------------------------------------------------------------------------
Prerequisites:
1) Factory onboard Wi-Fi AP (uap0) present and MMI Wi-Fi hotspot enabled
   (if cold boot initially observes bss=stopped, enabling the Wi-Fi hotspot
   once in MMI triggers automatic recovery within ~10 seconds);
2) OEM wired USB Apple CarPlay activated and working;
3) M.I.B. (More Incredible Bash) installed with a full stock backup completed;
4) iPhone already paired via OEM Classic Bluetooth (HFP / A2DP).

Recommended initial test isolation & VC mod coexistence:
1) First unplug any Carlinkit or external wireless CarPlay dongle so it does
   not compete for USB or Bluetooth.
2) Note on existing Virtual Cockpit CarPlay mods (top11r/mhi2-aug22-carplay
   or ProManiFest2122/mhi2-k3346-carplay-vc):
   - smartphone_integrator automatically prepends libp0916_wcp_hook.so ahead
     of any existing LD_PRELOAD entries in smartphone_integrator.json without
     overwriting them, and wireless type=111 alt-screen frames are relayed
     into the stock loopback stream.
   - For the cleanest initial baseline check, verify core center-screen
     Wireless CarPlay first (display, 48 kHz AAC-LC media + 16 kHz Opus
     navigation/Siri/voice audio, MMI rotary/button control, cardless cold-boot
     auto-connect, disconnect/reconnect, and wired USB switch).
   - If any startup or preload conflict appears with an existing VC mod,
     temporarily disable the VC mod to isolate the center-screen baseline,
     then re-enable it to test full coexistence (VC map/RGI/cover art/touchpad)
     and share logs.

--------------------------------------------------------------------------------
5. ARCHIVE CONTENTS & INTEGRITY CHECK (28 FILES TOTAL, ZERO OEM BINARIES)
--------------------------------------------------------------------------------
- README.txt                     This targeted test guide (English & Chinese)
- LICENSE                        Full GNU General Public License v3.0
- THIRD_PARTY_NOTICES.txt        Third-party codec (FAAD2 / libopus) & trademark notices
- SHA256SUMS.txt                 SHA-256 manifest for the other 27 files
- mod/custom.sh                  Standalone M.I.B. Run Custom Script entrypoint
- mod/wcp_p0916/                 On-unit patch installer (ACTION.txt defaults to CHECK)

Verify SHA256SUMS.txt (or the release ZIP .sha256 file) before copying:
- Windows PowerShell: Get-FileHash -Algorithm SHA256 <file>
- macOS / Linux:      sha256sum -c SHA256SUMS.txt

--------------------------------------------------------------------------------
6. CLOSED-LOOP FIELD TEST FLOW (CHECK -> INSTALL -> LOGS -> RESTORE)
--------------------------------------------------------------------------------
1) Prepare a FAT32 M.I.B. SD card (keep existing apps/sbin/sha1sum on the card):
   - Back up any pre-existing mod/custom.sh on your SD card first.
   - Copy mod/custom.sh and mod/wcp_p0916/ from this archive into the top-level
     mod/ directory on the SD card.
   - Keep mod/wcp_p0916/ACTION.txt at its default CHECK (strictly read-only;
     does not write to MMI Flash).

2) Run read-only pre-flight check (CHECK):
   - Insert the SD card into SD1 and run:
       M.I.B. -> Advanced Settings -> Run Custom Script
   - Confirm the screen prints:
       Firmware train lock : PASS (MHI2_ER_AUG22_K3346 ...)
       or
       Firmware train lock : PASS (MHI2_ER_AUG22_K3344 ...)
       P0916 CHECK: PASS
   - The check log is saved to P0916_DIAG/wcp-installer-01.log on the SD card.
   - If CHECK fails, stop immediately and share P0916_DIAG/wcp-installer-01.log.

3) Switch ACTION.txt to INSTALL and install on-unit:
   - Edit the first line of mod/wcp_p0916/ACTION.txt from CHECK to INSTALL
     using a plain-text editor (pure LF line endings).
   - Run M.I.B. -> Advanced Settings -> Run Custom Script again.
   - The installer backs up the 3 stock binaries to P0916_WCP_BACKUP/stock/,
     verifies OEM SHA-1 hashes, patches locally on the unit via wcp_patch,
     installs thin wrappers and the GEM menu under /mnt/app/p0916_wcp/, and
     remounts /mnt/app read-only.
   - Confirm the screen prints "P0916 INSTALL: PASS".

4) Eject SD card, reboot MMI, test, and export sanitized logs:
   - Eject the SD card and reboot the MMI via the three-button reset combo.
   - Test center-screen Wireless CarPlay, audio, MMI knob/buttons, cold-boot
     auto-connect, disconnect/reconnect, wired USB switch, and VC coexistence.
   - Re-insert the SD card and run GEM:
       =>P0916_WCP<= -> Export RAM Logs to SD Card
     (If the GEM entry is not visible, place an empty P0916_WCP_DUMP.TXT file
     on the SD root or set ACTION.txt to DUMP and run Run Custom Script.)

5) Fail-safe bypass & clean stock restore (RESTORE):
   - Cardless GEM menu =>P0916_WCP<= items:
     1) Show Wireless CarPlay Status     Status, daemon, /ramdisk & pairing info
     2) Enable Wireless CarPlay          Enable wireless auto-start (reboot)
     3) Disable Wireless CarPlay         Disable & fall back to stock wired (reboot)
     4) Export RAM Logs to SD Card       Export sanitized logs to P0916_WCP_LOGS/
     5) Clear Wireless Pairing Data      Clear pairing data (auto-backs up on SD)
   - Emergency fail-safe bypass: Place an empty file named p0916_wcp_disable on
     the root of any FAT32 SD card or USB drive and reboot to bypass all
     extensions immediately (SWDL mode also bypasses automatically).
   - Full stock restore (RESTORE): Change mod/wcp_p0916/ACTION.txt to RESTORE
     and run M.I.B. -> Run Custom Script. The installer restores all three OEM
     binaries with SHA-1 verification and removes /mnt/app/p0916_wcp,
     /mnt/ota/p0916_wcp, and y_p0916_wcp.esd.

--------------------------------------------------------------------------------
7. FEEDBACK (DISCUSSION #8 OR NEW ISSUE)
--------------------------------------------------------------------------------
- Attach sanitized P0916_DIAG/wcp-installer-*.log and P0916_WCP_LOGS/ in:
  https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions/8
  or open a new Issue on the repository.
- Never upload P0916_WCP_BACKUP/ OEM backups or P0916_WCP_PAIR/ pairing files.

================================================================================
简体中文说明
================================================================================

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
   - 对车机系统进行任何修改、刷写、安装或卸载操作均存在固有风险（包括但不限于系统异常、
     功能失效、数据丢失或主机故障）。作者不对任何直接或间接风险与损失承担责任。
   - 一旦继续操作，即视为您已知晓并同意自行承担全部风险。
   - 安装前请务必通过 M.I.B. 对车机进行完整原厂备份！

3. 严格固件锁与首测范围：
   - 本包为定向实车测试包（aug22-mu1438-test1），仅适配欧版奥迪经典 Harman MHI2
     （A4/A5/Q5/Q7 B9；HW 50 与 HW 70 原厂核心程序逐字节一致，且 K3344 与 K3346 原厂
     MMX2 镜像 100% 逐字节一致）：
     * CachedTrain.txt 放行列表：
         MHI2_ER_AUG22_K3346
         MHI2_ER_AUG22_K3344
       （MU1438 / CLU6_MMX2_AU_ER_G22_314PROD）
     * 三份原厂程序严格 SHA-1 门禁（不匹配将自动拒绝安装）：
       - btstack               : 19fb88cad03a1f6e94019fd749ecf79044ce47e8
       - smartphone_integrator : f83670221327adcb1a2df6b54bb237fa0864691b
       - connectionmanager     : 938774fa1884a505026fa741698a424f8e4204ef
   - 不适用于 P0916、P1003、K0730、K1006、K3663、P5089 或其他任何固件；
     不适用于 MHI2Q_*、MHIG_*、MST2_*、MH2P_*。
   - 内部目录与提示命名说明：为与上游运行时和安装框架保持零分叉，包内与车机侧目录、
     绿菜单项及屏幕日志前缀沿用既有命名（mod/wcp_p0916/、/mnt/app/p0916_wcp/、
     =>P0916_WCP<=、P0916_DIAG/、P0916_WCP_LOGS/、P0916_WCP_BACKUP/stock/、
     p0916_wcp_disable，以及屏幕上的 "P0916 CHECK: PASS" / "P0916 INSTALL: PASS"），
     底层 Train 锁与三份原厂程序 SHA-1 均已严格锁定为 AUG22 MU1438，看到上述前缀属正常现象。

4. 前置条件、首测隔离与仪表补丁共存说明（Discussion #8）：
   - 前置条件：具备原厂 Wi-Fi 热点（uap0）且 MMI 已开启热点（若冷启初见 bss=stopped，
     在 MMI 手动开启一次热点后约 10 秒内自动恢复）；原厂有线 USB CarPlay 正常；
     已装 M.I.B. 并完成原厂全量备份；iPhone 已配对原厂经典蓝牙（HFP / A2DP）。
   - 首测隔离与 VC 补丁共存指引：
     ① 请先拔除 Carlinkit 等外置无线盒子，避免抢占 USB 或蓝牙链路；
     ② 关于已装仪表补丁（top11r/mhi2-aug22-carplay 或 ProManiFest2122/mhi2-k3346-carplay-vc）：
        smartphone_integrator 会自动将 libp0916_wcp_hook.so 冒号前置在 smartphone_integrator.json
        既有 LD_PRELOAD 之前（不覆盖原条目），无线 type=111 副屏流会中继至原厂回环链路；
        建议先核验中控主屏原生无线 CarPlay（显示、48 kHz AAC-LC 媒体 + 16 kHz Opus 导航/Siri/通话、
        MMI 旋钮按键、拔卡冷启自动连接、断连重连及有线切换）；若首测遇到启动或预载冲突，
        可先临时关闭仪表补丁单变量隔离主屏基线，稳定后再恢复仪表链路实测完整共存并回传日志。

5. 闭环实车测试流程（CHECK -> INSTALL -> 导日志 -> RESTORE）：
   - 校验 SHA256SUMS.txt（共 28 个文件，零原厂二进制）后，将 mod/custom.sh 与
     mod/wcp_p0916/ 复制到 FAT32 M.I.B. SD 卡（保留 apps/sbin/sha1sum，先备份原有 custom.sh）。
   - 保持默认 ACTION.txt=CHECK（纯只读），插入 SD1 运行 M.I.B. -> Advanced Settings ->
     Run Custom Script，确认输出 Firmware train lock : PASS (MHI2_ER_AUG22_K3346 ...) 或
     (MHI2_ER_AUG22_K3344 ...) 以及 P0916 CHECK: PASS（失败请立即停止并回传
     P0916_DIAG/wcp-installer-01.log）。
   - 将 ACTION.txt 首行改为 INSTALL（纯 LF）后再次运行 Run Custom Script，确认输出
     "P0916 INSTALL: PASS"；拔卡重启车机完成体验后插卡进绿菜单 =>P0916_WCP<= ->
     Export RAM Logs to SD Card（或 ACTION.txt=DUMP / 卡根目录放空文件 P0916_WCP_DUMP.TXT）。
   - 应急旁路：任意 FAT32 SD/U 盘根目录放空文件 p0916_wcp_disable 重启即旁路全部扩展
     （SWDL 模式亦自动旁路）；完整还原：ACTION.txt 改为 RESTORE 并运行 Run Custom Script，
     按 SHA-1 逐字节还原三份原厂程序并清理自有目录与 y_p0916_wcp.esd。

6. 反馈要求（Discussion #8 或新建 Issue）：
   - 请在 https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions/8 或新建 Issue
     附上脱敏后的 P0916_DIAG/wcp-installer-*.log 与 P0916_WCP_LOGS/；
   - 切勿上传 P0916_WCP_BACKUP/ 原厂备份或 P0916_WCP_PAIR/ 配对隐私文件。
