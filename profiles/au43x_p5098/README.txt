================================================================================
Audi MHI2 EU/RoW AU43x P5098 (MU1339) Wireless CarPlay - au43x-p5098-test1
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
- This is a targeted field-test build (au43x-p5098-test1), strictly locked to
  EU/RoW Audi classic Harman MHI2 (TT 8S MQB, Virtual Cockpit main display;
  HW 50 and HW 70 share byte-identical OEM binaries):
  * CachedTrain.txt allowlist:
      MHI2_ER_AU43x_P5098
    (MU1339 / DEV_MMX2_AU_ER_G24_262PROD)
  * Exact OEM ELF SHA-1 locks (any mismatch is refused automatically):
      - btstack               : cb8173741b95287f57a271e74615a0cdd181234b
      - smartphone_integrator : b0b1f05521ab8aa804e4b7dbd221293d43c8af33
      - connectionmanager     : 2f6eec7b48e1c2f7dcc84cedeac1d07668e57442
- NOT for P3634, K3663, P0916, P1003, K0730, K1006_2, P5089, K3346, or any
  other firmware train. NOT for MHI2Q_*, MHIG_*, MST2_*, or MH2P_*.

--------------------------------------------------------------------------------
4. INCLUDED CAPABILITIES & RECENT FIXES (ALIGNED WITH v1.1.0)
--------------------------------------------------------------------------------
- Wireless audio /info capability fix for iOS 15 / iOS 16+ (8 curated
  audioFormats + aligned audioLatencies covering media, navigation, Siri,
  and voice calls).
- SIM / 4G online coexistence: redirects connectionmanager PF config loading
  to /tmp/pf.*.conf with pre-generated wireless CarPlay allow rules across
  pf.conf, pf.ecm0.conf, pf.mlan0.conf, and pf.ppp0.conf.
- Auto-channel (Channel=0) self-heal and live channel refresh, plus QNX
  symlink-safe directory handling (ensure_dir).
- btstack stability improvements (EVM task priority fix and bounded early
  pre-auth RFCOMM disconnect retry).
- GEM green menu page (=>MHI2_WCP<=) with Status, Enable, Disable, Export RAM
  Logs, and Clear Wireless Pairing Data.
- Audi TT (8S) display note: MMI renders directly inside the Virtual Cockpit
  (NVSS_VIDEO_OUTPUT_DEVICE=0); CarPlay runs directly on the Virtual Cockpit
  main display without needing an external center screen.

--------------------------------------------------------------------------------
5. PREREQUISITES & IMPORTANT NOTES
--------------------------------------------------------------------------------
1) Factory onboard Wi-Fi AP (uap0) present and MMI Wi-Fi hotspot working.
2) OEM wired USB Apple CarPlay activated and working (requires factory MFi
   USB port hardware and 00060800 FEC).
3) M.I.B. (More Incredible Bash) installed with a full stock backup completed.
4) Recommended Bluetooth pairing method: pair your iPhone via iPhone
   "Settings -> Bluetooth" (delete any stale pairing on the MMI first if
   needed) rather than directly from "Settings -> General -> CarPlay", so
   native Bluetooth HFP/contacts/notifications stay intact alongside Wireless
   CarPlay.
5) Unplug any external wireless CarPlay dongle (e.g. Carlinkit) before testing.
6) Third-party cluster hook conflict: libcarplay_cluster.so
   (mib2h-cluster-map / altscreen111-gen2) conflicts at a low level with this
   wireless implementation (causes black screen or immediate disconnect).
   Ensure no residual LD_PRELOAD / ALTSCREEN111_* entries remain in
   /etc/eso/production/smartphone_integrator.json before testing.

--------------------------------------------------------------------------------
6. ARCHIVE CONTENTS & INTEGRITY CHECK (28 FILES TOTAL, ZERO OEM BINARIES)
--------------------------------------------------------------------------------
- README.txt                     This targeted test guide (English & Chinese)
- LICENSE                        Full GNU General Public License v3.0
- THIRD_PARTY_NOTICES.txt        Third-party codec (FAAD2 / libopus) & trademark notices
- SHA256SUMS.txt                 SHA-256 manifest for the other 27 files
- mod/custom.sh                  Standalone M.I.B. Run Custom Script entrypoint
- mod/mhi2_wcp/                  On-unit patch installer (ACTION.txt defaults to CHECK)

Verify SHA256SUMS.txt (or the release ZIP .sha256 file) before copying:
- Windows PowerShell: Get-FileHash -Algorithm SHA256 <file>
- macOS / Linux:      sha256sum -c SHA256SUMS.txt

--------------------------------------------------------------------------------
7. CLOSED-LOOP FIELD TEST FLOW (CHECK -> INSTALL -> LOGS -> RESTORE)
--------------------------------------------------------------------------------
1) Prepare a FAT32 M.I.B. SD card (keep existing apps/sbin/sha1sum on the card):
   - Back up any pre-existing mod/custom.sh on your SD card first.
   - Copy mod/custom.sh and mod/mhi2_wcp/ from this archive into the top-level
     mod/ directory on the SD card.
   - Keep mod/mhi2_wcp/ACTION.txt at its default CHECK (strictly read-only;
     does not write to MMI Flash).

2) Run read-only pre-flight check (CHECK) first and share the log:
   - Insert the SD card into SD1 and run:
       M.I.B. -> Advanced Settings -> Run Custom Script
   - Confirm the screen prints:
       Matched profile : au43x_p5098 (... train=MHI2_ER_AU43x_P5098)
       MHI2 WCP CHECK: PASS
   - The check log is saved to MHI2_WCP_DIAG/wcp-installer-01.log on the SD card.
   - Please share MHI2_WCP_DIAG/wcp-installer-01.log before switching to INSTALL
     to confirm train, OEM SHA-1s, Wi-Fi persistence, and free Flash space.
     If CHECK fails, stop immediately and share that log.

3) Switch ACTION.txt to INSTALL and install on-unit:
   - Edit the first line of mod/mhi2_wcp/ACTION.txt from CHECK to INSTALL
     using a plain-text editor (pure LF line endings).
   - Run M.I.B. -> Advanced Settings -> Run Custom Script again.
   - The installer backs up the 3 OEM binaries to MHI2_WCP_BACKUP/stock/ on the
     SD card, verifies OEM SHA-1s, patches on-unit with wcp_patch, installs
     wrappers and the GEM page under /mnt/app/mhi2_wcp/, and remounts /mnt/app
     read-only.
   - Confirm the screen prints "MHI2 WCP INSTALL: PASS".

4) Remove the SD card, reboot MMI, test, and export sanitized logs:
   - Remove the SD card, perform a 3-button MMI reboot, and confirm the MMI
     Wi-Fi hotspot is enabled.
   - Test Virtual Cockpit Wireless CarPlay, audio (music/maps/Siri/calls), MMI
     rotary/buttons, cardless cold-boot auto-connect, disconnect/reconnect, and
     wired USB CarPlay switching.
   - Re-insert the SD card and export sanitized logs from GEM:
       =>MHI2_WCP<= -> Export RAM Logs to SD Card
     (Alternatively, place an empty MHI2_WCP_DUMP.TXT at the SD card root or
     set ACTION.txt to DUMP and run Run Custom Script.)

5) Emergency bypass & full stock restore (RESTORE):
   - Cardless GEM menu =>MHI2_WCP<= options:
       1) Show Wireless CarPlay Status
       2) Enable Wireless CarPlay
       3) Disable Wireless CarPlay
       4) Export RAM Logs to SD Card
       5) Clear Wireless Pairing Data
   - Emergency bypass without disassembly: place an empty file named
     mhi2_wcp_disable in the root of any FAT32 SD card or USB drive and reboot
     to bypass all extensions immediately (SWDL mode also bypasses automatically).
   - Full OEM restore (RESTORE): set mod/mhi2_wcp/ACTION.txt to RESTORE and run
     Run Custom Script to restore all 3 OEM binaries byte-for-byte with SHA-1
     verification and clean up /mnt/app/mhi2_wcp, /mnt/ota/mhi2_wcp, and
     y_mhi2_wcp.esd.

6) Log privacy reminder:
   - Please attach sanitized MHI2_WCP_DIAG/wcp-installer-*.log and
     MHI2_WCP_LOGS/ when reporting results.
   - NEVER upload MHI2_WCP_BACKUP/ (OEM binaries) or MHI2_WCP_PAIR/ (private
     pairing files).

================================================================================
简体中文说明（Audi MHI2 欧版/RoW AU43x P5098 / MU1339，TT 8S 虚拟座舱）
================================================================================

1. 免费开源（GNU GPLv3）与免责声明：
   - 本项目遵循 GNU GPLv3 完全免费开源，作者（emotional-lau）从未授权任何个人
     或商家收费售卖刷机包或代刷服务。
   - 刷写车机存在固有风险，作者不承担任何直接或间接损失，操作前请务必先通过
     M.I.B. 完成完整原厂备份。

2. 严格固件锁（HW 50 与 HW 70 原厂核心程序逐字节一致）：
   - 放行 Train：MHI2_ER_AU43x_P5098（MU1339 / DEV_MMX2_AU_ER_G24_262PROD）
   - 三份原厂 ELF 严格 SHA-1 门禁（不匹配自动拒装）：
     * btstack               : cb8173741b95287f57a271e74615a0cdd181234b
     * smartphone_integrator : b0b1f05521ab8aa804e4b7dbd221293d43c8af33
     * connectionmanager     : 2f6eec7b48e1c2f7dcc84cedeac1d07668e57442
   - TT 8S 虚拟座舱说明：MMI 全量运行于虚拟座舱主屏（NVSS_VIDEO_OUTPUT_DEVICE=0），
     无线 CarPlay 直接渲染在虚拟座舱主屏，不依赖独立中控屏。
   - 本测试包已整合 v1.1.0 全部核心修复（iOS 15/16+ 音频修复、SIM/4G 防火墙共存、
     Channel=0 自动信道自愈、QNX 符号链接目录防护、btstack 稳定性与早断重试）。

3. 实车测试流程（默认 ACTION.txt = CHECK，纯只读）：
   - 将 mod/custom.sh 与 mod/mhi2_wcp/ 复制到 FAT32 M.I.B. SD 卡的 mod/ 目录，
     保持默认 ACTION.txt = CHECK，插入 SD1 运行：
       M.I.B. -> Advanced Settings -> Run Custom Script
   - 确认输出 "MHI2 WCP CHECK: PASS" 后，先回传 MHI2_WCP_DIAG/wcp-installer-01.log；
   - 确认无误后再将 ACTION.txt 改为 INSTALL（纯 LF 换行）执行现场安装，拔卡重启
     实测，并通过绿菜单 =>MHI2_WCP<= -> Export RAM Logs to SD Card 导出脱敏日志；
   - 应急旁路：任意 FAT32 SD/U 盘根目录放空文件 mhi2_wcp_disable 后重启；
   - 完整还原：将 ACTION.txt 改为 RESTORE 并运行 Run Custom Script。
   - 切勿公开上传 MHI2_WCP_BACKUP/ 或 MHI2_WCP_PAIR/。
