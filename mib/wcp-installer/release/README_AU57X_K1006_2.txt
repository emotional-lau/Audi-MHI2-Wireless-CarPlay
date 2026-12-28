================================================================================
Audi MHI2 CN AU57x K1006_2 (MU1005) Wireless CarPlay - au57x-k1006_2-test3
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
   - 对车机系统进行任何修改、刷写、安装或卸载操作均存在固有风险（包括但不限于系统异常、
     功能失效、数据丢失或主机故障）。作者不对任何直接或间接风险与损失承担责任。
   - 一旦继续操作，即视为您已知晓并同意自行承担全部风险。
   - 安装前请务必通过 M.I.B. 对车机进行完整原厂备份！

3. 严格固件锁与测试范围：
   - 本包为定向实车测试包（au57x-k1006_2-test3），严格锁定国行奥迪经典 Harman MHI2
     （A6/A7 C7.5 等 MLB 平台，HW 50 与 HW 70 原厂核心程序逐字节一致）：
     * CachedTrain.txt 放行列表：
         MHI2_CN_AU57x_K1006_2
       （MU1005 / CLU8P_MMX2_AU_CN_G11_013PROD）
     * 三份原厂程序严格 SHA-1 门禁（不匹配将自动拒绝安装）：
       - btstack               : da45e3f710c5199c4a7c44d1b55533551909456a
       - smartphone_integrator : ff1a3089168b65cc0e631a77eafe68c4f529fbba
       - connectionmanager     : 429342c7c5d96887ed6b648fe2a6ee2c9bead81d
   - 不适用于 P0916、P1003、K0730、K3663、P5089、K3346 或其他任何固件；
     不适用于 MHI2Q_*、MHIG_*、MST2_*、MH2P_*。

--------------------------------------------------------------------------------
test3 更新亮点（相比 test2，纯脚本修复、零二进制改动）
--------------------------------------------------------------------------------
0. 修复 QNX 精简 mkdir -p 对已存在符号链接目录（如 /tmp）返回非零导致的回退问题：
   - 在全部 9 份运行期、安装器、GEM 与 Wrapper 脚本中引入统一 ensure_dir() 防护
     （先判定 [ -d ] 跳过已存在目录/符号链接，优先直调 mkdir，必要时再兜底），
     根治此前车机 /tmp 为符号链接时 mkdir -p 报 File exists 导致 ensure_pf_tmp_all()
     提前退出、connectionmanager.wrapper.sh 回退原厂 .orig 的问题。
   - 纯 Shell 修复，全部二进制载荷与 test2 100% 逐字节一致；支持从 test1 或 test2
     直接覆盖原地升级（自动保留既有配对数据与原厂备份）。

--------------------------------------------------------------------------------
已保留的 test2 核心修复（已获 iOS 16.4.1 / SIM 4G 实车验证）
--------------------------------------------------------------------------------
1. 无线音频 /info 能力表收敛修复（针对 iOS 15 / iOS 16 音频外放问题）：
   - 按无线 CarPlay 规范收敛 /info 中上报的 8 项 audioFormats 并对齐 audioLatencies
     延迟表（去除不兼容格式组合并补齐 compatibility / default / alert 延迟项），
     修复此前在 iOS 15 / iOS 16 上已点亮主屏但全程未发起音频流建连、声音仅走手机
     扬声器外放的问题；同步新增轻量化 INFO_SERVED feat= 与 modesChanged appStates
     只读诊断字段。
2. SIM 卡 / 4G 外网（ecm0 / mlan0 / ppp0）防火墙共存根治：
   - 将 connectionmanager 的 PF 防火墙配置路径重定向至 /tmp/pf.*.conf，并在启动前
     自动预生成 4 份含无线 CarPlay（5000 / 5353 / 媒体端口）放行规则的防火墙配置，
     彻底解决插卡 / 4G 上线约 45 秒后覆盖无线防火墙导致断流或无法建连的问题，同时
     完整保留车机 SIM 卡在线功能。
3. 原厂自动信道（Channel=0）自愈与实时信道刷新：
   - 开机检测到原厂 uaputl.cfg 裸写 Channel=0 且实时热点未正确加载时，自动以单次
     开机熔断执行 20 MHz ACS（Channel=0,1，失败回退信道 6）自愈并记录状态；后台
     守护进程实时刷新当前热点信道。
   - 为避免在 MMI 中手动开关热点后复发原厂自动信道缺陷，仍建议在 GEM 中将车机热点
     设为固定信道（1 / 6 / 11）并冷重启 MMI。
4. GEM 绿菜单防骗声明与诊断增强：
   - GEM 控制页（=>MHI2_WCP<=）与状态页加入免费开源（GNU GPLv3）防骗提示；优化
     Export Logs 控制台行宽，并在 diag.txt 新增当前信道、自愈状态与 /tmp/pf.*.conf
     只读诊断（零隐私泄露）。
5. 支持从 test1 / test2 原地升级：
   - 已安装 au57x-k1006_2-test1 或 test2 的车辆可直接用本包覆盖 SD 卡 mod/custom.sh 与
     mod/mhi2_wcp/，先运行 CHECK 确认通过，再将 ACTION.txt 改为 INSTALL 原地升级
     （自动保留既有配对数据与原厂备份）。

--------------------------------------------------------------------------------
一、前置条件与车型说明
--------------------------------------------------------------------------------
1. 车机具备原厂车载 Wi-Fi 热点硬件（uap0），且 MMI 中可正常开启 Wi-Fi 热点；
2. 原厂有线 USB Apple CarPlay 已开通并可正常使用；
3. 车机已安装 M.I.B.（More Incredible Bash），并已完成完整原厂备份；
4. iPhone 建议优先通过「设置 -> 蓝牙」完成原厂经典蓝牙（HFP / A2DP）配对（如有旧
   记录建议先在车机端删除后再配对），而非直接从 iPhone「CarPlay 车载」入口配对，
   以完整保留原厂蓝牙联系人/通知等开关并同时启用无线 CarPlay；
5. C7.5 翻转屏车型无奥迪虚拟座舱（VC），本包覆盖中控主屏原生无线 CarPlay、全路音频
   （48 kHz AAC-LC 媒体 + 16 kHz Opus 导航/Siri/通话）、MMI 旋钮按键、拔卡冷启自动
   连接及有线无缝切换，不包含仪表副屏地图扩展；首测前请先拔除任何外置无线 CarPlay 盒子；
6. 第三方副屏 Hook 冲突提示：libcarplay_cluster.so（mib2h-cluster-map /
   altscreen111-gen2）与本无线方案存在底层冲突（会导致黑屏或立即断连）。安装或测试
   前请确认已彻底清理 /etc/eso/production/smartphone_integrator.json 中残留的
   LD_PRELOAD 与 ALTSCREEN111_* 环境变量并冷重启 MMI。

--------------------------------------------------------------------------------
二、压缩包内容与完整性校验（共 28 个文件，零原厂二进制）
--------------------------------------------------------------------------------
- README.txt                     本定向测试说明（中英双语）
- LICENSE                        GNU General Public License v3.0 全文
- THIRD_PARTY_NOTICES.txt        第三方开源编解码器（FAAD2 / libopus）与商标声明
- SHA256SUMS.txt                 包内全部其余 27 个文件的 SHA-256 校验清单
- mod/custom.sh                  M.I.B. Run Custom Script 独立入口脚本
- mod/mhi2_wcp/                  现场补丁安装器（默认 ACTION.txt 为只读 CHECK）

解压后请先核对 SHA256SUMS.txt（或核对下载 ZIP 的 .sha256 文件）：
- Windows PowerShell: Get-FileHash -Algorithm SHA256 <文件路径>
- macOS / Linux:      sha256sum -c SHA256SUMS.txt

--------------------------------------------------------------------------------
三、闭环实车测试流程（先 CHECK 回传日志 -> 再 INSTALL -> 导日志 -> RESTORE）
--------------------------------------------------------------------------------
1. 准备 FAT32 格式 M.I.B. SD 卡（保留卡内原有 apps/sbin/sha1sum）：
   - 若卡上原本已有 mod/custom.sh，请先自行备份。
   - 将本压缩包内的 mod/custom.sh 与 mod/mhi2_wcp/ 复制到 SD 卡第一级 mod/ 目录。
   - 请务必保持 mod/mhi2_wcp/ACTION.txt 默认值 CHECK（纯只读，不会向车机 Flash 写盘）。

2. 先运行只读自检（CHECK）并回传日志：
   - 插入 SD 卡到车机 SD1，运行：
       M.I.B. -> Advanced Settings -> Run Custom Script
   - 确认屏幕输出：
       Firmware train lock : PASS (MHI2_CN_AU57x_K1006_2 ...)
       MHI2 WCP CHECK: PASS
   - 自检日志保存在 SD 卡 MHI2_WCP_DIAG/wcp-installer-01.log。
   - 请先将 MHI2_WCP_DIAG/wcp-installer-01.log 回传到 GitHub Discussion 核验实车版本、
     原厂文件 SHA-1、Wi-Fi 持久化库与分区余量；若 CHECK 失败请立即停止并回传该日志。

3. 确认 CHECK 通过后再改 INSTALL 现场安装：
   - 用纯文本编辑器将 mod/mhi2_wcp/ACTION.txt 首行从 CHECK 改为 INSTALL（纯 LF 换行）。
   - 再次运行 M.I.B. -> Advanced Settings -> Run Custom Script。
   - 安装器会自动备份三份原厂程序至 SD 卡 MHI2_WCP_BACKUP/stock/，校验原厂 SHA-1 后
     通过内置 wcp_patch 在车机端现场打补丁，部署薄包装入口与 GEM 控制页至
     /mnt/app/mhi2_wcp/ 并恢复 /mnt/app 只读挂载。
   - 确认屏幕输出 "MHI2 WCP INSTALL: PASS"。

4. 拔卡重启车机、实测并导出脱敏日志：
   - 拔出 SD 卡并长按 MMI 组合键重启车机，确认 MMI Wi-Fi 热点开启。
   - 实测中控无线 CarPlay、全路音频、MMI 旋钮按键、拔卡冷启自动连接、断连重连及
     插拔原厂有线 USB 切换。
   - 插卡进绿菜单导出脱敏运行日志：
       =>MHI2_WCP<= -> Export RAM Logs to SD Card
     （若未看到绿菜单项，可在 SD 卡根目录放空文件 MHI2_WCP_DUMP.TXT 或将 ACTION.txt
     设为 DUMP 后运行 Run Custom Script）。

5. 应急旁路与原厂完整还原（RESTORE）：
   - 拔卡绿菜单 =>MHI2_WCP<= 项：
     1) Show Wireless CarPlay Status       查看开关、服务、Daemon、/ramdisk 与配对状态
     2) Enable Wireless CarPlay            启用无线自启（重启生效）
     3) Disable Wireless CarPlay           停用无线并回落纯原厂有线（重启生效）
     4) Export RAM Logs to SD Card         导出脱敏运行日志至 MHI2_WCP_LOGS/
     5) Clear Wireless Pairing Data        清除无线配对数据（插卡时先自动备份）
   - 免拆应急旁路：任意 FAT32 SD 卡或 U 盘根目录放空文件 mhi2_wcp_disable 后重启，立即
     旁路全部扩展并放行原厂程序（SWDL 模式亦自动旁路）。
   - 完整还原（RESTORE）：将 mod/mhi2_wcp/ACTION.txt 改为 RESTORE 并运行 Run Custom
     Script，按 SHA-1 逐字节还原三份原厂程序并清理 /mnt/app/mhi2_wcp、/mnt/ota/mhi2_wcp
     及 y_mhi2_wcp.esd。

--------------------------------------------------------------------------------
四、日志反馈注意事项
--------------------------------------------------------------------------------
- 反馈请附上脱敏后的 MHI2_WCP_DIAG/wcp-installer-*.log 与 MHI2_WCP_LOGS/；
- 切勿上传 MHI2_WCP_BACKUP/ 原厂备份或 MHI2_WCP_PAIR/ 配对隐私文件。

================================================================================
English Guide
================================================================================

1. FREE & OPEN SOURCE (GNU GPLv3) / DO NOT PAY FOR THIS:
   - 100% Free & Open Source Software under GNU GPLv3 (see LICENSE).
   - The author (emotional-lau) has NEVER authorized any paid bundle or flashing
     service. Official repo:
     https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay

2. DISCLAIMER & ASSUMPTION OF RISK:
   - Provided "AS IS" without warranty. Modifying or patching a head unit carries
     inherent risk. You assume all risk. Always create a full M.I.B. backup first.

3. STRICT FIRMWARE LOCK (au57x-k1006_2-test3):
   - Strictly locked to CN Audi classic Harman MHI2 (A6/A7 C7.5, HW 50 & HW 70):
     * CachedTrain.txt allowlist: MHI2_CN_AU57x_K1006_2 (MU1005)
     * OEM ELF SHA-1 locks:
       - btstack               : da45e3f710c5199c4a7c44d1b55533551909456a
       - smartphone_integrator : ff1a3089168b65cc0e631a77eafe68c4f529fbba
       - connectionmanager     : 429342c7c5d96887ed6b648fe2a6ee2c9bead81d
   - NOT for P0916, P1003, K0730, K3663, P5089, K3346, MHI2Q_*, MHIG_*, MST2_*,
     or MH2P_*.

4. WHAT'S NEW IN test3 (vs test2, pure Shell fix, zero binary changes):
   - QNX symlink mkdir -p fix: introduces a unified POSIX ensure_dir() guard
     across all 9 runtime, installer, GEM, and wrapper scripts (skipping
     existing dirs/symlinks via [ -d ] and preferring plain mkdir over mkdir -p)
     to fix QNX mkdir -p returning non-zero "File exists" on symlinked /tmp
     (which previously aborted ensure_pf_tmp_all() and caused
     connectionmanager.wrapper.sh to fall back to stock .orig).
   - Retains all verified test2 fixes with byte-identical binaries:
     * Wireless audio /info convergence fix (verified on iOS 16.4.1 across
       media 102, navigation 101, and Siri/call 100 streams).
     * SIM / 4G (ecm0 / mlan0 / ppp0) PF firewall coexistence via /tmp/pf.*.conf.
     * Factory bare Channel=0 single-shot boot AP self-heal (Channel=0,1;
       fallback Channel=6) and live wifi_channel refresh. Setting a fixed
       channel (1 / 6 / 11) in GEM and cold-rebooting MMI is still recommended.
     * GEM anti-scam notice (GNU GPLv3), wrapped Core grab console output, and
       3 zero-PII diagnostic lines in diag.txt.
   - In-place upgrade from test1 or test2: overwrite mod/custom.sh and
     mod/mhi2_wcp/ on the SD card, verify CHECK, then set ACTION.txt=INSTALL
     (preserves existing pairing data and stock backups).

5. PREREQUISITES & TEST FLOW (CHECK -> INSTALL -> LOGS -> RESTORE):
   - Prerequisites: factory Wi-Fi AP (uap0), OEM wired CarPlay activated, M.I.B.
     full backup completed, external wireless dongles unplugged. C7.5 flip
     screen does not include Virtual Cockpit cluster extensions.
   - Bluetooth pairing tip: pair via iPhone Settings -> Bluetooth first (remove
     any stale head-unit pairing entry if needed) rather than directly from
     iPhone's CarPlay menu, so native Bluetooth toggles (contacts/notifications)
     remain intact alongside Wireless CarPlay.
   - Third-party cluster hook conflict: libcarplay_cluster.so
     (mib2h-cluster-map / altscreen111-gen2) has a low-level conflict with
     Wireless CarPlay (causes black screen / immediate disconnect). Remove any
     residual LD_PRELOAD and ALTSCREEN111_* entries from
     /etc/eso/production/smartphone_integrator.json and cold-reboot MMI first.
   - Verify SHA256SUMS.txt, then copy mod/custom.sh and mod/mhi2_wcp/ onto a
     FAT32 M.I.B. SD card (keep ACTION.txt at its default CHECK).
   - Run M.I.B. -> Advanced Settings -> Run Custom Script in SD1. Confirm
     "Firmware train lock : PASS (MHI2_CN_AU57x_K1006_2 ...)" and
     "MHI2 WCP CHECK: PASS", and share MHI2_WCP_DIAG/wcp-installer-01.log first.
   - Once CHECK is verified, change ACTION.txt to INSTALL (pure LF) and run
     Run Custom Script again; confirm "MHI2 WCP INSTALL: PASS", eject SD card,
     and reboot MMI.
   - Export sanitized logs via GEM =>MHI2_WCP<= -> Export RAM Logs to SD Card
     (or MHI2_WCP_DUMP.TXT / ACTION.txt=DUMP).
   - Emergency bypass: empty file mhi2_wcp_disable on any FAT32 SD/USB root.
   - Full restore: set ACTION.txt to RESTORE and run Run Custom Script.
   - Never upload MHI2_WCP_BACKUP/ or MHI2_WCP_PAIR/.
