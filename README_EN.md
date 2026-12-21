# Audi MHI2 CN P0916 Native Wireless CarPlay

**English** | [简体中文](README.md)

> [!WARNING]
> **Free & Open Source Notice / Disclaimer & Assumption of Risk**
>
> - **This project is 100% Free & Open Source Software (GPLv3). The author has never authorized any paid firmware pack, SD card bundle, or paid flashing service — Do not pay for this!**
> - This repository and its documentation are provided under **GNU GPLv3** "AS IS", without warranty of any kind, for personal technical study and research into automotive QNX systems and wireless CarPlay protocols. Any modification, flashing, installation, or uninstallation on a vehicle head unit carries inherent risk (including system instability, feature malfunction, data loss, or head-unit damage). **The author (GitHub: `@emotional-lau` / Weibo & Autohome: `@emotional_lau`) assumes zero liability for any direct or indirect risk, damage, or loss resulting from referencing, using, installing, flashing, or uninstalling any part of this project. By proceeding with any flashing or installation, you acknowledge and agree that you do so entirely at your own risk; always create a full OEM backup via M.I.B. beforehand.**
> - Original source code, build tools, and installer scripts are licensed under the **GNU General Public License v3.0 ([LICENSE](LICENSE))**; third-party codec and algorithm attributions are documented in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

---

This project implements **native wireless Apple CarPlay** on the classic Audi **MHI2 (`MHI2_CN_AU37x_P0916` / MU0916, NVIDIA Tegra, QNX 6.5 ARM32)** head unit—reusing onboard Bluetooth, the factory Wi‑Fi access point (`uap0`), and stock `libairplay.so (210.81)`. The architecture delivers a **minimal-footprint, SHA-1 byte-exact OEM binary restoration & clean owned-file removal cardless cold-boot auto-start** solution while preserving OEM wired USB CarPlay and Bluetooth audio/telephony.

> [!IMPORTANT]
> **Current Status, Technical Wiki & Release Notice**
>
> - **Full Technical Implementation Wiki Live**: Architecture, multi-device Bluetooth & Wi‑Fi handover, AirPlay `210.81` runtime extension, separated wireless audio, full Virtual Cockpit integration, and cardless auto-start / OEM stock restore are documented in 👉 **[English Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Home-EN)** ([中文 Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki)).
> - **End-to-End Real-Vehicle Testing Completed**: Overall core features, cardless cold-boot auto-start, the full Virtual Cockpit extension suite, and multi-device generalization passed real-vehicle testing on **December 6–7, 2026** (followed by a **3 h 23 m** continuous full-load drive test), and the **zero-OEM-binary on-device patching installer**, standalone MFi helpers, and **`FAAD2 2.11.4` (`GPL-2.0-or-later` pure-C fixed-point AAC-LC) replacement** completed full closed-loop on-car verification on **December 16, 2026**.
> - **Full GPLv3 Source Public & `v0.1.0-beta.2` Pre-release Live**: This repository hosts the complete native C/ASM extension source tree, GEM control menu & installer scripts, compliant third-party codecs (`FAAD2` + `libopus`), and full offline build/ARM32 Unicorn test suites; the latest public pre-release **[v0.1.0-beta.2](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/v0.1.0-beta.2)** (addressing the fresh-install missing-`tr` UUID bug in [#11](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues/11), hardening concurrent teardown stability, and allowlisting offline byte-identical sibling `MHI2_CN_AU37x_P1003`) is now available (please read [Installation & Stock Restore](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Installation-and-Uninstall-EN) and [FAQ](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/FAQ-EN) first).
> - **Maintenance Scope**: The maintainer only supports CN **`MHI2_CN_AU37x_P0916`** (and offline byte-identical sibling **`MHI2_CN_AU37x_P1003`**); **adaptation for other classic MHI2 firmwares has no ETA—community Forks and PRs are welcome!** Release packages distribute **zero OEM binaries**, applying verified local deltas on-device against stock hashes.

---

## 1. High-Level Architecture Concept

The design centers on minimal-footprint runtime interposition and reuse of existing OEM infotainment subsystems (see the [Architecture Overview Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Architecture-Overview-EN) for details):

```mermaid
flowchart LR
    iPhone["iPhone (iOS CarPlay)"] <-->|"Bluetooth RFCOMM (iAP2 Auth & Wi-Fi Handover)"| BTHook["Bluetooth Service Extension Layer"]
    iPhone <-->|"Wi-Fi Control / Event (HAP + ChaCha20)"| AirPlayHook["Stock AirPlay 210.81 Runtime Layer"]
    iPhone -->|"H.264 Video / AAC-LC & Opus Audio"| AirPlayHook
    BTHook -->|"Session Trigger"| SI["System Integrator Layer (SI / DIO)"]
    AirPlayHook -->|"Decrypted Frames & Stock PCM"| StockMMI["OEM Display & nvaudio Pipeline"]
    StockMMI -->|"MMI Rotary Knob / Center Display / Audio"| User["In-Vehicle Experience"]
```

---

## 2. Current Real-Vehicle Progress (2026-12-21)

- **Verified end-to-end on real vehicle (completed Dec 6–7, 2026)**:
  - **Cardless cold-boot auto-start & OEM stock restore**: Uses three minimal application-level wrappers and split isolated storage to auto-start wireless CarPlay without an SD card (`/ramdisk` steady-state usage down to **`~2%`**), protected by three anti-brick safeguards (including SWDL boot-mode bypass and removable-media emergency disable) and SHA-1 verified byte-exact restoration of all three OEM service binaries plus full removal of project-owned directories and GEM menu entry (remembered device entries in MMI Connection Manager may persist and are cleanly reused on reinstall);
  - **Standalone GEM Green Engineering Menu control page**: Accessible even with the SD card removed without modifying OEM menu definitions; provides live status diagnostics, idempotent wireless/wired mode toggling, one-click sanitized log export to SD card, and pairing reset with automatic backup;
  - **Multi-device Bluetooth & runtime generalization**: Removes single-phone whitelists while enforcing bonded, authenticated, and encrypted ACL gating; filters non-CarPlay peripherals, prioritizes the last connected iPhone with a 12 s grace fallback window, captures sanitized peer device names, dynamically resolves onboard Wi‑Fi credentials (PBKDF2-HMAC-SHA1 cross-verified) and AP state, reads local BT MAC & accessory identity at runtime, and selects free Wi‑Fi Vendor IE slots automatically;
  - **HAP cryptography, center display & No-SIM suppression**: Onboard MFi coprocessor signing and Wi‑Fi handover, Bonjour discovery, persisted `Pair-Setup`/`Pair-Verify` skipping re-pairing on cold boot, `ChaCha20-Poly1305` control/event channels, `800×480` H.264 projection with MMI rotary knob control, cold-boot headlight night-mode sync, reconnect split-brain recovery, and No-SIM popup suppression (preserving iPhone 4G/5G cellular data);
  - **Zero-underrun separated wireless audio**: Strictly separates voice/navigation (`Opus 16 kHz` bidirectional, including mic uplink and Siri) from main media (`AAC-LC 48 kHz`), using prefill buffering, stall recovery, and elevated real-time thread priority to absorb wireless bursts smoothly with zero modifications to stock Wi‑Fi drivers;
  - **Long-drive stability verified**: Beyond multi-drive full-load sessions, completed a **3 h 23 m** continuous full-load drive test (center display + cluster map + RGI arrows + Now Playing & cover art + bidirectional telephony & dynamic timezone + signal bars + full audio) with zero disconnects;
  - **Full Audi Virtual Cockpit wireless suite**: Paired with `chefranov/mhi2-au37x-carplay` (`v1.1.15 ~ v1.1.17`) for cluster map projection, Now Playing metadata & 1 Hz smooth progress, live signal bars, album cover art, 3D turn-by-turn maneuver cards (RGI), recent calls/popups/cluster dialing/bidirectional call controls, and global dynamic timezone + DST synchronization.
- **EU firmware assessment & final polish**:
  - **EU sibling firmware feasibility (not started, no ETA)**: Completed offline read-only feasibility assessments for EU **`MHI2_ER_AU37x_P5089` (MU1326)** and **`MHI2_ER_AUG22_K3346 / K3344` (MU1438)**—`P5089` exhibits high parity with CN `P0916` (pure offset-shift class), while `K3346 / K3344` share core binary parity and the same Tegra MHI2 / `uap0` / AirPlay `210.81` base on an earlier branch requiring additional System Integrator adaptation; porting and on-car testing have not started for either.
  - **Latest polish & pre-release status**:
    - **Verified on real vehicle (2026-12-14)**: Completed in-place installer rollback & strict manifest hardening, Bluetooth shutdown async lifecycle & ARM32 strict-alignment hardening—passing **multi-cycle overnight deep-sleep cold-boot and 45-minute drive regressions** with zero new Bluetooth shutdown core dumps; verified bounded receiver log rotation (`512 KiB`) and 60 s high-frequency encrypted request rollup on-car (~**85%** log size reduction, `~61 KiB/h`, `/ramdisk ~2%`, zero audio underruns).
    - **Verified on real vehicle (2026-12-15)**: Completed real UTF-8 peer device naming in MMI Connection Manager (`<Device Name> (WiFi)` directly on cold-boot insertion, safe fallback to `Wireless CarPlay`, and idle phone-switch refresh), active vs. passive disconnect separation (unchecking in MMI stays disconnected with instant reconnect on re-check while unexpected drops retain automatic recovery), and **wired-USB CarPlay priority yield** (cleanly yielding to OEM wired CarPlay on plug-in without USB reset and resuming wireless after unplug debounce while preserving pre-existing manual disconnect state)—verified at `/ramdisk ~2%`, zero new core dumps, and zero steady-state audio underruns. All planned CN `P0916` core wireless features and stability refinements are now verified on real hardware.
    - **Verified on real vehicle (2026-12-16)**: Completed local builds, offline emulation, and full closed-loop on-car verification of the **zero-OEM-binary on-device patcher installer**, standalone original MFi helper binaries, **`FAAD2 2.11.4` (`GPL-2.0-or-later` pure-C fixed-point AAC-LC) decoder replacement**, and `certprep.log` export—passing in-place upgrade, wired USB switchover, SHA-1 verified byte-exact restoration of all three OEM binaries with owned-directory and GEM cleanup, fresh install from stock with cardless cold-boot auto-start, and 48 kHz AAC zero-underrun playback verification (~**804 KB** package, zero OEM binaries, `/ramdisk ~2%`, zero new core dumps).
    - **Verified on real vehicle & `v0.1.0-beta.2` Pre-release published (2026-12-21, CN `MHI2_CN_AU37x_P0916` + sibling `MHI2_CN_AU37x_P1003` allowlist)**:
      - Addressed [#11](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues/11) (fresh install / `Clear Pair` failing because stock QNX lacks `tr`) by adding native `wcp_wifi_cfg --gen-uuid` (RFC 4122 v4 UUID directly from `/dev/urandom`) and auto-cleaning orphan `identity.v1` left over from `beta.1` for seamless in-place upgrades;
      - Eliminated concurrent `AirPlayReceiverSessionTearDown` deadlock (`TIMEOUT_SHUTDOWN`) and added an `mdnsd`-down (`-65563`) dial circuit-breaker, lightweight `WCP_CONN_CLOSE` disconnect diagnostics, and OOM 2-FD socket cleanup in the audio relay;
      - Allowlisted sibling CN firmware **`MHI2_CN_AU37x_P1003` (MU0916)** in `CachedTrain.txt` after offline byte-for-byte verification confirmed all 5 core OEM binaries and factory dependencies match `P0916` 100% (strict 3-ELF SHA-1 locks remain enforced; not yet real-vehicle tested by the author — back up via M.I.B. first and community feedback is welcome);
      - Aligned the GEM `disable.sh` screen notice, verified compatibility with `chefranov/mhi2-au37x-carplay` (`v1.1.15 ~ v1.1.17` recommended), and updated `tools/p0916_mmx_efs_audit.py` to scan dynamic F3S wear-leveled volume offsets;
      - Passed full on-car verification (in-place upgrade, fresh `Clear Pair` setup, cold-boot reconnect, USB yield, and zero-underrun audio) and all five release packaging gates; **[v0.1.0-beta.2](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/v0.1.0-beta.2)** (`428,945 B`, ZIP SHA-256 `57aabc1a3f38a38a5a8a775022e10c3e43f876618cee213d17d0d1a60a4c93d9`, Manifest SHA-1 `57a8b63500c0153f5b58c3d11c2bba98c3ade24f`) is now published.
  - **Community firmware survey (hobby project, no ETA)**: Running a classic **Harman MHI2 (NVIDIA Tegra, `MHI2_*` train — not Qualcomm `MHI2Q_*`)** with factory Wi‑Fi (`uap0`), working OEM wired CarPlay, and M.I.B.? Share your car model and full firmware `Train` string in [GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions) (no file uploads needed).

### Compatibility Progress with `chefranov/mhi2-au37x-carplay` (`v1.1.15 ~ v1.1.17` recommended)

> [!NOTE]
> **Coexistence note for `chefranov v1.2.x` and newer**: Starting with `v1.2.x`, `chefranov/mhi2-au37x-carplay` includes its own experimental built-in native wireless CarPlay, which overlaps with this project and has not been verified for coexistence. When pairing with this project, please stay on **`v1.1.15 ~ v1.1.17`** and do not run both wireless CarPlay implementations together (choose one).

| Feature | Status | Notes |
| :--- | :--- | :--- |
| **Virtual Cockpit full-screen map / navigation cluster projection** | **✅ Verified on real vehicle** | Coexists via chained preload; smooth rendering, stable center/cluster switching, and zero-underrun concurrent audio |
| **Cluster call popups & bidirectional call controls** | **✅ Verified on real vehicle** | Live incoming/outgoing/active call popups, CarPlay disclaimer skip, and cluster-side answer/hangup/mute/hold controls all verified on car |
| **Wireless cluster Now Playing metadata & 1 Hz smooth progress** | **✅ Verified on real vehicle** | Cold-boot-hardened direct entry into Apple CarPlay source with 3-line Title/Artist/Album metadata, 1 Hz clock smoothing, duration-rounding alignment, and `underruns=0` |
| **Cluster cellular signal bars** | **✅ Verified on real vehicle** | Live iPhone cellular bars in the cluster top bar with clean OEM state restoration on disconnect |
| **Album cover art on cluster** | **✅ Verified on real vehicle** | Live wireless artwork transfer updating cleanly on every track skip across continuous multi-track drives |
| **Cluster 3D maneuver cards (RGI)** | **✅ Verified on real vehicle** | 20+ minute continuous navigation tested near wired smoothness, with clean reset on route cancellation |
| **Cluster phone recents, dialing & dynamic timezone** | **✅ Verified on real vehicle** | Recent calls list, cluster dial-out, post-call refresh, and automatic multi-timezone + DST synchronization all verified on real vehicle |

---

## 3. Repository Layout & Offline Build / Verification Guide

This repository contains **zero Audi, Volkswagen Group, or Harman OEM binaries, firmware images, or QNX proprietary SDK libraries**; it hosts the complete open-source implementation, installer/GEM scripts, offline audit tools, and regression test suites:

| Path / Resource | Description |
| :--- | :--- |
| `native/` | Complete native C / ARM32 assembly sources (`btstack` lifecycle & iAP2 handover, `smartphone_integrator` wireless graft & wired yield, `libp0916_wcp_hook.so` AirPlay `210.81` / HAP / audio / altscreen / VC bus, standalone `wcp_wifi_cfg` / `wcp_mfi_*` / `wcp_patch` QNX utilities) |
| `native/third_party/` | Third-party open-source audio codecs: `faad2/` (FAAD2 `2.11.4` AAC-LC fixed-point subset, GPL-2.0-or-later) and `opus/` (libopus `1.5.x`, BSD-3-Clause) |
| `mib/wcp-installer/` | M.I.B. `custom.sh` entrypoint, atomic on-device patching installer `wcp_installer.sh`, 3 minimal service wrappers, runtime daemon scripts, standalone GEM menu (`y_p0916_wcp.esd` + 5 control scripts), and release instructions `release/README.txt` |
| `tools/` | QNX ARM32 cross-build scripts (`build_*.py`), offline OEM ELF/EFS read-only auditors (`verify.py` / `p0916_*.py`), installer stager (`stage_wcp_installer.py`) & five-gate release packager (`package_prerelease.py`), host unit & Unicorn ARM32 regression suites (`test_*.py`), and synthesized audio test fixture (`tools/fixtures/`) |
| `LICENSE` / `THIRD_PARTY_NOTICES.txt` | Full GNU GPLv3 license text and third-party copyright, patent, and trademark notices |
| **[GitHub Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Home-EN)** | Bilingual technical implementation docs (Architecture, BT & Wi‑Fi Handover, AirPlay & Audio, Virtual Cockpit, Cardless Auto-Start & Stock Restore) |

### Reproducing Builds & Offline Tests from Source

Building and running the full offline test suite requires the following external local inputs (passed via environment variables or CLI flags; zero local machine paths are hardcoded in the repository):

- **`Zig 0.14.1`** (`P0916_ZIG` / `ZIG` or `--zig`): cross-compiles QNX ARM32 ELFs and host unit-test shared libraries;
- **User's own stock P0916 backup** (`P0916_APPIMG` pointing to an M.I.B. `appimg` export containing `eso/bin/apps` and `eso/lib/libairplay.so`; optional `P0916_MMX_FS0` for `MU0916-MMX_fs0.bin`);
- **QNX 6.5 ARM32 link sysroot** (`P0916_QNX_SDK` or `--sdk-lib` providing `crt*.o`, `libc.so.3`, and target headers when rebuilding standalone tools `wcp_wifi_cfg`/`mfi_cert`/`mfi_signer`/`wcp_patch`);
- **Python 3.12 + Unicorn (`pip install unicorn` or `PYTHONPATH`)** + **POSIX `sh`** (for ARM32 strict-alignment `SCTLR.A=1` emulation and simulated-root installer tests).

```sh
# 1. Build libp0916_wcp_hook.so and standalone QNX tools (outputs to WCP_BUILD_DIR or local/)
python3 tools/build_wcp_hook_so.py
python3 tools/build_wcp_wifi_cfg.py
python3 tools/build_wcp_mfi_tools.py

# 2. Audit stock appimg anchors and generate patched candidates + WCPATCH1 deltas
python3 tools/verify.py "$P0916_APPIMG"
python3 tools/build_btstack_probe.py "$P0916_APPIMG/eso/bin/apps/btstack" --zig "$P0916_ZIG" --iap2-carplay-start-trial --out local/btstack.patched
python3 tools/build_si_wireless_candidate.py "$P0916_APPIMG/eso/bin/apps/smartphone_integrator" --out local/smartphone_integrator.patched
python3 tools/build_cm_nosim_candidate.py "$P0916_APPIMG/eso/bin/apps/connectionmanager" --out local/connectionmanager.patched
python3 tools/build_wcp_patch.py "$P0916_APPIMG"

# 3. Stage installer bundle and run core offline regressions
python3 tools/stage_wcp_installer.py --out dist/wcp_p0916
python3 tools/test_wcp_audio_relay.py
python3 tools/test_wcp_crypto_and_pairing.py
python3 tools/test_wcp_iap_channel.py
python3 tools/test_wcp_patch.py "$P0916_APPIMG"
python3 tools/test_wcp_installer_offline.py "$P0916_APPIMG"
```

---

## 4. Referenced Projects & Attribution

Research and protocol analysis referenced the following 6 open-source projects (with specific areas credited):

1. **[joeyQuery/MHI2-wirelessCarPlay](https://github.com/joeyQuery/MHI2-wirelessCarPlay)**
   - **Referenced for**: Classic MHI2 Bluetooth iAP2 / DIO / AirPlay boundary tracing and firmware comparison notes.
2. **[korhojoa/mib2-extenders](https://github.com/korhojoa/mib2-extenders)**
   - **Referenced for**: MIB2 High (QNX) Bluetooth service lifecycle management, Wi‑Fi AP integration, and platform extension architecture.
3. **[luka-dev/mib2q-carplay-rgi](https://github.com/luka-dev/mib2q-carplay-rgi)**
   - **Referenced for**: Wireless CarPlay protocol stages (iAP2 authentication & Wi‑Fi handover parameters, Bonjour control discovery & session trigger, system integrator architecture, stock AirPlay `210.81` pairing/streaming boundaries, as well as the standalone GEM green-menu control page concept and idempotent manifest-based clean uninstall approach).
4. **[congobg/MHI2Q_WiFi_CarPlay](https://github.com/congobg/MHI2Q_WiFi_CarPlay)**
   - **Referenced for**: Stock `libairplay.so (210.81)` wireless audio relay design (`/info` audio format advertisement, stream type mapping, UDP decoding paced against the stock jitter buffer playhead into PCM, Opus microphone uplink, as well as the `/dev/ooc/startup` SWDL bypass and emergency disable anti-brick guard concepts).
5. **[chefranov/mhi2-au37x-carplay](https://github.com/chefranov/mhi2-au37x-carplay)**
   - **Referenced for**: Audi MHI2 AU37x Virtual Cockpit cluster projection and extension project; our wireless CarPlay layer achieves side-by-side coexistence with `v1.1.15 ~ v1.1.17` on real hardware and supports all of its cluster features wirelessly.
6. **[Mr-MIBonk/M.I.B._More-Incredible-Bash](https://github.com/Mr-MIBonk/M.I.B._More-Incredible-Bash)**
   - **Referenced for**: MIB2 community maintenance and green-menu custom-script framework (`Run Custom Script` installation entry point and backup tooling foundation).

Special thanks also go to **Antigravity (AI collaborator)** for continuous in-depth technical collaboration across protocol research, offline QNX/ARM32 build and emulation verification, audio/protocol architecture refinement, and documentation maintenance.

> All references above are strictly limited to public protocol specifications and architectural research; all first-party code in this repository was developed independently (clean-room), with third-party code strictly limited to `FAAD2` (`GPL-2.0-or-later`) and `libopus` (`BSD-3-Clause`) as documented in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

> **Trademarks**: Audi, Volkswagen Group, Virtual Cockpit, Apple, CarPlay, iPhone, Siri, QNX, Harman, NVIDIA, and Marvell are trademarks or registered trademarks of their respective owners. This is an independent personal research project with no affiliation, endorsement, or sponsorship from any of these companies.
