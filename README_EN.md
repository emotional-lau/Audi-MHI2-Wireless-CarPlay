# Audi MHI2 Native Wireless CarPlay

**English** | [简体中文](README.md)

[![Release](https://img.shields.io/github/v/release/emotional-lau/Audi-MHI2-Wireless-CarPlay?label=Release)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/latest)
[![Downloads](https://img.shields.io/github/downloads/emotional-lau/Audi-MHI2-Wireless-CarPlay/total?label=Downloads)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases)
[![License: GPLv3](https://img.shields.io/github/license/emotional-lau/Audi-MHI2-Wireless-CarPlay)](LICENSE)

> [!WARNING]
> **Free & Open Source Notice / Disclaimer & Assumption of Risk**
>
> - **This project is 100% Free & Open Source Software (GPLv3). The author has never authorized any paid firmware pack, SD card bundle, or paid flashing service — Do not pay for this!**
> - This repository and its documentation are provided under **GNU GPLv3** "AS IS", without warranty of any kind, for personal technical study and research into automotive QNX systems and wireless CarPlay protocols. Any modification, flashing, installation, or uninstallation on a vehicle head unit carries inherent risk (including system instability, feature malfunction, data loss, or head-unit damage). **The author (GitHub: `@emotional-lau` / Weibo & Autohome: `@emotional_lau`) assumes zero liability for any direct or indirect risk, damage, or loss resulting from referencing, using, installing, flashing, or uninstalling any part of this project. By proceeding with any flashing or installation, you acknowledge and agree that you do so entirely at your own risk; always create a full OEM backup via M.I.B. beforehand.**
> - Original source code, build tools, and installer scripts are licensed under the **GNU General Public License v3.0 ([LICENSE](LICENSE))**; third-party codec and algorithm attributions are documented in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

---

This project implements **native wireless Apple CarPlay** on classic Audi **Harman MHI2 (NVIDIA Tegra, QNX 6.5 ARM32)** head units—reusing onboard Bluetooth, the factory Wi‑Fi access point (`uap0`), and stock `libairplay.so (210.81)`. The architecture delivers **zero-OEM-binary on-device patching, cardless cold-boot auto-start, and SHA-1 byte-exact OEM binary restoration with clean owned-file removal**, while preserving OEM wired USB CarPlay and Bluetooth audio/telephony 100%.

> [!IMPORTANT]
> **Official Release [`v1.1.0`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/v1.1.0) Now Live (Unified 4-in-1 Multi-Firmware Installer)**
>
> - **Full Technical Wiki & Guides**: 👉 **[English Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Home-EN)** ([中文 Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki) · [Install & Restore](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Installation-and-Uninstall-EN) · [GEM Menu](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/GEM-Control-Menu-EN) · [Third-Party VC Hooks](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Third-Party-VC-Hooks-EN) · [FAQ](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/FAQ-EN)).
> - **Officially Supported in `v1.1.0` (`MHI2-Wireless-CarPlay-v1.1.0.zip`)**: CN **`MHI2_CN_AU37x_P0916` / `P1003` (MU0916)**, CN **`MHI2_CN_AUG22_K0730` (MU0729 / `052PROD`)**, EU **`MHI2_ER_AU57x_K3663` / `K3663_1` (MU1425)**, and CN **`MHI2_CN_AU57x_K1006_2` (MU1005)**. The installer uniquely routes against `CachedTrain.txt` and all three stock ELF SHA-1 hashes, distributes **zero OEM binaries**, and defaults to `ACTION.txt=INSTALL` (with a mandatory read-only pre-flight `CHECK` built in).
> - **Experimental Field-Test Builds (Pre-releases)**: Standalone test builds (defaulting to read-only `ACTION.txt=CHECK`) are available for EU **`MHI2_ER_AUG22_K3344 / K3346` (MU1438)** ([`aug22-mu1438-test1`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/aug22-mu1438-test1)), EU/RoW **`MHI2_ER_AU57x_P3634` (MU0910)** ([`au57x-p3634-test1`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/au57x-p3634-test1)), and EU/RoW **`MHI2_ER_AU43x_P5098` (MU1339, TT 8S)** ([`au43x-p5098-test1`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/au43x-p5098-test1)), awaiting first field logs before joining an official release. The repo now includes declarative **`profiles/`** and **`tools/probe_firmware.py`** to make community firmware PRs clean and non-invasive!
> - **Firmware Requests & Community Discussions**: Need support for another classic Tegra `MHI2_*` firmware (with factory Wi‑Fi AP and wired CarPlay), want to join testing, or have general questions? Post your vehicle model and full `Train` / `MU` version in **[GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions)** (no backup files needed upfront). Please use [Issues](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/issues) for bug reports.

---

## 1. Supported Firmwares & Release Downloads

| Firmware Train (MU) | Vehicle Platform | Status | Package / Release |
| :--- | :--- | :--- | :--- |
| **`MHI2_CN_AU37x_P0916`** (MU0916)<br>Sibling **`MHI2_CN_AU37x_P1003`** (MU0916) | CN A3 / S3 / RS3 (8V) | ✅ **Officially Supported (Real-Vehicle Verified)** | [`v1.1.0`](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/v1.1.0) · `MHI2-Wireless-CarPlay-v1.1.0.zip`<br>(4-in-1 auto-routing) |
| **`MHI2_CN_AUG22_K0730`** (MU0729 / `052PROD`) | CN B9 A4L / A5 / Q5, 4M Q7 (Classic MHI2) | ✅ **Officially Supported (Real-Vehicle Verified; excludes `053PROD`)** | Same (auto-matches `k0730_052prod`) |
| **`MHI2_ER_AU57x_K3663` / `K3663_1`** (MU1425, HW 50 & 70) | EU C7.5 A6 / A7 | ✅ **Officially Supported (Real-Vehicle Verified)** | Same (auto-matches `au57x_k3663`) |
| **`MHI2_CN_AU57x_K1006_2`** (MU1005, HW 50 & 70) | CN C7.5 A6L / A7 | ✅ **Officially Supported (Dual Real-Vehicle Verified)** | Same (auto-matches `au57x_k1006_2`) |
| **`MHI2_ER_AUG22_K3344 / K3346`** (MU1438, HW 50 & 70) | EU B9 A4 / A5 / Q5 / Q7 | 🧪 **Experimental Testing** (awaiting first field logs) | [Release Page (`aug22-mu1438-test1`)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/aug22-mu1438-test1) |
| **`MHI2_ER_AU57x_P3634`** (MU0910, HW 50 & 70) | EU/RoW C7.5 A6 / A7 | 🧪 **Experimental Testing** (aligned with `v1.1.0`, awaiting field logs) | [Release Page (`au57x-p3634-test1`)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/au57x-p3634-test1) |
| **`MHI2_ER_AU43x_P5098`** (MU1339, HW 50 & 70) | EU/RoW TT (8S, Virtual Cockpit main display) | 🧪 **Experimental Testing** (aligned with `v1.1.0`, awaiting field logs) | [Release Page (`au43x-p5098-test1`)](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/releases/tag/au43x-p5098-test1) |
| Other classic Tegra `MHI2_*` firmwares | Classic Harman MHI2 (with factory Wi‑Fi AP & wired CarPlay) | 💬 Request adaptation or join testing in [GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions) | — |
| Qualcomm `MHI2Q_*`, `MHIG_*`, `MST2_*`, `MH2P_*` | Non-Tegra MHI2 Platforms | ❌ **Not Supported (Different Architecture)** | — |

> **Lossless In-Place Upgrade & Default `ACTION.txt=INSTALL`**: Users already running `v0.1.0-beta.1`, `v0.1.0-beta.2`, `v1.0.0`, or earlier `k0730-052prod-test*` / `au57x-k3663-test1` / `au57x-k1006_2-test*` builds do **NOT** need to uninstall first—delete the old `mod/mhi2_wcp/` folder on the SD card first (do not merge), then copy the new `mod/custom.sh` and `mod/mhi2_wcp/` from `v1.1.0` and run it directly. `ACTION.txt` now defaults to `INSTALL`, which executes the full read-only `CHECK` first: it writes nothing unless `manifest.txt`, `Train`, and all 3 stock ELF SHA-1 hashes match uniquely, rolls back on any error, preserves existing `.orig` backups and pairing data, and migrates `/mnt/ota/p0916_wcp -> /mnt/ota/mhi2_wcp` cleanly.

---

## 2. High-Level Architecture Concept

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

## 3. `v1.1.0` Highlights & Verified Capabilities

- **What's New in `v1.1.0`**:
  - **Unified 4-in-1 auto-routing installer**: Single archive carrying `profiles/<fw_id>/profile.tsv` (`p0916`, `k0730_052prod`, `au57x_k3663`, `au57x_k1006_2`) routed strictly by `Train` + 3× stock ELF SHA-1, persisting `/mnt/ota/mhi2_wcp/installed_profile.tsv` and displaying `Profile : <id>` in GEM `Status`; default `ACTION.txt=INSTALL` (runs full read-only `CHECK` first).
  - **Declarative multi-firmware porting interface & offline prober**: Introduces `profiles/_schema.json` and single-directory `profiles/<fw_id>/profile.json` as the single source of truth (auto-discovered, validated, and code-generated into temporary `.h` / `.ld` by `tools/wcp_profiles.py`), plus `tools/probe_firmware.py` to auto-draft ~80% of offsets and fingerprints from a stock backup. Adding another classic MHI2 firmware requires only a single `profiles/<fw_id>/` directory with zero edits to core C/ASM/installer code and zero regression to existing firmwares.
  - **Wireless audio `/info` convergence fix**: Converged 8 `audioFormats` and aligned `audioLatencies` (`102/media=600000`), fixing missing audio stream setup on iOS 15 / iOS 16 across media, navigation, and Siri/voice.
  - **SIM / 4G (`ecm0` / `mlan0` / `ppp0`) PF firewall coexistence**: Redirects `connectionmanager` PF configs to `/tmp/pf.*.conf` with wireless rules pre-generated, keeping onboard SIM data active without overwriting wireless rules.
  - **Factory bare `Channel=0` single-shot boot Wi-Fi AP self-heal**: When `uaputl.cfg` has bare `Channel=0` and live SSID mismatches, triggers a single-shot 20 MHz ACS heal (`Channel=0,1`, fallback `Channel=6`) and refreshes the live channel (fixed channel `1 / 6 / 11` in GEM + cold reboot is still recommended).
  - **Unified `btstack` stability across all 4 profiles**: `priority=2` scheduler fix plus early pre-auth RFCOMM disconnect auto-retry (up to 2 retries, `6 s -> 16 s` backoff).
  - **Unified QNX symlink-safe `ensure_dir()`**: Fixes QNX minimal `mkdir -p` returning non-zero on existing symlinked directories such as `/tmp`.
  - **Compatibility & pairing notes**: Hardware MFi chip is required (retrofitted units without hardware MFi cannot authenticate); pair via iPhone `Settings -> Bluetooth` first rather than iPhone's CarPlay menu to keep native Bluetooth toggles intact; **known conflict**: `libcarplay_cluster.so` (`mib2h-cluster-map` / `altscreen111-gen2`) conflicts with wireless CarPlay (black screen / immediate disconnect) — remove residual `LD_PRELOAD` and `ALTSCREEN111_*` entries from `/etc/eso/production/smartphone_integrator.json` and cold-reboot MMI first.
- **Cardless Auto-Start, Safeguards & Tooling**:
  - Three thin service wrappers + three anti-brick guards (SWDL auto-bypass, `mhi2_wcp_disable` removable-media bypass, missing-payload fallback), `~2%` steady-state `/ramdisk` usage, and SHA-1 byte-exact OEM restoration;
  - **Opt-in incremental crash core grab (off by default)**: Regular `Export Logs` never includes core dumps; placing `MHI2_WCP_GRAB_CORES.TXT` on SD root before `Export Logs` copies only new allowlisted cores against the install baseline into `MHI2_WCP_CORES/grab-NN/` (with `DO_NOT_UPLOAD_PUBLICLY.txt`) and removes the trigger;
  - **Third-Party VC `hooks.d/` Open Interface**: Non-blocking lifecycle hooks under `/mnt/ota/mhi2_wcp/hooks.d/*.sh` for `boot` / `session_start` / `session_stop` (zero overhead when empty; see [Third-Party VC Hooks](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Third-Party-VC-Hooks-EN));
  - **GEM Open-Source / Anti-Scam Notice**: Pure-ASCII 800×480-safe footer notice with zero MMI HMI intrusion.
- **Real-Vehicle Verified Wireless CarPlay Experience**:
  - Multi-iPhone scheduling, real UTF-8 peer naming (`<Device Name> (WiFi)`), active vs. passive disconnect separation, and **wired-USB CarPlay priority yield** without USB reset;
  - Persisted HAP `Pair-Setup`/`Pair-Verify`, `ChaCha20-Poly1305` control/event encryption, H.264 projection with MMI knob control, headlight night-mode sync, and No-SIM popup suppression (preserving 4G/5G cellular data);
  - **Zero-underrun separated wireless audio**: 48 kHz AAC-LC (`FAAD2 2.11.4` pure-C fixed-point) + 16 kHz Opus bidirectional voice/Siri/navigation;
  - **Full Audi Virtual Cockpit suite** (paired with `chefranov/mhi2-au37x-carplay` `v1.1.15 ~ v1.1.17`; verified over a **3 h 23 m** continuous full-load drive test).

### Appendix: Virtual Cockpit Integration with `chefranov/mhi2-au37x-carplay` (`v1.1.15 ~ v1.1.17`)

> [!NOTE]
> **Coexistence note for `chefranov v1.2.x` and newer**: Starting with `v1.2.x`, `chefranov/mhi2-au37x-carplay` includes its own experimental built-in native wireless CarPlay, which overlaps with this project and has not been verified for coexistence. When pairing with this project, stay on **`v1.1.15 ~ v1.1.17`** and do not enable both wireless CarPlay implementations together (choose one).

| Feature Module | Status | Notes |
| :--- | :--- | :--- |
| **Cluster Full-Screen Map / Navigation Projection** | **✅ Verified on Real Vehicle** | Coexists via chained `LD_PRELOAD`; smooth projection and zero audio underruns under concurrent load |
| **Incoming/Active Call Popups & Bidirectional Call Controls** | **✅ Verified on Real Vehicle** | Full incoming/outgoing/active call states with cluster answer, hangup, mute, and hold controls |
| **Cluster Wireless Now Playing & 1 Hz Smooth Progress** | **✅ Verified on Real Vehicle** | Direct Apple CarPlay source identity with title/artist/album lines and smooth 1 Hz progress |
| **Top-Bar Cellular Signal Strength Bars** | **✅ Verified on Real Vehicle** | Tracks phone signal live and resets cleanly on disconnect |
| **Cluster Album Cover Art** | **✅ Verified on Real Vehicle** | Real-time wireless cover-art updates across consecutive track changes |
| **Cluster 3D Turn-by-Turn Maneuver Cards (RGI)** | **✅ Verified on Real Vehicle** | Tested over 20+ minutes of active guidance with clean reset on route cancellation |
| **Call Recents / Cluster Dialing & Dynamic Timezone** | **✅ Verified on Real Vehicle** | Live call history refresh, cluster dialing, and automatic global timezone + DST sync |

---

## 4. Repository Layout & Offline Build / Verification Guide

This repository contains **zero Audi/VW/Harman OEM binaries, firmware images, or proprietary QNX SDK libraries**—only open-source implementation code, multi-firmware profiles, installer scripts, offline audit tools, and test suites:

| Directory / File | Description |
| :--- | :--- |
| `profiles/` | Declarative single-source-of-truth firmware profiles (`_schema.json` + 4 `profiles/<fw_id>/profile.json` files) generating `.h` / `.ld` at build time for clean community firmware PRs |
| `native/` | Complete native C / ARM32 ASM extension source & unified `native/profiles/wcp_profile.h` entrypoint (`btstack` lifecycle & iAP2 handover, `smartphone_integrator` graft & wired yield, `libp0916_wcp_hook.so` AirPlay `210.81` / HAP / audio / altscreen / VC bus, and standalone QNX tools `wcp_wifi_cfg` / `wcp_mfi_*` / `wcp_patch`) |
| `native/third_party/` | Compliant third-party codecs: `faad2/` (FAAD2 `2.11.4` AAC-LC fixed-point subset, GPL-2.0-or-later) and `opus/` (libopus `1.5.x`, BSD-3-Clause) |
| `mib/wcp-installer/` | M.I.B. entrypoint `custom.sh`, auto-routing transactional patch installer `wcp_installer.sh`, 3 thin service wrappers, runtime daemon (with `hooks.d/` dispatch), standalone GEM control menu (`y_mhi2_wcp.esd` + 5 scripts), and unified release guide `release/README.txt` |
| `tools/` | Declarative profile loader/validator/codegen `wcp_profiles.py`, offline firmware draft auditor `probe_firmware.py`, QNX ARM32 cross-build scripts (`build_*.py`), read-only ELF/EFS auditors (`verify.py` / `p0916_*.py`), bundle stager & five-gate packager (`stage_wcp_installer.py` / `package_prerelease.py`), host & Unicorn ARM32 regression tests (`test_*.py`), and synthetic audio test fixtures (`tools/fixtures/`) |
| `LICENSE` / `THIRD_PARTY_NOTICES.txt` | Full GNU GPLv3 license text plus third-party codec, patent, and trademark notices |
| **[GitHub Wiki](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/wiki/Home-EN)** | Bilingual technical implementation docs, installation & restore guides, GEM reference, and third-party VC hooks convention |

### Reproducing Builds & Offline Tests (External Dependencies)

- **`Zig 0.14.1`** (`P0916_ZIG` / `ZIG` or `--zig`): Cross-compiles QNX ARM32 ELFs and host unit-test DLLs;
- **User's own OEM stock backup** (`P0916_APPIMG` or CLI path containing `eso/bin/apps` + `eso/lib/libairplay.so` or flat stock ELFs);
- **QNX 6.5 ARM32 link sysroot** (`P0916_QNX_SDK` or `--sdk-lib`, needed only when building standalone tools `wcp_wifi_cfg`/`mfi_cert`/`mfi_signer`/`wcp_patch`);
- **Python 3.12 + Unicorn (`pip install unicorn` or `PYTHONPATH`)** + **POSIX `sh`** (for ARM32 strict-alignment `SCTLR.A=1` emulation and simulated-root installer tests).

```sh
# Target profile: p0916 / k0730_052prod / au57x_k3663 / au57x_k1006_2
PROFILE=p0916

# 0. Optional: draft a profile.json from a new stock backup or validate existing profiles
python3 tools/probe_firmware.py "$P0916_APPIMG" --id my_new_fw --out draft.json
python3 tools/test_wcp_profiles.py

# 1. Build libp0916_wcp_hook.so and standalone QNX tools (outputs to WCP_BUILD_DIR or local/)
python3 tools/build_wcp_hook_so.py --profile "$PROFILE"
python3 tools/build_wcp_wifi_cfg.py
python3 tools/build_wcp_mfi_tools.py

# 2. Build patched candidates and WCPATCH1 deltas from your OEM stock backup
python3 tools/build_btstack_probe.py "$P0916_APPIMG/eso/bin/apps/btstack" --profile "$PROFILE" --zig "$P0916_ZIG" --iap2-carplay-start-trial --out local/btstack.patched
python3 tools/build_si_wireless_candidate.py "$P0916_APPIMG/eso/bin/apps/smartphone_integrator" --profile "$PROFILE" --out local/smartphone_integrator.patched
python3 tools/build_cm_nosim_candidate.py "$P0916_APPIMG/eso/bin/apps/connectionmanager" --profile "$PROFILE" --out local/connectionmanager.patched
python3 tools/build_wcp_patch.py "$P0916_APPIMG" --profile "$PROFILE"

# 3. Stage bundle, run offline regressions, or build the unified 4-in-1 five-gate release ZIP
python3 tools/stage_wcp_installer.py --profiles all --out dist/mhi2_wcp
python3 tools/test_wcp_audio_relay.py
python3 tools/test_wcp_crypto_and_pairing.py
python3 tools/test_wcp_iap_channel.py
python3 tools/test_wcp_patch.py "$P0916_APPIMG" --profile "$PROFILE"
python3 tools/test_wcp_installer_offline.py --profiles all
python3 tools/package_prerelease.py --profiles p0916,k0730_052prod,au57x_k3663,au57x_k1006_2 --version v1.1.0 --out dist/MHI2-Wireless-CarPlay-v1.1.0.zip
```

### Requesting or Assisting with New Firmware Support (Declarative Profile Interface)

Classic Tegra `MHI2_*` firmware support is decoupled into a single-directory declarative config (`profiles/<fw_id>/profile.json`), requiring zero edits to core C/ARM32 source or installer scripts. If your classic Tegra MHI2 firmware is not listed yet, **choose whichever option fits you best**:

1. **Standard firmware request (no tooling needed)**: As before, simply post your vehicle model and full `Train` / `MU` version in **[GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions)** (no scripts or backup uploads required);
2. **Tech-savvy owners (share a sanitized probe draft)**: Run `python3 tools/probe_firmware.py "$P0916_APPIMG" --id <fw_id> --out draft.json` against your own stock backup (optionally `--compare p0916 "$P0916_APPIMG"` as reference) and post the ~80% sanitized draft in **GitHub Discussions**—the author will verify the remaining points, build a test package, and credit you in the Release Notes;
3. **Experienced developers (self-verified profile)**: You may also verify the remaining disassembly points against `profiles/_schema.json`, pass `test_wcp_profiles.py`, full target builds, Unicorn ARM32 strict-alignment tests (`test_*_arm.py`, `test_wcp_patch.py`, `test_wcp_installer_offline.py --profile <fw_id>`), and `package_prerelease.py --profile <fw_id>`, then share the `profiles/<fw_id>/` config in Discussions or open a PR for author review.

> **Compliance rule**: Regardless of option, **never publicly upload OEM binaries, firmware dumps, local absolute paths, or personal data (MAC/SSID/passwords/VIN/pairing files)**.

---

## 5. Referenced Projects & Acknowledgements

Protocol analysis and architectural research referenced the following 6 open-source projects:

1. **[joeyQuery/MHI2-wirelessCarPlay](https://github.com/joeyQuery/MHI2-wirelessCarPlay)** — Classic MHI2 Bluetooth iAP2 / DIO / AirPlay boundary analysis and firmware comparison notes.
2. **[korhojoa/mib2-extenders](https://github.com/korhojoa/mib2-extenders)** — MIB2 High (QNX) Bluetooth service lifecycle management, Wi‑Fi AP integration, and extension architecture.
3. **[luka-dev/mib2q-carplay-rgi](https://github.com/luka-dev/mib2q-carplay-rgi)** — Wireless CarPlay protocol stages, Bonjour discovery/session triggering, System Integrator architecture, stock AirPlay `210.81` boundaries, standalone GEM control menu, and manifest-based clean uninstall concepts.
4. **[congobg/MHI2Q_WiFi_CarPlay](https://github.com/congobg/MHI2Q_WiFi_CarPlay)** — Stock `libairplay.so (210.81)` wireless audio relay architecture, format advertisement rules, Opus mic uplink, and `/dev/ooc/startup` SWDL / emergency disable safeguard concepts.
5. **[chefranov/mhi2-au37x-carplay](https://github.com/chefranov/mhi2-au37x-carplay)** — Audi MHI2 AU37x Virtual Cockpit projection and extension suite; this project coexists cleanly with `v1.1.15 ~ v1.1.17` to drive all cluster features wirelessly.
6. **[Mr-MIBonk/M.I.B._More-Incredible-Bash](https://github.com/Mr-MIBonk/M.I.B._More-Incredible-Bash)** — MIB2 community maintenance and green-menu custom-script installation framework.

Special thanks to **Antigravity (AI collaborator)** for continuous technical collaboration throughout protocol research, QNX/ARM32 offline builds and emulation testing, audio/protocol architecture refinement, and documentation maintenance.

> All references above are strictly limited to public protocol specifications and engineering architecture research; all first-party project code was developed independently (clean-room), and the only third-party code included is `FAAD2` (`GPL-2.0-or-later`) and `libopus` (`BSD-3-Clause`) as explicitly declared in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).

> **Trademarks**: Audi, Volkswagen Group, Virtual Cockpit, Apple, CarPlay, iPhone, Siri, QNX, Harman, NVIDIA, and Marvell are trademarks or registered trademarks of their respective owners. This is an independent personal research project with no affiliation, endorsement, or sponsorship from any of these companies.

---

**Support (Voluntary)**: This project is permanently free and open-source with no paid version. If it has been helpful on your vehicle, you are welcome to buy the author a coffee via [Ko-fi](https://ko-fi.com/emotionalau) or [Afdian (爱发电)](https://afdian.com/a/emotional-lau) (also available via the **Sponsor** button at the top of this repository). All tips are 100% voluntary and are never tied to features, downloads, or firmware porting priority.
