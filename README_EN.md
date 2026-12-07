# Audi MHI2 CN P0916 Native Wireless CarPlay Research Showcase

**English** | [简体中文](README.md)

This project investigates **native wireless Apple CarPlay** on the classic Audi **MHI2 (`MHI2_CN_AU37x_P0916` / MU0916, QNX 6.5 ARM32)** head unit—reusing onboard Bluetooth, the vehicle Wi‑Fi access point, and stock `libairplay.so (210.81)`. Starting from pure-RAM research, the project has now evolved into a **minimal-footprint, 100% cleanly reversible cardless cold-boot auto-start** build while preserving OEM wired USB CarPlay and Bluetooth audio/telephony.

> [!WARNING]
> **Copyright & Anti-Commercialization Notice**
>
> All copyrights to the original research notes, documentation, and source code in this repository belong exclusively to the author (**GitHub: `@emotional-lau` / Weibo & Autohome: `@emotional_lau`**), All Rights Reserved.
>
> **Unauthorized commercialization of any kind is strictly prohibited** (including reselling source code or builds, paid installation/flashing services, commercial bundling, or for-profit redistribution). Viewing and discussion are permitted strictly for personal, non-commercial study provided this notice remains intact. See [LICENSE](LICENSE).

---

> [!IMPORTANT]
> **Public Repository Scope (Research Showcase)**
>
> - **This is an incomplete, work-in-progress research showcase intended strictly for technical discussion and learning.**
> - To prevent commercial cloning and unauthorized reselling, **this public repository contains only architecture documentation, progress tracking, and standalone firmware-independent C cryptographic primitives (`src/crypto/`)**.
> - All head-unit-specific components—including `libairplay.so` / `dio_manager` object layouts and fixed addresses, runtime Hook implementations, HAP pairing/control state machines, the wireless audio relay, Bluetooth iAP2/RFCOMM integration, build/graft toolchains, and vehicle deployment frameworks—**are kept in a private repository and are not distributed publicly**.

---

## 1. High-Level Architecture Concept

Evolving cleanly from zero-flash pure-RAM trials to the reversible cardless auto-start architecture, the design centers on low-footprint runtime interposition and reuse of existing OEM infotainment subsystems:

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

## 2. Current Real-Vehicle Progress (2026-12-07)

- **Verified & working on real vehicle**:
  - Bluetooth iAP2 authentication and Wi‑Fi credential handover, CarPlay control session discovery, HAP pairing/verification, and `ChaCha20-Poly1305` encrypted control & event channels;
  - `800×480` H.264 main display projection, smooth MMI rotary knob control, reconnect state split-brain recovery & startup UI responsiveness (eliminating Connection Manager uncheckable deadlocks and first-30s startup I/O contention), and stable manual/auto-reconnect via the MMI Connection Manager;
  - **Zero-stutter, deadlock-resistant wireless audio across all paths**: Buffered media playback (48 kHz AAC-LC tuned for iOS Wi‑Fi burst pacing and concurrent navigation with expanded buffering and stall recovery—verified with `underruns=0` across repeated media ↔ nav ↔ telephony stream switches), navigation prompts (Opus 16 kHz), and bidirectional telephony/Siri uplink (Opus 16 kHz);
  - **Zero-flash pairing persistence & graceful Bluetooth release**: Cold boots skip initial pairing via persisted identity verification, and Classic Bluetooth links are cleanly released once wireless CarPlay starts;
  - **Pure-RAM No-SIM popup suppression (verified on real vehicle)**: Eliminates the OEM "No data connection / Please insert SIM card" popup triggered when joining the vehicle AP—with zero flash writes and full preservation of iPhone 4G/5G cellular data—paired with `/ramdisk` footprint slimming (~5.5–6.0 MiB / 29–30% steady-state) verified across multi-minute continuous voice call and music sessions;
  - **Audi Virtual Cockpit cluster map projection compatibility (verified on real vehicle)**: Coexists cleanly with existing cluster projection patches in pure RAM; smooth cluster map/navigation rendering and center/cluster screen switching verified concurrently with zero-underrun 48 kHz music and 16 kHz navigation prompts;
  - **Audi Virtual Cockpit wireless Now Playing metadata & 1 Hz smooth progress (verified on real vehicle)**: Bidirectional iAP2 metadata subscription over the standard control-command path is paired with 1 Hz monotonic clock smoothing, track-duration rounding alignment, and cold-boot discovery race hardening—consistently launching straight into the **Apple CarPlay source icon/title**, **3-line metadata (Title / Artist / Album)**, and **jitter-free synchronized progress bar** with `underruns=0` and zero crashes;
  - **Audi Virtual Cockpit wireless cellular signal indicator & clean restore (verified on real vehicle)**: Live iPhone cellular signal bars update dynamically in the cluster status bar and cleanly revert to OEM state upon wireless CarPlay disconnect;
  - **Audi Virtual Cockpit wireless album cover art (verified on real vehicle)**: Wireless artwork transfer bridging and upstream cluster module callback-rebind compatibility fixes are verified across 10+ consecutive track switches—every track's album cover updates live, remaining resilient across Siri voice handovers and screen toggles;
  - **Audi Virtual Cockpit wireless 3D turn-by-turn maneuver cards (RGI, verified on real vehicle)**: Wireless Route Guidance Indication (RGI) events and cluster maneuver card rendering verified across 20+ minute continuous navigation drives with hundreds of live updates near wired fluidity and clean reset on route cancel, concurrent with cluster map and zero-underrun audio;
  - **Audi Virtual Cockpit wireless telephony suite (Phases 1 & 2 verified on real vehicle)**: Full cluster phone integration covering recent calls list, cluster dial-out, incoming/outgoing/active call status popups, post-hangup refresh, bidirectional cluster call controls (mute/hold/resume/answer/hangup with instant response), and **automatic dynamic multi-timezone + DST synchronization** tracking live phone timezone changes;
  - **Cardless cold-boot auto-start & ultra-low RAM footprint (Phase 1 verified on real vehicle)**: Transitioned to a minimal-footprint auto-start setup where wireless CarPlay and the full Virtual Cockpit extension stack launch automatically on cold boot with the SD card removed; includes real-time audio scheduling priority / initial prefill tuning and cold-boot headlight night-mode synchronization, drops `/ramdisk` steady-state usage from ~30% down to **`~2%`**, and supports 100% byte-accurate clean restoration back to OEM stock state;
  - **Dedicated GEM Green Engineering Menu control page (verified on real vehicle)**: Built-in on-screen control console providing live subsystem diagnostics (including real-time `/ramdisk` capacity/usage and active service status), Wireless CarPlay vs. OEM Wired mode toggling (without disturbing No-SIM popup suppression), one-click sanitized log export to SD card, and pairing store backup & reset—each with clear running-state and completion prompts;
  - **Multi-drive stability confirmed**: Multi-drive full-load sessions concurrently running main screen, Virtual Cockpit cluster map, RGI maneuver cards, wireless Now Playing metadata & cover art, bidirectional telephony with dynamic timezone sync, signal bars, and 48 kHz audio completed with **0 new crashes, 0 errors, zero-underrun steady audio**, and `/ramdisk` down to **`~2%`** in cardless auto-start mode.
  - **Phase 2 — Generalization & Multi-Device Bluetooth Support (Steps 2A–2C verified on real vehicle)**:
    - **Dynamic onboard Wi‑Fi credential & AP-state discovery**: Dynamically resolves and cross-verifies head-unit Wi‑Fi credentials and AP activation state at runtime, eliminating manual password files while silently pausing when vehicle Wi‑Fi is turned off and auto-resuming when re-enabled;
    - **Dynamic local Bluetooth identity & adaptive Wi‑Fi IE slot selection**: Dynamically reads the head-unit Bluetooth address and accessory identification metadata at runtime and selects a free Wi‑Fi Vendor IE slot automatically, eliminating per-vehicle static configuration files;
    - **Multi-device Bluetooth compatibility**: Removes single-device whitelist constraints while retaining strict authenticated & encrypted ACL security gating, filtering out non-CarPlay peripherals, prioritizing the last connected iPhone with a 12 s grace window and persistent priority memory, and safely capturing sanitized live peer device names.
- **Next-phase roadmap (work in progress)**:
  - **Phase 2 wrap-up — Live device-name presentation & wired-USB priority yield**: Present the active wireless peer's sanitized device name on screen and yield gracefully to OEM wired USB CarPlay whenever a cable is plugged in (auto-resuming wireless on unplug);
  - **Final boundary regression & documentation**: Comprehensive regression validation across Siri/mic uplink, multi-call handling, wired USB CarPlay, and OEM Bluetooth audio/telephony fallback, alongside ongoing public documentation updates;
  - **Firmware check & future beta sign-up (hobby project, no ETA)**: Running a classic **Harman MHI2 (NVIDIA Tegra, `MHI2_*` train — not Qualcomm `MHI2Q_*`)** with factory Wi‑Fi (`uap0`), working OEM wired CarPlay, and M.I.B.? Drop your car and firmware train in [GitHub Discussions](https://github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay/discussions) — no files needed right now. No prebuilt binaries are hosted here; future test builds will be shared privately for free personal testing only.

### Compatibility Progress with `chefranov/mhi2-au37x-carplay`

| Feature | Status | Notes |
| --- | --- | --- |
| **Virtual Cockpit full-screen map / navigation cluster projection** | **✅ Verified on real vehicle** | Coexists cleanly in pure RAM; smooth rendering, stable center/cluster switching, and zero-underrun concurrent audio |
| **Cluster call popups & bidirectional call controls** | **✅ Verified on real vehicle** | Live incoming/outgoing/active call popups, CarPlay disclaimer skip, and cluster-side answer/hangup/mute/hold controls all verified on car |
| **Wireless cluster Now Playing metadata & 1 Hz smooth progress** | **✅ Verified on real vehicle** | Cold-boot-hardened direct entry into Apple CarPlay source with 3-line Title/Artist/Album metadata, 1 Hz clock smoothing, duration-rounding alignment, zero crashes, and `underruns=0` |
| **Cluster cellular signal bars** | **✅ Verified on real vehicle** | Live iPhone cellular bars in the cluster top bar with clean OEM state restoration on disconnect |
| **Album cover art on cluster** | **✅ Verified on real vehicle** | Live wireless artwork transfer updating cleanly on every track skip across continuous multi-track drives |
| **Cluster 3D maneuver cards (RGI)** | **✅ Verified on real vehicle** | 20+ minute continuous navigation tested near wired smoothness, with clean reset on route cancellation |
| **Cluster phone recents, dialing & dynamic timezone** | **✅ Verified on real vehicle** | Recent calls list, cluster dial-out, post-call refresh, and automatic multi-timezone + DST synchronization all verified on real vehicle |

## 3. Public Directory Contents

This public showcase includes only standalone generic C cryptographic primitives and QNX base ABI type headers (3 source files), containing **no target firmware offsets or head-unit Hook implementations**:

| File | Description |
| --- | --- |
| `src/crypto/wcp_crypto.h` / `wcp_crypto.c` | Standalone C cryptographic primitives (SRP-6a, X25519, Ed25519, SHA-512, HKDF-SHA-512, ChaCha20-Poly1305) |
| `src/crypto/qnx65_abi.h` | Generic QNX 6.5 base types and POSIX/Socket constant definitions |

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
   - **Referenced for**: Audi MHI2 AU37x Virtual Cockpit cluster projection and extension project; our pure-RAM wireless CarPlay layer achieves side-by-side coexistence with it on real hardware and continues adding wireless support for its cluster features.

6. **[Mr-MIBonk/M.I.B._More-Incredible-Bash](https://github.com/Mr-MIBonk/M.I.B._More-Incredible-Bash)**
   - **Referenced for**: MIB2 community maintenance and green-menu custom-script framework (`Run Custom Script` installation entry point and tooling foundation).

Special thanks also go to **Antigravity (AI collaborator)** for continuous in-depth technical collaboration across protocol research, offline QNX/ARM32 build and emulation verification, audio/protocol troubleshooting, and documentation maintenance.

> All references above are strictly limited to public protocol specifications and architectural research; all source code in this repository is independently developed from scratch (clean-room) with no third-party GPLv3 code copied or linked.

---

## 5. Disclaimer

- This repository is shared strictly for **personal technical learning and research** into automotive QNX systems and wireless CarPlay protocols; no plug-and-play packages or commercial solutions are provided.
- Copyright belongs exclusively to the author (GitHub: `@emotional-lau` / Weibo & Autohome: `@emotional_lau`). Unauthorized commercial use or reselling is strictly prohibited. See [LICENSE](LICENSE).
