# Audi MHI2 CN P0916 Native Wireless CarPlay Research Showcase

**English** | [简体中文](README.md)

This project investigates **pure-RAM native wireless Apple CarPlay** on the classic Audi **MHI2 (`MHI2_CN_AU37x_P0916` / MU0916, QNX 6.5 ARM32)** head unit—reusing the onboard Bluetooth, vehicle Wi‑Fi access point, and stock `libairplay.so (210.81)` without modifying OEM flash partitions, while preserving wired USB CarPlay.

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

Without altering OEM flash partitions, the approach focuses on pure-RAM runtime interposition and reuse of existing OEM infotainment subsystems:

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

## 2. Current Real-Vehicle Progress (2026-12-01)

- **Verified & working on real vehicle**:
  - Bluetooth iAP2 authentication and Wi‑Fi credential handover, CarPlay control session discovery, HAP pairing/verification, and `ChaCha20-Poly1305` encrypted control & event channels;
  - `800×480` H.264 main display projection, smooth MMI rotary knob control, and stable manual disconnect/reconnect & auto-reconnect via the MMI Connection Manager;
  - **Zero-stutter wireless audio across all paths**: Buffered media playback (48 kHz AAC-LC tuned for iOS Wi‑Fi burst pacing, verified with `underruns=0` on real vehicle), navigation prompts (Opus 16 kHz), and bidirectional telephony/Siri uplink (Opus 16 kHz);
  - **Zero-flash pairing persistence & graceful Bluetooth release**: Cold boots skip initial pairing via persisted identity verification, and Classic Bluetooth links are cleanly released once wireless CarPlay starts;
  - **Pure-RAM No-SIM popup suppression (verified on real vehicle)**: Eliminates the OEM "No data connection / Please insert SIM card" popup triggered when joining the vehicle AP—with zero flash writes and full preservation of iPhone 4G/5G cellular data—paired with `/ramdisk` footprint slimming (~5.5–6.0 MiB / 29–30% steady-state) verified across multi-minute continuous voice call and music sessions;
  - **Audi Virtual Cockpit cluster map projection compatibility (verified on real vehicle)**: Coexists cleanly with existing cluster projection patches in pure RAM; smooth cluster map/navigation rendering and center/cluster screen switching verified concurrently with zero-underrun 48 kHz music and 16 kHz navigation prompts;
  - **Audi Virtual Cockpit wireless Now Playing metadata & progress (verified on real vehicle)**: After ruling out the dedicated DataStream path, bidirectional iAP2 metadata subscription over the standard control-command path is now live and verified across 10+ minute real-vehicle drives with frequent track switches—correctly displaying the **Apple CarPlay source icon/title**, **3-line metadata (Title / Artist / Album)**, and **synchronized progress bar** with `underruns=0` and zero crashes;
  - **Multi-drive stability confirmed**: Multi-drive full-load sessions concurrently running main screen, Virtual Cockpit cluster map, wireless Now Playing metadata, and 48 kHz audio completed with **0 new crashes, 0 errors, `underruns=0`**, and `/ramdisk` steady at ~`29–30%`.
- **Next-phase polish & remaining items (work in progress)**:
  - **Cluster album cover art & minor 1 s remaining-time rounding polish**: Next step adds wireless album cover-art bridging alongside a +500 ms track-duration rounding tweak (fixing a minor 1 s remaining-time discrepancy between center display and cluster);
  - **Daily auto-run mode & final boundary regression**: Trigger-free daily SD startup, log rotation, and full regression checks across Siri/mic uplink, telephony, wired USB CarPlay, and OEM Bluetooth audio.

### Compatibility Progress with `chefranov/mhi2-au37x-carplay`

| Feature | Status | Notes |
| --- | --- | --- |
| **Virtual Cockpit full-screen map / navigation cluster projection** | **✅ Verified on real vehicle** | Coexists cleanly in pure RAM; smooth rendering, stable center/cluster switching, and zero-underrun concurrent audio |
| **Cluster call state & CarPlay disclaimer skip** | **✅ Compatible out of the box** | Works directly through stock OEM infotainment interfaces in wireless mode |
| **Wireless cluster Now Playing metadata & progress** | **✅ Verified on real vehicle** | Displays Apple CarPlay source icon/subtitle, 3-line Title/Artist/Album metadata, and synchronized progress across track changes with zero crashes and `underruns=0` (minor 1 s duration-rounding polish queued with cover art) |
| **Album cover art on cluster** | **📋 Next priority** | Planned extension building on the stabilized wireless control & metadata session |
| **Cluster 3D maneuver cards & phone recents/favorites/dialing** | **📋 Planned** | Wired implementation relies on USB protocol paths; wireless bridging planned after general control-session bring-up |

## 3. Public Directory Contents

This public showcase includes only standalone generic C cryptographic primitives and QNX base ABI type headers (3 source files), containing **no target firmware offsets or head-unit Hook implementations**:

| File | Description |
| --- | --- |
| `src/crypto/wcp_crypto.h` / `wcp_crypto.c` | Standalone C cryptographic primitives (SRP-6a, X25519, Ed25519, SHA-512, HKDF-SHA-512, ChaCha20-Poly1305) |
| `src/crypto/qnx65_abi.h` | Generic QNX 6.5 base types and POSIX/Socket constant definitions |

---

## 4. Referenced Projects & Attribution

Research and protocol analysis referenced the following 5 open-source projects (with specific areas credited):

1. **[joeyQuery/MHI2-wirelessCarPlay](https://github.com/joeyQuery/MHI2-wirelessCarPlay)**
   - **Referenced for**: Classic MHI2 Bluetooth iAP2 / DIO / AirPlay boundary tracing and firmware comparison notes.

2. **[korhojoa/mib2-extenders](https://github.com/korhojoa/mib2-extenders)**
   - **Referenced for**: MIB2 High (QNX) Bluetooth service lifecycle management, Wi‑Fi AP integration, and platform extension architecture.

3. **[luka-dev/mib2q-carplay-rgi](https://github.com/luka-dev/mib2q-carplay-rgi)**
   - **Referenced for**: Wireless CarPlay protocol stages (iAP2 authentication & Wi‑Fi handover parameters, Bonjour control discovery & session trigger, system integrator architecture, and stock AirPlay `210.81` pairing/streaming boundaries).

4. **[congobg/MHI2Q_WiFi_CarPlay](https://github.com/congobg/MHI2Q_WiFi_CarPlay)**
   - **Referenced for**: Stock `libairplay.so (210.81)` wireless audio relay design (`/info` audio format advertisement, stream type mapping, UDP decoding paced against the stock jitter buffer playhead into PCM, and Opus microphone uplink).

5. **[chefranov/mhi2-au37x-carplay](https://github.com/chefranov/mhi2-au37x-carplay)**
   - **Referenced for**: Audi MHI2 AU37x Virtual Cockpit cluster projection and extension project; our pure-RAM wireless CarPlay layer achieves side-by-side coexistence with it on real hardware and continues adding wireless support for its cluster features.

---

## 5. Disclaimer

- This repository is shared strictly for **personal technical learning and research** into automotive QNX systems and wireless CarPlay protocols; no plug-and-play packages or commercial solutions are provided.
- Copyright belongs exclusively to the author (GitHub: `@emotional-lau` / Weibo & Autohome: `@emotional_lau`). Unauthorized commercial use or reselling is strictly prohibited. See [LICENSE](LICENSE).
