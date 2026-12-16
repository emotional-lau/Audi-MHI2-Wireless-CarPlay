# FAAD2 AAC-LC decoder

[FAAD2 2.11.4](https://github.com/knik0/faad2/releases/tag/2.11.4)
is distributed under GPL-2.0-or-later. See [COPYING](COPYING) and [README](README).

Code from FAAD2 is copyright (c) Nero AG, www.nero.com

- Upstream commit `e8e76f0a44db45aed773a3f62fe35a63c867a738`
- [Source archive](https://codeload.github.com/knik0/faad2/tar.gz/refs/tags/2.11.4)
- Archive SHA-256 `ee479ccbae4a8387ab696e6f21a481bd83fe3881471cafa81b4ae59d7d3aed43`

## Embedded build

The source list in `tools/build_wcp_hook_so.py` selects 18 decoder translation
units and their headers. The build defines `FIXED_POINT`, `LC_ONLY_DECODER`,
`DISABLE_SBR` and `FAAD_EMBEDDED`. It omits the front end, containers, DRM,
SBR, PS and other optional profiles. The caller supplies raw access units
and a 48 kHz stereo AudioSpecificConfig.

## Local changes on 2026-12-16

- `include/neaacdec.h` leaves NEAACDECAPI empty for the embedded build.
  The ARM build uses hidden visibility and a linker export map. Windows
  retains the original structure packing.
- `libfaad/fixed.h` selects the portable fixed-point C path on ARM in this build.

All other included upstream files are unchanged. Keep this notice and the
upstream license with the sources. The upstream README also describes the
limits of the copyright license regarding patents.
