"""Audit and build the RAM-only No-SIM popup suppression candidate for P0916 connectionmanager."""

import argparse
from hashlib import sha1, sha256
from pathlib import Path
import struct

from build_btstack_probe import read_segments
from p0916_arm_calls import Exec, signed
from wcp_profiles import ALL_PROFILES, resolve_profile


EXPECTED_CM_SIZE = 758431
EXPECTED_CM_SHA1 = '34ba56a1f48400f2bb5a9421d16c19422d6a1df3'
EXPECTED_CM_SHA256 = 'fc97d4fe20d1a3e8adcf73ab7a00e47baa98552689934fbf8823f6da8417104b'

CM_PROVEN_WORDS = {
    # WLAN::updateWlanClients entry
    0x160c80: 0xe92d4ff0,  # push {r4-r11, lr}
    # DSIWLAN::updateNodeList call site (vtable +0x3c); return value unused
    0x16104c: 0xe59d0024,  # ldr r0, [sp, #0x24]
    0x161050: 0xe59d1034,  # ldr r1, [sp, #0x34]
    0x161054: 0xe3a02001,  # mov r2, #1
    0x161058: 0xe5903000,  # ldr r3, [r0]
    0x16105c: 0xe593303c,  # ldr r3, [r3, #0x3c]
    0x161060: 0xe12fff33,  # blx r3 -> patched to nop (0xe1a00000)
    0x161064: 0xe59d0034,  # ldr r0, [sp, #0x34]
    0x161068: 0xebfeb941,  # bl ...
    # WlanService client count push helper entry
    0x1328f8: 0xe59030cc,  # ldr r3, [r0, #0xcc] -> patched to bx lr (0xe12fff1e)
    0x1328fc: 0xe59f2068,  # ldr r2, [pc, #0x68]
    0x132900: 0xe3530000,  # cmp r3, #0
    0x132904: 0xe92d4010,  # push {r4, lr}
    0x132910: 0x08bd8010,  # popeq {r4, pc}
    # Sole caller of 0x1328f8
    0x16e22c: 0xe596015c,  # ldr r0, [r6, #0x15c]
    0x16e230: 0xebff11b0,  # bl 0x1328f8
    0x16e234: 0xe1a00006,  # mov r0, r6
}

CM_PATCHES = {
    0x161060: (0xe12fff33, 0xe1a00000),  # blx r3 -> nop
    0x1328f8: (0xe59030cc, 0xe12fff1e),  # ldr r3, [r0, #0xcc] -> bx lr
}

WLANSERVICE_COUNT_FUNC = 0x1328f8
WLANSERVICE_COUNT_CALLER = 0x16e230


def verify(stock_path: Path, *, profile: str = 'p0916') -> bytes:
    """Verify stock connectionmanager identity, ELF layout, anchors, and caller uniqueness."""
    cm = resolve_profile(profile).cm
    data = stock_path.read_bytes()
    if len(data) != cm.size:
        raise ValueError(f'connectionmanager size {len(data)} != expected {cm.size}')
    if sha1(data).hexdigest() != cm.sha1:
        raise ValueError('connectionmanager SHA-1 mismatch')
    if sha256(data).hexdigest() != cm.sha256:
        raise ValueError('connectionmanager SHA-256 mismatch')

    segments = read_segments(data)
    if len(segments) != 5:
        raise ValueError(f'connectionmanager segment count {len(segments)} != 5')
    rx = segments[2]
    if rx.kind != 1 or rx.offset != 0x0 or rx.address != 0x100000 or rx.flags != 5 or rx.file_size != cm.rx_file_size:
        raise ValueError(f'unexpected connectionmanager RX segment: {rx}')

    exe = Exec(stock_path)
    for addr, expected in cm.proven_words.items():
        actual = exe.word(addr)
        if actual != expected:
            raise ValueError(f'connectionmanager {addr:#x}: actual {actual:#x} != expected {expected:#x}')

    # Verify count helper has only one direct B/BL caller across the entire RX segment.
    direct_callers = []
    for off in range(rx.offset, rx.offset + rx.file_size, 4):
        word = struct.unpack_from('<I', data, off)[0]
        if (word & 0x0e000000) == 0x0a000000:
            va = rx.address + (off - rx.offset)
            target = (va + 8 + (signed(word & 0xffffff, 24) << 2)) & 0xffffffff
            if target == cm.count_func:
                direct_callers.append(va)
    if direct_callers != [cm.count_caller]:
        raise ValueError(f'unexpected direct callers of {cm.count_func:#x}: {[hex(a) for a in direct_callers]}')

    # Verify zero 32-bit pointer/vtable/literal references to count helper in the whole binary.
    needle = struct.pack('<I', cm.count_func)
    if data.count(needle) != 0:
        raise ValueError(f'unexpected literal/vtable references to {cm.count_func:#x}')

    # Verify exactly 4 /etc/pf.* strings in the entire stock binary and match expected offsets.
    if len(cm.pf_path_patches) != 4 or data.count(b'/etc/pf.') != len(cm.pf_path_patches):
        raise ValueError(
            f'unexpected /etc/pf. count {data.count(b"/etc/pf.")} != expected {len(cm.pf_path_patches)}'
        )
    for off, orig_bytes, new_bytes in cm.pf_path_patches:
        if len(orig_bytes) != len(new_bytes):
            raise ValueError(f'PF path patch length mismatch at {off:#x}')
        if not (rx.offset + 2 <= off and off + len(orig_bytes) <= rx.offset + rx.file_size):
            raise ValueError(f'PF path patch {off:#x} outside RX segment')
        if data[off - 2:off] != b'-f':
            raise ValueError(f'PF path patch {off:#x}: missing -f prefix')
        if data[off:off + len(orig_bytes)] != orig_bytes:
            raise ValueError(
                f'PF path patch {off:#x}: actual {data[off:off + len(orig_bytes)]!r} != expected {orig_bytes!r}'
            )

    return data


def build_cm_nosim(stock_path: Path, *, profile: str = 'p0916') -> bytes:
    """Build the No-SIM + /tmp/pf.* redirected connectionmanager candidate (19 changed bytes)."""
    cm = resolve_profile(profile).cm
    stock = verify(stock_path, profile=profile)
    segments = read_segments(stock)
    rx = segments[2]
    out = bytearray(stock)

    for va, (expected, replacement) in cm.patches.items():
        if not (rx.address <= va and va + 4 <= rx.address + rx.file_size):
            raise ValueError(f'patch address {va:#x} outside RX segment')
        off = rx.offset + (va - rx.address)
        actual = struct.unpack_from('<I', out, off)[0]
        if actual != expected:
            raise ValueError(f'patch site {va:#x}: actual {actual:#x} != expected {expected:#x}')
        struct.pack_into('<I', out, off, replacement)

    for off, orig_bytes, new_bytes in cm.pf_path_patches:
        if bytes(out[off:off + len(orig_bytes)]) != orig_bytes:
            raise ValueError(f'PF path site {off:#x} mismatch before patch')
        out[off:off + len(new_bytes)] = new_bytes

    result = bytes(out)
    if len(result) != cm.size:
        raise ValueError('patched size mismatch')
    if read_segments(result) != segments:
        raise ValueError('patched ELF program headers changed')
    if result[24:28] != stock[24:28]:
        raise ValueError('patched ELF entry point changed')
    if result.count(b'/etc/pf.') != 0:
        raise ValueError(f'remaining /etc/pf. strings after patch: {result.count(b"/etc/pf.")}')
    if result.count(b'-f/tmp/pf.') != len(cm.pf_path_patches):
        raise ValueError(
            f'unexpected -f/tmp/pf. count after patch: {result.count(b"-f/tmp/pf.")} != {len(cm.pf_path_patches)}'
        )

    changed_offsets = [i for i, (a, b) in enumerate(zip(stock, result)) if a != b]
    expected_offsets = list(cm.expected_changed_offsets)
    if changed_offsets != expected_offsets:
        raise ValueError(f'unexpected changed byte offsets: {[hex(o) for o in changed_offsets]}')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock_cm', type=Path, help='stock connectionmanager binary')
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--out', type=Path, help='output path for CM_TRIAL.EXE')
    args = parser.parse_args()

    prof = resolve_profile(args.profile)
    if args.out is None:
        verify(args.stock_cm, profile=args.profile)
        print(
            f'Verified {len(prof.cm.proven_words)} connectionmanager {prof.name} anchors '
            f'and single caller {prof.cm.count_caller:#x}.'
        )
    else:
        blob = build_cm_nosim(args.stock_cm, profile=args.profile)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_bytes(blob)
        print(f'Built CM_TRIAL.EXE ({prof.name}): {len(blob)} bytes, sha1={sha1(blob).hexdigest()}')


if __name__ == '__main__':
    main()
