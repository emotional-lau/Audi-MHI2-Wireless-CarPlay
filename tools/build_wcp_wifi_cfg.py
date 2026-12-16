"""Compile and statically verify the standalone QNX 6.5 ARM32 wcp_wifi_cfg helper."""

import argparse
from hashlib import sha1, sha256
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from p0916_arm_calls import Exec


def default_zig() -> str:
    env = os.environ.get('P0916_ZIG') or os.environ.get('ZIG')
    if env:
        return env
    return shutil.which('zig') or 'zig'


def verify_qnx65_exec(bin_path: Path, libc_so: Path):
    data = bin_path.read_bytes()
    assert data[:4] == b'\x7fELF', 'Not an ELF file'
    ei_class, ei_data, ei_ver, ei_osabi = struct.unpack_from('<BBBB', data, 4)
    assert (ei_class, ei_data, ei_ver, ei_osabi) == (1, 1, 1, 0), (
        f'Unexpected ELF ident: class={ei_class} data={ei_data} osabi={ei_osabi}'
    )
    e_type, e_machine, _e_ver, _entry, e_phoff, _e_shoff, _flags, _ehsz, e_phentsz, e_phnum = struct.unpack_from(
        '<HHIIIIIHHH', data, 16
    )
    assert e_type == 2 and e_machine == 40, f'Expected ET_EXEC EM_ARM, got type={e_type} machine={e_machine}'
    assert e_phentsz == 32

    loads = []
    dyn_off = dyn_sz = 0
    interp = None
    for i in range(e_phnum):
        p_type, p_off, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
            '<8I', data, e_phoff + i * e_phentsz
        )
        assert p_type != 0x6474e552, 'PT_GNU_RELRO must not be present for QNX 6.5'
        if p_type == 1:
            loads.append((p_off, p_vaddr, p_filesz, p_memsz, p_flags, p_align))
        elif p_type == 2:
            dyn_off, dyn_sz = p_off, p_filesz
        elif p_type == 3:
            interp = data[p_off:p_off + p_filesz].rstrip(b'\x00').decode('ascii')

    assert interp == '/usr/lib/ldqnx.so.2', f'Unexpected PT_INTERP: {interp!r}'
    assert len(loads) >= 2, f'Expected >=2 PT_LOAD segments, got {len(loads)}'

    def vaddr_to_off(va: int) -> int:
        for p_off, p_vaddr, p_filesz, _m, _f, _a in loads:
            if p_vaddr <= va < p_vaddr + p_filesz:
                return p_off + (va - p_vaddr)
        raise AssertionError(f'Address {va:#x} not in PT_LOAD')

    tags = {}
    needed_offs = []
    for off in range(dyn_off, dyn_off + dyn_sz, 8):
        d_tag, d_val = struct.unpack_from('<iI', data, off)
        if d_tag == 0:
            break
        if d_tag == 1:
            needed_offs.append(d_val)
        tags[d_tag] = d_val

    assert 4 in tags, 'Missing DT_HASH (4)'
    assert 0x6ffffef5 not in tags, 'DT_GNU_HASH is unsupported on QNX 6.5'
    assert 0x6ffffffe not in tags, 'DT_VERNEED must not be present on QNX 6.5'
    assert 22 not in tags, 'DT_TEXTREL must not be present'
    if 30 in tags:
        assert not (tags[30] & 0x04), 'DF_TEXTREL flag set'
        assert not (tags[30] & 0x08), 'DF_BIND_NOW flag set'

    str_off = vaddr_to_off(tags[5])
    needed = []
    for noff in needed_offs:
        end = data.find(b'\x00', str_off + noff)
        needed.append(data[str_off + noff:end].decode('ascii'))
    assert needed == ['libc.so.3'], f'Expected DT_NEEDED == ["libc.so.3"], got {needed}'

    ex_bin = Exec(bin_path)
    ex_libc = Exec(libc_so)
    libc_exports = {
        name for name, _val, _sz, _info, sec in ex_libc.symbol_table(ex_libc.sections['.dynsym'])
        if name and sec != 0
    }
    undefs = []
    missing = []
    allowed_weak = {'__cxa_finalize', '__deregister_frame_info', '__register_frame_info', '_Jv_RegisterClasses'}
    for name, _val, _sz, info, sec in ex_bin.symbol_table(ex_bin.sections['.dynsym']):
        if not name or sec != 0:
            continue
        bind = (info >> 4) & 0xf
        undefs.append(name)
        if name not in libc_exports:
            if bind == 2 and name in allowed_weak:
                continue
            missing.append(f'{name}(bind={bind})')
    undefs = sorted(set(undefs))
    assert not missing, f'Undefined symbols missing from libc.so.3: {missing}'
    return len(data), needed, undefs


def build_wifi_cfg(out_path: Path, zig: str | None = None, sdk_lib: Path | None = None) -> Path:
    repo = Path(__file__).resolve().parents[1]
    native = repo / 'native'
    zig_bin = zig or default_zig()
    sdk_env = os.environ.get('P0916_QNX_SDK')
    sdk_dir = (sdk_lib or (Path(sdk_env) if sdk_env else (repo / 'local' / 'qnx-client-sdk'))).resolve()
    headers = next(
        (p for p in (sdk_dir / 'include', sdk_dir.parents[1] / 'usr/include') if (p / 'sys/socket.h').is_file()),
        None,
    )
    if headers is None:
        raise FileNotFoundError(f'QNX 6.5 target headers not found under {sdk_dir}')
    libc_so = sdk_dir / 'libc.so.3'
    if not libc_so.is_file():
        raise FileNotFoundError(f'Missing QNX libc.so.3: {libc_so}')

    cflags = [
        '-target', 'arm-freestanding-eabi',
        '-mcpu=cortex_a9+strict_align',
        '-marm',
        '-mfloat-abi=softfp',
        '-std=c99',
        '-Os',
        '-ffreestanding',
        '-fno-pic',
        '-fno-stack-protector',
        '-fno-unwind-tables',
        '-fno-asynchronous-unwind-tables',
        '-Wall',
        '-Wextra',
        '-Werror',
        '-D__QNXNTO__',
        '-D__QNX__',
        '-D_QNX_SOURCE',
        '-D__ARM__',
        '-D__LITTLEENDIAN__',
        '-isystem', str(headers),
        '-I', str(native),
    ]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        objs = []
        for name in ('wcp_wifi_cfg_core', 'wcp_wifi_cfg'):
            obj = td_path / f'{name}.o'
            subprocess.run(
                [zig_bin, 'cc', *cflags, '-c', str(native / f'{name}.c'), '-o', str(obj)],
                check=True,
            )
            objs.append(str(obj))

        subprocess.run(
            [
                zig_bin, 'ld.lld', '-m', 'armelf',
                '--hash-style=sysv',
                '--no-rosegment',
                '--image-base=0x100000',
                '--dynamic-linker', '/usr/lib/ldqnx.so.2',
                '-z', 'norelro',
                '-z', 'max-page-size=4096',
                '-z', 'noexecstack',
                '--allow-shlib-undefined',
                '-o', str(out_path),
                str(sdk_dir / 'crt1.o'),
                str(sdk_dir / 'crti.o'),
                str(sdk_dir / 'crtbegin.o'),
                *objs,
                str(libc_so),
                str(sdk_dir / 'crtend.o'),
                str(sdk_dir / 'crtn.o'),
            ],
            check=True,
        )

    size, needed, undefs = verify_qnx65_exec(out_path, libc_so)
    raw = out_path.read_bytes()
    print(f'PASS: Built {out_path} ({size} bytes, sha1={sha1(raw).hexdigest()}, sha256={sha256(raw).hexdigest()})')
    print(f'  QNX 6.5 ELF verified: ET_EXEC EM_ARM, DT_HASH, zero RELRO/GNU_HASH/TEXTREL, DT_NEEDED={needed}')
    print(f'  Undefs ({len(undefs)}): {", ".join(undefs)}')
    return out_path


def main():
    repo = Path(__file__).resolve().parents[1]
    build_dir = Path(os.environ.get('WCP_BUILD_DIR') or repo / 'local').resolve()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=build_dir / 'wcp_wifi_cfg')
    parser.add_argument('--zig', default=None)
    parser.add_argument('--sdk-lib', type=Path, default=None)
    args = parser.parse_args()
    build_wifi_cfg(args.out, zig=args.zig, sdk_lib=args.sdk_lib)


if __name__ == '__main__':
    main()
