"""Compile and verify QNX 6.5 ARM32 libp0916_wcp_hook.so.

Usage:
    py -3.12 tools/build_wcp_hook_so.py [--out PATH] [--zig PATH]
"""

import argparse
import concurrent.futures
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
from wcp_profiles import ALL_PROFILES, resolve_profile, write_generated_profile


def default_zig() -> str:
    env = os.environ.get('P0916_ZIG') or os.environ.get('ZIG')
    if env:
        return env
    return shutil.which('zig') or 'zig'


ZIG_DEFAULT = default_zig()
BUILD_DIR = Path(os.environ.get('WCP_BUILD_DIR') or Path(__file__).resolve().parents[1] / 'local').resolve()
HOOK_PATH = BUILD_DIR / 'libp0916_wcp_hook.so'

EXPECTED_EXPORTS = {
    'HTTPServerCreate',
    'HTTPServerSetDispatchQueue',
    'HTTPMessageReadMessage',
    'SocketWriteData',
    'AirPlayGetFeatures',
    'TXTRecordSetValue',
    'AirPlayCopyServerInfo',
    'AirPlayReceiverSessionSetup',
    'AirPlayReceiverSessionTearDown',
    'AirPlayReceiverSessionSetNightMode',
    'HTTPClientCreateWithSocket',
    'AirPlayReceiverSessionScreen_SetSecurityInfo',
    'AirPlayReceiverSessionScreen_ProcessFrames',
    'SocketRecvFrom',
    'sendto',
    'close',
    '_ZnwjRKSt9nothrow_t',
    '_ZdlPv',
    'CFObjectSetPropertyCString',
    '_ZN4util20SharedPtrDefaultBaseaSERKS0_',
    'bind',
    'DNSServiceRegister',
    'RTPJitterBufferInit',
}

# Verified directly from stock P0916 ELFs (libairplay.so, libcarplay_hook.so, dio_manager) + QNX 6.5 libc/libsocket.
ALLOWED_QNX_UNDEFS = {
    'malloc', 'calloc', 'realloc', 'free',
    'memcpy', 'memmove', 'memset', 'memcmp', 'memchr',
    'strlen', 'strcmp', 'strncmp', 'strcpy', 'strncpy', 'strchr', 'strstr', 'strdup',
    'snprintf', 'vsnprintf',
    'fopen', 'fread', 'fwrite', 'fflush', 'fclose', 'rename', 'unlink', 'mkdir', 'chmod', 'open64',
    'close', 'read', 'write', 'recv', 'recvfrom', 'send', 'sendto', 'getsockopt', 'setsockopt', 'bind', 'listen', 'accept', 'connect', 'shutdown',
    'socket', 'poll',
    'if_nametoindex',
    'getenv', 'getpid', 'usleep', 'sleep', 'clock_gettime', '__get_errno_ptr', 'dlsym',
    'pthread_mutex_lock', 'pthread_mutex_unlock', 'pthread_once', 'pthread_create', 'pthread_detach', 'pthread_join',
}

CFLAGS = [
    '-target', 'arm-linux-gnueabi',
    '-mcpu=cortex_a9+strict_align',
    '-marm',
    '-mfloat-abi=soft',
    '-Os',
    '-fPIC',
    '-fvisibility=hidden',
    '-ffreestanding',
    '-fno-builtin',
    '-fno-stack-protector',
    '-fno-unwind-tables',
    '-fno-asynchronous-unwind-tables',
    '-fno-ident',
    '-Wall',
    '-Wextra',
    '-Werror',
]


def verify_qnx65_so(so_path: Path):
    data = so_path.read_bytes()
    assert data[:4] == b'\x7fELF', 'Not an ELF file'
    ei_class, ei_data, ei_ver, ei_osabi = struct.unpack_from('<BBBB', data, 4)
    assert (ei_class, ei_data, ei_ver, ei_osabi) == (1, 1, 1, 0), (
        f'Unexpected ELF ident: class={ei_class} data={ei_data} osabi={ei_osabi}'
    )
    e_type, e_machine, _e_ver, _entry, e_phoff, e_shoff, _flags, _ehsz, e_phentsz, e_phnum = struct.unpack_from(
        '<HHIIIIIHHH', data, 16
    )
    assert e_type == 3 and e_machine == 40, f'Expected ET_DYN EM_ARM, got type={e_type} machine={e_machine}'
    assert e_phentsz == 32

    loads = []
    dyn_off = dyn_sz = 0
    for i in range(e_phnum):
        p_type, p_off, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
            '<8I', data, e_phoff + i * e_phentsz
        )
        assert p_type != 0x6474e552, 'PT_GNU_RELRO must not be present for QNX 6.5'
        if p_type == 1:
            loads.append((p_vaddr, p_memsz, p_flags, p_align))
            assert p_align == 0x1000, f'PT_LOAD p_align must be 0x1000, got {p_align:#x}'
        elif p_type == 2:
            dyn_off, dyn_sz = p_off, p_filesz
    assert len(loads) == 2, f'Expected exactly 2 PT_LOAD segments, got {len(loads)}: {loads}'
    assert loads[0][0] == 0 and (loads[0][2] & 5) == 5 and not (loads[0][2] & 2)
    assert (loads[1][2] & 6) == 6

    tags = {}
    needed = []
    for off in range(dyn_off, dyn_off + dyn_sz, 8):
        d_tag, d_val = struct.unpack_from('<iI', data, off)
        if d_tag == 0:
            break
        if d_tag == 1:
            needed.append(d_val)
        tags[d_tag] = d_val
    assert not needed, f'Expected zero DT_NEEDED entries, found {len(needed)}'
    assert 4 in tags, 'Missing DT_HASH (4)'
    assert 0x6ffffef5 not in tags, 'DT_GNU_HASH is unsupported on QNX 6.5'
    assert 0x6ffffffe not in tags, 'DT_VERNEED must not be present on QNX 6.5'
    assert 22 not in tags, 'DT_TEXTREL must not be present'
    if 30 in tags:
        assert not (tags[30] & 0x04), 'DF_TEXTREL flag set'
        assert not (tags[30] & 0x08), 'DF_BIND_NOW flag set'

    ex = Exec(so_path)
    dynsym = ex.sections['.dynsym']
    exports = set()
    undefs = set()
    for name, _val, _sz, info, sec in ex.symbol_table(dynsym):
        if not name:
            continue
        bind = (info >> 4) & 0xf
        if sec == 0:
            undefs.add(name)
        elif bind in (1, 2):
            exports.add(name)

    assert exports == EXPECTED_EXPORTS, (
        f'Export mismatch! extra={sorted(exports - EXPECTED_EXPORTS)} '
        f'missing={sorted(EXPECTED_EXPORTS - exports)}'
    )
    bad_undefs = sorted(u for u in undefs if u not in ALLOWED_QNX_UNDEFS)
    assert not bad_undefs, f'Unexpected non-QNX6.5 undefined symbols: {bad_undefs}'
    return len(data), sorted(exports), sorted(undefs)


FAAD_UNITS = (
    'bits', 'cfft', 'common', 'decoder', 'drc', 'error', 'filtbank', 'huffman', 'is',
    'mdct', 'mp4', 'ms', 'output', 'pns', 'pulse', 'specrec', 'syntax', 'tns',
)
FAAD_DEFINES = [
    '-DFIXED_POINT=1', '-DLC_ONLY_DECODER=1', '-DDISABLE_SBR=1', '-DFAAD_EMBEDDED=1',
    '-DHAVE_STDINT_H=1', '-DHAVE_STRING_H=1', '-DHAVE_MEMCPY=1', '-DPACKAGE_VERSION="2.11.4"',
    '-fwrapv', '-fno-strict-aliasing', '-Wframe-larger-than=16384',
]
OPUS_DEFINES = [
    '-DOPUS_BUILD=1',
    '-DFIXED_POINT=1',
    '-DUSE_ALLOCA=1',
    '-DVAR_ARRAYS=1',
    '-DDISABLE_FLOAT_API=1',
    '-DHAVE_LRINTF=0',
    '-DHAVE_LRINT=0',
]
THIRD_PARTY_WARN_FLAGS = [
    '-Wno-unused-parameter',
    '-Wno-sign-compare',
    '-Wno-shift-negative-value',
    '-Wno-unused-function',
    '-Wno-unused-variable',
    '-Wno-unknown-pragmas',
    '-Wno-error',
]


def codec_compile_specs(native: Path) -> list[tuple[Path, list[str], str]]:
    tp = native / 'third_party'
    faad_dir = tp / 'faad2'
    opus_dir = tp / 'opus'
    specs: list[tuple[Path, list[str], str]] = []

    faad_flags = FAAD_DEFINES + ['-I', str(faad_dir / 'include'), '-I', str(faad_dir / 'libfaad')] + THIRD_PARTY_WARN_FLAGS
    for name in FAAD_UNITS:
        specs.append((faad_dir / 'libfaad' / f'{name}.c', faad_flags, f'faad2_{name}'))

    opus_incs = [
        '-I', str(opus_dir / 'include'),
        '-I', str(opus_dir / 'celt'),
        '-I', str(opus_dir / 'silk'),
        '-I', str(opus_dir / 'silk' / 'fixed'),
        '-I', str(opus_dir / 'src'),
    ]
    opus_srcs = (
        [p for p in sorted((opus_dir / 'celt').glob('*.c')) if p.name != 'opus_custom_demo.c'] +
        sorted((opus_dir / 'silk').glob('*.c')) +
        sorted((opus_dir / 'silk' / 'fixed').glob('*.c')) +
        [opus_dir / 'src' / n for n in ('opus.c', 'opus_decoder.c', 'opus_encoder.c', 'repacketizer.c', 'extensions.c')]
    )
    for src in opus_srcs:
        specs.append((src, OPUS_DEFINES + opus_incs + THIRD_PARTY_WARN_FLAGS, f'opus_{src.parent.name}_{src.stem}'))
    return specs


def compile_cached_codec_objs(repo: Path, zig: str, specs: list[tuple[Path, list[str], str]],
                              *, host_flags: list[str] | None = None) -> list[str]:
    flags = CFLAGS if host_flags is None else host_flags
    cache_dir = BUILD_DIR / ('codec-obj-cache' if host_flags is None else 'host-obj-cache')
    cache_dir.mkdir(parents=True, exist_ok=True)
    zig_ver = subprocess.check_output([zig, 'version'], text=True).strip()
    header_keys = {}
    tp = repo / 'native' / 'third_party'
    for codec in ('faad2', 'opus'):
        digest = sha256(repr((flags, zig_ver, sys.platform, os.environ.get('PROCESSOR_ARCHITECTURE'))).encode())
        for path in sorted((tp / codec).rglob('*.h')):
            digest.update(path.relative_to(tp).as_posix().encode())
            digest.update(sha256(path.read_bytes()).digest())
        header_keys[codec] = digest.hexdigest()

    def ensure_one(item: tuple[Path, list[str], str]) -> str:
        src, extra_flags, tag = item
        src_sha = sha256(src.read_bytes()).hexdigest()[:16]
        codec = src.relative_to(tp).parts[0]
        flg_sha = sha256((repr(extra_flags) + header_keys[codec]).encode()).hexdigest()[:16]
        obj = cache_dir / f'{tag}.{src_sha}.{flg_sha}.o'
        if obj.is_file():
            return str(obj)
        tmp_obj = cache_dir / f'{tag}.{src_sha}.{flg_sha}.{os.getpid()}.tmp.o'
        subprocess.run([zig, 'cc', *flags, *extra_flags, '-c', str(src), '-o', str(tmp_obj)], check=True)
        os.replace(tmp_obj, obj)
        return str(obj)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(ensure_one, specs))


def default_hook_path(profile: str = 'p0916') -> Path:
    resolve_profile(profile)
    if profile == 'p0916':
        return HOOK_PATH
    return BUILD_DIR / profile / 'libp0916_wcp_hook.so'


def build_hook_so(out_path: Path, zig: str = ZIG_DEFAULT, *, profile: str = 'p0916') -> Path:
    prof = resolve_profile(profile)
    repo = Path(__file__).resolve().parents[1]
    native = repo / 'native'
    exports_map = native / 'wcp_hook.exports.map'
    out_path.parent.mkdir(parents=True, exist_ok=True)

    sources = [
        native / 'wcp_aeabi_div.c',
        native / 'wcp_crypto.c',
        native / 'wcp_pairing.c',
        native / 'wcp_ctrl_client.c',
        native / 'wcp_audio_relay.c',
        native / 'wcp_altscreen_relay.c',
        native / 'wcp_carplay_bus.c',
        native / 'wcp_iap_channel.c',
        native / 'wcp_stock210_hook.c',
    ]
    codec_objs = compile_cached_codec_objs(repo, zig, codec_compile_specs(native))
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        write_generated_profile(prof, td_path)
        own_incs = [
            '-DWCP_USE_GENERATED_PROFILE=1',
            f'-D{prof.c_macro}=1',
            '-I', str(td_path),
            '-I', str(native),
            '-I', str(native / 'third_party' / 'opus' / 'include'),
        ]
        objs = list(codec_objs)
        for src in sources:
            obj = td_path / (src.stem + '.o')
            subprocess.run([
                zig, 'cc', *CFLAGS,
                *own_incs,
                '-c', str(src), '-o', str(obj),
            ], check=True)
            objs.append(str(obj))

        subprocess.run([
            zig, 'ld.lld', '-shared',
            '--hash-style=sysv',
            '--no-rosegment',
            '--allow-shlib-undefined',
            '-z', 'norelro',
            '-z', 'max-page-size=0x1000',
            '-z', 'common-page-size=0x1000',
            '-z', 'text',
            '-z', 'noexecstack',
            '-soname', 'libp0916_wcp_hook.so',
            f'--version-script={exports_map}',
            *objs,
            '-o', str(out_path),
        ], check=True)

    size, exports, undefs = verify_qnx65_so(out_path)
    raw = out_path.read_bytes()
    print(f'PASS: Built {out_path} [profile={prof.name}] ({size} bytes, sha1={sha1(raw).hexdigest()}, sha256={sha256(raw).hexdigest()})')
    print(f'  QNX 6.5 ELF verified: 2 PT_LOAD, DT_HASH, zero DT_NEEDED/RELRO/TEXTREL/VERNEED')
    print(f'  Exports ({len(exports)}): {", ".join(exports)}')
    print(f'  Undefs ({len(undefs)}): {", ".join(undefs)}')
    return out_path


def main():
    parser = argparse.ArgumentParser(description='Build and verify libp0916_wcp_hook.so')
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--out', type=Path, default=None)
    parser.add_argument('--zig', default=ZIG_DEFAULT)
    args = parser.parse_args()
    out_path = args.out if args.out is not None else default_hook_path(args.profile)
    build_hook_so(out_path, args.zig, profile=args.profile)


if __name__ == '__main__':
    main()
