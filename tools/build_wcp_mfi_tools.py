"""Compile and statically verify pure-original QNX 6.5 ARM32 mfi_cert and mfi_signer."""

import argparse
from hashlib import sha1, sha256
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_wcp_wifi_cfg import default_zig, verify_qnx65_exec


MAX_STANDALONE_BYTES = 65536
FORBIDDEN_STATIC_UNDEFS = {
    'APSMFiPlatform_CopyCertificate',
    'APSMFiPlatform_CreateSignature',
}


def resolve_qnx_sdk(sdk_lib: Path | None = None) -> tuple[Path, Path, Path]:
    repo = Path(__file__).resolve().parents[1]
    sdk_env = os.environ.get('P0916_QNX_SDK')
    sdk_dir = (sdk_lib or (Path(sdk_env) if sdk_env else (repo / 'local' / 'qnx-client-sdk'))).resolve()
    headers = next(
        (p for p in (sdk_dir / 'include', sdk_dir.parents[1] / 'usr/include') if (p / 'dlfcn.h').is_file()),
        None,
    )
    if headers is None:
        raise FileNotFoundError(f'QNX 6.5 target headers not found under {sdk_dir}')
    libc_so = sdk_dir / 'libc.so.3'
    if not libc_so.is_file():
        raise FileNotFoundError(f'Missing QNX libc.so.3: {libc_so}')
    return sdk_dir, headers, libc_so


def build_one_tool(
    src_name: str,
    out_path: Path,
    *,
    zig_bin: str,
    sdk_dir: Path,
    headers: Path,
    libc_so: Path,
) -> Path:
    repo = Path(__file__).resolve().parents[1]
    native = repo / 'native'
    src_path = native / src_name
    if not src_path.is_file():
        raise FileNotFoundError(f'Missing source file: {src_path}')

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
        obj = Path(td) / f'{src_path.stem}.o'
        subprocess.run(
            [zig_bin, 'cc', *cflags, '-c', str(src_path), '-o', str(obj)],
            check=True,
        )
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
                str(obj),
                str(libc_so),
                str(sdk_dir / 'crtend.o'),
                str(sdk_dir / 'crtn.o'),
            ],
            check=True,
        )

    size, needed, undefs = verify_qnx65_exec(out_path, libc_so)
    assert size < MAX_STANDALONE_BYTES, (
        f'Expected standalone ELF < {MAX_STANDALONE_BYTES} bytes, got {size} for {out_path}'
    )
    leaked_mfi = FORBIDDEN_STATIC_UNDEFS & set(undefs)
    assert not leaked_mfi, f'Unexpected static MFi undefs in {out_path}: {sorted(leaked_mfi)}'

    raw = out_path.read_bytes()
    print(f'PASS: Built {out_path} ({size} bytes, sha1={sha1(raw).hexdigest()}, sha256={sha256(raw).hexdigest()})')
    print(f'  QNX 6.5 ELF verified: ET_EXEC EM_ARM, DT_HASH, zero RELRO/GNU_HASH/TEXTREL, DT_NEEDED={needed}')
    print(f'  Undefs ({len(undefs)}): {", ".join(undefs)}')
    return out_path


def build_mfi_tools(
    out_cert: Path,
    out_signer: Path,
    *,
    zig: str | None = None,
    sdk_lib: Path | None = None,
) -> tuple[Path, Path]:
    zig_bin = zig or default_zig()
    sdk_dir, headers, libc_so = resolve_qnx_sdk(sdk_lib)
    cert_path = build_one_tool(
        'wcp_mfi_cert.c',
        out_cert,
        zig_bin=zig_bin,
        sdk_dir=sdk_dir,
        headers=headers,
        libc_so=libc_so,
    )
    signer_path = build_one_tool(
        'wcp_mfi_signer.c',
        out_signer,
        zig_bin=zig_bin,
        sdk_dir=sdk_dir,
        headers=headers,
        libc_so=libc_so,
    )
    return cert_path, signer_path


def main():
    repo = Path(__file__).resolve().parents[1]
    build_dir = Path(os.environ.get('WCP_BUILD_DIR') or repo / 'local').resolve()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-cert', type=Path, default=build_dir / 'mfi_cert')
    parser.add_argument('--out-signer', type=Path, default=build_dir / 'mfi_signer')
    parser.add_argument('--zig', default=None)
    parser.add_argument('--sdk-lib', type=Path, default=None)
    args = parser.parse_args()
    build_mfi_tools(args.out_cert, args.out_signer, zig=args.zig, sdk_lib=args.sdk_lib)


if __name__ == '__main__':
    main()
