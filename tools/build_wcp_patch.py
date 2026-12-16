"""Build the QNX 6.5 wcp_patch tool and P0916 WCPATCH1 deltas."""

import argparse
from dataclasses import dataclass
from hashlib import sha1
from itertools import groupby
from operator import eq
import os
from pathlib import Path
import re
from struct import Struct, unpack_from
from tempfile import TemporaryDirectory

from build_wcp_mfi_tools import build_one_tool, resolve_qnx_sdk
from build_wcp_wifi_cfg import default_zig


BUILD_DIR = Path(os.environ.get('WCP_BUILD_DIR') or Path(__file__).resolve().parents[1] / 'local').resolve()
OUTPUT = Path(os.environ.get('WCP_PATCH_DIR') or BUILD_DIR / 'patch').resolve()
MAGIC = b'WCPATCH1'
HEADER = Struct('<8sIII20s20s')  # magic, source size, output size, records, both SHA-1s
RECORD = Struct('<II')           # source offset (or tag), length in output bytes
LITERAL = 0xffffffff
ZERO = 0xfffffffe
MAX_SIZE = 16 * 1024 * 1024
MAX_RECORDS = 65536


@dataclass(frozen=True)
class Profile:
    name: str
    candidate: str
    original_sha1: str
    candidate_sha1: str

    def inputs(self, app_image: Path, candidates_dir: Path = BUILD_DIR) -> tuple[bytes, bytes]:
        original = (app_image / 'eso/bin/apps' / self.name).read_bytes()
        candidate = (candidates_dir / self.candidate).read_bytes()
        self.check(original, candidate)
        return original, candidate

    def check(self, original: bytes, candidate: bytes) -> None:
        if sha1(original).hexdigest() != self.original_sha1:
            raise ValueError(f'{self.name}: unexpected stock image, expected P0916')
        if sha1(candidate).hexdigest() != self.candidate_sha1:
            raise ValueError(f'{self.name}: unexpected candidate, expected approved P0916 candidate SHA-1')


PROFILES = (
    Profile('btstack', 'btstack.patched',
            'd66bb2b5995a0034953f3b7f514c97a1bb0ec6d8', '2d77056747684d1a673f66e5c6027efa947c0e65'),
    Profile('smartphone_integrator', 'smartphone_integrator.patched',
            '53d46e8e033e6526f2081f7110fc0ae76bc11752', 'ed5f832710f3578961a58a501c45ac4595a2baed'),
    Profile('connectionmanager', 'connectionmanager.patched',
            '34ba56a1f48400f2bb5a9421d16c19422d6a1df3', 'dfb98db910e4e78152032bf5f07fecdf37b8dcfb'),
)


def make_patch(original: bytes, target: bytes) -> bytes:
    """Encode changed spans only. Reuse stock PHDRs when an ELF32 table moves."""
    if not (0 < len(original) <= MAX_SIZE and 0 < len(target) <= MAX_SIZE):
        raise ValueError('invalid image sizes for WCPATCH1')
    records = []

    def append(tag: int, size: int, data: bytes = b''):
        if not size:
            return
        if len(records) >= MAX_RECORDS:
            raise ValueError('too many WCPATCH1 records')
        records.append(RECORD.pack(tag, size) + data)

    def compare(src: int, dst: int, size: int):
        same = map(eq, memoryview(original)[src:src + size], memoryview(target)[dst:dst + size])
        for unchanged, run in groupby(same):
            n = sum(1 for _ in run)
            if unchanged:
                append(src, n)
            else:
                append(LITERAL, n, target[dst:dst + n])
            src += n
            dst += n

    def extra(data: bytes):
        # Splitting a literal costs two more record headers.
        start = 0
        for gap in re.finditer(rb'\x00{17,}', data):
            append(LITERAL, gap.start() - start, data[start:gap.start()])
            append(ZERO, gap.end() - gap.start())
            start = gap.end()
        append(LITERAL, len(data) - start, data[start:])

    shared = min(len(original), len(target))
    compare(0, 0, shared)
    if len(target) > len(original):
        reused_phdr = False
        if (len(original) >= 52 and original[:6] == b'\x7fELF\x01\x01'
                and target[:6] == b'\x7fELF\x01\x01'):
            old = unpack_from('<I', original, 28)[0]
            new = unpack_from('<I', target, 28)[0]
            stride, count = unpack_from('<HH', original, 42)
            table_size = stride * count
            if (stride == 32 and count > 0 and old + table_size <= len(original)
                    and len(original) <= new and new + table_size <= len(target)):
                extra(target[len(original):new])
                compare(old, new, table_size)
                extra(target[new + table_size:])
                reused_phdr = True
        if not reused_phdr:
            extra(target[len(original):])
    return HEADER.pack(MAGIC, len(original), len(target), len(records),
                       sha1(original).digest(), sha1(target).digest()) + b''.join(records)


def build(app_image: Path, *, zig: str | None = None, sdk_lib: Path | None = None,
          candidates_dir: Path = BUILD_DIR, out_dir: Path = OUTPUT):
    # Validate every pair before replacing any local patch artifact.
    patches = {p.name: make_patch(*p.inputs(app_image, candidates_dir)) for p in PROFILES}
    sdk_dir, headers, libc = resolve_qnx_sdk(sdk_lib)
    out_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=out_dir) as td:
        stage = Path(td)
        build_one_tool('wcp_patch.c', stage / 'wcp_patch', zig_bin=zig or default_zig(),
                       sdk_dir=sdk_dir, headers=headers, libc_so=libc)
        for name, patch in patches.items():
            (stage / f'{name}.wcpatch').write_bytes(patch)
            print(f'{name}.wcpatch: {len(patch)} bytes, {HEADER.unpack_from(patch)[3]} records')
        for path in list(stage.iterdir()):
            path.replace(out_dir / path.name)
    print(f'WCPATCH1 total: {sum(map(len, patches.values()))} bytes in {out_dir}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app_image', type=Path, help='local stock export containing eso/bin/apps')
    parser.add_argument('--zig')
    parser.add_argument('--sdk-lib', type=Path)
    parser.add_argument('--candidates-dir', type=Path, default=BUILD_DIR)
    parser.add_argument('--out-dir', type=Path, default=OUTPUT)
    args = parser.parse_args()
    build(args.app_image, zig=args.zig, sdk_lib=args.sdk_lib,
          candidates_dir=args.candidates_dir, out_dir=args.out_dir)
