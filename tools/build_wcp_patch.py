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
from wcp_profiles import ALL_PROFILES, resolve_profile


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
        stock_path = app_image / 'eso/bin/apps' / self.name
        if not stock_path.is_file():
            stock_path = app_image / self.name
        original = stock_path.read_bytes()
        candidate = (candidates_dir / self.candidate).read_bytes()
        self.check(original, candidate)
        return original, candidate

    def check(self, original: bytes, candidate: bytes) -> None:
        if sha1(original).hexdigest() != self.original_sha1:
            raise ValueError(f'{self.name}: unexpected stock image, expected {self.original_sha1[:8]}')
        if sha1(candidate).hexdigest() != self.candidate_sha1:
            raise ValueError(f'{self.name}: unexpected candidate, expected {self.candidate_sha1[:8]}')


PROFILES = (
    Profile('btstack', 'btstack.patched',
            'd66bb2b5995a0034953f3b7f514c97a1bb0ec6d8', 'f074a1e251dcdd73f83314d88fc077fef5591a76'),
    Profile('smartphone_integrator', 'smartphone_integrator.patched',
            '53d46e8e033e6526f2081f7110fc0ae76bc11752', 'ed5f832710f3578961a58a501c45ac4595a2baed'),
    Profile('connectionmanager', 'connectionmanager.patched',
            '34ba56a1f48400f2bb5a9421d16c19422d6a1df3', 'dfb98db910e4e78152032bf5f07fecdf37b8dcfb'),
)

PROFILE_PATCH_SETS: dict[str, tuple[Profile, ...]] = {
    'p0916': PROFILES,
    'k0730_052prod': (
        Profile('btstack', 'btstack.patched',
                '836a0e7c137e17d624a2a60fbff1ebb384c01b19', '255cdc891235e11b2315b5b7953c6930f26ff310'),
        Profile('smartphone_integrator', 'smartphone_integrator.patched',
                'c4ac9fcf5d04bae5ef5251035150ee7a565f70c1', '64a0cd068ad632b49408c554e804a29b987e32b4'),
        Profile('connectionmanager', 'connectionmanager.patched',
                'f981f14a4f6da84616c74cacc0bd7c8a759ad89a', '5be7fef492e6696138403221459b37188ee99b74'),
    ),
    'au57x_k3663': (
        Profile('btstack', 'btstack.patched',
                'a0f51b7d3a93240dc819f3af01e9242c68ac57aa', '67a00557f1e1f34c5dd518909012263dec7b18e3'),
        Profile('smartphone_integrator', 'smartphone_integrator.patched',
                '4890d013644b3049e16ae2ebcb4e279f6271acf9', '38863653cc9cbae6562bd520c8db3a764915e1fb'),
        Profile('connectionmanager', 'connectionmanager.patched',
                '351344c9cc13d7afe83661078df0eb3428131a62', '401787cc3e944cfc122c78c573de5447a3c845b4'),
    ),
    'aug22_mu1438': (
        Profile('btstack', 'btstack.patched',
                '19fb88cad03a1f6e94019fd749ecf79044ce47e8', '95463c0450899f95276e3105baf6439eababec17'),
        Profile('smartphone_integrator', 'smartphone_integrator.patched',
                'f83670221327adcb1a2df6b54bb237fa0864691b', '8cc264f06d55f27223ad1b2862710f9f4f080a46'),
        Profile('connectionmanager', 'connectionmanager.patched',
                '938774fa1884a505026fa741698a424f8e4204ef', '4b475ca0702eb0e88a7202be31b35ff7d7ca0b63'),
    ),
    'au57x_k1006_2': (
        Profile('btstack', 'btstack.patched',
                'da45e3f710c5199c4a7c44d1b55533551909456a', 'e3ff39059184fa8be056a2c5697b598b85a11573'),
        Profile('smartphone_integrator', 'smartphone_integrator.patched',
                'ff1a3089168b65cc0e631a77eafe68c4f529fbba', '22b69b7b5636b7aaeb5606ed55042526c8cd3acd'),
        Profile('connectionmanager', 'connectionmanager.patched',
                '429342c7c5d96887ed6b648fe2a6ee2c9bead81d', '6ccfdb569dfe01c30913610b2524d6f6c7e37829'),
    ),
}


def get_patch_profiles(profile: str = 'p0916') -> tuple[Profile, ...]:
    resolve_profile(profile)
    return PROFILE_PATCH_SETS[profile]


def default_patch_output(profile: str = 'p0916') -> Path:
    resolve_profile(profile)
    if profile == 'p0916' or os.environ.get('WCP_PATCH_DIR'):
        return OUTPUT
    return (BUILD_DIR / profile / 'patch').resolve()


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
          candidates_dir: Path | None = None, out_dir: Path | None = None, profile: str = 'p0916'):
    patch_profiles = get_patch_profiles(profile)
    cand_dir = candidates_dir if candidates_dir is not None else (
        BUILD_DIR if (profile == 'p0916' or os.environ.get('WCP_BUILD_DIR')) else (BUILD_DIR / profile).resolve()
    )
    target_dir = out_dir if out_dir is not None else default_patch_output(profile)
    # Validate every pair before replacing any local patch artifact.
    patches = {p.name: make_patch(*p.inputs(app_image, cand_dir)) for p in patch_profiles}
    sdk_dir, headers, libc = resolve_qnx_sdk(sdk_lib)
    target_dir.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=target_dir) as td:
        stage = Path(td)
        build_one_tool('wcp_patch.c', stage / 'wcp_patch', zig_bin=zig or default_zig(),
                       sdk_dir=sdk_dir, headers=headers, libc_so=libc)
        for name, patch in patches.items():
            (stage / f'{name}.wcpatch').write_bytes(patch)
            print(f'{name}.wcpatch: {len(patch)} bytes, {HEADER.unpack_from(patch)[3]} records')
        for path in list(stage.iterdir()):
            path.replace(target_dir / path.name)
    print(f'WCPATCH1 [{profile}] total: {sum(map(len, patches.values()))} bytes in {target_dir}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app_image', type=Path, help='local stock export containing eso/bin/apps or flat stock binaries')
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--zig')
    parser.add_argument('--sdk-lib', type=Path)
    parser.add_argument('--candidates-dir', type=Path, default=None)
    parser.add_argument('--out-dir', type=Path, default=None)
    args = parser.parse_args()
    build(args.app_image, zig=args.zig, sdk_lib=args.sdk_lib,
          candidates_dir=args.candidates_dir, out_dir=args.out_dir, profile=args.profile)
