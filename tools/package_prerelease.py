"""Build and five-gate-verify the P0916 Native Wireless CarPlay pre-release ZIP."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from build_wcp_hook_so import HOOK_PATH, default_hook_path
from build_wcp_patch import BUILD_DIR, HEADER, MAGIC, OUTPUT, PROFILES, default_patch_output, get_patch_profiles
from p0916_arm_calls import Exec
import stage_wcp_installer as stager
import test_wcp_patch
from wcp_profiles import ALL_PROFILES, resolve_profile

REPO_ROOT = TOOLS_DIR.parent
EXPECTED_LICENSE_SHA256 = '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986'
STOCK_ELF_NAMES = ('btstack', 'smartphone_integrator', 'connectionmanager')
FIXED_ZIP_DT = (2026, 12, 21, 0, 0, 0)
PROFILE_PACKAGE_DEFAULTS: dict[str, dict] = {
    'p0916': {
        'version': 'v0.1.0-beta.2',
        'zip_dt': FIXED_ZIP_DT,
        'readme': REPO_ROOT / 'mib/wcp-installer/release/README.txt',
    },
    'k0730_052prod': {
        'version': 'k0730-052prod-test2',
        'zip_dt': (2026, 12, 23, 0, 0, 0),
        'readme': REPO_ROOT / 'mib/wcp-installer/release/README_K0730_052PROD.txt',
    },
    'au57x_k3663': {
        'version': 'au57x-k3663-test1',
        'zip_dt': (2026, 12, 25, 0, 0, 0),
        'readme': REPO_ROOT / 'mib/wcp-installer/release/README_AU57X_K3663.txt',
    },
    'aug22_mu1438': {
        'version': 'aug22-mu1438-test1',
        'zip_dt': (2026, 12, 25, 0, 0, 0),
        'readme': REPO_ROOT / 'mib/wcp-installer/release/README_AUG22_MU1438.txt',
    },
    'au57x_k1006_2': {
        'version': 'au57x-k1006_2-test1',
        'zip_dt': (2026, 12, 25, 0, 0, 0),
        'readme': REPO_ROOT / 'mib/wcp-installer/release/README_AU57X_K1006_2.txt',
    },
}

TEXT_ARCHIVE_FILES = {
    'README.txt',
    'LICENSE',
    'THIRD_PARTY_NOTICES.txt',
    'SHA256SUMS.txt',
    'mod/custom.sh',
    'mod/mhi2_wcp/ACTION.txt',
    'mod/mhi2_wcp/.mhi2_wcp_bundle',
    'mod/mhi2_wcp/manifest.txt',
    'mod/mhi2_wcp/wcp_installer.sh',
} | {f'mod/mhi2_wcp/{rel}' for rel in stager.TEXT_FILES}

APPROVED_ARCHIVE_ELFS = {
    'mod/mhi2_wcp/tools/wcp_patch',
    'mod/mhi2_wcp/payload/mfi_cert',
    'mod/mhi2_wcp/payload/mfi_signer',
    'mod/mhi2_wcp/payload/wcp_wifi_cfg',
    'mod/mhi2_wcp/payload/libp0916_wcp_hook.so',
}

EXPECTED_ARCHIVE_PATHS = {
    'README.txt',
    'LICENSE',
    'THIRD_PARTY_NOTICES.txt',
    'SHA256SUMS.txt',
    'mod/custom.sh',
    'mod/mhi2_wcp/ACTION.txt',
    'mod/mhi2_wcp/.mhi2_wcp_bundle',
    'mod/mhi2_wcp/manifest.txt',
    'mod/mhi2_wcp/wcp_installer.sh',
    *(f'mod/mhi2_wcp/{rel}' for rel in stager.BINARY_SHA1),
    *(f'mod/mhi2_wcp/{rel}' for rel in stager.TEXT_FILES),
}

FORBIDDEN_PATH_TOKENS = (
    'c:\\users\\',
    'c:/users/',
    '/users/',
    '/home/',
    '\\desktop\\',
    '/desktop/',
    'p0916-compiler',
    'p0916-emulator',
)

UUID_RE = re.compile(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b', re.IGNORECASE)
MAC_RE = re.compile(r'\b(?:[0-9a-f]{2}[:\-]){5}[0-9a-f]{2}\b', re.IGNORECASE)
ALLOWED_VIRTUAL_MAC_BY_FILE = {
    'mod/mhi2_wcp/payload/smartphone_integrator.wcpatch': {'00:00:00:00:57:00'},
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha1_bytes(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def write_deterministic_zip(zip_path: Path, entries: dict[str, bytes], *, zip_dt=FIXED_ZIP_DT) -> None:
    with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in sorted(entries):
            data = entries[rel]
            zi = zipfile.ZipInfo(filename=rel, date_time=zip_dt)
            is_exec = rel.endswith('.sh') or rel in APPROVED_ARCHIVE_ELFS
            mode = 0o755 if is_exec else 0o644
            zi.create_system = 3
            zi.external_attr = (0o100000 | mode) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, data)


def collect_staged_bundle(staged_dir: Path, custom_sh: Path, *, profile: str = 'p0916') -> dict[str, bytes]:
    binary_sha1 = stager.get_binary_sha1(profile)
    expected = {
        'mod/mhi2_wcp/ACTION.txt',
        'mod/mhi2_wcp/.mhi2_wcp_bundle',
        'mod/mhi2_wcp/manifest.txt',
        'mod/mhi2_wcp/wcp_installer.sh',
        *(f'mod/mhi2_wcp/{rel}' for rel in binary_sha1),
        *(f'mod/mhi2_wcp/{rel}' for rel in stager.TEXT_FILES),
    }
    bundle: dict[str, bytes] = {'mod/custom.sh': stager.read_lf_checked(custom_sh)}
    for rel in sorted(expected):
        sub_rel = rel[len('mod/mhi2_wcp/'):]
        src = staged_dir / sub_rel
        if not src.is_file():
            raise FileNotFoundError(f'Missing file in staged bundle: {src}')
        bundle[rel] = src.read_bytes()
    return bundle


def verify_gate_1(unzipped: dict[str, bytes], *, profile: str = 'p0916') -> None:
    resolve_profile(profile)
    binary_sha1 = stager.get_binary_sha1(profile)
    patch_profiles = get_patch_profiles(profile)
    expected_paths = {
        'README.txt',
        'LICENSE',
        'THIRD_PARTY_NOTICES.txt',
        'SHA256SUMS.txt',
        'mod/custom.sh',
        'mod/mhi2_wcp/ACTION.txt',
        'mod/mhi2_wcp/.mhi2_wcp_bundle',
        'mod/mhi2_wcp/manifest.txt',
        'mod/mhi2_wcp/wcp_installer.sh',
        *(f'mod/mhi2_wcp/{rel}' for rel in binary_sha1),
        *(f'mod/mhi2_wcp/{rel}' for rel in stager.TEXT_FILES),
    }
    actual_paths = set(unzipped)
    if actual_paths != expected_paths:
        extra = sorted(actual_paths - expected_paths)
        missing = sorted(expected_paths - actual_paths)
        raise AssertionError(f'Gate 1 archive file list mismatch (extra={extra}, missing={missing})')

    for name in STOCK_ELF_NAMES:
        for bad in (f'mod/mhi2_wcp/payload/{name}', f'mod/mhi2_wcp/{name}.orig'):
            if bad in unzipped:
                raise AssertionError(f'Gate 1 forbidden OEM binary path: {bad}')
    if any(p.endswith('.orig') or 'libairplay.so' in p for p in unzipped):
        raise AssertionError('Gate 1 forbidden OEM artifact detected')

    found_elfs = {rel for rel, raw in unzipped.items() if raw.startswith(b'\x7fELF')}
    if found_elfs != APPROVED_ARCHIVE_ELFS:
        raise AssertionError(f'Gate 1 ELF allowlist mismatch: {sorted(found_elfs)}')

    for rel, expected_sha1 in binary_sha1.items():
        arc_rel = f'mod/mhi2_wcp/{rel}'
        got_sha1 = sha1_bytes(unzipped[arc_rel])
        if got_sha1 != expected_sha1:
            raise AssertionError(f'Gate 1 SHA-1 mismatch for {arc_rel}: {got_sha1} != {expected_sha1}')

    installer_lines = unzipped['mod/mhi2_wcp/wcp_installer.sh'].decode('utf-8').splitlines()
    expected_train_line = f"ALLOWED_TRAINS='{stager.PROFILE_ALLOWED_TRAINS[profile]}'"
    if expected_train_line not in installer_lines:
        raise AssertionError(f'Gate 1 installer train lock mismatch for {profile}')

    for p in patch_profiles:
        delta = unzipped[f'mod/mhi2_wcp/payload/{p.name}.wcpatch']
        magic, _, _, _, old_sha, new_sha = HEADER.unpack_from(delta)
        if (magic, old_sha.hex(), new_sha.hex()) != (MAGIC, p.original_sha1, p.candidate_sha1):
            raise AssertionError(f'Gate 1 WCPATCH1 header mismatch for {p.name}')
        if f'STOCK_SHA_{p.name}={p.original_sha1}' not in installer_lines:
            raise AssertionError(f'Gate 1 installer STOCK_SHA mismatch for {p.name}')
        if f'TARGET_SHA_{p.name}={p.candidate_sha1}' not in installer_lines:
            raise AssertionError(f'Gate 1 installer TARGET_SHA mismatch for {p.name}')

    lic_sha256 = sha256_bytes(unzipped['LICENSE'])
    if lic_sha256 != EXPECTED_LICENSE_SHA256:
        raise AssertionError(f'Gate 1 LICENSE SHA-256 mismatch: {lic_sha256}')

    sums_lines = unzipped['SHA256SUMS.txt'].decode('utf-8').splitlines()
    parsed: dict[str, str] = {}
    for line in sums_lines:
        parts = line.split('  ', 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            raise AssertionError(f'Gate 1 malformed SHA256SUMS.txt line: {line}')
        parsed[parts[1]] = parts[0]
    expected_sum_targets = expected_paths - {'SHA256SUMS.txt'}
    if set(parsed) != expected_sum_targets:
        raise AssertionError('Gate 1 SHA256SUMS.txt file coverage mismatch')
    for rel, expected_digest in parsed.items():
        got_digest = sha256_bytes(unzipped[rel])
        if got_digest != expected_digest:
            raise AssertionError(f'Gate 1 SHA-256 mismatch for {rel}: {got_digest} != {expected_digest}')


def _printable_strings(raw: bytes) -> str:
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return '\n'.join(m.group(0).decode('ascii', errors='ignore') for m in re.finditer(rb'[\x20-\x7e]{4,}', raw))


def verify_gate_2(unzipped: dict[str, bytes]) -> None:
    for rel, raw in sorted(unzipped.items()):
        text = _printable_strings(raw)
        low = text.lower()
        for tok in FORBIDDEN_PATH_TOKENS:
            if tok in low:
                raise AssertionError(f'Gate 2 forbidden local path/token {tok!r} in {rel}')
        if UUID_RE.search(text):
            raise AssertionError(f'Gate 2 UUID-like literal found in {rel}')
        allowed_macs = ALLOWED_VIRTUAL_MAC_BY_FILE.get(rel, set())
        for m in MAC_RE.finditer(text):
            mac = m.group(0).lower()
            if mac not in allowed_macs:
                raise AssertionError(f'Gate 2 forbidden MAC literal {mac!r} in {rel}')


def verify_gate_3(unzipped: dict[str, bytes]) -> None:
    for rel, raw in sorted(unzipped.items()):
        stager.check_release_labels(rel, raw)


def _stock_elf_path(app_image: Path, name: str) -> Path:
    cand = app_image / 'eso/bin/apps' / name
    return cand if cand.is_file() else app_image / name


def _prepare_offline_test_env(unzip_root: Path, app_image: Path, tmp_build_dir: Path, *, profile: str = 'p0916') -> dict[str, str]:
    patch_profiles = get_patch_profiles(profile)
    patch_out = tmp_build_dir / 'patch'
    patch_out.mkdir(parents=True, exist_ok=True)
    wcp_dir = unzip_root / 'mod/mhi2_wcp'
    shutil.copy2(wcp_dir / 'tools/wcp_patch', patch_out / 'wcp_patch')
    for p in patch_profiles:
        shutil.copy2(wcp_dir / 'payload' / f'{p.name}.wcpatch', patch_out / f'{p.name}.wcpatch')
    for name in ('mfi_cert', 'mfi_signer', 'wcp_wifi_cfg', 'libp0916_wcp_hook.so'):
        shutil.copy2(wcp_dir / 'payload' / name, tmp_build_dir / name)

    elf = Exec(wcp_dir / 'tools/wcp_patch')
    for p in patch_profiles:
        stock = _stock_elf_path(app_image, p.name).read_bytes()
        delta = (wcp_dir / 'payload' / f'{p.name}.wcpatch').read_bytes()
        rebuilt = test_wcp_patch.PatchRun(elf, stock, delta).run(0)
        assert sha1_bytes(rebuilt) == p.candidate_sha1
        (tmp_build_dir / p.candidate).write_bytes(rebuilt)

    env = os.environ.copy()
    env['WCP_BUILD_DIR'] = str(tmp_build_dir)
    env['WCP_PATCH_DIR'] = str(patch_out)
    env['P0916_APPIMG'] = str(app_image)
    return env


def verify_gate_4(unzipped: dict[str, bytes], unzip_root: Path, app_image: Path, *, profile: str = 'p0916') -> None:
    resolve_profile(profile)
    for rel in sorted(TEXT_ARCHIVE_FILES):
        raw = unzipped[rel]
        if not raw or b'\r' in raw:
            raise AssertionError(f'Gate 4 empty or non-LF text file: {rel}')
        raw.decode('utf-8')
    if unzipped['mod/mhi2_wcp/ACTION.txt'] != b'CHECK\n':
        raise AssertionError('Gate 4 ACTION.txt must default to CHECK\\n')
    manifest_sha1 = sha1_bytes(unzipped['mod/mhi2_wcp/manifest.txt'])
    installer_text = unzipped['mod/mhi2_wcp/wcp_installer.sh'].decode('utf-8')
    pin_line = f'EXPECTED_MANIFEST_SHA1={manifest_sha1}'
    if pin_line not in installer_text.splitlines():
        raise AssertionError(f'Gate 4 installer missing {pin_line}')

    with tempfile.TemporaryDirectory(prefix='wcp_gate4_build_') as bd:
        env = _prepare_offline_test_env(unzip_root, app_image, Path(bd), profile=profile)
        cmd = [sys.executable, str(TOOLS_DIR / 'test_wcp_installer_offline.py'), '--profile', profile, str(app_image)]
        subprocess.run(cmd, cwd=str(REPO_ROOT), env=env, check=True)


def verify_gate_5(unzip_root: Path, app_image: Path, *, profile: str = 'p0916') -> None:
    resolve_profile(profile)
    wcp_dir = unzip_root / 'mod/mhi2_wcp'
    elf = Exec(wcp_dir / 'tools/wcp_patch')
    test_wcp_patch.test_io(elf)
    for p in get_patch_profiles(profile):
        stock = _stock_elf_path(app_image, p.name).read_bytes()
        if sha1_bytes(stock) != p.original_sha1:
            raise AssertionError(f'Gate 5 stock SHA-1 mismatch for {p.name}')
        delta = (wcp_dir / 'payload' / f'{p.name}.wcpatch').read_bytes()
        rebuilt = test_wcp_patch.PatchRun(elf, stock, delta, check_align=True).run(0)
        got_sha1 = sha1_bytes(rebuilt)
        if got_sha1 != p.candidate_sha1:
            raise AssertionError(f'Gate 5 reconstructed SHA-1 mismatch for {p.name}: {got_sha1} != {p.candidate_sha1}')


def build_and_verify(args: argparse.Namespace) -> tuple[int, str, str]:
    resolve_profile(args.profile)
    pdef = PROFILE_PACKAGE_DEFAULTS[args.profile]
    app_image: Path | None = args.app_image
    if app_image is None:
        env_appimg = os.environ.get('P0916_APPIMG')
        if env_appimg:
            app_image = Path(env_appimg)
    if app_image is None or not app_image.is_dir():
        raise ValueError('Stock appimg directory is required (--app-image or P0916_APPIMG)')

    readme_path = args.readme if args.readme is not None else pdef['readme']
    patch_dir = args.patch_dir if args.patch_dir is not None else default_patch_output(args.profile)
    hook_path = args.hook if args.hook is not None else default_hook_path(args.profile)
    zip_dt = pdef['zip_dt']

    readme_bytes = stager.read_lf_checked(readme_path)
    license_bytes = stager.read_lf_checked(args.license)
    notices_bytes = stager.read_lf_checked(args.notices)
    custom_sh_path = stager.PKG_SRC / 'custom.sh'

    entries: dict[str, bytes] = {
        'README.txt': readme_bytes,
        'LICENSE': license_bytes,
        'THIRD_PARTY_NOTICES.txt': notices_bytes,
    }

    with tempfile.TemporaryDirectory(prefix='wcp_rel_') as td:
        td_path = Path(td)
        if args.staged_dir is not None:
            entries.update(collect_staged_bundle(args.staged_dir, custom_sh_path, profile=args.profile))
        else:
            staged_out = td_path / 'staged' / 'mhi2_wcp'
            staged_files = stager.stage_bundle(
                staged_out,
                action='CHECK',
                patch_dir=patch_dir,
                cert=args.cert,
                signer=args.signer,
                wifi_cfg=args.wifi_cfg,
                hook=hook_path,
                profile=args.profile,
            )
            entries['mod/custom.sh'] = stager.read_lf_checked(custom_sh_path)
            for rel, raw in staged_files.items():
                entries[f'mod/mhi2_wcp/{rel}'] = raw

        sums_text = ''.join(f'{sha256_bytes(entries[rel])}  {rel}\n' for rel in sorted(entries))
        entries['SHA256SUMS.txt'] = sums_text.encode('ascii')

        tmp_zip = td_path / f'{args.out.name}.tmp'
        write_deterministic_zip(tmp_zip, entries, zip_dt=zip_dt)

        unzip_root = td_path / 'unzipped'
        with zipfile.ZipFile(tmp_zip, 'r') as zf:
            zf.extractall(unzip_root)
        unzipped = {
            p.relative_to(unzip_root).as_posix(): p.read_bytes()
            for p in sorted(unzip_root.rglob('*'))
            if p.is_file()
        }

        verify_gate_1(unzipped, profile=args.profile)
        print(f'PASS Gate 1 [{args.profile}]: zero OEM binaries, ELF/WCPATCH1/train allowlist, LICENSE & SHA256SUMS verified')
        verify_gate_2(unzipped)
        print(f'PASS Gate 2 [{args.profile}]: zero PII / local paths / unexpected MACs or UUIDs verified')
        verify_gate_3(unzipped)
        print(f'PASS Gate 3 [{args.profile}]: zero internal project labels verified')
        verify_gate_4(unzipped, unzip_root, app_image, profile=args.profile)
        print(f'PASS Gate 4 [{args.profile}]: pure LF, ACTION=CHECK, manifest pin & offline installer regression verified')
        verify_gate_5(unzip_root, app_image, profile=args.profile)
        print(f'PASS Gate 5 [{args.profile}]: unzipped ARM32 SCTLR.A=1 wcp_patch rebuilt 3/3 {args.profile} ELFs byte-exact')

        zip_bytes = tmp_zip.read_bytes()
        zip_sha256 = sha256_bytes(zip_bytes)
        manifest_sha1 = sha1_bytes(unzipped['mod/mhi2_wcp/manifest.txt'])

        args.out.parent.mkdir(parents=True, exist_ok=True)
        out_tmp = args.out.with_name(f'.{args.out.name}.stage')
        out_tmp.write_bytes(zip_bytes)
        os.replace(out_tmp, args.out)

        sha_file = args.out.with_name(f'{args.out.name}.sha256')
        sha_tmp = sha_file.with_name(f'.{sha_file.name}.stage')
        sha_tmp.write_bytes(f'{zip_sha256}  {args.out.name}\n'.encode('ascii'))
        os.replace(sha_tmp, sha_file)

    return len(zip_bytes), zip_sha256, manifest_sha1


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--version', default=None, help='Release tag/version label')
    parser.add_argument('--out', required=True, type=Path, help='Destination release ZIP path')
    parser.add_argument('--app-image', type=Path, default=None, help='Stock appimg or flat stock dir path (or P0916_APPIMG env)')
    parser.add_argument('--staged-dir', type=Path, default=None, help='Optional already-staged wcp_p0916 CHECK dir')
    parser.add_argument('--patch-dir', type=Path, default=None)
    parser.add_argument('--cert', type=Path, default=BUILD_DIR / 'mfi_cert')
    parser.add_argument('--signer', type=Path, default=BUILD_DIR / 'mfi_signer')
    parser.add_argument('--wifi-cfg', type=Path, default=BUILD_DIR / 'wcp_wifi_cfg')
    parser.add_argument('--hook', type=Path, default=None)
    parser.add_argument('--license', type=Path, default=REPO_ROOT / 'LICENSE')
    parser.add_argument('--notices', type=Path, default=REPO_ROOT / 'THIRD_PARTY_NOTICES.txt')
    parser.add_argument('--readme', type=Path, default=None)
    args = parser.parse_args()

    resolve_profile(args.profile)
    version = args.version if args.version is not None else PROFILE_PACKAGE_DEFAULTS[args.profile]['version']
    size, zip_sha256, manifest_sha1 = build_and_verify(args)
    print(f'Profile       : {args.profile}')
    print(f'Release ZIP   : {args.out}')
    print(f'Version       : {version}')
    print(f'Size          : {size} bytes')
    print(f'ZIP SHA-256   : {zip_sha256}')
    print(f'Manifest SHA1 : {manifest_sha1}')


if __name__ == '__main__':
    main()
