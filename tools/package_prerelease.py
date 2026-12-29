"""Build and five-gate-verify the MHI2 Wireless CarPlay release ZIP."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from build_wcp_hook_so import HOOK_PATH
from build_wcp_patch import (
    BUILD_DIR,
    HEADER,
    MAGIC,
    OUTPUT,
    PROFILES,
    default_patch_output,
    get_patch_profiles,
)
from p0916_arm_calls import Exec
import stage_wcp_installer as stager
import test_wcp_patch
from wcp_profiles import ALL_PROFILES, SUPPORTED_PROFILES, resolve_profile, resolve_stock_dir

REPO_ROOT = TOOLS_DIR.parent
EXPECTED_LICENSE_SHA256 = '3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986'
STOCK_ELF_NAMES = ('btstack', 'smartphone_integrator', 'connectionmanager')
FIXED_ZIP_DT = (2026, 12, 29, 0, 0, 0)


def _build_package_defaults(profile: str) -> dict:
    fp = resolve_profile(profile)
    readme_cand = REPO_ROOT / 'profiles' / profile / 'README.txt'
    readme_path = readme_cand if readme_cand.is_file() else REPO_ROOT / fp.package.readme_rel
    return {
        'version': fp.package.version,
        'zip_dt': fp.package.zip_dt,
        'readme': readme_path,
        'app_image': resolve_stock_dir(profile, build_dir=BUILD_DIR),
    }


PROFILE_PACKAGE_DEFAULTS: dict[str, dict] = {
    p: _build_package_defaults(p) for p in SUPPORTED_PROFILES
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

SHARED_ARCHIVE_ELFS = {
    'mod/mhi2_wcp/tools/wcp_patch',
    'mod/mhi2_wcp/payload/mfi_cert',
    'mod/mhi2_wcp/payload/mfi_signer',
    'mod/mhi2_wcp/payload/wcp_wifi_cfg',
}


def approved_archive_elfs(profiles: tuple[str, ...] | list[str]) -> set[str]:
    return SHARED_ARCHIVE_ELFS | {
        f'mod/mhi2_wcp/profiles/{pid}/libp0916_wcp_hook.so' for pid in profiles
    }


APPROVED_ARCHIVE_ELFS = approved_archive_elfs(('p0916',))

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


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha1_bytes(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def write_deterministic_zip(
    zip_path: Path,
    entries: dict[str, bytes],
    *,
    zip_dt=FIXED_ZIP_DT,
    approved_elfs: set[str] | None = None,
) -> None:
    elf_set = approved_elfs if approved_elfs is not None else APPROVED_ARCHIVE_ELFS
    with zipfile.ZipFile(zip_path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in sorted(entries):
            data = entries[rel]
            zi = zipfile.ZipInfo(filename=rel, date_time=zip_dt)
            is_exec = rel.endswith('.sh') or rel in elf_set
            mode = 0o755 if is_exec else 0o644
            zi.create_system = 3
            zi.external_attr = (0o100000 | mode) << 16
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, data)


def verify_gate_1(unzipped: dict[str, bytes], *, profiles: tuple[str, ...] | list[str] = ('p0916',)) -> None:
    stager.validate_profile_set_no_conflict(profiles)
    binary_sha1 = stager.get_bundle_binary_sha1(profiles)
    expected_elfs = approved_archive_elfs(profiles)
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
        *(f'mod/mhi2_wcp/profiles/{pid}/profile.tsv' for pid in profiles),
        *(f'mod/mhi2_wcp/{rel}' for rel in stager.TEXT_FILES),
    }
    if set(unzipped) != expected_paths:
        raise AssertionError('Gate 1 archive file list mismatch')
    for name in STOCK_ELF_NAMES:
        for bad in (
            f'mod/mhi2_wcp/payload/{name}',
            f'mod/mhi2_wcp/payload/{name}.wcpatch',
            f'mod/mhi2_wcp/{name}.orig',
            *(f'mod/mhi2_wcp/profiles/{pid}/{name}' for pid in profiles),
        ):
            if bad in unzipped:
                raise AssertionError(f'Gate 1 forbidden binary/legacy path: {bad}')
    if 'mod/mhi2_wcp/payload/libp0916_wcp_hook.so' in unzipped:
        raise AssertionError('Gate 1 forbidden legacy flat hook path in payload/')
    if any(p.endswith('.orig') or 'libairplay.so' in p for p in unzipped):
        raise AssertionError('Gate 1 forbidden OEM artifact detected')
    found_elfs = {rel for rel, raw in unzipped.items() if raw.startswith(b'\x7fELF')}
    if found_elfs != expected_elfs:
        raise AssertionError(f'Gate 1 ELF allowlist mismatch: {sorted(found_elfs)}')
    for rel, expected_sha1 in binary_sha1.items():
        arc_rel = f'mod/mhi2_wcp/{rel}'
        if sha1_bytes(unzipped[arc_rel]) != expected_sha1:
            raise AssertionError(f'Gate 1 SHA-1 mismatch for {arc_rel}')
    installer_raw = unzipped['mod/mhi2_wcp/wcp_installer.sh']
    if stager._HARDCODED_LOCK_RE.search(installer_raw):
        raise AssertionError('Gate 1 installer must not contain hardcoded firmware train or SHA-1 locks')
    for pid in profiles:
        tsv_rel = f'mod/mhi2_wcp/profiles/{pid}/profile.tsv'
        if unzipped[tsv_rel] != stager.render_profile_tsv(pid):
            raise AssertionError(f'Gate 1 profile.tsv mismatch for {pid}')
        for p in get_patch_profiles(pid):
            delta = unzipped[f'mod/mhi2_wcp/profiles/{pid}/{p.name}.wcpatch']
            magic, _, _, _, old_sha, new_sha = HEADER.unpack_from(delta)
            if (magic, old_sha.hex(), new_sha.hex()) != (MAGIC, p.original_sha1, p.candidate_sha1):
                raise AssertionError(f'Gate 1 WCPATCH1 header mismatch for {pid}/{p.name}')
    if sha256_bytes(unzipped['LICENSE']) != EXPECTED_LICENSE_SHA256:
        raise AssertionError('Gate 1 LICENSE SHA-256 mismatch (must be official GPLv3)')
    parsed = {}
    for line in unzipped['SHA256SUMS.txt'].decode('utf-8').splitlines():
        parts = line.split('  ', 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            raise AssertionError(f'Gate 1 malformed SHA256SUMS.txt line: {line}')
        parsed[parts[1]] = parts[0]
    if set(parsed) != (expected_paths - {'SHA256SUMS.txt'}):
        raise AssertionError('Gate 1 SHA256SUMS.txt coverage mismatch')
    for rel, digest in parsed.items():
        if sha256_bytes(unzipped[rel]) != digest:
            raise AssertionError(f'Gate 1 SHA-256 mismatch for {rel}')


def _printable_strings(raw: bytes) -> str:
    try:
        return raw.decode('utf-8')
    except UnicodeDecodeError:
        return '\n'.join(m.group(0).decode('ascii', errors='ignore') for m in re.finditer(rb'[\x20-\x7e]{4,}', raw))


def verify_gate_2(unzipped: dict[str, bytes], *, profiles: tuple[str, ...] | list[str] = ('p0916',)) -> None:
    allowed_macs_by_file = {
        f'mod/mhi2_wcp/profiles/{pid}/smartphone_integrator.wcpatch': {'00:00:00:00:57:00'}
        for pid in profiles
    }
    for rel, raw in sorted(unzipped.items()):
        text = _printable_strings(raw)
        low = text.lower()
        for tok in FORBIDDEN_PATH_TOKENS:
            if tok in low:
                raise AssertionError(f'Gate 2 forbidden local path/token {tok!r} in {rel}')
        if UUID_RE.search(text):
            raise AssertionError(f'Gate 2 UUID-like literal found in {rel}')
        allowed_macs = allowed_macs_by_file.get(rel, set())
        for m in MAC_RE.finditer(text):
            if m.group(0).lower() not in allowed_macs:
                raise AssertionError(f'Gate 2 forbidden MAC literal {m.group(0)!r} in {rel}')


def verify_gate_3(unzipped: dict[str, bytes]) -> None:
    for rel, raw in sorted(unzipped.items()):
        stager.check_release_labels(rel, raw)


def verify_gate_4(
    unzipped: dict[str, bytes],
    *,
    profiles: tuple[str, ...] | list[str] = ('p0916',),
    app_image: Path | None = None,
    expected_action: str = 'INSTALL',
) -> None:
    for pid in profiles:
        resolve_profile(pid)
    text_files = TEXT_ARCHIVE_FILES | {f'mod/mhi2_wcp/profiles/{pid}/profile.tsv' for pid in profiles}
    for rel in sorted(text_files):
        raw = unzipped[rel]
        if not raw or b'\r' in raw:
            raise AssertionError(f'Gate 4 empty or non-LF text file: {rel}')
        raw.decode('utf-8')
    expected_action_bytes = f'{expected_action}\n'.encode('ascii')
    if unzipped['mod/mhi2_wcp/ACTION.txt'] != expected_action_bytes:
        raise AssertionError(f'Gate 4 ACTION.txt must equal {expected_action}\\n')
    manifest_sha1 = sha1_bytes(unzipped['mod/mhi2_wcp/manifest.txt'])
    if f'EXPECTED_MANIFEST_SHA1={manifest_sha1}' not in unzipped['mod/mhi2_wcp/wcp_installer.sh'].decode('utf-8').splitlines():
        raise AssertionError('Gate 4 installer missing manifest pin')
    if len(profiles) == 1:
        cmd = [sys.executable, str(TOOLS_DIR / 'test_wcp_installer_offline.py'), '--profile', profiles[0]]
        if app_image is not None:
            cmd.extend(['--stock-dir', str(app_image)])
    else:
        cmd = [sys.executable, str(TOOLS_DIR / 'test_wcp_installer_offline.py'), '--profiles', ','.join(profiles)]
    subprocess.run(cmd, cwd=str(REPO_ROOT), env=os.environ.copy(), check=True)


def verify_gate_5(
    unzip_root: Path,
    *,
    profiles: tuple[str, ...] | list[str] = ('p0916',),
    app_image: Path | None = None,
) -> None:
    wcp_dir = unzip_root / 'mod/mhi2_wcp'
    elf = Exec(wcp_dir / 'tools/wcp_patch')
    test_wcp_patch.test_io(elf)
    for pid in profiles:
        resolve_profile(pid)
        stock_root = resolve_stock_dir(
            pid,
            build_dir=BUILD_DIR,
            override=(app_image if len(profiles) == 1 else None),
        )
        if stock_root is None or not stock_root.is_dir():
            env_hint = 'P0916_APPIMG' if pid == 'p0916' else f'WCP_STOCK_DIR_{pid.upper()}'
            raise ValueError(f'Stock directory for {pid} is required (--app-image or {env_hint})')
        for p in get_patch_profiles(pid):
            stock_path = stock_root / 'eso/bin/apps' / p.name
            if not stock_path.is_file():
                stock_path = stock_root / p.name
            stock = stock_path.read_bytes()
            if sha1_bytes(stock) != p.original_sha1:
                raise AssertionError(f'Gate 5 stock SHA-1 mismatch for {pid}/{p.name}')
            delta = (wcp_dir / 'profiles' / pid / f'{p.name}.wcpatch').read_bytes()
            rebuilt = test_wcp_patch.PatchRun(elf, stock, delta, check_align=True).run(0)
            if sha1_bytes(rebuilt) != p.candidate_sha1:
                raise AssertionError(f'Gate 5 reconstructed SHA-1 mismatch for {pid}/{p.name}')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    prof_grp = parser.add_mutually_exclusive_group()
    prof_grp.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='single firmware profile (default: p0916)')
    prof_grp.add_argument('--profiles', default=None, help='comma-separated profile IDs or "all"')
    parser.add_argument('--version', default=None)
    parser.add_argument(
        '--action',
        default='INSTALL',
        choices=stager.VALID_ACTIONS,
        help='ACTION.txt value (default: INSTALL; use CHECK for experimental builds)',
    )
    parser.add_argument('--out', required=True, type=Path)
    parser.add_argument('--app-image', type=Path, default=None)
    parser.add_argument('--patch-dir', type=Path, default=None)
    parser.add_argument('--cert', type=Path, default=BUILD_DIR / 'mfi_cert')
    parser.add_argument('--signer', type=Path, default=BUILD_DIR / 'mfi_signer')
    parser.add_argument('--wifi-cfg', type=Path, default=BUILD_DIR / 'wcp_wifi_cfg')
    parser.add_argument('--hook', type=Path, default=None)
    parser.add_argument('--license', type=Path, default=REPO_ROOT / 'LICENSE')
    parser.add_argument('--notices', type=Path, default=REPO_ROOT / 'THIRD_PARTY_NOTICES.txt')
    parser.add_argument('--readme', type=Path, default=None)
    args = parser.parse_args()

    selected = stager.parse_profiles_arg(args.profiles, profile=args.profile)
    stager.validate_profile_set_no_conflict(selected)
    if len(selected) == 1:
        pdef = PROFILE_PACKAGE_DEFAULTS[selected[0]]
        version = args.version if args.version is not None else pdef['version']
        app_image = args.app_image if args.app_image is not None else pdef['app_image']
        patch_dir = args.patch_dir if args.patch_dir is not None else default_patch_output(selected[0])
        hook_path = args.hook if args.hook is not None else stager.default_hook_path(selected[0])
        readme_path = args.readme if args.readme is not None else pdef['readme']
        zip_dt = pdef['zip_dt']
    else:
        if args.patch_dir is not None or args.hook is not None or args.app_image is not None:
            raise ValueError('--patch-dir / --hook / --app-image overrides only apply to single-profile packaging')
        version = args.version if args.version is not None else 'multi-preview'
        app_image = None
        patch_dir = None
        hook_path = None
        readme_path = args.readme if args.readme is not None else PROFILE_PACKAGE_DEFAULTS['p0916']['readme']
        zip_dt = FIXED_ZIP_DT

    label = ','.join(selected)
    entries: dict[str, bytes] = {
        'README.txt': stager.read_lf_checked(readme_path),
        'LICENSE': stager.read_lf_checked(args.license),
        'THIRD_PARTY_NOTICES.txt': stager.read_lf_checked(args.notices),
    }

    with tempfile.TemporaryDirectory(prefix='wcp_rel_') as td:
        td_path = Path(td)
        staged_files = stager.stage_bundle(
            td_path / 'staged/mhi2_wcp',
            action=args.action,
            step2_dir=patch_dir,
            cert=args.cert,
            signer=args.signer,
            wifi_cfg=args.wifi_cfg,
            hook=hook_path,
            profiles=selected,
        )
        entries['mod/custom.sh'] = stager.read_lf_checked(stager.PKG_SRC / 'custom.sh')
        for rel, raw in staged_files.items():
            entries[f'mod/mhi2_wcp/{rel}'] = raw
        entries['SHA256SUMS.txt'] = ''.join(
            f'{sha256_bytes(entries[rel])}  {rel}\n' for rel in sorted(entries)
        ).encode('ascii')

        tmp_zip = td_path / f'{args.out.name}.tmp'
        write_deterministic_zip(tmp_zip, entries, zip_dt=zip_dt, approved_elfs=approved_archive_elfs(selected))

        unzip_root = td_path / 'unzipped'
        with zipfile.ZipFile(tmp_zip, 'r') as zf:
            zf.extractall(unzip_root)
        unzipped = {
            p.relative_to(unzip_root).as_posix(): p.read_bytes()
            for p in sorted(unzip_root.rglob('*'))
            if p.is_file()
        }

        verify_gate_1(unzipped, profiles=selected)
        print(f'PASS Gate 1 [{label}]: zero OEM binaries, ELF/WCPATCH1/profile.tsv allowlist, LICENSE & SHA256SUMS verified')
        verify_gate_2(unzipped, profiles=selected)
        print(f'PASS Gate 2 [{label}]: zero PII / local paths / unexpected MACs or UUIDs verified')
        verify_gate_3(unzipped)
        print(f'PASS Gate 3 [{label}]: zero internal project labels verified')
        verify_gate_4(unzipped, profiles=selected, app_image=app_image, expected_action=args.action)
        print(f'PASS Gate 4 [{label}]: pure LF, ACTION={args.action}, manifest pin & offline installer regression verified')
        verify_gate_5(unzip_root, profiles=selected, app_image=app_image)
        print(f'PASS Gate 5 [{label}]: unzipped ARM32 SCTLR.A=1 wcp_patch rebuilt {3 * len(selected)}/{3 * len(selected)} ELFs across {len(selected)} profile(s) byte-exact')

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

    print(f'Profiles      : {label}')
    print(f'Release ZIP   : {args.out}')
    print(f'Version       : {version}')
    print(f'Size          : {len(zip_bytes)} bytes')
    print(f'ZIP SHA-256   : {zip_sha256}')
    print(f'Manifest SHA1 : {manifest_sha1}')


if __name__ == '__main__':
    main()
