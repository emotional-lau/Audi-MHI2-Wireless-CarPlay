"""Build the P0916 Native Wireless CarPlay installer from approved tools and WCPATCH1 deltas."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil

from build_wcp_patch import BUILD_DIR, HEADER, MAGIC, OUTPUT, PROFILES, default_patch_output, get_patch_profiles
from build_wcp_hook_so import HOOK_PATH, default_hook_path
from wcp_profiles import ALL_PROFILES, resolve_profile


REPO_ROOT = Path(__file__).resolve().parent.parent
PKG_SRC = REPO_ROOT / 'mib' / 'wcp-installer'
VALID_ACTIONS = ('CHECK', 'INSTALL', 'RESTORE', 'STATUS', 'DUMP')
BUNDLE_MARKER = '.mhi2_wcp_bundle'
MANIFEST_PIN = b'EXPECTED_MANIFEST_SHA1=UNSTAGED\n'
# Match words separated by spaces, underscores or hyphens, including marker values.
# The existing RAM path and low-level event names are part of the runtime interface.
INTERNAL_LABEL = re.compile(
    r'(?<![a-z0-9])(?:route(?:[ _-]+[a-z]|m|[ _-]*\d+)|(?:step|phase)[ _-]*\d+[a-z]?'
    r'|stage[ _-]+[a-d]|(?:stage[ _-]*)?6b2|2d-[12]|wcp-rx-\d+)(?![a-z0-9])'
    r'|(?:路线|阶段|顺位)\s*(?:[a-z]|\d+)', re.IGNORECASE | re.ASCII)


def check_release_labels(rel: str, raw: bytes) -> None:
    if INTERNAL_LABEL.search(rel) or INTERNAL_LABEL.search(raw.decode('utf-8', errors='replace')):
        raise ValueError(f'Internal project label in {rel}')


# Reviewed inputs only. Never derive the allowlist from files supplied on the CLI.
BINARY_SHA1 = {
    'payload/btstack.wcpatch': 'a653603a3efb01ada6bb4d0c6c31be1276c90714',
    'payload/smartphone_integrator.wcpatch': '1cad04604d2d503e226f3ea7189c3c9ded66c0ee',
    'payload/connectionmanager.wcpatch': 'e72ca18d6ee0d36e1e0e6c4a2aaf65782ad88dc2',
    'tools/wcp_patch': 'c6f6fa141a844a018cede22f72c08252ca396178',
    'payload/mfi_cert': '9cb4137fa1a4eba05c503feedc728f3176e26ba4',
    'payload/mfi_signer': 'd8d1b54b8f1b8c36726c3f11fb7502d710c7a138',
    'payload/wcp_wifi_cfg': 'b02e1355ad80d234d1a5b8922fbd110fbd9a81aa',
    'payload/libp0916_wcp_hook.so': '47abe820f61664344a9d7c74fc2cc4da9017ba81',
}

PROFILE_BINARY_SHA1: dict[str, dict[str, str]] = {
    'p0916': BINARY_SHA1,
    'k0730_052prod': {
        'payload/btstack.wcpatch': '40709cffa54a6314f671e52efd462e007a9d73e7',
        'payload/smartphone_integrator.wcpatch': '3cbca8d6c2830960272c2cfa10f942c0b15acae4',
        'payload/connectionmanager.wcpatch': '59fa6396694f5d930b9104a8afca9cea4367c61e',
        'tools/wcp_patch': 'c6f6fa141a844a018cede22f72c08252ca396178',
        'payload/mfi_cert': '9cb4137fa1a4eba05c503feedc728f3176e26ba4',
        'payload/mfi_signer': 'd8d1b54b8f1b8c36726c3f11fb7502d710c7a138',
        'payload/wcp_wifi_cfg': 'b02e1355ad80d234d1a5b8922fbd110fbd9a81aa',
        'payload/libp0916_wcp_hook.so': '411736823ef68a093a189710d505a38df9bd12ae',
    },
    'au57x_k3663': {
        'payload/btstack.wcpatch': 'ced2fe5790fe6524a7dffcd164caf3f9fd3bed9e',
        'payload/smartphone_integrator.wcpatch': '93cdbb37b3a24a4ea23049d8b36ff0f522740e20',
        'payload/connectionmanager.wcpatch': 'd8c878a13c8b0098a14ba1bf03a4dd23c59f8375',
        'tools/wcp_patch': 'c6f6fa141a844a018cede22f72c08252ca396178',
        'payload/mfi_cert': '9cb4137fa1a4eba05c503feedc728f3176e26ba4',
        'payload/mfi_signer': 'd8d1b54b8f1b8c36726c3f11fb7502d710c7a138',
        'payload/wcp_wifi_cfg': 'b02e1355ad80d234d1a5b8922fbd110fbd9a81aa',
        'payload/libp0916_wcp_hook.so': 'd34ca6d3320dde446ce1de9cec58935e629c8519',
    },
    'aug22_mu1438': {
        'payload/btstack.wcpatch': '29ead4d4ce3642b66ea3ed0bdeb98c88f6a8cc38',
        'payload/smartphone_integrator.wcpatch': '5bf4066657b6ce257a2c9afabc7845c522a276df',
        'payload/connectionmanager.wcpatch': '7751132ee6ce5b2f43fa1331ab5642812d5afa3c',
        'tools/wcp_patch': 'c6f6fa141a844a018cede22f72c08252ca396178',
        'payload/mfi_cert': '9cb4137fa1a4eba05c503feedc728f3176e26ba4',
        'payload/mfi_signer': 'd8d1b54b8f1b8c36726c3f11fb7502d710c7a138',
        'payload/wcp_wifi_cfg': 'b02e1355ad80d234d1a5b8922fbd110fbd9a81aa',
        'payload/libp0916_wcp_hook.so': '83c849946a3b1bbff86f8977196436c681311715',
    },
    'au57x_k1006_2': {
        'payload/btstack.wcpatch': '986e4d3e5d91bbc65821b08bf051f6f7047b44ed',
        'payload/smartphone_integrator.wcpatch': 'f6457ba88c82244ed93762c7abdecb0cebf2c919',
        'payload/connectionmanager.wcpatch': 'fb3726f6589ccc17b84fc0e2fad62de67a6878e3',
        'tools/wcp_patch': 'c6f6fa141a844a018cede22f72c08252ca396178',
        'payload/mfi_cert': '9cb4137fa1a4eba05c503feedc728f3176e26ba4',
        'payload/mfi_signer': 'd8d1b54b8f1b8c36726c3f11fb7502d710c7a138',
        'payload/wcp_wifi_cfg': 'b02e1355ad80d234d1a5b8922fbd110fbd9a81aa',
        'payload/libp0916_wcp_hook.so': 'c7edd11095a112ac4465273ece7b55fd54ad0f90',
    },
}

PROFILE_ALLOWED_TRAINS: dict[str, str] = {
    'p0916': 'MHI2_CN_AU37x_P0916 MHI2_CN_AU37x_P1003',
    'k0730_052prod': 'MHI2_CN_AUG22_K0730',
    'au57x_k3663': 'MHI2_ER_AU57x_K3663_1 MHI2_ER_AU57x_K3663',
    'aug22_mu1438': 'MHI2_ER_AUG22_K3346 MHI2_ER_AUG22_K3344',
    'au57x_k1006_2': 'MHI2_CN_AU57x_K1006_2',
}


def get_binary_sha1(profile: str = 'p0916') -> dict[str, str]:
    resolve_profile(profile)
    return PROFILE_BINARY_SHA1[profile]


def _replace_installer_line(installer: bytes, key: str, value: str) -> bytes:
    pattern = re.compile(rf'(?m)^{re.escape(key)}=[^\n]*$'.encode('ascii'))
    updated, count = pattern.subn(f'{key}={value}'.encode('ascii'), installer)
    if count != 1:
        raise ValueError(f'Installer expected exactly one {key}= line, found {count}')
    return updated
TEXT_FILES = (
    'wrappers/btstack.wrapper.sh', 'wrappers/smartphone_integrator.wrapper.sh',
    'wrappers/connectionmanager.wrapper.sh', 'runtime/wcp_prep_ram.sh', 'runtime/wcp_daemon.sh',
    'gem/y_mhi2_wcp.esd', 'gem/status.sh', 'gem/enable.sh', 'gem/disable.sh',
    'gem/export_logs.sh', 'gem/clear_pair.sh',
)
ALLOWED_BUNDLE_ENTRIES = {
    'wcp_installer.sh',
    'manifest.txt',
    'ACTION.txt',
    'payload',
    'tools',
    'wrappers',
    'runtime',
    'gem',
    BUNDLE_MARKER,
    '.p0916_wcp_bundle',
}
PROTECTED_NAMES = {
    'p0916_wcp_pair',
    'p0916_wcp_backup',
    'p0916_wcp_logs',
    'p0916_diag',
    'mhi2_wcp_pair',
    'mhi2_wcp_backup',
    'mhi2_wcp_logs',
    'mhi2_wcp_diag',
    'mhi2_wcp_cores',
    'mhi2_wcp_pair_bak',
    'p0916-public',
    'local',
    'native',
    'tools',
    'mib',
    'docs',
    '.git',
}


def validate_safe_out_dir(out_dir: Path) -> None:
    if out_dir.is_symlink() or out_dir.is_junction():
        raise ValueError(f'Refusing symlink output path: {out_dir}')
    resolved = out_dir.resolve()
    repo_resolved = REPO_ROOT.resolve()
    if (
        resolved == resolved.parent
        or resolved == repo_resolved
        or resolved == repo_resolved.parent
        or resolved in repo_resolved.parents
        or resolved == Path.home().resolve()
        or resolved.name.lower() in PROTECTED_NAMES
        or any(part.lower() in {'p0916_wcp_pair', 'p0916_wcp_backup', 'p0916_wcp_logs',
                                 'p0916_diag', 'mhi2_wcp_pair', 'mhi2_wcp_backup',
                                 'mhi2_wcp_logs', 'mhi2_wcp_diag', 'mhi2_wcp_cores',
                                 'mhi2_wcp_pair_bak', 'p0916-public', 'p0916-wiki'} for part in resolved.parts)
    ):
        raise ValueError(f'Refusing protected output path: {out_dir}')
    if out_dir.exists():
        if not out_dir.is_dir():
            raise ValueError(f'Refusing non-directory output path: {out_dir}')
        entries = {p.name for p in out_dir.iterdir()}
        if entries:
            recognized = (
                (out_dir / BUNDLE_MARKER).is_file()
                or ((out_dir / 'wcp_installer.sh').is_file() and (out_dir / 'manifest.txt').is_file())
            )
            if not (entries <= ALLOWED_BUNDLE_ENTRIES and recognized):
                raise ValueError(f'Refusing to remove non-empty unrecognized directory: {out_dir}')


def sha1_bytes(data: bytes) -> str:
    return hashlib.sha1(data).hexdigest()


def read_lf_checked(src: Path) -> bytes:
    raw = src.read_bytes()
    if not raw or b'\r' in raw:
        raise ValueError(f'Expected non-empty pure LF text in {src}')
    return raw


def stage_bundle(out_dir: Path, *, action='CHECK', patch_dir=None,
                 cert=BUILD_DIR / 'mfi_cert', signer=BUILD_DIR / 'mfi_signer',
                 wifi_cfg=BUILD_DIR / 'wcp_wifi_cfg', hook=None, profile: str = 'p0916'):
    resolve_profile(profile)
    validate_safe_out_dir(out_dir)
    if action not in VALID_ACTIONS:
        raise ValueError('Invalid installer action')
    patch_profiles = get_patch_profiles(profile)
    binary_sha1 = get_binary_sha1(profile)
    p_dir = patch_dir if patch_dir is not None else default_patch_output(profile)
    hook_path = hook if hook is not None else default_hook_path(profile)
    inputs = {f'payload/{p.name}.wcpatch': p_dir / f'{p.name}.wcpatch' for p in patch_profiles}
    inputs.update({
        'tools/wcp_patch': p_dir / 'wcp_patch',
        'payload/mfi_cert': cert, 'payload/mfi_signer': signer,
        'payload/wcp_wifi_cfg': wifi_cfg, 'payload/libp0916_wcp_hook.so': hook_path,
    })
    # Validate everything before touching a recognized existing bundle.
    files = {rel: path.read_bytes() for rel, path in inputs.items()}
    for rel, raw in files.items():
        if sha1_bytes(raw) != binary_sha1[rel]:
            raise ValueError(f'Unapproved {profile} binary or delta: {rel}')
    installer = read_lf_checked(PKG_SRC / 'wcp_installer.sh')
    if installer.count(MANIFEST_PIN) != 1:
        raise ValueError('Installer needs exactly one manifest pin')
    if profile != 'p0916':
        installer = _replace_installer_line(installer, 'ALLOWED_TRAINS', f"'{PROFILE_ALLOWED_TRAINS[profile]}'")
        for p in patch_profiles:
            installer = _replace_installer_line(installer, f'STOCK_SHA_{p.name}', p.original_sha1)
            installer = _replace_installer_line(installer, f'TARGET_SHA_{p.name}', p.candidate_sha1)
    for p in patch_profiles:
        magic, _, _, _, old, new = HEADER.unpack_from(files[f'payload/{p.name}.wcpatch'])
        if (magic, old.hex(), new.hex()) != (MAGIC, p.original_sha1, p.candidate_sha1):
            raise ValueError(f'WCPATCH1 profile mismatch: {p.name}')
        for key, digest in [('STOCK', old.hex()), ('TARGET', new.hex())]:
            if f'{key}_SHA_{p.name}={digest}'.encode('ascii') not in installer.splitlines():
                raise ValueError(f'Installer profile mismatch: {key} {p.name}')
    files.update({rel: read_lf_checked(PKG_SRC / rel) for rel in TEXT_FILES})
    manifest = ''.join(f'{sha1_bytes(data)}  {rel}\n' for rel, data in files.items()).encode('ascii')
    files['manifest.txt'] = manifest
    files['wcp_installer.sh'] = installer.replace(
        MANIFEST_PIN, f'EXPECTED_MANIFEST_SHA1={sha1_bytes(manifest)}\n'.encode('ascii'))
    files['ACTION.txt'] = f'{action}\n'.encode('ascii')
    files[BUNDLE_MARKER] = b'mhi2_wcp_bundle\n'

    # The menu entry is distributed separately, outside the manifest.
    check_release_labels('custom.sh', read_lf_checked(PKG_SRC / 'custom.sh'))
    for rel, raw in files.items():
        check_release_labels(rel, raw)

    if out_dir.exists():
        shutil.rmtree(out_dir)
    for rel, data in files.items():
        dst = out_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', required=True, type=Path, help='Output directory (e.g. <SD_CARD>/mod/wcp_p0916)')
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--action', default='CHECK', choices=VALID_ACTIONS, help='ACTION.txt value')
    parser.add_argument('--patch-dir', type=Path, default=None, help='Directory containing wcp_patch and the deltas')
    parser.add_argument('--cert', type=Path, default=BUILD_DIR / 'mfi_cert')
    parser.add_argument('--signer', type=Path, default=BUILD_DIR / 'mfi_signer')
    parser.add_argument('--wifi-cfg', type=Path, default=BUILD_DIR / 'wcp_wifi_cfg')
    parser.add_argument('--hook', type=Path, default=None)
    args = parser.parse_args()

    files = stage_bundle(args.out, action=args.action, patch_dir=args.patch_dir,
                         cert=args.cert, signer=args.signer, wifi_cfg=args.wifi_cfg,
                         hook=args.hook, profile=args.profile)
    binary_sha1 = get_binary_sha1(args.profile)
    print(f'Staged wcp_p0916 [{args.profile}] bundle at {args.out}')
    print(f'Manifest entries : {len(files["manifest.txt"].splitlines())}')
    print(f'Bundle bytes     : {sum(map(len, files.values()))}')
    print(f'ACTION.txt       : {args.action}')
    for rel in binary_sha1:
        print(f'  {rel:40s} size={len(files[rel]):8d} B sha1={sha1_bytes(files[rel])}')


if __name__ == '__main__':
    main()
