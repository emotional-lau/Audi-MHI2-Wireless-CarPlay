"""Build the P0916 Native Wireless CarPlay installer from approved tools and WCPATCH1 deltas."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil

from build_wcp_patch import BUILD_DIR, HEADER, MAGIC, OUTPUT, PROFILES
from build_wcp_hook_so import HOOK_PATH


REPO_ROOT = Path(__file__).resolve().parent.parent
PKG_SRC = REPO_ROOT / 'mib' / 'wcp-installer'
VALID_ACTIONS = ('CHECK', 'INSTALL', 'RESTORE', 'STATUS', 'DUMP')
BUNDLE_MARKER = '.p0916_wcp_bundle'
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
    'payload/btstack.wcpatch': '18f44013619bd101f5dbad0b6df07084dcbef0eb',
    'payload/smartphone_integrator.wcpatch': '1cad04604d2d503e226f3ea7189c3c9ded66c0ee',
    'payload/connectionmanager.wcpatch': 'e72ca18d6ee0d36e1e0e6c4a2aaf65782ad88dc2',
    'tools/wcp_patch': 'c6f6fa141a844a018cede22f72c08252ca396178',
    'payload/mfi_cert': '9cb4137fa1a4eba05c503feedc728f3176e26ba4',
    'payload/mfi_signer': 'd8d1b54b8f1b8c36726c3f11fb7502d710c7a138',
    'payload/wcp_wifi_cfg': 'f93f7693dfb7609d6b97b05735458dccdec17e71',
    'payload/libp0916_wcp_hook.so': '959aecea85ed79caea42014b4171b21e9e73a379',
}
TEXT_FILES = (
    'wrappers/btstack.wrapper.sh', 'wrappers/smartphone_integrator.wrapper.sh',
    'wrappers/connectionmanager.wrapper.sh', 'runtime/wcp_prep_ram.sh', 'runtime/wcp_daemon.sh',
    'gem/y_p0916_wcp.esd', 'gem/status.sh', 'gem/enable.sh', 'gem/disable.sh',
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
}
PROTECTED_NAMES = {
    'p0916_wcp_pair',
    'p0916_wcp_backup',
    'p0916_wcp_logs',
    'p0916_diag',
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
                                 'p0916_diag', 'p0916-public', 'p0916-wiki'} for part in resolved.parts)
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


def stage_bundle(out_dir: Path, *, action='CHECK', patch_dir=OUTPUT,
                 cert=BUILD_DIR / 'mfi_cert', signer=BUILD_DIR / 'mfi_signer',
                 wifi_cfg=BUILD_DIR / 'wcp_wifi_cfg', hook=HOOK_PATH):
    validate_safe_out_dir(out_dir)
    if action not in VALID_ACTIONS:
        raise ValueError('Invalid installer action')
    inputs = {f'payload/{p.name}.wcpatch': patch_dir / f'{p.name}.wcpatch' for p in PROFILES}
    inputs.update({
        'tools/wcp_patch': patch_dir / 'wcp_patch',
        'payload/mfi_cert': cert, 'payload/mfi_signer': signer,
        'payload/wcp_wifi_cfg': wifi_cfg, 'payload/libp0916_wcp_hook.so': hook,
    })
    # Validate everything before touching a recognized existing bundle.
    files = {rel: path.read_bytes() for rel, path in inputs.items()}
    for rel, raw in files.items():
        if sha1_bytes(raw) != BINARY_SHA1[rel]:
            raise ValueError(f'Unapproved P0916 binary or delta: {rel}')
    installer = read_lf_checked(PKG_SRC / 'wcp_installer.sh')
    if installer.count(MANIFEST_PIN) != 1:
        raise ValueError('Installer needs exactly one manifest pin')
    for p in PROFILES:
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
    files[BUNDLE_MARKER] = b'p0916_wcp_bundle\n'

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
    parser.add_argument('--action', default='CHECK', choices=VALID_ACTIONS, help='ACTION.txt value')
    parser.add_argument('--patch-dir', type=Path, default=OUTPUT, help='Directory containing wcp_patch and the deltas')
    parser.add_argument('--cert', type=Path, default=BUILD_DIR / 'mfi_cert')
    parser.add_argument('--signer', type=Path, default=BUILD_DIR / 'mfi_signer')
    parser.add_argument('--wifi-cfg', type=Path, default=BUILD_DIR / 'wcp_wifi_cfg')
    parser.add_argument('--hook', type=Path, default=HOOK_PATH)
    args = parser.parse_args()

    files = stage_bundle(args.out, action=args.action, patch_dir=args.patch_dir,
                         cert=args.cert, signer=args.signer, wifi_cfg=args.wifi_cfg, hook=args.hook)
    print(f'Staged wcp_p0916 bundle at {args.out}')
    print(f'Manifest entries : {len(files["manifest.txt"].splitlines())}')
    print(f'Bundle bytes     : {sum(map(len, files.values()))}')
    print(f'ACTION.txt       : {args.action}')
    for rel in BINARY_SHA1:
        print(f'  {rel:40s} size={len(files[rel]):8d} B sha1={sha1_bytes(files[rel])}')


if __name__ == '__main__':
    main()
