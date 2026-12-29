"""Build the MHI2 Wireless CarPlay installer from approved tools and WCPATCH1 deltas."""

import argparse
import hashlib
from pathlib import Path
import re
import shutil

from build_wcp_patch import BUILD_DIR, HEADER, MAGIC, OUTPUT, PROFILES, default_patch_output, get_patch_profiles
from build_wcp_hook_so import HOOK_PATH, default_hook_path as _default_hook_path
from wcp_profiles import ALL_PROFILES, SUPPORTED_PROFILES, resolve_profile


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
SHARED_BINARY_SHA1 = {
    'tools/wcp_patch': 'c6f6fa141a844a018cede22f72c08252ca396178',
    'payload/mfi_cert': '9cb4137fa1a4eba05c503feedc728f3176e26ba4',
    'payload/mfi_signer': 'd8d1b54b8f1b8c36726c3f11fb7502d710c7a138',
    'payload/wcp_wifi_cfg': '934e35a500830710441254eca044cb95b2351e08',
}


PROFILE_TSV_KEYS = (
    'profile_id',
    'display_name',
    'allowed_trains',
    'stock_sha_btstack',
    'stock_sha_smartphone_integrator',
    'stock_sha_connectionmanager',
    'target_sha_btstack',
    'target_sha_smartphone_integrator',
    'target_sha_connectionmanager',
)

_HARDCODED_LOCK_RE = re.compile(
    rb'(?m)^(?:ALLOWED_TRAINS=\S+|(?:STOCK|TARGET)_SHA_(?:btstack|smartphone_integrator|connectionmanager)=[0-9a-f]{40})$'
)


def parse_profiles_arg(profiles_spec: str | None = None, *, profile: str = 'p0916') -> tuple[str, ...]:
    if profiles_spec is None:
        resolve_profile(profile)
        return (profile,)
    spec = profiles_spec.strip()
    if not spec:
        raise ValueError('--profiles must not be empty')
    if spec.lower() == 'all':
        return tuple(SUPPORTED_PROFILES)
    seen: set[str] = set()
    selected: list[str] = []
    for raw_item in spec.split(','):
        pid = raw_item.strip()
        if not pid:
            raise ValueError(f'Empty profile entry in --profiles: {profiles_spec!r}')
        resolve_profile(pid)
        if pid in seen:
            raise ValueError(f'Duplicate profile in --profiles: {pid!r}')
        seen.add(pid)
        selected.append(pid)
    return tuple(selected)


def validate_profile_set_no_conflict(profiles: tuple[str, ...] | list[str]) -> None:
    if not profiles:
        raise ValueError('At least one profile is required')
    resolved = [resolve_profile(p) for p in profiles]
    for idx, a in enumerate(resolved):
        trains_a = set(a.allowed_trains)
        stock_a = (a.bt.sha1, a.si.sha1, a.cm.sha1)
        for b in resolved[idx + 1:]:
            if a.name == b.name:
                raise ValueError(f'Duplicate profile in bundle: {a.name}')
            overlap = trains_a & set(b.allowed_trains)
            stock_b = (b.bt.sha1, b.si.sha1, b.cm.sha1)
            if overlap and stock_a == stock_b:
                raise ValueError(
                    f'Conflicting profiles in bundle: {a.name} and {b.name} share train(s) '
                    f'{sorted(overlap)} and identical 3x stock SHA-1s'
                )


def render_profile_tsv(profile: str) -> bytes:
    fp = resolve_profile(profile)
    patch_map = {p.name: p for p in get_patch_profiles(profile)}
    values = {
        'profile_id': fp.name,
        'display_name': fp.display_name,
        'allowed_trains': ' '.join(fp.allowed_trains),
        'stock_sha_btstack': patch_map['btstack'].original_sha1,
        'stock_sha_smartphone_integrator': patch_map['smartphone_integrator'].original_sha1,
        'stock_sha_connectionmanager': patch_map['connectionmanager'].original_sha1,
        'target_sha_btstack': patch_map['btstack'].candidate_sha1,
        'target_sha_smartphone_integrator': patch_map['smartphone_integrator'].candidate_sha1,
        'target_sha_connectionmanager': patch_map['connectionmanager'].candidate_sha1,
    }
    lines: list[str] = []
    for key in PROFILE_TSV_KEYS:
        val = values[key]
        if not val or '\t' in val or '\r' in val or '\n' in val or not val.isascii():
            raise ValueError(f'Invalid profile.tsv field {key} for {profile}: {val!r}')
        lines.append(f'{key}\t{val}\n')
    return ''.join(lines).encode('ascii')


def get_profile_binary_sha1(profile: str) -> dict[str, str]:
    fp = resolve_profile(profile)
    prefix = f'profiles/{profile}'
    return {
        f'{prefix}/btstack.wcpatch': fp.artifacts.binary_sha1['payload/btstack.wcpatch'],
        f'{prefix}/smartphone_integrator.wcpatch': fp.artifacts.binary_sha1['payload/smartphone_integrator.wcpatch'],
        f'{prefix}/connectionmanager.wcpatch': fp.artifacts.binary_sha1['payload/connectionmanager.wcpatch'],
        f'{prefix}/libp0916_wcp_hook.so': fp.artifacts.binary_sha1['payload/libp0916_wcp_hook.so'],
    }


def get_bundle_binary_sha1(profiles: tuple[str, ...] | list[str]) -> dict[str, str]:
    out = dict(SHARED_BINARY_SHA1)
    for pid in profiles:
        out.update(get_profile_binary_sha1(pid))
    return out


PROFILE_BINARY_SHA1: dict[str, dict[str, str]] = {
    p: get_bundle_binary_sha1((p,)) for p in SUPPORTED_PROFILES
}
BINARY_SHA1 = PROFILE_BINARY_SHA1['p0916']

PROFILE_ALLOWED_TRAINS: dict[str, str] = {
    p: ' '.join(resolve_profile(p).allowed_trains) for p in SUPPORTED_PROFILES
}


def get_binary_sha1(profile: str = 'p0916') -> dict[str, str]:
    resolve_profile(profile)
    return PROFILE_BINARY_SHA1[profile]


default_hook_path = _default_hook_path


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
    'profiles',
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
    'p0916_wcp_pair_bak',
    'mhi2_wcp_pair',
    'mhi2_wcp_backup',
    'mhi2_wcp_logs',
    'mhi2_wcp_diag',
    'mhi2_wcp_cores',
    'mhi2_wcp_pair_bak',
    'p0916-public',
    'p0916-wiki',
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
                                 'p0916_diag', 'p0916_wcp_pair_bak',
                                 'mhi2_wcp_pair', 'mhi2_wcp_backup', 'mhi2_wcp_logs',
                                 'mhi2_wcp_diag', 'mhi2_wcp_cores', 'mhi2_wcp_pair_bak',
                                 'p0916-public', 'p0916-wiki'} for part in resolved.parts)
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


def stage_bundle(out_dir: Path, *, action='INSTALL', step2_dir=None,
                 cert=BUILD_DIR / 'mfi_cert', signer=BUILD_DIR / 'mfi_signer',
                 wifi_cfg=BUILD_DIR / 'wcp_wifi_cfg', hook=None,
                 profile: str = 'p0916', profiles: tuple[str, ...] | list[str] | str | None = None):
    if profiles is not None:
        selected = parse_profiles_arg(profiles) if isinstance(profiles, str) else tuple(profiles)
        if not selected:
            raise ValueError('profiles must not be empty')
        for pid in selected:
            resolve_profile(pid)
    else:
        resolve_profile(profile)
        selected = (profile,)
    if len(selected) > 1 and (step2_dir is not None or hook is not None):
        raise ValueError('--patch-dir / --hook overrides only apply to single-profile staging')
    validate_profile_set_no_conflict(selected)
    validate_safe_out_dir(out_dir)
    if action not in VALID_ACTIONS:
        raise ValueError('Invalid installer action')

    shared_patch_dir = step2_dir if step2_dir is not None else default_patch_output(selected[0])
    inputs: dict[str, Path] = {
        'tools/wcp_patch': shared_patch_dir / 'wcp_patch',
        'payload/mfi_cert': cert,
        'payload/mfi_signer': signer,
        'payload/wcp_wifi_cfg': wifi_cfg,
    }
    expected_sha1 = get_bundle_binary_sha1(selected)

    for pid in selected:
        pdir = step2_dir if (step2_dir is not None and len(selected) == 1) else default_patch_output(pid)
        hpath = hook if (hook is not None and len(selected) == 1) else default_hook_path(pid)
        for p in get_patch_profiles(pid):
            inputs[f'profiles/{pid}/{p.name}.wcpatch'] = pdir / f'{p.name}.wcpatch'
        inputs[f'profiles/{pid}/libp0916_wcp_hook.so'] = hpath

    # Validate everything before touching a recognized existing bundle.
    files = {rel: path.read_bytes() for rel, path in inputs.items()}
    for rel, raw in files.items():
        if sha1_bytes(raw) != expected_sha1[rel]:
            raise ValueError(f'Unapproved binary or delta: {rel}')

    for pid in selected:
        for p in get_patch_profiles(pid):
            rel = f'profiles/{pid}/{p.name}.wcpatch'
            magic, _, _, _, old, new = HEADER.unpack_from(files[rel])
            if (magic, old.hex(), new.hex()) != (MAGIC, p.original_sha1, p.candidate_sha1):
                raise ValueError(f'WCPATCH1 profile mismatch: {pid}/{p.name}')
        files[f'profiles/{pid}/profile.tsv'] = render_profile_tsv(pid)

    installer = read_lf_checked(PKG_SRC / 'wcp_installer.sh')
    if installer.count(MANIFEST_PIN) != 1:
        raise ValueError('Installer needs exactly one manifest pin')
    if _HARDCODED_LOCK_RE.search(installer):
        raise ValueError('Installer must not contain hardcoded firmware train or SHA-1 locks')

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
    parser.add_argument('--out', required=True, type=Path, help='Output directory (e.g. E:/mod/mhi2_wcp)')
    prof_grp = parser.add_mutually_exclusive_group()
    prof_grp.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='single firmware profile (default: p0916)')
    prof_grp.add_argument('--profiles', default=None, help='comma-separated profile IDs or "all"')
    parser.add_argument('--action', default='INSTALL', choices=VALID_ACTIONS, help='ACTION.txt value (default: INSTALL)')
    parser.add_argument('--patch-dir', type=Path, default=None, help='Directory containing wcp_patch and the deltas (single profile only)')
    parser.add_argument('--step2-dir', dest='patch_dir', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--cert', type=Path, default=BUILD_DIR / 'mfi_cert')
    parser.add_argument('--signer', type=Path, default=BUILD_DIR / 'mfi_signer')
    parser.add_argument('--wifi-cfg', type=Path, default=BUILD_DIR / 'wcp_wifi_cfg')
    parser.add_argument('--hook', type=Path, default=None)
    args = parser.parse_args()

    selected = parse_profiles_arg(args.profiles, profile=args.profile)
    files = stage_bundle(args.out, action=args.action, step2_dir=args.patch_dir,
                         cert=args.cert, signer=args.signer, wifi_cfg=args.wifi_cfg,
                         hook=args.hook, profiles=selected)
    binary_sha1 = get_bundle_binary_sha1(selected)
    print(f'Staged mhi2_wcp [{",".join(selected)}] bundle at {args.out}')
    print(f'Profiles         : {len(selected)} ({", ".join(selected)})')
    print(f'Manifest entries : {len(files["manifest.txt"].splitlines())}')
    print(f'Bundle bytes     : {sum(map(len, files.values()))}')
    print(f'ACTION.txt       : {args.action}')
    for rel in binary_sha1:
        print(f'  {rel:52s} size={len(files[rel]):8d} B sha1={sha1_bytes(files[rel])}')


if __name__ == '__main__':
    main()
