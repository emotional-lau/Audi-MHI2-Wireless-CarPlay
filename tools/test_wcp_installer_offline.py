"""Offline static + simulated-root integration tests for the MHI2 Wireless CarPlay installer and GEM."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

import stage_wcp_installer as stager
from build_wcp_patch import BUILD_DIR, PROFILES, get_patch_profiles
from wcp_profiles import ALL_PROFILES, SUPPORTED_PROFILES, get_installer_test_config, resolve_profile, resolve_stock_dir

REPO_ROOT = Path(__file__).resolve().parent.parent
PKG_SRC = REPO_ROOT / 'mib' / 'wcp-installer'
STOCK_HASHES = {
    'btstack': 'd66bb2b5995a0034953f3b7f514c97a1bb0ec6d8',
    'smartphone_integrator': '53d46e8e033e6526f2081f7110fc0ae76bc11752',
    'connectionmanager': '34ba56a1f48400f2bb5a9421d16c19422d6a1df3',
}
INSTALLER_TEST_PROFILES: dict[str, dict] = {
    p: get_installer_test_config(p, REPO_ROOT / 'local/p0916/stock') for p in SUPPORTED_PROFILES
}


def _resolve_profile_stock_dir(profile: str, override: Path | None = None) -> Path:
    found = resolve_stock_dir(profile, build_dir=BUILD_DIR, override=override)
    if found is None or not found.is_dir():
        env_hint = 'P0916_APPIMG' if profile == 'p0916' else f'WCP_STOCK_DIR_{profile.upper()}'
        raise AssertionError(f'Missing stock dir for {profile} (pass --stock-dir or set {env_hint})')
    return found

MAC_RE = re.compile(r'\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b')
UUID_RE = re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b')


def find_posix_sh():
    for env_name in ('POSIX_SH', 'SH'):
        env_sh = os.environ.get(env_name)
        if env_sh and Path(env_sh).is_file():
            return env_sh
    found = shutil.which('sh')
    if found:
        return found
    prog_files = os.environ.get('ProgramFiles')
    if prog_files:
        git_sh = Path(prog_files) / 'Git/bin/sh.exe'
        if git_sh.is_file():
            return str(git_sh)
    raise AssertionError('POSIX sh executable not found')


def sha1_of(path: Path) -> str:
    return hashlib.sha1(path.read_bytes()).hexdigest()


MISSING_QNX_CMD_RE = re.compile(
    r'(?:^|[;&|(`]\s*|\$\(\s*|\b(?:then|do|else|if)\s+|!\s*)'
    r'(?:printf|rmdir|mktemp|stat|readlink|realpath|seq|xargs|which|pgrep|pkill|timeout|'
    r'od|hexdump|xxd|md5sum|sha256sum|cksum|date|hostname|id|tr)'
    r'(?=$|\s|[;&|)`])'
)


FORBIDDEN_PROFILE_EXEC_RE = re.compile(
    r'(?:^|[;&|(`]\s*|\b(?:then|do|else|if)\s+)(?:source|\.|eval)\s+.*profile\.tsv'
)


def _line_has_unguarded_mkdir_p(line: str) -> bool:
    if not re.search(r'\bmkdir\b[^\n]*\s-p\b', line):
        return False
    if re.search(r'\[\s+-d\s+[^\]]+\]\s*\|\|.*\bmkdir\b[^\n]*\s-p\b', line):
        return False
    return True


def _line_has_forbidden_qnx_cmd(line: str) -> str | None:
    stripped = line.strip()
    if '[[' in line or ']]' in line:
        return 'bashism [[ ]] found'
    if re.match(r'^local\s+', stripped):
        return 'bashism local found'
    if re.match(r'^function\s+\w+', stripped):
        return 'bashism function keyword found'
    if '<<<' in line:
        return 'bashism here-string <<< found'
    if re.search(r'(?:^|[;&|]\s*)source\s+', line):
        return 'bashism source command found (use .)'
    if re.search(r'(?:^|[;&|(`]\s*|\b(?:then|do|else|if)\s+)eval(?=$|\s)', line):
        return 'forbidden eval command found'
    if FORBIDDEN_PROFILE_EXEC_RE.search(line):
        return 'forbidden shell execution of profile.tsv (must parse via awk)'
    if re.search(r'\$\{[^}]*(?:,,|\^\^)\}', line):
        return 'bashism case modification ${...,,/^^} found'
    m = MISSING_QNX_CMD_RE.search(line)
    if m:
        return f'missing QNX 6.5 MMX command in shell context: {m.group(0).strip()}'
    return None


def check_no_bashisms(path: Path, text: str):
    in_awk = False
    for idx, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith('#'):
            continue
        if not in_awk and re.search(r"\bawk\b(?:\s+-[A-Za-z]\s+(?:'[^']*'|\"[^\"]*\"|\S+))*\s+'", line):
            after_awk = line[line.index('awk'):]
            if after_awk.count("'") % 2 == 1:
                in_awk = True
            continue
        if not in_awk:
            err = _line_has_forbidden_qnx_cmd(line)
            assert err is None, f'{path.name}:{idx}: {err}: {line}'
        elif "'" in line:
            in_awk = False


def run_static_checks(sh_bin: str):
    for sample in ('Route M', 'p0916_wcp_route_m_bundle', 'Step 2D-2', 'STAGE_C', '路线 2'):
        try:
            stager.check_release_labels('fixture', sample.encode('utf-8'))
        except ValueError as exc:
            assert 'Internal project label' in str(exc)
        else:
            raise AssertionError(f'Internal label passed the release check: {sample}')

    # Self-test linter rules against positives and safe negatives
    for bad in (
        "printf '%s\\n' foo",
        'if rmdir /tmp/x; then',
        'x=$(mktemp)',
        'stat -c %s f',
        'source /tmp/a.sh',
        "echo abc | tr -cd '0-9a-f'",
        'eval "x=1"',
        '. "$pkg_dir/profiles/p0916/profile.tsv"',
        'source "$pkg_dir/profiles/p0916/profile.tsv"',
        'eval "$(cat installed_profile.tsv)"',
    ):
        assert _line_has_forbidden_qnx_cmd(bad) is not None, f'Linter failed to catch: {bad}'
    for good in (
        'ls -l "$f" > "$ram/foo.stat"',
        'src_stat=1',
        'status=ok',
        'echo "date check skipped"',
        'train_match=yes',
        'if true; then',
        'validate_profile_tsv "$rap_tsv" "$rap_pid"',
    ):
        assert _line_has_forbidden_qnx_cmd(good) is None, f'Linter false-positive on: {good}'
    for bad_mk in (
        'mkdir -p "$pf_tmp_dir" 2>/dev/null || return 1',
        'if [ -n "$d" ] && mkdir -p "$d"; then',
        'mkdir -p /tmp/x',
    ):
        assert _line_has_unguarded_mkdir_p(bad_mk), f'Linter failed to catch bare mkdir -p: {bad_mk}'
    for good_mk in (
        '[ -d "$RAM" ] || mkdir "$RAM" 2>/dev/null || mkdir -p "$RAM" 2>/dev/null || :',
        '[ -d "$d" ] || mkdir -p "$d" 2>/dev/null',
        'ensure_dir "$pf_tmp_dir" || return 1',
        'mkdir "$d" 2>/dev/null',
    ):
        assert not _line_has_unguarded_mkdir_p(good_mk), f'Linter false-positive on mkdir: {good_mk}'

    all_files = sorted(p for p in PKG_SRC.rglob('*') if p.is_file())
    assert len(all_files) >= 14
    for p in all_files:
        raw = p.read_bytes()
        stager.check_release_labels(p.name, raw)
        assert raw, f'{p} is empty'
        assert b'\r' not in raw, f'{p} contains CR (CRLF)'
        text = raw.decode('utf-8')
        assert '@' not in text.replace('"$@"', ''), f'{p} contains @ outside "$@"'
        assert not MAC_RE.search(text), f'{p} contains MAC-like literal'
        assert not UUID_RE.search(text), f'{p} contains UUID-like literal'

        if p.name == 'wcp_installer.sh':
            assert not stager._HARDCODED_LOCK_RE.search(raw), 'wcp_installer.sh must not hardcode firmware train or SHA-1 locks'

        if p.suffix == '.sh':
            assert text.startswith('#!/bin/sh\n'), f'{p} missing #!/bin/sh'
            subprocess.run([sh_bin, '-n', str(p)], check=True)
            check_no_bashisms(p, text)
            for idx, line in enumerate(text.splitlines(), start=1):
                st_ln = line.strip()
                if st_ln.startswith('#'):
                    continue
                assert not FORBIDDEN_PROFILE_EXEC_RE.search(line), f'{p.name}:{idx}: forbidden profile.tsv execution: {line}'
            # Never touch coverart_hook.jar
            for idx, line in enumerate(text.splitlines(), start=1):
                if 'coverart_hook.jar' in line and not line.strip().startswith('#'):
                    for bad_op in ('rm ', 'mv ', 'cp ', '>', 'chmod '):
                        assert bad_op not in line, f'{p.name}:{idx}: forbidden mutation near coverart_hook.jar: {line}'
            # No raw rm -rf outside safe_rm_owned_dir
            in_safe_fn = False
            for idx, line in enumerate(text.splitlines(), start=1):
                st = line.strip()
                if st.startswith('safe_rm_owned_dir()'):
                    in_safe_fn = True
                elif in_safe_fn and st == '}':
                    in_safe_fn = False
                elif not in_safe_fn and not st.startswith('#'):
                    assert 'rm -rf' not in line, f'{p.name}:{idx}: raw rm -rf outside safe_rm_owned_dir'
            # Forbid rmdir (absent on P0916 QNX MMX)
            for idx, line in enumerate(text.splitlines(), start=1):
                st = line.strip()
                if st.startswith('#'):
                    continue
                assert not re.search(r'\brmdir\b', st), f'{p.name}:{idx}: rmdir is absent on P0916 QNX MMX: {st}'
            # Forbid bare mkdir -p outside ensure_dir() or same-line [ -d ... ] || guard (QNX symlink mkdir -p bug)
            in_ensure_dir = False
            for idx, line in enumerate(text.splitlines(), start=1):
                st = line.strip()
                if st.startswith('ensure_dir()'):
                    in_ensure_dir = True
                elif in_ensure_dir and st == '}':
                    in_ensure_dir = False
                elif not in_ensure_dir and not st.startswith('#'):
                    assert not _line_has_unguarded_mkdir_p(line), (
                        f'{p.name}:{idx}: bare mkdir -p outside ensure_dir() or [ -d ] guard: {line}'
                    )

        if p.suffix == '.esd':
            screen_lines = [ln.strip() for ln in text.splitlines() if ln.strip().startswith('screen ')]
            assert screen_lines, f'{p.name}: missing screen directive'
            for sl in screen_lines:
                assert re.match(r'^screen\s+\S+\s+\S+$', sl), f'{p.name}: invalid GEM screen directive (no spaces in screen name): {sl}'

        if p.name in ('wcp_daemon.sh', 'wcp_prep_ram.sh') or p.parent.name in ('gem', 'wrappers') and p.suffix == '.sh':
            for idx, line in enumerate(text.splitlines(), start=1):
                st = line.strip()
                if st.startswith('#'):
                    continue
                assert not re.search(r'\b(date|sha1sum|hostname|id)\b', st), (
                    f'{p.name}:{idx}: cardless runtime/GEM/wrapper script must not rely on missing MMX command: {st}'
                )

        if p.parent.name != 'release' and p.suffix in ('.sh', '.esd'):
            for forbidden_ui in (
                '=>P0916_WCP<=',
                'P0916 Native Wireless CarPlay',
                'P0916 CHECK:',
                'P0916 INSTALL:',
                'P0916 RESTORE:',
                'P0916 ERROR:',
            ):
                assert forbidden_ui not in text, f'{p.name}: forbidden legacy user-facing string {forbidden_ui!r}'

    assert (PKG_SRC / 'ACTION.txt').read_bytes() == b'INSTALL\n', 'ACTION.txt must default to INSTALL\\n'
    print(f'PASS: Static checks passed on {len(all_files)} wcp-installer files.')


def write_qnx_mkdir_mock(dest_dir: Path):
    dest_dir.mkdir(parents=True, exist_ok=True)
    mkdir_sh = dest_dir / 'mkdir'
    mkdir_sh.write_text(
        """#!/bin/sh
real_mkdir=/usr/bin/mkdir
[ -x "$real_mkdir" ] || real_mkdir=/bin/mkdir
if [ "${WCP_TEST_QNX_SYMLINK_MKDIR:-0}" = 1 ]; then
    has_p=no
    for arg in "$@"; do
        case "$arg" in
            -p) has_p=yes ;;
            -*) ;;
        esac
    done
    if [ "$has_p" = yes ]; then
        for arg in "$@"; do
            case "$arg" in -*) continue ;; esac
            norm=${arg%/}
            if [ -L "$norm" ]; then
                echo "mkdir: $arg: File exists" >&2
                exit 1
            fi
            if [ -n "${WCP_TEST_QNX_SYMLINK_PATHS:-}" ]; then
                old_ifs=$IFS
                IFS='|'
                for sp in $WCP_TEST_QNX_SYMLINK_PATHS; do
                    sp_norm=${sp%/}
                    [ -n "$sp_norm" ] || continue
                    case "$norm" in
                        "$sp_norm"|"$sp_norm"/*)
                            IFS=$old_ifs
                            echo "mkdir: $arg: File exists" >&2
                            exit 1
                            ;;
                    esac
                done
                IFS=$old_ifs
            fi
        done
    fi
fi
exec "$real_mkdir" "$@"
""",
        encoding='utf-8',
        newline='\n',
    )
    mkdir_sh.chmod(0o755)


def write_mock_tools(mock_bin: Path, root: Path):
    mock_bin.mkdir(parents=True, exist_ok=True)
    write_qnx_mkdir_mock(mock_bin)
    state_file = root / '.mock_app_mode'
    state_file.write_text('ro\n', encoding='utf-8')
    log_file = root / '.mock_cmds.log'

    mount_sh = mock_bin / 'mount'
    mount_sh.write_text(
        f"""#!/bin/sh
if [ "$#" -eq 0 ]; then
    if [ "${{WCP_TEST_QNX_OMIT_RO:-0}}" = 1 ]; then
        echo "/net/mmx.mibhigh.net/dev/mnand0t177 on /mnt/app type qnx6 "
        echo "/net/mmx.mibhigh.net/dev/mnand0t179 on /mnt/ota type qnx6 "
    else
        mode=$(cat "{state_file.as_posix()}" 2>/dev/null || echo rw)
        echo "/net/mmx.mibhigh.net/dev/mnand0t177 on /mnt/app type qnx6 ($mode)"
        echo "/net/mmx.mibhigh.net/dev/mnand0t179 on /mnt/ota type qnx6 (rw)"
    fi
    exit 0
fi
echo "mount $*" >> "{log_file.as_posix()}"
if [ "$1" = "-uw" ] && [ "$2" = "/mnt/app" ]; then
    echo rw > "{state_file.as_posix()}"
elif [ "$1" = "-ur" ] && [ "$2" = "/mnt/app" ]; then
    echo ro > "{state_file.as_posix()}"
fi
exit 0
""",
        encoding='utf-8',
        newline='\n',
    )
    for name, body in {
        'sync': f'#!/bin/sh\necho "sync" >> "{log_file.as_posix()}"\nexit 0\n',
        'pfctl': f'#!/bin/sh\necho "pfctl $*" >> "{log_file.as_posix()}"\nexit 0\n',
        'uaputl': f'#!/bin/sh\necho "uaputl $*" >> "{log_file.as_posix()}"\nexit 0\n',
        'pidin': '#!/bin/sh\ncase "$*" in\n  *"%e"*) echo "100 1 mnt/app/mhi2_wcp/bin/smartphone_integrator"; echo "101 1 mnt/app/eso/bin/apps/btstack.orig" ;;\n  *) echo "100 mnt/app/mhi2_wcp/bin/smartphone_integrator"; echo "101 mnt/app/eso/bin/apps/btstack.orig" ;;\nesac\nexit 0\n',
        'sloginfo': '#!/bin/sh\necho "Jan 01 00:00:10.000 btstack started ok"\necho "Jan 01 00:00:11.000 btstack peer 11:22:33:44:55:66"\nexit 0\n',
        'df': '#!/bin/sh\nif [ "${WCP_TEST_QNX_DF:-0}" = 1 ]; then\n  echo "/dev/sysramdisk0t77        20479       373     20106       2%  /ramdisk/"\nelse\n  echo "Filesystem 1024-blocks Used Available Capacity Mounted on"\n  echo "/dev/sysramdisk0t77 20479 600 19879 3% /ramdisk/"\nfi\nexit 0\n',
    }.items():
        p = mock_bin / name
        p.write_text(body, encoding='utf-8', newline='\n')
        p.chmod(0o755)
    mount_sh.chmod(0o755)


def tree_snapshot(root: Path):
    snap = {}
    for p in sorted(root.rglob('*')):
        rel = p.relative_to(root).as_posix()
        if rel.startswith('fs/sda0') or rel.startswith('.mock') or rel.startswith('mock_bin'):
            continue
        if p.is_file():
            snap[rel] = ('file', sha1_of(p))
        elif p.is_dir():
            snap[rel] = ('dir', '')
    return snap


def build_sim_root(base: Path, stock_bins: dict[str, bytes], *, primary_train: str = 'MHI2_CN_AU37x_P0916'):
    root = base / 'sim_root'
    for rel in (
        'mnt/app/eso/bin/apps',
        'mnt/app/eso/hmi/engdefs',
        'mnt/app/eso/hmi/lib',
        'mnt/app/eso/hmi/lsd/jars',
        'mnt/ota/system/core',
        'net/rcc/mnt/efs-persist/SWDL',
        'dev/ooc',
        'etc/eso/production',
        'ramdisk',
        'var/run',
        'fs/sda0/P0916_WCP_PAIR',
    ):
        (root / rel).mkdir(parents=True, exist_ok=True)

    for name, data in stock_bins.items():
        p = root / 'mnt/app/eso/bin/apps' / name
        p.write_bytes(data)
        p.chmod(0o755)

    (root / 'net/rcc/mnt/efs-persist/SWDL/CachedTrain.txt').write_text(f'{primary_train}\n', encoding='utf-8')
    (root / 'dev/ooc/startup').write_text('normal', encoding='utf-8')
    (root / 'etc/pf.conf').write_text('block all\n', encoding='utf-8')
    (root / 'etc/eso/production/dio_manager.json').write_text(
        '{"env":["MDNS_DIRECTLINK_IFACE=carplay0"]}\n', encoding='utf-8'
    )
    (root / 'mnt/app/eso/hmi/lib/libcarplay_hook.so').write_bytes(b'CHEFRANOV_SO')
    (root / 'mnt/app/eso/hmi/lsd/jars/coverart_hook.jar').write_bytes(b'CUSTOM_FIXED_COVERART_JAR')
    # Pre-existing system core dumps to verify Scheme A baseline exclusion
    (root / 'mnt/ota/system/core/01').mkdir(parents=True, exist_ok=True)
    (root / 'mnt/ota/system/core/btstack.old.core.gz').write_bytes(b'OLD_BT_CORE')
    (root / 'mnt/ota/system/core/01/dio_manager.old.core').write_bytes(b'OLD_DIO_CORE')

    # Synthetic SD pairing & Wi-Fi pass (strictly dummy values)
    (root / 'fs/sda0/P0916_WCP_PAIR/pairing_id.txt').write_text('11111111-2222-4333-8444-555555555555\n', encoding='utf-8')
    (root / 'fs/sda0/P0916_WCP_PAIR/IDENTITY.V1').write_bytes(b'DUMMY_ID_V1')
    (root / 'fs/sda0/P0916_WCP_PAIR/PEER-0123456789ABCDEF').write_bytes(b'DUMMY_PEER_BLOB')
    (root / 'fs/sda0/P0916_WIFI_PASS.TXT').write_text('DummyPass1234\n', encoding='utf-8')

    mock_bin = base / 'mock_bin'
    write_mock_tools(mock_bin, root)
    return root, mock_bin


def pin_test_manifest(pkg: Path):
    """Model a second approved installer build, solely inside the temporary fixture."""
    script = pkg / 'wcp_installer.sh'
    pin = b'EXPECTED_MANIFEST_SHA1=' + sha1_of(pkg / 'manifest.txt').encode('ascii')
    raw, count = re.subn(rb'(?m)^EXPECTED_MANIFEST_SHA1=[a-f0-9]{40}$', pin, script.read_bytes())
    assert count == 1
    script.write_bytes(raw)


def refresh_test_manifest(pkg: Path, *, profile: str = 'p0916', profiles: tuple[str, ...] | list[str] | None = None):
    selected = tuple(profiles) if profiles is not None else (profile,)
    files = [
        *stager.get_bundle_binary_sha1(selected),
        *(f'profiles/{pid}/profile.tsv' for pid in selected),
        *stager.TEXT_FILES,
    ]
    (pkg / 'manifest.txt').write_bytes(
        ''.join(f'{sha1_of(pkg / rel)}  {rel}\n' for rel in files).encode('ascii'))
    pin_test_manifest(pkg)


def build_pkg(pkg_dir: Path, *, payload_tag: bytes = b'V1', profile: str = 'p0916',
              profiles: tuple[str, ...] | list[str] | None = None):
    selected = tuple(profiles) if profiles is not None else (profile,)
    files = stager.stage_bundle(pkg_dir, profiles=selected)
    binary_sha1 = stager.get_bundle_binary_sha1(selected)
    assert files['ACTION.txt'] == b'INSTALL\n'
    assert files[stager.BUNDLE_MARKER] == b'mhi2_wcp_bundle\n'
    assert b'"MHI2 Wireless CarPlay"' in files['gem/y_mhi2_wcp.esd']
    assert b'screen =>MHI2_WCP<= main' in files['gem/y_mhi2_wcp.esd']
    assert b'"MHI2 Wireless CarPlay (Free & Open Source, GNU GPLv3)"' in files['gem/y_mhi2_wcp.esd']
    assert b'"If you paid for this software, you were scammed."' in files['gem/y_mhi2_wcp.esd']
    assert b'"Author: emotional-lau"' in files['gem/y_mhi2_wcp.esd']
    assert b'"Repo: github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay"' in files['gem/y_mhi2_wcp.esd']
    assert len(files['manifest.txt'].splitlines()) == 15 + 5 * len(selected)
    expected_keys = {
        *binary_sha1,
        *(f'profiles/{pid}/profile.tsv' for pid in selected),
        *stager.TEXT_FILES,
        'manifest.txt',
        'wcp_installer.sh',
        'ACTION.txt',
        stager.BUNDLE_MARKER,
    }
    assert set(files) == expected_keys
    assert not (pkg_dir / 'payload/libp0916_wcp_hook.so').exists()
    for pid in selected:
        tsv_raw = (pkg_dir / 'profiles' / pid / 'profile.tsv').read_bytes()
        assert tsv_raw == stager.render_profile_tsv(pid)
        assert b'\r' not in tsv_raw and len(tsv_raw.splitlines()) == 9
        for p in get_patch_profiles(pid):
            assert not (pkg_dir / 'payload' / p.name).exists()
            assert not (pkg_dir / 'payload' / (p.name + '.wcpatch')).exists()
            assert not (pkg_dir / 'profiles' / pid / p.name).exists()
            assert (pkg_dir / 'profiles' / pid / (p.name + '.wcpatch')).read_bytes().startswith(b'WCPATCH1')
    for name in ('mfi_cert', 'mfi_signer'):
        assert files['payload/' + name] == (BUILD_DIR / name).read_bytes()
    if payload_tag != b'V1':
        # Exercise an upgrade with the same approved targets and a different runtime file.
        with (pkg_dir / 'runtime/wcp_prep_ram.sh').open('ab') as f:
            f.write(b'\n# fixture ' + payload_tag + b'\n')
        refresh_test_manifest(pkg_dir, profiles=selected)


def run_arm_patch(tool: Path, source: Path, delta: Path, dest: Path):
    """Adapter for Git Bash. The actual staged QNX ELF runs under Unicorn."""
    assert dest.parent.resolve() == (Path(os.environ['WCP_ROOT']) / 'mnt/app/mhi2_wcp/.stage/bin').resolve()
    assert source.name in (dest.name, dest.name + '.orig')
    assert delta.name == dest.name + '.wcpatch'
    tool_sha = sha1_of(tool)
    assert tool_sha == stager.BINARY_SHA1['tools/wcp_patch']
    failure = os.environ.get('PATCH_FIXTURE_FAIL')
    if failure == 'exit' and dest.name == 'smartphone_integrator':
        sys.stderr.write('sim-patch-err\n')
        sys.exit(7)
    cache_dir_env = os.environ.get('WCP_TEST_PATCH_CACHE')
    no_cache = os.environ.get('WCP_TEST_NO_PATCH_CACHE') == '1'
    cache_file = None
    if cache_dir_env:
        cache_dir = Path(cache_dir_env)
        cache_dir.mkdir(parents=True, exist_ok=True)
        cache_key = hashlib.sha1(
            b'\0'.join((tool_sha.encode('ascii'), sha1_of(source).encode('ascii'), sha1_of(delta).encode('ascii')))
        ).hexdigest()
        cache_file = cache_dir / cache_key
    if cache_file is not None and not no_cache and cache_file.is_file():
        result = cache_file.read_bytes()
    else:
        emu = os.environ.get('P0916_EMU')
        if emu and Path(emu).is_dir():
            sys.path.insert(0, emu)
        from p0916_arm_calls import Exec
        from test_wcp_patch import PatchRun
        result = PatchRun(Exec(tool), source.read_bytes(), delta.read_bytes()).run(0)
        if cache_file is not None:
            tmp_cache = cache_file.with_suffix('.tmp')
            tmp_cache.write_bytes(result)
            tmp_cache.replace(cache_file)
    if failure == 'bad-output' and dest.name == 'connectionmanager':
        result = result[:-1]
    with dest.open('xb') as f:
        f.write(result)


def simulated_installer(script: Path, mock_bin: Path) -> Path:
    # Only adapt the ARM process launch in a disposable script copy. All hashes,
    # including the real tool and the manifest pin, are verified by the installer.
    py_launcher = shutil.which('py')
    if py_launcher and os.name == 'nt':
        launcher = Path(py_launcher).as_posix()
        version = ' -3.12'
    else:
        launcher = Path(sys.executable).as_posix()
        version = ''
    prefix = f'"{launcher}"{version} -B "{Path(__file__).resolve().as_posix()}" --arm-patch '
    raw = script.read_bytes()
    invoke = b'"$pb_tool" "$pb_src"'
    assert raw.count(invoke) == 1
    adapted = mock_bin / 'simulated_installer.sh'
    adapted.write_bytes(raw.replace(invoke, prefix.encode('utf-8') + invoke))
    return adapted


def to_msys_path(p: Path) -> str:
    s = p.as_posix()
    return re.sub(r'^([A-Za-z]):/', lambda m: f'/{m.group(1).lower()}/', s)


def run_sh(sh_bin: str, script: Path, args: list[str], root: Path, mock_bin: Path, extra_env=None, check=True):
    env = os.environ.copy()
    if script.name == 'wcp_installer.sh' and args and args[0] == 'install':
        assert '--pkg-dir' in args
        script = simulated_installer(script, mock_bin)
        env['WCP_TEST_PATCH_CACHE'] = (mock_bin.parent / '.arm_patch_cache').as_posix()
    env['WCP_ROOT'] = root.as_posix()
    env['WCP_TEST_PATH'] = to_msys_path(mock_bin)
    env['WCP_SKIP_SYNC_SLEEP'] = '1'
    if extra_env:
        env.update(extra_env)
    res = subprocess.run(
        [sh_bin, script.as_posix(), *args],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    if check and res.returncode != 0:
        raise AssertionError(
            f'Command {script.name} {args} failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}'
        )
    return res


def test_package_rejections(sh_bin, pkg, root, sd, mock_bin, tmp, *, profile: str = 'p0916'):
    baseline = tree_snapshot(root)
    reject = tmp / 'rejected'
    shutil.copytree(pkg, reject)
    args = ['check', '--pkg-dir', reject.as_posix(), '--sd-dir', sd.as_posix()]

    def expect_error(message):
        result = run_sh(sh_bin, reject / 'wcp_installer.sh', args, root, mock_bin, check=False)
        assert result.returncode != 0 and message in result.stdout, result.stdout
        assert tree_snapshot(root) == baseline

    legacy = reject / 'payload/btstack'
    legacy.write_bytes(b'legacy')
    expect_error('legacy full binary')
    legacy.unlink()
    prof_legacy = reject / 'profiles' / profile / 'btstack'
    prof_legacy.write_bytes(b'legacy')
    expect_error('legacy full binary')
    prof_legacy.unlink()
    rogue_dir = reject / 'profiles/rogue'
    rogue_dir.mkdir(parents=True, exist_ok=True)
    (rogue_dir / 'profile.tsv').write_bytes((pkg / 'profiles' / profile / 'profile.tsv').read_bytes())
    expect_error('unsigned profile directory in package: profiles/rogue')
    shutil.rmtree(rogue_dir)
    tsv_path = reject / 'profiles' / profile / 'profile.tsv'
    tsv_orig = tsv_path.read_bytes()
    tsv_path.write_bytes(tsv_orig + b'# tamper\n')
    expect_error(f'manifest SHA-1 mismatch for profiles/{profile}/profile.tsv')
    tsv_path.write_bytes(tsv_orig)
    tool = reject / 'tools/wcp_patch'
    tool.unlink()
    expect_error('package file missing or empty: tools/wcp_patch')
    shutil.copyfile(pkg / 'tools/wcp_patch', tool)
    delta = reject / 'profiles' / profile / 'btstack.wcpatch'
    old_digest = sha1_of(delta)
    delta.write_bytes(delta.read_bytes()[:-1])
    expect_error(f'manifest SHA-1 mismatch for profiles/{profile}/btstack.wcpatch')
    manifest = reject / 'manifest.txt'
    manifest.write_bytes(manifest.read_bytes().replace(old_digest.encode(), sha1_of(delta).encode()))
    expect_error('manifest SHA-1 mismatch with staged installer')
    previous = tree_snapshot(pkg)
    for override in ({'cert': tool}, {'signer': delta}, {'step2_dir': delta.parent}):
        try:
            stager.stage_bundle(pkg, profile=profile, **override)
        except (FileNotFoundError, ValueError):
            pass
        else:
            raise AssertionError('invalid build input accepted')
        assert tree_snapshot(pkg) == previous
    with tempfile.TemporaryDirectory(prefix='wcp_chk_action_') as chk_td:
        chk_files = stager.stage_bundle(Path(chk_td) / 'mhi2_wcp', profiles=(profile,), action='CHECK')
        assert chk_files['ACTION.txt'] == b'CHECK\n'
    print('PASS: CHECK and staging reject invalid packages before changing the live tree.', flush=True)


def check_patch_failure(sh_bin, pkg, root, sd, mock_bin, fault):
    baseline = tree_snapshot(root)
    pairing = tree_snapshot(sd / 'P0916_WCP_PAIR')
    res = run_sh(sh_bin, pkg / 'wcp_installer.sh',
                 ['install', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()],
                 root, mock_bin, extra_env={'PATCH_FIXTURE_FAIL': fault}, check=False)
    error = ('patch failed for smartphone_integrator (rc=7)' if fault == 'exit'
             else 'reconstructed SHA-1 mismatch for connectionmanager')
    assert res.returncode != 0 and error in res.stdout, res.stdout
    if fault == 'exit':
        assert 'MHI2 WCP PATCH OUT: sim-patch-err' in res.stdout, res.stdout
    assert 'MHI2 WCP ROLLBACK: completed.' in res.stdout
    assert tree_snapshot(root) == baseline
    assert tree_snapshot(sd / 'P0916_WCP_PAIR') == pairing
    assert (root / '.mock_app_mode').read_text().strip() == 'ro'
    print(f'PASS: patch failure {fault}, exact rollback.', flush=True)


def verify_installed(root: Path, pkg: Path, *, profile: str = 'p0916'):
    patch_profiles = get_patch_profiles(profile)
    profile_sha1 = stager.get_profile_binary_sha1(profile)
    app = root / 'mnt/app/mhi2_wcp'
    assert not (app / '.stage').exists() and not (app / '.prev').exists()
    assert not list(app.rglob('*.wcpatch')) and not list(app.rglob('wcp_patch'))
    for p in patch_profiles:
        installed = app / 'bin' / p.name
        assert sha1_of(installed) == p.candidate_sha1
        assert installed.read_bytes() == (BUILD_DIR / p.candidate).read_bytes()
    for name in ('mfi_cert', 'mfi_signer', 'wcp_wifi_cfg'):
        assert sha1_of(app / 'bin' / name) == stager.SHARED_BINARY_SHA1['payload/' + name]
    assert sha1_of(app / 'lib/libp0916_wcp_hook.so') == profile_sha1[f'profiles/{profile}/libp0916_wcp_hook.so']
    assert sha1_of(app / 'conf/manifest.installed') == sha1_of(pkg / 'manifest.txt')
    inst_tsv = root / 'mnt/ota/mhi2_wcp/installed_profile.tsv'
    assert inst_tsv.is_file()
    assert inst_tsv.read_bytes() == (pkg / 'profiles' / profile / 'profile.tsv').read_bytes()


def run_integration_tests(sh_bin: str, *, profile: str = 'p0916', stock_dir: Path | None = None):
    resolve_profile(profile)
    pcfg = INSTALLER_TEST_PROFILES[profile]
    patch_profiles = get_patch_profiles(profile)
    stock_hashes = {p.name: p.original_sha1 for p in patch_profiles}
    src_dir = _resolve_profile_stock_dir(profile, override=stock_dir)
    primary_train = pcfg['primary_train']
    alt_trains = pcfg['alt_trains']
    rejected_trains = pcfg['rejected_trains']
    assert src_dir.is_dir(), f'Missing stock dir for {profile}: {src_dir}'
    stock_bins = {}
    for name, expected in stock_hashes.items():
        cand = src_dir / 'eso/bin/apps' / name
        if not cand.is_file():
            cand = src_dir / name
        data = cand.read_bytes()
        assert hashlib.sha1(data).hexdigest() == expected, f'Local stock {profile} {name} SHA-1 mismatch'
        stock_bins[name] = data

    with tempfile.TemporaryDirectory(prefix=f'wcp_inst_test_{profile}_') as td:
        td_path = Path(td).resolve()
        root, mock_bin = build_sim_root(td_path, stock_bins, primary_train=primary_train)
        pkg = td_path / 'pkg_v1'
        build_pkg(pkg, payload_tag=b'V1', profile=profile)
        installer = pkg / 'wcp_installer.sh'
        sd = root / 'fs/sda0'
        baseline_snap = tree_snapshot(root)
        cover_sha_before = sha1_of(root / 'mnt/app/eso/hmi/lsd/jars/coverart_hook.jar')

        # 1. CHECK on stock
        r1 = run_sh(sh_bin, installer, ['check', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin)
        assert 'MHI2 WCP CHECK: PASS' in r1.stdout
        assert f'Matched profile : {profile} (' in r1.stdout
        notice = (
            'Free & Open Source (GNU GPLv3)\n'
            'If you paid for this software, you were scammed.\n'
            'Repo: github.com/emotional-lau/Audi-MHI2-Wireless-CarPlay'
        )
        assert r1.stdout.count(notice) == 1
        assert 'Install state : stock' in r1.stdout
        assert f'sha1={cover_sha_before}' in r1.stdout
        assert tree_snapshot(root) == baseline_snap
        test_package_rejections(sh_bin, pkg, root, sd, mock_bin, td_path, profile=profile)

        # 1b. Firmware train allowlist + unknown/missing train + wrong stock ELF + partial .orig rejection
        train_file = root / 'net/rcc/mnt/efs-persist/SWDL/CachedTrain.txt'
        for alt_train in alt_trains:
            train_file.write_text(f'{alt_train}\n', encoding='utf-8')
            r1_alt = run_sh(sh_bin, installer, ['check', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin)
            assert f'Firmware train lock : PASS ({alt_train}' in r1_alt.stdout
            assert f'Matched profile : {profile} (' in r1_alt.stdout
            assert 'MHI2 WCP CHECK: PASS' in r1_alt.stdout
        for bad_train in rejected_trains:
            train_file.write_text(f'{bad_train}\n', encoding='utf-8')
            r1_bad_train = run_sh(sh_bin, installer, ['check', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, check=False)
            assert r1_bad_train.returncode != 0 and 'firmware train lock failed (status=no' in r1_bad_train.stdout
            r1_bad_inst = run_sh(sh_bin, installer, ['install', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, check=False)
            assert r1_bad_inst.returncode != 0 and 'firmware train lock failed (status=no' in r1_bad_inst.stdout
        train_file.unlink()
        r1_miss_train = run_sh(sh_bin, installer, ['check', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, check=False)
        assert r1_miss_train.returncode != 0 and 'firmware train lock failed (status=missing' in r1_miss_train.stdout
        train_file.write_text(f'{primary_train}\n', encoding='utf-8')
        # Wrong stock binary (e.g. 053PROD ELF under K0730 train) must be rejected by SHA-1 lock
        bt_live = root / 'mnt/app/eso/bin/apps/btstack'
        bt_orig_bytes = bt_live.read_bytes()
        bt_live.write_bytes(bt_orig_bytes[:-1] + bytes([bt_orig_bytes[-1] ^ 0xff]))
        r1_bad_elf = run_sh(sh_bin, installer, ['check', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, check=False)
        assert r1_bad_elf.returncode != 0 and 'MHI2 WCP CHECK: PASS' not in r1_bad_elf.stdout
        assert 'stock ELF SHA-1 mismatch' in r1_bad_elf.stdout
        assert 'Observed ELFs (stock)' in r1_bad_elf.stdout
        r1_bad_elf_inst = run_sh(sh_bin, installer, ['install', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, check=False)
        assert r1_bad_elf_inst.returncode != 0 and 'MHI2 WCP INSTALL: PASS' not in r1_bad_elf_inst.stdout
        diag_logs = sorted((sd / 'MHI2_WCP_DIAG').glob('wcp-installer-*.log'))
        assert diag_logs and 'stock ELF SHA-1 mismatch' in diag_logs[-1].read_text(encoding='utf-8')
        bt_live.write_bytes(bt_orig_bytes)
        # Partial install state (1 of 3 .orig present) must be rejected in CHECK/INSTALL
        bt_orig_tmp = root / 'mnt/app/eso/bin/apps/btstack.orig'
        bt_orig_tmp.write_bytes(bt_orig_bytes)
        r1_partial = run_sh(sh_bin, installer, ['check', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, check=False)
        assert r1_partial.returncode != 0 and 'partial install state' in r1_partial.stdout
        bt_orig_tmp.unlink()
        assert tree_snapshot(root) == baseline_snap

        # 2. INSTALL (fresh, simulating QNX 6.5 mount output omitting "(ro)" while /mnt/app is RO)
        #    Also verifies read-only fallback import from legacy sd/P0916_WCP_PAIR without modifying it
        legacy_pair_before = tree_snapshot(sd / 'P0916_WCP_PAIR')
        qnx_ro_env = {'WCP_TEST_QNX_OMIT_RO': '1', 'WCP_TEST_SIM_RO': '1'}
        r2 = run_sh(
            sh_bin,
            installer,
            ['install', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()],
            root,
            mock_bin,
            extra_env={**qnx_ro_env, 'WCP_TEST_NO_PATCH_CACHE': '1'},
        )
        assert 'MHI2 WCP INSTALL: PASS' in r2.stdout
        assert r2.stdout.count(notice) == 1
        assert r2.stdout.count('MHI2 WCP PATCH:') == 3
        verify_installed(root, pkg, profile=profile)
        print(f'PASS: fresh {profile} install, all three ARM outputs byte-identical.', flush=True)
        assert 'Mount /mnt/app : remounted rw (initial=ro)' in r2.stdout
        assert 'Mount /mnt/app : restored ro' in r2.stdout
        mock_cmds = (root / '.mock_cmds.log').read_text(encoding='utf-8')
        assert 'mount -uw /mnt/app' in mock_cmds and 'mount -ur /mnt/app' in mock_cmds
        assert (root / '.mock_app_mode').read_text(encoding='utf-8').strip() == 'ro'
        assert sha1_of(root / 'mnt/app/eso/hmi/lsd/jars/coverart_hook.jar') == cover_sha_before
        for name, expected in stock_hashes.items():
            assert sha1_of(root / 'mnt/app/eso/bin/apps' / f'{name}.orig') == expected
            assert sha1_of(sd / 'MHI2_WCP_BACKUP/stock' / name) == expected
            assert sha1_of(root / 'mnt/app/eso/bin/apps' / name) == sha1_of(pkg / 'wrappers' / f'{name}.wrapper.sh')
        assert (root / 'mnt/app/eso/hmi/engdefs/y_mhi2_wcp.esd').is_file()
        assert not (root / 'mnt/app/eso/hmi/engdefs/y_p0916_wcp.esd').exists()
        assert not (root / 'mnt/app/eso/hmi/engdefs/z_p0916_wcp.esd').exists()
        assert (root / 'mnt/ota/mhi2_wcp/pair/identity.v1').read_bytes() == b'DUMMY_ID_V1'
        assert (root / 'mnt/ota/mhi2_wcp/pair/peer-0123456789abcdef').read_bytes() == b'DUMMY_PEER_BLOB'
        assert (root / 'mnt/ota/mhi2_wcp/conf/wifi_pass.txt').read_text(encoding='utf-8').strip() == 'DummyPass1234'
        assert tree_snapshot(sd / 'P0916_WCP_PAIR') == legacy_pair_before

        # 3. STATUS
        r3 = run_sh(sh_bin, installer, ['status', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin)
        assert 'Install state : installed' in r3.stdout
        assert 'GEM screen    : present' in r3.stdout

        # 4. In-place upgrade preserves .orig & pair/
        pkg_v2 = td_path / 'pkg_v2'
        build_pkg(pkg_v2, payload_tag=b'V2', profile=profile)
        (root / 'mnt/ota/mhi2_wcp/pair/peer-live9999').write_bytes(b'LIVE_PAIR_DATA')
        r4 = run_sh(
            sh_bin,
            pkg_v2 / 'wcp_installer.sh',
            ['install', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()],
            root,
            mock_bin,
            extra_env={'WCP_TEST_NO_PATCH_CACHE': '1'},
        )
        assert 'Mode          : in-place upgrade' in r4.stdout
        assert 'MHI2 WCP INSTALL: PASS' in r4.stdout
        verify_installed(root, pkg_v2, profile=profile)
        assert (root / 'mnt/app/mhi2_wcp/wcp_prep_ram.sh').read_bytes().endswith(b'# fixture V2\n')
        for name, expected in stock_hashes.items():
            assert sha1_of(root / 'mnt/app/eso/bin/apps' / f'{name}.orig') == expected
        assert (root / 'mnt/ota/mhi2_wcp/pair/peer-live9999').read_bytes() == b'LIVE_PAIR_DATA'
        print('PASS: upgrade rebuilt from .orig with live pairing preserved.', flush=True)

        # 5. GEM scripts end-to-end (status, disable, enable, export_logs, clear_pair)
        gem_dir = root / 'mnt/app/mhi2_wcp/gem'
        g_st = run_sh(sh_bin, gem_dir / 'status.sh', [], root, mock_bin)
        assert 'Running:' in g_st.stdout and '[DONE]' in g_st.stdout and 'Press BACK' in g_st.stdout
        prof_lines = [ln for ln in g_st.stdout.splitlines() if ln.startswith('Profile       : ')]
        assert prof_lines == [f'Profile       : {profile}'], g_st.stdout
        assert prof_lines[0].isascii() and len(prof_lines[0]) <= 64
        assert 'Config switch : enabled' in g_st.stdout
        assert g_st.stdout.count(notice) == 1
        assert 'Proc btstack : running(orig)' in g_st.stdout
        assert 'Proc smartphone_integrator : running(patched)' in g_st.stdout
        assert 'Ramdisk usage : 3% (600K / 20479K)' in g_st.stdout
        assert 'peers=2' in g_st.stdout
        assert 'Wi-Fi PSK src : unknown' in g_st.stdout

        g_st_qnx = run_sh(sh_bin, gem_dir / 'status.sh', [], root, mock_bin, extra_env={'WCP_TEST_QNX_DF': '1'})
        assert 'Ramdisk usage : 2% (373K / 20479K)' in g_st_qnx.stdout
        assert '[DONE]' in g_st_qnx.stdout

        g_dis = run_sh(sh_bin, gem_dir / 'disable.sh', [], root, mock_bin)
        assert 'Running:' in g_dis.stdout and '[DONE]' in g_dis.stdout and 'Press BACK' in g_dis.stdout
        assert 'DISABLED' in g_dis.stdout
        assert 'All wrappers (including Anti-SIM popup patch) fall back to stock.' in g_dis.stdout
        assert (root / 'mnt/ota/mhi2_wcp/disabled').is_file()

        g_en = run_sh(sh_bin, gem_dir / 'enable.sh', [], root, mock_bin)
        assert 'Running:' in g_en.stdout and '[DONE]' in g_en.stdout and 'Press BACK' in g_en.stdout
        assert 'ENABLED' in g_en.stdout
        assert not (root / 'mnt/ota/mhi2_wcp/disabled').exists()

        # Stage logs and test export_logs.sh + diag.txt
        ram = root / 'ramdisk/p0916-btstack-trial'
        ram.mkdir(parents=True, exist_ok=True)
        cert_status = (b'P0916_MFI_PROBE_STARTED\nP0916_MFI_CERT_STATUS=0x00000000\n'
                       b'P0916_MFI_CERT_BYTES=0x0000038c\nP0916_MFI_CERT_RESULT=PASS\n')
        (ram / 'certprep.log').write_bytes(cert_status)
        protected = ('certificate.once', 'identity.v1', 'pairing_id.txt', 'wifi.once', 'wifi_psk.src')
        sentinel = b'PRIVATE_TEST_DATA_NEVER_EXPORT'
        for name in protected:
            (ram / name).write_bytes(sentinel)
        (root / 'ramdisk/p0916-btstack-trial/wcp-live.log').write_text('LIVE_OK\n', encoding='utf-8')
        (root / 'ramdisk/p0916-btstack-trial/wrapper.log').write_text('btstack: exec_target\n', encoding='utf-8')
        g_exp = run_sh(sh_bin, gem_dir / 'export_logs.sh', [], root, mock_bin)
        assert 'Running:' in g_exp.stdout and '[DONE]' in g_exp.stdout and 'press back' in g_exp.stdout.lower()
        assert 'export-01' in g_exp.stdout
        exported = sd / 'MHI2_WCP_LOGS/export-01'
        assert (exported / 'certprep.log').read_bytes() == cert_status
        for path in exported.rglob('*'):
            assert path.is_file() and path.name not in protected
            assert path.name == 'diag.txt' or path.suffix == '.log'
            for forbidden in (sentinel, b'DUMMY_PEER_BLOB', b'LIVE_PAIR_DATA', b'DummyPass1234', b'DUMMY_ID_V1'):
                assert forbidden not in path.read_bytes(), f'private data in {path.name}'
        for name in (*protected, 'certprep.log'):
            (ram / name).unlink()
        print('PASS: GEM exported certprep status without private files or contents.', flush=True)
        assert (sd / 'MHI2_WCP_LOGS/export-01/wcp-live.log').read_text(encoding='utf-8') == 'LIVE_OK\n'
        diag_txt = (sd / 'MHI2_WCP_LOGS/export-01/diag.txt').read_text(encoding='utf-8')
        assert '[Wi-Fi & PF]' in diag_txt
        assert '[Forensics & Sloginfo]' in diag_txt
        assert 'btstack.orig' in diag_txt
        assert 'btstack started ok' in diag_txt
        assert '11:22:33:44:55:66' not in diag_txt
        # Scheme A: baseline recorded on install; default export does NOT create MHI2_WCP_CORES
        core_base_txt = (root / 'mnt/ota/mhi2_wcp/core_baseline.txt').read_text(encoding='utf-8').splitlines()
        assert 'btstack.old.core.gz' in core_base_txt and '01/dio_manager.old.core' in core_base_txt
        assert not (sd / 'MHI2_WCP_CORES').exists()
        # Scheme A opt-in trigger + sanitized hooks.log export
        (root / 'mnt/ota/system/core/btstack.new.core.gz').write_bytes(b'NEW_BT_CORE')
        (root / 'mnt/ota/system/core/unrelated_app.core.gz').write_bytes(b'UNRELATED_CORE')
        (root / 'mnt/ota/system/core/02').mkdir(parents=True, exist_ok=True)
        (root / 'mnt/ota/system/core/02/dio_manager.new.core.gz').write_bytes(b'NEW_DIO_CORE')
        (root / 'mnt/ota/system/core/02/nav_app.core.gz').write_bytes(b'NAV_CORE')
        (ram / 'hooks.log').write_text(
            'hook_ok event=boot\nhook mac 11:22:33:44:55:66\nhook ssid=MySecretNet\n',
            encoding='utf-8',
            newline='\n',
        )
        (sd / 'MHI2_WCP_GRAB_CORES.TXT').write_text('\n', encoding='utf-8')
        g_exp_core = run_sh(sh_bin, gem_dir / 'export_logs.sh', [], root, mock_bin)
        assert 'Result : Core grab ->' in g_exp_core.stdout
        assert 'Core grab: copied=2 (trigger removed)' in g_exp_core.stdout
        for cg_line in g_exp_core.stdout.splitlines():
            if cg_line.startswith('Core grab:'):
                assert len(cg_line) <= 64, f'Core grab line too wide: {cg_line!r}'
        assert not (sd / 'MHI2_WCP_GRAB_CORES.TXT').exists()
        exported2 = sd / 'MHI2_WCP_LOGS/export-02'
        hooks_exp = (exported2 / 'hooks.log').read_text(encoding='utf-8')
        assert 'hook_ok event=boot' in hooks_exp
        assert '11:22:33:44:55:66' not in hooks_exp and 'MySecretNet' not in hooks_exp
        assert not any('core' in p.name for p in exported2.rglob('*'))
        grab1 = sd / 'MHI2_WCP_CORES/grab-01'
        assert (grab1 / 'btstack.new.core.gz').read_bytes() == b'NEW_BT_CORE'
        assert (grab1 / '02/dio_manager.new.core.gz').read_bytes() == b'NEW_DIO_CORE'
        assert (grab1 / 'DO_NOT_UPLOAD_PUBLICLY.txt').is_file()
        assert not (grab1 / 'btstack.old.core.gz').exists()
        assert not (grab1 / '01/dio_manager.old.core').exists()
        assert not (grab1 / 'unrelated_app.core.gz').exists()
        assert not (grab1 / '02/nav_app.core.gz').exists()
        # Legacy trigger name P0916_WCP_GRAB_CORES.TXT also works
        (sd / 'P0916_WCP_GRAB_CORES.TXT').write_text('\n', encoding='utf-8')
        g_exp_leg = run_sh(sh_bin, gem_dir / 'export_logs.sh', [], root, mock_bin)
        assert 'grab-02' in g_exp_leg.stdout and not (sd / 'P0916_WCP_GRAB_CORES.TXT').exists()
        assert (sd / 'MHI2_WCP_CORES/grab-02/DO_NOT_UPLOAD_PUBLICLY.txt').is_file()
        # Clean synthetic new cores & hooks.log before RESTORE baseline comparison
        (root / 'mnt/ota/system/core/btstack.new.core.gz').unlink()
        (root / 'mnt/ota/system/core/unrelated_app.core.gz').unlink()
        shutil.rmtree(root / 'mnt/ota/system/core/02')
        (ram / 'hooks.log').unlink()
        print('PASS: Scheme A opt-in allowlisted core grab and sanitized hooks.log export verified.', flush=True)

        # 5b. Emergency DUMP action (zero flash write, sanitized runtime logs + MHI2/P0916_WCP_DUMP.TXT bypass)
        (root / 'mnt/ota/mhi2_wcp/pair/last_bt_peer.bin').write_bytes(bytes.fromhex('112233445566'))
        (root / 'ramdisk/p0916-btstack-trial').mkdir(parents=True, exist_ok=True)
        (root / 'ramdisk/p0916-btstack-trial/last_bt_peer.bin').write_bytes(bytes.fromhex('112233445566'))
        (root / 'ramdisk/p0916-btstack-trial/auth_peer_name.txt').write_text('SecretPhoneName\n', encoding='utf-8', newline='\n')
        r_dump = run_sh(sh_bin, pkg_v2 / 'wcp_installer.sh', ['dump', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin)
        assert 'MHI2 WCP DUMP DONE: MHI2_WCP_DIAG/wcp-ram-dump-01.txt' in r_dump.stdout
        dump_txt = (sd / 'MHI2_WCP_DIAG/wcp-ram-dump-01.txt').read_text(encoding='utf-8')
        assert 'btstack.orig' in dump_txt
        assert 'last_bt_peer=present size=6' in dump_txt
        assert 'ram_peer_name=present size=16' in dump_txt
        assert 'ram_last_bt_peer=present size=6' in dump_txt
        assert '--- wrapper.log ---' in dump_txt and 'btstack: exec_target' in dump_txt
        assert '[Section 4: Runtime Logs]' in dump_txt and 'LIVE_OK' in dump_txt
        assert '[Section 5: System Forensics & Sanitized Sloginfo]' in dump_txt
        assert 'btstack started ok' in dump_txt
        for secret in ('DummyPass1234', '001122334455', '11111111-2222-4333-8444-555555555555', '11:22:33:44:55:66', 'SecretPhoneName'):
            assert secret not in dump_txt, f'Secret leaked in dump output: {secret}'
        # Also test custom.sh MHI2_WCP_DUMP.TXT and legacy P0916_WCP_DUMP.TXT overrides
        sd_mod = sd / 'mod'
        sd_pkg = sd_mod / 'mhi2_wcp'
        shutil.copytree(pkg_v2, sd_pkg, dirs_exist_ok=True)
        shutil.copyfile(PKG_SRC / 'custom.sh', sd_mod / 'custom.sh')
        (sd / 'MHI2_WCP_DUMP.TXT').write_text('\n', encoding='utf-8')
        r_cust_dump = run_sh(sh_bin, sd_mod / 'custom.sh', [], root, mock_bin)
        assert 'MHI2 WCP DUMP DONE: MHI2_WCP_DIAG/wcp-ram-dump-02.txt' in r_cust_dump.stdout
        (sd / 'MHI2_WCP_DUMP.TXT').unlink()
        (sd / 'P0916_WCP_DUMP.TXT').write_text('\n', encoding='utf-8')
        r_cust_dump_leg = run_sh(sh_bin, sd_mod / 'custom.sh', [], root, mock_bin)
        assert 'MHI2 WCP DUMP DONE: MHI2_WCP_DIAG/wcp-ram-dump-03.txt' in r_cust_dump_leg.stdout
        (sd / 'P0916_WCP_DUMP.TXT').unlink()

        g_clr = run_sh(sh_bin, gem_dir / 'clear_pair.sh', [], root, mock_bin)
        assert 'Running:' in g_clr.stdout and '[DONE]' in g_clr.stdout and 'Press BACK' in g_clr.stdout
        assert 'Pairing data cleared' in g_clr.stdout
        assert (sd / 'MHI2_WCP_PAIR_BAK/bak-01/pairing_id.txt').is_file()
        assert (sd / 'MHI2_WCP_PAIR_BAK/bak-01/last_bt_peer.bin').read_bytes() == bytes.fromhex('112233445566')
        assert not (root / 'mnt/ota/mhi2_wcp/pair/pairing_id.txt').exists()
        assert not (root / 'mnt/ota/mhi2_wcp/pair/last_bt_peer.bin').exists()
        assert not (root / 'ramdisk/p0916-btstack-trial/last_bt_peer.bin').exists()
        assert not (root / 'ramdisk/p0916-btstack-trial/auth_peer_name.txt').exists()
        assert not list((root / 'mnt/ota/mhi2_wcp/pair').glob('peer-*'))

        # 6. RESTORE (strict reverse-order 100% clean uninstall under QNX RO mount) -> CHECK
        r6 = run_sh(sh_bin, pkg_v2 / 'wcp_installer.sh', ['restore', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, extra_env=qnx_ro_env)
        assert 'MHI2 WCP RESTORE: PASS' in r6.stdout
        assert 'Mount /mnt/app : remounted rw (initial=ro)' in r6.stdout
        assert 'Mount /mnt/app : restored ro' in r6.stdout
        assert (root / '.mock_app_mode').read_text(encoding='utf-8').strip() == 'ro'
        assert tree_snapshot(root) == baseline_snap, 'Tree after RESTORE differs from stock baseline!'
        r6_chk = run_sh(sh_bin, pkg_v2 / 'wcp_installer.sh', ['check', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin)
        assert 'Install state : stock' in r6_chk.stdout

        # 6b. Alternate allowed train (e.g. P1003 on P0916 profile) full INSTALL -> RESTORE cycle
        for alt_train in alt_trains:
            train_file.write_text(f'{alt_train}\n', encoding='utf-8')
            r6_alt_inst = run_sh(sh_bin, pkg_v2 / 'wcp_installer.sh', ['install', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, extra_env=qnx_ro_env)
            assert f'Firmware train lock : PASS ({alt_train}' in r6_alt_inst.stdout
            assert 'MHI2 WCP INSTALL: PASS' in r6_alt_inst.stdout
            verify_installed(root, pkg_v2, profile=profile)
            r6_alt_rest = run_sh(sh_bin, pkg_v2 / 'wcp_installer.sh', ['restore', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, extra_env=qnx_ro_env)
            assert 'MHI2 WCP RESTORE: PASS' in r6_alt_rest.stdout
            train_file.write_text(f'{primary_train}\n', encoding='utf-8')
            assert tree_snapshot(root) == baseline_snap

        # 6c. Commit 2 migration matrix: beta.2 legacy layout -> rollback preserves legacy -> lossless INSTALL -> dual-path RESTORE
        for name, data in stock_bins.items():
            (root / 'mnt/app/eso/bin/apps' / f'{name}.orig').write_bytes(data)
            (root / 'mnt/app/eso/bin/apps' / f'{name}.orig').chmod(0o755)
            w_p = root / 'mnt/app/eso/bin/apps' / name
            w_p.write_text(f'#!/bin/sh\n# beta2-legacy-wrapper-{name}\nexec "$0.orig" "$@"\n', encoding='utf-8', newline='\n')
            w_p.chmod(0o755)
        for rel in ('mnt/app/p0916_wcp/bin', 'mnt/app/p0916_wcp/gem', 'mnt/ota/p0916_wcp/pair', 'mnt/ota/p0916_wcp/conf'):
            (root / rel).mkdir(parents=True, exist_ok=True)
        (root / 'mnt/app/p0916_wcp/wcp_daemon.sh').write_text('#!/bin/sh\n# beta2-daemon\n', encoding='utf-8', newline='\n')
        (root / 'mnt/ota/p0916_wcp/pair/pairing_id.txt').write_text('22222222-3333-4444-8555-666666666666\n', encoding='utf-8', newline='\n')
        (root / 'mnt/ota/p0916_wcp/pair/identity.v1').write_bytes(b'BETA2_LIVE_IDENTITY')
        (root / 'mnt/ota/p0916_wcp/pair/PEER-BETA2AABBCCDD').write_bytes(b'BETA2_LIVE_PEER')
        (root / 'mnt/ota/p0916_wcp/pair/last_bt_peer.bin').write_bytes(bytes.fromhex('aabbccddeeff'))
        (root / 'mnt/ota/p0916_wcp/conf/wifi_pass.txt').write_text('Beta2WifiPass!\n', encoding='utf-8', newline='\n')
        (root / 'mnt/ota/p0916_wcp/disabled').write_text('disabled_by_gem\n', encoding='utf-8', newline='\n')
        (root / 'mnt/app/eso/hmi/engdefs/y_p0916_wcp.esd').write_text('screen =>P0916_WCP<= main\n', encoding='utf-8', newline='\n')
        (root / 'mnt/app/eso/hmi/engdefs/z_p0916_wcp.esd').write_text('screen =>P0916_WCP<= main\n', encoding='utf-8', newline='\n')
        beta2_snap = tree_snapshot(root)

        # 6c-1: Fault injection during beta.2 -> mhi2_wcp migration rolls back byte-for-byte preserving beta.2
        for mig_fail in ('stage_payload', 'prev_wrap', 'esd', 'wrap_si', 'ota_migrate'):
            r_mig_fail = run_sh(
                sh_bin,
                pkg_v2 / 'wcp_installer.sh',
                ['install', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()],
                root,
                mock_bin,
                extra_env={**qnx_ro_env, 'WCP_TEST_FAIL_AT': mig_fail},
                check=False,
            )
            assert r_mig_fail.returncode != 0
            assert 'MHI2 WCP ROLLBACK: completed.' in r_mig_fail.stdout, r_mig_fail.stdout
            assert (root / '.mock_app_mode').read_text(encoding='utf-8').strip() == 'ro'
            assert tree_snapshot(root) == beta2_snap, f'Migration rollback at {mig_fail} did not preserve exact beta.2 layout!'

        # 6c-2: Successful beta.2 -> mhi2_wcp lossless migration
        r_mig_ok = run_sh(
            sh_bin,
            pkg_v2 / 'wcp_installer.sh',
            ['install', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()],
            root,
            mock_bin,
            extra_env=qnx_ro_env,
        )
        assert 'MHI2 WCP INSTALL: PASS' in r_mig_ok.stdout
        assert 'Migrated legacy OTA data (/mnt/ota/p0916_wcp -> /mnt/ota/mhi2_wcp)' in r_mig_ok.stdout
        verify_installed(root, pkg_v2, profile=profile)
        assert (root / 'mnt/ota/mhi2_wcp/pair/pairing_id.txt').read_text(encoding='utf-8').strip() == '22222222-3333-4444-8555-666666666666'
        assert (root / 'mnt/ota/mhi2_wcp/pair/identity.v1').read_bytes() == b'BETA2_LIVE_IDENTITY'
        assert (root / 'mnt/ota/mhi2_wcp/pair/peer-beta2aabbccdd').read_bytes() == b'BETA2_LIVE_PEER'
        assert (root / 'mnt/ota/mhi2_wcp/pair/last_bt_peer.bin').read_bytes() == bytes.fromhex('aabbccddeeff')
        assert (root / 'mnt/ota/mhi2_wcp/conf/wifi_pass.txt').read_text(encoding='utf-8').strip() == 'Beta2WifiPass!'
        assert (root / 'mnt/ota/mhi2_wcp/disabled').read_text(encoding='utf-8').strip() == 'disabled_by_gem'
        assert (root / 'mnt/app/eso/hmi/engdefs/y_mhi2_wcp.esd').is_file()
        assert not (root / 'mnt/app/eso/hmi/engdefs/y_p0916_wcp.esd').exists()
        assert not (root / 'mnt/app/eso/hmi/engdefs/z_p0916_wcp.esd').exists()
        assert not (root / 'mnt/app/p0916_wcp').exists()
        assert not (root / 'mnt/ota/p0916_wcp').exists()
        print('PASS: beta.2 -> mhi2_wcp lossless migration and rollback matrix verified.', flush=True)

        # 6c-3: Dual-path RESTORE cleans both new & legacy dirs + all 3 ESDs and supports legacy SD stock backup
        (root / 'mnt/app/p0916_wcp').mkdir(parents=True, exist_ok=True)
        (root / 'mnt/ota/p0916_wcp').mkdir(parents=True, exist_ok=True)
        (root / 'mnt/app/eso/hmi/engdefs/y_p0916_wcp.esd').write_text('legacy y\n', encoding='utf-8', newline='\n')
        (root / 'mnt/app/eso/hmi/engdefs/z_p0916_wcp.esd').write_text('legacy z\n', encoding='utf-8', newline='\n')
        (root / 'mnt/app/eso/bin/apps/btstack.orig').unlink()
        shutil.rmtree(sd / 'MHI2_WCP_BACKUP', ignore_errors=True)
        (sd / 'P0916_WCP_BACKUP/stock').mkdir(parents=True, exist_ok=True)
        (sd / 'P0916_WCP_BACKUP/stock/btstack').write_bytes(stock_bins['btstack'])
        r_dual_rest = run_sh(
            sh_bin,
            pkg_v2 / 'wcp_installer.sh',
            ['restore', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()],
            root,
            mock_bin,
            extra_env=qnx_ro_env,
        )
        assert 'MHI2 WCP RESTORE: PASS' in r_dual_rest.stdout
        assert tree_snapshot(root) == baseline_snap, 'Dual-path RESTORE did not restore exact stock baseline!'
        shutil.rmtree(sd / 'P0916_WCP_BACKUP', ignore_errors=True)

        # 6c-4: New SD MHI2_WCP_PAIR takes precedence over legacy P0916_WCP_PAIR (while leaving P0916_WCP_PAIR untouched)
        (sd / 'MHI2_WCP_PAIR').mkdir(parents=True, exist_ok=True)
        (sd / 'MHI2_WCP_PAIR/pairing_id.txt').write_text('99999999-8888-4777-8666-555555555555\n', encoding='utf-8', newline='\n')
        (sd / 'MHI2_WCP_PAIR/identity.v1').write_bytes(b'NEW_MHI2_ID')
        r_pref = run_sh(sh_bin, pkg_v2 / 'wcp_installer.sh', ['install', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, extra_env=qnx_ro_env)
        assert 'MHI2 WCP INSTALL: PASS' in r_pref.stdout
        assert (root / 'mnt/ota/mhi2_wcp/pair/pairing_id.txt').read_text(encoding='utf-8').strip() == '99999999-8888-4777-8666-555555555555'
        assert (root / 'mnt/ota/mhi2_wcp/pair/identity.v1').read_bytes() == b'NEW_MHI2_ID'
        assert tree_snapshot(sd / 'P0916_WCP_PAIR') == legacy_pair_before
        shutil.rmtree(sd / 'MHI2_WCP_PAIR', ignore_errors=True)
        r_pref_rest = run_sh(sh_bin, pkg_v2 / 'wcp_installer.sh', ['restore', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, extra_env=qnx_ro_env)
        assert 'MHI2 WCP RESTORE: PASS' in r_pref_rest.stdout
        assert tree_snapshot(root) == baseline_snap

        # 7. Interrupted install fault injection -> automatic trap rollback to exact baseline
        r7 = run_sh(
            sh_bin,
            installer,
            ['install', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()],
            root,
            mock_bin,
            extra_env={'WCP_TEST_FAIL_AT': 'wrap_si'},
            check=False,
        )
        assert r7.returncode != 0
        assert 'MHI2 WCP ROLLBACK: completed.' in r7.stdout
        assert (root / '.mock_app_mode').read_text(encoding='utf-8').strip() == 'ro'
        assert tree_snapshot(root) == baseline_snap, 'Tree after rollback differs from stock baseline!'
        check_patch_failure(sh_bin, pkg, root, sd, mock_bin, 'exit')

        # 7b (Issue #16): Strict manifest verification rejects missing manifest, missing entry, and SHA-1 mismatch
        pkg_bad_m = td_path / 'pkg_bad_manifest'
        build_pkg(pkg_bad_m, payload_tag=b'V1', profile=profile)
        manifest_orig = (pkg_bad_m / 'manifest.txt').read_text(encoding='utf-8')
        # (a) Missing manifest.txt
        (pkg_bad_m / 'manifest.txt').unlink()
        r16a = run_sh(sh_bin, pkg_bad_m / 'wcp_installer.sh', ['check', '--pkg-dir', pkg_bad_m.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, check=False)
        assert r16a.returncode != 0 and 'manifest.txt missing or empty' in r16a.stdout
        # (b) Missing single entry in manifest.txt
        (pkg_bad_m / 'manifest.txt').write_bytes(
            ''.join(ln for ln in manifest_orig.splitlines(True) if f'profiles/{profile}/btstack.wcpatch' not in ln).encode())
        pin_test_manifest(pkg_bad_m)
        r16b = run_sh(sh_bin, pkg_bad_m / 'wcp_installer.sh', ['check', '--pkg-dir', pkg_bad_m.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, check=False)
        assert r16b.returncode != 0 and f'unsigned file in profile directory: profiles/{profile}/btstack.wcpatch' in r16b.stdout
        # (c) SHA-1 mismatch
        (pkg_bad_m / 'manifest.txt').write_bytes(
            manifest_orig.replace(manifest_orig.splitlines()[0].split()[0], '0' * 40).encode())
        pin_test_manifest(pkg_bad_m)
        r16c = run_sh(sh_bin, pkg_bad_m / 'wcp_installer.sh', ['check', '--pkg-dir', pkg_bad_m.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, check=False)
        assert r16c.returncode != 0 and 'manifest SHA-1 mismatch' in r16c.stdout

        # 7c (Issue #02): Full in-place upgrade rollback restores wrappers, ESD, payloads & scripts byte-for-byte
        r7c_inst = run_sh(sh_bin, installer, ['install', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, extra_env=qnx_ro_env)
        assert 'MHI2 WCP INSTALL: PASS' in r7c_inst.stdout
        v1_snap = tree_snapshot(root)
        check_patch_failure(sh_bin, pkg_v2, root, sd, mock_bin, 'bad-output')
        pkg_v2_mut = td_path / 'pkg_v2_mut'
        build_pkg(pkg_v2_mut, payload_tag=b'V2_MUT', profile=profile)
        (pkg_v2_mut / 'wrappers/connectionmanager.wrapper.sh').write_text(
            (pkg / 'wrappers/connectionmanager.wrapper.sh').read_text(encoding='utf-8') + '# v2-wrapper\n',
            encoding='utf-8', newline='\n',
        )
        (pkg_v2_mut / 'gem/y_mhi2_wcp.esd').write_text(
            (pkg / 'gem/y_mhi2_wcp.esd').read_text(encoding='utf-8') + '# v2-esd\n',
            encoding='utf-8', newline='\n',
        )
        refresh_test_manifest(pkg_v2_mut, profile=profile)
        for fail_at in ('prev_wrap', 'esd', 'wrap_si', 'wrap_cm'):
            r7c_fail = run_sh(
                sh_bin,
                pkg_v2_mut / 'wcp_installer.sh',
                ['install', '--pkg-dir', pkg_v2_mut.as_posix(), '--sd-dir', sd.as_posix()],
                root,
                mock_bin,
                extra_env={**qnx_ro_env, 'WCP_TEST_FAIL_AT': fail_at},
                check=False,
            )
            assert r7c_fail.returncode != 0
            assert 'MHI2 WCP ROLLBACK: completed.' in r7c_fail.stdout
            assert (root / '.mock_app_mode').read_text(encoding='utf-8').strip() == 'ro'
            assert tree_snapshot(root) == v1_snap, f'Upgrade rollback at {fail_at} did not restore exact v1 snapshot!'
        r7c_rb_fail = run_sh(
            sh_bin,
            pkg_v2_mut / 'wcp_installer.sh',
            ['install', '--pkg-dir', pkg_v2_mut.as_posix(), '--sd-dir', sd.as_posix()],
            root,
            mock_bin,
            extra_env={**qnx_ro_env, 'WCP_TEST_FAIL_AT': 'esd', 'WCP_TEST_ROLLBACK_FAIL': 'wrap_si'},
            check=False,
        )
        assert r7c_rb_fail.returncode != 0
        assert 'MHI2 WCP ROLLBACK: INCOMPLETE' in r7c_rb_fail.stdout
        assert 'MHI2 WCP ROLLBACK: completed.' not in r7c_rb_fail.stdout
        assert (root / 'mnt/app/mhi2_wcp/.prev').is_dir()
        stranded = tree_snapshot(root)
        refused_chk = run_sh(sh_bin, installer, ['check', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()],
                             root, mock_bin, check=False)
        assert refused_chk.returncode != 0 and 'previous rollback snapshot exists' in refused_chk.stdout
        assert tree_snapshot(root) == stranded
        refused = run_sh(sh_bin, installer, ['install', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()],
                         root, mock_bin, check=False)
        assert refused.returncode != 0 and 'previous rollback snapshot exists' in refused.stdout
        assert tree_snapshot(root) == stranded
        r7c_rest = run_sh(sh_bin, installer, ['restore', '--pkg-dir', pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin, extra_env=qnx_ro_env)
        assert 'MHI2 WCP RESTORE: PASS' in r7c_rest.stdout
        assert tree_snapshot(root) == baseline_snap

        # 7d (Issue #01): stage_wcp_installer.py refuses unrecognized non-empty / protected dirs without deleting files
        unrecognized = td_path / 'random_user_dir'
        unrecognized.mkdir()
        (unrecognized / 'keep.txt').write_text('do not delete\n', encoding='utf-8')
        try:
            stager.validate_safe_out_dir(unrecognized)
            raise AssertionError('Expected ValueError for unrecognized non-empty dir')
        except ValueError:
            pass
        assert (unrecognized / 'keep.txt').read_text(encoding='utf-8') == 'do not delete\n'
        for prot in (
            REPO_ROOT, REPO_ROOT.parent,
            td_path / 'P0916_WCP_PAIR', td_path / 'P0916_WCP_BACKUP', td_path / 'P0916_WCP_LOGS', td_path / 'P0916_DIAG',
            td_path / 'MHI2_WCP_PAIR', td_path / 'MHI2_WCP_BACKUP', td_path / 'MHI2_WCP_LOGS', td_path / 'MHI2_WCP_DIAG', td_path / 'MHI2_WCP_CORES',
        ):
            try:
                stager.validate_safe_out_dir(prot)
                raise AssertionError(f'Expected ValueError for protected dir {prot}')
            except ValueError:
                pass
        # Empty dir and recognized bundle dir must succeed
        recognized_dir = td_path / 'mhi2_wcp_stage_ok'
        recognized_dir.mkdir()
        stager.validate_safe_out_dir(recognized_dir)
        (recognized_dir / stager.BUNDLE_MARKER).write_text('mhi2_wcp_bundle\n', encoding='utf-8')
        (recognized_dir / 'manifest.txt').write_text('dummy\n', encoding='utf-8')
        stager.validate_safe_out_dir(recognized_dir)

        # 8. Wrapper runtime routing + 3 guardrails + wcp_prep_ram.sh using executable shell stubs
        wroot = td_path / 'wrap_root'
        for rel in (
            'mnt/app/eso/bin/apps',
            'mnt/app/mhi2_wcp/bin',
            'mnt/app/mhi2_wcp/lib',
            'mnt/app/mhi2_wcp/conf',
            'mnt/ota/mhi2_wcp',
            'dev/ooc',
            'etc/eso/production',
            'ramdisk',
            'fs/sda0',
        ):
            (wroot / rel).mkdir(parents=True, exist_ok=True)
        (wroot / 'dev/ooc/startup').write_text('normal', encoding='utf-8')
        (wroot / 'etc/eso/production/dio_manager.json').write_text(
            '{"env":["MDNS_DIRECTLINK_IFACE=carplay0"]}\n', encoding='utf-8'
        )
        (wroot / 'mnt/app/mhi2_wcp/lib/libp0916_wcp_hook.so').write_bytes(b'HOOK_SO')
        shutil.copyfile(PKG_SRC / 'runtime/wcp_prep_ram.sh', wroot / 'mnt/app/mhi2_wcp/wcp_prep_ram.sh')
        (wroot / 'mnt/app/mhi2_wcp/wcp_prep_ram.sh').chmod(0o755)
        for name in ('btstack', 'smartphone_integrator', 'connectionmanager'):
            shutil.copyfile(PKG_SRC / 'wrappers' / f'{name}.wrapper.sh', wroot / 'mnt/app/eso/bin/apps' / name)
            (wroot / 'mnt/app/eso/bin/apps' / name).chmod(0o755)
            orig_p = wroot / 'mnt/app/eso/bin/apps' / f'{name}.orig'
            orig_p.write_text(f'#!/bin/sh\necho "ORIG:{name}:$*"\n', encoding='utf-8')
            orig_p.chmod(0o755)
            tgt_p = wroot / 'mnt/app/mhi2_wcp/bin' / name
            tgt_p.write_text(f'#!/bin/sh\necho "PATCHED:{name}:$*"\n', encoding='utf-8')
            tgt_p.chmod(0o755)

        wrap_env = {'WCP_SKIP_DAEMON': '1'}
        # Normal -> SI runs first (mirrors real-car boot), then btstack runs immediately via fast path
        w_si = run_sh(sh_bin, wroot / 'mnt/app/eso/bin/apps/smartphone_integrator', ['-sm-id', '353'], wroot, mock_bin, extra_env=wrap_env)
        assert w_si.stdout.strip() == 'PATCHED:smartphone_integrator:-sm-id 353'
        w_ok = run_sh(sh_bin, wroot / 'mnt/app/eso/bin/apps/btstack', ['btstack', '1'], wroot, mock_bin, extra_env=wrap_env)
        assert w_ok.stdout.strip() == 'PATCHED:btstack:btstack 1'
        assert (wroot / 'ramdisk/p0916-btstack-trial/prep.done').exists()
        assert (wroot / 'ramdisk/p0916-btstack-trial/publish.once').exists()
        assert (wroot / 'ramdisk/p0916-btstack-trial/lifecycle.log').exists()
        assert (wroot / 'ramdisk/p0916-btstack-trial/wrapper.log').exists()
        assert not (wroot / 'ramdisk/p0916-wcp-prep.lock.pid').exists()
        assert 'MDNS_DIRECTLINK_IFACE=uap0' in (wroot / 'ramdisk/p0916-btstack-trial/dio_cfg/dio_manager.json').read_text(encoding='utf-8')
        assert not (wroot / 'ramdisk/p0916-btstack-trial/wcp_bt_mac.txt').exists()

        # Guardrail 1: SWDL bypass
        (wroot / 'dev/ooc/startup').write_text('swdl', encoding='utf-8')
        w_swdl = run_sh(sh_bin, wroot / 'mnt/app/eso/bin/apps/smartphone_integrator', ['-sm-id', '353'], wroot, mock_bin, extra_env=wrap_env)
        assert w_swdl.stdout.strip() == 'ORIG:smartphone_integrator:-sm-id 353'
        (wroot / 'dev/ooc/startup').write_text('normal', encoding='utf-8')

        # Guardrail 2a: local disabled flag (must not generate /tmp/pf.*.conf)
        (wroot / 'mnt/ota/mhi2_wcp/disabled').write_text('1\n', encoding='utf-8')
        w_dis = run_sh(sh_bin, wroot / 'mnt/app/eso/bin/apps/connectionmanager', ['connectionmanager', '0'], wroot, mock_bin, extra_env=wrap_env)
        assert w_dis.stdout.strip() == 'ORIG:connectionmanager:connectionmanager 0'
        assert not (wroot / 'tmp/pf.conf').exists()
        (wroot / 'mnt/ota/mhi2_wcp/disabled').unlink()

        # connectionmanager normal path + missing daemon / missing /tmp/pf.conf guardrails
        w_cm_miss_d = run_sh(sh_bin, wroot / 'mnt/app/eso/bin/apps/connectionmanager', ['connectionmanager', '0'], wroot, mock_bin, extra_env=wrap_env)
        assert w_cm_miss_d.stdout.strip() == 'ORIG:connectionmanager:connectionmanager 0'
        shutil.copyfile(PKG_SRC / 'runtime/wcp_daemon.sh', wroot / 'mnt/app/mhi2_wcp/wcp_daemon.sh')
        (wroot / 'mnt/app/mhi2_wcp/wcp_daemon.sh').chmod(0o755)
        w_cm_no_pf = run_sh(sh_bin, wroot / 'mnt/app/eso/bin/apps/connectionmanager', ['connectionmanager', '0'], wroot, mock_bin, extra_env=wrap_env)
        assert w_cm_no_pf.stdout.strip() == 'ORIG:connectionmanager:connectionmanager 0'
        (wroot / 'etc').mkdir(parents=True, exist_ok=True)
        w_pf_stock = (
            'altq on $wlan_if cbq bandwidth 54Mb queue { control_out }\n'
            'queue control_out bandwidth 10%\n'
            'pass in quick on $wlan_if proto {udp,tcp} from ($wlan_if:network) to ($wlan_if) port domain keep state allow-opts queue(control_out, control_ack)\n'
            'block in quick on $wlan_if from any to ($wlan_if)\n'
            'anchor dns_data out on $ppp_if from ($ppp_if) to <dns_server>\n'
            'anchor mmi_data out on $ppp_if from ($ppp_if) to any\n'
        )
        w_pf_ext = (
            'altq on $wlan_if cbq bandwidth 54Mb queue { control_out }\n'
            'queue control_out bandwidth 10%\n'
            'pass in quick on $wlan_if proto {udp,tcp} from ($wlan_if:network) to ($wlan_if) port domain keep state allow-opts queue(control_out, control_ack)\n'
            'block in quick on $wlan_if from any to ($wlan_if)\n'
            'anchor dns_data out on $ext_if from ($ext_if) to <dns_server>\n'
            'anchor wlan_data in on $wlan_if from ($wlan_if:network) to any\n'
            'anchor mmi_data out on $ext_if from ($ext_if) to any\n'
        )
        (wroot / 'etc/pf.conf').write_text(w_pf_stock, encoding='utf-8', newline='\n')
        for ext_pf in ('pf.ecm0.conf', 'pf.mlan0.conf', 'pf.ppp0.conf'):
            (wroot / 'etc' / ext_pf).write_text(w_pf_ext, encoding='utf-8', newline='\n')
        w_cm_ok = run_sh(sh_bin, wroot / 'mnt/app/eso/bin/apps/connectionmanager', ['connectionmanager', '0'], wroot, mock_bin, extra_env=wrap_env)
        assert w_cm_ok.stdout.strip() == 'PATCHED:connectionmanager:connectionmanager 0'
        for pf_f in ('pf.conf', 'pf.ecm0.conf', 'pf.mlan0.conf', 'pf.ppp0.conf'):
            assert '5000:5001' in (wroot / 'tmp' / pf_f).read_text(encoding='utf-8')

        # Guardrail 2b: external SD mhi2_wcp_disable and legacy p0916_wcp_disable
        for dis_name in ('mhi2_wcp_disable', 'p0916_wcp_disable'):
            (wroot / 'fs/sda0' / dis_name).write_text('', encoding='utf-8')
            w_sd = run_sh(sh_bin, wroot / 'mnt/app/eso/bin/apps/btstack', ['btstack', '1'], wroot, mock_bin, extra_env=wrap_env)
            assert w_sd.stdout.strip() == 'ORIG:btstack:btstack 1'
            (wroot / 'fs/sda0' / dis_name).unlink()

        # Guardrail 3: missing payload degrades safely to .orig
        (wroot / 'mnt/app/mhi2_wcp/bin/connectionmanager').unlink()
        w_miss = run_sh(sh_bin, wroot / 'mnt/app/eso/bin/apps/connectionmanager', ['connectionmanager', '0'], wroot, mock_bin, extra_env=wrap_env)
        assert w_miss.stdout.strip() == 'ORIG:connectionmanager:connectionmanager 0'

        wrap_log = (wroot / 'ramdisk/p0916-btstack-trial/wrapper.log').read_text(encoding='utf-8')
        assert 'prep_fail' not in wrap_log, f'Unexpected prep_fail in wrapper.log: {wrap_log}'
        for expected_line in (
            'smartphone_integrator: exec_target',
            'btstack: exec_target',
            'smartphone_integrator: fallback_orig reason=ooc_not_normal',
            'connectionmanager: fallback_orig reason=disabled',
            'connectionmanager: fallback_orig reason=missing_daemon',
            'connectionmanager: fallback_orig reason=pf_tmp_missing',
            'connectionmanager: pf_tmp=ok(4/4)',
            'connectionmanager: exec_target',
            'btstack: fallback_orig reason=ext_disable_sda0',
            'connectionmanager: fallback_orig reason=missing_target',
        ):
            assert expected_line in wrap_log, f'Missing expected wrapper log line: {expected_line}'

        # 9. wcp_daemon.sh dynamic Wi-Fi PSK via uaputl + silent fallback + failure + status.sh
        droot = td_path / 'daemon_root'
        for rel in (
            'mnt/app/mhi2_wcp/conf',
            'mnt/app/mhi2_wcp/gem',
            'mnt/ota/mhi2_wcp/pair',
            'mnt/ota/mhi2_wcp/conf',
            'etc',
            'ramdisk',
        ):
            (droot / rel).mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PKG_SRC / 'runtime/wcp_daemon.sh', droot / 'mnt/app/mhi2_wcp/wcp_daemon.sh')
        (droot / 'mnt/app/mhi2_wcp/wcp_daemon.sh').chmod(0o755)
        shutil.copyfile(PKG_SRC / 'gem/status.sh', droot / 'mnt/app/mhi2_wcp/gem/status.sh')
        (droot / 'mnt/app/mhi2_wcp/gem/status.sh').chmod(0o755)
        (droot / 'mnt/ota/mhi2_wcp/pair/pairing_id.txt').write_text('11111111-2222-4333-8444-555555555555\n', encoding='utf-8')
        (droot / 'etc/pf.conf').write_text('block all\n', encoding='utf-8')

        dmock = td_path / 'dmock_bin'
        dmock.mkdir(parents=True, exist_ok=True)
        write_qnx_mkdir_mock(dmock)
        for tool_name, tool_body in {
            'uaputl': """#!/bin/sh
echo "uaputl $*" >> "$WCP_ROOT/.dmock_cmds.log"
case "$*" in
  *"sys_cfg_bss_status"*)
    if [ -n "${WCP_TEST_MOCK_BSS_FLAG_FILE:-}" ]; then
      if [ -f "$WCP_TEST_MOCK_BSS_FLAG_FILE" ]; then
        echo "BSS status = Started"
      else
        echo "BSS status = Stopped"
      fi
    elif [ "${WCP_TEST_MOCK_BSS_OFF:-0}" = 1 ]; then
      echo "BSS status = Stopped"
    else
      echo "BSS status = Started"
    fi
    ;;
  *"sys_cfg_channel"*) echo "Channel = 11" ;;
  *"sys_cfg_ssid"*) echo "SSID = TestCarSSID" ;;
  *"sys_cfg_wpa_passphrase"*) echo "${WCP_TEST_MOCK_PSK_OUT:-WPA passphrase = None}" ;;
  *"sta_list"*)
    if [ "${WCP_TEST_MOCK_STA_COUNT:-0}" -ge 1 ] 2>/dev/null; then
      echo "Number of STA = ${WCP_TEST_MOCK_STA_COUNT}"
    else
      echo "Number of STA = 0"
    fi
    ;;
  *"sys_cfg_custom_ie"*)
    if [ "$#" -le 3 ]; then
      if [ -n "${WCP_TEST_MOCK_IE_FILE:-}" ] && [ -r "$WCP_TEST_MOCK_IE_FILE" ]; then
        cat "$WCP_TEST_MOCK_IE_FILE"
      else
        echo "Querying custom IE successful"
        i=0
        while [ "$i" -le 13 ]; do
          echo "Index [$i]"
          echo "Management Subtype Mask = 0x00"
          echo "IE Buffer: len=0"
          i=$((i + 1))
        done
      fi
    else
      echo "custom IE setting successful"
    fi
    ;;
esac
exit 0
""",
            'ifconfig': '#!/bin/sh\necho "uap0: flags=8843"\necho "        address: 02:11:22:33:44:55"\nexit 0\n',
            'pfctl': """#!/bin/sh
echo "pfctl $*" >> "$WCP_ROOT/.dmock_cmds.log"
if [ "$1" = "-sr" ] && [ "${WCP_TEST_MOCK_PFCTL_SR_ACTIVE:-0}" = 1 ]; then
  echo "pass in quick on uap0 proto tcp from any to (uap0) port 5000:5001 keep state (if-bound) allow-opts"
fi
if [ "$1" = "-nf" ] && [ -n "${WCP_TEST_MOCK_PFCTL_NF_FAIL_SUBSTR:-}" ]; then
  case "$2" in
    *"$WCP_TEST_MOCK_PFCTL_NF_FAIL_SUBSTR"*) exit 1 ;;
  esac
fi
exit 0
""",
            'sync': '#!/bin/sh\nexit 0\n',
            'pidin': '#!/bin/sh\nexit 0\n',
            'df': '#!/bin/sh\necho "/dev/sysramdisk0t77 20479 400 20079 2% /ramdisk/"\nexit 0\n',
        }.items():
            tp = dmock / tool_name
            tp.write_text(tool_body, encoding='utf-8', newline='\n')
            tp.chmod(0o755)

        dram = droot / 'ramdisk/p0916-btstack-trial'
        daemon_sh = droot / 'mnt/app/mhi2_wcp/wcp_daemon.sh'
        status_sh = droot / 'mnt/app/mhi2_wcp/gem/status.sh'
        base_denv = {'WCP_SKIP_BOOT_STAGGER': '1', 'WCP_TEST_EXIT_AFTER_AP_SETUP': '1'}

        # 9a: dynamic uaputl PSK (no wifi_pass.txt on disk)
        run_sh(sh_bin, daemon_sh, [], droot, dmock, extra_env={**base_denv, 'WCP_TEST_MOCK_PSK_OUT': 'WPA passphrase = Test Pass!@#123'})
        wifi_once_lines = (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()
        assert len(wifi_once_lines) == 10
        assert wifi_once_lines[3] == 'TestCarSSID'
        assert wifi_once_lines[4] == 'Test Pass!@#123'
        assert wifi_once_lines[7] == '02:11:22:33:44:55'
        assert (dram / 'wifi_psk.src').read_text(encoding='utf-8').strip() == 'uaputl'
        dlog_9a = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_once=ready psk_src=uaputl' in dlog_9a
        assert 'Test Pass!@#123' not in dlog_9a
        st_9a = run_sh(sh_bin, status_sh, [], droot, dmock)
        assert 'Wi-Fi PSK src : uaputl' in st_9a.stdout
        assert 'Profile       :' not in st_9a.stdout

        # 9b: uaputl returns None -> silent fallback to wifi_pass.txt
        for f in ('wifi.once', 'wifi_psk.src', 'daemon.log'):
            (dram / f).unlink(missing_ok=True)
        (droot / 'mnt/ota/mhi2_wcp/conf/wifi_pass.txt').write_text('FallbackPass99\n', encoding='utf-8', newline='\n')
        run_sh(sh_bin, daemon_sh, [], droot, dmock, extra_env={**base_denv, 'WCP_TEST_MOCK_PSK_OUT': 'WPA passphrase = None'})
        wifi_once_9b = (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()
        assert len(wifi_once_9b) == 10
        assert wifi_once_9b[4] == 'FallbackPass99'
        assert (dram / 'wifi_psk.src').read_text(encoding='utf-8').strip() == 'file'
        dlog_9b = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_once=ready psk_src=file' in dlog_9b
        assert 'FallbackPass99' not in dlog_9b
        st_9b = run_sh(sh_bin, status_sh, [], droot, dmock)
        assert 'Wi-Fi PSK src : file' in st_9b.stdout

        # 9c: both fail -> clean fail, no wifi.once or .tmp left behind
        (droot / 'mnt/ota/mhi2_wcp/conf/wifi_pass.txt').unlink()
        for f in ('wifi.once', 'wifi_psk.src', 'daemon.log'):
            (dram / f).unlink(missing_ok=True)
        run_sh(sh_bin, daemon_sh, [], droot, dmock, extra_env={**base_denv, 'WCP_TEST_MOCK_PSK_OUT': 'ERR:Could not get WPA passphrase!'})
        assert not (dram / 'wifi.once').exists()
        assert not (dram / 'wifi.once.tmp').exists()
        assert (dram / 'wifi_psk.src').read_text(encoding='utf-8').strip() == 'none'
        dlog_9c = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_once=fail psk_src=none' in dlog_9c

        # 9d: 64-char hex PMK from uaputl must be rejected and fall back to wifi_pass.txt
        pmk_64 = 'a' * 64
        (droot / 'mnt/ota/mhi2_wcp/conf/wifi_pass.txt').write_text('FallbackPass99\n', encoding='utf-8', newline='\n')
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log'):
            (dram / f).unlink(missing_ok=True)
        run_sh(sh_bin, daemon_sh, [], droot, dmock, extra_env={**base_denv, 'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}'})
        wifi_once_9d = (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()
        assert len(wifi_once_9d) == 10
        assert wifi_once_9d[4] == 'FallbackPass99'
        assert (dram / 'wifi_psk.src').read_text(encoding='utf-8').strip() == 'file'
        dlog_9d = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_once=ready psk_src=file' in dlog_9d
        assert pmk_64 not in dlog_9d and 'FallbackPass99' not in dlog_9d

        # 9e: SQLite+PBKDF2 verified helper succeeds with 64-char PMK and no wifi_pass.txt
        (droot / 'mnt/app/mhi2_wcp/bin').mkdir(parents=True, exist_ok=True)
        mock_wcfg = droot / 'mnt/app/mhi2_wcp/bin/wcp_wifi_cfg'
        mock_wcfg.write_text(
            """#!/bin/sh
diag_p=
diag_mode=0
gen_uuid=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --diag-file) diag_p=$2; shift 2 ;;
    --diag) diag_mode=1; shift ;;
    --gen-uuid) gen_uuid=1; shift ;;
    *) shift ;;
  esac
done
if [ "$gen_uuid" = 1 ]; then
  if [ "${WCP_TEST_MOCK_GEN_UUID_FAIL:-0}" = 1 ]; then
    exit 10
  fi
  echo "${WCP_TEST_MOCK_GEN_UUID_VAL:-aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee}"
  exit 0
fi
if [ "${WCP_TEST_MOCK_WLAN_ACTIVE_OK:-0}" = 1 ]; then
  ap_v="${WCP_TEST_MOCK_AP_ACTIVE:-1}"
  line="status=ok wlan_active=0 ap_active=${ap_v} ch=11 ssid_match=1 psk_len=20 pmk_src=cfg pmk_match=1 row_src=exact"
  [ -n "$diag_p" ] && echo "$line" > "$diag_p"
  [ "$diag_mode" = 1 ] && echo "$line"
  echo "SqliteVerifiedPass1!"
  exit 0
elif [ "${WCP_TEST_MOCK_WLAN_ACTIVE:-1}" = 0 ]; then
  ap_v="${WCP_TEST_MOCK_AP_ACTIVE:-0}"
  line="status=no_live_pmk wlan_active=0 ap_active=${ap_v} ch=11 ssid_match=0 psk_len=0 pmk_src=none pmk_match=0 row_src=exact"
  [ -n "$diag_p" ] && echo "$line" > "$diag_p"
  [ "$diag_mode" = 1 ] && echo "$line"
  exit 5
elif [ "${WCP_TEST_MOCK_WCFG_OK:-1}" = 1 ]; then
  line="status=ok wlan_active=1 ap_active=1 ch=11 ssid_match=1 psk_len=20 pmk_src=cfg pmk_match=1 row_src=exact"
  [ -n "$diag_p" ] && echo "$line" > "$diag_p"
  [ "$diag_mode" = 1 ] && echo "$line"
  echo "SqliteVerifiedPass1!"
  exit 0
else
  line="status=pmk_mismatch wlan_active=1 ap_active=1 ch=11 ssid_match=1 psk_len=20 pmk_src=env pmk_match=0 row_src=exact"
  [ -n "$diag_p" ] && echo "$line" > "$diag_p"
  [ "$diag_mode" = 1 ] && echo "$line"
  exit 8
fi
""",
            encoding='utf-8',
            newline='\n',
        )
        mock_wcfg.chmod(0o755)
        (droot / 'mnt/ota/mhi2_wcp/conf/wifi_pass.txt').unlink(missing_ok=True)
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log'):
            (dram / f).unlink(missing_ok=True)
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={**base_denv, 'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}', 'WCP_TEST_MOCK_WCFG_OK': '1'},
        )
        wifi_once_9e = (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()
        assert len(wifi_once_9e) == 10
        assert wifi_once_9e[3] == 'TestCarSSID'
        assert wifi_once_9e[4] == 'SqliteVerifiedPass1!'
        assert (dram / 'wifi_psk.src').read_text(encoding='utf-8').strip() == 'sqlite_verified'
        dlog_9e = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_once=ready psk_src=sqlite_verified' in dlog_9e
        assert 'wifi_cfg_diag=status=ok wlan_active=1 ap_active=1 ch=11 ssid_match=1 psk_len=20 pmk_src=cfg pmk_match=1 row_src=exact' in dlog_9e
        for secret in ('SqliteVerifiedPass1!', pmk_64, 'TestCarSSID'):
            assert secret not in dlog_9e, f'Secret leaked in daemon.log: {secret}'
        st_9e = run_sh(sh_bin, status_sh, [], droot, dmock)
        assert 'Wi-Fi PSK src : sqlite_verified' in st_9e.stdout

        # 9f: SQLite helper reports pmk_mismatch -> silent fallback to wifi_pass.txt
        (droot / 'mnt/ota/mhi2_wcp/conf/wifi_pass.txt').write_text('FallbackPass99\n', encoding='utf-8', newline='\n')
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log'):
            (dram / f).unlink(missing_ok=True)
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={**base_denv, 'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}', 'WCP_TEST_MOCK_WCFG_OK': '0'},
        )
        wifi_once_9f = (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()
        assert len(wifi_once_9f) == 10
        assert wifi_once_9f[4] == 'FallbackPass99'
        assert (dram / 'wifi_psk.src').read_text(encoding='utf-8').strip() == 'file'
        dlog_9f = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_once=ready psk_src=file' in dlog_9f
        assert 'wifi_cfg_diag=status=pmk_mismatch' in dlog_9f
        for secret in ('FallbackPass99', pmk_64, 'TestCarSSID'):
            assert secret not in dlog_9f, f'Secret leaked in daemon.log: {secret}'

        # 9g: dynamic BT MAC + occupied Slot 0 -> picks free Slot 1 + records wifi_ie.slot=1
        (droot / 'mnt/ota/mhi2_wcp/conf/wifi_pass.txt').unlink(missing_ok=True)
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot', 'wcp_bt_mac.txt'):
            (dram / f).unlink(missing_ok=True)
        (droot / '.dmock_cmds.log').unlink(missing_ok=True)
        (dram / 'wcp_bt_mac.txt').write_text('A1:B2:C3:D4:E5:F6\n', encoding='utf-8', newline='\n')
        ie_dump_9g = td_path / 'ie_9g.txt'
        ie_lines = [
            'Querying custom IE successful',
            'Index [0]',
            'Management Subtype Mask = 0x01',
            'IE Buffer: len=4',
            'dd 02 00 50',
        ]
        for s_idx in range(1, 14):
            ie_lines.extend([f'Index [{s_idx}]', 'Management Subtype Mask = 0x00', 'IE Buffer: len=0'])
        ie_dump_9g.write_text('\n'.join(ie_lines) + '\n', encoding='utf-8', newline='\n')
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={
                **base_denv,
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
                'WCP_TEST_MOCK_IE_FILE': ie_dump_9g.as_posix(),
            },
        )
        assert (dram / 'wifi_ie.slot').read_text(encoding='utf-8').strip() == '1'
        dlog_9g = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_ie=installed slot=1' in dlog_9g
        assert 'a1b2c3d4e5f6' not in dlog_9g.lower()
        cmds_9g = (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'sys_cfg_custom_ie 1 0x12a 0xdd1800a04000000280220606a1b2c3d4e5f60706021122334455' in cmds_9g

        # Verify RESTORE only clears the dynamic slot (Slot 1) and never touches OEM Slot 0
        rest_root = td_path / 'rest_2b'
        rest_root.mkdir(parents=True, exist_ok=True)
        for rel in (
            'mnt/app/eso/bin/apps',
            'mnt/app/eso/hmi/engdefs',
            'mnt/app/mhi2_wcp',
            'mnt/ota/mhi2_wcp',
            'ramdisk/p0916-btstack-trial',
            'etc',
            'net/rcc/mnt/efs-persist/SWDL',
            'dev/ooc',
        ):
            (rest_root / rel).mkdir(parents=True, exist_ok=True)
        (rest_root / 'net/rcc/mnt/efs-persist/SWDL/CachedTrain.txt').write_text(f'{primary_train}\n', encoding='utf-8')
        (rest_root / 'dev/ooc/startup').write_text('normal', encoding='utf-8')
        (rest_root / 'etc/pf.conf').write_text('block all\n', encoding='utf-8')
        (rest_root / 'ramdisk/p0916-btstack-trial/wifi_ie.slot').write_text('1\n', encoding='utf-8')
        run_sh(
            sh_bin,
            pkg_v2 / 'wcp_installer.sh',
            ['restore', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()],
            rest_root,
            dmock,
            extra_env={'WCP_TEST_PATH': f'{to_msys_path(dmock)}:{to_msys_path(mock_bin)}'},
        )
        rest_cmds = (rest_root / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'sys_cfg_custom_ie 1 0' in rest_cmds
        assert 'sys_cfg_custom_ie 0 0' not in rest_cmds

        # Also verify RESTORE without wifi_ie.slot scans and clears ONLY matching Apple CarPlay OUI slot (Slot 2)
        rest_fallback = td_path / 'rest_2b_scan'
        for rel in (
            'mnt/app/eso/bin/apps',
            'mnt/app/eso/hmi/engdefs',
            'mnt/app/mhi2_wcp',
            'mnt/ota/mhi2_wcp',
            'ramdisk/p0916-btstack-trial',
            'etc',
            'net/rcc/mnt/efs-persist/SWDL',
            'dev/ooc',
        ):
            (rest_fallback / rel).mkdir(parents=True, exist_ok=True)
        (rest_fallback / 'net/rcc/mnt/efs-persist/SWDL/CachedTrain.txt').write_text(f'{primary_train}\n', encoding='utf-8')
        (rest_fallback / 'dev/ooc/startup').write_text('normal', encoding='utf-8')
        (rest_fallback / 'etc/pf.conf').write_text('block all\n', encoding='utf-8')
        ie_scan_file = td_path / 'ie_scan.txt'
        ie_scan_lines = [
            'Querying custom IE successful',
            'Index [0]',
            'Management Subtype Mask = 0x01',
            'IE Buffer: len=4',
            'dd 02 00 50',
            'Index [1]',
            'Management Subtype Mask = 0x00',
            'IE Buffer: len=0',
            'Index [2]',
            'Management Subtype Mask = 0x12a',
            'IE Buffer: len=26',
            'dd 18 00 a0 40 00 00 02 80 22 06 06 a1 b2 c3 d4',
            'e5 f6 07 06 02 11 22 33 44 55',
        ]
        ie_scan_file.write_text('\n'.join(ie_scan_lines) + '\n', encoding='utf-8', newline='\n')
        run_sh(
            sh_bin,
            pkg_v2 / 'wcp_installer.sh',
            ['restore', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()],
            rest_fallback,
            dmock,
            extra_env={
                'WCP_TEST_PATH': f'{to_msys_path(dmock)}:{to_msys_path(mock_bin)}',
                'WCP_TEST_MOCK_IE_FILE': ie_scan_file.as_posix(),
            },
        )
        rest_fb_cmds = (rest_fallback / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'sys_cfg_custom_ie 2 0' in rest_fb_cmds
        assert 'sys_cfg_custom_ie 0 0' not in rest_fb_cmds

        # 9h: Existing Apple CarPlay IE in Slot 2 -> idempotent reuse of Slot 2
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot'):
            (dram / f).unlink(missing_ok=True)
        (droot / '.dmock_cmds.log').unlink(missing_ok=True)
        ie_dump_9h = td_path / 'ie_9h.txt'
        ie_lines_h = ['Querying custom IE successful']
        for s_idx in range(0, 14):
            if s_idx == 2:
                ie_lines_h.extend([
                    'Index [2]',
                    'Management Subtype Mask = 0x12a',
                    'IE Buffer: len=26',
                    'dd 18 00 a0 40 00 00 02 80 22 06 06 a1 b2 c3 d4',
                    'e5 f6 07 06 02 11 22 33 44 55',
                ])
            else:
                ie_lines_h.extend([f'Index [{s_idx}]', 'Management Subtype Mask = 0x00', 'IE Buffer: len=0'])
        ie_dump_9h.write_text('\n'.join(ie_lines_h) + '\n', encoding='utf-8', newline='\n')
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={
                **base_denv,
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
                'WCP_TEST_MOCK_IE_FILE': ie_dump_9h.as_posix(),
            },
        )
        assert (dram / 'wifi_ie.slot').read_text(encoding='utf-8').strip() == '2'
        assert 'wifi_ie=installed slot=2' in (dram / 'daemon.log').read_text(encoding='utf-8')

        # 9i: WLANActive=0 and uap0 stopped -> logs waiting_silent, executes zero custom_ie/pfctl writes
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot'):
            (dram / f).unlink(missing_ok=True)
        (droot / '.dmock_cmds.log').unlink(missing_ok=True)
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={
                **base_denv,
                'WCP_TEST_MOCK_BSS_OFF': '1',
                'WCP_TEST_MOCK_WLAN_ACTIVE': '0',
            },
        )
        dlog_9i = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_wlan_active=0 waiting_silent bss=stopped wlan_active=0 ap_active=0' in dlog_9i
        assert not (dram / 'wifi.once').exists()
        cmds_9i = (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'sys_cfg_custom_ie' not in cmds_9i and 'pfctl' not in cmds_9i

        # 9j: Delayed wcp_bt_mac.txt arriving after AP setup is picked up by the monitoring loop
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot', 'wcp_bt_mac.txt', 'daemon.stop'):
            (dram / f).unlink(missing_ok=True)
        (droot / '.dmock_cmds.log').unlink(missing_ok=True)
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={
                **base_denv,
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
            },
        )
        assert not (dram / 'wifi_ie.slot').exists()
        assert 'wifi_ie=installed' not in (dram / 'daemon.log').read_text(encoding='utf-8')
        (dram / 'wcp_bt_mac.txt').write_text('A1:B2:C3:D4:E5:F6\n', encoding='utf-8', newline='\n')
        # Re-run the monitoring loop briefly with a delayed stopper subshell or background daemon
        proc = subprocess.Popen(
            [sh_bin, daemon_sh.as_posix()],
            env={
                **os.environ,
                'WCP_ROOT': droot.as_posix(),
                'WCP_TEST_PATH': to_msys_path(dmock),
                'WCP_SKIP_BOOT_STAGGER': '1',
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        import time
        deadline = time.time() + 10.0
        while time.time() < deadline and not (dram / 'wifi_ie.slot').exists():
            time.sleep(0.2)
        assert (dram / 'wifi_ie.slot').read_text(encoding='utf-8').strip() == '0'
        (dram / 'daemon.stop').write_text('', encoding='utf-8')
        proc.wait(timeout=10)
        assert proc.returncode == 0
        # Daemon stop cleans its slot file and removes Custom IE
        assert not (dram / 'wifi_ie.slot').exists()
        assert 'sys_cfg_custom_ie 0 0' in (droot / '.dmock_cmds.log').read_text(encoding='utf-8')

        # 9k: last_bt_peer.bin validation, initial restore, and OTA sync
        dpair = droot / 'mnt/ota/mhi2_wcp/pair'
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot', 'daemon.stop', 'last_bt_peer.bin'):
            (dram / f).unlink(missing_ok=True)
        (dram / 'pair_synced').mkdir(parents=True, exist_ok=True)
        (dram / 'pair_synced/last_bt_peer.bin.stat').unlink(missing_ok=True)
        # Invalid 4-byte file must be ignored during restore
        (dpair / 'last_bt_peer.bin').write_bytes(b'\xaa\xbb\xcc\xdd')
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={**base_denv, 'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}', 'WCP_TEST_MOCK_WCFG_OK': '1'},
        )
        assert not (dram / 'last_bt_peer.bin').exists()
        # Valid 6-byte file is restored at startup with .stat cache
        peer1_bin = bytes.fromhex('112233445566')
        (dpair / 'last_bt_peer.bin').write_bytes(peer1_bin)
        (dram / 'wifi_ie.slot').unlink(missing_ok=True)
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={**base_denv, 'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}', 'WCP_TEST_MOCK_WCFG_OK': '1'},
        )
        assert (dram / 'last_bt_peer.bin').read_bytes() == peer1_bin
        assert (dram / 'pair_synced/last_bt_peer.bin.stat').is_file()
        # Update ram/last_bt_peer.bin -> sync_pair_store_to_ota persists it back to pair_dir
        peer2_bin = bytes.fromhex('223344556677')
        (dram / 'last_bt_peer.bin').write_bytes(peer2_bin)
        (dram / 'wifi_ie.slot').unlink(missing_ok=True)
        (dram / 'daemon.stop').unlink(missing_ok=True)
        dmock_9k = td_path / 'dmock_9k'
        shutil.copytree(dmock, dmock_9k, dirs_exist_ok=True)
        (dmock_9k / 'sleep').write_text('#!/bin/sh\nexit 0\n', encoding='utf-8', newline='\n')
        (dmock_9k / 'sleep').chmod(0o755)
        proc_9k = subprocess.Popen(
            [sh_bin, daemon_sh.as_posix()],
            env={
                **os.environ,
                'WCP_ROOT': droot.as_posix(),
                'WCP_TEST_PATH': to_msys_path(dmock_9k),
                'WCP_SKIP_BOOT_STAGGER': '1',
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline_9k = time.time() + 15.0
        while time.time() < deadline_9k and (dpair / 'last_bt_peer.bin').read_bytes() != peer2_bin:
            time.sleep(0.1)
        assert (dpair / 'last_bt_peer.bin').read_bytes() == peer2_bin
        (dram / 'daemon.stop').write_text('', encoding='utf-8')
        proc_9k.wait(timeout=10)
        assert proc_9k.returncode == 0
        (dram / 'daemon.stop').unlink(missing_ok=True)

        # 9l: wired_carplay.active cleanup on prep + sta.ready guard
        prep_sh = PKG_SRC / 'runtime/wcp_prep_ram.sh'
        (dram / 'prep.done').unlink(missing_ok=True)
        (dram / 'wired_carplay.active').write_text('', encoding='utf-8')
        run_sh(
            sh_bin,
            prep_sh,
            [],
            droot,
            dmock,
            extra_env={'WCP_SKIP_DAEMON': '1'},
        )
        assert not (dram / 'wired_carplay.active').exists()

        (dram / 'wired_carplay.active').write_text('', encoding='utf-8')
        (dram / 'sta.ready').write_text('', encoding='utf-8')
        (dram / 'wifi_ie.slot').unlink(missing_ok=True)
        (dram / 'daemon.stop').unlink(missing_ok=True)
        (droot / 'ramdisk/dnsmasq.leases').write_text('1234 00:11:22:33:44:55 10.173.189.2 iPhone *\n', encoding='utf-8', newline='\n')
        (droot / '.dmock_cmds.log').write_text('', encoding='utf-8')
        proc_9l = subprocess.Popen(
            [sh_bin, daemon_sh.as_posix()],
            env={
                **os.environ,
                'WCP_ROOT': droot.as_posix(),
                'WCP_TEST_PATH': to_msys_path(dmock_9k),
                'WCP_SKIP_BOOT_STAGGER': '1',
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
                'WCP_TEST_MOCK_STA_COUNT': '1',
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline_9l = time.time() + 10.0
        while time.time() < deadline_9l and (dram / 'sta.ready').exists():
            time.sleep(0.1)
        assert not (dram / 'sta.ready').exists()
        assert 'sta_list' not in (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
        (dram / 'wired_carplay.active').unlink(missing_ok=True)
        deadline_9l_res = time.time() + 10.0
        while time.time() < deadline_9l_res and not (dram / 'sta.ready').exists():
            time.sleep(0.1)
        assert (dram / 'sta.ready').exists()
        (dram / 'daemon.stop').write_text('', encoding='utf-8')
        proc_9l.wait(timeout=10)
        assert proc_9l.returncode == 0
        (dram / 'daemon.stop').unlink(missing_ok=True)

        # 9m: Fresh install / Clear Pair (no pairing_id.txt) -> uses wcp_wifi_cfg --gen-uuid without tr
        gen_uuid_val = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee'
        (dpair / 'pairing_id.txt').unlink(missing_ok=True)
        for f in ('pairing_id.txt', 'wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot'):
            (dram / f).unlink(missing_ok=True)
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={
                **base_denv,
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
                'WCP_TEST_MOCK_GEN_UUID_VAL': gen_uuid_val,
            },
        )
        assert (dpair / 'pairing_id.txt').read_text(encoding='utf-8').strip() == gen_uuid_val
        assert (dram / 'pairing_id.txt').read_text(encoding='utf-8').strip() == gen_uuid_val
        wifi_once_9m = (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()
        assert len(wifi_once_9m) == 10 and wifi_once_9m[8] == gen_uuid_val
        dlog_9m = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'pairing_id=generated' in dlog_9m
        assert 'wifi_once=ready psk_src=sqlite_verified' in dlog_9m
        assert gen_uuid_val not in dlog_9m, 'UUID leaked in daemon.log'

        # 9n: beta.1 upgrade compatibility - orphan identity.v1 cleaned when no peer-* exists, preserved when peer-* exists
        (dpair / 'pairing_id.txt').unlink(missing_ok=True)
        for old_p in list(dpair.glob('peer-*')) + list(dpair.glob('PEER-*')):
            old_p.unlink(missing_ok=True)
        (dpair / 'identity.v1').write_bytes(b'ORPHAN_BETA1_ID')
        (dpair / 'IDENTITY.V1').write_bytes(b'ORPHAN_BETA1_ID_UP')
        for f in ('pairing_id.txt', 'wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot'):
            (dram / f).unlink(missing_ok=True)
        (dram / 'pair_store/identity.v1').unlink(missing_ok=True)
        (dram / 'pair_synced/identity.v1.stat').unlink(missing_ok=True)
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={
                **base_denv,
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
                'WCP_TEST_MOCK_GEN_UUID_VAL': gen_uuid_val,
            },
        )
        assert not (dpair / 'identity.v1').exists()
        assert not (dpair / 'IDENTITY.V1').exists()
        assert not (dram / 'pair_store/identity.v1').exists()
        dlog_9n1 = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'pair_orphan_identity=cleaned' in dlog_9n1
        assert 'pairing_id=generated' in dlog_9n1

        # With an existing peer-* file, identity.v1 must be preserved even if pairing_id.txt is regenerated
        (dpair / 'pairing_id.txt').unlink(missing_ok=True)
        (dpair / 'identity.v1').write_bytes(b'KEEP_PAIRED_ID')
        (dpair / 'peer-123456').write_bytes(b'KEEP_PEER_DATA')
        for f in ('pairing_id.txt', 'wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot'):
            (dram / f).unlink(missing_ok=True)
        (dram / 'pair_store/identity.v1').unlink(missing_ok=True)
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={
                **base_denv,
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
                'WCP_TEST_MOCK_GEN_UUID_VAL': gen_uuid_val,
            },
        )
        assert (dpair / 'identity.v1').read_bytes() == b'KEEP_PAIRED_ID'
        assert (dram / 'pair_store/identity.v1').read_bytes() == b'KEEP_PAIRED_ID'
        dlog_9n2 = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'pair_orphan_identity=cleaned' not in dlog_9n2
        assert 'pairing_id=generated' in dlog_9n2

        # 9o: --gen-uuid failure -> logs pairing_id=fail and wifi_once=skip reason=no_pi
        (dpair / 'pairing_id.txt').unlink(missing_ok=True)
        for f in ('pairing_id.txt', 'wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot'):
            (dram / f).unlink(missing_ok=True)
        run_sh(
            sh_bin,
            daemon_sh,
            [],
            droot,
            dmock,
            extra_env={
                **base_denv,
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_WCFG_OK': '1',
                'WCP_TEST_MOCK_GEN_UUID_FAIL': '1',
            },
        )
        assert not (dram / 'wifi.once').exists()
        dlog_9o = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'pairing_id=fail' in dlog_9o
        assert 'wifi_once=skip reason=no_pi' in dlog_9o

        # 9p: Issue #10 BSS-first recovery & bss=stopped diagnostics (Case B silent hold + Case A wlan_active=0 ap_active=1 recovery)
        (dpair / 'pairing_id.txt').write_text('11111111-2222-4333-8444-555555555555\n', encoding='utf-8')
        (dram / 'wcp_bt_mac.txt').write_text('A1:B2:C3:D4:E5:F6\n', encoding='utf-8', newline='\n')
        (droot / 'etc/pf.conf').write_text(
            'altq on $wlan_if cbq bandwidth 54Mb queue { control_out }\n'
            'queue control_out bandwidth 10%\n'
            'pass in quick on $wlan_if proto {udp,tcp} from ($wlan_if:network) to ($wlan_if) port domain keep state allow-opts queue(control_out, control_ack)\n'
            'block in quick on $wlan_if from any to ($wlan_if)\n'
            'anchor dns_data out on $ppp_if from ($ppp_if) to <dns_server>\n'
            'anchor mmi_data out on $ppp_if from ($ppp_if) to any\n',
            encoding='utf-8',
            newline='\n',
        )
        # 9p-1 (Case B): BSS stays stopped & wlan_active=0 ap_active=0 -> single waiting_silent log, zero IE/PF writes
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot', 'daemon.stop'):
            (dram / f).unlink(missing_ok=True)
        (droot / '.dmock_cmds.log').write_text('', encoding='utf-8')
        bss_flag = td_path / 'mock_bss_started.flag'
        bss_flag.unlink(missing_ok=True)
        proc_9p1 = subprocess.Popen(
            [sh_bin, daemon_sh.as_posix()],
            env={
                **os.environ,
                'WCP_ROOT': droot.as_posix(),
                'WCP_TEST_PATH': to_msys_path(dmock_9k),
                'WCP_SKIP_BOOT_STAGGER': '1',
                'WCP_TEST_MOCK_BSS_FLAG_FILE': bss_flag.as_posix(),
                'WCP_TEST_MOCK_WLAN_ACTIVE': '0',
                'WCP_TEST_MOCK_AP_ACTIVE': '0',
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline_9p1 = time.time() + 10.0
        while time.time() < deadline_9p1:
            if (dram / 'daemon.log').is_file() and 'waiting_silent' in (dram / 'daemon.log').read_text(encoding='utf-8'):
                time.sleep(0.3)
                break
            time.sleep(0.1)
        (dram / 'daemon.stop').write_text('', encoding='utf-8')
        proc_9p1.wait(timeout=10)
        assert proc_9p1.returncode == 0
        dlog_9p1 = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert dlog_9p1.count('wifi_wlan_active=0 waiting_silent bss=stopped wlan_active=0 ap_active=0') == 1, dlog_9p1
        assert not (dram / 'wifi.once').exists()
        cmds_9p1 = (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'sys_cfg_custom_ie' not in cmds_9p1 and 'pfctl' not in cmds_9p1

        # 9p-2 (Case A): cold-boot BSS=Stopped + wlan_active=0 ap_active=1 -> logs waiting_silent with ap_active=1,
        # then BSS flips Started while wlan_active STAYS 0 -> recovers via uap_bss_started, writes wifi.once + IE + PF
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot', 'daemon.stop'):
            (dram / f).unlink(missing_ok=True)
        (droot / '.dmock_cmds.log').write_text('', encoding='utf-8')
        bss_flag.unlink(missing_ok=True)
        proc_9p2 = subprocess.Popen(
            [sh_bin, daemon_sh.as_posix()],
            env={
                **os.environ,
                'WCP_ROOT': droot.as_posix(),
                'WCP_TEST_PATH': to_msys_path(dmock_9k),
                'WCP_SKIP_BOOT_STAGGER': '1',
                'WCP_TEST_MOCK_BSS_FLAG_FILE': bss_flag.as_posix(),
                'WCP_TEST_MOCK_WLAN_ACTIVE_OK': '1',
                'WCP_TEST_MOCK_AP_ACTIVE': '1',
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline_9p2 = time.time() + 10.0
        while time.time() < deadline_9p2:
            if (dram / 'daemon.log').is_file() and 'waiting_silent bss=stopped wlan_active=0 ap_active=1' in (dram / 'daemon.log').read_text(encoding='utf-8'):
                break
            time.sleep(0.1)
        assert 'wifi_wlan_active=0 waiting_silent bss=stopped wlan_active=0 ap_active=1' in (dram / 'daemon.log').read_text(encoding='utf-8')
        assert not (dram / 'wifi.once').exists()
        # Flip live BSS to Started while SQLite wlan_active remains 0
        bss_flag.write_text('started\n', encoding='utf-8')
        deadline_9p2_rec = time.time() + 10.0
        while time.time() < deadline_9p2_rec and not (dram / 'wifi_ie.slot').exists():
            time.sleep(0.1)
        (dram / 'daemon.stop').write_text('', encoding='utf-8')
        proc_9p2.wait(timeout=10)
        assert proc_9p2.returncode == 0
        dlog_9p2 = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_wlan_active=1 recovered bss=started' in dlog_9p2, dlog_9p2
        assert 'wifi_once=ready psk_src=sqlite_verified' in dlog_9p2, dlog_9p2
        assert 'wifi_ie=installed slot=0' in dlog_9p2, dlog_9p2
        assert 'pf_wireless=loaded' in dlog_9p2, dlog_9p2
        assert len((dram / 'wifi.once').read_text(encoding='utf-8').splitlines()) == 10
        assert 'SqliteVerifiedPass1!' not in dlog_9p2

        # 9q: Third-party VC hooks.d/ interface (zero-intrusion when empty + 3 event edges + failure isolation)
        assert not (dram / 'hooks.log').exists(), 'Empty/absent hooks.d/ must not create hooks.log'
        assert 'vc_hooks' not in dlog_9p2, 'Empty/absent hooks.d/ must not log vc_hooks'

        app_hooks = droot / 'mnt/app/mhi2_wcp/hooks.d'
        ota_hooks = droot / 'mnt/ota/mhi2_wcp/hooks.d'
        app_hooks.mkdir(parents=True, exist_ok=True)
        ota_hooks.mkdir(parents=True, exist_ok=True)
        (app_hooks / '10_app.sh').write_text(
            '#!/bin/sh\necho "app:$1:$WCP_EVENT:$WCP_RAM_DIR:$WCP_APP_DIR:$WCP_OTA_DIR" >> "$WCP_RAM_DIR/hook_trace.txt"\necho "app_hook_$1"\n',
            encoding='utf-8',
            newline='\n',
        )
        (ota_hooks / '20_ota.sh').write_text(
            '#!/bin/sh\necho "ota:$1:$WCP_EVENT" >> "$WCP_RAM_DIR/hook_trace.txt"\necho "ota_hook_$1"\n',
            encoding='utf-8',
            newline='\n',
        )
        (ota_hooks / '30_fail.sh').write_text(
            '#!/bin/sh\necho "fail_hook_$1"\nexit 42\n',
            encoding='utf-8',
            newline='\n',
        )
        for f in ('wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot', 'daemon.stop', 'hooks.log', 'hook_trace.txt', 'wcp_server.ready'):
            (dram / f).unlink(missing_ok=True)
        bss_flag.write_text('started\n', encoding='utf-8')
        proc_9q = subprocess.Popen(
            [sh_bin, daemon_sh.as_posix()],
            env={
                **os.environ,
                'WCP_ROOT': droot.as_posix(),
                'WCP_TEST_PATH': to_msys_path(dmock_9k),
                'WCP_SKIP_BOOT_STAGGER': '1',
                'WCP_TEST_MOCK_BSS_FLAG_FILE': bss_flag.as_posix(),
                'WCP_TEST_MOCK_WCFG_OK': '1',
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        def wait_trace(token: str, timeout_s: float = 15.0):
            dl = time.time() + timeout_s
            while time.time() < dl:
                if (dram / 'hook_trace.txt').is_file() and token in (dram / 'hook_trace.txt').read_text(encoding='utf-8'):
                    return
                time.sleep(0.1)
            raise AssertionError(f'Timed out waiting for {token!r} in hook_trace.txt')

        wait_trace('app:boot:boot:')
        wait_trace('ota:boot:boot')
        (dram / 'wcp_server.ready').write_text('', encoding='utf-8')
        wait_trace('app:session_start:session_start:')
        wait_trace('ota:session_start:session_start')
        (dram / 'wcp_server.ready').unlink(missing_ok=True)
        wait_trace('app:session_stop:session_stop:')
        wait_trace('ota:session_stop:session_stop')
        (dram / 'daemon.stop').write_text('', encoding='utf-8')
        proc_9q.wait(timeout=15)
        assert proc_9q.returncode == 0
        trace_txt = (dram / 'hook_trace.txt').read_text(encoding='utf-8')
        expected_env_suffix = f'{dram.as_posix()}:{(droot / "mnt/app/mhi2_wcp").as_posix()}:{(droot / "mnt/ota/mhi2_wcp").as_posix()}'
        assert f'app:boot:boot:{expected_env_suffix}' in trace_txt, trace_txt
        assert f'app:session_start:session_start:{expected_env_suffix}' in trace_txt, trace_txt
        assert f'app:session_stop:session_stop:{expected_env_suffix}' in trace_txt, trace_txt
        dlog_9q = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'vc_hooks event=boot count=3' in dlog_9q, dlog_9q
        assert 'vc_hooks event=session_start count=3' in dlog_9q, dlog_9q
        assert 'vc_hooks event=session_stop count=3' in dlog_9q, dlog_9q
        hlog_9q = (dram / 'hooks.log').read_text(encoding='utf-8')
        assert 'app_hook_boot' in hlog_9q and 'ota_hook_session_start' in hlog_9q and 'ota_hook_session_stop' in hlog_9q
        print('PASS: hooks.d/ zero-intrusion, 3 event edges, env vars & failure isolation verified.', flush=True)

        # 9r: 4-file /tmp/pf.*.conf differential generation, pfctl -nf fallback, already_active anti-overwrite & RESTORE overwrite
        pf_stock_base = (
            'altq on $wlan_if cbq bandwidth 54Mb queue { control_out }\n'
            'queue control_out bandwidth 10%\n'
            'pass in quick on $wlan_if proto {udp,tcp} from ($wlan_if:network) to ($wlan_if) port domain keep state allow-opts queue(control_out, control_ack)\n'
            'pass in quick on $dbg_if proto udp from any port bootp to any port bootpc keep state queue ack_ack\n'
            'block in quick on $wlan_if from any to ($wlan_if)\n'
            'anchor dns_data out on $ppp_if from ($ppp_if) to <dns_server>\n'
            'anchor wlan_data in on $wlan_if from ($wlan_if:network) to any\n'
            'anchor mmi_data out on $ppp_if from ($ppp_if) to any\n'
        )
        pf_stock_ext = (
            'altq on $wlan_if cbq bandwidth 54Mb queue { control_out }\n'
            'queue control_out bandwidth 10%\n'
            'pass in quick on $wlan_if proto {udp,tcp} from ($wlan_if:network) to ($wlan_if) port domain keep state allow-opts queue(control_out, control_ack)\n'
            'pass in quick on $dbg_if proto udp from any port bootp to any port bootpc keep state queue ack_ack\n'
            'block in quick on $wlan_if from any to ($wlan_if)\n'
            'anchor dns_data out on $ext_if from ($ext_if) to <dns_server>\n'
            'anchor wlan_data in on $wlan_if from ($wlan_if:network) to any\n'
            'anchor mmi_data out on $ext_if from ($ext_if) to any\n'
        )
        (droot / 'etc/pf.conf').write_text(pf_stock_base, encoding='utf-8', newline='\n')
        for ext_name in ('pf.ecm0.conf', 'pf.mlan0.conf', 'pf.ppp0.conf'):
            (droot / 'etc' / ext_name).write_text(pf_stock_ext, encoding='utf-8', newline='\n')
        shutil.rmtree(droot / 'tmp', ignore_errors=True)

        r_pf_all = run_sh(sh_bin, daemon_sh, ['gen_pf_all'], droot, dmock)
        assert r_pf_all.stdout.strip() == 'ok(4/4)', r_pf_all.stdout
        tmp_pf_conf = (droot / 'tmp/pf.conf').read_text(encoding='utf-8')
        assert 'altq ' not in tmp_pf_conf and 'queue' not in tmp_pf_conf
        assert 'block drop in quick on $wlan_if inet proto {udp,tcp} from ($wlan_if:network) to ($wlan_if) port domain' in tmp_pf_conf
        assert 'block drop in quick on $wlan_if from ($wlan_if:network) to any' in tmp_pf_conf
        assert tmp_pf_conf.index('port { 5000:5001,') < tmp_pf_conf.index('block in quick on $wlan_if from any to ($wlan_if)')
        for ext_name in ('pf.ecm0.conf', 'pf.mlan0.conf', 'pf.ppp0.conf'):
            ext_txt = (droot / 'tmp' / ext_name).read_text(encoding='utf-8')
            assert 'altq ' not in ext_txt and 'queue' not in ext_txt, f'leftover queue in {ext_name}: {ext_txt}'
            assert ext_txt.index('port { 5000:5001,') < ext_txt.index('block in quick on $wlan_if from any to ($wlan_if)')
            assert 'pass in quick on $wlan_if proto {udp,tcp} from ($wlan_if:network) to ($wlan_if) port domain keep state allow-opts\n' in ext_txt
            assert 'block drop in quick on $wlan_if from ($wlan_if:network) to any' not in ext_txt
            assert 'anchor dns_data out on $ext_if' in ext_txt
            assert 'anchor mmi_data out on $ext_if' in ext_txt
            assert 'anchor wlan_data in on $wlan_if' in ext_txt

        # Single-file pfctl -nf failure -> partial(3/4) and exact stock fallback for failing file
        r_pf_part = run_sh(
            sh_bin, daemon_sh, ['gen_pf_all'], droot, dmock,
            extra_env={'WCP_TEST_MOCK_PFCTL_NF_FAIL_SUBSTR': 'pf.mlan0.conf'},
        )
        assert r_pf_part.stdout.strip() == 'partial(3/4)', r_pf_part.stdout
        assert (droot / 'tmp/pf.mlan0.conf').read_text(encoding='utf-8') == pf_stock_ext
        assert '5000:5001' in (droot / 'tmp/pf.ecm0.conf').read_text(encoding='utf-8')
        assert not list((droot / 'tmp').glob('*.tmp.*'))

        # All-files pfctl -nf failure -> fallback(4/4) and all 4 match stock
        r_pf_fb = run_sh(
            sh_bin, daemon_sh, ['gen_pf_all'], droot, dmock,
            extra_env={'WCP_TEST_MOCK_PFCTL_NF_FAIL_SUBSTR': 'pf.'},
        )
        assert r_pf_fb.stdout.strip() == 'fallback(4/4)', r_pf_fb.stdout
        assert (droot / 'tmp/pf.conf').read_text(encoding='utf-8') == pf_stock_base
        for ext_name in ('pf.ecm0.conf', 'pf.mlan0.conf', 'pf.ppp0.conf'):
            assert (droot / 'tmp' / ext_name).read_text(encoding='utf-8') == pf_stock_ext

        # setup_wireless_ap() already_active anti-overwrite (neither loads /tmp/pf.conf nor overwrites on stop)
        for f in ('daemon.log', 'daemon.stop', 'wifi_ie.slot'):
            (dram / f).unlink(missing_ok=True)
        (droot / '.dmock_cmds.log').write_text('', encoding='utf-8')
        proc_9r = subprocess.Popen(
            [sh_bin, daemon_sh.as_posix()],
            env={
                **os.environ,
                'WCP_ROOT': droot.as_posix(),
                'WCP_TEST_PATH': to_msys_path(dmock_9k),
                'WCP_SKIP_BOOT_STAGGER': '1',
                'WCP_TEST_MOCK_BSS_FLAG_FILE': bss_flag.as_posix(),
                'WCP_TEST_MOCK_WCFG_OK': '1',
                'WCP_TEST_MOCK_PSK_OUT': f'WPA passphrase = {pmk_64}',
                'WCP_TEST_MOCK_PFCTL_SR_ACTIVE': '1',
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        dl_9r = time.time() + 10.0
        while time.time() < dl_9r:
            if (dram / 'daemon.log').is_file() and 'pf_wireless=already_active' in (dram / 'daemon.log').read_text(encoding='utf-8'):
                break
            time.sleep(0.1)
        (dram / 'daemon.stop').write_text('', encoding='utf-8')
        proc_9r.wait(timeout=10)
        assert proc_9r.returncode == 0
        dlog_9r = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'pf_wireless=already_active' in dlog_9r and 'pf_wireless=loaded' not in dlog_9r, dlog_9r
        cmds_9r = (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'pfctl -f ' not in cmds_9r, f'Unexpected pfctl -f when already_active: {cmds_9r}'

        # RESTORE atomically overwrites existing /tmp/pf.*.conf with stock /etc/pf.*.conf (does not unlink)
        rest_pf_root = td_path / 'rest_pf_tmp'
        for rel in (
            'mnt/app/eso/bin/apps',
            'mnt/app/eso/hmi/engdefs',
            'mnt/app/mhi2_wcp',
            'mnt/ota/mhi2_wcp',
            'ramdisk/p0916-btstack-trial',
            'etc',
            'tmp',
            'net/rcc/mnt/efs-persist/SWDL',
            'dev/ooc',
        ):
            (rest_pf_root / rel).mkdir(parents=True, exist_ok=True)
        (rest_pf_root / 'net/rcc/mnt/efs-persist/SWDL/CachedTrain.txt').write_text(f'{primary_train}\n', encoding='utf-8')
        (rest_pf_root / 'dev/ooc/startup').write_text('normal', encoding='utf-8')
        for pf_f, stock_body in (
            ('pf.conf', pf_stock_base),
            ('pf.ecm0.conf', pf_stock_ext),
            ('pf.mlan0.conf', pf_stock_ext),
            ('pf.ppp0.conf', pf_stock_ext),
        ):
            (rest_pf_root / 'etc' / pf_f).write_text(stock_body, encoding='utf-8', newline='\n')
            (rest_pf_root / 'tmp' / pf_f).write_text('# wireless patched\n', encoding='utf-8', newline='\n')
        r_rest_pf = run_sh(
            sh_bin,
            pkg_v2 / 'wcp_installer.sh',
            ['restore', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', sd.as_posix()],
            rest_pf_root,
            dmock,
            extra_env={'WCP_TEST_PATH': f'{to_msys_path(dmock)}:{to_msys_path(mock_bin)}'},
        )
        assert 'MHI2 WCP RESTORE: PASS' in r_rest_pf.stdout
        for pf_f, stock_body in (
            ('pf.conf', pf_stock_base),
            ('pf.ecm0.conf', pf_stock_ext),
            ('pf.mlan0.conf', pf_stock_ext),
            ('pf.ppp0.conf', pf_stock_ext),
        ):
            assert (rest_pf_root / 'tmp' / pf_f).is_file()
            assert (rest_pf_root / 'tmp' / pf_f).read_text(encoding='utf-8') == stock_body
        assert not list((rest_pf_root / 'tmp').glob('*.restore.*'))
        print('PASS: 4-file /tmp/pf.*.conf generation, fallback, already_active & RESTORE overwrite verified.', flush=True)

        # 9s: CLU8P bare Channel=0 self-heal (Option 1 + Option 3 fallback), single-boot fuse, zero-trigger matrix & wcp_rearm hot channel refresh
        dmock_acs = td_path / 'dmock_acs'
        shutil.copytree(dmock_9k, dmock_acs, dirs_exist_ok=True)
        acs_state_dir = td_path / 'acs_mock_state'
        acs_state_dir.mkdir(parents=True, exist_ok=True)
        (dmock_acs / 'uaputl').write_text(
            """#!/bin/sh
echo "uaputl $*" >> "$WCP_ROOT/.dmock_cmds.log"
st_dir="$WCP_TEST_ACS_STATE_DIR"
case "$*" in
  *"sys_cfg_bss_status"*)
    echo "BSS status = $(cat "$st_dir/bss" 2>/dev/null || echo Started)"
    ;;
  *"bss_stop"*)
    echo "Stopped" > "$st_dir/bss"
    ;;
  *"bss_start"*)
    echo "Started" > "$st_dir/bss"
    ;;
  *"sys_config "*)
    cfg_arg=$4
    ch_line=$(awk '/^[ \t]*Channel=/ { sub(/^[ \t]*Channel=/, ""); sub(/\r$/, ""); sub(/[ \t]+$/, ""); print; exit }' "$cfg_arg" 2>/dev/null)
    ssid_line=$(awk '/^[ \t]*SSID=/ { sub(/^[ \t]*SSID=/, ""); sub(/\r$/, ""); sub(/^"/, ""); sub(/"$/, ""); print; exit }' "$cfg_arg" 2>/dev/null)
    psk_line=$(awk '/^[ \t]*PSK=/ { sub(/^[ \t]*PSK=/, ""); sub(/\r$/, ""); print; exit }' "$cfg_arg" 2>/dev/null)
    echo "sys_config_seen ch=$ch_line file=$cfg_arg" >> "$WCP_ROOT/.dmock_cmds.log"
    fail_mode="${WCP_TEST_ACS_FAIL_MODE:-none}"
    if [ "$fail_mode" = "all" ]; then
      echo "ERR: sys_config failed"
      exit 1
    fi
    if [ "$fail_mode" = "0,1" ] && [ "$ch_line" = "0,1" ]; then
      echo "ERR: Channel mode 0,1 rejected"
      exit 0
    fi
    if [ "$ch_line" = "0,1" ]; then
      echo "${WCP_TEST_ACS_PICKED_CH:-1}" > "$st_dir/ch"
    else
      echo "$ch_line" > "$st_dir/ch"
    fi
    echo "$ssid_line" > "$st_dir/ssid"
    echo "$psk_line" > "$st_dir/psk"
    echo "Setting config successful"
    ;;
  *"sys_cfg_channel"*)
    echo "Channel = $(cat "$st_dir/ch" 2>/dev/null || echo 6)"
    ;;
  *"sys_cfg_ssid"*)
    echo "SSID = $(cat "$st_dir/ssid" 2>/dev/null || echo MarvellDefault16)"
    ;;
  *"sys_cfg_wpa_passphrase"*)
    echo "WPA passphrase = $(cat "$st_dir/psk" 2>/dev/null || echo None)"
    ;;
  *"sta_list"*)
    echo "Number of STA = 0"
    ;;
  *"sys_cfg_custom_ie"*)
    if [ "$#" -le 3 ]; then
      echo "Querying custom IE successful"
      i=0
      while [ "$i" -le 13 ]; do
        echo "Index [$i]"
        echo "Management Subtype Mask = 0x00"
        echo "IE Buffer: len=0"
        i=$((i + 1))
      done
    else
      echo "custom IE setting successful"
    fi
    ;;
esac
exit 0
""",
            encoding='utf-8',
            newline='\n',
        )
        (dmock_acs / 'uaputl').chmod(0o755)
        shutil.copyfile(PKG_SRC / 'gem/export_logs.sh', droot / 'mnt/app/mhi2_wcp/gem/export_logs.sh')
        (droot / 'mnt/app/mhi2_wcp/gem/export_logs.sh').chmod(0o755)
        (droot / 'fs/sda0').mkdir(parents=True, exist_ok=True)
        (droot / 'tmp').mkdir(parents=True, exist_ok=True)
        shutil.rmtree(droot / 'mnt/app/mhi2_wcp/hooks.d', ignore_errors=True)
        shutil.rmtree(droot / 'mnt/ota/mhi2_wcp/hooks.d', ignore_errors=True)

        def reset_acs_case(cfg_ch: str, live_ssid: str, live_psk: str, live_ch: str, *, clear_fuse: bool = True):
            (droot / 'tmp/uaputl.cfg').write_text(
                f'ap_config={{\n RadioControl=1\n Channel={cfg_ch}\n SSID="Audi_MMI_TEST"\n BroadcastSSID=1\n Protocol=32\n PSK={pmk_64}\n}}\n',
                encoding='utf-8',
                newline='\n',
            )
            (acs_state_dir / 'bss').write_text('Started\n', encoding='utf-8')
            (acs_state_dir / 'ch').write_text(f'{live_ch}\n', encoding='utf-8')
            (acs_state_dir / 'ssid').write_text(f'{live_ssid}\n', encoding='utf-8')
            (acs_state_dir / 'psk').write_text(f'{live_psk}\n', encoding='utf-8')
            (droot / '.dmock_cmds.log').write_text('', encoding='utf-8')
            to_clean = ['wifi.once', 'wifi_psk.src', 'wifi_cfg.diag', 'daemon.log', 'wifi_ie.slot', 'daemon.stop', 'uaputl_acs.cfg.tmp']
            if clear_fuse:
                to_clean.extend(['wifi_ap_acs.tried', 'wifi_ap_acs.state'])
            for fn in to_clean:
                (dram / fn).unlink(missing_ok=True)
            (dram / 'wcp_bt_mac.txt').write_text('A1:B2:C3:D4:E5:F6\n', encoding='utf-8', newline='\n')

        acs_env_base = {
            **base_denv,
            'WCP_TEST_ACS_STATE_DIR': acs_state_dir.as_posix(),
            'WCP_TEST_MOCK_WCFG_OK': '1',
        }

        # 9s-1: Bare Channel=0 + mismatched live SSID -> 0,1 self-heal succeeds, IE after bss_start, status.sh + export_logs.sh, single-boot fuse
        reset_acs_case('0', 'MarvellDefault16', 'None', '6', clear_fuse=True)
        run_sh(sh_bin, daemon_sh, [], droot, dmock_acs, extra_env={**acs_env_base, 'WCP_TEST_ACS_PICKED_CH': '1'})
        assert not (dram / 'uaputl_acs.cfg.tmp').exists(), 'Temporary ACS config file must be deleted immediately'
        assert (dram / 'wifi_ap_acs.tried').is_file()
        assert (dram / 'wifi_ap_acs.state').read_text(encoding='utf-8').strip() == 'ok mode=0,1 ch=1'
        dlog_9s1 = (dram / 'daemon.log').read_text(encoding='utf-8')
        assert 'wifi_ap_acs_heal=ok mode=0,1 ch=1' in dlog_9s1, dlog_9s1
        for secret in ('Audi_MMI_TEST', 'MarvellDefault16', pmk_64):
            assert secret not in dlog_9s1, f'Secret leaked in daemon.log: {secret}'
        cmds_9s1 = (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'sys_config_seen ch=0,1' in cmds_9s1, cmds_9s1
        assert cmds_9s1.index('bss_stop') < cmds_9s1.index('sys_config ') < cmds_9s1.index('bss_start') < cmds_9s1.index('sys_cfg_custom_ie 0 0x12a'), cmds_9s1
        wifi_once_9s1 = (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()
        assert len(wifi_once_9s1) == 10 and wifi_once_9s1[2] == '1' and wifi_once_9s1[3] == 'Audi_MMI_TEST'
        st_9s1 = run_sh(sh_bin, status_sh, [], droot, dmock_acs, extra_env={'WCP_TEST_ACS_STATE_DIR': acs_state_dir.as_posix()})
        ap_lines_9s1 = [ln for ln in st_9s1.stdout.splitlines() if ln.startswith('Wi-Fi AP ')]
        assert len(ap_lines_9s1) == 2, st_9s1.stdout
        assert all(len(ln) <= 64 and ln.isascii() for ln in ap_lines_9s1), ap_lines_9s1
        assert 'ok (mode=0,1 ch=1)' in ap_lines_9s1[0] and 'GEM' in ap_lines_9s1[1]
        exp_9s1 = run_sh(sh_bin, droot / 'mnt/app/mhi2_wcp/gem/export_logs.sh', [], droot, dmock_acs, extra_env={'WCP_TEST_ACS_STATE_DIR': acs_state_dir.as_posix()})
        assert 'export-01' in exp_9s1.stdout
        diag_9s1 = (droot / 'fs/sda0/MHI2_WCP_LOGS/export-01/diag.txt').read_text(encoding='utf-8')
        assert 'Channel = 1' in diag_9s1, diag_9s1
        assert 'wifi_ap_acs=ok mode=0,1 ch=1' in diag_9s1, diag_9s1
        assert 'pf.conf' in diag_9s1 and 'pf.ecm0.conf' in diag_9s1, diag_9s1
        # Single-boot fuse: even if live SSID mismatches again, wifi_ap_acs.tried prevents a second heal
        reset_acs_case('0', 'MarvellDefault16', 'None', '6', clear_fuse=False)
        run_sh(sh_bin, daemon_sh, [], droot, dmock_acs, extra_env=acs_env_base)
        cmds_9s1_fuse = (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'bss_stop' not in cmds_9s1_fuse and 'sys_config ' not in cmds_9s1_fuse, cmds_9s1_fuse

        # 9s-2: 0,1 prints ERR: (with rc=0) -> falls back to Channel=6 and succeeds
        reset_acs_case('0', 'MarvellDefault16', 'None', '6', clear_fuse=True)
        run_sh(sh_bin, daemon_sh, [], droot, dmock_acs, extra_env={**acs_env_base, 'WCP_TEST_ACS_FAIL_MODE': '0,1'})
        assert not (dram / 'uaputl_acs.cfg.tmp').exists()
        assert (dram / 'wifi_ap_acs.state').read_text(encoding='utf-8').strip() == 'ok mode=fallback6 ch=6'
        assert 'wifi_ap_acs_heal=ok mode=fallback6 ch=6' in (dram / 'daemon.log').read_text(encoding='utf-8')
        cmds_9s2 = (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'sys_config_seen ch=0,1' in cmds_9s2 and 'sys_config_seen ch=6' in cmds_9s2 and 'bss_start' in cmds_9s2
        wifi_once_9s2 = (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()
        assert len(wifi_once_9s2) == 10 and wifi_once_9s2[2] == '6' and wifi_once_9s2[3] == 'Audi_MMI_TEST'

        # 9s-3: Both 0,1 and 6 fail -> bss_start STILL called, fail recorded, status.sh shows 2-line WARN (<=64 chars)
        reset_acs_case('0', 'MarvellDefault16', 'None', '6', clear_fuse=True)
        run_sh(sh_bin, daemon_sh, [], droot, dmock_acs, extra_env={**acs_env_base, 'WCP_TEST_ACS_FAIL_MODE': 'all'})
        assert not (dram / 'uaputl_acs.cfg.tmp').exists()
        cmds_9s3 = (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
        assert 'bss_stop' in cmds_9s3 and 'bss_start' in cmds_9s3, cmds_9s3
        assert (acs_state_dir / 'bss').read_text(encoding='utf-8').strip() == 'Started'
        assert (dram / 'wifi_ap_acs.state').read_text(encoding='utf-8').strip() == 'fail mode=none ch=6'
        assert 'wifi_ap_acs_heal=fail mode=none ch=6' in (dram / 'daemon.log').read_text(encoding='utf-8')
        st_9s3 = run_sh(sh_bin, status_sh, [], droot, dmock_acs, extra_env={'WCP_TEST_ACS_STATE_DIR': acs_state_dir.as_posix()})
        ap_lines_9s3 = [ln for ln in st_9s3.stdout.splitlines() if ln.startswith('Wi-Fi AP ')]
        assert len(ap_lines_9s3) == 2, st_9s3.stdout
        assert all(len(ln) <= 64 and ln.isascii() for ln in ap_lines_9s3), ap_lines_9s3
        assert 'WARN' in ap_lines_9s3[0] and 'GEM' in ap_lines_9s3[1]

        # 9s-4: Zero-trigger matrix (fixed Channel=11, CLU6/7 Channel=0,3, and bare Channel=0 with matching live SSID+PSK)
        for cfg_ch, l_ssid, l_psk, l_ch in (
            ('11', 'MarvellDefault16', 'None', '11'),
            ('0,3', 'MarvellDefault16', 'None', '6'),
            ('0', 'Audi_MMI_TEST', pmk_64, '6'),
        ):
            reset_acs_case(cfg_ch, l_ssid, l_psk, l_ch, clear_fuse=True)
            run_sh(sh_bin, daemon_sh, [], droot, dmock_acs, extra_env=acs_env_base)
            cmds_zt = (droot / '.dmock_cmds.log').read_text(encoding='utf-8')
            assert 'bss_stop' not in cmds_zt and 'sys_config ' not in cmds_zt, f'Unexpected heal for ch={cfg_ch}: {cmds_zt}'
            assert 'wifi_ap_acs_heal' not in (dram / 'daemon.log').read_text(encoding='utf-8')
            assert not (dram / 'wifi_ap_acs.tried').exists() and not (dram / 'wifi_ap_acs.state').exists()
            st_zt = run_sh(sh_bin, status_sh, [], droot, dmock_acs, extra_env={'WCP_TEST_ACS_STATE_DIR': acs_state_dir.as_posix()})
            assert 'Wi-Fi AP ' not in st_zt.stdout

        # 9s-5: wcp_rearm.req hot channel refresh updates wifi.once line 3 without restarting daemon
        reset_acs_case('6', 'Audi_MMI_TEST', pmk_64, '6', clear_fuse=True)
        (dram / 'wcp_rearm.req').unlink(missing_ok=True)
        proc_9s5 = subprocess.Popen(
            [sh_bin, daemon_sh.as_posix()],
            env={
                **os.environ,
                'WCP_ROOT': droot.as_posix(),
                'WCP_TEST_PATH': to_msys_path(dmock_acs),
                'WCP_SKIP_BOOT_STAGGER': '1',
                'WCP_TEST_ACS_STATE_DIR': acs_state_dir.as_posix(),
                'WCP_TEST_MOCK_WCFG_OK': '1',
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        dl_9s5 = time.time() + 10.0
        while time.time() < dl_9s5 and not (dram / 'wifi.once').exists():
            time.sleep(0.1)
        assert (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()[2] == '6'
        (acs_state_dir / 'ch').write_text('1\n', encoding='utf-8')
        (dram / 'wcp_rearm.req').write_text('', encoding='utf-8')
        dl_9s5_rearm = time.time() + 10.0
        while time.time() < dl_9s5_rearm and (dram / 'wcp_rearm.req').exists():
            time.sleep(0.1)
        assert not (dram / 'wcp_rearm.req').exists(), 'wcp_rearm.req was not consumed'
        assert (dram / 'wifi.once').read_text(encoding='utf-8').splitlines()[2] == '1'
        (dram / 'daemon.stop').write_text('', encoding='utf-8')
        proc_9s5.wait(timeout=10)
        assert proc_9s5.returncode == 0
        print('PASS: CLU8P Channel=0 self-heal, single-boot fuse, zero-trigger matrix & wcp_rearm channel refresh verified.', flush=True)

        # 9t: QNX strict symlink mkdir -p regression (ensure_dir() guards across daemon, wrapper, prep, GEM & installer)
        qroot = td_path / 'qnx_symlink_root'
        for rel in (
            'tmp',
            'ramdisk',
            'var/run',
            'etc/eso/production',
            'mnt/app/eso/bin/apps',
            'mnt/app/mhi2_wcp/bin',
            'mnt/app/mhi2_wcp/lib',
            'mnt/app/mhi2_wcp/gem',
            'mnt/ota/mhi2_wcp/pair',
            'mnt/ota/system/core/02',
            'fs/sda0/MHI2_WCP_CORES',
            'dev/ooc',
        ):
            (qroot / rel).mkdir(parents=True, exist_ok=True)
        (qroot / 'dev/ooc/startup').write_text('normal', encoding='utf-8')
        (qroot / 'etc/eso/production/dio_manager.json').write_text(
            '{"env":["MDNS_DIRECTLINK_IFACE=carplay0"]}\n', encoding='utf-8', newline='\n'
        )
        (qroot / 'etc/pf.conf').write_text(pf_stock_base, encoding='utf-8', newline='\n')
        for ext_name in ('pf.ecm0.conf', 'pf.mlan0.conf', 'pf.ppp0.conf'):
            (qroot / 'etc' / ext_name).write_text(pf_stock_ext, encoding='utf-8', newline='\n')
        for src_rel, dst_rel in (
            ('runtime/wcp_daemon.sh', 'mnt/app/mhi2_wcp/wcp_daemon.sh'),
            ('runtime/wcp_prep_ram.sh', 'mnt/app/mhi2_wcp/wcp_prep_ram.sh'),
            ('gem/disable.sh', 'mnt/app/mhi2_wcp/gem/disable.sh'),
            ('gem/export_logs.sh', 'mnt/app/mhi2_wcp/gem/export_logs.sh'),
            ('wrappers/connectionmanager.wrapper.sh', 'mnt/app/eso/bin/apps/connectionmanager'),
        ):
            shutil.copyfile(PKG_SRC / src_rel, qroot / dst_rel)
            (qroot / dst_rel).chmod(0o755)
        (qroot / 'mnt/app/mhi2_wcp/lib/libp0916_wcp_hook.so').write_bytes(b'DUMMY_HOOK')
        (qroot / 'mnt/app/mhi2_wcp/bin/connectionmanager').write_text(
            '#!/bin/sh\necho "CM_TARGET_RUN" > "$WCP_ROOT/cm_exec.out"\nexit 0\n', encoding='utf-8', newline='\n'
        )
        (qroot / 'mnt/app/mhi2_wcp/bin/connectionmanager').chmod(0o755)
        (qroot / 'mnt/app/eso/bin/apps/connectionmanager.orig').write_text(
            '#!/bin/sh\necho "CM_ORIG_RUN" > "$WCP_ROOT/cm_exec.out"\nexit 0\n', encoding='utf-8', newline='\n'
        )
        (qroot / 'mnt/app/eso/bin/apps/connectionmanager.orig').chmod(0o755)

        q_symlinks = '|'.join(
            (qroot / rel).as_posix()
            for rel in ('tmp', 'ramdisk', 'var/run', 'mnt/ota/mhi2_wcp', 'fs/sda0/MHI2_WCP_CORES')
        )
        q_env = {
            'WCP_TEST_QNX_SYMLINK_MKDIR': '1',
            'WCP_TEST_QNX_SYMLINK_PATHS': q_symlinks,
        }

        # Negative sanity check: raw mkdir -p on symlinked /tmp MUST fail under mock
        r_neg_mk = subprocess.run(
            [sh_bin, '-c', 'PATH="$WCP_TEST_PATH:$PATH"; mkdir -p "$1"', '_', (qroot / 'tmp').as_posix()],
            env={**os.environ, 'WCP_TEST_PATH': to_msys_path(dmock), **q_env},
            capture_output=True,
            text=True,
        )
        assert r_neg_mk.returncode != 0 and 'File exists' in r_neg_mk.stderr, (r_neg_mk.returncode, r_neg_mk.stderr)

        # 9t-1: wcp_daemon.sh gen_pf_all succeeds on symlinked /tmp
        r_q_pf = run_sh(sh_bin, qroot / 'mnt/app/mhi2_wcp/wcp_daemon.sh', ['gen_pf_all'], qroot, dmock, extra_env=q_env)
        assert r_q_pf.stdout.strip() == 'ok(4/4)', r_q_pf.stdout
        for pf_f in ('pf.conf', 'pf.ecm0.conf', 'pf.mlan0.conf', 'pf.ppp0.conf'):
            assert '5000:5001' in (qroot / 'tmp' / pf_f).read_text(encoding='utf-8')

        # 9t-2: connectionmanager.wrapper.sh succeeds and execs target (not .orig)
        for pf_f in ('pf.conf', 'pf.ecm0.conf', 'pf.mlan0.conf', 'pf.ppp0.conf'):
            (qroot / 'tmp' / pf_f).unlink(missing_ok=True)
        run_sh(sh_bin, qroot / 'mnt/app/eso/bin/apps/connectionmanager', [], qroot, dmock, extra_env=q_env)
        assert (qroot / 'cm_exec.out').read_text(encoding='utf-8').strip() == 'CM_TARGET_RUN'
        q_wlog = (qroot / 'ramdisk/p0916-btstack-trial/wrapper.log').read_text(encoding='utf-8')
        assert 'connectionmanager: pf_tmp=ok(4/4)' in q_wlog and 'connectionmanager: exec_target' in q_wlog, q_wlog

        # 9t-3: wcp_prep_ram.sh succeeds on symlinked /ramdisk and /var/run
        run_sh(sh_bin, qroot / 'mnt/app/mhi2_wcp/wcp_prep_ram.sh', [], qroot, dmock, extra_env={**q_env, 'WCP_SKIP_DAEMON': '1'})
        assert (qroot / 'var/run/mdnsd').is_dir()
        assert (qroot / 'ramdisk/p0916-btstack-trial/pair_store').is_dir()
        assert (qroot / 'ramdisk/p0916-btstack-trial/dio_cfg/dio_manager.json').is_file()
        assert (qroot / 'ramdisk/p0916-btstack-trial/prep.done').is_file()

        # 9t-4: gem/disable.sh succeeds on symlinked /mnt/ota/mhi2_wcp
        r_q_dis = run_sh(sh_bin, qroot / 'mnt/app/mhi2_wcp/gem/disable.sh', [], qroot, dmock, extra_env=q_env)
        assert '[DONE]' in r_q_dis.stdout
        assert (qroot / 'mnt/ota/mhi2_wcp/disabled').is_file()

        # 9t-5: gem/export_logs.sh grabs 2 new allowlisted cores inside same numeric subdir 02/
        (qroot / 'ramdisk/p0916-btstack-trial/daemon.log').write_text('qnx_symlink_test=ok\n', encoding='utf-8')
        (qroot / 'mnt/ota/system/core/02/btstack.new1.core.gz').write_bytes(b'NEW_BT_CORE_1')
        (qroot / 'mnt/ota/system/core/02/dio_manager.new2.core.gz').write_bytes(b'NEW_DIO_CORE_2')
        (qroot / 'fs/sda0/MHI2_WCP_GRAB_CORES.TXT').write_text('', encoding='utf-8')
        r_q_exp = run_sh(sh_bin, qroot / 'mnt/app/mhi2_wcp/gem/export_logs.sh', [], qroot, dmock, extra_env=q_env)
        assert 'Core grab: copied=2 (trigger removed)' in r_q_exp.stdout, r_q_exp.stdout
        assert (qroot / 'fs/sda0/MHI2_WCP_CORES/grab-01/02/btstack.new1.core.gz').read_bytes() == b'NEW_BT_CORE_1'
        assert (qroot / 'fs/sda0/MHI2_WCP_CORES/grab-01/02/dio_manager.new2.core.gz').read_bytes() == b'NEW_DIO_CORE_2'

        # 9t-6: wcp_installer.sh check -> install -> restore under strict QNX symlink mkdir -p
        qinst_base = td_path / 'qnx_inst_sim'
        qinst_root, qinst_mock = build_sim_root(qinst_base, stock_bins, primary_train=primary_train)
        (qinst_root / 'tmp').mkdir(parents=True, exist_ok=True)
        qinst_sd = qinst_root / 'fs/sda0'
        qinst_base_snap = tree_snapshot(qinst_root)
        qinst_env = {
            **qnx_ro_env,
            'WCP_TEST_QNX_SYMLINK_MKDIR': '1',
            'WCP_TEST_QNX_SYMLINK_PATHS': '|'.join(
                (qinst_root / rel).as_posix() for rel in ('tmp', 'ramdisk', 'mnt/ota/mhi2_wcp')
            ),
        }
        r_qi_chk = run_sh(
            sh_bin, pkg_v2 / 'wcp_installer.sh',
            ['check', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', qinst_sd.as_posix()],
            qinst_root, qinst_mock, extra_env=qinst_env,
        )
        assert 'MHI2 WCP CHECK: PASS' in r_qi_chk.stdout
        r_qi_ins = run_sh(
            sh_bin, pkg_v2 / 'wcp_installer.sh',
            ['install', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', qinst_sd.as_posix()],
            qinst_root, qinst_mock, extra_env=qinst_env,
        )
        assert 'MHI2 WCP INSTALL: PASS' in r_qi_ins.stdout
        r_qi_rst = run_sh(
            sh_bin, pkg_v2 / 'wcp_installer.sh',
            ['restore', '--pkg-dir', pkg_v2.as_posix(), '--sd-dir', qinst_sd.as_posix()],
            qinst_root, qinst_mock, extra_env=qinst_env,
        )
        assert 'MHI2 WCP RESTORE: PASS' in r_qi_rst.stdout
        assert tree_snapshot(qinst_root) == qinst_base_snap
        print('PASS: QNX symlink mkdir -p regression (gen_pf_all, wrapper, prep, disable, export_logs, installer) verified.', flush=True)

    print(f'PASS: [{profile}] Native Wireless CarPlay installation, recovery, runtime and GEM scenarios.')


def _load_profile_stock_bins(profile: str, stock_dir: Path | None = None) -> dict[str, bytes]:
    pcfg = INSTALLER_TEST_PROFILES[profile]
    src_dir = _resolve_profile_stock_dir(profile, override=stock_dir)
    assert src_dir.is_dir(), f'Missing stock dir for {profile}: {src_dir}'
    out: dict[str, bytes] = {}
    for p in get_patch_profiles(profile):
        cand = src_dir / 'eso/bin/apps' / p.name
        if not cand.is_file():
            cand = src_dir / p.name
        data = cand.read_bytes()
        assert hashlib.sha1(data).hexdigest() == p.original_sha1, f'Local stock {profile}/{p.name} SHA-1 mismatch'
        out[p.name] = data
    return out


def run_multi_profile_tests(sh_bin: str, *, profiles: tuple[str, ...] = SUPPORTED_PROFILES):
    assert len(profiles) >= 2, f'Expected >=2 profiles for multi-profile tests, got {profiles}'
    for pid in profiles:
        resolve_profile(pid)

    # Unit-test static conflict detector
    try:
        stager.validate_profile_set_no_conflict((profiles[0], profiles[0]))
    except ValueError:
        pass
    else:
        raise AssertionError('validate_profile_set_no_conflict failed to reject duplicate profile')

    qnx_ro_env = {'WCP_TEST_QNX_OMIT_RO': '1', 'WCP_TEST_SIM_RO': '1'}
    with tempfile.TemporaryDirectory(prefix='wcp_multi_test_') as td:
        td_path = Path(td).resolve()
        qnx_ro_env = {**qnx_ro_env, 'WCP_TEST_PATCH_CACHE': (td_path / '.arm_patch_cache').as_posix()}
        multi_pkg = td_path / 'pkg_multi'
        build_pkg(multi_pkg, payload_tag=b'V1', profiles=profiles)
        multi_installer = multi_pkg / 'wcp_installer.sh'

        # 1. N-in-1 exact routing matrix across all profiles (including alternate allowed trains)
        for pid in profiles:
            pcfg = INSTALLER_TEST_PROFILES[pid]
            stock_bins = _load_profile_stock_bins(pid)
            car_dir = td_path / f'car_{pid}'
            root, mock_bin = build_sim_root(car_dir, stock_bins, primary_train=pcfg['primary_train'])
            sd = root / 'fs/sda0'
            train_file = root / 'net/rcc/mnt/efs-persist/SWDL/CachedTrain.txt'
            baseline_snap = tree_snapshot(root)

            # Check primary + every alternate train (e.g. P1003, K3663_1, K3344)
            test_trains = (pcfg['primary_train'], *pcfg['alt_trains'])
            for tr_name in test_trains:
                train_file.write_text(f'{tr_name}\n', encoding='utf-8')
                r_chk = run_sh(sh_bin, multi_installer, ['check', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', sd.as_posix()], root, mock_bin)
                assert f'Matched profile : {pid} (' in r_chk.stdout, r_chk.stdout
                assert f'train={tr_name})' in r_chk.stdout, r_chk.stdout
                assert 'MHI2 WCP CHECK: PASS' in r_chk.stdout
            train_file.write_text(f'{pcfg["primary_train"]}\n', encoding='utf-8')
            assert tree_snapshot(root) == baseline_snap

            # Use alternate train if available (exercises P1003/K3663_1/K3344 full lifecycle), else primary
            active_train = pcfg['alt_trains'][0] if pcfg['alt_trains'] else pcfg['primary_train']
            train_file.write_text(f'{active_train}\n', encoding='utf-8')
            r_inst = run_sh(sh_bin, multi_installer, ['install', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', sd.as_posix()],
                            root, mock_bin, extra_env=qnx_ro_env)
            assert f'Matched profile : {pid} (' in r_inst.stdout
            assert 'MHI2 WCP INSTALL: PASS' in r_inst.stdout
            verify_installed(root, multi_pkg, profile=pid)

            r_gem = run_sh(sh_bin, root / 'mnt/app/mhi2_wcp/gem/status.sh', [], root, mock_bin, extra_env={'WCP_TEST_QNX_DF': '1'})
            prof_lines = [ln for ln in r_gem.stdout.splitlines() if ln.startswith('Profile       : ')]
            assert prof_lines == [f'Profile       : {pid}'], r_gem.stdout
            assert prof_lines[0].isascii() and len(prof_lines[0]) <= 64
            assert 'Ramdisk usage : 2% (373K / 20479K)' in r_gem.stdout

            r_rest = run_sh(sh_bin, multi_installer, ['restore', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', sd.as_posix()],
                            root, mock_bin, extra_env=qnx_ro_env)
            assert 'MHI2 WCP RESTORE: PASS' in r_rest.stdout
            assert 'source=installed_profile.tsv' in r_rest.stdout
            assert not (root / 'mnt/ota/mhi2_wcp/installed_profile.tsv').exists()
            train_file.write_text(f'{pcfg["primary_train"]}\n', encoding='utf-8')
            assert tree_snapshot(root) == baseline_snap, f'[{pid}] 5-in-1 RESTORE differed from stock baseline!'
        print(f'PASS: {len(profiles)}-in-1 exact routing matrix ({", ".join(profiles)}) verified.', flush=True)

        # 2. Security rejection matrix on N-in-1 bundle
        rej_pid = 'k0730_052prod' if 'k0730_052prod' in profiles else profiles[0]
        rej_cfg = INSTALLER_TEST_PROFILES[rej_pid]
        rej_bins = _load_profile_stock_bins(rej_pid)
        rej_root, rej_mock = build_sim_root(td_path / 'car_reject', rej_bins, primary_train=rej_cfg['primary_train'])
        rej_sd = rej_root / 'fs/sda0'
        rej_train = rej_root / 'net/rcc/mnt/efs-persist/SWDL/CachedTrain.txt'
        rej_base = tree_snapshot(rej_root)

        # 2a. Unknown train (MHI2_ER_AU43x_P5098)
        rej_train.write_text('MHI2_ER_AU43x_P5098\n', encoding='utf-8')
        r_unk = run_sh(sh_bin, multi_installer, ['check', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', rej_sd.as_posix()],
                       rej_root, rej_mock, check=False)
        assert r_unk.returncode != 0 and 'firmware train lock failed (status=no' in r_unk.stdout, r_unk.stdout
        assert 'Observed ELFs (stock)' in r_unk.stdout
        rej_train.write_text(f'{rej_cfg["primary_train"]}\n', encoding='utf-8')
        assert tree_snapshot(rej_root) == rej_base

        # 2b. Same train, different internal build (simulated K0730 053PROD)
        bt_p = rej_root / 'mnt/app/eso/bin/apps/btstack'
        bt_raw = bt_p.read_bytes()
        bt_p.write_bytes(bt_raw[:-1] + bytes([bt_raw[-1] ^ 0xff]))
        r_sub = run_sh(sh_bin, multi_installer, ['check', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', rej_sd.as_posix()],
                       rej_root, rej_mock, check=False)
        assert r_sub.returncode != 0 and 'stock ELF SHA-1 mismatch' in r_sub.stdout, r_sub.stdout
        assert rej_pid in r_sub.stdout and 'Observed ELFs (stock)' in r_sub.stdout
        bt_p.write_bytes(bt_raw)
        assert tree_snapshot(rej_root) == rej_base

        # 2c. Ambiguous >= 2 matching profiles fixture
        amb_pkg = td_path / 'pkg_ambiguous'
        shutil.copytree(multi_pkg, amb_pkg)
        dup_dir = amb_pkg / 'profiles' / f'{rej_pid}_dup'
        shutil.copytree(amb_pkg / 'profiles' / rej_pid, dup_dir)
        dup_tsv = (dup_dir / 'profile.tsv').read_bytes().replace(
            f'profile_id\t{rej_pid}\n'.encode('ascii'),
            f'profile_id\t{rej_pid}_dup\n'.encode('ascii'),
            1,
        )
        (dup_dir / 'profile.tsv').write_bytes(dup_tsv)
        with (amb_pkg / 'manifest.txt').open('ab') as mf:
            for fname in ('profile.tsv', 'btstack.wcpatch', 'smartphone_integrator.wcpatch',
                          'connectionmanager.wcpatch', 'libp0916_wcp_hook.so'):
                rel = f'profiles/{rej_pid}_dup/{fname}'
                mf.write(f'{sha1_of(amb_pkg / rel)}  {rel}\n'.encode('ascii'))
        pin_test_manifest(amb_pkg)
        r_amb = run_sh(sh_bin, amb_pkg / 'wcp_installer.sh',
                       ['check', '--pkg-dir', amb_pkg.as_posix(), '--sd-dir', rej_sd.as_posix()],
                       rej_root, rej_mock, check=False)
        assert r_amb.returncode != 0 and 'ambiguous profile match (2 profiles matched:' in r_amb.stdout, r_amb.stdout
        assert tree_snapshot(rej_root) == rej_base

        # 2d. Unsigned rogue profile injected into bundle
        rogue_pkg = td_path / 'pkg_rogue'
        shutil.copytree(multi_pkg, rogue_pkg)
        (rogue_pkg / 'profiles/rogue').mkdir(parents=True, exist_ok=True)
        (rogue_pkg / 'profiles/rogue/profile.tsv').write_bytes((multi_pkg / 'profiles' / rej_pid / 'profile.tsv').read_bytes())
        r_rogue = run_sh(sh_bin, rogue_pkg / 'wcp_installer.sh',
                         ['check', '--pkg-dir', rogue_pkg.as_posix(), '--sd-dir', rej_sd.as_posix()],
                         rej_root, rej_mock, check=False)
        assert r_rogue.returncode != 0 and 'unsigned profile directory in package: profiles/rogue' in r_rogue.stdout, r_rogue.stdout
        assert tree_snapshot(rej_root) == rej_base
        print('PASS: Multi-profile security rejection matrix (unknown train, 053PROD mismatch, >=2 conflict, rogue dir) verified.', flush=True)

        # 3. Legacy v1.0.0 (no installed_profile.tsv): upgrade rollback, upgrade success, and direct RESTORE
        leg_pid = profiles[0]
        leg_cfg = INSTALLER_TEST_PROFILES[leg_pid]
        leg_bins = _load_profile_stock_bins(leg_pid)
        leg_root, leg_mock = build_sim_root(td_path / 'car_v100', leg_bins, primary_train=leg_cfg['primary_train'])
        leg_sd = leg_root / 'fs/sda0'
        leg_base = tree_snapshot(leg_root)

        # Install once then strip installed_profile.tsv to simulate pre-Form-B v1.0.0 state
        run_sh(sh_bin, multi_installer, ['install', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
               leg_root, leg_mock, extra_env=qnx_ro_env)
        (leg_root / 'mnt/ota/mhi2_wcp/installed_profile.tsv').unlink()
        (leg_root / 'mnt/ota/mhi2_wcp/pair/peer-v100live').write_bytes(b'V100_LIVE_PAIR')
        v100_snap = tree_snapshot(leg_root)

        # gem/status.sh on legacy v1.0.0 must NOT emit Profile line
        r_leg_st = run_sh(sh_bin, leg_root / 'mnt/app/mhi2_wcp/gem/status.sh', [], leg_root, leg_mock)
        assert 'Profile       :' not in r_leg_st.stdout

        # Fault-injected upgrade from v1.0.0 must roll back byte-for-byte with NO dirty installed_profile.tsv
        for fail_pt in ('esd', 'wrap_si', 'after_inst_profile'):
            r_v100_fail = run_sh(
                sh_bin, multi_installer, ['install', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
                leg_root, leg_mock, extra_env={**qnx_ro_env, 'WCP_TEST_FAIL_AT': fail_pt}, check=False,
            )
            assert r_v100_fail.returncode != 0 and 'MHI2 WCP ROLLBACK: completed.' in r_v100_fail.stdout, r_v100_fail.stdout
            assert not (leg_root / 'mnt/ota/mhi2_wcp/installed_profile.tsv').exists()
            assert tree_snapshot(leg_root) == v100_snap, f'v1.0.0 rollback at {fail_pt} left dirty state!'

        # Direct RESTORE of legacy v1.0.0 (no installed_profile.tsv) via N-in-1 bundle Layer 2
        r_v100_rest = run_sh(sh_bin, multi_installer, ['restore', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
                             leg_root, leg_mock, extra_env=qnx_ro_env)
        assert 'MHI2 WCP RESTORE: PASS' in r_v100_rest.stdout
        assert 'source=package_match' in r_v100_rest.stdout
        assert tree_snapshot(leg_root) == leg_base

        # Re-create v1.0.0 state and verify successful in-place upgrade writes installed_profile.tsv & keeps pairing
        run_sh(sh_bin, multi_installer, ['install', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
               leg_root, leg_mock, extra_env=qnx_ro_env)
        (leg_root / 'mnt/ota/mhi2_wcp/installed_profile.tsv').unlink()
        (leg_root / 'mnt/ota/mhi2_wcp/pair/peer-v100live').write_bytes(b'V100_LIVE_PAIR')
        r_v100_up = run_sh(sh_bin, multi_installer, ['install', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
                           leg_root, leg_mock, extra_env=qnx_ro_env)
        assert 'Mode          : in-place upgrade' in r_v100_up.stdout
        assert 'MHI2 WCP INSTALL: PASS' in r_v100_up.stdout
        assert (leg_root / 'mnt/ota/mhi2_wcp/pair/peer-v100live').read_bytes() == b'V100_LIVE_PAIR'
        verify_installed(leg_root, multi_pkg, profile=leg_pid)
        r_leg_st2 = run_sh(sh_bin, leg_root / 'mnt/app/mhi2_wcp/gem/status.sh', [], leg_root, leg_mock)
        assert f'Profile       : {leg_pid}' in r_leg_st2.stdout
        print('PASS: Legacy v1.0.0 upgrade, rollback without dirty installed_profile.tsv & direct RESTORE verified.', flush=True)

        # 4. Detached standalone RESTORE via installed_profile.tsv alone + cross-check conflict rejection
        other_pid = profiles[1]
        other_pkg = td_path / 'pkg_other_single'
        build_pkg(other_pkg, payload_tag=b'V1', profile=other_pid)
        r_det1 = run_sh(sh_bin, other_pkg / 'wcp_installer.sh',
                        ['restore', '--pkg-dir', other_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
                        leg_root, leg_mock, extra_env=qnx_ro_env)
        assert 'MHI2 WCP RESTORE: PASS' in r_det1.stdout
        assert 'source=installed_profile.tsv' in r_det1.stdout
        assert tree_snapshot(leg_root) == leg_base

        # Re-install and restore from bare directory containing only wcp_installer.sh (no manifest/profiles)
        run_sh(sh_bin, multi_installer, ['install', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
               leg_root, leg_mock, extra_env=qnx_ro_env)
        bare_dir = td_path / 'bare_restore_only'
        bare_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(multi_installer, bare_dir / 'wcp_installer.sh')
        r_det2 = run_sh(sh_bin, bare_dir / 'wcp_installer.sh',
                        ['restore', '--pkg-dir', bare_dir.as_posix(), '--sd-dir', leg_sd.as_posix()],
                        leg_root, leg_mock, extra_env=qnx_ro_env)
        assert 'MHI2 WCP RESTORE: PASS' in r_det2.stdout
        assert 'source=installed_profile.tsv' in r_det2.stdout
        assert tree_snapshot(leg_root) == leg_base

        # Re-install, tamper installed_profile.tsv stock_sha_btstack -> cross-check against package rejects
        run_sh(sh_bin, multi_installer, ['install', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
               leg_root, leg_mock, extra_env=qnx_ro_env)
        inst_tsv = leg_root / 'mnt/ota/mhi2_wcp/installed_profile.tsv'
        tsv_orig = inst_tsv.read_bytes()
        tampered_tsv = re.sub(rb'(?m)^stock_sha_btstack\t[0-9a-f]{40}$', b'stock_sha_btstack\t' + b'0' * 40, tsv_orig)
        assert tampered_tsv != tsv_orig
        inst_tsv.write_bytes(tampered_tsv)
        r_xchk = run_sh(sh_bin, multi_installer, ['restore', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
                        leg_root, leg_mock, check=False)
        assert r_xchk.returncode != 0 and 'conflicts with package profile' in r_xchk.stdout, r_xchk.stdout
        inst_tsv.write_bytes(tsv_orig)
        r_clean = run_sh(sh_bin, multi_installer, ['restore', '--pkg-dir', multi_pkg.as_posix(), '--sd-dir', leg_sd.as_posix()],
                         leg_root, leg_mock, extra_env=qnx_ro_env)
        assert 'MHI2 WCP RESTORE: PASS' in r_clean.stdout and tree_snapshot(leg_root) == leg_base
        print('PASS: Detached standalone RESTORE via installed_profile.tsv & package cross-check verified.', flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    prof_grp = parser.add_mutually_exclusive_group()
    prof_grp.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='single firmware profile (default: p0916)')
    prof_grp.add_argument('--profiles', default=None, help='comma-separated profile IDs or "all" (runs multi-profile matrix)')
    parser.add_argument('app_image', nargs='?', type=Path, default=None, help='optional stock appimg or flat stock dir')
    parser.add_argument('--stock-dir', type=Path, default=None, help='override stock binary directory (single profile only)')
    args = parser.parse_args()
    sh_bin = find_posix_sh()
    run_static_checks(sh_bin)
    stock_override = args.stock_dir or args.app_image
    if args.profiles is not None:
        selected = stager.parse_profiles_arg(args.profiles)
        if len(selected) >= 2:
            run_multi_profile_tests(sh_bin, profiles=selected)
        run_integration_tests(sh_bin, profile=selected[0], stock_dir=stock_override)
    else:
        run_integration_tests(sh_bin, profile=args.profile, stock_dir=stock_override)


if __name__ == '__main__':
    if sys.argv[1:2] == ['--arm-patch']:
        run_arm_patch(*map(Path, sys.argv[2:]))
    else:
        main()
