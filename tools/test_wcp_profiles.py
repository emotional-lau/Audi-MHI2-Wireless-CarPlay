"""Unit and offline comparison tests for declarative profiles (Form A) and probe_firmware.py."""

import copy
import json
import os
from pathlib import Path
import re
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import probe_firmware
import wcp_profiles as wp


REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_P0916_APPIMG = Path(os.environ.get('P0916_APPIMG') or REPO_ROOT / 'local/p0916/stock')


def _expect_value_error(fn, label: str) -> None:
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(f'Expected ValueError for: {label}')


def test_discovery_and_reserved() -> None:
    assert wp.SUPPORTED_PROFILES[0] == 'p0916', f'p0916 must be first: {wp.SUPPORTED_PROFILES}'
    expected = {'p0916', 'k0730_052prod', 'au57x_k3663', 'au57x_k1006_2', 'au43x_p5098'}
    assert set(wp.SUPPORTED_PROFILES) == expected, f'unexpected profiles: {wp.SUPPORTED_PROFILES}'
    assert wp.SCHEMA_PATH.is_file(), f'missing {wp.SCHEMA_PATH}'
    json.loads(wp.SCHEMA_PATH.read_text(encoding='utf-8'))

    _expect_value_error(lambda: wp.resolve_profile('k0730_053prod'), 'reserved k0730_053prod')
    _expect_value_error(lambda: wp.resolve_profile('nonexistent_fw'), 'unknown profile')
    print(f'PASS: Auto-discovered {len(wp.SUPPORTED_PROFILES)} profiles and verified reserved/unknown rejection.')


def test_schema_validation_negatives() -> None:
    base = json.loads((REPO_ROOT / 'profiles/p0916/profile.json').read_text(encoding='utf-8'))
    wp.validate_profile_dict(base, expected_id='p0916')

    # Bad schema version
    bad = copy.deepcopy(base)
    bad['schema_version'] = 2
    _expect_value_error(lambda: wp.validate_profile_dict(bad), 'bad schema_version')

    # Directory/id mismatch
    _expect_value_error(lambda: wp.validate_profile_dict(base, expected_id='other'), 'id mismatch')

    # Bad SHA-1 length
    bad = copy.deepcopy(base)
    bad['connectionmanager']['sha1'] = 'deadbeef'
    _expect_value_error(lambda: wp.validate_profile_dict(bad), 'short sha1')

    # Wrong fingerprint count
    bad = copy.deepcopy(base)
    bad['airplay']['fingerprints'] = bad['airplay']['fingerprints'][:22]
    _expect_value_error(lambda: wp.validate_profile_dict(bad), '22 fingerprints')

    # Overlapping layout
    bad = copy.deepcopy(base)
    bad['btstack']['layout']['code_va'] = bad['btstack']['layout']['state_va']
    _expect_value_error(lambda: wp.validate_profile_dict(bad), 'overlapping bt layout')

    # Unequal PF path patch length
    bad = copy.deepcopy(base)
    bad['connectionmanager']['pf_path_patches'][0]['new'] = '/tmp/pf.longer.conf'
    _expect_value_error(lambda: wp.validate_profile_dict(bad), 'unequal pf patch length')

    # direct_cb=True missing si_state_cb_addr
    bad = copy.deepcopy(base)
    bad['dio_manager']['si_notify_direct_cb'] = True
    _expect_value_error(lambda: wp.validate_profile_dict(bad), 'direct_cb missing fields')

    print('PASS: Schema validation rejects all negative/malformed profile cases.')


def test_codegen_and_cm_offsets() -> None:
    asm_macro_re = re.compile(r'(?m)^#define\s+(WCP_SI_|WCP_BT_)\S+\s+(.+)$')
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        for name in wp.SUPPORTED_PROFILES:
            prof = wp.resolve_profile(name)
            assert len(prof.cm.expected_changed_offsets) == 19, f'{name}: expected 19 CM changed bytes'
            hdr, bt_ld, si_ld = wp.write_generated_profile(prof, td_path / name)
            for f in (hdr, bt_ld, si_ld):
                raw = f.read_bytes()
                assert raw and b'\r' not in raw, f'{f.name} must be non-empty pure LF'
            htxt = hdr.read_text(encoding='utf-8')
            assert f'#define {prof.c_macro} 1' in htxt
            for m in asm_macro_re.finditer(htxt):
                val = m.group(2).strip()
                assert not val.endswith(('u', 'U')), f'{name}: ASM-unsafe literal in {m.group(0)}'
            btxt = bt_ld.read_text(encoding='utf-8')
            stxt = si_ld.read_text(encoding='utf-8')
            assert f'. = 0x{prof.bt.code_va:x};' in btxt
            assert f'. = 0x{prof.bt.state_va:x};' in btxt
            assert '.data : { *(.data*) . = ALIGN(4); } :state' in stxt
            # Derived test views
            assert len(wp.get_bt_bluesdk_addrs(name)) == 26
            assert 'ao_enqueue' in wp.get_si_test_config(name)
            assert 'iface_ret' in wp.get_hook_abi_addrs(name)
            assert wp.get_installer_test_config(name, DEFAULT_P0916_APPIMG)['primary_train']
    print(f'PASS: Codegen (.h/.ld), ASM-safe literals, CM 19-byte diffs & views verified for {len(wp.SUPPORTED_PROFILES)}/{len(wp.SUPPORTED_PROFILES)} profiles.')


def test_probe_firmware_compare(*, require_stock: bool = False) -> None:
    build_dir = Path(os.environ.get('WCP_BUILD_DIR') or REPO_ROOT / 'local').resolve()
    env_configured = bool(
        os.environ.get('P0916_APPIMG')
        or any(os.environ.get(f'WCP_STOCK_DIR_{p.upper()}') for p in wp.SUPPORTED_PROFILES)
    )
    checked = 0
    for name in wp.SUPPORTED_PROFILES:
        stock_dir = wp.resolve_stock_dir(name, build_dir=build_dir)
        if stock_dir is None or not stock_dir.is_dir():
            print(f'SKIP probe_firmware --compare [{name}]: stock dir not configured')
            continue
        matched, mismatched, unresolved, details = probe_firmware.compare_with_profile(name, stock_dir)
        total = matched + mismatched + unresolved
        pct = 100.0 * matched / total if total else 0.0
        assert mismatched == 0, f'[{name}] probe_firmware mismatches: {details}'
        assert pct >= 80.0, f'[{name}] probe_firmware auto-fill rate too low: {pct:.1f}%'
        print(f'PASS: probe_firmware --compare [{name}]: {matched}/{total} ({pct:.1f}%) matched, 0 mismatches, {unresolved} manual')
        checked += 1
    if require_stock or env_configured:
        assert checked >= 1, 'Expected at least 1 local stock directory for probe_firmware comparison'


def main() -> None:
    require_stock = '--require-stock' in sys.argv[1:]
    test_discovery_and_reserved()
    test_schema_validation_negatives()
    test_codegen_and_cm_offsets()
    test_probe_firmware_compare(require_stock=require_stock)
    print('ALL PROFILE TESTS PASSED.')


if __name__ == '__main__':
    main()
