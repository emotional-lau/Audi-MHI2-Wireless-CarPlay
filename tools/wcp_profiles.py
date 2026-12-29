"""Declarative firmware profile loader, validator, and code generator (Form A).

Auto-discovers profiles/<fw_id>/profile.json from the repository root, validates
every field against profiles/_schema.json rules, and generates temporary C/ASM
headers and linker scripts at build time.

Adding a new firmware profile only requires adding profiles/<fw_id>/profile.json
(and an optional README); zero edits to Python build/test tools or C/ASM headers.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import struct


REPO_ROOT = Path(__file__).resolve().parent.parent
PROFILES_DIR = REPO_ROOT / 'profiles'
SCHEMA_PATH = PROFILES_DIR / '_schema.json'

RESERVED_PROFILES = ('k0730_053prod',)

_HEX_U32_RE = re.compile(r'^0x[0-9a-fA-F]+$')
_SHA1_RE = re.compile(r'^[0-9a-f]{40}$')
_SHA256_RE = re.compile(r'^[0-9a-f]{64}$')
_ID_RE = re.compile(r'^[a-z][a-z0-9_]*$')
_MACRO_RE = re.compile(r'^WCP_PROFILE_[A-Z0-9_]+$')
_FP_BYTES_RE = re.compile(r'^[0-9a-f]{32}$')
_VALID_FAMILIES = ('clu6', 'clu7', 'clu8p')


@dataclass(frozen=True)
class AirPlayFingerprint:
    rva: int
    data: bytes
    name: str


@dataclass(frozen=True)
class AirPlayProfile:
    http_server_create_rva: int
    rvas: dict[str, int]
    struct_offsets: dict[str, int]
    fingerprints: tuple[AirPlayFingerprint, ...]


@dataclass(frozen=True)
class DioProfile:
    new_mgr_ret: int
    mgr_size: int
    iface_ret: int
    fill_dims_addr: int
    restart_mdnsd_addr: int
    start_airplay_addr: int
    dims_offset: int
    si_init_sharedptr_ret: int
    ap_proxy_ctor_addr: int
    ap_proxy_notify_addr: int
    ap_proxy_dtor_addr: int
    pps_proxy_off: int
    pps_proxy_stop_addr: int
    pps_proxy_start_addr: int
    dsi_carplay_off: int
    nightmode_off: int
    si_notify_direct_cb: bool
    si_launcher_off: int | None = None
    si_state_cb_off: int | None = None
    si_state_delta_off: int | None = None
    si_state_cb_addr: int | None = None


@dataclass(frozen=True)
class CmProfile:
    size: int
    sha1: str
    sha256: str
    rx_file_size: int
    proven_words: dict[int, int]
    patches: dict[int, tuple[int, int]]
    count_func: int
    count_caller: int
    pf_path_patches: tuple[tuple[int, bytes, bytes], ...]
    expected_changed_offsets: tuple[int, ...]


@dataclass(frozen=True)
class SiProfile:
    sha1: str
    sha256: str
    table_va: int
    code_va: int
    state_va: int
    write_plt: int
    exit_plt: int
    offsets: dict[str, int]
    clear_restart_on_remove: bool
    hook_variant_clu7: bool
    prepare_dp_reg_r5: bool | None
    watcher_use_osal_thread: bool
    sites: tuple[tuple[int, str, bool], ...]
    required_plt: dict[int, str]
    ld_symbols: dict[str, int]
    proven_words: dict[int, int]
    test_meta: dict[str, int | None]


@dataclass(frozen=True)
class BtProfile:
    sha1: str
    sha256: str
    table_va: int
    code_va: int
    state_va: int
    start_site: int
    start_resume: int
    stop_sites: tuple[int, ...]
    stock_shutdown: int
    eir_site: int
    eir_buf_off: int
    eir_len_off: int
    stock_plt: dict[int, str]
    trace_write_plt: int
    discovery_unlink_plt: int
    auth_resp_plt: dict[int, str]
    bluesdk_table: dict[str, int]
    ld_symbols: dict[str, int]
    eir_words: dict[int, int]
    proven_words: dict[int, int]
    use_p0916_audit: bool


@dataclass(frozen=True)
class ArtifactsProfile:
    candidate_relpaths: dict[str, str]
    candidate_sha1: dict[str, str]
    binary_sha1: dict[str, str]


@dataclass(frozen=True)
class PackageProfile:
    version: str
    zip_dt: tuple[int, int, int, int, int, int]
    readme_rel: str
    stock_dir_rel: str | None


@dataclass(frozen=True)
class FirmwareProfile:
    name: str
    display_name: str
    family: str
    c_macro: str
    allowed_trains: tuple[str, ...]
    test_trains: dict[str, object]
    airplay: AirPlayProfile
    dio: DioProfile
    cm: CmProfile
    si: SiProfile
    bt: BtProfile
    artifacts: ArtifactsProfile
    package: PackageProfile


def _parse_hex_u32(val: object, field: str) -> int:
    if not isinstance(val, str) or not _HEX_U32_RE.match(val):
        raise ValueError(f'{field}: expected hex string "0x...", got {val!r}')
    num = int(val, 16)
    if not (0 <= num <= 0xffffffff):
        raise ValueError(f'{field}: value {val} out of uint32 range')
    return num


def _parse_hex_u32_opt(val: object, field: str) -> int | None:
    if val is None:
        return None
    return _parse_hex_u32(val, field)


def _check_sha1(val: object, field: str) -> str:
    if not isinstance(val, str) or not _SHA1_RE.match(val):
        raise ValueError(f'{field}: expected 40-char lowercase SHA-1 hex, got {val!r}')
    return val


def _check_sha256(val: object, field: str) -> str:
    if not isinstance(val, str) or not _SHA256_RE.match(val):
        raise ValueError(f'{field}: expected 64-char lowercase SHA-256 hex, got {val!r}')
    return val


def _check_bool(val: object, field: str) -> bool:
    if not isinstance(val, bool):
        raise ValueError(f'{field}: expected boolean, got {val!r}')
    return val


def _parse_word_map(raw: object, field: str) -> dict[int, int]:
    if not isinstance(raw, dict):
        raise ValueError(f'{field}: expected object mapping hex address -> hex word')
    return {_parse_hex_u32(k, f'{field}.key'): _parse_hex_u32(v, f'{field}[{k}]') for k, v in raw.items()}


def _parse_plt_map(raw: object, field: str) -> dict[int, str]:
    if not isinstance(raw, dict):
        raise ValueError(f'{field}: expected object mapping hex address -> symbol')
    out: dict[int, str] = {}
    for k, v in raw.items():
        if not isinstance(v, str) or not v:
            raise ValueError(f'{field}[{k}]: expected non-empty symbol string')
        out[_parse_hex_u32(k, f'{field}.key')] = v
    return out


def _parse_sym_map(raw: object, field: str) -> dict[str, int]:
    if not isinstance(raw, dict) or not raw:
        raise ValueError(f'{field}: expected non-empty object mapping symbol -> hex address')
    out: dict[str, int] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not k:
            raise ValueError(f'{field}: invalid symbol name {k!r}')
        out[k] = _parse_hex_u32(v, f'{field}.{k}')
    return out


def _parse_layout(raw: object, field: str) -> tuple[int, int, int]:
    if not isinstance(raw, dict):
        raise ValueError(f'{field}: expected layout object')
    table_va = _parse_hex_u32(raw.get('table_va'), f'{field}.table_va')
    code_va = _parse_hex_u32(raw.get('code_va'), f'{field}.code_va')
    state_va = _parse_hex_u32(raw.get('state_va'), f'{field}.state_va')
    for name, va in (('table_va', table_va), ('code_va', code_va), ('state_va', state_va)):
        if va % 0x1000 != 0:
            raise ValueError(f'{field}.{name}: {va:#x} is not 0x1000-aligned')
    if not (table_va < code_va < state_va):
        raise ValueError(f'{field}: require table_va < code_va < state_va, got {table_va:#x}/{code_va:#x}/{state_va:#x}')
    return table_va, code_va, state_va


def _compute_cm_changed_offsets(
    patches: dict[int, tuple[int, int]],
    pf_path_patches: tuple[tuple[int, bytes, bytes], ...],
) -> tuple[int, ...]:
    offsets: set[int] = set()
    for va, (orig_word, new_word) in patches.items():
        if va < 0x100000:
            raise ValueError(f'connectionmanager.patches: VA {va:#x} < 0x100000')
        base = va - 0x100000
        a = struct.pack('<I', orig_word)
        b = struct.pack('<I', new_word)
        for i in range(4):
            if a[i] != b[i]:
                offsets.add(base + i)
    for off, orig_bytes, new_bytes in pf_path_patches:
        for i, (ca, cb) in enumerate(zip(orig_bytes, new_bytes)):
            if ca != cb:
                offsets.add(off + i)
    return tuple(sorted(offsets))


def validate_profile_dict(raw: dict, *, expected_id: str | None = None, source: str = '<dict>') -> FirmwareProfile:
    if not isinstance(raw, dict):
        raise ValueError(f'{source}: root must be a JSON object')
    if raw.get('schema_version') != 1:
        raise ValueError(f'{source}: schema_version must be 1, got {raw.get("schema_version")!r}')

    pid = raw.get('id')
    if not isinstance(pid, str) or not _ID_RE.match(pid):
        raise ValueError(f'{source}: invalid id {pid!r}')
    if expected_id is not None and pid != expected_id:
        raise ValueError(f'{source}: profile id {pid!r} does not match directory {expected_id!r}')

    display_name = raw.get('display_name')
    if not isinstance(display_name, str) or not display_name.strip():
        raise ValueError(f'{source}: display_name must be non-empty string')

    family = raw.get('family')
    if family not in _VALID_FAMILIES:
        raise ValueError(f'{source}: family must be one of {_VALID_FAMILIES}, got {family!r}')

    c_macro = raw.get('c_macro')
    if not isinstance(c_macro, str) or not _MACRO_RE.match(c_macro):
        raise ValueError(f'{source}: invalid c_macro {c_macro!r}')

    allowed_trains = raw.get('allowed_trains')
    if not isinstance(allowed_trains, list) or not allowed_trains or not all(isinstance(t, str) and t for t in allowed_trains):
        raise ValueError(f'{source}: allowed_trains must be a non-empty list of strings')

    test_trains = raw.get('test_trains')
    if not isinstance(test_trains, dict):
        raise ValueError(f'{source}: test_trains must be an object')
    if not isinstance(test_trains.get('primary'), str) or not test_trains['primary']:
        raise ValueError(f'{source}: test_trains.primary must be a non-empty string')
    if not isinstance(test_trains.get('alt'), list) or not all(isinstance(t, str) and t for t in test_trains['alt']):
        raise ValueError(f'{source}: test_trains.alt must be a list of strings')
    if not isinstance(test_trains.get('rejected'), list) or not all(isinstance(t, str) and t for t in test_trains['rejected']):
        raise ValueError(f'{source}: test_trains.rejected must be a list of strings')

    # --- airplay ---
    ap_raw = raw.get('airplay')
    if not isinstance(ap_raw, dict):
        raise ValueError(f'{source}: missing airplay section')
    ap_hsc = _parse_hex_u32(ap_raw.get('http_server_create_rva'), f'{source}.airplay.http_server_create_rva')
    rvas_raw = ap_raw.get('rvas')
    req_rvas = (
        'txt_set_return', 'events_create_ret', 'screen_sec_ret',
        'session_setup_ret', 'delegate_open', 'delegate_fin', 'delegate_handle',
    )
    if not isinstance(rvas_raw, dict) or set(rvas_raw.keys()) != set(req_rvas):
        raise ValueError(f'{source}.airplay.rvas: must contain exactly {req_rvas}')
    ap_rvas = {k: _parse_hex_u32(rvas_raw[k], f'{source}.airplay.rvas.{k}') for k in req_rvas}
    so_raw = ap_raw.get('struct_offsets')
    if not isinstance(so_raw, dict):
        raise ValueError(f'{source}.airplay.struct_offsets: must be an object')
    valid_so = {'sess_event_client', 'sess_main_audio', 'sess_alt_audio', 'sess_timing_fd', 'sess_screen', 'screen_aes_valid'}
    if not set(so_raw.keys()) <= valid_so:
        raise ValueError(f'{source}.airplay.struct_offsets: unknown keys {sorted(set(so_raw) - valid_so)}')
    ap_struct_offsets = {k: _parse_hex_u32(v, f'{source}.airplay.struct_offsets.{k}') for k, v in so_raw.items()}
    fps_raw = ap_raw.get('fingerprints')
    if not isinstance(fps_raw, list) or len(fps_raw) != 23:
        raise ValueError(f'{source}.airplay.fingerprints: must contain exactly 23 entries')
    fps_list: list[AirPlayFingerprint] = []
    for idx, item in enumerate(fps_raw):
        if not isinstance(item, dict):
            raise ValueError(f'{source}.airplay.fingerprints[{idx}]: must be an object')
        rva = _parse_hex_u32(item.get('rva'), f'{source}.airplay.fingerprints[{idx}].rva')
        bhex = item.get('bytes')
        if not isinstance(bhex, str) or not _FP_BYTES_RE.match(bhex):
            raise ValueError(f'{source}.airplay.fingerprints[{idx}].bytes: must be 32 lowercase hex chars')
        fname = item.get('name')
        if not isinstance(fname, str) or not fname:
            raise ValueError(f'{source}.airplay.fingerprints[{idx}].name: must be non-empty string')
        fps_list.append(AirPlayFingerprint(rva=rva, data=bytes.fromhex(bhex), name=fname))
    airplay = AirPlayProfile(
        http_server_create_rva=ap_hsc,
        rvas=ap_rvas,
        struct_offsets=ap_struct_offsets,
        fingerprints=tuple(fps_list),
    )

    # --- dio_manager ---
    d_raw = raw.get('dio_manager')
    if not isinstance(d_raw, dict):
        raise ValueError(f'{source}: missing dio_manager section')
    direct_cb = _check_bool(d_raw.get('si_notify_direct_cb'), f'{source}.dio_manager.si_notify_direct_cb')
    dio = DioProfile(
        new_mgr_ret=_parse_hex_u32(d_raw.get('new_mgr_ret'), f'{source}.dio_manager.new_mgr_ret'),
        mgr_size=_parse_hex_u32(d_raw.get('mgr_size'), f'{source}.dio_manager.mgr_size'),
        iface_ret=_parse_hex_u32(d_raw.get('iface_ret'), f'{source}.dio_manager.iface_ret'),
        fill_dims_addr=_parse_hex_u32(d_raw.get('fill_dims_addr'), f'{source}.dio_manager.fill_dims_addr'),
        restart_mdnsd_addr=_parse_hex_u32(d_raw.get('restart_mdnsd_addr'), f'{source}.dio_manager.restart_mdnsd_addr'),
        start_airplay_addr=_parse_hex_u32(d_raw.get('start_airplay_addr'), f'{source}.dio_manager.start_airplay_addr'),
        dims_offset=_parse_hex_u32(d_raw.get('dims_offset'), f'{source}.dio_manager.dims_offset'),
        si_init_sharedptr_ret=_parse_hex_u32(d_raw.get('si_init_sharedptr_ret'), f'{source}.dio_manager.si_init_sharedptr_ret'),
        ap_proxy_ctor_addr=_parse_hex_u32(d_raw.get('ap_proxy_ctor_addr'), f'{source}.dio_manager.ap_proxy_ctor_addr'),
        ap_proxy_notify_addr=_parse_hex_u32(d_raw.get('ap_proxy_notify_addr'), f'{source}.dio_manager.ap_proxy_notify_addr'),
        ap_proxy_dtor_addr=_parse_hex_u32(d_raw.get('ap_proxy_dtor_addr'), f'{source}.dio_manager.ap_proxy_dtor_addr'),
        pps_proxy_off=_parse_hex_u32(d_raw.get('pps_proxy_off'), f'{source}.dio_manager.pps_proxy_off'),
        pps_proxy_stop_addr=_parse_hex_u32(d_raw.get('pps_proxy_stop_addr'), f'{source}.dio_manager.pps_proxy_stop_addr'),
        pps_proxy_start_addr=_parse_hex_u32(d_raw.get('pps_proxy_start_addr'), f'{source}.dio_manager.pps_proxy_start_addr'),
        dsi_carplay_off=_parse_hex_u32(d_raw.get('dsi_carplay_off'), f'{source}.dio_manager.dsi_carplay_off'),
        nightmode_off=_parse_hex_u32(d_raw.get('nightmode_off'), f'{source}.dio_manager.nightmode_off'),
        si_notify_direct_cb=direct_cb,
        si_launcher_off=_parse_hex_u32(d_raw.get('si_launcher_off'), f'{source}.dio_manager.si_launcher_off') if direct_cb else _parse_hex_u32_opt(d_raw.get('si_launcher_off'), f'{source}.dio_manager.si_launcher_off'),
        si_state_cb_off=_parse_hex_u32(d_raw.get('si_state_cb_off'), f'{source}.dio_manager.si_state_cb_off') if direct_cb else _parse_hex_u32_opt(d_raw.get('si_state_cb_off'), f'{source}.dio_manager.si_state_cb_off'),
        si_state_delta_off=_parse_hex_u32(d_raw.get('si_state_delta_off'), f'{source}.dio_manager.si_state_delta_off') if direct_cb else _parse_hex_u32_opt(d_raw.get('si_state_delta_off'), f'{source}.dio_manager.si_state_delta_off'),
        si_state_cb_addr=_parse_hex_u32(d_raw.get('si_state_cb_addr'), f'{source}.dio_manager.si_state_cb_addr') if direct_cb else _parse_hex_u32_opt(d_raw.get('si_state_cb_addr'), f'{source}.dio_manager.si_state_cb_addr'),
    )

    # --- connectionmanager ---
    cm_raw = raw.get('connectionmanager')
    if not isinstance(cm_raw, dict):
        raise ValueError(f'{source}: missing connectionmanager section')
    cm_size = cm_raw.get('size')
    if not isinstance(cm_size, int) or isinstance(cm_size, bool) or cm_size <= 0:
        raise ValueError(f'{source}.connectionmanager.size: must be positive integer')
    cm_patches_raw = cm_raw.get('patches')
    if not isinstance(cm_patches_raw, dict) or len(cm_patches_raw) != 2:
        raise ValueError(f'{source}.connectionmanager.patches: must contain exactly 2 patch entries')
    cm_patches: dict[int, tuple[int, int]] = {}
    for k, v in cm_patches_raw.items():
        if not isinstance(v, list) or len(v) != 2:
            raise ValueError(f'{source}.connectionmanager.patches[{k}]: must be [orig, new]')
        cm_patches[_parse_hex_u32(k, f'{source}.cm.patches.key')] = (
            _parse_hex_u32(v[0], f'{source}.cm.patches[{k}][0]'),
            _parse_hex_u32(v[1], f'{source}.cm.patches[{k}][1]'),
        )
    pf_raw = cm_raw.get('pf_path_patches')
    if not isinstance(pf_raw, list) or len(pf_raw) != 4:
        raise ValueError(f'{source}.connectionmanager.pf_path_patches: must contain exactly 4 entries')
    pf_patches: list[tuple[int, bytes, bytes]] = []
    for idx, item in enumerate(pf_raw):
        if not isinstance(item, dict):
            raise ValueError(f'{source}.cm.pf_path_patches[{idx}]: must be an object')
        off = _parse_hex_u32(item.get('offset'), f'{source}.cm.pf_path_patches[{idx}].offset')
        orig_s = item.get('orig')
        new_s = item.get('new')
        if not isinstance(orig_s, str) or not isinstance(new_s, str):
            raise ValueError(f'{source}.cm.pf_path_patches[{idx}]: orig/new must be strings')
        if not orig_s.startswith('/etc/pf.') or not new_s.startswith('/tmp/pf.'):
            raise ValueError(f'{source}.cm.pf_path_patches[{idx}]: must rewrite /etc/pf.* -> /tmp/pf.*')
        orig_b = orig_s.encode('ascii') + b'\x00'
        new_b = new_s.encode('ascii') + b'\x00'
        if len(orig_b) != len(new_b):
            raise ValueError(f'{source}.cm.pf_path_patches[{idx}]: equal-length replacement required')
        pf_patches.append((off, orig_b, new_b))
    pf_tuple = tuple(pf_patches)
    cm = CmProfile(
        size=cm_size,
        sha1=_check_sha1(cm_raw.get('sha1'), f'{source}.connectionmanager.sha1'),
        sha256=_check_sha256(cm_raw.get('sha256'), f'{source}.connectionmanager.sha256'),
        rx_file_size=_parse_hex_u32(cm_raw.get('rx_file_size'), f'{source}.connectionmanager.rx_file_size'),
        proven_words=_parse_word_map(cm_raw.get('proven_words'), f'{source}.connectionmanager.proven_words'),
        patches=cm_patches,
        count_func=_parse_hex_u32(cm_raw.get('count_func'), f'{source}.connectionmanager.count_func'),
        count_caller=_parse_hex_u32(cm_raw.get('count_caller'), f'{source}.connectionmanager.count_caller'),
        pf_path_patches=pf_tuple,
        expected_changed_offsets=_compute_cm_changed_offsets(cm_patches, pf_tuple),
    )

    # --- smartphone_integrator ---
    si_raw = raw.get('smartphone_integrator')
    if not isinstance(si_raw, dict):
        raise ValueError(f'{source}: missing smartphone_integrator section')
    si_table, si_code, si_state = _parse_layout(si_raw.get('layout'), f'{source}.smartphone_integrator.layout')
    si_off_raw = si_raw.get('offsets')
    if not isinstance(si_off_raw, dict):
        raise ValueError(f'{source}.smartphone_integrator.offsets: must be an object')
    for req in ('ctrl_dsi_impl_off', 'dp_active_app_off', 'dp_active_dev_off', 'dp_internal_restart_off'):
        if req not in si_off_raw:
            raise ValueError(f'{source}.smartphone_integrator.offsets: missing {req}')
    si_offsets = {k: _parse_hex_u32(v, f'{source}.si.offsets.{k}') for k, v in si_off_raw.items()}
    si_flags_raw = si_raw.get('flags')
    if not isinstance(si_flags_raw, dict):
        raise ValueError(f'{source}.smartphone_integrator.flags: must be an object')
    prep_r5 = si_flags_raw.get('prepare_dp_reg_r5')
    if prep_r5 is not None and not isinstance(prep_r5, bool):
        raise ValueError(f'{source}.si.flags.prepare_dp_reg_r5: must be bool or null')
    sites_raw = si_raw.get('sites')
    if not isinstance(sites_raw, list) or len(sites_raw) != 11:
        raise ValueError(f'{source}.smartphone_integrator.sites: must contain exactly 11 entries')
    si_sites = tuple(
        (
            _parse_hex_u32(s.get('va'), f'{source}.si.sites[{i}].va'),
            s['symbol'],
            _check_bool(s.get('link'), f'{source}.si.sites[{i}].link'),
        )
        for i, s in enumerate(sites_raw)
    )
    tm_raw = si_raw.get('test_meta')
    if not isinstance(tm_raw, dict):
        raise ValueError(f'{source}.smartphone_integrator.test_meta: must be an object')
    si_test_meta: dict[str, int | None] = {
        'stock_getpid_helper': _parse_hex_u32_opt(tm_raw.get('stock_getpid_helper'), f'{source}.si.test_meta.stock_getpid_helper'),
        'trace_ptr_va': _parse_hex_u32_opt(tm_raw.get('trace_ptr_va'), f'{source}.si.test_meta.trace_ptr_va'),
        'restart_fn': _parse_hex_u32(tm_raw.get('restart_fn'), f'{source}.si.test_meta.restart_fn'),
    }
    for k in ('restart_block_stop', 'restart_allow_stop', 'restart_resume_stop'):
        if k in tm_raw:
            si_test_meta[k] = _parse_hex_u32(tm_raw[k], f'{source}.si.test_meta.{k}')
    si = SiProfile(
        sha1=_check_sha1(si_raw.get('sha1'), f'{source}.smartphone_integrator.sha1'),
        sha256=_check_sha256(si_raw.get('sha256'), f'{source}.smartphone_integrator.sha256'),
        table_va=si_table,
        code_va=si_code,
        state_va=si_state,
        write_plt=_parse_hex_u32(si_raw.get('write_plt'), f'{source}.smartphone_integrator.write_plt'),
        exit_plt=_parse_hex_u32(si_raw.get('exit_plt'), f'{source}.smartphone_integrator.exit_plt'),
        offsets=si_offsets,
        clear_restart_on_remove=_check_bool(si_flags_raw.get('clear_restart_on_remove'), f'{source}.si.flags.clear_restart_on_remove'),
        hook_variant_clu7=_check_bool(si_flags_raw.get('hook_variant_clu7'), f'{source}.si.flags.hook_variant_clu7'),
        prepare_dp_reg_r5=prep_r5,
        watcher_use_osal_thread=_check_bool(si_flags_raw.get('watcher_use_osal_thread'), f'{source}.si.flags.watcher_use_osal_thread'),
        sites=si_sites,
        required_plt=_parse_plt_map(si_raw.get('required_plt'), f'{source}.smartphone_integrator.required_plt'),
        ld_symbols=_parse_sym_map(si_raw.get('ld_symbols'), f'{source}.smartphone_integrator.ld_symbols'),
        proven_words=_parse_word_map(si_raw.get('proven_words'), f'{source}.smartphone_integrator.proven_words'),
        test_meta=si_test_meta,
    )

    # --- btstack ---
    bt_raw = raw.get('btstack')
    if not isinstance(bt_raw, dict):
        raise ValueError(f'{source}: missing btstack section')
    bt_table, bt_code, bt_state = _parse_layout(bt_raw.get('layout'), f'{source}.btstack.layout')
    stop_raw = bt_raw.get('stop_sites')
    if not isinstance(stop_raw, list) or not stop_raw:
        raise ValueError(f'{source}.btstack.stop_sites: must be non-empty list')
    sdk_raw = bt_raw.get('bluesdk_table')
    req_sdk = ('rf_register', 'rf_deregister', 'rf_accept', 'sdp_add_record', 'sdp_remove_record')
    if not isinstance(sdk_raw, dict) or set(sdk_raw.keys()) != set(req_sdk):
        raise ValueError(f'{source}.btstack.bluesdk_table: must contain exactly {req_sdk}')
    bt = BtProfile(
        sha1=_check_sha1(bt_raw.get('sha1'), f'{source}.btstack.sha1'),
        sha256=_check_sha256(bt_raw.get('sha256'), f'{source}.btstack.sha256'),
        table_va=bt_table,
        code_va=bt_code,
        state_va=bt_state,
        start_site=_parse_hex_u32(bt_raw.get('start_site'), f'{source}.btstack.start_site'),
        start_resume=_parse_hex_u32(bt_raw.get('start_resume'), f'{source}.btstack.start_resume'),
        stop_sites=tuple(_parse_hex_u32(v, f'{source}.btstack.stop_sites[{i}]') for i, v in enumerate(stop_raw)),
        stock_shutdown=_parse_hex_u32(bt_raw.get('stock_shutdown'), f'{source}.btstack.stock_shutdown'),
        eir_site=_parse_hex_u32(bt_raw.get('eir_site'), f'{source}.btstack.eir_site'),
        eir_buf_off=_parse_hex_u32(bt_raw.get('eir_buf_off'), f'{source}.btstack.eir_buf_off'),
        eir_len_off=_parse_hex_u32(bt_raw.get('eir_len_off'), f'{source}.btstack.eir_len_off'),
        stock_plt=_parse_plt_map(bt_raw.get('stock_plt'), f'{source}.btstack.stock_plt'),
        trace_write_plt=_parse_hex_u32(bt_raw.get('trace_write_plt'), f'{source}.btstack.trace_write_plt'),
        discovery_unlink_plt=_parse_hex_u32(bt_raw.get('discovery_unlink_plt'), f'{source}.btstack.discovery_unlink_plt'),
        auth_resp_plt=_parse_plt_map(bt_raw.get('auth_resp_plt'), f'{source}.btstack.auth_resp_plt'),
        bluesdk_table={k: _parse_hex_u32(sdk_raw[k], f'{source}.btstack.bluesdk_table.{k}') for k in req_sdk},
        ld_symbols=_parse_sym_map(bt_raw.get('ld_symbols'), f'{source}.btstack.ld_symbols'),
        eir_words=_parse_word_map(bt_raw.get('eir_words'), f'{source}.btstack.eir_words'),
        proven_words=_parse_word_map(bt_raw.get('proven_words'), f'{source}.btstack.proven_words'),
        use_p0916_audit=_check_bool(bt_raw.get('use_p0916_audit'), f'{source}.btstack.use_p0916_audit'),
    )

    # --- artifacts ---
    art_raw = raw.get('artifacts')
    if not isinstance(art_raw, dict):
        raise ValueError(f'{source}: missing artifacts section')
    req_elfs = ('btstack', 'smartphone_integrator', 'connectionmanager')
    cand_rel = art_raw.get('candidate_relpaths')
    cand_sha = art_raw.get('candidate_sha1')
    bin_sha = art_raw.get('binary_sha1')
    if not isinstance(cand_rel, dict) or set(cand_rel.keys()) != set(req_elfs):
        raise ValueError(f'{source}.artifacts.candidate_relpaths: must contain {req_elfs}')
    if not isinstance(cand_sha, dict) or set(cand_sha.keys()) != set(req_elfs):
        raise ValueError(f'{source}.artifacts.candidate_sha1: must contain {req_elfs}')
    req_bins = {
        'payload/btstack.wcpatch',
        'payload/smartphone_integrator.wcpatch',
        'payload/connectionmanager.wcpatch',
        'payload/libp0916_wcp_hook.so',
    }
    if not isinstance(bin_sha, dict) or not req_bins <= set(bin_sha.keys()):
        raise ValueError(f'{source}.artifacts.binary_sha1: missing required keys {sorted(req_bins)}')
    artifacts = ArtifactsProfile(
        candidate_relpaths={k: str(cand_rel[k]) for k in req_elfs},
        candidate_sha1={k: _check_sha1(cand_sha[k], f'{source}.artifacts.candidate_sha1.{k}') for k in req_elfs},
        binary_sha1={k: _check_sha1(v, f'{source}.artifacts.binary_sha1.{k}') for k, v in bin_sha.items()},
    )

    # --- package ---
    pkg_raw = raw.get('package')
    if not isinstance(pkg_raw, dict):
        raise ValueError(f'{source}: missing package section')
    zdt = pkg_raw.get('zip_dt')
    if not isinstance(zdt, list) or len(zdt) != 6 or not all(isinstance(x, int) and not isinstance(x, bool) for x in zdt):
        raise ValueError(f'{source}.package.zip_dt: must be 6-int array')
    readme_rel = pkg_raw.get('readme')
    if not isinstance(readme_rel, str) or not readme_rel:
        raise ValueError(f'{source}.package.readme: must be non-empty string')
    stock_rel = pkg_raw.get('stock_dir_rel')
    if stock_rel is not None and (not isinstance(stock_rel, str) or not stock_rel):
        raise ValueError(f'{source}.package.stock_dir_rel: must be string or null')
    package = PackageProfile(
        version=str(pkg_raw.get('version', '')),
        zip_dt=(zdt[0], zdt[1], zdt[2], zdt[3], zdt[4], zdt[5]),
        readme_rel=readme_rel,
        stock_dir_rel=stock_rel,
    )
    if not package.version:
        raise ValueError(f'{source}.package.version: must be non-empty string')

    return FirmwareProfile(
        name=pid,
        display_name=display_name,
        family=family,
        c_macro=c_macro,
        allowed_trains=tuple(allowed_trains),
        test_trains={
            'primary': test_trains['primary'],
            'alt': tuple(test_trains['alt']),
            'rejected': tuple(test_trains['rejected']),
        },
        airplay=airplay,
        dio=dio,
        cm=cm,
        si=si,
        bt=bt,
        artifacts=artifacts,
        package=package,
    )


def load_profiles(profiles_dir: Path = PROFILES_DIR) -> dict[str, FirmwareProfile]:
    if not profiles_dir.is_dir():
        raise FileNotFoundError(f'Profiles directory not found: {profiles_dir}')
    found: dict[str, FirmwareProfile] = {}
    seen_macros: dict[str, str] = {}
    for entry in sorted(profiles_dir.iterdir()):
        if not entry.is_dir() or entry.name.startswith('_'):
            continue
        pjson = entry / 'profile.json'
        if not pjson.is_file():
            continue
        raw = json.loads(pjson.read_text(encoding='utf-8'))
        prof = validate_profile_dict(raw, expected_id=entry.name, source=str(pjson))
        if prof.name in found:
            raise ValueError(f'Duplicate profile id: {prof.name}')
        if prof.c_macro in seen_macros:
            raise ValueError(f'Duplicate c_macro {prof.c_macro} in {prof.name} and {seen_macros[prof.c_macro]}')
        seen_macros[prof.c_macro] = prof.name
        found[prof.name] = prof
    if 'p0916' not in found:
        raise ValueError(f'Required baseline profile "p0916" missing from {profiles_dir}')
    return found


_PROFILES: dict[str, FirmwareProfile] = load_profiles()
SUPPORTED_PROFILES: tuple[str, ...] = ('p0916',) + tuple(sorted(k for k in _PROFILES if k != 'p0916'))
ALL_PROFILES: tuple[str, ...] = SUPPORTED_PROFILES + RESERVED_PROFILES


def resolve_profile(name: str = 'p0916') -> FirmwareProfile:
    if name in RESERVED_PROFILES:
        raise ValueError(f"profile '{name}' is reserved and not yet enabled")
    if name not in _PROFILES:
        raise ValueError(f"unknown profile '{name}' (supported: {', '.join(SUPPORTED_PROFILES)})")
    return _PROFILES[name]


# ---------------------------------------------------------------------------
# Deterministic C/ASM header & GNU linker script generators
# ---------------------------------------------------------------------------

_AP_STRUCT_MACROS = (
    ('sess_event_client', 'WCP_CP210_SESS_EVENT_CLIENT'),
    ('sess_main_audio', 'WCP_CP210_SESS_MAIN_AUDIO'),
    ('sess_alt_audio', 'WCP_CP210_SESS_ALT_AUDIO'),
    ('sess_timing_fd', 'WCP_CP210_SESS_TIMING_FD'),
    ('sess_screen', 'WCP_CP210_SESS_SCREEN'),
    ('screen_aes_valid', 'WCP_CP210_SCREEN_AES_VALID'),
)

_SI_OFFSET_MACROS = (
    ('ctrl_dsi_impl_off', 'WCP_SI_CTRL_DSI_IMPL_OFF'),
    ('dp_discovered_off', 'WCP_SI_DP_DISCOVERED_OFF'),
    ('dp_present_count_off', 'WCP_SI_DP_PRESENT_COUNT_OFF'),
    ('dp_present_entries_off', 'WCP_SI_DP_PRESENT_ENTRIES_OFF'),
    ('dp_active_app_off', 'WCP_SI_DP_ACTIVE_APP_OFF'),
    ('dp_active_dev_off', 'WCP_SI_DP_ACTIVE_DEV_OFF'),
    ('dp_internal_restart_off', 'WCP_SI_DP_INTERNAL_RESTART_OFF'),
    ('ctrl_active_dev_off', 'WCP_SI_CTRL_ACTIVE_DEV_OFF'),
    ('ctrl_internal_restart_off', 'WCP_SI_CTRL_INTERNAL_RESTART_OFF'),
)


def render_profile_header(prof: FirmwareProfile) -> str:
    lines: list[str] = [
        '#ifndef WCP_PROFILE_GENERATED_H',
        '#define WCP_PROFILE_GENERATED_H',
        '',
        f'/* Auto-generated from profiles/{prof.name}/profile.json ({prof.display_name}). */',
        f'#ifndef {prof.c_macro}',
        f'#define {prof.c_macro} 1',
        '#endif',
        '',
        '#if !defined(__ASSEMBLER__) && defined(WCP_PROFILE_NEED_AIRPLAY_FP)',
        '#include <stdint.h>',
        '',
        'static const struct {',
        '    uintptr_t rva;',
        '    uint8_t bytes[16];',
        '} p0916_stock210_fingerprints[] = {',
    ]
    for fp in prof.airplay.fingerprints:
        hex_bytes = ', '.join(f'0x{b:02x}' for b in fp.data)
        lines.append(f'    {{ 0x{fp.rva:06x}u, {{ {hex_bytes} }} }}, /* {fp.name} */')
    lines.extend([
        '};',
        '',
        f'#define P0916_TXT_SET_RETURN_RVA      0x{prof.airplay.rvas["txt_set_return"]:06x}u',
        f'#define P0916_EVENTS_CREATE_RET_RVA   0x{prof.airplay.rvas["events_create_ret"]:06x}u',
        f'#define P0916_SCREEN_SEC_RET_RVA      0x{prof.airplay.rvas["screen_sec_ret"]:06x}u',
        f'#define P0916_SESSION_SETUP_RET_RVA   0x{prof.airplay.rvas["session_setup_ret"]:06x}u',
        f'#define P0916_DELEGATE_OPEN_RVA       0x{prof.airplay.rvas["delegate_open"]:06x}u',
        f'#define P0916_DELEGATE_FIN_RVA        0x{prof.airplay.rvas["delegate_fin"]:06x}u',
        f'#define P0916_DELEGATE_HANDLE_RVA     0x{prof.airplay.rvas["delegate_handle"]:06x}u',
        '#endif',
        '',
        f'#define WCP_CP210_HTTP_SERVER_CREATE_RVA 0x{prof.airplay.http_server_create_rva:06x}u',
    ])
    for key, macro in _AP_STRUCT_MACROS:
        if key in prof.airplay.struct_offsets:
            lines.append(f'#define {macro:32s} 0x{prof.airplay.struct_offsets[key]:x}u')

    d = prof.dio
    lines.extend([
        '',
        f'#define WCP_DIO_NEW_MGR_RET             0x{d.new_mgr_ret:x}u',
        f'#define WCP_DIO_MGR_SIZE                0x{d.mgr_size:x}u',
        f'#define WCP_DIO_IFACE_RET               0x{d.iface_ret:x}u',
        f'#define WCP_DIO_FILL_DIMS_ADDR          0x{d.fill_dims_addr:x}u',
        f'#define WCP_DIO_RESTART_MDNSD_ADDR      0x{d.restart_mdnsd_addr:x}u',
        f'#define WCP_DIO_START_AIRPLAY_ADDR      0x{d.start_airplay_addr:x}u',
        f'#define WCP_DIO_DIMS_OFFSET             0x{d.dims_offset:x}u',
        f'#define WCP_DIO_SI_INIT_SHAREDPTR_RET   0x{d.si_init_sharedptr_ret:x}u',
        f'#define WCP_DIO_AP_PROXY_CTOR_ADDR      0x{d.ap_proxy_ctor_addr:x}u',
        f'#define WCP_DIO_AP_PROXY_NOTIFY_ADDR    0x{d.ap_proxy_notify_addr:x}u',
        f'#define WCP_DIO_AP_PROXY_DTOR_ADDR      0x{d.ap_proxy_dtor_addr:x}u',
        f'#define WCP_DIO_PPS_PROXY_OFF           0x{d.pps_proxy_off:x}u',
        f'#define WCP_DIO_PPS_PROXY_STOP_ADDR     0x{d.pps_proxy_stop_addr:x}u',
        f'#define WCP_DIO_PPS_PROXY_START_ADDR    0x{d.pps_proxy_start_addr:x}u',
        f'#define WCP_DIO_DSI_CARPLAY_OFF         0x{d.dsi_carplay_off:x}u',
        f'#define WCP_DIO_NIGHTMODE_OFF           0x{d.nightmode_off:x}u',
        f'#define WCP_DIO_SI_NOTIFY_DIRECT_CB     {1 if d.si_notify_direct_cb else 0}',
    ])
    if d.si_notify_direct_cb:
        lines.extend([
            f'#define WCP_DIO_SI_LAUNCHER_OFF         0x{d.si_launcher_off:x}u',
            f'#define WCP_DIO_SI_STATE_CB_OFF         0x{d.si_state_cb_off:x}u',
            f'#define WCP_DIO_SI_STATE_DELTA_OFF      0x{d.si_state_delta_off:x}u',
            f'#define WCP_DIO_SI_STATE_CB_ADDR        0x{d.si_state_cb_addr:x}u',
        ])

    # ASM-safe literals (no 'u' suffix!)
    s = prof.si
    lines.append('')
    for key, macro in _SI_OFFSET_MACROS:
        if key in s.offsets:
            lines.append(f'#define {macro:34s} 0x{s.offsets[key]:x}')
    lines.append(f'#define WCP_SI_CLEAR_RESTART_ON_REMOVE     {1 if s.clear_restart_on_remove else 0}')
    lines.append(f'#define WCP_SI_HOOK_VARIANT_CLU7           {1 if s.hook_variant_clu7 else 0}')
    if s.prepare_dp_reg_r5 is not None:
        lines.append(f'#define WCP_SI_PREPARE_DP_REG_R5           {1 if s.prepare_dp_reg_r5 else 0}')
    if s.watcher_use_osal_thread:
        lines.append('#define WCP_SI_WATCHER_USE_OSAL_THREAD     1')

    b = prof.bt
    lines.extend([
        '',
        f'#define WCP_BT_RF_REGISTER_ADDR         0x{b.bluesdk_table["rf_register"]:x}',
        f'#define WCP_BT_RF_DEREGISTER_ADDR       0x{b.bluesdk_table["rf_deregister"]:x}',
        f'#define WCP_BT_RF_ACCEPT_ADDR           0x{b.bluesdk_table["rf_accept"]:x}',
        f'#define WCP_BT_SDP_ADD_RECORD_ADDR      0x{b.bluesdk_table["sdp_add_record"]:x}',
        f'#define WCP_BT_SDP_REMOVE_RECORD_ADDR   0x{b.bluesdk_table["sdp_remove_record"]:x}',
        f'#define WCP_BT_EIR_LEN_OFF              0x{b.eir_len_off:x}',
        '',
        '#endif /* WCP_PROFILE_GENERATED_H */',
        '',
    ])
    return '\n'.join(lines)


def render_bt_linker_script(prof: FirmwareProfile) -> str:
    b = prof.bt
    lines = [
        'ENTRY(p0916_start_hook)',
        '',
        'PHDRS {',
        '    code PT_LOAD FLAGS(5);',
        '    state PT_LOAD FLAGS(6);',
        '}',
        '',
        f'/* Auto-generated from profiles/{prof.name}/profile.json */',
    ]
    for sym, addr in b.ld_symbols.items():
        lines.append(f'{sym} = 0x{addr:x};')
    lines.extend([
        '',
        'SECTIONS {',
        f'    . = 0x{b.code_va:x};',
        '    .text : { *(.text*) *(.rodata*) } :code',
        f'    ASSERT(. <= 0x{b.state_va:x}, "probe code overlaps its state")',
        '',
        f'    . = 0x{b.state_va:x};',
        '    .data : { *(.data*) } :state',
        '    .bss : { *(.bss*) *(COMMON) } :state',
        '',
        '    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) *(.note*) }',
        '}',
        '',
    ])
    return '\n'.join(lines)


def render_si_linker_script(prof: FirmwareProfile) -> str:
    s = prof.si
    lines = [
        'ENTRY(p0916_si_main_hook)',
        '',
        'PHDRS {',
        '    code PT_LOAD FLAGS(5);',
        '    state PT_LOAD FLAGS(6);',
        '}',
        '',
        f'/* Auto-generated from profiles/{prof.name}/profile.json */',
    ]
    for sym, addr in s.ld_symbols.items():
        lines.append(f'{sym} = 0x{addr:x};')
    lines.extend([
        '',
        'SECTIONS {',
        f'    . = 0x{s.code_va:x};',
        '    .text : { *(.text*) *(.rodata*) } :code',
        f'    ASSERT(. <= 0x{s.state_va:x}, "SI graft code overlaps its state")',
        '',
        f'    . = 0x{s.state_va:x};',
        '    .data : { *(.data*) . = ALIGN(4); } :state',
        '    .bss : { *(.bss*) *(COMMON) } :state',
        '',
        '    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) *(.note*) }',
        '}',
        '',
    ])
    return '\n'.join(lines)


def write_generated_profile(prof: FirmwareProfile, dst_dir: Path) -> tuple[Path, Path, Path]:
    dst_dir.mkdir(parents=True, exist_ok=True)
    hdr = dst_dir / 'wcp_profile_generated.h'
    bt_ld = dst_dir / 'btstack_probe.ld'
    si_ld = dst_dir / 'si_wireless_graft.ld'
    hdr.write_text(render_profile_header(prof), encoding='utf-8', newline='\n')
    bt_ld.write_text(render_bt_linker_script(prof), encoding='utf-8', newline='\n')
    si_ld.write_text(render_si_linker_script(prof), encoding='utf-8', newline='\n')
    return hdr, bt_ld, si_ld


# ---------------------------------------------------------------------------
# Derived views for offline / Unicorn test suites
# ---------------------------------------------------------------------------

def get_bt_bluesdk_addrs(profile: str = 'p0916') -> dict[str, int]:
    bt = resolve_profile(profile).bt
    ld = bt.ld_symbols
    sdk = bt.bluesdk_table
    return {
        'bt_global_bdc_head': ld['p0916_bt_global'] + 0xd00,
        'RF_Register': sdk['rf_register'],
        'SDP_AddRecord': sdk['sdp_add_record'],
        'SDP_RemoveRecord': sdk['sdp_remove_record'],
        'RF_Deregister': sdk['rf_deregister'],
        'RF_Accept': sdk['rf_accept'],
        'RF_Credit': ld['p0916_rf_credit'],
        'RF_MaxPayload': ld['p0916_rf_max_payload'],
        'RF_Disconnect': ld['p0916_rf_disconnect'],
        'ME_ForceDisconnectLinkWithReason': ld['p0916_me_force_disconnect_link'],
        'RF_Send': ld['p0916_rf_send'],
        'CMGR_RegisterHandler': ld['p0916_cmgr_register_handler'],
        'CMGR_DeregisterHandler': ld['p0916_cmgr_deregister_handler'],
        'CMGR_CreateDataLink': ld['p0916_cmgr_create_data_link'],
        'CMGR_RemoveDataLink': ld['p0916_cmgr_remove_data_link'],
        'CMGR_GetRemoteDevice': ld['p0916_cmgr_get_remote_device'],
        'ME_FindDevice': ld['p0916_me_find_device'],
        'SDP_Query': ld['p0916_sdp_query'],
        'OS_LockStack': ld['p0916_os_lock_stack'],
        'OS_UnlockStack': ld['p0916_os_unlock_stack'],
        'RF_OpenClientChannel': ld['p0916_rf_open_client_channel'],
        'EIR_Refresh': ld['p0916_eir_refresh'],
        'ME_ReadLocalBdAddr': ld['p0916_me_read_local_bd_addr'],
        'EVM_ScheduleTask': ld['p0916_evm_schedule_task'],
        'EVM_StartTimer': ld['p0916_evm_start_timer'],
        'EVM_CancelTimer': ld['p0916_evm_cancel_timer'],
    }


def get_si_test_config(profile: str = 'p0916') -> dict:
    si = resolve_profile(profile).si
    ld = si.ld_symbols
    off = si.offsets
    tm = si.test_meta
    cfg: dict = {
        'ao_enqueue': ld['p0916_si_ao_enqueue'],
        'insert_present': ld['p0916_si_insert_present_device'],
        'update_discovered': ld['p0916_si_update_discovered'],
        'connect': ld['p0916_si_connect'],
        'remove_present_resume': ld['p0916_si_remove_present_resume'],
        'on_device_removed': ld['p0916_si_on_device_removed'],
        'disconnect_stock': ld['p0916_si_disconnect_stock'],
        'has_device_flag': ld.get('p0916_si_has_device_flag'),
        'stock_getpid_helper': tm['stock_getpid_helper'],
        's_pInstance': ld['p0916_si_controller_instance_ptr'],
        'listener_array': ld['p0916_si_listener_array'],
        'ao_reg_array': ld['p0916_si_ao_reg_array'],
        'trace_ptr_va': tm['trace_ptr_va'],
        'prepare_stock': ld['p0916_si_prepare_stock'],
        'prepare_fast': ld['p0916_si_prepare_fast'],
        'cleanup_stock': ld['p0916_si_cleanup_stock'],
        'cleanup_fast': ld['p0916_si_cleanup_fast'],
        'connect_same_resume': ld['p0916_si_connect_same_resume'],
        'connect_same_exit': ld['p0916_si_connect_same_exit'],
        'restart_fn': tm['restart_fn'],
        'dsi_impl_off': off['ctrl_dsi_impl_off'],
        'active_app_off': off['dp_active_app_off'],
        'active_dev_off': off['dp_active_dev_off'],
        'internal_restart_off': off['dp_internal_restart_off'],
        'clu7': si.hook_variant_clu7,
    }
    for k in ('restart_block_stop', 'restart_allow_stop', 'restart_resume_stop'):
        if k in tm:
            cfg[k] = tm[k]
    if 'dp_discovered_off' in off:
        cfg['discovered_off'] = off['dp_discovered_off']
    if 'dp_present_count_off' in off:
        cfg['present_count_off'] = off['dp_present_count_off']
    if 'dp_present_entries_off' in off:
        cfg['present_entries_off'] = off['dp_present_entries_off']
    if si.prepare_dp_reg_r5 is not None:
        cfg['prepare_dp_reg_r5'] = si.prepare_dp_reg_r5
    if si.watcher_use_osal_thread:
        cfg['use_osal_thread'] = True
    return cfg


def get_hook_abi_addrs(profile: str = 'p0916') -> dict[str, int]:
    d = resolve_profile(profile).dio
    out = {
        'iface_ret': d.iface_ret,
        'si_sharedptr_ret': d.si_init_sharedptr_ret,
        'mgr_size': d.mgr_size,
        'dims_off': d.dims_offset,
    }
    if d.si_notify_direct_cb:
        out['new_mgr_ret'] = d.new_mgr_ret
        out['si_state_cb_addr'] = d.si_state_cb_addr
    return out


def resolve_stock_dir(profile: str, *, build_dir: Path | None = None, override: Path | None = None) -> Path | None:
    prof = resolve_profile(profile)
    if override is not None:
        return override
    env_specific = os.environ.get(f'WCP_STOCK_DIR_{profile.upper()}')
    if env_specific:
        p = Path(env_specific)
        if p.is_dir():
            return p
    if profile == 'p0916':
        env_p0916 = os.environ.get('P0916_APPIMG')
        if env_p0916:
            p = Path(env_p0916)
            if p.is_dir():
                return p
    if build_dir is not None:
        cand = build_dir / profile / 'stock'
        if cand.is_dir():
            return cand
    if prof.package.stock_dir_rel is not None:
        cand = REPO_ROOT / prof.package.stock_dir_rel
        if cand.is_dir():
            return cand
    cand_local = REPO_ROOT / 'local' / profile / 'stock'
    if cand_local.is_dir():
        return cand_local
    return None


def get_installer_test_config(profile: str, default_p0916_appimg: Path) -> dict:
    prof = resolve_profile(profile)
    stock_dir = (
        default_p0916_appimg
        if prof.package.stock_dir_rel is None
        else REPO_ROOT / prof.package.stock_dir_rel
    )
    return {
        'stock_dir': stock_dir,
        'primary_train': prof.test_trains['primary'],
        'alt_trains': prof.test_trains['alt'],
        'rejected_trains': prof.test_trains['rejected'],
    }
