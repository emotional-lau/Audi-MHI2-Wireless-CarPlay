"""Offline MHI2 stock firmware auto-auditor and draft profile.json generator.

Scans the 5 stock ELFs (libairplay.so, connectionmanager, btstack, dio_manager,
smartphone_integrator) from either a full appimg directory (containing
eso/bin/apps and eso/lib) or a flat stock directory (e.g. local/<id>/stock),
auto-extracts hashes, ELF layouts, PLTs, symbols, 16-byte AirPlay fingerprints,
and masked ARM32 code anchors, and lists remaining items for manual disassembly.

Usage:
    py -3.12 tools/probe_firmware.py <stock_dir> --id <fw_id> [--out draft.json]
    py -3.12 tools/probe_firmware.py --compare <profile_id> <stock_dir>
"""

import argparse
from hashlib import sha1, sha256
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_btstack_probe import align, read_segments
from p0916_arm_calls import signed
from p0916_arm_view import load_view
from wcp_profiles import ALL_PROFILES, SUPPORTED_PROFILES, resolve_profile


def _hx(v: int | None, width: int = 0) -> str | None:
    if v is None:
        return None
    return f'0x{v:0{width}x}' if width else f'0x{v:x}'


def _find_elf(stock_dir: Path, name: str) -> Path:
    candidates = (
        stock_dir / name,
        stock_dir / 'eso/bin/apps' / name,
        stock_dir / 'eso/lib' / name,
    )
    for c in candidates:
        if c.is_file():
            return c
    raise FileNotFoundError(f'Stock ELF {name!r} not found under {stock_dir}')


def _sym_map(view: dict) -> dict[str, int]:
    out: dict[str, int] = {}
    for name, value, _sz, _info, sec in view['symbols']:
        if name and sec and value:
            out.setdefault(name, value)
    return out


def _scan_masked_words(data: bytes, rx_off: int, rx_size: int, rx_va: int,
                       pattern: list[tuple[int, int]]) -> list[int]:
    """Return all VAs in RX where consecutive ARM32 words match (expected, mask)."""
    hits: list[int] = []
    n = len(pattern)
    end = rx_off + rx_size - 4 * n
    w0, m0 = pattern[0]
    for off in range(rx_off, end + 1, 4):
        w = struct.unpack_from('<I', data, off)[0]
        if (w & m0) != w0:
            continue
        ok = True
        for i in range(1, n):
            wi = struct.unpack_from('<I', data, off + 4 * i)[0]
            if (wi & pattern[i][1]) != pattern[i][0]:
                ok = False
                break
        if ok:
            hits.append(rx_va + (off - rx_off))
    return hits


def _direct_callers(data: bytes, rx_off: int, rx_size: int, rx_va: int, target_va: int) -> list[int]:
    callers: list[int] = []
    for off in range(rx_off, rx_off + rx_size, 4):
        word = struct.unpack_from('<I', data, off)[0]
        if (word & 0x0e000000) == 0x0a000000:
            va = rx_va + (off - rx_off)
            dest = (va + 8 + (signed(word & 0xffffff, 24) << 2)) & 0xffffffff
            if dest == target_va:
                callers.append(va)
    return callers


def _bl_target(va: int, word: int) -> int | None:
    if (word & 0x0f000000) not in (0x0a000000, 0x0b000000):
        return None
    return (va + 8 + (signed(word & 0xffffff, 24) << 2)) & 0xffffffff


def _find_string_xref_callers(view: dict, needle: bytes) -> list[int]:
    """Find RX VAs of LDR Rn, [pc, #imm] whose literal pool word points to needle."""
    img = view['e']
    data = img.data
    segs = read_segments(data)
    rx = next(s for s in segs if s.kind == 1 and (s.flags & 1))
    str_vas: set[int] = set()
    pos = 0
    while True:
        idx = data.find(needle, pos)
        if idx < 0:
            break
        if rx.offset <= idx < rx.offset + rx.file_size:
            str_vas.add(rx.address + (idx - rx.offset))
        pos = idx + 1
    if not str_vas:
        return []
    hits: list[int] = []
    for off in range(rx.offset, rx.offset + rx.file_size, 4):
        word = struct.unpack_from('<I', data, off)[0]
        # ldr Rt, [pc, #+/-imm12]
        if (word & 0x0f7f0000) == 0x051f0000:
            va = rx.address + (off - rx.offset)
            imm = word & 0xfff
            pool_va = (va + 8 + imm) if (word & 0x00800000) else (va + 8 - imm)
            if rx.address <= pool_va and pool_va + 4 <= rx.address + rx.file_size:
                val = struct.unpack_from('<I', data, rx.offset + (pool_va - rx.address))[0]
                if val in str_vas:
                    hits.append(va)
    return hits


# ---------------------------------------------------------------------------
# 1. connectionmanager (100% auto)
# ---------------------------------------------------------------------------

def probe_connectionmanager(stock_dir: Path) -> tuple[dict, list[str]]:
    path = _find_elf(stock_dir, 'connectionmanager')
    view = load_view(path)
    img = view['e']
    data = img.data
    segs = read_segments(data)
    rx = segs[2]
    manual: list[str] = []

    # DSIWLAN::updateNodeList call site
    nl_hits = _scan_masked_words(data, rx.offset, rx.file_size, rx.address, [
        (0xe59d0024, 0xffffffff),  # ldr r0, [sp, #0x24]
        (0xe59d1034, 0xffffffff),  # ldr r1, [sp, #0x34]
        (0xe3a02001, 0xffffffff),  # mov r2, #1
        (0xe5903000, 0xffffffff),  # ldr r3, [r0]
        (0xe593303c, 0xffffffff),  # ldr r3, [r3, #0x3c]
        (0xe12fff33, 0xffffffff),  # blx r3
    ])
    nodelist_va = (nl_hits[0] + 0x14) if len(nl_hits) == 1 else None
    if nodelist_va is None:
        manual.append(f'connectionmanager.nodelist_patch (hits={len(nl_hits)})')

    # WlanService client count push helper
    cnt_hits = _scan_masked_words(data, rx.offset, rx.file_size, rx.address, [
        (0xe59030cc, 0xffffffff),  # ldr r3, [r0, #0xcc]
        (0xe59f2000, 0xfffff000),  # ldr r2, [pc, #imm]
        (0xe3530000, 0xffffffff),  # cmp r3, #0
        (0xe92d4010, 0xffffffff),  # push {r4, lr}
    ])
    count_func = cnt_hits[0] if len(cnt_hits) == 1 else None
    count_caller = None
    if count_func is not None:
        callers = _direct_callers(data, rx.offset, rx.file_size, rx.address, count_func)
        if len(callers) == 1 and data.count(struct.pack('<I', count_func)) == 0:
            count_caller = callers[0]
        else:
            manual.append(f'connectionmanager.count_caller (callers={len(callers)})')
    else:
        manual.append(f'connectionmanager.count_func (hits={len(cnt_hits)})')

    # 4 -f/etc/pf.*.conf paths
    pf_names = ('/etc/pf.conf', '/etc/pf.mlan0.conf', '/etc/pf.ppp0.conf', '/etc/pf.ecm0.conf')
    pf_patches = []
    for name in pf_names:
        needle = b'-f' + name.encode('ascii') + b'\x00'
        idx = data.find(needle)
        if idx >= 0 and data.find(needle, idx + 1) < 0:
            pf_patches.append({
                'offset': _hx(idx + 2),
                'orig': name,
                'new': '/tmp/' + name[len('/etc/'):],
            })
        else:
            manual.append(f'connectionmanager.pf_path_patches[{name}]')

    patches = {}
    if nodelist_va is not None:
        patches[_hx(nodelist_va)] = ['0xe12fff33', '0xe1a00000']
    if count_func is not None:
        patches[_hx(count_func)] = ['0xe59030cc', '0xe12fff1e']

    return {
        'size': len(data),
        'sha1': sha1(data).hexdigest(),
        'sha256': sha256(data).hexdigest(),
        'rx_file_size': _hx(rx.file_size),
        'count_func': _hx(count_func),
        'count_caller': _hx(count_caller),
        'patches': patches,
        'pf_path_patches': pf_patches,
    }, manual


# ---------------------------------------------------------------------------
# 2. libairplay.so (exports + masked opcode scans)
# ---------------------------------------------------------------------------

def _mask_arm_word(w: int) -> tuple[int, int]:
    """Return (masked_word, mask) ignoring PC-relative offsets and B/BL targets."""
    if (w & 0x0e000000) == 0x0a000000:
        return (w & 0xff000000, 0xff000000)  # B / BL
    if (w & 0x0f7f0000) == 0x051f0000:
        return (w & 0xfffff000, 0xfffff000)  # LDR Rt, [pc, #imm]
    return (w, 0xffffffff)


def probe_libairplay(stock_dir: Path) -> tuple[dict, list[str]]:
    path = _find_elf(stock_dir, 'libairplay.so')
    view = load_view(path)
    img = view['e']
    data = img.data
    segs = read_segments(data)
    rx = next(s for s in segs if s.kind == 1 and (s.flags & 1))
    syms = _sym_map(view)
    manual: list[str] = []

    # Use p0916 + k0730 + aug22 reference fingerprints as masked templates (covers CLU8P/CLU7/CLU6).
    ref_profiles = [resolve_profile(p) for p in ('p0916', 'k0730_052prod', 'aug22_mu1438') if p in SUPPORTED_PROFILES]
    fp_results: list[dict] = []
    # 1) Exact 16-byte match (or 24-byte tie-breaker) from any reference family
    for idx in range(23):
        matched_rva = None
        fp_name = ref_profiles[0].airplay.fingerprints[idx].name
        for rp in ref_profiles:
            ref_bytes = rp.airplay.fingerprints[idx].data
            pos = data.find(ref_bytes, rx.offset, rx.offset + rx.file_size)
            if pos >= 0 and data.find(ref_bytes, pos + 1, rx.offset + rx.file_size) < 0:
                matched_rva = pos - rx.offset
                fp_name = rp.airplay.fingerprints[idx].name
                break
        # 2) Exported symbol name fallback
        if matched_rva is None:
            sym_guess = fp_name.split(' ')[0]
            if sym_guess in syms:
                matched_rva = syms[sym_guess]
        # 3) For fp[18] (AirTunesServer_StopAllConnections), check exact match near delegate_handle + 0x1480
        if matched_rva is None and idx == 18 and fp_results[1]['rva'] is not None:
            dh = int(fp_results[1]['rva'], 16)
            ref_bytes = ref_profiles[0].airplay.fingerprints[18].data
            pos = data.find(ref_bytes, rx.offset + dh, min(rx.offset + dh + 0x2000, rx.offset + rx.file_size))
            if pos >= 0:
                matched_rva = pos - rx.offset
        # 4) Masked 4-word ARM32 scan fallback
        if matched_rva is None:
            for rp in ref_profiles:
                words = struct.unpack('<4I', rp.airplay.fingerprints[idx].data)
                pat = [_mask_arm_word(w) for w in words]
                hits = _scan_masked_words(data, rx.offset, rx.file_size, rx.address, pat)
                if len(hits) == 1:
                    matched_rva = hits[0] - rx.address
                    break
        if matched_rva is not None:
            raw16 = data[rx.offset + matched_rva:rx.offset + matched_rva + 16]
            fp_results.append({'rva': _hx(matched_rva, 6), 'bytes': raw16.hex(), 'name': fp_name})
        else:
            fp_results.append({'rva': None, 'bytes': None, 'name': fp_name})
            manual.append(f'airplay.fingerprints[{idx}] ({fp_name})')

    hsc_rva = syms.get('HTTPServerCreate')
    if hsc_rva is None and fp_results[0]['rva'] is not None:
        hsc_rva = int(fp_results[0]['rva'], 16)

    plt_by_name = {name: va for va, name in view['slots'].items()}

    # Probe TXTRecordSetValue("srcvers", 6, "210.81") return RVA
    txt_set_plt = plt_by_name.get('TXTRecordSetValue')
    txt_set_ret = None
    if txt_set_plt is not None:
        for caller in _direct_callers(data, rx.offset, rx.file_size, rx.address, txt_set_plt):
            if (img.word(caller - 12) == 0xe3a02006 or img.word(caller - 8) == 0xe3a02006) and img.word(caller + 4) == 0xe2506000:
                txt_set_ret = (caller + 4) - rx.address
                break
    if txt_set_ret is None:
        manual.append('airplay.rvas.txt_set_return')

    delegate_fin = int(fp_results[5]['rva'], 16) if fp_results[5]['rva'] else None
    delegate_handle = int(fp_results[1]['rva'], 16) if fp_results[1]['rva'] else None
    rvas = {
        'txt_set_return': _hx(txt_set_ret, 6),
        'events_create_ret': None,
        'screen_sec_ret': None,
        'session_setup_ret': None,
        'delegate_open': None,
        'delegate_fin': _hx(delegate_fin, 6),
        'delegate_handle': _hx(delegate_handle, 6),
    }

    # Probe events_create_ret: call to HTTPClientCreateWithSocket (via PLT or direct) inside AirPlayReceiverSessionStart
    hc_targets = set()
    if 'HTTPClientCreateWithSocket' in plt_by_name:
        hc_targets.add(plt_by_name['HTTPClientCreateWithSocket'])
    if fp_results[10]['rva'] is not None:
        hc_targets.add(rx.address + int(fp_results[10]['rva'], 16))
    sess_start = int(fp_results[9]['rva'], 16) if fp_results[9]['rva'] else None
    if hc_targets and sess_start is not None:
        for va in range(sess_start, min(sess_start + 0x200, rx.file_size), 4):
            if _bl_target(rx.address + va, img.word(rx.address + va)) in hc_targets:
                rvas['events_create_ret'] = _hx(va + 4, 6)
                break
    if rvas['events_create_ret'] is None:
        manual.append('airplay.rvas.events_create_ret')

    # Probe screen_sec_ret: unique caller of AirPlayReceiverSessionScreen_SetSecurityInfo (PLT or direct)
    sec_targets = []
    if 'AirPlayReceiverSessionScreen_SetSecurityInfo' in plt_by_name:
        sec_targets.append(plt_by_name['AirPlayReceiverSessionScreen_SetSecurityInfo'])
    if fp_results[11]['rva'] is not None:
        sec_targets.append(rx.address + int(fp_results[11]['rva'], 16))
    for tgt in sec_targets:
        callers = _direct_callers(data, rx.offset, rx.file_size, rx.address, tgt)
        if len(callers) == 1:
            rvas['screen_sec_ret'] = _hx((callers[0] + 4) - rx.address, 6)
            break
    if rvas['screen_sec_ret'] is None:
        manual.append('airplay.rvas.screen_sec_ret')

    # Probe session_setup_ret: unique caller of AirPlayReceiverSessionSetup (PLT or direct)
    setup_targets = []
    if 'AirPlayReceiverSessionSetup' in plt_by_name:
        setup_targets.append(plt_by_name['AirPlayReceiverSessionSetup'])
    if fp_results[6]['rva'] is not None:
        setup_targets.append(rx.address + int(fp_results[6]['rva'], 16))
    for tgt in setup_targets:
        callers = _direct_callers(data, rx.offset, rx.file_size, rx.address, tgt)
        if len(callers) == 1:
            rvas['session_setup_ret'] = _hx((callers[0] + 4) - rx.address, 6)
            break
    if rvas['session_setup_ret'] is None:
        manual.append('airplay.rvas.session_setup_ret')

    # Probe delegate_open: function immediately preceding AirTunesServer_StopAllConnections (fp[18] - 0x144)
    stop_all = int(fp_results[18]['rva'], 16) if fp_results[18]['rva'] else None
    if stop_all is not None and stop_all > 0x144:
        cand = stop_all - 0x144
        if (img.word(rx.address + cand) & 0xffff0000) == 0xe92d0000:
            rvas['delegate_open'] = _hx(cand, 6)
    if rvas['delegate_open'] is None:
        manual.append('airplay.rvas.delegate_open')

    return {
        'sha1': sha1(data).hexdigest(),
        'sha256': sha256(data).hexdigest(),
        'http_server_create_rva': _hx(hsc_rva, 6),
        'rvas': rvas,
        'fingerprints': fp_results,
    }, manual


# ---------------------------------------------------------------------------
# 3. btstack (PLTs + start/EIR/layout + symbol/anchor scans)
# ---------------------------------------------------------------------------

def probe_btstack(stock_dir: Path) -> tuple[dict, list[str]]:
    path = _find_elf(stock_dir, 'btstack')
    view = load_view(path)
    img = view['e']
    data = img.data
    segs = read_segments(data)
    rx = segs[2]
    rw_end = max(align(s.address + s.memory_size) for s in segs if s.kind == 1)
    table_va = 0x510000 if rw_end <= 0x510000 else 0x520000
    code_va = table_va + 0x1000
    state_va = table_va + 0x10000
    manual: list[str] = []

    plt_by_name = {sym: va for va, sym in view['slots'].items()}
    stock_plt = {}
    for sym in ('open64', 'read', 'close'):
        if sym in plt_by_name:
            stock_plt[_hx(plt_by_name[sym])] = sym
        else:
            manual.append(f'btstack.stock_plt.{sym}')
    trace_write_plt = plt_by_name.get('write')
    discovery_unlink_plt = plt_by_name.get('unlink')
    auth_resp_plt = {}
    for sym in ('usleep', 'malloc', 'free', 'pthread_create', 'pthread_join'):
        if sym in plt_by_name:
            auth_resp_plt[_hx(plt_by_name[sym])] = sym
        else:
            manual.append(f'btstack.auth_resp_plt.{sym}')

    # start_site: mov r3, #1; strb r3, [r5, #0x1b0]; add sp, sp, #0x11c (0xe28ddf47)
    st_hits = _scan_masked_words(data, rx.offset, rx.file_size, rx.address, [
        (0xe3a03001, 0xffffffff),
        (0xe5c531b0, 0xffffffff),
        (0xe28ddf47, 0xffffffff),
    ])
    start_site = (st_hits[0] + 4) if len(st_hits) == 1 else None
    start_resume = (start_site + 4) if start_site is not None else None
    if start_site is None:
        manual.append(f'btstack.start_site (hits={len(st_hits)})')

    # eir_site: add r7, r6, #(0x31c|0x308); mov r1, #240; mov r0, r7; bl ...; mov r1, r7; mov r2, r0; strb r0, [r6, #imm]; mov r0, #0; bl ...
    eir_hits = _scan_masked_words(data, rx.offset, rx.file_size, rx.address, [
        (0xe2867f00, 0xffffff00),  # add r7, r6, #imm (ror 30)
        (0xe3a010f0, 0xffffffff),  # mov r1, #240
        (0xe1a00007, 0xffffffff),  # mov r0, r7
        (0xeb000000, 0xff000000),  # bl build_eir
        (0xe1a01007, 0xffffffff),  # mov r1, r7
        (0xe1a02000, 0xffffffff),  # mov r2, r0
        (0xe5c60000, 0xfffff000),  # strb r0, [r6, #eir_len_off]
        (0xe3a00000, 0xffffffff),  # mov r0, #0
        (0xeb000000, 0xff000000),  # bl set_eir
    ])
    eir_site = None
    eir_buf_off = None
    eir_len_off = None
    if len(eir_hits) == 1:
        base_va = eir_hits[0]
        w_add = img.word(base_va)
        eir_buf_off = (w_add & 0xff) << 2
        w_strb = img.word(base_va + 24)
        eir_len_off = w_strb & 0xfff
        eir_site = base_va + 24
    else:
        manual.append(f'btstack.eir_site (hits={len(eir_hits)})')

    syms = _sym_map(view)
    bt_global = syms.get('bt')
    if bt_global is None:
        manual.append('btstack.ld_symbols.p0916_bt_global')

    # BlueSDK functions via .dynsym/.symtab when present, else mark manual
    sdk_names = {
        'rf_register': 'RF_RegisterServerChannel',
        'rf_deregister': 'RF_DeregisterServerChannel',
        'rf_accept': 'RF_AcceptChannel',
        'sdp_add_record': 'SDP_AddRecord',
        'sdp_remove_record': 'SDP_RemoveRecord',
    }
    bluesdk_table = {}
    for k, sname in sdk_names.items():
        if sname in syms:
            bluesdk_table[k] = _hx(syms[sname])
        else:
            bluesdk_table[k] = None
            manual.append(f'btstack.bluesdk_table.{k}')

    return {
        'sha1': sha1(data).hexdigest(),
        'sha256': sha256(data).hexdigest(),
        'layout': {'table_va': _hx(table_va), 'code_va': _hx(code_va), 'state_va': _hx(state_va)},
        'start_site': _hx(start_site),
        'start_resume': _hx(start_resume),
        'eir_site': _hx(eir_site),
        'eir_buf_off': _hx(eir_buf_off),
        'eir_len_off': _hx(eir_len_off),
        'stock_plt': stock_plt,
        'trace_write_plt': _hx(trace_write_plt),
        'discovery_unlink_plt': _hx(discovery_unlink_plt),
        'auth_resp_plt': auth_resp_plt,
        'bt_global': _hx(bt_global),
        'bluesdk_table': bluesdk_table,
    }, manual


# ---------------------------------------------------------------------------
# 4. smartphone_integrator (PLTs + .dynsym singletons/methods + callers)
# ---------------------------------------------------------------------------

def probe_smartphone_integrator(stock_dir: Path) -> tuple[dict, list[str]]:
    path = _find_elf(stock_dir, 'smartphone_integrator')
    view = load_view(path)
    img = view['e']
    data = img.data
    segs = read_segments(data)
    rx = next(s for s in segs if s.kind == 1 and (s.flags & 1))
    syms = _sym_map(view)
    plt_by_name = {sym: va for va, sym in view['slots'].items()}
    manual: list[str] = []

    use_osal = ('dlopen' not in plt_by_name and '_ZN4osal6Thread5startEv' in plt_by_name)
    req_plt_names = [
        '_ZN4osal10ProcessTNG5startEv', 'usleep', 'memcpy', '_ZN4util14UnicodeString8D1Ev',
        'malloc', 'read', '_ZN8servmngt4initEiPPKc', 'write', 'close', 'unlink', 'memset',
        'exit', 'open64', '_ZN4util14UnicodeString8C1EPKcNS_20UnicodeString_common8EncodingEjbPj', 'free',
    ]
    if use_osal:
        req_plt_names.extend(['_ZN4util6ThreadC1EPNS_10IRunnableTIKPKS0_EEPKcbt', '_ZN4osal6Thread5startEv'])
    else:
        req_plt_names.extend(['dlopen', 'dlsym'])

    required_plt = {}
    for sym in req_plt_names:
        if sym in plt_by_name:
            required_plt[_hx(plt_by_name[sym])] = sym
        else:
            manual.append(f'smartphone_integrator.required_plt.{sym}')

    # Resolve singletons & C++ methods via .dynsym substring matching
    def find_sym_containing(*parts: str) -> int | None:
        matches = [va for name, va in syms.items() if all(p in name for p in parts)]
        return matches[0] if len(matches) == 1 else None

    s_pInstance = find_sym_containing('CSmartphoneIntegratorController', 's_pInstance')
    insert_present = find_sym_containing('DataProxy', 'insertPresentDevice')
    remove_present = find_sym_containing('DataProxy', 'removePresentDevice')
    update_disc = find_sym_containing('updateDiscoveredDevices')
    connect_fn = find_sym_containing('CSmartphoneIntegratorController', '7connect')
    on_dev_removed = find_sym_containing('CSmartphoneIntegratorController', 'onEvent_deviceRemoved')
    disconnect_fn = find_sym_containing('CSmartphoneIntegratorController', 'disconnectDevice')
    restart_fn = find_sym_containing('CSmartphoneIntegratorController', 'onEvent_restartRequest')

    # Main site: unique caller of _ZN8servmngt4initEiPPKc
    main_site = None
    if '_ZN8servmngt4initEiPPKc' in plt_by_name:
        cs = _direct_callers(data, rx.offset, rx.file_size, rx.address, plt_by_name['_ZN8servmngt4initEiPPKc'])
        if len(cs) == 1:
            main_site = cs[0]
    if main_site is None:
        manual.append('smartphone_integrator.sites.main')

    # proc_start site: unique caller of _ZN4osal10ProcessTNG5startEv
    proc_start_site = None
    if '_ZN4osal10ProcessTNG5startEv' in plt_by_name:
        cs = _direct_callers(data, rx.offset, rx.file_size, rx.address, plt_by_name['_ZN4osal10ProcessTNG5startEv'])
        if len(cs) == 1:
            proc_start_site = cs[0]
    if proc_start_site is None:
        manual.append('smartphone_integrator.sites.proc_start')

    # insert_present / disconnect / connect unique callers
    insert_site = None
    if insert_present is not None:
        cs = _direct_callers(data, rx.offset, rx.file_size, rx.address, insert_present)
        if len(cs) == 1:
            insert_site = cs[0]
    disconnect_site = None
    if disconnect_fn is not None:
        cs = _direct_callers(data, rx.offset, rx.file_size, rx.address, disconnect_fn)
        if len(cs) == 1:
            disconnect_site = cs[0]
    connect_site = None
    if connect_fn is not None:
        cs = _direct_callers(data, rx.offset, rx.file_size, rx.address, connect_fn)
        if len(cs) == 1:
            connect_site = cs[0]

    # Inspect removePresentDevice first word (ldr r2, [r0, #present_count_off])
    present_count_off = None
    if remove_present is not None:
        w0 = img.word(remove_present)
        if (w0 & 0xfffff000) == 0xe5902000:
            present_count_off = w0 & 0xfff

    # Inspect onEvent_restartRequest to detect CLU8P (hasDeviceFlag) vs CLU7/CLU6 (direct strb)
    hook_variant_clu7 = None
    ctrl_internal_restart_off = None
    if restart_fn is not None:
        w1 = img.word(restart_fn + 4)
        w2 = img.word(restart_fn + 8)
        if w1 == 0xe3a03001 and (w2 & 0xfffff000) == 0xe5c03000:
            hook_variant_clu7 = True
            ctrl_internal_restart_off = w2 & 0xfff
        else:
            hook_variant_clu7 = False

    for label, val in (
        ('s_pInstance', s_pInstance),
        ('insert_present', insert_present),
        ('remove_present', remove_present),
        ('update_discovered', update_disc),
        ('connect', connect_fn),
        ('on_device_removed', on_dev_removed),
        ('disconnect_stock', disconnect_fn),
        ('restart_fn', restart_fn),
        ('insert_site', insert_site),
        ('disconnect_site', disconnect_site),
        ('connect_site', connect_site),
    ):
        if val is None:
            manual.append(f'smartphone_integrator.{label}')

    return {
        'sha1': sha1(data).hexdigest(),
        'sha256': sha256(data).hexdigest(),
        'write_plt': _hx(plt_by_name.get('write')),
        'exit_plt': _hx(plt_by_name.get('exit')),
        'watcher_use_osal_thread': use_osal,
        'hook_variant_clu7': hook_variant_clu7,
        'present_count_off': _hx(present_count_off),
        'ctrl_internal_restart_off': _hx(ctrl_internal_restart_off),
        'required_plt': required_plt,
        'main_site': _hx(main_site),
        'proc_start_site': _hx(proc_start_site),
        'insert_site': _hx(insert_site),
        'disconnect_site': _hx(disconnect_site),
        'connect_site': _hx(connect_site),
        's_pInstance': _hx(s_pInstance),
        'insert_present': _hx(insert_present),
        'remove_present': _hx(remove_present),
        'update_discovered': _hx(update_disc),
        'connect': _hx(connect_fn),
        'on_device_removed': _hx(on_dev_removed),
        'disconnect_stock': _hx(disconnect_fn),
        'restart_fn': _hx(restart_fn),
    }, manual


# ---------------------------------------------------------------------------
# 5. dio_manager (.dynsym + string/PLT xrefs)
# ---------------------------------------------------------------------------

def probe_dio_manager(stock_dir: Path) -> tuple[dict, list[str]]:
    path = _find_elf(stock_dir, 'dio_manager')
    view = load_view(path)
    img = view['e']
    data = img.data
    segs = read_segments(data)
    rx = next(s for s in segs if s.kind == 1 and (s.flags & 1))
    syms = _sym_map(view)
    plt_by_name = {sym: va for va, sym in view['slots'].items()}
    manual: list[str] = []

    def find_sym(*parts: str) -> int | None:
        ms = [va for name, va in syms.items() if all(p in name for p in parts)]
        return ms[0] if len(ms) == 1 else None

    ap_ctor = find_sym('CAirPlayStatusEventProxy', 'C1E')
    ap_notify = find_sym('CAirPlayStatusEventProxy', 'notify')
    ap_dtor = find_sym('CAirPlayStatusEventProxy', 'D1Ev')
    pps_stop = find_sym('CPPSServiceJobProxy', '4stopEv')
    pps_start = find_sym('CPPSServiceJobProxy', '5startEv')
    restart_mdnsd = find_sym('CDIOManager', 'restartMDNSD')
    si_state_cb = find_sym('CSmartphoneLauncherService', 'updateServiceStateCallback')
    si_notify_direct_cb = (b'NOTIFY_IAP2_CONNECTED' not in data)

    # iface_ret: CFObjectSetPropertyCString call with "carplay0" or "interfaceName" string nearby
    iface_ret = None
    cf_plt = plt_by_name.get('CFObjectSetPropertyCString')
    if cf_plt is not None:
        for needle in (b'carplay0\x00', b'interfaceName\x00'):
            xrefs = _find_string_xref_callers(view, needle)
            for xr in xrefs:
                for va in range(xr, min(xr + 0x60, rx.address + rx.file_size), 4):
                    if _bl_target(va, img.word(va)) == cf_plt:
                        iface_ret = va + 4
                        break
                if iface_ret is not None:
                    break
            if iface_ret is not None:
                break

    # si_init_sharedptr_ret: SharedPtrDefaultBase::operator= inside CSIService::initService
    si_init_sp_ret = None
    init_svc = find_sym('CSIService', 'initService')
    sp_plt = plt_by_name.get('_ZN4util20SharedPtrDefaultBaseaSERKS0_')
    if init_svc is not None and sp_plt is not None:
        for va in range(init_svc, min(init_svc + 0x140, rx.address + rx.file_size), 4):
            if _bl_target(va, img.word(va)) == sp_plt:
                si_init_sp_ret = va + 4
                break

    # new_mgr_ret & mgr_size: _ZnwjRKSt9nothrow_t immediately before CDIOManager::CDIOManager
    new_mgr_ret = None
    mgr_size = None
    dio_ctor = find_sym('CDIOManager', 'C1E')
    new_plt = plt_by_name.get('_ZnwjRKSt9nothrow_t')
    if dio_ctor is not None and new_plt is not None:
        for caller in _direct_callers(data, rx.offset, rx.file_size, rx.address, dio_ctor):
            for back in range(4, 0x20, 4):
                if _bl_target(caller - back, img.word(caller - back)) == new_plt:
                    new_mgr_ret = caller - back + 4
                    # Scan up to 16 bytes before new call for mov r0, #imm
                    for b2 in range(4, 0x18, 4):
                        w = img.word(caller - back - b2)
                        if (w & 0xfffff000) == 0xe3a00000:
                            rot = ((w >> 8) & 0xf) * 2
                            imm8 = w & 0xff
                            mgr_size = ((imm8 >> rot) | (imm8 << (32 - rot))) & 0xffffffff
                            break
                    break
            if new_mgr_ret is not None:
                break

    for label, val in (
        ('ap_proxy_ctor_addr', ap_ctor),
        ('ap_proxy_notify_addr', ap_notify),
        ('ap_proxy_dtor_addr', ap_dtor),
        ('pps_proxy_stop_addr', pps_stop),
        ('pps_proxy_start_addr', pps_start),
        ('restart_mdnsd_addr', restart_mdnsd),
        ('iface_ret', iface_ret),
        ('si_init_sharedptr_ret', si_init_sp_ret),
        ('new_mgr_ret', new_mgr_ret),
        ('mgr_size', mgr_size),
    ):
        if val is None:
            manual.append(f'dio_manager.{label}')
    if si_notify_direct_cb and si_state_cb is None:
        manual.append('dio_manager.si_state_cb_addr')

    return {
        'sha1': sha1(data).hexdigest(),
        'sha256': sha256(data).hexdigest(),
        'new_mgr_ret': _hx(new_mgr_ret),
        'mgr_size': _hx(mgr_size),
        'iface_ret': _hx(iface_ret),
        'restart_mdnsd_addr': _hx(restart_mdnsd),
        'si_init_sharedptr_ret': _hx(si_init_sp_ret),
        'ap_proxy_ctor_addr': _hx(ap_ctor),
        'ap_proxy_notify_addr': _hx(ap_notify),
        'ap_proxy_dtor_addr': _hx(ap_dtor),
        'pps_proxy_stop_addr': _hx(pps_stop),
        'pps_proxy_start_addr': _hx(pps_start),
        'si_notify_direct_cb': si_notify_direct_cb,
        'si_state_cb_addr': _hx(si_state_cb),
    }, manual


def probe_all(stock_dir: Path, fw_id: str) -> dict:
    cm, m_cm = probe_connectionmanager(stock_dir)
    ap, m_ap = probe_libairplay(stock_dir)
    bt, m_bt = probe_btstack(stock_dir)
    si, m_si = probe_smartphone_integrator(stock_dir)
    dio, m_dio = probe_dio_manager(stock_dir)
    return {
        'id': fw_id,
        'connectionmanager': cm,
        'airplay': ap,
        'btstack': bt,
        'smartphone_integrator': si,
        'dio_manager': dio,
        'manual_review': m_cm + m_ap + m_bt + m_si + m_dio,
    }


def compare_with_profile(profile_id: str, stock_dir: Path) -> tuple[int, int, int, list[str]]:
    """Compare probed results against verified profiles/<profile_id>/profile.json.

    Returns (matched, mismatched, unresolved, mismatch_details).
    """
    prof = resolve_profile(profile_id)
    probed = probe_all(stock_dir, profile_id)
    matched = 0
    mismatched = 0
    unresolved = 0
    details: list[str] = []

    def check(label: str, got, want):
        nonlocal matched, mismatched, unresolved
        if got is None:
            unresolved += 1
            return
        if got == want:
            matched += 1
        else:
            mismatched += 1
            details.append(f'{label}: probed={got!r} != profile={want!r}')

    # connectionmanager
    cm = probed['connectionmanager']
    check('cm.size', cm['size'], prof.cm.size)
    check('cm.sha1', cm['sha1'], prof.cm.sha1)
    check('cm.sha256', cm['sha256'], prof.cm.sha256)
    check('cm.rx_file_size', cm['rx_file_size'], _hx(prof.cm.rx_file_size))
    check('cm.count_func', cm['count_func'], _hx(prof.cm.count_func))
    check('cm.count_caller', cm['count_caller'], _hx(prof.cm.count_caller))
    check('cm.patches', cm['patches'], {_hx(k): [_hx(a, 8), _hx(b, 8)] for k, (a, b) in prof.cm.patches.items()})
    want_pf = [
        {'offset': _hx(off), 'orig': o.rstrip(b'\x00').decode('ascii'), 'new': n.rstrip(b'\x00').decode('ascii')}
        for off, o, n in prof.cm.pf_path_patches
    ]
    check('cm.pf_path_patches', cm['pf_path_patches'], want_pf)

    # airplay
    ap = probed['airplay']
    check('airplay.http_server_create_rva', ap['http_server_create_rva'], _hx(prof.airplay.http_server_create_rva, 6))
    for k, want_rva in prof.airplay.rvas.items():
        check(f'airplay.rvas.{k}', ap['rvas'][k], _hx(want_rva, 6))
    for i, fp in enumerate(prof.airplay.fingerprints):
        check(f'airplay.fp[{i}].rva', ap['fingerprints'][i]['rva'], _hx(fp.rva, 6))
        check(f'airplay.fp[{i}].bytes', ap['fingerprints'][i]['bytes'], fp.data.hex())

    # btstack
    bt = probed['btstack']
    check('bt.sha1', bt['sha1'], prof.bt.sha1)
    check('bt.sha256', bt['sha256'], prof.bt.sha256)
    check('bt.layout', bt['layout'], {
        'table_va': _hx(prof.bt.table_va), 'code_va': _hx(prof.bt.code_va), 'state_va': _hx(prof.bt.state_va),
    })
    check('bt.start_site', bt['start_site'], _hx(prof.bt.start_site))
    check('bt.start_resume', bt['start_resume'], _hx(prof.bt.start_resume))
    check('bt.eir_site', bt['eir_site'], _hx(prof.bt.eir_site))
    check('bt.eir_buf_off', bt['eir_buf_off'], _hx(prof.bt.eir_buf_off))
    check('bt.eir_len_off', bt['eir_len_off'], _hx(prof.bt.eir_len_off))
    check('bt.stock_plt', bt['stock_plt'], {_hx(k): v for k, v in prof.bt.stock_plt.items()})
    check('bt.trace_write_plt', bt['trace_write_plt'], _hx(prof.bt.trace_write_plt))
    check('bt.discovery_unlink_plt', bt['discovery_unlink_plt'], _hx(prof.bt.discovery_unlink_plt))
    check('bt.auth_resp_plt', bt['auth_resp_plt'], {_hx(k): v for k, v in prof.bt.auth_resp_plt.items()})
    check('bt.bt_global', bt['bt_global'], _hx(prof.bt.ld_symbols['p0916_bt_global']))

    # smartphone_integrator
    si = probed['smartphone_integrator']
    check('si.sha1', si['sha1'], prof.si.sha1)
    check('si.sha256', si['sha256'], prof.si.sha256)
    check('si.write_plt', si['write_plt'], _hx(prof.si.write_plt))
    check('si.exit_plt', si['exit_plt'], _hx(prof.si.exit_plt))
    check('si.watcher_use_osal_thread', si['watcher_use_osal_thread'], prof.si.watcher_use_osal_thread)
    check('si.hook_variant_clu7', si['hook_variant_clu7'], prof.si.hook_variant_clu7)
    check('si.required_plt', si['required_plt'], {_hx(k): v for k, v in prof.si.required_plt.items()})
    check('si.main_site', si['main_site'], _hx(prof.si.sites[0][0]))
    check('si.proc_start_site', si['proc_start_site'], _hx(prof.si.sites[1][0]))
    check('si.insert_site', si['insert_site'], _hx(prof.si.sites[6][0]))
    check('si.disconnect_site', si['disconnect_site'], _hx(prof.si.sites[8][0]))
    check('si.connect_site', si['connect_site'], _hx(prof.si.sites[9][0]))
    check('si.s_pInstance', si['s_pInstance'], _hx(prof.si.ld_symbols['p0916_si_controller_instance_ptr']))
    check('si.insert_present', si['insert_present'], _hx(prof.si.ld_symbols['p0916_si_insert_present_device']))
    check('si.remove_present', si['remove_present'], _hx(prof.si.ld_symbols['p0916_si_remove_present_device']))
    check('si.update_discovered', si['update_discovered'], _hx(prof.si.ld_symbols['p0916_si_update_discovered']))
    check('si.connect', si['connect'], _hx(prof.si.ld_symbols['p0916_si_connect']))
    check('si.on_device_removed', si['on_device_removed'], _hx(prof.si.ld_symbols['p0916_si_on_device_removed']))
    check('si.disconnect_stock', si['disconnect_stock'], _hx(prof.si.ld_symbols['p0916_si_disconnect_stock']))
    check('si.restart_fn', si['restart_fn'], _hx(prof.si.test_meta['restart_fn']))

    # dio_manager
    dio = probed['dio_manager']
    check('dio.new_mgr_ret', dio['new_mgr_ret'], _hx(prof.dio.new_mgr_ret))
    check('dio.mgr_size', dio['mgr_size'], _hx(prof.dio.mgr_size))
    check('dio.iface_ret', dio['iface_ret'], _hx(prof.dio.iface_ret))
    check('dio.restart_mdnsd_addr', dio['restart_mdnsd_addr'], _hx(prof.dio.restart_mdnsd_addr))
    check('dio.si_init_sharedptr_ret', dio['si_init_sharedptr_ret'], _hx(prof.dio.si_init_sharedptr_ret))
    check('dio.ap_proxy_ctor_addr', dio['ap_proxy_ctor_addr'], _hx(prof.dio.ap_proxy_ctor_addr))
    check('dio.ap_proxy_notify_addr', dio['ap_proxy_notify_addr'], _hx(prof.dio.ap_proxy_notify_addr))
    check('dio.ap_proxy_dtor_addr', dio['ap_proxy_dtor_addr'], _hx(prof.dio.ap_proxy_dtor_addr))
    check('dio.pps_proxy_stop_addr', dio['pps_proxy_stop_addr'], _hx(prof.dio.pps_proxy_stop_addr))
    check('dio.pps_proxy_start_addr', dio['pps_proxy_start_addr'], _hx(prof.dio.pps_proxy_start_addr))
    check('dio.si_notify_direct_cb', dio['si_notify_direct_cb'], prof.dio.si_notify_direct_cb)
    if prof.dio.si_notify_direct_cb:
        check('dio.si_state_cb_addr', dio['si_state_cb_addr'], _hx(prof.dio.si_state_cb_addr))

    return matched, mismatched, unresolved, details


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock_dir', type=Path, help='stock appimg or flat stock ELF directory')
    parser.add_argument('--id', default='draft_fw', help='firmware id for draft output')
    parser.add_argument('--out', type=Path, default=None, help='write draft probe JSON to file')
    parser.add_argument('--compare', choices=ALL_PROFILES, default=None,
                        help='compare probed values against an existing verified profile.json')
    args = parser.parse_args()

    if args.compare:
        matched, mismatched, unresolved, details = compare_with_profile(args.compare, args.stock_dir)
        total = matched + mismatched + unresolved
        pct = 100.0 * matched / total if total else 0.0
        print(f'Compare [{args.compare}]: matched={matched}/{total} ({pct:.1f}%), '
              f'mismatched={mismatched}, manual_todo={unresolved}')
        for d in details:
            print(f'  MISMATCH: {d}')
        if mismatched:
            sys.exit(1)
        return

    res = probe_all(args.stock_dir, args.id)
    text = json.dumps(res, indent=2, ensure_ascii=False) + '\n'
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding='utf-8', newline='\n')
        print(f'Wrote draft probe report to {args.out} (manual_review={len(res["manual_review"])})')
    else:
        print(text)


if __name__ == '__main__':
    main()
