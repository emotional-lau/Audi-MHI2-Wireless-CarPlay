"""Build a local P0916 btstack candidate for offline ARM and QNX loader checks."""

import argparse
from dataclasses import dataclass, replace
from hashlib import sha256
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from p0916_arm_calls import Exec
from p0916_arm_view import load_view
from p0916_btstack_rfcomm_sdp_audit import BDC_LIST_WORDS, EIR_WORDS, EVM_WORDS, ME_LOCAL_BDADDR_WORDS, PEER_SECURITY_WORDS
from p0916_iap2_identification import bluetooth_address_bytes, write_payload_header
from p0916_rfcomm_probe_audit import verify
from wcp_profiles import ALL_PROFILES, resolve_profile, write_generated_profile


PAGE = 0x1000
TABLE_VA = 0x510000
CODE_VA = 0x511000
STATE_VA = 0x520000
START_SITE = 0x11ec98
START_RESUME = START_SITE + 4
STOP_SITES = (0x11de34, 0x125968)
STOCK_SHUTDOWN = 0x27b180
EIR_SITE = 0x12a6a0
STOCK_PLT = {0x117948: 'open64', 0x117168: 'read', 0x117444: 'close'}
TRACE_WRITE_PLT = 0x11739c
DISCOVERY_UNLINK_PLT = 0x11763c
AUTH_RESP_PLT = {
    0x116e14: 'usleep',
    0x116fe8: 'malloc',
    0x1179d8: 'free',
    0x117390: 'pthread_create',
    0x117bdc: 'pthread_join',
}
PHDR = struct.Struct('<8I')


@dataclass(frozen=True)
class Segment:
    kind: int
    offset: int
    address: int
    physical: int
    file_size: int
    memory_size: int
    flags: int
    alignment: int

    def pack(self):
        return PHDR.pack(self.kind, self.offset, self.address, self.physical,
                         self.file_size, self.memory_size, self.flags, self.alignment)


def align(value):
    return (value + PAGE - 1) & -PAGE


def read_segments(data):
    offset = struct.unpack_from('<I', data, 28)[0]
    size, count = struct.unpack_from('<HH', data, 42)
    if size != PHDR.size or offset + size * count > len(data):
        raise ValueError('invalid ARM ELF program header table')
    return [Segment(*PHDR.unpack_from(data, offset + i * size)) for i in range(count)]


def branch(source, target, *, link=False):
    displacement = target - source - 8
    if displacement % 4 or not -(1 << 25) <= displacement < 1 << 25:
        raise ValueError(f'ARM branch out of range from {source:#x} to {target:#x}')
    return (0xeb000000 if link else 0xea000000) | ((displacement >> 2) & 0xffffff)


def compile_payload(zig, destination, *, discovery_trial=False, rfcomm_trial=False,
                    detect_trial=False, link_trial=False, carplay_trial=False, control_trial=False,
                    identify_trial=False, identity_header=None, auth_cert_trial=False, auth_resp_trial=False,
                    wifi_handover_trial=False, carplay_start_trial=False, profile='p0916'):
    prof = resolve_profile(profile)
    src = Path(__file__).resolve().parent.parent / 'native'
    wifi_handover_trial = wifi_handover_trial or carplay_start_trial
    auth_resp_trial = auth_resp_trial or wifi_handover_trial
    auth_cert_trial = auth_cert_trial or auth_resp_trial
    identify_trial = identify_trial or auth_cert_trial or (identity_header is not None)
    control_trial = control_trial or identify_trial
    carplay_trial = carplay_trial or control_trial
    transport_trial = rfcomm_trial or detect_trial or link_trial or carplay_trial
    sources = ['rfcomm_probe.c', 'bluesdk_p0916.c', 'btstack_lifecycle_discovery.c', 'btstack_hooks.S']
    defines = [f'-D{prof.c_macro}=1']
    if transport_trial:
        defines.append('-DP0916_RFCOMM_TRIAL')
    if detect_trial:
        defines.append('-DP0916_IAP2_DETECT_TRIAL')
    if link_trial or carplay_trial:
        defines.append('-DP0916_IAP2_LINK_TRIAL')
    if carplay_trial:
        sources.append('btstack_carplay_eir.c')
        defines.append('-DP0916_CARPLAY_DISCOVERY_TRIAL')
    if control_trial:
        defines.append('-DP0916_IAP2_CONTROL_TRIAL')
    if identify_trial:
        sources.append('iap2_bt_ident.c')
        defines.append('-DP0916_IAP2_IDENTIFY_TRIAL')
        if identity_header is not None:
            defines.extend(('-I', str(identity_header.parent)))
    if auth_cert_trial:
        defines.append('-DP0916_IAP2_AUTH_CERT_TRIAL')
    if auth_resp_trial:
        sources.extend(('iap2_auth_response.c', 'iap2_auth_tx.c'))
        defines.append('-DP0916_IAP2_AUTH_RESP_TRIAL')
    if wifi_handover_trial:
        sources.append('iap2_wifi_config.c')
        defines.append('-DP0916_IAP2_WIFI_HANDOVER_TRIAL')
    if carplay_start_trial:
        defines.append('-DP0916_IAP2_CARPLAY_START_TRIAL')
    # Request the target feature directly because Zig 0.14.1 ignores -mno-unaligned-access here.
    with tempfile.TemporaryDirectory() as gen_td:
        gen_dir = Path(gen_td)
        _hdr, bt_ld, _si_ld = write_generated_profile(prof, gen_dir)
        subprocess.run([
            zig, 'cc', '-target', 'arm-freestanding-eabi', '-mcpu=cortex_a9+strict_align', '-marm',
            '-mfloat-abi=soft', '-Os', '-g', '-ffreestanding', '-fno-builtin', '-fno-pic',
            '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-stack-protector',
            '-nostdlib', '-Wall', '-Wextra', '-Werror',
            '-DWCP_USE_GENERATED_PROFILE=1', '-I', str(gen_dir), '-I', str(src),
            f'-Wl,-T,{bt_ld}',
            '-Wl,-e,p0916_start_hook', '-Wl,--no-undefined',
            *defines, *[str(src / file) for file in sources], '-o', str(destination),
        ], check=True)


def build_candidate(btstack, payload_path, *, discovery_trial=False, peer_audit=False,
                    auth_resp_trial=False, profile='p0916'):
    bt = resolve_profile(profile).bt
    if bt.use_p0916_audit:
        verify(btstack)
    original = load_view(btstack)
    image = original['e']
    if not bt.use_p0916_audit:
        if sha256(image.data).hexdigest() != bt.sha256:
            raise ValueError(f'btstack does not match audited {profile} SHA-256')
        if struct.unpack_from('<H', image.data, 16)[0] != 2:
            raise ValueError(f'expected {profile} fixed-address ET_EXEC input')
        for address, expected in bt.proven_words.items():
            actual = image.word(address)
            if not image.in_exec(address) or actual != expected:
                raise ValueError(f'btstack {address:#x}: expected {expected:#x}, found {actual!r}')
    if bt.use_p0916_audit and peer_audit and any(image.word(address) != word for address, word in PEER_SECURITY_WORDS.items()):
        raise ValueError('stock RFCOMM peer or link security state ABI changed')
    if auth_resp_trial:
        if bt.use_p0916_audit and any(image.word(address) != word for address, word in EVM_WORDS.items()):
            raise ValueError('stock BlueSDK EVM task/timer ABI changed')
        if {address: original['slots'].get(address) for address in bt.auth_resp_plt} != bt.auth_resp_plt:
            raise ValueError('stock auth-response PLT entries changed')
    if {address: original['slots'].get(address) for address in bt.stock_plt} != bt.stock_plt:
        raise ValueError('stock marker-file PLT entries changed')
    if discovery_trial and original['slots'].get(bt.trace_write_plt) != 'write':
        raise ValueError('stock trace-file write PLT entry changed')
    if discovery_trial and original['slots'].get(bt.discovery_unlink_plt) != 'unlink':
        raise ValueError('stock discovery marker unlink PLT entry changed')
    if bt.use_p0916_audit and discovery_trial and any(image.word(address) != word for address, word in ME_LOCAL_BDADDR_WORDS.items()):
        raise ValueError('stock ME_ReadLocalBdAddr ABI changed')
    if bt.use_p0916_audit and discovery_trial and any(image.word(address) != word for address, word in BDC_LIST_WORDS.items()):
        raise ValueError('stock bt+0xd00 / OS_LockStack ABI changed')
    if image.word(bt.start_site - 4) != 0xe3a03001 or image.word(bt.start_site) != 0xe5c531b0:
        raise ValueError('stock startup completion sequence changed')
    if image.word(bt.start_resume) != 0xe28ddf47 or image.word(bt.stock_shutdown) != 0xe92d4010:
        raise ValueError('stock continuation sequence changed')
    stop_sites = tuple(a for a, b, k in image.a32_calls(tails=True) if b == bt.stock_shutdown)
    if stop_sites != bt.stop_sites or any(image.word(pc) != branch(pc, bt.stock_shutdown, link=True) for pc in bt.stop_sites):
        raise ValueError('stock BlueSDK shutdown call sites changed')

    payload = Exec(payload_path)
    if not {'.symtab', '.text', '.data'} <= payload.sections.keys():
        raise ValueError('linked probe sections are missing')
    if any(section[1] in (4, 6, 9) for section in payload.sections.values()):
        raise ValueError('probe payload contains relocations or a dynamic table')
    symbols = {name: value for name, value, size, info, section in payload.symbol_table(payload.sections['.symtab']) if section}
    start, stop = symbols['p0916_start_hook'], symbols['p0916_stop_hook']
    updates = [(bt.start_site, start, False), *[(site, stop, True) for site in bt.stop_sites]]
    if 'p0916_eir_hook' in symbols:
        eir_words = EIR_WORDS if bt.use_p0916_audit else bt.eir_words
        if not discovery_trial or any(image.word(address) != word for address, word in eir_words.items()):
            raise ValueError('stock EIR buffer, continuation, or refresh ABI changed')
        updates.append((bt.eir_site, symbols['p0916_eir_hook'], False))
    payload_segments = read_segments(payload.data)
    if len(payload_segments) != 2:
        raise ValueError('expected separate probe executable and state segments')
    code, state = payload_segments
    if (code.kind, code.address, code.flags, state.kind, state.address, state.flags) != (1, bt.code_va, 5, 1, bt.state_va, 6):
        raise ValueError('unexpected linked probe segments')
    if (payload.entry != start or any(target % 4 or not bt.code_va <= target < bt.code_va + code.file_size
                                    for _, target, _ in updates)
            or code.memory_size != code.file_size or bt.code_va + code.memory_size > bt.state_va
            or not 0 < state.file_size <= state.memory_size <= PAGE):
        raise ValueError('invalid linked hook addresses or state size')
    code_data = payload.at(bt.code_va, code.file_size)
    state_data = payload.at(bt.state_va, state.file_size)
    if len(code_data) != code.file_size or len(state_data) != state.file_size:
        raise ValueError('probe file-backed sections are incomplete')

    old = read_segments(image.data)
    if [segment.kind for segment in old] != [6, 3, 1, 1, 2]:
        raise ValueError('stock program headers do not have the expected layout')
    if max(align(segment.address + segment.memory_size) for segment in old if segment.kind == 1) > bt.table_va:
        raise ValueError('new load segments would overlap stock memory')

    table_offset = align(len(image.data))
    table_size = (len(old) + 2) * PHDR.size
    state_offset = align(table_offset + PAGE + len(code_data))
    table = replace(old[0], offset=table_offset, address=bt.table_va, file_size=table_size, memory_size=table_size)
    new_code = Segment(1, table_offset, bt.table_va, bt.table_va, PAGE + len(code_data), PAGE + len(code_data), 5, PAGE)
    new_state = Segment(1, state_offset, bt.state_va, bt.state_va, len(state_data), state.memory_size, 6, PAGE)
    headers = [table, *old[1:], new_code, new_state]

    result = bytearray(image.data)
    struct.pack_into('<I', result, 28, table_offset)
    struct.pack_into('<H', result, 44, len(headers))
    rx = old[2]
    for address, target, link in updates:
        offset = rx.offset + address - rx.address
        struct.pack_into('<I', result, offset, branch(address, target, link=link))
    result.extend(bytes(table_offset - len(result)))
    result.extend(b''.join(header.pack() for header in headers))
    result.extend(bytes(PAGE - table_size))
    result.extend(code_data)
    result.extend(bytes(state_offset - len(result)))
    result.extend(state_data)

    if read_segments(result) != headers:
        raise ValueError('merged ELF program headers differ from plan')
    original_prefix = bytearray(result[:len(image.data)])
    for offset, size in [(28, 4), (44, 2), *[(a - rx.address + rx.offset, 4) for a, _, _ in updates]]:
        original_prefix[offset:offset + size] = image.data[offset:offset + size]
    if original_prefix != image.data:
        raise ValueError('unexpected changes to stock bytes')
    return result


def main():
    default_zig = os.environ.get('P0916_ZIG') or os.environ.get('ZIG') or shutil.which('zig') or 'zig'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('btstack', type=Path, help='stock btstack file from a local backup')
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--zig', default=default_zig, help='Zig 0.14.1 compiler executable')
    parser.add_argument('--out', required=True, type=Path, help='new candidate file in a writable work directory')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--discovery-trial', action='store_true', help='register the service after consuming a RAM marker')
    mode.add_argument('--rfcomm-trial', action='store_true', help='register the test service and accept one RFCOMM connection')
    mode.add_argument('--iap2-detect-trial', action='store_true', help='receive and echo one iAP2 Detect sequence')
    mode.add_argument('--iap2-link-trial', action='store_true', help='send Detect and SYN, then record one SYN+ACK response')
    mode.add_argument('--carplay-discovery-trial', action='store_true', help='add a CarPlay SDP marker and EIR UUID to the iAP2 link trial')
    mode.add_argument('--iap2-control-trial', action='store_true', help='complete iAP2 synchronization and log the first control message ID')
    mode.add_argument('--iap2-identify-trial', action='store_true', help='send the local factory identification and log its result')
    mode.add_argument('--iap2-auth-cert-trial', action='store_true', help='send the stock MFi certificate and observe the phone challenge')
    mode.add_argument('--iap2-auth-resp-trial', action='store_true', help='sign the live phone challenge in-session, send 0xAA03 and record 0xAA05/0xAA04')
    mode.add_argument('--iap2-wifi-handover-trial', action='store_true', help='complete MFi auth and reply to 0x5702 with 0x5703 Wi-Fi credentials')
    mode.add_argument('--iap2-carplay-start-trial', action='store_true', help='complete Wi-Fi handover and send 0x4301 CarPlayStartSession')
    parser.add_argument('--identity-image', type=Path, help='(deprecated/optional) no longer needed; 0x1D01 is built on-device')
    parser.add_argument('--bluetooth-address', help='(deprecated/optional) no longer needed; ME_ReadLocalBdAddr reads local BT MAC')
    parser.add_argument('--expected-peer-address', help='(optional/debug) restrict btstack to a single iPhone address')
    options = parser.parse_args()
    resolve_profile(options.profile)
    wifi_or_cp = options.iap2_wifi_handover_trial or options.iap2_carplay_start_trial
    peer_required = options.iap2_auth_resp_trial or wifi_or_cp
    if options.expected_peer_address is not None and not (options.iap2_auth_cert_trial or peer_required):
        parser.error('--expected-peer-address requires --iap2-auth-cert-trial or --iap2-auth-resp-trial or --iap2-wifi-handover-trial or --iap2-carplay-start-trial')
    expected_peer = (bluetooth_address_bytes(options.expected_peer_address)
                     if options.expected_peer_address is not None else None)
    identify_enabled = options.iap2_identify_trial or options.iap2_auth_cert_trial or peer_required
    if options.identity_image is not None or options.bluetooth_address is not None:
        print('Notice: --identity-image / --bluetooth-address are deprecated and ignored (runtime identification active).')
    if options.out.exists():
        parser.error('choose a new output path')
    options.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=options.out.parent) as temp:
        payload = Path(temp).resolve() / 'probe.elf'
        identity_header = payload.with_name('p0916_iap2_identity_payload.h') if identify_enabled else None
        if identity_header is not None:
            write_payload_header(identity_header, None, expected_peer=expected_peer)
        compile_payload(options.zig, payload, discovery_trial=options.discovery_trial,
                        rfcomm_trial=options.rfcomm_trial, detect_trial=options.iap2_detect_trial,
                        link_trial=options.iap2_link_trial, carplay_trial=options.carplay_discovery_trial,
                        control_trial=options.iap2_control_trial, identify_trial=identify_enabled,
                        identity_header=identity_header,
                        auth_cert_trial=options.iap2_auth_cert_trial, auth_resp_trial=options.iap2_auth_resp_trial,
                        wifi_handover_trial=options.iap2_wifi_handover_trial,
                        carplay_start_trial=options.iap2_carplay_start_trial,
                        profile=options.profile)
        publish = (options.discovery_trial or options.rfcomm_trial or options.iap2_detect_trial
                   or options.iap2_link_trial or options.carplay_discovery_trial or options.iap2_control_trial
                   or options.iap2_identify_trial or options.iap2_auth_cert_trial or peer_required)
        candidate = build_candidate(options.btstack, payload,
                                    discovery_trial=publish,
                                    peer_audit=bool(options.iap2_auth_cert_trial or peer_required),
                                    auth_resp_trial=peer_required,
                                    profile=options.profile)
        staging = Path(temp) / 'candidate'
        staging.write_bytes(candidate)
        if options.out.exists():
            parser.error('output path appeared during build')
        staging.rename(options.out)
    print(f'Wrote local offline candidate. {options.out}')


if __name__ == '__main__':
    main()
