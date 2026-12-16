"""Build a pure-RAM wireless CarPlay P0916 smartphone_integrator candidate and SI_LINK check."""

import argparse
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from build_btstack_probe import PHDR, align, branch, read_segments
from build_wcp_hook_so import ZIG_DEFAULT
from p0916_arm_calls import Exec
from p0916_arm_view import load_view
from p0916_dio_si_audit import EXPECTED_SI_SHA, SI_PROVEN_WORDS

PAGE = 0x1000
SI_TABLE_VA = 0x1d0000
SI_CODE_VA = 0x1d1000
SI_STATE_VA = 0x1d8000

SI_MAIN_SITE = 0x163528
SI_PROC_START_SITE = 0x18c5e0
SI_PORT_SITE = 0x169a20
SI_PREPARE_SITE = 0x18076c
SI_CLEANUP_SITE = 0x1802e0
SI_CONNECT_SAME_SITE = 0x1890d8
SI_INSERT_PRESENT_SITE = 0x17ca28
SI_REMOVE_PRESENT_SITE = 0x16a158
SI_DISCONNECT_SITE = 0x18138c
SI_CONNECT_SITE = 0x183c74
SI_RESTART_HAS_FLAG_SITE = 0x165894

SI_LINK_ENTRY = SI_TABLE_VA + 0x200
SI_WRITE_PLT = 0x114c04
SI_EXIT_PLT = 0x114f7c
SI_LINK_MESSAGE = b'P0916_SI_LINK_OK\n'

REQUIRED_SI_PLT = {
    0x114604: '_ZN4osal10ProcessTNG5startEv',
    0x1146d0: 'usleep',
    0x1146dc: 'memcpy',
    0x114790: '_ZN4util14UnicodeString8D1Ev',
    0x1148a4: 'malloc',
    0x11491c: 'dlsym',
    0x114a30: 'read',
    0x114b98: '_ZN8servmngt4initEiPPKc',
    0x114c04: 'write',
    0x114c88: 'close',
    0x114dfc: 'unlink',
    0x114e2c: 'memset',
    0x114f7c: 'exit',
    0x115024: 'open64',
    0x11503c: '_ZN4util14UnicodeString8C1EPKcNS_20UnicodeString_common8EncodingEjbPj',
    0x115090: 'free',
    0x115138: 'dlopen',
}


def compile_si_payload(zig: str, destination: Path) -> Path:
    src = Path(__file__).resolve().parent.parent / 'native'
    subprocess.run([
        zig, 'cc', '-target', 'arm-freestanding-eabi', '-mcpu=cortex_a9+strict_align', '-marm',
        '-mfloat-abi=soft', '-Os', '-g', '-ffreestanding', '-fno-builtin', '-fno-pic',
        '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-stack-protector',
        '-nostdlib', '-Wall', '-Wextra', '-Werror', f'-Wl,-T,{src / "si_wireless_graft.ld"}',
        '-Wl,-e,p0916_si_main_hook', '-Wl,--no-undefined',
        str(src / 'si_wireless_graft.c'), str(src / 'si_wireless_hooks.S'),
        '-o', str(destination),
    ], check=True)
    return destination


def verify_stock_si(stock_si: Path):
    view = load_view(stock_si)
    image = view['e']
    if sha256(image.data).hexdigest() != EXPECTED_SI_SHA:
        raise ValueError('unexpected stock smartphone_integrator SHA-256')
    for addr, expected in SI_PROVEN_WORDS.items():
        actual = image.word(addr)
        if actual != expected:
            raise ValueError(f'smartphone_integrator {addr:#x}: actual {actual:#x} != expected {expected:#x}')
    if {addr: view['slots'].get(addr) for addr in REQUIRED_SI_PLT} != REQUIRED_SI_PLT:
        raise ValueError('stock smartphone_integrator PLT slots changed')
    return view


def build_si_candidate(stock_si: Path, payload_path: Path) -> bytearray:
    view = verify_stock_si(stock_si)
    image = view['e']

    payload = Exec(payload_path)
    if not {'.symtab', '.text', '.data'} <= payload.sections.keys():
        raise ValueError('linked SI payload sections are missing')
    if any(sec[1] in (4, 6, 9) for sec in payload.sections.values()):
        raise ValueError('SI payload contains relocations or a dynamic table')

    symbols = {
        name: value for name, value, _size, _info, sec in payload.symbol_table(payload.sections['.symtab']) if sec
    }
    updates = (
        (SI_MAIN_SITE, symbols['p0916_si_main_hook'], True),
        (SI_PROC_START_SITE, symbols['p0916_si_proc_start_hook'], True),
        (SI_PORT_SITE, symbols['p0916_si_port_check_hook'], False),
        (SI_PREPARE_SITE, symbols['p0916_si_prepare_hook'], False),
        (SI_CLEANUP_SITE, symbols['p0916_si_cleanup_hook'], False),
        (SI_CONNECT_SAME_SITE, symbols['p0916_si_connect_same_hook'], False),
        (SI_INSERT_PRESENT_SITE, symbols['p0916_si_insert_present_hook'], True),
        (SI_REMOVE_PRESENT_SITE, symbols['p0916_si_remove_present_hook'], False),
        (SI_DISCONNECT_SITE, symbols['p0916_si_disconnect_hook'], True),
        (SI_CONNECT_SITE, symbols['p0916_si_connect_hook'], True),
        (SI_RESTART_HAS_FLAG_SITE, symbols['p0916_si_restart_has_flag_hook'], True),
    )

    payload_segments = read_segments(payload.data)
    if len(payload_segments) != 2:
        raise ValueError('expected separate SI executable and state segments')
    code, state = payload_segments
    if (code.kind, code.address, code.flags, state.kind, state.address, state.flags) != (
        1, SI_CODE_VA, 5, 1, SI_STATE_VA, 6
    ):
        raise ValueError(f'unexpected linked SI probe segments: {payload_segments}')
    if (
        payload.entry != symbols['p0916_si_main_hook']
        or any(target % 4 or not SI_CODE_VA <= target < SI_CODE_VA + code.file_size for _, target, _ in updates)
        or code.memory_size != code.file_size
        or SI_CODE_VA + code.memory_size > SI_STATE_VA
        or not 0 < state.file_size <= state.memory_size <= PAGE
    ):
        raise ValueError('invalid linked SI hook addresses or state size')

    code_data = payload.at(SI_CODE_VA, code.file_size)
    state_data = payload.at(SI_STATE_VA, state.file_size)
    if len(code_data) != code.file_size or len(state_data) != state.file_size:
        raise ValueError('SI payload file-backed sections are incomplete')

    old = read_segments(image.data)
    # P0916 smartphone_integrator PHDRs: [PT_ARM_EXIDX, PT_PHDR, PT_INTERP, PT_LOAD(RX), PT_LOAD(RW), PT_DYNAMIC]
    if [segment.kind for segment in old] != [0x70000001, 6, 3, 1, 1, 2]:
        raise ValueError(f'stock SI program headers do not match expected layout: {old}')
    if max(align(segment.address + segment.memory_size) for segment in old if segment.kind == 1) > SI_TABLE_VA:
        raise ValueError('new SI load segments would overlap stock memory')

    table_offset = align(len(image.data))
    table_size = (len(old) + 2) * PHDR.size
    state_offset = align(table_offset + PAGE + len(code_data))
    table = replace(old[1], offset=table_offset, address=SI_TABLE_VA, file_size=table_size, memory_size=table_size)
    new_code = replace(old[3], kind=1, offset=table_offset, address=SI_TABLE_VA, physical=SI_TABLE_VA,
                       file_size=PAGE + len(code_data), memory_size=PAGE + len(code_data), flags=5, alignment=PAGE)
    new_state = replace(old[4], kind=1, offset=state_offset, address=SI_STATE_VA, physical=SI_STATE_VA,
                        file_size=len(state_data), memory_size=state.memory_size, flags=6, alignment=PAGE)
    headers = [old[0], table, *old[2:], new_code, new_state]

    result = bytearray(image.data)
    struct.pack_into('<I', result, 28, table_offset)
    struct.pack_into('<H', result, 44, len(headers))
    rx = old[3]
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
        raise ValueError('merged SI ELF program headers differ from plan')
    original_prefix = bytearray(result[:len(image.data)])
    for offset, size in [(28, 4), (44, 2), *[(a - rx.address + rx.offset, 4) for a, _, _ in updates]]:
        original_prefix[offset:offset + size] = image.data[offset:offset + size]
    if original_prefix != image.data:
        raise ValueError('unexpected changes to stock SI bytes')
    return result


def _si_link_code(code_word: int, bss_address: int) -> bytes:
    instructions = [
        0, 0xe5945000, 0, 0xe1550006, 0,  # check first word of linked SI payload code
        0, 0xe5945000, 0xe3550000, 0,     # check zero-filled state word
        0xe3a00001, 0, 0xe3a02000 | len(SI_LINK_MESSAGE), branch(SI_LINK_ENTRY + 12 * 4, SI_WRITE_PLT, link=True),
        0xe3500000 | len(SI_LINK_MESSAGE), 0,
        0xe3a00027, branch(SI_LINK_ENTRY + 16 * 4, SI_EXIT_PLT),
        0xe3a0001d, branch(SI_LINK_ENTRY + 18 * 4, SI_EXIT_PLT),
        0xe12fff1e,                      # inert DT_INIT / DT_FINI
    ]
    for index in (4, 8, 14):
        instructions[index] = 0x10000000 | (branch(SI_LINK_ENTRY + index * 4, SI_LINK_ENTRY + 17 * 4) & 0x0fffffff)
    literals = [SI_CODE_VA, code_word, bss_address, SI_LINK_ENTRY + (len(instructions) + 4) * 4]
    for slot, register, literal in ((0, 4, 0), (2, 6, 1), (5, 4, 2), (10, 1, 3)):
        instructions[slot] = 0xe59f0000 | (register << 12) | ((len(instructions) + literal - slot - 2) * 4)
    return struct.pack(f'<{len(instructions) + len(literals)}I', *instructions, *literals) + SI_LINK_MESSAGE


def build_si_link_check(stock_si: Path, candidate_bytes: bytes) -> bytearray:
    stock = verify_stock_si(stock_si)['e']
    headers = read_segments(candidate_bytes)
    if len(headers) != 8 or headers[0] != read_segments(stock.data)[0] or headers[2:6] != read_segments(stock.data)[2:]:
        raise ValueError('SI candidate segments do not match P0916')
    code, state = headers[-2:]
    if (code.address, code.flags, state.address, state.flags) != (SI_TABLE_VA, 5, SI_STATE_VA, 6):
        raise ValueError('SI candidate has unexpected appended segments')
    if code.file_size < PAGE + 4 or state.memory_size < state.file_size + 4:
        raise ValueError('SI candidate is missing file-backed code or zero-filled state')
    if candidate_bytes[24:28] != stock.data[24:28]:
        raise ValueError('SI candidate already has an altered entry point')

    code_word = struct.unpack_from('<I', candidate_bytes, code.offset + PAGE)[0]
    bss_addr = (state.address + state.file_size + 3) & ~3
    if bss_addr + 4 > state.address + state.memory_size:
        raise ValueError('SI candidate has insufficient aligned zero-filled state room')
    diag = _si_link_code(code_word, bss_addr)
    diag_off = code.offset + SI_LINK_ENTRY - code.address
    if any(candidate_bytes[diag_off:diag_off + len(diag)]):
        raise ValueError('SI header page has no unused space for diagnostic entry')

    result = bytearray(candidate_bytes)
    result[diag_off:diag_off + len(diag)] = diag
    struct.pack_into('<I', result, 24, SI_LINK_ENTRY)
    struct.pack_into('<I', result, stock.entry - 0x100000, branch(stock.entry, SI_LINK_ENTRY))
    neutralized = {12: SI_LINK_ENTRY + 19 * 4, 13: SI_LINK_ENTRY + 19 * 4, 27: 0, 28: 0}
    dynamic = stock.sections['.dynamic']
    changes = set()
    for offset in range(dynamic[4], dynamic[4] + dynamic[5], 8):
        tag, _ = struct.unpack_from('<iI', candidate_bytes, offset)
        if tag in (32, 33):
            raise ValueError('unexpected pre-initializer table in SI')
        if tag in neutralized:
            struct.pack_into('<I', result, offset + 4, neutralized[tag])
            changes.add(tag)
        if tag == 0:
            break
    if changes != neutralized.keys() or read_segments(result) != headers:
        raise ValueError('SI diagnostic initialization or program headers differ')
    return result


def build_si_bundle(stock_si: Path, zig: str) -> tuple[bytes, bytes]:
    with tempfile.TemporaryDirectory() as td:
        payload = compile_si_payload(zig, Path(td).resolve() / 'si_probe.elf')
        candidate = bytes(build_si_candidate(stock_si, payload))
        link_check = bytes(build_si_link_check(stock_si, candidate))
    return candidate, link_check


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock_si', type=Path, help='stock P0916 smartphone_integrator from local backup')
    parser.add_argument('--zig', default=ZIG_DEFAULT, help='Zig 0.14.1 compiler executable')
    parser.add_argument('--out', required=True, type=Path, help='output path for SI_TRIAL.EXE')
    parser.add_argument('--link-out', type=Path, help='optional output path for SI_LINK.EXE')
    args = parser.parse_args()
    candidate, link_check = build_si_bundle(args.stock_si, args.zig)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(candidate)
    if args.link_out:
        args.link_out.parent.mkdir(parents=True, exist_ok=True)
        args.link_out.write_bytes(link_check)
    print(f'Built P0916 SI trial ({len(candidate)} B) and link check ({len(link_check)} B).')


if __name__ == '__main__':
    main()
