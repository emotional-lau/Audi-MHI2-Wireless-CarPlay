"""ARM32 Unicorn regression tests for No-SIM & PF-redirected connectionmanager patches."""

import argparse
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_SP,
)

from build_btstack_probe import PAGE, align, read_segments
from build_cm_nosim_candidate import EXPECTED_CM_SIZE, build_cm_nosim, verify as verify_stock_cm
from wcp_profiles import ALL_PROFILES, resolve_profile


SENTINEL_REGS = (
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
)


def verify_binary_diff(stock_bytes: bytes, candidate_bytes: bytes, *, profile: str = 'p0916'):
    """Ensure candidate keeps exact ELF layout and only edits the 2 instructions + 4 PF path strings (19 bytes)."""
    cm = resolve_profile(profile).cm
    if len(stock_bytes) != cm.size or len(candidate_bytes) != cm.size:
        raise AssertionError('connectionmanager size mismatch')
    if read_segments(stock_bytes) != read_segments(candidate_bytes):
        raise AssertionError('connectionmanager program headers changed')
    if stock_bytes[24:28] != candidate_bytes[24:28]:
        raise AssertionError('connectionmanager ELF entry point changed')
    changed = [i for i, (a, b) in enumerate(zip(stock_bytes, candidate_bytes)) if a != b]
    expected = list(cm.expected_changed_offsets)
    assert len(changed) == 19, f'expected 19 changed bytes, got {len(changed)}'
    assert changed == expected, f'unexpected changed offsets: {[hex(x) for x in changed]}'
    for va, (_orig, patched) in cm.patches.items():
        assert struct.unpack_from('<I', candidate_bytes, va - 0x100000)[0] == patched
    assert stock_bytes.count(b'/etc/pf.') == 4
    assert candidate_bytes.count(b'/etc/pf.') == 0
    assert candidate_bytes.count(b'-f/tmp/pf.') == 4
    for off, orig_bytes, new_bytes in cm.pf_path_patches:
        assert stock_bytes[off - 2:off + len(orig_bytes)] == b'-f' + orig_bytes
        assert candidate_bytes[off - 2:off + len(new_bytes)] == b'-f' + new_bytes


def setup_cm_emu(cm_bytes: bytes):
    """Map connectionmanager RX segment plus scratch stack and data pages."""
    emu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    segments = read_segments(cm_bytes)
    rx = segments[2]
    start = rx.address & -PAGE
    end = align(rx.address + rx.memory_size)
    emu.mem_map(start, end - start, UC_PROT_READ | UC_PROT_EXEC)
    emu.mem_write(rx.address, cm_bytes[rx.offset:rx.offset + rx.file_size])

    stack_base = 0x71000000
    data_base = 0x72000000
    stub_base = 0x73000000
    emu.mem_map(stack_base, PAGE, UC_PROT_READ | UC_PROT_WRITE)
    emu.mem_map(data_base, PAGE, UC_PROT_READ | UC_PROT_WRITE)
    emu.mem_map(stub_base, PAGE, UC_PROT_READ | UC_PROT_EXEC)
    emu.reg_write(UC_ARM_REG_SP, stack_base + 0x800)
    return emu, stack_base + 0x800, data_base, stub_base


def run_path1_updatenodelist(cm_bytes: bytes, *, is_patched: bool, profile: str = 'p0916'):
    """Simulate DSIWLAN::updateNodeList virtual call site (nodelist_va - 0x14 .. nodelist_va + 8)."""
    cm = resolve_profile(profile).cm
    nodelist_va = next(va for va in cm.patches if va != cm.count_func)
    start_va = nodelist_va - 0x14
    end_va = nodelist_va + 8
    emu, sp, data_base, stub_base = setup_cm_emu(cm_bytes)
    obj_ptr = data_base + 0x100
    vtable_ptr = data_base + 0x200
    nodelist_ptr = data_base + 0x300
    vfunc_stub = stub_base + 0x00

    emu.mem_write(obj_ptr, struct.pack('<I', vtable_ptr))
    emu.mem_write(vtable_ptr + 0x3c, struct.pack('<I', vfunc_stub))
    emu.mem_write(sp + 0x24, struct.pack('<I', obj_ptr))
    emu.mem_write(sp + 0x34, struct.pack('<I', nodelist_ptr))

    sentinels = {reg: 0x55000000 + idx for idx, reg in enumerate(SENTINEL_REGS)}
    for reg, val in sentinels.items():
        emu.reg_write(reg, val)

    vfunc_calls = []

    def hook(arm, address, size, user_data):
        if address == vfunc_stub:
            vfunc_calls.append((
                arm.reg_read(UC_ARM_REG_R0),
                arm.reg_read(UC_ARM_REG_R1),
                arm.reg_read(UC_ARM_REG_R2),
            ))
            arm.reg_write(UC_ARM_REG_PC, arm.reg_read(UC_ARM_REG_LR))

    emu.hook_add(UC_HOOK_CODE, hook)
    emu.emu_start(start_va, end_va, count=64)

    assert emu.reg_read(UC_ARM_REG_PC) == end_va
    assert emu.reg_read(UC_ARM_REG_R0) == nodelist_ptr
    assert emu.reg_read(UC_ARM_REG_SP) == sp
    for reg, val in sentinels.items():
        assert emu.reg_read(reg) == val, f'callee-saved register clobbered: {reg}'

    if is_patched:
        assert vfunc_calls == [], f'expected 0 DSIWLAN::updateNodeList calls, got {vfunc_calls}'
    else:
        assert vfunc_calls == [(obj_ptr, nodelist_ptr, 1)], f'unexpected stock call args: {vfunc_calls}'


def run_path2_wlanservice_count(cm_bytes: bytes, *, is_patched: bool, profile: str = 'p0916'):
    """Simulate WlanService client count push caller -> count_func."""
    cm = resolve_profile(profile).cm
    caller_va = cm.count_caller
    func_va = cm.count_func
    start_va = caller_va - 4
    end_va = caller_va + 8
    emu, sp, data_base, _ = setup_cm_emu(cm_bytes)
    r6_obj = data_base + 0x100
    svc_ptr = data_base + 0x200

    emu.mem_write(r6_obj + 0x15c, struct.pack('<I', svc_ptr))
    # For stock: leave [svc_ptr + 0xcc] = 0 so it hits early exit cleanly,
    # while for patched CM_TRIAL.EXE leave svc_ptr unaccessed.
    emu.mem_write(svc_ptr + 0xcc, struct.pack('<I', 0))

    sentinels = {reg: (r6_obj if reg == UC_ARM_REG_R6 else 0x66000000 + idx)
                 for idx, reg in enumerate(SENTINEL_REGS)}
    for reg, val in sentinels.items():
        emu.reg_write(reg, val)

    visited = []

    def hook(arm, address, size, user_data):
        visited.append(address)

    emu.hook_add(UC_HOOK_CODE, hook)
    emu.emu_start(start_va, end_va, count=64)

    assert emu.reg_read(UC_ARM_REG_PC) == end_va
    assert emu.reg_read(UC_ARM_REG_R0) == r6_obj
    assert emu.reg_read(UC_ARM_REG_SP) == sp
    for reg, val in sentinels.items():
        assert emu.reg_read(reg) == val, f'callee-saved register clobbered: {reg}'

    if is_patched:
        assert visited == [start_va, caller_va, func_va, caller_va + 4], (
            f'expected immediate bx lr return, got {[hex(a) for a in visited]}'
        )
    else:
        assert (func_va + 4) in visited and (func_va + 12) in visited, (
            f'expected stock helper body execution, got {[hex(a) for a in visited]}'
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock_cm', type=Path, help='stock connectionmanager binary')
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--candidate', type=Path, help='connectionmanager candidate path (optional; built in-memory if omitted)')
    args = parser.parse_args()

    stock_bytes = verify_stock_cm(args.stock_cm, profile=args.profile)
    candidate_bytes = (
        args.candidate.read_bytes() if args.candidate else build_cm_nosim(args.stock_cm, profile=args.profile)
    )

    verify_binary_diff(stock_bytes, candidate_bytes, profile=args.profile)
    run_path1_updatenodelist(stock_bytes, is_patched=False, profile=args.profile)
    run_path1_updatenodelist(candidate_bytes, is_patched=True, profile=args.profile)
    run_path2_wlanservice_count(stock_bytes, is_patched=False, profile=args.profile)
    run_path2_wlanservice_count(candidate_bytes, is_patched=True, profile=args.profile)

    print(f'{args.profile} connectionmanager No-SIM + PF-redirect ARM32 Unicorn tests passed (path1 + path2 + 19-byte diff).')


if __name__ == '__main__':
    main()
