"""ARM32 Unicorn (SCTLR.A=1 strict alignment) tests for P0916 smartphone_integrator graft."""

import argparse
import os
from pathlib import Path
import struct
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_btstack_probe import PAGE, align, read_segments
from build_si_wireless_candidate import (
    SI_CLEANUP_SITE,
    SI_CONNECT_SAME_SITE,
    SI_CONNECT_SITE,
    SI_DISCONNECT_SITE,
    SI_INSERT_PRESENT_SITE,
    SI_MAIN_SITE,
    SI_PORT_SITE,
    SI_PREPARE_SITE,
    SI_PROC_START_SITE,
    SI_REMOVE_PRESENT_SITE,
    SI_RESTART_HAS_FLAG_SITE,
    build_si_candidate,
    build_si_link_check,
    compile_si_payload,
)
from build_wcp_hook_so import ZIG_DEFAULT
from p0916_arm_calls import Exec

SI_LOG_PATH = '/ramdisk/p0916-btstack-trial/si_wcp.log'
SI_TRIGGER_PATH = '/ramdisk/p0916-btstack-trial/si_wcp.trigger'
SI_PEER_NAME_PATH = '/ramdisk/p0916-btstack-trial/auth_peer_name.txt'
SI_WIRED_ACTIVE_PATH = '/ramdisk/p0916-btstack-trial/wired_carplay.active'

SCRATCH_BASE = 0x70000000
STACK_TOP = SCRATCH_BASE + 0x0f000
HEAP_BASE = SCRATCH_BASE + 0x10000
INST_BASE = SCRATCH_BASE + 0x20000
DSI_IMPL = SCRATCH_BASE + 0x30000
STOP_ADDR = SCRATCH_BASE + 0x40000
MOCK_PTHREAD_CREATE = SCRATCH_BASE + 0x40100
MOCK_PTHREAD_DETACH = SCRATCH_BASE + 0x40200
MOCK_LIBC_HANDLE = SCRATCH_BASE + 0x40500


def maybe_add_emulator_path() -> None:
    env = os.environ.get('P0916_EMU')
    if env:
        emu_dir = Path(env)
        if emu_dir.is_dir() and str(emu_dir) not in sys.path:
            sys.path.insert(0, str(emu_dir))


def run_link_check(link_exe: bytes):
    from unicorn import (
        Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
        UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE,
    )
    from unicorn.arm_const import (
        UC_ARM_REG_CP_REG, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_SP,
    )

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    sctlr = uc.reg_read(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0))
    uc.reg_write(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, sctlr | 2))
    segs = [seg for seg in read_segments(link_exe) if seg.kind == 1]
    assert segs[-1].file_size % 4 == 0, f'Unaligned SI state file_size {segs[-1].file_size:#x}'
    for seg in segs:
        start = seg.address & -PAGE
        size = align(seg.address + seg.memory_size) - start
        uc.mem_map(start, size)
        uc.mem_write(seg.address, link_exe[seg.offset:seg.offset + seg.file_size])
        acc = (
            (UC_PROT_READ if seg.flags & 4 else 0)
            | (UC_PROT_WRITE if seg.flags & 2 else 0)
            | (UC_PROT_EXEC if seg.flags & 1 else 0)
        )
        uc.mem_protect(start, size, acc)
    uc.mem_map(SCRATCH_BASE, 0x10000)

    stdout = bytearray()
    exit_codes = []

    def check_align(_arm, _access, addr, size, _val, _ud):
        if addr % min(size, 4):
            raise AssertionError(f'SI_LINK.EXE unaligned {size}B access at {addr:#x}')

    def on_code(arm, addr, _sz, _ud):
        if addr == 0x114c04:  # write PLT
            fd = arm.reg_read(UC_ARM_REG_R0)
            buf = arm.reg_read(UC_ARM_REG_R1)
            cnt = arm.reg_read(UC_ARM_REG_R2)
            assert fd == 1
            stdout.extend(arm.mem_read(buf, cnt))
            arm.reg_write(UC_ARM_REG_R0, cnt)
            arm.reg_write(UC_ARM_REG_PC, arm.reg_read(UC_ARM_REG_LR))
        elif addr == 0x114f7c:  # exit PLT
            exit_codes.append(arm.reg_read(UC_ARM_REG_R0))
            arm.emu_stop()

    uc.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, check_align)
    uc.hook_add(UC_HOOK_CODE, on_code)
    entry = struct.unpack_from('<I', link_exe, 24)[0]
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
    uc.emu_start(entry, STOP_ADDR, timeout=1_000_000)
    assert exit_codes == [39], f'SI_LINK.EXE exit={exit_codes}'
    assert bytes(stdout) == b'P0916_SI_LINK_OK\n', bytes(stdout)


class SIFixture:
    def __init__(self, candidate: bytes, symbols: dict[str, int]):
        from unicorn import (
            Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
            UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE,
        )
        from unicorn.arm_const import (
            UC_ARM_REG_CP_REG, UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC,
            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
            UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R10, UC_ARM_REG_R12, UC_ARM_REG_SP,
        )
        self.R = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                  UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R12)
        self.REG_R7 = UC_ARM_REG_R7
        self.REG_R10 = UC_ARM_REG_R10
        self.REG_LR = UC_ARM_REG_LR
        self.REG_PC = UC_ARM_REG_PC
        self.REG_SP = UC_ARM_REG_SP
        self.REG_CPSR = UC_ARM_REG_CPSR
        self.symbols = symbols
        self.arm = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        sctlr = self.arm.reg_read(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0))
        self.arm.reg_write(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, sctlr | 2))

        for seg in read_segments(candidate):
            if seg.kind != 1:
                continue
            start = seg.address & -PAGE
            size = align(seg.address + seg.memory_size) - start
            self.arm.mem_map(start, size)
            self.arm.mem_write(seg.address, candidate[seg.offset:seg.offset + seg.file_size])
            acc = (
                (UC_PROT_READ if seg.flags & 4 else 0)
                | (UC_PROT_WRITE if seg.flags & 2 else 0)
                | (UC_PROT_EXEC if seg.flags & 1 else 0)
            )
            self.arm.mem_protect(start, size, acc)
        self.arm.mem_map(SCRATCH_BASE, 0x50000)

        self.heap_ptr = HEAP_BASE
        self.allocs: dict[int, int] = {}
        self.freed: set[int] = set()
        self.files: dict[str, bytearray] = {}
        self.fds: dict[int, str] = {}
        self.fd_offsets: dict[int, int] = {}
        self.next_fd = 10
        self.allow_open = True
        self.enqueue_rc = 1
        self.servmngt_rc = 0x55
        self.proc_start_rc = 42
        self.has_flag_rc = 0
        self.on_usleep = None
        self.events: list[tuple] = []
        self.ustr_live: set[int] = set()
        self.ustr_values: dict[int, str] = {}
        self.inserted_names: list[str] = []
        self.present_devices: list[tuple[int, int]] = []
        self.hit_targets: list[int] = []
        self.stop_addrs: set[int] = {STOP_ADDR}

        self.arm.hook_add(UC_HOOK_CODE, self._on_code)
        self.arm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self._check_align)

    def _check_align(self, arm, _acc, address, size, _val, _ud):
        if address % min(size, 4):
            pc = arm.reg_read(self.REG_PC)
            raise AssertionError(f'{size}-byte unaligned access to {address:#x} at {pc:#x}')

    def _sync_present_table(self, dp: int):
        table_va = SCRATCH_BASE + 0x48000
        entries_va = SCRATCH_BASE + 0x49000
        for idx, (dev_id, conn_method) in enumerate(self.present_devices):
            ent_va = entries_va + idx * 0xc0
            self.arm.mem_write(ent_va, b'\x00' * 0xc0)
            self.arm.mem_write(ent_va + 0x00, struct.pack('<i', dev_id))
            self.arm.mem_write(ent_va + 0x1c, struct.pack('<I', conn_method))
            self.arm.mem_write(table_va + idx * 4, struct.pack('<I', ent_va))
        self.arm.mem_write(dp + 0x1d0, struct.pack('<i', len(self.present_devices)))
        self.arm.mem_write(dp + 0x1d8, struct.pack('<I', table_va if self.present_devices else 0))

    def _ret(self, val=0):
        self.arm.reg_write(self.R[0], val & 0xffffffff)
        self.arm.reg_write(self.REG_PC, self.arm.reg_read(self.REG_LR))

    def _cstr(self, addr: int) -> str:
        out = bytearray()
        while len(out) < 256:
            b = bytes(self.arm.mem_read(addr + len(out), 1))
            if b == b'\x00':
                break
            out.extend(b)
        return out.decode('utf-8', errors='replace')

    def _on_code(self, arm, addr, _sz, _ud):
        if addr in self.stop_addrs:
            self.hit_targets.append(addr)
            arm.emu_stop()
            return
        r0, r1, r2, r3 = (arm.reg_read(self.R[i]) for i in range(4))

        if addr == 0x115024:  # open64
            path = self._cstr(r0)
            if not self.allow_open:
                self._ret(-1)
                return
            fd = self.next_fd
            self.next_fd += 1
            if (r1 & 0x0100) and path not in self.files:  # QNX_O_CREAT
                self.files[path] = bytearray()
            if path not in self.files:
                self._ret(-1)
                return
            self.fds[fd] = path
            self.fd_offsets[fd] = 0
            self._ret(fd)
        elif addr == 0x114a30:  # read
            path = self.fds[r0]
            off = self.fd_offsets.get(r0, 0)
            data = bytes(self.files[path][off:off + r2])
            if data:
                arm.mem_write(r1, data)
                self.fd_offsets[r0] = off + len(data)
            self._ret(len(data))
        elif addr == 0x114c04:  # write
            path = self.fds[r0]
            data = bytes(arm.mem_read(r1, r2))
            self.files[path].extend(data)
            self._ret(len(data))
        elif addr == 0x114c88:  # close
            self.fds.pop(r0, None)
            self.fd_offsets.pop(r0, None)
            self._ret(0)
        elif addr == 0x114dfc:  # unlink
            path = self._cstr(r0)
            self._ret(0 if self.files.pop(path, None) is not None else -1)
        elif addr == 0x1146d0:  # usleep
            if self.on_usleep is not None:
                self.on_usleep(self, r0)
            self._ret(0)
        elif addr == 0x114b98:  # _ZN8servmngt4initEiPPKc
            self.events.append(('servmngt_init', r0, r1))
            self._ret(self.servmngt_rc)
        elif addr == 0x114604:  # _ZN4osal10ProcessTNG5startEv
            self.events.append(('proc_start', r0))
            self._ret(self.proc_start_rc)
        elif addr == 0x1148a4:  # malloc
            ptr = self.heap_ptr
            self.heap_ptr += (r0 + 15) & ~15
            self.allocs[ptr] = r0
            self.events.append(('malloc', ptr, r0))
            self._ret(ptr)
        elif addr == 0x115090:  # free
            assert r0 in self.allocs and r0 not in self.freed, f'invalid free {r0:#x}'
            self.freed.add(r0)
            self.events.append(('free', r0))
            self._ret(0)
        elif addr == 0x114e2c:  # memset
            arm.mem_write(r0, bytes([r1 & 0xff]) * r2)
            self._ret(r0)
        elif addr == 0x1146dc:  # memcpy
            arm.mem_write(r0, bytes(arm.mem_read(r1, r2)))
            self._ret(r0)
        elif addr == 0x115138:  # dlopen
            path = self._cstr(r0) if r0 else None
            self.events.append(('dlopen', path, r1))
            if path in ('libc.so.3', '/proc/boot/libc.so.3') and (r1 & 0x0001):
                self._ret(MOCK_LIBC_HANDLE)
            else:
                self._ret(0)
        elif addr == 0x11491c:  # dlsym
            sym = self._cstr(r1)
            self.events.append(('dlsym', r0, sym))
            # Mirror QNX 6.5 real-car failure for RTLD_DEFAULT from appended segment 0x1d1000
            if r0 == 0xfffffffe:
                self._ret(0)
            elif r0 == MOCK_LIBC_HANDLE and sym == 'pthread_create':
                self._ret(MOCK_PTHREAD_CREATE)
            elif r0 == MOCK_LIBC_HANDLE and sym == 'pthread_detach':
                self._ret(MOCK_PTHREAD_DETACH)
            else:
                self._ret(0)
        elif addr == MOCK_PTHREAD_CREATE:
            tid = 777
            arm.mem_write(r0, struct.pack('<I', tid))
            self.events.append(('pthread_create', r2, tid))
            self._ret(0)
        elif addr == MOCK_PTHREAD_DETACH:
            self.events.append(('pthread_detach', r0))
            self._ret(0)
        elif addr == 0x13f974:  # stock getpid helper called by main hook
            self.events.append(('stock_getpid_helper', r0, r1))
            arm.reg_write(self.R[1], 0x22222222)
            arm.reg_write(self.R[2], 0x33333333)
            self._ret(4242)
        elif addr == 0x11503c:  # UnicodeString8 ctor
            s = self._cstr(r1)
            enc = r2
            sp_max = struct.unpack_from('<I', arm.mem_read(arm.reg_read(self.REG_SP), 8), 0)[0]
            assert enc == 3 and r3 == 0 and sp_max == 0
            self.ustr_live.add(r0)
            self.ustr_values[r0] = s
            arm.mem_write(r0, s.encode('utf-8')[:36].ljust(0x28, b'\x00'))
            self.events.append(('ustr_ctor', r0, s))
            self._ret(r0)
        elif addr == 0x114790:  # UnicodeString8 dtor
            assert r0 in self.ustr_live, f'dtor without ctor {r0:#x}'
            self.ustr_live.remove(r0)
            self.ustr_values.pop(r0, None)
            self.events.append(('ustr_dtor', r0))
            self._ret(r0)
        elif addr == 0x14178c:  # ActiveObject job enqueue
            vptr, _, lid, _, _, _, _, action = struct.unpack_from('<8I', arm.mem_read(r0, 32), 0)
            self.events.append(('ao_enqueue', r0, vptr, lid, action, r1))
            self._ret(self.enqueue_rc)
        elif addr == 0x16f828:  # insertPresentDevice(dataProxy, deviceID, &CDeviceInfo)
            raw = bytes(arm.mem_read(r2, 0x9c))
            usb_id, vid, pid = struct.unpack_from('<QHH', raw, 0)
            conn_type, conn_method = struct.unpack_from('<II', raw, 0x10)
            if r1 == 0x5700:
                s_disp = self.ustr_values[r2 + 0x18]
                s_addr = self.ustr_values[r2 + 0x40]
                s_ser = self.ustr_values[r2 + 0x68]
                port_idx, dev_state, flag = struct.unpack_from('<iiB', raw, 0x90)
                assert usb_id == 0x5700 and (vid, pid) == (0x05ac, 0x12a8)
                assert (conn_type, conn_method, port_idx, dev_state, flag) == (1, 2, 0xff, 0, 0)
                assert (s_addr, s_ser) == ('WCP:00:00:00:00:57:00', 'P0916WCP0001')
                assert len(s_disp) > 0
                self.inserted_names.append(s_disp)
                self.events.append(('insert_present', r0, r1, usb_id))
            else:
                if all(d != r1 for d, _ in self.present_devices):
                    self.present_devices.append((r1, conn_method))
                    self._sync_present_table(r0)
                self.events.append(('insert_present_real', r0, r1, conn_method))
            self._ret(0)
        elif addr == 0x184240:  # updateDiscoveredDevices
            self.events.append(('update_discovered', r0, r1, r2))
            self._ret(0)
        elif addr == 0x166a00:  # controller->connect(id, app)
            self.events.append(('connect', r0, r1, r2))
            self._ret(0)
        elif addr == 0x16a15c:  # removePresentDevice resume after p0916_si_remove_present_hook
            expected_cnt = struct.unpack_from('<i', arm.mem_read(r0 + 0x1d0, 4), 0)[0]
            assert r2 == expected_cnt, f'r2={r2} != dp[0x1d0]={expected_cnt}'
            if r1 != 0x5700:
                new_list = [(d, m) for d, m in self.present_devices if d != r1]
                if len(new_list) != len(self.present_devices):
                    self.present_devices = new_list
                    self._sync_present_table(r0)
            self.events.append(('remove_present', r0, r1))
            self._ret(0)
        elif addr == 0x1656c0:  # onEvent_deviceRemoved
            self.events.append(('on_device_removed', r0, r1, r2))
            self._ret(0)
        elif addr == 0x165078:  # disconnectDevice(controller, device_id)
            self.events.append(('disconnect_stock', r0, r1))
            self._ret(0)
        elif addr == 0x169018:  # hasDeviceFlag(dataProxy, device_id, flag)
            self.events.append(('has_device_flag', r0, r1, r2))
            self._ret(self.has_flag_rc)

    def call(self, addr: int, r0=0, r1=0, r2=0, r3=0, *, stop_at=None, extra_regs=None):
        self.hit_targets.clear()
        self.stop_addrs = {STOP_ADDR}
        if stop_at:
            self.stop_addrs.update(stop_at)
        self.arm.reg_write(self.REG_CPSR, 0x10)
        self.arm.reg_write(self.REG_SP, STACK_TOP)
        self.arm.reg_write(self.REG_LR, STOP_ADDR)
        self.arm.reg_write(self.R[0], r0)
        self.arm.reg_write(self.R[1], r1)
        self.arm.reg_write(self.R[2], r2)
        self.arm.reg_write(self.R[3], r3)
        if extra_regs:
            for reg, val in extra_regs.items():
                self.arm.reg_write(reg, val)
        self.arm.emu_start(addr, STOP_ADDR, timeout=2_000_000)
        return self.arm.reg_read(self.R[0])


def verify_all(stock_si: Path, zig: str):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        td_path = Path(td)
        payload = compile_si_payload(zig, td_path / 'si_probe.elf')
        ex = Exec(payload)
        syms = {
            name: val for name, val, _sz, _inf, sec in ex.symbol_table(ex.sections['.symtab']) if sec
        }
        candidate = bytes(build_si_candidate(stock_si, payload))
        link_exe = bytes(build_si_link_check(stock_si, candidate))

    run_link_check(link_exe)

    fix = SIFixture(candidate, syms)
    dp = INST_BASE + 0x108

    # 1. Main hook (0x163528, strictly after CU putenv): without trial directory -> no SI log, no dlsym,
    #    passes exact (argc, argv) to servmngt::init and preserves its return code
    fix.allow_open = False
    fix.servmngt_rc = 0x55
    rc_main_no = fix.call(SI_MAIN_SITE, r0=11, r1=22, stop_at={0x16352c})
    assert fix.hit_targets == [0x16352c]
    assert rc_main_no == 0x55
    assert ('servmngt_init', 11, 22) in fix.events
    assert SI_LOG_PATH not in fix.files
    assert not any(ev[0] == 'dlsym' for ev in fix.events)

    # With trial directory -> writes P0916_SI_STARTED, resolves libc via dlopen
    # (even when dlsym(RTLD_DEFAULT)==0), spawns watcher thread, writes P0916_SI_THREAD_OK, calls servmngt::init
    fix.events.clear()
    fix.allow_open = True
    fix.servmngt_rc = 0x66
    rc_main_ok = fix.call(SI_MAIN_SITE, r0=33, r1=44, stop_at={0x16352c})
    assert fix.hit_targets == [0x16352c]
    assert rc_main_ok == 0x66
    assert ('servmngt_init', 33, 44) in fix.events
    assert b'P0916_SI_STARTED\n' in fix.files[SI_LOG_PATH]
    assert b'P0916_SI_THREAD_OK\n' in fix.files[SI_LOG_PATH]
    assert ('dlopen', 'libc.so.3', 0x0005) in fix.events
    assert ('dlsym', MOCK_LIBC_HANDLE, 'pthread_create') in fix.events
    assert ('dlsym', MOCK_LIBC_HANDLE, 'pthread_detach') in fix.events
    assert ('pthread_detach', 777) in fix.events

    # 2. Port check hook (0x169a20): wired USB id=14 -> falls through stock path (returns 0 since present count=0)
    fix.arm.mem_write(dp + 0x1d0, struct.pack('<I', 0))
    rc_wired = fix.call(SI_PORT_SITE, r0=dp, r1=0, r2=14)
    assert rc_wired == 0
    assert b'P0916_SI_BYPASS_PORT\n' not in fix.files[SI_LOG_PATH]

    # Wireless id=0x5700 -> bypassed, returns 1 and logs P0916_SI_BYPASS_PORT
    rc_wcp = fix.call(SI_PORT_SITE, r0=dp, r1=0, r2=0x5700)
    assert rc_wcp == 1
    assert b'P0916_SI_BYPASS_PORT\n' in fix.files[SI_LOG_PATH]

    # 3. Prepare hook (0x18076c): wired id=14 -> stock 0x180960; wireless id=0x5700 -> fast 0x18080c
    fix.arm.mem_write(dp + 0x498, struct.pack('<I', 14))
    fix.call(SI_PREPARE_SITE, extra_regs={fix.R[6]: dp}, stop_at={0x180960, 0x18080c})
    assert fix.hit_targets == [0x180960]
    assert b'P0916_SI_BYPASS_PREPARE\n' not in fix.files[SI_LOG_PATH]

    fix.arm.mem_write(dp + 0x498, struct.pack('<I', 0x5700))
    fix.call(SI_PREPARE_SITE, r0=0x1111, r1=0x2222, r2=0x3333, r3=0x4444,
             extra_regs={fix.R[6]: dp}, stop_at={0x180960, 0x18080c})
    assert fix.hit_targets == [0x18080c]
    assert (fix.arm.reg_read(fix.R[0]), fix.arm.reg_read(fix.R[1]),
            fix.arm.reg_read(fix.R[2]), fix.arm.reg_read(fix.R[3])) == (0x1111, 0x2222, 0x3333, 0x4444)
    assert b'P0916_SI_BYPASS_PREPARE\n' in fix.files[SI_LOG_PATH]

    # 4. Cleanup hook (0x1802e0): wired id=14 -> stock 0x180304; wireless id=0x5700 -> fast 0x1803d8
    fix.files[SI_TRIGGER_PATH] = bytearray(b'1')
    fix.arm.mem_write(dp + 0x498, struct.pack('<I', 14))
    fix.call(SI_CLEANUP_SITE, extra_regs={fix.R[6]: dp, fix.REG_R10: 1}, stop_at={0x180304, 0x1803d8})
    assert fix.hit_targets == [0x180304]
    assert b'P0916_SI_BYPASS_CLEANUP\n' not in fix.files[SI_LOG_PATH]
    assert SI_TRIGGER_PATH in fix.files

    fix.arm.mem_write(dp + 0x498, struct.pack('<I', 0x5700))
    fix.call(SI_CLEANUP_SITE, r0=0xaaaa, r1=0xbbbb, r2=0xcccc, r3=0xdddd,
             extra_regs={fix.R[6]: dp, fix.REG_R10: 1}, stop_at={0x180304, 0x1803d8})
    assert fix.hit_targets == [0x1803d8]
    assert (fix.arm.reg_read(fix.R[0]), fix.arm.reg_read(fix.R[1]),
            fix.arm.reg_read(fix.R[2]), fix.arm.reg_read(fix.R[3])) == (0xaaaa, 0xbbbb, 0xcccc, 0xdddd)
    assert b'P0916_SI_BYPASS_CLEANUP\n' in fix.files[SI_LOG_PATH]
    assert SI_TRIGGER_PATH not in fix.files

    # 4b. Same-device same-app connect hook (0x1890d8):
    #     - Wired id=14 -> resumes stock at 0x1890dc (no user reconnect)
    #     - Non-CarPlay app r7=1 -> resumes stock at 0x1890dc
    #     - internalRestartOngoing dp[0x4e4]=1 -> resumes stock at 0x1890dc with r3=1
    #     - Wireless split-brain (r5=0x5700, r7=0, dp[0x4e4]=0, g_virt_inserted=1) ->
    #       logs P0916_SI_USER_RECONNECT once, jumps cleanly to 0x188f80
    g_virt_va = syms['g_virt_inserted']
    g_ureq_va = syms['g_user_reconnect_req']
    fix.files[SI_LOG_PATH].clear()
    fix.arm.mem_write(g_virt_va, struct.pack('<I', 1))
    fix.arm.mem_write(g_ureq_va, struct.pack('<I', 0))
    fix.arm.mem_write(dp + 0x4e4, b'\x00')

    fix.call(SI_CONNECT_SAME_SITE, extra_regs={fix.R[3]: dp, fix.R[5]: 14, fix.REG_R7: 0},
             stop_at={0x1890dc, 0x188f80})
    assert fix.hit_targets == [0x1890dc]
    assert struct.unpack_from('<I', fix.arm.mem_read(g_ureq_va, 4), 0)[0] == 0

    fix.call(SI_CONNECT_SAME_SITE, extra_regs={fix.R[3]: dp, fix.R[5]: 0x5700, fix.REG_R7: 1},
             stop_at={0x1890dc, 0x188f80})
    assert fix.hit_targets == [0x1890dc]
    assert struct.unpack_from('<I', fix.arm.mem_read(g_ureq_va, 4), 0)[0] == 0

    fix.arm.mem_write(dp + 0x4e4, b'\x01')
    fix.call(SI_CONNECT_SAME_SITE, extra_regs={fix.R[3]: dp, fix.R[5]: 0x5700, fix.REG_R7: 0},
             stop_at={0x1890dc, 0x188f80})
    assert fix.hit_targets == [0x1890dc]
    assert fix.arm.reg_read(fix.R[3]) == 1
    assert struct.unpack_from('<I', fix.arm.mem_read(g_ureq_va, 4), 0)[0] == 0

    fix.arm.mem_write(dp + 0x4e4, b'\x00')
    fix.call(SI_CONNECT_SAME_SITE, extra_regs={fix.R[3]: dp, fix.R[5]: 0x5700, fix.REG_R7: 0},
             stop_at={0x1890dc, 0x188f80})
    assert fix.hit_targets == [0x188f80]
    assert struct.unpack_from('<I', fix.arm.mem_read(g_ureq_va, 4), 0)[0] == 1
    assert fix.files[SI_LOG_PATH].decode('ascii').count('P0916_SI_USER_RECONNECT\n') == 1
    # Calling a second time while pending stays clean & does not duplicate log
    fix.call(SI_CONNECT_SAME_SITE, extra_regs={fix.R[3]: dp, fix.R[5]: 0x5700, fix.REG_R7: 0},
             stop_at={0x1890dc, 0x188f80})
    assert fix.hit_targets == [0x188f80]
    assert fix.files[SI_LOG_PATH].decode('ascii').count('P0916_SI_USER_RECONNECT\n') == 1
    fix.arm.mem_write(g_virt_va, struct.pack('<I', 0))
    fix.arm.mem_write(g_ureq_va, struct.pack('<I', 0))
    fix.files[SI_LOG_PATH].clear()

    # 5. ActiveObject job queue + CDeviceInfo + wired priority + removal
    fix.arm.mem_write(0x1c6820, struct.pack('<I', INST_BASE))
    fix.arm.mem_write(INST_BASE + 0x11c, b'\x01')
    fix.arm.mem_write(INST_BASE + 0xc44, struct.pack('<I', DSI_IMPL))
    fix.arm.mem_write(0x1c4c30 + 3 * 4, struct.pack('<I', 0xfeed0001))
    fix.arm.mem_write(0x1c5ff0 + 3 * 4, struct.pack('<I', 0xfeed0002))

    # 5a. Enqueue failure frees job and clears pending flag
    fix.events.clear()
    fix.enqueue_rc = 0
    assert fix.call(syms['p0916_si_enqueue_action'], r0=1) == 0
    assert len(fix.allocs) == len(fix.freed)

    # 5b. Wired active session (active_app=0, active_dev=14) must be skipped safely
    fix.arm.mem_write(dp + 0x488, struct.pack('<i', 0))
    fix.arm.mem_write(dp + 0x498, struct.pack('<i', 14))
    fix.events.clear()
    fix.enqueue_rc = 1
    assert fix.call(syms['p0916_si_enqueue_action'], r0=1) == 1
    job = next(ev[1] for ev in fix.events if ev[0] == 'ao_enqueue')
    vptr = struct.unpack_from('<I', fix.arm.mem_read(job, 4), 0)[0]
    d0_fn, exec_fn = struct.unpack_from('<II', fix.arm.mem_read(vptr + 4, 8), 0)
    assert fix.call(exec_fn, r0=job) == 0
    fix.call(d0_fn, r0=job)
    assert len(fix.allocs) == len(fix.freed)
    assert not any(ev[0] == 'insert_present' for ev in fix.events)
    assert b'P0916_SI_SKIP_WIRED_ACTIVE\n' in fix.files[SI_LOG_PATH]

    # 5c. Happy path (split insert/fallback): SI_JOB_INSERT(1) calls insertPresentDevice +
    #     3 UnicodeString8 ctors/dtors + updateDiscoveredDevices WITHOUT calling connect()
    fix.arm.mem_write(dp + 0x488, struct.pack('<i', -1))
    fix.arm.mem_write(dp + 0x498, struct.pack('<i', -1))
    fix.files[SI_LOG_PATH].clear()
    fix.events.clear()
    assert fix.call(syms['p0916_si_enqueue_action'], r0=1) == 1
    job = next(ev[1] for ev in fix.events if ev[0] == 'ao_enqueue')
    vptr = struct.unpack_from('<I', fix.arm.mem_read(job, 4), 0)[0]
    d0_fn, exec_fn = struct.unpack_from('<II', fix.arm.mem_read(vptr + 4, 8), 0)
    assert fix.call(exec_fn, r0=job) == 0
    fix.call(d0_fn, r0=job)
    assert not fix.ustr_live
    assert ('insert_present', dp, 0x5700, 0x5700) in fix.events
    assert ('update_discovered', DSI_IMPL, INST_BASE + 0x230, 1) in fix.events
    assert not any(ev[0] == 'connect' for ev in fix.events)
    assert fix.inserted_names[-1] == 'Wireless CarPlay'
    assert b'P0916_SI_VIRT_INSERTED\n' in fix.files[SI_LOG_PATH]
    assert b'P0916_SI_NAME_FALLBACK\n' in fix.files[SI_LOG_PATH]

    # 5c-2. SI_JOB_CONNECT_FALLBACK(3) calls connect when virtual device is inserted & inactive,
    #       skips connect when already active (0x5700) or wired session (14) is active
    fix.events.clear()
    assert fix.call(syms['p0916_si_enqueue_action'], r0=3) == 1
    job = next(ev[1] for ev in fix.events if ev[0] == 'ao_enqueue')
    vptr = struct.unpack_from('<I', fix.arm.mem_read(job, 4), 0)[0]
    d0_fn, exec_fn = struct.unpack_from('<II', fix.arm.mem_read(vptr + 4, 8), 0)
    assert fix.call(exec_fn, r0=job) == 0
    fix.call(d0_fn, r0=job)
    assert ('connect', INST_BASE, 0x5700, 0) in fix.events
    assert b'P0916_SI_CONNECT_FALLBACK\n' in fix.files[SI_LOG_PATH]

    fix.arm.mem_write(dp + 0x498, struct.pack('<i', 0x5700))
    fix.events.clear()
    assert fix.call(syms['p0916_si_enqueue_action'], r0=3) == 1
    job = next(ev[1] for ev in fix.events if ev[0] == 'ao_enqueue')
    vptr = struct.unpack_from('<I', fix.arm.mem_read(job, 4), 0)[0]
    d0_fn, exec_fn = struct.unpack_from('<II', fix.arm.mem_read(vptr + 4, 8), 0)
    assert fix.call(exec_fn, r0=job) == 0
    fix.call(d0_fn, r0=job)
    assert not any(ev[0] == 'connect' for ev in fix.events)

    # 5d. Clean removal path also clears stale wcp_server.ready
    server_ready = '/ramdisk/p0916-btstack-trial/wcp_server.ready'
    manual_disc = '/ramdisk/p0916-btstack-trial/wcp_manual_disc.flag'
    active_flag_pre = '/ramdisk/p0916-btstack-trial/wcp_airplay.active'
    bt_rel_pre = '/ramdisk/p0916-btstack-trial/wcp_bt_release.flag'
    fix.files[server_ready] = bytearray()
    fix.files[active_flag_pre] = bytearray()
    fix.files[bt_rel_pre] = bytearray()
    fix.events.clear()
    assert fix.call(syms['p0916_si_enqueue_action'], r0=2) == 1
    job = next(ev[1] for ev in fix.events if ev[0] == 'ao_enqueue')
    vptr = struct.unpack_from('<I', fix.arm.mem_read(job, 4), 0)[0]
    d0_fn, exec_fn = struct.unpack_from('<II', fix.arm.mem_read(vptr + 4, 8), 0)
    assert fix.call(exec_fn, r0=job) == 0
    fix.call(d0_fn, r0=job)
    assert ('remove_present', dp, 0x5700) in fix.events
    assert ('on_device_removed', INST_BASE, 0x5700, 0) in fix.events
    assert server_ready not in fix.files
    assert active_flag_pre not in fix.files
    assert bt_rel_pre not in fix.files
    assert b'P0916_SI_VIRT_REMOVED\n' in fix.files[SI_LOG_PATH]
    assert len(fix.allocs) == len(fix.freed)

    # 6. ProcessTNG::start() env injection hook (0x18c5e0)
    def make_str(s: str) -> tuple[int, int, int]:
        raw = s.encode('utf-8') + b'\x00'
        ptr = fix.call(0x1148a4, r0=len(raw))
        fix.arm.mem_write(ptr, raw)
        return (len(s), len(s), ptr)

    def build_proc(exe_str: str, envs: list[tuple[str, str]]) -> int:
        proc = SCRATCH_BASE + 0x38000
        fix.arm.mem_write(proc, b'\x00' * 0xa0)
        cap_e, len_e, ptr_e = make_str(exe_str)
        fix.arm.mem_write(proc + 0x10, struct.pack('<III', cap_e, len_e, ptr_e))
        cap_v = max(len(envs), 4)
        vec_ptr = fix.call(0x1148a4, r0=cap_v * 0x18)
        fix.arm.mem_write(vec_ptr, b'\x00' * (cap_v * 0x18))
        for i, (k, v) in enumerate(envs):
            kc, kl, kp = make_str(k)
            vc, vl, vp = make_str(v)
            fix.arm.mem_write(vec_ptr + i * 0x18, struct.pack('<IIIIII', kc, kl, kp, vc, vl, vp))
        fix.arm.mem_write(proc + 0x28, struct.pack('<III', len(envs), vec_ptr, cap_v))
        return proc

    def read_envs(proc: int) -> list[tuple[str, str]]:
        sz, data_ptr, _cap = struct.unpack_from('<III', fix.arm.mem_read(proc + 0x28, 12), 0)
        out = []
        for i in range(sz):
            kc, kl, kp, vc, vl, vp = struct.unpack_from('<IIIIII', fix.arm.mem_read(data_ptr + i * 0x18, 24), 0)
            k_bytes = bytes(fix.arm.mem_read(kp, kl + 1))
            v_bytes = bytes(fix.arm.mem_read(vp, vl + 1))
            assert k_bytes.endswith(b'\x00') and v_bytes.endswith(b'\x00')
            out.append((k_bytes[:-1].decode('utf-8'), v_bytes[:-1].decode('utf-8')))
        return out

    def destroy_proc(proc: int):
        _ec, _el, ep = struct.unpack_from('<III', fix.arm.mem_read(proc + 0x10, 12), 0)
        if ep:
            fix.call(0x115090, r0=ep)
        sz, data_ptr, _cap = struct.unpack_from('<III', fix.arm.mem_read(proc + 0x28, 12), 0)
        for i in range(sz):
            _kc, _kl, kp, _vc, _vl, vp = struct.unpack_from('<IIIIII', fix.arm.mem_read(data_ptr + i * 0x18, 24), 0)
            if kp:
                fix.call(0x115090, r0=kp)
            if vp:
                fix.call(0x115090, r0=vp)
        if data_ptr:
            fix.call(0x115090, r0=data_ptr)

    stock_envs = [
        ('LD_LIBRARY_PATH', '/mnt/app/root/lib-target:/eso/lib'),
        ('IPL_CONFIG_DIR_DIO_MANAGER', '/etc/eso/production'),
        ('LD_PRELOAD', '/mnt/app/eso/hmi/lib/libcarplay_hook.so'),
    ]

    # 6a. Wired USB (active_dev=14) -> dio_manager envs MUST remain 100% stock & flags untouched
    fix.files[server_ready] = bytearray()
    fix.files[manual_disc] = bytearray()
    fix.files[active_flag_pre] = bytearray()
    fix.files[bt_rel_pre] = bytearray()
    fix.arm.mem_write(dp + 0x498, struct.pack('<i', 14))
    proc_wired = build_proc('/mnt/app/eso/bin/apps/dio_manager', stock_envs)
    fix.events.clear()
    assert fix.call(SI_PROC_START_SITE, r0=proc_wired, stop_at={0x18c5e4}) == 42
    assert ('proc_start', proc_wired) in fix.events
    assert read_envs(proc_wired) == stock_envs
    assert server_ready in fix.files and manual_disc in fix.files
    assert active_flag_pre in fix.files and bt_rel_pre in fix.files
    assert b'P0916_SI_PROC_START_WIRED\n' in fix.files[SI_LOG_PATH]
    destroy_proc(proc_wired)
    assert len(fix.allocs) == len(fix.freed)

    # 6b. Non-dio process (gal) even with active_dev=0x5700 -> untouched, no PROC log
    fix.arm.mem_write(dp + 0x498, struct.pack('<i', 0x5700))
    gal_envs = [('IPL_CONFIG_DIR_GAL', '/etc/eso/production')]
    proc_gal = build_proc('/mnt/app/eso/bin/apps/gal', gal_envs)
    fix.files[SI_LOG_PATH].clear()
    fix.events.clear()
    assert fix.call(SI_PROC_START_SITE, r0=proc_gal, stop_at={0x18c5e4}) == 42
    assert ('proc_start', proc_gal) in fix.events
    assert read_envs(proc_gal) == gal_envs
    assert bytes(fix.files[SI_LOG_PATH]) == b''
    destroy_proc(proc_gal)
    assert len(fix.allocs) == len(fix.freed)

    # 6c. Wireless (active_dev=0x5700, dio_manager) -> replaces DIO config, prepends LD_PRELOAD, clears stale ready/active/bt_release flags while preserving manual_disc, appends all 8 WCP vars, zero leaks
    fix.files['/ramdisk/p0916-btstack-trial/wcp_dev_mac.txt'] = bytearray(b'aa:bb:cc:dd:ee:ff\n')
    fix.files[server_ready] = bytearray()
    fix.files[manual_disc] = bytearray()
    fix.files[active_flag_pre] = bytearray()
    fix.files[bt_rel_pre] = bytearray()
    proc_wcp = build_proc('/mnt/app/eso/bin/apps/dio_manager', stock_envs)
    fix.files[SI_LOG_PATH].clear()
    fix.events.clear()
    assert fix.call(SI_PROC_START_SITE, r0=proc_wcp, stop_at={0x18c5e4}) == 42
    assert server_ready not in fix.files and manual_disc in fix.files
    assert active_flag_pre not in fix.files and bt_rel_pre not in fix.files
    assert ('proc_start', proc_wcp) in fix.events
    got_envs = dict(read_envs(proc_wcp))
    assert got_envs == {
        'LD_LIBRARY_PATH': '/mnt/app/root/lib-target:/eso/lib',
        'IPL_CONFIG_DIR_DIO_MANAGER': '/ramdisk/p0916-btstack-trial/dio_cfg',
        'LD_PRELOAD': '/ramdisk/p0916-btstack-trial/libp0916_wcp_hook.so:/mnt/app/eso/hmi/lib/libcarplay_hook.so',
        'P0916_WCP_SI_MANAGED': '1',
        'P0916_WCP_IFACE': 'uap0',
        'P0916_WCP_DEV_MAC': 'aa:bb:cc:dd:ee:ff',
        'P0916_WCP_PEER_FILE': '/ramdisk/p0916-btstack-trial/auth_peer.bin',
        'P0916_WCP_STA_FILE': '/ramdisk/p0916-btstack-trial/sta.ready',
        'P0916_WCP_PAIR_DIR': '/ramdisk/p0916-btstack-trial/pair_store',
        'P0916_WCP_PAIRING_ID_FILE': '/ramdisk/p0916-btstack-trial/pairing_id.txt',
        'P0916_WCP_LOG': '/ramdisk/p0916-btstack-trial/wcp_receiver.log',
    }
    si_log = bytes(fix.files[SI_LOG_PATH])
    assert si_log == b'P0916_SI_PROC_WCP_ENV_OK\n', si_log
    assert b'aa:bb:cc:dd:ee:ff' not in si_log
    destroy_proc(proc_wcp)
    assert len(fix.allocs) == len(fix.freed)

    # 6d. Wireless without pre-existing LD_PRELOAD -> sets LD_PRELOAD to our hook only, idempotent, zero leaks
    no_preload_envs = [
        ('LD_LIBRARY_PATH', '/mnt/app/root/lib-target:/eso/lib'),
        ('IPL_CONFIG_DIR_DIO_MANAGER', '/etc/eso/production'),
    ]
    proc_wcp_np = build_proc('/mnt/app/eso/bin/apps/dio_manager', no_preload_envs)
    fix.files[SI_LOG_PATH].clear()
    fix.events.clear()
    assert fix.call(SI_PROC_START_SITE, r0=proc_wcp_np, stop_at={0x18c5e4}) == 42
    got_envs_np = dict(read_envs(proc_wcp_np))
    assert got_envs_np['LD_PRELOAD'] == '/ramdisk/p0916-btstack-trial/libp0916_wcp_hook.so'
    # Calling again is idempotent (no duplicate prefix)
    assert fix.call(SI_PROC_START_SITE, r0=proc_wcp_np, stop_at={0x18c5e4}) == 42
    assert dict(read_envs(proc_wcp_np))['LD_PRELOAD'] == '/ramdisk/p0916-btstack-trial/libp0916_wcp_hook.so'
    destroy_proc(proc_wcp_np)
    assert len(fix.allocs) == len(fix.freed)

    # 7. Stale-idle bounce in si_watcher_thread:
    #    - Trigger while g_virt_inserted=0 -> inserts & connects (active_dev=0x5700)
    #    - Wait >= 75 ticks without wcp_airplay.active, then trigger arrives ->
    #      logs P0916_SI_BOUNCE_STALE, enqueues REMOVE then INSERT_AND_CONNECT
    #    - When wcp_airplay.active IS present and trigger arrives -> NO bounce!
    #    - Clean stop exits watcher thread with zero leaked heap allocs
    fix.files[SI_LOG_PATH] = bytearray()
    fix.arm.mem_write(dp + 0x488, struct.pack('<i', -1))
    fix.arm.mem_write(dp + 0x498, struct.pack('<i', -1))
    fix.events.clear()
    trig = '/ramdisk/p0916-btstack-trial/si_wcp.trigger'
    stop = '/ramdisk/p0916-btstack-trial/si_wcp.stop'
    active_flag = '/ramdisk/p0916-btstack-trial/wcp_airplay.active'
    watcher_state = {'phase': 0, 'idle_ticks': 0}

    def run_pending_ao():
        for ev in list(fix.events):
            if ev[0] == 'ao_enqueue':
                job_ptr = ev[1]
                fix.events.remove(ev)
                vp = struct.unpack_from('<I', fix.arm.mem_read(job_ptr, 4), 0)[0]
                d0, ex = struct.unpack_from('<II', fix.arm.mem_read(vp + 4, 8), 0)
                # Invoke synchronously by saving/restoring outer registers around call
                saved = [fix.arm.reg_read(r) for r in (
                    fix.R[0], fix.R[1], fix.R[2], fix.R[3],
                    fix.REG_LR, fix.REG_SP, fix.REG_PC, fix.REG_CPSR,
                )]
                fix.arm.reg_write(fix.REG_SP, STACK_TOP - 0x1000)
                fix.arm.reg_write(fix.REG_LR, STOP_ADDR)
                fix.arm.reg_write(fix.R[0], job_ptr)
                fix.stop_addrs = {STOP_ADDR}
                fix.arm.emu_start(ex, STOP_ADDR, timeout=500_000)
                fix.arm.reg_write(fix.REG_SP, STACK_TOP - 0x1000)
                fix.arm.reg_write(fix.REG_LR, STOP_ADDR)
                fix.arm.reg_write(fix.R[0], job_ptr)
                fix.arm.emu_start(d0, STOP_ADDR, timeout=500_000)
                for reg, val in zip((
                    fix.R[0], fix.R[1], fix.R[2], fix.R[3],
                    fix.REG_LR, fix.REG_SP, fix.REG_PC, fix.REG_CPSR,
                ), saved):
                    fix.arm.reg_write(reg, val)

    # Even simpler & 100% deterministic: drive si_watcher_thread with queued host side-steps!
    # Wait: Unicorn cannot cleanly nest emu_start inside hook_code on the same Uc instance,
    # so instead on ao_enqueue inside on_usleep we update dp+0x498 directly ONLY after checking enqueue count;
    # better: record actions in fix.events and perform remove/insert side effects inside mock _on_code for 0x14178c!
    # We'll do that cleanly in a dedicated SIFixture instance for test 7.
    fix2 = SIFixture(candidate, syms)
    dp2 = INST_BASE + 0x108
    fix2.arm.mem_write(0x1c6820, struct.pack('<I', INST_BASE))
    fix2.arm.mem_write(INST_BASE + 0x11c, b'\x01')
    fix2.arm.mem_write(INST_BASE + 0xc44, struct.pack('<I', DSI_IMPL))
    fix2.arm.mem_write(0x1c4c30 + 3 * 4, struct.pack('<I', 0xfeed0001))
    fix2.arm.mem_write(0x1c5ff0 + 3 * 4, struct.pack('<I', 0xfeed0002))
    fix2.arm.mem_write(dp2 + 0x488, struct.pack('<i', -1))
    fix2.arm.mem_write(dp2 + 0x498, struct.pack('<i', -1))
    fix2.files[SI_LOG_PATH] = bytearray()
    watcher_addr = syms['si_watcher_thread']

    # Execute si_watcher_thread by letting 0x14178c call execute + d0 inline? No, simulate g_virt_inserted/g_job_pending transitions directly?
    # Look: let's patch g_virt_inserted / g_job_pending via syms! Let's check if syms has them:
    assert 'p0916_si_job_execute' in syms
    fix2_jobs = []
    # Hook 0x14178c in a custom callback step: when ao_enqueue is called, mark action and update g_virt_inserted / g_job_pending!
    # Wait: even cleaner, inspect si_watcher_thread's real binary behavior by updating g_job_pending=0 & active_dev=0x5700/-1 when usleep runs right after ao_enqueue!
    watcher_sym_map = {n: a for n, a in syms.items()}
    g_virt_va = watcher_sym_map.get('g_virt_inserted')
    g_pend_va = watcher_sym_map.get('g_job_pending')
    # 7. si_watcher_thread:
    #    - 1st SI_JOB_INSERT(1): HMI auto-connects within 3.0s window -> logs P0916_SI_HMI_CONNECTED,
    #      no SI_JOB_CONNECT_FALLBACK(3)
    #    - Wait >= 75 ticks without wcp_airplay.active, then trigger arrives ->
    #      logs P0916_SI_BOUNCE_STALE, enqueues REMOVE(2) then INSERT(1); if HMI does not activate
    #      within 3.0s window, watcher performs 1x re-insert retry (REMOVE(2) -> INSERT(1) +
    #      P0916_SI_HMI_RETRY_INSERT) and waits another 3.0s before enqueuing SI_JOB_CONNECT_FALLBACK(3)
    #    - When wcp_airplay.active IS present and trigger arrives -> NO bounce!
    #    - Clean stop exits watcher thread cleanly
    if g_virt_va and g_pend_va:
        fix2.files[trig] = bytearray()
        wstate = {
            'hmi_ticks': 0,
            'hmi_done': False,
            'idle': 0,
            'bounced': False,
            'checked_active': False,
        }
        seen_actions = []

        def on_sleep(f_obj, usec):
            for ev in list(f_obj.events):
                if ev[0] == 'ao_enqueue':
                    action = ev[4]
                    seen_actions.append(action)
                    f_obj.events.remove(ev)
                    f_obj.arm.mem_write(g_pend_va, struct.pack('<I', 0))
                    if action == 1:
                        f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 1))
                    elif action == 2:
                        f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 0))
                        f_obj.arm.mem_write(dp2 + 0x498, struct.pack('<i', -1))
                    elif action == 3:
                        f_obj.arm.mem_write(dp2 + 0x498, struct.pack('<i', 0x5700))

            if seen_actions == [1] and not wstate['hmi_done']:
                if usec == 100000:
                    wstate['hmi_ticks'] += 1
                    if wstate['hmi_ticks'] >= 2:
                        f_obj.arm.mem_write(dp2 + 0x498, struct.pack('<i', 0x5700))
                        wstate['hmi_done'] = True
            elif seen_actions == [1] and wstate['hmi_done'] and not wstate['bounced']:
                if usec == 200000:
                    wstate['idle'] += 1
                    if wstate['idle'] == 80:
                        f_obj.files[trig] = bytearray()
                        wstate['bounced'] = True
            elif seen_actions == [1, 2, 1, 2, 1, 3] and not wstate['checked_active']:
                wstate['checked_active'] = True
                f_obj.files[active_flag] = bytearray()
                f_obj.files[trig] = bytearray()
            elif wstate['checked_active'] and trig not in f_obj.files and stop not in f_obj.files:
                f_obj.files[stop] = bytearray()

        fix2.on_usleep = on_sleep
        fix2.call(watcher_addr, r0=0)
        assert seen_actions == [1, 2, 1, 2, 1, 3, 2], f'unexpected SI watcher actions: {seen_actions}'
        si_wlog = fix2.files[SI_LOG_PATH].decode('ascii')
        assert si_wlog.count('P0916_SI_HMI_CONNECTED\n') == 1, si_wlog
        assert si_wlog.count('P0916_SI_BOUNCE_STALE\n') == 1, si_wlog
        assert si_wlog.count('P0916_SI_HMI_RETRY_INSERT\n') == 1, si_wlog
        assert stop not in fix2.files

        # 7b. Cold-boot HMI discovery race: Phase 1 (3.0s) receives no HMI activation ->
        #     Phase 2 re-insert retry (REMOVE -> INSERT + P0916_SI_HMI_RETRY_INSERT) succeeds
        #     when HMI activates after 2 * 100ms, logging P0916_SI_HMI_CONNECTED with NO fallback
        fix3 = SIFixture(candidate, syms)
        dp3 = INST_BASE + 0x108
        fix3.arm.mem_write(0x1c6820, struct.pack('<I', INST_BASE))
        fix3.arm.mem_write(INST_BASE + 0x11c, b'\x01')
        fix3.arm.mem_write(INST_BASE + 0xc44, struct.pack('<I', DSI_IMPL))
        fix3.arm.mem_write(0x1c4c30 + 3 * 4, struct.pack('<I', 0xfeed0001))
        fix3.arm.mem_write(0x1c5ff0 + 3 * 4, struct.pack('<I', 0xfeed0002))
        fix3.arm.mem_write(dp3 + 0x488, struct.pack('<i', -1))
        fix3.arm.mem_write(dp3 + 0x498, struct.pack('<i', -1))
        fix3.files[SI_LOG_PATH] = bytearray()
        fix3.files[trig] = bytearray()
        rstate = {'retry_ticks': 0, 'hmi_done': False}
        seen_actions3 = []

        def on_sleep3(f_obj, usec):
            for ev in list(f_obj.events):
                if ev[0] == 'ao_enqueue':
                    action = ev[4]
                    seen_actions3.append(action)
                    f_obj.events.remove(ev)
                    f_obj.arm.mem_write(g_pend_va, struct.pack('<I', 0))
                    if action == 1:
                        f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 1))
                    elif action == 2:
                        f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 0))
                        f_obj.arm.mem_write(dp3 + 0x498, struct.pack('<i', -1))
                    elif action == 3:
                        f_obj.arm.mem_write(dp3 + 0x498, struct.pack('<i', 0x5700))

            if seen_actions3 == [1, 2, 1] and not rstate['hmi_done']:
                if usec == 100000:
                    rstate['retry_ticks'] += 1
                    if rstate['retry_ticks'] >= 2:
                        f_obj.arm.mem_write(dp3 + 0x498, struct.pack('<i', 0x5700))
                        rstate['hmi_done'] = True
            elif seen_actions3 == [1, 2, 1] and rstate['hmi_done'] and stop not in f_obj.files:
                f_obj.files[stop] = bytearray()

        fix3.on_usleep = on_sleep3
        fix3.call(watcher_addr, r0=0)
        assert seen_actions3 == [1, 2, 1, 2], f'unexpected cold-boot retry actions: {seen_actions3}'
        si_wlog3 = fix3.files[SI_LOG_PATH].decode('ascii')
        assert si_wlog3.count('P0916_SI_HMI_RETRY_INSERT\n') == 1, si_wlog3
        assert si_wlog3.count('P0916_SI_HMI_CONNECTED\n') == 1, si_wlog3
        assert 'P0916_SI_CONNECT_FALLBACK' not in si_wlog3, si_wlog3
        assert stop not in fix3.files

        # 7c. Split-brain user reconnect: while g_virt_inserted=1, active_dev=0x5700 AND
        #     wcp_airplay.active IS present, user click (g_user_reconnect_req=1) once cooldown
        #     expires triggers REMOVE(2)->INSERT(1) bounce and HMI reconnects cleanly.
        fix4 = SIFixture(candidate, syms)
        dp4 = INST_BASE + 0x108
        fix4.arm.mem_write(0x1c6820, struct.pack('<I', INST_BASE))
        fix4.arm.mem_write(INST_BASE + 0x11c, b'\x01')
        fix4.arm.mem_write(INST_BASE + 0xc44, struct.pack('<I', DSI_IMPL))
        fix4.arm.mem_write(0x1c4c30 + 3 * 4, struct.pack('<I', 0xfeed0001))
        fix4.arm.mem_write(0x1c5ff0 + 3 * 4, struct.pack('<I', 0xfeed0002))
        fix4.arm.mem_write(dp4 + 0x488, struct.pack('<i', -1))
        fix4.arm.mem_write(dp4 + 0x498, struct.pack('<i', -1))
        fix4.files[SI_LOG_PATH] = bytearray()
        fix4.files[trig] = bytearray()
        ustate = {'hmi1': 0, 'hmi2': 0, 'idle': 0, 'clicked': False, 'bounced_ok': False}
        seen_actions4 = []

        def on_sleep4(f_obj, usec):
            for ev in list(f_obj.events):
                if ev[0] == 'ao_enqueue':
                    action = ev[4]
                    seen_actions4.append(action)
                    f_obj.events.remove(ev)
                    f_obj.arm.mem_write(g_pend_va, struct.pack('<I', 0))
                    if action == 1:
                        f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 1))
                    elif action == 2:
                        f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 0))
                        f_obj.arm.mem_write(dp4 + 0x498, struct.pack('<i', -1))
                    elif action == 3:
                        f_obj.arm.mem_write(dp4 + 0x498, struct.pack('<i', 0x5700))

            if seen_actions4 == [1] and ustate['hmi1'] < 2:
                if usec == 100000:
                    ustate['hmi1'] += 1
                    if ustate['hmi1'] == 2:
                        f_obj.arm.mem_write(dp4 + 0x498, struct.pack('<i', 0x5700))
            elif seen_actions4 == [1] and not ustate['clicked']:
                if usec == 200000:
                    ustate['idle'] += 1
                    if ustate['idle'] == 20:
                        f_obj.files[active_flag] = bytearray()
                        f_obj.arm.mem_write(g_ureq_va, struct.pack('<I', 1))
                        ustate['clicked'] = True
            elif seen_actions4 == [1, 2, 1] and ustate['hmi2'] < 2:
                if usec == 100000:
                    ustate['hmi2'] += 1
                    if ustate['hmi2'] == 2:
                        f_obj.arm.mem_write(dp4 + 0x498, struct.pack('<i', 0x5700))
                        ustate['bounced_ok'] = True
            elif ustate['bounced_ok'] and stop not in f_obj.files:
                f_obj.files[stop] = bytearray()

        fix4.on_usleep = on_sleep4
        fix4.call(watcher_addr, r0=0)
        assert seen_actions4 == [1, 2, 1, 2], f'unexpected user reconnect actions: {seen_actions4}'
        si_wlog4 = fix4.files[SI_LOG_PATH].decode('ascii')
        assert si_wlog4.count('P0916_SI_HMI_CONNECTED\n') == 2, si_wlog4
        assert 'P0916_SI_BOUNCE_STALE' not in si_wlog4, si_wlog4
        assert 'P0916_SI_LATE_AIRPLAY_BOUNCE' not in si_wlog4, si_wlog4

        # 7d. Late AirPlay auto-bounce (max 1x): waits >= 70 ticks without wcp_airplay.active,
        #     then wcp_airplay.active arrives -> logs P0916_SI_LATE_AIRPLAY_BOUNCE and bounces once;
        #     if the bounced session ALSO waits >= 70 ticks before wcp_airplay.active arrives,
        #     it must NOT bounce a second time (no infinite bounce loop).
        fix5 = SIFixture(candidate, syms)
        dp5 = INST_BASE + 0x108
        fix5.arm.mem_write(0x1c6820, struct.pack('<I', INST_BASE))
        fix5.arm.mem_write(INST_BASE + 0x11c, b'\x01')
        fix5.arm.mem_write(INST_BASE + 0xc44, struct.pack('<I', DSI_IMPL))
        fix5.arm.mem_write(0x1c4c30 + 3 * 4, struct.pack('<I', 0xfeed0001))
        fix5.arm.mem_write(0x1c5ff0 + 3 * 4, struct.pack('<I', 0xfeed0002))
        fix5.arm.mem_write(dp5 + 0x488, struct.pack('<i', -1))
        fix5.arm.mem_write(dp5 + 0x498, struct.pack('<i', -1))
        fix5.files[SI_LOG_PATH] = bytearray()
        fix5.files[trig] = bytearray()
        lstate = {'hmi1': 0, 'hmi2': 0, 'idle1': 0, 'idle2': 0, 'late1': False, 'late2': False, 'post_ticks': 0}
        seen_actions5 = []

        def on_sleep5(f_obj, usec):
            for ev in list(f_obj.events):
                if ev[0] == 'ao_enqueue':
                    action = ev[4]
                    seen_actions5.append(action)
                    f_obj.events.remove(ev)
                    f_obj.arm.mem_write(g_pend_va, struct.pack('<I', 0))
                    if action == 1:
                        f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 1))
                    elif action == 2:
                        f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 0))
                        f_obj.arm.mem_write(dp5 + 0x498, struct.pack('<i', -1))
                        f_obj.files.pop(active_flag, None)
                    elif action == 3:
                        f_obj.arm.mem_write(dp5 + 0x498, struct.pack('<i', 0x5700))

            if seen_actions5 == [1] and lstate['hmi1'] < 2:
                if usec == 100000:
                    lstate['hmi1'] += 1
                    if lstate['hmi1'] == 2:
                        f_obj.arm.mem_write(dp5 + 0x498, struct.pack('<i', 0x5700))
            elif seen_actions5 == [1] and not lstate['late1']:
                if usec == 200000:
                    lstate['idle1'] += 1
                    if lstate['idle1'] == 72:
                        f_obj.files[active_flag] = bytearray()
                        lstate['late1'] = True
            elif seen_actions5 == [1, 2, 1] and lstate['hmi2'] < 2:
                if usec == 100000:
                    lstate['hmi2'] += 1
                    if lstate['hmi2'] == 2:
                        f_obj.arm.mem_write(dp5 + 0x498, struct.pack('<i', 0x5700))
            elif seen_actions5 == [1, 2, 1] and not lstate['late2']:
                if usec == 200000:
                    lstate['idle2'] += 1
                    if lstate['idle2'] == 72:
                        f_obj.files[active_flag] = bytearray()
                        lstate['late2'] = True
            elif lstate['late2'] and usec == 200000:
                lstate['post_ticks'] += 1
                if lstate['post_ticks'] >= 5 and stop not in f_obj.files:
                    f_obj.files[stop] = bytearray()

        fix5.on_usleep = on_sleep5
        fix5.call(watcher_addr, r0=0)
        assert seen_actions5 == [1, 2, 1, 2], f'unexpected late bounce actions: {seen_actions5}'
        si_wlog5 = fix5.files[SI_LOG_PATH].decode('ascii')
        assert si_wlog5.count('P0916_SI_LATE_AIRPLAY_BOUNCE\n') == 1, si_wlog5
        assert si_wlog5.count('P0916_SI_HMI_CONNECTED\n') == 2, si_wlog5

    # 8. Real device display name (<name> (WiFi)) & phone-switch refresh
    def run_job_sync(f_obj: SIFixture, action: int) -> None:
        f_obj.events.clear()
        assert f_obj.call(syms['p0916_si_enqueue_action'], r0=action) == 1
        job_ptr = next(ev[1] for ev in f_obj.events if ev[0] == 'ao_enqueue')
        vp = struct.unpack_from('<I', f_obj.arm.mem_read(job_ptr, 4), 0)[0]
        d0_p, ex_p = struct.unpack_from('<II', f_obj.arm.mem_read(vp + 4, 8), 0)
        assert f_obj.call(ex_p, r0=job_ptr) == 0
        f_obj.call(d0_p, r0=job_ptr)
        assert not f_obj.ustr_live
        assert len(f_obj.allocs) == len(f_obj.freed)

    def make_ready_fix() -> tuple[SIFixture, int]:
        f_obj = SIFixture(candidate, syms)
        dp_addr = INST_BASE + 0x108
        f_obj.arm.mem_write(0x1c6820, struct.pack('<I', INST_BASE))
        f_obj.arm.mem_write(INST_BASE + 0x11c, b'\x01')
        f_obj.arm.mem_write(INST_BASE + 0xc44, struct.pack('<I', DSI_IMPL))
        f_obj.arm.mem_write(0x1c4c30 + 3 * 4, struct.pack('<I', 0xfeed0001))
        f_obj.arm.mem_write(0x1c5ff0 + 3 * 4, struct.pack('<I', 0xfeed0002))
        f_obj.arm.mem_write(dp_addr + 0x488, struct.pack('<i', -1))
        f_obj.arm.mem_write(dp_addr + 0x498, struct.pack('<i', -1))
        f_obj.files[SI_LOG_PATH] = bytearray()
        return f_obj, dp_addr

    # 8a. ASCII English name
    fix8a, _ = make_ready_fix()
    fix8a.files[SI_PEER_NAME_PATH] = bytearray(b'Alice iPhone\n')
    run_job_sync(fix8a, 1)
    assert fix8a.inserted_names == ['Alice iPhone (WiFi)']
    log8a = bytes(fix8a.files[SI_LOG_PATH])
    assert b'P0916_SI_NAME_CUSTOM len=12\n' in log8a
    assert b'Alice' not in log8a

    # 8b. Chinese UTF-8 name
    fix8b, _ = make_ready_fix()
    fix8b.files[SI_PEER_NAME_PATH] = bytearray('小明的 iPhone\n'.encode('utf-8'))
    run_job_sync(fix8b, 1)
    assert fix8b.inserted_names == ['小明的 iPhone (WiFi)']
    log8b = bytes(fix8b.files[SI_LOG_PATH])
    assert b'P0916_SI_NAME_CUSTOM len=16\n' in log8b
    assert '小明'.encode('utf-8') not in log8b
    assert b'iPhone' not in log8b

    # 8c. Overlong Chinese UTF-8 + multiline + leading whitespace -> codepoint-safe 48B truncation
    fix8c, _ = make_ready_fix()
    fix8c.files[SI_PEER_NAME_PATH] = bytearray(('  ' + '测' * 17 + '\nsecond line\n').encode('utf-8'))
    run_job_sync(fix8c, 1)
    assert fix8c.inserted_names == ['测' * 16 + ' (WiFi)']
    assert b'P0916_SI_NAME_CUSTOM len=48\n' in bytes(fix8c.files[SI_LOG_PATH])

    # 8d. Fallback cases: missing, empty, whitespace-only, control + 4-byte emoji only
    for bad_name in (None, b'', b' \t \r\n', b'\x01\x02\xf0\x9f\x98\x80\n'):
        fix8d, _ = make_ready_fix()
        if bad_name is not None:
            fix8d.files[SI_PEER_NAME_PATH] = bytearray(bad_name)
        run_job_sync(fix8d, 1)
        assert fix8d.inserted_names == ['Wireless CarPlay'], bad_name
        assert b'P0916_SI_NAME_FALLBACK\n' in bytes(fix8d.files[SI_LOG_PATH])

    # 8e. Phone-switch refresh & active-session protection
    fix8e, dp8e = make_ready_fix()
    g_ins_name_va = syms['g_inserted_name']
    fix8e.files[SI_PEER_NAME_PATH] = bytearray(b'PhoneOne\n')
    run_job_sync(fix8e, 1)
    assert fix8e.inserted_names[-1] == 'PhoneOne (WiFi)'
    assert bytes(fix8e.arm.mem_read(g_ins_name_va, 16)) == b'PhoneOne (WiFi)\x00'

    # Active session (wcp_airplay.active present, active_dev=0x5700): name change + trigger MUST NOT bounce
    fix8e.arm.mem_write(dp8e + 0x498, struct.pack('<i', 0x5700))
    fix8e.files[active_flag] = bytearray()
    fix8e.files[SI_PEER_NAME_PATH] = bytearray(b'PhoneTwo\n')
    fix8e.files[trig] = bytearray()
    estate_active = {'ticks': 0}

    def on_sleep_8e_active(f_obj, usec):
        if usec == 200000:
            estate_active['ticks'] += 1
            if estate_active['ticks'] >= 4 and stop not in f_obj.files:
                f_obj.files[stop] = bytearray()

    fix8e.on_usleep = on_sleep_8e_active
    fix8e.events.clear()
    fix8e.call(watcher_addr, r0=0)
    # Note: stop triggers REMOVE(2) inside watcher
    assert [ev[4] for ev in fix8e.events if ev[0] == 'ao_enqueue'] == [2]
    log8e_act = bytes(fix8e.files[SI_LOG_PATH])
    assert b'P0916_SI_BOUNCE_NAME_CHANGE' not in log8e_act
    assert b'PhoneOne' not in log8e_act and b'PhoneTwo' not in log8e_act

    # Idle session (!airplay_active, virt_idle_ticks < 75): new name + trigger -> logs P0916_SI_BOUNCE_NAME_CHANGE,
    # bounces REMOVE(2)->INSERT(1), and real REMOVE+INSERT updates displayed & stored name to PhoneTwo (WiFi)
    fix8e2, dp8e2 = make_ready_fix()
    fix8e2.files[SI_PEER_NAME_PATH] = bytearray(b'PhoneOne\n')
    run_job_sync(fix8e2, 1)
    assert fix8e2.inserted_names[-1] == 'PhoneOne (WiFi)'
    fix8e2.arm.mem_write(dp8e2 + 0x498, struct.pack('<i', 0x5700))
    fix8e2.files[SI_PEER_NAME_PATH] = bytearray(b'PhoneTwo\n')
    fix8e2.files[trig] = bytearray()
    seen_8e = []
    estate_idle = {'hmi': 0, 'done': False}

    def on_sleep_8e_idle(f_obj, usec):
        for ev in list(f_obj.events):
            if ev[0] == 'ao_enqueue':
                action = ev[4]
                seen_8e.append(action)
                f_obj.events.remove(ev)
                f_obj.arm.mem_write(g_pend_va, struct.pack('<I', 0))
                if action == 1:
                    f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 1))
                elif action == 2:
                    f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 0))
                    f_obj.arm.mem_write(dp8e2 + 0x498, struct.pack('<i', -1))
        if seen_8e == [2, 1] and not estate_idle['done'] and usec == 100000:
            estate_idle['hmi'] += 1
            if estate_idle['hmi'] >= 2:
                f_obj.arm.mem_write(dp8e2 + 0x498, struct.pack('<i', 0x5700))
                estate_idle['done'] = True
        elif estate_idle['done'] and stop not in f_obj.files:
            f_obj.files[stop] = bytearray()

    fix8e2.on_usleep = on_sleep_8e_idle
    fix8e2.events.clear()
    fix8e2.call(watcher_addr, r0=0)
    assert seen_8e == [2, 1, 2], f'unexpected 8e bounce actions: {seen_8e}'
    log8e_idle = bytes(fix8e2.files[SI_LOG_PATH])
    assert log8e_idle.count(b'P0916_SI_BOUNCE_NAME_CHANGE\n') == 1, log8e_idle
    assert b'PhoneOne' not in log8e_idle and b'PhoneTwo' not in log8e_idle

    # Free the 3 mocked watcher jobs before synchronous REMOVE -> INSERT check
    for ptr in sorted(set(fix8e2.allocs) - fix8e2.freed):
        fix8e2.call(0x115090, r0=ptr)

    # Execute real REMOVE -> INSERT cycle and confirm g_inserted_name clears then updates to PhoneTwo (WiFi)
    fix8e2.arm.mem_write(g_virt_va, struct.pack('<I', 1))
    run_job_sync(fix8e2, 2)
    assert bytes(fix8e2.arm.mem_read(g_ins_name_va, 64)) == b'\x00' * 64
    run_job_sync(fix8e2, 1)
    assert fix8e2.inserted_names[-1] == 'PhoneTwo (WiFi)'
    assert bytes(fix8e2.arm.mem_read(g_ins_name_va, 16)) == b'PhoneTwo (WiFi)\x00'

    # 9. wired_carplay.active USB priority yield & debounced unplug recovery
    g_wired_va = syms['g_wired_cp_present']
    g_started_va = syms['g_started']
    sta_ready = '/ramdisk/p0916-btstack-trial/sta.ready'
    auth_peer = '/ramdisk/p0916-btstack-trial/auth_peer.bin'

    # 9a. Direct hook checks at 0x17ca28 (insertPresentDevice) and 0x16a158 (removePresentDevice)
    fix9a, dp9a = make_ready_fix()
    info_va = SCRATCH_BASE + 0x3a000
    # Non-CarPlay USB device (dev_id=1, conn_method=1) -> g_wired_cp_present stays 0
    fix9a.arm.mem_write(info_va, b'\x00' * 0x9c)
    fix9a.arm.mem_write(info_va + 0x14, struct.pack('<I', 1))
    fix9a.call(SI_INSERT_PRESENT_SITE, r0=dp9a, r1=1, r2=info_va, stop_at={0x17ca2c})
    assert struct.unpack_from('<I', fix9a.arm.mem_read(g_wired_va, 4), 0)[0] == 0
    # CarPlay USB iPhone (dev_id=2, conn_method=2) -> g_wired_cp_present becomes 1
    fix9a.arm.mem_write(info_va + 0x14, struct.pack('<I', 2))
    fix9a.call(SI_INSERT_PRESENT_SITE, r0=dp9a, r1=2, r2=info_va, stop_at={0x17ca2c})
    assert struct.unpack_from('<I', fix9a.arm.mem_read(g_wired_va, 4), 0)[0] == 1
    # Removing virtual 0x5700 leaves g_wired_cp_present == 1
    fix9a.call(SI_REMOVE_PRESENT_SITE, r0=dp9a, r1=0x5700)
    assert struct.unpack_from('<I', fix9a.arm.mem_read(g_wired_va, 4), 0)[0] == 1
    # Removing wired dev_id=2 clears g_wired_cp_present to 0
    fix9a.call(SI_REMOVE_PRESENT_SITE, r0=dp9a, r1=2)
    assert struct.unpack_from('<I', fix9a.arm.mem_read(g_wired_va, 4), 0)[0] == 0

    # 9b & 9c. Active wireless yields on wired CarPlay arrival, blocks re-insert while wired,
    #          holds wired_carplay.active across 9 ticks (< 2.0s), then clears on tick 10 & resumes
    fix9b, dp9b = make_ready_fix()
    fix9b.arm.mem_write(g_virt_va, struct.pack('<I', 1))
    fix9b.arm.mem_write(dp9b + 0x498, struct.pack('<i', 0x5700))
    fix9b.files[active_flag] = bytearray()
    fix9b.files[sta_ready] = bytearray()
    fix9b.files[auth_peer] = bytearray(b'\x11\x22\x33\x44\x55\x66')
    state9b = {'phase': 0, 'wired_ticks': 0, 'unplug_ticks': 0, 'resumed_hmi': 0}
    seen_9b = []

    def on_sleep_9b(f_obj, usec):
        for ev in list(f_obj.events):
            if ev[0] == 'ao_enqueue':
                action = ev[4]
                seen_9b.append(action)
                f_obj.events.remove(ev)
                f_obj.arm.mem_write(g_pend_va, struct.pack('<I', 0))
                if action == 1:
                    f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 1))
                elif action == 2:
                    f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 0))
                    f_obj.arm.mem_write(dp9b + 0x498, struct.pack('<i', -1))
                    f_obj.files.pop(active_flag, None)
                    # Simulate hook teardown writing wcp_manual_disc.flag unless suppressed
                    f_obj.files[manual_disc] = bytearray()
        if usec != 200000:
            if state9b['phase'] == 3 and usec == 100000 and seen_9b == [2, 1]:
                state9b['resumed_hmi'] += 1
                if state9b['resumed_hmi'] >= 2:
                    f_obj.arm.mem_write(dp9b + 0x498, struct.pack('<i', 0x5700))
                    state9b['phase'] = 4
            return

        if state9b['phase'] == 0:
            # Inject wired CarPlay arrival on first tick
            f_obj.arm.mem_write(g_wired_va, struct.pack('<I', 1))
            f_obj.arm.mem_write(dp9b + 0x498, struct.pack('<i', 2))
            state9b['phase'] = 1
        elif state9b['phase'] == 1:
            state9b['wired_ticks'] += 1
            if state9b['wired_ticks'] == 1:
                assert SI_WIRED_ACTIVE_PATH in f_obj.files
                # Late trigger while wired must be swallowed without re-insert
                f_obj.files[trig] = bytearray()
            if state9b['wired_ticks'] >= 4:
                assert trig not in f_obj.files
                assert seen_9b == [2], f'expected only yield REMOVE while wired, got {seen_9b}'
                f_obj.arm.mem_write(g_wired_va, struct.pack('<I', 0))
                f_obj.arm.mem_write(dp9b + 0x498, struct.pack('<i', -1))
                state9b['phase'] = 2
        elif state9b['phase'] == 2:
            state9b['unplug_ticks'] += 1
            if state9b['unplug_ticks'] < 10:
                assert SI_WIRED_ACTIVE_PATH in f_obj.files, f'cleared too early at tick {state9b["unplug_ticks"]}'
            else:
                assert SI_WIRED_ACTIVE_PATH not in f_obj.files
                assert manual_disc not in f_obj.files
                state9b['phase'] = 3
        elif state9b['phase'] == 4 and stop not in f_obj.files:
            f_obj.files[stop] = bytearray()

    fix9b.on_usleep = on_sleep_9b
    fix9b.call(watcher_addr, r0=0)
    assert seen_9b == [2, 1, 2], f'unexpected 9b actions: {seen_9b}'
    log9b = fix9b.files[SI_LOG_PATH].decode('ascii')
    assert log9b.count('P0916_SI_WIRED_ACTIVE\n') == 1, log9b
    assert log9b.count('P0916_SI_WIRED_YIELD\n') == 1, log9b
    assert log9b.count('P0916_SI_WIRED_CLEARED\n') == 1, log9b
    assert log9b.count('P0916_SI_HMI_CONNECTED\n') == 1, log9b
    assert SI_WIRED_ACTIVE_PATH not in fix9b.files

    # Also verify p0916_si_on_proc_start with active_dev=2 leaves dio_manager 100% stock
    fix.arm.mem_write(g_started_va, struct.pack('<I', 1))
    fix.arm.mem_write(dp + 0x498, struct.pack('<i', 2))
    proc9b = build_proc('/mnt/app/eso/bin/apps/dio_manager', stock_envs)
    fix.files[SI_LOG_PATH].clear()
    fix.on_usleep = None
    assert fix.call(SI_PROC_START_SITE, r0=proc9b, stop_at={0x18c5e4}) == 42
    assert read_envs(proc9b) == stock_envs
    assert b'P0916_SI_PROC_START_WIRED\n' in fix.files[SI_LOG_PATH]
    destroy_proc(proc9b)
    assert len(fix.allocs) == len(fix.freed)

    # 9d. Pre-existing wcp_manual_disc.flag before wired entry MUST be preserved on wired unplug
    fix9d, dp9d = make_ready_fix()
    fix9d.files[manual_disc] = bytearray()
    fix9d.arm.mem_write(g_wired_va, struct.pack('<I', 1))
    state9d = {'ticks': 0}

    def on_sleep_9d(f_obj, usec):
        if usec != 200000:
            return
        state9d['ticks'] += 1
        if state9d['ticks'] == 2:
            assert SI_WIRED_ACTIVE_PATH in f_obj.files
            f_obj.arm.mem_write(g_wired_va, struct.pack('<I', 0))
        elif state9d['ticks'] >= 13 and stop not in f_obj.files:
            f_obj.files[stop] = bytearray()

    fix9d.on_usleep = on_sleep_9d
    fix9d.call(watcher_addr, r0=0)
    assert SI_WIRED_ACTIVE_PATH not in fix9d.files
    assert manual_disc in fix9d.files, 'pre-existing manual_disc must survive wired unplug'
    assert b'P0916_SI_WIRED_CLEARED\n' in bytes(fix9d.files[SI_LOG_PATH])

    # 9e. Startup main hook cleans stale wired_carplay.active
    fix9e = SIFixture(candidate, syms)
    fix9e.files[SI_WIRED_ACTIVE_PATH] = bytearray()
    fix9e.arm.mem_write(g_wired_va, struct.pack('<I', 1))
    fix9e.call(SI_MAIN_SITE, r0=1, r1=0, stop_at={0x16352c})
    assert SI_WIRED_ACTIVE_PATH not in fix9e.files
    assert struct.unpack_from('<I', fix9e.arm.mem_read(g_wired_va, 4), 0)[0] == 0

    # 10. Cold-boot peer name short-wait + active/passive disconnect state machine
    g_deact_va = syms['g_virt_deactivated']
    dial_req = '/ramdisk/p0916-btstack-trial/wcp_bt_dial.req'

    # 10a. Cold-boot peer name wait hit: waits while auth_peer_name.txt absent (preserving trigger),
    #      then inserts immediately when auth_peer_name.txt appears at tick 3 (UTF-8 enc=3, no timeout log)
    fix10a, dp10a = make_ready_fix()
    fix10a.files[trig] = bytearray()
    state10a = {'wait_ticks': 0, 'hmi_ticks': 0, 'done': False}
    seen10a = []

    def on_sleep10a(f_obj, usec):
        for ev in list(f_obj.events):
            if ev[0] == 'ao_enqueue':
                action = ev[4]
                seen10a.append(action)
                f_obj.events.remove(ev)
                f_obj.arm.mem_write(g_pend_va, struct.pack('<I', 0))
                if action == 1:
                    f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 1))
                elif action == 2:
                    f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 0))
                    f_obj.arm.mem_write(dp10a + 0x498, struct.pack('<i', -1))
        if not seen10a and usec == 200000:
            assert trig in f_obj.files
            state10a['wait_ticks'] += 1
            if state10a['wait_ticks'] == 2:
                f_obj.files[SI_PEER_NAME_PATH] = bytearray('小明的 iPhone\n'.encode('utf-8'))
        elif seen10a == [1] and not state10a['done'] and usec == 100000:
            state10a['hmi_ticks'] += 1
            if state10a['hmi_ticks'] >= 2:
                f_obj.arm.mem_write(dp10a + 0x498, struct.pack('<i', 0x5700))
                state10a['done'] = True
        elif state10a['done'] and stop not in f_obj.files:
            f_obj.files[stop] = bytearray()

    fix10a.on_usleep = on_sleep10a
    fix10a.call(watcher_addr, r0=0)
    assert seen10a == [1, 2], f'unexpected 10a actions: {seen10a}'
    log10a = fix10a.files[SI_LOG_PATH].decode('ascii')
    assert 'P0916_SI_NAME_WAIT_TMO' not in log10a, log10a
    assert 'P0916_SI_HMI_CONNECTED' in log10a, log10a
    for ptr in sorted(set(fix10a.allocs) - fix10a.freed):
        fix10a.call(0x115090, r0=ptr)
    fix10a.arm.mem_write(g_virt_va, struct.pack('<I', 0))
    run_job_sync(fix10a, 1)
    assert fix10a.inserted_names == ['小明的 iPhone (WiFi)']

    # 10b. Cold-boot peer name wait timeout: waits 5 ticks then logs P0916_SI_NAME_WAIT_TMO & falls back cleanly
    fix10b, dp10b = make_ready_fix()
    fix10b.files[trig] = bytearray()
    state10b = {'wait_ticks': 0, 'hmi_ticks': 0, 'done': False}
    seen10b = []

    def on_sleep10b(f_obj, usec):
        for ev in list(f_obj.events):
            if ev[0] == 'ao_enqueue':
                action = ev[4]
                seen10b.append(action)
                f_obj.events.remove(ev)
                f_obj.arm.mem_write(g_pend_va, struct.pack('<I', 0))
                if action == 1:
                    f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 1))
                elif action == 2:
                    f_obj.arm.mem_write(g_virt_va, struct.pack('<I', 0))
                    f_obj.arm.mem_write(dp10b + 0x498, struct.pack('<i', -1))
        if not seen10b and usec == 200000:
            state10b['wait_ticks'] += 1
            if state10b['wait_ticks'] <= 5:
                assert trig in f_obj.files
        elif seen10b == [1] and not state10b['done'] and usec == 100000:
            state10b['hmi_ticks'] += 1
            if state10b['hmi_ticks'] >= 2:
                f_obj.arm.mem_write(dp10b + 0x498, struct.pack('<i', 0x5700))
                state10b['done'] = True
        elif state10b['done'] and stop not in f_obj.files:
            f_obj.files[stop] = bytearray()

    fix10b.on_usleep = on_sleep10b
    fix10b.call(watcher_addr, r0=0)
    assert state10b['wait_ticks'] == 5, state10b
    assert seen10b == [1, 2], f'unexpected 10b actions: {seen10b}'
    log10b = fix10b.files[SI_LOG_PATH].decode('ascii')
    assert log10b.count('P0916_SI_NAME_WAIT_TMO\n') == 1, log10b
    for ptr in sorted(set(fix10b.allocs) - fix10b.freed):
        fix10b.call(0x115090, r0=ptr)
    fix10b.arm.mem_write(g_virt_va, struct.pack('<I', 0))
    run_job_sync(fix10b, 1)
    assert fix10b.inserted_names == ['Wireless CarPlay']

    # 10c/10d/10e/10g. Direct ARM32 hook verification for 0x18138c (disconnect), 0x165894 (restart DEACTIVATED),
    #                  0x183c74 (connect), and real USB device pass-through
    fix10h, dp10h = make_ready_fix()
    fix10h.call(SI_MAIN_SITE, r0=0, r1=0, stop_at={0x16352c})
    fix10h.files[SI_LOG_PATH].clear()
    fix10h.arm.mem_write(0x1c3994, struct.pack('<I', DSI_IMPL + 0x100))
    fix10h.arm.mem_write(DSI_IMPL + 0x100, struct.pack('<I', 2))

    # 10c-idle. HMI disconnectDevice(0x5700) while 0x5700 is NOT active (-1 or wired id=14) ->
    #           logs P0916_SI_USER_DISC_IDLE, does NOT touch manual_disc or unlink trigger/dial_req,
    #           leaves g_virt_deactivated=0, and still tail-calls stock 0x165078
    for idle_dev in (-1, 14):
        fix10h.arm.mem_write(dp10h + 0x498, struct.pack('<i', idle_dev))
        fix10h.files[trig] = bytearray()
        fix10h.files[dial_req] = bytearray()
        fix10h.files.pop(manual_disc, None)
        fix10h.files[SI_LOG_PATH].clear()
        fix10h.events.clear()
        fix10h.call(SI_DISCONNECT_SITE, r0=INST_BASE, r1=0x5700, stop_at={0x181390})
        assert fix10h.hit_targets == [0x181390]
        assert ('disconnect_stock', INST_BASE, 0x5700) in fix10h.events
        assert manual_disc not in fix10h.files
        assert trig in fix10h.files and dial_req in fix10h.files
        assert struct.unpack_from('<I', fix10h.arm.mem_read(g_deact_va, 4), 0)[0] == 0
        log10h_idle = bytes(fix10h.files[SI_LOG_PATH])
        assert b'P0916_SI_USER_DISCONNECT\n' not in log10h_idle
        assert b'P0916_SI_USER_DISC_IDLE\n' in log10h_idle

    fix10h.files[SI_LOG_PATH].clear()
    fix10h.arm.mem_write(dp10h + 0x498, struct.pack('<i', 0x5700))
    fix10h.files[trig] = bytearray()
    fix10h.files[dial_req] = bytearray()
    fix10h.events.clear()

    # 10c. HMI disconnectDevice(0x5700) at 0x18138c -> creates manual_disc, removes trigger & dial_req,
    #      sets g_virt_deactivated=1, logs P0916_SI_USER_DISCONNECT, tail-calls stock 0x165078
    fix10h.call(SI_DISCONNECT_SITE, r0=INST_BASE, r1=0x5700, stop_at={0x181390})
    assert fix10h.hit_targets == [0x181390]
    assert manual_disc in fix10h.files
    assert trig not in fix10h.files and dial_req not in fix10h.files
    assert struct.unpack_from('<I', fix10h.arm.mem_read(g_deact_va, 4), 0)[0] == 1
    assert ('disconnect_stock', INST_BASE, 0x5700) in fix10h.events
    assert b'P0916_SI_USER_DISCONNECT\n' in bytes(fix10h.files[SI_LOG_PATH])

    # 10d-1. onEvent_restartRequest stock check (0x165870..0x1658a4) while g_virt_deactivated=1 & active=0x5700 ->
    #        hook returns 1, logs P0916_SI_DEACT_BLOCK, stock hasDeviceFlag NOT called, dp[0x4e4] stays 0
    fix10h.events.clear()
    fix10h.arm.mem_write(dp10h + 0x4e4, b'\x00')
    fix10h.call(0x165870, r0=INST_BASE, stop_at={0x1658a8, 0x1658bc})
    assert fix10h.hit_targets == [0x1658a8]
    assert bytes(fix10h.arm.mem_read(dp10h + 0x4e4, 1)) == b'\x00'
    assert not any(ev[0] == 'has_device_flag' for ev in fix10h.events)
    assert b'P0916_SI_DEACT_BLOCK\n' in bytes(fix10h.files[SI_LOG_PATH])

    # 10e. HMI connectDevice(0x5700) at 0x183c74 -> clears g_virt_deactivated, unlinks manual_disc,
    #      logs P0916_SI_USER_CONNECT, tail-calls stock 0x166a00
    fix10h.events.clear()
    fix10h.call(SI_CONNECT_SITE, r0=INST_BASE, r1=0x5700, r2=0, stop_at={0x183c78})
    assert fix10h.hit_targets == [0x183c78]
    assert manual_disc not in fix10h.files
    assert struct.unpack_from('<I', fix10h.arm.mem_read(g_deact_va, 4), 0)[0] == 0
    assert ('connect', INST_BASE, 0x5700, 0) in fix10h.events
    assert b'P0916_SI_USER_CONNECT\n' in bytes(fix10h.files[SI_LOG_PATH])

    # 10d-2. Passive disconnect (g_virt_deactivated=0) -> calls stock hasDeviceFlag(0x169018), returns 0,
    #        sets dp[0x4e4]=1 and branches to 0x1658bc (auto-restart preserved!)
    fix10h.events.clear()
    fix10h.has_flag_rc = 0
    fix10h.arm.mem_write(dp10h + 0x4e4, b'\x00')
    fix10h.call(0x165870, r0=INST_BASE, stop_at={0x1658a8, 0x1658bc})
    assert fix10h.hit_targets == [0x1658bc]
    assert bytes(fix10h.arm.mem_read(dp10h + 0x4e4, 1)) == b'\x01'
    assert any(ev[0] == 'has_device_flag' and ev[2] == 0x5700 for ev in fix10h.events)

    # 10g. Real USB device (id=14) through all 3 hooks -> 100% stock pass-through, zero wireless side effects
    fix10h.files[SI_LOG_PATH].clear()
    fix10h.files[trig] = bytearray()
    fix10h.events.clear()
    fix10h.arm.mem_write(dp10h + 0x498, struct.pack('<i', 14))
    fix10h.arm.mem_write(dp10h + 0x4e4, b'\x00')
    fix10h.call(SI_DISCONNECT_SITE, r0=INST_BASE, r1=14, stop_at={0x181390})
    assert ('disconnect_stock', INST_BASE, 14) in fix10h.events
    assert manual_disc not in fix10h.files and trig in fix10h.files
    assert struct.unpack_from('<I', fix10h.arm.mem_read(g_deact_va, 4), 0)[0] == 0
    fix10h.call(0x165870, r0=INST_BASE, stop_at={0x1658a8, 0x1658bc})
    assert fix10h.hit_targets == [0x1658bc]
    assert bytes(fix10h.arm.mem_read(dp10h + 0x4e4, 1)) == b'\x01'
    fix10h.files[manual_disc] = bytearray()
    fix10h.call(SI_CONNECT_SITE, r0=INST_BASE, r1=14, r2=0, stop_at={0x183c78})
    assert ('connect', INST_BASE, 14, 0) in fix10h.events
    assert manual_disc in fix10h.files
    assert bytes(fix10h.files[SI_LOG_PATH]) == b''

    # 10f. si_watcher_thread under manual_disc: suppresses & cleans stray trigger without inserting/bouncing,
    #      and auto-clears g_virt_deactivated when wcp_manual_disc.flag is removed externally
    fix10f, dp10f = make_ready_fix()
    fix10f.arm.mem_write(g_deact_va, struct.pack('<I', 1))
    fix10f.files[manual_disc] = bytearray()
    fix10f.files[trig] = bytearray()
    state10f = {'ticks': 0}

    def on_sleep10f(f_obj, usec):
        if usec == 200000:
            state10f['ticks'] += 1
            if state10f['ticks'] == 2:
                assert trig not in f_obj.files
                f_obj.files.pop(manual_disc, None)
            elif state10f['ticks'] == 4:
                assert struct.unpack_from('<I', f_obj.arm.mem_read(g_deact_va, 4), 0)[0] == 0
                f_obj.files[stop] = bytearray()

    fix10f.on_usleep = on_sleep10f
    fix10f.events.clear()
    fix10f.call(watcher_addr, r0=0)
    assert not any(ev[0] == 'ao_enqueue' for ev in fix10f.events)
    assert b'P0916_SI_DEACT_CLEARED\n' in bytes(fix10f.files[SI_LOG_PATH])

    print('PASS: SI link check + all smartphone_integrator ARM32 Unicorn SCTLR.A=1 tests passed.')


def main():
    maybe_add_emulator_path()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stock_si', nargs='?', type=Path,
                        help='stock P0916 smartphone_integrator (or set P0916_APPIMG)')
    parser.add_argument('--zig', default=ZIG_DEFAULT)
    args = parser.parse_args()
    stock_si = args.stock_si
    if stock_si is None:
        appimg = os.environ.get('P0916_APPIMG')
        if not appimg:
            parser.error('pass stock smartphone_integrator path or set P0916_APPIMG')
        stock_si = Path(appimg) / 'eso' / 'bin' / 'apps' / 'smartphone_integrator'
    verify_all(stock_si, args.zig)


if __name__ == '__main__':
    main()
