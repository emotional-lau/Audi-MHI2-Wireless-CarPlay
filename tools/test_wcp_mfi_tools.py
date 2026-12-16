"""Build and test standalone QNX 6.5 ARM32 mfi_cert and mfi_signer under Unicorn SCTLR.A=1."""

from pathlib import Path
import struct
import sys

from unicorn import (
    Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_ARM,
)
from unicorn.arm_const import (
    UC_ARM_REG_CP_REG, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
)

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_btstack_probe import PAGE, align, read_segments
from build_wcp_mfi_tools import build_mfi_tools
from p0916_arm_calls import Exec


REQ_MAGIC = 0x51393050
RSP_MAGIC = 0x52393050
REQ_PATH = '/ramdisk/p0916-btstack-trial/sign.req'
GO_PATH = '/ramdisk/p0916-btstack-trial/sign.go'
RSP_PATH = '/ramdisk/p0916-btstack-trial/sign.rsp'
DONE_PATH = '/ramdisk/p0916-btstack-trial/sign.done'
READY_PATH = '/ramdisk/p0916-btstack-trial/signer.ready'
STOP_PATH = '/ramdisk/p0916-btstack-trial/signer.stop'

QNX_O_RDONLY_NONBLOCK = 0x0080
QNX_O_WRONLY_CREAT_TRUNC = 0x0301
QNX_MODE_0600 = 0x0180


def read_cstr(arm: Uc, address: int) -> str:
    out = bytearray()
    while len(out) < 512:
        b = arm.mem_read(address + len(out), 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode('ascii')


class StandaloneArmHarness:
    """Unicorn ARM32 strict-alignment (SCTLR.A=1) harness for standalone QNX 6.5 ELFs."""

    def __init__(self, elf_path: Path, *, env_map=None, dl_map=None,
                 fd3_chunk=None, fd3_fail=False, fail_open_paths=None,
                 copy_cert_fn=None, create_sig_fn=None, on_usleep=None):
        self.raw = elf_path.read_bytes()
        self.ex = Exec(elf_path)
        self.env_map = dict(env_map or {})
        self.dl_map = dict(dl_map or {})
        self.fd3_chunk = fd3_chunk
        self.fd3_fail = fd3_fail
        self.fail_open_paths = set(fail_open_paths or ())
        self.copy_cert_fn = copy_cert_fn
        self.create_sig_fn = create_sig_fn
        self.on_usleep = on_usleep

        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        # Enable hardware strict alignment checking: SCTLR.A = 1
        sctlr = self.cpu.reg_read(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0))
        self.cpu.reg_write(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, sctlr | 2))

        mapped_pages = set()
        for seg in read_segments(self.raw):
            if seg.kind != 1:
                continue
            start = seg.address & -PAGE
            end = align(seg.address + seg.memory_size)
            for pg in range(start, end, PAGE):
                if pg not in mapped_pages:
                    self.cpu.mem_map(pg, PAGE)
                    mapped_pages.add(pg)
            self.cpu.mem_write(seg.address, self.raw[seg.offset:seg.offset + seg.file_size])

        self.stack_base = 0x200000
        self.cpu.mem_map(self.stack_base, 0x20000)

        self.stub_base = 0x71000000
        self.cpu.mem_map(self.stub_base, 4 * PAGE)
        self.heap_cursor = self.stub_base + PAGE
        self.env_cursor = self.stub_base + 3 * PAGE

        self.handlers = {}
        next_stub = [self.stub_base]

        def alloc_stub(name: bytes) -> int:
            addr = next_stub[0]
            next_stub[0] += 4
            assert next_stub[0] <= self.stub_base + PAGE
            self.cpu.mem_write(addr, struct.pack('<I', 0xe12fff1e))  # bx lr
            self.handlers[addr] = name
            return addr

        self.exit_return_stub = alloc_stub(b'__main_return')
        self.dlsym_targets = {
            'APSMFiPlatform_CopyCertificate': alloc_stub(b'APSMFiPlatform_CopyCertificate'),
            'APSMFiPlatform_CreateSignature': alloc_stub(b'APSMFiPlatform_CreateSignature'),
        }

        dynsym = list(self.ex.symbol_table(self.ex.sections['.dynsym']))
        if '.rel.plt' in self.ex.sections:
            rel_plt = self.ex.bytes(self.ex.sections['.rel.plt'])
            for r_off, r_info in struct.iter_unpack('<II', rel_plt):
                rtype = r_info & 0xff
                if rtype == 22:  # R_ARM_JUMP_SLOT
                    sym_name = dynsym[r_info >> 8][0].encode('ascii')
                    self.cpu.mem_write(r_off, struct.pack('<I', alloc_stub(sym_name)))
        if '.rel.dyn' in self.ex.sections:
            rel_dyn = self.ex.bytes(self.ex.sections['.rel.dyn'])
            for r_off, r_info in struct.iter_unpack('<II', rel_dyn):
                rtype = r_info & 0xff
                sym_name = dynsym[r_info >> 8][0].encode('ascii')
                if rtype == 21:  # R_ARM_GLOB_DAT
                    self.cpu.mem_write(r_off, struct.pack('<I', alloc_stub(sym_name)))
                elif rtype == 20:  # R_ARM_COPY (e.g. errno)
                    self.cpu.mem_write(r_off, b'\x00' * 4)

        self.files = {}
        self.fds = {}
        self.next_fd = 10
        self.fd3_out = bytearray()
        self.logs = []
        self.allocs = set()
        self.freed = []
        self.exits = []
        self.ticks = 0
        self.dlopen_calls = []
        self.dlsym_calls = []
        self.dlclose_calls = []
        self.open_handles = {}
        self.next_handle = 0x50000001
        self.copy_cert_calls = 0
        self.sign_calls = []

        def check_align(arm, access, address, size, value, user):
            if address % min(size, 4):
                pc = arm.reg_read(UC_ARM_REG_PC)
                raise AssertionError(f'{size}-byte unaligned access to {address:#x} at {pc:#x}')

        def on_stub(arm, address, size, user):
            name = self.handlers.get(address)
            if name is None:
                return
            r0, r1, r2, r3 = [
                arm.reg_read(r)
                for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
            ]
            ret = 0

            if name == b'__main_return':
                self.exits.append(r0)
                arm.emu_stop()
                return
            elif name == b'exit':
                self.exits.append(r0)
                arm.emu_stop()
                return
            elif name == b'getenv':
                key = read_cstr(arm, r0)
                if key in self.env_map:
                    val = self.env_map[key].encode('ascii') + b'\x00'
                    ptr = self.env_cursor
                    self.env_cursor += (len(val) + 15) & ~15
                    arm.mem_write(ptr, val)
                    ret = ptr
                else:
                    ret = 0
            elif name == b'dlopen':
                path = read_cstr(arm, r0)
                self.dlopen_calls.append((path, r1))
                spec = self.dl_map.get(path)
                if spec is None:
                    ret = 0
                else:
                    h = self.next_handle
                    self.next_handle += 4
                    self.open_handles[h] = (path, set(spec))
                    ret = h
            elif name == b'dlsym':
                sym_name = read_cstr(arm, r1)
                self.dlsym_calls.append((r0, sym_name))
                entry = self.open_handles.get(r0)
                if entry is not None and sym_name in entry[1]:
                    ret = self.dlsym_targets[sym_name]
                else:
                    ret = 0
            elif name == b'dlclose':
                self.dlclose_calls.append(r0)
                assert r0 in self.open_handles, f'dlclose unknown handle {r0:#x}'
                del self.open_handles[r0]
                ret = 0
            elif name == b'open':
                path = read_cstr(arm, r0)
                if path in self.fail_open_paths:
                    ret = -1
                elif r1 == QNX_O_RDONLY_NONBLOCK:
                    if path not in self.files:
                        ret = -1
                    else:
                        fd = self.next_fd
                        self.next_fd += 1
                        self.fds[fd] = {'path': path, 'mode': 'r', 'pos': 0}
                        ret = fd
                elif r1 == QNX_O_WRONLY_CREAT_TRUNC:
                    assert r2 == QNX_MODE_0600, f'unexpected open mode {r2:#o} for {path}'
                    self.files[path] = bytearray()
                    fd = self.next_fd
                    self.next_fd += 1
                    self.fds[fd] = {'path': path, 'mode': 'w', 'pos': 0}
                    ret = fd
                else:
                    raise AssertionError(f'unexpected open flags {r1:#x} for {path}')
            elif name == b'read':
                entry = self.fds[r0]
                assert entry['mode'] == 'r'
                data = self.files[entry['path']]
                chunk = bytes(data[entry['pos']:entry['pos'] + r2])
                if chunk:
                    arm.mem_write(r1, chunk)
                entry['pos'] += len(chunk)
                ret = len(chunk)
            elif name == b'write':
                chunk = bytes(arm.mem_read(r1, r2))
                if r0 == 1:
                    self.logs.append(chunk.decode('ascii'))
                    ret = len(chunk)
                elif r0 == 3:
                    if self.fd3_fail:
                        ret = -1
                    else:
                        n = min(len(chunk), self.fd3_chunk) if self.fd3_chunk else len(chunk)
                        self.fd3_out.extend(chunk[:n])
                        ret = n
                else:
                    entry = self.fds[r0]
                    assert entry['mode'] == 'w'
                    self.files[entry['path']].extend(chunk)
                    ret = len(chunk)
            elif name == b'close':
                assert r0 in self.fds
                del self.fds[r0]
                ret = 0
            elif name == b'unlink':
                path = read_cstr(arm, r0)
                ret = 0 if self.files.pop(path, None) is not None else -1
            elif name == b'usleep':
                assert r0 == 10000
                self.ticks += 1
                if self.on_usleep is not None:
                    self.on_usleep(self)
                ret = 0
            elif name == b'memcpy':
                if r2 > 0:
                    arm.mem_write(r0, bytes(arm.mem_read(r1, r2)))
                ret = r0
            elif name == b'memset':
                if r2 > 0:
                    arm.mem_write(r0, bytes([r1 & 0xff]) * r2)
                ret = r0
            elif name == b'free':
                assert r0 in self.allocs, f'free unknown ptr {r0:#x}'
                self.allocs.remove(r0)
                self.freed.append(r0)
                ret = 0
            elif name == b'APSMFiPlatform_CopyCertificate':
                self.copy_cert_calls += 1
                assert arm.mem_read(r0, 4) == bytes(4)
                assert arm.mem_read(r1, 4) == bytes(4)
                st, out_bytes, out_len = self.copy_cert_fn()
                if out_bytes is not None:
                    ptr = self.alloc_heap(out_bytes)
                    arm.mem_write(r0, struct.pack('<I', ptr))
                else:
                    arm.mem_write(r0, struct.pack('<I', 0))
                arm.mem_write(r1, struct.pack('<I', out_len))
                ret = st
            elif name == b'APSMFiPlatform_CreateSignature':
                assert r1 == 20
                digest = bytes(arm.mem_read(r0, r1))
                assert arm.mem_read(r2, 4) == bytes(4)
                assert arm.mem_read(r3, 4) == bytes(4)
                self.sign_calls.append(digest)
                st, out_bytes, out_len = self.create_sig_fn(digest)
                if out_bytes is not None:
                    ptr = self.alloc_heap(out_bytes)
                    arm.mem_write(r2, struct.pack('<I', ptr))
                else:
                    arm.mem_write(r2, struct.pack('<I', 0))
                arm.mem_write(r3, struct.pack('<I', out_len))
                ret = st
            else:
                raise AssertionError(f'unhandled import stub: {name!r}')

            arm.reg_write(UC_ARM_REG_R0, ret & 0xffffffff)
            arm.reg_write(UC_ARM_REG_PC, arm.reg_read(UC_ARM_REG_LR))

        self.cpu.hook_add(UC_HOOK_CODE, on_stub, begin=self.stub_base, end=self.stub_base + PAGE - 1)
        self.cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, check_align)

    def alloc_heap(self, data: bytes) -> int:
        ptr = self.heap_cursor
        step = max(16, (len(data) + 15) & ~15)
        assert ptr + step <= self.stub_base + 3 * PAGE
        self.heap_cursor += step
        if data:
            self.cpu.mem_write(ptr, data)
        self.allocs.add(ptr)
        return ptr

    def run_main(self, *, max_insns=2_000_000) -> int:
        syms = {
            name: val for name, val, _sz, _info, sec in self.ex.symbol_table(self.ex.sections['.symtab'])
            if name and sec != 0
        }
        main_addr = syms['main']
        self.cpu.reg_write(UC_ARM_REG_SP, self.stack_base + 0x20000 - 16)
        self.cpu.reg_write(UC_ARM_REG_LR, self.exit_return_stub)
        self.cpu.reg_write(UC_ARM_REG_R0, 0)
        self.cpu.reg_write(UC_ARM_REG_R1, 0)
        self.cpu.emu_start(main_addr, 0, count=max_insns)
        assert len(self.exits) == 1, f'expected single exit, got {self.exits}'
        assert not self.fds, f'leaked fds: {self.fds}'
        assert not self.allocs, f'leaked allocations: {self.allocs}'
        return self.exits[0]


def test_mfi_cert(cert_elf: Path):
    cert_blob = bytes(((i * 37 + 11) & 0xff) or 1 for i in range(640))

    # 1. Happy path via /eso/lib/libairplay.so with partial write(3, ...) = 100 B chunks
    h1 = StandaloneArmHarness(
        cert_elf,
        dl_map={'/eso/lib/libairplay.so': ['APSMFiPlatform_CopyCertificate']},
        fd3_chunk=100,
        copy_cert_fn=lambda: (0, cert_blob, len(cert_blob)),
    )
    assert h1.run_main() == 0
    assert bytes(h1.fd3_out) == cert_blob
    assert h1.copy_cert_calls == 1
    assert len(h1.freed) == 1 and not h1.dlclose_calls
    logs1 = ''.join(h1.logs)
    assert 'P0916_MFI_PROBE_STARTED\n' in logs1
    assert f'P0916_MFI_CERT_BYTES=0x{len(cert_blob):08x}\n' in logs1
    assert 'P0916_MFI_CERT_RESULT=PASS\n' in logs1
    assert cert_blob[:16].hex() not in logs1.lower()

    # 2. dlopen fallback: /eso/lib opens without symbol -> dlclose -> /mnt/app/eso/lib succeeds
    h2 = StandaloneArmHarness(
        cert_elf,
        dl_map={
            '/eso/lib/libairplay.so': [],
            '/mnt/app/eso/lib/libairplay.so': ['APSMFiPlatform_CopyCertificate'],
        },
        copy_cert_fn=lambda: (0, cert_blob, len(cert_blob)),
    )
    assert h2.run_main() == 0
    assert [p for p, _ in h2.dlopen_calls] == ['/eso/lib/libairplay.so', '/mnt/app/eso/lib/libairplay.so']
    assert len(h2.dlclose_calls) == 1
    assert bytes(h2.fd3_out) == cert_blob

    # 3. WCP_AIRPLAY_LIB override: uses only override path
    h3 = StandaloneArmHarness(
        cert_elf,
        env_map={'WCP_AIRPLAY_LIB': '/custom/libairplay.so'},
        dl_map={
            '/eso/lib/libairplay.so': ['APSMFiPlatform_CopyCertificate'],
            '/custom/libairplay.so': ['APSMFiPlatform_CopyCertificate'],
        },
        copy_cert_fn=lambda: (0, cert_blob, len(cert_blob)),
    )
    assert h3.run_main() == 0
    assert [p for p, _ in h3.dlopen_calls] == ['/custom/libairplay.so']

    # 4. All dlopen fail -> exit 1, DLOPEN_FAIL
    h4 = StandaloneArmHarness(cert_elf, dl_map={})
    assert h4.run_main() == 1
    assert 'P0916_MFI_CERT_RESULT=DLOPEN_FAIL\n' in ''.join(h4.logs)
    assert [p for p, _ in h4.dlopen_calls] == [
        '/eso/lib/libairplay.so', '/mnt/app/eso/lib/libairplay.so', 'libairplay.so'
    ]

    # 5. dlopen succeeds, dlsym fails on all -> dlclose called for each, exit 1, DLSYM_FAIL
    h5 = StandaloneArmHarness(
        cert_elf,
        dl_map={
            '/eso/lib/libairplay.so': [],
            '/mnt/app/eso/lib/libairplay.so': [],
            'libairplay.so': [],
        },
    )
    assert h5.run_main() == 1
    assert len(h5.dlclose_calls) == 3
    assert not h5.open_handles
    assert 'P0916_MFI_CERT_RESULT=DLSYM_FAIL\n' in ''.join(h5.logs)

    # 6. CopyCertificate returns -7 with NULL -> COPY_FAILED
    h6 = StandaloneArmHarness(
        cert_elf,
        dl_map={'/eso/lib/libairplay.so': ['APSMFiPlatform_CopyCertificate']},
        copy_cert_fn=lambda: (-7, None, 0),
    )
    assert h6.run_main() == 1
    logs6 = ''.join(h6.logs)
    assert 'P0916_MFI_CERT_STATUS=0xfffffff9\n' in logs6
    assert 'P0916_MFI_CERT_RESULT=COPY_FAILED\n' in logs6

    # 7. Invalid results & fd 3 failures (all must free without leak)
    bad_cases = (
        ((0, None, 640), False, 'P0916_MFI_CERT_RESULT=INVALID_RESULT\n', 0),
        ((0, b'', 0), False, 'P0916_MFI_CERT_RESULT=INVALID_RESULT\n', 1),
        ((0, bytes(640), 640), False, 'P0916_MFI_CERT_RESULT=INVALID_RESULT\n', 1),
        ((0, b'x' * 1025, 1025), False, 'P0916_MFI_CERT_RESULT=SESSION_PREPARE_FAIL\n', 1),
        ((0, cert_blob, len(cert_blob)), True, 'P0916_MFI_CERT_RESULT=SESSION_PREPARE_FAIL\n', 1),
    )
    for res_tuple, fd3_fail, expected_log, expected_freed in bad_cases:
        hx = StandaloneArmHarness(
            cert_elf,
            dl_map={'/eso/lib/libairplay.so': ['APSMFiPlatform_CopyCertificate']},
            fd3_fail=fd3_fail,
            copy_cert_fn=lambda r=res_tuple: r,
        )
        assert hx.run_main() == 1
        assert len(hx.freed) == expected_freed
        assert expected_log in ''.join(hx.logs)

    print('PASS: mfi_cert Unicorn ARM32 (SCTLR.A=1) passed all 11 scenarios.')


def test_mfi_signer(signer_elf: Path):
    challenge = bytes(range(20))
    expected_sig = bytes((255 - i) for i in range(128))
    responses = []
    sign_mode = {'fn': lambda d: (0, expected_sig, 128)}

    def multi_req_flow(h: StandaloneArmHarness):
        t = h.ticks
        if t == 1:
            assert READY_PATH in h.files
            assert len(h.dlopen_calls) == 1 and len(h.dlsym_calls) == 1
            h.files[REQ_PATH] = bytearray(struct.pack('<III20s', REQ_MAGIC, 7, 0, challenge))
            h.files[GO_PATH] = bytearray()
        elif t == 2:
            assert DONE_PATH in h.files and RSP_PATH in h.files
            assert GO_PATH not in h.files and REQ_PATH not in h.files
            responses.append(bytes(h.files.pop(RSP_PATH)))
            h.files.pop(DONE_PATH)
            # gen=8: error -7 with NULL output
            sign_mode['fn'] = lambda d: (-7, None, 0)
            h.files[REQ_PATH] = bytearray(struct.pack('<III20s', REQ_MAGIC, 8, 0, challenge))
            h.files[GO_PATH] = bytearray()
        elif t == 3:
            responses.append(bytes(h.files.pop(RSP_PATH)))
            h.files.pop(DONE_PATH)
            # gen=9: all-zero 128 B (must reject and free)
            sign_mode['fn'] = lambda d: (0, bytes(128), 128)
            h.files[REQ_PATH] = bytearray(struct.pack('<III20s', REQ_MAGIC, 9, 0, challenge))
            h.files[GO_PATH] = bytearray()
        elif t == 4:
            responses.append(bytes(h.files.pop(RSP_PATH)))
            h.files.pop(DONE_PATH)
            # gen=10: wrong-length 64 B (must reject and free)
            sign_mode['fn'] = lambda d: (0, b'\xaa' * 64, 64)
            h.files[REQ_PATH] = bytearray(struct.pack('<III20s', REQ_MAGIC, 10, 0, challenge))
            h.files[GO_PATH] = bytearray()
        elif t == 5:
            responses.append(bytes(h.files.pop(RSP_PATH)))
            h.files.pop(DONE_PATH)
            # Bad magic request (must log BAD_REQ and NOT call CreateSignature)
            h.files[REQ_PATH] = bytearray(struct.pack('<III20s', 0xdeadbeef, 11, 0, challenge))
            h.files[GO_PATH] = bytearray()
        elif t == 6:
            assert DONE_PATH not in h.files and RSP_PATH not in h.files
            h.files[STOP_PATH] = bytearray()

    # 1. Full multi-request IPC flow
    h1 = StandaloneArmHarness(
        signer_elf,
        dl_map={'/eso/lib/libairplay.so': ['APSMFiPlatform_CreateSignature']},
        create_sig_fn=lambda d: sign_mode['fn'](d),
        on_usleep=multi_req_flow,
    )
    assert h1.run_main() == 0
    assert READY_PATH not in h1.files and STOP_PATH not in h1.files
    assert len(h1.sign_calls) == 4
    assert len(h1.freed) == 3  # gen=7, 9, 10 allocated and freed; gen=8 was NULL
    assert len(responses) == 4
    assert struct.unpack('<IIIiI128s', responses[0]) == (RSP_MAGIC, 7, 0, 0, 128, expected_sig)
    assert struct.unpack('<IIIiI128s', responses[1]) == (RSP_MAGIC, 8, 0, -7, 0, bytes(128))
    assert struct.unpack('<IIIiI128s', responses[2]) == (RSP_MAGIC, 9, 0, -1, 0, bytes(128))
    assert struct.unpack('<IIIiI128s', responses[3]) == (RSP_MAGIC, 10, 0, -1, 0, bytes(128))
    logs1 = ''.join(h1.logs)
    assert 'P0916_MFI_SIGNER_HELPER_STARTED\n' in logs1
    assert 'P0916_MFI_SIGNER_HELPER_RESULT=PASS\n' in logs1
    assert 'P0916_MFI_SIGNER_HELPER_RESULT=FAIL\n' in logs1
    assert 'P0916_MFI_SIGNER_HELPER_BAD_REQ\n' in logs1
    assert 'P0916_MFI_SIGNER_HELPER_STOPPED\n' in logs1
    assert challenge.hex() not in logs1.lower()
    assert expected_sig[:8].hex() not in logs1.lower()

    # 2. dlopen fallback (/eso/lib missing -> /mnt/app/eso/lib dlsym miss + dlclose -> libairplay.so ok)
    fallback_rsp = []

    def fallback_flow(h: StandaloneArmHarness):
        if h.ticks == 1:
            assert READY_PATH in h.files
            h.files[REQ_PATH] = bytearray(struct.pack('<III20s', REQ_MAGIC, 1, 0, challenge))
            h.files[GO_PATH] = bytearray()
        elif h.ticks == 2:
            fallback_rsp.append(bytes(h.files.pop(RSP_PATH)))
            h.files.pop(DONE_PATH)
            h.files[STOP_PATH] = bytearray()

    h2 = StandaloneArmHarness(
        signer_elf,
        dl_map={
            '/mnt/app/eso/lib/libairplay.so': [],
            'libairplay.so': ['APSMFiPlatform_CreateSignature'],
        },
        create_sig_fn=lambda d: (0, expected_sig, 128),
        on_usleep=fallback_flow,
    )
    assert h2.run_main() == 0
    assert [p for p, _ in h2.dlopen_calls] == [
        '/eso/lib/libairplay.so', '/mnt/app/eso/lib/libairplay.so', 'libairplay.so'
    ]
    assert len(h2.dlclose_calls) == 1
    assert struct.unpack('<IIIiI128s', fallback_rsp[0]) == (RSP_MAGIC, 1, 0, 0, 128, expected_sig)

    # 3. dlopen fail -> exit 1, DLOPEN_FAIL, signer.ready NOT created
    h3 = StandaloneArmHarness(signer_elf, dl_map={})
    assert h3.run_main() == 1
    assert READY_PATH not in h3.files
    assert 'P0916_MFI_SIGNER_HELPER_DLOPEN_FAIL\n' in ''.join(h3.logs)

    # 4. dlsym fail -> dlclose called, exit 1, DLSYM_FAIL, signer.ready NOT created
    h4 = StandaloneArmHarness(
        signer_elf,
        dl_map={
            '/eso/lib/libairplay.so': [],
            '/mnt/app/eso/lib/libairplay.so': [],
            'libairplay.so': [],
        },
    )
    assert h4.run_main() == 1
    assert len(h4.dlclose_calls) == 3 and not h4.open_handles
    assert READY_PATH not in h4.files
    assert 'P0916_MFI_SIGNER_HELPER_DLSYM_FAIL\n' in ''.join(h4.logs)

    # 5. signer.ready open failure -> exit 1, READY_FAIL
    h5 = StandaloneArmHarness(
        signer_elf,
        dl_map={'/eso/lib/libairplay.so': ['APSMFiPlatform_CreateSignature']},
        fail_open_paths={READY_PATH},
    )
    assert h5.run_main() == 1
    assert READY_PATH not in h5.files
    assert 'P0916_MFI_SIGNER_HELPER_READY_FAIL\n' in ''.join(h5.logs)

    print('PASS: mfi_signer Unicorn ARM32 (SCTLR.A=1) passed all 5 scenarios (incl. multi-req IPC, fallback, error paths).')


def main():
    repo = Path(__file__).resolve().parents[1]
    cert_elf, signer_elf = build_mfi_tools(
        repo / 'local' / 'mfi_cert',
        repo / 'local' / 'mfi_signer',
    )
    test_mfi_cert(cert_elf)
    test_mfi_signer(signer_elf)


if __name__ == '__main__':
    main()
