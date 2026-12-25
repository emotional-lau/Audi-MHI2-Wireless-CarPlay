"""Exercise the built ARM32 wcp_patch ELF under Unicorn with memory-only file I/O."""

import argparse
from hashlib import sha1
from io import BytesIO
from pathlib import Path
import struct
import sys

tools_dir = str(Path(__file__).resolve().parent)
if tools_dir not in sys.path:
    sys.path.insert(0, tools_dir)

from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MODE_ARM
from unicorn.arm_const import (
    UC_ARM_REG_CP_REG, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_SP,
)

from build_btstack_probe import PAGE, align, read_segments
from build_wcp_patch import (
    BUILD_DIR, HEADER, LITERAL, MAGIC, OUTPUT, PROFILES, RECORD, ZERO,
    default_patch_output, get_patch_profiles, make_patch,
)
from p0916_arm_calls import Exec
from wcp_profiles import ALL_PROFILES


STUB = 0x71000000
ARGV = STUB + PAGE
STACK = 0x200000
O_EXCLUSIVE_STAGE = 0o2000 | 0o400 | 2  # QNX O_EXCL | O_CREAT | O_RDWR


class PatchRun:
    """Run main(argc,argv). Only libc I/O and memory imports are simulated."""

    def __init__(self, elf: Exec, stock: bytes, patch: bytes, *, existing=None,
                 fault=None, chunk=4096, check_align: bool = False):
        self.files = {'stock': BytesIO(stock), 'delta': BytesIO(patch)}
        if existing is not None:
            self.files['stage'] = BytesIO(existing)
        self.fds = {}
        self.fault = fault
        self.chunk = chunk
        self.check_align = check_align
        self.align_checked = 0
        self.created = False
        self.synced = False
        self.readback = 0
        self.rc = None
        cpu = self.cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        sctlr = (15, 0, 0, 1, 0, 0, 0)
        cpu.reg_write(UC_ARM_REG_CP_REG, (*sctlr, cpu.reg_read(UC_ARM_REG_CP_REG, sctlr) | 2))
        assert cpu.reg_read(UC_ARM_REG_CP_REG, sctlr) & 2
        pages = set()
        for seg in read_segments(elf.data):
            if seg.kind != 1:
                continue
            for pg in range(seg.address & -PAGE, align(seg.address + seg.memory_size), PAGE):
                if pg not in pages:
                    cpu.mem_map(pg, PAGE)
                    pages.add(pg)
            cpu.mem_write(seg.address, elf.data[seg.offset:seg.offset + seg.file_size])
        self.main = next(addr for name, addr, _, _, sec in elf.symbol_table(elf.sections['.symtab'])
                         if name == 'main' and sec)
        cpu.mem_map(STACK, 0x20000)
        cpu.mem_map(STUB, 2 * PAGE)
        self.stubs = {STUB: 'return'}
        for _, _, addr, kind, name in elf.imports():
            if kind in (21, 22):  # R_ARM_GLOB_DAT / R_ARM_JUMP_SLOT
                ptr = STUB + 4 * len(self.stubs)
                self.stubs[ptr] = name
                cpu.mem_write(addr, struct.pack('<I', ptr))
        cpu.hook_add(UC_HOOK_CODE, self.trap, begin=STUB, end=STUB + PAGE - 1)
        if check_align:
            def check_mem_align(arm, access, address, size, value, user):
                self.align_checked += 1
                if address % min(size, 4):
                    pc = arm.reg_read(UC_ARM_REG_PC)
                    raise AssertionError(f'{size}-byte unaligned access to {address:#x} at {pc:#x}')
            cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, check_mem_align)

    def trap(self, cpu, pc, size, user):
        name = self.stubs[pc]
        a, b, n = (cpu.reg_read(reg) for reg in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2))
        if name in ('return', 'exit'):
            self.rc = a
            cpu.emu_stop()
            return
        ret = self.libc(name, a, b, n)
        cpu.reg_write(UC_ARM_REG_R0, ret & 0xffffffff)
        cpu.reg_write(UC_ARM_REG_PC, cpu.reg_read(UC_ARM_REG_LR))

    def libc(self, name, a, b, n):
        cpu = self.cpu
        if name == 'memcmp':
            left, right = cpu.mem_read(a, n), cpu.mem_read(b, n)
            return (left > right) - (left < right)
        if name == 'memset':
            cpu.mem_write(a, bytes([b & 255]) * n)
            return a
        if name in ('open', 'unlink'):
            path = bytes(cpu.mem_read(a, 32)).split(b'\0', 1)[0].decode('ascii')
            if name == 'unlink':
                assert self.created and path == 'stage'
                del self.files[path]
                return 0
            if b == O_EXCLUSIVE_STAGE:
                assert n == 0o600
                if path in self.files:
                    return -1
                assert path == 'stage'
                self.files[path] = BytesIO()
                self.created = True
            else:
                assert b == 0 and path in ('stock', 'delta')
                if self.fault == 'open-' + path:
                    return -1
            fd = 3 + len(self.fds)
            self.fds[fd] = path
            return fd
        path = self.fds[a]
        file = self.files[path]
        if name == 'read':
            if path == 'stage':
                assert self.synced
            data = file.read(min(self.chunk, n))
            if data:
                cpu.mem_write(b, data)
            if path == 'stage':
                self.readback += len(data)
            return len(data)
        if name == 'write':
            assert path == 'stage' and not self.synced
            if self.fault == 'write' and file.tell() > 0:
                return -1
            return file.write(cpu.mem_read(b, min(self.chunk, n)))
        if name == 'lseek':
            assert n == 0
            if self.fault == 'seek':
                return -1
            return file.seek(b)
        if name == 'fsync':
            assert path == 'stage'
            if self.fault == 'fsync':
                return -1
            self.synced = True
            if self.fault == 'corrupt-on-disk':
                file.getbuffer()[0] ^= 1
            return 0
        if name == 'close':
            del self.fds[a]
            return -1 if path == 'stage' and self.fault == 'close' else 0
        raise AssertionError(f'unhandled import {name}')

    def run(self, expected, *, destination='stage'):
        cpu = self.cpu
        ptrs = []
        for i, arg in enumerate(('wcp_patch', 'stock', 'delta', destination)):
            ptrs.append(ARGV + 64 * (i + 1))
            cpu.mem_write(ptrs[-1], arg.encode('ascii') + b'\0')
        cpu.mem_write(ARGV, struct.pack('<5I', *ptrs, 0))
        cpu.reg_write(UC_ARM_REG_SP, STACK + 0x20000 - 16)
        cpu.reg_write(UC_ARM_REG_LR, STUB)
        cpu.reg_write(UC_ARM_REG_R0, len(ptrs))
        cpu.reg_write(UC_ARM_REG_R1, ARGV)
        cpu.emu_start(self.main, 0, timeout=90_000_000)
        assert self.rc == expected, (self.fault, self.rc, expected)
        assert not self.fds, self.fds
        if self.check_align:
            assert self.align_checked > 0
        if expected == 0:
            result = self.files['stage'].getvalue()
            assert self.synced and self.readback == len(result)
            return result
        if expected <= 5:
            assert not self.created
        if self.created:
            assert 'stage' not in self.files, 'partial output survived failure'


def test_io(elf):
    total_checked = 0

    def run_checked(*args, expected=0, destination='stage', **kwargs):
        nonlocal total_checked
        job = PatchRun(*args, check_align=True, **kwargs)
        out = job.run(expected, destination=destination)
        total_checked += job.align_checked
        return job, out

    src = bytes(range(63))
    dst = src[:20] + b'changed' + src[27:]
    patch = make_patch(src, dst)
    assert run_checked(elf, src, patch, chunk=3)[1] == dst
    # Non-ELF shrinking and growing (including ZERO run) inputs via make_patch
    shrink_dst = src[:20]
    assert run_checked(elf, src, make_patch(src, shrink_dst), chunk=5)[1] == shrink_dst
    for data, delta, rc in [
        (src, b'X' + patch[1:], 3), (src, patch[:50], 3),
        (src[:-1], patch, 4), (src + b'x', patch, 4), (b'X' + src[1:], patch, 4),
        (src, patch[:-1], 6), (src, patch + b'x', 6),
        (src, patch[:68] + RECORD.pack(LITERAL, 7) + b'x', 6),
        (src, patch[:76] + b'X' + patch[77:], 8),
    ]:
        run_checked(elf, data, delta, expected=rc)
    for tag, length in [(0, 0), (1, len(src)), (0xfffffff0, 32), (ZERO, 0xffffffff)]:
        run_checked(elf, src, patch[:60] + RECORD.pack(tag, length) + patch[68:], expected=6)
    for fault, rc in [('open-stock', 2), ('open-delta', 2), ('write', 7), ('seek', 7),
                      ('fsync', 7), ('corrupt-on-disk', 8), ('close', 7)]:
        run_checked(elf, src, patch, expected=rc, fault=fault, chunk=7)
    for path in ('stock', 'delta', 'stage'):
        job, _ = run_checked(elf, src, patch, expected=5, existing=b'keep', destination=path)
        assert job.files['stock'].getvalue() == src
        assert job.files['delta'].getvalue() == patch
        assert job.files['stage'].getvalue() == b'keep'
    # Exercise both SHA-1 padding paths and a zero run spanning multiple buffers.
    blob = bytes(range(256)) * 16
    target = blob + bytes(8248)
    delta = make_patch(blob, target)
    assert HEADER.unpack_from(delta)[3] == 2
    assert RECORD.unpack_from(delta, 60 + 8)[0] == ZERO
    assert run_checked(elf, blob, delta, chunk=127)[1] == target
    print(f'PASS: short I/O, digest boundaries, malformed patches, no-clobber, cleanup and strict align ({total_checked} accesses)', flush=True)


def test_profile_patches(elf, app_image, *, profile: str = 'p0916', patch_dir: Path | None = None,
                         candidates_dir: Path | None = None):
    patch_profiles = get_patch_profiles(profile)
    pdir = patch_dir if patch_dir is not None else default_patch_output(profile)
    cdir = candidates_dir if candidates_dir is not None else BUILD_DIR
    total = 0
    for p in patch_profiles:
        stock, baseline = p.inputs(app_image, cdir)
        patch = (pdir / f'{p.name}.wcpatch').read_bytes()
        assert patch == make_patch(stock, baseline), f'{p.name}: non-reproducible patch'
        result = PatchRun(elf, stock, patch).run(0)
        assert result == baseline, f'{p.name}: reconstructed output differs from approved candidate'
        assert sha1(result).hexdigest() == p.candidate_sha1
        print(f'PASS: [{profile}] {p.name} {len(patch)} -> {len(result)} bytes, exact match', flush=True)
        total += len(patch)
    print(f'PASS: 3/3 {profile} exact match, total {total} bytes (strict align verified in test_io)')


def test_p0916(elf, app_image, *, patch_dir=OUTPUT, candidates_dir=BUILD_DIR):
    test_profile_patches(elf, app_image, profile='p0916', patch_dir=patch_dir, candidates_dir=candidates_dir)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app_image', type=Path, help='local stock export containing eso/bin/apps or flat stock binaries')
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--patch-dir', type=Path, default=None)
    parser.add_argument('--candidates-dir', type=Path, default=None)
    args = parser.parse_args()
    pdir = args.patch_dir if args.patch_dir is not None else default_patch_output(args.profile)
    image = Exec(pdir / 'wcp_patch')
    test_io(image)
    test_profile_patches(image, args.app_image, profile=args.profile, patch_dir=pdir, candidates_dir=args.candidates_dir)
