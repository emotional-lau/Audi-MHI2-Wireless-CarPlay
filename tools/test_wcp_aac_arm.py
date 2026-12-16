"""Run the actual ELF AAC entry points and wireless relay loop on a strict ARM32 CPU."""
import struct

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_CP_REG, UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP,
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
)

from p0916_arm_calls import Exec


BASE, STUB, IO, HEAP, STACK = 0x100000, 0x300000, 0x310000, 0x400000, 0x800000
TOP = STACK + 0x20000 - 64
GPR = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)


def strict_arm(cpu):
    sctlr = (15, 0, 0, 1, 0, 0, 0)
    cpu.reg_write(UC_ARM_REG_CP_REG, (*sctlr, cpu.reg_read(UC_ARM_REG_CP_REG, sctlr) | 2))
    assert cpu.reg_read(UC_ARM_REG_CP_REG, sctlr) & 2

    def aligned(arm, access, addr, size, value, user):
        if addr % min(size, 4):
            raise AssertionError(f'unaligned {size}-byte access at {addr:#x}, pc={arm.reg_read(UC_ARM_REG_PC):#x}')

    cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, aligned)


class AudioCPU:
    def __init__(self, path):
        self.cpu = c = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        strict_arm(c)
        elf = Exec(path)
        self.symbols = {n: BASE + a for n, a, _, _, s in elf.symbol_table(elf.sections['.symtab']) if s}
        assert not any(n.startswith(('AACInitDecoder', 'AACDecode', 'aacDecoder_')) for n in self.symbols)
        c.mem_map(BASE, 0x200000)
        for addr, off, size, _ in elf.loads:
            c.mem_write(BASE + addr, elf.data[off:off+size])
        c.mem_map(STUB, 0x1000)
        c.mem_write(STUB, struct.pack('<I', 0xe12fff1e) * 1024)  # bx lr
        c.mem_map(IO, 0x10000)
        c.mem_map(HEAP, 0x300000)
        c.mem_map(STACK, 0x20000)
        c.mem_write(STACK, b'\xa5' * (TOP - STACK))
        self.alloc = {}
        self.cursor = HEAP
        self.peak = 0
        self.queue = []
        self.sent = []
        self.messages = []
        self.stubs = {}
        for _, _, addr, kind, name in elf.imports():
            slot = BASE + addr
            if kind == 23:  # R_ARM_RELATIVE
                self.put(slot, BASE + self.word(slot))
            elif kind in (21, 22):
                self.put(slot, self.stub(name))
            else:
                raise AssertionError((kind, name))
        c.hook_add(UC_HOOK_CODE, self.trap, begin=STUB, end=STUB + 0xfff)

    def put(self, addr, value):
        self.cpu.mem_write(addr, struct.pack('<I', value))

    def word(self, addr):
        return struct.unpack('<I', self.cpu.mem_read(addr, 4))[0]

    def stub(self, name):
        addr = STUB + 4 * (len(self.stubs) + 1)
        self.stubs[addr] = name
        return addr

    def trap(self, cpu, pc, size, user):
        name = self.stubs[pc]
        a, b, n = (cpu.reg_read(reg) for reg in GPR[:3])
        ret = 0
        if name in ('calloc', 'malloc'):
            length = a * b if name == 'calloc' else a
            ret = self.cursor
            self.cursor += (length + 15) & ~15
            assert self.cursor <= HEAP + 0x300000 and length
            self.alloc[ret] = length
            self.peak = max(self.peak, sum(self.alloc.values()))
            if name == 'malloc':
                cpu.mem_write(ret, b'\xcc' * length)
        elif name == 'free':
            if a:
                self.alloc.pop(a)
        elif name in ('memcpy', 'memmove', 'memset'):
            assert n < 0x200000
            if n:
                cpu.mem_write(a, bytes([b & 255])*n if name == 'memset' else bytes(cpu.mem_read(b, n)))
            ret = a
        elif name == 'memcmp':
            ret = int(cpu.mem_read(a, n) != cpu.mem_read(b, n))
        elif name == 'clock_gettime':
            cpu.mem_write(b, struct.pack('<II', 2, 0))
        elif name == 'socket':
            ret = 10
        elif name == 'log':
            self.messages.append(bytes(cpu.mem_read(a, 96)).split(b'\0')[0])
        elif name == 'poll':
            if self.queue:
                cpu.mem_write(a + 6, b'\x01\x00')
                ret = 1
            elif n:  # Encrypted packets drained. End at the next outer poll.
                self.drained = True
                cpu.emu_stop()
        elif name == 'recvfrom':
            packet = self.queue.pop(0)
            assert len(packet) <= n
            cpu.mem_write(b, packet)
            ret = len(packet)
        elif name == 'sendto':
            self.sent.append(bytes(cpu.mem_read(b, n)))
            ret = n
        elif name not in ('pthread_mutex_lock', 'pthread_mutex_unlock', 'pthread_create',
                           'pthread_join', 'bind', 'setsockopt', 'close', 'dlsym'):
            raise AssertionError(f'unexpected import in audio path: {name}')
        cpu.reg_write(UC_ARM_REG_R0, ret)

    def call(self, name, *args):
        c = self.cpu
        for reg, value in zip(GPR, args):
            c.reg_write(reg, value)
        for i, value in enumerate(args[4:]):
            self.put(TOP + 4*i, value)
        c.reg_write(UC_ARM_REG_SP, TOP)
        c.reg_write(UC_ARM_REG_LR, STUB)
        self.drained = False
        c.emu_start(self.symbols[name], STUB, count=20000000)
        if name == 'relay_thread_main':
            assert self.drained and not self.queue
        else:
            assert c.reg_read(UC_ARM_REG_PC) == STUB, name
            assert c.reg_read(UC_ARM_REG_SP) == TOP, name
        return c.reg_read(UC_ARM_REG_R0)

    def stack_used(self):
        return len(bytes(self.cpu.mem_read(STACK, TOP-STACK)).lstrip(b'\xa5'))


def verify_arm_aac(path, blocks, reference, seal_rtp):
    vm = AudioCPU(path)
    c = vm.cpu
    dec = vm.call('wcp_aac_dec_create', 48000, 2)
    assert dec
    init_bytes = sum(vm.alloc.values())
    out, frames = IO + 0x2000, IO + 0x4000
    for i, block in enumerate(blocks[:6]):
        ptr = IO + ((i-1) % 4)
        c.mem_write(ptr, block)
        vm.put(out + 4096, 0x13572468)
        vm.put(frames, 99)
        rc = vm.call('wcp_aac_dec_decode', dec, ptr, len(block), out, 2048, frames)
        assert rc == 0 and vm.word(frames) == (1024 if i else 0), (i, rc, vm.word(frames))
        assert vm.word(out + 4096) == 0x13572468
        if i:
            assert c.mem_read(out, 4096) == struct.pack('<2048h', *reference[(i-1)*2048:i*2048])
    vm.call('wcp_aac_dec_destroy', dec)
    assert not vm.alloc, 'leak after decoder destroy'
    print(f'PASS: strict ARM AAC offsets 0..3, host PCM match, heap init={init_bytes}, peak={vm.peak} bytes')

    # Exercise production process_decoded_packet (inlined), including its logs and FLUSH.
    key = bytes(range(32))
    c.mem_write(IO, key)
    c.mem_write(IO + 128, struct.pack('<5I', *(vm.stub(n) for n in ('log', 'bind', 'recvfrom', 'sendto', 'close'))))
    vm.call('wcp_audio_relay_init', IO + 128)
    jb = IO + 0x5000
    c.mem_write(jb + 0x601, b'\x01')  # media jitter buffer is pre-filling
    assert vm.call('wcp_audio_relay_start', 0, 102, 0x00800000, 0, 7070, 7072, 2, jb, IO, IO) == 0
    ring, = [addr for addr, size in vm.alloc.items() if size == 196608 * 4]

    def feed(seq, first, count):
        data = [blocks[i % len(blocks)] for i in range(first, first + count)]
        headers = struct.pack('>H', 16*count) + b''.join(struct.pack('>H', len(b) << 3) for b in data)
        payload = headers + b''.join(data)
        vm.queue.append(seal_rtp(key, 0x60, seq, first*1024, 0x102, seq, payload))
        vm.call('relay_thread_main', 0)
        assert not any(b'_ERR' in m for m in vm.messages), vm.messages

    feed(1, 0, 1)
    assert not any(b'DEC_FIRST' in m for m in vm.messages)
    feed(2, 1, 2)
    assert sum(b'DEC_FIRST' in m for m in vm.messages) == 1
    assert c.mem_read(ring, 8192) == struct.pack('<4096h', *reference[:4096])
    vm.call('wcp_audio_relay_flush', 0)
    feed(3, 3, 1)
    assert c.mem_read(ring, 4096) == struct.pack('<2048h', *reference[4096:6144])
    assert sum(b'DEC_FIRST' in m for m in vm.messages) == 1
    for i in range(10):
        feed(4 + i, 4 + i*3, 3)
    assert not vm.sent, 'transmission before 32768 frames'
    feed(14, 34, 1)
    assert len(vm.sent) == 40  # initial 10240 frames, in 256-frame packets
    for i, packet in enumerate(vm.sent):
        assert struct.unpack_from('>I', packet, 4)[0] == 3*1024 + i*256
        assert packet[12:] == struct.pack('>512h', *reference[4096+i*512:4096+(i+1)*512])
    vm.call('wcp_audio_relay_stop_all')
    assert vm.stack_used() < 65536
    print(f'PASS: encrypted RFC 3640 1/2 AU, priming, FLUSH, observed ARM stack={vm.stack_used()} bytes')
