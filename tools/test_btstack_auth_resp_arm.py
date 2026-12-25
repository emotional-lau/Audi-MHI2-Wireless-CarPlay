"""Run the grafted P0916 auth-response btstack binary (and optional mfi_signer) in Unicorn ARM."""

import argparse
from pathlib import Path
import struct

from unicorn import (
    Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
    UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE,
)
from unicorn.arm_const import (
    UC_ARM_REG_CP_REG, UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0,
    UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
    UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10,
    UC_ARM_REG_R11, UC_ARM_REG_R12, UC_ARM_REG_SP,
)

from build_btstack_probe import (
    EIR_SITE, PAGE, START_RESUME, START_SITE, STOP_SITES, STOCK_SHUTDOWN, align, read_segments,
)
from wcp_profiles import ALL_PROFILES, resolve_profile

STOCK_LIBRARY = b'/eso/lib/libairplay.so'
_ACTIVE_BT_PROFILE = 'p0916'

BT_BLUESDK_ADDRS: dict[str, dict[str, int]] = {
    'p0916': {
        'bt_global_bdc_head': 0x2d65d4,
        'RF_Register': 0x277a18,
        'SDP_AddRecord': 0x207244,
        'SDP_RemoveRecord': 0x2071c4,
        'RF_Deregister': 0x2779b4,
        'RF_Accept': 0x27733c,
        'RF_Credit': 0x27715c,
        'RF_MaxPayload': 0x277074,
        'RF_Disconnect': 0x2773f8,
        'ME_ForceDisconnectLinkWithReason': 0x1dd24c,
        'RF_Send': 0x2771f8,
        'CMGR_RegisterHandler': 0x243574,
        'CMGR_DeregisterHandler': 0x243248,
        'CMGR_CreateDataLink': 0x24352c,
        'CMGR_RemoveDataLink': 0x243160,
        'CMGR_GetRemoteDevice': 0x242670,
        'ME_FindDevice': 0x1da914,
        'SDP_Query': 0x1d0c08,
        'OS_LockStack': 0x27a12c,
        'OS_UnlockStack': 0x27a0a0,
        'RF_OpenClientChannel': 0x2774c4,
        'EIR_Refresh': 0x1db4c8,
        'ME_ReadLocalBdAddr': 0x1db6c8,
        'EVM_ScheduleTask': 0x1e4cf4,
        'EVM_StartTimer': 0x1e4f10,
        'EVM_CancelTimer': 0x1e4bdc,
    },
    'k0730_052prod': {
        'bt_global_bdc_head': 0x2db164,
        'RF_Register': 0x27c054,
        'SDP_AddRecord': 0x20adbc,
        'SDP_RemoveRecord': 0x20ad3c,
        'RF_Deregister': 0x27bff0,
        'RF_Accept': 0x27b978,
        'RF_Credit': 0x27b798,
        'RF_MaxPayload': 0x27b6b0,
        'RF_Disconnect': 0x27ba34,
        'ME_ForceDisconnectLinkWithReason': 0x1e0dc4,
        'RF_Send': 0x27b834,
        'CMGR_RegisterHandler': 0x247bc4,
        'CMGR_DeregisterHandler': 0x247898,
        'CMGR_CreateDataLink': 0x247b7c,
        'CMGR_RemoveDataLink': 0x2477b0,
        'CMGR_GetRemoteDevice': 0x246cc0,
        'ME_FindDevice': 0x1de48c,
        'SDP_Query': 0x1d4798,
        'OS_LockStack': 0x27e55c,
        'OS_UnlockStack': 0x27e4d0,
        'RF_OpenClientChannel': 0x27bb00,
        'EIR_Refresh': 0x1df040,
        'ME_ReadLocalBdAddr': 0x1df240,
        'EVM_ScheduleTask': 0x1e886c,
        'EVM_StartTimer': 0x1e8a88,
        'EVM_CancelTimer': 0x1e8754,
    },
}
BT_BLUESDK_ADDRS['au57x_k3663'] = dict(BT_BLUESDK_ADDRS['k0730_052prod'])
BT_BLUESDK_ADDRS['au57x_k1006_2'] = dict(BT_BLUESDK_ADDRS['p0916'])
BT_BLUESDK_ADDRS['aug22_mu1438'] = {
    'bt_global_bdc_head': 0x2e6764,
    'RF_Register': 0x24257c,
    'SDP_AddRecord': 0x20be50,
    'SDP_RemoveRecord': 0x20bdd0,
    'RF_Deregister': 0x242518,
    'RF_Accept': 0x241ea0,
    'RF_Credit': 0x241cc0,
    'RF_MaxPayload': 0x241bd8,
    'RF_Disconnect': 0x241f5c,
    'ME_ForceDisconnectLinkWithReason': 0x1e1e58,
    'RF_Send': 0x241d5c,
    'CMGR_RegisterHandler': 0x2534dc,
    'CMGR_DeregisterHandler': 0x2531b0,
    'CMGR_CreateDataLink': 0x253494,
    'CMGR_RemoveDataLink': 0x2530c8,
    'CMGR_GetRemoteDevice': 0x2525d8,
    'ME_FindDevice': 0x1df520,
    'SDP_Query': 0x1d582c,
    'OS_LockStack': 0x2888d4,
    'OS_UnlockStack': 0x288848,
    'RF_OpenClientChannel': 0x242028,
    'EIR_Refresh': 0x1e00d4,
    'ME_ReadLocalBdAddr': 0x1e02d4,
    'EVM_ScheduleTask': 0x1e9900,
    'EVM_StartTimer': 0x1e9b1c,
    'EVM_CancelTimer': 0x1e97e8,
}


def set_active_bt_profile(profile: str) -> str:
    global _ACTIVE_BT_PROFILE
    resolve_profile(profile)
    prev = _ACTIVE_BT_PROFILE
    _ACTIVE_BT_PROFILE = profile
    return prev


def get_bt_test_addrs(profile: str) -> dict:
    bt = resolve_profile(profile).bt
    sdk = BT_BLUESDK_ADDRS[profile]
    addr_to_sym: dict[int, str] = {}
    for va, sym in bt.stock_plt.items():
        addr_to_sym[va] = sym
    addr_to_sym[bt.trace_write_plt] = 'write'
    addr_to_sym[bt.discovery_unlink_plt] = 'unlink'
    for va, sym in bt.auth_resp_plt.items():
        addr_to_sym[va] = sym
    for sym, va in sdk.items():
        if sym != 'bt_global_bdc_head':
            addr_to_sym[va] = sym
    addr_to_sym[bt.stock_shutdown] = 'stock_shutdown'
    return {
        'start_site': bt.start_site,
        'start_resume': bt.start_resume,
        'stop_sites': bt.stop_sites,
        'stock_shutdown': bt.stock_shutdown,
        'eir_site': bt.eir_site,
        'eir_buf_off': 0x308 if profile == 'aug22_mu1438' else 0x31c,
        'eir_len_off': 0x3f8 if profile == 'aug22_mu1438' else 0x40c,
        'bdc_head': sdk['bt_global_bdc_head'],
        'addr_to_sym': addr_to_sym,
    }


REGISTERS = (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
    UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR,
)
STACK = 0x70000000
EVM_SP = STACK + 0x0e000
WORKER_SP = STACK + 0x1e000
OWNER = STACK + 0x20000
RETURN = STACK + 0x30000
PEER_OBJ = STACK + 0x30100
BDC_OBJ = STACK + 0x30200
SDP_RSP_BUF = STACK + 0x30280
EVENT_BUF = STACK + 0x30300
RX_BUF = STACK + 0x30400
BDC_LIST_BASE = STACK + 0x32000
BT_GLOBAL_BDC_HEAD = 0x2d65d4
HEAP_BASE = STACK + 0x40000
HEAP_LIMIT = STACK + 0x80000
FLAG_MASK = 0xf80f0000

RAM_DIR = '/ramdisk/p0916-btstack-trial/'
LOG_PATH = RAM_DIR + 'lifecycle.log'
PUBLISH_PATH = RAM_DIR + 'publish.once'
CERT_PATH = RAM_DIR + 'certificate.once'
SIGN_READY = RAM_DIR + 'signer.ready'
SIGN_STOP = RAM_DIR + 'signer.stop'
SIGN_REQ = RAM_DIR + 'sign.req'
SIGN_GO = RAM_DIR + 'sign.go'
SIGN_RSP = RAM_DIR + 'sign.rsp'
SIGN_DONE = RAM_DIR + 'sign.done'

WCP_BT_MAC_PATH = RAM_DIR + 'wcp_bt_mac.txt'
IAP2_CFG_PATH = '/etc/mm/iap2.cfg'
DIO_JSON_PATH = '/etc/eso/production/dio_manager.json'
SYNTH_LOCAL_BT_MSB = bytes.fromhex('a1b2c3d4e5f6')
SYNTH_IAP2_CFG = (
    b'[accessory]\n'
    b'name=TEST_MMI\n'
    b'model=TEST_MODEL_P0916\n'
    b'manufacturer=TEST_VENDOR\n'
    b'serial=Media_9.9.9.9\n'
    b'firmware_version=1.0.0\n'
    b'hardware_version=2.0.0\n'
    b'current_language=en\n'
    b'supported_languages=en,fr\n'
)
SYNTH_DIO_JSON = (
    b'{\n'
    b'  "iap2": {\n'
    b'    # Runtime identification test fixture\n'
    b'    "accessoryIdentification": {\n'
    b'      "manufacturer": "TEST_VENDOR",\n'
    b'      "firmwareVersion": "TEST_DIO_FW_013"\n'
    b'    }\n'
    b'  }\n'
    b'}\n'
)

DETECT_BYTES = bytes.fromhex('ff550200ee10')


def checksum(data):
    return (-sum(data)) & 0xff


def make_frame(ctrl, seq, ack, session, payload=b''):
    total = 9 + len(payload) + (1 if payload else 0)
    hdr = bytearray([0xff, 0x5a, total >> 8, total & 0xff, ctrl, seq, ack, session, 0])
    hdr[8] = checksum(hdr[:8])
    if not payload:
        return bytes(hdr)
    return bytes(hdr) + payload + bytes([checksum(payload)])


def parse_frame(frame):
    assert len(frame) >= 9 and frame[0] == 0xff and frame[1] == 0x5a
    total = (frame[2] << 8) | frame[3]
    assert total == len(frame)
    assert checksum(frame[:9]) == 0
    payload = frame[9:-1] if len(frame) > 9 else b''
    if payload:
        assert checksum(frame[9:]) == 0
    return frame[4], frame[5], frame[6], frame[7], payload


def csm_msg(msg_id, params=b''):
    length = 6 + len(params)
    return struct.pack('>HHH', 0x4040, length, msg_id) + params


def extract_expected_peer(candidate):
    """Read the 6-byte p0916_expected_peer embedded in patched btstack without printing it."""
    cseg = read_segments(candidate)[5]
    blob = candidate[cseg.offset + PAGE:cseg.offset + cseg.file_size]
    va_base = cseg.address + PAGE
    for i in range(0, len(blob) - 4, 4):
        w = struct.unpack_from('<I', blob, i)[0]
        if (w & 0xfff00fff) == 0xe5d000ee:
            regs = {}
            for j in range(max(0, i - 0x60), i + 4, 4):
                w2 = struct.unpack_from('<I', blob, j)[0]
                va = va_base + j
                if (w2 & 0x0ff00000) == 0x03000000:
                    rd = (w2 >> 12) & 15
                    regs[rd] = ((w2 >> 4) & 0xf000) | (w2 & 0xfff)
                elif (w2 & 0x0ff00000) == 0x03400000:
                    rd = (w2 >> 12) & 15
                    val = ((((w2 >> 4) & 0xf000) | (w2 & 0xfff)) << 16) | regs.get(rd, 0)
                    regs[rd] = val
                    if va_base <= val < va_base + len(blob) - 6:
                        cand = bytes(blob[val - va_base:val - va_base + 6])
                        if not cand.startswith((b'P0916', b'/ram', b'/etc', b'0123')):
                            return cand
                elif (w2 & 0x0f7f0000) == 0x051f0000:
                    imm = w2 & 0xfff
                    lit_va = va + 8 + (imm if (w2 & 0x00800000) else -imm)
                    if va_base <= lit_va < va_base + len(blob) - 4:
                        lit = struct.unpack_from('<I', blob, lit_va - va_base)[0]
                        if va_base <= lit < va_base + len(blob) - 6:
                            cand = bytes(blob[lit - va_base:lit - va_base + 6])
                            if not cand.startswith((b'P0916', b'/ram', b'/etc', b'0123')):
                                return cand
    return None


def read_cstr(arm, addr):
    buf = bytearray()
    while len(buf) < 256:
        b = arm.mem_read(addr + len(buf), 1)[0]
        if b == 0:
            break
        buf.append(b)
    return buf.decode('ascii')


class SharedSignRunner:
    """Optional coupled Unicorn instance executing mfi_signer on shared RAM files."""

    @staticmethod
    def _find_sym_addr(elf_bytes, sym_name):
        e_shoff, = struct.unpack_from('<I', elf_bytes, 32)
        e_shentsz, e_shnum = struct.unpack_from('<HH', elf_bytes, 46)
        shs = [struct.unpack_from('<10I', elf_bytes, e_shoff + i * e_shentsz) for i in range(e_shnum)]
        for sh in shs:
            if sh[1] == 2:  # SHT_SYMTAB
                str_off = shs[sh[6]][4]
                str_end = str_off + shs[sh[6]][5]
                strtab = elf_bytes[str_off:str_end]
                for off in range(sh[4], sh[4] + sh[5], 16):
                    st_name, st_value, _st_size, _st_info, _st_other, st_shndx = struct.unpack_from('<IIIBBH', elf_bytes, off)
                    if st_shndx != 0:
                        name = strtab[st_name:].split(b'\0', 1)[0]
                        if name == sym_name:
                            return st_value
        raise AssertionError(f'symbol {sym_name!r} not found in ELF .symtab')

    def __init__(self, signer_bytes, files, expected_sig):
        self.files = files
        self.expected_sig = expected_sig
        self.cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        segments = read_segments(signer_bytes)
        mapped_pages = set()
        for seg in segments:
            if seg.kind == 1:
                start = seg.address & -PAGE
                end = align(seg.address + seg.memory_size)
                for pg in range(start, end, PAGE):
                    if pg not in mapped_pages:
                        self.cpu.mem_map(pg, PAGE)
                        mapped_pages.add(pg)
                self.cpu.mem_write(seg.address, signer_bytes[seg.offset:seg.offset + seg.file_size])
        dyn = next(s for s in segments if s.kind == 2)
        records = list(struct.iter_unpack('<iI', self.cpu.mem_read(dyn.address, dyn.file_size)))
        tags = dict(records)
        strings = bytes(self.cpu.mem_read(tags[5], tags[10]))

        def name_at(off):
            return strings[off:].split(b'\0', 1)[0]

        needed = [name_at(v) for tag, v in records if tag == 1]
        standalone = needed == [b'libc.so.3']
        if not standalone:
            assert needed == [b'libc.so.3', STOCK_LIBRARY], f'unexpected signer DT_NEEDED: {needed}'
        else:
            sctlr = self.cpu.reg_read(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0))
            self.cpu.reg_write(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, sctlr | 2))

        base = 0x71000000
        self.cpu.mem_map(base, 4 * PAGE)
        self.cpu.reg_write(UC_ARM_REG_SP, base + 4 * PAGE - 16)
        self.heap = base + PAGE
        self.fds = {}
        self.next_fd = 10
        self.allocs = set()
        self.logs = []
        self.exits = []
        self.sign_calls = 0
        self.open_handles = {}
        self.next_handle = 0x50000001

        self.handlers = {}
        next_stub = [base]

        def alloc_stub(name):
            addr = next_stub[0]
            next_stub[0] += 4
            assert next_stub[0] <= base + PAGE
            self.cpu.mem_write(addr, struct.pack('<I', 0xe12fff1e))  # bx lr
            self.handlers[addr] = name
            return addr

        exit_stub = alloc_stub(b'exit')
        dlsym_sig_stub = alloc_stub(b'APSMFiPlatform_CreateSignature') if standalone else None

        if 17 in tags and 18 in tags:
            for slot, info in struct.iter_unpack('<II', self.cpu.mem_read(tags[17], tags[18])):
                rtype = info & 255
                index, = struct.unpack('<I', self.cpu.mem_read(tags[6] + tags[11] * (info >> 8), 4))
                if rtype == 21:
                    self.cpu.mem_write(slot, struct.pack('<I', alloc_stub(name_at(index))))
                elif rtype == 20 and standalone:
                    self.cpu.mem_write(slot, b'\x00' * 4)
                else:
                    raise AssertionError(f'unexpected rel.dyn type {rtype}')
        if standalone and 23 in tags and 2 in tags:
            for slot, info in struct.iter_unpack('<II', self.cpu.mem_read(tags[23], tags[2])):
                assert (info & 255) == 22
                index, = struct.unpack('<I', self.cpu.mem_read(tags[6] + tags[11] * (info >> 8), 4))
                self.cpu.mem_write(slot, struct.pack('<I', alloc_stub(name_at(index))))

        def check_align(arm, access, addr, size, value, user):
            if addr % min(size, 4):
                raise AssertionError(f'SIGNER unaligned {size}B access at {addr:#x}')

        def on_call(arm, addr, size, user):
            name = self.handlers[addr]
            r0, r1, r2, r3 = [arm.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
            ret = 0
            if name in (b'open', b'open64'):
                path = read_cstr(arm, r0)
                if r1 == 0x0080:
                    if path not in self.files:
                        ret = -1
                    else:
                        fd = self.next_fd
                        self.next_fd += 1
                        self.fds[fd] = [path, 'r', 0]
                        ret = fd
                elif r1 == 0x0301:
                    self.files[path] = bytearray()
                    fd = self.next_fd
                    self.next_fd += 1
                    self.fds[fd] = [path, 'w', 0]
                    ret = fd
                else:
                    raise AssertionError(f'unexpected SIGNER {name.decode()} flags {r1:#x}')
            elif name == b'read':
                entry = self.fds[r0]
                data = self.files[entry[0]]
                chunk = bytes(data[entry[2]:entry[2] + r2])
                if chunk:
                    arm.mem_write(r1, chunk)
                entry[2] += len(chunk)
                ret = len(chunk)
            elif name == b'write':
                chunk = bytes(arm.mem_read(r1, r2))
                if r0 == 1:
                    self.logs.append(chunk.decode('ascii'))
                else:
                    self.files[self.fds[r0][0]].extend(chunk)
                ret = len(chunk)
            elif name == b'close':
                del self.fds[r0]
                ret = 0
            elif name == b'unlink':
                ret = 0 if self.files.pop(read_cstr(arm, r0), None) is not None else -1
            elif name == b'usleep':
                arm.reg_write(UC_ARM_REG_R0, 0)
                arm.reg_write(UC_ARM_REG_PC, arm.reg_read(UC_ARM_REG_LR))
                arm.emu_stop()
                return
            elif name == b'getenv':
                ret = 0
            elif name == b'dlopen':
                path = read_cstr(arm, r0)
                h = self.next_handle
                self.next_handle += 4
                self.open_handles[h] = path
                ret = h
            elif name == b'dlsym':
                sym_name = read_cstr(arm, r1)
                if r0 in self.open_handles and sym_name == 'APSMFiPlatform_CreateSignature':
                    ret = dlsym_sig_stub
                else:
                    ret = 0
            elif name == b'dlclose':
                self.open_handles.pop(r0, None)
                ret = 0
            elif name == b'memcpy':
                if r2 > 0:
                    arm.mem_write(r0, bytes(arm.mem_read(r1, r2)))
                ret = r0
            elif name == b'memset':
                if r2 > 0:
                    arm.mem_write(r0, bytes([r1 & 0xff]) * r2)
                ret = r0
            elif name == b'strlen':
                ret = len(read_cstr(arm, r0))
            elif name == b'strcmp':
                s0 = read_cstr(arm, r0)
                s1 = read_cstr(arm, r1)
                ret = 0 if s0 == s1 else (-1 if s0 < s1 else 1)
            elif name == b'APSMFiPlatform_CreateSignature':
                assert r1 == 20
                self.sign_calls += 1
                ptr = self.heap
                self.heap += 144
                arm.mem_write(ptr, self.expected_sig)
                self.allocs.add(ptr)
                arm.mem_write(r2, struct.pack('<I', ptr))
                arm.mem_write(r3, struct.pack('<I', len(self.expected_sig)))
                ret = 0
            elif name == b'free':
                self.allocs.remove(r0)
                ret = 0
            elif name == b'exit':
                self.exits.append(r0)
                arm.emu_stop()
                return
            else:
                raise AssertionError(f'unhandled SIGNER import {name!r}')
            arm.reg_write(UC_ARM_REG_R0, ret & 0xffffffff)
            arm.reg_write(UC_ARM_REG_PC, arm.reg_read(UC_ARM_REG_LR))

        self.cpu.hook_add(UC_HOOK_CODE, on_call, begin=base, end=max(self.handlers))
        self.cpu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, check_align)
        if standalone:
            entry = self._find_sym_addr(signer_bytes, b'main')
            self.cpu.reg_write(UC_ARM_REG_LR, exit_stub)
            self.cpu.reg_write(UC_ARM_REG_R0, 0)
            self.cpu.reg_write(UC_ARM_REG_R1, 0)
        else:
            entry, = struct.unpack_from('<I', signer_bytes, 24)
        self.cpu.emu_start(entry, 0, count=200_000)
        assert SIGN_READY in self.files

    def step(self):
        if self.exits:
            return
        pc = self.cpu.reg_read(UC_ARM_REG_PC)
        self.cpu.emu_start(pc, 0, count=200_000)


class BtstackAuthFixture:
    def __init__(self, candidate, fake_cert, *, rfcomm_mtu=48, peer_receive_limit=2048,
                 signer_bytes=None, expected_sig=None, on_usleep=None, profile=None):
        self.profile = profile if profile is not None else _ACTIVE_BT_PROFILE
        bt_addrs = get_bt_test_addrs(self.profile)
        self.start_site = bt_addrs['start_site']
        self.start_resume = bt_addrs['start_resume']
        self.stop_sites = bt_addrs['stop_sites']
        self.stock_shutdown = bt_addrs['stock_shutdown']
        self.eir_site = bt_addrs['eir_site']
        self.eir_buf_off = bt_addrs['eir_buf_off']
        self.eir_len_off = bt_addrs['eir_len_off']
        self.bdc_head = bt_addrs['bdc_head']
        self.addr_to_sym = bt_addrs['addr_to_sym']
        self.candidate = candidate
        self.expected_peer = extract_expected_peer(candidate) or bytes.fromhex('112233445566')
        self.rfcomm_mtu = max(rfcomm_mtu, 320)
        self.post_identify_mtu = rfcomm_mtu
        self.peer_receive_limit = peer_receive_limit
        self.on_usleep = on_usleep
        self.arm = Uc(UC_ARCH_ARM, UC_MODE_ARM)

        for seg in read_segments(candidate):
            if seg.kind != 1:
                continue
            start = seg.address & -PAGE
            size = align(seg.address + seg.memory_size) - start
            self.arm.mem_map(start, size)
            self.arm.mem_write(seg.address, candidate[seg.offset:seg.offset + seg.file_size])
            access = ((UC_PROT_READ if seg.flags & 4 else 0)
                      | (UC_PROT_WRITE if seg.flags & 2 else 0)
                      | (UC_PROT_EXEC if seg.flags & 1 else 0))
            self.arm.mem_protect(start, size, access)
        self.arm.mem_map(STACK, 0x80000)

        self.files = {
            LOG_PATH: bytearray(),
            PUBLISH_PATH: bytearray(b'P0916\n'),
            CERT_PATH: bytearray(fake_cert),
            IAP2_CFG_PATH: bytearray(SYNTH_IAP2_CFG),
            DIO_JSON_PATH: bytearray(SYNTH_DIO_JSON),
        }
        self.local_bt_msb = bytearray(SYNTH_LOCAL_BT_MSB)
        self.local_bt_rc = 0
        self.me_read_local_calls = 0
        self.signer = None
        if signer_bytes is not None:
            self.signer = SharedSignRunner(signer_bytes, self.files, expected_sig)

        self.fds = {}
        self.next_fd = 20
        self.heap = HEAP_BASE
        self.allocs = set()
        self.alloc_sizes = {}
        self.freed_ranges = []
        self.listener = None
        self.client_channel = None
        self.client_bound = False
        self.cmgr_handler = None
        self.cmgr_cb = 0
        self.last_cmgr_handler = None
        self.last_cmgr_cb = 0
        self.cmgr_link_held = False
        self.me_acl_up = False
        self.cmgr_create_rc = 2
        self.cmgr_create_calls = 0
        self.cmgr_remove_calls = 0
        self.sdp_rc = 2
        self.rf_open_rc = 2
        self.rf_send_rc = 2
        self.sdp_queries = []
        self.rf_client_opens = []
        self.records = []
        self.channel_credits = 0
        self.disconnect_calls = 0
        self.acl_disconnect_calls = []
        self.tx_queue = []
        self.inflight_tx = []
        self.tx_bytes = bytearray()
        self.pending_worker = None
        self.worker_tid = 0x101
        self.joined_tids = []
        self.scheduled_tasks = []
        self.active_timers = {}
        self.stop_at = None
        self.shutdown_state = None
        self.worker_sleep_count = 0
        self.spawn_fail = False
        self.malloc_calls = 0
        self.malloc_fail_at = None
        self.stack_lock_depth = 0
        self.bdc_peers = []
        self.peer_data = bytearray(0x100)
        # Match observed btsec-06 status 0x02020202 + BlueSDK connected ACL (state=3, type=1)
        self.peer_data[0x0c] = 1
        self.peer_data[0x0d:0x13] = bytes(reversed(self.expected_peer))
        self.peer_data[0x26] = 3
        self.peer_data[0xee:0xf1] = b'\x02\x02\x02'

        self._sync_bdc_list()
        self.arm.hook_add(UC_HOOK_CODE, self.dispatch)
        self.arm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.check_alignment)

    def _sync_bdc_list(self):
        bdc_head = self.bdc_head
        entries = list(self.bdc_peers)
        if not entries and self.me_acl_up:
            entries = [(PEER_OBJ, self.peer_data)]
        if not entries:
            self.arm.mem_write(bdc_head, struct.pack('<II', bdc_head, bdc_head))
            return
        nodes = [BDC_LIST_BASE + i * 0x40 for i in range(len(entries))]
        self.arm.mem_write(bdc_head, struct.pack('<II', nodes[0], nodes[-1]))
        for idx, (rem_addr, pdata) in enumerate(entries):
            self.arm.mem_write(rem_addr, bytes(pdata))
            node = nodes[idx]
            flink = nodes[idx + 1] if idx + 1 < len(nodes) else bdc_head
            blink = nodes[idx - 1] if idx > 0 else bdc_head
            self.arm.mem_write(node, b'\x00' * 0x40)
            self.arm.mem_write(node, struct.pack('<II', flink, blink))
            self.arm.mem_write(node + 0x2c, struct.pack('<I', rem_addr))

    def check_alignment(self, arm, access, addr, size, value, user):
        if addr % min(size, 4):
            pc = arm.reg_read(UC_ARM_REG_PC)
            raise AssertionError(f'{size}-byte unaligned access to {addr:#x} at {pc:#x}')

    def u32(self, addr):
        return struct.unpack('<I', self.arm.mem_read(addr, 4))[0]

    def ret(self, val):
        self.arm.reg_write(UC_ARM_REG_R0, val & 0xffffffff)
        self.arm.reg_write(UC_ARM_REG_CPSR, 0x50010010)
        self.arm.reg_write(UC_ARM_REG_PC, self.arm.reg_read(UC_ARM_REG_LR))

    def snapshot(self):
        return (tuple(self.arm.reg_read(r) for r in REGISTERS), self.arm.reg_read(UC_ARM_REG_CPSR) & FLAG_MASK)

    def dispatch(self, arm, addr, size, user):
        if addr == self.stop_at:
            arm.emu_stop()
            return
        sym = self.addr_to_sym.get(addr)
        if sym is None:
            return
        r0, r1, r2, r3 = (arm.reg_read(r) for r in REGISTERS[:4])
        if sym == 'open64':
            assert self.stack_lock_depth == 0, 'open64 called under OS_LockStack'
            path = read_cstr(arm, r0)
            if r1 == 0x89:
                assert path == LOG_PATH
                fd = self.next_fd
                self.next_fd += 1
                self.fds[fd] = [path, 'a', 0]
                self.ret(fd)
            elif r1 == 0x80:
                if path not in self.files:
                    self.ret(-1)
                else:
                    fd = self.next_fd
                    self.next_fd += 1
                    self.fds[fd] = [path, 'r', 0]
                    self.ret(fd)
            elif r1 == 0x0301:
                assert r2 == 0x0180
                self.files[path] = bytearray()
                fd = self.next_fd
                self.next_fd += 1
                self.fds[fd] = [path, 'w', 0]
                self.ret(fd)
            else:
                raise AssertionError(f'unexpected open64 flags {r1:#x} path={path}')
        elif sym == 'read':
            entry = self.fds[r0]
            data = self.files[entry[0]]
            chunk = bytes(data[entry[2]:entry[2] + r2])
            arm.mem_write(r1, chunk)
            entry[2] += len(chunk)
            self.ret(len(chunk))
        elif sym == 'write':
            assert self.stack_lock_depth == 0, 'write called under OS_LockStack'
            entry = self.fds[r0]
            chunk = bytes(arm.mem_read(r1, r2))
            self.files[entry[0]].extend(chunk)
            self.ret(len(chunk))
        elif sym == 'close':
            del self.fds[r0]
            self.ret(0)
        elif sym == 'unlink':
            path = read_cstr(arm, r0)
            self.ret(0 if self.files.pop(path, None) is not None else -1)
        elif sym == 'usleep':
            self.worker_sleep_count += 1
            if self.signer is not None:
                self.signer.step()
            if self.on_usleep is not None:
                self.on_usleep(self, self.worker_sleep_count)
            assert self.worker_sleep_count < 200, 'worker polling loop did not finish'
            self.ret(0)
        elif sym == 'malloc':
            self.malloc_calls += 1
            if self.malloc_fail_at is not None and self.malloc_calls == self.malloc_fail_at:
                self.ret(0)
                return
            ptr = self.heap
            self.heap += (r0 + 15) & ~15
            assert self.heap < HEAP_LIMIT
            arm.mem_write(ptr, b'\xa5' * r0)
            self.allocs.add(ptr)
            self.alloc_sizes[ptr] = r0
            self.ret(ptr)
        elif sym == 'free':
            if r0 != 0:
                assert r0 in self.allocs
                self.allocs.remove(r0)
                sz = self.alloc_sizes.pop(r0)
                arm.mem_write(r0, b'\xdd' * sz)
                self.freed_ranges.append((r0, r0 + sz))
            self.ret(0)
        elif sym == 'pthread_create':
            if self.spawn_fail:
                self.ret(11)
            else:
                tid = self.worker_tid
                self.worker_tid += 1
                arm.mem_write(r0, struct.pack('<I', tid))
                self.pending_worker = (tid, r2, r3)
                self.ret(0)
        elif sym == 'pthread_join':
            self.joined_tids.append(r0)
            if r1 != 0:
                arm.mem_write(r1, struct.pack('<I', 0))
            self.ret(0)
        elif sym == 'RF_Register':
            assert r0 != 0 and (r0 & 3) == 0
            assert self.listener is None and r2 == 0
            arm.mem_write(r1, b'\x04')
            self.listener = r0
            self.ret(0)
        elif sym == 'SDP_AddRecord':
            assert r0 != 0 and (r0 & 3) == 0
            arm.mem_write(r0 + 0x18, b'\x11\x22\x33\x44')
            self.records.append(r0)
            self.ret(0)
        elif sym == 'SDP_RemoveRecord':
            assert r0 in self.records
            self.records.remove(r0)
            self.ret(0)
        elif sym == 'RF_Deregister':
            assert self.listener == r0 and arm.mem_read(r1, 1) == b'\x04'
            self.listener = None
            self.ret(0)
        elif sym == 'RF_Accept':
            assert self.listener == r0 and r1 == 1
            self.ret(2)
        elif sym == 'RF_Credit':
            assert r0 in (self.listener, self.client_channel)
            self.channel_credits += r1
            self.ret(0)
        elif sym == 'RF_MaxPayload':
            assert r0 in (self.listener, self.client_channel)
            self.ret(self.rfcomm_mtu)
        elif sym == 'RF_Disconnect':
            assert r0 in (self.listener, self.client_channel)
            self.disconnect_calls += 1
            self.ret(2)
        elif sym == 'ME_ForceDisconnectLinkWithReason':
            assert r0 == 0 and r1 == PEER_OBJ and r2 == 0x13 and r3 == 1
            self.acl_disconnect_calls.append((r0, r1, r2, r3))
            self.ret(2)
        elif sym == 'RF_Send':
            assert self.stack_lock_depth == 0, 'RF_Send called under OS_LockStack'
            assert r0 in (self.listener, self.client_channel)
            assert (r0 & 3) == 0 and r1 != 0 and (r1 & 3) == 0
            if self.rf_send_rc != 2:
                self.ret(self.rf_send_rc)
                return
            data_ptr, length = struct.unpack('<IH', arm.mem_read(r1 + 8, 6))
            assert length <= self.rfcomm_mtu
            payload = bytes(arm.mem_read(data_ptr, length))
            self.tx_queue.append((r1, payload))
            self.inflight_tx.append((r0, r1, data_ptr, length))
            self.tx_bytes.extend(payload)
            self.ret(2)
        elif sym == 'CMGR_RegisterHandler':
            assert r0 != 0 and (r0 & 7) == 0 and r1 != 0, f'CMGR handler unaligned: {r0:#x}'
            self.cmgr_handler = r0
            self.cmgr_cb = r1
            self.last_cmgr_handler = r0
            self.last_cmgr_cb = r1
            self.ret(0)
        elif sym == 'CMGR_DeregisterHandler':
            assert (r0 & 7) == 0
            assert self.cmgr_handler == r0
            self.cmgr_handler = None
            self.cmgr_cb = 0
            self.ret(0)
        elif sym == 'CMGR_CreateDataLink':
            assert self.stack_lock_depth == 0, 'CMGR_CreateDataLink called under OS_LockStack'
            assert (r0 & 7) == 0
            assert self.cmgr_handler == r0
            assert bytes(arm.mem_read(r1, 6)) == bytes(reversed(self.expected_peer))
            self.cmgr_create_calls += 1
            if self.cmgr_create_rc in (0, 2):
                self.cmgr_link_held = True
                arm.mem_write(PEER_OBJ, bytes(self.peer_data))
                arm.mem_write(BDC_OBJ + 0x2c, struct.pack('<I', PEER_OBJ))
            self.ret(self.cmgr_create_rc)
        elif sym == 'CMGR_RemoveDataLink':
            assert (r0 & 7) == 0
            assert self.cmgr_handler == r0
            self.cmgr_remove_calls += 1
            self.cmgr_link_held = False
            self.ret(0)
        elif sym == 'CMGR_GetRemoteDevice':
            assert (r0 & 7) == 0
            assert self.cmgr_handler == r0
            self.ret(PEER_OBJ if self.cmgr_link_held else 0)
        elif sym == 'ME_FindDevice':
            assert bytes(arm.mem_read(r0, 7)) == bytes(reversed(self.expected_peer)) + b'\x20'
            if self.me_acl_up:
                arm.mem_write(PEER_OBJ, bytes(self.peer_data))
                arm.mem_write(BDC_OBJ + 0x2c, struct.pack('<I', PEER_OBJ))
                self.ret(BDC_OBJ)
            else:
                self.ret(0)
        elif sym == 'SDP_Query':
            assert self.stack_lock_depth == 0, 'SDP_Query called under OS_LockStack'
            assert r0 != 0 and (r0 & 7) == 0, f'SDP token unaligned: {r0:#x}'
            tok = r0
            rem_dev, qtype, parms, plen, cb = struct.unpack('<IB3xIH2xI', arm.mem_read(tok + 8, 20))
            self.sdp_queries.append((tok, rem_dev, qtype, bytes(arm.mem_read(parms, plen)), cb, r1))
            self.ret(self.sdp_rc)
        elif sym == 'OS_LockStack':
            if self.stack_lock_depth == 0:
                self._sync_bdc_list()
            self.stack_lock_depth += 1
            self.ret(0)
        elif sym == 'OS_UnlockStack':
            assert self.stack_lock_depth > 0, 'unbalanced OS_UnlockStack'
            self.stack_lock_depth -= 1
            self.ret(0)
        elif sym == 'RF_OpenClientChannel':
            assert 1 <= r1 <= 30 and r2 != 0 and r3 == 7
            assert (r2 & 7) == 0, f'RF channel unaligned: {r2:#x}'
            cb = self.u32(r2 + 8)
            mtu = struct.unpack('<H', arm.mem_read(r2 + 0x0c, 2))[0]
            assert cb != 0 and 22 < mtu <= 0x13ab
            self.rf_client_opens.append((r0, r1, r2, cb, mtu))
            if self.rf_open_rc == 2:
                self.client_channel = r2
                self.client_bound = True
                arm.mem_write(r2 + 0x64, struct.pack('<II', r2 + 0x64, r2 + 0x64))
            self.ret(self.rf_open_rc)
        elif sym == 'EIR_Refresh':
            self.ret(0)
        elif sym == 'ME_ReadLocalBdAddr':
            self.me_read_local_calls += 1
            if self.local_bt_rc == 0:
                arm.mem_write(r0, bytes(reversed(self.local_bt_msb)))
            self.ret(self.local_bt_rc)
        elif sym == 'EVM_ScheduleTask':
            assert r0 != 0 and (r0 & 3) == 0
            func = self.u32(r0 + 0x10)
            priority = arm.mem_read(r0 + 0x14, 1)[0]
            assert priority in (2, 3, 4), (
                f'unexpected EVM_ScheduleTask priority={priority} (1 triggers stock MoveList race)'
            )
            self.scheduled_tasks.append((func, r0))
            self.ret(0)
        elif sym == 'EVM_StartTimer':
            assert r0 != 0 and (r0 & 3) == 0
            func = self.u32(r0 + 0x0c)
            self.active_timers[r0] = (r1, func)
            self.ret(0)
        elif sym == 'EVM_CancelTimer':
            assert r0 != 0 and (r0 & 3) == 0
            self.active_timers.pop(r0, None)
            self.ret(0)
        elif sym == 'stock_shutdown':
            assert self.snapshot() == self.shutdown_state
            arm.reg_write(UC_ARM_REG_PC, arm.reg_read(UC_ARM_REG_LR))

    def run_hook(self, site, resume, *, stop=False, eir=False):
        self.arm.reg_write(UC_ARM_REG_CPSR, 0xa00a0010)
        regs = [0x40500000 + i for i in range(len(REGISTERS))]
        regs[3] = 1
        regs[5] = OWNER
        if eir:
            regs[0] = 0
            regs[1] = OWNER + self.eir_buf_off
            regs[2] = 0
            regs[6] = OWNER
        regs[13] = EVM_SP
        regs[14] = RETURN
        for reg, val in zip(REGISTERS, regs):
            self.arm.reg_write(reg, val)
        expected = self.snapshot()
        if stop:
            expected = expected[0][:-1] + (resume,), expected[1]
        elif eir:
            # p0916_eir_hook updates r0 and r2 with the new EIR length (18 bytes for UUID128 complete).
            expected = (18, expected[0][1], 18) + expected[0][3:], expected[1]
        self.shutdown_state = expected
        self.stop_at = resume
        self.arm.emu_start(site, 0, count=100_000)
        assert self.arm.reg_read(UC_ARM_REG_PC) == resume
        assert self.snapshot() == expected, 'stock hook continuation state mismatch'

    def start(self):
        self.arm.mem_write(OWNER + 0x1b0, b'\x00')
        self.run_hook(self.start_site, self.start_resume)
        assert self.arm.mem_read(OWNER + 0x1b0, 1) == b'\x01'

    def stop(self, site=None):
        target = self.stop_sites[0] if site is None else site
        self.run_hook(target, target + 4, stop=True)
        assert self.stack_lock_depth == 0, 'OS_LockStack leaked across stop'

    def connect(self):
        self.send_rf_event(1)
        self.arm.mem_write(PEER_OBJ, bytes(self.peer_data))
        self.send_rf_event(2, status=0, data_ptr=PEER_OBJ)

    def update_peer(self):
        self.arm.mem_write(PEER_OBJ, bytes(self.peer_data))

    def consume_tx_frame(self):
        data = bytes(self.tx_bytes)
        self.tx_bytes.clear()
        return parse_frame(data)

    def run_worker_to_completion(self):
        tid, fn, arg = self.pending_worker
        self.pending_worker = None
        self.arm.reg_write(UC_ARM_REG_R0, arg)
        self.arm.reg_write(UC_ARM_REG_SP, WORKER_SP)
        self.arm.reg_write(UC_ARM_REG_LR, RETURN)
        self.stop_at = RETURN
        self.arm.emu_start(fn, 0, count=500_000)
        assert self.arm.reg_read(UC_ARM_REG_PC) == RETURN
        return tid

    def run_scheduled_evm(self):
        while self.scheduled_tasks:
            func, task_ptr = self.scheduled_tasks.pop(0)
            self.arm.reg_write(UC_ARM_REG_R0, task_ptr)
            self.arm.reg_write(UC_ARM_REG_SP, EVM_SP)
            self.arm.reg_write(UC_ARM_REG_LR, RETURN)
            self.stop_at = RETURN
            self.arm.emu_start(func, 0, count=200_000)
            assert self.arm.reg_read(UC_ARM_REG_PC) == RETURN

    def fire_timer(self, ms=None):
        candidates = [(t, v) for t, v in self.active_timers.items() if ms is None or v[0] == ms]
        assert candidates, f'no active timers matching ms={ms}: {self.active_timers}'
        timer_ptr, (_, func) = min(candidates, key=lambda kv: kv[1][0])
        self.active_timers.pop(timer_ptr)
        self.arm.reg_write(UC_ARM_REG_R0, timer_ptr)
        self.arm.reg_write(UC_ARM_REG_SP, EVM_SP)
        self.arm.reg_write(UC_ARM_REG_LR, RETURN)
        self.stop_at = RETURN
        self.arm.emu_start(func, 0, count=200_000)
        assert self.arm.reg_read(UC_ARM_REG_PC) == RETURN

    def send_cmgr_event(self, event, status=0):
        assert self.cmgr_handler and self.cmgr_cb
        self.arm.reg_write(UC_ARM_REG_R0, self.cmgr_handler)
        self.arm.reg_write(UC_ARM_REG_R1, event)
        self.arm.reg_write(UC_ARM_REG_R2, status & 0xffffffff)
        self.arm.reg_write(UC_ARM_REG_SP, EVM_SP)
        self.arm.reg_write(UC_ARM_REG_LR, RETURN)
        self.stop_at = RETURN
        self.arm.emu_start(self.cmgr_cb, 0, count=200_000)
        assert self.arm.reg_read(UC_ARM_REG_PC) == RETURN

    def send_late_cmgr_event(self, event, status=0):
        assert self.last_cmgr_handler and self.last_cmgr_cb
        self.assert_ptr_live(self.last_cmgr_handler, 0x80)
        self.arm.reg_write(UC_ARM_REG_R0, self.last_cmgr_handler)
        self.arm.reg_write(UC_ARM_REG_R1, event)
        self.arm.reg_write(UC_ARM_REG_R2, status & 0xffffffff)
        self.arm.reg_write(UC_ARM_REG_SP, EVM_SP)
        self.arm.reg_write(UC_ARM_REG_LR, RETURN)
        self.stop_at = RETURN
        self.arm.emu_start(self.last_cmgr_cb, 0, count=200_000)
        assert self.arm.reg_read(UC_ARM_REG_PC) == RETURN

    def send_sdp_event(self, etype=0x46, results=b''):
        assert self.sdp_queries
        tok, _rem, _qt, _parms, cb, _mode = self.sdp_queries[-1]
        if results:
            self.arm.mem_write(SDP_RSP_BUF, results)
            self.arm.mem_write(tok + 0x30, struct.pack('<IH', SDP_RSP_BUF, len(results)))
        else:
            self.arm.mem_write(tok + 0x30, struct.pack('<IH', 0, 0))
        self.arm.mem_write(EVENT_BUF, struct.pack('<B3xII', etype, 0, tok))
        self.arm.reg_write(UC_ARM_REG_R0, EVENT_BUF)
        self.arm.reg_write(UC_ARM_REG_SP, EVM_SP)
        self.arm.reg_write(UC_ARM_REG_LR, RETURN)
        self.stop_at = RETURN
        self.arm.emu_start(cb, 0, count=200_000)
        assert self.arm.reg_read(UC_ARM_REG_PC) == RETURN

    def assert_ptr_live(self, ptr, length=1):
        assert ptr != 0, 'null pointer passed to mock BlueSDK'
        end = ptr + max(length, 1)
        for freed_start, freed_end in self.freed_ranges:
            assert end <= freed_start or ptr >= freed_end, (
                f'use-after-free: [{ptr:#x}, {end:#x}) overlaps freed [{freed_start:#x}, {freed_end:#x})'
            )

    def assert_rf_txqueue_intact(self, chan_ptr):
        self.assert_ptr_live(chan_ptr, 0x6c)
        head = chan_ptr + 0x64
        flink = self.u32(head)
        blink = self.u32(head + 4)
        assert flink == head and blink == head, (
            f'corrupted RfChannel.txQueue at {chan_ptr:#x}: flink={flink:#x}, blink={blink:#x}, expected={head:#x}'
        )

    def send_rf_event_to(self, target, code, status=0, data_ptr=0, length=0):
        assert target is not None and target != 0
        cb = self.u32(target + 8)
        ev = struct.pack('<BBHIHH I', code, 0, status, 0, length, 0, data_ptr)
        self.arm.mem_write(EVENT_BUF, ev)
        self.arm.reg_write(UC_ARM_REG_R0, target)
        self.arm.reg_write(UC_ARM_REG_R1, EVENT_BUF)
        self.arm.reg_write(UC_ARM_REG_SP, EVM_SP)
        self.arm.reg_write(UC_ARM_REG_LR, RETURN)
        self.stop_at = RETURN
        self.arm.emu_start(cb, 0, count=200_000)
        assert self.arm.reg_read(UC_ARM_REG_PC) == RETURN
        if code == 4 and target == self.client_channel:
            self.client_bound = False

    def send_rf_event(self, code, status=0, data_ptr=0, length=0, *, client=False):
        target = self.client_channel if client else self.listener
        self.send_rf_event_to(target, code, status=status, data_ptr=data_ptr, length=length)

    def drain_tx(self, *, count=None, status=0, client=False):
        processed = 0
        while self.tx_queue and (count is None or processed < count):
            pkt_addr, _ = self.tx_queue.pop(0)
            for idx, (_chan_ptr, inflight_pkt, _dp, _ln) in enumerate(self.inflight_tx):
                if inflight_pkt == pkt_addr:
                    self.inflight_tx.pop(idx)
                    break
            self.send_rf_event(6, status=status, data_ptr=pkt_addr, client=client)
            processed += 1

    def simulate_stock_rf_teardown(self, *, out_of_order=False, duplicate=False,
                                   deliver_closed=True, post_callback_read=True):
        if self.client_bound and self.client_channel is not None:
            self.assert_rf_txqueue_intact(self.client_channel)
        pending = list(self.inflight_tx)
        self.inflight_tx.clear()
        drained_pkts = {pkt for _c, pkt, _d, _l in pending}
        if drained_pkts:
            self.tx_queue = [(p, b) for p, b in self.tx_queue if p not in drained_pkts]
        if out_of_order:
            pending.reverse()
        for chan_ptr, pkt_ptr, data_ptr, length in pending:
            self.assert_ptr_live(chan_ptr, 0x10)
            self.assert_ptr_live(pkt_ptr, 0x10)
            if data_ptr != 0 and length > 0:
                self.assert_ptr_live(data_ptr, length)
            self.send_rf_event_to(chan_ptr, 6, status=0x11, data_ptr=pkt_ptr)
            if duplicate:
                self.send_rf_event_to(chan_ptr, 6, status=0x11, data_ptr=pkt_ptr)
        if deliver_closed and self.client_bound and self.client_channel is not None:
            chan = self.client_channel
            self.send_rf_event_to(chan, 4, status=0)
            if duplicate:
                self.send_rf_event_to(chan, 4, status=0)
            if post_callback_read:
                self.assert_ptr_live(chan, 0x6c)
                _ = self.u32(chan + 0x60)
                _ = self.u32(chan + 0x64)

    def rx_bytes(self, data, *, client=False):
        assert len(data) <= 4096
        self.arm.mem_write(RX_BUF, data)
        self.send_rf_event(5, status=0, data_ptr=RX_BUF, length=len(data), client=client)

    def logs(self):
        return self.files[LOG_PATH].decode('ascii')

    def handshake_until_cert(self, fake_cert, *, defer_last_cert_tx_done=False):
        self.start()
        assert 'P0916_IAP2_AUTH_RESP_READY\n' in self.logs()
        assert 'P0916_LOCAL_BT_MAC_READY\n' in self.logs()
        expected_bt_line = ':'.join(f'{b:02X}' for b in self.local_bt_msb).encode('ascii') + b'\n'
        assert self.files.get(WCP_BT_MAC_PATH) == bytearray(expected_bt_line)
        self.connect()
        assert self.tx_bytes == DETECT_BYTES
        self.tx_bytes.clear()
        self.drain_tx()

        self.rx_bytes(DETECT_BYTES)
        ctrl, seq, ack, sess, params = self.consume_tx_frame()
        assert (ctrl, seq, ack, sess) == (0x80, 0x2b, 0x00, 0x00)
        self.drain_tx()

        peer_params = bytearray(params)
        peer_params[2] = self.peer_receive_limit >> 8
        peer_params[3] = self.peer_receive_limit & 0xff
        self.rx_bytes(make_frame(0xc0, 0x40, 0x2b, 0x00, bytes(peer_params)))
        assert self.consume_tx_frame()[:4] == (0x40, 0x2b, 0x40, 0x00)
        self.drain_tx()

        self.rx_bytes(make_frame(0x40, 0x41, 0x2b, 0x02, csm_msg(0x1d00)))
        ctrl, seq, ack, sess, id_msg = self.consume_tx_frame()
        assert (ctrl, seq, ack, sess) == (0x40, 0x2c, 0x41, 0x02)
        assert b'\xaa\x01\xaa\x03' in id_msg
        assert b'TEST_MMI\x00' in id_msg
        assert b'TEST_MODEL_P0916\x00' in id_msg
        assert b'TEST_DIO_FW_013\x00' in id_msg
        assert bytes(self.local_bt_msb) in id_msg
        self.drain_tx()

        self.rx_bytes(make_frame(0x40, 0x42, 0x2c, 0x02, csm_msg(0x1d02)))
        assert self.consume_tx_frame()[:4] == (0x40, 0x2c, 0x42, 0x00)
        self.drain_tx()

        # Drop RFCOMM MTU (if requested by the scenario) before certificate / auth response TX
        # so multi-chunk segmentation is exercised while 0x1D01 stayed within single-packet limits.
        self.rfcomm_mtu = self.post_identify_mtu

        self.rx_bytes(make_frame(0x40, 0x43, 0x2c, 0x02, csm_msg(0xaa00)))
        cert_total = 9 + 10 + len(fake_cert) + 1
        if defer_last_cert_tx_done:
            while len(self.tx_bytes) < cert_total:
                assert self.tx_queue
                self.drain_tx(count=1)
            assert len(self.tx_queue) == 1 and 'P0916_IAP2_AUTH_CERT_TX_DONE\n' not in self.logs()
        else:
            self.drain_tx()
            assert 'P0916_IAP2_AUTH_CERT_TX_DONE\n' in self.logs()
            ctrl, seq, ack, sess, cert_msg = self.consume_tx_frame()
            assert (ctrl, seq, ack, sess) == (0x40, 0x2d, 0x43, 0x02)
            assert cert_msg == csm_msg(0xaa01, struct.pack('>HH', len(fake_cert) + 4, 0) + fake_cert)


def assert_no_secrets(fixture, fake_cert, challenge, expected_sig):
    logs = fixture.logs().lower()
    assert challenge[:8].hex() not in logs
    assert expected_sig[:8].hex() not in logs
    assert fake_cert[:8].hex() not in logs
    assert fixture.expected_peer.hex() not in logs
    assert bytes(reversed(fixture.expected_peer)).hex() not in logs
    assert bytes(fixture.local_bt_msb).hex() not in logs
    assert ':'.join(f'{b:02x}' for b in fixture.local_bt_msb) not in logs


def finish_and_check_cleanup(fixture, *, allow_unjoined=False, teardown=True):
    fixture.stop(fixture.stop_sites[1])
    if teardown:
        fixture.simulate_stock_rf_teardown()
    assert not fixture.records and fixture.listener is None
    assert fixture.cmgr_handler is None and not fixture.cmgr_link_held
    assert not fixture.active_timers, f'leaked timers: {fixture.active_timers}'
    assert not fixture.fds, f'leaked fds: {fixture.fds}'
    assert not fixture.allocs, f'leaked heap allocs: {fixture.allocs}'
    assert SIGN_STOP in fixture.files
    for p in (SIGN_GO, SIGN_REQ, SIGN_RSP, SIGN_DONE, CERT_PATH):
        assert p not in fixture.files
    if not allow_unjoined and fixture.joined_tids:
        assert len(fixture.joined_tids) == 1
    if fixture.signer is not None:
        fixture.signer.step()
        assert fixture.signer.exits == [0]
        assert not fixture.signer.allocs and not fixture.signer.fds
        assert SIGN_READY not in fixture.files
        assert 'P0916_MFI_SIGNER_HELPER_STOPPED\n' in ''.join(fixture.signer.logs)


def verify_all(candidate, signer_bytes=None, profile='p0916'):
    prev_profile = set_active_bt_profile(profile)
    try:
        _verify_all_impl(candidate, signer_bytes=signer_bytes, profile=profile)
    finally:
        set_active_bt_profile(prev_profile)


def _verify_all_impl(candidate, signer_bytes=None, profile='p0916'):
    fake_cert = bytes((i * 7 + 3) & 0xff for i in range(908))
    challenge = bytes(range(10, 30))
    expected_sig = bytes((255 - (i * 3)) & 0xff for i in range(128))
    challenge_msg = csm_msg(0xaa02, struct.pack('>HH', 24, 0) + challenge)
    accept_msg = csm_msg(0xaa05)
    reject_msg = csm_msg(0xaa04)
    wifi_req_msg = csm_msg(0x5702)

    def mock_responder(status=0, sig=expected_sig, sig_len=128):
        def _cb(fix, tick):
            if tick == 1:
                assert SIGN_GO in fix.files and SIGN_REQ in fix.files
                req = fix.files.pop(SIGN_REQ)
                fix.files.pop(SIGN_GO)
                magic, glo, ghi, ch = struct.unpack('<III20s', req)
                assert magic == 0x51393050 and ch == challenge
                fix.files[SIGN_RSP] = bytearray(struct.pack('<IIIiI128s', 0x52393050, glo, ghi, status, sig_len, sig))
                fix.files[SIGN_DONE] = bytearray()
        return _cb

    # 1. Happy path: coupled real mfi_signer + multi-chunk MTU=48 + 0xAA05 + 0x5702 + credits
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=48, signer_bytes=signer_bytes, expected_sig=expected_sig,
                           on_usleep=None if signer_bytes is not None else mock_responder())
    f.handshake_until_cert(fake_cert)
    credits_before = f.channel_credits
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    assert f.channel_credits == credits_before + 1
    assert 'P0916_BTSEC_CHALLENGE status=0x02020202\n' in f.logs()
    assert 'P0916_IAP2_AUTH_SIGN_SUBMITTED\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2d, 0x44, 0x00)
    f.drain_tx()
    tid = f.run_worker_to_completion()
    f.run_scheduled_evm()
    assert f.joined_tids == [tid] and not f.active_timers
    assert 'P0916_IAP2_AUTH_SIGN_DONE status=0x00000000\n' in f.logs()
    assert 'P0916_IAP2_AUTH_SIGN_BYTES status=0x00000080\n' in f.logs()
    assert len(f.tx_queue) == 1  # chunked sequentially: 148B -> 48, 48, 48, 4
    f.drain_tx()
    assert 'P0916_IAP2_AUTH_RESP_TX_DONE\n' in f.logs()
    ctrl, seq, ack, sess, resp_msg = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2e, 0x44, 0x02)
    assert resp_msg == csm_msg(0xaa03, struct.pack('>HH', 132, 0) + expected_sig)
    # Peer ACK + AuthenticationSucceeded + post-auth 0x5702
    f.rx_bytes(make_frame(0x40, 0x44, 0x2e, 0x00))
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert 'P0916_IAP2_AUTH_RESP_PEER_ACK\n' in f.logs()
    assert 'P0916_IAP2_AUTH_SUCCEEDED_RX\n' in f.logs()
    assert 'P0916_IAP2_AUTH_ACCEPTED\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    assert 'P0916_IAP2_POST_AUTH_MSG_ID status=0x00005702\n' in f.logs()
    assert 'P0916_IAP2_POST_AUTH_MSG_LEN status=0x00000006\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x46, 0x00)
    f.drain_tx()
    assert_no_secrets(f, fake_cert, challenge, expected_sig)
    finish_and_check_cleanup(f)

    # 2. Early 0xAA02 arrives before last cert chunk event->code=6 completes
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=100, on_usleep=mock_responder())
    f.handshake_until_cert(fake_cert, defer_last_cert_tx_done=True)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    assert f.pending_worker is None
    f.drain_tx()  # completes last cert chunk -> submits worker now!
    assert 'P0916_IAP2_AUTH_CERT_TX_DONE\n' in f.logs()
    assert 'P0916_IAP2_AUTH_SIGN_SUBMITTED\n' in f.logs()
    f.tx_bytes.clear()
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    f.drain_tx()
    assert f.consume_tx_frame()[:5][:4] == (0x40, 0x2e, 0x44, 0x02)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert 'P0916_IAP2_AUTH_ACCEPTED\n' in f.logs()
    f.tx_bytes.clear()
    f.drain_tx()
    assert_no_secrets(f, fake_cert, challenge, expected_sig)
    finish_and_check_cleanup(f)

    # 3. Early 0xAA05 + piggybacked 0x5702 arrives BEFORE last chunk of 0xAA03 completes TX
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=48, on_usleep=mock_responder())
    f.handshake_until_cert(fake_cert)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    f.tx_bytes.clear()
    f.drain_tx()
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    f.drain_tx(count=3)  # send first 3 chunks (144B); last 4B still in tx_queue
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg + wifi_req_msg))
    assert 'P0916_IAP2_AUTH_EARLY_ACCEPT\n' in f.logs()
    assert 'P0916_IAP2_POST_AUTH_MSG_ID status=0x00005702\n' in f.logs()
    assert 'P0916_IAP2_AUTH_ACCEPTED\n' not in f.logs()
    f.tx_bytes.clear()
    f.drain_tx()
    assert 'P0916_IAP2_AUTH_RESP_TX_DONE\n' in f.logs()
    assert 'P0916_IAP2_AUTH_ACCEPTED\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()
    assert_no_secrets(f, fake_cert, challenge, expected_sig)
    finish_and_check_cleanup(f)

    # 4. 0xAA04 AuthenticationFailed verdict
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=256, on_usleep=mock_responder())
    f.handshake_until_cert(fake_cert)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    f.tx_bytes.clear()
    f.drain_tx()
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    f.drain_tx()
    f.tx_bytes.clear()
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, reject_msg))
    assert 'P0916_IAP2_AUTH_FAILED_RX\n' in f.logs()
    assert 'P0916_IAP2_AUTH_ACCEPTED\n' not in f.logs()
    finish_and_check_cleanup(f)

    # 5. Peer security guard rejects at submit when link becomes unencrypted
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=256)
    f.handshake_until_cert(fake_cert)
    f.peer_data[0xef] = 0
    f.update_peer()
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    assert 'P0916_IAP2_AUTH_SUBMIT_REJECT status=0x02020002\n' in f.logs()
    assert f.pending_worker is None and SIGN_REQ not in f.files
    f.tx_bytes.clear()
    f.drain_tx()
    finish_and_check_cleanup(f)

    # 6. Peer security guard aborts at collect if encryption drops mid-signing
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=256, on_usleep=mock_responder())
    f.handshake_until_cert(fake_cert)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    f.tx_bytes.clear()
    f.drain_tx()
    f.run_worker_to_completion()
    f.peer_data[0xef] = 0
    f.update_peer()
    f.run_scheduled_evm()
    assert 'P0916_BTSEC_RESPONSE status=0x02020002\n' in f.logs()
    assert 'P0916_IAP2_AUTH_RESP_ABORT' in f.logs()
    assert not f.tx_bytes
    finish_and_check_cleanup(f)

    # 7. Disconnect (event 4) mid-signing drains stale worker cleanly without sending 0xAA03
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=256, on_usleep=mock_responder())
    f.handshake_until_cert(fake_cert)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    f.tx_bytes.clear()
    f.drain_tx()
    f.send_rf_event(4)
    assert not f.active_timers
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    assert 'P0916_IAP2_AUTH_WORKER_DRAINED\n' in f.logs()
    assert not f.tx_bytes
    finish_and_check_cleanup(f)

    # 8. Signing timeout fires before helper replies -> cancels worker and drains cleanly
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=256)
    f.handshake_until_cert(fake_cert)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    f.tx_bytes.clear()
    f.drain_tx()
    f.fire_timer()
    assert 'P0916_IAP2_AUTH_SIGN_TIMEOUT\n' in f.logs()
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    assert 'P0916_IAP2_AUTH_WORKER_DRAINED\n' in f.logs()
    assert not f.tx_bytes
    assert SIGN_GO not in f.files and SIGN_REQ not in f.files
    finish_and_check_cleanup(f)

    # 9. EIR hook smoke check on candidate + stop hook register preservation check (first site)
    f = BtstackAuthFixture(candidate, fake_cert)
    f.start()
    f.arm.mem_write(OWNER + f.eir_buf_off, b'\x00' * 240)
    f.run_hook(f.eir_site, f.eir_site + 4, eir=True)
    assert f.arm.mem_read(OWNER + f.eir_len_off, 1) == b'\x12'
    assert 'P0916_CARPLAY_EIR_BUILT\n' in f.logs()
    assert_no_secrets(f, fake_cert, challenge, expected_sig)
    finish_and_check_cleanup(f)

    # 10. OOM fault injection on link_rx / link_identify_data / ident_cfg startup allocations
    for fail_at in (1, 2, 3):
        f = BtstackAuthFixture(candidate, fake_cert)
        f.malloc_fail_at = fail_at
        f.start()
        logs = f.logs()
        assert 'P0916_LINK_BUF_ALLOC_FAIL\n' in logs
        assert 'P0916_SDP_PUBLISHED' not in logs
        assert WCP_BT_MAC_PATH not in f.files
        assert not f.records and f.listener is None
        assert not f.allocs, f'leaked heap allocs on OOM fail_at={fail_at}: {f.allocs}'
        f.stop(f.stop_sites[1])
        assert not f.allocs

    # 11. ME_ReadLocalBdAddr lazy retry + persistent failure guard
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=256)
    f.local_bt_rc = 1
    f.start()
    assert 'P0916_LOCAL_BT_MAC_FAIL' in f.logs()
    assert WCP_BT_MAC_PATH not in f.files
    f.local_bt_rc = 0
    f.connect()
    f.tx_bytes.clear()
    f.drain_tx()
    f.rx_bytes(DETECT_BYTES)
    ctrl, seq, ack, sess, params = f.consume_tx_frame()
    f.drain_tx()
    peer_params = bytearray(params)
    peer_params[2] = f.peer_receive_limit >> 8
    peer_params[3] = f.peer_receive_limit & 0xff
    f.rx_bytes(make_frame(0xc0, 0x40, 0x2b, 0x00, bytes(peer_params)))
    f.tx_bytes.clear()
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x41, 0x2b, 0x02, csm_msg(0x1d00)))
    ctrl, seq, ack, sess, id_msg = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2c, 0x41, 0x02)
    assert bytes(f.local_bt_msb) in id_msg
    assert 'P0916_LOCAL_BT_MAC_READY\n' in f.logs()
    assert WCP_BT_MAC_PATH in f.files
    assert_no_secrets(f, fake_cert, challenge, expected_sig)
    finish_and_check_cleanup(f)

    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=256)
    f.local_bt_rc = 1
    f.start()
    f.connect()
    f.tx_bytes.clear()
    f.drain_tx()
    f.rx_bytes(DETECT_BYTES)
    _, _, _, _, params = f.consume_tx_frame()
    f.drain_tx()
    peer_params = bytearray(params)
    peer_params[2] = f.peer_receive_limit >> 8
    peer_params[3] = f.peer_receive_limit & 0xff
    f.rx_bytes(make_frame(0xc0, 0x40, 0x2b, 0x00, bytes(peer_params)))
    f.tx_bytes.clear()
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x41, 0x2b, 0x02, csm_msg(0x1d00)))
    assert not f.tx_bytes
    assert 'P0916_IAP2_IDENTIFY_NO_BT_MAC\n' in f.logs()
    finish_and_check_cleanup(f)

    mode_label = 'coupled mfi_signer + btstack' if signer_bytes is not None else 'btstack (mocked IPC)'
    print(f'PASS: [{profile}] All 11 full-session & fault-injection ARM Unicorn scenarios passed ({mode_label}).')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--signer', type=Path, help='optional mfi_signer for coupled end-to-end IPC check')
    args = parser.parse_args()
    verify_all(args.candidate.read_bytes(), args.signer.read_bytes() if args.signer else None, profile=args.profile)
