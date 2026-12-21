"""Unit and emulator verification tests for wireless CarPlay audio relay & EABI helpers.

Tests:
1. ARM32 Unicorn verification of native/wcp_aeabi_div.c (__aeabi_idiv, __aeabi_uidiv,
   __aeabi_idivmod, __aeabi_uidivmod, __aeabi_ldivmod, __aeabi_uldivmod, abs)
   with callee-saved register / AAPCS stack alignment checks.
2. ChaCha20-Poly1305 RTP decryption + big-endian stock Swap16Mem PCM RTP packing.
3. Opus 16 kHz mono mic encode -> ChaCha20 RTP -> decrypt -> decode + PLC + 48 kHz mono->stereo upmix.
4. FAAD2 AAC-LC 48 kHz stereo decoder on both raw CarPlay AU and RFC 3640 AU-header RTP packets.
5. RTPJitterBuffer pacing state machine (buffering cap <54 nodes, 1->0 seamless transition, underrun snap).

Usage:
    py tools/test_wcp_audio_relay.py
"""

import ctypes
import math
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_wcp_hook_so import (
    HOOK_PATH,
    ZIG_DEFAULT,
    compile_cached_codec_objs,
    codec_compile_specs,
    verify_qnx65_so,
)
from test_wcp_crypto_and_pairing import find_emulator, py_aead_open, py_aead_seal

EMU_DEFAULT = find_emulator()
if EMU_DEFAULT:
    sys.path.insert(0, str(EMU_DEFAULT))


ARM_DIV_HARNESS_C = r"""
#include <stdint.h>

extern int abs(int x);
extern int __aeabi_idiv(int num, int den);
extern unsigned __aeabi_uidiv(unsigned num, unsigned den);
extern uint64_t __aeabi_uidivmod(uint32_t num, uint32_t den);
extern uint64_t __aeabi_idivmod(int32_t num, int32_t den);

/* Force real register-level EABI calls so both AAPCS return regs and callee-saved regs are exercised. */
__attribute__((noinline))
static int call_ldivmod(int64_t num, int64_t den, int64_t *q_out, int64_t *r_out)
{
    register uint32_t r0 __asm__("r0") = (uint32_t)(uint64_t)num;
    register uint32_t r1 __asm__("r1") = (uint32_t)((uint64_t)num >> 32);
    register uint32_t r2 __asm__("r2") = (uint32_t)(uint64_t)den;
    register uint32_t r3 __asm__("r3") = (uint32_t)((uint64_t)den >> 32);
    __asm__ volatile(
        "bl __aeabi_ldivmod\n"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3)
        :
        : "ip", "lr", "memory", "cc"
    );
    *q_out = (int64_t)((uint64_t)r0 | ((uint64_t)r1 << 32));
    *r_out = (int64_t)((uint64_t)r2 | ((uint64_t)r3 << 32));
    return 0;
}

__attribute__((noinline))
static int call_uldivmod(uint64_t num, uint64_t den, uint64_t *q_out, uint64_t *r_out)
{
    register uint32_t r0 __asm__("r0") = (uint32_t)num;
    register uint32_t r1 __asm__("r1") = (uint32_t)(num >> 32);
    register uint32_t r2 __asm__("r2") = (uint32_t)den;
    register uint32_t r3 __asm__("r3") = (uint32_t)(den >> 32);
    __asm__ volatile(
        "bl __aeabi_uldivmod\n"
        : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3)
        :
        : "ip", "lr", "memory", "cc"
    );
    *q_out = (uint64_t)r0 | ((uint64_t)r1 << 32);
    *r_out = (uint64_t)r2 | ((uint64_t)r3 << 32);
    return 0;
}

__attribute__((section(".text.entry")))
int run_aeabi_tests(void)
{
    if (abs(-42) != 42 || abs(0) != 0 || abs(12345) != 12345)
        return 1;
    if (__aeabi_idiv(-1000000, 7) != -142857 || __aeabi_idiv(1000000, -7) != -142857)
        return 2;
    if (__aeabi_idiv(-1000000, -7) != 142857 || __aeabi_uidiv(0xf0000003u, 10u) != 402653184u)
        return 3;

    uint64_t dm = __aeabi_idivmod(-100, 7);
    if ((int32_t)(uint32_t)dm != -14 || (int32_t)(uint32_t)(dm >> 32) != -2)
        return 4;

    uint64_t udm = __aeabi_uidivmod(0x80000005u, 4u);
    if ((uint32_t)udm != 0x20000001u || (uint32_t)(udm >> 32) != 1u)
        return 5;

    int64_t lq = 0, lr = 0;
    call_ldivmod(-1000000000007LL, 12345LL, &lq, &lr);
    if (lq != -81004455LL || lr != -3032LL)
        return 6;

    call_ldivmod(-1000000000007LL, -12345LL, &lq, &lr);
    if (lq != 81004455LL || lr != -3032LL)
        return 7;

    uint64_t uq = 0, ur = 0;
    call_uldivmod(0x123456789abcdef1ULL, 0x10001ULL, &uq, &ur);
    /* Python check: q = 0x123444445555, r = 0x10001 - ? -> verify exact algebra */
    if (uq * 0x10001ULL + ur != 0x123456789abcdef1ULL || ur >= 0x10001ULL)
        return 8;

    /* Divide by zero safety */
    call_uldivmod(12345ULL, 0ULL, &uq, &ur);
    if (uq != 0ULL || ur != 0ULL)
        return 9;

    return 0;
}
"""


def test_arm32_aeabi_div_unicorn():
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_ALL
    from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP

    repo = Path(__file__).resolve().parents[1]
    div_c = repo / 'native' / 'wcp_aeabi_div.c'
    arm_flags = [
        '-target', 'arm-linux-gnueabi',
        '-mcpu=cortex_a9+strict_align',
        '-marm',
        '-mfloat-abi=soft',
        '-Os',
        '-ffreestanding',
        '-fno-builtin',
        '-fno-stack-protector',
        '-fno-unwind-tables',
        '-fno-asynchronous-unwind-tables',
    ]

    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        h_c = tdp / 'harness.c'
        h_c.write_text(ARM_DIV_HARNESS_C, encoding='utf-8')
        div_o = tdp / 'div.o'
        h_o = tdp / 'harness.o'
        bin_f = tdp / 'test.bin'
        elf_f = tdp / 'test.elf'
        ld_f = tdp / 'test.ld'
        ld_f.write_text(
            'SECTIONS { . = 0x10000; .text : { *(.text.entry) *(.text*) } '
            '.rodata : { *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) } }\n',
            encoding='utf-8',
        )
        subprocess.run([ZIG_DEFAULT, 'cc', *arm_flags, '-c', str(div_c), '-o', str(div_o)], check=True)
        subprocess.run([ZIG_DEFAULT, 'cc', *arm_flags, '-c', str(h_c), '-o', str(h_o)], check=True)
        subprocess.run([ZIG_DEFAULT, 'ld.lld', '-e', 'run_aeabi_tests', '-T', str(ld_f), str(h_o), str(div_o), '-o', str(elf_f)], check=True)
        subprocess.run([ZIG_DEFAULT, 'objcopy', '-O', 'binary', str(elf_f), str(bin_f)], check=True)
        code = bin_f.read_bytes()

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    from test_wcp_aac_arm import strict_arm
    strict_arm(uc)
    uc.mem_map(0x10000, 0x10000, UC_PROT_ALL)
    uc.mem_map(0x80000, 0x10000, UC_PROT_ALL)
    uc.mem_write(0x10000, code)
    halt_addr = 0x1f000
    uc.reg_write(UC_ARM_REG_SP, 0x8f000)  # 8-byte aligned
    from unicorn.arm_const import UC_ARM_REG_LR
    uc.reg_write(UC_ARM_REG_LR, halt_addr)
    uc.emu_start(0x10000, halt_addr, count=200000)
    assert uc.reg_read(UC_ARM_REG_PC) == halt_addr
    rc = uc.reg_read(UC_ARM_REG_R0)
    assert rc == 0, f'ARM32 __aeabi_* div test failed with rc={rc}'
    print('PASS: Unicorn ARM32 __aeabi_idiv/uidiv/idivmod/uidivmod/ldivmod/uldivmod/abs verified')


class BitWriter:
    def __init__(self):
        self.buf = bytearray()
        self.cur = 0
        self.nbits = 0

    def put(self, val: int, bits: int):
        for i in range(bits - 1, -1, -1):
            self.cur = (self.cur << 1) | ((val >> i) & 1)
            self.nbits += 1
            if self.nbits == 8:
                self.buf.append(self.cur)
                self.cur = 0
                self.nbits = 0

    def flush(self) -> bytes:
        if self.nbits > 0:
            self.buf.append(self.cur << (8 - self.nbits))
            self.cur = 0
            self.nbits = 0
        return bytes(self.buf)


def build_minimal_raw_aac_lc_stereo_frame() -> bytes:
    """Build a valid ISO 13818-7 raw AAC-LC stereo CPE silent frame (48 kHz, 1024 samples)."""
    bw = BitWriter()
    bw.put(1, 3)   # id_syn_ele = ID_CPE (1)
    bw.put(0, 4)   # element_instance_tag = 0
    bw.put(1, 1)   # common_window = 1
    # ics_info(common_window=1):
    bw.put(0, 1)   # ics_reserved_bit
    bw.put(0, 2)   # window_sequence = ONLY_LONG_SEQUENCE (0)
    bw.put(0, 1)   # window_shape = 0
    bw.put(0, 6)   # max_sfb = 0
    bw.put(0, 1)   # predictor_data_present = 0
    bw.put(0, 2)   # ms_mask_present = 0
    # Left & Right individual_channel_stream (max_sfb = 0):
    for _ in range(2):
        bw.put(128, 8)  # global_gain
        # section_data & scale_factor_data skipped when max_sfb == 0
        bw.put(0, 1)    # pulse_data_present = 0
        bw.put(0, 1)    # tns_data_present = 0
        bw.put(0, 1)    # gain_control_data_present = 0
        # spectral_data skipped when max_sfb == 0
    bw.put(7, 3)   # id_syn_ele = ID_END (7)
    return bw.flush()


def compile_host_relay_dll(repo: Path, out_dll: Path) -> ctypes.CDLL:
    native = repo / 'native'
    host_flags = ['-O2', '-DWCP_HOST_TEST=1']
    objs = compile_cached_codec_objs(repo, ZIG_DEFAULT, codec_compile_specs(native), host_flags=host_flags)

    own_incs = ['-I', str(native), '-I', str(native / 'third_party' / 'opus' / 'include')]
    own_srcs = [native / 'wcp_crypto.c', native / 'wcp_audio_relay.c']
    with tempfile.TemporaryDirectory() as td:
        tdp = Path(td)
        for s in own_srcs:
            obj = tdp / f'{s.stem}.o'
            subprocess.run([ZIG_DEFAULT, 'cc', *host_flags, '-Wall', '-Wextra', '-Werror', *own_incs, '-c', str(s), '-o', str(obj)], check=True)
            objs.append(str(obj))
        subprocess.run([ZIG_DEFAULT, 'cc', '-shared', '-Wl,--export-all-symbols', *objs, '-o', str(out_dll)], check=True)
    return ctypes.CDLL(str(out_dll))


def setup_dll_protos(dll: ctypes.CDLL):
    dll.wcp_audio_decrypt_rtp.argtypes = [
        ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint16),
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
    ]
    dll.wcp_audio_decrypt_rtp.restype = ctypes.c_int

    dll.wcp_audio_pack_stock_pcm_rtp.argtypes = [
        ctypes.c_uint16, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_int16), ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
    ]
    dll.wcp_audio_pack_stock_pcm_rtp.restype = ctypes.c_size_t

    dll.wcp_audio_extract_aac_aus.argtypes = [
        ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_size_t), ctypes.c_size_t,
    ]
    dll.wcp_audio_extract_aac_aus.restype = ctypes.c_size_t

    dll.wcp_aac_dec_create.argtypes = [ctypes.c_int, ctypes.c_int]
    dll.wcp_aac_dec_create.restype = ctypes.c_void_p
    dll.wcp_aac_dec_destroy.argtypes = [ctypes.c_void_p]
    dll.wcp_aac_dec_destroy.restype = None
    dll.wcp_aac_dec_decode.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_int16), ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    dll.wcp_aac_dec_decode.restype = ctypes.c_int

    dll.wcp_opus_dec_create.argtypes = [ctypes.c_int, ctypes.c_int]
    dll.wcp_opus_dec_create.restype = ctypes.c_void_p
    dll.wcp_opus_dec_destroy.argtypes = [ctypes.c_void_p]
    dll.wcp_opus_dec_destroy.restype = None
    dll.wcp_opus_dec_decode.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
        ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int16), ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    dll.wcp_opus_dec_decode.restype = ctypes.c_int

    dll.wcp_opus_enc_create.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
    dll.wcp_opus_enc_create.restype = ctypes.c_void_p
    dll.wcp_opus_enc_destroy.argtypes = [ctypes.c_void_p]
    dll.wcp_opus_enc_destroy.restype = None
    dll.wcp_opus_enc_encode.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_int16), ctypes.c_int,
        ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t,
    ]
    dll.wcp_opus_enc_encode.restype = ctypes.c_int

    dll.wcp_audio_pacing_budget.argtypes = [
        ctypes.c_uint8, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
        ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_int),
    ]
    dll.wcp_audio_pacing_budget.restype = ctypes.c_uint32

    dll.wcp_audio_check_buf_recovery.argtypes = [
        ctypes.c_uint8, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint64),
    ]
    dll.wcp_audio_check_buf_recovery.restype = ctypes.c_int

    dll.wcp_audio_is_ctrl_packet.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]
    dll.wcp_audio_is_ctrl_packet.restype = ctypes.c_int

    dll.wcp_audio_aac_seq_accept.argtypes = [
        ctypes.c_uint16, ctypes.POINTER(ctypes.c_uint16), ctypes.POINTER(ctypes.c_int),
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
    ]
    dll.wcp_audio_aac_seq_accept.restype = ctypes.c_int

    dll.wcp_audio_stats_60s_due.argtypes = [
        ctypes.c_uint64, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64),
    ]
    dll.wcp_audio_stats_60s_due.restype = ctypes.c_int


def seal_rtp(key: bytes, pt: int, seq: int, ts: int, ssrc: int, nonce_val: int, payload: bytes) -> bytes:
    hdr = struct.pack('>BBHII', 0x80, pt, seq & 0xffff, ts & 0xffffffff, ssrc & 0xffffffff)
    aad = hdr[4:12]
    nonce8 = struct.pack('<Q', nonce_val)
    ct, tag = py_aead_seal(key, b'\x00\x00\x00\x00' + nonce8, aad, payload)
    return hdr + ct + tag + nonce8


def sine_samples(rate: int, freq: float, count: int, offset: int = 0) -> list[int]:
    return [int(14000.0 * math.sin(2.0 * math.pi * freq * (offset + i) / rate)) for i in range(count)]


def dominant_corr_1khz(samples: list[int], rate: int, freq: float) -> float:
    n = len(samples)
    s_sin = sum(samples[i] * math.sin(2.0 * math.pi * freq * i / rate) for i in range(n))
    s_cos = sum(samples[i] * math.cos(2.0 * math.pi * freq * i / rate) for i in range(n))
    mag = math.hypot(s_sin, s_cos)
    energy = math.sqrt(sum(float(x) * float(x) for x in samples) * (n / 2.0))
    return mag / energy if energy > 0 else 0.0


def tone_aus():
    """Split the generated 440 Hz left, 1 kHz right fixture without an external codec."""
    data = Path(__file__).with_name('fixtures').joinpath('aac_lc_48k_stereo.adts').read_bytes()
    blocks = []
    while data:
        assert len(data) >= 7 and data[:2] == bytes.fromhex('fff1')
        assert data[2] >> 2 == 19 and ((data[2] & 1) << 2 | data[3] >> 6) == 2
        n = (data[3] & 3) << 11 | data[4] << 3 | data[5] >> 5
        assert 7 < n <= len(data) and data[6] & 3 == 0
        blocks.append(data[7:n])
        data = data[n:]
    assert len(blocks) == 16
    return blocks


def check_tones(pcm):
    assert len(pcm) >= 4 * 2048
    for i, freq, other in ((0, 440, 1000), (1, 1000, 440)):
        samples = pcm[i::2]
        rms = math.sqrt(sum(v*v for v in samples) / len(samples))
        assert 6300 < rms < 9700 and max(map(abs, samples)) < 18000, (i, rms)
        assert dominant_corr_1khz(samples, 48000, freq) > 0.96
        assert dominant_corr_1khz(samples, 48000, other) < 0.05
        assert all(abs(samples[k] - samples[k-1]) < 3400 for k in range(1024, len(samples), 1024))


def test_faad_host(dll, blocks):
    assert not dll.wcp_aac_dec_create(44100, 2) and not dll.wcp_aac_dec_create(48000, 1)
    pcm = (ctypes.c_int16 * 2049)()
    frames = ctypes.c_size_t()
    for offset in range(4):
        dec = dll.wcp_aac_dec_create(48000, 2)
        assert dec
        def decode(au, cap=2048):
            storage = (ctypes.c_uint8 * (offset + len(au)))()
            ptr = ctypes.cast(ctypes.byref(storage, offset), ctypes.POINTER(ctypes.c_uint8))
            ctypes.memmove(ptr, au, len(au))
            frames.value = 99
            pcm[2048] = 0x1357
            rc = dll.wcp_aac_dec_decode(dec, ptr, len(au), pcm, cap, ctypes.byref(frames))
            assert pcm[2048] == 0x1357
            return rc, frames.value

        try:
            for bad, cap in [(b'', 2048), (b'\xff', 2048), (blocks[0], 2047), (bytes(2049), 2048)]:
                rc, n = decode(bad, cap)
                assert rc != 0 and n == 0
            assert decode(blocks[0]) == (0, 0)
            audio = []
            for au in blocks[1:]:
                assert decode(au) == (0, 1024)
                audio.extend(pcm[:2048])
            check_tones(audio)
            # FAAD's metadata shortcut can return NULL with error == 0.
            rc, n = decode(b'TAG' + bytes(125))
            assert rc and not n
            assert decode(blocks[1]) == (0, 1024)
            if offset == 0:
                reference = audio
            else:
                assert audio == reference
        finally:
            dll.wcp_aac_dec_destroy(dec)
    print('PASS: FAAD2 stereo tones, channel separation, RMS, continuity, bad AU and offsets 0..3')
    return reference


def test_audio_relay_host():
    repo = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        dll_path = Path(td) / 'audio_relay_test.dll'
        dll = compile_host_relay_dll(repo, dll_path)
        setup_dll_protos(dll)

        key = bytes(range(32))
        key_c = (ctypes.c_uint8 * 32)(*key)

        # 1. Opus 16 kHz mono mic encode -> ChaCha20 RTP -> decrypt -> decode + PLC
        enc = dll.wcp_opus_enc_create(16000, 1, 32000, 6)
        dec16 = dll.wcp_opus_dec_create(16000, 1)
        assert enc and dec16
        decoded_all = []
        last_wire = None
        for fidx in range(6):
            pcm_in = sine_samples(16000, 1000.0, 320, fidx * 320)
            in_arr = (ctypes.c_int16 * 320)(*pcm_in)
            obuf = (ctypes.c_uint8 * 512)()
            elen = dll.wcp_opus_enc_encode(enc, in_arr, 320, obuf, 512)
            assert elen > 10
            opus_pkt = bytes(obuf[:elen])
            wire = seal_rtp(key, 0x60, 100 + fidx, 1000 + fidx * 320, 0x11223344, fidx, opus_pkt)
            last_wire = wire

            w_arr = (ctypes.c_uint8 * len(wire))(*wire)
            pbuf = (ctypes.c_uint8 * 2048)()
            plen = ctypes.c_size_t(0)
            pt = ctypes.c_uint8(0)
            seq = ctypes.c_uint16(0)
            ts = ctypes.c_uint32(0)
            ssrc = ctypes.c_uint32(0)
            drc = dll.wcp_audio_decrypt_rtp(key_c, w_arr, len(wire), pbuf, 2048,
                                            ctypes.byref(plen), ctypes.byref(pt),
                                            ctypes.byref(seq), ctypes.byref(ts), ctypes.byref(ssrc))
            assert drc == 0
            assert (pt.value, seq.value, ts.value, ssrc.value) == (0x60, 100 + fidx, 1000 + fidx * 320, 0x11223344)
            assert bytes(pbuf[:plen.value]) == opus_pkt

            dpcm = (ctypes.c_int16 * 960)()
            dframes = ctypes.c_size_t(0)
            rc = dll.wcp_opus_dec_decode(dec16, pbuf, plen.value, 0, 0, dpcm, 960, ctypes.byref(dframes))
            assert rc == 0 and dframes.value == 320
            decoded_all.extend(dpcm[:320])

        corr = dominant_corr_1khz(decoded_all[-640:], 16000, 1000.0)
        assert corr > 0.90, f'Opus 16k round-trip 1kHz correlation too low: {corr}'

        # PLC check on packet loss
        plc_pcm = (ctypes.c_int16 * 960)()
        plc_frames = ctypes.c_size_t(0)
        rc = dll.wcp_opus_dec_decode(dec16, None, 0, 0, 320, plc_pcm, 960, ctypes.byref(plc_frames))
        assert rc == 0 and plc_frames.value == 320
        assert max(abs(x) for x in plc_pcm[:320]) > 500

        # Bad auth tag rejection
        bad = bytearray(last_wire)
        bad[-10] ^= 0xff
        bad_arr = (ctypes.c_uint8 * len(bad))(*bad)
        pbuf = (ctypes.c_uint8 * 2048)()
        plen = ctypes.c_size_t(0)
        assert dll.wcp_audio_decrypt_rtp(key_c, bad_arr, len(bad), pbuf, 2048,
                                         ctypes.byref(plen), None, None, None, None) == -6754

        dll.wcp_opus_enc_destroy(enc)
        dll.wcp_opus_dec_destroy(dec16)
        print(f'PASS: Opus 16 kHz round-trip + ChaCha20 RTP + PLC verified (1kHz corr={corr:.4f})')

        # 2. Opus 48 kHz mono -> stereo upmix & big-endian Swap16Mem packing check
        enc48 = dll.wcp_opus_enc_create(48000, 1, 48000, 6)
        dec48 = dll.wcp_opus_dec_create(48000, 1)
        assert enc48 and dec48
        pcm48_in = (ctypes.c_int16 * 960)(*sine_samples(48000, 1000.0, 960, 0))
        o48 = (ctypes.c_uint8 * 512)()
        e48 = dll.wcp_opus_enc_encode(enc48, pcm48_in, 960, o48, 512)
        assert e48 > 10
        upcm = (ctypes.c_int16 * (960 * 2))()
        uframes = ctypes.c_size_t(0)
        assert dll.wcp_opus_dec_decode(dec48, o48, e48, 1, 0, upcm, 960, ctypes.byref(uframes)) == 0
        assert uframes.value == 960
        for i in range(960):
            assert upcm[i * 2] == upcm[i * 2 + 1], 'Stereo upmix L!=R'

        out_rtp = (ctypes.c_uint8 * 2048)()
        rtp_len = dll.wcp_audio_pack_stock_pcm_rtp(77, 0x12345678, 0xaabbccdd, upcm, 512, out_rtp, 2048)
        assert rtp_len == 12 + 512 * 2
        rtp_bytes = bytes(out_rtp[:rtp_len])
        assert rtp_bytes[:12] == struct.pack('>BBHII', 0x80, 0x60, 77, 0x12345678, 0xaabbccdd)
        # Verify big-endian byte swap matches >512h
        unpacked_be = struct.unpack('>512h', rtp_bytes[12:])
        assert list(unpacked_be) == list(upcm[:512]), 'Packed PCM is not big-endian for Swap16Mem!'
        dll.wcp_opus_enc_destroy(enc48)
        dll.wcp_opus_dec_destroy(dec48)
        print('PASS: Opus 48 kHz mono->stereo upmix and big-endian Swap16Mem RTP pack verified')

        # 3. FAAD2 AAC-LC 48 kHz stereo raw AU + RFC 3640 AU-header (1-AU and 2-AU) decode
        raw_au = build_minimal_raw_aac_lc_stereo_frame()
        aac = dll.wcp_aac_dec_create(48000, 2)
        assert aac

        # Raw AU inside encrypted RTP
        wire_raw = seal_rtp(key, 0x60, 1, 0, 0x102, 0, raw_au)
        wr_arr = (ctypes.c_uint8 * len(wire_raw))(*wire_raw)
        pbuf = (ctypes.c_uint8 * 2048)()
        plen = ctypes.c_size_t(0)
        assert dll.wcp_audio_decrypt_rtp(key_c, wr_arr, len(wire_raw), pbuf, 2048,
                                         ctypes.byref(plen), None, None, None, None) == 0
        au_ptrs = (ctypes.c_void_p * 4)()
        au_lens = (ctypes.c_size_t * 4)()
        n_aus = dll.wcp_audio_extract_aac_aus(pbuf, plen.value, au_ptrs, au_lens, 4)
        assert n_aus == 1 and au_lens[0] == len(raw_au)
        aac_pcm = (ctypes.c_int16 * 2048)()
        aac_frames = ctypes.c_size_t(0)
        rc = dll.wcp_aac_dec_decode(aac, ctypes.cast(au_ptrs[0], ctypes.POINTER(ctypes.c_uint8)),
                                    au_lens[0], aac_pcm, 2048, ctypes.byref(aac_frames))
        assert rc == 0 and aac_frames.value == 0, f'FAAD2 priming AAC-LC decode rc={rc} frames={aac_frames.value}'

        # RFC 3640 2-AU packet
        rfc_payload = (
            struct.pack('>HHH', 32, len(raw_au) << 3, len(raw_au) << 3) +
            raw_au + raw_au
        )
        wire_rfc = seal_rtp(key, 0x60, 2, 2048, 0x102, 1, rfc_payload)
        wr2 = (ctypes.c_uint8 * len(wire_rfc))(*wire_rfc)
        assert dll.wcp_audio_decrypt_rtp(key_c, wr2, len(wire_rfc), pbuf, 2048,
                                         ctypes.byref(plen), None, None, None, None) == 0
        n_aus2 = dll.wcp_audio_extract_aac_aus(pbuf, plen.value, au_ptrs, au_lens, 4)
        assert n_aus2 == 2 and au_lens[0] == len(raw_au) and au_lens[1] == len(raw_au)
        for idx in range(2):
            aac_frames.value = 0
            rc = dll.wcp_aac_dec_decode(aac, ctypes.cast(au_ptrs[idx], ctypes.POINTER(ctypes.c_uint8)),
                                        au_lens[idx], aac_pcm, 2048, ctypes.byref(aac_frames))
            assert rc == 0 and aac_frames.value == 1024
        dll.wcp_aac_dec_destroy(aac)
        print('PASS: FAAD2 AAC-LC 48 kHz stereo raw AU + RFC 3640 AU-header decode verified (1024 frames/AU)')
        blocks = tone_aus()
        reference = test_faad_host(dll, blocks)
        from test_wcp_aac_arm import verify_arm_aac
        verify_arm_aac(HOOK_PATH, blocks, reference, seal_rtp)

        # 4. RTPJitterBuffer pacing state machine (PREFILL=32768, REBUF_MIN=4096, BUF_FILL=10240, LEAD=10240)
        tx_ts = ctypes.c_uint32(100000)
        buf_sent = ctypes.c_uint32(0)
        synced = ctypes.c_int(0)

        # Prefill gate: while ts_synced=0 (fresh start or post-FLUSH), ring < 32768 frames must hold back
        # regardless of whether stock RTPJitterBuffer reports buffering=1 or already flipped to buffering=0.
        take0 = dll.wcp_audio_pacing_budget(1, 0, ctypes.byref(tx_ts), 30000, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert take0 == 0 and buf_sent.value == 0 and synced.value == 0
        tx_ts_buf0 = ctypes.c_uint32(0)
        buf_sent0 = ctypes.c_uint32(0)
        synced0 = ctypes.c_int(0)
        assert dll.wcp_audio_pacing_budget(0, 0, ctypes.byref(tx_ts_buf0), 18432, ctypes.byref(buf_sent0), ctypes.byref(synced0)) == 0
        assert synced0.value == 0 and tx_ts_buf0.value == 0
        take_buf0_go = dll.wcp_audio_pacing_budget(0, 0, ctypes.byref(tx_ts_buf0), 32768, ctypes.byref(buf_sent0), ctypes.byref(synced0))
        assert take_buf0_go == 8192 and synced0.value == 1 and tx_ts_buf0.value == 2048

        # Once prefilled (>= 32768): up to 10240 frames (40 packets = 213.3 ms > 80 ms / 3840-frame JB exit, < 54 nodes), sets ts_synced=1
        take1 = dll.wcp_audio_pacing_budget(1, 0, ctypes.byref(tx_ts), 34000, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert take1 == 10240 and buf_sent.value == 10240 and tx_ts.value == 100000 and synced.value == 1
        # Calling again while still buffering=1 must return 0 (no 54-node overflow!)
        take2 = dll.wcp_audio_pacing_budget(1, 0, ctypes.byref(tx_ts), 34000, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert take2 == 0

        # Seamless transition buffering 1 -> 0 with tx_ts already ahead by 10240 (== steady-state 10240): must NOT snap backwards!
        tx_ts.value += 10240
        take3 = dll.wcp_audio_pacing_budget(0, 100000, ctypes.byref(tx_ts), 34000, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert take3 == 0 and tx_ts.value == 110240 and buf_sent.value == 0

        # Once playhead advances by 1024 frames (lead 9216 < 10240), pacing releases 1024 frames (to lead=10240)
        take4 = dll.wcp_audio_pacing_budget(0, 101024, ctypes.byref(tx_ts), 34000, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert take4 == 1024 and tx_ts.value == 110240

        # Underrun/pause recovery: play_ts jumped past tx_ts -> snap to play_ts + 2048 and emit room (10240 - 2048 = 8192)
        take5 = dll.wcp_audio_pacing_budget(0, 200000, ctypes.byref(tx_ts), 34000, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert tx_ts.value == 202048 and take5 == 8192

        # Mid-stream underrun re-entry (buffering=1, ts_synced=1, buf_sent=0):
        # (a) ring < 4096 holds back; (b) ring == 4096 emits 4096 immediately without waiting for 32768 prefill
        buf_sent.value = 0
        synced.value = 1
        tx_ts.value = 104096
        assert dll.wcp_audio_pacing_budget(1, 100000, ctypes.byref(tx_ts), 3840, ctypes.byref(buf_sent), ctypes.byref(synced)) == 0
        take_rebuf_min = dll.wcp_audio_pacing_budget(1, 100000, ctypes.byref(tx_ts), 4096, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert take_rebuf_min == 4096 and buf_sent.value == 4096 and tx_ts.value == 104096

        # (c) ring=16896 (~352ms, < 32768 initial prefill) emits full 10240 immediately when synced=1
        buf_sent.value = 0
        synced.value = 1
        tx_ts.value = 104096
        take_rebuf_fast = dll.wcp_audio_pacing_budget(1, 100000, ctypes.byref(tx_ts), 16896, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert take_rebuf_fast == 10240 and buf_sent.value == 10240 and tx_ts.value == 104096

        # (d) Stale tx_ts < play_ts on mid-stream buffering=1 re-entry snaps tx_ts to play_ts + 2048
        buf_sent.value = 0
        synced.value = 1
        tx_ts.value = 295000
        take_rebuf_snap = dll.wcp_audio_pacing_budget(1, 300000, ctypes.byref(tx_ts), 16896, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert tx_ts.value == 302048 and take_rebuf_snap == 10240 and buf_sent.value == 10240

        # Post-FLUSH state reset: buffering=1 enforces 32768 prefill gate and starts fresh with 10240-frame budget
        buf_sent.value = 0
        synced.value = 0
        assert dll.wcp_audio_pacing_budget(1, 0, ctypes.byref(tx_ts), 30000, ctypes.byref(buf_sent), ctypes.byref(synced)) == 0
        take6 = dll.wcp_audio_pacing_budget(1, 0, ctypes.byref(tx_ts), 34000, ctypes.byref(buf_sent), ctypes.byref(synced))
        assert take6 == 10240 and buf_sent.value == 10240 and synced.value == 1
        print('PASS: RTPJitterBuffer pacing state machine verified')

        # 5. Control/RTCP packet filter on shared controlPort/dataPort 7070
        for pt in (200, 201, 212, 213, 214, 215):
            pkt = bytes([0x80, pt]) + b'\x00' * 46
            arr = (ctypes.c_uint8 * len(pkt))(*pkt)
            assert dll.wcp_audio_is_ctrl_packet(arr, len(pkt)) == 1, f'RTCP pt={pt} not filtered'
        for short_len in (12, 36):
            pkt = bytes([0x80, 0x60]) + b'\x00' * (short_len - 2)
            arr = (ctypes.c_uint8 * len(pkt))(*pkt)
            assert dll.wcp_audio_is_ctrl_packet(arr, len(pkt)) == 1, f'short len={short_len} not filtered'
        for rtp_pt in (0x60, 0x61, 0x65, 0xe0, 0xe1):
            pkt = bytes([0x80, rtp_pt]) + b'\x00' * 62
            arr = (ctypes.c_uint8 * len(pkt))(*pkt)
            assert dll.wcp_audio_is_ctrl_packet(arr, len(pkt)) == 0, f'RTP pt={rtp_pt:#x} wrongly filtered'
        print('PASS: Control/RTCP vs encrypted RTP packet filter verified')

        # 6. AAC RTP sequence deduplication, stale rejection, wraparound & gap tracking
        last_seq = ctypes.c_uint16(0)
        seq_valid = ctypes.c_int(0)
        seq_gaps = ctypes.c_uint32(0)
        seq_dups = ctypes.c_uint32(0)
        p_last = ctypes.byref(last_seq)
        p_valid = ctypes.byref(seq_valid)
        p_gaps = ctypes.byref(seq_gaps)
        p_dups = ctypes.byref(seq_dups)

        assert dll.wcp_audio_aac_seq_accept(65534, p_last, p_valid, p_gaps, p_dups) == 1
        assert (seq_valid.value, last_seq.value, seq_gaps.value, seq_dups.value) == (1, 65534, 0, 0)
        assert dll.wcp_audio_aac_seq_accept(65535, p_last, p_valid, p_gaps, p_dups) == 1
        assert dll.wcp_audio_aac_seq_accept(0, p_last, p_valid, p_gaps, p_dups) == 1
        assert (last_seq.value, seq_gaps.value, seq_dups.value) == (0, 0, 0)
        # Duplicate and stale wraparound packets dropped
        assert dll.wcp_audio_aac_seq_accept(0, p_last, p_valid, p_gaps, p_dups) == 0
        assert dll.wcp_audio_aac_seq_accept(65535, p_last, p_valid, p_gaps, p_dups) == 0
        assert (last_seq.value, seq_gaps.value, seq_dups.value) == (0, 0, 2)
        # Forward gap of 2 (0 -> 3)
        assert dll.wcp_audio_aac_seq_accept(3, p_last, p_valid, p_gaps, p_dups) == 1
        assert (last_seq.value, seq_gaps.value, seq_dups.value) == (3, 2, 2)
        # Large backward jump (stream reset, 0x4000 -> 1) accepted and counted as 1 gap event
        last_seq.value = 0x4000
        assert dll.wcp_audio_aac_seq_accept(1, p_last, p_valid, p_gaps, p_dups) == 1
        assert (last_seq.value, seq_gaps.value, seq_dups.value) == (1, 3, 2)
        print('PASS: AAC RTP sequence dedup/stale/wraparound/gap filter verified')

        # 7. Periodic 60s audio stats scheduler
        next_due = ctypes.c_uint64(0)
        assert dll.wcp_audio_stats_60s_due(0, 100000, ctypes.byref(next_due)) == 0
        assert dll.wcp_audio_stats_60s_due(10000, 0, ctypes.byref(next_due)) == 0
        assert dll.wcp_audio_stats_60s_due(10000, 69999, ctypes.byref(next_due)) == 0 and next_due.value == 70000
        assert dll.wcp_audio_stats_60s_due(10000, 70000, ctypes.byref(next_due)) == 1 and next_due.value == 130000
        assert dll.wcp_audio_stats_60s_due(10000, 71000, ctypes.byref(next_due)) == 0 and next_due.value == 130000
        assert dll.wcp_audio_stats_60s_due(10000, 130005, ctypes.byref(next_due)) == 1 and next_due.value == 190000
        # Large jump > 60s catches up past now_ms
        assert dll.wcp_audio_stats_60s_due(10000, 320000, ctypes.byref(next_due)) == 1 and next_due.value == 370000
        print('PASS: Periodic 60s audio stats scheduler verified')

        # 8. Buffering deadlock recovery (wcp_audio_check_buf_recovery)
        last_ur = ctypes.c_uint32(1)
        rec_sent = ctypes.c_uint32(10240)
        last_buf_ms = ctypes.c_uint64(1000)
        # 8a. Missed 1->0->1 cycle: jb_underruns incremented from 1 to 2 while buffering==1
        rc_ur = dll.wcp_audio_check_buf_recovery(
            1, 2, 0, 1020, ctypes.byref(last_ur), ctypes.byref(rec_sent), ctypes.byref(last_buf_ms)
        )
        assert rc_ur == 1 and last_ur.value == 2 and rec_sent.value == 0 and last_buf_ms.value == 0
        rec_take = dll.wcp_audio_pacing_budget(1, 0, ctypes.byref(tx_ts), 34000, ctypes.byref(rec_sent), ctypes.byref(synced))
        assert rec_take == 10240 and rec_sent.value == 10240

        # 8b. Stall timeout fallback: same underruns, startTicks==0 for >= 150 ms
        last_buf_ms.value = 1000
        assert dll.wcp_audio_check_buf_recovery(
            1, 2, 0, 1149, ctypes.byref(last_ur), ctypes.byref(rec_sent), ctypes.byref(last_buf_ms)
        ) == 0 and rec_sent.value == 10240
        assert dll.wcp_audio_check_buf_recovery(
            1, 2, 0, 1150, ctypes.byref(last_ur), ctypes.byref(rec_sent), ctypes.byref(last_buf_ms)
        ) == 2 and rec_sent.value == 0 and last_buf_ms.value == 0

        # 8c. Healthy countdown (startTicks != 0) preserves buf_sent_frames
        rec_sent.value = 10240
        last_buf_ms.value = 1000
        assert dll.wcp_audio_check_buf_recovery(
            1, 2, 99999, 2000, ctypes.byref(last_ur), ctypes.byref(rec_sent), ctypes.byref(last_buf_ms)
        ) == 0 and rec_sent.value == 10240

        # 8d. buffering == 0 clears last_buf_tx_ms
        assert dll.wcp_audio_check_buf_recovery(
            0, 2, 99999, 2000, ctypes.byref(last_ur), ctypes.byref(rec_sent), ctypes.byref(last_buf_ms)
        ) == 0 and last_buf_ms.value == 0
        print('PASS: Buffering deadlock recovery (underrun gen & startTicks==0 stall) verified')


def test_audio_relay_oom_fd_recycle_arm():
    from unicorn.arm_const import UC_ARM_REG_R0
    from test_wcp_aac_arm import AudioCPU, GPR, IO

    class FaultAudioCPU(AudioCPU):
        def __init__(self, path):
            super().__init__(path)
            self.next_fd = 10
            self.open_fds = set()
            self.close_counts = {}
            self.bound_ports = {}
            self.fd_to_port = {}
            self.fail_calloc = False
            self.fail_pthread_create = False
            self.fail_socket_on_call = None
            self.socket_call_idx = 0

        def trap(self, cpu, pc, size, user):
            name = self.stubs[pc]
            a, b, _n = (cpu.reg_read(reg) for reg in GPR[:3])
            if name == 'socket':
                idx = self.socket_call_idx
                self.socket_call_idx += 1
                if self.fail_socket_on_call is not None and idx == self.fail_socket_on_call:
                    cpu.reg_write(UC_ARM_REG_R0, 0xffffffff)
                    return
                fd = self.next_fd
                self.next_fd += 1
                self.open_fds.add(fd)
                self.close_counts[fd] = 0
                cpu.reg_write(UC_ARM_REG_R0, fd)
                return
            if name == 'bind':
                port = struct.unpack('>H', bytes(cpu.mem_read(b + 2, 2)))[0]
                if port in self.bound_ports:
                    cpu.reg_write(UC_ARM_REG_R0, 0xffffffff)
                    return
                self.bound_ports[port] = a
                self.fd_to_port[a] = port
                cpu.reg_write(UC_ARM_REG_R0, 0)
                return
            if name == 'close':
                assert a in self.close_counts, f'closing unknown fd {a}'
                self.close_counts[a] += 1
                assert self.close_counts[a] == 1, f'double close on fd {a}'
                self.open_fds.discard(a)
                port = self.fd_to_port.pop(a, None)
                if port is not None:
                    self.bound_ports.pop(port, None)
                cpu.reg_write(UC_ARM_REG_R0, 0)
                return
            if name == 'calloc' and self.fail_calloc:
                cpu.reg_write(UC_ARM_REG_R0, 0)
                return
            if name == 'pthread_create' and self.fail_pthread_create:
                cpu.reg_write(UC_ARM_REG_R0, 12)  # ENOMEM
                return
            super().trap(cpu, pc, size, user)

    def init_vm():
        vm = FaultAudioCPU(HOOK_PATH)
        key = bytes(range(32))
        vm.cpu.mem_write(IO, key)
        vm.cpu.mem_write(
            IO + 128,
            struct.pack('<5I', *(vm.stub(n) for n in ('log', 'bind', 'recvfrom', 'sendto', 'close'))),
        )
        vm.call('wcp_audio_relay_init', IO + 128)
        return vm

    K_NO_MEM = (-6728) & 0xffffffff
    K_UNKNOWN = (-6700) & 0xffffffff
    jb = IO + 0x5000

    # 1. Single-socket failure paths (ext_fd fails, then lo_fd fails)
    vm = init_vm()
    vm.socket_call_idx = 0
    vm.fail_socket_on_call = 0  # ext_fd fails, lo_fd succeeds -> lo_fd closed once
    assert vm.call('wcp_audio_relay_start', 0, 102, 0x00800000, 0, 7070, 7072, 2, jb, IO, IO) == K_UNKNOWN
    assert not vm.open_fds and not vm.bound_ports

    vm.socket_call_idx = 0
    vm.fail_socket_on_call = 1  # ext_fd binds 7070, lo_fd fails -> ext_fd closed & 7070 released
    assert vm.call('wcp_audio_relay_start', 0, 102, 0x00800000, 0, 7070, 7072, 2, jb, IO, IO) == K_UNKNOWN
    assert not vm.open_fds and not vm.bound_ports
    vm.fail_socket_on_call = None

    # 2. Keep slot 1 (ALT, port 7071) active while stressing slot 0 (MAIN, port 7070)
    assert vm.call('wcp_audio_relay_start', 1, 101, 0x00000010, 0, 7071, 7073, 2, jb, IO, IO) == 0
    slot1_fds = set(vm.open_fds)
    assert len(slot1_fds) == 2 and 7071 in vm.bound_ports

    # 3. 100 consecutive OOM decoder creation failures each for AAC, Opus 16k, Opus 48k on exclusive port 7070
    cases = [
        ('AAC-LC 48k', 102, 0x00800000),
        ('Opus 16k', 100, 0x10000000),
        ('Opus 48k', 102, 0x40000000),
    ]
    for label, wire_type, wire_fmt in cases:
        vm.fail_calloc = True
        for attempt in range(100):
            rc = vm.call('wcp_audio_relay_start', 0, wire_type, wire_fmt, 0, 7070, 7072, 2, jb, IO, IO)
            assert rc == K_NO_MEM, f'{label} attempt={attempt} expected WCP_kNoMemoryErr, got {rc:#x}'
            assert vm.open_fds == slot1_fds, f'{label} attempt={attempt} leaked FDs: {vm.open_fds - slot1_fds}'
            assert 7070 not in vm.bound_ports, f'{label} attempt={attempt} leaked port 7070'
        vm.fail_calloc = False
        # Same exclusive port 7070 must immediately start cleanly after 100 OOM failures
        assert vm.call('wcp_audio_relay_start', 0, wire_type, wire_fmt, 0, 7070, 7072, 2, jb, IO, IO) == 0
        assert len(vm.open_fds) == 4 and 7070 in vm.bound_ports and 7071 in vm.bound_ports
        # Normal stop + repeated stop must close slot 0 FDs exactly once and leave slot 1 untouched
        vm.call('wcp_audio_relay_stop', 0)
        vm.call('wcp_audio_relay_stop', 0)
        assert vm.open_fds == slot1_fds and 7070 not in vm.bound_ports and 7071 in vm.bound_ports

    vm.call('wcp_audio_relay_stop_all')
    assert not vm.open_fds and not vm.bound_ports
    assert len(vm.close_counts) >= 608
    assert all(cnt == 1 for cnt in vm.close_counts.values()), 'FD close count != 1'

    # 4. pthread_create failure on fresh VM closes decoder + both FDs and releases port 7070
    vm2 = init_vm()
    vm2.fail_pthread_create = True
    assert vm2.call('wcp_audio_relay_start', 0, 102, 0x00800000, 0, 7070, 7072, 2, jb, IO, IO) == K_NO_MEM
    assert not vm2.open_fds and not vm2.bound_ports
    vm2.fail_pthread_create = False
    assert vm2.call('wcp_audio_relay_start', 0, 102, 0x00800000, 0, 7070, 7072, 2, jb, IO, IO) == 0
    vm2.call('wcp_audio_relay_stop_all')
    assert not vm2.open_fds and not vm2.bound_ports
    assert all(cnt == 1 for cnt in vm2.close_counts.values())
    print(
        f'PASS: ARM32 wcp_audio_relay_start OOM/sock/thread FD recycle verified '
        f'(3x100 decoder OOM + exclusive port 7070 reuse, {len(vm.close_counts)} FDs closed 1x each)'
    )


def main():
    size, exports, undefs = verify_qnx65_so(HOOK_PATH)
    print(f'PASS: QNX 6.5 hook .so verified ({size} bytes, {len(exports)} exports, {len(undefs)} undefs)')
    test_arm32_aeabi_div_unicorn()
    test_audio_relay_host()
    test_audio_relay_oom_fd_recycle_arm()
    print('ALL WCP AUDIO RELAY TESTS PASSED.')


if __name__ == '__main__':
    main()
