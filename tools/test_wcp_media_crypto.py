"""Media crypto and QNX 6.5 hook ELF verification tests for Stage 6B-1.

Tests:
1. Screen 110 framing (128B header AAD, bodySize -= 16 for opcode==0, unencrypted pass-through for opcode!=0, auth failure rejection).
2. Audio 100/101 RX ChaCha20-Poly1305 decryption (8B AAD = timestamp+SSRC, 16B tag, 8B nonce).
3. Mic TX ChaCha20-Poly1305 chunked RTP splitting (>1416B payload -> multiple encrypted packets with advancing seq & timestamp).
4. DataStream-Salt<u64> & Events-Salt HKDF key derivation (64-bit decimal without uldivmod).
5. QNX 6.5 ARM32 ELF verification on built libp0916_wcp_hook.so.

Usage:
    py -3.12 tools/test_wcp_media_crypto.py
"""

import argparse
import ctypes
import hashlib
import hmac
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_wcp_hook_so import CFLAGS, HOOK_PATH, ZIG_DEFAULT, build_hook_so, verify_qnx65_so
from p0916_arm_calls import Exec
from test_wcp_crypto_and_pairing import find_emulator, py_aead_open, py_aead_seal
from wcp_profiles import ALL_PROFILES, resolve_profile

HOOK_ABI_ADDRS: dict[str, dict[str, int]] = {
    'p0916': {
        'iface_ret': 0x15d9bc,
        'si_sharedptr_ret': 0x1669a8,
        'mgr_size': 0x580,
        'dims_off': 0x268,
    },
    'k0730_052prod': {
        'iface_ret': 0x158cc8,
        'si_sharedptr_ret': 0x162988,
        'mgr_size': 0x360,
        'dims_off': 0x2c0,
        'new_mgr_ret': 0x16d7a0,
        'si_state_cb_addr': 0x161eec,
    },
    'au57x_k3663': {
        'iface_ret': 0x158ba0,
        'si_sharedptr_ret': 0x1627a8,
        'mgr_size': 0x360,
        'dims_off': 0x2c0,
        'new_mgr_ret': 0x16d5c0,
        'si_state_cb_addr': 0x161d0c,
    },
    'aug22_mu1438': {
        'iface_ret': 0x141734,
        'si_sharedptr_ret': 0x147f14,
        'mgr_size': 0x350,
        'dims_off': 0x2c4,
        'new_mgr_ret': 0x1248f8,
        'si_state_cb_addr': 0x147460,
    },
    'au57x_k1006_2': {
        'iface_ret': 0x15de24,
        'si_sharedptr_ret': 0x166e10,
        'mgr_size': 0x580,
        'dims_off': 0x268,
    },
}


def verify_airplay_fingerprints(native: Path, stock_airplay: Path, profile: str) -> None:
    header = native / ('p0916_stock210_fp.h' if profile in ('p0916', 'au57x_k1006_2') else f'profiles/wcp_profile_{profile}.h')
    text = header.read_text(encoding='utf-8')
    entries = re.findall(r'\{\s*(0x[0-9a-fA-F]+)u\s*,\s*\{([^}]+)\}\s*\}', text)
    assert len(entries) == 23, f'expected 23 fingerprints in {header.name}, got {len(entries)}'
    raw = stock_airplay.read_bytes()
    for idx, (rva_s, bytes_s) in enumerate(entries):
        rva = int(rva_s, 16)
        want = bytes(int(tok.strip().rstrip('uU'), 16) for tok in bytes_s.split(','))
        assert len(want) == 16
        got = raw[rva:rva + 16]
        assert got == want, f'[{profile}] fp[{idx}] @ {rva:#x} mismatch: got {got.hex()} != {want.hex()}'
    print(f'PASS: [{profile}] 23/23 libairplay.so fingerprints matched {stock_airplay.name} at exact RVAs.')


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    out = b''
    t = b''
    c = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([c]), hashlib.sha512).digest()
        out += t
        c += 1
    return out[:length]


HARNESS_C = r"""
#include "wcp_altscreen_relay.h"
#include "wcp_crypto.h"
#include "wcp_ctrl_client.h"
#include "wcp_pairing.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static void write_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffu); p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu); p[3] = (uint8_t)((v >> 24) & 0xffu);
}
static void le64(uint64_t v, uint8_t out[8]) {
    for (unsigned i = 0; i < 8u; ++i) out[i] = (uint8_t)(v >> (8u * i));
}

/* Simulate exact Screen 110 decrypt sequence from wcp_stock210_hook.c */
EXPORT int test_screen_110_decrypt(const uint8_t key[32], uint64_t nonce_ctr,
                                   uint8_t hdr128[128], const uint8_t *wire_payload_and_tag,
                                   uint8_t *plain_out, size_t *plain_len_out) {
    uint8_t aad[128];
    memcpy(aad, hdr128, 128u);
    uint32_t body = read_le32(hdr128);
    int encrypted = (aad[4] == 0u);
    if (encrypted) {
        if (body <= 16u) return -6705;
        body -= 16u;
        write_le32(hdr128, body);
    }
    memcpy(plain_out, wire_payload_and_tag, body);
    if (encrypted) {
        uint8_t n8[8];
        le64(nonce_ctr, n8);
        if (wcp_chacha20_poly1305_decrypt_nonce8(key, n8, aad, 128u,
                                                 plain_out, body,
                                                 wire_payload_and_tag + body, plain_out) != 0)
            return -6754;
    }
    *plain_len_out = body;
    return 0;
}

/* Simulate exact Audio RX decrypt from wcp_stock210_hook.c */
EXPORT int test_audio_rx_decrypt(const uint8_t key[32], uint32_t frame_bytes,
                                 uint8_t *pkt, size_t wire_len, size_t *out_len) {
    if (wire_len <= 36u || pkt[0] != 0x80u || frame_bytes == 0u || ((wire_len - 36u) % frame_bytes) != 0u)
        return -6762;
    if (wcp_chacha20_poly1305_decrypt_nonce8(key, pkt + wire_len - 8u, pkt + 4u, 8u,
                                             pkt + 12u, wire_len - 36u,
                                             pkt + wire_len - 24u, pkt + 12u) != 0)
        return -6754;
    *out_len = wire_len - 24u;
    return 0;
}

/* Simulate exact Mic TX split & encrypt from wcp_stock210_hook.c */
EXPORT int test_audio_tx_split(const uint8_t key[32], uint32_t frame_bytes,
                               uint64_t nonce_start, uint16_t seq_start,
                               const uint8_t *plain_rtp, size_t rtp_len,
                               uint8_t *wire_stream, size_t *wire_sizes, int *pkt_count) {
    if (rtp_len <= 12u || frame_bytes == 0u || frame_bytes > 1416u || ((rtp_len - 12u) % frame_bytes) != 0u)
        return -1;
    uint32_t limit = (1416u / frame_bytes) * frame_bytes;
    uint32_t base_ts = ((uint32_t)plain_rtp[4] << 24) | ((uint32_t)plain_rtp[5] << 16) |
                       ((uint32_t)plain_rtp[6] << 8) | plain_rtp[7];
    size_t offset = 0u, woff = 0u;
    int idx = 0;
    uint64_t nc = nonce_start;
    uint16_t sq = seq_start;
    while (offset < rtp_len - 12u) {
        size_t chunk = (rtp_len - 12u) - offset;
        if (chunk > limit) chunk = limit;
        uint8_t *pkt = wire_stream + woff;
        memcpy(pkt, plain_rtp, 12u);
        uint16_t seq = sq++;
        pkt[2] = (uint8_t)(seq >> 8); pkt[3] = (uint8_t)(seq & 0xffu);
        uint32_t stamp = base_ts + (uint32_t)(offset / frame_bytes);
        pkt[4] = (uint8_t)(stamp >> 24); pkt[5] = (uint8_t)((stamp >> 16) & 0xffu);
        pkt[6] = (uint8_t)((stamp >> 8) & 0xffu); pkt[7] = (uint8_t)(stamp & 0xffu);
        uint8_t n8[8]; le64(nc++, n8);
        wcp_chacha20_poly1305_encrypt_nonce8(key, n8, pkt + 4u, 8u,
                                             plain_rtp + 12u + offset, chunk,
                                             pkt + 12u, pkt + 12u + chunk);
        memcpy(pkt + 12u + chunk + 16u, n8, 8u);
        wire_sizes[idx++] = 12u + chunk + 24u;
        woff += 12u + chunk + 24u;
        offset += chunk;
    }
    *pkt_count = idx;
    return 0;
}

EXPORT void test_derive_datastream(const uint8_t shared[32], uint64_t stream_id,
                                   uint8_t rkey[32], uint8_t wkey[32]) {
    char salt[48], num[24];
    wcp_u64_to_dec(stream_id, num, sizeof(num));
    memcpy(salt, "DataStream-Salt", 15u);
    memcpy(salt + 15u, num, strlen(num) + 1u);
    wcp_hkdf_sha512(shared, 32u, (const uint8_t *)salt, strlen(salt),
                    (const uint8_t *)"DataStream-Output-Encryption-Key", 32u, rkey, 32u);
    wcp_hkdf_sha512(shared, 32u, (const uint8_t *)salt, strlen(salt),
                    (const uint8_t *)"DataStream-Input-Encryption-Key", 31u, wkey, 32u);
}

EXPORT int test_ctrl_parse_mac(const char *s, uint8_t out[6]) {
    return wcp_ctrl_parse_mac(s, out);
}

EXPORT uint64_t test_ctrl_mac_to_u64(const uint8_t mac[6]) {
    return wcp_ctrl_mac_to_u64(mac);
}

EXPORT int test_ctrl_txt_matches_mac(const uint8_t *txt, size_t len, const uint8_t expected[6]) {
    return wcp_ctrl_txt_matches_mac(txt, len, expected);
}

EXPORT int test_ctrl_build_connect_req(const char *host, uint64_t dev_id, const char *srcver,
                                       char *out, size_t out_cap, size_t *out_len) {
    return wcp_ctrl_build_connect_req(host, dev_id, srcver, out, out_cap, out_len);
}

EXPORT int test_ctrl_parse_http_status(const uint8_t *resp, size_t len, uint16_t *status_out) {
    return wcp_ctrl_parse_http_status(resp, len, status_out);
}

struct mock_ctr_state {
    uint64_t offset;
    uint8_t key;
};

static int mock_ctr_update(void *ctx, const void *src, size_t len, void *dst) {
    struct mock_ctr_state *st = (struct mock_ctr_state *)ctx;
    const uint8_t *s = (const uint8_t *)src;
    uint8_t *d = (uint8_t *)dst;
    for (size_t i = 0u; i < len; ++i) {
        uint8_t k = (uint8_t)(st->key ^ (uint8_t)((st->offset * 37u) + 11u));
        d[i] = (uint8_t)(s[i] ^ k);
        ++st->offset;
    }
    return 0;
}

EXPORT int test_alt_is_candidate_port(uint16_t port) {
    return wcp_altscreen_is_candidate_port(port);
}

EXPORT int test_alt_transform_roundtrip(const uint8_t chacha_key[32], uint64_t *nonce_io,
                                        uint8_t aes_key_byte, uint8_t hdr128[128],
                                        uint8_t *payload, size_t wire_body_len,
                                        size_t *out_body_len, uint64_t *ctr_off_after_bridge) {
    struct mock_ctr_state bridge_ctr = { 0ULL, aes_key_byte };
    struct mock_ctr_state hook_ctr = { 0ULL, aes_key_byte };
    int rc = wcp_altscreen_transform_frame(chacha_key, nonce_io, &bridge_ctr, mock_ctr_update,
                                           hdr128, payload, wire_body_len, out_body_len);
    *ctr_off_after_bridge = bridge_ctr.offset;
    if (rc != 0)
        return rc;
    if (hdr128[4] == 0u && *out_body_len > 0u)
        mock_ctr_update(&hook_ctr, payload, *out_body_len, payload);
    return 0;
}
"""


def run_media_tests(profile: str = 'p0916', stock_airplay: Path | None = None):
    repo = Path(__file__).resolve().parents[1]
    native = repo / 'native'

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        td_path = Path(td)
        hc = td_path / 'media_harness.c'
        hc.write_text(HARNESS_C, encoding='utf-8')
        dll = td_path / ('media_test.dll' if os.name == 'nt' else 'libmedia_test.so')
        subprocess.run([
            ZIG_DEFAULT, 'cc', '-shared', '-O2', '-DWCP_HOST_TEST',
            '-I', str(native), '-Wall', '-Wextra', '-Werror',
            str(native / 'wcp_crypto.c'), str(native / 'wcp_ctrl_client.c'),
            str(native / 'wcp_altscreen_relay.c'), str(hc), '-o', str(dll),
        ], check=True)
        lib = ctypes.CDLL(str(dll))
        u8p = ctypes.POINTER(ctypes.c_uint8)
        lib.test_screen_110_decrypt.argtypes = [u8p, ctypes.c_uint64, u8p, u8p, u8p, ctypes.POINTER(ctypes.c_size_t)]
        lib.test_audio_rx_decrypt.argtypes = [u8p, ctypes.c_uint32, u8p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
        lib.test_audio_tx_split.argtypes = [
            u8p, ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint16,
            u8p, ctypes.c_size_t, u8p, ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_int),
        ]
        lib.test_derive_datastream.argtypes = [u8p, ctypes.c_uint64, u8p, u8p]
        lib.test_ctrl_parse_mac.argtypes = [ctypes.c_char_p, u8p]
        lib.test_ctrl_mac_to_u64.argtypes = [u8p]
        lib.test_ctrl_mac_to_u64.restype = ctypes.c_uint64
        lib.test_ctrl_txt_matches_mac.argtypes = [u8p, ctypes.c_size_t, u8p]
        lib.test_ctrl_build_connect_req.argtypes = [
            ctypes.c_char_p, ctypes.c_uint64, ctypes.c_char_p,
            ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.test_ctrl_parse_http_status.argtypes = [u8p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_uint16)]
        lib.test_alt_is_candidate_port.argtypes = [ctypes.c_uint16]
        lib.test_alt_transform_roundtrip.argtypes = [
            u8p, ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint8,
            u8p, u8p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_uint64),
        ]

        # 1. DataStream-Salt<u64> key derivation (64-bit ID!)
        shared = bytes(range(0x10, 0x30))
        sid = 0x123456789ABCDEF0
        rk = (ctypes.c_uint8 * 32)()
        wk = (ctypes.c_uint8 * 32)()
        lib.test_derive_datastream((ctypes.c_uint8 * 32)(*shared), sid, rk, wk)
        salt = f'DataStream-Salt{sid}'.encode('ascii')
        assert bytes(rk) == hkdf_sha512(shared, salt, b'DataStream-Output-Encryption-Key')
        assert bytes(wk) == hkdf_sha512(shared, salt, b'DataStream-Input-Encryption-Key')

        # 2. Screen 110 encrypted frame (opcode 0) & unencrypted (opcode 1) & tamper rejection
        h264_nal = b'\x00\x00\x01\x65' + bytes((i * 7) & 0xff for i in range(500))
        hdr = bytearray(128)
        struct.pack_into('<I', hdr, 0, len(h264_nal) + 16)
        hdr[4] = 0  # opcode 0 -> encrypted
        hdr[8:16] = b'\x01\x23\x45\x67\x89\xab\xcd\xef'
        ct, tg = py_aead_seal(bytes(rk), b'\x00\x00\x00\x00' + struct.pack('<Q', 42), bytes(hdr), h264_nal)
        hdr_arr = (ctypes.c_uint8 * 128)(*hdr)
        wire_arr = (ctypes.c_uint8 * (len(ct) + 16))(*(ct + tg))
        out_buf = (ctypes.c_uint8 * 2048)()
        out_len = ctypes.c_size_t()
        assert lib.test_screen_110_decrypt(rk, 42, hdr_arr, wire_arr, out_buf, ctypes.byref(out_len)) == 0
        assert out_len.value == len(h264_nal)
        assert struct.unpack_from('<I', bytes(hdr_arr), 0)[0] == len(h264_nal)
        assert bytes(out_buf[:out_len.value]) == h264_nal

        # Tampered AAD must fail auth
        hdr_bad = (ctypes.c_uint8 * 128)(*hdr)
        hdr_bad[99] ^= 1
        assert lib.test_screen_110_decrypt(rk, 42, hdr_bad, wire_arr, out_buf, ctypes.byref(out_len)) == -6754

        # Unencrypted opcode != 0 (e.g. SPS/PPS config packet)
        hdr_cfg = bytearray(128)
        struct.pack_into('<I', hdr_cfg, 0, 32)
        hdr_cfg[4] = 1
        cfg_bytes = bytes(range(32))
        hdr_cfg_arr = (ctypes.c_uint8 * 128)(*hdr_cfg)
        assert lib.test_screen_110_decrypt(
            rk, 43, hdr_cfg_arr, (ctypes.c_uint8 * 32)(*cfg_bytes), out_buf, ctypes.byref(out_len)
        ) == 0
        assert out_len.value == 32 and bytes(out_buf[:32]) == cfg_bytes

        # 3. Audio 100/101 RX decrypt (8B AAD = timestamp + SSRC)
        pcm = bytes((i * 19) & 0xff for i in range(480 * 4))  # 1920 bytes, frame_bytes = 4
        rtp_hdr = bytes([0x80, 0x60, 0x00, 0x11]) + struct.pack('>II', 0x01020304, 0xAABBCCDD)
        n8 = struct.pack('<Q', 9)
        act, atg = py_aead_seal(bytes(rk), b'\x00\x00\x00\x00' + n8, rtp_hdr[4:12], pcm)
        wire_audio = bytearray(rtp_hdr + act + atg + n8)
        pkt_arr = (ctypes.c_uint8 * len(wire_audio))(*wire_audio)
        rx_out_len = ctypes.c_size_t()
        assert lib.test_audio_rx_decrypt(rk, 4, pkt_arr, len(wire_audio), ctypes.byref(rx_out_len)) == 0
        assert rx_out_len.value == 12 + len(pcm)
        assert bytes(pkt_arr[:rx_out_len.value]) == rtp_hdr + pcm

        # 4. Mic TX chunked split (>1416B -> 2 packets with advancing seq & timestamp!)
        mic_pcm = bytes((i * 29) & 0xff for i in range(500 * 4))  # 2000B -> 1416 + 584
        mic_rtp = bytes([0x80, 0xe0, 0xff, 0xff]) + struct.pack('>II', 1000, 0x55667788) + mic_pcm
        wire_stream = (ctypes.c_uint8 * 4096)()
        wire_sizes = (ctypes.c_size_t * 8)()
        pkt_cnt = ctypes.c_int()
        assert lib.test_audio_tx_split(
            wk, 4, 7, 0xffff, (ctypes.c_uint8 * len(mic_rtp))(*mic_rtp), len(mic_rtp),
            wire_stream, wire_sizes, ctypes.byref(pkt_cnt)
        ) == 0
        assert pkt_cnt.value == 2
        assert wire_sizes[0] == 12 + 1416 + 24
        assert wire_sizes[1] == 12 + 584 + 24
        off = 0
        rebuilt_pcm = bytearray()
        exp_seqs = [0xffff, 0x0000]
        exp_ts = [1000, 1000 + 1416 // 4]
        for idx in range(2):
            sz = wire_sizes[idx]
            p = bytes(wire_stream[off:off + sz])
            off += sz
            assert struct.unpack('>H', p[2:4])[0] == exp_seqs[idx]
            assert struct.unpack('>I', p[4:8])[0] == exp_ts[idx]
            pt = py_aead_open(bytes(wk), b'\x00\x00\x00\x00' + p[-8:], p[4:12], p[12:-24], p[-24:-8])
            rebuilt_pcm.extend(pt)
        assert bytes(rebuilt_pcm) == mic_pcm

        # 5. CarPlay Control client pure-C protocol tests (_carplay-ctrl._tcp)
        mac_out = (ctypes.c_uint8 * 6)()
        m_low = ':'.join(('02', '1a', '2b', '3c', '4d', '5e')).encode('ascii')
        m_up = ':'.join(('AA', 'BB', 'CC', 'DD', 'EE', 'FF')).encode('ascii')
        m_other = ':'.join(('00', '11', '22', '33', '44', '55')).encode('ascii')
        m_bad_g = ':'.join(('gg', '1a', '2b', '3c', '4d', '5e')).encode('ascii')
        assert lib.test_ctrl_parse_mac(m_low, mac_out) == 1
        assert bytes(mac_out) == b'\x02\x1a\x2b\x3c\x4d\x5e'
        assert lib.test_ctrl_parse_mac(m_up, mac_out) == 1
        assert bytes(mac_out) == b'\xaa\xbb\xcc\xdd\xee\xff'
        for bad_mac in (b'02:1a:2b:3c:4d', b'02:1a:2b:3c:4d:5e:00', b'02-1a-2b-3c-4d-5e', m_bad_g):
            assert lib.test_ctrl_parse_mac(bad_mac, mac_out) == 0

        uap_mac = (ctypes.c_uint8 * 6)(0x02, 0xaa, 0xbb, 0x11, 0x22, 0x33)
        assert lib.test_ctrl_mac_to_u64(uap_mac) == 0x02aabb112233

        peer_mac = (ctypes.c_uint8 * 6)(0x02, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e)
        def mk_txt(*entries: bytes) -> bytes:
            return b''.join(bytes([len(e)]) + e for e in entries)

        txt_ok = mk_txt(b'proto=1.0', b'ID=' + m_low.upper())
        assert lib.test_ctrl_txt_matches_mac((ctypes.c_uint8 * len(txt_ok))(*txt_ok), len(txt_ok), peer_mac) == 1
        txt_other = mk_txt(b'id=' + m_other)
        assert lib.test_ctrl_txt_matches_mac((ctypes.c_uint8 * len(txt_other))(*txt_other), len(txt_other), peer_mac) == 0
        txt_dup = mk_txt(b'id=' + m_low, b'id=' + m_low)
        assert lib.test_ctrl_txt_matches_mac((ctypes.c_uint8 * len(txt_dup))(*txt_dup), len(txt_dup), peer_mac) == 0
        txt_bad = b'\x30id=' + m_low
        assert lib.test_ctrl_txt_matches_mac((ctypes.c_uint8 * len(txt_bad))(*txt_bad), len(txt_bad), peer_mac) == 0

        req_buf = ctypes.create_string_buffer(512)
        req_len = ctypes.c_size_t()
        assert lib.test_ctrl_build_connect_req(b'PeerPhone.local.', 0x02aabb112233, b'210.81', req_buf, 512, ctypes.byref(req_len)) == 1
        req_bytes = req_buf.raw[:req_len.value]
        expected_req = (
            b'GET /ctrl-int/1/connect HTTP/1.1\r\n'
            b'Host: PeerPhone.local.\r\n'
            b'User-Agent: AirPlay/210.81\r\n'
            b'AirPlay-Receiver-Device-ID: ' + f'{0x02aabb112233}'.encode('ascii') + b'\r\n'
            b'Connection: close\r\n\r\n'
        )
        assert req_bytes == expected_req
        assert lib.test_ctrl_build_connect_req(b'bad\r\nhost', 123, b'210.81', req_buf, 512, ctypes.byref(req_len)) == 0
        assert lib.test_ctrl_build_connect_req(b'PeerPhone.local.', 123, b'210.81', req_buf, 32, ctypes.byref(req_len)) == 0

        st = ctypes.c_uint16()
        r200 = b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'
        assert lib.test_ctrl_parse_http_status((ctypes.c_uint8 * len(r200))(*r200), len(r200), ctypes.byref(st)) == 1 and st.value == 200
        r503 = b'HTTP/1.0 503 Busy\r\n\r\n'
        assert lib.test_ctrl_parse_http_status((ctypes.c_uint8 * len(r503))(*r503), len(r503), ctypes.byref(st)) == 1 and st.value == 503
        r_part = b'HTTP/1.1 200 OK\r\n'
        assert lib.test_ctrl_parse_http_status((ctypes.c_uint8 * len(r_part))(*r_part), len(r_part), ctypes.byref(st)) == 0

        # 5b. AltScreen 111 port table & ChaCha20->AES-CTR->AES-CTR roundtrip
        for p_ok in (7100, 6200, 6100, 7001, 7000, 6001, 6000, 5010):
            assert lib.test_alt_is_candidate_port(p_ok) == 1
        for p_no in (0, 5000, 7070, 7071, 17100):
            assert lib.test_alt_is_candidate_port(p_no) == 0

        alt_hdr = bytearray(128)
        struct.pack_into('<I', alt_hdr, 0, len(h264_nal) + 16)
        alt_hdr[4] = 0
        alt_hdr[8:16] = b'\x11\x22\x33\x44\x55\x66\x77\x88'
        act2, atg2 = py_aead_seal(bytes(rk), b'\x00\x00\x00\x00' + struct.pack('<Q', 0), bytes(alt_hdr), h264_nal)
        alt_hdr_arr = (ctypes.c_uint8 * 128)(*alt_hdr)
        alt_pay_arr = (ctypes.c_uint8 * (len(act2) + 16))(*(act2 + atg2))
        alt_nonce = ctypes.c_uint64(0)
        alt_out_len = ctypes.c_size_t(0)
        alt_ctr_off = ctypes.c_uint64(0)
        assert lib.test_alt_transform_roundtrip(
            rk, ctypes.byref(alt_nonce), 0x5a, alt_hdr_arr, alt_pay_arr,
            len(act2) + 16, ctypes.byref(alt_out_len), ctypes.byref(alt_ctr_off)
        ) == 0
        assert alt_nonce.value == 1 and alt_ctr_off.value == len(h264_nal)
        assert alt_out_len.value == len(h264_nal)
        assert struct.unpack_from('<I', bytes(alt_hdr_arr), 0)[0] == len(h264_nal)
        assert bytes(alt_pay_arr[:alt_out_len.value]) == h264_nal

        # Unencrypted opcode=1 (avcC / videoConfig) passes through without advancing nonce or CTR
        alt_cfg_hdr = bytearray(128)
        struct.pack_into('<I', alt_cfg_hdr, 0, len(cfg_bytes))
        alt_cfg_hdr[4] = 1
        alt_cfg_hdr_arr = (ctypes.c_uint8 * 128)(*alt_cfg_hdr)
        alt_cfg_pay_arr = (ctypes.c_uint8 * len(cfg_bytes))(*cfg_bytes)
        assert lib.test_alt_transform_roundtrip(
            rk, ctypes.byref(alt_nonce), 0x5a, alt_cfg_hdr_arr, alt_cfg_pay_arr,
            len(cfg_bytes), ctypes.byref(alt_out_len), ctypes.byref(alt_ctr_off)
        ) == 0
        assert alt_nonce.value == 1 and alt_ctr_off.value == 0
        assert alt_out_len.value == len(cfg_bytes) and bytes(alt_cfg_pay_arr[:len(cfg_bytes)]) == cfg_bytes

        # Tampered AAD returns WCP_kAuthenticationErr (-6754)
        alt_bad_hdr = (ctypes.c_uint8 * 128)(*alt_hdr)
        alt_bad_hdr[100] ^= 1
        alt_bad_pay = (ctypes.c_uint8 * (len(act2) + 16))(*(act2 + atg2))
        alt_nonce_bad = ctypes.c_uint64(0)
        assert lib.test_alt_transform_roundtrip(
            rk, ctypes.byref(alt_nonce_bad), 0x5a, alt_bad_hdr, alt_bad_pay,
            len(act2) + 16, ctypes.byref(alt_out_len), ctypes.byref(alt_ctr_off)
        ) == -6754
        assert alt_nonce_bad.value == 0

    # 6. Build and ELF-verify libp0916_wcp_hook.so
    resolve_profile(profile)
    so_out = HOOK_PATH if profile == 'p0916' else (Path(__file__).resolve().parent.parent / 'local' / profile / 'libp0916_wcp_hook.so')
    build_hook_so(so_out, ZIG_DEFAULT, profile=profile)
    verify_qnx65_so(so_out)
    if stock_airplay is not None:
        verify_airplay_fingerprints(native, stock_airplay, profile)
    run_hook_abi_arm_tests(native, ZIG_DEFAULT, profile=profile)
    run_hook_state_tests(native, ZIG_DEFAULT, profile=profile)
    print(f'PASS: All Stage 6B-1 [{profile}] Media Crypto, CarPlay Control Client, Hook State & ABI tests passed.')


ARM_ABI_MOCK_C = r"""
#include "profiles/wcp_profile.h"
#include "qnx65_abi.h"
#include "wcp_audio_relay.h"
#include "wcp_altscreen_relay.h"

static uint8_t g_heap[65536];
static size_t g_heap_off = 0u;
static int g_errno_val = 0;

void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = dst; const uint8_t *s = src;
    while (n--) *d++ = *s++;
    return dst;
}
void *memmove(void *dst, const void *src, size_t n) {
    uint8_t *d = dst; const uint8_t *s = src;
    if (d < s) { while (n--) *d++ = *s++; }
    else if (d > s) { while (n--) d[n] = s[n]; }
    return dst;
}
void *memset(void *s, int c, size_t n) {
    uint8_t *d = s;
    while (n--) *d++ = (uint8_t)c;
    return s;
}
int memcmp(const void *a, const void *b, size_t n) {
    const uint8_t *x = a, *y = b;
    while (n--) { if (*x != *y) return (int)*x - (int)*y; ++x; ++y; }
    return 0;
}
size_t strlen(const char *s) { size_t n = 0; while (s[n]) ++n; return n; }
int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}
int strncmp(const char *a, const char *b, size_t n) {
    if (n == 0u) return 0;
    while (--n && *a && *a == *b) { ++a; ++b; }
    return (int)(uint8_t)*a - (int)(uint8_t)*b;
}
char *strcpy(char *dst, const char *src) {
    char *r = dst;
    while ((*dst++ = *src++)) {}
    return r;
}
void *malloc(size_t sz) {
    size_t align = (sz + 7u) & ~7u;
    if (g_heap_off + align > sizeof(g_heap)) return NULL;
    void *p = &g_heap[g_heap_off];
    g_heap_off += align;
    return p;
}
void *calloc(size_t n, size_t sz) {
    void *p = malloc(n * sz);
    if (p) memset(p, 0, n * sz);
    return p;
}
void free(void *p) { (void)p; }

int *__get_errno_ptr(void) { return &g_errno_val; }
int getpid(void) { return 1234; }
unsigned int sleep(unsigned int s) { (void)s; return 0; }
int usleep(unsigned int usec) { (void)usec; return 0; }
int socket(int d, int t, int p) { (void)d;(void)t;(void)p; return -1; }
int poll(struct qnx_pollfd *fds, unsigned int nfds, int timeout) { (void)fds;(void)nfds;(void)timeout; return -1; }
unsigned int if_nametoindex(const char *ifname) { (void)ifname; return 0u; }
int clock_gettime(int id, struct qnx_timespec *tp) { (void)id; if (tp) { tp->tv_sec = 1; tp->tv_nsec = 0; } return 0; }
int setsockopt(int fd, int l, int o, const void *v, qnx_socklen_t ol) { (void)fd;(void)l;(void)o;(void)v;(void)ol; return 0; }
qnx_ssize_t recv(int fd, void *b, size_t l, int f) { (void)fd;(void)b;(void)l;(void)f; return -1; }
qnx_ssize_t write(int fd, const void *b, size_t c) { (void)fd;(void)b;(void)c; return -1; }
int vsnprintf(char *s, size_t sz, const char *fmt, va_list ap) { (void)fmt;(void)ap; if (s && sz) s[0] = '\0'; return 0; }
int snprintf(char *s, size_t sz, const char *fmt, ...) { (void)fmt; if (s && sz) s[0] = '\0'; return 0; }
qnx_FILE *fopen(const char *p, const char *m) { (void)p;(void)m; return NULL; }
size_t fread(void *p, size_t s, size_t n, qnx_FILE *f) { (void)p;(void)s;(void)n;(void)f; return 0; }
size_t fwrite(const void *p, size_t s, size_t n, qnx_FILE *f) { (void)p;(void)s;(void)n;(void)f; return 0; }
int fflush(qnx_FILE *f) { (void)f; return 0; }
int fclose(qnx_FILE *f) { (void)f; return 0; }
int rename(const char *a, const char *b) { (void)a;(void)b; return 0; }
int unlink(const char *p) { (void)p; return 0; }
int mkdir(const char *p, qnx_mode_t m) { (void)p;(void)m; return 0; }
int chmod(const char *p, qnx_mode_t m) { (void)p;(void)m; return 0; }

static int g_pthread_creates = 0;
static int g_pthread_detaches = 0;
static void *(*g_last_thread_fn)(void *) = NULL;
static void *g_last_thread_arg = NULL;
int pthread_mutex_lock(qnx_pthread_mutex_t *m) { (void)m; return 0; }
int pthread_mutex_unlock(qnx_pthread_mutex_t *m) { (void)m; return 0; }
int pthread_create(qnx_pthread_t *t, const void *a, void *(*fn)(void *), void *arg) {
    (void)a;
    g_last_thread_fn = fn;
    g_last_thread_arg = arg;
    if (t) *t = 701u;
    ++g_pthread_creates;
    return 0;
}
int pthread_detach(qnx_pthread_t t) { if (t == 701u) ++g_pthread_detaches; return 0; }

/* Exact QNX 6.5 pthread_once_t ABI check: __once at offset +0 */
static int g_once_calls = 0;
int pthread_once(qnx_pthread_once_t *once_control, void (*init_routine)(void)) {
    if (!once_control || !init_routine) return QNX_EINVAL;
    if (*(const int *)once_control == 0) {
        once_control->__once = 1;
        ++g_once_calls;
        init_routine();
    }
    return 0;
}

static const char *g_si_managed_env = NULL;
char *getenv(const char *name) {
    if (strcmp(name, "P0916_WCP_DIO_STANDALONE") == 0) return "1";
    if (strcmp(name, "P0916_WCP_SI_MANAGED") == 0) return (char *)(uintptr_t)g_si_managed_env;
    if (strcmp(name, "P0916_WCP_IFACE") == 0) return "uap0";
    return NULL;
}

static int g_mock_close_fd = -1;
static int mock_close(int fd) {
    g_mock_close_fd = fd;
    return 4200 + fd;
}

static void *g_cf_obj = NULL, *g_cf_q = NULL, *g_cf_fn = NULL;
static uint32_t g_cf_flags = 0;
static const void *g_cf_prop = NULL, *g_cf_qual = NULL;
static char g_cf_str[32];
static int g_cf_len = 0;
static int mock_cf_obj_set_cstr(void *obj, void *queue, void *func, uint32_t flags,
                                const void *prop, const void *qual, const char *str, int len) {
    g_cf_obj = obj; g_cf_q = queue; g_cf_fn = func; g_cf_flags = flags;
    g_cf_prop = prop; g_cf_qual = qual;
    if (str) {
        size_t n = strlen(str);
        if (n >= sizeof(g_cf_str)) n = sizeof(g_cf_str) - 1u;
        memcpy(g_cf_str, str, n);
        g_cf_str[n] = '\0';
    } else {
        g_cf_str[0] = '\0';
    }
    g_cf_len = len;
    return 77;
}

static void *g_td_sess = NULL, *g_td_req = NULL, *g_td_done = NULL;
static uintptr_t g_td_reason = 0;
static int mock_teardown(void *session, void *request, uintptr_t reason, void *done_out) {
    g_td_sess = session; g_td_req = request; g_td_reason = reason; g_td_done = done_out;
    return -6709;
}

static void *g_sp_dst = NULL;
static const void *g_sp_src = NULL;
static void *mock_shared_ptr_assign(void *dst, const void *src) {
    g_sp_dst = dst;
    g_sp_src = src;
    if (dst && src)
        memcpy(dst, src, 8u);
    return dst;
}

static void *g_jb_ptr = NULL;
static uint32_t g_jb_rate = 0u, g_jb_bpf = 0u, g_jb_ms = 0u;
static int mock_rtp_jb_init(void *jb, uint32_t rate, uint32_t bpf, uint32_t buf_ms) {
    g_jb_ptr = jb;
    g_jb_rate = rate;
    g_jb_bpf = bpf;
    g_jb_ms = buf_ms;
    return 0;
}

static void *mock_op_new(size_t sz, const void *tag) {
    (void)tag;
    return calloc(1u, sz);
}

static void mock_op_delete(void *p) {
    (void)p;
}

#if WCP_DIO_SI_NOTIFY_DIRECT_CB
static int g_direct_cb_calls = 0;
static void *g_direct_cb_launcher = NULL;
static int g_direct_cb_state = -1;
static void mock_si_state_cb(void *launcher, int state) {
    ++g_direct_cb_calls;
    g_direct_cb_launcher = launcher;
    g_direct_cb_state = state;
}
#endif

void *dlsym(void *handle, const char *symbol) {
    (void)handle;
    if (strcmp(symbol, "close") == 0) return (void *)(uintptr_t)mock_close;
    if (strcmp(symbol, "CFObjectSetPropertyCString") == 0) return (void *)(uintptr_t)mock_cf_obj_set_cstr;
    if (strcmp(symbol, "_ZN4util20SharedPtrDefaultBaseaSERKS0_") == 0)
        return (void *)(uintptr_t)mock_shared_ptr_assign;
    if (strcmp(symbol, "AirPlayReceiverSessionTearDown") == 0) return (void *)(uintptr_t)mock_teardown;
    if (strcmp(symbol, "RTPJitterBufferInit") == 0) return (void *)(uintptr_t)mock_rtp_jb_init;
    if (strcmp(symbol, "_ZnwjRKSt9nothrow_t") == 0) return (void *)(uintptr_t)mock_op_new;
    if (strcmp(symbol, "_ZdlPv") == 0) return (void *)(uintptr_t)mock_op_delete;
    return NULL;
}

extern int close(int fd);
extern int CFObjectSetPropertyCString(void *obj, void *queue, void *func, uint32_t flags,
                                      const void *prop, const void *qual, const char *str, int len);
extern void *_ZN4util20SharedPtrDefaultBaseaSERKS0_(void *dst, const void *src);
extern int AirPlayReceiverSessionTearDown(void *session, void *request, uintptr_t reason, void *done_out);
extern int RTPJitterBufferInit(void *jb, uint32_t sample_rate, uint32_t bytes_per_frame, uint32_t buf_ms);
extern void *_ZnwjRKSt9nothrow_t(size_t size, const void *tag);
extern void _ZdlPv(void *ptr);

void wcp_audio_relay_init(const struct wcp_audio_relay_ops *ops) { (void)ops; }
int wcp_audio_relay_start(unsigned slot, int wire_type, uint64_t wire_fmt,
                          uint16_t ext_port, uint16_t stock_port, uint16_t stock_family,
                          void *jb_ptr, const uint8_t read_key[WCP_KEY_LEN],
                          const uint8_t write_key[WCP_KEY_LEN]) {
    (void)slot; (void)wire_type; (void)wire_fmt; (void)ext_port; (void)stock_port;
    (void)stock_family; (void)jb_ptr; (void)read_key; (void)write_key;
    return 0;
}
void wcp_audio_relay_stop(unsigned slot) { (void)slot; }
void wcp_audio_relay_stop_all(void) {}
void wcp_audio_relay_flush(unsigned slot) { (void)slot; }
qnx_ssize_t wcp_audio_relay_tx_mic(unsigned slot, const void *rtp_be16, size_t length,
                                   int flags, const struct qnx_sockaddr *to, qnx_socklen_t to_len) {
    (void)slot; (void)rtp_be16; (void)flags; (void)to; (void)to_len;
    return (qnx_ssize_t)length;
}

int wcp_altscreen_is_candidate_port(uint16_t port) {
    static const uint16_t k_ports[8] = { 7100u, 6200u, 6100u, 7001u, 7000u, 6001u, 6000u, 5010u };
    for (unsigned i = 0u; i < 8u; ++i) {
        if (k_ports[i] == port) return 1;
    }
    return 0;
}
void wcp_altscreen_relay_init(const struct wcp_altscreen_relay_ops *ops) { (void)ops; }
int wcp_altscreen_relay_start(uint16_t ext_port, uint16_t internal_port, uint16_t family,
                              const uint8_t chacha_read_key[WCP_KEY_LEN],
                              const uint8_t aes_key[16], const uint8_t aes_iv[16]) {
    (void)ext_port; (void)internal_port; (void)family;
    (void)chacha_read_key; (void)aes_key; (void)aes_iv;
    return 0;
}
void wcp_altscreen_relay_stop(void) {}

#include "wcp_iap_channel.h"
void wcp_iap_channel_init(const struct wcp_iap_channel_ops *ops) { (void)ops; }
int wcp_iap_channel_start(uint16_t family, const struct wcp_iap_key_pair *cands,
                          unsigned num_cands, int send_as_is, uint16_t *bound_port_out) {
    (void)family; (void)cands; (void)num_cands; (void)send_as_is;
    if (bound_port_out) *bound_port_out = WCP_IAP130_PORT_PRIMARY;
    return 0;
}
void wcp_iap_channel_stop(void) {}
void wcp_iap_cmd_init(const struct wcp_iap_cmd_ops *ops) { (void)ops; }
int wcp_iap_cmd_start(void *session, void *owner) { (void)session; (void)owner; return 0; }
int wcp_iap_cmd_enqueue_rx(const uint8_t *data, size_t len) { (void)data; (void)len; return 0; }
void wcp_iap_cmd_stop_for_owner(void *owner) { (void)owner; }
void wcp_iap_cmd_stop(void) {}

typedef int (*cf_trampoline_fn)(void *, void *, void *, uint32_t, const void *, const void *, const char *, int);
typedef void *(*sp_trampoline_fn)(void *, const void *);

int arm_hook_abi_selftest(void) {
    qnx_pthread_once_t check = QNX_PTHREAD_ONCE_INIT;
    const uint32_t *raw = (const uint32_t *)(const void *)&check;
    if (sizeof(check) != 12u || raw[0] != 0u || raw[1] != 0x80000000u || raw[2] != 0xffffffffu)
        return -1;

    if (close(42) != 4242 || g_mock_close_fd != 42 || g_once_calls != 1)
        return -2;

    /* Normal caller (not P0916_DIO_IFACE_RET) keeps all 8 arguments intact */
    if (CFObjectSetPropertyCString((void *)0x1111, (void *)0x2222, (void *)0x3333, 0x4444u,
                                   (const void *)0x5555, (const void *)0x6666, "carplay0", 8) != 77)
        return -3;
    if (g_cf_obj != (void *)0x1111 || g_cf_q != (void *)0x2222 || g_cf_fn != (void *)0x3333 ||
        g_cf_flags != 0x4444u || g_cf_prop != (const void *)0x5555 || g_cf_qual != (const void *)0x6666 ||
        strcmp(g_cf_str, "carplay0") != 0 || g_cf_len != 8)
        return -4;

    /* Verify profile-specific DIO struct layout macros */
#if defined(WCP_PROFILE_K0730_052PROD)
    if (WCP_DIO_MGR_SIZE != 0x360u || WCP_DIO_DIMS_OFFSET != 0x2c0u ||
        WCP_DIO_IFACE_RET != 0x158cc8u || WCP_DIO_SI_INIT_SHAREDPTR_RET != 0x162988u ||
        WCP_DIO_SI_NOTIFY_DIRECT_CB != 1)
        return -20;
#elif defined(WCP_PROFILE_AU57X_K3663)
    if (WCP_DIO_MGR_SIZE != 0x360u || WCP_DIO_DIMS_OFFSET != 0x2c0u ||
        WCP_DIO_IFACE_RET != 0x158ba0u || WCP_DIO_SI_INIT_SHAREDPTR_RET != 0x1627a8u ||
        WCP_DIO_SI_NOTIFY_DIRECT_CB != 1 || WCP_DIO_SI_STATE_CB_ADDR != 0x161d0cu)
        return -20;
#elif defined(WCP_PROFILE_AUG22_MU1438)
    if (WCP_DIO_MGR_SIZE != 0x350u || WCP_DIO_DIMS_OFFSET != 0x2c4u ||
        WCP_DIO_IFACE_RET != 0x141734u || WCP_DIO_SI_INIT_SHAREDPTR_RET != 0x147f14u ||
        WCP_DIO_SI_NOTIFY_DIRECT_CB != 1 || WCP_DIO_SI_STATE_CB_ADDR != 0x147460u ||
        WCP_DIO_SI_LAUNCHER_OFF != 0x298u || WCP_DIO_SI_STATE_CB_OFF != 0x29cu ||
        WCP_DIO_SI_STATE_DELTA_OFF != 0x2a0u ||
        WCP_CP210_SESS_EVENT_CLIENT != 0x2b8u || WCP_CP210_SESS_MAIN_AUDIO != 0x2c8u ||
        WCP_CP210_SESS_ALT_AUDIO != 0xb48u || WCP_CP210_SESS_TIMING_FD != 0x13ccu ||
        WCP_CP210_SESS_SCREEN != 0x140cu || WCP_CP210_SCREEN_AES_VALID != 0x1ecu)
        return -20;
#elif defined(WCP_PROFILE_AU57X_K1006_2)
    if (WCP_DIO_MGR_SIZE != 0x580u || WCP_DIO_DIMS_OFFSET != 0x268u ||
        WCP_DIO_IFACE_RET != 0x15de24u || WCP_DIO_SI_INIT_SHAREDPTR_RET != 0x166e10u ||
        WCP_DIO_SI_NOTIFY_DIRECT_CB != 0)
        return -20;
#else
    if (WCP_DIO_MGR_SIZE != 0x580u || WCP_DIO_DIMS_OFFSET != 0x268u ||
        WCP_DIO_IFACE_RET != 0x15d9bcu || WCP_DIO_SI_INIT_SHAREDPTR_RET != 0x1669a8u ||
        WCP_DIO_SI_NOTIFY_DIRECT_CB != 0)
        return -20;
#endif

    /* Write actual CFObjectSetPropertyCString address into both stub literal slots */
    *(volatile uint32_t *)(uintptr_t)(WCP_DIO_IFACE_RET + 0x0cu) = (uint32_t)(uintptr_t)CFObjectSetPropertyCString;
    *(volatile uint32_t *)(uintptr_t)(WCP_DIO_IFACE_RET + 0x68u) = (uint32_t)(uintptr_t)CFObjectSetPropertyCString;

    /* Caller with LR == WCP_DIO_IFACE_RET ("interfaceName") overrides "carplay0" -> "uap0", len=-1, other args intact */
    cf_trampoline_fn tramp = (cf_trampoline_fn)(uintptr_t)(WCP_DIO_IFACE_RET - 0x10u);
    if (tramp((void *)0xaaaa, (void *)0xbbbb, (void *)0xcccc, 0xddddu,
              (const void *)0xeeee, (const void *)0xffff, "carplay0", 8) != 77)
        return -5;
    if (g_cf_obj != (void *)0xaaaa || g_cf_q != (void *)0xbbbb || g_cf_fn != (void *)0xcccc ||
        g_cf_flags != 0xddddu || g_cf_prop != (const void *)0xeeee || g_cf_qual != (const void *)0xffff ||
        strcmp(g_cf_str, "uap0") != 0 || g_cf_len != -1)
        return -6;

    /* Regression: caller with non-matching LR ("model") must NOT be rewritten */
    cf_trampoline_fn tramp_model = (cf_trampoline_fn)(uintptr_t)(WCP_DIO_IFACE_RET + 0x4cu);
    if (tramp_model((void *)0xa1, (void *)0xb2, (void *)0xc3, 0xd4u,
                    (const void *)0xe5, (const void *)0xf6, "carplay0", 8) != 77)
        return -9;
    if (g_cf_obj != (void *)0xa1 || strcmp(g_cf_str, "carplay0") != 0 || g_cf_len != 8)
        return -10;
    if (tramp_model((void *)0xa1, (void *)0xb2, (void *)0xc3, 0xd4u,
                    (const void *)0xe5, (const void *)0xf6, "AirPlayGeneric1,1", -1) != 77)
        return -11;
    if (strcmp(g_cf_str, "AirPlayGeneric1,1") != 0 || g_cf_len != -1)
        return -12;

    if (AirPlayReceiverSessionTearDown((void *)0x1010, (void *)0x2020, 7u, (void *)0x4040) != -6709)
        return -7;
    if (g_td_sess != (void *)0x1010 || g_td_req != (void *)0x2020 ||
        g_td_reason != 7u || g_td_done != (void *)0x4040 || g_once_calls != 1)
        return -8;

    /* _ZN4util20SharedPtrDefaultBaseaSERKS0_ gating at LR == WCP_DIO_SI_INIT_SHAREDPTR_RET */
    *(volatile uint32_t *)(uintptr_t)(WCP_DIO_SI_INIT_SHAREDPTR_RET + 0x0cu) =
        (uint32_t)(uintptr_t)_ZN4util20SharedPtrDefaultBaseaSERKS0_;
    *(volatile uint32_t *)(uintptr_t)(WCP_DIO_SI_INIT_SHAREDPTR_RET + 0x2cu) =
        (uint32_t)(uintptr_t)_ZN4util20SharedPtrDefaultBaseaSERKS0_;
    struct { uint32_t pad[3]; uint32_t bridge_type; } dev_info = {{0u, 0u, 0u}, 1u};
    void *dst_sp[2] = {NULL, NULL};
    void *src_sp[2] = {(void *)0x1234, &dev_info};
    sp_trampoline_fn sp_match = (sp_trampoline_fn)(uintptr_t)(WCP_DIO_SI_INIT_SHAREDPTR_RET - 0x10u);
    sp_trampoline_fn sp_other = (sp_trampoline_fn)(uintptr_t)(WCP_DIO_SI_INIT_SHAREDPTR_RET + 0x10u);

    /* (a) P0916_WCP_SI_MANAGED unset: bridgeType stays 1 even at 0x1669a8 */
    g_si_managed_env = NULL;
    if (sp_match(dst_sp, src_sp) != dst_sp || dev_info.bridge_type != 1u || g_pthread_creates != 0)
        return -13;

    /* (b) P0916_WCP_SI_MANAGED=1 at wrong LR (0x1669c8): bridgeType stays 1 */
    g_si_managed_env = "1";
    if (sp_other(dst_sp, src_sp) != dst_sp || dev_info.bridge_type != 1u || g_pthread_creates != 0)
        return -14;

    /* (c) P0916_WCP_SI_MANAGED=1 at LR == 0x1669a8: bridgeType 1->2 & thread launched ONCE */
    if (sp_match(dst_sp, src_sp) != dst_sp || dev_info.bridge_type != 2u ||
        g_pthread_creates != 1 || g_pthread_detaches != 1)
        return -15;
    if (sp_match(dst_sp, src_sp) != dst_sp || g_pthread_creates != 1)
        return -16;

#if WCP_DIO_SI_NOTIFY_DIRECT_CB
    {
        typedef void *(*new_trampoline_fn)(size_t, const void *);
        void *(*notify_fn)(void *) = g_last_thread_fn;
        void *notify_arg = g_last_thread_arg;
        if (!notify_fn)
            return -21;

        *(volatile uint32_t *)(uintptr_t)(WCP_DIO_NEW_MGR_RET + 0x0cu) =
            (uint32_t)(uintptr_t)_ZnwjRKSt9nothrow_t;
        *(volatile uint32_t *)(uintptr_t)(WCP_DIO_SI_STATE_CB_ADDR + 0x08u) =
            (uint32_t)(uintptr_t)mock_si_state_cb;

        /* Test 1: no_mgr before capture must not invoke callback */
        notify_fn(notify_arg);
        if (g_direct_cb_calls != 0)
            return -21;

        new_trampoline_fn new_tramp = (new_trampoline_fn)(uintptr_t)(WCP_DIO_NEW_MGR_RET - 0x10u);
        uint8_t *mgr = (uint8_t *)new_tramp(WCP_DIO_MGR_SIZE, (const void *)0x1);
        if (!mgr)
            return -22;

        /* Test 2: NULL launcher must not invoke callback */
        {
            uint32_t v0 = 0u, v_cb = WCP_DIO_SI_STATE_CB_ADDR, v_d = 0u;
            memcpy(mgr + WCP_DIO_SI_LAUNCHER_OFF, &v0, 4u);
            memcpy(mgr + WCP_DIO_SI_STATE_CB_OFF, &v_cb, 4u);
            memcpy(mgr + WCP_DIO_SI_STATE_DELTA_OFF, &v_d, 4u);
            notify_fn(notify_arg);
            if (g_direct_cb_calls != 0)
                return -23;
        }

        /* Test 3: wrong cb_fn must not invoke callback */
        {
            uint32_t v_l = 0x12345678u, v_cb = WCP_DIO_SI_STATE_CB_ADDR - 4u, v_d = 0u;
            memcpy(mgr + WCP_DIO_SI_LAUNCHER_OFF, &v_l, 4u);
            memcpy(mgr + WCP_DIO_SI_STATE_CB_OFF, &v_cb, 4u);
            memcpy(mgr + WCP_DIO_SI_STATE_DELTA_OFF, &v_d, 4u);
            notify_fn(notify_arg);
            if (g_direct_cb_calls != 0)
                return -24;
        }

        /* Test 4: non-zero delta must not invoke callback */
        {
            uint32_t v_l = 0x12345678u, v_cb = WCP_DIO_SI_STATE_CB_ADDR, v_d = 4u;
            memcpy(mgr + WCP_DIO_SI_LAUNCHER_OFF, &v_l, 4u);
            memcpy(mgr + WCP_DIO_SI_STATE_CB_OFF, &v_cb, 4u);
            memcpy(mgr + WCP_DIO_SI_STATE_DELTA_OFF, &v_d, 4u);
            notify_fn(notify_arg);
            if (g_direct_cb_calls != 0)
                return -25;
        }

        /* Test 5: valid triple invokes cb(launcher, 1) */
        {
            uint32_t v_l = 0x12345678u, v_cb = WCP_DIO_SI_STATE_CB_ADDR, v_d = 0u;
            memcpy(mgr + WCP_DIO_SI_LAUNCHER_OFF, &v_l, 4u);
            memcpy(mgr + WCP_DIO_SI_STATE_CB_OFF, &v_cb, 4u);
            memcpy(mgr + WCP_DIO_SI_STATE_DELTA_OFF, &v_d, 4u);
            notify_fn(notify_arg);
            if (g_direct_cb_calls != 1 ||
                g_direct_cb_launcher != (void *)0x12345678u ||
                g_direct_cb_state != 1)
                return -26;
        }

        /* Test 6: post-_ZdlPv clears g_dio_mgr and must not invoke callback */
        _ZdlPv(mgr);
        notify_fn(notify_arg);
        if (g_direct_cb_calls != 1)
            return -27;
    }
#endif

    /* RTPJitterBufferInit latency clamp in wireless DIO mode (48k >80ms -> 80ms, 16k >60ms -> 60ms, <=cap unchanged) */
    if (RTPJitterBufferInit((void *)0xfeed, 48000u, 4u, 1000u) != 0 ||
        g_jb_ptr != (void *)0xfeed || g_jb_rate != 48000u || g_jb_bpf != 4u || g_jb_ms != 80u)
        return -17;
    if (RTPJitterBufferInit((void *)0xcafe, 16000u, 2u, 80u) != 0 ||
        g_jb_ptr != (void *)0xcafe || g_jb_rate != 16000u || g_jb_bpf != 2u || g_jb_ms != 60u)
        return -18;
    if (RTPJitterBufferInit((void *)0xbeef, 16000u, 2u, 40u) != 0 ||
        g_jb_ptr != (void *)0xbeef || g_jb_ms != 40u)
        return -19;

    return 0;
}
"""


def run_hook_abi_arm_tests(native: Path, zig: str, profile: str = 'p0916'):
    prof = resolve_profile(profile)
    abi = HOOK_ABI_ADDRS[profile]
    emu_dir = find_emulator()
    if emu_dir is not None and emu_dir.is_dir():
        sys.path.insert(0, str(emu_dir))
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
    from unicorn.arm_const import (
        UC_ARM_REG_CP_REG, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_SP,
    )

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        td_path = Path(td)
        mock_c = td_path / 'arm_abi_mock.c'
        mock_c.write_text(ARM_ABI_MOCK_C, encoding='utf-8')
        ld = td_path / 'arm_abi.ld'
        ld.write_text(
            'SECTIONS { . = 0x200000; .text : { *(.text*) *(.rodata*) } '
            '.data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }',
            encoding='ascii',
        )
        elf = td_path / 'arm_abi_test.elf'
        subprocess.run([
            zig, 'cc', *(f for f in CFLAGS if f != '-fPIC'), '-nostdlib', '-fno-pic',
            f'-D{prof.c_macro}',
            '-I', str(native), f'-Wl,-T,{ld}', '-Wl,-e,arm_hook_abi_selftest', '-Wl,--no-undefined',
            str(native / 'wcp_crypto.c'), str(native / 'wcp_pairing.c'),
            str(native / 'wcp_ctrl_client.c'), str(native / 'wcp_stock210_hook.c'),
            str(mock_c), '-o', str(elf),
        ], check=True)

        ex = Exec(elf)
        e_entry, e_phoff = struct.unpack_from('<II', ex.data, 24)
        e_phentsize, e_phnum = struct.unpack_from('<HH', ex.data, 42)
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.mem_map(0x120000, 0x50000)   # WCP_DIO_IFACE_RET / SHAREDPTR_RET / NEW_MGR_RET trampolines & lr slots
        uc.mem_map(0x200000, 0x100000)  # test ELF
        uc.mem_map(0x400000, 0x100000)  # stack
        for i in range(e_phnum):
            p_type, p_off, p_vaddr, _pa, p_filesz, _msz, _fl, _al = struct.unpack_from(
                '<8I', ex.data, e_phoff + i * e_phentsize
            )
            if p_type == 1:
                uc.mem_write(p_vaddr, ex.data[p_off:p_off + p_filesz])

        def lr_stub(save_slot):
            # 8 words: saves LR to save_slot, blx [lit] (LR = base+0x10), restores LR, returns
            return struct.pack(
                '<8I',
                0xe59fc010,  # ldr ip, [pc, #16] -> base+0x18 (save_slot)
                0xe58ce000,  # str lr, [ip]
                0xe59fc00c,  # ldr ip, [pc, #12] -> base+0x1c (filled by selftest)
                0xe12fff3c,  # blx ip (sets LR = base+0x10)
                0xe59fc000,  # ldr ip, [pc, #0]  -> base+0x18 (save_slot)
                0xe59cf000,  # ldr pc, [ip]
                save_slot,
                0x00000000,
            )

        iface_ret = abi['iface_ret']
        si_ret = abi['si_sharedptr_ret']
        # Stub at iface_ret - 0x10 -> LR == WCP_DIO_IFACE_RET ("interfaceName")
        uc.mem_write(iface_ret - 0x10, lr_stub(0x0015e000))
        # Stub at iface_ret + 0x4c -> non-matching LR ("model" call, must NOT be rewritten)
        uc.mem_write(iface_ret + 0x4c, lr_stub(0x0015e004))
        # Stub at si_ret - 0x10 -> LR == WCP_DIO_SI_INIT_SHAREDPTR_RET
        uc.mem_write(si_ret - 0x10, lr_stub(0x0015e008))
        # Stub at si_ret + 0x10 -> non-matching LR
        uc.mem_write(si_ret + 0x10, lr_stub(0x0015e00c))
        if 'si_state_cb_addr' in abi:
            new_mgr_ret = abi['new_mgr_ret']
            uc.mem_write(new_mgr_ret - 0x10, lr_stub(0x0015e010))
            # ldr ip, [pc, #0]; bx ip; .word 0 (filled with &mock_si_state_cb)
            uc.mem_write(abi['si_state_cb_addr'], struct.pack('<3I', 0xe59fc000, 0xe12fff1c, 0x00000000))

        sctlr = uc.reg_read(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0))
        uc.reg_write(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, sctlr | 2))
        stop_addr = 0x200000 + 0xfff00
        uc.reg_write(UC_ARM_REG_SP, 0x4f0000)
        uc.reg_write(UC_ARM_REG_LR, stop_addr)
        uc.emu_start(e_entry, stop_addr)
        rc = uc.reg_read(UC_ARM_REG_R0)
        if rc & 0x80000000:
            rc -= 0x100000000
        assert rc == 0, f'ARM32 hook ABI selftest [{profile}] failed with rc={rc}'
    print(f'PASS: [{profile}] ARM32 Unicorn QNX pthread_once_t, 8-arg CFObjectSetPropertyCString, and 4-arg TearDown ABI passed.')


STATE_SHIMS_C = r"""
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

void *qstub_malloc(size_t sz) { return malloc(sz); }
void *qstub_calloc(size_t n, size_t sz) { return calloc(n, sz); }
void *qstub_realloc(void *p, size_t sz) { return realloc(p, sz); }
void qstub_free(void *p) { free(p); }

int qstub_vsnprintf(char *s, size_t sz, const char *fmt, va_list ap) {
    return vsnprintf(s, sz, fmt, ap);
}

int qstub_snprintf(char *s, size_t sz, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(s, sz, fmt, ap);
    va_end(ap);
    return r;
}
"""

STATE_TEST_C = r"""
#include "wcp_stock210_hook.c"

/* Test-only static TLV helpers mirrored for Pair-Verify M1/M3 drive */
static uint8_t *t_tlv_put(uint8_t *dst, uint8_t tag, const void *val, size_t len) {
    *dst++ = tag;
    *dst++ = (uint8_t)len;
    if (len && val)
        memcpy(dst, val, len);
    return dst + len;
}

static int t_tlv_find_one(const uint8_t *buf, size_t len, uint8_t tag, uint8_t *out, size_t cap, size_t *out_len) {
    size_t pos = 0u;
    while (pos + 2u <= len) {
        uint8_t t = buf[pos];
        size_t l = buf[pos + 1u];
        pos += 2u;
        if (pos + l > len)
            return -1;
        if (t == tag) {
            if (l > cap)
                return -1;
            memcpy(out, buf + pos, l);
            *out_len = l;
            return 0;
        }
        pos += l;
    }
    return -1;
}

/* ---------------- In-memory VFS + QNX syscall mocks ---------------- */

struct vfile {
    int used;
    char path[256];
    uint8_t data[4096];
    size_t len;
};

struct vhandle {
    int is_urandom;
    int writable;
    struct vfile *vf;
    size_t pos;
    char path[256];
};

static struct vfile g_vfs[24];
static uint32_t g_rng_state = 0x12345678u;
static int g_errno_val = 0;
static int g_test_clock_sec = 5;

static uint8_t g_tx_wire[4096];
static size_t g_tx_wire_len = 0u;
static int g_tx_wire_fd = -1;
static int g_recv_next_errno = 0;

static int g_mock_swd_rc = 0;
static int g_mock_swd_calls = 0;

static uint32_t next_rng(void) {
    g_rng_state = g_rng_state * 1664525u + 1013904223u;
    return g_rng_state;
}

static struct vfile *vfs_find(const char *path) {
    for (unsigned i = 0u; i < 24u; ++i) {
        if (g_vfs[i].used && strcmp(g_vfs[i].path, path) == 0)
            return &g_vfs[i];
    }
    return NULL;
}

static void vfs_put(const char *path, const void *data, size_t len) {
    struct vfile *vf = vfs_find(path);
    if (!vf) {
        for (unsigned i = 0u; i < 24u; ++i) {
            if (!g_vfs[i].used) {
                vf = &g_vfs[i];
                break;
            }
        }
    }
    if (!vf || len > sizeof(vf->data))
        return;
    vf->used = 1;
    strcpy(vf->path, path);
    if (len)
        memcpy(vf->data, data, len);
    vf->len = len;
}

qnx_FILE *qstub_fopen(const char *path, const char *mode) {
    if (!path || !mode)
        return NULL;
    if (strcmp(path, "/dev/urandom") == 0) {
        struct vhandle *vh = (struct vhandle *)calloc(1u, sizeof(*vh));
        if (vh) vh->is_urandom = 1;
        return (qnx_FILE *)vh;
    }
    if (mode[0] == 'r') {
        struct vfile *vf = vfs_find(path);
        if (!vf)
            return NULL;
        struct vhandle *vh = (struct vhandle *)calloc(1u, sizeof(*vh));
        if (!vh) return NULL;
        vh->vf = vf;
        strcpy(vh->path, path);
        return (qnx_FILE *)vh;
    }
    if (mode[0] == 'w' || mode[0] == 'a') {
        struct vfile *vf = vfs_find(path);
        if (!vf) {
            vfs_put(path, "", 0u);
            vf = vfs_find(path);
        } else if (mode[0] == 'w') {
            vf->len = 0u;
        }
        if (!vf) return NULL;
        struct vhandle *vh = (struct vhandle *)calloc(1u, sizeof(*vh));
        if (!vh) return NULL;
        vh->writable = 1;
        vh->vf = vf;
        vh->pos = (mode[0] == 'a') ? vf->len : 0u;
        strcpy(vh->path, path);
        return (qnx_FILE *)vh;
    }
    return NULL;
}

size_t qstub_fread(void *ptr, size_t sz, size_t n, qnx_FILE *stream) {
    struct vhandle *vh = (struct vhandle *)stream;
    if (!vh || sz == 0u || n == 0u) return 0u;
    size_t want = sz * n;
    if (vh->is_urandom) {
        uint8_t *dst = (uint8_t *)ptr;
        for (size_t i = 0u; i < want; ++i)
            dst[i] = (uint8_t)(next_rng() >> 24);
        return n;
    }
    if (!vh->vf || vh->pos >= vh->vf->len) return 0u;
    size_t avail = vh->vf->len - vh->pos;
    size_t take = want < avail ? want : avail;
    memcpy(ptr, vh->vf->data + vh->pos, take);
    vh->pos += take;
    return take / sz;
}

size_t qstub_fwrite(const void *ptr, size_t sz, size_t n, qnx_FILE *stream) {
    struct vhandle *vh = (struct vhandle *)stream;
    if (!vh || !vh->vf || !vh->writable || sz == 0u || n == 0u) return 0u;
    size_t want = sz * n;
    if (vh->pos + want > sizeof(vh->vf->data)) return 0u;
    memcpy(vh->vf->data + vh->pos, ptr, want);
    vh->pos += want;
    if (vh->pos > vh->vf->len)
        vh->vf->len = vh->pos;
    return n;
}

int qstub_fflush(qnx_FILE *stream) { (void)stream; return 0; }
int qstub_fclose(qnx_FILE *stream) { free(stream); return 0; }

int qstub_rename(const char *oldp, const char *newp) {
    struct vfile *vf = vfs_find(oldp);
    if (!vf) return -1;
    struct vfile *dst = vfs_find(newp);
    if (dst && dst != vf)
        dst->used = 0;
    strcpy(vf->path, newp);
    return 0;
}

int qstub_unlink(const char *p) {
    struct vfile *vf = vfs_find(p);
    if (vf) { vf->used = 0; return 0; }
    return -1;
}

int qstub_mkdir(const char *p, qnx_mode_t m) { (void)p; (void)m; return 0; }
int qstub_chmod(const char *p, qnx_mode_t m) { (void)p; (void)m; return 0; }
qnx_ssize_t qstub_read(int fd, void *buf, size_t cnt) { (void)fd; (void)buf; (void)cnt; return -1; }

qnx_ssize_t qstub_write(int fd, const void *buf, size_t cnt) {
    g_tx_wire_fd = fd;
    if (g_tx_wire_len + cnt > sizeof(g_tx_wire))
        return -1;
    memcpy(g_tx_wire + g_tx_wire_len, buf, cnt);
    g_tx_wire_len += cnt;
    return (qnx_ssize_t)cnt;
}

qnx_ssize_t qstub_recv(int fd, void *buf, size_t len, int flags) {
    (void)fd; (void)buf; (void)len; (void)flags;
    g_errno_val = g_recv_next_errno ? g_recv_next_errno : QNX_EWOULDBLOCK;
    return -1;
}

int qstub_getsockopt(int fd, int l, int o, void *v, qnx_socklen_t *ol) {
    (void)fd; (void)l; (void)o; (void)v; (void)ol; return 0;
}
int qstub_setsockopt(int fd, int l, int o, const void *v, qnx_socklen_t ol) {
    (void)fd; (void)l; (void)o; (void)v; (void)ol; return 0;
}
int qstub_shutdown(int fd, int h) { (void)fd; (void)h; return 0; }
int qstub_socket(int d, int t, int p) { (void)d; (void)t; (void)p; return -1; }
int qstub_poll(struct qnx_pollfd *fds, unsigned int n, int to) { (void)fds; (void)n; (void)to; return -1; }
unsigned int qstub_if_nametoindex(const char *s) { (void)s; return 0u; }
static const char *g_test_si_managed = NULL;
static const char *g_test_bt_mac = NULL;

char *qstub_getenv(const char *name) {
    if (strcmp(name, "P0916_WCP_LOG") == 0) return "/vfs/wcp.log";
    if (strcmp(name, "P0916_WCP_LIVE_LOG_PTR") == 0) return "/vfs/wcp_live_log.path";
    if (strcmp(name, "P0916_WCP_PAIR_DIR") == 0) return "/vfs/pair";
    if (strcmp(name, "P0916_WCP_SI_MANAGED") == 0) return (char *)(uintptr_t)g_test_si_managed;
    if (strcmp(name, "P0916_WCP_BT_MAC") == 0) return (char *)(uintptr_t)g_test_bt_mac;
    if (strcmp(name, "P0916_WCP_BT_RELEASE") == 0) return "/vfs/bt_release.flag";
    if (strcmp(name, "P0916_WCP_AIRPLAY_ACTIVE") == 0) return "/vfs/wcp_airplay.active";
    if (strcmp(name, "P0916_WCP_SERVER_READY_PATH") == 0) return "/vfs/wcp_server.ready";
    if (strcmp(name, "P0916_WCP_MANUAL_DISC_PATH") == 0) return "/vfs/wcp_manual_disc.flag";
    if (strcmp(name, "P0916_WCP_WIRED_ACTIVE_PATH") == 0) return "/vfs/wired_carplay.active";
    if (strcmp(name, "P0916_WCP_BT_DIAL_REQ") == 0) return "/vfs/wcp_bt_dial.req";
    return NULL;
}
static int g_errno_val_alt = 0;
static int g_use_alt_errno = 0;
static void (*g_mock_usleep_fn)(unsigned int u) = NULL;
int qstub_getpid(void) { return 4242; }
int qstub_usleep(unsigned int u) { if (g_mock_usleep_fn) g_mock_usleep_fn(u); return 0; }
unsigned int qstub_sleep(unsigned int s) { (void)s; return 0u; }
int qstub_clock_gettime(int id, struct qnx_timespec *tp) { (void)id; if (tp) { tp->tv_sec = g_test_clock_sec; tp->tv_nsec = 123000000; } return 0; }
int *qstub___get_errno_ptr(void) { return g_use_alt_errno ? &g_errno_val_alt : &g_errno_val; }
int qstub_pthread_mutex_lock(qnx_pthread_mutex_t *m) { if (m) m->__owner = 1u; return 0; }
int qstub_pthread_mutex_unlock(qnx_pthread_mutex_t *m) { if (m) m->__owner = 0xffffffffu; return 0; }
int qstub_pthread_once(qnx_pthread_once_t *oc, void (*fn)(void)) {
    if (oc && oc->__once == 0) { oc->__once = 1; fn(); }
    return 0;
}
int qstub_pthread_create(qnx_pthread_t *t, const void *a, void *(*fn)(void *), void *arg) {
    (void)t; (void)a; (void)fn; (void)arg; return -1;
}
int qstub_pthread_detach(qnx_pthread_t t) { (void)t; return 0; }

static uint16_t g_last_bind_port = 0u;
static uint8_t g_last_bind_ip4[4] = { 0 };
static int mock_real_bind(int fd, const struct qnx_sockaddr *addr, qnx_socklen_t len) {
    (void)fd;
    if (addr && addr->sa_family == QNX_AF_INET && len >= sizeof(struct qnx_sockaddr_in)) {
        const struct qnx_sockaddr_in *in4 = (const struct qnx_sockaddr_in *)addr;
        g_last_bind_port = qnx_ntohs(in4->sin_port);
        memcpy(g_last_bind_ip4, &in4->sin_addr, 4u);
    }
    return 0;
}

void wcp_audio_relay_init(const struct wcp_audio_relay_ops *ops) { (void)ops; }
int wcp_audio_relay_start(unsigned slot, int wire_type, uint64_t wire_fmt,
                          uint16_t ext_port, uint16_t stock_port, uint16_t stock_family,
                          void *jb_ptr, const uint8_t read_key[WCP_KEY_LEN],
                          const uint8_t write_key[WCP_KEY_LEN]) {
    (void)slot; (void)wire_type; (void)wire_fmt; (void)ext_port; (void)stock_port;
    (void)stock_family; (void)jb_ptr; (void)read_key; (void)write_key;
    return 0;
}
void wcp_audio_relay_stop(unsigned slot) { (void)slot; }
void wcp_audio_relay_stop_all(void) {}
void wcp_audio_relay_flush(unsigned slot) { (void)slot; }
qnx_ssize_t wcp_audio_relay_tx_mic(unsigned slot, const void *rtp_be16, size_t length,
                                   int flags, const struct qnx_sockaddr *to, qnx_socklen_t to_len) {
    (void)slot; (void)rtp_be16; (void)flags; (void)to; (void)to_len;
    return (qnx_ssize_t)length;
}

static uint16_t g_mock_alt_ext = 0u, g_mock_alt_int = 0u, g_mock_alt_fam = 0u;
static int g_mock_alt_starts = 0, g_mock_alt_stops = 0;
static uint8_t g_mock_alt_aes_key[16], g_mock_alt_aes_iv[16];
int wcp_altscreen_is_candidate_port(uint16_t port) {
    static const uint16_t k_ports[8] = { 7100u, 6200u, 6100u, 7001u, 7000u, 6001u, 6000u, 5010u };
    for (unsigned i = 0u; i < 8u; ++i) {
        if (k_ports[i] == port) return 1;
    }
    return 0;
}
void wcp_altscreen_relay_init(const struct wcp_altscreen_relay_ops *ops) { (void)ops; }
int wcp_altscreen_relay_start(uint16_t ext_port, uint16_t internal_port, uint16_t family,
                              const uint8_t chacha_read_key[WCP_KEY_LEN],
                              const uint8_t aes_key[16], const uint8_t aes_iv[16]) {
    (void)chacha_read_key;
    g_mock_alt_ext = ext_port;
    g_mock_alt_int = internal_port;
    g_mock_alt_fam = family;
    memcpy(g_mock_alt_aes_key, aes_key, 16u);
    memcpy(g_mock_alt_aes_iv, aes_iv, 16u);
    ++g_mock_alt_starts;
    return 0;
}
void wcp_altscreen_relay_stop(void) { ++g_mock_alt_stops; }

#include "wcp_iap_channel.h"
static int g_mock_iap_starts = 0, g_mock_iap_stops = 0;
static unsigned g_mock_iap_num_cands = 0u;
static uint16_t g_mock_iap_fam = 0u;
static int g_mock_iap_as_is = -1;
static uint16_t g_mock_iap_port = WCP_IAP130_PORT_PRIMARY;
static uint8_t g_mock_iap_rkey[WCP_KEY_LEN], g_mock_iap_wkey[WCP_KEY_LEN];
void wcp_iap_channel_init(const struct wcp_iap_channel_ops *ops) { (void)ops; }
int wcp_iap_channel_start(uint16_t family,
                          const struct wcp_iap_key_pair *cands,
                          unsigned num_cands,
                          int send_as_is,
                          uint16_t *bound_port_out) {
    g_mock_iap_fam = family;
    g_mock_iap_num_cands = num_cands;
    g_mock_iap_as_is = send_as_is;
    if (cands && num_cands > 0u) {
        memcpy(g_mock_iap_rkey, cands[0].read_key, WCP_KEY_LEN);
        memcpy(g_mock_iap_wkey, cands[0].write_key, WCP_KEY_LEN);
    }
    if (bound_port_out) *bound_port_out = g_mock_iap_port;
    ++g_mock_iap_starts;
    return 0;
}
void wcp_iap_channel_stop(void) { ++g_mock_iap_stops; }

static int g_mock_cmd_inits = 0, g_mock_cmd_starts = 0, g_mock_cmd_stops = 0, g_mock_cmd_owner_stops = 0;
static int g_mock_cmd_enq_calls = 0;
static uint8_t g_mock_cmd_enq_buf[64];
static size_t g_mock_cmd_enq_len = 0u;
static void *g_mock_cmd_start_sess = NULL, *g_mock_cmd_start_owner = NULL, *g_mock_cmd_stop_owner = NULL;
static struct wcp_iap_cmd_ops g_mock_cmd_ops;
void wcp_iap_cmd_init(const struct wcp_iap_cmd_ops *ops) {
    ++g_mock_cmd_inits;
    if (ops) g_mock_cmd_ops = *ops;
}
int wcp_iap_cmd_start(void *session, void *owner) {
    g_mock_cmd_start_sess = session;
    g_mock_cmd_start_owner = owner;
    ++g_mock_cmd_starts;
    return 0;
}
int wcp_iap_cmd_enqueue_rx(const uint8_t *data, size_t len) {
    ++g_mock_cmd_enq_calls;
    g_mock_cmd_enq_len = len;
    if (data && len <= sizeof(g_mock_cmd_enq_buf))
        memcpy(g_mock_cmd_enq_buf, data, len);
    return 0;
}
void wcp_iap_cmd_stop_for_owner(void *owner) {
    g_mock_cmd_stop_owner = owner;
    ++g_mock_cmd_owner_stops;
}
void wcp_iap_cmd_stop(void) { ++g_mock_cmd_stops; }

/* ---------------- Fake CoreFoundation & Stock libairplay mocks ---------------- */

#define FK_TYPE_DICT 0x1001u
#define FK_TYPE_ARRAY 0x1002u
#define FK_TYPE_STR 0x1003u
#define FK_TYPE_DATA 0x1004u

struct fk_data {
    uint32_t tag;
    uint8_t bytes[64];
    long len;
};

struct fk_kv {
    const char *key;
    void *ptr_val;
    int64_t i64_val;
    int is_i64;
};

struct fk_dict {
    uint32_t tag;
    struct fk_kv items[16];
    unsigned count;
};

struct fk_array {
    uint32_t tag;
    void *elems[16];
    long count;
};

static uint8_t g_td_done_val = 0u;
static int g_td_retired_inside = -1;
static int g_td_stream0_failed_inside = -1;
static int g_td_stream2_failed_inside = -1;
static void *g_td_expected_sess = NULL;

static void *mock_cf_str(void *alloc, const char *cstr, uint32_t enc) {
    (void)alloc; (void)enc; return (void *)(uintptr_t)cstr;
}
static void mock_cf_rel(const void *cf) { (void)cf; }
static uint32_t mock_cf_type(const void *cf) {
    if (!cf) return 0u;
    uint32_t t = 0u;
    memcpy(&t, cf, sizeof(t));
    if (t == FK_TYPE_DICT || t == FK_TYPE_ARRAY || t == FK_TYPE_STR || t == FK_TYPE_DATA)
        return t;
    return FK_TYPE_STR;
}
static uint32_t mock_cf_dict_type(void) { return FK_TYPE_DICT; }
static uint32_t mock_cf_array_type(void) { return FK_TYPE_ARRAY; }
static long mock_cf_arr_cnt(const void *arr) {
    const struct fk_array *a = (const struct fk_array *)arr;
    return (a && a->tag == FK_TYPE_ARRAY) ? a->count : 0;
}
static void *mock_cf_arr_at(const void *arr, long idx) {
    const struct fk_array *a = (const struct fk_array *)arr;
    if (!a || a->tag != FK_TYPE_ARRAY || idx < 0 || idx >= a->count) return NULL;
    return a->elems[idx];
}
static void *mock_cf_dict_get(const void *dict, const void *key) {
    const struct fk_dict *d = (const struct fk_dict *)dict;
    const char *ks = (const char *)key;
    if (!d || d->tag != FK_TYPE_DICT || !ks) return NULL;
    for (unsigned i = 0u; i < d->count; ++i) {
        if (strcmp(d->items[i].key, ks) == 0 && !d->items[i].is_i64)
            return d->items[i].ptr_val;
    }
    return NULL;
}
static int64_t mock_cf_dict_get_i64(const void *dict, const void *key, int *err) {
    const struct fk_dict *d = (const struct fk_dict *)dict;
    const char *ks = (const char *)key;
    if (d && d->tag == FK_TYPE_DICT && ks) {
        for (unsigned i = 0u; i < d->count; ++i) {
            if (strcmp(d->items[i].key, ks) == 0 && d->items[i].is_i64) {
                if (err) *err = 0;
                return d->items[i].i64_val;
            }
        }
    }
    if (err) *err = WCP_kNotFoundErr;
    return 0;
}
static int mock_cf_dict_set_i64(void *dict, const void *key, int64_t val) {
    struct fk_dict *d = (struct fk_dict *)dict;
    const char *ks = (const char *)key;
    if (!d || d->tag != FK_TYPE_DICT || !ks)
        return WCP_kParamErr;
    for (unsigned i = 0u; i < d->count; ++i) {
        if (strcmp(d->items[i].key, ks) == 0) {
            d->items[i].i64_val = val;
            d->items[i].is_i64 = 1;
            d->items[i].ptr_val = NULL;
            return 0;
        }
    }
    if (d->count >= 16u)
        return WCP_kNoMemoryErr;
    d->items[d->count].key = ks;
    d->items[d->count].i64_val = val;
    d->items[d->count].is_i64 = 1;
    d->items[d->count].ptr_val = NULL;
    ++d->count;
    return 0;
}
static void mock_cf_noop(void) {}
static uint32_t g_mock_kcf_arr_cb = 1u;
static uint32_t g_mock_kcf_dict_kcb = 2u;
static uint32_t g_mock_kcf_dict_vcb = 3u;
static struct fk_dict g_mock_info_dict;
static struct fk_array g_mock_mut_arrs[8];
static unsigned g_mock_mut_arr_idx = 0u;
static struct fk_dict g_mock_mut_dicts[32];
static unsigned g_mock_mut_dict_idx = 0u;
static struct fk_data g_mock_mut_datas[4];
static unsigned g_mock_mut_data_idx = 0u;
static char g_mock_arr_str_copy[4][32];
static unsigned g_mock_arr_str_idx = 0u;

static void *mock_cf_data_create(void *alloc, const uint8_t *bytes, long length) {
    (void)alloc;
    if (!bytes || length < 0 || length > 64) return NULL;
    struct fk_data *d = &g_mock_mut_datas[(g_mock_mut_data_idx++) & 3u];
    memset(d, 0, sizeof(*d));
    d->tag = FK_TYPE_DATA;
    d->len = length;
    memcpy(d->bytes, bytes, (size_t)length);
    return d;
}
static uint32_t mock_cf_data_type(void) { return FK_TYPE_DATA; }
static const uint8_t *mock_cf_data_ptr(const void *data) {
    const struct fk_data *d = (const struct fk_data *)data;
    return (d && d->tag == FK_TYPE_DATA) ? d->bytes : NULL;
}
static long mock_cf_data_len(const void *data) {
    const struct fk_data *d = (const struct fk_data *)data;
    return (d && d->tag == FK_TYPE_DATA) ? d->len : 0;
}
static const void *mock_cf_retain(const void *cf) { return cf; }
static void mock_cf_dict_set_val(void *dict, const void *key, const void *val);
static int mock_cf_dict_set_cstr(void *dict, const void *key, const char *val, int len) {
    (void)len;
    mock_cf_dict_set_val(dict, key, val);
    return 0;
}
static void *mock_cf_plist_parse(const void *bytes, size_t len, uint32_t flags, uint32_t req_type, int *err) {
    (void)flags; (void)req_type;
    if (bytes && len >= sizeof(uint32_t) && *(const uint32_t *)bytes == FK_TYPE_DICT) {
        if (err) *err = 0;
        return (void *)(uintptr_t)bytes;
    }
    if (err) *err = WCP_kMalformedErr;
    return NULL;
}
static int64_t g_mock_plist_last_status = -1;
static void *mock_cf_plist_data(void *alloc, const void *plist, long fmt, long opts, void **err) {
    (void)alloc; (void)fmt; (void)opts;
    if (err) *err = NULL;
    const struct fk_dict *d = (const struct fk_dict *)plist;
    if (!d || d->tag != FK_TYPE_DICT) return NULL;
    int st_err = 0;
    int64_t st = mock_cf_dict_get_i64(d, "status", &st_err);
    if (st_err == 0)
        g_mock_plist_last_status = st;
    static const uint8_t k_ok_bp[12] = { 'b', 'p', 'l', 'i', 's', 't', '0', '0', 'O', 'K', 0, 0 };
    return mock_cf_data_create(NULL, k_ok_bp, (long)sizeof(k_ok_bp));
}

static int g_mock_send_cmd_calls = 0;
static void *g_mock_send_cmd_sess = NULL;
static char g_mock_send_cmd_type[32];
static uint8_t g_mock_send_cmd_data[64];
static long g_mock_send_cmd_dlen = 0;
static int mock_session_send_cmd(void *session, const void *cmd_dict,
                                 void (*completion)(int, const void *, void *), void *ctx) {
    ++g_mock_send_cmd_calls;
    g_mock_send_cmd_sess = session;
    const char *tp = (const char *)mock_cf_dict_get(cmd_dict, "type");
    snprintf(g_mock_send_cmd_type, sizeof(g_mock_send_cmd_type), "%s", tp ? tp : "");
    const void *params = mock_cf_dict_get(cmd_dict, "params");
    const void *dval = params ? mock_cf_dict_get(params, "data") : NULL;
    g_mock_send_cmd_dlen = mock_cf_data_len(dval);
    const uint8_t *dp = mock_cf_data_ptr(dval);
    if (dp && g_mock_send_cmd_dlen > 0 && g_mock_send_cmd_dlen <= 64)
        memcpy(g_mock_send_cmd_data, dp, (size_t)g_mock_send_cmd_dlen);
    if (completion) {
        struct fk_dict rsp;
        memset(&rsp, 0, sizeof(rsp));
        rsp.tag = FK_TYPE_DICT;
        rsp.items[0].key = "status"; rsp.items[0].i64_val = 0; rsp.items[0].is_i64 = 1;
        rsp.count = 1u;
        completion(0, &rsp, ctx);
    }
    return 0;
}

static int g_mock_http_resp_status = 0;
static char g_mock_http_resp_ctype[64];
static size_t g_mock_http_resp_blen = 0u;
static int g_mock_http_send_calls = 0;
static int mock_http_client_create(void **out, int fd) {
    (void)fd;
    if (out) *out = (void *)0x7777u;
    return 0;
}
static int mock_http_hdr_init_resp(void *hdr, const char *proto, int status, const char *reason) {
    (void)hdr; (void)proto; (void)reason;
    g_mock_http_resp_status = status;
    return 0;
}
static int mock_http_msg_body(void *msg, const char *ctype, const void *data, size_t len) {
    (void)msg; (void)data;
    snprintf(g_mock_http_resp_ctype, sizeof(g_mock_http_resp_ctype), "%s", ctype ? ctype : "");
    g_mock_http_resp_blen = len;
    return 0;
}
static int mock_http_conn_send_resp(void *conn) {
    (void)conn;
    ++g_mock_http_send_calls;
    return 0;
}
static int mock_cf_noop_int(void) { return 0; }

static void (*g_mock_info_seed_fn)(struct fk_dict *dict) = NULL;
static void mock_seed_stock_info_with_lats(struct fk_dict *d) {
    static struct fk_dict s_lat0, s_lat1, s_lat2;
    static struct fk_array s_lats;
    memset(&s_lat0, 0, sizeof(s_lat0));
    s_lat0.tag = FK_TYPE_DICT;
    s_lat0.items[0].key = "inputLatencyMicros";  s_lat0.items[0].i64_val = 91000; s_lat0.items[0].is_i64 = 1;
    s_lat0.items[1].key = "outputLatencyMicros"; s_lat0.items[1].i64_val = 77000; s_lat0.items[1].is_i64 = 1;
    s_lat0.count = 2u;

    memset(&s_lat1, 0, sizeof(s_lat1));
    s_lat1.tag = FK_TYPE_DICT;
    s_lat1.items[0].key = "type";                s_lat1.items[0].i64_val = 100; s_lat1.items[0].is_i64 = 1;
    s_lat1.items[1].key = "audioType";           s_lat1.items[1].ptr_val = (void *)"telephony";
    s_lat1.items[2].key = "inputLatencyMicros";  s_lat1.items[2].i64_val = 85000; s_lat1.items[2].is_i64 = 1;
    s_lat1.items[3].key = "outputLatencyMicros"; s_lat1.items[3].i64_val = 80000; s_lat1.items[3].is_i64 = 1;
    s_lat1.count = 4u;

    memset(&s_lat2, 0, sizeof(s_lat2));
    s_lat2.tag = FK_TYPE_DICT;
    s_lat2.items[0].key = "type";                s_lat2.items[0].i64_val = 100; s_lat2.items[0].is_i64 = 1;
    s_lat2.items[1].key = "audioType";           s_lat2.items[1].ptr_val = (void *)"speechRecognition";
    s_lat2.items[2].key = "inputLatencyMicros";  s_lat2.items[2].i64_val = 85000; s_lat2.items[2].is_i64 = 1;
    s_lat2.items[3].key = "outputLatencyMicros"; s_lat2.items[3].i64_val = 80000; s_lat2.items[3].is_i64 = 1;
    s_lat2.count = 4u;

    memset(&s_lats, 0, sizeof(s_lats));
    s_lats.tag = FK_TYPE_ARRAY;
    s_lats.elems[0] = &s_lat0;
    s_lats.elems[1] = &s_lat1;
    s_lats.elems[2] = &s_lat2;
    s_lats.count = 3;

    (void)mock_cf_dict_set_i64(d, "features", (int64_t)0x0000000144440B80ULL);
    mock_cf_dict_set_val(d, "audioLatencies", &s_lats);
}
static void *mock_airplay_copy_info(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3) {
    (void)a0; (void)a1; (void)a2; (void)a3;
    memset(&g_mock_info_dict, 0, sizeof(g_mock_info_dict));
    g_mock_info_dict.tag = FK_TYPE_DICT;
    g_mock_mut_arr_idx = 0u;
    g_mock_mut_dict_idx = 0u;
    g_mock_mut_data_idx = 0u;
    g_mock_arr_str_idx = 0u;
    if (g_mock_info_seed_fn)
        g_mock_info_seed_fn(&g_mock_info_dict);
    return &g_mock_info_dict;
}
static uint32_t mock_cf_str_type(void) { return FK_TYPE_STR; }
static int mock_cf_str_get_cstr(const void *str, char *buf, long buf_size, uint32_t enc) {
    (void)enc;
    if (!str || !buf || buf_size <= 0) return 0;
    uint32_t tag = 0u;
    memcpy(&tag, str, sizeof(tag));
    const char *s = (tag == FK_TYPE_STR) ? ((const char *)str + 4) : (const char *)str;
    snprintf(buf, (size_t)buf_size, "%s", s);
    return 1;
}
static void *mock_cf_arr_create_mut(const void *alloc, long cap, const void *cb) {
    (void)alloc; (void)cap; (void)cb;
    struct fk_array *a = &g_mock_mut_arrs[(g_mock_mut_arr_idx++) & 7u];
    memset(a, 0, sizeof(*a));
    a->tag = FK_TYPE_ARRAY;
    return a;
}
static void mock_cf_arr_append(void *arr, const void *val) {
    struct fk_array *a = (struct fk_array *)arr;
    if (!a || a->tag != FK_TYPE_ARRAY || a->count >= 16) return;
    if (val && *(const uint32_t *)val != FK_TYPE_DICT && *(const uint32_t *)val != FK_TYPE_ARRAY) {
        char *dst = g_mock_arr_str_copy[(g_mock_arr_str_idx++) & 3u];
        strncpy(dst, (const char *)val, 31u);
        dst[31] = '\0';
        a->elems[a->count++] = dst;
    } else {
        a->elems[a->count++] = (void *)(uintptr_t)val;
    }
}
static void *mock_cf_dict_create_mut(const void *alloc, long cap, const void *kcb, const void *vcb) {
    (void)alloc; (void)cap; (void)kcb; (void)vcb;
    struct fk_dict *d = &g_mock_mut_dicts[(g_mock_mut_dict_idx++) & 31u];
    memset(d, 0, sizeof(*d));
    d->tag = FK_TYPE_DICT;
    return d;
}
static void mock_cf_dict_set_val(void *dict, const void *key, const void *val) {
    struct fk_dict *d = (struct fk_dict *)dict;
    const char *ks = (const char *)key;
    if (!d || d->tag != FK_TYPE_DICT || !ks) return;
    for (unsigned i = 0u; i < d->count; ++i) {
        if (strcmp(d->items[i].key, ks) == 0) {
            d->items[i].ptr_val = (void *)(uintptr_t)val;
            d->items[i].is_i64 = 0;
            return;
        }
    }
    if (d->count < 16u) {
        d->items[d->count].key = ks;
        d->items[d->count].ptr_val = (void *)(uintptr_t)val;
        d->items[d->count].is_i64 = 0;
        ++d->count;
    }
}

static int mock_stock_swd(int fd, void **iov_p, int *count_p) {
    (void)fd; (void)iov_p; (void)count_p;
    ++g_mock_swd_calls;
    return g_mock_swd_rc;
}

static struct fk_dict *g_mock_setup_rsp_override = NULL;
static int mock_stock_setup(void *session, void *request, void **response) {
    (void)session; (void)request;
    if (response && g_mock_setup_rsp_override)
        *response = g_mock_setup_rsp_override;
    return 0;
}
static int mock_del_open(void *conn) {
    (void)conn;
    return 0;
}
static int mock_del_handle(void *conn, void *msg) {
    (void)conn; (void)msg;
    return 0;
}

static int g_mock_td_calls = 0;
static void (*g_mock_td_reenter_fn)(void *session) = NULL;
static int mock_stock_teardown(void *session, void *request, uintptr_t reason, void *done_out) {
    (void)request; (void)reason;
    ++g_mock_td_calls;
    struct media_session *m = find_session_locked(session);
    g_td_retired_inside = m ? m->retired : -9;
    g_td_stream0_failed_inside = m ? m->streams[0].failed : -9;
    g_td_stream2_failed_inside = m ? m->streams[2].failed : -9;
    if (g_mock_td_reenter_fn)
        g_mock_td_reenter_fn(session);
    if (session == g_td_expected_sess && done_out != NULL)
        *(uint8_t *)done_out = g_td_done_val;
    return 0;
}

static void mock_derive_screen_aes(const void *master_key, size_t master_len, uint64_t sid,
                                   uint8_t out_key[16], uint8_t out_iv[16]) {
    (void)master_key; (void)master_len;
    for (unsigned i = 0u; i < 16u; ++i) {
        out_key[i] = (uint8_t)((sid & 0xffu) ^ (i + 1u));
        out_iv[i] = (uint8_t)(((sid >> 8) & 0xffu) ^ (i + 0x21u));
    }
}

static int g_mock_ctrl_active = 0;
static int g_mock_ctrl_ready = 1;
static int g_mock_ctrl_disc_rc = 0;
static int g_mock_ctrl_disc_calls = 0;
static int g_mock_ctrl_pause_logs = 0;
static int g_mock_ctrl_wired_pause_logs = 0;
static int g_mock_ctrl_not_ready_logs = 0;
static int g_mock_ctrl_mdns_down_logs = 0;
static int g_mock_ctrl_dial_logs = 0;
static void mock_ctrl_log(const char *fmt, ...) {
    char buf[128];
    va_list ap;
    va_start(ap, fmt);
    (void)vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (strcmp(buf, "WCP_CTRL_PAUSED_MANUAL_DISC") == 0)
        ++g_mock_ctrl_pause_logs;
    if (strcmp(buf, "WCP_CTRL_PAUSED_WIRED") == 0)
        ++g_mock_ctrl_wired_pause_logs;
    if (strcmp(buf, "WCP_CTRL_PAUSED_NOT_READY") == 0)
        ++g_mock_ctrl_not_ready_logs;
    if (strcmp(buf, "WCP_CTRL_PAUSED_MDNS_DOWN") == 0)
        ++g_mock_ctrl_mdns_down_logs;
    if (strcmp(buf, "WCP_CTRL_BT_DIAL_REQ") == 0)
        ++g_mock_ctrl_dial_logs;
    wcp_log("%s", buf);
}
static int mock_ctrl_has_active(void) { return g_mock_ctrl_active; }
static int mock_ctrl_is_ready(void) { return g_mock_ctrl_ready; }
static int mock_ctrl_discover(const char *iface, const uint8_t peer_mac[6], uint64_t dev_id) {
    (void)iface; (void)peer_mac; (void)dev_id;
    ++g_mock_ctrl_disc_calls;
    return g_mock_ctrl_disc_rc;
}

static int g_reenter_same_rc = -999;
static void mock_td_reenter_same(void *session) {
    g_reenter_same_rc = AirPlayReceiverSessionTearDown(session, NULL, (uintptr_t)(intptr_t)-6753,
                                                       (void *)(uintptr_t)0xdeadbeefu);
}

static int g_usleep_test_calls = 0;
static unsigned int g_usleep_last_arg = 0u;
static void mock_usleep_finish_slot0(unsigned int u) {
    g_usleep_last_arg = u;
    ++g_usleep_test_calls;
    if (g_usleep_test_calls >= 3) {
        g_teardown_slots[0].in_progress = 0;
        g_teardown_slots[0].session = NULL;
        g_teardown_slots[0].owner = NULL;
    }
}

static void mock_usleep_advance_timeout(unsigned int u) {
    g_usleep_last_arg = u;
    ++g_usleep_test_calls;
    if (g_usleep_test_calls >= 2)
        g_test_clock_sec += 3;
}

void *qstub_dlsym(void *handle, const char *sym) {
    (void)handle;
    if (!sym) return NULL;
    if (strcmp(sym, "SocketWriteData") == 0) return (void *)(uintptr_t)mock_stock_swd;
    if (strcmp(sym, "bind") == 0) return (void *)(uintptr_t)mock_real_bind;
    if (strcmp(sym, "AirPlay_DeriveAESKeySHA512ForScreen") == 0) return (void *)(uintptr_t)mock_derive_screen_aes;
    if (strcmp(sym, "AES_CTR_Init") == 0 || strcmp(sym, "AES_CTR_Update") == 0 || strcmp(sym, "AES_CTR_Final") == 0)
        return (void *)(uintptr_t)mock_cf_noop;
    if (strcmp(sym, "AirPlayReceiverSessionSetup") == 0) return (void *)(uintptr_t)mock_stock_setup;
    if (strcmp(sym, "AirPlayReceiverSessionTearDown") == 0) return (void *)(uintptr_t)mock_stock_teardown;
    if (strcmp(sym, "AirPlayReceiverSessionSendCommand") == 0) return (void *)(uintptr_t)mock_session_send_cmd;
    if (strcmp(sym, "HTTPClientCreateWithSocket") == 0) return (void *)(uintptr_t)mock_http_client_create;
    if (strcmp(sym, "AirPlayCopyServerInfo") == 0) return (void *)(uintptr_t)mock_airplay_copy_info;
    if (strcmp(sym, "CFStringCreateWithCString") == 0) return (void *)(uintptr_t)mock_cf_str;
    if (strcmp(sym, "CFStringGetCString") == 0) return (void *)(uintptr_t)mock_cf_str_get_cstr;
    if (strcmp(sym, "CFStringGetTypeID") == 0) return (void *)(uintptr_t)mock_cf_str_type;
    if (strcmp(sym, "CFRetain") == 0) return (void *)(uintptr_t)mock_cf_retain;
    if (strcmp(sym, "CFRelease") == 0) return (void *)(uintptr_t)mock_cf_rel;
    if (strcmp(sym, "CFGetTypeID") == 0) return (void *)(uintptr_t)mock_cf_type;
    if (strcmp(sym, "CFDictionaryGetTypeID") == 0) return (void *)(uintptr_t)mock_cf_dict_type;
    if (strcmp(sym, "CFArrayGetTypeID") == 0) return (void *)(uintptr_t)mock_cf_array_type;
    if (strcmp(sym, "CFArrayCreateMutable") == 0) return (void *)(uintptr_t)mock_cf_arr_create_mut;
    if (strcmp(sym, "CFArrayAppendValue") == 0) return (void *)(uintptr_t)mock_cf_arr_append;
    if (strcmp(sym, "CFArrayGetCount") == 0) return (void *)(uintptr_t)mock_cf_arr_cnt;
    if (strcmp(sym, "CFArrayGetValueAtIndex") == 0) return (void *)(uintptr_t)mock_cf_arr_at;
    if (strcmp(sym, "CFDictionaryCreateMutable") == 0) return (void *)(uintptr_t)mock_cf_dict_create_mut;
    if (strcmp(sym, "CFDictionaryGetValue") == 0) return (void *)(uintptr_t)mock_cf_dict_get;
    if (strcmp(sym, "CFDictionarySetValue") == 0) return (void *)(uintptr_t)mock_cf_dict_set_val;
    if (strcmp(sym, "CFDictionaryGetInt64") == 0) return (void *)(uintptr_t)mock_cf_dict_get_i64;
    if (strcmp(sym, "CFDictionarySetInt64") == 0) return (void *)(uintptr_t)mock_cf_dict_set_i64;
    if (strcmp(sym, "CFDictionarySetCString") == 0) return (void *)(uintptr_t)mock_cf_dict_set_cstr;
    if (strcmp(sym, "kCFLArrayCallBacksCFLTypes") == 0) return &g_mock_kcf_arr_cb;
    if (strcmp(sym, "kCFLDictionaryKeyCallBacksCFLTypes") == 0) return &g_mock_kcf_dict_kcb;
    if (strcmp(sym, "kCFLDictionaryValueCallBacksCFLTypes") == 0) return &g_mock_kcf_dict_vcb;
    if (strcmp(sym, "CFPropertyListCreateData") == 0) return (void *)(uintptr_t)mock_cf_plist_data;
    if (strcmp(sym, "CFCreateWithPlistBytes") == 0) return (void *)(uintptr_t)mock_cf_plist_parse;
    if (strcmp(sym, "CFDataCreate") == 0) return (void *)(uintptr_t)mock_cf_data_create;
    if (strcmp(sym, "CFDataGetTypeID") == 0) return (void *)(uintptr_t)mock_cf_data_type;
    if (strcmp(sym, "CFDataGetBytePtr") == 0) return (void *)(uintptr_t)mock_cf_data_ptr;
    if (strcmp(sym, "CFDataGetLength") == 0) return (void *)(uintptr_t)mock_cf_data_len;
    if (strcmp(sym, "HTTPMessageSetBody") == 0) return (void *)(uintptr_t)mock_http_msg_body;
    if (strcmp(sym, "HTTPHeader_InitResponse") == 0) return (void *)(uintptr_t)mock_http_hdr_init_resp;
    if (strcmp(sym, "HTTPConnectionSendResponse") == 0) return (void *)(uintptr_t)mock_http_conn_send_resp;
    if (strcmp(sym, "CFDictionaryRemoveValue") == 0 ||
        strcmp(sym, "HTTPMessageSetBodyLength") == 0 ||
        strcmp(sym, "HTTPHeader_Parse") == 0 ||
        strcmp(sym, "HTTPHeader_SetField") == 0)
        return (void *)(uintptr_t)mock_cf_noop_int;
    return NULL;
}

int main(void) {
    vfs_put("/vfs/wcp_live_log.path", "/vfs/wcp-live.log\n", 18u);

    /* 1. Build a real Pair-Verify completed wcp_pair_conn using in-memory VFS */
    struct wcp_pair_env env;
    memset(&env, 0, sizeof(env));
    wcp_pair_store *store = NULL;
    if (wcp_pair_store_open("/vfs/pair", NULL, &env, &store) != 0 || !store)
        return -1;

    uint8_t cli_sk[32], cli_pk[32];
    memset(cli_sk, 0x33, sizeof(cli_sk));
    wcp_ed25519_publickey(cli_pk, cli_sk);
    static const char cli_id[] = "ctrl-state-test";
    size_t cli_id_len = strlen(cli_id);

    uint8_t digest[64];
    wcp_sha512((const uint8_t *)cli_id, cli_id_len, digest);
    char peer_path[128];
    static const char hx[] = "0123456789abcdef";
    strcpy(peer_path, "/vfs/pair/peer-");
    size_t pl = strlen(peer_path);
    for (size_t i = 0u; i < 20u; ++i) {
        peer_path[pl++] = hx[digest[i] >> 4];
        peer_path[pl++] = hx[digest[i] & 0xfu];
    }
    peer_path[pl] = '\0';

    uint8_t rec[262u + 32u];
    memset(rec, 0, sizeof(rec));
    memcpy(rec, "CPPEERS1", 8u);
    rec[8] = (uint8_t)cli_id_len;
    memcpy(rec + 10u, cli_id, cli_id_len);
    memcpy(rec + 262u, cli_pk, 32u);
    vfs_put(peer_path, rec, sizeof(rec));

    wcp_pair_conn *pc = NULL;
    if (wcp_pair_conn_create(store, &pc) != 0 || !pc)
        return -2;

    uint8_t cli_xsk[32], cli_xpk[32], srv_xpk[32], shared[32], pv_key[32];
    memset(cli_xsk, 0x55, sizeof(cli_xsk));
    wcp_x25519_base(cli_xpk, cli_xsk);

    uint8_t m1[64], *m2 = NULL, m3[256], *m4 = NULL;
    size_t m2_len = 0u, m4_len = 0u;
    int done = 0;
    uint8_t st = 0u;
    uint8_t *p = t_tlv_put(m1, 0x06u, &(uint8_t){1u}, 1u);
    p = t_tlv_put(p, 0x03u, cli_xpk, 32u);
    if (wcp_pair_exchange(pc, 1, m1, (size_t)(p - m1), &m2, &m2_len, &done, &st) != 0 || done != 0)
        return -3;

    size_t srv_pk_len = 0u;
    if (t_tlv_find_one(m2, m2_len, 0x03u, srv_xpk, sizeof(srv_xpk), &srv_pk_len) != 0 || srv_pk_len != 32u)
        return -4;
    free(m2);

    wcp_x25519(shared, cli_xsk, srv_xpk);
    wcp_hkdf_sha512(shared, 32u,
                    (const uint8_t *)"Pair-Verify-Encrypt-Salt", 24u,
                    (const uint8_t *)"Pair-Verify-Encrypt-Info", 24u,
                    pv_key, 32u);

    uint8_t sign_msg[32u + 32u + 32u], cli_sig[64];
    memcpy(sign_msg, cli_xpk, 32u);
    memcpy(sign_msg + 32u, cli_id, cli_id_len);
    memcpy(sign_msg + 32u + cli_id_len, srv_xpk, 32u);
    wcp_ed25519_sign(cli_sig, sign_msg, 64u + cli_id_len, cli_sk, cli_pk);

    uint8_t inner[128], enc[144];
    p = t_tlv_put(inner, 0x01u, cli_id, cli_id_len);
    p = t_tlv_put(p, 0x0au, cli_sig, 64u);
    size_t inner_len = (size_t)(p - inner);
    wcp_chacha20_poly1305_encrypt_nonce8(pv_key, (const uint8_t *)"PV-Msg03",
                                         NULL, 0u, inner, inner_len, enc, enc + inner_len);
    p = t_tlv_put(m3, 0x06u, &(uint8_t){3u}, 1u);
    p = t_tlv_put(p, 0x05u, enc, inner_len + 16u);
    if (wcp_pair_exchange(pc, 1, m3, (size_t)(p - m3), &m4, &m4_len, &done, &st) != 0 || done != 1)
        return -5;
    free(m4);

    /* 2. Test UpdateIOVec commit_pending contract in SocketWriteData */
    g_ctrls[0].used = 1;
    g_ctrls[0].fd = 24;
    g_ctrls[0].pair = pc;
    g_ctrls[0].commit_pending = 1;

    char fake_hdr[] = "HTTP/1.1 200 OK\r\n";
    struct qnx_iovec iovs[2];
    iovs[0].iov_base = fake_hdr;
    iovs[0].iov_len = 8u;
    iovs[1].iov_base = fake_hdr + 8;
    iovs[1].iov_len = 9u;
    void *iovp = iovs;
    int count = 2;

    /* (a) Partial write (EWOULDBLOCK=11, count=2): must NOT commit */
    g_mock_swd_rc = QNX_EWOULDBLOCK;
    if (SocketWriteData(24, &iovp, &count) != QNX_EWOULDBLOCK)
        return -6;
    if (g_mock_swd_calls != 1 || count != 2 || g_ctrls[0].commit_pending != 1 || wcp_pair_is_encrypted(pc) != 0)
        return -7;

    /* (b) Completed write (rc=0, UpdateIOVec leaves count=2 unchanged): MUST commit */
    g_mock_swd_rc = 0;
    if (SocketWriteData(24, &iovp, &count) != 0)
        return -8;
    if (g_mock_swd_calls != 2 || count != 2 || g_ctrls[0].commit_pending != 0 || wcp_pair_is_encrypted(pc) != 1)
        return -9;

    /* (c) Subsequent SocketWriteData on committed fd=24 uses wcp_pair_writev (not stock plaintext) */
    g_tx_wire_len = 0u;
    iovp = iovs;
    count = 2;
    if (SocketWriteData(24, &iovp, &count) != 0)
        return -10;
    if (g_mock_swd_calls != 2 || count != 0 || g_tx_wire_fd != 24 || g_tx_wire_len != (2u + 17u + 16u))
        return -11;

    uint8_t client_ctrl_read[32], decrypted[32];
    wcp_hkdf_sha512(shared, 32u,
                    (const uint8_t *)"Control-Salt", 12u,
                    (const uint8_t *)"Control-Read-Encryption-Key", 27u,
                    client_ctrl_read, 32u);
    if (wcp_chacha20_poly1305_decrypt_nonce8(client_ctrl_read, (const uint8_t[8]){0},
                                             g_tx_wire, 2u,
                                             g_tx_wire + 2u, 17u,
                                             g_tx_wire + 19u, decrypted) != 0)
        return -12;
    if (memcmp(decrypted, fake_hdr, 17u) != 0)
        return -13;

    /* (d) HTTPMessageReadMessage logs WCP_CTRL_RX_ERR on I/O failure, not on EWOULDBLOCK */
    uint8_t dummy_msg[0x2100];
    memset(dummy_msg, 0, sizeof(dummy_msg));
    g_recv_next_errno = QNX_EWOULDBLOCK;
    if (HTTPMessageReadMessage(24, dummy_msg) != QNX_EWOULDBLOCK)
        return -14;
    struct vfile *lf = vfs_find("/vfs/wcp.log");
    if (!lf)
        return -15;
    size_t log_len_before = lf->len;
    g_recv_next_errno = QNX_EIO;
    if (HTTPMessageReadMessage(24, dummy_msg) != WCP_kConnectionErr)
        return -16;
    if (lf->len <= log_len_before)
        return -17;
    lf->data[lf->len] = '\0';
    int found_rx_err = 0;
    for (size_t i = log_len_before; i + 15u <= lf->len; ++i) {
        if (memcmp(lf->data + i, "WCP_CTRL_RX_ERR", 15u) == 0)
            found_rx_err = 1;
    }
    if (!found_rx_err)
        return -18;

    /* 3. Test AirPlayReceiverSessionTearDown partial vs full teardown */
    memset(&g_sessions[0], 0, sizeof(g_sessions[0]));
    g_sessions[0].owner = (void *)0x1111u;
    g_sessions[0].session = (void *)0x2222u;
    g_sessions[0].streams[0].active = 1;
    g_sessions[0].streams[0].type = 100;
    g_sessions[0].streams[0].id = 1001u;
    g_sessions[0].streams[0].read_key[0] = 0xaau;
    g_sessions[0].streams[2].active = 1;
    g_sessions[0].streams[2].type = 110;
    g_sessions[0].streams[2].id = 1002u;
    g_sessions[0].streams[2].read_key[0] = 0xbbu;

    struct fk_dict s0_dict;
    memset(&s0_dict, 0, sizeof(s0_dict));
    s0_dict.tag = FK_TYPE_DICT;
    s0_dict.items[0].key = "type";
    s0_dict.items[0].i64_val = 100;
    s0_dict.items[0].is_i64 = 1;
    s0_dict.count = 1u;

    struct fk_array s_arr;
    memset(&s_arr, 0, sizeof(s_arr));
    s_arr.tag = FK_TYPE_ARRAY;
    s_arr.elems[0] = &s0_dict;
    s_arr.count = 1;

    struct fk_dict req_dict;
    memset(&req_dict, 0, sizeof(req_dict));
    req_dict.tag = FK_TYPE_DICT;
    req_dict.items[0].key = "streams";
    req_dict.items[0].ptr_val = &s_arr;
    req_dict.count = 1u;

    g_td_expected_sess = (void *)0x2222u;
    g_td_done_val = 0u;
    uint8_t done_out = 1u;
    if (AirPlayReceiverSessionTearDown((void *)0x2222u, &req_dict, 0u, &done_out) != 0)
        return -19;
    if (g_td_retired_inside != 0 || g_td_stream0_failed_inside != 1 || g_td_stream2_failed_inside != 0)
        return -20;
    if (g_sessions[0].owner != (void *)0x1111u || g_sessions[0].session != (void *)0x2222u ||
        g_sessions[0].retired != 0 || g_sessions[0].streams[0].active != 0 ||
        g_sessions[0].streams[0].read_key[0] != 0u)
        return -21;
    if (g_sessions[0].streams[2].active != 1 || g_sessions[0].streams[2].failed != 0 ||
        g_sessions[0].streams[2].read_key[0] != 0xbbu)
        return -22;

    if (AirPlayReceiverSessionTearDown((void *)0x2222u, NULL, 0u, NULL) != 0)
        return -23;
    if (g_td_retired_inside != 1 || g_sessions[0].owner != NULL ||
        g_sessions[0].retired != 0 || g_sessions[0].streams[2].active != 0 ||
        g_sessions[0].streams[2].read_key[0] != 0u)
        return -24;

    /* 4. Test adjust_features Bit 20, finalize_wcp_audio_setup streamConnectionID echo, and bt_release flag */
    g_test_si_managed = NULL;
    if ((adjust_features(1ULL << 22) & ((1ULL << 20) | (1ULL << 22))) != 0ULL)
        return -25;
    g_test_si_managed = "1";
    uint64_t adj_f = adjust_features(1ULL << 22);
    if ((adj_f & (1ULL << 20)) == 0ULL || (adj_f & (1ULL << 22)) != 0ULL)
        return -26;

    memset(&g_sessions[0], 0, sizeof(g_sessions[0]));
    uint8_t dummy_sess[0x1500];
    memset(dummy_sess, 0, sizeof(dummy_sess));
    g_sessions[0].owner = (void *)0x3333u;
    g_sessions[0].session = dummy_sess;
    g_sessions[0].streams[0].active = 1;
    g_sessions[0].streams[0].type = 102;
    g_sessions[0].streams[0].stock_type = 100;
    g_sessions[0].streams[0].id = 0x1122334455ULL;
    g_sessions[0].streams[1].active = 1;
    g_sessions[0].streams[1].type = 101;
    g_sessions[0].streams[1].stock_type = 101;
    g_sessions[0].streams[1].id = 0x2233445566ULL;
    g_sessions[0].streams[2].active = 1;
    g_sessions[0].streams[2].type = 110;
    g_sessions[0].streams[2].stock_type = 110;
    g_sessions[0].streams[2].id = 0x3344556677ULL;

    struct fk_dict rsp_s0, rsp_s1, rsp_s2;
    memset(&rsp_s0, 0, sizeof(rsp_s0));
    rsp_s0.tag = FK_TYPE_DICT;
    rsp_s0.items[0].key = "type"; rsp_s0.items[0].i64_val = 100; rsp_s0.items[0].is_i64 = 1;
    rsp_s0.items[1].key = "dataPort"; rsp_s0.items[1].i64_val = 50000; rsp_s0.items[1].is_i64 = 1;
    rsp_s0.count = 2u;

    memset(&rsp_s1, 0, sizeof(rsp_s1));
    rsp_s1.tag = FK_TYPE_DICT;
    rsp_s1.items[0].key = "type"; rsp_s1.items[0].i64_val = 101; rsp_s1.items[0].is_i64 = 1;
    rsp_s1.items[1].key = "dataPort"; rsp_s1.items[1].i64_val = 50001; rsp_s1.items[1].is_i64 = 1;
    rsp_s1.count = 2u;

    memset(&rsp_s2, 0, sizeof(rsp_s2));
    rsp_s2.tag = FK_TYPE_DICT;
    rsp_s2.items[0].key = "type"; rsp_s2.items[0].i64_val = 110; rsp_s2.items[0].is_i64 = 1;
    rsp_s2.items[1].key = "dataPort"; rsp_s2.items[1].i64_val = 50002; rsp_s2.items[1].is_i64 = 1;
    rsp_s2.count = 2u;

    struct fk_array rsp_arr;
    memset(&rsp_arr, 0, sizeof(rsp_arr));
    rsp_arr.tag = FK_TYPE_ARRAY;
    rsp_arr.elems[0] = &rsp_s0;
    rsp_arr.elems[1] = &rsp_s1;
    rsp_arr.elems[2] = &rsp_s2;
    rsp_arr.count = 3;

    struct fk_dict rsp_dict;
    memset(&rsp_dict, 0, sizeof(rsp_dict));
    rsp_dict.tag = FK_TYPE_DICT;
    rsp_dict.items[0].key = "streams";
    rsp_dict.items[0].ptr_val = &rsp_arr;
    rsp_dict.count = 1u;

    void *rsp_ptr = &rsp_dict;
    finalize_wcp_audio_setup(dummy_sess, &rsp_ptr, 0x7u);
    wcp_audio_relay_stop_all();

    int64_t v_type = 0, v_port = 0, v_cport = 0, v_sid = 0;
    if (cf_dict_get_i64_str(&rsp_s0, "type", &v_type) != 0 || v_type != 102 ||
        cf_dict_get_i64_str(&rsp_s0, "dataPort", &v_port) != 0 || v_port != WCP_AUDIO_EXT_PORT_MAIN ||
        cf_dict_get_i64_str(&rsp_s0, "controlPort", &v_cport) != 0 || v_cport != WCP_AUDIO_EXT_PORT_MAIN ||
        cf_dict_get_i64_str(&rsp_s0, "streamConnectionID", &v_sid) != 0 || (uint64_t)v_sid != 0x1122334455ULL)
        return -27;
    if (cf_dict_get_i64_str(&rsp_s1, "dataPort", &v_port) != 0 || v_port != WCP_AUDIO_EXT_PORT_ALT ||
        cf_dict_get_i64_str(&rsp_s1, "streamConnectionID", &v_sid) != 0 || (uint64_t)v_sid != 0x2233445566ULL)
        return -28;
    if (cf_dict_get_i64_str(&rsp_s2, "type", &v_type) != 0 || v_type != 110 ||
        cf_dict_get_i64_str(&rsp_s2, "streamConnectionID", &v_sid) != 0 || (uint64_t)v_sid != 0x3344556677ULL)
        return -29;

    /* 5. Test read_wcp_bt_mac validation + AirPlayCopyServerInfo pk/bluetoothIDs injection without MAC leak */
    char parsed_mac[18];
    g_test_bt_mac = "not-a-mac";
    if (read_wcp_bt_mac(parsed_mac) != 0)
        return -34;
    g_test_bt_mac = "a1:b2:c3:d4:e5:f6";
    if (read_wcp_bt_mac(parsed_mac) != 1 || strcmp(parsed_mac, "A1:B2:C3:D4:E5:F6") != 0)
        return -35;
    size_t info_log_before = lf->len;
    void *info_res = AirPlayCopyServerInfo(0u, 0u, 0u, 0u);
    if (info_res != &g_mock_info_dict)
        return -36;
    struct fk_array *bt_arr = (struct fk_array *)cf_dict_get_str_key(&g_mock_info_dict, "bluetoothIDs");
    if (!bt_arr || bt_arr->tag != FK_TYPE_ARRAY || bt_arr->count != 1 ||
        strcmp((const char *)bt_arr->elems[0], "A1:B2:C3:D4:E5:F6") != 0)
        return -37;
    struct fk_data *pk_val = (struct fk_data *)cf_dict_get_str_key(&g_mock_info_dict, "pk");
    uint8_t exp_pk[32];
    char exp_pi[64];
    if (!pk_val || pk_val->tag != FK_TYPE_DATA || pk_val->len != 32 ||
        wcp_pair_identity(store, exp_pi, exp_pk) != 0 ||
        memcmp(pk_val->bytes, exp_pk, 32u) != 0)
        return -39;
    lf->data[lf->len] = '\0';
    if (!strstr((const char *)(lf->data + info_log_before), "pk_set=1") ||
        !strstr((const char *)(lf->data + info_log_before), "displays="))
        return -40;
    for (size_t i = info_log_before; i + 17u <= lf->len; ++i) {
        if (memcmp(lf->data + i, "A1:B2:C3:D4:E5:F6", 17u) == 0 ||
            memcmp(lf->data + i, "a1:b2:c3:d4:e5:f6", 17u) == 0)
            return -38;
    }
    g_test_bt_mac = NULL;

    /* Verify wcp_airplay.active, wcp_server.ready cleanup & wcp_manual_disc.flag lifecycle */
    wcp_set_airplay_active(1);
    vfs_put("/vfs/wcp_server.ready", "", 0u);
    if (!vfs_find("/vfs/wcp_airplay.active") || !vfs_find("/vfs/wcp_server.ready"))
        return -41;
    qstub_unlink("/vfs/bt_release.flag");
    {
        struct fk_dict cmd_d;
        memset(&cmd_d, 0, sizeof(cmd_d));
        cmd_d.tag = FK_TYPE_DICT;
        /* Direct helper still works, but teardown/active gating clears wcp_airplay.active. */
        if (vfs_find("/vfs/bt_release.flag") != NULL)
            return -31;
    }
    if (AirPlayReceiverSessionTearDown(dummy_sess, NULL, (uintptr_t)(intptr_t)-6753, NULL) != 0)
        return -32;
    if (vfs_find("/vfs/wcp_airplay.active") != NULL ||
        vfs_find("/vfs/wcp_server.ready") != NULL ||
        vfs_find("/vfs/wcp_manual_disc.flag") != NULL)
        return -42;
    {
        uint8_t dummy_conn[0x200];
        memset(dummy_conn, 0, sizeof(dummy_conn));
        vfs_put("/vfs/wcp_manual_disc.flag", "", 0u);
        int (*saved_del_open)(void *) = g_del.open;
        g_del.open = mock_del_open;
        int open_rc = hooked_delegate_open(dummy_conn);
        g_del.open = saved_del_open;
        if (open_rc != 0 ||
            vfs_find("/vfs/wcp_manual_disc.flag") != NULL ||
            vfs_find("/vfs/wcp_airplay.active") == NULL)
            return -43;
        hooked_delegate_finalize(dummy_conn);
    }
    wcp_touch_bt_release("screen_first");
    if (!vfs_find("/vfs/bt_release.flag"))
        return -33;
    wcp_touch_bt_release("screen_first");
    g_test_si_managed = NULL;

    /* 6. AltScreen 111 bind() redirect, finalize_wcp_audio_setup(slot=3), and alt-only TearDown */
    g_test_si_managed = "1";
    {
        struct qnx_sockaddr_in sa4;
        memset(&sa4, 0, sizeof(sa4));
        sa4.sin_len = (uint8_t)sizeof(sa4);
        sa4.sin_family = QNX_AF_INET;
        sa4.sin_port = qnx_htons(7100u);

        g_last_bind_port = 0u;
        g_alt111_bind_redirect = 0;
        if (bind(99, (const struct qnx_sockaddr *)&sa4, sizeof(sa4)) != 0 || g_last_bind_port != 7100u)
            return -44;

        g_alt111_ext_port = 0u;
        g_alt111_internal_port = 0u;
        g_alt111_bind_redirect = 1;
        if (bind(99, (const struct qnx_sockaddr *)&sa4, sizeof(sa4)) != 0 ||
            g_last_bind_port != 17100u ||
            g_last_bind_ip4[0] != 127u || g_last_bind_ip4[3] != 1u ||
            g_alt111_ext_port != 7100u || g_alt111_internal_port != 17100u)
            return -45;
        g_alt111_bind_redirect = 0;

        memset(&g_sessions[0], 0, sizeof(g_sessions[0]));
        g_sessions[0].owner = (void *)0x4444u;
        g_sessions[0].session = dummy_sess;
        g_sessions[0].streams[2].active = 1;
        g_sessions[0].streams[2].type = 110;
        g_sessions[0].streams[2].id = 0x10101010ULL;
        g_sessions[0].streams[3].active = 1;
        g_sessions[0].streams[3].type = 111;
        g_sessions[0].streams[3].stock_type = 111;
        g_sessions[0].streams[3].id = 0x4455667788ULL;

        struct fk_dict rsp_alt;
        memset(&rsp_alt, 0, sizeof(rsp_alt));
        rsp_alt.tag = FK_TYPE_DICT;
        rsp_alt.items[0].key = "type"; rsp_alt.items[0].i64_val = 111; rsp_alt.items[0].is_i64 = 1;
        rsp_alt.items[1].key = "dataPort"; rsp_alt.items[1].i64_val = 17100; rsp_alt.items[1].is_i64 = 1;
        rsp_alt.count = 2u;

        struct fk_array alt_arr;
        memset(&alt_arr, 0, sizeof(alt_arr));
        alt_arr.tag = FK_TYPE_ARRAY;
        alt_arr.elems[0] = &rsp_alt;
        alt_arr.count = 1;

        struct fk_dict alt_rsp_dict;
        memset(&alt_rsp_dict, 0, sizeof(alt_rsp_dict));
        alt_rsp_dict.tag = FK_TYPE_DICT;
        alt_rsp_dict.items[0].key = "streams";
        alt_rsp_dict.items[0].ptr_val = &alt_arr;
        alt_rsp_dict.count = 1u;

        void *alt_rsp_ptr = &alt_rsp_dict;
        g_mock_alt_starts = 0;
        finalize_wcp_audio_setup(dummy_sess, &alt_rsp_ptr, 0x8u);
        if (g_mock_alt_starts != 1 || g_mock_alt_ext != 7100u || g_mock_alt_int != 17100u ||
            g_mock_alt_fam != QNX_AF_INET)
            return -46;
        int64_t alt_port = 0, alt_sid = 0;
        if (cf_dict_get_i64_str(&rsp_alt, "dataPort", &alt_port) != 0 || alt_port != 7100 ||
            cf_dict_get_i64_str(&rsp_alt, "streamConnectionID", &alt_sid) != 0 ||
            (uint64_t)alt_sid != 0x4455667788ULL)
            return -47;

        /* Partial teardown for type=111-only stops altscreen relay without calling stock TearDown */
        struct fk_dict td_alt_d;
        memset(&td_alt_d, 0, sizeof(td_alt_d));
        td_alt_d.tag = FK_TYPE_DICT;
        td_alt_d.items[0].key = "type"; td_alt_d.items[0].i64_val = 111; td_alt_d.items[0].is_i64 = 1;
        td_alt_d.count = 1u;
        struct fk_array td_alt_arr;
        memset(&td_alt_arr, 0, sizeof(td_alt_arr));
        td_alt_arr.tag = FK_TYPE_ARRAY;
        td_alt_arr.elems[0] = &td_alt_d;
        td_alt_arr.count = 1;
        struct fk_dict td_alt_req;
        memset(&td_alt_req, 0, sizeof(td_alt_req));
        td_alt_req.tag = FK_TYPE_DICT;
        td_alt_req.items[0].key = "streams";
        td_alt_req.items[0].ptr_val = &td_alt_arr;
        td_alt_req.count = 1u;

        int td_calls_before = g_mock_td_calls;
        int stops_before = g_mock_alt_stops;
        uint8_t alt_done = 1u;
        if (AirPlayReceiverSessionTearDown(dummy_sess, &td_alt_req, 0u, &alt_done) != 0)
            return -48;
        if (alt_done != 0u || g_mock_td_calls != td_calls_before || g_mock_alt_stops != stops_before + 1 ||
            g_sessions[0].streams[3].active != 0 || g_sessions[0].streams[2].active != 1)
            return -49;
    }

    /* 7. HTTP /command iAPSendMessage + non-advertising of iAPChannel + type=130 fallback */
    {
        struct fk_array req_feats;
        memset(&req_feats, 0, sizeof(req_feats));
        req_feats.tag = FK_TYPE_ARRAY;
        req_feats.elems[0] = (void *)"viewAreas";
        req_feats.elems[1] = (void *)"iAPChannel";
        req_feats.count = 2;

        struct fk_dict req_fdict;
        memset(&req_fdict, 0, sizeof(req_fdict));
        req_fdict.tag = FK_TYPE_DICT;
        req_fdict.items[0].key = "features";
        req_fdict.items[0].ptr_val = &req_feats;
        req_fdict.count = 1u;

        struct fk_array rsp_feats;
        memset(&rsp_feats, 0, sizeof(rsp_feats));
        rsp_feats.tag = FK_TYPE_ARRAY;
        rsp_feats.elems[0] = (void *)"viewAreas";
        rsp_feats.elems[1] = (void *)"altScreen";
        rsp_feats.count = 2;

        struct fk_dict rsp_fdict;
        memset(&rsp_fdict, 0, sizeof(rsp_fdict));
        rsp_fdict.tag = FK_TYPE_DICT;
        rsp_fdict.items[0].key = "enabledFeatures";
        rsp_fdict.items[0].ptr_val = &rsp_feats;
        rsp_fdict.count = 1u;

        /* Verify AirPlayReceiverSessionSetup keeps enabledFeatures at viewAreas,altScreen (no iAPChannel) */
        void *rf_ptr = NULL;
        g_mock_setup_rsp_override = &rsp_fdict;
        if (AirPlayReceiverSessionSetup(dummy_sess, &req_fdict, &rf_ptr) != 0 || rf_ptr != &rsp_fdict)
            return -50;
        g_mock_setup_rsp_override = NULL;
        struct fk_array *out_feats = (struct fk_array *)cf_dict_get_str_key(&rsp_fdict, "enabledFeatures");
        if (!out_feats || out_feats->count != 2 ||
            strcmp((const char *)out_feats->elems[0], "viewAreas") != 0 ||
            strcmp((const char *)out_feats->elems[1], "altScreen") != 0)
            return -51;

        /* Verify HTTPClientCreateWithSocket starts wcp_iap_cmd_start(session, owner) */
        memset(&g_sessions[0], 0, sizeof(g_sessions[0]));
        g_sessions[0].owner = (void *)0x5555u;
        g_sessions[0].session = dummy_sess;
        g_sessions[0].streams[2].active = 1;
        g_sessions[0].streams[2].type = 110;
        g_sessions[0].streams[2].id = 0x10101010ULL;
        memset(g_sessions[0].event_read, 0x11, 32u);
        memset(g_sessions[0].event_write, 0x22, 32u);
        memset(g_events, 0, sizeof(g_events));
        for (unsigned ei = 0u; ei < WCP_MAX_SESS; ++ei)
            g_events[ei].fd = -1;

        int cmd_starts_before = g_mock_cmd_starts;
        g_mock_cmd_start_sess = NULL;
        g_mock_cmd_start_owner = NULL;
        if (HTTPClientCreateWithSocket((void **)(dummy_sess + CP210_SESS_EVENT_CLIENT), 29) != 0 ||
            g_mock_cmd_starts != cmd_starts_before + 1 ||
            g_mock_cmd_start_sess != dummy_sess ||
            g_mock_cmd_start_owner != (void *)0x5555u)
            return -68;
        /* Clean up event slot */
        if (g_events[0].transport) {
            wcp_pair_conn_free(g_events[0].transport);
            g_events[0].transport = NULL;
        }
        g_events[0].used = 0;
        g_events[0].fd = -1;

        /* Verify outbound: wcp_iap_send_command builds iAPSendMessage + invokes completion */
        static const uint8_t k_det[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };
        g_mock_send_cmd_calls = 0;
        g_mock_send_cmd_sess = NULL;
        g_mock_send_cmd_dlen = 0;
        memset(g_mock_send_cmd_type, 0, sizeof(g_mock_send_cmd_type));
        memset(g_mock_send_cmd_data, 0, sizeof(g_mock_send_cmd_data));
        if (wcp_iap_send_command(dummy_sess, k_det, sizeof(k_det), 1u) != 0 ||
            g_mock_send_cmd_calls != 1 || g_mock_send_cmd_sess != dummy_sess ||
            strcmp(g_mock_send_cmd_type, "iAPSendMessage") != 0 ||
            g_mock_send_cmd_dlen != 6 || memcmp(g_mock_send_cmd_data, k_det, 6u) != 0)
            return -69;

        /* Verify inbound: handle_inbound_iap_command + send_command_ok_response */
        {
            uint8_t cmd_conn[0x100];
            uint8_t resp_msg[0x2100];
            uint8_t req_msg[0x2100];
            memset(cmd_conn, 0, sizeof(cmd_conn));
            memset(resp_msg, 0, sizeof(resp_msg));
            memset(req_msg, 0, sizeof(req_msg));
            write_ptr(cmd_conn, CP210_CONN_RESP_MSG, resp_msg);

            wcp_pair_conn *pc_cmd = NULL;
            if (wcp_pair_conn_create(store, &pc_cmd) != 0 || !pc_cmd)
                return -70;

            memset(&g_ctrls[1], 0, sizeof(g_ctrls[1]));
            g_ctrls[1].io_lock.__count = (int)0x80000000;
            g_ctrls[1].io_lock.__owner = 0xffffffffu;
            g_ctrls[1].used = 1;
            g_ctrls[1].conn = cmd_conn;
            g_ctrls[1].owner = (void *)0x5555u;
            g_ctrls[1].fd = 25;
            g_ctrls[1].pair = pc_cmd;

            static const uint8_t k_in_syn[10] = { 0xffu, 0x5au, 0x00u, 0x17u, 0x80u, 0x01u, 0x00u, 0x00u, 0x01u, 0x02u };
            struct fk_data *in_d = (struct fk_data *)mock_cf_data_create(NULL, k_in_syn, sizeof(k_in_syn));
            struct fk_dict in_params;
            memset(&in_params, 0, sizeof(in_params));
            in_params.tag = FK_TYPE_DICT;
            in_params.items[0].key = "data";
            in_params.items[0].ptr_val = in_d;
            in_params.count = 1u;

            struct fk_dict in_cmd;
            memset(&in_cmd, 0, sizeof(in_cmd));
            in_cmd.tag = FK_TYPE_DICT;
            in_cmd.items[0].key = "type";
            in_cmd.items[0].ptr_val = "iAPSendMessage";
            in_cmd.items[1].key = "params";
            in_cmd.items[1].ptr_val = &in_params;
            in_cmd.count = 2u;

            g_mock_cmd_enq_calls = 0;
            g_mock_cmd_enq_len = 0u;
            g_mock_http_resp_status = 0;
            g_mock_http_send_calls = 0;
            g_mock_plist_last_status = -1;
            memset(g_mock_http_resp_ctype, 0, sizeof(g_mock_http_resp_ctype));

            /* Unencrypted/non-intercepted does NOT enqueue */
            if (handle_inbound_iap_command((const uint8_t *)&in_cmd, (uint32_t)sizeof(in_cmd), 0) != 0 ||
                g_mock_cmd_enq_calls != 0)
                return -70;

            /* Intercepted iAPSendMessage enqueues exact bytes and returns handled=1 */
            if (handle_inbound_iap_command((const uint8_t *)&in_cmd, (uint32_t)sizeof(in_cmd), 1) != 1 ||
                g_mock_cmd_enq_calls != 1 || g_mock_cmd_enq_len != sizeof(k_in_syn) ||
                memcmp(g_mock_cmd_enq_buf, k_in_syn, sizeof(k_in_syn)) != 0)
                return -71;

            /* Response sends HTTP 200 application/x-apple-binary-plist with status=0 */
            if (send_command_ok_response(cmd_conn, req_msg) != 0 ||
                g_mock_http_send_calls != 1 || g_mock_http_resp_status != 200 ||
                g_mock_plist_last_status != 0 || g_mock_http_resp_blen != 12u ||
                strcmp(g_mock_http_resp_ctype, "application/x-apple-binary-plist") != 0)
                return -71;

            /* Non-iAP POST /command (disableBluetooth) falls through (handled=0) and logs HTTP_CMD */
            in_cmd.items[0].ptr_val = "disableBluetooth";
            in_cmd.count = 1u;
            if (handle_inbound_iap_command((const uint8_t *)&in_cmd, (uint32_t)sizeof(in_cmd), 1) != 0 ||
                g_mock_cmd_enq_calls != 1)
                return -72;
            lf->data[lf->len] = '\0';
            if (!strstr((const char *)lf->data, "HTTP_CMD type=disableBluetooth"))
                return -72;

            /* hooked_delegate_finalize stops wcp_iap_cmd for owner */
            int owner_stops_before = g_mock_cmd_owner_stops;
            g_mock_cmd_stop_owner = NULL;
            hooked_delegate_finalize(cmd_conn);
            if (g_mock_cmd_owner_stops != owner_stops_before + 1 ||
                g_mock_cmd_stop_owner != (void *)0x5555u)
                return -73;
        }

        /* Test media_prepare_locked(type=130) + finalize_wcp_iap130_setup(type=130 only) fallback */

        struct fk_dict iap_desc;
        memset(&iap_desc, 0, sizeof(iap_desc));
        iap_desc.tag = FK_TYPE_DICT;
        iap_desc.items[0].key = "type"; iap_desc.items[0].i64_val = 130; iap_desc.items[0].is_i64 = 1;
        iap_desc.items[1].key = "streamConnectionID"; iap_desc.items[1].i64_val = 0x5566778899ULL; iap_desc.items[1].is_i64 = 1;
        iap_desc.count = 2u;

        struct fk_dict aud_desc;
        memset(&aud_desc, 0, sizeof(aud_desc));
        aud_desc.tag = FK_TYPE_DICT;
        aud_desc.items[0].key = "type"; aud_desc.items[0].i64_val = 101; aud_desc.items[0].is_i64 = 1;
        aud_desc.count = 1u;

        struct fk_array mix_arr;
        memset(&mix_arr, 0, sizeof(mix_arr));
        mix_arr.tag = FK_TYPE_ARRAY;
        mix_arr.elems[0] = &aud_desc;
        mix_arr.elems[1] = &iap_desc;
        mix_arr.count = 2;
        struct fk_dict mix_req;
        memset(&mix_req, 0, sizeof(mix_req));
        mix_req.tag = FK_TYPE_DICT;
        mix_req.items[0].key = "streams";
        mix_req.items[0].ptr_val = &mix_arr;
        mix_req.count = 1u;
        filter_non130_streams(&mix_req);
        struct fk_array *filt = (struct fk_array *)cf_dict_get_str_key(&mix_req, "streams");
        if (!filt || filt->count != 1 || filt->elems[0] != &aud_desc)
            return -52;

        struct fk_array iap_req_arr;
        memset(&iap_req_arr, 0, sizeof(iap_req_arr));
        iap_req_arr.tag = FK_TYPE_ARRAY;
        iap_req_arr.elems[0] = &iap_desc;
        iap_req_arr.count = 1;
        struct fk_dict iap_req;
        memset(&iap_req, 0, sizeof(iap_req));
        iap_req.tag = FK_TYPE_DICT;
        iap_req.items[0].key = "streams";
        iap_req.items[0].ptr_val = &iap_req_arr;
        iap_req.count = 1u;

        /* Fresh Pair-Verify + commit for media_prepare_locked(type=130) */
        wcp_pair_conn *pc2 = NULL;
        if (wcp_pair_conn_create(store, &pc2) != 0 || !pc2)
            return -53;
        {
            uint8_t cxsk[32], cxpk[32], sxpk[32], sh[32], pvk[32], sigm[96], csig[64];
            uint8_t tm1[64], *tm2 = NULL, tm3[256], *tm4 = NULL, tin[128], tenc[144];
            size_t tm2l = 0u, tm4l = 0u, spkl = 0u;
            int td2 = 0;
            uint8_t ts2 = 0u;
            memset(cxsk, 0x66, sizeof(cxsk));
            wcp_x25519_base(cxpk, cxsk);
            uint8_t *tp = t_tlv_put(tm1, 0x06u, &(uint8_t){1u}, 1u);
            tp = t_tlv_put(tp, 0x03u, cxpk, 32u);
            if (wcp_pair_exchange(pc2, 1, tm1, (size_t)(tp - tm1), &tm2, &tm2l, &td2, &ts2) != 0 ||
                t_tlv_find_one(tm2, tm2l, 0x03u, sxpk, sizeof(sxpk), &spkl) != 0 || spkl != 32u)
                return -53;
            free(tm2);
            wcp_x25519(sh, cxsk, sxpk);
            wcp_hkdf_sha512(sh, 32u, (const uint8_t *)"Pair-Verify-Encrypt-Salt", 24u,
                            (const uint8_t *)"Pair-Verify-Encrypt-Info", 24u, pvk, 32u);
            memcpy(sigm, cxpk, 32u);
            memcpy(sigm + 32u, cli_id, cli_id_len);
            memcpy(sigm + 32u + cli_id_len, sxpk, 32u);
            wcp_ed25519_sign(csig, sigm, 64u + cli_id_len, cli_sk, cli_pk);
            tp = t_tlv_put(tin, 0x01u, cli_id, cli_id_len);
            tp = t_tlv_put(tp, 0x0au, csig, 64u);
            size_t tinl = (size_t)(tp - tin);
            wcp_chacha20_poly1305_encrypt_nonce8(pvk, (const uint8_t *)"PV-Msg03",
                                                 NULL, 0u, tin, tinl, tenc, tenc + tinl);
            tp = t_tlv_put(tm3, 0x06u, &(uint8_t){3u}, 1u);
            tp = t_tlv_put(tp, 0x05u, tenc, tinl + 16u);
            if (wcp_pair_exchange(pc2, 1, tm3, (size_t)(tp - tm3), &tm4, &tm4l, &td2, &ts2) != 0 || td2 != 1)
                return -53;
            free(tm4);
            if (wcp_pair_commit(pc2, 25) != 0)
                return -53;
        }

        /* Case A: Real iOS type=130 SETUP without streamConnectionID (seed + streamID=1) */
        struct fk_dict iap_seed_desc;
        memset(&iap_seed_desc, 0, sizeof(iap_seed_desc));
        iap_seed_desc.tag = FK_TYPE_DICT;
        iap_seed_desc.items[0].key = "type"; iap_seed_desc.items[0].i64_val = 130; iap_seed_desc.items[0].is_i64 = 1;
        iap_seed_desc.items[1].key = "seed"; iap_seed_desc.items[1].i64_val = -3431997079003895594LL; iap_seed_desc.items[1].is_i64 = 1;
        iap_seed_desc.items[2].key = "streamID"; iap_seed_desc.items[2].i64_val = 1; iap_seed_desc.items[2].is_i64 = 1;
        iap_seed_desc.count = 3u;
        struct fk_array iap_seed_arr;
        memset(&iap_seed_arr, 0, sizeof(iap_seed_arr));
        iap_seed_arr.tag = FK_TYPE_ARRAY;
        iap_seed_arr.elems[0] = &iap_seed_desc;
        iap_seed_arr.count = 1;
        struct fk_dict iap_seed_req;
        memset(&iap_seed_req, 0, sizeof(iap_seed_req));
        iap_seed_req.tag = FK_TYPE_DICT;
        iap_seed_req.items[0].key = "streams";
        iap_seed_req.items[0].ptr_val = &iap_seed_arr;
        iap_seed_req.count = 1u;

        uint32_t add_mask = 0u;
        int fresh_flag = 0;
        if (media_prepare_locked((void *)0x5555u, dummy_sess, &iap_seed_req, pc2, &add_mask, &fresh_flag) != 0 ||
            add_mask != (1u << 4) || fresh_flag != 0 || !g_sessions[0].streams[4].active ||
            g_sessions[0].iap_num_cands != 6u ||
            g_sessions[0].streams[4].has_stream_conn_id != 0 ||
            g_sessions[0].streams[4].has_stream_id != 1 ||
            g_sessions[0].streams[4].stream_id != 1) {
            wcp_pair_conn_free(pc2);
            return -53;
        }
        {
            uint8_t exp_rkey[WCP_KEY_LEN], exp_neg_rkey[WCP_KEY_LEN];
            char seed_num[24], seed_salt[48];
            wcp_u64_to_dec((uint64_t)(-3431997079003895594LL), seed_num, sizeof(seed_num));
            snprintf(seed_salt, sizeof(seed_salt), "DataStream-Salt%s", seed_num);
            if (wcp_pair_derive(pc2, seed_salt, "DataStream-Output-Encryption-Key", exp_rkey) != 0 ||
                memcmp(exp_rkey, g_sessions[0].iap_cands[0].read_key, WCP_KEY_LEN) != 0) {
                wcp_pair_conn_free(pc2);
                return -60;
            }
            if (wcp_pair_derive(pc2, "DataStream-Salt-3431997079003895594",
                                "DataStream-Output-Encryption-Key", exp_neg_rkey) != 0 ||
                memcmp(exp_neg_rkey, g_sessions[0].iap_cands[2].read_key, WCP_KEY_LEN) != 0) {
                wcp_pair_conn_free(pc2);
                return -60;
            }
        }
        void *seed_rsp = NULL;
        int iap_starts_before = g_mock_iap_starts;
        g_mock_iap_fam = 0u;
        g_mock_iap_as_is = -1;
        if (finalize_wcp_iap130_setup(dummy_sess, &seed_rsp) != 0 ||
            g_mock_iap_starts != iap_starts_before + 1 || g_mock_iap_fam != QNX_AF_INET ||
            g_mock_iap_as_is != 1 || g_mock_iap_num_cands != 6u || !seed_rsp) {
            wcp_pair_conn_free(pc2);
            return -61;
        }
        struct fk_array *seed_sarr = (struct fk_array *)cf_dict_get_str_key(seed_rsp, "streams");
        int64_t sr_t = 0, sr_p = 0, sr_stid = 0, sr_sid = 0;
        if (!seed_sarr || seed_sarr->count != 1 ||
            cf_dict_get_i64_str(seed_sarr->elems[0], "type", &sr_t) != 0 || sr_t != 130 ||
            cf_dict_get_i64_str(seed_sarr->elems[0], "dataPort", &sr_p) != 0 || sr_p != WCP_IAP130_PORT_PRIMARY ||
            cf_dict_get_i64_str(seed_sarr->elems[0], "streamID", &sr_stid) != 0 || sr_stid != 1 ||
            cf_dict_get_i64_str(seed_sarr->elems[0], "streamConnectionID", &sr_sid) == 0) {
            wcp_pair_conn_free(pc2);
            return -62;
        }

        /* Case B: seed-only with sendMessageAsIs=0 re-SETUP while streams[4] active replaces cleanly */
        iap_seed_desc.items[2].key = "sendMessageAsIs";
        iap_seed_desc.items[2].i64_val = 0;
        iap_seed_desc.items[2].is_i64 = 1;
        iap_seed_desc.count = 3u;
        add_mask = 0u;
        if (media_prepare_locked((void *)0x5555u, dummy_sess, &iap_seed_req, pc2, &add_mask, &fresh_flag) != 0 ||
            g_sessions[0].streams[4].has_stream_id != 1 || g_sessions[0].streams[4].stream_id != 1) {
            wcp_pair_conn_free(pc2);
            return -63;
        }
        void *seed_only_rsp = NULL;
        g_mock_iap_as_is = -1;
        if (finalize_wcp_iap130_setup(dummy_sess, &seed_only_rsp) != 0 || !seed_only_rsp ||
            g_mock_iap_as_is != 0) {
            wcp_pair_conn_free(pc2);
            return -64;
        }
        seed_sarr = (struct fk_array *)cf_dict_get_str_key(seed_only_rsp, "streams");
        if (!seed_sarr || seed_sarr->count != 1 ||
            cf_dict_get_i64_str(seed_sarr->elems[0], "streamID", &sr_stid) != 0 || sr_stid != 1) {
            wcp_pair_conn_free(pc2);
            return -65;
        }

        /* Case C: legacy streamConnectionID still succeeds and echoes streamConnectionID */
        memset(&g_sessions[0].streams[4], 0, sizeof(g_sessions[0].streams[4]));
        memset(g_sessions[0].iap_cands, 0, sizeof(g_sessions[0].iap_cands));
        g_sessions[0].iap_num_cands = 0u;
        add_mask = 0u;
        if (media_prepare_locked((void *)0x5555u, dummy_sess, &iap_req, pc2, &add_mask, &fresh_flag) != 0 ||
            add_mask != (1u << 4) || fresh_flag != 0 || !g_sessions[0].streams[4].active ||
            g_sessions[0].iap_num_cands != 6u) {
            wcp_pair_conn_free(pc2);
            return -53;
        }
        wcp_pair_conn_free(pc2);

        void *iap_rsp = NULL;
        iap_starts_before = g_mock_iap_starts;
        if (finalize_wcp_iap130_setup(dummy_sess, &iap_rsp) != 0 ||
            g_mock_iap_starts != iap_starts_before + 1 || !iap_rsp)
            return -54;
        struct fk_array *rsp_sarr = (struct fk_array *)cf_dict_get_str_key(iap_rsp, "streams");
        if (!rsp_sarr || rsp_sarr->count != 1)
            return -55;
        int64_t r130_t = 0, r130_p = 0, r130_id = 0;
        if (cf_dict_get_i64_str(rsp_sarr->elems[0], "type", &r130_t) != 0 || r130_t != 130 ||
            cf_dict_get_i64_str(rsp_sarr->elems[0], "dataPort", &r130_p) != 0 || r130_p != WCP_IAP130_PORT_PRIMARY ||
            cf_dict_get_i64_str(rsp_sarr->elems[0], "streamConnectionID", &r130_id) != 0 ||
            (uint64_t)r130_id != 0x5566778899ULL)
            return -56;

        /* Partial teardown for type=130-only stops wcp_iap_channel without calling stock TearDown */
        int td_before = g_mock_td_calls;
        int iap_stops_before = g_mock_iap_stops;
        uint8_t iap_done = 1u;
        if (AirPlayReceiverSessionTearDown(dummy_sess, &iap_req, 0u, &iap_done) != 0)
            return -57;
        if (iap_done != 0u || g_mock_td_calls != td_before ||
            g_mock_iap_stops != iap_stops_before + 1 ||
            g_sessions[0].streams[4].active != 0 || g_sessions[0].streams[2].active != 1)
            return -58;

        /* Full teardown stops wcp_iap_channel & wcp_iap_cmd without touching wcp_manual_disc.flag */
        iap_stops_before = g_mock_iap_stops;
        int cmd_stops_before = g_mock_cmd_stops;
        (void)unlink("/vfs/wcp_manual_disc.flag");
        if (AirPlayReceiverSessionTearDown(dummy_sess, NULL, 0u, NULL) != 0 ||
            g_mock_iap_stops != iap_stops_before + 1 ||
            g_mock_cmd_stops != cmd_stops_before + 1 ||
            vfs_find("/vfs/wcp_manual_disc.flag") != NULL)
            return -59;

        /* Live critical log filtering verification */
        wcp_log("AUDIO_RELAY_STAT pkts=100");
        wcp_log("IAP_NP_UPD mask=0xc0");
        wcp_log("IAP_TEL_LISTS rec=12 fav=0");
        wcp_log("IAP_CALL_STATE mask=0x1f status=1 dir=1 id_len=4 wr=120");
        lf->data[lf->len] = '\0';
        if (!strstr((const char *)lf->data, "EVENTS_REGISTERED") ||
            !strstr((const char *)lf->data, "IAP_CMD_TX_DONE") ||
            !strstr((const char *)lf->data, "IAP_NP_UPD") ||
            !strstr((const char *)lf->data, "IAP_TEL_LISTS rec=12"))
            return -65;
        struct vfile *live_f = vfs_find("/vfs/wcp-live.log");
        if (!live_f || live_f->len >= sizeof(live_f->data))
            return -66;
        live_f->data[live_f->len] = '\0';
        if (!strstr((const char *)live_f->data, "IAP_CALL_STATE") ||
            !strstr((const char *)live_f->data, "SETUP_IAP130_REQ") ||
            !strstr((const char *)live_f->data, "SETUP_IAP130_REPLACE") ||
            !strstr((const char *)live_f->data, "TEARDOWN partial=0 mask=0x0 done=1 rc=0 req=0 reason=-6753") ||
            !strstr((const char *)live_f->data, "TEARDOWN partial=0 mask=0x0 done=1 rc=0 req=0 reason=0") ||
            strstr((const char *)live_f->data, "IAP_CMD_TX_DONE") != NULL ||
            strstr((const char *)live_f->data, "IAP_NP_UPD") != NULL ||
            strstr((const char *)live_f->data, "IAP_TEL_LISTS ") != NULL ||
            strstr((const char *)live_f->data, "AUDIO_RELAY_STAT") != NULL)
            return -67;
    }

    /* 8. Item 09: manual disconnect suppresses wcp_bt_dial.req & discovery */
    {
        g_test_si_managed = "1";
        vfs_put("/vfs/wcp_bt_dial.req", "", 0u);
        wcp_set_manual_disc(1);
        if (!vfs_find("/vfs/wcp_manual_disc.flag") || vfs_find("/vfs/wcp_bt_dial.req") != NULL)
            return -68;

        static const uint8_t k_peer6[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
        vfs_put("/vfs/sta.ready", "", 0u);
        vfs_put("/vfs/auth_peer.bin", k_peer6, sizeof(k_peer6));

        struct wcp_ctrl_client_ops cops;
        memset(&cops, 0, sizeof(cops));
        cops.log_fn = mock_ctrl_log;
        cops.has_active_ctrl_fn = mock_ctrl_has_active;

        struct wcp_ctrl_loop_state st;
        memset(&st, 0, sizeof(st));
        st.start_ms = 0u;
        uint64_t dev_id = 0x02aabb112233ULL;
        g_mock_ctrl_active = 0;
        g_mock_ctrl_disc_calls = 0;
        g_mock_ctrl_pause_logs = 0;
        g_mock_ctrl_dial_logs = 0;

        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag", NULL,
                               &dev_id, 5000u, mock_ctrl_discover) != 1u ||
            wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag", NULL,
                               &dev_id, 25000u, mock_ctrl_discover) != 1u)
            return -69;
        if (vfs_find("/vfs/wcp_bt_dial.req") != NULL ||
            g_mock_ctrl_disc_calls != 0 ||
            g_mock_ctrl_pause_logs != 1 ||
            g_mock_ctrl_dial_logs != 0)
            return -70;

        (void)unlink("/vfs/wcp_manual_disc.flag");
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag", NULL,
                               &dev_id, 26000u, mock_ctrl_discover) != 0u ||
            vfs_find("/vfs/wcp_bt_dial.req") != NULL ||
            g_mock_ctrl_disc_calls != 1 ||
            g_mock_ctrl_dial_logs != 0)
            return -71;

        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag", NULL,
                               &dev_id, 27600u, mock_ctrl_discover) != 2u ||
            vfs_find("/vfs/wcp_bt_dial.req") == NULL ||
            g_mock_ctrl_disc_calls != 2 ||
            g_mock_ctrl_dial_logs != 1)
            return -72;

        /* 8b. wired_carplay.active suppresses discovery & dial without writing manual_disc */
        (void)unlink("/vfs/wcp_bt_dial.req");
        vfs_put("/vfs/wired_carplay.active", "", 0u);
        memset(&st, 0, sizeof(st));
        st.start_ms = 0u;
        g_mock_ctrl_disc_calls = 0;
        g_mock_ctrl_wired_pause_logs = 0;
        g_mock_ctrl_dial_logs = 0;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active",
                               &dev_id, 5000u, mock_ctrl_discover) != 1u ||
            wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active",
                               &dev_id, 25000u, mock_ctrl_discover) != 1u)
            return -74;
        if (vfs_find("/vfs/wcp_bt_dial.req") != NULL ||
            g_mock_ctrl_disc_calls != 0 ||
            g_mock_ctrl_wired_pause_logs != 1 ||
            g_mock_ctrl_dial_logs != 0)
            return -75;
        (void)unlink("/vfs/wired_carplay.active");
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active",
                               &dev_id, 26000u, mock_ctrl_discover) != 0u ||
            vfs_find("/vfs/wcp_bt_dial.req") != NULL ||
            g_mock_ctrl_disc_calls != 1)
            return -77;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active",
                               &dev_id, 27600u, mock_ctrl_discover) != 2u ||
            vfs_find("/vfs/wcp_bt_dial.req") == NULL ||
            g_mock_ctrl_disc_calls != 2 ||
            g_mock_ctrl_dial_logs != 1)
            return -78;

        /* Full teardown while wired_carplay.active exists MUST NOT write wcp_manual_disc.flag */
        (void)unlink("/vfs/wcp_manual_disc.flag");
        vfs_put("/vfs/wired_carplay.active", "", 0u);
        vfs_put("/vfs/wcp_server.ready", "", 0u);
        memset(&g_sessions[0], 0, sizeof(g_sessions[0]));
        g_sessions[0].owner = (void *)0x1111u;
        g_sessions[0].session = (void *)0x2222u;
        if (AirPlayReceiverSessionTearDown((void *)0x2222u, NULL, 0u, NULL) != 0)
            return -79;
        if (vfs_find("/vfs/wcp_server.ready") != NULL ||
            vfs_find("/vfs/wcp_manual_disc.flag") != NULL)
            return -80;
        lf->data[lf->len] = '\0';
        if (strstr((const char *)lf->data, "TEARDOWN partial=0 mask=0x0 done=1 rc=0 req=0 reason=0") == NULL)
            return -81;
        (void)unlink("/vfs/wired_carplay.active");
        g_test_si_managed = NULL;
    }

    /* 9. Item 17: encrypted /command & /feedback noise reduction + 60s rollup */
    {
        pthread_mutex_lock(&g_probe_lock);
        g_http_first_cmd_logged = 0;
        g_http_first_fb_logged = 0;
        g_http_cmd_suppressed = 0u;
        g_http_fb_suppressed = 0u;
        g_http_stats_last_sec = -1;
        pthread_mutex_unlock(&g_probe_lock);

        g_test_clock_sec = 100;
        size_t before = lf->len;
        for (int i = 0; i < 5; ++i)
            wcp_log_http_req("POST", "/command", 64u, 1, 1, 0);
        for (int i = 0; i < 4; ++i)
            wcp_log_http_req("POST", "/feedback", 48u, 1, 0, 1);

        wcp_log_http_req("POST", "/command", 16u, 0, 0, 0);
        wcp_log_http_req("SETUP", "rtsp://local/1", 128u, 1, 0, 0);

        lf->data[lf->len] = '\0';
        const char *seg = (const char *)(lf->data + before);
        int cmd_hits = 0, fb_hits = 0, unenc_hits = 0, setup_hits = 0;
        const char *p = seg;
        while ((p = strstr(p, "HTTP_REQ ")) != NULL) {
            if (strncmp(p, "HTTP_REQ m=POST path=/command body=64 enc=1", 43u) == 0) ++cmd_hits;
            if (strncmp(p, "HTTP_REQ m=POST path=/feedback body=48 enc=1", 44u) == 0) ++fb_hits;
            if (strncmp(p, "HTTP_REQ m=POST path=/command body=16 enc=0", 43u) == 0) ++unenc_hits;
            if (strncmp(p, "HTTP_REQ m=SETUP path=rtsp://local/1 body=128 enc=1", 51u) == 0) ++setup_hits;
            p += 9;
        }
        if (cmd_hits != 1 || fb_hits != 1 || unenc_hits != 1 || setup_hits != 1 ||
            strstr(seg, "HTTP_REQ_STATS") != NULL)
            return -73;

        g_test_clock_sec = 161;
        wcp_log_http_req("POST", "/command", 64u, 1, 1, 0);
        lf->data[lf->len] = '\0';
        if (!strstr((const char *)(lf->data + before), "HTTP_REQ_STATS sec=61 cmd=5 fb=3"))
            return -74;
    }

    /* 10. Item 17: main log rotation cap & pre-existing size detection */
    {
        pthread_mutex_lock(&g_log_lock);
        if (g_log_fp) {
            (void)fclose(g_log_fp);
            g_log_fp = NULL;
        }
        g_log_init_done = 0;
        g_log_bytes = 0u;
        g_log_path[0] = '\0';
        g_log_rotate_bytes = 256u;
        pthread_mutex_unlock(&g_log_lock);
        (void)unlink("/vfs/wcp.log");
        (void)unlink("/vfs/wcp.log.prev");

        g_test_clock_sec = 5;
        for (int i = 0; i < 10; ++i)
            wcp_log("ROT_TEST_A idx=%02d", i);
        struct vfile *cur_f = vfs_find("/vfs/wcp.log");
        struct vfile *prev_f = vfs_find("/vfs/wcp.log.prev");
        if (!cur_f || !prev_f || cur_f->len == 0u || cur_f->len > 256u || prev_f->len > 256u)
            return -75;
        cur_f->data[cur_f->len] = '\0';
        prev_f->data[prev_f->len] = '\0';
        if (!strstr((const char *)prev_f->data, "ROT_TEST_A idx=00") ||
            !strstr((const char *)cur_f->data, "ROT_TEST_A idx=09"))
            return -76;

        for (int i = 0; i < 10; ++i)
            wcp_log("ROT_TEST_B idx=%02d", i);
        cur_f = vfs_find("/vfs/wcp.log");
        prev_f = vfs_find("/vfs/wcp.log.prev");
        if (!cur_f || !prev_f || cur_f->len == 0u || cur_f->len > 256u)
            return -77;
        cur_f->data[cur_f->len] = '\0';
        prev_f->data[prev_f->len] = '\0';
        if (!strstr((const char *)cur_f->data, "ROT_TEST_B idx=09") ||
            !strstr((const char *)prev_f->data, "ROT_TEST_B idx=00"))
            return -78;

        pthread_mutex_lock(&g_log_lock);
        if (g_log_fp) {
            (void)fclose(g_log_fp);
            g_log_fp = NULL;
        }
        g_log_init_done = 0;
        g_log_bytes = 0u;
        g_log_path[0] = '\0';
        pthread_mutex_unlock(&g_log_lock);
        (void)unlink("/vfs/wcp.log.prev");
        char seed[240];
        memset(seed, 'X', sizeof(seed));
        vfs_put("/vfs/wcp.log", seed, sizeof(seed));

        wcp_log("ROT_PREEXIST_TRIGGER");
        cur_f = vfs_find("/vfs/wcp.log");
        prev_f = vfs_find("/vfs/wcp.log.prev");
        if (!cur_f || !prev_f || prev_f->len != 240u || cur_f->len > 256u)
            return -79;
        cur_f->data[cur_f->len] = '\0';
        if (!strstr((const char *)cur_f->data, "ROT_PREEXIST_TRIGGER"))
            return -80;

        pthread_mutex_lock(&g_log_lock);
        if (g_log_fp) {
            (void)fclose(g_log_fp);
            g_log_fp = NULL;
        }
        g_log_init_done = 0;
        g_log_bytes = 0u;
        g_log_path[0] = '\0';
        g_log_rotate_bytes = WCP_MAIN_LOG_ROTATE_BYTES;
        pthread_mutex_unlock(&g_log_lock);
    }

    /* 11. Group B P1-a: AirPlayReceiverSessionTearDown concurrency dedup + g_mdns_registered reset */
    {
        (void)unlink("/vfs/wcp.log");
        g_test_si_managed = "1";
        g_test_clock_sec = 200;
        wcp_log("GROUPB_P1A_BEGIN");
        struct vfile *blf = vfs_find("/vfs/wcp.log");
        if (!blf)
            return -82;

        /* 11a. Same-thread recursive reentry does not deadlock or double-call stock TearDown */
        memset(&g_sessions[0], 0, sizeof(g_sessions[0]));
        g_sessions[0].owner = (void *)0x8811u;
        g_sessions[0].session = (void *)0x8888u;
        vfs_put("/vfs/wcp_server.ready", "", 0u);
        __atomic_store_n(&g_mdns_registered, 1, __ATOMIC_RELEASE);
        if (wcp_is_mdns_ready() != 1)
            return -83;

        int td_before = g_mock_td_calls;
        uint32_t same_before = __atomic_load_n(&g_td_same_total, __ATOMIC_ACQUIRE);
        size_t log_pos = blf->len;
        g_reenter_same_rc = -999;
        g_use_alt_errno = 0;
        g_mock_td_reenter_fn = mock_td_reenter_same;
        int rc_outer = AirPlayReceiverSessionTearDown((void *)0x8888u, NULL, (uintptr_t)(intptr_t)-6753, NULL);
        g_mock_td_reenter_fn = NULL;
        blf->data[blf->len] = '\0';
        if (rc_outer != 0 || g_reenter_same_rc != 0 ||
            g_mock_td_calls != td_before + 1 ||
            __atomic_load_n(&g_td_same_total, __ATOMIC_ACQUIRE) != same_before + 1u ||
            __atomic_load_n(&g_mdns_registered, __ATOMIC_ACQUIRE) != 0 ||
            vfs_find("/vfs/wcp_server.ready") != NULL ||
            wcp_is_mdns_ready() != 0 ||
            strstr((const char *)(blf->data + log_pos), "TEARDOWN_DEDUP kind=same count=1") == NULL)
            return -84;

        /* 11b. Cross-thread concurrent reentry waits for owner & does not call stock TearDown */
        memset(g_teardown_slots, 0, sizeof(g_teardown_slots));
        g_teardown_slots[0].session = (void *)0x9999u;
        g_teardown_slots[0].owner = (void *)&g_errno_val;
        g_teardown_slots[0].in_progress = 1;
        g_teardown_slots[0].gen = 42u;
        td_before = g_mock_td_calls;
        uint32_t cross_before = __atomic_load_n(&g_td_cross_total, __ATOMIC_ACQUIRE);
        log_pos = blf->len;
        g_usleep_test_calls = 0;
        g_usleep_last_arg = 0u;
        g_mock_usleep_fn = mock_usleep_finish_slot0;
        g_use_alt_errno = 1;
        int rc_cross = AirPlayReceiverSessionTearDown((void *)0x9999u, NULL, 0u, (void *)(uintptr_t)0xdeadbeefu);
        g_use_alt_errno = 0;
        g_mock_usleep_fn = NULL;
        blf->data[blf->len] = '\0';
        if (rc_cross != 0 || g_mock_td_calls != td_before ||
            g_usleep_test_calls != 3 || g_usleep_last_arg != 2000u ||
            __atomic_load_n(&g_td_cross_total, __ATOMIC_ACQUIRE) != cross_before + 1u ||
            strstr((const char *)(blf->data + log_pos), "TEARDOWN_DEDUP kind=cross waited_ms=") == NULL ||
            strstr((const char *)(blf->data + log_pos), "timeout=0") == NULL)
            return -85;

        /* 11c. Cross-thread bounded timeout exits cleanly after 2000 ms without calling stock TearDown */
        memset(g_teardown_slots, 0, sizeof(g_teardown_slots));
        g_teardown_slots[0].session = (void *)0x999au;
        g_teardown_slots[0].owner = (void *)&g_errno_val;
        g_teardown_slots[0].in_progress = 1;
        g_teardown_slots[0].gen = 43u;
        td_before = g_mock_td_calls;
        log_pos = blf->len;
        g_usleep_test_calls = 0;
        g_mock_usleep_fn = mock_usleep_advance_timeout;
        g_use_alt_errno = 1;
        int rc_to = AirPlayReceiverSessionTearDown((void *)0x999au, NULL, 0u, (void *)(uintptr_t)0xdeadbeefu);
        g_use_alt_errno = 0;
        g_mock_usleep_fn = NULL;
        memset(g_teardown_slots, 0, sizeof(g_teardown_slots));
        blf->data[blf->len] = '\0';
        if (rc_to != 0 || g_mock_td_calls != td_before ||
            strstr((const char *)(blf->data + log_pos), "TEARDOWN_DEDUP kind=cross waited_ms=") == NULL ||
            strstr((const char *)(blf->data + log_pos), "timeout=1") == NULL)
            return -86;

        /* 11d. Full teardown with m == NULL still resets g_mdns_registered and unlinks wcp_server.ready */
        vfs_put("/vfs/wcp_server.ready", "", 0u);
        __atomic_store_n(&g_mdns_registered, 1, __ATOMIC_RELEASE);
        if (AirPlayReceiverSessionTearDown((void *)0xaa00u, NULL, 0u, NULL) != 0 ||
            __atomic_load_n(&g_mdns_registered, __ATOMIC_ACQUIRE) != 0 ||
            vfs_find("/vfs/wcp_server.ready") != NULL)
            return -87;
    }

    /* 12. Group B P1-b: wcp_is_mdns_ready() + wcp_ctrl_tick_once() readiness gate & -65563 breaker */
    {
        g_test_si_managed = "1";
        /* 12a. wcp_is_mdns_ready() requires BOTH g_mdns_registered and wcp_server.ready */
        (void)unlink("/vfs/wcp_server.ready");
        __atomic_store_n(&g_mdns_registered, 1, __ATOMIC_RELEASE);
        if (wcp_is_mdns_ready() != 0)
            return -88;
        vfs_put("/vfs/wcp_server.ready", "", 0u);
        __atomic_store_n(&g_mdns_registered, 0, __ATOMIC_RELEASE);
        if (wcp_is_mdns_ready() != 0)
            return -89;
        __atomic_store_n(&g_mdns_registered, 1, __ATOMIC_RELEASE);
        if (wcp_is_mdns_ready() != 1)
            return -90;

        /* 12b. is_mdns_ready_fn() == 0 pauses dial & discovery and logs WCP_CTRL_PAUSED_NOT_READY once */
        static const uint8_t k_peer6_b[6] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 };
        vfs_put("/vfs/sta.ready", "", 0u);
        vfs_put("/vfs/auth_peer.bin", k_peer6_b, sizeof(k_peer6_b));
        (void)unlink("/vfs/wcp_bt_dial.req");
        (void)unlink("/vfs/wcp_manual_disc.flag");
        (void)unlink("/vfs/wired_carplay.active");

        struct wcp_ctrl_client_ops cops;
        memset(&cops, 0, sizeof(cops));
        cops.log_fn = mock_ctrl_log;
        cops.is_mdns_ready_fn = mock_ctrl_is_ready;
        cops.has_active_ctrl_fn = mock_ctrl_has_active;

        struct wcp_ctrl_loop_state st;
        memset(&st, 0, sizeof(st));
        st.start_ms = 0u;
        uint64_t dev_id = 0x02aabb112233ULL;
        g_mock_ctrl_active = 0;
        g_mock_ctrl_ready = 0;
        g_mock_ctrl_disc_rc = 0;
        g_mock_ctrl_disc_calls = 0;
        g_mock_ctrl_not_ready_logs = 0;
        g_mock_ctrl_mdns_down_logs = 0;
        g_mock_ctrl_dial_logs = 0;

        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 5000u, mock_ctrl_discover) != 1u ||
            wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 25000u, mock_ctrl_discover) != 1u)
            return -91;
        if (vfs_find("/vfs/wcp_bt_dial.req") != NULL ||
            g_mock_ctrl_disc_calls != 0 ||
            g_mock_ctrl_not_ready_logs != 1 ||
            g_mock_ctrl_dial_logs != 0)
            return -92;

        /* Recovery when is_mdns_ready_fn() returns 1 */
        g_mock_ctrl_ready = 1;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 26000u, mock_ctrl_discover) != 0u ||
            vfs_find("/vfs/wcp_bt_dial.req") != NULL ||
            g_mock_ctrl_disc_calls != 1)
            return -93;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 27600u, mock_ctrl_discover) != 2u ||
            vfs_find("/vfs/wcp_bt_dial.req") == NULL ||
            g_mock_ctrl_disc_calls != 2 ||
            g_mock_ctrl_dial_logs != 1)
            return -94;

        /* 12c. discover_fn() == -1 triggers -65563 circuit breaker & stops dial/browse */
        (void)unlink("/vfs/wcp_bt_dial.req");
        memset(&st, 0, sizeof(st));
        st.start_ms = 0u;
        g_mock_ctrl_disc_rc = -1;
        g_mock_ctrl_disc_calls = 0;
        g_mock_ctrl_mdns_down_logs = 0;
        g_mock_ctrl_dial_logs = 0;

        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 500u, mock_ctrl_discover) != 2u ||
            st.mdns_down != 1 || g_mock_ctrl_disc_calls != 1 || g_mock_ctrl_mdns_down_logs != 1 ||
            vfs_find("/vfs/wcp_bt_dial.req") != NULL)
            return -95;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 5000u, mock_ctrl_discover) != 2u ||
            wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 25000u, mock_ctrl_discover) != 2u ||
            g_mock_ctrl_disc_calls != 1 || g_mock_ctrl_mdns_down_logs != 1 ||
            g_mock_ctrl_dial_logs != 0 || vfs_find("/vfs/wcp_bt_dial.req") != NULL)
            return -96;

        /* Recovery path A: has_active_ctrl_fn() == 1 clears mdns_down */
        g_mock_ctrl_active = 1;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 26000u, mock_ctrl_discover) != 2u ||
            st.mdns_down != 0)
            return -97;
        g_mock_ctrl_active = 0;
        g_mock_ctrl_disc_rc = 0;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 28000u, mock_ctrl_discover) != 2u ||
            vfs_find("/vfs/wcp_bt_dial.req") == NULL ||
            g_mock_ctrl_disc_calls != 2 || g_mock_ctrl_dial_logs != 1)
            return -98;

        /* Recovery path B: is_mdns_ready_fn() 0 -> 1 clears mdns_down */
        (void)unlink("/vfs/wcp_bt_dial.req");
        memset(&st, 0, sizeof(st));
        st.start_ms = 0u;
        g_mock_ctrl_disc_rc = -1;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 500u, mock_ctrl_discover) != 2u ||
            st.mdns_down != 1)
            return -99;
        g_mock_ctrl_ready = 0;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 1000u, mock_ctrl_discover) != 1u ||
            st.mdns_down != 0)
            return -100;
        g_mock_ctrl_ready = 1;
        g_mock_ctrl_disc_rc = 0;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 3000u, mock_ctrl_discover) != 0u ||
            vfs_find("/vfs/wcp_bt_dial.req") != NULL)
            return -101;
        if (wcp_ctrl_tick_once(&cops, &st, "uap0", "/vfs/auth_peer.bin", "/vfs/sta.ready",
                               "/vfs/wcp_bt_dial.req", "/vfs/wcp_manual_disc.flag",
                               "/vfs/wired_carplay.active", &dev_id, 4600u, mock_ctrl_discover) != 2u ||
            vfs_find("/vfs/wcp_bt_dial.req") == NULL)
            return -101;
    }

    /* 13. Group B P2: WCP_CONN_CLOSE extended diagnostic fields (age_ms, modes, fb, td_cross, td_same) */
    {
        g_test_si_managed = "1";
        struct vfile *plf = vfs_find("/vfs/wcp.log");
        if (!plf)
            return -102;
        int (*saved_open)(void *) = g_del.open;
        int (*saved_handle)(void *, void *) = g_del.handle;
        g_del.open = mock_del_open;
        g_del.handle = mock_del_handle;

        /* 13a. Quiet connection close: modes=0 fb=0 td_cross=0 td_same=0 */
        uint8_t conn1[0x200];
        memset(conn1, 0, sizeof(conn1));
        write_u32(conn1, CP210_CONN_SOCK, 31u);
        g_test_clock_sec = 500;
        if (hooked_delegate_open(conn1) != 0)
            return -103;
        g_test_clock_sec = 507;
        size_t p2_pos = plf->len;
        hooked_delegate_finalize(conn1);
        plf->data[plf->len] = '\0';
        if (strstr((const char *)(plf->data + p2_pos),
                   "WCP_CONN_CLOSE fd=31 age_ms=7000 modes=0 fb=0 td_cross=0 td_same=0") == NULL)
            return -104;

        /* 13b. Connection with modesChanged + feedback + 1 cross + 1 same teardown reentry */
        uint8_t conn2[0x200];
        memset(conn2, 0, sizeof(conn2));
        write_u32(conn2, CP210_CONN_SOCK, 32u);
        g_test_clock_sec = 600;
        if (hooked_delegate_open(conn2) != 0)
            return -105;

        struct fk_dict modes_cmd;
        memset(&modes_cmd, 0, sizeof(modes_cmd));
        modes_cmd.tag = FK_TYPE_DICT;
        modes_cmd.items[0].key = "type";
        modes_cmd.items[0].ptr_val = (void *)"modesChanged";
        modes_cmd.count = 1u;

        int saw_modes = 0;
        if (handle_inbound_iap_command_ex((const uint8_t *)&modes_cmd, (uint32_t)sizeof(modes_cmd),
                                          0, &saw_modes) != 0 ||
            saw_modes != 1)
            return -106;

        struct ctrl_slot *s2 = acquire_ctrl_by_conn(conn2);
        if (!s2)
            return -107;
        s2->seen_modes_changed = saw_modes;
        s2->seen_feedback = 1;
        pthread_mutex_unlock(&s2->io_lock);

        /* Trigger 1 same + 1 cross teardown reentry during conn2 */
        g_mock_td_reenter_fn = mock_td_reenter_same;
        g_use_alt_errno = 0;
        (void)AirPlayReceiverSessionTearDown((void *)0xbb01u, NULL, 0u, NULL);
        g_mock_td_reenter_fn = NULL;

        memset(g_teardown_slots, 0, sizeof(g_teardown_slots));
        g_teardown_slots[0].session = (void *)0xbb02u;
        g_teardown_slots[0].owner = (void *)&g_errno_val;
        g_teardown_slots[0].in_progress = 1;
        g_teardown_slots[0].gen = 77u;
        g_usleep_test_calls = 0;
        g_mock_usleep_fn = mock_usleep_finish_slot0;
        g_use_alt_errno = 1;
        (void)AirPlayReceiverSessionTearDown((void *)0xbb02u, NULL, 0u, NULL);
        g_use_alt_errno = 0;
        g_mock_usleep_fn = NULL;

        g_test_clock_sec = 612;
        p2_pos = plf->len;
        hooked_delegate_finalize(conn2);
        plf->data[plf->len] = '\0';
        g_del.open = saved_open;
        g_del.handle = saved_handle;
        if (strstr((const char *)(plf->data + p2_pos),
                   "WCP_CONN_CLOSE fd=32 age_ms=12000 modes=1 fb=1 td_cross=1 td_same=1") == NULL)
            return -108;
    }

    /* 14. Wireless /info audioFormats/audioLatencies convergence, INFO_SERVED feat & modesChanged appStates */
    {
        g_test_si_managed = "1";
        struct vfile *alf = vfs_find("/vfs/wcp.log");
        if (!alf)
            return -109;

        /* 14a. Seeded stock features + 3 stock audioLatencies (custom wildcard 91000/77000) */
        size_t pos14 = alf->len;
        g_mock_info_seed_fn = mock_seed_stock_info_with_lats;
        void *res14 = AirPlayCopyServerInfo(0u, 0u, 0u, 0u);
        g_mock_info_seed_fn = NULL;
        if (res14 != &g_mock_info_dict)
            return -110;

        static const struct {
            int64_t type;
            const char *audio_type;
            uint64_t in_fmts;
            uint64_t out_fmts;
        } exp_fmts[8] = {
            { 100, "compatibility",     WCP_AFMT_PCM_16K_MONO,
                                        WCP_AFMT_PCM_48K_STEREO | WCP_AFMT_PCM_16K_MONO },
            { 101, "compatibility",     0ULL,
                                        WCP_AFMT_PCM_16K_MONO },
            { 100, "default",           WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO,
                                        WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_48K_STEREO | WCP_AFMT_PCM_16K_MONO },
            { 100, "alert",             0ULL,
                                        WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_48K_STEREO | WCP_AFMT_PCM_16K_MONO },
            { 100, "telephony",         WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO,
                                        WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO },
            { 100, "speechRecognition", WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO,
                                        WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO },
            { 101, "default",           0ULL,
                                        WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO },
            { 102, "media",             0ULL,
                                        WCP_AFMT_AAC_LC_48K_ST },
        };

        struct fk_array *afmts = (struct fk_array *)cf_dict_get_str_key(&g_mock_info_dict, "audioFormats");
        if (!afmts || afmts->tag != FK_TYPE_ARRAY || afmts->count != 8)
            return -111;
        for (int i = 0; i < 8; ++i) {
            void *e = afmts->elems[i];
            int64_t et = -1, ein = 0, eout = 0;
            char eat[32];
            if (cf_dict_get_i64_str(e, "type", &et) != 0 || et != exp_fmts[i].type)
                return -112;
            if (cf_dict_get_cstr_str(e, "audioType", eat, sizeof(eat)) != 0 ||
                strcmp(eat, exp_fmts[i].audio_type) != 0)
                return -113;
            int has_in = (cf_dict_get_i64_str(e, "audioInputFormats", &ein) == 0);
            int has_out = (cf_dict_get_i64_str(e, "audioOutputFormats", &eout) == 0);
            if (exp_fmts[i].in_fmts == 0ULL) {
                if (has_in)
                    return -114;
            } else {
                if (!has_in || (uint64_t)ein != exp_fmts[i].in_fmts)
                    return -115;
            }
            if (!has_out || (uint64_t)eout != exp_fmts[i].out_fmts)
                return -116;
            if (((uint64_t)ein & WCP_AFMT_OPUS_48K_MONO) != 0ULL ||
                ((uint64_t)eout & WCP_AFMT_OPUS_48K_MONO) != 0ULL)
                return -117;
            if ((et == 102 && strcmp(eat, "default") == 0) ||
                (et == 100 && strcmp(eat, "media") == 0))
                return -118;
        }

        struct fk_array *lats = (struct fk_array *)cf_dict_get_str_key(&g_mock_info_dict, "audioLatencies");
        if (!lats || lats->tag != FK_TYPE_ARRAY || lats->count != 9)
            return -119;
        /* Stock 3 entries preserved at indices 0..2 */
        {
            int64_t lt = 0, lin = 0, lout = 0;
            char lat_s[32];
            if (cf_dict_get_i64_str(lats->elems[0], "type", &lt) == 0 ||
                cf_dict_get_str_key(lats->elems[0], "audioType") != NULL ||
                cf_dict_get_i64_str(lats->elems[0], "inputLatencyMicros", &lin) != 0 || lin != 91000 ||
                cf_dict_get_i64_str(lats->elems[0], "outputLatencyMicros", &lout) != 0 || lout != 77000)
                return -120;
            if (cf_dict_get_i64_str(lats->elems[1], "type", &lt) != 0 || lt != 100 ||
                cf_dict_get_cstr_str(lats->elems[1], "audioType", lat_s, sizeof(lat_s)) != 0 ||
                strcmp(lat_s, "telephony") != 0 ||
                cf_dict_get_i64_str(lats->elems[1], "inputLatencyMicros", &lin) != 0 || lin != 85000 ||
                cf_dict_get_i64_str(lats->elems[1], "outputLatencyMicros", &lout) != 0 || lout != 80000)
                return -121;
            if (cf_dict_get_i64_str(lats->elems[2], "type", &lt) != 0 || lt != 100 ||
                cf_dict_get_cstr_str(lats->elems[2], "audioType", lat_s, sizeof(lat_s)) != 0 ||
                strcmp(lat_s, "speechRecognition") != 0 ||
                cf_dict_get_i64_str(lats->elems[2], "inputLatencyMicros", &lin) != 0 || lin != 85000 ||
                cf_dict_get_i64_str(lats->elems[2], "outputLatencyMicros", &lout) != 0 || lout != 80000)
                return -122;
        }
        static const struct {
            int64_t type;
            const char *audio_type;
            int has_in;
            int64_t exp_in;
            int64_t exp_out;
        } exp_lats_seeded[6] = {
            { 100, "compatibility", 1, 91000,  77000 },
            { 100, "default",       1, 91000,  77000 },
            { 100, "alert",         0, 0,      77000 },
            { 101, "compatibility", 0, 0,      77000 },
            { 101, "default",       0, 0,      77000 },
            { 102, "media",         0, 0,     600000 },
        };
        for (int i = 0; i < 6; ++i) {
            void *e = lats->elems[3 + i];
            int64_t lt = -1, lin = -1, lout = -1;
            char lat_s[32];
            if (cf_dict_get_i64_str(e, "type", &lt) != 0 || lt != exp_lats_seeded[i].type)
                return -123;
            if (cf_dict_get_cstr_str(e, "audioType", lat_s, sizeof(lat_s)) != 0 ||
                strcmp(lat_s, exp_lats_seeded[i].audio_type) != 0)
                return -124;
            int got_in = (cf_dict_get_i64_str(e, "inputLatencyMicros", &lin) == 0);
            if (exp_lats_seeded[i].has_in) {
                if (!got_in || lin != exp_lats_seeded[i].exp_in)
                    return -125;
            } else {
                if (got_in)
                    return -126;
            }
            if (cf_dict_get_i64_str(e, "outputLatencyMicros", &lout) != 0 ||
                lout != exp_lats_seeded[i].exp_out)
                return -127;
        }
        alf->data[alf->len] = '\0';
        if (strstr((const char *)(alf->data + pos14), "feat=0x144140b80") == NULL)
            return -128;

        /* 14b. Absent old_lats falls back to base_in=95000, base_out=80000, 102/media=600000 */
        int saved_fp = g_syms.fp_verified;
        g_syms.fp_verified = 1;
        pos14 = alf->len;
        g_mock_info_seed_fn = mock_seed_stock_info_with_lats;
        /* Verify fp_verified=1 sets bits 37|38 in INFO_SERVED feat=0x6144140b80 */
        (void)AirPlayCopyServerInfo(0u, 0u, 0u, 0u);
        g_mock_info_seed_fn = NULL;
        g_syms.fp_verified = saved_fp;
        alf->data[alf->len] = '\0';
        if (strstr((const char *)(alf->data + pos14), "feat=0x6144140b80") == NULL)
            return -129;

        if (AirPlayCopyServerInfo(0u, 0u, 0u, 0u) != &g_mock_info_dict)
            return -130;
        lats = (struct fk_array *)cf_dict_get_str_key(&g_mock_info_dict, "audioLatencies");
        if (!lats || lats->tag != FK_TYPE_ARRAY || lats->count != 6)
            return -131;
        static const struct {
            int64_t type;
            const char *audio_type;
            int has_in;
            int64_t exp_in;
            int64_t exp_out;
        } exp_lats_def[6] = {
            { 100, "compatibility", 1, 95000,  80000 },
            { 100, "default",       1, 95000,  80000 },
            { 100, "alert",         0, 0,      80000 },
            { 101, "compatibility", 0, 0,      80000 },
            { 101, "default",       0, 0,      80000 },
            { 102, "media",         0, 0,     600000 },
        };
        for (int i = 0; i < 6; ++i) {
            void *e = lats->elems[i];
            int64_t lt = -1, lin = -1, lout = -1;
            char lat_s[32];
            if (cf_dict_get_i64_str(e, "type", &lt) != 0 || lt != exp_lats_def[i].type ||
                cf_dict_get_cstr_str(e, "audioType", lat_s, sizeof(lat_s)) != 0 ||
                strcmp(lat_s, exp_lats_def[i].audio_type) != 0)
                return -132;
            int got_in = (cf_dict_get_i64_str(e, "inputLatencyMicros", &lin) == 0);
            if (exp_lats_def[i].has_in ? (!got_in || lin != exp_lats_def[i].exp_in) : got_in)
                return -133;
            if (cf_dict_get_i64_str(e, "outputLatencyMicros", &lout) != 0 ||
                lout != exp_lats_def[i].exp_out)
                return -134;
        }

        /* 14c. modesChanged appStates summary logging (present & absent) */
        struct fk_dict mc_r0, mc_r1, mc_a0, mc_params, mc_cmd;
        struct fk_array mc_res_arr, mc_app_arr;
        memset(&mc_r0, 0, sizeof(mc_r0));
        mc_r0.tag = FK_TYPE_DICT;
        mc_r0.items[0].key = "resourceID"; mc_r0.items[0].i64_val = 2; mc_r0.items[0].is_i64 = 1;
        mc_r0.items[1].key = "entity";     mc_r0.items[1].i64_val = 1; mc_r0.items[1].is_i64 = 1;
        mc_r0.count = 2u;
        memset(&mc_r1, 0, sizeof(mc_r1));
        mc_r1.tag = FK_TYPE_DICT;
        mc_r1.items[0].key = "resourceID"; mc_r1.items[0].i64_val = 1; mc_r1.items[0].is_i64 = 1;
        mc_r1.items[1].key = "entity";     mc_r1.items[1].i64_val = 1; mc_r1.items[1].is_i64 = 1;
        mc_r1.count = 2u;
        memset(&mc_res_arr, 0, sizeof(mc_res_arr));
        mc_res_arr.tag = FK_TYPE_ARRAY;
        mc_res_arr.elems[0] = &mc_r0;
        mc_res_arr.elems[1] = &mc_r1;
        mc_res_arr.count = 2;

        memset(&mc_a0, 0, sizeof(mc_a0));
        mc_a0.tag = FK_TYPE_DICT;
        mc_a0.items[0].key = "appStateID"; mc_a0.items[0].i64_val = 1; mc_a0.items[0].is_i64 = 1;
        mc_a0.items[1].key = "entity";     mc_a0.items[1].i64_val = 1; mc_a0.items[1].is_i64 = 1;
        mc_a0.count = 2u;
        memset(&mc_app_arr, 0, sizeof(mc_app_arr));
        mc_app_arr.tag = FK_TYPE_ARRAY;
        mc_app_arr.elems[0] = &mc_a0;
        mc_app_arr.count = 1;

        memset(&mc_params, 0, sizeof(mc_params));
        mc_params.tag = FK_TYPE_DICT;
        mc_params.items[0].key = "resources"; mc_params.items[0].ptr_val = &mc_res_arr;
        mc_params.items[1].key = "appStates"; mc_params.items[1].ptr_val = &mc_app_arr;
        mc_params.count = 2u;

        memset(&mc_cmd, 0, sizeof(mc_cmd));
        mc_cmd.tag = FK_TYPE_DICT;
        mc_cmd.items[0].key = "type";   mc_cmd.items[0].ptr_val = (void *)"modesChanged";
        mc_cmd.items[1].key = "params"; mc_cmd.items[1].ptr_val = &mc_params;
        mc_cmd.count = 2u;

        pos14 = alf->len;
        int saw14 = 0;
        if (handle_inbound_iap_command_ex((const uint8_t *)&mc_cmd, (uint32_t)sizeof(mc_cmd), 0, &saw14) != 0 ||
            saw14 != 1)
            return -135;
        alf->data[alf->len] = '\0';
        if (strstr((const char *)(alf->data + pos14),
                   "HTTP_CMD type=modesChanged nres=2 r0=2/1 r1=1/1 napp=1 a0=1/1") == NULL)
            return -136;

        /* Case B: modesChanged without params/appStates */
        mc_cmd.count = 1u;
        pos14 = alf->len;
        saw14 = 0;
        if (handle_inbound_iap_command_ex((const uint8_t *)&mc_cmd, (uint32_t)sizeof(mc_cmd), 0, &saw14) != 0 ||
            saw14 != 1)
            return -137;
        alf->data[alf->len] = '\0';
        if (strstr((const char *)(alf->data + pos14),
                   "HTTP_CMD type=modesChanged nres=-1 r0=-1/-1 r1=-1/-1 napp=-1 a0=-1/-1") == NULL)
            return -138;
    }
    g_test_si_managed = NULL;

    wcp_pair_conn_free(pc);
    wcp_pair_store_close(store);
    return 0;
}
"""


def run_hook_state_tests(native: Path, zig: str, profile: str = 'p0916'):
    prof = resolve_profile(profile)
    qstub_names = [
        'malloc', 'calloc', 'realloc', 'free',
        'fopen', 'fread', 'fwrite', 'fflush', 'fclose', 'rename', 'unlink', 'mkdir', 'chmod',
        'close', 'read', 'write', 'recv', 'sendto', 'getsockopt', 'setsockopt', 'bind',
        'shutdown', 'socket', 'poll', 'if_nametoindex', 'getenv', 'getpid', 'usleep', 'sleep',
        'clock_gettime', '__get_errno_ptr', 'dlsym',
        'pthread_mutex_lock', 'pthread_mutex_unlock', 'pthread_once', 'pthread_create', 'pthread_detach',
        'snprintf', 'vsnprintf',
    ]
    defs = [f'-D{prof.c_macro}', *(f'-D{name}=qstub_{name}' for name in qstub_names)]
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        td_path = Path(td)
        shims_c = td_path / 'state_shims.c'
        shims_c.write_text(STATE_SHIMS_C, encoding='utf-8')
        test_c = td_path / 'state_test.c'
        test_c.write_text(STATE_TEST_C, encoding='utf-8')

        shims_o = td_path / 'state_shims.o'
        subprocess.run([zig, 'cc', '-O2', '-Wall', '-Wextra', '-Werror', '-c', str(shims_c), '-o', str(shims_o)], check=True)

        objs = [str(shims_o)]
        for idx, src in enumerate([
            native / 'wcp_crypto.c',
            native / 'wcp_pairing.c',
            native / 'wcp_ctrl_client.c',
            test_c,
        ]):
            obj = td_path / f'u{idx}.o'
            subprocess.run([
                zig, 'cc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-attributes',
                '-I', str(native), *defs, '-c', str(src), '-o', str(obj),
            ], check=True)
            objs.append(str(obj))

        exe = td_path / ('hook_state_test.exe' if os.name == 'nt' else 'hook_state_test')
        subprocess.run([zig, 'cc', *objs, '-o', str(exe)], check=True)
        res = subprocess.run([str(exe)])
        assert res.returncode == 0, f'Hook state regression tests [{profile}] failed with rc={res.returncode}'
    print(f'PASS: [{profile}] Hook SocketWriteData UpdateIOVec commit, encrypted writev & partial TearDown tests passed.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--stock-airplay', type=Path, help='optional stock libairplay.so to verify 23/23 fingerprints')
    args = parser.parse_args()
    run_media_tests(profile=args.profile, stock_airplay=args.stock_airplay)
