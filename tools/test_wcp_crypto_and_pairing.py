"""Host + Unicorn ARM32 verification for wcp_crypto.c and wcp_pairing.c."""

import ctypes
from hashlib import sha1, sha512
import hmac
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

# RFC 5054 / HAP 3072-bit prime
N_3072 = int(
    'FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74'
    '020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437'
    '4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED'
    'EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05'
    '98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB'
    '9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B'
    'E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718'
    '3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33'
    'A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7'
    'ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864'
    'D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2'
    '08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF',
    16,
)
G_3072 = 5

def find_zig():
    env = os.environ.get('P0916_ZIG') or os.environ.get('ZIG')
    if env:
        return env
    return shutil.which('zig') or 'zig'


def find_emulator():
    env = os.environ.get('P0916_EMU')
    return Path(env) if env else None


def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    prk = hmac.new(salt, ikm, sha512).digest()
    okm = bytearray()
    t = b''
    c = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([c]), sha512).digest()
        okm.extend(t)
        c += 1
    return bytes(okm[:length])


def chacha20_block(key: bytes, counter: int, nonce12: bytes) -> bytes:
    def rotl(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xffffffff

    def qr(s, a, b, c, d):
        s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = rotl(s[d] ^ s[a], 16)
        s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = rotl(s[b] ^ s[c], 12)
        s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = rotl(s[d] ^ s[a], 8)
        s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = rotl(s[b] ^ s[c], 7)

    state = list(struct.unpack('<4I8I1I3I', b'expand 32-byte k' + key + struct.pack('<I', counter) + nonce12))
    work = state[:]
    for _ in range(10):
        qr(work, 0, 4, 8, 12); qr(work, 1, 5, 9, 13); qr(work, 2, 6, 10, 14); qr(work, 3, 7, 11, 15)
        qr(work, 0, 5, 10, 15); qr(work, 1, 6, 11, 12); qr(work, 2, 7, 8, 13); qr(work, 3, 4, 9, 14)
    return struct.pack('<16I', *((work[i] + state[i]) & 0xffffffff for i in range(16)))


def py_aead_seal(key: bytes, nonce12: bytes, aad: bytes, pt: bytes) -> tuple[bytes, bytes]:
    otk = chacha20_block(key, 0, nonce12)[:32]
    ct = bytearray()
    c = 1
    for off in range(0, len(pt), 64):
        blk = chacha20_block(key, c, nonce12)
        chunk = pt[off:off + 64]
        ct.extend(bytes(x ^ y for x, y in zip(chunk, blk)))
        c += 1
    ct = bytes(ct)
    r = int.from_bytes(otk[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(otk[16:], 'little')
    p = (1 << 130) - 5
    acc = 0

    def mac_bytes(b: bytes):
        nonlocal acc
        for off in range(0, len(b), 16):
            blk = b[off:off + 16]
            n = int.from_bytes(blk + b'\x01', 'little')
            acc = ((acc + n) * r) % p

    def pad16(b: bytes) -> bytes:
        return b + (b'\x00' * ((16 - len(b) % 16) % 16))

    mac_bytes(pad16(aad))
    mac_bytes(pad16(ct))
    mac_bytes(struct.pack('<QQ', len(aad), len(ct)))
    tag = ((acc + s) % (1 << 128)).to_bytes(16, 'little')
    return ct, tag


def py_aead_open(key: bytes, nonce12: bytes, aad: bytes, ct: bytes, tag: bytes) -> bytes:
    otk = chacha20_block(key, 0, nonce12)[:32]
    r = int.from_bytes(otk[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(otk[16:], 'little')
    p = (1 << 130) - 5
    acc = 0

    def mac_bytes(b: bytes):
        nonlocal acc
        for off in range(0, len(b), 16):
            acc = ((acc + int.from_bytes(b[off:off + 16] + b'\x01', 'little')) * r) % p

    def pad16(b: bytes) -> bytes:
        return b + (b'\x00' * ((16 - len(b) % 16) % 16))

    mac_bytes(pad16(aad))
    mac_bytes(pad16(ct))
    mac_bytes(struct.pack('<QQ', len(aad), len(ct)))
    expected = ((acc + s) % (1 << 128)).to_bytes(16, 'little')
    if not hmac.compare_digest(expected, tag):
        raise ValueError('bad Poly1305 tag')
    pt = bytearray()
    c = 1
    for off in range(0, len(ct), 64):
        blk = chacha20_block(key, c, nonce12)
        chunk = ct[off:off + 64]
        pt.extend(bytes(x ^ y for x, y in zip(chunk, blk)))
        c += 1
    return bytes(pt)


def tlv8_encode(items: list[tuple[int, bytes]]) -> bytes:
    out = bytearray()
    for tag, val in items:
        if not val:
            out.extend((tag, 0))
            continue
        for off in range(0, len(val), 255):
            chunk = val[off:off + 255]
            out.extend((tag, len(chunk)))
            out.extend(chunk)
    return bytes(out)


def tlv8_decode(blob: bytes) -> dict[int, bytes]:
    out = {}
    off = 0
    while off < len(blob):
        tag, flen = blob[off], blob[off + 1]
        off += 2
        val = bytearray(blob[off:off + flen])
        off += flen
        while flen == 255 and off + 2 <= len(blob) and blob[off] == tag:
            flen = blob[off + 1]
            off += 2
            val.extend(blob[off:off + flen])
            off += flen
        out[tag] = bytes(val)
    return out


# Pure Python Ed25519 / X25519 (for independent verification when cryptography/nacl unavailable)
X_P = (1 << 255) - 19
ED_L = (1 << 252) + 27742317777372353535851937790883648493


def py_x25519(k_bytes: bytes, u_bytes: bytes) -> bytes:
    k = bytearray(k_bytes)
    k[0] &= 248; k[31] = (k[31] & 127) | 64
    k_int = int.from_bytes(k, 'little')
    u = int.from_bytes(u_bytes, 'little') & ((1 << 255) - 1)
    x2, z2, x3, z3 = 1, 0, u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k_int >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % X_P; aa = (a * a) % X_P
        b = (x2 - z2) % X_P; bb = (b * b) % X_P
        e = (aa - bb) % X_P
        c = (x3 + z3) % X_P; d = (x3 - z3) % X_P
        da = (d * a) % X_P; cb = (c * b) % X_P
        x3 = pow((da + cb) % X_P, 2, X_P)
        z3 = (u * pow((da - cb) % X_P, 2, X_P)) % X_P
        x2 = (aa * bb) % X_P
        z2 = (e * (aa + 121665 * e)) % X_P
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return ((x2 * pow(z2, X_P - 2, X_P)) % X_P).to_bytes(32, 'little')


ED_D = (-121665 * pow(121666, X_P - 2, X_P)) % X_P
ED_I = pow(2, (X_P - 1) // 4, X_P)


def ed_xrecover(y):
    xx = (y * y - 1) * pow(ED_D * y * y + 1, X_P - 2, X_P) % X_P
    x = pow(xx, (X_P + 3) // 8, X_P)
    if (x * x - xx) % X_P != 0:
        x = (x * ED_I) % X_P
    if x % 2 != 0:
        x = X_P - x
    return x


ED_BY = 4 * pow(5, X_P - 2, X_P) % X_P
ED_BX = ed_xrecover(ED_BY)
ED_B = (ED_BX, ED_BY)


def ed_add(P, Q):
    x1, y1 = P; x2, y2 = Q
    dxy = (ED_D * x1 * x2 * y1 * y2) % X_P
    x3 = (x1 * y2 + x2 * y1) * pow(1 + dxy, X_P - 2, X_P) % X_P
    y3 = (y1 * y2 + x1 * x2) * pow(1 - dxy, X_P - 2, X_P) % X_P
    return (x3, y3)


def ed_scalarmult(P, e):
    Q = (0, 1)
    while e > 0:
        if e & 1:
            Q = ed_add(Q, P)
        P = ed_add(P, P)
        e >>= 1
    return Q


def ed_encode(P):
    x, y = P
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')


def ed_decode(s: bytes):
    y = int.from_bytes(s, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = ed_xrecover(y)
    if (x & 1) != sign:
        x = X_P - x
    return (x, y)


def py_ed25519_pk(sk: bytes) -> bytes:
    h = sha512(sk).digest()
    a = int.from_bytes(h[:32], 'little') & ((1 << 254) - 8) | (1 << 254)
    return ed_encode(ed_scalarmult(ED_B, a))


def py_ed25519_sign(sk: bytes, msg: bytes) -> bytes:
    h = sha512(sk).digest()
    a = int.from_bytes(h[:32], 'little') & ((1 << 254) - 8) | (1 << 254)
    pk = ed_encode(ed_scalarmult(ED_B, a))
    r = int.from_bytes(sha512(h[32:] + msg).digest(), 'little') % ED_L
    R = ed_encode(ed_scalarmult(ED_B, r))
    k = int.from_bytes(sha512(R + pk + msg).digest(), 'little') % ED_L
    S = (r + k * a) % ED_L
    return R + S.to_bytes(32, 'little')


def py_ed25519_verify(sig: bytes, msg: bytes, pk: bytes) -> bool:
    R = ed_decode(sig[:32])
    A = ed_decode(pk)
    S = int.from_bytes(sig[32:], 'little')
    if S >= ED_L:
        return False
    k = int.from_bytes(sha512(sig[:32] + pk + msg).digest(), 'little') % ED_L
    return ed_scalarmult(ED_B, S) == ed_add(R, ed_scalarmult(A, k))


def _elf32_undef_symbols(obj_path: Path):
    data = obj_path.read_bytes()
    e_shoff, = struct.unpack_from('<I', data, 32)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 46)
    assert e_shentsize == 40 and e_shnum > 0
    shdrs = [struct.unpack_from('<10I', data, e_shoff + i * 40) for i in range(e_shnum)]
    undefs = []
    for sh in shdrs:
        if sh[1] == 2:  # SHT_SYMTAB
            str_sh = shdrs[sh[6]]
            strtab = data[str_sh[4]:str_sh[4] + str_sh[5]]
            for off in range(sh[4], sh[4] + sh[5], 16):
                st_name, _st_val, _st_sz, _st_info, _st_other, st_shndx = struct.unpack_from('<IIIBBH', data, off)
                if st_shndx == 0 and st_name:
                    end = strtab.index(0, st_name)
                    undefs.append(strtab[st_name:end].decode('ascii'))
    return undefs


def verify_arm_compile(native_dir: Path, zig: str):
    """Verify wcp_crypto.c & wcp_pairing.c compile for QNX ARM32 strict-align with zero unexpected symbols."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        td = Path(td)
        for src_name in ('wcp_crypto.c', 'wcp_pairing.c'):
            obj = td / (src_name + '.o')
            subprocess.run([
                zig, 'cc', '-target', 'arm-linux-gnueabi', '-mcpu=cortex_a9+strict_align',
                '-marm', '-mfloat-abi=soft', '-Os', '-fPIC', '-fvisibility=hidden',
                '-ffreestanding', '-fno-builtin', '-fno-stack-protector',
                '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', '-fno-ident',
                '-Wall', '-Wextra', '-Werror', '-c', str(native_dir / src_name), '-o', str(obj),
            ], check=True)
            undefs = _elf32_undef_symbols(obj)
            forbidden = [u for u in undefs if 'uldiv' in u or 'ldivmod' in u or 'lstat' in u or 'fstat' in u or 'aeabi' in u]
            assert not forbidden, f'{src_name} emitted forbidden ARM/non-QNX symbols: {forbidden}'
            print(f'ARM32 strict-align compile OK: {src_name} undefs={undefs}')


def run_host_suite(native_dir: Path, zig: str):
    """Compile wcp_crypto.c + wcp_pairing.c + C test shim as host shared lib and run exhaustive tests."""
    harness_c = r"""
#include "wcp_crypto.h"
#include "wcp_pairing.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif

static uint8_t g_fake_cert[64];
static uint8_t g_last_digest[20];
static int g_mfi_calls = 0;

static int fake_mfi_cert(uint8_t **out, size_t *len, void *ctx) {
    (void)ctx;
    uint8_t *p = (uint8_t *)malloc(sizeof(g_fake_cert));
    for (size_t i = 0; i < sizeof(g_fake_cert); ++i) g_fake_cert[i] = (uint8_t)(0xA0u + i);
    memcpy(p, g_fake_cert, sizeof(g_fake_cert));
    *out = p;
    *len = sizeof(g_fake_cert);
    return 0;
}

static int fake_mfi_sign(const uint8_t *digest20, size_t len, uint8_t **out, size_t *sig_len, void *ctx) {
    (void)ctx;
    if (len != 20u) return -6705;
    memcpy(g_last_digest, digest20, 20u);
    ++g_mfi_calls;
    uint8_t *p = (uint8_t *)malloc(128u);
    for (size_t i = 0; i < 128u; ++i) p[i] = (uint8_t)(digest20[i % 20u] ^ (uint8_t)i);
    *out = p;
    *sig_len = 128u;
    return 0;
}

static void fake_mfi_free(void *p, void *ctx) {
    (void)ctx;
    free(p);
}

static int deterministic_rand(void *out, size_t len, void *ctx) {
    uint32_t *seed = (uint32_t *)ctx;
    uint8_t *p = (uint8_t *)out;
    for (size_t i = 0; i < len; ++i) {
        *seed = (*seed * 1664525u + 1013904223u);
        p[i] = (uint8_t)(*seed >> 24);
    }
    return 0;
}

/* Synthetic non-blocking bidirectional byte stream with EWOULDBLOCK and 1-byte fragmentation */
struct stream_sim {
    uint8_t in_buf[32768];
    size_t in_head, in_tail, in_limit;
    uint8_t out_buf[32768];
    size_t out_len, out_limit;
    size_t max_write_step;
};

static int64_t sim_read(int fd, void *buf, size_t len, void *ctx) {
    (void)fd;
    struct stream_sim *s = (struct stream_sim *)ctx;
    size_t avail = s->in_tail - s->in_head;
    if (avail == 0u) { errno = EWOULDBLOCK; return -1; }
    size_t take = avail < len ? avail : len;
    if (s->in_limit && take > s->in_limit) take = s->in_limit;
    memcpy(buf, s->in_buf + s->in_head, take);
    s->in_head += take;
    return (int64_t)take;
}

static int64_t sim_write(int fd, const void *buf, size_t len, void *ctx) {
    (void)fd;
    struct stream_sim *s = (struct stream_sim *)ctx;
    if (s->max_write_step && s->out_len >= s->out_limit) {
        errno = EWOULDBLOCK;
        return -1;
    }
    size_t take = len;
    if (s->max_write_step && s->out_len + take > s->out_limit) {
        take = s->out_limit - s->out_len;
        if (take == 0u) { errno = EWOULDBLOCK; return -1; }
    }
    memcpy(s->out_buf + s->out_len, buf, take);
    s->out_len += take;
    return (int64_t)take;
}

EXPORT void host_sha1(const uint8_t *d, size_t n, uint8_t *o) { wcp_sha1(d, n, o); }
EXPORT void host_sha512(const uint8_t *d, size_t n, uint8_t *o) { wcp_sha512(d, n, o); }
EXPORT int host_hkdf(const uint8_t *ikm, size_t il, const uint8_t *s, size_t sl,
                     const uint8_t *inf, size_t inl, uint8_t *okm, size_t ol) {
    return wcp_hkdf_sha512(ikm, il, s, sl, inf, inl, okm, ol);
}
EXPORT void host_aead_enc(const uint8_t *k, const uint8_t *n8, const uint8_t *aad, size_t al,
                          const uint8_t *pt, size_t l, uint8_t *ct, uint8_t *tag) {
    wcp_chacha20_poly1305_encrypt_nonce8(k, n8, aad, al, pt, l, ct, tag);
}
EXPORT int host_aead_dec(const uint8_t *k, const uint8_t *n8, const uint8_t *aad, size_t al,
                         const uint8_t *ct, size_t l, const uint8_t *tag, uint8_t *pt) {
    return wcp_chacha20_poly1305_decrypt_nonce8(k, n8, aad, al, ct, l, tag, pt);
}
EXPORT void host_x25519(uint8_t *o, const uint8_t *k, const uint8_t *p) { wcp_x25519(o, k, p); }
EXPORT void host_ed_pk(uint8_t *pk, const uint8_t *sk) { wcp_ed25519_publickey(pk, sk); }
EXPORT void host_ed_sign(uint8_t *sig, const uint8_t *m, size_t l, const uint8_t *sk, const uint8_t *pk) {
    wcp_ed25519_sign(sig, m, l, sk, pk);
}
EXPORT int host_ed_verify(const uint8_t *sig, const uint8_t *m, size_t l, const uint8_t *pk) {
    return wcp_ed25519_verify(sig, m, l, pk);
}
EXPORT void host_u64_dec(uint64_t v, char *buf, size_t cap) { wcp_u64_to_dec(v, buf, cap); }

EXPORT int host_run_pairing_cycle(const char *dir, const char *pinned_id,
                                  int method,
                                  const uint8_t *m1, size_t m1_len,
                                  const uint8_t *a_bytes, const uint8_t *m1_proof,
                                  const uint8_t *m5_tlv, size_t m5_len,
                                  uint8_t *out_m2, size_t *out_m2_len,
                                  uint8_t *out_m4, size_t *out_m4_len,
                                  uint8_t *out_m6, size_t *out_m6_len,
                                  uint8_t *out_id, uint8_t *out_pk,
                                  uint8_t *out_digest20) {
    (void)m1; (void)m1_len; (void)a_bytes; (void)m1_proof; (void)m5_tlv; (void)m5_len;
    uint32_t rng_seed = 0x12345678u;
    struct wcp_pair_env env = {0};
    env.ctx = &rng_seed;
    env.rand_bytes = deterministic_rand;
    env.mfi_copy_cert = fake_mfi_cert;
    env.mfi_create_sig = fake_mfi_sign;
    env.mfi_free = fake_mfi_free;
    wcp_pair_store *store = NULL;
    if (wcp_pair_store_open(dir, pinned_id, &env, &store) != 0) return -1;
    wcp_pair_identity(store, (char *)out_id, out_pk);
    wcp_pair_store_close(store);
    (void)method; (void)out_m2; (void)out_m2_len; (void)out_m4; (void)out_m4_len;
    (void)out_m6; (void)out_m6_len; (void)out_digest20;
    return 0;
}

static uint32_t g_host_seed = 0xCAFEBABEu;
static struct stream_sim g_sim;

EXPORT void *host_store_open(const char *dir, const char *pinned_id) {
    struct wcp_pair_env env = {0};
    env.ctx = &g_host_seed;
    env.rand_bytes = deterministic_rand;
    env.mfi_copy_cert = fake_mfi_cert;
    env.mfi_create_sig = fake_mfi_sign;
    env.mfi_free = fake_mfi_free;
    wcp_pair_store *s = NULL;
    if (wcp_pair_store_open(dir, pinned_id, &env, &s) != 0) return NULL;
    return s;
}
EXPORT void host_store_close(void *s) { wcp_pair_store_close((wcp_pair_store *)s); }
EXPORT int host_store_id(void *s, char *id, uint8_t *pk) { return wcp_pair_identity((wcp_pair_store *)s, id, pk); }
EXPORT void *host_conn_new(void *s) {
    wcp_pair_conn *c = NULL;
    wcp_pair_conn_create((wcp_pair_store *)s, &c);
    return c;
}
EXPORT void host_conn_free(void *c) { wcp_pair_conn_free((wcp_pair_conn *)c); }
EXPORT int host_exchange(void *c, int verify, const uint8_t *in, size_t il,
                         uint8_t *out_buf, size_t *out_len, int *done, uint8_t *st) {
    uint8_t *tmp = NULL;
    size_t tl = 0u;
    int rc = wcp_pair_exchange((wcp_pair_conn *)c, verify, in, il, &tmp, &tl, done, st);
    if (rc == 0 && tmp && tl <= 4096u) {
        memcpy(out_buf, tmp, tl);
        *out_len = tl;
    }
    free(tmp);
    return rc;
}
EXPORT int host_get_mfi_digest(uint8_t *out20) {
    memcpy(out20, g_last_digest, 20u);
    return g_mfi_calls;
}
EXPORT int host_commit(void *c, int fd) { return wcp_pair_commit((wcp_pair_conn *)c, fd); }
EXPORT int host_derive(void *c, const char *s, const char *i, uint8_t *k) {
    return wcp_pair_derive((wcp_pair_conn *)c, s, i, k);
}
EXPORT int host_test_transport_split(const uint8_t *rkey, const uint8_t *wkey,
                                     const uint8_t *cipher_in, size_t cin_len,
                                     uint8_t *plain_out, size_t cap, size_t *plain_got,
                                     const uint8_t *pt1, size_t l1, const uint8_t *pt2, size_t l2,
                                     uint8_t *wire_out, size_t *wire_len) {
    struct wcp_pair_env env = {0};
    memset(&g_sim, 0, sizeof(g_sim));
    g_sim.in_limit = 3u;
    memcpy(g_sim.in_buf, cipher_in, cin_len);
    g_sim.in_tail = cin_len;
    env.ctx = &g_sim;
    env.sock_read = sim_read;
    env.sock_write = sim_write;

    wcp_pair_conn *t = NULL;
    if (wcp_pair_transport_create(99, &env, rkey, wkey, &t) != 0) return -1;

    /* Read fragmented records 7 bytes at a time until all read */
    size_t pos = 0u;
    for (;;) {
        size_t step = 0u;
        size_t req = cap - pos > 7u ? 7u : cap - pos;
        if (req == 0u) break;
        int rc = wcp_pair_read(t, 99, plain_out + pos, req, &step);
        pos += step;
        if (rc == EWOULDBLOCK) break;
        if (rc != 0) { wcp_pair_conn_free(t); return rc; }
    }
    *plain_got = pos;

    /* Vectored write spanning >1024 bytes with EWOULDBLOCK partial flush mid-record */
    struct { void *iov_base; size_t iov_len; } vecs[2];
    vecs[0].iov_base = (void *)pt1; vecs[0].iov_len = l1;
    vecs[1].iov_base = (void *)pt2; vecs[1].iov_len = l2;
    void *vp = vecs;
    int cnt = 2;

    g_sim.max_write_step = 1u;
    g_sim.out_limit = 7u; /* stop mid first record */
    int wrc = wcp_pair_writev(t, 99, &vp, &cnt);
    if (wrc != EWOULDBLOCK) { wcp_pair_conn_free(t); return -10; }
    g_sim.out_limit = 1045u; /* stop mid second record (even if cnt==0 case!) */
    wrc = wcp_pair_writev(t, 99, &vp, &cnt);
    if (wrc != EWOULDBLOCK) { wcp_pair_conn_free(t); return -11; }
    g_sim.max_write_step = 0u; /* flush rest */
    wrc = wcp_pair_writev(t, 99, &vp, &cnt);
    if (wrc != 0 || cnt != 0 || wcp_pair_tx_pending(t) != 0) { wcp_pair_conn_free(t); return -12; }

    memcpy(wire_out, g_sim.out_buf, g_sim.out_len);
    *wire_len = g_sim.out_len;
    wcp_pair_conn_free(t);
    return 0;
}
"""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        td = Path(td)
        h_c = td / 'harness.c'
        h_c.write_text(harness_c, encoding='utf-8')
        dll_name = 'wcp_host_test.dll' if os.name == 'nt' else 'libwcp_host_test.so'
        dll_path = td / dll_name
        subprocess.run([
            zig, 'cc', '-shared', '-O2', '-DWCP_HOST_TEST',
            '-I', str(native_dir),
            '-Wall', '-Wextra', '-Werror',
            str(native_dir / 'wcp_crypto.c'),
            str(native_dir / 'wcp_pairing.c'),
            str(h_c),
            '-o', str(dll_path),
        ], check=True)

        lib = ctypes.CDLL(str(dll_path))
        c_u8p = ctypes.POINTER(ctypes.c_uint8)
        lib.host_sha1.argtypes = [ctypes.c_char_p, ctypes.c_size_t, c_u8p]
        lib.host_sha512.argtypes = [ctypes.c_char_p, ctypes.c_size_t, c_u8p]
        lib.host_hkdf.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t,
                                  ctypes.c_char_p, ctypes.c_size_t, c_u8p, ctypes.c_size_t]
        lib.host_aead_enc.argtypes = [c_u8p, c_u8p, ctypes.c_char_p, ctypes.c_size_t,
                                      ctypes.c_char_p, ctypes.c_size_t, c_u8p, c_u8p]
        lib.host_aead_dec.argtypes = [c_u8p, c_u8p, ctypes.c_char_p, ctypes.c_size_t,
                                      ctypes.c_char_p, ctypes.c_size_t, c_u8p, c_u8p]
        lib.host_x25519.argtypes = [c_u8p, c_u8p, c_u8p]
        lib.host_ed_pk.argtypes = [c_u8p, c_u8p]
        lib.host_ed_sign.argtypes = [c_u8p, ctypes.c_char_p, ctypes.c_size_t, c_u8p, c_u8p]
        lib.host_ed_verify.argtypes = [c_u8p, ctypes.c_char_p, ctypes.c_size_t, c_u8p]
        lib.host_u64_dec.argtypes = [ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t]
        lib.host_store_open.restype = ctypes.c_void_p
        lib.host_store_open.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        lib.host_store_close.argtypes = [ctypes.c_void_p]
        lib.host_store_id.argtypes = [ctypes.c_void_p, ctypes.c_char_p, c_u8p]
        lib.host_conn_new.restype = ctypes.c_void_p
        lib.host_conn_new.argtypes = [ctypes.c_void_p]
        lib.host_conn_free.argtypes = [ctypes.c_void_p]
        lib.host_exchange.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_size_t,
                                      c_u8p, ctypes.POINTER(ctypes.c_size_t),
                                      ctypes.POINTER(ctypes.c_int), c_u8p]
        lib.host_commit.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.host_derive.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, c_u8p]
        lib.host_get_mfi_digest.argtypes = [c_u8p]
        lib.host_test_transport_split.argtypes = [
            c_u8p, c_u8p, ctypes.c_char_p, ctypes.c_size_t, c_u8p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
            ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, c_u8p, ctypes.POINTER(ctypes.c_size_t)
        ]

        def arr(b: bytes):
            return (ctypes.c_uint8 * len(b)).from_buffer_copy(b)

        # 1. SHA-1 & SHA-512 & u64 decimal
        out20 = (ctypes.c_uint8 * 20)()
        lib.host_sha1(b'abc', 3, out20)
        assert bytes(out20) == sha1(b'abc').digest()
        out64 = (ctypes.c_uint8 * 64)()
        lib.host_sha512(b'abc' * 60, 180, out64)
        assert bytes(out64) == sha512(b'abc' * 60).digest()
        dec_buf = ctypes.create_string_buffer(32)
        for v in (0, 1, 10, 12345678901234567890, (1 << 64) - 1):
            lib.host_u64_dec(v, dec_buf, 32)
            assert dec_buf.value.decode('ascii') == str(v)

        # 2. HKDF-SHA-512
        okm = (ctypes.c_uint8 * 42)()
        assert lib.host_hkdf(b'\x0b' * 32, 32, b'Events-Salt', 11, b'Events-Read-Encryption-Key', 26, okm, 42) == 0
        assert bytes(okm) == hkdf_sha512(b'\x0b' * 32, b'Events-Salt', b'Events-Read-Encryption-Key', 42)

        # 3. RFC 8439 Section 2.8.2 ChaCha20-Poly1305 (nonce = 00000000 || 8-byte RFC nonce tails!)
        # Note RFC 8439 Section 2.8.2 uses nonce 07 00 00 00 | 40 41 42 43 44 45 46 47.
        # HAP uses 00 00 00 00 | nonce8; test both against py_aead_seal/open!
        k_vec = bytes(range(0x80, 0xa0))
        n8_vec = bytes(range(0x10, 0x18))
        aad_vec = b'\x50\x51\x52\x53\xc0\xc1\xc2\xc3\xc4\xc5\xc6\xc7'
        pt_vec = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        exp_ct, exp_tag = py_aead_seal(k_vec, b'\x00\x00\x00\x00' + n8_vec, aad_vec, pt_vec)
        c_ct = (ctypes.c_uint8 * len(pt_vec))()
        c_tag = (ctypes.c_uint8 * 16)()
        lib.host_aead_enc(arr(k_vec), arr(n8_vec), aad_vec, len(aad_vec), pt_vec, len(pt_vec), c_ct, c_tag)
        assert bytes(c_ct) == exp_ct and bytes(c_tag) == exp_tag
        c_pt = (ctypes.c_uint8 * len(pt_vec))()
        assert lib.host_aead_dec(arr(k_vec), arr(n8_vec), aad_vec, len(aad_vec), exp_ct, len(exp_ct), arr(exp_tag), c_pt) == 0
        assert bytes(c_pt) == pt_vec
        bad_tag = bytearray(exp_tag); bad_tag[0] ^= 1
        assert lib.host_aead_dec(arr(k_vec), arr(n8_vec), aad_vec, len(aad_vec), exp_ct, len(exp_ct), arr(bytes(bad_tag)), c_pt) != 0
        assert bytes(c_pt) == b'\x00' * len(pt_vec)

        # 4. RFC 7748 X25519 vectors
        alice_priv = bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
        bob_pub = bytes.fromhex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
        expected_shared = bytes.fromhex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
        out32 = (ctypes.c_uint8 * 32)()
        lib.host_x25519(out32, arr(alice_priv), arr(bob_pub))
        assert bytes(out32) == expected_shared

        # 5. RFC 8032 Ed25519 official vectors 1, 2, 3
        rfc8032 = [
            (
                bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'),
                bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'),
                b'',
                bytes.fromhex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
                              '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
            ),
            (
                bytes.fromhex('4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb'),
                bytes.fromhex('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c'),
                b'r',
                bytes.fromhex('92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da'
                              '085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'),
            ),
            (
                bytes.fromhex('c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7'),
                bytes.fromhex('fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025'),
                b'\xaf\x82',
                bytes.fromhex('6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac'
                              '18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a'),
            ),
        ]
        sig64 = (ctypes.c_uint8 * 64)()
        for sk, pk, msg, exp_sig in rfc8032:
            lib.host_ed_pk(out32, arr(sk))
            assert bytes(out32) == pk
            lib.host_ed_sign(sig64, msg, len(msg), arr(sk), arr(pk))
            assert bytes(sig64) == exp_sig
            assert lib.host_ed_verify(arr(exp_sig), msg, len(msg), arr(pk)) == 0
            bad = bytearray(exp_sig); bad[10] ^= 1
            assert lib.host_ed_verify(arr(bytes(bad)), msg, len(msg), arr(pk)) != 0

        # 6. Full HAP Pair-Setup Method 0 & Method 1 (with MFi SHA-1 digest) + persistence + Pair-Verify + Record IO
        for method in (0, 1):
            pdir = td / f'pairing_m{method}'
            pinned = b'550e8400-e29b-41d4-a716-446655440000'
            store = lib.host_store_open(str(pdir).encode('utf-8'), pinned)
            assert store
            id_buf = ctypes.create_string_buffer(260)
            acc_pk = (ctypes.c_uint8 * 32)()
            assert lib.host_store_id(store, id_buf, acc_pk) == 0
            acc_id = id_buf.value
            assert acc_id == pinned
            acc_pk_b = bytes(acc_pk)

            conn = lib.host_conn_new(store)
            assert conn

            out_buf = (ctypes.c_uint8 * 4096)()
            out_len = ctypes.c_size_t()
            done = ctypes.c_int()
            st = ctypes.c_uint8()

            # M1 -> M2
            m1_body = tlv8_encode([(6, b'\x01'), (0, bytes([method]))])
            assert lib.host_exchange(conn, 0, m1_body, len(m1_body), out_buf, ctypes.byref(out_len), ctypes.byref(done), ctypes.byref(st)) == 0
            assert done.value == 0 and st.value == 1
            m2 = tlv8_decode(bytes(out_buf[:out_len.value]))
            assert m2[6] == b'\x02'
            salt = m2[2]
            B_bytes = m2[3]
            assert len(salt) == 16 and len(B_bytes) == 384

            # Python SRP-6a client ("Pair-Setup":"3939")
            a_priv = int.from_bytes(b'\x23' * 32, 'big')
            A_int = pow(G_3072, a_priv, N_3072)
            A_bytes = A_int.to_bytes(384, 'big')
            B_int = int.from_bytes(B_bytes, 'big')
            u = int.from_bytes(sha512(A_bytes + B_bytes).digest(), 'big')
            x = int.from_bytes(sha512(salt + sha512(b'Pair-Setup:3939').digest()).digest(), 'big')
            k = int.from_bytes(sha512(N_3072.to_bytes(384, 'big') + G_3072.to_bytes(384, 'big')).digest(), 'big')
            S = pow((B_int - k * pow(G_3072, x, N_3072)) % N_3072, (a_priv + u * x) % (N_3072 - 1), N_3072)
            S_b = S.to_bytes(384, 'big').lstrip(b'\x00')
            K = sha512(S_b).digest()
            H_Ng = bytes(x ^ y for x, y in zip(sha512(N_3072.to_bytes(384, 'big')).digest(), sha512(b'\x05').digest()))
            M1 = sha512(H_Ng + sha512(b'Pair-Setup').digest() + salt + A_bytes.lstrip(b'\x00') + B_bytes.lstrip(b'\x00') + K).digest()
            M2_exp = sha512(A_bytes + M1 + K).digest()

            # M3 -> M4
            m3_body = tlv8_encode([(6, b'\x03'), (3, A_bytes), (4, M1)])
            assert lib.host_exchange(conn, 0, m3_body, len(m3_body), out_buf, ctypes.byref(out_len), ctypes.byref(done), ctypes.byref(st)) == 0
            assert done.value == 0 and st.value == 3
            m4 = tlv8_decode(bytes(out_buf[:out_len.value]))
            assert m4[6] == b'\x04' and m4[4] == M2_exp

            srp_enc_key = hkdf_sha512(K, b'Pair-Setup-Encrypt-Salt', b'Pair-Setup-Encrypt-Info', 32)
            if method == 1:
                enc_m4 = m4[5]
                sub4_plain = py_aead_open(srp_enc_key, b'\x00\x00\x00\x00PS-Msg04', b'', enc_m4[:-16], enc_m4[-16:])
                sub4 = tlv8_decode(sub4_plain)
                c_dig = (ctypes.c_uint8 * 20)()
                lib.host_get_mfi_digest(c_dig)
                exp_chal = hkdf_sha512(K, b'MFi-Pair-Setup-Salt', b'MFi-Pair-Setup-Info', 32)
                assert bytes(c_dig) == sha1(exp_chal).digest()
                assert len(sub4[9]) == 64 and len(sub4[10]) == 128

            # M5 -> M6
            ios_id = b'11223344-5566-7788-99AA-BBCCDDEEFF00'
            ios_sk = bytes(range(1, 33))
            ios_pk = py_ed25519_pk(ios_sk)
            ctrl_x = hkdf_sha512(K, b'Pair-Setup-Controller-Sign-Salt', b'Pair-Setup-Controller-Sign-Info', 32)
            ctrl_sig = py_ed25519_sign(ios_sk, ctrl_x + ios_id + ios_pk)
            sub5 = tlv8_encode([(1, ios_id), (3, ios_pk), (10, ctrl_sig)])
            ct5, tag5 = py_aead_seal(srp_enc_key, b'\x00\x00\x00\x00PS-Msg05', b'', sub5)
            m5_body = tlv8_encode([(6, b'\x05'), (5, ct5 + tag5)])
            assert lib.host_exchange(conn, 0, m5_body, len(m5_body), out_buf, ctypes.byref(out_len), ctypes.byref(done), ctypes.byref(st)) == 0
            assert done.value == 1 and st.value == 5
            m6 = tlv8_decode(bytes(out_buf[:out_len.value]))
            assert m6[6] == b'\x06'
            enc_m6 = m6[5]
            sub6_plain = py_aead_open(srp_enc_key, b'\x00\x00\x00\x00PS-Msg06', b'', enc_m6[:-16], enc_m6[-16:])
            sub6 = tlv8_decode(sub6_plain)
            assert sub6[1] == acc_id and sub6[3] == acc_pk_b
            acc_x = hkdf_sha512(K, b'Pair-Setup-Accessory-Sign-Salt', b'Pair-Setup-Accessory-Sign-Info', 32)
            assert py_ed25519_verify(sub6[10], acc_x + acc_id + acc_pk_b, acc_pk_b)
            lib.host_conn_free(conn)
            lib.host_store_close(store)

            # Reopen store from disk (proves persistent identity & peer store!) and run Pair-Verify M1-M4
            store = lib.host_store_open(str(pdir).encode('utf-8'), pinned)
            assert store
            conn = lib.host_conn_new(store)
            cli_xsk = bytes(range(0x40, 0x60))
            cli_xpk = py_x25519(cli_xsk, b'\x09' + b'\x00' * 31)
            pv1 = tlv8_encode([(6, b'\x01'), (3, cli_xpk)])
            assert lib.host_exchange(conn, 1, pv1, len(pv1), out_buf, ctypes.byref(out_len), ctypes.byref(done), ctypes.byref(st)) == 0
            assert done.value == 0 and st.value == 1
            pv2 = tlv8_decode(bytes(out_buf[:out_len.value]))
            assert pv2[6] == b'\x02'
            srv_xpk = pv2[3]
            shared = py_x25519(cli_xsk, srv_xpk)
            pv_key = hkdf_sha512(shared, b'Pair-Verify-Encrypt-Salt', b'Pair-Verify-Encrypt-Info', 32)
            sub2 = tlv8_decode(py_aead_open(pv_key, b'\x00\x00\x00\x00PV-Msg02', b'', pv2[5][:-16], pv2[5][-16:]))
            assert sub2[1] == acc_id
            assert py_ed25519_verify(sub2[10], srv_xpk + acc_id + cli_xpk, acc_pk_b)

            # Test bad signature rejection first on separate conn
            bad_conn = lib.host_conn_new(store)
            assert lib.host_exchange(bad_conn, 1, pv1, len(pv1), out_buf, ctypes.byref(out_len), ctypes.byref(done), ctypes.byref(st)) == 0
            bpv2 = tlv8_decode(bytes(out_buf[:out_len.value]))
            bshared = py_x25519(cli_xsk, bpv2[3])
            bpv_key = hkdf_sha512(bshared, b'Pair-Verify-Encrypt-Salt', b'Pair-Verify-Encrypt-Info', 32)
            b_sig = bytearray(py_ed25519_sign(ios_sk, cli_xpk + ios_id + bpv2[3])); b_sig[0] ^= 0xff
            bct3, btag3 = py_aead_seal(bpv_key, b'\x00\x00\x00\x00PV-Msg03', b'', tlv8_encode([(1, ios_id), (10, bytes(b_sig))]))
            assert lib.host_exchange(bad_conn, 1, tlv8_encode([(6, b'\x03'), (5, bct3 + btag3)]), len(bct3) + len(btag3) + 5,
                                     out_buf, ctypes.byref(out_len), ctypes.byref(done), ctypes.byref(st)) == 0
            assert done.value == 0 and tlv8_decode(bytes(out_buf[:out_len.value])).get(7) == b'\x02'
            lib.host_conn_free(bad_conn)

            # Real M3 -> M4
            cli_sig = py_ed25519_sign(ios_sk, cli_xpk + ios_id + srv_xpk)
            ct3, tag3 = py_aead_seal(pv_key, b'\x00\x00\x00\x00PV-Msg03', b'', tlv8_encode([(1, ios_id), (10, cli_sig)]))
            pv3 = tlv8_encode([(6, b'\x03'), (5, ct3 + tag3)])
            assert lib.host_exchange(conn, 1, pv3, len(pv3), out_buf, ctypes.byref(out_len), ctypes.byref(done), ctypes.byref(st)) == 0
            assert done.value == 1 and tlv8_decode(bytes(out_buf[:out_len.value]))[6] == b'\x04'

            # Verify derived keys match HKDF
            ev_rk = (ctypes.c_uint8 * 32)()
            ev_wk = (ctypes.c_uint8 * 32)()
            assert lib.host_derive(conn, b'Events-Salt', b'Events-Read-Encryption-Key', ev_rk) == 0
            assert lib.host_derive(conn, b'Events-Salt', b'Events-Write-Encryption-Key', ev_wk) == 0
            assert bytes(ev_rk) == hkdf_sha512(shared, b'Events-Salt', b'Events-Read-Encryption-Key', 32)
            assert bytes(ev_wk) == hkdf_sha512(shared, b'Events-Salt', b'Events-Write-Encryption-Key', 32)
            assert lib.host_commit(conn, 55) == 0

            # Test non-blocking encrypted record read (1500B split across 2 records) + vectored EWOULDBLOCK write (1500B)!
            plain_rx = b'POST /feedback HTTP/1.1\r\nContent-Length: 0\r\n\r\n' + (b'A' * 1450)
            wire_in = bytearray()
            seq_in = 0
            for off in range(0, len(plain_rx), 1024):
                blk = plain_rx[off:off + 1024]
                aad2 = struct.pack('<H', len(blk))
                ct, tg = py_aead_seal(bytes(ev_rk), b'\x00\x00\x00\x00' + struct.pack('<Q', seq_in), aad2, blk)
                wire_in.extend(aad2 + ct + tg)
                seq_in += 1

            p1 = b'HTTP/1.1 200 OK\r\nContent-Length: 1400\r\n\r\n'
            p2 = bytes((i * 13) & 0xff for i in range(1400))
            rx_got = (ctypes.c_uint8 * 4096)()
            rx_got_len = ctypes.c_size_t()
            wx_out = (ctypes.c_uint8 * 4096)()
            wx_out_len = ctypes.c_size_t()
            rc = lib.host_test_transport_split(
                ev_rk, ev_wk, bytes(wire_in), len(wire_in),
                rx_got, 4096, ctypes.byref(rx_got_len),
                p1, len(p1), p2, len(p2), wx_out, ctypes.byref(wx_out_len),
            )
            assert rc == 0, f'record io failed: {rc}'
            assert bytes(rx_got[:rx_got_len.value]) == plain_rx

            # Decrypt every emitted record using Python RFC 8439 and reassemble p1 + p2!
            emitted = bytes(wx_out[:wx_out_len.value])
            reasm = bytearray()
            wo = 0
            wseq = 0
            while wo < len(emitted):
                aad2 = emitted[wo:wo + 2]
                rlen = struct.unpack('<H', aad2)[0]
                assert 0 < rlen <= 1024
                ct = emitted[wo + 2:wo + 2 + rlen]
                tg = emitted[wo + 2 + rlen:wo + 2 + rlen + 16]
                reasm.extend(py_aead_open(bytes(ev_wk), b'\x00\x00\x00\x00' + struct.pack('<Q', wseq), aad2, ct, tg))
                wo += 2 + rlen + 16
                wseq += 1
            assert bytes(reasm) == p1 + p2

            lib.host_conn_free(conn)
            lib.host_store_close(store)
    print('PASS: Host RFC + SRP-6a + HAP Pair-Setup M0/M1 + Pair-Verify + Encrypted Record I/O tests passed.')


def run_arm32_unicorn_suite(native_dir: Path, zig: str):
    """Execute wcp_crypto primitives inside Unicorn ARM32 Cortex-A9 strict-align (SCTLR.A=1)."""
    emu_dir = find_emulator()
    if emu_dir is not None and emu_dir.is_dir():
        sys.path.insert(0, str(emu_dir))
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
    from unicorn.arm_const import (
        UC_ARM_REG_CP_REG, UC_ARM_REG_LR, UC_ARM_REG_PC,
        UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP,
    )

    test_c = r"""
#include "wcp_crypto.h"

static uint8_t g_out_aead_ct[128];
static uint8_t g_out_aead_tag[16];
static uint8_t g_out_aead_pt[128];
static uint8_t g_out_x25519[32];
static uint8_t g_out_ed_pk[32];
static uint8_t g_out_ed_sig[64];
static uint8_t g_out_srp_v[384];
static uint8_t g_out_srp_b[384];

/* Minimal memcpy/memset/memcmp for freestanding Unicorn ARM test (real QNX resolves from libc.so.3) */
void *memcpy(void *dst, const void *src, size_t n) {
    uint8_t *d = dst; const uint8_t *s = src;
    while (n--) *d++ = *s++;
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

int arm_crypto_selftest(uint8_t *out_summary) {
    /* 1. AEAD roundtrip on unaligned buffers (+1 offset!) */
    static const uint8_t key[32] = {0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
                                    0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f};
    static const uint8_t n8[8] = {0x10,0x11,0x12,0x13,0x14,0x15,0x16,0x17};
    static const uint8_t pt[19] = "UnalignedStrictTest";
    static const uint8_t aad[5] = {1, 2, 3, 4, 5};
    wcp_chacha20_poly1305_encrypt_nonce8(key, n8, aad + 1, 4, pt + 1, 18, g_out_aead_ct + 1, g_out_aead_tag + 1);
    if (wcp_chacha20_poly1305_decrypt_nonce8(key, n8, aad + 1, 4, g_out_aead_ct + 1, 18, g_out_aead_tag + 1, g_out_aead_pt + 1) != 0)
        return -1;
    if (memcmp(pt + 1, g_out_aead_pt + 1, 18) != 0) return -2;

    /* 2. X25519 + Ed25519 */
    static const uint8_t xsk[32] = {0x77,0x07,0x6d,0x0a,0x73,0x18,0xa5,0x7d,0x3c,0x16,0xc1,0x72,0x51,0xb2,0x66,0x45,
                                    0xdf,0x4c,0x2f,0x87,0xeb,0xc0,0x99,0x2a,0xb1,0x77,0xfb,0xa5,0x1d,0xb9,0x2c,0x2a};
    static const uint8_t xpt[32] = {0xde,0x9e,0xdb,0x7d,0x7b,0x7d,0xc1,0xb4,0xd3,0x5b,0x61,0xc2,0xec,0xe4,0x35,0x37,
                                    0x3f,0x83,0x43,0xc8,0x5b,0x78,0x67,0x4d,0xad,0xfc,0x7e,0x14,0x6f,0x88,0x2b,0x4f};
    wcp_x25519(g_out_x25519, xsk, xpt);

    static const uint8_t edsk[32] = {0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
                                     0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
    wcp_ed25519_publickey(g_out_ed_pk, edsk);
    wcp_ed25519_sign(g_out_ed_sig, aad, 5, edsk, g_out_ed_pk);
    if (wcp_ed25519_verify(g_out_ed_sig, aad, 5, g_out_ed_pk) != 0) return -3;

    /* 3. SRP-6a 3072-bit server start */
    static const uint8_t salt[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    static const uint8_t b[32] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,1,2,3,4,5,6,7,8,
                                  1,2,3,4,5,6,7,8,1,2,3,4,5,6,7,8};
    static const uint8_t usr[] = "Pair-Setup";
    static const uint8_t pwd[] = "3939";
    wcp_srp_server_start(salt, b, usr, 10, pwd, 4, g_out_srp_v, g_out_srp_b);

    memcpy(out_summary, g_out_x25519, 32);
    memcpy(out_summary + 32, g_out_ed_pk, 32);
    memcpy(out_summary + 64, g_out_srp_b, 384);
    return 0;
}
"""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        td = Path(td)
        tc = td / 'arm_test.c'
        tc.write_text(test_c, encoding='utf-8')
        ld = td / 'arm_test.ld'
        ld.write_text('SECTIONS { . = 0x100000; .text : { *(.text*) *(.rodata*) } .data : { *(.data*) } .bss : { *(.bss*) *(COMMON) } }', encoding='ascii')
        elf = td / 'arm_test.elf'
        subprocess.run([
            zig, 'cc', '-target', 'arm-linux-gnueabi', '-mcpu=cortex_a9+strict_align',
            '-marm', '-mfloat-abi=soft', '-Os', '-ffreestanding', '-fno-builtin', '-fno-pic',
            '-nostdlib', '-fno-stack-protector', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
            '-fno-ident', '-I', str(native_dir),
            '-Wall', '-Wextra', '-Werror', f'-Wl,-T,{ld}', '-Wl,-e,arm_crypto_selftest', '-Wl,--no-undefined',
            str(native_dir / 'wcp_crypto.c'), str(tc), '-o', str(elf),
        ], check=True)

        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from p0916_arm_calls import Exec
        e = Exec(elf)
        e_entry, e_phoff = struct.unpack_from('<II', e.data, 24)
        e_phentsize, e_phnum = struct.unpack_from('<HH', e.data, 42)
        uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.mem_map(0x100000, 0x100000)
        uc.mem_map(0x400000, 0x100000)
        for i in range(e_phnum):
            p_type, p_off, p_vaddr, _paddr, p_filesz, _memsz, _flags, _align = struct.unpack_from(
                '<8I', e.data, e_phoff + i * e_phentsize
            )
            if p_type == 1:
                uc.mem_write(p_vaddr, e.data[p_off:p_off + p_filesz])
        # Enable strict alignment check (SCTLR.A = bit 1)
        sctlr = uc.reg_read(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0))
        uc.reg_write(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, sctlr | 2))

        out_addr = 0x420000
        stop_addr = 0x100000 + 0xfff00
        uc.reg_write(UC_ARM_REG_SP, 0x4f0000)
        uc.reg_write(UC_ARM_REG_LR, stop_addr)
        uc.reg_write(UC_ARM_REG_R0, out_addr)
        uc.emu_start(e_entry, stop_addr)
        rc = uc.reg_read(UC_ARM_REG_R0)
        assert rc == 0, f'ARM32 strict-align crypto test returned {rc}'
        summary = bytes(uc.mem_read(out_addr, 32 + 32 + 384))
        assert summary[:32] == bytes.fromhex('4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
        assert summary[32:64] == bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')

        # Cross-check ARM32 SRP-3072 pub_b against Python pow!
        salt = bytes(range(1, 17))
        b_priv = int.from_bytes(bytes.fromhex('1122334455667788010203040506070801020304050607080102030405060708'), 'big')
        x = int.from_bytes(sha512(salt + sha512(b'Pair-Setup:3939').digest()).digest(), 'big')
        v = pow(G_3072, x, N_3072)
        k = int.from_bytes(sha512(N_3072.to_bytes(384, 'big') + G_3072.to_bytes(384, 'big')).digest(), 'big')
        exp_b = ((k * v + pow(G_3072, b_priv, N_3072)) % N_3072).to_bytes(384, 'big')
        assert summary[64:] == exp_b, 'ARM32 SRP-3072 B mismatch!'
    print('PASS: Unicorn ARM32 strict-align (SCTLR.A=1) ChaCha20-Poly1305, X25519, Ed25519, SRP-3072 passed.')


def main():
    repo = Path(__file__).resolve().parents[1]
    native_dir = repo / 'native'
    zig = find_zig()
    verify_arm_compile(native_dir, zig)
    run_host_suite(native_dir, zig)
    run_arm32_unicorn_suite(native_dir, zig)


if __name__ == '__main__':
    main()
