#include "wcp_pairing.h"

#ifdef WCP_HOST_TEST
#ifdef _WIN32
#include <direct.h>
#define wcp_mkdir(p) _mkdir(p)
#define wcp_chmod(p, m) ((void)(m), 0)
#else
#include <sys/stat.h>
#define wcp_mkdir(p) mkdir((p), 0700)
#define wcp_chmod(p, m) chmod((p), (m))
#endif
#else
#define wcp_mkdir(p) mkdir((p), 0700)
#define wcp_chmod(p, m) chmod((p), (m))
#endif

#define STORE_PREFIX 262u
#define IDENTITY_SIZE (STORE_PREFIX + 64u)
#define PEER_SIZE (STORE_PREFIX + 32u)

enum {
    TLV_METHOD = 0x00,
    TLV_IDENTIFIER = 0x01,
    TLV_SALT = 0x02,
    TLV_PUBLIC_KEY = 0x03,
    TLV_PROOF = 0x04,
    TLV_ENCRYPTED_DATA = 0x05,
    TLV_STATE = 0x06,
    TLV_ERROR = 0x07,
    TLV_CERTIFICATE = 0x09,
    TLV_SIGNATURE = 0x0A
};

enum {
    TLV_ERR_UNKNOWN = 0x01,
    TLV_ERR_AUTH = 0x02,
    TLV_ERR_MAX_TRIES = 0x03
};

struct wcp_pair_store {
    char directory[768];
    struct wcp_pair_env env;
    char id[WCP_PAIR_ID_MAX + 1u];
    uint8_t pk[WCP_ED25519_PK_LEN];
    uint8_t sk[WCP_ED25519_SK_LEN];
};

struct wcp_pair_conn {
    wcp_pair_store *store;
    struct wcp_pair_env env;
    /* Pair-Setup state */
    uint8_t setup_stage; /* 0=await M1, 2=await M3, 4=await M5, 6=done */
    uint8_t setup_method;
    uint8_t setup_salt[WCP_SRP_SALT_LEN];
    uint8_t setup_b[32];
    uint8_t setup_v[WCP_SRP_PRIME_LEN];
    uint8_t setup_pub_b[WCP_SRP_PRIME_LEN];
    uint8_t setup_srp_k[WCP_SRP_PROOF_LEN];
    uint8_t setup_enc_key[WCP_KEY_LEN];
    /* Pair-Verify state */
    uint8_t verify_stage; /* 0=await M1, 2=await M3, 4=done */
    uint8_t verify_client_xpk[WCP_X25519_LEN];
    uint8_t verify_server_xpk[WCP_X25519_LEN];
    uint8_t verify_shared[WCP_X25519_LEN];
    uint8_t verify_enc_key[WCP_KEY_LEN];
    int verify_done;
    int failed;
    /* Encrypted HTTP record transport state */
    int encrypted;
    int fd;
    uint8_t read_key[WCP_KEY_LEN];
    uint8_t write_key[WCP_KEY_LEN];
    uint64_t rx_nonce;
    uint64_t tx_nonce;
    uint8_t rx_stage; /* 0=len hdr, 1=cipher+tag */
    uint8_t rx_aad[2];
    size_t rx_hdr_got;
    uint16_t rx_ct_len;
    uint8_t rx_pkt[WCP_RECORD_MAX + WCP_TAG_LEN];
    size_t rx_pkt_got;
    uint8_t rx_plain[WCP_RECORD_MAX];
    size_t rx_plain_pos;
    size_t rx_plain_len;
    uint8_t tx_buf[2u + WCP_RECORD_MAX + WCP_TAG_LEN];
    size_t tx_sent;
    size_t tx_len;
};

static int default_rand_bytes(void *out, size_t len, void *ctx)
{
    (void)ctx;
    if (!out || !len)
        return WCP_kParamErr;
#ifndef WCP_HOST_TEST
    typedef int (*rand_fn)(void *, size_t);
    rand_fn rf = (rand_fn)dlsym(QNX_RTLD_DEFAULT, "RandomBytes");
    if (rf && rf(out, len) == 0)
        return 0;
#endif
    void *f = fopen("/dev/urandom", "rb");
    if (!f)
        return WCP_kUnknownErr;
    size_t got = fread(out, 1u, len, f);
    fclose(f);
    return got == len ? 0 : WCP_kUnknownErr;
}

static int64_t default_sock_read(int fd, void *buf, size_t len, void *ctx)
{
    (void)ctx;
#ifdef WCP_HOST_TEST
    (void)fd; (void)buf; (void)len;
    errno = ENOSYS;
    return -1;
#else
    return (int64_t)recv(fd, buf, len, 0);
#endif
}

static int64_t default_sock_write(int fd, const void *buf, size_t len, void *ctx)
{
    (void)ctx;
#ifdef WCP_HOST_TEST
    (void)fd; (void)buf; (void)len;
    errno = ENOSYS;
    return -1;
#else
    return (int64_t)write(fd, buf, len);
#endif
}

static int env_rand(const struct wcp_pair_env *env, void *out, size_t len)
{
    if (env && env->rand_bytes)
        return env->rand_bytes(out, len, env->ctx);
    return default_rand_bytes(out, len, NULL);
}

static int valid_pairing_id(const char *id, size_t len)
{
    if (!id || len == 0u || len > WCP_PAIR_ID_MAX)
        return 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = (uint8_t)id[i];
        if (c <= 0x20u || c >= 0x7fu)
            return 0;
    }
    return 1;
}

static int read_file_exact(const char *path, uint8_t *buf, size_t size)
{
    void *f = fopen(path, "rb");
    if (!f)
        return QNX_ENOENT;
    size_t got = fread(buf, 1u, size, f);
    uint8_t extra = 0u;
    size_t more = fread(&extra, 1u, 1u, f);
    fclose(f);
    return (got == size && more == 0u) ? 0 : QNX_EINVAL;
}

static int write_file_atomic(const char *dir, const char *path, const uint8_t *buf, size_t size)
{
    char tmp[1088];
    int n = snprintf(tmp, sizeof(tmp), "%s/.tmp.%d", dir,
#ifdef WCP_HOST_TEST
                     1
#else
                     getpid()
#endif
    );
    if (n <= 0 || (size_t)n >= sizeof(tmp))
        return QNX_EINVAL;
    void *f = fopen(tmp, "wb");
    if (!f)
        return QNX_EIO;
    size_t put = fwrite(buf, 1u, size, f);
    int fl = fflush(f);
    int cl = fclose(f);
    if (put != size || fl != 0 || cl != 0) {
        unlink(tmp);
        return QNX_EIO;
    }
    (void)wcp_chmod(tmp, 0600u);
    (void)unlink(path);
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return QNX_EIO;
    }
    return 0;
}

static void pack_record(uint8_t *rec, size_t size, const char magic[8], const void *id, size_t n)
{
    memset(rec, 0, size);
    memcpy(rec, magic, 8u);
    rec[8] = (uint8_t)(n & 0xffu);
    rec[9] = (uint8_t)((n >> 8) & 0xffu);
    memcpy(rec + 10u, id, n);
}

static int unpack_record(const uint8_t *rec, const char magic[8], const void *expected_id, size_t expected_len)
{
    size_t n = (size_t)rec[8] | ((size_t)rec[9] << 8);
    if (memcmp(rec, magic, 8u) != 0 || n == 0u || n > WCP_PAIR_ID_MAX)
        return QNX_EINVAL;
    if (expected_id && (n != expected_len || memcmp(rec + 10u, expected_id, n) != 0))
        return QNX_EINVAL;
    return 0;
}

static int peer_filename(const void *id, size_t n, const char *dir, char *out, size_t cap)
{
    static const char hex[] = "0123456789abcdef";
    uint8_t digest[WCP_SHA512_LEN];
    char name[48];
    if (!id || !n || n > WCP_PAIR_ID_MAX)
        return WCP_kSizeErr;
    wcp_sha512((const uint8_t *)id, n, digest);
    memcpy(name, "peer-", 5u);
    for (size_t i = 0; i < 20u; ++i) {
        name[5u + i * 2u] = hex[digest[i] >> 4];
        name[6u + i * 2u] = hex[digest[i] & 0xfu];
    }
    name[45] = '\0';
    int used = snprintf(out, cap, "%s/%s", dir, name);
    return (used > 0 && (size_t)used < cap) ? 0 : WCP_kSizeErr;
}

static int store_find_peer(wcp_pair_store *s, const uint8_t *id, size_t id_len, uint8_t pk_out[32])
{
    char path[1024];
    uint8_t rec[PEER_SIZE];
    int err = peer_filename(id, id_len, s->directory, path, sizeof(path));
    if (err)
        return err;
    err = read_file_exact(path, rec, sizeof(rec));
    if (err)
        return WCP_kNotFoundErr;
    if (unpack_record(rec, "CPPEERS1", id, id_len) != 0) {
        wcp_zero_mem(rec, sizeof(rec));
        return WCP_kNotFoundErr;
    }
    memcpy(pk_out, rec + STORE_PREFIX, 32u);
    wcp_zero_mem(rec, sizeof(rec));
    return 0;
}

static int store_save_peer(wcp_pair_store *s, const uint8_t *id, size_t id_len, const uint8_t pk[32])
{
    char path[1024];
    uint8_t rec[PEER_SIZE];
    int err = peer_filename(id, id_len, s->directory, path, sizeof(path));
    if (err)
        return err;
    pack_record(rec, sizeof(rec), "CPPEERS1", id, id_len);
    memcpy(rec + STORE_PREFIX, pk, 32u);
    err = write_file_atomic(s->directory, path, rec, sizeof(rec));
    wcp_zero_mem(rec, sizeof(rec));
    return err == 0 ? 0 : WCP_kUnknownErr;
}

static void format_uuid(const uint8_t rnd[16], char out[37])
{
    static const char hex[] = "0123456789ABCDEF";
    uint8_t u[16];
    memcpy(u, rnd, 16u);
    u[6] = (uint8_t)((u[6] & 0x0fu) | 0x40u);
    u[8] = (uint8_t)((u[8] & 0x3fu) | 0x80u);
    size_t pos = 0u;
    for (size_t i = 0; i < 16u; ++i) {
        if (i == 4u || i == 6u || i == 8u || i == 10u)
            out[pos++] = '-';
        out[pos++] = hex[u[i] >> 4];
        out[pos++] = hex[u[i] & 0xfu];
    }
    out[pos] = '\0';
}

int wcp_pair_store_open(const char *directory, const char *pinned_id,
                        const struct wcp_pair_env *env, wcp_pair_store **out)
{
    char id_path[1024];
    uint8_t rec[IDENTITY_SIZE];
    if (!directory || !out || strlen(directory) >= 768u)
        return WCP_kParamErr;
    if (pinned_id && pinned_id[0] != '\0' && !valid_pairing_id(pinned_id, strlen(pinned_id)))
        return WCP_kParamErr;

    *out = NULL;
    wcp_pair_store *s = (wcp_pair_store *)calloc(1u, sizeof(*s));
    if (!s)
        return WCP_kNoMemoryErr;
    strcpy(s->directory, directory);
    if (env)
        s->env = *env;

    (void)wcp_mkdir(directory);
    if (snprintf(id_path, sizeof(id_path), "%s/identity.v1", s->directory) <= 0) {
        wcp_pair_store_close(s);
        return WCP_kParamErr;
    }

    int err = read_file_exact(id_path, rec, sizeof(rec));
    if (err == QNX_ENOENT) {
        if (pinned_id && pinned_id[0] != '\0') {
            strcpy(s->id, pinned_id);
        } else {
            uint8_t rnd[16];
            if (env_rand(&s->env, rnd, sizeof(rnd)) != 0) {
                wcp_pair_store_close(s);
                return WCP_kUnknownErr;
            }
            format_uuid(rnd, s->id);
        }
        if (env_rand(&s->env, s->sk, sizeof(s->sk)) != 0) {
            wcp_pair_store_close(s);
            return WCP_kUnknownErr;
        }
        wcp_ed25519_publickey(s->pk, s->sk);
        pack_record(rec, sizeof(rec), "CPIDENT1", s->id, strlen(s->id));
        memcpy(rec + STORE_PREFIX, s->pk, 32u);
        memcpy(rec + STORE_PREFIX + 32u, s->sk, 32u);
        if (write_file_atomic(s->directory, id_path, rec, sizeof(rec)) != 0) {
            wcp_zero_mem(rec, sizeof(rec));
            wcp_pair_store_close(s);
            return WCP_kUnknownErr;
        }
    } else if (err == 0) {
        if (unpack_record(rec, "CPIDENT1", NULL, 0u) != 0) {
            wcp_zero_mem(rec, sizeof(rec));
            wcp_pair_store_close(s);
            return WCP_kMalformedErr;
        }
        size_t n = (size_t)rec[8] | ((size_t)rec[9] << 8);
        memcpy(s->id, rec + 10u, n);
        s->id[n] = '\0';
        if (!valid_pairing_id(s->id, n) ||
            (pinned_id && pinned_id[0] != '\0' && strcmp(s->id, pinned_id) != 0)) {
            wcp_zero_mem(rec, sizeof(rec));
            wcp_pair_store_close(s);
            return WCP_kStateErr;
        }
        memcpy(s->pk, rec + STORE_PREFIX, 32u);
        memcpy(s->sk, rec + STORE_PREFIX + 32u, 32u);
    } else {
        wcp_zero_mem(rec, sizeof(rec));
        wcp_pair_store_close(s);
        return WCP_kMalformedErr;
    }

    wcp_zero_mem(rec, sizeof(rec));
    *out = s;
    return 0;
}

void wcp_pair_store_close(wcp_pair_store *store)
{
    if (!store)
        return;
    wcp_zero_mem(store, sizeof(*store));
    free(store);
}

int wcp_pair_identity(const wcp_pair_store *store,
                      char id_out[WCP_PAIR_ID_MAX + 1u],
                      uint8_t pk_out[WCP_ED25519_PK_LEN])
{
    if (!store)
        return WCP_kBadReferenceErr;
    if (id_out)
        strcpy(id_out, store->id);
    if (pk_out)
        memcpy(pk_out, store->pk, WCP_ED25519_PK_LEN);
    return 0;
}

/* ---------------- Coalesced TLV8 Codec ---------------- */

size_t wcp_tlv_encoded_len(size_t value_len)
{
    if (value_len == 0u)
        return 2u;
    size_t chunks = (value_len + 254u) / 255u;
    return value_len + chunks * 2u;
}

uint8_t *wcp_tlv_append(uint8_t *dst, uint8_t tag, const void *val, size_t len)
{
    const uint8_t *src = (const uint8_t *)val;
    if (len == 0u) {
        *dst++ = tag;
        *dst++ = 0u;
        return dst;
    }
    while (len > 0u) {
        size_t chunk = len > 255u ? 255u : len;
        *dst++ = tag;
        *dst++ = (uint8_t)chunk;
        if (src)
            memcpy(dst, src, chunk);
        dst += chunk;
        if (src)
            src += chunk;
        len -= chunk;
    }
    return dst;
}

int wcp_tlv_find(const uint8_t *buf, size_t len, uint8_t target_tag,
                 uint8_t *out, size_t max_out, size_t *out_len)
{
    size_t pos = 0u;
    size_t collected = 0u;
    int found = 0;
    while (pos < len) {
        if (pos + 2u > len)
            return WCP_kMalformedErr;
        uint8_t tag = buf[pos];
        uint8_t flen = buf[pos + 1u];
        pos += 2u;
        if ((size_t)flen > len - pos)
            return WCP_kMalformedErr;
        if (tag == target_tag) {
            if (!found) {
                found = 1;
                if (out_len)
                    *out_len = 0u;
            }
            if (collected + flen > max_out)
                return WCP_kSizeErr;
            if (out && flen)
                memcpy(out + collected, buf + pos, flen);
            collected += flen;
            /* Collect contiguous continuation fragments whenever previous fragment was 255 */
            pos += flen;
            while (flen == 255u && pos + 2u <= len && buf[pos] == target_tag) {
                flen = buf[pos + 1u];
                pos += 2u;
                if ((size_t)flen > len - pos || collected + flen > max_out)
                    return WCP_kSizeErr;
                if (out && flen)
                    memcpy(out + collected, buf + pos, flen);
                collected += flen;
                pos += flen;
            }
            if (out_len)
                *out_len = collected;
            return 0;
        }
        pos += flen;
    }
    return WCP_kNotFoundErr;
}

static int make_tlv_error(uint8_t state, uint8_t err_code, uint8_t **out, size_t *out_len)
{
    uint8_t *buf = (uint8_t *)malloc(6u);
    if (!buf)
        return WCP_kNoMemoryErr;
    buf[0] = TLV_STATE; buf[1] = 1u; buf[2] = state;
    buf[3] = TLV_ERROR; buf[4] = 1u; buf[5] = err_code;
    *out = buf;
    *out_len = 6u;
    return 0;
}

/* ---------------- Pair-Setup & Pair-Verify State Machines ---------------- */

int wcp_pair_conn_create(wcp_pair_store *store, wcp_pair_conn **out)
{
    if (!store || !out)
        return WCP_kParamErr;
    *out = NULL;
    wcp_pair_conn *c = (wcp_pair_conn *)calloc(1u, sizeof(*c));
    if (!c)
        return WCP_kNoMemoryErr;
    c->store = store;
    c->env = store->env;
    c->fd = -1;
    *out = c;
    return 0;
}

void wcp_pair_conn_free(wcp_pair_conn *conn)
{
    if (!conn)
        return;
    wcp_zero_mem(conn, sizeof(*conn));
    free(conn);
}

static int handle_pair_setup(wcp_pair_conn *c, const uint8_t *in, size_t in_len,
                             uint8_t **output, size_t *output_len, int *done, uint8_t *state_out)
{
    uint8_t state = 0u;
    size_t st_len = 0u;
    if (wcp_tlv_find(in, in_len, TLV_STATE, &state, 1u, &st_len) != 0 || st_len != 1u)
        return WCP_kMalformedErr;
    if (state_out)
        *state_out = state;

    if (state == 1u && c->setup_stage == 0u) {
        static const uint8_t srp_user[] = "Pair-Setup";
        static const uint8_t srp_pass[] = "3939";
        uint8_t method = 0u;
        size_t mlen = 0u;
        int mrc = wcp_tlv_find(in, in_len, TLV_METHOD, &method, 1u, &mlen);
        if (mrc == 0 && (mlen != 1u || (method != 0u && method != 1u)))
            return make_tlv_error(2u, TLV_ERR_UNKNOWN, output, output_len);
        if (mrc != 0 && mrc != WCP_kNotFoundErr)
            return WCP_kMalformedErr;
        if (method == 1u && (!c->env.mfi_copy_cert || !c->env.mfi_create_sig))
            return make_tlv_error(2u, TLV_ERR_UNKNOWN, output, output_len);

        if (env_rand(&c->env, c->setup_salt, sizeof(c->setup_salt)) != 0 ||
            env_rand(&c->env, c->setup_b, sizeof(c->setup_b)) != 0)
            return WCP_kUnknownErr;
        c->setup_method = method;
        wcp_srp_server_start(c->setup_salt, c->setup_b,
                             srp_user, sizeof(srp_user) - 1u,
                             srp_pass, sizeof(srp_pass) - 1u,
                             c->setup_v, c->setup_pub_b);
        c->setup_stage = 2u;

        size_t need = 3u + wcp_tlv_encoded_len(WCP_SRP_PRIME_LEN) + wcp_tlv_encoded_len(WCP_SRP_SALT_LEN);
        uint8_t *buf = (uint8_t *)malloc(need);
        if (!buf)
            return WCP_kNoMemoryErr;
        uint8_t *p = wcp_tlv_append(buf, TLV_STATE, &(uint8_t){2u}, 1u);
        p = wcp_tlv_append(p, TLV_PUBLIC_KEY, c->setup_pub_b, WCP_SRP_PRIME_LEN);
        p = wcp_tlv_append(p, TLV_SALT, c->setup_salt, WCP_SRP_SALT_LEN);
        *output = buf;
        *output_len = (size_t)(p - buf);
        return 0;
    }

    if (state == 3u && c->setup_stage == 2u) {
        static const uint8_t srp_user[] = "Pair-Setup";
        uint8_t raw_a[WCP_SRP_PRIME_LEN], pub_a[WCP_SRP_PRIME_LEN], proof[WCP_SRP_PROOF_LEN];
        size_t a_len = 0u, p_len = 0u;
        if (wcp_tlv_find(in, in_len, TLV_PUBLIC_KEY, raw_a, sizeof(raw_a), &a_len) != 0 ||
            a_len == 0u || a_len > WCP_SRP_PRIME_LEN ||
            wcp_tlv_find(in, in_len, TLV_PROOF, proof, sizeof(proof), &p_len) != 0 ||
            p_len != WCP_SRP_PROOF_LEN) {
            c->failed = 1;
            return make_tlv_error(4u, TLV_ERR_AUTH, output, output_len);
        }
        memset(pub_a, 0, sizeof(pub_a));
        memcpy(pub_a + (WCP_SRP_PRIME_LEN - a_len), raw_a, a_len);

        uint8_t m2[WCP_SRP_PROOF_LEN];
        int rc = wcp_srp_server_finish(c->setup_salt, srp_user, sizeof(srp_user) - 1u,
                                       c->setup_b, c->setup_v, pub_a, c->setup_pub_b,
                                       proof, c->setup_srp_k, m2);
        wcp_zero_mem(c->setup_b, sizeof(c->setup_b));
        wcp_zero_mem(c->setup_v, sizeof(c->setup_v));
        if (rc != 0) {
            c->failed = 1;
            return make_tlv_error(4u, TLV_ERR_AUTH, output, output_len);
        }

        static const char enc_salt[] = "Pair-Setup-Encrypt-Salt";
        static const char enc_info[] = "Pair-Setup-Encrypt-Info";
        wcp_hkdf_sha512(c->setup_srp_k, WCP_SRP_PROOF_LEN,
                        (const uint8_t *)enc_salt, sizeof(enc_salt) - 1u,
                        (const uint8_t *)enc_info, sizeof(enc_info) - 1u,
                        c->setup_enc_key, WCP_KEY_LEN);
        c->setup_stage = 4u;

        if (c->setup_method == 1u) {
            static const char mfi_salt[] = "MFi-Pair-Setup-Salt";
            static const char mfi_info[] = "MFi-Pair-Setup-Info";
            uint8_t challenge32[32], digest20[WCP_SHA1_LEN];
            wcp_hkdf_sha512(c->setup_srp_k, WCP_SRP_PROOF_LEN,
                            (const uint8_t *)mfi_salt, sizeof(mfi_salt) - 1u,
                            (const uint8_t *)mfi_info, sizeof(mfi_info) - 1u,
                            challenge32, sizeof(challenge32));
            wcp_sha1(challenge32, sizeof(challenge32), digest20);
            wcp_zero_mem(challenge32, sizeof(challenge32));

            uint8_t *sig = NULL, *cert = NULL;
            size_t sig_len = 0u, cert_len = 0u;
            int mfi_err = c->env.mfi_create_sig(digest20, WCP_SHA1_LEN, &sig, &sig_len, c->env.ctx);
            wcp_zero_mem(digest20, sizeof(digest20));
            if (mfi_err == 0 && sig && sig_len > 0u)
                mfi_err = c->env.mfi_copy_cert(&cert, &cert_len, c->env.ctx);
            if (mfi_err != 0 || !sig || !sig_len || !cert || !cert_len) {
                if (c->env.mfi_free) { c->env.mfi_free(sig, c->env.ctx); c->env.mfi_free(cert, c->env.ctx); }
                else { free(sig); free(cert); }
                c->failed = 1;
                return make_tlv_error(4u, TLV_ERR_UNKNOWN, output, output_len);
            }

            size_t plain_len = wcp_tlv_encoded_len(sig_len) + wcp_tlv_encoded_len(cert_len);
            uint8_t *sub = (uint8_t *)malloc(plain_len + WCP_TAG_LEN);
            if (!sub) {
                if (c->env.mfi_free) { c->env.mfi_free(sig, c->env.ctx); c->env.mfi_free(cert, c->env.ctx); }
                else { free(sig); free(cert); }
                return WCP_kNoMemoryErr;
            }
            uint8_t *sp = wcp_tlv_append(sub, TLV_SIGNATURE, sig, sig_len);
            sp = wcp_tlv_append(sp, TLV_CERTIFICATE, cert, cert_len);
            (void)sp;
            if (c->env.mfi_free) { c->env.mfi_free(sig, c->env.ctx); c->env.mfi_free(cert, c->env.ctx); }
            else { free(sig); free(cert); }

            wcp_chacha20_poly1305_encrypt_nonce8(c->setup_enc_key, (const uint8_t *)"PS-Msg04",
                                                 NULL, 0u, sub, plain_len, sub, sub + plain_len);
            size_t enc_len = plain_len + WCP_TAG_LEN;
            size_t need = 3u + wcp_tlv_encoded_len(WCP_SRP_PROOF_LEN) + wcp_tlv_encoded_len(enc_len);
            uint8_t *buf = (uint8_t *)malloc(need);
            if (!buf) {
                wcp_zero_mem(sub, plain_len + WCP_TAG_LEN);
                free(sub);
                return WCP_kNoMemoryErr;
            }
            uint8_t *p = wcp_tlv_append(buf, TLV_STATE, &(uint8_t){4u}, 1u);
            p = wcp_tlv_append(p, TLV_PROOF, m2, WCP_SRP_PROOF_LEN);
            p = wcp_tlv_append(p, TLV_ENCRYPTED_DATA, sub, enc_len);
            wcp_zero_mem(sub, plain_len + WCP_TAG_LEN);
            free(sub);
            *output = buf;
            *output_len = (size_t)(p - buf);
            return 0;
        }

        size_t need = 3u + wcp_tlv_encoded_len(WCP_SRP_PROOF_LEN);
        uint8_t *buf = (uint8_t *)malloc(need);
        if (!buf)
            return WCP_kNoMemoryErr;
        uint8_t *p = wcp_tlv_append(buf, TLV_STATE, &(uint8_t){4u}, 1u);
        p = wcp_tlv_append(p, TLV_PROOF, m2, WCP_SRP_PROOF_LEN);
        *output = buf;
        *output_len = (size_t)(p - buf);
        return 0;
    }

    if (state == 5u && c->setup_stage == 4u) {
        uint8_t *enc = (uint8_t *)malloc(in_len);
        if (!enc)
            return WCP_kNoMemoryErr;
        size_t enc_len = 0u;
        if (wcp_tlv_find(in, in_len, TLV_ENCRYPTED_DATA, enc, in_len, &enc_len) != 0 ||
            enc_len <= WCP_TAG_LEN) {
            free(enc);
            c->failed = 1;
            return make_tlv_error(6u, TLV_ERR_AUTH, output, output_len);
        }
        size_t plain_len = enc_len - WCP_TAG_LEN;
        if (wcp_chacha20_poly1305_decrypt_nonce8(c->setup_enc_key, (const uint8_t *)"PS-Msg05",
                                                 NULL, 0u, enc, plain_len, enc + plain_len, enc) != 0) {
            wcp_zero_mem(enc, enc_len);
            free(enc);
            c->failed = 1;
            return make_tlv_error(6u, TLV_ERR_AUTH, output, output_len);
        }

        uint8_t ctrl_id[WCP_PAIR_ID_MAX], ctrl_pk[32], ctrl_sig[64];
        size_t id_len = 0u, pk_len = 0u, sig_len = 0u;
        int ok = (wcp_tlv_find(enc, plain_len, TLV_IDENTIFIER, ctrl_id, sizeof(ctrl_id), &id_len) == 0 &&
                  id_len > 0u && id_len <= WCP_PAIR_ID_MAX &&
                  wcp_tlv_find(enc, plain_len, TLV_PUBLIC_KEY, ctrl_pk, sizeof(ctrl_pk), &pk_len) == 0 &&
                  pk_len == 32u &&
                  wcp_tlv_find(enc, plain_len, TLV_SIGNATURE, ctrl_sig, sizeof(ctrl_sig), &sig_len) == 0 &&
                  sig_len == 64u);
        wcp_zero_mem(enc, enc_len);
        free(enc);
        if (!ok) {
            c->failed = 1;
            return make_tlv_error(6u, TLV_ERR_AUTH, output, output_len);
        }

        static const char cs_salt[] = "Pair-Setup-Controller-Sign-Salt";
        static const char cs_info[] = "Pair-Setup-Controller-Sign-Info";
        uint8_t msg_buf[32u + WCP_PAIR_ID_MAX + 32u];
        wcp_hkdf_sha512(c->setup_srp_k, WCP_SRP_PROOF_LEN,
                        (const uint8_t *)cs_salt, sizeof(cs_salt) - 1u,
                        (const uint8_t *)cs_info, sizeof(cs_info) - 1u,
                        msg_buf, 32u);
        memcpy(msg_buf + 32u, ctrl_id, id_len);
        memcpy(msg_buf + 32u + id_len, ctrl_pk, 32u);
        if (wcp_ed25519_verify(ctrl_sig, msg_buf, 32u + id_len + 32u, ctrl_pk) != 0 ||
            store_save_peer(c->store, ctrl_id, id_len, ctrl_pk) != 0) {
            wcp_zero_mem(msg_buf, sizeof(msg_buf));
            c->failed = 1;
            return make_tlv_error(6u, TLV_ERR_AUTH, output, output_len);
        }

        static const char as_salt[] = "Pair-Setup-Accessory-Sign-Salt";
        static const char as_info[] = "Pair-Setup-Accessory-Sign-Info";
        size_t acc_id_len = strlen(c->store->id);
        wcp_hkdf_sha512(c->setup_srp_k, WCP_SRP_PROOF_LEN,
                        (const uint8_t *)as_salt, sizeof(as_salt) - 1u,
                        (const uint8_t *)as_info, sizeof(as_info) - 1u,
                        msg_buf, 32u);
        memcpy(msg_buf + 32u, c->store->id, acc_id_len);
        memcpy(msg_buf + 32u + acc_id_len, c->store->pk, 32u);

        uint8_t acc_sig[64];
        wcp_ed25519_sign(acc_sig, msg_buf, 32u + acc_id_len + 32u, c->store->sk, c->store->pk);
        wcp_zero_mem(msg_buf, sizeof(msg_buf));

        size_t sub_len = wcp_tlv_encoded_len(acc_id_len) + wcp_tlv_encoded_len(32u) + wcp_tlv_encoded_len(64u);
        uint8_t *sub = (uint8_t *)malloc(sub_len + WCP_TAG_LEN);
        if (!sub)
            return WCP_kNoMemoryErr;
        uint8_t *sp = wcp_tlv_append(sub, TLV_IDENTIFIER, c->store->id, acc_id_len);
        sp = wcp_tlv_append(sp, TLV_PUBLIC_KEY, c->store->pk, 32u);
        sp = wcp_tlv_append(sp, TLV_SIGNATURE, acc_sig, 64u);
        (void)sp;
        wcp_chacha20_poly1305_encrypt_nonce8(c->setup_enc_key, (const uint8_t *)"PS-Msg06",
                                             NULL, 0u, sub, sub_len, sub, sub + sub_len);
        size_t out_enc_len = sub_len + WCP_TAG_LEN;
        uint8_t *buf = (uint8_t *)malloc(3u + wcp_tlv_encoded_len(out_enc_len));
        if (!buf) {
            wcp_zero_mem(sub, sub_len + WCP_TAG_LEN);
            free(sub);
            return WCP_kNoMemoryErr;
        }
        uint8_t *p = wcp_tlv_append(buf, TLV_STATE, &(uint8_t){6u}, 1u);
        p = wcp_tlv_append(p, TLV_ENCRYPTED_DATA, sub, out_enc_len);
        wcp_zero_mem(sub, sub_len + WCP_TAG_LEN);
        free(sub);

        wcp_zero_mem(c->setup_srp_k, sizeof(c->setup_srp_k));
        wcp_zero_mem(c->setup_enc_key, sizeof(c->setup_enc_key));
        c->setup_stage = 6u;
        *done = 1;
        *output = buf;
        *output_len = (size_t)(p - buf);
        return 0;
    }

    c->failed = 1;
    return WCP_kStateErr;
}

static int handle_pair_verify(wcp_pair_conn *c, const uint8_t *in, size_t in_len,
                              uint8_t **output, size_t *output_len, int *done, uint8_t *state_out)
{
    uint8_t state = 0u;
    size_t st_len = 0u;
    if (wcp_tlv_find(in, in_len, TLV_STATE, &state, 1u, &st_len) != 0 || st_len != 1u)
        return WCP_kMalformedErr;
    if (state_out)
        *state_out = state;

    if (state == 1u && c->verify_stage == 0u) {
        size_t pk_len = 0u;
        if (wcp_tlv_find(in, in_len, TLV_PUBLIC_KEY, c->verify_client_xpk, 32u, &pk_len) != 0 ||
            pk_len != 32u) {
            c->failed = 1;
            return make_tlv_error(2u, TLV_ERR_UNKNOWN, output, output_len);
        }
        uint8_t server_xsk[32];
        if (env_rand(&c->env, server_xsk, sizeof(server_xsk)) != 0)
            return WCP_kUnknownErr;
        wcp_x25519_base(c->verify_server_xpk, server_xsk);
        wcp_x25519(c->verify_shared, server_xsk, c->verify_client_xpk);
        wcp_zero_mem(server_xsk, sizeof(server_xsk));

        size_t acc_id_len = strlen(c->store->id);
        uint8_t sign_msg[32u + WCP_PAIR_ID_MAX + 32u];
        memcpy(sign_msg, c->verify_server_xpk, 32u);
        memcpy(sign_msg + 32u, c->store->id, acc_id_len);
        memcpy(sign_msg + 32u + acc_id_len, c->verify_client_xpk, 32u);
        uint8_t acc_sig[64];
        wcp_ed25519_sign(acc_sig, sign_msg, 32u + acc_id_len + 32u, c->store->sk, c->store->pk);
        wcp_zero_mem(sign_msg, sizeof(sign_msg));

        static const char pv_salt[] = "Pair-Verify-Encrypt-Salt";
        static const char pv_info[] = "Pair-Verify-Encrypt-Info";
        wcp_hkdf_sha512(c->verify_shared, 32u,
                        (const uint8_t *)pv_salt, sizeof(pv_salt) - 1u,
                        (const uint8_t *)pv_info, sizeof(pv_info) - 1u,
                        c->verify_enc_key, WCP_KEY_LEN);

        size_t sub_len = wcp_tlv_encoded_len(acc_id_len) + wcp_tlv_encoded_len(64u);
        uint8_t *sub = (uint8_t *)malloc(sub_len + WCP_TAG_LEN);
        if (!sub)
            return WCP_kNoMemoryErr;
        uint8_t *sp = wcp_tlv_append(sub, TLV_IDENTIFIER, c->store->id, acc_id_len);
        sp = wcp_tlv_append(sp, TLV_SIGNATURE, acc_sig, 64u);
        (void)sp;
        wcp_chacha20_poly1305_encrypt_nonce8(c->verify_enc_key, (const uint8_t *)"PV-Msg02",
                                             NULL, 0u, sub, sub_len, sub, sub + sub_len);
        size_t enc_len = sub_len + WCP_TAG_LEN;
        uint8_t *buf = (uint8_t *)malloc(3u + wcp_tlv_encoded_len(32u) + wcp_tlv_encoded_len(enc_len));
        if (!buf) {
            wcp_zero_mem(sub, sub_len + WCP_TAG_LEN);
            free(sub);
            return WCP_kNoMemoryErr;
        }
        uint8_t *p = wcp_tlv_append(buf, TLV_STATE, &(uint8_t){2u}, 1u);
        p = wcp_tlv_append(p, TLV_PUBLIC_KEY, c->verify_server_xpk, 32u);
        p = wcp_tlv_append(p, TLV_ENCRYPTED_DATA, sub, enc_len);
        wcp_zero_mem(sub, sub_len + WCP_TAG_LEN);
        free(sub);

        c->verify_stage = 2u;
        *output = buf;
        *output_len = (size_t)(p - buf);
        return 0;
    }

    if (state == 3u && c->verify_stage == 2u) {
        uint8_t *enc = (uint8_t *)malloc(in_len);
        if (!enc)
            return WCP_kNoMemoryErr;
        size_t enc_len = 0u;
        if (wcp_tlv_find(in, in_len, TLV_ENCRYPTED_DATA, enc, in_len, &enc_len) != 0 ||
            enc_len <= WCP_TAG_LEN) {
            free(enc);
            c->failed = 1;
            return make_tlv_error(4u, TLV_ERR_AUTH, output, output_len);
        }
        size_t plain_len = enc_len - WCP_TAG_LEN;
        if (wcp_chacha20_poly1305_decrypt_nonce8(c->verify_enc_key, (const uint8_t *)"PV-Msg03",
                                                 NULL, 0u, enc, plain_len, enc + plain_len, enc) != 0) {
            wcp_zero_mem(enc, enc_len);
            free(enc);
            c->failed = 1;
            return make_tlv_error(4u, TLV_ERR_AUTH, output, output_len);
        }

        uint8_t ctrl_id[WCP_PAIR_ID_MAX], ctrl_sig[64];
        size_t id_len = 0u, sig_len = 0u;
        int ok = (wcp_tlv_find(enc, plain_len, TLV_IDENTIFIER, ctrl_id, sizeof(ctrl_id), &id_len) == 0 &&
                  id_len > 0u && id_len <= WCP_PAIR_ID_MAX &&
                  wcp_tlv_find(enc, plain_len, TLV_SIGNATURE, ctrl_sig, sizeof(ctrl_sig), &sig_len) == 0 &&
                  sig_len == 64u);
        wcp_zero_mem(enc, enc_len);
        free(enc);
        if (!ok) {
            c->failed = 1;
            return make_tlv_error(4u, TLV_ERR_AUTH, output, output_len);
        }

        uint8_t ctrl_pk[32];
        if (store_find_peer(c->store, ctrl_id, id_len, ctrl_pk) != 0) {
            c->failed = 1;
            return make_tlv_error(4u, TLV_ERR_AUTH, output, output_len);
        }

        uint8_t msg_buf[32u + WCP_PAIR_ID_MAX + 32u];
        memcpy(msg_buf, c->verify_client_xpk, 32u);
        memcpy(msg_buf + 32u, ctrl_id, id_len);
        memcpy(msg_buf + 32u + id_len, c->verify_server_xpk, 32u);
        if (wcp_ed25519_verify(ctrl_sig, msg_buf, 32u + id_len + 32u, ctrl_pk) != 0) {
            wcp_zero_mem(msg_buf, sizeof(msg_buf));
            c->failed = 1;
            return make_tlv_error(4u, TLV_ERR_AUTH, output, output_len);
        }
        wcp_zero_mem(msg_buf, sizeof(msg_buf));
        wcp_zero_mem(c->verify_enc_key, sizeof(c->verify_enc_key));
        c->verify_stage = 4u;
        c->verify_done = 1;

        uint8_t *buf = (uint8_t *)malloc(3u);
        if (!buf)
            return WCP_kNoMemoryErr;
        buf[0] = TLV_STATE; buf[1] = 1u; buf[2] = 4u;
        *done = 1;
        *output = buf;
        *output_len = 3u;
        return 0;
    }

    c->failed = 1;
    return WCP_kStateErr;
}

int wcp_pair_exchange(wcp_pair_conn *conn, int verify,
                      const void *input, size_t input_len,
                      uint8_t **output, size_t *output_len,
                      int *done, uint8_t *state_out)
{
    if (!conn || !input || !input_len || input_len > WCP_PAIR_BODY_MAX ||
        !output || !output_len || !done || conn->encrypted || conn->verify_done || conn->failed)
        return WCP_kStateErr;
    *output = NULL;
    *output_len = 0u;
    *done = 0;
    if (state_out)
        *state_out = 0u;
    return verify
        ? handle_pair_verify(conn, (const uint8_t *)input, input_len, output, output_len, done, state_out)
        : handle_pair_setup(conn, (const uint8_t *)input, input_len, output, output_len, done, state_out);
}

int wcp_pair_derive(const wcp_pair_conn *conn, const char *salt,
                    const char *info, uint8_t key_out[WCP_KEY_LEN])
{
    if (!conn || !conn->verify_done || conn->failed || !salt || !info || !key_out)
        return WCP_kStateErr;
    return wcp_hkdf_sha512(conn->verify_shared, WCP_X25519_LEN,
                           (const uint8_t *)salt, strlen(salt),
                           (const uint8_t *)info, strlen(info),
                           key_out, WCP_KEY_LEN);
}

int wcp_pair_commit(wcp_pair_conn *conn, int fd)
{
    static const char salt[] = "Control-Salt";
    static const char rinfo[] = "Control-Write-Encryption-Key";
    static const char winfo[] = "Control-Read-Encryption-Key";
    if (!conn || conn->encrypted || !conn->verify_done || conn->failed || fd < 0)
        return WCP_kStateErr;
    if (wcp_pair_derive(conn, salt, rinfo, conn->read_key) != 0 ||
        wcp_pair_derive(conn, salt, winfo, conn->write_key) != 0) {
        conn->failed = 1;
        return WCP_kUnknownErr;
    }
    conn->fd = fd;
    conn->rx_nonce = 0u;
    conn->tx_nonce = 0u;
    conn->rx_stage = 0u;
    conn->rx_hdr_got = 0u;
    conn->rx_pkt_got = 0u;
    conn->rx_plain_pos = 0u;
    conn->rx_plain_len = 0u;
    conn->tx_sent = 0u;
    conn->tx_len = 0u;
    conn->encrypted = 1;
    return 0;
}

int wcp_pair_is_encrypted(const wcp_pair_conn *conn)
{
    return conn && conn->encrypted && !conn->failed;
}

int wcp_pair_is_verify_done(const wcp_pair_conn *conn)
{
    return conn && conn->verify_done && !conn->failed;
}

int wcp_pair_transport_create(int fd, const struct wcp_pair_env *env,
                              const uint8_t read_key[WCP_KEY_LEN],
                              const uint8_t write_key[WCP_KEY_LEN],
                              wcp_pair_conn **out)
{
    if (fd < 0 || !read_key || !write_key || !out)
        return WCP_kParamErr;
    *out = NULL;
    wcp_pair_conn *c = (wcp_pair_conn *)calloc(1u, sizeof(*c));
    if (!c)
        return WCP_kNoMemoryErr;
    if (env)
        c->env = *env;
    c->fd = fd;
    memcpy(c->read_key, read_key, WCP_KEY_LEN);
    memcpy(c->write_key, write_key, WCP_KEY_LEN);
    c->encrypted = 1;
    *out = c;
    return 0;
}

/* ---------------- Encrypted HTTP Record Layer ---------------- */

static void nonce_from_u64(uint64_t val, uint8_t out[8])
{
    for (size_t i = 0; i < 8u; ++i)
        out[i] = (uint8_t)((val >> (i * 8u)) & 0xffu);
}

static int sock_read_step(wcp_pair_conn *c, int fd, uint8_t *dst, size_t need, size_t *got)
{
    int64_t (*fn)(int, void *, size_t, void *) = c->env.sock_read ? c->env.sock_read : default_sock_read;
    while (*got < need) {
        int64_t n = fn(fd, dst + *got, need - *got, c->env.ctx);
        if (n > 0) {
            *got += (size_t)n;
        } else if (n == 0) {
            return WCP_kConnectionErr;
        } else {
            int e = qnx_errno;
            if (e == QNX_EINTR)
                continue;
            if (e == QNX_EAGAIN || e == QNX_EWOULDBLOCK)
                return QNX_EWOULDBLOCK;
            return WCP_kConnectionErr;
        }
    }
    return 0;
}

int wcp_pair_read(wcp_pair_conn *conn, int fd, void *buffer, size_t capacity, size_t *out_len)
{
    if (out_len)
        *out_len = 0u;
    if (!conn || !conn->encrypted || conn->failed || !buffer || !out_len)
        return WCP_kStateErr;
    if (fd < 0)
        fd = conn->fd;

    size_t total = 0u;
    uint8_t *dst = (uint8_t *)buffer;
    while (total < capacity) {
        if (conn->rx_plain_pos < conn->rx_plain_len) {
            size_t avail = conn->rx_plain_len - conn->rx_plain_pos;
            size_t take = capacity - total;
            if (take > avail)
                take = avail;
            memcpy(dst + total, conn->rx_plain + conn->rx_plain_pos, take);
            conn->rx_plain_pos += take;
            total += take;
            if (conn->rx_plain_pos == conn->rx_plain_len) {
                conn->rx_plain_pos = 0u;
                conn->rx_plain_len = 0u;
            }
            continue;
        }

        if (conn->rx_stage == 0u) {
            int rc = sock_read_step(conn, fd, conn->rx_aad, 2u, &conn->rx_hdr_got);
            if (rc == QNX_EWOULDBLOCK) {
                *out_len = total;
                return total > 0u ? 0 : QNX_EWOULDBLOCK;
            }
            if (rc != 0) {
                if (total > 0u) {
                    *out_len = total;
                    return 0;
                }
                conn->failed = 1;
                return rc;
            }
            uint16_t clen = (uint16_t)((uint16_t)conn->rx_aad[0] | ((uint16_t)conn->rx_aad[1] << 8));
            if (clen == 0u || clen > WCP_RECORD_MAX) {
                conn->failed = 1;
                return WCP_kSizeErr;
            }
            conn->rx_ct_len = clen;
            conn->rx_pkt_got = 0u;
            conn->rx_stage = 1u;
        }

        if (conn->rx_stage == 1u) {
            size_t need = (size_t)conn->rx_ct_len + WCP_TAG_LEN;
            int rc = sock_read_step(conn, fd, conn->rx_pkt, need, &conn->rx_pkt_got);
            if (rc == QNX_EWOULDBLOCK) {
                *out_len = total;
                return total > 0u ? 0 : QNX_EWOULDBLOCK;
            }
            if (rc != 0) {
                conn->failed = 1;
                return rc;
            }
            uint8_t nonce[8];
            nonce_from_u64(conn->rx_nonce, nonce);
            if (wcp_chacha20_poly1305_decrypt_nonce8(conn->read_key, nonce,
                                                     conn->rx_aad, 2u,
                                                     conn->rx_pkt, conn->rx_ct_len,
                                                     conn->rx_pkt + conn->rx_ct_len,
                                                     conn->rx_plain) != 0) {
                wcp_zero_mem(conn->rx_pkt, sizeof(conn->rx_pkt));
                wcp_zero_mem(conn->rx_plain, sizeof(conn->rx_plain));
                conn->failed = 1;
                return WCP_kAuthenticationErr;
            }
            ++conn->rx_nonce;
            conn->rx_plain_pos = 0u;
            conn->rx_plain_len = conn->rx_ct_len;
            conn->rx_stage = 0u;
            conn->rx_hdr_got = 0u;
            conn->rx_pkt_got = 0u;
        }
    }

    *out_len = total;
    return 0;
}

static int flush_tx(wcp_pair_conn *c, int fd)
{
    int64_t (*fn)(int, const void *, size_t, void *) = c->env.sock_write ? c->env.sock_write : default_sock_write;
    while (c->tx_sent < c->tx_len) {
        int64_t n = fn(fd, c->tx_buf + c->tx_sent, c->tx_len - c->tx_sent, c->env.ctx);
        if (n > 0) {
            c->tx_sent += (size_t)n;
        } else if (n == 0) {
            c->failed = 1;
            return WCP_kConnectionErr;
        } else {
            int e = qnx_errno;
            if (e == QNX_EINTR)
                continue;
            if (e == QNX_EAGAIN || e == QNX_EWOULDBLOCK)
                return QNX_EWOULDBLOCK;
            c->failed = 1;
            return WCP_kConnectionErr;
        }
    }
    c->tx_sent = 0u;
    c->tx_len = 0u;
    return 0;
}

int wcp_pair_writev(wcp_pair_conn *conn, int fd, void **iov_p, int *count_p)
{
    if (!conn || !conn->encrypted || conn->failed)
        return WCP_kStateErr;
    if (fd < 0)
        fd = conn->fd;

    if (conn->tx_sent < conn->tx_len) {
        int rc = flush_tx(conn, fd);
        if (rc != 0)
            return rc;
    }

    if (!iov_p || !count_p)
        return WCP_kParamErr;

    /* Consume iovec entries in encrypted <=1024B records; match UpdateIOVec contract. */
#ifdef WCP_HOST_TEST
    struct host_iov { void *iov_base; size_t iov_len; };
    struct host_iov **vecs = (struct host_iov **)iov_p;
#else
    struct qnx_iovec **vecs = (struct qnx_iovec **)iov_p;
#endif
    while (*count_p > 0) {
        while (*count_p > 0 && (*vecs)->iov_len == 0u) {
            ++(*vecs);
            --(*count_p);
        }
        if (*count_p <= 0)
            break;

        uint8_t plain[WCP_RECORD_MAX];
        size_t plen = 0u;
        while (*count_p > 0 && plen < WCP_RECORD_MAX) {
            size_t avail = (*vecs)->iov_len;
            if (avail == 0u) {
                ++(*vecs);
                --(*count_p);
                continue;
            }
            size_t take = WCP_RECORD_MAX - plen;
            if (take > avail)
                take = avail;
            memcpy(plain + plen, (*vecs)->iov_base, take);
            plen += take;
            (*vecs)->iov_base = (uint8_t *)(*vecs)->iov_base + take;
            (*vecs)->iov_len -= take;
            if ((*vecs)->iov_len == 0u) {
                ++(*vecs);
                --(*count_p);
            }
        }
        if (plen == 0u)
            continue;

        conn->tx_buf[0] = (uint8_t)(plen & 0xffu);
        conn->tx_buf[1] = (uint8_t)((plen >> 8) & 0xffu);
        uint8_t nonce[8];
        nonce_from_u64(conn->tx_nonce++, nonce);
        wcp_chacha20_poly1305_encrypt_nonce8(conn->write_key, nonce,
                                             conn->tx_buf, 2u,
                                             plain, plen,
                                             conn->tx_buf + 2u,
                                             conn->tx_buf + 2u + plen);
        wcp_zero_mem(plain, sizeof(plain));
        conn->tx_sent = 0u;
        conn->tx_len = 2u + plen + WCP_TAG_LEN;

        int rc = flush_tx(conn, fd);
        if (rc != 0)
            return rc;
    }
    return 0;
}

int wcp_pair_tx_pending(const wcp_pair_conn *conn)
{
    return conn && conn->tx_sent < conn->tx_len;
}
