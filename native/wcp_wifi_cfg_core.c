#include "wcp_wifi_cfg_core.h"

#include <string.h>

/* ---------------- Memory & Integer Helpers (alignment-safe) ---------------- */

void wcp_wcfg_zero_mem(volatile void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    if (p == NULL)
        return;
    for (size_t i = 0u; i < len; ++i)
        p[i] = 0u;
}

int wcp_wcfg_ct_equal(const void *a, const void *b, size_t len)
{
    const volatile uint8_t *pa = (const volatile uint8_t *)a;
    const volatile uint8_t *pb = (const volatile uint8_t *)b;
    uint8_t diff = 0u;
    if (pa == NULL || pb == NULL)
        return 0;
    for (size_t i = 0u; i < len; ++i)
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    return diff == 0u;
}

static inline uint32_t rotl32(uint32_t x, unsigned n)
{
    return (x << n) | (x >> (32u - n));
}

static inline uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static inline void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static inline void store_be64(uint8_t *p, uint64_t v)
{
    store_be32(p, (uint32_t)(v >> 32));
    store_be32(p + 4u, (uint32_t)(v & 0xffffffffu));
}

/* ---------------- SHA-1 / HMAC-SHA1 / PBKDF2-HMAC-SHA1 ---------------- */

struct wcfg_sha1_ctx {
    uint32_t state[5];
    uint64_t total;
    uint8_t buf[64];
    size_t used;
};

static void sha1_block(uint32_t state[5], const uint8_t block[64])
{
    uint32_t w[80];
    for (int i = 0; i < 16; ++i)
        w[i] = load_be32(block + (size_t)i * 4u);
    for (int i = 16; i < 80; ++i)
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1u);

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; ++i) {
        uint32_t f, k;
        if (i < 20) {
            f = (b & c) | ((~b) & d);
            k = 0x5a827999u;
        } else if (i < 40) {
            f = b ^ c ^ d;
            k = 0x6ed9eba1u;
        } else if (i < 60) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8f1bbcdcu;
        } else {
            f = b ^ c ^ d;
            k = 0xca62c1d6u;
        }
        uint32_t t = rotl32(a, 5u) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl32(b, 30u);
        b = a;
        a = t;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    wcp_wcfg_zero_mem(w, sizeof(w));
}

static void sha1_init(struct wcfg_sha1_ctx *ctx)
{
    ctx->state[0] = 0x67452301u;
    ctx->state[1] = 0xefcdab89u;
    ctx->state[2] = 0x98badcfeu;
    ctx->state[3] = 0x10325476u;
    ctx->state[4] = 0xc3d2e1f0u;
    ctx->total = 0u;
    ctx->used = 0u;
}

static void sha1_update(struct wcfg_sha1_ctx *ctx, const uint8_t *data, size_t len)
{
    if (len == 0u || data == NULL)
        return;
    ctx->total += (uint64_t)len;
    size_t off = 0u;
    if (ctx->used > 0u) {
        size_t need = 64u - ctx->used;
        if (len < need) {
            memcpy(ctx->buf + ctx->used, data, len);
            ctx->used += len;
            return;
        }
        memcpy(ctx->buf + ctx->used, data, need);
        sha1_block(ctx->state, ctx->buf);
        ctx->used = 0u;
        off = need;
    }
    while (off + 64u <= len) {
        sha1_block(ctx->state, data + off);
        off += 64u;
    }
    if (off < len) {
        ctx->used = len - off;
        memcpy(ctx->buf, data + off, ctx->used);
    }
}

static void sha1_final(struct wcfg_sha1_ctx *ctx, uint8_t out[WCP_WCFG_SHA1_LEN])
{
    size_t rem = ctx->used;
    ctx->buf[rem++] = 0x80u;
    if (rem > 56u) {
        memset(ctx->buf + rem, 0, 64u - rem);
        sha1_block(ctx->state, ctx->buf);
        rem = 0u;
    }
    memset(ctx->buf + rem, 0, 56u - rem);
    store_be64(ctx->buf + 56u, ctx->total * 8u);
    sha1_block(ctx->state, ctx->buf);
    for (int i = 0; i < 5; ++i)
        store_be32(out + (size_t)i * 4u, ctx->state[i]);
    wcp_wcfg_zero_mem(ctx, sizeof(*ctx));
}

void wcp_wcfg_sha1(const uint8_t *data, size_t len, uint8_t out[WCP_WCFG_SHA1_LEN])
{
    struct wcfg_sha1_ctx ctx;
    sha1_init(&ctx);
    sha1_update(&ctx, data, len);
    sha1_final(&ctx, out);
}

static void hmac_sha1_prepare_pads(const uint8_t *key, size_t key_len,
                                   uint8_t ipad[64], uint8_t opad[64])
{
    uint8_t kh[64];
    memset(kh, 0, sizeof(kh));
    if (key != NULL && key_len > 0u) {
        if (key_len > 64u) {
            wcp_wcfg_sha1(key, key_len, kh);
        } else {
            memcpy(kh, key, key_len);
        }
    }
    for (size_t i = 0u; i < 64u; ++i) {
        ipad[i] = (uint8_t)(kh[i] ^ 0x36u);
        opad[i] = (uint8_t)(kh[i] ^ 0x5cu);
    }
    wcp_wcfg_zero_mem(kh, sizeof(kh));
}

void wcp_wcfg_hmac_sha1(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[WCP_WCFG_SHA1_LEN])
{
    uint8_t ipad[64], opad[64], inner[WCP_WCFG_SHA1_LEN];
    struct wcfg_sha1_ctx ctx;

    hmac_sha1_prepare_pads(key, key_len, ipad, opad);

    sha1_init(&ctx);
    sha1_update(&ctx, ipad, sizeof(ipad));
    sha1_update(&ctx, msg, msg_len);
    sha1_final(&ctx, inner);

    sha1_init(&ctx);
    sha1_update(&ctx, opad, sizeof(opad));
    sha1_update(&ctx, inner, sizeof(inner));
    sha1_final(&ctx, out);

    wcp_wcfg_zero_mem(ipad, sizeof(ipad));
    wcp_wcfg_zero_mem(opad, sizeof(opad));
    wcp_wcfg_zero_mem(inner, sizeof(inner));
}

int wcp_wcfg_pbkdf2_hmac_sha1(const uint8_t *pass, size_t pass_len,
                              const uint8_t *salt, size_t salt_len,
                              uint32_t iterations,
                              uint8_t *dk, size_t dk_len)
{
    if (iterations == 0u || dk == NULL || dk_len == 0u)
        return 0;
    if ((pass == NULL && pass_len > 0u) || (salt == NULL && salt_len > 0u))
        return 0;

    uint8_t ipad[64], opad[64];
    uint8_t u[WCP_WCFG_SHA1_LEN], t[WCP_WCFG_SHA1_LEN], inner[WCP_WCFG_SHA1_LEN];
    struct wcfg_sha1_ctx ctx;

    hmac_sha1_prepare_pads(pass, pass_len, ipad, opad);

    size_t produced = 0u;
    uint32_t block_idx = 1u;
    while (produced < dk_len) {
        uint8_t be_idx[4];
        store_be32(be_idx, block_idx);

        /* U_1 = PRF(P, S || INT_32_BE(i)) */
        sha1_init(&ctx);
        sha1_update(&ctx, ipad, sizeof(ipad));
        sha1_update(&ctx, salt, salt_len);
        sha1_update(&ctx, be_idx, 4u);
        sha1_final(&ctx, inner);

        sha1_init(&ctx);
        sha1_update(&ctx, opad, sizeof(opad));
        sha1_update(&ctx, inner, sizeof(inner));
        sha1_final(&ctx, u);

        memcpy(t, u, sizeof(t));
        for (uint32_t iter = 1u; iter < iterations; ++iter) {
            sha1_init(&ctx);
            sha1_update(&ctx, ipad, sizeof(ipad));
            sha1_update(&ctx, u, sizeof(u));
            sha1_final(&ctx, inner);

            sha1_init(&ctx);
            sha1_update(&ctx, opad, sizeof(opad));
            sha1_update(&ctx, inner, sizeof(inner));
            sha1_final(&ctx, u);

            for (size_t j = 0u; j < WCP_WCFG_SHA1_LEN; ++j)
                t[j] ^= u[j];
        }

        size_t take = dk_len - produced;
        if (take > WCP_WCFG_SHA1_LEN)
            take = WCP_WCFG_SHA1_LEN;
        memcpy(dk + produced, t, take);
        produced += take;
        ++block_idx;
    }

    wcp_wcfg_zero_mem(ipad, sizeof(ipad));
    wcp_wcfg_zero_mem(opad, sizeof(opad));
    wcp_wcfg_zero_mem(u, sizeof(u));
    wcp_wcfg_zero_mem(t, sizeof(t));
    wcp_wcfg_zero_mem(inner, sizeof(inner));
    return 1;
}

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}

int wcp_wcfg_parse_hex32(const char *hex, size_t hex_len, uint8_t out[WCP_WCFG_PMK_LEN])
{
    if (hex == NULL || out == NULL || hex_len != 64u)
        return 0;
    for (size_t i = 0u; i < WCP_WCFG_PMK_LEN; ++i) {
        int hi = hex_nibble(hex[i * 2u]);
        int lo = hex_nibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            wcp_wcfg_zero_mem(out, WCP_WCFG_PMK_LEN);
            return 0;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 1;
}

/* ---------------- Harman persistence.sqlite type=2 JSON Parser ---------------- */

struct json_cur {
    const uint8_t *buf;
    size_t len;
    size_t pos;
};

static void json_skip_ws(struct json_cur *c)
{
    while (c->pos < c->len) {
        uint8_t ch = c->buf[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n')
            ++c->pos;
        else
            break;
    }
}

static int json_append_utf8(char *dst, size_t cap, size_t *out_len, uint32_t cp, int *overflow)
{
    uint8_t tmp[4];
    size_t n = 0u;
    if (cp <= 0x7fu) {
        tmp[0] = (uint8_t)cp;
        n = 1u;
    } else if (cp <= 0x7ffu) {
        tmp[0] = (uint8_t)(0xc0u | (cp >> 6));
        tmp[1] = (uint8_t)(0x80u | (cp & 0x3fu));
        n = 2u;
    } else if (cp <= 0xffffu) {
        tmp[0] = (uint8_t)(0xe0u | (cp >> 12));
        tmp[1] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu));
        tmp[2] = (uint8_t)(0x80u | (cp & 0x3fu));
        n = 3u;
    } else if (cp <= 0x10ffffu) {
        tmp[0] = (uint8_t)(0xf0u | (cp >> 18));
        tmp[1] = (uint8_t)(0x80u | ((cp >> 12) & 0x3fu));
        tmp[2] = (uint8_t)(0x80u | ((cp >> 6) & 0x3fu));
        tmp[3] = (uint8_t)(0x80u | (cp & 0x3fu));
        n = 4u;
    } else {
        return 0;
    }
    if (dst != NULL && cap > 0u) {
        if (*out_len + n < cap) {
            memcpy(dst + *out_len, tmp, n);
            *out_len += n;
            dst[*out_len] = '\0';
        } else {
            *overflow = 1;
        }
    }
    return 1;
}

static int json_parse_hex4(struct json_cur *c, uint32_t *out)
{
    if (c->pos + 4u > c->len)
        return 0;
    uint32_t v = 0u;
    for (size_t i = 0u; i < 4u; ++i) {
        int nib = hex_nibble((char)c->buf[c->pos + i]);
        if (nib < 0)
            return 0;
        v = (v << 4) | (uint32_t)nib;
    }
    c->pos += 4u;
    *out = v;
    return 1;
}

static int json_parse_string(struct json_cur *c, char *dst, size_t cap,
                             size_t *out_len, int *overflow)
{
    json_skip_ws(c);
    if (c->pos >= c->len || c->buf[c->pos] != '"')
        return 0;
    ++c->pos;
    if (out_len != NULL)
        *out_len = 0u;
    if (overflow != NULL)
        *overflow = 0;
    if (dst != NULL && cap > 0u)
        dst[0] = '\0';

    int ovf = 0;
    size_t n = 0u;
    while (c->pos < c->len) {
        uint8_t ch = c->buf[c->pos++];
        if (ch == '"') {
            if (out_len != NULL)
                *out_len = n;
            if (overflow != NULL)
                *overflow = ovf;
            return 1;
        }
        if (ch < 0x20u)
            return 0;
        if (ch != '\\') {
            if (dst != NULL && cap > 0u) {
                if (n + 1u < cap) {
                    dst[n++] = (char)ch;
                    dst[n] = '\0';
                } else {
                    ovf = 1;
                }
            }
            continue;
        }
        if (c->pos >= c->len)
            return 0;
        uint8_t esc = c->buf[c->pos++];
        uint32_t cp = 0u;
        switch (esc) {
        case '"':  cp = '"'; break;
        case '\\': cp = '\\'; break;
        case '/':  cp = '/'; break;
        case 'b':  cp = '\b'; break;
        case 'f':  cp = '\f'; break;
        case 'n':  cp = '\n'; break;
        case 'r':  cp = '\r'; break;
        case 't':  cp = '\t'; break;
        case 'u': {
            if (!json_parse_hex4(c, &cp))
                return 0;
            if (cp >= 0xd800u && cp <= 0xdbffu) {
                if (c->pos + 2u <= c->len && c->buf[c->pos] == '\\' && c->buf[c->pos + 1u] == 'u') {
                    uint32_t low = 0u;
                    c->pos += 2u;
                    if (!json_parse_hex4(c, &low) || low < 0xdc00u || low > 0xdfffu)
                        return 0;
                    cp = 0x10000u + (((cp - 0xd800u) << 10) | (low - 0xdc00u));
                }
            }
            break;
        }
        default:
            return 0;
        }
        if (!json_append_utf8(dst, cap, &n, cp, &ovf))
            return 0;
    }
    return 0;
}

static int json_parse_bool(struct json_cur *c, int *out_val)
{
    json_skip_ws(c);
    if (c->pos + 4u <= c->len && memcmp(c->buf + c->pos, "true", 4u) == 0) {
        c->pos += 4u;
        *out_val = 1;
        return 1;
    }
    if (c->pos + 5u <= c->len && memcmp(c->buf + c->pos, "false", 5u) == 0) {
        c->pos += 5u;
        *out_val = 0;
        return 1;
    }
    return 0;
}

static int json_parse_int(struct json_cur *c, int *out_val)
{
    json_skip_ws(c);
    if (c->pos >= c->len)
        return 0;
    int neg = 0;
    if (c->buf[c->pos] == '-') {
        neg = 1;
        ++c->pos;
    }
    if (c->pos >= c->len || c->buf[c->pos] < '0' || c->buf[c->pos] > '9')
        return 0;
    uint32_t val = 0u;
    while (c->pos < c->len && c->buf[c->pos] >= '0' && c->buf[c->pos] <= '9') {
        uint32_t digit = (uint32_t)(c->buf[c->pos] - '0');
        if (val > (0x7fffffffu - digit) / 10u)
            return 0;
        val = val * 10u + digit;
        ++c->pos;
    }
    if (c->pos < c->len && (c->buf[c->pos] == '.' || c->buf[c->pos] == 'e' || c->buf[c->pos] == 'E'))
        return 0;
    *out_val = neg ? -(int)val : (int)val;
    return 1;
}

static int json_skip_value(struct json_cur *c, int depth)
{
    if (depth > 32)
        return 0;
    json_skip_ws(c);
    if (c->pos >= c->len)
        return 0;
    uint8_t ch = c->buf[c->pos];
    if (ch == '"')
        return json_parse_string(c, NULL, 0u, NULL, NULL);
    if (ch == 't') {
        int b = 0;
        return json_parse_bool(c, &b);
    }
    if (ch == 'f') {
        int b = 0;
        return json_parse_bool(c, &b);
    }
    if (ch == 'n') {
        if (c->pos + 4u <= c->len && memcmp(c->buf + c->pos, "null", 4u) == 0) {
            c->pos += 4u;
            return 1;
        }
        return 0;
    }
    if (ch == '-' || (ch >= '0' && ch <= '9')) {
        if (ch == '-') {
            ++c->pos;
            if (c->pos >= c->len || c->buf[c->pos] < '0' || c->buf[c->pos] > '9')
                return 0;
        }
        while (c->pos < c->len && c->buf[c->pos] >= '0' && c->buf[c->pos] <= '9')
            ++c->pos;
        if (c->pos < c->len && c->buf[c->pos] == '.') {
            ++c->pos;
            if (c->pos >= c->len || c->buf[c->pos] < '0' || c->buf[c->pos] > '9')
                return 0;
            while (c->pos < c->len && c->buf[c->pos] >= '0' && c->buf[c->pos] <= '9')
                ++c->pos;
        }
        if (c->pos < c->len && (c->buf[c->pos] == 'e' || c->buf[c->pos] == 'E')) {
            ++c->pos;
            if (c->pos < c->len && (c->buf[c->pos] == '+' || c->buf[c->pos] == '-'))
                ++c->pos;
            if (c->pos >= c->len || c->buf[c->pos] < '0' || c->buf[c->pos] > '9')
                return 0;
            while (c->pos < c->len && c->buf[c->pos] >= '0' && c->buf[c->pos] <= '9')
                ++c->pos;
        }
        return 1;
    }
    if (ch == '[') {
        ++c->pos;
        json_skip_ws(c);
        if (c->pos < c->len && c->buf[c->pos] == ']') {
            ++c->pos;
            return 1;
        }
        for (;;) {
            if (!json_skip_value(c, depth + 1))
                return 0;
            json_skip_ws(c);
            if (c->pos >= c->len)
                return 0;
            if (c->buf[c->pos] == ',') {
                ++c->pos;
                continue;
            }
            if (c->buf[c->pos] == ']') {
                ++c->pos;
                return 1;
            }
            return 0;
        }
    }
    if (ch == '{') {
        ++c->pos;
        json_skip_ws(c);
        if (c->pos < c->len && c->buf[c->pos] == '}') {
            ++c->pos;
            return 1;
        }
        for (;;) {
            if (!json_parse_string(c, NULL, 0u, NULL, NULL))
                return 0;
            json_skip_ws(c);
            if (c->pos >= c->len || c->buf[c->pos] != ':')
                return 0;
            ++c->pos;
            if (!json_skip_value(c, depth + 1))
                return 0;
            json_skip_ws(c);
            if (c->pos >= c->len)
                return 0;
            if (c->buf[c->pos] == ',') {
                ++c->pos;
                continue;
            }
            if (c->buf[c->pos] == '}') {
                ++c->pos;
                return 1;
            }
            return 0;
        }
    }
    return 0;
}

static size_t find_json_start(const uint8_t *blob, size_t blob_len)
{
    if (blob == NULL || blob_len == 0u)
        return blob_len;
    if (blob[0] == '{')
        return 0u;
    if (blob_len >= 4u && blob[0] == 0x00u) {
        size_t payload_len = ((size_t)blob[1] << 8) | (size_t)blob[2];
        if (3u + payload_len <= blob_len && blob[3] == '{')
            return 3u;
    }
    for (size_t i = 0u; i < blob_len; ++i) {
        if (blob[i] != '{')
            continue;
        size_t j = i + 1u;
        while (j < blob_len && (blob[j] == ' ' || blob[j] == '\t' || blob[j] == '\r' || blob[j] == '\n'))
            ++j;
        if (j < blob_len && (blob[j] == '"' || blob[j] == '}'))
            return i;
    }
    return blob_len;
}

struct parsed_keys_tmp {
    char keys[4][64];
    size_t key_lens[4];
    int has_key[4];
    int key_overflow[4];
};

static int parse_wlan_ap_object(struct json_cur *c, struct wcp_sqlite_wlan_ap *out,
                                struct parsed_keys_tmp *kt, int *ssid_overflow)
{
    json_skip_ws(c);
    if (c->pos >= c->len || c->buf[c->pos] != '{')
        return 0;
    ++c->pos;
    json_skip_ws(c);
    if (c->pos < c->len && c->buf[c->pos] == '}') {
        ++c->pos;
        return 1;
    }

    char kname[64];
    size_t klen = 0u;
    int kovf = 0;

    for (;;) {
        if (!json_parse_string(c, kname, sizeof(kname), &klen, &kovf))
            return 0;
        json_skip_ws(c);
        if (c->pos >= c->len || c->buf[c->pos] != ':')
            return 0;
        ++c->pos;

        if (!kovf && strcmp(kname, "Active") == 0) {
            int b = 0;
            if (!json_parse_bool(c, &b))
                return 0;
            out->has_ap_active = 1;
            out->ap_active = b;
        } else if (!kovf && strcmp(kname, "Channel") == 0) {
            int v = 0;
            if (!json_parse_int(c, &v))
                return 0;
            out->has_channel = 1;
            out->channel = v;
        } else if (!kovf && strcmp(kname, "KeyNumber") == 0) {
            int v = 0;
            if (!json_parse_int(c, &v))
                return 0;
            out->key_number = v;
        } else if (!kovf && strcmp(kname, "SSID") == 0) {
            size_t slen = 0u;
            int sovf = 0;
            if (!json_parse_string(c, out->ssid, sizeof(out->ssid), &slen, &sovf))
                return 0;
            out->ssid_len = slen;
            *ssid_overflow = sovf;
        } else if (!kovf && klen == 4u && kname[0] == 'K' && kname[1] == 'e' &&
                   kname[2] == 'y' && kname[3] >= '0' && kname[3] <= '3') {
            int idx = kname[3] - '0';
            if (!json_parse_string(c, kt->keys[idx], sizeof(kt->keys[idx]),
                                   &kt->key_lens[idx], &kt->key_overflow[idx]))
                return 0;
            kt->has_key[idx] = 1;
        } else {
            if (!json_skip_value(c, 1))
                return 0;
        }

        json_skip_ws(c);
        if (c->pos >= c->len)
            return 0;
        if (c->buf[c->pos] == ',') {
            ++c->pos;
            continue;
        }
        if (c->buf[c->pos] == '}') {
            ++c->pos;
            return 1;
        }
        return 0;
    }
}

int wcp_wcfg_parse_persistence_blob(const uint8_t *blob, size_t blob_len,
                                    struct wcp_sqlite_wlan_ap *out)
{
    if (out == NULL)
        return 0;
    wcp_wcfg_zero_mem(out, sizeof(*out));
    if (blob == NULL || blob_len < 2u)
        return 0;

    size_t start = find_json_start(blob, blob_len);
    if (start >= blob_len)
        return 0;

    struct json_cur cur;
    cur.buf = blob;
    cur.len = blob_len;
    cur.pos = start;

    json_skip_ws(&cur);
    if (cur.pos >= cur.len || cur.buf[cur.pos] != '{')
        return 0;
    ++cur.pos;
    json_skip_ws(&cur);
    if (cur.pos < cur.len && cur.buf[cur.pos] == '}')
        return 0;

    struct parsed_keys_tmp kt;
    wcp_wcfg_zero_mem(&kt, sizeof(kt));

    int found_wlan_ap = 0;
    int ssid_overflow = 0;
    char kname[64];
    size_t klen = 0u;
    int kovf = 0;

    for (;;) {
        if (!json_parse_string(&cur, kname, sizeof(kname), &klen, &kovf))
            goto fail;
        json_skip_ws(&cur);
        if (cur.pos >= cur.len || cur.buf[cur.pos] != ':')
            goto fail;
        ++cur.pos;

        if (!kovf && strcmp(kname, "WLANActive") == 0) {
            int b = 0;
            if (!json_parse_bool(&cur, &b))
                goto fail;
            out->has_wlan_active = 1;
            out->wlan_active = b;
        } else if (!kovf && strcmp(kname, "WLANAP") == 0) {
            if (!parse_wlan_ap_object(&cur, out, &kt, &ssid_overflow))
                goto fail;
            found_wlan_ap = 1;
        } else {
            if (!json_skip_value(&cur, 1))
                goto fail;
        }

        json_skip_ws(&cur);
        if (cur.pos >= cur.len)
            goto fail;
        if (cur.buf[cur.pos] == ',') {
            ++cur.pos;
            continue;
        }
        if (cur.buf[cur.pos] == '}') {
            ++cur.pos;
            break;
        }
        goto fail;
    }

    if (!found_wlan_ap || ssid_overflow || out->ssid_len == 0u || out->ssid_len > WCP_WCFG_SSID_MAX)
        goto fail;

    int chosen = -1;
    if (out->key_number >= 0 && out->key_number <= 3 &&
        kt.has_key[out->key_number] && !kt.key_overflow[out->key_number] &&
        kt.key_lens[out->key_number] > 0u) {
        chosen = out->key_number;
    } else if (kt.has_key[0] && !kt.key_overflow[0] && kt.key_lens[0] > 0u) {
        chosen = 0;
    }
    if (chosen < 0)
        goto fail;

    memcpy(out->pass, kt.keys[chosen], kt.key_lens[chosen] + 1u);
    out->pass_len = kt.key_lens[chosen];
    wcp_wcfg_zero_mem(&kt, sizeof(kt));
    wcp_wcfg_zero_mem(kname, sizeof(kname));
    return 1;

fail:
    wcp_wcfg_zero_mem(&kt, sizeof(kt));
    wcp_wcfg_zero_mem(kname, sizeof(kname));
    wcp_wcfg_zero_mem(out, sizeof(*out));
    return 0;
}

/* ---------------- /tmp/uaputl.cfg Parser ---------------- */

static int parse_uint_dec(const char *s, size_t len, int *out_val)
{
    if (len == 0u || len > 9u)
        return 0;
    uint32_t v = 0u;
    for (size_t i = 0u; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9')
            return 0;
        v = v * 10u + (uint32_t)(s[i] - '0');
    }
    *out_val = (int)v;
    return 1;
}

int wcp_wcfg_parse_uaputl_cfg(const char *text, size_t text_len,
                              struct wcp_uaputl_cfg *out)
{
    if (out == NULL)
        return 0;
    wcp_wcfg_zero_mem(out, sizeof(*out));
    if (text == NULL || text_len == 0u)
        return 0;

    size_t pos = 0u;
    while (pos < text_len) {
        size_t line_start = pos;
        while (pos < text_len && text[pos] != '\n')
            ++pos;
        size_t line_end = pos;
        if (pos < text_len && text[pos] == '\n')
            ++pos;

        while (line_start < line_end &&
               (text[line_start] == ' ' || text[line_start] == '\t' || text[line_start] == '\r')) {
            ++line_start;
        }
        while (line_end > line_start &&
               (text[line_end - 1u] == ' ' || text[line_end - 1u] == '\t' || text[line_end - 1u] == '\r')) {
            --line_end;
        }
        size_t llen = line_end - line_start;
        if (llen == 0u)
            continue;
        const char *ln = text + line_start;

        if (llen >= 5u && memcmp(ln, "SSID=", 5u) == 0) {
            const char *val = ln + 5u;
            size_t vlen = llen - 5u;
            if (vlen >= 2u && val[0] == '"' && val[vlen - 1u] == '"') {
                ++val;
                vlen -= 2u;
            }
            if (vlen > 0u && vlen <= WCP_WCFG_SSID_MAX) {
                memcpy(out->ssid, val, vlen);
                out->ssid[vlen] = '\0';
                out->ssid_len = vlen;
                out->has_ssid = 1;
            }
        } else if (llen >= 4u && memcmp(ln, "PSK=", 4u) == 0) {
            const char *val = ln + 4u;
            size_t vlen = llen - 4u;
            if (wcp_wcfg_parse_hex32(val, vlen, out->pmk))
                out->has_pmk = 1;
        } else if (llen >= 8u && memcmp(ln, "Channel=", 8u) == 0) {
            const char *val = ln + 8u;
            size_t vlen = llen - 8u;
            size_t comma_pos = vlen;
            for (size_t i = 0u; i < vlen; ++i) {
                if (val[i] == ',') {
                    comma_pos = i;
                    break;
                }
            }
            int ch = 0;
            if (comma_pos == vlen) {
                if (parse_uint_dec(val, vlen, &ch)) {
                    out->channel = ch;
                    out->has_channel = 1;
                }
            } else {
                int mode = 0;
                if (parse_uint_dec(val, comma_pos, &ch) &&
                    parse_uint_dec(val + comma_pos + 1u, vlen - comma_pos - 1u, &mode)) {
                    out->channel = ch;
                    out->has_channel = 1;
                }
            }
        }
    }

    return (out->has_ssid || out->has_pmk || out->has_channel) ? 1 : 0;
}

int wcp_wcfg_match_live_ssid(const struct wcp_uaputl_cfg *uap_cfg,
                             const char *env_ssid)
{
    if (uap_cfg == NULL || !uap_cfg->has_ssid || env_ssid == NULL || env_ssid[0] == '\0')
        return -1;
    size_t elen = 0u;
    while (env_ssid[elen] != '\0')
        ++elen;
    if (elen != uap_cfg->ssid_len)
        return 0;
    return wcp_wcfg_ct_equal(uap_cfg->ssid, env_ssid, elen) ? 1 : 0;
}

/* ---------------- Validation & Cross-Check ---------------- */

int wcp_wcfg_valid_passphrase(const char *pass, size_t len)
{
    if (pass == NULL || len < WCP_WCFG_PASS_MIN || len > WCP_WCFG_PASS_MAX)
        return 0;
    for (size_t i = 0u; i < len; ++i) {
        uint8_t b = (uint8_t)pass[i];
        if (b < 0x20u || b > 0x7eu)
            return 0;
    }
    return 1;
}

int wcp_wcfg_verify_psk(const struct wcp_sqlite_wlan_ap *ap,
                        const char *live_ssid, size_t live_ssid_len,
                        const uint8_t expected_pmk[WCP_WCFG_PMK_LEN],
                        int *out_ssid_match, int *out_pmk_match)
{
    if (out_ssid_match != NULL)
        *out_ssid_match = 0;
    if (out_pmk_match != NULL)
        *out_pmk_match = 0;
    if (ap == NULL || live_ssid == NULL || expected_pmk == NULL)
        return 0;

    int ssid_match = (live_ssid_len > 0u &&
                      live_ssid_len <= WCP_WCFG_SSID_MAX &&
                      ap->ssid_len == live_ssid_len &&
                      wcp_wcfg_ct_equal(ap->ssid, live_ssid, live_ssid_len));
    if (out_ssid_match != NULL)
        *out_ssid_match = ssid_match;
    if (!ssid_match)
        return 0;

    if (!wcp_wcfg_valid_passphrase(ap->pass, ap->pass_len))
        return 0;

    uint8_t derived[WCP_WCFG_PMK_LEN];
    if (!wcp_wcfg_pbkdf2_hmac_sha1((const uint8_t *)ap->pass, ap->pass_len,
                                   (const uint8_t *)live_ssid, live_ssid_len,
                                   WCP_WCFG_PBKDF2_ITERS, derived, sizeof(derived))) {
        wcp_wcfg_zero_mem(derived, sizeof(derived));
        return 0;
    }

    int pmk_match = wcp_wcfg_ct_equal(derived, expected_pmk, sizeof(derived));
    wcp_wcfg_zero_mem(derived, sizeof(derived));
    if (out_pmk_match != NULL)
        *out_pmk_match = pmk_match;
    return pmk_match ? 1 : 0;
}

void wcp_wcfg_format_uuid_v4(const uint8_t rand16[16], char out[37])
{
    static const char hex[] = "0123456789abcdef";
    if (out == NULL)
        return;
    if (rand16 == NULL) {
        out[0] = '\0';
        return;
    }
    uint8_t b[16];
    memcpy(b, rand16, sizeof(b));
    b[6] = (uint8_t)((b[6] & 0x0fu) | 0x40u);
    b[8] = (uint8_t)((b[8] & 0x3fu) | 0x80u);
    size_t pos = 0u;
    for (size_t i = 0u; i < 16u; ++i) {
        if (i == 4u || i == 6u || i == 8u || i == 10u)
            out[pos++] = '-';
        out[pos++] = hex[(b[i] >> 4) & 0x0fu];
        out[pos++] = hex[b[i] & 0x0fu];
    }
    out[pos] = '\0';
    wcp_wcfg_zero_mem(b, sizeof(b));
}
