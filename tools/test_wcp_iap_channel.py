"""Host unit & state-machine tests for native/wcp_iap_channel.c."""

from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_wcp_hook_so import default_zig


HOST_TEST_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wcp_iap_channel.h"
#include "wcp_carplay_bus.h"

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #cond); \
        exit(99); \
    } \
} while (0)

/* ---------------- Fake tx capture + MFi + callbacks ---------------- */

static uint8_t g_tx_stream[32768];
static size_t g_tx_stream_len = 0u;
static uint8_t g_ds_raw_tx[32768];
static size_t g_ds_raw_tx_len = 0u;
static int g_ident_ok_count = 0;
static int g_np_count = 0;
static struct wcp_iap_nowplaying g_last_np;
static int g_comm_count = 0;
static struct wcp_iap_comm g_last_comm;
static int g_link_reset_count = 0;
static char g_log_buf[8192];
static size_t g_log_len = 0u;

static void test_log(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    if (g_log_len + 1u < sizeof(g_log_buf)) {
        int n = vsnprintf(g_log_buf + g_log_len, sizeof(g_log_buf) - g_log_len, fmt, ap);
        if (n > 0) {
            size_t add = (size_t)n;
            if (g_log_len + add >= sizeof(g_log_buf))
                add = sizeof(g_log_buf) - 1u - g_log_len;
            g_log_len += add;
            if (g_log_len + 1u < sizeof(g_log_buf))
                g_log_buf[g_log_len++] = '\n';
            g_log_buf[g_log_len] = '\0';
        }
    }
    va_end(ap);
}

static int mock_tx_bytes(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (g_tx_stream_len + len > sizeof(g_tx_stream))
        return WCP_kNoMemoryErr;
    memcpy(g_tx_stream + g_tx_stream_len, data, len);
    g_tx_stream_len += len;
    return 0;
}

static int mock_ds_raw_tx(void *ctx, const uint8_t *data, size_t len)
{
    (void)ctx;
    if (g_ds_raw_tx_len + len > sizeof(g_ds_raw_tx))
        return WCP_kNoMemoryErr;
    memcpy(g_ds_raw_tx + g_ds_raw_tx_len, data, len);
    g_ds_raw_tx_len += len;
    return 0;
}

static int mock_ds_proto_tx(void *ctx, const uint8_t *data, size_t len)
{
    struct wcp_iap_ds *ds = (struct wcp_iap_ds *)ctx;
    uint8_t out[WCP_IAP_DS_RX_MAX];
    size_t out_len = 0u;
    CHECK(wcp_iap_ds_wrap_send(ds, data, len, out, sizeof(out), &out_len) == 0);
    return mock_ds_raw_tx(NULL, out, out_len);
}

static int mock_ds_on_data(void *ctx, const uint8_t *data, size_t len)
{
    struct wcp_iap_proto *p = (struct wcp_iap_proto *)ctx;
    return wcp_iap_proto_feed(p, data, len);
}

static int mock_mfi_cert(void *ctx, uint8_t **out_cert, size_t *out_len)
{
    (void)ctx;
    uint8_t *b = (uint8_t *)malloc(64u);
    if (!b) return WCP_kNoMemoryErr;
    for (size_t i = 0u; i < 64u; ++i) b[i] = (uint8_t)(0x30u + i);
    *out_cert = b;
    *out_len = 64u;
    return 0;
}

static int mock_mfi_sig(void *ctx, const uint8_t *dig20, size_t len, uint8_t **out_sig, size_t *out_len)
{
    (void)ctx;
    if (!dig20 || len != 20u) return WCP_kParamErr;
    uint8_t *s = (uint8_t *)malloc(128u);
    if (!s) return WCP_kNoMemoryErr;
    for (size_t i = 0u; i < 128u; ++i)
        s[i] = (uint8_t)(dig20[i % 20u] ^ (uint8_t)i);
    *out_sig = s;
    *out_len = 128u;
    return 0;
}

static void mock_mfi_free(void *ctx, void *ptr)
{
    (void)ctx;
    free(ptr);
}

static void mock_on_ident_ok(void *ctx)
{
    (void)ctx;
    ++g_ident_ok_count;
}

static void mock_on_np(void *ctx, const struct wcp_iap_nowplaying *np)
{
    (void)ctx;
    ++g_np_count;
    g_last_np = *np;
}

static void mock_on_comm(void *ctx, const struct wcp_iap_comm *comm)
{
    (void)ctx;
    ++g_comm_count;
    g_last_comm = *comm;
}

static void mock_on_link_reset(void *ctx)
{
    (void)ctx;
    ++g_link_reset_count;
}

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static size_t wr_tlv(uint8_t *dst, uint16_t id, const void *val, size_t len)
{
    size_t tot = 4u + len;
    dst[0] = (uint8_t)(tot >> 8);
    dst[1] = (uint8_t)(tot & 0xffu);
    dst[2] = (uint8_t)(id >> 8);
    dst[3] = (uint8_t)(id & 0xffu);
    if (len > 0u && val) memcpy(dst + 4u, val, len);
    return tot;
}

static size_t wr_iap_ctrl_pkt(uint8_t *dst, uint8_t seq, uint8_t ack, uint8_t sess,
                              const uint8_t *msg, size_t mlen)
{
    size_t tot = 9u + mlen + 1u;
    dst[0] = 0xffu; dst[1] = 0x5au;
    dst[2] = (uint8_t)(tot >> 8); dst[3] = (uint8_t)(tot & 0xffu);
    dst[4] = 0x40u; dst[5] = seq; dst[6] = ack; dst[7] = sess;
    dst[8] = wcp_iap_checksum(dst, 8u);
    memcpy(dst + 9u, msg, mlen);
    dst[9u + mlen] = wcp_iap_checksum(msg, mlen);
    return tot;
}

static size_t wr_iap_syn(uint8_t *dst, uint8_t ctrl, uint8_t seq, uint8_t ack,
                         uint8_t sess_id, uint8_t sess_ver)
{
    uint8_t pay[13] = {
        0x01u, 0x04u, 0x08u, 0x00u, 0x03u, 0xe8u, 0x00u, 0x64u, 0x03u, 0x03u,
        sess_id, 0x00u, sess_ver
    };
    size_t tot = 9u + sizeof(pay) + 1u;
    dst[0] = 0xffu; dst[1] = 0x5au;
    dst[2] = 0x00u; dst[3] = (uint8_t)tot;
    dst[4] = ctrl; dst[5] = seq; dst[6] = ack; dst[7] = 0x00u;
    dst[8] = wcp_iap_checksum(dst, 8u);
    memcpy(dst + 9u, pay, sizeof(pay));
    dst[9u + sizeof(pay)] = wcp_iap_checksum(pay, sizeof(pay));
    return tot;
}

static size_t wr_iap_syn_dual(uint8_t *dst, uint8_t ctrl, uint8_t seq, uint8_t ack,
                              uint8_t ctrl_id, uint8_t ctrl_ver,
                              uint8_t ft_id, uint8_t ft_ver)
{
    uint8_t pay[16] = {
        0x01u, 0x04u, 0x08u, 0x00u, 0x03u, 0xe8u, 0x00u, 0x64u, 0x03u, 0x03u,
        ctrl_id, 0x00u, ctrl_ver,
        ft_id, 0x01u, ft_ver
    };
    size_t tot = 9u + sizeof(pay) + 1u;
    dst[0] = 0xffu; dst[1] = 0x5au;
    dst[2] = 0x00u; dst[3] = (uint8_t)tot;
    dst[4] = ctrl; dst[5] = seq; dst[6] = ack; dst[7] = 0x00u;
    dst[8] = wcp_iap_checksum(dst, 8u);
    memcpy(dst + 9u, pay, sizeof(pay));
    dst[9u + sizeof(pay)] = wcp_iap_checksum(pay, sizeof(pay));
    return tot;
}

static size_t wr_iap_synack(uint8_t *dst, uint8_t seq, uint8_t ack)
{
    return wr_iap_syn_dual(dst, 0xc0u, seq, ack, 0x01u, 0x02u, 0x02u, 0x01u);
}

static size_t wr_iap_sess_pkt(uint8_t *dst, uint8_t seq, uint8_t ack, uint8_t sess_id,
                              const uint8_t *pay, size_t pay_len)
{
    size_t tot = 9u + pay_len + 1u;
    dst[0] = 0xffu; dst[1] = 0x5au;
    dst[2] = (uint8_t)(tot >> 8); dst[3] = (uint8_t)tot;
    dst[4] = 0x40u; dst[5] = seq; dst[6] = ack; dst[7] = sess_id;
    dst[8] = wcp_iap_checksum(dst, 8u);
    if (pay_len > 0u)
        memcpy(dst + 9u, pay, pay_len);
    dst[9u + pay_len] = wcp_iap_checksum(pay, pay_len);
    return tot;
}

/* Extract the next packet from g_tx_stream starting at *pos; returns 0 on packet, -1 on eof. */
static int pop_tx_pkt(size_t *pos, const uint8_t **pkt_out, size_t *len_out)
{
    if (*pos >= g_tx_stream_len) return -1;
    if (g_tx_stream[*pos] == 0xffu && *pos + 6u <= g_tx_stream_len && g_tx_stream[*pos + 1u] == 0x55u) {
        *pkt_out = g_tx_stream + *pos;
        *len_out = 6u;
        *pos += 6u;
        return 0;
    }
    if (g_tx_stream[*pos] == 0xffu && *pos + 9u <= g_tx_stream_len && g_tx_stream[*pos + 1u] == 0x5au) {
        size_t plen = rd_be16(g_tx_stream + *pos + 2u);
        CHECK(plen >= 9u && *pos + plen <= g_tx_stream_len);
        CHECK(wcp_iap_checksum(g_tx_stream + *pos, 9u) == 0u);
        if (plen > 9u)
            CHECK(wcp_iap_checksum(g_tx_stream + *pos + 9u, plen - 9u) == 0u);
        *pkt_out = g_tx_stream + *pos;
        *len_out = plen;
        *pos += plen;
        return 0;
    }
    return -1;
}

static size_t build_sample_5001(uint8_t *out, size_t cap)
{
    uint8_t md[512], pb[256];
    size_t mo = 0u, po = 0u;

    /* Chinese UTF-8 + embedded newline to verify sanitization */
    const uint8_t pid[8] = { 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u, 0x88u };
    const char *title = "\xe7\xa8\xbb\xe9\xa6\x99\nLive";
    const char *artist = "\xe5\x91\xa8\xe6\x9d\xb0\xe4\xbc\xa6\r\n";
    const char *album = "\xe9\xad\x94\xe6\x9d\xb0\xe5\xba\xa7";
    const uint8_t dur[4] = { 0x00u, 0x03u, 0x76u, 0xf8u }; /* 227064 ms */

    mo += wr_tlv(md + mo, 0u, pid, 8u);
    mo += wr_tlv(md + mo, 1u, title, strlen(title) + 1u);
    mo += wr_tlv(md + mo, 4u, dur, 4u);
    mo += wr_tlv(md + mo, 6u, album, strlen(album) + 1u);
    mo += wr_tlv(md + mo, 12u, artist, strlen(artist) + 1u);
    mo += wr_tlv(md + mo, 16u, "Pop", 4u);
    mo += wr_tlv(md + mo, 18u, "Jay", 4u);

    const uint8_t status = 1u; /* Playing */
    const uint8_t elap[4] = { 0x00u, 0x00u, 0x30u, 0xd4u }; /* 12500 ms */
    const uint8_t shuf = 1u;   /* Songs */
    const uint8_t rep = 2u;    /* All */
    const char *app = "QQ\xe9\x9f\xb3\xe4\xb9\x90";

    po += wr_tlv(pb + po, 0u, &status, 1u);
    po += wr_tlv(pb + po, 1u, elap, 4u);
    po += wr_tlv(pb + po, 5u, &shuf, 1u);
    po += wr_tlv(pb + po, 6u, &rep, 1u);
    po += wr_tlv(pb + po, 7u, app, strlen(app) + 1u);

    size_t off = 6u;
    off += wr_tlv(out + off, 0u, md, mo);
    off += wr_tlv(out + off, 1u, pb, po);
    CHECK(off <= cap);
    out[0] = 0x40u; out[1] = 0x40u;
    out[2] = (uint8_t)(off >> 8); out[3] = (uint8_t)(off & 0xffu);
    out[4] = 0x50u; out[5] = 0x01u;
    return off;
}

static int test_crypto_records(void)
{
    uint8_t key[32];
    for (unsigned i = 0u; i < 32u; ++i) key[i] = (uint8_t)(0x40u + i);
    uint64_t tx_n = 0ULL, rx_n = 0ULL;
    const uint8_t pt[14] = { 0x40, 0x40, 0, 14, 0x50, 0x01, 0, 4, 0, 0, 1, 2, 3, 4 };
    uint8_t rec[128], out[128];
    size_t rlen = 0u, olen = 0u;

    if (wcp_iap_record_encrypt(key, &tx_n, pt, sizeof(pt), rec, sizeof(rec), &rlen) != 0)
        return -1;
    if (tx_n != 1ULL || rlen != 2u + sizeof(pt) + 16u || rec[0] != sizeof(pt) || rec[1] != 0u)
        return -2;
    if (wcp_iap_record_decrypt(key, &rx_n, rec, rlen, out, sizeof(out), &olen) != 0)
        return -3;
    if (rx_n != 1ULL || olen != sizeof(pt) || memcmp(out, pt, sizeof(pt)) != 0)
        return -4;

    /* Tamper tag -> auth err without advancing nonce */
    rec[rlen - 1u] ^= 0x01u;
    if (wcp_iap_record_decrypt(key, &rx_n, rec, rlen, out, sizeof(out), &olen) != WCP_kAuthenticationErr)
        return -5;
    if (rx_n != 1ULL)
        return -6;
    /* Oversized length rejected */
    rec[0] = 0xffu; rec[1] = 0x7fu;
    if (wcp_iap_record_decrypt(key, &rx_n, rec, rlen, out, sizeof(out), &olen) != WCP_kSizeErr)
        return -7;

    /* Candidate selection on record 0: matches index 2 and rejects all-wrong candidates */
    struct wcp_iap_key_pair cands[4];
    for (unsigned i = 0u; i < 4u; ++i) {
        memset(cands[i].read_key, (int)(0x10u + i * 0x11u), WCP_KEY_LEN);
        memset(cands[i].write_key, (int)(0x20u + i * 0x11u), WCP_KEY_LEN);
    }
    uint64_t cand_tx_n = 0ULL;
    CHECK(wcp_iap_record_encrypt(cands[2].read_key, &cand_tx_n, pt, sizeof(pt),
                                 rec, sizeof(rec), &rlen) == 0);
    unsigned matched_idx = 99u;
    memset(out, 0, sizeof(out));
    olen = 0u;
    if (wcp_iap_record_decrypt_select(cands, 4u, rec, rlen, out, sizeof(out), &olen, &matched_idx) != 0 ||
        matched_idx != 2u || olen != sizeof(pt) || memcmp(out, pt, sizeof(pt)) != 0)
        return -8;
    rec[rlen - 1u] ^= 0x80u;
    if (wcp_iap_record_decrypt_select(cands, 4u, rec, rlen, out, sizeof(out), &olen, &matched_idx) != WCP_kAuthenticationErr)
        return -9;
    return 0;
}

static int test_builders_cfg_and_merge(void)
{
    uint8_t ident[640];
    size_t ilen = wcp_iap_build_ident_1d01(ident, sizeof(ident));
    if (ilen < 64u || ident[0] != 0x40u || ident[1] != 0x40u ||
        rd_be16(ident + 2u) != ilen || rd_be16(ident + 4u) != 0x1d01u)
        return -10;

    /* Parse iap2.cfg + dio_manager.json text and verify TLV IDs in 0x1D01 */
    struct wcp_iap_ident_cfg cfg;
    wcp_iap_ident_cfg_defaults(&cfg);
    CHECK(strcmp(cfg.name, "AUDI MMI") == 0);
    CHECK(strcmp(cfg.model, "CLU8P_MMX2_AU_CN_G21_013PROD") == 0);
    static const char k_iap2_cfg[] =
        "# stock header\n"
        "[accessory]\n"
        "name = \"AUDI MMI\"\n"
        "model = \"CLU8P_TEST_MODEL\"\n"
        "manufacturer = \"AISIN\"\n"
        "serial = \"SYNTHETIC00001\"\n"
        "hardware_version = \"1.0.2\"\n"
        "current_language = \"en\"\n"
        "supported_languages = \"en,fr,de\"\n"
        "[transport]\n"
        "name = Lightning Connector\n"
        "[location]\n"
        "name = Location\n";
    static const char k_dio_json[] = "{ \"firmwareVersion\" : \"0916.2\" }\n";
    wcp_iap_parse_iap2_cfg_text(k_iap2_cfg, strlen(k_iap2_cfg), &cfg);
    wcp_iap_parse_dio_json_text(k_dio_json, strlen(k_dio_json), &cfg);
    CHECK(strcmp(cfg.name, "AUDI MMI") == 0);
    CHECK(strcmp(cfg.model, "CLU8P_TEST_MODEL") == 0);
    CHECK(strcmp(cfg.serial, "SYNTHETIC00001") == 0);
    CHECK(strcmp(cfg.fw_version, "0916.2") == 0);
    CHECK(strcmp(cfg.hw_version, "1.0.2") == 0);
    ilen = wcp_iap_build_ident_1d01_cfg(&cfg, ident, sizeof(ident));
    CHECK(ilen > 64u);

    /* Walk 0x1D01 TLVs to check param IDs, 0x4157..0x4159 / 0x5200..0x5204 msg tables, Param 30, and lang splits */
    size_t off = 6u;
    int saw_p1 = 0, saw_p3 = 0, saw_p4 = 0, saw_p6 = 0, saw_p7 = 0, p13_cnt = 0, saw_p24 = 0, saw_p30 = 0;
    uint16_t p24_id = 0u, p30_id = 0u;
    while (off + 4u <= ilen) {
        uint16_t plen = rd_be16(ident + off);
        uint16_t pid = rd_be16(ident + off + 2u);
        CHECK(plen >= 4u && off + plen <= ilen);
        const char *pv = (const char *)(ident + off + 4u);
        const uint8_t *pbv = ident + off + 4u;
        size_t pvlen = (size_t)plen - 4u;
        if (pid == 1u) { CHECK(strcmp(pv, "CLU8P_TEST_MODEL") == 0); saw_p1 = 1; }
        if (pid == 3u) { CHECK(strcmp(pv, "SYNTHETIC00001") == 0); saw_p3 = 1; }
        if (pid == 4u) { CHECK(strcmp(pv, "0916.2") == 0); saw_p4 = 1; }
        if (pid == 6u) {
            int has_4154 = 0, has_4156 = 0, has_4157 = 0, has_4159 = 0;
            int has_415b = 0, has_415c = 0, has_415d = 0, has_415f = 0, has_4160 = 0;
            int has_4170 = 0, has_5200 = 0, has_5203 = 0;
            for (size_t i = 0u; i + 2u <= pvlen; i += 2u) {
                uint16_t mid = rd_be16(pbv + i);
                if (mid == 0x4154u) has_4154 = 1;
                if (mid == 0x4156u) has_4156 = 1;
                if (mid == 0x4157u) has_4157 = 1;
                if (mid == 0x4159u) has_4159 = 1;
                if (mid == 0x415bu) has_415b = 1;
                if (mid == 0x415cu) has_415c = 1;
                if (mid == 0x415du) has_415d = 1;
                if (mid == 0x415fu) has_415f = 1;
                if (mid == 0x4160u) has_4160 = 1;
                if (mid == 0x4170u) has_4170 = 1;
                if (mid == 0x5200u) has_5200 = 1;
                if (mid == 0x5203u) has_5203 = 1;
            }
            CHECK(has_4154 && has_4156 && has_4157 && has_4159 &&
                  has_415b && has_415c && has_415d && has_415f && has_4160 &&
                  has_4170 && has_5200 && has_5203);
            saw_p6 = 1;
        }
        if (pid == 7u) {
            int has_4155 = 0, has_4158 = 0, has_4171 = 0, has_4e0b = 0, has_5201 = 0, has_5202 = 0, has_5204 = 0;
            for (size_t i = 0u; i + 2u <= pvlen; i += 2u) {
                uint16_t mid = rd_be16(pbv + i);
                if (mid == 0x4155u) has_4155 = 1;
                if (mid == 0x4158u) has_4158 = 1;
                if (mid == 0x4171u) has_4171 = 1;
                if (mid == 0x4e0bu) has_4e0b = 1;
                if (mid == 0x5201u) has_5201 = 1;
                if (mid == 0x5202u) has_5202 = 1;
                if (mid == 0x5204u) has_5204 = 1;
            }
            CHECK(has_4155 && has_4158 && has_4171 && has_4e0b && has_5201 && has_5202 && has_5204);
            saw_p7 = 1;
        }
        if (pid == 13u) { ++p13_cnt; }
        if (pid == 24u) {
            saw_p24 = 1;
            if (pvlen >= 6u && rd_be16(pbv + 2u) == 0u)
                p24_id = rd_be16(pbv + 4u);
        }
        if (pid == 30u) {
            static const uint16_t k_exp_caps[7] = { 256u, 256u, 256u, 256u, 6u, 256u, 6u };
            size_t soff = 0u;
            int seen_subs = 0;
            while (soff + 4u <= pvlen) {
                uint16_t slen = rd_be16(pbv + soff);
                uint16_t sid = rd_be16(pbv + soff + 2u);
                CHECK(slen >= 4u && soff + slen <= pvlen);
                const uint8_t *sv = pbv + soff + 4u;
                size_t svlen = (size_t)slen - 4u;
                if (sid == 0u) { CHECK(svlen == 2u); p30_id = rd_be16(sv); CHECK(p30_id == WCP_IAP_RGI_COMP_ID); }
                else if (sid == 1u) { CHECK(strcmp((const char *)sv, "RouteGuidanceDisplayComponent") == 0); }
                else if (sid >= 2u && sid <= 8u) { CHECK(svlen == 2u && rd_be16(sv) == k_exp_caps[sid - 2u]); }
                seen_subs |= (1 << sid);
                soff += slen;
            }
            CHECK(soff == pvlen && seen_subs == 0x1ff);
            saw_p30 = 1;
        }
        off += plen;
    }
    CHECK(off == ilen && saw_p1 && saw_p3 && saw_p4 && saw_p6 && saw_p7 && p13_cnt == 3 && saw_p24 && saw_p30 && p24_id != p30_id);

    uint8_t sub[160];
    size_t slen = wcp_iap_build_start_nowplaying_5000(sub, sizeof(sub));
    if (slen < 20u || rd_be16(sub + 2u) != slen || rd_be16(sub + 4u) != 0x5000u)
        return -11;
    /* Verify sub-TLV 26 (MediaItemArtworkFileTransferIdentifier) is subscribed in 0x5000 param 0 */
    {
        uint16_t p0len = rd_be16(sub + 6u);
        CHECK(rd_be16(sub + 8u) == 0u && 6u + p0len <= slen);
        int saw_art_id = 0;
        for (size_t so = 10u; so + 4u <= 6u + p0len; so += rd_be16(sub + so)) {
            if (rd_be16(sub + so + 2u) == 26u)
                saw_art_id = 1;
        }
        CHECK(saw_art_id == 1);
    }

    uint8_t stop[16];
    if (wcp_iap_build_stop_nowplaying_5002(stop, sizeof(stop)) != 6u || rd_be16(stop + 4u) != 0x5002u)
        return -12;

    uint8_t msg[1024];
    size_t mlen = build_sample_5001(msg, sizeof(msg));
    struct wcp_iap_nowplaying np;
    if (wcp_iap_parse_nowplaying_5001(msg, mlen, &np) != 0)
        return -13;
    uint32_t exp_mask = WCP_NP_PERSIST_ID | WCP_NP_TITLE | WCP_NP_DURATION | WCP_NP_ALBUM |
                        WCP_NP_ARTIST | WCP_NP_GENRE | WCP_NP_COMPOSER | WCP_NP_STATUS |
                        WCP_NP_ELAPSED | WCP_NP_SHUFFLE | WCP_NP_REPEAT | WCP_NP_APPNAME;
    if (np.present_mask != exp_mask ||
        np.persistent_id != 0x1122334455667788ULL ||
        strcmp(np.title, "\xe7\xa8\xbb\xe9\xa6\x99 Live") != 0 ||
        strcmp(np.artist, "\xe5\x91\xa8\xe6\x9d\xb0\xe4\xbc\xa6  ") != 0 ||
        np.duration_ms != 227064u || np.elapsed_ms != 12500u ||
        np.status != 1u || np.shuffle != 1u || np.repeat != 2u)
        return -14;

    /* Cumulative merge test: delta elapsed preserves title/artist; new persistent_id clears old track */
    struct wcp_iap_nowplaying cur_np;
    memset(&cur_np, 0, sizeof(cur_np));
    wcp_iap_merge_nowplaying(&cur_np, &np);

    uint8_t delta[64], pb[16];
    const uint8_t elap2[4] = { 0, 0, 0x4eu, 0x20u }; /* 20000 ms */
    size_t po = wr_tlv(pb, 1u, elap2, 4u);
    size_t doff = 6u + wr_tlv(delta + 6u, 1u, pb, po);
    delta[0] = 0x40u; delta[1] = 0x40u;
    delta[2] = (uint8_t)(doff >> 8); delta[3] = (uint8_t)doff;
    delta[4] = 0x50u; delta[5] = 0x01u;
    struct wcp_iap_nowplaying dnp;
    if (wcp_iap_parse_nowplaying_5001(delta, doff, &dnp) != 0 ||
        dnp.present_mask != WCP_NP_ELAPSED || dnp.elapsed_ms != 20000u)
        return -16;
    wcp_iap_merge_nowplaying(&cur_np, &dnp);
    CHECK((cur_np.present_mask & (WCP_NP_TITLE | WCP_NP_ARTIST | WCP_NP_ELAPSED)) ==
          (WCP_NP_TITLE | WCP_NP_ARTIST | WCP_NP_ELAPSED));
    CHECK(strcmp(cur_np.title, "\xe7\xa8\xbb\xe9\xa6\x99 Live") == 0);
    CHECK(cur_np.elapsed_ms == 20000u);

    char pps[2048];
    size_t plen = wcp_iap_format_nowplaying_pps(&cur_np, pps, sizeof(pps));
    if (plen == 0u ||
        !strstr(pps, "MediaItemTitle::\xe7\xa8\xbb\xe9\xa6\x99 Live\n") ||
        !strstr(pps, "MediaItemPlaybackDurationInMilliseconds::227564\n") ||
        !strstr(pps, "PlaybackStatus::Playing\n") ||
        !strstr(pps, "PlaybackElapsedTimeInMilliseconds::20350\n") ||
        !strstr(pps, "PlaybackShuffleMode::Songs\n") ||
        !strstr(pps, "PlaybackRepeatMode::All\n") ||
        !strstr(pps, "PlaybackAppName::QQ\xe9\x9f\xb3\xe4\xb9\x90\n"))
        return -15;

    /* Single-key elapsed-only delta + +350ms lead / duration clamp / paused no-op */
    plen = wcp_iap_format_nowplaying_elapsed_pps(&cur_np, pps, sizeof(pps));
    CHECK(plen > 0u && strcmp(pps, "PlaybackElapsedTimeInMilliseconds::20350\n") == 0);

    struct wcp_iap_nowplaying edge_np;
    memset(&edge_np, 0, sizeof(edge_np));
    edge_np.present_mask = WCP_NP_STATUS | WCP_NP_ELAPSED | WCP_NP_DURATION;
    edge_np.duration_ms = 227064u;
    edge_np.status = 1u; /* Playing, elapsed=0 -> untouched */
    edge_np.elapsed_ms = 0u;
    CHECK(wcp_iap_format_nowplaying_elapsed_pps(&edge_np, pps, sizeof(pps)) > 0u &&
          strcmp(pps, "PlaybackElapsedTimeInMilliseconds::0\n") == 0);

    edge_np.elapsed_ms = 226800u; /* Playing near end -> 227150 <= adjusted dur 227564 */
    CHECK(wcp_iap_format_nowplaying_elapsed_pps(&edge_np, pps, sizeof(pps)) > 0u &&
          strcmp(pps, "PlaybackElapsedTimeInMilliseconds::227150\n") == 0);

    edge_np.elapsed_ms = 227450u; /* Playing past adjusted dur -> clamped to 227564 */
    CHECK(wcp_iap_format_nowplaying_elapsed_pps(&edge_np, pps, sizeof(pps)) > 0u &&
          strcmp(pps, "PlaybackElapsedTimeInMilliseconds::227564\n") == 0);

    /* Real-car F1 track case: 193657 ms -> 194157 ms (194 s, matches iOS -3:05) */
    edge_np.duration_ms = 193657u;
    edge_np.elapsed_ms = 9000u;
    CHECK(wcp_iap_format_nowplaying_pps(&edge_np, pps, sizeof(pps)) > 0u &&
          strstr(pps, "MediaItemPlaybackDurationInMilliseconds::194157\n") != NULL);

    edge_np.status = 2u; /* Paused -> untouched */
    edge_np.elapsed_ms = 20000u;
    CHECK(wcp_iap_format_nowplaying_elapsed_pps(&edge_np, pps, sizeof(pps)) > 0u &&
          strcmp(pps, "PlaybackElapsedTimeInMilliseconds::20000\n") == 0);

    /* Next track persistent_id changes -> clears stale album/artist/duration and emits empty keys in PPS */
    struct wcp_iap_nowplaying next_trk;
    memset(&next_trk, 0, sizeof(next_trk));
    next_trk.present_mask = WCP_NP_PERSIST_ID | WCP_NP_TITLE;
    next_trk.persistent_id = 0x9988776655443322ULL;
    strcpy(next_trk.title, "Track Two");
    wcp_iap_merge_nowplaying(&cur_np, &next_trk);
    CHECK(cur_np.artist[0] == '\0' && cur_np.album[0] == '\0' && cur_np.duration_ms == 0u);
    CHECK((cur_np.present_mask & (WCP_NP_ARTIST | WCP_NP_ALBUM | WCP_NP_DURATION)) ==
          (WCP_NP_ARTIST | WCP_NP_ALBUM | WCP_NP_DURATION));
    CHECK(strcmp(cur_np.title, "Track Two") == 0);
    CHECK(strcmp(cur_np.app_name, "QQ\xe9\x9f\xb3\xe4\xb9\x90") == 0);
    plen = wcp_iap_format_nowplaying_pps(&cur_np, pps, sizeof(pps));
    CHECK(plen > 0u &&
          strstr(pps, "MediaItemTitle::Track Two\n") != NULL &&
          strstr(pps, "MediaItemArtist::\n") != NULL &&
          strstr(pps, "MediaItemAlbumTitle::\n") != NULL &&
          strstr(pps, "MediaItemPlaybackDurationInMilliseconds::0\n") != NULL &&
          strstr(pps, "PlaybackAppName::QQ\xe9\x9f\xb3\xe4\xb9\x90\n") != NULL);

    /* Title-only track change (without persistent_id) also clears stale artist/album */
    struct wcp_iap_nowplaying meta_fill, next_title_only;
    memset(&meta_fill, 0, sizeof(meta_fill));
    meta_fill.present_mask = WCP_NP_ARTIST | WCP_NP_ALBUM;
    strcpy(meta_fill.artist, "Artist Two");
    strcpy(meta_fill.album, "Album Two");
    wcp_iap_merge_nowplaying(&cur_np, &meta_fill);
    memset(&next_title_only, 0, sizeof(next_title_only));
    next_title_only.present_mask = WCP_NP_TITLE;
    strcpy(next_title_only.title, "Track Three");
    wcp_iap_merge_nowplaying(&cur_np, &next_title_only);
    CHECK(cur_np.artist[0] == '\0' && cur_np.album[0] == '\0');
    plen = wcp_iap_format_nowplaying_pps(&cur_np, pps, sizeof(pps));
    CHECK(plen > 0u &&
          strstr(pps, "MediaItemTitle::Track Three\n") != NULL &&
          strstr(pps, "MediaItemArtist::\n") != NULL &&
          strstr(pps, "MediaItemAlbumTitle::\n") != NULL);

    /* Clear PPS */
    wcp_iap_format_nowplaying_clear_pps(pps, sizeof(pps));
    if (!strstr(pps, "PlaybackStatus::Stopped\n") || !strstr(pps, "MediaItemTitle::\n"))
        return -18;
    return 0;
}

static int test_bplist_and_datastream(const char *dump_path)
{
    /* 1. bplist00 roundtrip for short (5B), medium (32B), and large (400B) payloads */
    uint8_t sample_in[400], bp[512];
    for (size_t i = 0u; i < sizeof(sample_in); ++i)
        sample_in[i] = (uint8_t)(i ^ 0x5au);

    const size_t lens[3] = { 6u, 32u, 400u };
    for (unsigned li = 0u; li < 3u; ++li) {
        size_t slen = lens[li];
        size_t blen = 0u;
        CHECK(wcp_iap_bplist_wrap_data(sample_in, slen, bp, sizeof(bp), &blen) == 0);
        const uint8_t *ext = NULL;
        size_t elen = 0u;
        CHECK(wcp_iap_bplist_extract_data(bp, blen, &ext, &elen) == 0);
        CHECK(elen == slen && memcmp(ext, sample_in, slen) == 0);
        if (li == 2u && dump_path) {
            FILE *fp = fopen(dump_path, "wb");
            CHECK(fp != NULL);
            CHECK(fwrite(bp, 1u, blen, fp) == blen);
            fclose(fp);
        }
    }

    /* Corrupt bplist rejected cleanly */
    bp[bp[0] == 'b' ? 7 : 0] = 'X';
    const uint8_t *bad_ext = NULL;
    size_t bad_len = 0u;
    CHECK(wcp_iap_bplist_extract_data(bp, 64u, &bad_ext, &bad_len) != 0);

    /* 2. DataHeader auto-detection */
    uint8_t sync_hdr[32];
    memset(sync_hdr, 0, sizeof(sync_hdr));
    memcpy(sync_hdr + 4u, "sync", 4u);
    int incl = -1;
    CHECK(wcp_iap_ds_detect_header(sync_hdr, sizeof(sync_hdr), &incl) == 1 && incl == 0);
    sync_hdr[3] = 32u;
    incl = -1;
    CHECK(wcp_iap_ds_detect_header(sync_hdr, sizeof(sync_hdr), &incl) == 1 && incl == 1);

    uint8_t raw_detect[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };
    CHECK(wcp_iap_ds_detect_header(raw_detect, sizeof(raw_detect), &incl) == 0);

    /* 3. End-to-end DataStream + iAP2 handshake with chunk splitting */
    struct wcp_iap_ds ds_rx;
    wcp_iap_ds_init(&ds_rx);
    ds_rx.active = 1;
    ds_rx.size_incl_hdr = 0;

    struct wcp_iap_proto p;
    struct wcp_iap_proto_ops pops;
    memset(&pops, 0, sizeof(pops));
    pops.log_fn = test_log;
    pops.tx_bytes = mock_ds_proto_tx;
    pops.mfi_copy_cert = mock_mfi_cert;
    pops.mfi_create_sig = mock_mfi_sig;
    pops.mfi_free = mock_mfi_free;
    pops.on_ident_accepted = mock_on_ident_ok;
    pops.on_nowplaying = mock_on_np;
    wcp_iap_proto_init(&p, &pops, &ds_rx);

    g_ds_raw_tx_len = 0u;
    g_ident_ok_count = 0;
    g_np_count = 0;
    g_log_len = 0u;

    /* Peer helper builds a DataStream frame */
    struct wcp_iap_ds peer_ds;
    wcp_iap_ds_init(&peer_ds);
    peer_ds.active = 1;
    peer_ds.size_incl_hdr = 0;
    memcpy(peer_ds.tx_cmd, "iap2", 4u);

    uint8_t wire[2048];
    size_t woff = 0u;
    /* Frame 0: sync seqno=0x1122334455667788 */
    memset(wire, 0, 32u);
    memcpy(wire + 4u, "sync", 4u);
    memcpy(wire + 16u, "iap2", 4u);
    wire[20] = 0x11u; wire[21] = 0x22u; wire[22] = 0x33u; wire[23] = 0x44u;
    wire[24] = 0x55u; wire[25] = 0x66u; wire[26] = 0x77u; wire[27] = 0x88u;
    woff = 32u;
    /* Frame 1: send(Detect) */
    size_t fl = 0u;
    CHECK(wcp_iap_ds_wrap_send(&peer_ds, raw_detect, 6u, wire + woff, sizeof(wire) - woff, &fl) == 0);
    woff += fl;

    CHECK(wcp_iap_ds_detect_header(wire, woff, &incl) == 1 && incl == 0);
    /* Feed split in 17-byte chunks */
    for (size_t pos = 0u; pos < woff; pos += 17u) {
        size_t take = (woff - pos < 17u) ? (woff - pos) : 17u;
        CHECK(wcp_iap_ds_feed(&ds_rx, wire + pos, take, mock_ds_raw_tx, mock_ds_on_data, &p, test_log) == 0);
    }

    /* Check peer-side DataStream capture: rply (sync seqno echoed, cmd zeroed), sync(detect), sync(SYN v2) */
    CHECK(g_ds_raw_tx_len > 64u);
    CHECK(memcmp(g_ds_raw_tx + 4u, "rply", 4u) == 0);
    CHECK(g_ds_raw_tx[16] == 0u && g_ds_raw_tx[17] == 0u &&
          g_ds_raw_tx[18] == 0u && g_ds_raw_tx[19] == 0u);
    CHECK(g_ds_raw_tx[20] == 0x11u && g_ds_raw_tx[27] == 0x88u);

    /* Consume all emitted frames (rply and sync) with a receiver DataStream decoder */
    size_t rpos = 0u;
    int rply_cnt = 0, sync_cnt = 0;
    g_tx_stream_len = 0u;
    while (rpos + 32u <= g_ds_raw_tx_len) {
        uint32_t psz = rd_be32(g_ds_raw_tx + rpos);
        CHECK(rpos + 32u + psz <= g_ds_raw_tx_len);
        if (memcmp(g_ds_raw_tx + rpos + 4u, "rply", 4u) == 0) {
            CHECK(g_ds_raw_tx[rpos + 16u] == 0u && g_ds_raw_tx[rpos + 17u] == 0u &&
                  g_ds_raw_tx[rpos + 18u] == 0u && g_ds_raw_tx[rpos + 19u] == 0u);
            ++rply_cnt;
        } else {
            CHECK(memcmp(g_ds_raw_tx + rpos + 4u, "sync", 4u) == 0);
            CHECK(memcmp(g_ds_raw_tx + rpos + 16u, "iap2", 4u) == 0);
            const uint8_t *inner = NULL;
            size_t il = 0u;
            CHECK(wcp_iap_bplist_extract_data(g_ds_raw_tx + rpos + 32u, psz, &inner, &il) == 0);
            CHECK(g_tx_stream_len + il <= sizeof(g_tx_stream));
            memcpy(g_tx_stream + g_tx_stream_len, inner, il);
            g_tx_stream_len += il;
            ++sync_cnt;
        }
        rpos += 32u + psz;
    }
    CHECK(rpos == g_ds_raw_tx_len && rply_cnt >= 2 && sync_cnt >= 2);

    size_t tpos = 0u;
    const uint8_t *pkt = NULL;
    size_t plen = 0u;
    CHECK(pop_tx_pkt(&tpos, &pkt, &plen) == 0 && plen == 6u);
    CHECK(pop_tx_pkt(&tpos, &pkt, &plen) == 0 && pkt[4] == 0x80u && pkt[5] == 1u &&
          plen == 26u && pkt[21] == 0x02u && pkt[23] == 0x01u);
    CHECK(pop_tx_pkt(&tpos, &pkt, &plen) == -1);
    CHECK(memcmp(ds_rx.tx_cmd, "iap2", 4u) == 0);

    /* Feed an incoming rply frame (with non-zero hdr16 tail) and verify IAP_DS_RPLY logging */
    uint8_t rply_in[32];
    memset(rply_in, 0, sizeof(rply_in));
    memcpy(rply_in + 4u, "rply", 4u);
    rply_in[28] = 0xdeu; rply_in[29] = 0xadu; rply_in[30] = 0xbeu; rply_in[31] = 0xefu;
    g_log_len = 0u;
    CHECK(wcp_iap_ds_feed(&ds_rx, rply_in, sizeof(rply_in), mock_ds_raw_tx, mock_ds_on_data, &p, test_log) == 0);
    CHECK(strstr(g_log_buf, "IAP_DS_RPLY seq=0 pay=0 hdr16=000000000000000000000000deadbeef") != NULL);

    /* 4. Multi-format bplist00 wrappers (fmt=0 params.data, fmt=1 data, fmt=2 type=iAPSendMessage) */
    uint8_t big_in[300];
    for (size_t i = 0u; i < sizeof(big_in); ++i)
        big_in[i] = (uint8_t)((i * 7u + 3u) & 0xffu);
    static const int k_fmts[3] = {
        WCP_IAP_DS_FMT_PARAMS_DATA,
        WCP_IAP_DS_FMT_FLAT_DATA,
        WCP_IAP_DS_FMT_IAP_SEND
    };
    const uint8_t *k_vecs[2] = { raw_detect, big_in };
    const size_t k_vlens[2] = { sizeof(raw_detect), sizeof(big_in) };
    for (unsigned fi = 0u; fi < 3u; ++fi) {
        for (unsigned vi = 0u; vi < 2u; ++vi) {
            uint8_t fbp[1024];
            size_t fblen = 0u;
            CHECK(wcp_iap_bplist_wrap_fmt(k_fmts[fi], k_vecs[vi], k_vlens[vi], fbp, sizeof(fbp), &fblen) == 0);
            const uint8_t *fext = NULL;
            size_t felen = 0u;
            CHECK(wcp_iap_bplist_extract_data(fbp, fblen, &fext, &felen) == 0);
            CHECK(felen == k_vlens[vi] && memcmp(fext, k_vecs[vi], felen) == 0);
            printf("BPLIST_CHECK %d %u ", k_fmts[fi], (unsigned)k_vlens[vi]);
            for (size_t hi = 0u; hi < fblen; ++hi)
                printf("%02x", (unsigned)fbp[hi]);
            printf("\n");
        }
    }
    size_t bad_blen = 0u;
    CHECK(wcp_iap_bplist_wrap_fmt(99, raw_detect, sizeof(raw_detect), bp, sizeof(bp), &bad_blen) != 0);

    /* 5. wcp_iap_ds_wrap_send with fmt=2 (iAPSendMessage) + cmd="cmnd" */
    struct wcp_iap_ds ds_cmnd;
    wcp_iap_ds_init(&ds_cmnd);
    ds_cmnd.active = 1;
    ds_cmnd.size_incl_hdr = 1;
    ds_cmnd.raw_payload = 0;
    ds_cmnd.tx_fmt = WCP_IAP_DS_FMT_IAP_SEND;
    memcpy(ds_cmnd.tx_cmd, "cmnd", 4u);
    uint8_t cmnd_frame[256];
    size_t cmnd_len = 0u;
    CHECK(wcp_iap_ds_wrap_send(&ds_cmnd, raw_detect, sizeof(raw_detect), cmnd_frame, sizeof(cmnd_frame), &cmnd_len) == 0);
    CHECK(rd_be32(cmnd_frame) == (uint32_t)cmnd_len);
    CHECK(memcmp(cmnd_frame + 4u, "sync", 4u) == 0 && memcmp(cmnd_frame + 16u, "cmnd", 4u) == 0);
    const uint8_t *cmnd_inner = NULL;
    size_t cmnd_ilen = 0u;
    CHECK(wcp_iap_bplist_extract_data(cmnd_frame + 32u, cmnd_len - 32u, &cmnd_inner, &cmnd_ilen) == 0);
    CHECK(cmnd_ilen == sizeof(raw_detect) && memcmp(cmnd_inner, raw_detect, cmnd_ilen) == 0);

    /* 6. sendMessageAsIs=1 mode: 32B DataHeader (size_incl_hdr=1, sync/comm) + raw iAP2 bytes (no bplist00) */
    struct wcp_iap_ds peer_raw, ds_raw;
    wcp_iap_ds_init(&peer_raw);
    peer_raw.active = 1;
    peer_raw.size_incl_hdr = 1;
    peer_raw.raw_payload = 1;

    uint8_t raw_frame[64];
    size_t raw_flen = 0u;
    CHECK(wcp_iap_ds_wrap_send(&peer_raw, raw_detect, 6u, raw_frame, sizeof(raw_frame), &raw_flen) == 0);
    CHECK(raw_flen == 38u && rd_be32(raw_frame) == 38u);
    CHECK(memcmp(raw_frame + 4u, "sync", 4u) == 0 && memcmp(raw_frame + 16u, "comm", 4u) == 0);
    CHECK(memcmp(raw_frame + 32u, raw_detect, 6u) == 0);

    wcp_iap_ds_init(&ds_raw);
    ds_raw.active = 1;
    ds_raw.size_incl_hdr = 1;
    ds_raw.raw_payload = 1;
    wcp_iap_proto_init(&p, &pops, &ds_raw);
    g_ds_raw_tx_len = 0u;
    g_log_len = 0u;
    CHECK(wcp_iap_ds_feed(&ds_raw, raw_frame, raw_flen, mock_ds_raw_tx, mock_ds_on_data, &p, test_log) == 0);
    CHECK(strstr(g_log_buf, "IAP_DS_RAW_RX pay=6 head=ff550200ee10") != NULL);

    /* Expect 32B rply + 38B sync(Detect) + 58B sync(dual-session SYN) */
    CHECK(g_ds_raw_tx_len == 32u + 38u + 58u);
    CHECK(rd_be32(g_ds_raw_tx) == 32u && memcmp(g_ds_raw_tx + 4u, "rply", 4u) == 0);
    CHECK(rd_be32(g_ds_raw_tx + 32u) == 38u && memcmp(g_ds_raw_tx + 36u, "sync", 4u) == 0 &&
          memcmp(g_ds_raw_tx + 64u, raw_detect, 6u) == 0);
    CHECK(rd_be32(g_ds_raw_tx + 70u) == 58u && memcmp(g_ds_raw_tx + 74u, "sync", 4u) == 0 &&
          g_ds_raw_tx[102u + 4u] == 0x80u && g_ds_raw_tx[102u + 21u] == 0x02u &&
          g_ds_raw_tx[102u + 22u] == 0x02u && g_ds_raw_tx[102u + 23u] == 0x01u);
    return 0;
}

static int test_proto_full_and_skip_auth(void)
{
    struct wcp_iap_proto p;
    struct wcp_iap_proto_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.log_fn = test_log;
    ops.tx_bytes = mock_tx_bytes;
    ops.mfi_copy_cert = mock_mfi_cert;
    ops.mfi_create_sig = mock_mfi_sig;
    ops.mfi_free = mock_mfi_free;
    ops.on_ident_accepted = mock_on_ident_ok;
    ops.on_nowplaying = mock_on_np;

    /* Path A: Full Detect -> SYN(v2) -> SYN+ACK -> 0xAA00..0xAA05 -> 0x1D00..0x1D02 -> 0x5000 -> 0x5001 */
    g_tx_stream_len = 0u; g_ident_ok_count = 0; g_np_count = 0; g_log_len = 0u;
    wcp_iap_proto_init(&p, &ops, NULL);
    static const uint8_t detect[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };
    /* Feed split across 2 chunks */
    wcp_iap_proto_feed(&p, detect, 3u);
    wcp_iap_proto_feed(&p, detect + 3u, 3u);

    size_t pos = 0u;
    const uint8_t *pkt = NULL;
    size_t plen = 0u;
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 6u); /* echoed detect */
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && pkt[4] == 0x80u && pkt[5] == 1u &&
          plen == 26u && pkt[21] == 0x02u && pkt[23] == 0x01u); /* dual-session SYN */
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == -1);

    uint8_t rx[1200];
    size_t rxn = wr_iap_synack(rx, 10u, 1u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(p.link_up == 1);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && pkt[4] == 0x40u && plen == 9u && pkt[6] == 10u);

    /* 0xAA00 */
    uint8_t m_aa00[6] = { 0x40u, 0x40u, 0x00u, 0x06u, 0xaa, 0x00 };
    rxn = wr_iap_ctrl_pkt(rx, 11u, 1u, 1u, m_aa00, 6u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 11u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 2u && rd_be16(pkt + 13u) == 0xaa01u);

    /* Duplicate seq 11 should ACK again but NOT emit another 0xAA01 */
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 11u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == -1);

    /* 0xAA02 */
    uint8_t m_aa02[30] = { 0x40u, 0x40u, 0x00u, 30u, 0xaa, 0x02, 0x00, 24u, 0x00, 0x00 };
    for (unsigned i = 0u; i < 20u; ++i) m_aa02[10u + i] = (uint8_t)(0xa0u + i);
    rxn = wr_iap_ctrl_pkt(rx, 12u, 2u, 1u, m_aa02, 30u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 12u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 3u && rd_be16(pkt + 13u) == 0xaa03u);

    /* 0xAA05 + 0x1D00 coalesced in one Control packet */
    uint8_t coal[12] = { 0x40, 0x40, 0, 6, 0xaa, 0x05, 0x40, 0x40, 0, 6, 0x1d, 0x00 };
    rxn = wr_iap_ctrl_pkt(rx, 13u, 3u, 1u, coal, sizeof(coal));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 13u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 4u && rd_be16(pkt + 13u) == 0x1d01u);

    /* 0x1D02 -> fires on_ident_accepted + sends 0x5000, 0x4157, 0x5200, 0x4170, and 0x4154 (because auth_ok == 1) */
    uint8_t m_1d02[6] = { 0x40, 0x40, 0, 6, 0x1d, 0x02 };
    rxn = wr_iap_ctrl_pkt(rx, 14u, 4u, 1u, m_1d02, 6u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(g_ident_ok_count == 1 && p.ident_ok == 1 && p.auth_ok == 1 &&
          p.np_sub_sent == 1 && p.tel_sub_sent == 1 && p.rgd_sub_sent == 1 &&
          p.tel_lists_sub_sent == 1 && p.call_state_sub_sent == 1);
    CHECK(strstr(g_log_buf, "reason=ident_ok") != NULL);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 14u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 5u && rd_be16(pkt + 13u) == 0x5000u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 6u && rd_be16(pkt + 13u) == 0x4157u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 7u && rd_be16(pkt + 13u) == 0x5200u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 8u && rd_be16(pkt + 13u) == 0x4170u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 9u && rd_be16(pkt + 13u) == 0x4154u);

    /* 0x5001 -> fires on_nowplaying + sets np_rx_seen */
    uint8_t m_5001[1024];
    size_t m5len = build_sample_5001(m_5001, sizeof(m_5001));
    rxn = wr_iap_ctrl_pkt(rx, 15u, 6u, 1u, m_5001, m5len);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(g_np_count == 1 && g_last_np.duration_ms == 227064u && p.np_rx_seen == 1);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 15u);

    CHECK(wcp_iap_proto_send_stop_np(&p) == 0);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 16u && rd_be16(pkt + 13u) == 0x5002u);

    /* Path A2: Real Wireless CarPlay order (0x1D00..0x1D02 FIRST, then 0xAA00..0xAA05 SECOND) */
    g_tx_stream_len = 0u; g_ident_ok_count = 0; g_np_count = 0; g_log_len = 0u; pos = 0u;
    wcp_iap_proto_init(&p, &ops, NULL);
    wcp_iap_proto_feed(&p, detect, 6u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 6u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && pkt[4] == 0x80u);
    rxn = wr_iap_synack(rx, 20u, 1u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(p.link_up == 1);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 20u);

    uint8_t m_1d00_w[6] = { 0x40, 0x40, 0, 6, 0x1d, 0x00 };
    rxn = wr_iap_ctrl_pkt(rx, 21u, 1u, 1u, m_1d00_w, 6u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 21u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 2u && rd_be16(pkt + 13u) == 0x1d01u);

    /* 0x1D02 arrives BEFORE auth -> MUST NOT send 0x5000 yet (only ACK!) */
    rxn = wr_iap_ctrl_pkt(rx, 22u, 2u, 1u, m_1d02, 6u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(g_ident_ok_count == 1 && p.ident_ok == 1 && p.auth_ok == 0 && p.np_sub_sent == 0);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 22u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == -1);

    /* Now MFi auth 0xAA00 -> 0xAA02 -> 0xAA05 arrives */
    rxn = wr_iap_ctrl_pkt(rx, 23u, 2u, 1u, m_aa00, 6u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(p.auth_started == 1 && p.np_sub_sent == 0);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 23u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 3u && rd_be16(pkt + 13u) == 0xaa01u);

    rxn = wr_iap_ctrl_pkt(rx, 24u, 3u, 1u, m_aa02, 30u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 24u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 4u && rd_be16(pkt + 13u) == 0xaa03u);

    uint8_t m_aa05[6] = { 0x40, 0x40, 0, 6, 0xaa, 0x05 };
    rxn = wr_iap_ctrl_pkt(rx, 25u, 4u, 1u, m_aa05, 6u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(p.auth_ok == 1 && p.ident_ok == 1 && p.np_sub_sent == 1 && p.tel_sub_sent == 1 &&
          p.rgd_sub_sent == 1 && p.tel_lists_sub_sent == 1 && p.call_state_sub_sent == 1);
    CHECK(strstr(g_log_buf, "reason=auth_ok") != NULL);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 25u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 5u && rd_be16(pkt + 13u) == 0x5000u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 6u && rd_be16(pkt + 13u) == 0x4157u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 7u && rd_be16(pkt + 13u) == 0x5200u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 8u && rd_be16(pkt + 13u) == 0x4170u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && pkt[5] == 9u && rd_be16(pkt + 13u) == 0x4154u);

    rxn = wr_iap_ctrl_pkt(rx, 26u, 6u, 1u, m_5001, m5len);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(g_np_count == 1 && p.np_rx_seen == 1);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 26u);

    /* Path B: Concurrent peer SYN + Skip MFi auth (ident_fallback) + 0x1D03 rejection logging */
    g_tx_stream_len = 0u; g_ident_ok_count = 0; g_np_count = 0; g_log_len = 0u; pos = 0u;
    wcp_iap_proto_init(&p, &ops, NULL);
    CHECK(wcp_iap_proto_send_detect(&p) == 0);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 6u);
    wcp_iap_proto_feed(&p, detect, 6u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && pkt[4] == 0x80u); /* syn_sent=1, local_seq=1 */
    /* Peer also sends SYN (ctrl=0x80) concurrently using sess_id=2, ver=2 */
    rxn = wr_iap_syn(rx, 0x80u, 50u, 0u, 0x02u, 0x02u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && (pkt[4] & 0xc0u) == 0xc0u &&
          pkt[5] == 1u && pkt[6] == 50u && pkt[19] == 0x02u && pkt[21] == 0x02u);
    uint8_t m_1d00[6] = { 0x40, 0x40, 0, 6, 0x1d, 0x00 };
    rxn = wr_iap_ctrl_pkt(rx, 51u, 1u, 2u, m_1d00, 6u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && pkt[5] == 2u && pkt[7] == 2u && rd_be16(pkt + 13u) == 0x1d01u);
    uint8_t m_1d03[14] = { 0x40, 0x40, 0, 14, 0x1d, 0x03, 0, 4, 0, 6, 0, 4, 0, 24 };
    rxn = wr_iap_ctrl_pkt(rx, 52u, 2u, 2u, m_1d03, sizeof(m_1d03));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(strstr(g_log_buf, "IAP_IDENT_REJECT ids=6,24") != NULL);
    CHECK(wcp_iap_proto_send_start_np(&p, "ident_fallback") == 0);
    CHECK(p.np_sub_sent == 1 && strstr(g_log_buf, "reason=ident_fallback") != NULL);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 52u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && rd_be16(pkt + 13u) == 0x5000u);

    return 0;
}

static int test_rxq_ring(void)
{
    static struct wcp_iap_rxq q;
    wcp_iap_rxq_init(&q);
    CHECK(q.used == 0u && q.drops == 0u);

    uint8_t out[WCP_IAP_CMD_RXQ_MAX_MSG];
    size_t out_len = 999u;
    CHECK(wcp_iap_rxq_pop(&q, out, sizeof(out), &out_len) == WCP_kNotFoundErr && out_len == 0u);

    /* Invalid push args */
    uint8_t tmp[64];
    memset(tmp, 0x42, sizeof(tmp));
    CHECK(wcp_iap_rxq_push(&q, tmp, 0u) == WCP_kParamErr);
    CHECK(wcp_iap_rxq_push(&q, tmp, WCP_IAP_CMD_RXQ_MAX_MSG + 1u) == WCP_kParamErr);

    /* Fill near capacity (7 x 4096 = 28672B + headers = 28700B), pop 6, then push 2 x 3500 to force wrap-around */
    static uint8_t big[WCP_IAP_CMD_RXQ_MAX_MSG];
    for (unsigned k = 0u; k < 7u; ++k) {
        memset(big, (int)(0x10u + k), sizeof(big));
        big[0] = (uint8_t)k;
        big[sizeof(big) - 1u] = (uint8_t)(k ^ 0x55u);
        CHECK(wcp_iap_rxq_push(&q, big, sizeof(big)) == 0);
    }
    /* 8th 4096B message exceeds 32768B -> drops=1, existing items intact */
    CHECK(wcp_iap_rxq_push(&q, big, sizeof(big)) == WCP_kNoMemoryErr);
    CHECK(q.drops == 1u);

    for (unsigned k = 0u; k < 6u; ++k) {
        CHECK(wcp_iap_rxq_pop(&q, out, sizeof(out), &out_len) == 0);
        CHECK(out_len == sizeof(big));
        CHECK(out[0] == (uint8_t)k && out[out_len - 1u] == (uint8_t)(k ^ 0x55u));
    }

    /* Push two wrapped items spanning end->start of buf */
    uint8_t w1[3500], w2[3500];
    for (size_t i = 0u; i < sizeof(w1); ++i) {
        w1[i] = (uint8_t)((i + 1u) & 0xffu);
        w2[i] = (uint8_t)((i * 3u + 7u) & 0xffu);
    }
    CHECK(wcp_iap_rxq_push(&q, w1, sizeof(w1)) == 0);
    CHECK(wcp_iap_rxq_push(&q, w2, sizeof(w2)) == 0);

    /* Pop 7th original item, then w1, then w2 in strict FIFO order */
    CHECK(wcp_iap_rxq_pop(&q, out, sizeof(out), &out_len) == 0 && out_len == sizeof(big));
    CHECK(out[0] == 6u && out[out_len - 1u] == (6u ^ 0x55u));

    /* Too-small output buffer must return WCP_kSizeErr without consuming item */
    CHECK(wcp_iap_rxq_pop(&q, out, 100u, &out_len) == WCP_kSizeErr);
    CHECK(wcp_iap_rxq_pop(&q, out, sizeof(out), &out_len) == 0 && out_len == sizeof(w1));
    CHECK(memcmp(out, w1, sizeof(w1)) == 0);

    CHECK(wcp_iap_rxq_pop(&q, out, sizeof(out), &out_len) == 0 && out_len == sizeof(w2));
    CHECK(memcmp(out, w2, sizeof(w2)) == 0);
    CHECK(q.used == 0u && q.drops == 1u);
    return 0;
}

static int test_telephony_and_carplay_bus(void)
{
    /* 1. 0x4157 & 0x4159 builders */
    uint8_t msg4157[64];
    size_t len4157 = wcp_iap_build_start_comm_4157(msg4157, sizeof(msg4157));
    CHECK(len4157 == 26u);
    CHECK(msg4157[0] == 0x40u && msg4157[1] == 0x40u &&
          rd_be16(msg4157 + 2u) == 26u && rd_be16(msg4157 + 4u) == 0x4157u);
    for (uint16_t id = 0u; id <= 4u; ++id) {
        size_t off = 6u + (size_t)id * 4u;
        CHECK(rd_be16(msg4157 + off) == 4u && rd_be16(msg4157 + off + 2u) == id);
    }

    uint8_t msg4159[16];
    CHECK(wcp_iap_build_stop_comm_4159(msg4159, sizeof(msg4159)) == 6u);
    CHECK(rd_be16(msg4159 + 4u) == 0x4159u);

    /* 2. 0x4158 parser + delta merge + sanitization */
    uint8_t msg4158[128];
    size_t off = 6u;
    uint8_t sig = 4u, reg = 2u, air = 0u, tty = 1u;
    const char *op = "China Mobile\n";
    off += wr_tlv(msg4158 + off, 0u, &sig, 1u);
    off += wr_tlv(msg4158 + off, 1u, &reg, 1u);
    off += wr_tlv(msg4158 + off, 2u, &air, 1u);
    off += wr_tlv(msg4158 + off, 3u, &tty, 1u);
    off += wr_tlv(msg4158 + off, 4u, op, strlen(op) + 1u);
    msg4158[0] = 0x40u; msg4158[1] = 0x40u;
    msg4158[2] = (uint8_t)(off >> 8); msg4158[3] = (uint8_t)off;
    msg4158[4] = 0x41u; msg4158[5] = 0x58u;

    struct wcp_iap_comm c1;
    CHECK(wcp_iap_parse_comm_4158(msg4158, off, &c1) == 0);
    CHECK(c1.has_signal == 1u && c1.signal == 4u);
    CHECK(c1.has_reg == 1u && c1.reg == 2u);
    CHECK(c1.has_airplane == 1u && c1.airplane == 0u);
    CHECK(c1.has_carrier == 1u && strcmp(c1.carrier, "China Mobile ") == 0);

    /* Partial delta only updates signal, preserves reg/airplane/carrier */
    struct wcp_iap_comm cur;
    memset(&cur, 0, sizeof(cur));
    wcp_iap_merge_comm(&cur, &c1);

    uint8_t msg4158_sig[32];
    uint8_t sig2 = 2u;
    size_t off2 = 6u + wr_tlv(msg4158_sig + 6u, 0u, &sig2, 1u);
    msg4158_sig[0] = 0x40u; msg4158_sig[1] = 0x40u;
    msg4158_sig[2] = 0u; msg4158_sig[3] = (uint8_t)off2;
    msg4158_sig[4] = 0x41u; msg4158_sig[5] = 0x58u;
    struct wcp_iap_comm c2;
    CHECK(wcp_iap_parse_comm_4158(msg4158_sig, off2, &c2) == 0);
    CHECK(c2.has_signal == 1u && c2.signal == 2u && !c2.has_reg && !c2.has_airplane && !c2.has_carrier);
    wcp_iap_merge_comm(&cur, &c2);
    CHECK(cur.signal == 2u && cur.reg == 2u && cur.airplane == 0u &&
          strcmp(cur.carrier, "China Mobile ") == 0);

    /* 3. Feed 0x4158 + IAP_LINK_RST into wcp_iap_proto_feed */
    struct wcp_iap_proto p;
    struct wcp_iap_proto_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.log_fn = test_log;
    ops.tx_bytes = mock_tx_bytes;
    ops.on_comm_update = mock_on_comm;
    ops.on_link_reset = mock_on_link_reset;

    g_tx_stream_len = 0u; g_comm_count = 0; g_link_reset_count = 0; g_log_len = 0u;
    wcp_iap_proto_init(&p, &ops, NULL);
    static const uint8_t detect[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };
    wcp_iap_proto_feed(&p, detect, sizeof(detect));
    uint8_t rx[256];
    size_t rxn = wr_iap_synack(rx, 30u, 1u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(wcp_iap_proto_send_start_tel(&p, "unit") == 0 && p.tel_sub_sent == 1);

    size_t pos = 0u;
    const uint8_t *pkt = NULL;
    size_t plen = 0u;
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 6u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && pkt[4] == 0x80u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 30u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen > 9u && rd_be16(pkt + 13u) == 0x4157u);

    rxn = wr_iap_ctrl_pkt(rx, 31u, 2u, 1u, msg4158, off);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(p.tel_rx_seen == 1 && g_comm_count == 1 && g_last_comm.signal == 4u && g_last_comm.reg == 2u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 31u);

    CHECK(wcp_iap_proto_send_stop_tel(&p) == 0);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 16u && rd_be16(pkt + 13u) == 0x4159u);

    /* Link RST clears tel_sub_sent / tel_rx_seen and invokes on_link_reset */
    uint8_t rst_pkt[9] = { 0xffu, 0x5au, 0x00u, 0x09u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u };
    rst_pkt[8] = wcp_iap_checksum(rst_pkt, 8u);
    wcp_iap_proto_feed(&p, rst_pkt, sizeof(rst_pkt));
    CHECK(p.link_up == 0 && p.tel_sub_sent == 0 && p.tel_rx_seen == 0 && g_link_reset_count == 1);

    /* 4. CarplayBus text formatters + CPHB framing */
    char bus_txt[WCP_BUS_TEXT_MAX];
    size_t hlen = wcp_bus_format_hello(12345, bus_txt, sizeof(bus_txt));
    CHECK(hlen > 0u && strcmp(bus_txt, "who:s:wcp_hook\npid:n:12345\n") == 0);

    size_t tlen = wcp_bus_format_tel_comm(&cur, bus_txt, sizeof(bus_txt));
    CHECK(tlen > 0u && strcmp(bus_txt,
        "@telephony_comm\n"
        "signal:n:2\n"
        "registration:n:2\n"
        "airplane:b:false\n"
        "carrier:s:China Mobile \n") == 0);

    size_t rlen = wcp_bus_format_tel_comm(NULL, bus_txt, sizeof(bus_txt));
    CHECK(rlen > 0u && strcmp(bus_txt,
        "@telephony_comm\n"
        "signal:n:-1\n"
        "registration:n:-1\n"
        "airplane:b:false\n"
        "carrier:s:\n") == 0);

    uint8_t frame[WCP_BUS_HDR_LEN + WCP_BUS_TEXT_MAX];
    size_t flen = 0u;
    CHECK(wcp_bus_encode_frame(0x12345678u, WCP_BUS_EVT_TEL_COMM, WCP_BUS_FLAG_STICKY,
                               (const uint8_t *)bus_txt, rlen, frame, sizeof(frame), &flen) == 0);
    CHECK(flen == WCP_BUS_HDR_LEN + rlen);
    CHECK(rd_be32(frame + 0u) == WCP_BUS_MAGIC);
    CHECK(rd_be32(frame + 4u) == 0x12345678u);
    CHECK(rd_be16(frame + 8u) == WCP_BUS_EVT_TEL_COMM);
    CHECK(frame[10] == WCP_BUS_FLAG_STICKY && frame[11] == 0x00u);
    CHECK(rd_be32(frame + 12u) == (uint32_t)rlen);
    CHECK(memcmp(frame + WCP_BUS_HDR_LEN, bus_txt, rlen) == 0);

    /* Reject undersized buffer & oversized payload */
    CHECK(wcp_bus_encode_frame(1u, WCP_BUS_EVT_TEL_COMM, 0u,
                               (const uint8_t *)bus_txt, rlen, frame, 16u, &flen) == WCP_kNoMemoryErr);
    CHECK(wcp_bus_encode_frame(1u, WCP_BUS_EVT_TEL_COMM, 0u,
                               (const uint8_t *)bus_txt, WCP_BUS_MAX_PAYLOAD + 1u,
                               frame, sizeof(frame), &flen) == WCP_kSizeErr);
    return 0;
}

static int g_ft_ready_cnt = 0;
static int g_ft_empty_cnt = 0;
static uint8_t g_ft_last_id = 0u;
static size_t g_ft_last_len = 0u;
static uint8_t g_ft_last_buf[65536];

static void mock_on_file_ready(void *ctx, uint8_t file_id, const uint8_t *data, size_t len)
{
    (void)ctx;
    ++g_ft_ready_cnt;
    g_ft_last_id = file_id;
    g_ft_last_len = len;
    if (len <= sizeof(g_ft_last_buf))
        memcpy(g_ft_last_buf, data, len);
}

static void mock_on_file_empty(void *ctx, uint8_t file_id)
{
    (void)ctx;
    ++g_ft_empty_cnt;
    g_ft_last_id = file_id;
}

static int test_np_clock_1hz_smoothing(void)
{
    struct wcp_np_clock clk;
    struct wcp_iap_nowplaying np;
    wcp_np_clock_reset(&clk);
    memset(&np, 0, sizeof(np));
    np.present_mask = WCP_NP_STATUS | WCP_NP_ELAPSED | WCP_NP_DURATION;
    np.status = 1u; /* Playing */
    np.duration_ms = 200000u;
    np.elapsed_ms = 0u;

    uint32_t pub_ms = 0u;
    /* Start of track at elap=0 + stalled buffering jitter holds disarmed across t=0..800 -> zero false 1s ticks */
    CHECK(wcp_np_clock_on_update(&clk, 10000ULL, &np, 1, &pub_ms) == 1);
    CHECK(pub_ms == 0u && clk.valid == 0);

    for (uint64_t t = 20ULL; t < 800ULL; t += 20ULL) {
        if (t == 200ULL || t == 600ULL) {
            np.elapsed_ms = 50u;
            CHECK(wcp_np_clock_on_update(&clk, 10000ULL + t, &np, 0, &pub_ms) == 0);
            CHECK(pub_ms == 0u && clk.valid == 0);
        }
        CHECK(wcp_np_clock_tick(&clk, 10000ULL + t, &pub_ms) == 0);
    }

    /* First non-zero packet at t=800 (elap=470ms -> 470+350=820ms), then 470ms iOS cadence */
    uint64_t pkt_t = 800ULL;
    uint32_t pkt_elap = 470u;
    uint64_t emit_times[16];
    uint32_t emit_secs[16];
    int emit_cnt = 0;

    for (uint64_t t = 800ULL; t <= 5000ULL; t += 20ULL) {
        if (t >= pkt_t) {
            np.elapsed_ms = pkt_elap;
            if (wcp_np_clock_on_update(&clk, 10000ULL + t, &np, 0, &pub_ms)) {
                CHECK(emit_cnt < 16);
                emit_times[emit_cnt] = t;
                emit_secs[emit_cnt] = pub_ms / 1000u;
                ++emit_cnt;
            }
            pkt_t += 470ULL;
            pkt_elap += 470u;
        }
        if (wcp_np_clock_tick(&clk, 10000ULL + t, &pub_ms)) {
            CHECK(emit_cnt < 16);
            emit_times[emit_cnt] = t;
            emit_secs[emit_cnt] = pub_ms / 1000u;
            ++emit_cnt;
        }
    }

    CHECK(emit_cnt == 5);
    for (int i = 0; i < 5; ++i) {
        CHECK(emit_secs[i] == (uint32_t)(i + 1));
        CHECK(emit_times[i] == 980ULL + (uint64_t)i * 1000ULL);
    }

    /* Pause freezes clock; seek forward/back (>1500ms drift) re-anchors immediately */
    np.status = 2u;
    np.elapsed_ms = 5100u;
    CHECK(wcp_np_clock_on_update(&clk, 15100ULL, &np, 0, &pub_ms) == 0); /* still 5s */
    for (uint64_t dt = 20ULL; dt <= 2000ULL; dt += 20ULL) {
        CHECK(wcp_np_clock_tick(&clk, 15100ULL + dt, &pub_ms) == 0);
    }

    np.status = 1u;
    np.elapsed_ms = 35000u;
    CHECK(wcp_np_clock_on_update(&clk, 17100ULL, &np, 0, &pub_ms) == 1);
    CHECK(pub_ms == 35350u);

    /* Mid-song stall hold: advance clock to 36s, then stall elapsed at 35200 -> holds at 36s without backward jump */
    CHECK(wcp_np_clock_tick(&clk, 17800ULL, &pub_ms) == 1);
    CHECK(pub_ms / 1000u == 36u && clk.last_pub_sec == 36u);
    np.elapsed_ms = 35200u; /* target=35550 vs pred=36350 -> +800ms ahead -> pull anchor, hold >=36s */
    CHECK(wcp_np_clock_on_update(&clk, 18100ULL, &np, 0, &pub_ms) == 0);
    CHECK(pub_ms >= 36000u && clk.last_pub_sec == 36u);
    CHECK(wcp_np_clock_tick(&clk, 18120ULL, &pub_ms) == 0);

    np.elapsed_ms = 12000u; /* backward seek */
    CHECK(wcp_np_clock_on_update(&clk, 17600ULL, &np, 0, &pub_ms) == 1);
    CHECK(pub_ms == 12350u);

    np.elapsed_ms = 0u; /* backward seek to 0 resets cleanly */
    CHECK(wcp_np_clock_on_update(&clk, 18000ULL, &np, 0, &pub_ms) == 1);
    CHECK(pub_ms == 0u && clk.valid == 0);
    CHECK(wcp_np_clock_tick(&clk, 19000ULL, &pub_ms) == 0);

    char pps[128];
    CHECK(wcp_iap_format_nowplaying_elapsed_ms_pps(2820u, pps, sizeof(pps)) > 0u);
    CHECK(strcmp(pps, "PlaybackElapsedTimeInMilliseconds::2820\n") == 0);
    return 0;
}

static unsigned g_mock_deflate_calls = 0u;
static int g_mock_deflate_bad_filter = 0;
static int g_mock_deflate_bad_level = 0;
static unsigned g_mock_deflate_lsbs[4];

static int mock_deflate_size_cap(uint8_t *dest, unsigned long *destLen,
                                 const uint8_t *src, unsigned long srcLen, int level)
{
    if (level != 1)
        g_mock_deflate_bad_level = 1;
    const size_t stride = 1u + (size_t)WCP_COVERART_DIM * 3u;
    if (srcLen != (unsigned long)WCP_COVERART_RAW_BYTES)
        return -1;
    for (uint32_t r = 0u; r < WCP_COVERART_DIM; ++r) {
        if (src[(size_t)r * stride] != 0u)
            g_mock_deflate_bad_filter = 1;
    }
    if (g_mock_deflate_calls < 4u)
        g_mock_deflate_lsbs[g_mock_deflate_calls] = (unsigned)(src[1] & 0x07u);
    ++g_mock_deflate_calls;

    unsigned long out_sz = 62000UL;
    if (g_mock_deflate_calls == 2u)
        out_sz = 59500UL; /* still > 58000 after 0xfc -> triggers 0xf8 pass */
    else if (g_mock_deflate_calls >= 3u)
        out_sz = 46000UL; /* <= 58000 -> stops loop */

    if (*destLen < out_sz)
        return -1;
    memset(dest, 0x42, (size_t)out_sz);
    *destLen = out_sz;
    return 0;
}

static int test_file_transfer_and_coverart(const char *png_dump_path)
{
    /* 1. Sub-TLV 26 parsing and track-change clear */
    uint8_t msg[128], md[32];
    const uint8_t ftid = 7u;
    size_t mo = wr_tlv(md, 1u, (const uint8_t *)"Art Song", 9u);
    mo += wr_tlv(md + mo, 26u, &ftid, 1u);
    size_t moff = 6u + wr_tlv(msg + 6u, 0u, md, mo);
    msg[0] = 0x40u; msg[1] = 0x40u;
    msg[2] = (uint8_t)(moff >> 8); msg[3] = (uint8_t)moff;
    msg[4] = 0x50u; msg[5] = 0x01u;
    struct wcp_iap_nowplaying np;
    CHECK(wcp_iap_parse_nowplaying_5001(msg, moff, &np) == 0);
    CHECK((np.present_mask & WCP_NP_ARTWORK_FT_ID) != 0u && np.artwork_ft_id == 7u);

    struct wcp_iap_nowplaying cur;
    memset(&cur, 0, sizeof(cur));
    wcp_iap_merge_nowplaying(&cur, &np);
    CHECK((cur.present_mask & WCP_NP_ARTWORK_FT_ID) != 0u && cur.artwork_ft_id == 7u);

    struct wcp_iap_nowplaying np2;
    memset(&np2, 0, sizeof(np2));
    np2.present_mask = WCP_NP_TITLE;
    strcpy(np2.title, "Next Song Without Art");
    wcp_iap_merge_nowplaying(&cur, &np2);
    CHECK((cur.present_mask & WCP_NP_ARTWORK_FT_ID) == 0u && cur.artwork_ft_id == 0u);

    /* 2. Dual-session FileTransfer Type 1 FSM */
    struct wcp_iap_proto p;
    struct wcp_iap_proto_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.log_fn = test_log;
    ops.tx_bytes = mock_tx_bytes;
    ops.on_file_ready = mock_on_file_ready;
    ops.on_file_empty = mock_on_file_empty;

    g_tx_stream_len = 0u; g_ft_ready_cnt = 0; g_ft_empty_cnt = 0; g_ft_last_len = 0u;
    wcp_iap_proto_init(&p, &ops, NULL);
    static const uint8_t detect[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };
    wcp_iap_proto_feed(&p, detect, sizeof(detect));

    size_t pos = 0u;
    const uint8_t *pkt = NULL;
    size_t plen = 0u;
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 6u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 26u);

    uint8_t rx[2048];
    size_t rxn = wr_iap_synack(rx, 10u, 1u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(p.link_up == 1 && p.ft_sess_active == 1 && p.ft_sess_id == 2u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u);

    /* Multi-chunk FileTransfer: 1500 bytes across First(0x80) + Middle(0x00) + Last(0x40) */
    uint8_t expected_art[1500];
    for (size_t i = 0u; i < sizeof(expected_art); ++i)
        expected_art[i] = (uint8_t)((i * 29u + 11u) & 0xffu);

    uint8_t setup_pay[10] = { 7u, 0x04u, 0, 0, 0, 0, 0, 0, 0x05u, 0xdcu }; /* 1500 */
    rxn = wr_iap_sess_pkt(rx, 11u, 1u, 2u, setup_pay, sizeof(setup_pay));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 11u); /* ACK */
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 12u &&
          pkt[7] == 2u && pkt[9] == 7u && pkt[10] == 0x01u); /* FT Start */

    uint8_t d1[602]; d1[0] = 7u; d1[1] = 0x80u; memcpy(d1 + 2u, expected_art, 600u);
    rxn = wr_iap_sess_pkt(rx, 12u, 2u, 2u, d1, sizeof(d1));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 12u);

    uint8_t d2[502]; d2[0] = 7u; d2[1] = 0x00u; memcpy(d2 + 2u, expected_art + 600u, 500u);
    rxn = wr_iap_sess_pkt(rx, 13u, 2u, 2u, d2, sizeof(d2));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 13u);

    uint8_t d3[402]; d3[0] = 7u; d3[1] = 0x40u; memcpy(d3 + 2u, expected_art + 1100u, 400u);
    rxn = wr_iap_sess_pkt(rx, 14u, 2u, 2u, d3, sizeof(d3));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 14u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 12u &&
          pkt[7] == 2u && pkt[9] == 7u && pkt[10] == 0x05u); /* FT Success */
    CHECK(g_ft_ready_cnt == 1 && g_ft_last_id == 7u && g_ft_last_len == 1500u);
    CHECK(memcmp(g_ft_last_buf, expected_art, sizeof(expected_art)) == 0);

    /* Setup with total_size = 0 -> Cancel(0x02) + on_file_empty */
    uint8_t setup_zero[10] = { 8u, 0x04u, 0, 0, 0, 0, 0, 0, 0, 0 };
    rxn = wr_iap_sess_pkt(rx, 15u, 3u, 2u, setup_zero, sizeof(setup_zero));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 15u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 12u &&
          pkt[7] == 2u && pkt[9] == 8u && pkt[10] == 0x02u); /* FT Cancel */
    CHECK(g_ft_empty_cnt == 1 && g_ft_last_id == 8u);

    /* BUG #1 regression: Setup(id=128, bytes=0) -> Setup(id=129, bytes=1500) -> stale Cancel(id=128) must NOT abort id=129 */
    uint8_t setup_128[10] = { 128u, 0x04u, 0, 0, 0, 0, 0, 0, 0, 0 };
    rxn = wr_iap_sess_pkt(rx, 16u, 4u, 2u, setup_128, sizeof(setup_128));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 16u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 12u && pkt[9] == 128u && pkt[10] == 0x02u);
    CHECK(g_ft_empty_cnt == 2 && g_ft_last_id == 128u);

    uint8_t setup_129[10] = { 129u, 0x04u, 0, 0, 0, 0, 0, 0, 0x05u, 0xdcu };
    rxn = wr_iap_sess_pkt(rx, 17u, 4u, 2u, setup_129, sizeof(setup_129));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 17u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 12u && pkt[9] == 129u && pkt[10] == 0x01u);
    CHECK(p.ft_rx.active == 1 && p.ft_rx.file_id == 129u);

    uint8_t stale_cancel_128[2] = { 128u, 0x02u };
    rxn = wr_iap_sess_pkt(rx, 18u, 5u, 2u, stale_cancel_128, sizeof(stale_cancel_128));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 18u);
    CHECK(p.ft_rx.active == 1 && p.ft_rx.file_id == 129u && g_ft_empty_cnt == 2);

    d1[0] = 129u; d2[0] = 129u; d3[0] = 129u;
    rxn = wr_iap_sess_pkt(rx, 19u, 5u, 2u, d1, sizeof(d1));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 19u);
    rxn = wr_iap_sess_pkt(rx, 20u, 5u, 2u, d2, sizeof(d2));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 20u);
    rxn = wr_iap_sess_pkt(rx, 21u, 5u, 2u, d3, sizeof(d3));
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 21u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 12u && pkt[9] == 129u && pkt[10] == 0x05u);
    CHECK(g_ft_ready_cnt == 2 && g_ft_last_id == 129u && g_ft_last_len == 1500u);
    CHECK(memcmp(g_ft_last_buf, expected_art, sizeof(expected_art)) == 0);
    wcp_iap_proto_destroy(&p);

    /* 3. CarplayBus coverart formatting, positive 31-bit CRC, & CRC32 */
    CHECK(wcp_coverart_positive_crc(0u) == 1u);
    CHECK(wcp_coverart_positive_crc(0x7fffffffu) == 1u);
    CHECK(wcp_coverart_positive_crc(0x80000000u) == 1u);
    CHECK(wcp_coverart_positive_crc(0xffffffffu) == 1u);
    CHECK(wcp_coverart_positive_crc(0x8c26602fu) == 0x0c26602fu);
    CHECK(wcp_coverart_positive_crc(0x2b8ae6f9u) == 0x2b8ae6f9u);
    char bus_txt[WCP_BUS_TEXT_MAX];
    CHECK(wcp_bus_format_coverart(0x12ab34cdu, "/var/app/icab/tmp/37/coverart_12ab34cd.png",
                                  bus_txt, sizeof(bus_txt)) > 0u);
    CHECK(strcmp(bus_txt, "crc:n:313210061\npath:s:/var/app/icab/tmp/37/coverart_12ab34cd.png\n") == 0);
    CHECK(wcp_bus_format_coverart(0u, "/a.png", bus_txt, sizeof(bus_txt)) == 0u);
    CHECK(wcp_bus_format_coverart_none("no_artwork", bus_txt, sizeof(bus_txt)) > 0u);
    CHECK(strcmp(bus_txt, "reason:s:no_artwork\n") == 0);
    CHECK(wcp_coverart_crc32((const uint8_t *)"IEND", 4u) == 0xae426082u);

    /* 4. Integer bilinear resize (landscape 340x170 -> 170x85 centered, portrait 170x340 -> 85x170 centered) */
    uint8_t *src_land = (uint8_t *)malloc(340u * 170u * 3u);
    uint8_t *src_port = (uint8_t *)malloc(170u * 340u * 3u);
    uint8_t *dst170 = (uint8_t *)malloc(WCP_COVERART_RGB_BYTES);
    uint8_t *png_out = (uint8_t *)malloc(WCP_COVERART_PNG_MAX);
    CHECK(src_land && src_port && dst170 && png_out);

    for (size_t i = 0u; i < 340u * 170u; ++i) {
        src_land[i * 3u + 0u] = 200u;
        src_land[i * 3u + 1u] = 100u;
        src_land[i * 3u + 2u] = 50u;
    }
    CHECK(wcp_coverart_resize_rgb170(src_land, 340, 170, dst170) == 0);
    /* Row 0 and row 169 must be black letterbox; row 85 center must be (200,100,50) */
    CHECK(dst170[0] == 0u && dst170[1] == 0u && dst170[2] == 0u);
    CHECK(dst170[169u * 170u * 3u] == 0u);
    size_t mid = (85u * 170u + 85u) * 3u;
    CHECK(dst170[mid] == 200u && dst170[mid + 1u] == 100u && dst170[mid + 2u] == 50u);

    size_t png_len = 0u;
    CHECK(wcp_coverart_encode_png170(dst170, NULL, png_out, WCP_COVERART_PNG_MAX, &png_len) == 0);
    CHECK(png_len > 86870u);
    if (png_dump_path && png_dump_path[0] != '\0') {
        FILE *fp = fopen(png_dump_path, "wb");
        CHECK(fp != NULL);
        CHECK(fwrite(png_out, 1u, png_len, fp) == png_len);
        fclose(fp);
    }

    for (size_t i = 0u; i < 170u * 340u; ++i) {
        src_port[i * 3u + 0u] = 40u;
        src_port[i * 3u + 1u] = 180u;
        src_port[i * 3u + 2u] = 220u;
    }
    CHECK(wcp_coverart_resize_rgb170(src_port, 170, 340, dst170) == 0);
    /* Col 0 on row 85 must be black pillarbox; col 85 on row 85 must be (40,180,220) */
    CHECK(dst170[85u * 170u * 3u] == 0u);
    CHECK(dst170[mid] == 40u && dst170[mid + 1u] == 180u && dst170[mid + 2u] == 220u);

    /* 5. Verify PNG Filter 0 + level=1 + size-cap mask progression (0xff -> 0xfc -> 0xf8) */
    for (size_t i = 0u; i < WCP_COVERART_RGB_BYTES; ++i)
        dst170[i] = 0xffu;
    g_mock_deflate_calls = 0u;
    g_mock_deflate_bad_filter = 0;
    g_mock_deflate_bad_level = 0;
    memset(g_mock_deflate_lsbs, 0, sizeof(g_mock_deflate_lsbs));
    png_len = 0u;
    CHECK(wcp_coverart_encode_png170(dst170, mock_deflate_size_cap, png_out, WCP_COVERART_PNG_MAX, &png_len) == 0);
    CHECK(g_mock_deflate_calls == 3u && g_mock_deflate_bad_filter == 0 && g_mock_deflate_bad_level == 0);
    CHECK(g_mock_deflate_lsbs[0] == 7u && g_mock_deflate_lsbs[1] == 4u && g_mock_deflate_lsbs[2] == 0u);
    CHECK(png_len == 8u + 25u + 12u + 46000u + 12u);

    free(src_land);
    free(src_port);
    free(dst170);
    free(png_out);
    return 0;
}

static size_t wr_be16_val(uint8_t *dst, uint16_t v)
{
    dst[0] = (uint8_t)(v >> 8);
    dst[1] = (uint8_t)(v & 0xffu);
    return 2u;
}

static size_t wr_be32_val(uint8_t *dst, uint32_t v)
{
    dst[0] = (uint8_t)(v >> 24);
    dst[1] = (uint8_t)(v >> 16);
    dst[2] = (uint8_t)(v >> 8);
    dst[3] = (uint8_t)(v & 0xffu);
    return 4u;
}

static size_t wr_be64_val(uint8_t *dst, uint64_t v)
{
    for (unsigned i = 0u; i < 8u; ++i)
        dst[i] = (uint8_t)((v >> ((7u - i) * 8u)) & 0xffu);
    return 8u;
}

static uint16_t g_rgd_cb_last_id = 0u;
static size_t g_rgd_cb_count = 0u;
static struct wcp_iap_rgd_state g_rgd_cb_state;

static void mock_on_rgd_msg(void *ctx, uint16_t msg_id, const uint8_t *msg, size_t len)
{
    (void)ctx;
    int emit = 0;
    g_rgd_cb_last_id = msg_id;
    ++g_rgd_cb_count;
    CHECK(wcp_rgd_apply_msg(&g_rgd_cb_state, msg_id, msg, len, &emit) == 0);
}

static int test_rgd_rgi_and_carplay_bus(void)
{
    /* 1. 0x5200 & 0x5203 exact wire encoding */
    uint8_t b5200[32], b5203[16];
    size_t l5200 = wcp_iap_build_start_rgd_5200(WCP_IAP_RGI_COMP_ID, b5200, sizeof(b5200));
    CHECK(l5200 == 24u);
    CHECK(b5200[0] == 0x40u && b5200[1] == 0x40u && rd_be16(b5200 + 2u) == 24u && rd_be16(b5200 + 4u) == 0x5200u);
    CHECK(rd_be16(b5200 + 6u) == 6u && rd_be16(b5200 + 8u) == 0u && rd_be16(b5200 + 10u) == WCP_IAP_RGI_COMP_ID);
    CHECK(rd_be16(b5200 + 12u) == 4u && rd_be16(b5200 + 14u) == 1u);
    CHECK(rd_be16(b5200 + 16u) == 4u && rd_be16(b5200 + 18u) == 2u);
    CHECK(rd_be16(b5200 + 20u) == 4u && rd_be16(b5200 + 22u) == 3u);

    size_t l5203 = wcp_iap_build_stop_rgd_5203(WCP_IAP_RGI_COMP_ID, b5203, sizeof(b5203));
    CHECK(l5203 == 12u);
    CHECK(b5203[0] == 0x40u && b5203[1] == 0x40u && rd_be16(b5203 + 2u) == 12u && rd_be16(b5203 + 4u) == 0x5203u);
    CHECK(rd_be16(b5203 + 6u) == 6u && rd_be16(b5203 + 8u) == 0u && rd_be16(b5203 + 10u) == WCP_IAP_RGI_COMP_ID);

    /* 2. Build 0x5201 (all TLVs 0..20, packed TLV 13 [5, 9]) + 0x5202 (indices 5 & 9) + 0x5204 (idx 0) */
    uint8_t m5201[512];
    size_t o = 6u;
    uint8_t u8v, u16b[4], u32b[4], u64b[8];
    wr_be16_val(u16b, WCP_IAP_RGI_COMP_ID); o += wr_tlv(m5201 + o, 0u, u16b, 2u);
    u8v = 1u; o += wr_tlv(m5201 + o, 1u, &u8v, 1u); /* route_state=1 */
    u8v = 1u; o += wr_tlv(m5201 + o, 2u, &u8v, 1u); /* maneuver_state=1 */
    o += wr_tlv(m5201 + o, 3u, "Main St", 8u);
    o += wr_tlv(m5201 + o, 4u, "Airport\nTerminal", 17u);
    wr_be64_val(u64b, 12345ULL); o += wr_tlv(m5201 + o, 5u, u64b, 8u);
    wr_be64_val(u64b, 600ULL);   o += wr_tlv(m5201 + o, 6u, u64b, 8u);
    wr_be32_val(u32b, 5000u);    o += wr_tlv(m5201 + o, 7u, u32b, 4u);
    o += wr_tlv(m5201 + o, 8u, "5.0", 4u);
    u8v = 0u; o += wr_tlv(m5201 + o, 9u, &u8v, 1u);
    wr_be32_val(u32b, 250u);     o += wr_tlv(m5201 + o, 10u, u32b, 4u);
    o += wr_tlv(m5201 + o, 11u, "250", 4u);
    u8v = 2u; o += wr_tlv(m5201 + o, 12u, &u8v, 1u);
    wr_be16_val(u16b, 5u); wr_be16_val(u16b + 2u, 9u);
    o += wr_tlv(m5201 + o, 13u, u16b, 4u);           /* packed [5, 9] */
    wr_be16_val(u16b, 2u); o += wr_tlv(m5201 + o, 14u, u16b, 2u);
    u8v = 1u; o += wr_tlv(m5201 + o, 15u, &u8v, 1u);
    wr_be16_val(u16b, 7u); o += wr_tlv(m5201 + o, 16u, u16b, 2u); /* lane_guidance_index=7 */
    wr_be16_val(u16b, 1u); o += wr_tlv(m5201 + o, 17u, u16b, 2u);
    u8v = 1u; o += wr_tlv(m5201 + o, 18u, &u8v, 1u);
    o += wr_tlv(m5201 + o, 19u, "Maps", 5u);
    u8v = 1u; o += wr_tlv(m5201 + o, 20u, &u8v, 1u);
    m5201[0] = 0x40u; m5201[1] = 0x40u; wr_be16_val(m5201 + 2u, (uint16_t)o); wr_be16_val(m5201 + 4u, 0x5201u);

    uint8_t m5202_a[256];
    size_t oa = 6u;
    wr_be16_val(u16b, WCP_IAP_RGI_COMP_ID); oa += wr_tlv(m5202_a + oa, 0u, u16b, 2u);
    wr_be16_val(u16b, 5u); oa += wr_tlv(m5202_a + oa, 1u, u16b, 2u);
    oa += wr_tlv(m5202_a + oa, 2u, "Turn left", 10u);
    u8v = 1u; oa += wr_tlv(m5202_a + oa, 3u, &u8v, 1u);
    oa += wr_tlv(m5202_a + oa, 4u, "Oak Ave", 8u);
    wr_be32_val(u32b, 250u); oa += wr_tlv(m5202_a + oa, 5u, u32b, 4u);
    oa += wr_tlv(m5202_a + oa, 6u, "250", 4u);
    u8v = 2u; oa += wr_tlv(m5202_a + oa, 7u, &u8v, 1u);
    u8v = 0u; oa += wr_tlv(m5202_a + oa, 8u, &u8v, 1u);
    u8v = 1u; oa += wr_tlv(m5202_a + oa, 9u, &u8v, 1u);
    wr_be16_val(u16b, (uint16_t)(int16_t)-90); oa += wr_tlv(m5202_a + oa, 10u, u16b, 2u);
    wr_be16_val(u16b, 0u);                     oa += wr_tlv(m5202_a + oa, 10u, u16b, 2u);
    wr_be16_val(u16b, 90u);                    oa += wr_tlv(m5202_a + oa, 10u, u16b, 2u);
    wr_be16_val(u16b, (uint16_t)(int16_t)-90); oa += wr_tlv(m5202_a + oa, 11u, u16b, 2u);
    wr_be16_val(u16b, 7u);                     oa += wr_tlv(m5202_a + oa, 12u, u16b, 2u);
    oa += wr_tlv(m5202_a + oa, 13u, "Exit 12A", 9u);
    m5202_a[0] = 0x40u; m5202_a[1] = 0x40u; wr_be16_val(m5202_a + 2u, (uint16_t)oa); wr_be16_val(m5202_a + 4u, 0x5202u);

    uint8_t m5202_b[128];
    size_t ob = 6u;
    wr_be16_val(u16b, WCP_IAP_RGI_COMP_ID); ob += wr_tlv(m5202_b + ob, 0u, u16b, 2u);
    wr_be16_val(u16b, 9u); ob += wr_tlv(m5202_b + ob, 1u, u16b, 2u);
    u8v = 2u; ob += wr_tlv(m5202_b + ob, 3u, &u8v, 1u);
    ob += wr_tlv(m5202_b + ob, 4u, "Pine Rd", 8u);
    m5202_b[0] = 0x40u; m5202_b[1] = 0x40u; wr_be16_val(m5202_b + 2u, (uint16_t)ob); wr_be16_val(m5202_b + 4u, 0x5202u);

    uint8_t lane0[64], lane1[64], m5204[256];
    size_t l0 = 0u, l1 = 0u, olg = 6u;
    wr_be16_val(u16b, 0u); l0 += wr_tlv(lane0 + l0, 0u, u16b, 2u);
    u8v = 2u; l0 += wr_tlv(lane0 + l0, 1u, &u8v, 1u);
    wr_be16_val(u16b, (uint16_t)(int16_t)-90); l0 += wr_tlv(lane0 + l0, 2u, u16b, 2u);
    wr_be16_val(u16b, 0u);                     l0 += wr_tlv(lane0 + l0, 2u, u16b, 2u);
    wr_be16_val(u16b, (uint16_t)(int16_t)-90); l0 += wr_tlv(lane0 + l0, 3u, u16b, 2u);

    wr_be16_val(u16b, 1u); l1 += wr_tlv(lane1 + l1, 0u, u16b, 2u);
    u8v = 1u; l1 += wr_tlv(lane1 + l1, 1u, &u8v, 1u);
    wr_be16_val(u16b, 0u);  l1 += wr_tlv(lane1 + l1, 2u, u16b, 2u);
    wr_be16_val(u16b, 90u); l1 += wr_tlv(lane1 + l1, 2u, u16b, 2u);

    wr_be16_val(u16b, WCP_IAP_RGI_COMP_ID); olg += wr_tlv(m5204 + olg, 0u, u16b, 2u);
    wr_be16_val(u16b, 7u); olg += wr_tlv(m5204 + olg, 1u, u16b, 2u);
    olg += wr_tlv(m5204 + olg, 2u, lane0, l0);
    olg += wr_tlv(m5204 + olg, 2u, lane1, l1);
    olg += wr_tlv(m5204 + olg, 3u, "Use left lane", 14u);
    m5204[0] = 0x40u; m5204[1] = 0x40u; wr_be16_val(m5204 + 2u, (uint16_t)olg); wr_be16_val(m5204 + 4u, 0x5204u);

    /* Feed via full iAP2 proto FSM and verify on_rgd_msg + CarplayBus snapshot */
    struct wcp_iap_proto p;
    struct wcp_iap_proto_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.log_fn = test_log;
    ops.tx_bytes = mock_tx_bytes;
    ops.on_rgd_msg = mock_on_rgd_msg;
    ops.on_link_reset = mock_on_link_reset;

    g_tx_stream_len = 0u; g_rgd_cb_count = 0u; g_rgd_cb_last_id = 0u; g_link_reset_count = 0; g_log_len = 0u;
    wcp_rgd_state_init(&g_rgd_cb_state);
    wcp_iap_proto_init(&p, &ops, NULL);
    static const uint8_t detect[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };
    wcp_iap_proto_feed(&p, detect, sizeof(detect));
    uint8_t rx[1024];
    size_t rxn = wr_iap_synack(rx, 40u, 1u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(wcp_iap_proto_send_start_rgd(&p, "unit") == 0 && p.rgd_sub_sent == 1 && p.rgd_rx_seen == 0);

    rxn = wr_iap_ctrl_pkt(rx, 41u, 2u, 1u, m5201, o);
    wcp_iap_proto_feed(&p, rx, rxn);
    rxn = wr_iap_ctrl_pkt(rx, 42u, 2u, 1u, m5202_a, oa);
    wcp_iap_proto_feed(&p, rx, rxn);
    rxn = wr_iap_ctrl_pkt(rx, 43u, 2u, 1u, m5202_b, ob);
    wcp_iap_proto_feed(&p, rx, rxn);
    rxn = wr_iap_ctrl_pkt(rx, 44u, 2u, 1u, m5204, olg);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(p.rgd_rx_seen == 1 && g_rgd_cb_count == 4u && g_rgd_cb_last_id == 0x5204u);

    char *snap = (char *)malloc(WCP_BUS_RGD_TEXT_MAX);
    CHECK(snap != NULL);
    size_t slen = wcp_bus_format_rgd_snapshot(&g_rgd_cb_state, snap, WCP_BUS_RGD_TEXT_MAX);
    CHECK(slen > 0u);
    CHECK(strncmp(snap, "@routeguidance\n", 15u) == 0);
    CHECK(strstr(snap, "route_state:n:1\n") != NULL);
    CHECK(strstr(snap, "maneuver_state:n:1\n") != NULL);
    CHECK(strstr(snap, "dist_dest_m:n:5000\n") != NULL);
    CHECK(strstr(snap, "dist_maneuver_m:n:250\n") != NULL);
    CHECK(strstr(snap, "eta_seconds:n:12345\n") != NULL);
    CHECK(strstr(snap, "time_remaining_seconds:n:600\n") != NULL);
    CHECK(strstr(snap, "destination:s:Airport Terminal\n") != NULL);
    CHECK(strstr(snap, "lane_guidance_index:n:7\n") != NULL);
    CHECK(strstr(snap, "lane_guidance_slot:n:0\n") != NULL);
    CHECK(strstr(snap, "maneuver_count:n:2\n") != NULL);
    CHECK(strstr(snap, "maneuver_list:s:0,1\n") != NULL);
    CHECK(strstr(snap, "m0_type:n:1\n") != NULL);
    CHECK(strstr(snap, "m0_turn_angle:n:-90\n") != NULL);
    CHECK(strstr(snap, "m0_exit_angle:n:-90\n") != NULL);
    CHECK(strstr(snap, "m0_junction_angles:s:-90,0,90\n") != NULL);
    CHECK(strstr(snap, "m0_ver:n:1\n") != NULL);
    CHECK(strstr(snap, "m0_linked_lane_guidance_index:n:7\n") != NULL);
    CHECK(strstr(snap, "m0_linked_lane_guidance_slot:n:0\n") != NULL);
    CHECK(strstr(snap, "m0_exit_info:s:Exit 12A\n") != NULL);
    CHECK(strstr(snap, "m1_type:n:2\n") != NULL);
    CHECK(strstr(snap, "m1_turn_angle:n:1000\n") != NULL);
    CHECK(strstr(snap, "m1_exit_angle:n:1000\n") != NULL);
    CHECK(strstr(snap, "lg0_index:n:7\n") != NULL);
    CHECK(strstr(snap, "lg0_lane_count:n:2\n") != NULL);
    CHECK(strstr(snap, "lg0_lane_positions:s:0,1\n") != NULL);
    CHECK(strstr(snap, "lg0_lane_directions:s:-90,0\n") != NULL);
    CHECK(strstr(snap, "lg0_lane_status:s:2,1\n") != NULL);
    CHECK(strstr(snap, "lg0_lane_desc:s:Use left lane\n") != NULL);
    CHECK(strstr(snap, "lg0_lane_angles:s:-90,0|0,90\n") != NULL);

    /* 3. Reroute debounce: route_state 1 -> 0 suppresses emit; recovery cancels; 60 ticks emits cleared state */
    uint8_t m_rs0[32];
    size_t ors0 = 6u;
    u8v = 0u; ors0 += wr_tlv(m_rs0 + ors0, 1u, &u8v, 1u);
    m_rs0[0] = 0x40u; m_rs0[1] = 0x40u; wr_be16_val(m_rs0 + 2u, (uint16_t)ors0); wr_be16_val(m_rs0 + 4u, 0x5201u);

    int should_emit = 99;
    CHECK(wcp_rgd_apply_msg(&g_rgd_cb_state, 0x5201u, m_rs0, ors0, &should_emit) == 0);
    CHECK(should_emit == 0 && g_rgd_cb_state.reset_pending_ticks == WCP_RGD_RESET_DEBOUNCE_TICKS);
    CHECK(g_rgd_cb_state.route_state == 1u && g_rgd_cb_state.maneuvers[0].active == 1u);

    /* Recover route_state=1 before expiry */
    uint8_t m_rs1[32];
    size_t ors1 = 6u;
    u8v = 1u; ors1 += wr_tlv(m_rs1 + ors1, 1u, &u8v, 1u);
    m_rs1[0] = 0x40u; m_rs1[1] = 0x40u; wr_be16_val(m_rs1 + 2u, (uint16_t)ors1); wr_be16_val(m_rs1 + 4u, 0x5201u);
    CHECK(wcp_rgd_apply_msg(&g_rgd_cb_state, 0x5201u, m_rs1, ors1, &should_emit) == 0);
    CHECK(should_emit == 1 && g_rgd_cb_state.reset_pending_ticks == 0u && g_rgd_cb_state.maneuvers[0].active == 1u);

    /* Now let debounce expire after 60 ticks */
    CHECK(wcp_rgd_apply_msg(&g_rgd_cb_state, 0x5201u, m_rs0, ors0, &should_emit) == 0);
    CHECK(should_emit == 0);
    for (unsigned t = 0u; t < WCP_RGD_RESET_DEBOUNCE_TICKS - 1u; ++t)
        CHECK(wcp_rgd_tick_20ms(&g_rgd_cb_state) == 0);
    CHECK(wcp_rgd_tick_20ms(&g_rgd_cb_state) == 1);
    CHECK(g_rgd_cb_state.route_state == 0u && g_rgd_cb_state.maneuvers[0].active == 0u && g_rgd_cb_state.lanes[0].active == 0u);
    slen = wcp_bus_format_rgd_snapshot(&g_rgd_cb_state, snap, WCP_BUS_RGD_TEXT_MAX);
    CHECK(slen > 0u && strstr(snap, "route_state:n:0\n") != NULL && strstr(snap, "maneuver_count:n:0\n") != NULL);

    /* 4. Hard clear (source_supports_rg=0) & disconnect clear frame */
    CHECK(wcp_rgd_apply_msg(&g_rgd_cb_state, 0x5201u, m5201, o, &should_emit) == 0 && should_emit == 1);
    CHECK(wcp_rgd_apply_msg(&g_rgd_cb_state, 0x5202u, m5202_a, oa, &should_emit) == 0 && should_emit == 1);
    uint8_t m_hard_clr[32];
    size_t ohc = 6u;
    u8v = 0u; ohc += wr_tlv(m_hard_clr + ohc, 20u, &u8v, 1u);
    m_hard_clr[0] = 0x40u; m_hard_clr[1] = 0x40u; wr_be16_val(m_hard_clr + 2u, (uint16_t)ohc); wr_be16_val(m_hard_clr + 4u, 0x5201u);
    CHECK(wcp_rgd_apply_msg(&g_rgd_cb_state, 0x5201u, m_hard_clr, ohc, &should_emit) == 0 && should_emit == 1);
    CHECK(g_rgd_cb_state.route_state == 0u && g_rgd_cb_state.maneuver_count == 0u && g_rgd_cb_state.maneuvers[0].active == 0u);

    char clr_txt[256];
    size_t clen = wcp_bus_format_rgd_clear("disconnect", clr_txt, sizeof(clr_txt));
    CHECK(clen > 0u && strcmp(clr_txt,
        "@routeguidance\n"
        "route_state:n:0\n"
        "maneuver_count:n:0\n"
        "disconnect_reason:s:disconnect\n") == 0);
    uint8_t cphb[WCP_BUS_HDR_LEN + 256];
    size_t flen = 0u;
    CHECK(wcp_bus_encode_frame(1u, WCP_BUS_EVT_RGD_UPDATE, WCP_BUS_FLAG_STICKY,
                               (const uint8_t *)clr_txt, clen, cphb, sizeof(cphb), &flen) == 0);
    CHECK(rd_be32(cphb + 0u) == WCP_BUS_MAGIC && cphb[8] == 0x00u && cphb[9] == 0x20u && cphb[10] == 0x01u);

    /* Link RST clears rgd_sub_sent / rgd_rx_seen */
    uint8_t rst_pkt[9] = { 0xffu, 0x5au, 0x00u, 0x09u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u };
    rst_pkt[8] = wcp_iap_checksum(rst_pkt, 8u);
    wcp_iap_proto_feed(&p, rst_pkt, sizeof(rst_pkt));
    CHECK(p.rgd_sub_sent == 0 && p.rgd_rx_seen == 0);

    free(snap);
    return 0;
}

static unsigned g_tel_lists_cb_count = 0u;
static struct wcp_iap_tel_lists g_tel_lists_cb_state;

static void mock_on_tel_lists(void *ctx, const struct wcp_iap_tel_lists_delta *delta)
{
    (void)ctx;
    ++g_tel_lists_cb_count;
    (void)wcp_iap_merge_tel_lists(&g_tel_lists_cb_state, delta);
}

static size_t wr_be16_tlv(uint8_t *dst, uint16_t pid, uint16_t val)
{
    uint8_t be[2];
    be[0] = (uint8_t)(val >> 8);
    be[1] = (uint8_t)(val & 0xffu);
    return wr_tlv(dst, pid, be, 2u);
}

static size_t wr_be64_tlv(uint8_t *dst, uint16_t pid, uint64_t val)
{
    uint8_t be[8];
    for (unsigned i = 0u; i < 8u; ++i)
        be[i] = (uint8_t)((val >> ((7u - i) * 8u)) & 0xffu);
    return wr_tlv(dst, pid, be, 8u);
}

static size_t build_tel_entry_grp(uint8_t *dst, uint16_t idx, const char *num, const char *name,
                                  int has_call_fields, uint8_t type, uint64_t ts, uint8_t occ)
{
    size_t o = 0u;
    o += wr_be16_tlv(dst + o, 0u, idx);
    if (num)
        o += wr_tlv(dst + o, 1u, num, strlen(num) + 1u);
    if (name)
        o += wr_tlv(dst + o, 2u, name, strlen(name) + 1u);
    if (has_call_fields) {
        o += wr_tlv(dst + o, 6u, &type, 1u);
        o += wr_be64_tlv(dst + o, 7u, ts);
        o += wr_tlv(dst + o, 9u, &occ, 1u);
    }
    return o;
}

static size_t finalize_4171(uint8_t *msg, size_t off)
{
    msg[0] = 0x40u; msg[1] = 0x40u;
    msg[2] = (uint8_t)(off >> 8); msg[3] = (uint8_t)(off & 0xffu);
    msg[4] = 0x41u; msg[5] = 0x71u;
    return off;
}

static int test_tel_lists_4170_4171_and_carplay_bus(void)
{
    /* 1. Exact 95-byte 0x4170 builder verified against librgd_hook.so */
    static const uint8_t k_exp_4170[95] = {
        0x40, 0x40, 0x00, 0x5f, 0x41, 0x70,
        0x00, 0x2c, 0x00, 0x01,
        0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02,
        0x00, 0x04, 0x00, 0x03, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x05,
        0x00, 0x04, 0x00, 0x06, 0x00, 0x04, 0x00, 0x07, 0x00, 0x04, 0x00, 0x08,
        0x00, 0x04, 0x00, 0x09,
        0x00, 0x06, 0x00, 0x03, 0x00, 0x14,
        0x00, 0x05, 0x00, 0x04, 0x01,
        0x00, 0x1c, 0x00, 0x06,
        0x00, 0x04, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x04, 0x00, 0x02,
        0x00, 0x04, 0x00, 0x03, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04, 0x00, 0x05,
        0x00, 0x06, 0x00, 0x08, 0x00, 0x14
    };
    uint8_t msg4170[128];
    CHECK(wcp_iap_build_start_tel_lists_4170(20u, 20u, msg4170, 94u) == 0u);
    CHECK(wcp_iap_build_start_tel_lists_4170(20u, 20u, msg4170, sizeof(msg4170)) == 95u);
    CHECK(memcmp(msg4170, k_exp_4170, sizeof(k_exp_4170)) == 0);

    /* 2. 0x4171 parse + merge (full, no-op, partial, shrink, clear, OOB, sanitization) */
    struct wcp_iap_tel_lists state;
    struct wcp_iap_tel_lists_delta delta;
    memset(&state, 0, sizeof(state));

    uint8_t msg[1024], grp[256];
    size_t off = 6u, gl = 0u;
    gl = build_tel_entry_grp(grp, 0u, "10010", "Support A", 1, 1u, 1000ULL, 1u);
    off += wr_tlv(msg + off, 1u, grp, gl);
    gl = build_tel_entry_grp(grp, 1u, "10086", "Support B", 1, 2u, 2000ULL, 1u);
    off += wr_tlv(msg + off, 1u, grp, gl);
    gl = build_tel_entry_grp(grp, 2u, "10000", "Support C", 1, 3u, 3000ULL, 4u);
    off += wr_tlv(msg + off, 1u, grp, gl);
    off += wr_be16_tlv(msg + off, 2u, 3u);
    gl = build_tel_entry_grp(grp, 0u, "5550101", "Fav One", 0, 0u, 0ULL, 0u);
    off += wr_tlv(msg + off, 6u, grp, gl);
    gl = build_tel_entry_grp(grp, 1u, "5550102", "Fav Two", 0, 0u, 0ULL, 0u);
    off += wr_tlv(msg + off, 6u, grp, gl);
    off += wr_be16_tlv(msg + off, 7u, 2u);
    off = finalize_4171(msg, off);

    CHECK(wcp_iap_parse_tel_lists_4171(msg, off, &delta) == 0);
    CHECK(wcp_iap_merge_tel_lists(&state, &delta) == 1);
    CHECK(state.recents.count == 3u && state.favorites.count == 2u);
    CHECK(strcmp(state.recents.items[2].a, "10000") == 0 &&
          strcmp(state.recents.items[2].b, "Support C") == 0 &&
          state.recents.items[2].type == 3u && state.recents.items[2].ts == 3000ULL &&
          state.recents.items[2].occ == 4u);
    CHECK(strcmp(state.favorites.items[1].a, "5550102") == 0 &&
          strcmp(state.favorites.items[1].b, "Fav Two") == 0);

    /* Identical re-delivery returns changed == 0 */
    CHECK(wcp_iap_merge_tel_lists(&state, &delta) == 0);

    /* Partial update: single recent index 1 only -> favorites preserved, count preserved */
    off = 6u;
    gl = build_tel_entry_grp(grp, 1u, "10086NEW\r\n", "Line\nBreak", 1, 3u, 2500ULL, 2u);
    off += wr_tlv(msg + off, 1u, grp, gl);
    off = finalize_4171(msg, off);
    CHECK(wcp_iap_parse_tel_lists_4171(msg, off, &delta) == 0);
    CHECK(wcp_iap_merge_tel_lists(&state, &delta) == 1);
    CHECK(state.recents.count == 3u && state.favorites.count == 2u);
    CHECK(strcmp(state.recents.items[1].a, "10086NEW  ") == 0 &&
          strcmp(state.recents.items[1].b, "Line Break") == 0 &&
          state.recents.items[1].type == 3u && state.recents.items[1].ts == 2500ULL &&
          state.recents.items[1].occ == 2u);

    /* Format EVT_TEL_LISTS and encode CPHB frame */
    char bus_txt[2048];
    size_t blen = wcp_bus_format_tel_lists(&state, bus_txt, sizeof(bus_txt));
    CHECK(blen > 0u &&
          strstr(bus_txt, "@telephony\nr.n:n:3\n") == bus_txt &&
          strstr(bus_txt, "r.1.a:s:10086NEW  \nr.1.b:s:Line Break\nr.1.type:n:3\nr.1.ts:n:2500\nr.1.occ:n:2\n") != NULL &&
          strstr(bus_txt, "f.n:n:2\nf.0.a:s:5550101\nf.0.b:s:Fav One\n") != NULL);

    /* Timezone offset formatting: default is 0; +28800 adds to non-zero ts while keeping 0 as 0; negative clamps cleanly */
    CHECK(WCP_BUS_DEFAULT_TZ_OFFSET_SEC == 0);
    state.recents.items[2].ts = 0ULL;
    blen = wcp_bus_format_tel_lists_tz(&state, 28800, bus_txt, sizeof(bus_txt));
    CHECK(blen > 0u &&
          strstr(bus_txt, "r.1.ts:n:31300\n") != NULL &&
          strstr(bus_txt, "r.2.ts:n:0\n") != NULL);
    state.recents.items[2].ts = 100ULL;
    blen = wcp_bus_format_tel_lists_tz(&state, -3600, bus_txt, sizeof(bus_txt));
    CHECK(blen > 0u && strstr(bus_txt, "r.2.ts:n:0\n") != NULL);
    blen = wcp_bus_format_tel_lists(&state, bus_txt, sizeof(bus_txt));
    CHECK(blen > 0u);
    uint8_t cphb[WCP_BUS_HDR_LEN + 2048];
    size_t flen = 0u;
    CHECK(wcp_bus_encode_frame(1u, WCP_BUS_EVT_TEL_LISTS, WCP_BUS_FLAG_STICKY,
                               (const uint8_t *)bus_txt, blen, cphb, sizeof(cphb), &flen) == 0);
    CHECK(rd_be32(cphb + 0u) == WCP_BUS_MAGIC && cphb[8] == 0x00u && cphb[9] == 0x40u && cphb[10] == 0x01u);

    /* Shrink recents to 2, then clear recents (0) preserving favorites, then clear favorites */
    off = finalize_4171(msg, 6u + wr_be16_tlv(msg + 6u, 2u, 2u));
    CHECK(wcp_iap_parse_tel_lists_4171(msg, off, &delta) == 0);
    CHECK(wcp_iap_merge_tel_lists(&state, &delta) == 1);
    CHECK(state.recents.count == 2u && state.recents.items[2].a[0] == '\0' && state.favorites.count == 2u);

    off = finalize_4171(msg, 6u + wr_be16_tlv(msg + 6u, 2u, 0u));
    CHECK(wcp_iap_parse_tel_lists_4171(msg, off, &delta) == 0);
    CHECK(wcp_iap_merge_tel_lists(&state, &delta) == 1);
    CHECK(state.recents.count == 0u && state.favorites.count == 2u);

    off = finalize_4171(msg, 6u + wr_be16_tlv(msg + 6u, 7u, 0u));
    CHECK(wcp_iap_parse_tel_lists_4171(msg, off, &delta) == 0);
    CHECK(wcp_iap_merge_tel_lists(&state, &delta) == 1);
    CHECK(state.recents.count == 0u && state.favorites.count == 0u);

    /* Reset NULL format */
    blen = wcp_bus_format_tel_lists(NULL, bus_txt, sizeof(bus_txt));
    CHECK(blen > 0u && strcmp(bus_txt, "@telephony\nr.n:n:0\nf.n:n:0\n") == 0);

    /* OOB index >= 20 ignored & malformed length rejected */
    off = 6u;
    gl = build_tel_entry_grp(grp, 25u, "999", "OOB", 1, 1u, 10ULL, 1u);
    off += wr_tlv(msg + off, 1u, grp, gl);
    off = finalize_4171(msg, off);
    CHECK(wcp_iap_parse_tel_lists_4171(msg, off, &delta) == 0 && delta.recents.present_mask == 0u);
    msg[2] = 0x03u; /* declared len > actual */
    CHECK(wcp_iap_parse_tel_lists_4171(msg, off, &delta) == WCP_kMalformedErr);

    /* 3. Full FSM feed of 0x4171 -> on_tel_lists + Link RST clears tel_lists flags */
    struct wcp_iap_proto p;
    struct wcp_iap_proto_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.log_fn = test_log;
    ops.tx_bytes = mock_tx_bytes;
    ops.on_tel_lists = mock_on_tel_lists;

    g_tx_stream_len = 0u; g_tel_lists_cb_count = 0u; g_log_len = 0u;
    memset(&g_tel_lists_cb_state, 0, sizeof(g_tel_lists_cb_state));
    wcp_iap_proto_init(&p, &ops, NULL);
    static const uint8_t detect[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };
    wcp_iap_proto_feed(&p, detect, sizeof(detect));
    uint8_t rx[1024];
    size_t rxn = wr_iap_synack(rx, 40u, 1u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(wcp_iap_proto_send_start_tel_lists(&p, "unit") == 0 && p.tel_lists_sub_sent == 1);

    off = 6u;
    gl = build_tel_entry_grp(grp, 0u, "114", "Directory", 1, 2u, 5555ULL, 1u);
    off += wr_tlv(msg + off, 1u, grp, gl);
    off += wr_be16_tlv(msg + off, 2u, 1u);
    off = finalize_4171(msg, off);
    rxn = wr_iap_ctrl_pkt(rx, 41u, 2u, 1u, msg, off);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(p.tel_lists_rx_seen == 1 && g_tel_lists_cb_count == 1u &&
          g_tel_lists_cb_state.recents.count == 1u &&
          strcmp(g_tel_lists_cb_state.recents.items[0].b, "Directory") == 0);

    uint8_t rst_pkt[9] = { 0xffu, 0x5au, 0x00u, 0x09u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u };
    rst_pkt[8] = wcp_iap_checksum(rst_pkt, 8u);
    wcp_iap_proto_feed(&p, rst_pkt, sizeof(rst_pkt));
    CHECK(p.tel_lists_sub_sent == 0 && p.tel_lists_rx_seen == 0);

    return 0;
}

static unsigned g_call_cb_count = 0u;
static struct wcp_iap_call_state g_call_cb_state;

static void mock_on_call_state(void *ctx, const struct wcp_iap_call_state *call)
{
    (void)ctx;
    ++g_call_cb_count;
    wcp_iap_merge_call_state(&g_call_cb_state, call);
}

static size_t build_4155_msg(uint8_t *msg, const char *phone, const char *caller,
                             int has_status, uint8_t status,
                             int has_dir, uint8_t dir,
                             const char *call_id, int add_vcard_tlv5)
{
    size_t off = 6u;
    if (phone)
        off += wr_tlv(msg + off, 0u, phone, strlen(phone) + 1u);
    if (caller)
        off += wr_tlv(msg + off, 1u, caller, strlen(caller) + 1u);
    if (has_status)
        off += wr_tlv(msg + off, 2u, &status, 1u);
    if (has_dir)
        off += wr_tlv(msg + off, 3u, &dir, 1u);
    if (call_id)
        off += wr_tlv(msg + off, 4u, call_id, strlen(call_id) + 1u);
    if (add_vcard_tlv5) {
        uint8_t vc = 7u;
        off += wr_tlv(msg + off, 5u, &vc, 1u);
    }
    msg[0] = 0x40u; msg[1] = 0x40u;
    msg[2] = (uint8_t)(off >> 8); msg[3] = (uint8_t)(off & 0xffu);
    msg[4] = 0x41u; msg[5] = 0x55u;
    return off;
}

static int test_call_state_4154_4155_and_pps(void)
{
    /* 1. 0x4154 & 0x4156 exact 6-byte builders (no TLV 5 vCard) */
    uint8_t b6[16];
    CHECK(wcp_iap_build_start_call_state_4154(b6, 5u) == 0u);
    CHECK(wcp_iap_build_start_call_state_4154(b6, sizeof(b6)) == 6u);
    static const uint8_t k_exp_4154[6] = { 0x40u, 0x40u, 0x00u, 0x06u, 0x41u, 0x54u };
    CHECK(memcmp(b6, k_exp_4154, 6u) == 0);

    CHECK(wcp_iap_build_stop_call_state_4156(b6, 5u) == 0u);
    CHECK(wcp_iap_build_stop_call_state_4156(b6, sizeof(b6)) == 6u);
    static const uint8_t k_exp_4156[6] = { 0x40u, 0x40u, 0x00u, 0x06u, 0x41u, 0x56u };
    CHECK(memcmp(b6, k_exp_4156, 6u) == 0);

    /* 2. 0x4155 parser across status/dir variants + sanitization + vCard ignore */
    uint8_t msg[256];
    struct wcp_iap_call_state cs, cur;
    char pps[512];

    size_t mlen = build_4155_msg(msg, "10086\r\n", "Line\nName", 1, 3u, 1, 0u, "CALL-A", 1);
    CHECK(wcp_iap_parse_call_state_4155(msg, mlen, &cs) == 0);
    CHECK(cs.present_mask == (WCP_CALL_PHONE | WCP_CALL_NAME | WCP_CALL_STATUS | WCP_CALL_DIR | WCP_CALL_ID));
    CHECK(cs.status == 3u && cs.direction == 0u &&
          strcmp(cs.phone, "10086  ") == 0 && strcmp(cs.caller, "Line Name") == 0 &&
          strcmp(cs.call_id, "CALL-A") == 0);
    CHECK(wcp_iap_format_call_state_pps(&cs, pps, sizeof(pps)) > 0u &&
          strcmp(pps,
                 "CallStatePhoneNumber::10086  \n"
                 "CallStateCallerName::Line Name\n"
                 "CallStateStatus::Connecting\n"
                 "CallStateDirection::Incoming\n"
                 "UniqueCallID::CALL-A\n") == 0);

    /* Merge partial update for SAME UniqueCallID -> preserves phone/caller/dir */
    memset(&cur, 0, sizeof(cur));
    cur.direction = 2u;
    wcp_iap_merge_call_state(&cur, &cs);
    mlen = build_4155_msg(msg, NULL, NULL, 1, 1u, 0, 0u, "CALL-A", 0);
    CHECK(wcp_iap_parse_call_state_4155(msg, mlen, &cs) == 0);
    wcp_iap_merge_call_state(&cur, &cs);
    CHECK(strcmp(cur.phone, "10086  ") == 0 && strcmp(cur.caller, "Line Name") == 0 &&
          cur.status == 1u && cur.direction == 0u);
    CHECK(wcp_iap_format_call_state_pps(&cur, pps, sizeof(pps)) > 0u &&
          strstr(pps, "CallStateStatus::Active\nCallStateDirection::Incoming\n") != NULL);

    /* Holding + Outgoing */
    mlen = build_4155_msg(msg, "10010", "Support", 1, 2u, 1, 1u, "CALL-B", 0);
    CHECK(wcp_iap_parse_call_state_4155(msg, mlen, &cs) == 0);
    /* Different UniqueCallID -> clears previous caller/phone before merge */
    wcp_iap_merge_call_state(&cur, &cs);
    CHECK(strcmp(cur.phone, "10010") == 0 && strcmp(cur.caller, "Support") == 0 &&
          strcmp(cur.call_id, "CALL-B") == 0 && cur.status == 2u && cur.direction == 1u);
    CHECK(wcp_iap_format_call_state_pps(&cur, pps, sizeof(pps)) > 0u &&
          strstr(pps, "CallStateStatus::Holding\nCallStateDirection::Outgoing\n") != NULL);

    /* Partial update with new UniqueCallID and NO callerName must clear old callerName */
    mlen = build_4155_msg(msg, "10000", NULL, 1, 3u, 1, 1u, "CALL-C", 0);
    CHECK(wcp_iap_parse_call_state_4155(msg, mlen, &cs) == 0);
    wcp_iap_merge_call_state(&cur, &cs);
    CHECK(strcmp(cur.phone, "10000") == 0 && cur.caller[0] == '\0' &&
          (cur.present_mask & WCP_CALL_NAME) == 0u &&
          strcmp(cur.call_id, "CALL-C") == 0);

    /* Unknown status=4, dir=2 and Disconnected=0 + NULL clear + overflow */
    mlen = build_4155_msg(msg, "999", "U", 1, 4u, 1, 2u, "CALL-D", 0);
    CHECK(wcp_iap_parse_call_state_4155(msg, mlen, &cs) == 0);
    CHECK(wcp_iap_format_call_state_pps(&cs, pps, sizeof(pps)) > 0u &&
          strstr(pps, "CallStateStatus::Unknown\nCallStateDirection::Unknown\n") != NULL);
    CHECK(wcp_iap_format_call_state_pps(NULL, pps, sizeof(pps)) > 0u &&
          strcmp(pps,
                 "CallStatePhoneNumber::\n"
                 "CallStateCallerName::\n"
                 "CallStateStatus::Disconnected\n"
                 "CallStateDirection::Unknown\n"
                 "UniqueCallID::\n") == 0);
    CHECK(wcp_iap_format_call_state_pps(NULL, pps, 16u) == 0u && pps[0] == '\0');

    /* Malformed length rejected */
    msg[2] = 0x05u;
    CHECK(wcp_iap_parse_call_state_4155(msg, mlen, &cs) == WCP_kMalformedErr);

    /* 3. Full FSM feed of 0x4155 -> on_call_state, 0x4156 stop, and Link RST cleanup */
    struct wcp_iap_proto p;
    struct wcp_iap_proto_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.log_fn = test_log;
    ops.tx_bytes = mock_tx_bytes;
    ops.on_call_state = mock_on_call_state;

    g_tx_stream_len = 0u; g_call_cb_count = 0u; g_log_len = 0u;
    memset(&g_call_cb_state, 0, sizeof(g_call_cb_state));
    g_call_cb_state.direction = 2u;
    wcp_iap_proto_init(&p, &ops, NULL);
    static const uint8_t detect[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };
    wcp_iap_proto_feed(&p, detect, sizeof(detect));
    uint8_t rx[512];
    size_t rxn = wr_iap_synack(rx, 50u, 1u);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(wcp_iap_proto_send_start_call_state(&p, "unit") == 0 && p.call_state_sub_sent == 1);

    size_t pos = 0u;
    const uint8_t *pkt = NULL;
    size_t plen = 0u;
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 6u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && pkt[4] == 0x80u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 50u);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 16u && rd_be16(pkt + 13u) == 0x4154u);

    mlen = build_4155_msg(msg, "13800138000", "Alice", 1, 3u, 1, 0u, "ID-1", 0);
    rxn = wr_iap_ctrl_pkt(rx, 51u, 2u, 1u, msg, mlen);
    wcp_iap_proto_feed(&p, rx, rxn);
    CHECK(p.call_state_rx_seen == 1 && g_call_cb_count == 1u &&
          g_call_cb_state.status == 3u && g_call_cb_state.direction == 0u &&
          strcmp(g_call_cb_state.caller, "Alice") == 0);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 9u && pkt[6] == 51u);

    CHECK(wcp_iap_proto_send_stop_call_state(&p) == 0);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 16u && rd_be16(pkt + 13u) == 0x4156u);

    uint8_t rst_pkt[9] = { 0xffu, 0x5au, 0x00u, 0x09u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u };
    rst_pkt[8] = wcp_iap_checksum(rst_pkt, 8u);
    wcp_iap_proto_feed(&p, rst_pkt, sizeof(rst_pkt));
    CHECK(p.call_state_sub_sent == 0 && p.call_state_rx_seen == 0);

    return 0;
}

struct bus_rx_rec {
    unsigned count;
    uint16_t types[8];
    uint8_t flags[8];
    size_t lens[8];
    uint8_t pays[8][32];
};

static void mock_bus_rx_cb(void *ctx, uint16_t type, uint8_t flags,
                           const uint8_t *payload, size_t payload_len)
{
    struct bus_rx_rec *r = (struct bus_rx_rec *)ctx;
    if (r->count < 8u) {
        unsigned idx = r->count;
        r->types[idx] = type;
        r->flags[idx] = flags;
        r->lens[idx] = payload_len;
        if (payload && payload_len > 0u && payload_len <= 32u)
            memcpy(r->pays[idx], payload, payload_len);
    }
    ++r->count;
}

static unsigned g_time_cb_count = 0u;
static struct wcp_iap_device_time g_time_cb_state;

static void mock_on_device_time(void *ctx, const struct wcp_iap_device_time *dt)
{
    (void)ctx;
    ++g_time_cb_count;
    if (dt)
        g_time_cb_state = *dt;
}

static size_t build_4e0b_msg(uint8_t *msg,
                             int has_sec, uint64_t unix_sec,
                             int has_tz, int16_t tz_min,
                             int has_dst, size_t dst_len, int16_t dst_val)
{
    size_t off = 6u;
    if (has_sec) {
        uint8_t b[8];
        for (unsigned i = 0u; i < 8u; ++i)
            b[i] = (uint8_t)((unix_sec >> ((7u - i) * 8u)) & 0xffu);
        off += wr_tlv(msg + off, 0u, b, 8u);
    }
    if (has_tz) {
        uint8_t b[2] = { (uint8_t)(((uint16_t)tz_min >> 8) & 0xffu),
                         (uint8_t)((uint16_t)tz_min & 0xffu) };
        off += wr_tlv(msg + off, 1u, b, 2u);
    }
    if (has_dst) {
        if (dst_len == 1u) {
            uint8_t b = (uint8_t)(int8_t)dst_val;
            off += wr_tlv(msg + off, 2u, &b, 1u);
        } else {
            uint8_t b[2] = { (uint8_t)(((uint16_t)dst_val >> 8) & 0xffu),
                             (uint8_t)((uint16_t)dst_val & 0xffu) };
            off += wr_tlv(msg + off, 2u, b, 2u);
        }
    }
    msg[0] = 0x40u; msg[1] = 0x40u;
    msg[2] = (uint8_t)(off >> 8); msg[3] = (uint8_t)off;
    msg[4] = 0x4eu; msg[5] = 0x0bu;
    return off;
}

static int test_stepB_bus_tel_cmds_and_4e0b_tz(void)
{
    /* 1. EVT_CLIENT_ROLE formatting + CPHB framing */
    char role[128];
    size_t rlen = wcp_bus_format_client_role(12345, role, sizeof(role));
    CHECK(rlen > 0u && strcmp(role, "@client\nrole:s:mm-ipod\npid:n:12345\n") == 0);
    CHECK(wcp_bus_format_client_role(12345, role, 10u) == 0u && role[0] == '\0');

    uint8_t role_frame[WCP_BUS_HDR_LEN + 128];
    size_t rflen = 0u;
    CHECK(wcp_bus_encode_frame(7u, WCP_BUS_EVT_CLIENT_ROLE, 0u,
                               (const uint8_t *)role, rlen,
                               role_frame, sizeof(role_frame), &rflen) == 0);
    CHECK(rd_be32(role_frame + 0u) == WCP_BUS_MAGIC &&
          role_frame[8] == 0x00u && role_frame[9] == 0x05u && role_frame[10] == 0x00u);

    /* 2. Streaming CPHB command RX parser (single, byte-by-byte split, coalesced, oversized skip, bad magic) */
    uint8_t f1[WCP_BUS_HDR_LEN + 2], f2[WCP_BUS_HDR_LEN + 2], f_big[WCP_BUS_HDR_LEN + 300];
    size_t f1_len = 0u, f2_len = 0u, fb_len = 0u;
    uint8_t cmd_accept[2] = { WCP_TEL_CMD_ACCEPT, 0u };
    uint8_t cmd_mute1[2] = { WCP_TEL_CMD_MUTE, 1u };
    uint8_t big_pay[300];
    memset(big_pay, 0x5au, sizeof(big_pay));
    CHECK(wcp_bus_encode_frame(1u, WCP_BUS_CMD_TEL, WCP_BUS_FLAG_BINARY, cmd_accept, 2u, f1, sizeof(f1), &f1_len) == 0);
    CHECK(wcp_bus_encode_frame(2u, WCP_BUS_CMD_TEL, WCP_BUS_FLAG_BINARY, cmd_mute1, 2u, f2, sizeof(f2), &f2_len) == 0);
    CHECK(wcp_bus_encode_frame(3u, WCP_BUS_CMD_PING, 0u, big_pay, sizeof(big_pay), f_big, sizeof(f_big), &fb_len) == 0);

    struct wcp_bus_cmd_rx rx;
    struct bus_rx_rec rec;
    wcp_bus_cmd_rx_init(&rx);
    memset(&rec, 0, sizeof(rec));
    for (size_t i = 0u; i < f1_len; ++i)
        CHECK(wcp_bus_cmd_rx_feed(&rx, f1 + i, 1u, mock_bus_rx_cb, &rec) == 0);
    CHECK(rec.count == 1u && rec.types[0] == WCP_BUS_CMD_TEL && rec.flags[0] == WCP_BUS_FLAG_BINARY &&
          rec.lens[0] == 2u && rec.pays[0][0] == WCP_TEL_CMD_ACCEPT && rec.pays[0][1] == 0u);

    /* Coalesced: oversized non-CMD frame followed by CMD_TEL + empty CMD_PING */
    uint8_t f_ping[WCP_BUS_HDR_LEN];
    size_t fp_len = 0u;
    CHECK(wcp_bus_encode_frame(4u, WCP_BUS_CMD_PING, 0u, NULL, 0u, f_ping, sizeof(f_ping), &fp_len) == 0);
    uint8_t stream[1024];
    memcpy(stream, f_big, fb_len);
    memcpy(stream + fb_len, f2, f2_len);
    memcpy(stream + fb_len + f2_len, f_ping, fp_len);
    memset(&rec, 0, sizeof(rec));
    CHECK(wcp_bus_cmd_rx_feed(&rx, stream, fb_len + f2_len + fp_len, mock_bus_rx_cb, &rec) == 0);
    CHECK(rec.count == 2u &&
          rec.types[0] == WCP_BUS_CMD_TEL && rec.pays[0][0] == WCP_TEL_CMD_MUTE && rec.pays[0][1] == 1u &&
          rec.types[1] == WCP_BUS_CMD_PING && rec.lens[1] == 0u);

    uint8_t bad_magic[16] = { 0x00u, 0x01u, 0x02u, 0x03u };
    CHECK(wcp_bus_cmd_rx_feed(&rx, bad_magic, sizeof(bad_magic), mock_bus_rx_cb, &rec) == WCP_kMalformedErr);

    /* 3. Exact iAP2 0x415b..0x4160 builder bytes & invalid command rejections */
    uint8_t msg[32];
    uint16_t mid = 0u;
    static const uint8_t k_mute1[11] = { 0x40u, 0x40u, 0x00u, 0x0bu, 0x41u, 0x60u, 0x00u, 0x05u, 0x00u, 0x00u, 0x01u };
    static const uint8_t k_hold0[11] = { 0x40u, 0x40u, 0x00u, 0x0bu, 0x41u, 0x5fu, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u };
    static const uint8_t k_acc[11]   = { 0x40u, 0x40u, 0x00u, 0x0bu, 0x41u, 0x5bu, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u };
    static const uint8_t k_end[11]   = { 0x40u, 0x40u, 0x00u, 0x0bu, 0x41u, 0x5cu, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u };
    static const uint8_t k_swap[6]   = { 0x40u, 0x40u, 0x00u, 0x06u, 0x41u, 0x5du };

    CHECK(wcp_iap_build_tel_cmd(WCP_TEL_CMD_MUTE, 9u, msg, sizeof(msg), &mid) == 11u &&
          mid == 0x4160u && memcmp(msg, k_mute1, 11u) == 0);
    CHECK(wcp_iap_build_tel_cmd(WCP_TEL_CMD_HOLD, 0u, msg, sizeof(msg), &mid) == 11u &&
          mid == 0x415fu && memcmp(msg, k_hold0, 11u) == 0);
    CHECK(wcp_iap_build_tel_cmd(WCP_TEL_CMD_ACCEPT, 0u, msg, sizeof(msg), &mid) == 11u &&
          mid == 0x415bu && memcmp(msg, k_acc, 11u) == 0);
    CHECK(wcp_iap_build_tel_cmd(WCP_TEL_CMD_END, 0u, msg, sizeof(msg), &mid) == 11u &&
          mid == 0x415cu && memcmp(msg, k_end, 11u) == 0);
    CHECK(wcp_iap_build_tel_cmd(WCP_TEL_CMD_SWAP, 1u, msg, sizeof(msg), &mid) == 6u &&
          mid == 0x415du && memcmp(msg, k_swap, 6u) == 0);
    CHECK(wcp_iap_build_tel_cmd(0u, 0u, msg, sizeof(msg), &mid) == 0u && mid == 0u);
    CHECK(wcp_iap_build_tel_cmd(6u, 0u, msg, sizeof(msg), &mid) == 0u && mid == 0u);
    CHECK(wcp_iap_build_tel_cmd(WCP_TEL_CMD_ACCEPT, 0u, msg, 10u, &mid) == 0u);
    CHECK(wcp_iap_build_tel_cmd(WCP_TEL_CMD_SWAP, 0u, msg, 5u, &mid) == 0u);

    /* 4. 0x4E0B DeviceTimeUpdate parsing across positive, negative, half-hour, zero, DST, OOB, malformed */
    uint8_t tmsg[64];
    struct wcp_iap_device_time dt;
    size_t tlen = build_4e0b_msg(tmsg, 1, 1733130000ULL, 1, 480, 1, 1u, 0);
    CHECK(wcp_iap_parse_device_time_4e0b(tmsg, tlen, &dt) == 0);
    CHECK(dt.has_unix_sec == 1u && dt.unix_sec == 1733130000ULL &&
          dt.has_tz_min == 1u && dt.tz_offset_min == 480 && dt.tz_offset_sec == 28800 &&
          dt.has_dst == 1u && dt.dst_len == 1u && dt.dst_raw == 0);

    tlen = build_4e0b_msg(tmsg, 0, 0ULL, 1, -300, 1, 2u, 60);
    CHECK(wcp_iap_parse_device_time_4e0b(tmsg, tlen, &dt) == 0);
    CHECK(dt.has_unix_sec == 0u && dt.has_tz_min == 1u && dt.tz_offset_min == -300 &&
          dt.tz_offset_sec == -18000 && dt.has_dst == 1u && dt.dst_len == 2u && dt.dst_raw == 60);

    tlen = build_4e0b_msg(tmsg, 0, 0ULL, 1, 330, 0, 0u, 0);
    CHECK(wcp_iap_parse_device_time_4e0b(tmsg, tlen, &dt) == 0 &&
          dt.has_tz_min == 1u && dt.tz_offset_sec == 19800);

    tlen = build_4e0b_msg(tmsg, 0, 0ULL, 1, 0, 0, 0u, 0);
    CHECK(wcp_iap_parse_device_time_4e0b(tmsg, tlen, &dt) == 0 &&
          dt.has_tz_min == 1u && dt.tz_offset_sec == 0);

    /* OOB timezone minutes (+900 = +15h, -800) rejected cleanly without setting has_tz_min */
    tlen = build_4e0b_msg(tmsg, 0, 0ULL, 1, 900, 0, 0u, 0);
    CHECK(wcp_iap_parse_device_time_4e0b(tmsg, tlen, &dt) == 0 && dt.has_tz_min == 0u);
    tlen = build_4e0b_msg(tmsg, 0, 0ULL, 1, -800, 0, 0u, 0);
    CHECK(wcp_iap_parse_device_time_4e0b(tmsg, tlen, &dt) == 0 && dt.has_tz_min == 0u);
    tmsg[2] = 0x05u;
    CHECK(wcp_iap_parse_device_time_4e0b(tmsg, tlen, &dt) == WCP_kMalformedErr);

    /* 5. Timezone priority chain: env > dynamic > default(0) */
    int32_t env_v = -1;
    CHECK(wcp_bus_parse_tz_env_str("32400", &env_v) == 1 && env_v == 32400);
    CHECK(wcp_bus_parse_tz_env_str("-18000", &env_v) == 1 && env_v == -18000);
    CHECK(wcp_bus_parse_tz_env_str("bad", &env_v) == 0);
    CHECK(wcp_bus_parse_tz_env_str("", &env_v) == 0);
    CHECK(wcp_bus_resolve_tz_offset("32400", 1, 28800) == 32400);
    CHECK(wcp_bus_resolve_tz_offset("bad", 1, 28800) == 28800);
    CHECK(wcp_bus_resolve_tz_offset(NULL, 1, -18000) == -18000);
    CHECK(wcp_bus_resolve_tz_offset(NULL, 1, 99999) == 50400);
    CHECK(wcp_bus_resolve_tz_offset(NULL, 0, 28800) == 0);

    /* 6. Full FSM integration: CMD_TEL TX (0x415b/0x415d) + 0x4E0B RX -> on_device_time + Link RST */
    struct wcp_iap_proto p;
    struct wcp_iap_proto_ops ops;
    memset(&ops, 0, sizeof(ops));
    ops.log_fn = test_log;
    ops.tx_bytes = mock_tx_bytes;
    ops.on_device_time = mock_on_device_time;

    g_tx_stream_len = 0u; g_time_cb_count = 0u; g_log_len = 0u;
    memset(&g_time_cb_state, 0, sizeof(g_time_cb_state));
    wcp_iap_proto_init(&p, &ops, NULL);
    CHECK(wcp_iap_proto_send_tel_cmd(&p, WCP_TEL_CMD_ACCEPT, 0u) == WCP_kStateErr);

    static const uint8_t detect[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };
    wcp_iap_proto_feed(&p, detect, sizeof(detect));
    uint8_t rx_buf[256];
    size_t rxn = wr_iap_synack(rx_buf, 50u, 1u);
    wcp_iap_proto_feed(&p, rx_buf, rxn);
    size_t pos = g_tx_stream_len;

    CHECK(wcp_iap_proto_send_tel_cmd(&p, WCP_TEL_CMD_ACCEPT, 0u) == 0);
    CHECK(wcp_iap_proto_send_tel_cmd(&p, WCP_TEL_CMD_SWAP, 0u) == 0);
    CHECK(wcp_iap_proto_send_tel_cmd(&p, 99u, 0u) == WCP_kParamErr);
    const uint8_t *pkt = NULL;
    size_t plen = 0u;
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 21u && rd_be16(pkt + 13u) == 0x415bu);
    CHECK(pop_tx_pkt(&pos, &pkt, &plen) == 0 && plen == 16u && rd_be16(pkt + 13u) == 0x415du);
    CHECK(strstr(g_log_buf, "IAP_TEL_CMD_TX cmd=3 arg=0 msg=0x415b rc=0") != NULL);
    CHECK(strstr(g_log_buf, "IAP_TEL_CMD_TX cmd=5 arg=0 msg=0x415d rc=0") != NULL);

    tlen = build_4e0b_msg(tmsg, 1, 1733130000ULL, 1, 480, 1, 1u, 0);
    rxn = wr_iap_ctrl_pkt(rx_buf, 51u, 2u, 1u, tmsg, tlen);
    wcp_iap_proto_feed(&p, rx_buf, rxn);
    CHECK(p.time_rx_seen == 1 && g_time_cb_count == 1u &&
          g_time_cb_state.has_tz_min == 1u && g_time_cb_state.tz_offset_sec == 28800);

    uint8_t rst_pkt[9] = { 0xffu, 0x5au, 0x00u, 0x09u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u };
    rst_pkt[8] = wcp_iap_checksum(rst_pkt, 8u);
    wcp_iap_proto_feed(&p, rst_pkt, sizeof(rst_pkt));
    CHECK(p.time_rx_seen == 0);

    return 0;
}

int main(int argc, char **argv)
{
    int rc;
    const char *dump_path = (argc > 1) ? argv[1] : NULL;
    const char *png_dump_path = (argc > 2) ? argv[2] : NULL;
    if ((rc = test_crypto_records()) != 0) {
        fprintf(stderr, "test_crypto_records failed: %d\n", rc);
        return 1;
    }
    if ((rc = test_builders_cfg_and_merge()) != 0) {
        fprintf(stderr, "test_builders_cfg_and_merge failed: %d\n", rc);
        return 2;
    }
    if ((rc = test_bplist_and_datastream(dump_path)) != 0) {
        fprintf(stderr, "test_bplist_and_datastream failed: %d\n", rc);
        return 3;
    }
    if ((rc = test_proto_full_and_skip_auth()) != 0) {
        fprintf(stderr, "test_proto_full_and_skip_auth failed: %d\n", rc);
        return 4;
    }
    if ((rc = test_rxq_ring()) != 0) {
        fprintf(stderr, "test_rxq_ring failed: %d\n", rc);
        return 5;
    }
    if ((rc = test_telephony_and_carplay_bus()) != 0) {
        fprintf(stderr, "test_telephony_and_carplay_bus failed: %d\n", rc);
        return 6;
    }
    if ((rc = test_np_clock_1hz_smoothing()) != 0) {
        fprintf(stderr, "test_np_clock_1hz_smoothing failed: %d\n", rc);
        return 7;
    }
    if ((rc = test_file_transfer_and_coverart(png_dump_path)) != 0) {
        fprintf(stderr, "test_file_transfer_and_coverart failed: %d\n", rc);
        return 8;
    }
    if ((rc = test_rgd_rgi_and_carplay_bus()) != 0) {
        fprintf(stderr, "test_rgd_rgi_and_carplay_bus failed: %d\n", rc);
        return 9;
    }
    if ((rc = test_tel_lists_4170_4171_and_carplay_bus()) != 0) {
        fprintf(stderr, "test_tel_lists_4170_4171_and_carplay_bus failed: %d\n", rc);
        return 10;
    }
    if ((rc = test_call_state_4154_4155_and_pps()) != 0) {
        fprintf(stderr, "test_call_state_4154_4155_and_pps failed: %d\n", rc);
        return 11;
    }
    if ((rc = test_stepB_bus_tel_cmds_and_4e0b_tz()) != 0) {
        fprintf(stderr, "test_stepB_bus_tel_cmds_and_4e0b_tz failed: %d\n", rc);
        return 12;
    }
    printf("PASS: test_wcp_iap_channel (crypto, cfg+0x1D01+0x001E, 0x5001+1Hz/lead350, 0x4154..0x4160+0x4170..0x4171+0x4E0B+0x5200..0x5204+CPHB, FT+PNG170, bplist/DataStream, v2 FSM, rxq ring)\n");
    return 0;
}
"""


def _verify_png170(png_bytes: bytes):
    import struct
    import zlib
    assert png_bytes[:8] == b'\x89PNG\r\n\x1a\n', 'Bad PNG signature'
    pos = 8
    idat_parts = []
    ihdr_ok = False
    iend_ok = False
    while pos + 12 <= len(png_bytes):
        clen = struct.unpack('>I', png_bytes[pos:pos + 4])[0]
        ctype = png_bytes[pos + 4:pos + 8]
        cdata = png_bytes[pos + 8:pos + 8 + clen]
        ccrc = struct.unpack('>I', png_bytes[pos + 8 + clen:pos + 12 + clen])[0]
        assert zlib.crc32(ctype + cdata) & 0xffffffff == ccrc, f'Bad CRC for {ctype!r}'
        if ctype == b'IHDR':
            w, h, bpp, ctype_b, comp, filt, inter = struct.unpack('>IIBBBBB', cdata)
            assert (w, h, bpp, ctype_b, comp, filt, inter) == (170, 170, 8, 2, 0, 0, 0), f'Bad IHDR: {cdata!r}'
            ihdr_ok = True
        elif ctype == b'IDAT':
            idat_parts.append(cdata)
        elif ctype == b'IEND':
            assert clen == 0
            iend_ok = True
        pos += 12 + clen
    assert pos == len(png_bytes) and ihdr_ok and iend_ok
    raw = zlib.decompress(b''.join(idat_parts))
    assert len(raw) == 170 * (1 + 170 * 3), f'Unexpected raw PNG len={len(raw)}'
    stride = 1 + 170 * 3
    for r in range(170):
        assert raw[r * stride] == 0, f'Expected PNG None filter (0), got {raw[r * stride]}'
    assert raw[1:4] == b'\x00\x00\x00'
    mid_off = 85 * stride + 1 + 85 * 3
    assert raw[mid_off:mid_off + 3] == bytes([200, 100, 50]), f'Unexpected mid pixel: {list(raw[mid_off:mid_off+3])}'


def main():
    repo = Path(__file__).resolve().parents[1]
    native = repo / 'native'
    zig = default_zig()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
        td_path = Path(td)
        harness = td_path / 'test_iap.c'
        bplist_sample = td_path / 'sample.bplist'
        png_sample = td_path / 'sample_coverart.png'
        exe = td_path / 'test_iap.exe'
        harness.write_text(HOST_TEST_C, encoding='utf-8')
        subprocess.run([
            zig, 'cc', '-DWCP_HOST_TEST',
            '-Wall', '-Wextra', '-Werror', '-O2',
            '-I', str(native),
            str(native / 'wcp_crypto.c'),
            str(native / 'wcp_carplay_bus.c'),
            str(native / 'wcp_iap_channel.c'),
            str(harness),
            '-o', str(exe),
        ], check=True)
        res = subprocess.run([str(exe), str(bplist_sample), str(png_sample)], check=True, text=True, capture_output=True)
        _verify_png170(png_sample.read_bytes())
        parsed = plistlib.loads(bplist_sample.read_bytes())
        expected = bytes((i ^ 0x5a) & 0xff for i in range(400))
        assert parsed == {'params': {'data': expected}}, f'Unexpected plistlib parse: {parsed!r}'

        raw_detect = bytes([0xff, 0x55, 0x02, 0x00, 0xee, 0x10])
        big_in = bytes((i * 7 + 3) & 0xff for i in range(300))
        checked = set()
        pass_lines = []
        for line in res.stdout.splitlines():
            if line.startswith('BPLIST_CHECK '):
                _, fmt_s, len_s, hex_s = line.split(' ', 3)
                fmt_i, len_i = int(fmt_s), int(len_s)
                exp_bytes = raw_detect if len_i == 6 else big_in
                assert len(exp_bytes) == len_i
                obj = plistlib.loads(bytes.fromhex(hex_s))
                if fmt_i == 0:
                    assert obj == {'params': {'data': exp_bytes}}, f'fmt=0 mismatch: {obj!r}'
                elif fmt_i == 1:
                    assert obj == {'data': exp_bytes}, f'fmt=1 mismatch: {obj!r}'
                elif fmt_i == 2:
                    assert obj == {'type': 'iAPSendMessage', 'params': {'data': exp_bytes}}, f'fmt=2 mismatch: {obj!r}'
                else:
                    raise AssertionError(f'Unexpected fmt={fmt_i}')
                checked.add((fmt_i, len_i))
            elif line.strip():
                pass_lines.append(line.strip())
        assert len(checked) == 6, f'Expected 6 BPLIST_CHECK vectors, got {sorted(checked)}'
        print('\n'.join(pass_lines) + f' [plistlib 6/6 ok]')


if __name__ == '__main__':
    main()
