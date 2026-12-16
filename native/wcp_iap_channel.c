#include "wcp_iap_channel.h"
#include "wcp_carplay_bus.h"

static uint16_t iap_read_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static void iap_write_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
}

static uint16_t iap_read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t iap_read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void iap_write_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void iap_write_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static uint64_t iap_read_be64(const uint8_t *p)
{
    uint64_t v = 0ULL;
    for (unsigned i = 0u; i < 8u; ++i)
        v = (v << 8) | (uint64_t)p[i];
    return v;
}

static void iap_write_be64(uint8_t *p, uint64_t v)
{
    for (unsigned i = 0u; i < 8u; ++i)
        p[i] = (uint8_t)((v >> ((7u - i) * 8u)) & 0xffu);
}

static void iap_le64_bytes(uint64_t v, uint8_t out[8])
{
    for (unsigned i = 0u; i < 8u; ++i)
        out[i] = (uint8_t)(v >> (8u * i));
}

uint8_t wcp_iap_checksum(const uint8_t *data, size_t len)
{
    uint32_t sum = 0u;
    for (size_t i = 0u; i < len; ++i)
        sum += data[i];
    return (uint8_t)((0u - sum) & 0xffu);
}

int wcp_iap_record_encrypt(const uint8_t key[WCP_KEY_LEN], uint64_t *nonce_io,
                           const uint8_t *plain, size_t plain_len,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!key || !nonce_io || (!plain && plain_len > 0u) || !out || !out_len)
        return WCP_kParamErr;
    if (plain_len == 0u || plain_len > WCP_IAP130_TX_CHUNK)
        return WCP_kSizeErr;
    if (out_cap < 2u + plain_len + WCP_TAG_LEN)
        return WCP_kNoMemoryErr;
    if (*nonce_io == UINT64_MAX)
        return WCP_kStateErr;

    uint8_t nonce8[8];
    iap_write_le16(out, (uint16_t)plain_len);
    iap_le64_bytes(*nonce_io, nonce8);
    wcp_chacha20_poly1305_encrypt_nonce8(key, nonce8, out, 2u,
                                         plain, plain_len,
                                         out + 2u, out + 2u + plain_len);
    wcp_zero_mem(nonce8, sizeof(nonce8));
    ++(*nonce_io);
    *out_len = 2u + plain_len + WCP_TAG_LEN;
    return 0;
}

int wcp_iap_record_decrypt(const uint8_t key[WCP_KEY_LEN], uint64_t *nonce_io,
                           const uint8_t *rec, size_t rec_len,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!key || !nonce_io || !rec || !out || !out_len)
        return WCP_kParamErr;
    if (rec_len < 2u + WCP_TAG_LEN)
        return WCP_kSizeErr;
    uint16_t plain_len = iap_read_le16(rec);
    if (plain_len == 0u || (size_t)plain_len > WCP_IAP130_RX_RECORD_MAX)
        return WCP_kSizeErr;
    if (rec_len != 2u + (size_t)plain_len + WCP_TAG_LEN)
        return WCP_kMalformedErr;
    if (out_cap < (size_t)plain_len)
        return WCP_kNoMemoryErr;
    if (*nonce_io == UINT64_MAX)
        return WCP_kStateErr;

    uint8_t nonce8[8];
    iap_le64_bytes(*nonce_io, nonce8);
    int rc = wcp_chacha20_poly1305_decrypt_nonce8(key, nonce8, rec, 2u,
                                                  rec + 2u, plain_len,
                                                  rec + 2u + plain_len, out);
    wcp_zero_mem(nonce8, sizeof(nonce8));
    if (rc != 0)
        return WCP_kAuthenticationErr;
    ++(*nonce_io);
    *out_len = plain_len;
    return 0;
}

int wcp_iap_record_decrypt_select(const struct wcp_iap_key_pair *cands, unsigned num_cands,
                                  const uint8_t *rec, size_t rec_len,
                                  uint8_t *out, size_t out_cap, size_t *out_len,
                                  unsigned *matched_idx_out)
{
    if (!cands || num_cands == 0u || !rec || !out || !out_len)
        return WCP_kParamErr;
    for (unsigned i = 0u; i < num_cands; ++i) {
        uint64_t zero_nonce = 0ULL;
        int rc = wcp_iap_record_decrypt(cands[i].read_key, &zero_nonce,
                                        rec, rec_len, out, out_cap, out_len);
        if (rc == 0) {
            if (matched_idx_out)
                *matched_idx_out = i;
            return 0;
        }
    }
    return WCP_kAuthenticationErr;
}

/* ---------------- iAP2 Control Session TLV Builders & Parsers ---------------- */

static size_t append_tlv(uint8_t *dst, size_t cap, size_t off,
                         uint16_t param_id, const void *val, size_t val_len)
{
    size_t total = 4u + val_len;
    if (off + total > cap)
        return 0u;
    iap_write_be16(dst + off, (uint16_t)total);
    iap_write_be16(dst + off + 2u, param_id);
    if (val_len > 0u && val)
        memcpy(dst + off + 4u, val, val_len);
    return off + total;
}

static size_t append_tlv_cstr(uint8_t *dst, size_t cap, size_t off,
                              uint16_t param_id, const char *s)
{
    size_t slen = strlen(s) + 1u;
    return append_tlv(dst, cap, off, param_id, s, slen);
}

static size_t append_tlv_empty(uint8_t *dst, size_t cap, size_t off, uint16_t param_id)
{
    return append_tlv(dst, cap, off, param_id, NULL, 0u);
}

static size_t finalize_ctrl_msg(uint8_t *out, size_t end_off, uint16_t msg_id)
{
    if (end_off < 6u)
        return 0u;
    out[0] = 0x40u;
    out[1] = 0x40u;
    iap_write_be16(out + 2u, (uint16_t)end_off);
    iap_write_be16(out + 4u, msg_id);
    return end_off;
}

static void iap_copy_cstr(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= cap)
        n = cap - 1u;
    if (n > 0u)
        memcpy(dst, src, n);
    dst[n] = '\0';
}

static int iap_is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

void wcp_iap_ident_cfg_defaults(struct wcp_iap_ident_cfg *cfg)
{
    if (!cfg)
        return;
    memset(cfg, 0, sizeof(*cfg));
    iap_copy_cstr(cfg->name, sizeof(cfg->name), "AUDI MMI");
    iap_copy_cstr(cfg->model, sizeof(cfg->model), "CLU8P_MMX2_AU_CN_G21_013PROD");
    iap_copy_cstr(cfg->manufacturer, sizeof(cfg->manufacturer), "AISIN");
    iap_copy_cstr(cfg->serial, sizeof(cfg->serial), "00000000000000");
    iap_copy_cstr(cfg->fw_version, sizeof(cfg->fw_version), "1.0.0");
    iap_copy_cstr(cfg->hw_version, sizeof(cfg->hw_version), "1.0.0");
    iap_copy_cstr(cfg->cur_lang, sizeof(cfg->cur_lang), "en");
    iap_copy_cstr(cfg->sup_langs, sizeof(cfg->sup_langs), "en,fr");
}

void wcp_iap_parse_iap2_cfg_text(const char *txt, size_t len, struct wcp_iap_ident_cfg *cfg)
{
    if (!txt || len == 0u || !cfg)
        return;
    /* 0 = headerless snippet, 1 = inside [accessory], -1 = inside another section */
    int in_section = 0;
    size_t pos = 0u;
    while (pos < len) {
        size_t lstart = pos;
        while (pos < len && txt[pos] != '\n')
            ++pos;
        size_t lend = pos;
        if (pos < len && txt[pos] == '\n')
            ++pos;
        while (lstart < lend && iap_is_space(txt[lstart]))
            ++lstart;
        while (lend > lstart && iap_is_space(txt[lend - 1u]))
            --lend;
        if (lstart >= lend || txt[lstart] == '#' || txt[lstart] == ';')
            continue;
        if (txt[lstart] == '[') {
            size_t rbr = lstart + 1u;
            while (rbr < lend && txt[rbr] != ']')
                ++rbr;
            if (rbr < lend) {
                size_t sstart = lstart + 1u;
                size_t send = rbr;
                while (sstart < send && iap_is_space(txt[sstart]))
                    ++sstart;
                while (send > sstart && iap_is_space(txt[send - 1u]))
                    --send;
                if (send - sstart == 9u && memcmp(txt + sstart, "accessory", 9u) == 0) {
                    in_section = 1;
                } else {
                    if (in_section == 1)
                        break;
                    in_section = -1;
                }
            }
            continue;
        }
        if (in_section < 0)
            continue;

        const char *eq = NULL;
        for (size_t i = lstart; i < lend; ++i) {
            if (txt[i] == '=') {
                eq = txt + i;
                break;
            }
        }
        if (!eq)
            continue;

        size_t kend = (size_t)(eq - txt);
        while (kend > lstart && iap_is_space(txt[kend - 1u]))
            --kend;
        size_t klen = kend - lstart;
        if (klen == 0u || klen >= 64u)
            continue;
        char key[64];
        memcpy(key, txt + lstart, klen);
        key[klen] = '\0';

        size_t vstart = (size_t)(eq - txt) + 1u;
        size_t vend = lend;
        while (vstart < vend && iap_is_space(txt[vstart]))
            ++vstart;
        while (vend > vstart && iap_is_space(txt[vend - 1u]))
            --vend;
        if (vend - vstart >= 2u && txt[vstart] == '"' && txt[vend - 1u] == '"') {
            ++vstart;
            --vend;
        }
        size_t vlen = vend - vstart;
        if (vlen == 0u || vlen >= 128u)
            continue;
        char val[128];
        memcpy(val, txt + vstart, vlen);
        val[vlen] = '\0';

        if (strcmp(key, "name") == 0)
            iap_copy_cstr(cfg->name, sizeof(cfg->name), val);
        else if (strcmp(key, "model") == 0)
            iap_copy_cstr(cfg->model, sizeof(cfg->model), val);
        else if (strcmp(key, "manufacturer") == 0)
            iap_copy_cstr(cfg->manufacturer, sizeof(cfg->manufacturer), val);
        else if (strcmp(key, "serial") == 0)
            iap_copy_cstr(cfg->serial, sizeof(cfg->serial), val);
        else if (strcmp(key, "firmware_version") == 0 || strcmp(key, "fw_version") == 0)
            iap_copy_cstr(cfg->fw_version, sizeof(cfg->fw_version), val);
        else if (strcmp(key, "hardware_version") == 0 || strcmp(key, "hw_version") == 0)
            iap_copy_cstr(cfg->hw_version, sizeof(cfg->hw_version), val);
        else if (strcmp(key, "current_language") == 0)
            iap_copy_cstr(cfg->cur_lang, sizeof(cfg->cur_lang), val);
        else if (strcmp(key, "supported_languages") == 0)
            iap_copy_cstr(cfg->sup_langs, sizeof(cfg->sup_langs), val);
    }
}

void wcp_iap_parse_dio_json_text(const char *txt, size_t len, struct wcp_iap_ident_cfg *cfg)
{
    static const char k_key[] = "\"firmwareVersion\"";
    const size_t klen = sizeof(k_key) - 1u;
    if (!txt || len < klen + 4u || !cfg)
        return;

    for (size_t i = 0u; i + klen <= len; ++i) {
        if (memcmp(txt + i, k_key, klen) != 0)
            continue;
        size_t p = i + klen;
        while (p < len && iap_is_space(txt[p]))
            ++p;
        if (p >= len || txt[p] != ':')
            continue;
        ++p;
        while (p < len && iap_is_space(txt[p]))
            ++p;
        if (p >= len || txt[p] != '"')
            continue;
        ++p;
        size_t vstart = p;
        while (p < len && txt[p] != '"' && txt[p] != '\r' && txt[p] != '\n')
            ++p;
        if (p < len && txt[p] == '"' && p > vstart && p - vstart < sizeof(cfg->fw_version)) {
            size_t vlen = p - vstart;
            memcpy(cfg->fw_version, txt + vstart, vlen);
            cfg->fw_version[vlen] = '\0';
        }
        return;
    }
}

#ifndef WCP_HOST_TEST
static void iap_load_runtime_ident_cfg(struct wcp_iap_ident_cfg *out);
#endif

size_t wcp_iap_build_ident_1d01_cfg(const struct wcp_iap_ident_cfg *cfg, uint8_t *out, size_t cap)
{
    if (!cfg || !out || cap < 384u)
        return 0u;

    static const uint8_t k_sent_msgs[] = {
        0xaa, 0x01, 0xaa, 0x03, 0x50, 0x00, 0x50, 0x02,
        0x41, 0x54, 0x41, 0x56, 0x41, 0x57, 0x41, 0x59,
        0x41, 0x5b, 0x41, 0x5c, 0x41, 0x5d, 0x41, 0x5f, 0x41, 0x60,
        0x41, 0x70, 0x52, 0x00, 0x52, 0x03
    };
    static const uint8_t k_recv_msgs[] = {
        0xaa, 0x00, 0xaa, 0x02, 0xaa, 0x04, 0xaa, 0x05,
        0x4e, 0x0b,
        0x50, 0x01, 0x41, 0x55, 0x41, 0x58, 0x41, 0x71, 0x52, 0x01, 0x52, 0x02, 0x52, 0x04
    };
    static const uint8_t k_pwr_cap = 0x00u;
    static const uint8_t k_pwr_cur[2] = { 0x00u, 0x00u };

    size_t off = 6u;
    off = append_tlv_cstr(out, cap, off, 0u, cfg->name);
    if (!off) return 0u;
    off = append_tlv_cstr(out, cap, off, 1u, cfg->model);
    if (!off) return 0u;
    off = append_tlv_cstr(out, cap, off, 2u, cfg->manufacturer);
    if (!off) return 0u;
    off = append_tlv_cstr(out, cap, off, 3u, cfg->serial);
    if (!off) return 0u;
    off = append_tlv_cstr(out, cap, off, 4u, cfg->fw_version);
    if (!off) return 0u;
    off = append_tlv_cstr(out, cap, off, 5u, cfg->hw_version);
    if (!off) return 0u;
    off = append_tlv(out, cap, off, 6u, k_sent_msgs, sizeof(k_sent_msgs));
    if (!off) return 0u;
    off = append_tlv(out, cap, off, 7u, k_recv_msgs, sizeof(k_recv_msgs));
    if (!off) return 0u;
    off = append_tlv(out, cap, off, 8u, &k_pwr_cap, 1u);
    if (!off) return 0u;
    off = append_tlv(out, cap, off, 9u, k_pwr_cur, sizeof(k_pwr_cur));
    if (!off) return 0u;
    off = append_tlv_cstr(out, cap, off, 12u, cfg->cur_lang[0] ? cfg->cur_lang : "en");
    if (!off) return 0u;

    /* Param 13: SupportedLanguage (repeated TLV, comma-separated in cfg->sup_langs) */
    int wrote_lang = 0;
    const char *lp = cfg->sup_langs;
    while (lp && *lp != '\0') {
        while (*lp == ',' || iap_is_space(*lp))
            ++lp;
        if (*lp == '\0')
            break;
        const char *tok = lp;
        while (*lp != '\0' && *lp != ',')
            ++lp;
        const char *tend = lp;
        while (tend > tok && iap_is_space(tend[-1]))
            --tend;
        if (tend > tok && (size_t)(tend - tok) < 16u) {
            char lbuf[16];
            size_t llen = (size_t)(tend - tok);
            memcpy(lbuf, tok, llen);
            lbuf[llen] = '\0';
            off = append_tlv_cstr(out, cap, off, 13u, lbuf);
            if (!off) return 0u;
            wrote_lang = 1;
        }
    }
    if (!wrote_lang) {
        off = append_tlv_cstr(out, cap, off, 13u, cfg->cur_lang[0] ? cfg->cur_lang : "en");
        if (!off) return 0u;
    }

    /* Param 24: WirelessCarPlayTransportComponent (ID=1, Name="Wireless CarPlay", Supports iAP2) */
    uint8_t wcp_comp[64];
    size_t wc = 0u;
    static const uint8_t k_comp_id[2] = { 0x00u, 0x01u };
    wc = append_tlv(wcp_comp, sizeof(wcp_comp), wc, 0u, k_comp_id, sizeof(k_comp_id));
    if (!wc) return 0u;
    wc = append_tlv_cstr(wcp_comp, sizeof(wcp_comp), wc, 1u, "Wireless CarPlay");
    if (!wc) return 0u;
    wc = append_tlv_empty(wcp_comp, sizeof(wcp_comp), wc, 4u);
    if (!wc) return 0u;
    off = append_tlv(out, cap, off, 24u, wcp_comp, wc);
    if (!off) return 0u;

    /* Param 30 (0x001E): RouteGuidanceDisplayComponent (ID=2, verified from librgd_hook.so) */
    {
        uint8_t rgd_comp[96];
        size_t rc = 0u;
        uint8_t rgd_id[2];
        static const uint16_t k_rgd_caps[7] = { 256u, 256u, 256u, 256u, 6u, 256u, 6u };
        iap_write_be16(rgd_id, WCP_IAP_RGI_COMP_ID);
        rc = append_tlv(rgd_comp, sizeof(rgd_comp), rc, 0u, rgd_id, sizeof(rgd_id));
        if (!rc) return 0u;
        rc = append_tlv_cstr(rgd_comp, sizeof(rgd_comp), rc, 1u, "RouteGuidanceDisplayComponent");
        if (!rc) return 0u;
        for (size_t ci = 0u; ci < sizeof(k_rgd_caps) / sizeof(k_rgd_caps[0]); ++ci) {
            uint8_t cbe[2];
            iap_write_be16(cbe, k_rgd_caps[ci]);
            rc = append_tlv(rgd_comp, sizeof(rgd_comp), rc, (uint16_t)(2u + ci), cbe, sizeof(cbe));
            if (!rc) return 0u;
        }
        off = append_tlv(out, cap, off, 30u, rgd_comp, rc);
        if (!off) return 0u;
    }

    return finalize_ctrl_msg(out, off, 0x1d01u);
}

size_t wcp_iap_build_ident_1d01(uint8_t *out, size_t cap)
{
    struct wcp_iap_ident_cfg cfg;
    wcp_iap_ident_cfg_defaults(&cfg);
#ifndef WCP_HOST_TEST
    iap_load_runtime_ident_cfg(&cfg);
#endif
    return wcp_iap_build_ident_1d01_cfg(&cfg, out, cap);
}

size_t wcp_iap_build_start_nowplaying_5000(uint8_t *out, size_t cap)
{
    if (!out || cap < 128u)
        return 0u;

    /* Verified against ipod-drvr-iap2.so sparams_nowplay_start_mdtypes / pbtypes */
    static const uint16_t k_md_ids[] = { 0u, 1u, 4u, 6u, 12u, 16u, 18u, 26u };
    static const uint16_t k_pb_ids[] = { 0u, 1u, 5u, 6u, 7u };

    uint8_t md_grp[sizeof(k_md_ids) / sizeof(k_md_ids[0]) * 4u];
    uint8_t pb_grp[sizeof(k_pb_ids) / sizeof(k_pb_ids[0]) * 4u];
    size_t mo = 0u, po = 0u;

    for (size_t i = 0u; i < sizeof(k_md_ids) / sizeof(k_md_ids[0]); ++i) {
        mo = append_tlv_empty(md_grp, sizeof(md_grp), mo, k_md_ids[i]);
        if (!mo) return 0u;
    }
    for (size_t i = 0u; i < sizeof(k_pb_ids) / sizeof(k_pb_ids[0]); ++i) {
        po = append_tlv_empty(pb_grp, sizeof(pb_grp), po, k_pb_ids[i]);
        if (!po) return 0u;
    }

    size_t off = 6u;
    off = append_tlv(out, cap, off, 0u, md_grp, mo);
    if (!off) return 0u;
    off = append_tlv(out, cap, off, 1u, pb_grp, po);
    if (!off) return 0u;
    return finalize_ctrl_msg(out, off, 0x5000u);
}

size_t wcp_iap_build_stop_nowplaying_5002(uint8_t *out, size_t cap)
{
    if (!out || cap < 6u)
        return 0u;
    return finalize_ctrl_msg(out, 6u, 0x5002u);
}

size_t wcp_iap_build_start_comm_4157(uint8_t *out, size_t cap)
{
    if (!out || cap < 32u)
        return 0u;

    /* Verified against ipod-drvr-iap2.so telephony_startupdates (0x20cfc): IDs 0..4 */
    size_t off = 6u;
    for (uint16_t id = 0u; id <= 4u; ++id) {
        off = append_tlv_empty(out, cap, off, id);
        if (!off)
            return 0u;
    }
    return finalize_ctrl_msg(out, off, 0x4157u);
}

size_t wcp_iap_build_stop_comm_4159(uint8_t *out, size_t cap)
{
    if (!out || cap < 6u)
        return 0u;
    return finalize_ctrl_msg(out, 6u, 0x4159u);
}

size_t wcp_iap_build_start_call_state_4154(uint8_t *out, size_t cap)
{
    if (!out || cap < 6u)
        return 0u;
    return finalize_ctrl_msg(out, 6u, 0x4154u);
}

size_t wcp_iap_build_stop_call_state_4156(uint8_t *out, size_t cap)
{
    if (!out || cap < 6u)
        return 0u;
    return finalize_ctrl_msg(out, 6u, 0x4156u);
}

size_t wcp_iap_build_tel_cmd(uint8_t cmd, uint8_t arg, uint8_t *out, size_t cap,
                             uint16_t *msg_id_out)
{
    if (msg_id_out)
        *msg_id_out = 0u;
    if (!out)
        return 0u;

    uint16_t msg_id = 0u;
    int has_status = 1;
    switch (cmd) {
    case WCP_TEL_CMD_MUTE:
        msg_id = 0x4160u;
        break;
    case WCP_TEL_CMD_HOLD:
        msg_id = 0x415fu;
        break;
    case WCP_TEL_CMD_ACCEPT:
        msg_id = 0x415bu;
        break;
    case WCP_TEL_CMD_END:
        msg_id = 0x415cu;
        break;
    case WCP_TEL_CMD_SWAP:
        msg_id = 0x415du;
        has_status = 0;
        break;
    default:
        return 0u;
    }

    if (msg_id_out)
        *msg_id_out = msg_id;

    if (!has_status) {
        if (cap < 6u)
            return 0u;
        return finalize_ctrl_msg(out, 6u, msg_id);
    }

    if (cap < 11u)
        return 0u;
    uint8_t st = arg ? 1u : 0u;
    size_t off = append_tlv(out, cap, 6u, 0u, &st, 1u);
    if (!off)
        return 0u;
    return finalize_ctrl_msg(out, off, msg_id);
}

size_t wcp_iap_build_start_tel_lists_4170(uint16_t recents_count, uint16_t favorites_count,
                                          uint8_t *out, size_t cap)
{
    if (!out || cap < 95u)
        return 0u;

    /* Verified byte-for-byte against librgd_hook.so tel_build_start_list_updates */
    uint8_t rec_props[40];
    size_t ro = 0u;
    for (uint16_t id = 0u; id <= 9u; ++id) {
        ro = append_tlv_empty(rec_props, sizeof(rec_props), ro, id);
        if (!ro)
            return 0u;
    }

    uint8_t fav_props[24];
    size_t fo = 0u;
    for (uint16_t id = 0u; id <= 5u; ++id) {
        fo = append_tlv_empty(fav_props, sizeof(fav_props), fo, id);
        if (!fo)
            return 0u;
    }

    uint8_t rcnt_be[2];
    uint8_t fcnt_be[2];
    uint8_t combine = 1u;
    iap_write_be16(rcnt_be, recents_count);
    iap_write_be16(fcnt_be, favorites_count);

    size_t off = 6u;
    off = append_tlv(out, cap, off, 1u, rec_props, ro);
    if (!off) return 0u;
    off = append_tlv(out, cap, off, 3u, rcnt_be, sizeof(rcnt_be));
    if (!off) return 0u;
    off = append_tlv(out, cap, off, 4u, &combine, 1u);
    if (!off) return 0u;
    off = append_tlv(out, cap, off, 6u, fav_props, fo);
    if (!off) return 0u;
    off = append_tlv(out, cap, off, 8u, fcnt_be, sizeof(fcnt_be));
    if (!off) return 0u;
    return finalize_ctrl_msg(out, off, 0x4170u);
}

size_t wcp_iap_build_start_rgd_5200(uint16_t comp_id, uint8_t *out, size_t cap)
{
    if (!out || cap < 24u)
        return 0u;
    uint8_t cid[2];
    iap_write_be16(cid, comp_id);
    size_t off = 6u;
    off = append_tlv(out, cap, off, 0u, cid, sizeof(cid));
    if (!off) return 0u;
    off = append_tlv_empty(out, cap, off, 1u); /* SourceName */
    if (!off) return 0u;
    off = append_tlv_empty(out, cap, off, 2u); /* SourceSupportsRouteGuidance */
    if (!off) return 0u;
    off = append_tlv_empty(out, cap, off, 3u); /* ExitInfo */
    if (!off) return 0u;
    return finalize_ctrl_msg(out, off, 0x5200u);
}

size_t wcp_iap_build_stop_rgd_5203(uint16_t comp_id, uint8_t *out, size_t cap)
{
    if (!out || cap < 12u)
        return 0u;
    uint8_t cid[2];
    iap_write_be16(cid, comp_id);
    size_t off = append_tlv(out, cap, 6u, 0u, cid, sizeof(cid));
    if (!off) return 0u;
    return finalize_ctrl_msg(out, off, 0x5203u);
}

static void copy_sanitized_utf8(char *dst, size_t cap, const uint8_t *src, size_t len)
{
    if (!dst || cap == 0u)
        return;
    while (len > 0u && src[len - 1u] == 0u)
        --len;
    size_t out_n = 0u;
    for (size_t i = 0u; i < len && out_n + 1u < cap; ++i) {
        uint8_t c = src[i];
        if (c == 0u)
            break;
        if (c == '\r' || c == '\n')
            c = ' ';
        dst[out_n++] = (char)c;
    }
    dst[out_n] = '\0';
}

int wcp_iap_parse_nowplaying_5001(const uint8_t *msg, size_t msg_len,
                                  struct wcp_iap_nowplaying *out)
{
    if (!msg || !out || msg_len < 6u)
        return WCP_kParamErr;
    if (msg[0] != 0x40u || msg[1] != 0x40u)
        return WCP_kMalformedErr;
    uint16_t declared = iap_read_be16(msg + 2u);
    if (declared < 6u || (size_t)declared > msg_len)
        return WCP_kMalformedErr;
    if (iap_read_be16(msg + 4u) != 0x5001u)
        return WCP_kParamErr;

    memset(out, 0, sizeof(*out));
    size_t off = 6u;
    while (off + 4u <= (size_t)declared) {
        uint16_t plen = iap_read_be16(msg + off);
        uint16_t pid = iap_read_be16(msg + off + 2u);
        if (plen < 4u || off + (size_t)plen > (size_t)declared)
            return WCP_kMalformedErr;
        const uint8_t *sub = msg + off + 4u;
        size_t sub_end = (size_t)plen - 4u;
        size_t soff = 0u;

        if (pid == 0u) {
            /* MediaItemAttributes group */
            while (soff + 4u <= sub_end) {
                uint16_t slen = iap_read_be16(sub + soff);
                uint16_t sid = iap_read_be16(sub + soff + 2u);
                if (slen < 4u || soff + (size_t)slen > sub_end)
                    return WCP_kMalformedErr;
                const uint8_t *val = sub + soff + 4u;
                size_t vlen = (size_t)slen - 4u;
                switch (sid) {
                case 0u:
                    if (vlen == 8u) {
                        out->persistent_id = iap_read_be64(val);
                        out->present_mask |= WCP_NP_PERSIST_ID;
                    }
                    break;
                case 1u:
                    copy_sanitized_utf8(out->title, sizeof(out->title), val, vlen);
                    out->present_mask |= WCP_NP_TITLE;
                    break;
                case 4u:
                    if (vlen == 4u) {
                        out->duration_ms = iap_read_be32(val);
                        out->present_mask |= WCP_NP_DURATION;
                    }
                    break;
                case 6u:
                    copy_sanitized_utf8(out->album, sizeof(out->album), val, vlen);
                    out->present_mask |= WCP_NP_ALBUM;
                    break;
                case 12u:
                    copy_sanitized_utf8(out->artist, sizeof(out->artist), val, vlen);
                    out->present_mask |= WCP_NP_ARTIST;
                    break;
                case 16u:
                    copy_sanitized_utf8(out->genre, sizeof(out->genre), val, vlen);
                    out->present_mask |= WCP_NP_GENRE;
                    break;
                case 18u:
                    copy_sanitized_utf8(out->composer, sizeof(out->composer), val, vlen);
                    out->present_mask |= WCP_NP_COMPOSER;
                    break;
                case 26u:
                    if (vlen >= 1u) {
                        out->artwork_ft_id = val[vlen - 1u];
                        out->present_mask |= WCP_NP_ARTWORK_FT_ID;
                    }
                    break;
                default:
                    break;
                }
                soff += slen;
            }
        } else if (pid == 1u) {
            /* PlaybackAttributes group */
            while (soff + 4u <= sub_end) {
                uint16_t slen = iap_read_be16(sub + soff);
                uint16_t sid = iap_read_be16(sub + soff + 2u);
                if (slen < 4u || soff + (size_t)slen > sub_end)
                    return WCP_kMalformedErr;
                const uint8_t *val = sub + soff + 4u;
                size_t vlen = (size_t)slen - 4u;
                switch (sid) {
                case 0u:
                    if (vlen >= 1u) {
                        out->status = val[0];
                        out->present_mask |= WCP_NP_STATUS;
                    }
                    break;
                case 1u:
                    if (vlen == 4u) {
                        out->elapsed_ms = iap_read_be32(val);
                        out->present_mask |= WCP_NP_ELAPSED;
                    }
                    break;
                case 5u:
                    if (vlen >= 1u) {
                        out->shuffle = val[0];
                        out->present_mask |= WCP_NP_SHUFFLE;
                    }
                    break;
                case 6u:
                    if (vlen >= 1u) {
                        out->repeat = val[0];
                        out->present_mask |= WCP_NP_REPEAT;
                    }
                    break;
                case 7u:
                    copy_sanitized_utf8(out->app_name, sizeof(out->app_name), val, vlen);
                    out->present_mask |= WCP_NP_APPNAME;
                    break;
                default:
                    break;
                }
                soff += slen;
            }
        }
        off += plen;
    }
    return 0;
}

void wcp_iap_merge_nowplaying(struct wcp_iap_nowplaying *cur,
                              const struct wcp_iap_nowplaying *delta)
{
    if (!cur || !delta)
        return;

    uint32_t m = delta->present_mask;
    int pid_changed = ((m & WCP_NP_PERSIST_ID) != 0u &&
                       (cur->present_mask & WCP_NP_PERSIST_ID) != 0u &&
                       cur->persistent_id != delta->persistent_id);
    int title_changed = ((m & WCP_NP_TITLE) != 0u &&
                         (cur->present_mask & WCP_NP_TITLE) != 0u &&
                         delta->title[0] != '\0' &&
                         strcmp(cur->title, delta->title) != 0);
    if (pid_changed || title_changed) {
        /* New track detected: clear stale metadata and keep bits set so PPS overwrites old keys. */
        cur->present_mask |= (WCP_NP_TITLE | WCP_NP_DURATION | WCP_NP_ALBUM |
                              WCP_NP_ARTIST | WCP_NP_GENRE | WCP_NP_COMPOSER);
        cur->present_mask &= ~WCP_NP_ARTWORK_FT_ID;
        cur->title[0] = '\0';
        cur->duration_ms = 0u;
        cur->album[0] = '\0';
        cur->artist[0] = '\0';
        cur->genre[0] = '\0';
        cur->composer[0] = '\0';
        cur->elapsed_ms = 0u;
        cur->artwork_ft_id = 0u;
    }
    if ((m & WCP_NP_PERSIST_ID) != 0u) {
        cur->persistent_id = delta->persistent_id;
        cur->present_mask |= WCP_NP_PERSIST_ID;
    }

    if (m & WCP_NP_TITLE) {
        iap_copy_cstr(cur->title, sizeof(cur->title), delta->title);
        cur->present_mask |= WCP_NP_TITLE;
    }
    if (m & WCP_NP_DURATION) {
        cur->duration_ms = delta->duration_ms;
        cur->present_mask |= WCP_NP_DURATION;
    }
    if (m & WCP_NP_ALBUM) {
        iap_copy_cstr(cur->album, sizeof(cur->album), delta->album);
        cur->present_mask |= WCP_NP_ALBUM;
    }
    if (m & WCP_NP_ARTIST) {
        iap_copy_cstr(cur->artist, sizeof(cur->artist), delta->artist);
        cur->present_mask |= WCP_NP_ARTIST;
    }
    if (m & WCP_NP_GENRE) {
        iap_copy_cstr(cur->genre, sizeof(cur->genre), delta->genre);
        cur->present_mask |= WCP_NP_GENRE;
    }
    if (m & WCP_NP_COMPOSER) {
        iap_copy_cstr(cur->composer, sizeof(cur->composer), delta->composer);
        cur->present_mask |= WCP_NP_COMPOSER;
    }
    if (m & WCP_NP_STATUS) {
        cur->status = delta->status;
        cur->present_mask |= WCP_NP_STATUS;
    }
    if (m & WCP_NP_ELAPSED) {
        cur->elapsed_ms = delta->elapsed_ms;
        cur->present_mask |= WCP_NP_ELAPSED;
    }
    if (m & WCP_NP_SHUFFLE) {
        cur->shuffle = delta->shuffle;
        cur->present_mask |= WCP_NP_SHUFFLE;
    }
    if (m & WCP_NP_REPEAT) {
        cur->repeat = delta->repeat;
        cur->present_mask |= WCP_NP_REPEAT;
    }
    if (m & WCP_NP_APPNAME) {
        iap_copy_cstr(cur->app_name, sizeof(cur->app_name), delta->app_name);
        cur->present_mask |= WCP_NP_APPNAME;
    }
    if (m & WCP_NP_ARTWORK_FT_ID) {
        cur->artwork_ft_id = delta->artwork_ft_id;
        cur->present_mask |= WCP_NP_ARTWORK_FT_ID;
    }
}

int wcp_iap_parse_comm_4158(const uint8_t *msg, size_t msg_len, struct wcp_iap_comm *out)
{
    if (!msg || !out || msg_len < 6u)
        return WCP_kParamErr;
    if (msg[0] != 0x40u || msg[1] != 0x40u)
        return WCP_kMalformedErr;
    uint16_t declared = iap_read_be16(msg + 2u);
    if (declared < 6u || (size_t)declared > msg_len)
        return WCP_kMalformedErr;
    if (iap_read_be16(msg + 4u) != 0x4158u)
        return WCP_kParamErr;

    memset(out, 0, sizeof(*out));
    size_t off = 6u;
    while (off + 4u <= (size_t)declared) {
        uint16_t plen = iap_read_be16(msg + off);
        uint16_t pid = iap_read_be16(msg + off + 2u);
        if (plen < 4u || off + (size_t)plen > (size_t)declared)
            return WCP_kMalformedErr;
        const uint8_t *val = msg + off + 4u;
        size_t vlen = (size_t)plen - 4u;
        switch (pid) {
        case 0u:
            if (vlen == 1u) {
                out->has_signal = 1u;
                out->signal = val[0];
            }
            break;
        case 1u:
            if (vlen == 1u) {
                out->has_reg = 1u;
                out->reg = val[0];
            }
            break;
        case 2u:
            if (vlen == 1u) {
                out->has_airplane = 1u;
                out->airplane = (val[0] != 0u) ? 1u : 0u;
            }
            break;
        case 4u:
            out->has_carrier = 1u;
            copy_sanitized_utf8(out->carrier, sizeof(out->carrier), val, vlen);
            break;
        default:
            break;
        }
        off += plen;
    }
    return 0;
}

void wcp_iap_merge_comm(struct wcp_iap_comm *cur, const struct wcp_iap_comm *delta)
{
    if (!cur || !delta)
        return;
    if (delta->has_signal) {
        cur->has_signal = 1u;
        cur->signal = delta->signal;
    }
    if (delta->has_reg) {
        cur->has_reg = 1u;
        cur->reg = delta->reg;
    }
    if (delta->has_airplane) {
        cur->has_airplane = 1u;
        cur->airplane = delta->airplane;
    }
    if (delta->has_carrier) {
        cur->has_carrier = 1u;
        iap_copy_cstr(cur->carrier, sizeof(cur->carrier), delta->carrier);
    }
}

static void tel_parse_list_entry(const uint8_t *val, size_t vlen,
                                 uint16_t *idx_out, struct wcp_iap_tel_entry *entry)
{
    *idx_out = 0u;
    memset(entry, 0, sizeof(*entry));
    size_t off = 0u;
    while (off + 4u <= vlen) {
        uint16_t plen = iap_read_be16(val + off);
        uint16_t pid = iap_read_be16(val + off + 2u);
        if (plen < 4u || off + (size_t)plen > vlen)
            break;
        const uint8_t *sval = val + off + 4u;
        size_t svlen = (size_t)plen - 4u;
        switch (pid) {
        case 0u:
            if (svlen == 2u)
                *idx_out = iap_read_be16(sval);
            break;
        case 1u:
            copy_sanitized_utf8(entry->a, sizeof(entry->a), sval, svlen);
            break;
        case 2u:
            copy_sanitized_utf8(entry->b, sizeof(entry->b), sval, svlen);
            break;
        case 6u:
            if (svlen == 1u)
                entry->type = sval[0];
            break;
        case 7u:
            if (svlen == 8u)
                entry->ts = iap_read_be64(sval);
            break;
        case 9u:
            if (svlen == 1u)
                entry->occ = sval[0];
            break;
        default:
            break;
        }
        off += plen;
    }
}

int wcp_iap_parse_tel_lists_4171(const uint8_t *msg, size_t msg_len,
                                 struct wcp_iap_tel_lists_delta *out)
{
    if (!msg || !out || msg_len < 6u)
        return WCP_kParamErr;
    if (msg[0] != 0x40u || msg[1] != 0x40u)
        return WCP_kMalformedErr;
    uint16_t declared = iap_read_be16(msg + 2u);
    if (declared < 6u || (size_t)declared > msg_len)
        return WCP_kMalformedErr;
    if (iap_read_be16(msg + 4u) != 0x4171u)
        return WCP_kParamErr;

    memset(out, 0, sizeof(*out));
    size_t off = 6u;
    while (off + 4u <= (size_t)declared) {
        uint16_t plen = iap_read_be16(msg + off);
        uint16_t pid = iap_read_be16(msg + off + 2u);
        if (plen < 4u || off + (size_t)plen > (size_t)declared)
            return WCP_kMalformedErr;
        const uint8_t *val = msg + off + 4u;
        size_t vlen = (size_t)plen - 4u;
        switch (pid) {
        case 1u: {
            uint16_t idx = 0u;
            struct wcp_iap_tel_entry e;
            tel_parse_list_entry(val, vlen, &idx, &e);
            if (idx < WCP_TEL_LIST_MAX) {
                out->recents.items[idx] = e;
                out->recents.present_mask |= (1u << idx);
            }
            wcp_zero_mem(&e, sizeof(e));
            break;
        }
        case 2u:
            if (vlen == 2u) {
                uint16_t cnt = iap_read_be16(val);
                if (cnt > WCP_TEL_LIST_MAX)
                    cnt = WCP_TEL_LIST_MAX;
                out->recents.has_count = 1u;
                out->recents.count = cnt;
            }
            break;
        case 6u: {
            uint16_t idx = 0u;
            struct wcp_iap_tel_entry e;
            tel_parse_list_entry(val, vlen, &idx, &e);
            if (idx < WCP_TEL_LIST_MAX) {
                out->favorites.items[idx] = e;
                out->favorites.present_mask |= (1u << idx);
            }
            wcp_zero_mem(&e, sizeof(e));
            break;
        }
        case 7u:
            if (vlen == 2u) {
                uint16_t cnt = iap_read_be16(val);
                if (cnt > WCP_TEL_LIST_MAX)
                    cnt = WCP_TEL_LIST_MAX;
                out->favorites.has_count = 1u;
                out->favorites.count = cnt;
            }
            break;
        default:
            break;
        }
        off += plen;
    }
    return 0;
}

static int tel_merge_one_list(struct wcp_iap_tel_list *cur,
                              const struct wcp_iap_tel_list_delta *d)
{
    int changed = 0;
    for (uint16_t i = 0u; i < WCP_TEL_LIST_MAX; ++i) {
        if ((d->present_mask & (1u << i)) == 0u)
            continue;
        if (memcmp(&cur->items[i], &d->items[i], sizeof(cur->items[i])) != 0) {
            cur->items[i] = d->items[i];
            changed = 1;
        }
        if ((uint16_t)(i + 1u) > cur->count) {
            cur->count = (uint16_t)(i + 1u);
            changed = 1;
        }
    }
    if (d->has_count) {
        uint16_t cnt = (d->count > WCP_TEL_LIST_MAX) ? WCP_TEL_LIST_MAX : d->count;
        if (cnt != cur->count) {
            if (cnt < cur->count) {
                wcp_zero_mem(&cur->items[cnt],
                             (size_t)(cur->count - cnt) * sizeof(cur->items[0]));
            }
            cur->count = cnt;
            changed = 1;
        }
    }
    return changed;
}

int wcp_iap_merge_tel_lists(struct wcp_iap_tel_lists *cur,
                            const struct wcp_iap_tel_lists_delta *delta)
{
    if (!cur || !delta)
        return 0;
    int c1 = tel_merge_one_list(&cur->recents, &delta->recents);
    int c2 = tel_merge_one_list(&cur->favorites, &delta->favorites);
    return (c1 || c2) ? 1 : 0;
}

int wcp_iap_parse_call_state_4155(const uint8_t *msg, size_t msg_len,
                                  struct wcp_iap_call_state *out)
{
    if (!msg || !out || msg_len < 6u)
        return WCP_kParamErr;
    if (msg[0] != 0x40u || msg[1] != 0x40u)
        return WCP_kMalformedErr;
    uint16_t declared = iap_read_be16(msg + 2u);
    if (declared < 6u || (size_t)declared > msg_len)
        return WCP_kMalformedErr;
    if (iap_read_be16(msg + 4u) != 0x4155u)
        return WCP_kParamErr;

    memset(out, 0, sizeof(*out));
    out->direction = 2u; /* Default Unknown */
    size_t off = 6u;
    while (off + 4u <= (size_t)declared) {
        uint16_t plen = iap_read_be16(msg + off);
        uint16_t pid = iap_read_be16(msg + off + 2u);
        if (plen < 4u || off + (size_t)plen > (size_t)declared)
            return WCP_kMalformedErr;
        const uint8_t *val = msg + off + 4u;
        size_t vlen = (size_t)plen - 4u;
        switch (pid) {
        case 0u:
            copy_sanitized_utf8(out->phone, sizeof(out->phone), val, vlen);
            out->present_mask |= WCP_CALL_PHONE;
            break;
        case 1u:
            copy_sanitized_utf8(out->caller, sizeof(out->caller), val, vlen);
            out->present_mask |= WCP_CALL_NAME;
            break;
        case 2u:
            if (vlen == 1u) {
                out->status = val[0];
                out->present_mask |= WCP_CALL_STATUS;
            }
            break;
        case 3u:
            if (vlen == 1u) {
                out->direction = val[0];
                out->present_mask |= WCP_CALL_DIR;
            }
            break;
        case 4u:
            copy_sanitized_utf8(out->call_id, sizeof(out->call_id), val, vlen);
            out->present_mask |= WCP_CALL_ID;
            break;
        default:
            break;
        }
        off += plen;
    }
    return 0;
}

void wcp_iap_merge_call_state(struct wcp_iap_call_state *cur,
                              const struct wcp_iap_call_state *delta)
{
    if (!cur || !delta)
        return;

    int new_call = 0;
    if ((delta->present_mask & WCP_CALL_ID) != 0u) {
        if ((cur->present_mask & WCP_CALL_ID) == 0u ||
            strcmp(cur->call_id, delta->call_id) != 0) {
            new_call = 1;
        }
    } else if ((delta->present_mask & WCP_CALL_PHONE) != 0u &&
               (cur->present_mask & WCP_CALL_PHONE) != 0u &&
               strcmp(cur->phone, delta->phone) != 0) {
        new_call = 1;
    }
    if (new_call) {
        memset(cur, 0, sizeof(*cur));
        cur->direction = 2u;
    }

    if (delta->present_mask & WCP_CALL_PHONE) {
        iap_copy_cstr(cur->phone, sizeof(cur->phone), delta->phone);
        cur->present_mask |= WCP_CALL_PHONE;
    }
    if (delta->present_mask & WCP_CALL_NAME) {
        iap_copy_cstr(cur->caller, sizeof(cur->caller), delta->caller);
        cur->present_mask |= WCP_CALL_NAME;
    }
    if (delta->present_mask & WCP_CALL_STATUS) {
        cur->status = delta->status;
        cur->present_mask |= WCP_CALL_STATUS;
    }
    if (delta->present_mask & WCP_CALL_DIR) {
        cur->direction = delta->direction;
        cur->present_mask |= WCP_CALL_DIR;
    }
    if (delta->present_mask & WCP_CALL_ID) {
        iap_copy_cstr(cur->call_id, sizeof(cur->call_id), delta->call_id);
        cur->present_mask |= WCP_CALL_ID;
    }
}

int wcp_iap_parse_device_time_4e0b(const uint8_t *msg, size_t msg_len,
                                   struct wcp_iap_device_time *out)
{
    if (!msg || !out || msg_len < 6u)
        return WCP_kParamErr;
    if (msg[0] != 0x40u || msg[1] != 0x40u)
        return WCP_kMalformedErr;
    uint16_t declared = iap_read_be16(msg + 2u);
    if (declared < 6u || (size_t)declared > msg_len)
        return WCP_kMalformedErr;
    if (iap_read_be16(msg + 4u) != 0x4e0bu)
        return WCP_kParamErr;

    memset(out, 0, sizeof(*out));
    size_t off = 6u;
    while (off + 4u <= (size_t)declared) {
        uint16_t plen = iap_read_be16(msg + off);
        uint16_t pid = iap_read_be16(msg + off + 2u);
        if (plen < 4u || off + (size_t)plen > (size_t)declared)
            return WCP_kMalformedErr;
        const uint8_t *val = msg + off + 4u;
        size_t vlen = (size_t)plen - 4u;
        switch (pid) {
        case 0u:
            if (vlen == 8u) {
                out->has_unix_sec = 1u;
                out->unix_sec = iap_read_be64(val);
            }
            break;
        case 1u:
            if (vlen == 2u) {
                int16_t tz_min = (int16_t)iap_read_be16(val);
                if (tz_min >= -720 && tz_min <= 840) {
                    out->has_tz_min = 1u;
                    out->tz_offset_min = tz_min;
                    out->tz_offset_sec = (int32_t)tz_min * 60;
                }
            }
            break;
        case 2u:
            if (vlen == 1u) {
                out->has_dst = 1u;
                out->dst_len = 1u;
                out->dst_raw = (int16_t)(int8_t)val[0];
            } else if (vlen == 2u) {
                out->has_dst = 1u;
                out->dst_len = 2u;
                out->dst_raw = (int16_t)iap_read_be16(val);
            }
            break;
        default:
            break;
        }
        off += plen;
    }
    return 0;
}

/* ---------------- iAP2 Route Guidance (0x5201 / 0x5202 / 0x5204) ---------------- */

static uint64_t rgd_read_u_be(const uint8_t *val, size_t vlen)
{
    if (vlen == 1u)
        return (uint64_t)val[0];
    if (vlen == 2u)
        return (uint64_t)iap_read_be16(val);
    if (vlen == 4u)
        return (uint64_t)iap_read_be32(val);
    if (vlen == 8u)
        return iap_read_be64(val);
    return 0ULL;
}

static void rgd_clear_slots(struct wcp_iap_rgd_state *st)
{
    if (!st)
        return;
    memset(st->maneuvers, 0, sizeof(st->maneuvers));
    memset(st->lanes, 0, sizeof(st->lanes));
}

void wcp_rgd_state_init(struct wcp_iap_rgd_state *st)
{
    if (!st)
        return;
    memset(st, 0, sizeof(*st));
}

int wcp_rgd_find_maneuver_slot(const struct wcp_iap_rgd_state *st, uint16_t man_idx)
{
    if (!st)
        return -1;
    for (unsigned i = 0u; i < WCP_RGD_MAX_SLOTS; ++i) {
        if (st->maneuvers[i].active && st->maneuvers[i].man_idx == man_idx)
            return (int)i;
    }
    return -1;
}

int wcp_rgd_find_lane_slot(const struct wcp_iap_rgd_state *st, uint16_t lg_idx)
{
    if (!st)
        return -1;
    for (unsigned i = 0u; i < WCP_RGD_MAX_SLOTS; ++i) {
        if (st->lanes[i].active && st->lanes[i].lg_idx == lg_idx)
            return (int)i;
    }
    return -1;
}

static int rgd_is_maneuver_referenced(const struct wcp_iap_rgd_state *st, uint16_t man_idx)
{
    for (unsigned i = 0u; i < (unsigned)st->cur_maneuver_index_cnt && i < WCP_RGD_MAX_SLOTS; ++i) {
        if (st->cur_maneuver_indices[i] == man_idx)
            return 1;
    }
    return 0;
}

static int rgd_is_lane_referenced(const struct wcp_iap_rgd_state *st, uint16_t lg_idx)
{
    if (st->has_lane_guidance_idx && st->lane_guidance_index == lg_idx)
        return 1;
    for (unsigned i = 0u; i < WCP_RGD_MAX_SLOTS; ++i) {
        if (st->maneuvers[i].active && st->maneuvers[i].has_linked_lg &&
            st->maneuvers[i].linked_lg_idx == lg_idx)
            return 1;
    }
    return 0;
}

static unsigned rgd_alloc_maneuver_slot(struct wcp_iap_rgd_state *st, uint16_t man_idx)
{
    int existing = wcp_rgd_find_maneuver_slot(st, man_idx);
    if (existing >= 0)
        return (unsigned)existing;
    for (unsigned i = 0u; i < WCP_RGD_MAX_SLOTS; ++i) {
        if (!st->maneuvers[i].active)
            return i;
    }
    unsigned best = 0u;
    int best_unreferenced = 0;
    uint32_t best_stamp = 0xffffffffu;
    for (unsigned i = 0u; i < WCP_RGD_MAX_SLOTS; ++i) {
        int unref = !rgd_is_maneuver_referenced(st, st->maneuvers[i].man_idx);
        uint32_t sp = st->maneuvers[i].stamp;
        if ((unref && !best_unreferenced) ||
            (unref == best_unreferenced && sp < best_stamp)) {
            best = i;
            best_unreferenced = unref;
            best_stamp = sp;
        }
    }
    return best;
}

static unsigned rgd_alloc_lane_slot(struct wcp_iap_rgd_state *st, uint16_t lg_idx)
{
    int existing = wcp_rgd_find_lane_slot(st, lg_idx);
    if (existing >= 0)
        return (unsigned)existing;
    for (unsigned i = 0u; i < WCP_RGD_MAX_SLOTS; ++i) {
        if (!st->lanes[i].active)
            return i;
    }
    unsigned best = 0u;
    int best_unreferenced = 0;
    uint32_t best_stamp = 0xffffffffu;
    for (unsigned i = 0u; i < WCP_RGD_MAX_SLOTS; ++i) {
        int unref = !rgd_is_lane_referenced(st, st->lanes[i].lg_idx);
        uint32_t sp = st->lanes[i].stamp;
        if ((unref && !best_unreferenced) ||
            (unref == best_unreferenced && sp < best_stamp)) {
            best = i;
            best_unreferenced = unref;
            best_stamp = sp;
        }
    }
    return best;
}

static int rgd_apply_5201(struct wcp_iap_rgd_state *st, const uint8_t *msg, size_t declared,
                          int *should_emit_out)
{
    struct wcp_iap_rgd_state tmp;
    memcpy(&tmp, st, sizeof(tmp));

    uint8_t prev_route_state = st->has_route_state ? st->route_state : 0u;
    int saw_route_state = 0;
    uint8_t new_route_state = prev_route_state;
    int saw_source_supports_rg = 0;
    uint8_t new_source_supports_rg = 1u;
    int saw_man_list = 0;
    uint8_t new_man_cnt = 0u;
    uint16_t new_man_list[WCP_RGD_MAX_SLOTS];

    size_t off = 6u;
    while (off + 4u <= declared) {
        uint16_t plen = iap_read_be16(msg + off);
        uint16_t pid = iap_read_be16(msg + off + 2u);
        if (plen < 4u || off + (size_t)plen > declared)
            return WCP_kMalformedErr;
        const uint8_t *val = msg + off + 4u;
        size_t vlen = (size_t)plen - 4u;
        switch (pid) {
        case 1u:
            if (vlen >= 1u) {
                saw_route_state = 1;
                new_route_state = val[0];
                tmp.has_route_state = 1u;
                tmp.route_state = val[0];
            }
            break;
        case 2u:
            if (vlen >= 1u) {
                tmp.has_maneuver_state = 1u;
                tmp.maneuver_state = val[0];
            }
            break;
        case 3u:
            tmp.has_current_road = 1u;
            copy_sanitized_utf8(tmp.current_road, sizeof(tmp.current_road), val, vlen);
            break;
        case 4u:
            tmp.has_destination = 1u;
            copy_sanitized_utf8(tmp.destination, sizeof(tmp.destination), val, vlen);
            break;
        case 5u:
            if (vlen == 1u || vlen == 2u || vlen == 4u || vlen == 8u) {
                tmp.has_eta = 1u;
                tmp.eta_seconds = rgd_read_u_be(val, vlen);
            }
            break;
        case 6u:
            if (vlen == 1u || vlen == 2u || vlen == 4u || vlen == 8u) {
                tmp.has_time_remaining = 1u;
                tmp.time_remaining_seconds = rgd_read_u_be(val, vlen);
            }
            break;
        case 7u:
            if (vlen == 1u || vlen == 2u || vlen == 4u) {
                tmp.has_dist_dest = 1u;
                tmp.dist_dest_m = (uint32_t)rgd_read_u_be(val, vlen);
            }
            break;
        case 8u:
            tmp.has_dist_dest_str = 1u;
            copy_sanitized_utf8(tmp.dist_dest_str, sizeof(tmp.dist_dest_str), val, vlen);
            break;
        case 9u:
            if (vlen >= 1u) {
                tmp.has_dist_dest_units = 1u;
                tmp.dist_dest_units = val[0];
            }
            break;
        case 10u:
            if (vlen == 1u || vlen == 2u || vlen == 4u) {
                tmp.has_dist_maneuver = 1u;
                tmp.dist_maneuver_m = (uint32_t)rgd_read_u_be(val, vlen);
            }
            break;
        case 11u:
            tmp.has_dist_maneuver_str = 1u;
            copy_sanitized_utf8(tmp.dist_maneuver_str, sizeof(tmp.dist_maneuver_str), val, vlen);
            break;
        case 12u:
            if (vlen >= 1u) {
                tmp.has_dist_maneuver_units = 1u;
                tmp.dist_maneuver_units = val[0];
            }
            break;
        case 13u:
            saw_man_list = 1;
            for (size_t k = 0u; k + 2u <= vlen && (unsigned)new_man_cnt < WCP_RGD_MAX_SLOTS; k += 2u)
                new_man_list[new_man_cnt++] = iap_read_be16(val + k);
            break;
        case 14u:
            if (vlen == 1u || vlen == 2u) {
                tmp.has_maneuver_count = 1u;
                tmp.maneuver_count = (uint16_t)rgd_read_u_be(val, vlen);
            }
            break;
        case 15u:
            if (vlen >= 1u) {
                tmp.has_visible_in_app = 1u;
                tmp.visible_in_app = val[0];
            }
            break;
        case 16u:
            if (vlen == 1u || vlen == 2u) {
                tmp.has_lane_guidance_idx = 1u;
                tmp.lane_guidance_index = (uint16_t)rgd_read_u_be(val, vlen);
            }
            break;
        case 17u:
            if (vlen == 1u || vlen == 2u) {
                tmp.has_lane_guidance_total = 1u;
                tmp.lane_guidance_total = (uint16_t)rgd_read_u_be(val, vlen);
            }
            break;
        case 18u:
            if (vlen >= 1u) {
                tmp.has_lane_guidance_showing = 1u;
                tmp.lane_guidance_showing = val[0];
            }
            break;
        case 19u:
            tmp.has_source_name = 1u;
            copy_sanitized_utf8(tmp.source_name, sizeof(tmp.source_name), val, vlen);
            break;
        case 20u:
            if (vlen >= 1u) {
                saw_source_supports_rg = 1;
                new_source_supports_rg = val[0];
                tmp.has_source_supports_rg = 1u;
                tmp.source_supports_rg = val[0];
            }
            break;
        default:
            break;
        }
        off += plen;
    }

    if (saw_man_list) {
        tmp.cur_maneuver_index_cnt = new_man_cnt;
        if (new_man_cnt > 0u)
            memcpy(tmp.cur_maneuver_indices, new_man_list, (size_t)new_man_cnt * sizeof(uint16_t));
    }

    ++tmp.updates_rx;
    memcpy(st, &tmp, sizeof(*st));

    if (saw_source_supports_rg && new_source_supports_rg == 0u) {
        rgd_clear_slots(st);
        st->has_route_state = 1u;
        st->route_state = 0u;
        st->has_maneuver_count = 1u;
        st->maneuver_count = 0u;
        st->cur_maneuver_index_cnt = 0u;
        st->has_lane_guidance_showing = 1u;
        st->lane_guidance_showing = 0u;
        st->reset_pending_ticks = 0u;
        *should_emit_out = 1;
        return 0;
    }

    if (prev_route_state > 0u && saw_route_state && new_route_state == 0u) {
        /* Suppress transient state=0 flicker during reroutes for 1.2 s while keeping cached slots. */
        st->route_state = prev_route_state;
        st->reset_pending_ticks = WCP_RGD_RESET_DEBOUNCE_TICKS;
        *should_emit_out = 0;
        return 0;
    }

    if (saw_route_state && new_route_state > 0u) {
        st->reset_pending_ticks = 0u;
        *should_emit_out = 1;
        return 0;
    }

    if (st->reset_pending_ticks > 0u) {
        *should_emit_out = 0;
        return 0;
    }

    *should_emit_out = 1;
    return 0;
}

static int rgd_apply_5202(struct wcp_iap_rgd_state *st, const uint8_t *msg, size_t declared,
                          int *should_emit_out)
{
    int has_idx = 0;
    uint16_t man_idx = 0u;
    struct wcp_rgd_maneuver_slot parsed;
    memset(&parsed, 0, sizeof(parsed));

    size_t off = 6u;
    while (off + 4u <= declared) {
        uint16_t plen = iap_read_be16(msg + off);
        uint16_t pid = iap_read_be16(msg + off + 2u);
        if (plen < 4u || off + (size_t)plen > declared)
            return WCP_kMalformedErr;
        const uint8_t *val = msg + off + 4u;
        size_t vlen = (size_t)plen - 4u;
        switch (pid) {
        case 1u:
            if (vlen == 1u || vlen == 2u) {
                has_idx = 1;
                man_idx = (uint16_t)rgd_read_u_be(val, vlen);
            }
            break;
        case 2u:
            copy_sanitized_utf8(parsed.name, sizeof(parsed.name), val, vlen);
            break;
        case 3u:
            if (vlen >= 1u)
                parsed.type = val[0];
            break;
        case 4u:
            copy_sanitized_utf8(parsed.after_road, sizeof(parsed.after_road), val, vlen);
            break;
        case 5u:
            if (vlen == 1u || vlen == 2u || vlen == 4u)
                parsed.distance = (uint32_t)rgd_read_u_be(val, vlen);
            break;
        case 6u:
            copy_sanitized_utf8(parsed.distance_str, sizeof(parsed.distance_str), val, vlen);
            break;
        case 7u:
            if (vlen >= 1u)
                parsed.distance_units = val[0];
            break;
        case 8u:
            if (vlen >= 1u)
                parsed.driving_side = val[0];
            break;
        case 9u:
            if (vlen >= 1u)
                parsed.junction_type = val[0];
            break;
        case 10u:
            for (size_t k = 0u; k + 2u <= vlen && (unsigned)parsed.junction_angle_cnt < WCP_RGD_MAX_JUNC_ANGLES; k += 2u)
                parsed.junction_angles[parsed.junction_angle_cnt++] = (int16_t)iap_read_be16(val + k);
            break;
        case 11u:
            if (vlen == 2u) {
                parsed.has_exit_angle = 1u;
                parsed.exit_angle = (int16_t)iap_read_be16(val);
            } else if (vlen == 1u) {
                parsed.has_exit_angle = 1u;
                parsed.exit_angle = (int16_t)(int8_t)val[0];
            }
            break;
        case 12u:
            if (vlen == 1u || vlen == 2u) {
                parsed.has_linked_lg = 1u;
                parsed.linked_lg_idx = (uint16_t)rgd_read_u_be(val, vlen);
            }
            break;
        case 13u:
            copy_sanitized_utf8(parsed.exit_info, sizeof(parsed.exit_info), val, vlen);
            break;
        default:
            break;
        }
        off += plen;
    }

    if (!has_idx) {
        *should_emit_out = 0;
        return WCP_kParamErr;
    }

    unsigned slot_idx = rgd_alloc_maneuver_slot(st, man_idx);
    uint32_t prev_ver = (st->maneuvers[slot_idx].active && st->maneuvers[slot_idx].man_idx == man_idx)
                        ? st->maneuvers[slot_idx].ver : 0u;
    parsed.active = 1u;
    parsed.man_idx = man_idx;
    parsed.ver = prev_ver + 1u;
    parsed.stamp = ++st->slot_seq;
    st->maneuvers[slot_idx] = parsed;
    ++st->maneuvers_rx;
    st->reset_pending_ticks = 0u;
    *should_emit_out = 1;
    return 0;
}

static int rgd_parse_lane_item(const uint8_t *buf, size_t len, struct wcp_rgd_lane_item *item)
{
    memset(item, 0, sizeof(*item));
    size_t off = 0u;
    while (off + 4u <= len) {
        uint16_t plen = iap_read_be16(buf + off);
        uint16_t pid = iap_read_be16(buf + off + 2u);
        if (plen < 4u || off + (size_t)plen > len)
            return WCP_kMalformedErr;
        const uint8_t *val = buf + off + 4u;
        size_t vlen = (size_t)plen - 4u;
        switch (pid) {
        case 0u:
            if (vlen == 1u || vlen == 2u)
                item->position = (uint16_t)rgd_read_u_be(val, vlen);
            break;
        case 1u:
            if (vlen >= 1u)
                item->status = val[0];
            break;
        case 2u:
            for (size_t k = 0u; k + 2u <= vlen && (unsigned)item->angle_cnt < WCP_RGD_MAX_LANE_ANGLES; k += 2u)
                item->angles[item->angle_cnt++] = (int16_t)iap_read_be16(val + k);
            break;
        case 3u:
            if (vlen == 2u) {
                item->has_direction = 1u;
                item->direction = (int16_t)iap_read_be16(val);
            } else if (vlen == 1u) {
                item->has_direction = 1u;
                item->direction = (int16_t)(int8_t)val[0];
            }
            break;
        default:
            break;
        }
        off += plen;
    }
    if (!item->has_direction && item->angle_cnt > 0u)
        item->direction = item->angles[0];
    return 0;
}

static int rgd_apply_5204(struct wcp_iap_rgd_state *st, const uint8_t *msg, size_t declared,
                          int *should_emit_out)
{
    int has_idx = 0;
    uint16_t lg_idx = 0u;
    struct wcp_rgd_lane_slot parsed;
    memset(&parsed, 0, sizeof(parsed));

    size_t off = 6u;
    while (off + 4u <= declared) {
        uint16_t plen = iap_read_be16(msg + off);
        uint16_t pid = iap_read_be16(msg + off + 2u);
        if (plen < 4u || off + (size_t)plen > declared)
            return WCP_kMalformedErr;
        const uint8_t *val = msg + off + 4u;
        size_t vlen = (size_t)plen - 4u;
        switch (pid) {
        case 1u:
            if (vlen == 1u || vlen == 2u) {
                has_idx = 1;
                lg_idx = (uint16_t)rgd_read_u_be(val, vlen);
            }
            break;
        case 2u:
            if ((unsigned)parsed.lane_count < WCP_RGD_MAX_LANES) {
                struct wcp_rgd_lane_item item;
                if (rgd_parse_lane_item(val, vlen, &item) != 0)
                    return WCP_kMalformedErr;
                parsed.lanes[parsed.lane_count++] = item;
            }
            break;
        case 3u:
            copy_sanitized_utf8(parsed.desc, sizeof(parsed.desc), val, vlen);
            break;
        default:
            break;
        }
        off += plen;
    }

    if (!has_idx) {
        *should_emit_out = 0;
        return WCP_kParamErr;
    }

    unsigned slot_idx = rgd_alloc_lane_slot(st, lg_idx);
    parsed.active = 1u;
    parsed.lg_idx = lg_idx;
    parsed.stamp = ++st->slot_seq;
    st->lanes[slot_idx] = parsed;
    ++st->lanes_rx;
    st->reset_pending_ticks = 0u;
    *should_emit_out = 1;
    return 0;
}

int wcp_rgd_apply_msg(struct wcp_iap_rgd_state *st, uint16_t msg_id,
                      const uint8_t *msg, size_t msg_len, int *should_emit_out)
{
    if (should_emit_out)
        *should_emit_out = 0;
    if (!st || !msg || !should_emit_out || msg_len < 6u)
        return WCP_kParamErr;
    if (msg[0] != 0x40u || msg[1] != 0x40u)
        return WCP_kMalformedErr;
    uint16_t declared = iap_read_be16(msg + 2u);
    if (declared < 6u || (size_t)declared > msg_len)
        return WCP_kMalformedErr;
    if (iap_read_be16(msg + 4u) != msg_id)
        return WCP_kParamErr;

    if (msg_id == 0x5201u)
        return rgd_apply_5201(st, msg, (size_t)declared, should_emit_out);
    if (msg_id == 0x5202u)
        return rgd_apply_5202(st, msg, (size_t)declared, should_emit_out);
    if (msg_id == 0x5204u)
        return rgd_apply_5204(st, msg, (size_t)declared, should_emit_out);
    return WCP_kUnsupportedErr;
}

int wcp_rgd_tick_20ms(struct wcp_iap_rgd_state *st)
{
    if (!st || st->reset_pending_ticks == 0u)
        return 0;
    --st->reset_pending_ticks;
    if (st->reset_pending_ticks > 0u)
        return 0;
    rgd_clear_slots(st);
    st->has_route_state = 1u;
    st->route_state = 0u;
    st->has_maneuver_count = 1u;
    st->maneuver_count = 0u;
    st->cur_maneuver_index_cnt = 0u;
    st->has_lane_guidance_showing = 1u;
    st->lane_guidance_showing = 0u;
    return 1;
}

static size_t append_pps_kv(char *out, size_t cap, size_t pos, const char *key, const char *val)
{
    if (pos >= cap)
        return pos;
    int n = snprintf(out + pos, cap - pos, "%s::%s\n", key, val ? val : "");
    if (n <= 0)
        return pos;
    if ((size_t)n >= cap - pos)
        return cap - 1u;
    return pos + (size_t)n;
}

static size_t append_pps_u32(char *out, size_t cap, size_t pos, const char *key, uint32_t val)
{
    if (pos >= cap)
        return pos;
    int n = snprintf(out + pos, cap - pos, "%s::%lu\n", key, (unsigned long)val);
    if (n <= 0)
        return pos;
    if ((size_t)n >= cap - pos)
        return cap - 1u;
    return pos + (size_t)n;
}

static const char *pb_status_str(uint8_t s)
{
    switch (s) {
    case 0u: return "Stopped";
    case 1u: return "Playing";
    case 2u: return "Paused";
    case 3u: return "SeekForward";
    case 4u: return "SeekBackward";
    default: return "Stopped";
    }
}

static const char *shuffle_str(uint8_t s)
{
    switch (s) {
    case 1u: return "Songs";
    case 2u: return "Albums";
    default: return "Off";
    }
}

static const char *repeat_str(uint8_t r)
{
    switch (r) {
    case 1u: return "One";
    case 2u: return "All";
    default: return "Off";
    }
}

static uint32_t iap_adjust_duration_ms(uint32_t dur_ms)
{
    if (dur_ms == 0u)
        return 0u;
    return (dur_ms <= 0xffffffffu - 500u) ? (dur_ms + 500u) : 0xffffffffu;
}

static uint32_t iap_adjust_elapsed_ms(const struct wcp_iap_nowplaying *np)
{
    uint32_t elap = np->elapsed_ms;
    if (np->status == 1u && elap > 0u) {
        uint32_t adj = (elap <= 0xffffffffu - WCP_NP_PLAY_LEAD_MS)
                       ? (elap + WCP_NP_PLAY_LEAD_MS) : 0xffffffffu;
        uint32_t dur_cap = iap_adjust_duration_ms(np->duration_ms);
        if (dur_cap > 0u && adj > dur_cap)
            adj = dur_cap;
        return adj;
    }
    return elap;
}

static uint32_t np_clock_clamp_dur(uint32_t ms, uint32_t dur_cap)
{
    if (dur_cap > 0u && ms > dur_cap)
        return dur_cap;
    return ms;
}

void wcp_np_clock_reset(struct wcp_np_clock *clk)
{
    if (clk)
        memset(clk, 0, sizeof(*clk));
}

int wcp_np_clock_on_update(struct wcp_np_clock *clk, uint64_t now_mono_ms,
                           const struct wcp_iap_nowplaying *np, int force_anchor,
                           uint32_t *elapsed_ms_out)
{
    if (!clk || !np)
        return 0;

    uint32_t dur_cap = iap_adjust_duration_ms(np->duration_ms);
    if (np->status == 1u && np->elapsed_ms == 0u) {
        clk->valid = 0;
        clk->status = 1u;
        clk->base_elapsed_ms = 0u;
        clk->duration_ms = dur_cap;
        clk->anchor_mono_ms = now_mono_ms;
        clk->last_raw_elap_ms = 0u;
        clk->has_raw_elap = 0;
        if (elapsed_ms_out)
            *elapsed_ms_out = 0u;
        if (force_anchor || !clk->has_last_pub || clk->last_pub_sec != 0u) {
            clk->last_pub_sec = 0u;
            clk->has_last_pub = 1;
            return 1;
        }
        return 0;
    }

    if (!clk->valid && np->status == 1u && np->elapsed_ms > 0u && np->elapsed_ms < 500u) {
        if (!clk->has_raw_elap || np->elapsed_ms <= clk->last_raw_elap_ms) {
            clk->last_raw_elap_ms = np->elapsed_ms;
            clk->has_raw_elap = 1;
            clk->status = 1u;
            clk->duration_ms = dur_cap;
            if (elapsed_ms_out)
                *elapsed_ms_out = clk->has_last_pub ? (clk->last_pub_sec * 1000u) : 0u;
            return 0;
        }
    }
    clk->last_raw_elap_ms = np->elapsed_ms;
    clk->has_raw_elap = 1;

    uint32_t target_ms = 0u;
    if (np->status == 1u) {
        uint32_t elap = np->elapsed_ms;
        uint32_t adj = (elap <= 0xffffffffu - WCP_NP_PLAY_LEAD_MS)
                       ? (elap + WCP_NP_PLAY_LEAD_MS) : 0xffffffffu;
        target_ms = np_clock_clamp_dur(adj, dur_cap);
    } else {
        target_ms = np_clock_clamp_dur(np->elapsed_ms, dur_cap);
    }

    int reanchor = 0;
    if (!clk->valid || force_anchor || clk->status != np->status ||
        clk->duration_ms != dur_cap) {
        reanchor = 1;
    } else if (np->status != 1u) {
        reanchor = 1;
    } else {
        uint64_t dt = (now_mono_ms >= clk->anchor_mono_ms)
                      ? (now_mono_ms - clk->anchor_mono_ms) : 0ULL;
        uint64_t pred64 = (uint64_t)clk->base_elapsed_ms + dt;
        uint32_t pred_ms = (pred64 > 0xffffffffULL) ? 0xffffffffu : (uint32_t)pred64;
        pred_ms = np_clock_clamp_dur(pred_ms, dur_cap);
        uint32_t diff = (pred_ms >= target_ms)
                        ? (pred_ms - target_ms) : (target_ms - pred_ms);
        if (diff > 1500u) {
            reanchor = 1;
        } else if (pred_ms > target_ms + 350u) {
            uint32_t floor_ms = clk->has_last_pub ? (clk->last_pub_sec * 1000u) : 0u;
            uint32_t max_pull = (pred_ms > floor_ms) ? (pred_ms - floor_ms) : 0u;
            uint32_t pull = pred_ms - target_ms;
            if (pull > max_pull)
                pull = max_pull;
            clk->anchor_mono_ms += (uint64_t)pull;
        } else if (pred_ms > target_ms + 80u) {
            clk->anchor_mono_ms += 25ULL;
        } else if (target_ms > pred_ms + 80u) {
            clk->anchor_mono_ms = (clk->anchor_mono_ms >= 25ULL)
                                  ? (clk->anchor_mono_ms - 25ULL) : 0ULL;
        }
    }

    if (reanchor) {
        clk->valid = 1;
        clk->status = np->status;
        clk->base_elapsed_ms = target_ms;
        clk->duration_ms = dur_cap;
        clk->anchor_mono_ms = now_mono_ms;
    }

    uint64_t dt_now = (now_mono_ms >= clk->anchor_mono_ms)
                      ? (now_mono_ms - clk->anchor_mono_ms) : 0ULL;
    uint64_t cur64 = (clk->status == 1u)
                     ? ((uint64_t)clk->base_elapsed_ms + dt_now)
                     : (uint64_t)clk->base_elapsed_ms;
    uint32_t cur_ms = (cur64 > 0xffffffffULL) ? 0xffffffffu : (uint32_t)cur64;
    cur_ms = np_clock_clamp_dur(cur_ms, clk->duration_ms);
    uint32_t cur_sec = cur_ms / 1000u;

    if (elapsed_ms_out)
        *elapsed_ms_out = cur_ms;

    if (!reanchor && clk->has_last_pub && cur_sec < clk->last_pub_sec)
        return 0;

    if (force_anchor || !clk->has_last_pub || cur_sec != clk->last_pub_sec) {
        clk->last_pub_sec = cur_sec;
        clk->has_last_pub = 1;
        return 1;
    }
    return 0;
}

int wcp_np_clock_tick(struct wcp_np_clock *clk, uint64_t now_mono_ms,
                      uint32_t *elapsed_ms_out)
{
    if (!clk || !clk->valid || clk->status != 1u)
        return 0;

    uint64_t dt = (now_mono_ms >= clk->anchor_mono_ms)
                  ? (now_mono_ms - clk->anchor_mono_ms) : 0ULL;
    uint64_t cur64 = (uint64_t)clk->base_elapsed_ms + dt;
    uint32_t cur_ms = (cur64 > 0xffffffffULL) ? 0xffffffffu : (uint32_t)cur64;
    cur_ms = np_clock_clamp_dur(cur_ms, clk->duration_ms);
    uint32_t cur_sec = cur_ms / 1000u;

    if (clk->has_last_pub && cur_sec < clk->last_pub_sec)
        return 0;

    if (!clk->has_last_pub || cur_sec != clk->last_pub_sec) {
        clk->last_pub_sec = cur_sec;
        clk->has_last_pub = 1;
        if (elapsed_ms_out)
            *elapsed_ms_out = cur_ms;
        return 1;
    }
    return 0;
}

size_t wcp_iap_format_nowplaying_pps(const struct wcp_iap_nowplaying *np,
                                     char *out, size_t out_cap)
{
    if (!np || !out || out_cap == 0u)
        return 0u;
    out[0] = '\0';
    size_t pos = 0u;

    if (np->present_mask & WCP_NP_TITLE)
        pos = append_pps_kv(out, out_cap, pos, "MediaItemTitle", np->title);
    if (np->present_mask & WCP_NP_DURATION)
        pos = append_pps_u32(out, out_cap, pos, "MediaItemPlaybackDurationInMilliseconds",
                             iap_adjust_duration_ms(np->duration_ms));
    if (np->present_mask & WCP_NP_ALBUM)
        pos = append_pps_kv(out, out_cap, pos, "MediaItemAlbumTitle", np->album);
    if (np->present_mask & WCP_NP_ARTIST)
        pos = append_pps_kv(out, out_cap, pos, "MediaItemArtist", np->artist);
    if (np->present_mask & WCP_NP_GENRE)
        pos = append_pps_kv(out, out_cap, pos, "MediaItemGenre", np->genre);
    if (np->present_mask & WCP_NP_COMPOSER)
        pos = append_pps_kv(out, out_cap, pos, "MediaItemComposer", np->composer);
    if (np->present_mask & WCP_NP_STATUS)
        pos = append_pps_kv(out, out_cap, pos, "PlaybackStatus", pb_status_str(np->status));
    if (np->present_mask & WCP_NP_ELAPSED)
        pos = append_pps_u32(out, out_cap, pos, "PlaybackElapsedTimeInMilliseconds",
                             iap_adjust_elapsed_ms(np));
    if (np->present_mask & WCP_NP_SHUFFLE)
        pos = append_pps_kv(out, out_cap, pos, "PlaybackShuffleMode", shuffle_str(np->shuffle));
    if (np->present_mask & WCP_NP_REPEAT)
        pos = append_pps_kv(out, out_cap, pos, "PlaybackRepeatMode", repeat_str(np->repeat));
    if (np->present_mask & WCP_NP_APPNAME)
        pos = append_pps_kv(out, out_cap, pos, "PlaybackAppName", np->app_name);

    return pos;
}

size_t wcp_iap_format_nowplaying_elapsed_pps(const struct wcp_iap_nowplaying *np,
                                             char *out, size_t out_cap)
{
    if (!np || !out || out_cap == 0u)
        return 0u;
    out[0] = '\0';
    if ((np->present_mask & WCP_NP_ELAPSED) == 0u)
        return 0u;
    return append_pps_u32(out, out_cap, 0u,
                          "PlaybackElapsedTimeInMilliseconds",
                          iap_adjust_elapsed_ms(np));
}

size_t wcp_iap_format_nowplaying_elapsed_ms_pps(uint32_t elapsed_ms,
                                                char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return 0u;
    out[0] = '\0';
    return append_pps_u32(out, out_cap, 0u,
                          "PlaybackElapsedTimeInMilliseconds",
                          elapsed_ms);
}

size_t wcp_iap_format_nowplaying_clear_pps(char *out, size_t out_cap)
{
    struct wcp_iap_nowplaying np;
    memset(&np, 0, sizeof(np));
    np.present_mask = WCP_NP_TITLE | WCP_NP_DURATION | WCP_NP_ALBUM | WCP_NP_ARTIST |
                      WCP_NP_GENRE | WCP_NP_COMPOSER | WCP_NP_STATUS | WCP_NP_ELAPSED |
                      WCP_NP_SHUFFLE | WCP_NP_REPEAT | WCP_NP_APPNAME;
    np.status = 0u;
    return wcp_iap_format_nowplaying_pps(&np, out, out_cap);
}

static const char *call_status_str(uint8_t s)
{
    switch (s) {
    case 0u: return "Disconnected";
    case 1u: return "Active";
    case 2u: return "Holding";
    case 3u: return "Connecting";
    default: return "Unknown";
    }
}

static const char *call_dir_str(uint8_t d)
{
    switch (d) {
    case 0u: return "Incoming";
    case 1u: return "Outgoing";
    default: return "Unknown";
    }
}

size_t wcp_iap_format_call_state_pps(const struct wcp_iap_call_state *call,
                                     char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return 0u;
    out[0] = '\0';

    const char *phone = (call && (call->present_mask & WCP_CALL_PHONE)) ? call->phone : "";
    const char *caller = (call && (call->present_mask & WCP_CALL_NAME)) ? call->caller : "";
    const char *cid = (call && (call->present_mask & WCP_CALL_ID)) ? call->call_id : "";
    const char *st_s = (call && (call->present_mask & WCP_CALL_STATUS))
                       ? call_status_str(call->status) : "Disconnected";
    const char *dir_s = (call && (call->present_mask & WCP_CALL_DIR))
                        ? call_dir_str(call->direction) : "Unknown";

    int n = snprintf(out, out_cap,
                     "CallStatePhoneNumber::%s\n"
                     "CallStateCallerName::%s\n"
                     "CallStateStatus::%s\n"
                     "CallStateDirection::%s\n"
                     "UniqueCallID::%s\n",
                     phone, caller, st_s, dir_s, cid);
    if (n <= 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

/* ---------------- iAP2 Link & Control Session State Machine ---------------- */

static const uint8_t k_iap_detect[6] = { 0xffu, 0x55u, 0x02u, 0x00u, 0xeeu, 0x10u };

static int proto_tx_raw(struct wcp_iap_proto *p, const uint8_t *data, size_t len)
{
    if (!p->ops.tx_bytes)
        return WCP_kUnsupportedErr;
    return p->ops.tx_bytes(p->ctx, data, len);
}

static int proto_tx_syn(struct wcp_iap_proto *p, uint8_t ctrl_byte, uint8_t ack_seq)
{
    uint8_t syn_payload[16] = {
        0x01u,             /* Link version */
        0x08u,             /* Max outstanding packets */
        0x08u, 0x00u,      /* Max packet length = 2048 */
        0x03u, 0xe8u,      /* Retransmission timeout = 1000 ms */
        0x00u, 0x64u,      /* Cumulative ACK timeout = 100 ms */
        0x03u,             /* Max retransmissions */
        0x03u,             /* Max cumulative ACKs */
        p->ctrl_sess_id ? p->ctrl_sess_id : 0x01u,
        0x00u,             /* Control session type = 0 */
        p->ctrl_sess_ver ? p->ctrl_sess_ver : 0x02u,
        p->ft_sess_id ? p->ft_sess_id : 0x02u,
        0x01u,             /* FileTransfer session type = 1 */
        p->ft_sess_ver ? p->ft_sess_ver : 0x01u
    };
    size_t pay_len = (ctrl_byte == 0xc0u && !p->ft_sess_active) ? 13u : sizeof(syn_payload);
    size_t pkt_len = 9u + pay_len + 1u;
    uint8_t pkt[9u + sizeof(syn_payload) + 1u];
    pkt[0] = 0xffu;
    pkt[1] = 0x5au;
    iap_write_be16(pkt + 2u, (uint16_t)pkt_len);
    pkt[4] = ctrl_byte;
    pkt[5] = p->local_seq;
    pkt[6] = ack_seq;
    pkt[7] = 0x00u;
    pkt[8] = wcp_iap_checksum(pkt, 8u);
    memcpy(pkt + 9u, syn_payload, pay_len);
    pkt[9u + pay_len] = wcp_iap_checksum(syn_payload, pay_len);
    return proto_tx_raw(p, pkt, pkt_len);
}

static void proto_ft_reset(struct wcp_iap_proto *p, int free_buf)
{
    if (!p)
        return;
    p->ft_rx.active = 0;
    p->ft_rx.file_id = 0u;
    p->ft_rx.expected_size = 0u;
    p->ft_rx.received = 0u;
    if (free_buf && p->ft_rx.buf) {
        wcp_zero_mem(p->ft_rx.buf, p->ft_rx.buf_cap);
        free(p->ft_rx.buf);
        p->ft_rx.buf = NULL;
        p->ft_rx.buf_cap = 0u;
    }
}

static int proto_tx_ft_ctrl(struct wcp_iap_proto *p, uint8_t file_id, uint8_t ft_ctrl)
{
    if (!p->link_up || !p->ft_sess_active)
        return WCP_kStateErr;
    uint8_t msg[2] = { file_id, ft_ctrl };
    uint8_t pkt[9u + sizeof(msg) + 1u];
    p->local_seq = (uint8_t)(p->local_seq + 1u);
    pkt[0] = 0xffu;
    pkt[1] = 0x5au;
    iap_write_be16(pkt + 2u, (uint16_t)sizeof(pkt));
    pkt[4] = 0x40u;
    pkt[5] = p->local_seq;
    pkt[6] = p->last_peer_seq;
    pkt[7] = p->ft_sess_id;
    pkt[8] = wcp_iap_checksum(pkt, 8u);
    memcpy(pkt + 9u, msg, sizeof(msg));
    pkt[11] = wcp_iap_checksum(msg, sizeof(msg));
    return proto_tx_raw(p, pkt, sizeof(pkt));
}

static int proto_tx_ack(struct wcp_iap_proto *p, uint8_t ack_seq)
{
    uint8_t pkt[9];
    pkt[0] = 0xffu;
    pkt[1] = 0x5au;
    iap_write_be16(pkt + 2u, 9u);
    pkt[4] = 0x40u;
    pkt[5] = p->local_seq;
    pkt[6] = ack_seq;
    pkt[7] = 0x00u;
    pkt[8] = wcp_iap_checksum(pkt, 8u);
    return proto_tx_raw(p, pkt, sizeof(pkt));
}

static int proto_tx_ctrl(struct wcp_iap_proto *p, const uint8_t *msg, size_t msg_len)
{
    if (!p->link_up || !msg || msg_len < 6u)
        return WCP_kStateErr;
    size_t total = 9u + msg_len + 1u;
    uint8_t *pkt = (uint8_t *)malloc(total);
    if (!pkt)
        return WCP_kNoMemoryErr;

    p->local_seq = (uint8_t)(p->local_seq + 1u);
    pkt[0] = 0xffu;
    pkt[1] = 0x5au;
    iap_write_be16(pkt + 2u, (uint16_t)total);
    pkt[4] = 0x40u;
    pkt[5] = p->local_seq;
    pkt[6] = p->last_peer_seq;
    pkt[7] = p->ctrl_sess_id;
    pkt[8] = wcp_iap_checksum(pkt, 8u);
    memcpy(pkt + 9u, msg, msg_len);
    pkt[9u + msg_len] = wcp_iap_checksum(msg, msg_len);

    int rc = proto_tx_raw(p, pkt, total);
    wcp_zero_mem(pkt, total);
    free(pkt);
    return rc;
}

static void proto_handle_ctrl_msg(struct wcp_iap_proto *p, const uint8_t *msg, size_t len)
{
    if (len < 6u || msg[0] != 0x40u || msg[1] != 0x40u)
        return;
    uint16_t msg_id = iap_read_be16(msg + 4u);

    if (msg_id == 0xaa00u) {
        p->auth_started = 1;
        if (!p->ops.mfi_copy_cert) {
            if (p->ops.log_fn)
                p->ops.log_fn("IAP_AUTH_NO_CERT_CB");
            return;
        }
        uint8_t *cert = NULL;
        size_t cert_len = 0u;
        int crc = p->ops.mfi_copy_cert(p->ctx, &cert, &cert_len);
        if (crc != 0 || !cert || cert_len == 0u || cert_len > 1536u) {
            if (p->ops.log_fn)
                p->ops.log_fn("IAP_AUTH_CERT_ERR rc=%d len=%u", crc, (unsigned)cert_len);
            if (cert && p->ops.mfi_free) {
                wcp_zero_mem(cert, cert_len);
                p->ops.mfi_free(p->ctx, cert);
            }
            return;
        }
        size_t mlen = 6u + 4u + cert_len;
        uint8_t *rsp = (uint8_t *)malloc(mlen);
        if (rsp) {
            size_t end = append_tlv(rsp, mlen, 6u, 0u, cert, cert_len);
            if (end && finalize_ctrl_msg(rsp, end, 0xaa01u))
                (void)proto_tx_ctrl(p, rsp, end);
            wcp_zero_mem(rsp, mlen);
            free(rsp);
        }
        wcp_zero_mem(cert, cert_len);
        if (p->ops.mfi_free)
            p->ops.mfi_free(p->ctx, cert);
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_AUTH_CERT_TX len=%u", (unsigned)cert_len);
        return;
    }

    if (msg_id == 0xaa02u) {
        if (len < 10u || iap_read_be16(msg + 6u) < 4u || iap_read_be16(msg + 8u) != 0u)
            return;
        size_t clen = (size_t)iap_read_be16(msg + 6u) - 4u;
        if (10u + clen > len || clen != 20u) {
            if (p->ops.log_fn)
                p->ops.log_fn("IAP_AUTH_BAD_CHAL len=%u", (unsigned)clen);
            return;
        }
        if (!p->ops.mfi_create_sig)
            return;
        uint8_t *sig = NULL;
        size_t sig_len = 0u;
        int src = p->ops.mfi_create_sig(p->ctx, msg + 10u, clen, &sig, &sig_len);
        if (src != 0 || !sig || sig_len == 0u || sig_len > 512u) {
            if (p->ops.log_fn)
                p->ops.log_fn("IAP_AUTH_SIG_ERR rc=%d len=%u", src, (unsigned)sig_len);
            if (sig && p->ops.mfi_free) {
                wcp_zero_mem(sig, sig_len);
                p->ops.mfi_free(p->ctx, sig);
            }
            return;
        }
        size_t mlen = 6u + 4u + sig_len;
        uint8_t *rsp = (uint8_t *)malloc(mlen);
        if (rsp) {
            size_t end = append_tlv(rsp, mlen, 6u, 0u, sig, sig_len);
            if (end && finalize_ctrl_msg(rsp, end, 0xaa03u))
                (void)proto_tx_ctrl(p, rsp, end);
            wcp_zero_mem(rsp, mlen);
            free(rsp);
        }
        wcp_zero_mem(sig, sig_len);
        if (p->ops.mfi_free)
            p->ops.mfi_free(p->ctx, sig);
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_AUTH_SIG_TX len=%u", (unsigned)sig_len);
        return;
    }

    if (msg_id == 0xaa04u) {
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_AUTH_FAIL");
        return;
    }
    if (msg_id == 0xaa05u) {
        p->auth_ok = 1;
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_AUTH_OK");
        if (p->ident_ok && !p->np_sub_sent)
            (void)wcp_iap_proto_send_start_np(p, "auth_ok");
        if (p->ident_ok && !p->tel_sub_sent)
            (void)wcp_iap_proto_send_start_tel(p, "auth_ok");
        if (p->ident_ok && !p->rgd_sub_sent)
            (void)wcp_iap_proto_send_start_rgd(p, "auth_ok");
        if (p->ident_ok && !p->tel_lists_sub_sent)
            (void)wcp_iap_proto_send_start_tel_lists(p, "auth_ok");
        if (p->ident_ok && !p->call_state_sub_sent)
            (void)wcp_iap_proto_send_start_call_state(p, "auth_ok");
        return;
    }

    if (msg_id == 0x1d00u) {
        uint8_t ident[640];
        size_t ilen = wcp_iap_build_ident_1d01(ident, sizeof(ident));
        if (ilen > 0u)
            (void)proto_tx_ctrl(p, ident, ilen);
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_IDENT_TX len=%u", (unsigned)ilen);
        return;
    }

    if (msg_id == 0x1d02u) {
        p->ident_ok = 1;
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_IDENT_OK");
        if (p->ops.on_ident_accepted)
            p->ops.on_ident_accepted(p->ctx);
        if (p->auth_ok && !p->np_sub_sent)
            (void)wcp_iap_proto_send_start_np(p, "ident_ok");
        if (p->auth_ok && !p->tel_sub_sent)
            (void)wcp_iap_proto_send_start_tel(p, "ident_ok");
        if (p->auth_ok && !p->rgd_sub_sent)
            (void)wcp_iap_proto_send_start_rgd(p, "ident_ok");
        if (p->auth_ok && !p->tel_lists_sub_sent)
            (void)wcp_iap_proto_send_start_tel_lists(p, "ident_ok");
        if (p->auth_ok && !p->call_state_sub_sent)
            (void)wcp_iap_proto_send_start_call_state(p, "ident_ok");
        return;
    }

    if (msg_id == 0x1d03u) {
        char ids[96];
        size_t pos = 0u;
        ids[0] = '-';
        ids[1] = '\0';
        size_t off = 6u;
        while (off + 4u <= len) {
            uint16_t plen = iap_read_be16(msg + off);
            uint16_t pid = iap_read_be16(msg + off + 2u);
            if (plen < 4u || off + (size_t)plen > len)
                break;
            int n = snprintf(ids + pos, sizeof(ids) - pos, "%s%u", pos ? "," : "", (unsigned)pid);
            if (n > 0 && (size_t)n < sizeof(ids) - pos)
                pos += (size_t)n;
            off += plen;
        }
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_IDENT_REJECT ids=%s", ids);
        return;
    }

    if (msg_id == 0x5001u) {
        p->np_rx_seen = 1;
        struct wcp_iap_nowplaying np;
        if (wcp_iap_parse_nowplaying_5001(msg, len, &np) == 0 && p->ops.on_nowplaying)
            p->ops.on_nowplaying(p->ctx, &np);
        return;
    }

    if (msg_id == 0x4158u) {
        p->tel_rx_seen = 1;
        struct wcp_iap_comm comm;
        if (wcp_iap_parse_comm_4158(msg, len, &comm) == 0 && p->ops.on_comm_update)
            p->ops.on_comm_update(p->ctx, &comm);
        return;
    }

    if (msg_id == 0x4155u) {
        p->call_state_rx_seen = 1;
        struct wcp_iap_call_state cs;
        int prc = wcp_iap_parse_call_state_4155(msg, len, &cs);
        if (prc == 0) {
            if (p->ops.on_call_state)
                p->ops.on_call_state(p->ctx, &cs);
        } else if (p->ops.log_fn) {
            p->ops.log_fn("IAP_CALL_PARSE_ERR len=%u rc=%d", (unsigned)len, prc);
        }
        wcp_zero_mem(&cs, sizeof(cs));
        return;
    }

    if (msg_id == 0x4171u) {
        p->tel_lists_rx_seen = 1;
        struct wcp_iap_tel_lists_delta *delta =
            (struct wcp_iap_tel_lists_delta *)malloc(sizeof(*delta));
        if (!delta)
            return;
        int prc = wcp_iap_parse_tel_lists_4171(msg, len, delta);
        if (prc == 0) {
            if (p->ops.on_tel_lists)
                p->ops.on_tel_lists(p->ctx, delta);
        } else if (p->ops.log_fn) {
            p->ops.log_fn("IAP_TEL_LISTS_PARSE_ERR len=%u rc=%d", (unsigned)len, prc);
        }
        wcp_zero_mem(delta, sizeof(*delta));
        free(delta);
        return;
    }

    if (msg_id == 0x5201u || msg_id == 0x5202u || msg_id == 0x5204u) {
        p->rgd_rx_seen = 1;
        if (p->ops.on_rgd_msg)
            p->ops.on_rgd_msg(p->ctx, msg_id, msg, len);
        return;
    }

    if (msg_id == 0x4e0bu) {
        p->time_rx_seen = 1;
        struct wcp_iap_device_time dt;
        int prc = wcp_iap_parse_device_time_4e0b(msg, len, &dt);
        if (prc == 0) {
            if (p->ops.on_device_time)
                p->ops.on_device_time(p->ctx, &dt);
        } else if (p->ops.log_fn) {
            p->ops.log_fn("IAP_TIME_PARSE_ERR len=%u rc=%d", (unsigned)len, prc);
        }
        return;
    }

    if (p->unknown_msg_logs < 20u) {
        ++p->unknown_msg_logs;
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_CTRL_RX id=0x%04x len=%u", (unsigned)msg_id, (unsigned)len);
    }
}

static void proto_adopt_syn_params(struct wcp_iap_proto *p, const uint8_t *pkt, size_t pkt_len)
{
    int saw_ft = 0;
    if (pkt_len >= 13u)
        p->peer_max_pkt = iap_read_be16(pkt + 11u);
    for (size_t off = 19u; off + 3u <= pkt_len - 1u; off += 3u) {
        uint8_t sid = pkt[off];
        uint8_t stype = pkt[off + 1u];
        uint8_t sver = pkt[off + 2u];
        if (stype == 0x00u) {
            p->ctrl_sess_id = sid ? sid : 0x01u;
            p->ctrl_sess_ver = sver ? sver : 0x02u;
        } else if (stype == 0x01u) {
            p->ft_sess_id = sid ? sid : 0x02u;
            p->ft_sess_ver = sver ? sver : 0x01u;
            saw_ft = 1;
        }
    }
    p->ft_sess_active = saw_ft;
}

static void proto_handle_ft_msg(struct wcp_iap_proto *p, const uint8_t *pay, size_t pay_len)
{
    if (pay_len < 2u)
        return;
    uint8_t file_id = pay[0];
    uint8_t ft_ctrl = pay[1];

    if (ft_ctrl == 0x04u) {
        /* FileTransfer Setup */
        if (pay_len < 10u) {
            (void)proto_tx_ft_ctrl(p, file_id, 0x02u);
            return;
        }
        uint64_t total64 = iap_read_be64(pay + 2u);
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_FT_SETUP id=%u bytes=%u",
                          (unsigned)file_id, (unsigned)total64);
        if (total64 == 0ULL) {
            proto_ft_reset(p, 0);
            (void)proto_tx_ft_ctrl(p, file_id, 0x02u);
            if (p->ops.on_file_empty)
                p->ops.on_file_empty(p->ctx, file_id);
            return;
        }
        if (total64 > (uint64_t)WCP_IAP_FT_MAX_BYTES) {
            if (p->ops.log_fn)
                p->ops.log_fn("IAP_FT_TOO_LARGE id=%u bytes=%u",
                              (unsigned)file_id, (unsigned)total64);
            proto_ft_reset(p, 0);
            (void)proto_tx_ft_ctrl(p, file_id, 0x02u);
            return;
        }
        size_t need = (size_t)total64;
        if (p->ft_rx.buf_cap < need) {
            uint8_t *nbuf = (uint8_t *)malloc(need);
            if (!nbuf) {
                proto_ft_reset(p, 0);
                (void)proto_tx_ft_ctrl(p, file_id, 0x02u);
                return;
            }
            if (p->ft_rx.buf) {
                wcp_zero_mem(p->ft_rx.buf, p->ft_rx.buf_cap);
                free(p->ft_rx.buf);
            }
            p->ft_rx.buf = nbuf;
            p->ft_rx.buf_cap = need;
        }
        p->ft_rx.active = 1;
        p->ft_rx.file_id = file_id;
        p->ft_rx.expected_size = (uint32_t)need;
        p->ft_rx.received = 0u;
        (void)proto_tx_ft_ctrl(p, file_id, 0x01u); /* Start */
        return;
    }

    if (ft_ctrl == 0x02u || ft_ctrl == 0x06u) {
        int was_active = (p->ft_rx.active && p->ft_rx.file_id == file_id);
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_FT_END id=%u ctrl=0x%02x got=%u exp=%u active=%d",
                          (unsigned)file_id, (unsigned)ft_ctrl,
                          (unsigned)p->ft_rx.received, (unsigned)p->ft_rx.expected_size,
                          p->ft_rx.active);
        if (was_active) {
            proto_ft_reset(p, 0);
            if (p->ops.on_file_empty)
                p->ops.on_file_empty(p->ctx, file_id);
        }
        return;
    }

    if ((ft_ctrl & 0x3fu) == 0u) {
        const uint8_t *chunk = pay + 2u;
        size_t clen = pay_len - 2u;
        if (!p->ft_rx.active || p->ft_rx.file_id != file_id || !p->ft_rx.buf) {
            if (p->ops.log_fn)
                p->ops.log_fn("IAP_FT_END id=%u ctrl=0x%02x got=%u exp=%u active=%d",
                              (unsigned)file_id, (unsigned)ft_ctrl,
                              (unsigned)p->ft_rx.received, (unsigned)p->ft_rx.expected_size,
                              p->ft_rx.active);
            (void)proto_tx_ft_ctrl(p, file_id, 0x02u);
            return;
        }
        if (clen > (size_t)(p->ft_rx.expected_size - p->ft_rx.received)) {
            if (p->ops.log_fn)
                p->ops.log_fn("IAP_FT_END id=%u ctrl=0x%02x got=%u exp=%u active=%d",
                              (unsigned)file_id, (unsigned)ft_ctrl,
                              (unsigned)(p->ft_rx.received + clen),
                              (unsigned)p->ft_rx.expected_size, p->ft_rx.active);
            proto_ft_reset(p, 0);
            (void)proto_tx_ft_ctrl(p, file_id, 0x02u);
            return;
        }
        if (clen > 0u) {
            memcpy(p->ft_rx.buf + p->ft_rx.received, chunk, clen);
            p->ft_rx.received += (uint32_t)clen;
        }
        if ((ft_ctrl & 0x40u) != 0u) {
            if (p->ft_rx.received == p->ft_rx.expected_size && p->ft_rx.received > 0u) {
                (void)proto_tx_ft_ctrl(p, file_id, 0x05u); /* Success */
                ++p->ft_rx_files;
                if (p->ops.on_file_ready)
                    p->ops.on_file_ready(p->ctx, file_id, p->ft_rx.buf, (size_t)p->ft_rx.received);
            } else {
                if (p->ops.log_fn)
                    p->ops.log_fn("IAP_FT_END id=%u ctrl=0x%02x got=%u exp=%u active=%d",
                                  (unsigned)file_id, (unsigned)ft_ctrl,
                                  (unsigned)p->ft_rx.received, (unsigned)p->ft_rx.expected_size,
                                  p->ft_rx.active);
                (void)proto_tx_ft_ctrl(p, file_id, 0x02u);
            }
            proto_ft_reset(p, 0);
        }
    }
}

static void proto_handle_packet(struct wcp_iap_proto *p, const uint8_t *pkt, size_t pkt_len)
{
    uint8_t ctrl = pkt[4];
    uint8_t seq = pkt[5];
    uint8_t sess = pkt[7];

    if ((ctrl & 0xc0u) == 0xc0u) {
        /* SYN+ACK */
        p->last_peer_seq = seq;
        proto_adopt_syn_params(p, pkt, pkt_len);
        p->link_up = 1;
        (void)proto_tx_ack(p, seq);
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_LINK_UP sess=%u ver=%u max_pkt=%u ft=%d ft_sess=%u",
                          (unsigned)p->ctrl_sess_id, (unsigned)p->ctrl_sess_ver,
                          (unsigned)p->peer_max_pkt, p->ft_sess_active,
                          (unsigned)p->ft_sess_id);
        return;
    }

    if ((ctrl & 0x80u) != 0u) {
        /* Peer initiated SYN */
        p->last_peer_seq = seq;
        proto_adopt_syn_params(p, pkt, pkt_len);
        p->link_up = 1;
        if (!p->syn_sent || p->local_seq == 0u) {
            p->local_seq = 1u;
            p->syn_sent = 1;
        }
        (void)proto_tx_syn(p, 0xc0u, seq);
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_LINK_SYN_RX sess=%u ver=%u lseq=%u ft=%d ft_sess=%u",
                          (unsigned)p->ctrl_sess_id, (unsigned)p->ctrl_sess_ver,
                          (unsigned)p->local_seq, p->ft_sess_active,
                          (unsigned)p->ft_sess_id);
        return;
    }

    if ((ctrl & 0x10u) != 0u) {
        p->link_up = 0;
        p->ident_ok = 0;
        p->auth_started = 0;
        p->auth_ok = 0;
        p->np_sub_sent = 0;
        p->np_rx_seen = 0;
        p->tel_sub_sent = 0;
        p->tel_rx_seen = 0;
        p->rgd_sub_sent = 0;
        p->rgd_rx_seen = 0;
        p->tel_lists_sub_sent = 0;
        p->tel_lists_rx_seen = 0;
        p->call_state_sub_sent = 0;
        p->call_state_rx_seen = 0;
        p->time_rx_seen = 0;
        p->ft_sess_active = 0;
        proto_ft_reset(p, 0);
        if (p->ops.log_fn)
            p->ops.log_fn("IAP_LINK_RST");
        if (p->ops.on_link_reset)
            p->ops.on_link_reset(p->ctx);
        return;
    }

    if (pkt_len > 9u && (ctrl & 0x40u) != 0u && p->link_up &&
        (sess == p->ctrl_sess_id || (p->ft_sess_active && sess == p->ft_sess_id))) {
        int is_new = (seq == (uint8_t)(p->last_peer_seq + 1u));
        if (is_new)
            p->last_peer_seq = seq;
        (void)proto_tx_ack(p, p->last_peer_seq);
        if (!is_new)
            return;

        const uint8_t *pay = pkt + 9u;
        size_t pay_len = pkt_len - 10u;
        if (sess == p->ctrl_sess_id) {
            size_t off = 0u;
            while (off + 6u <= pay_len) {
                if (pay[off] != 0x40u || pay[off + 1u] != 0x40u)
                    break;
                uint16_t mlen = iap_read_be16(pay + off + 2u);
                if (mlen < 6u || off + (size_t)mlen > pay_len)
                    break;
                proto_handle_ctrl_msg(p, pay + off, mlen);
                off += mlen;
            }
        } else {
            proto_handle_ft_msg(p, pay, pay_len);
        }
    }
}

void wcp_iap_proto_init(struct wcp_iap_proto *p, const struct wcp_iap_proto_ops *ops, void *ctx)
{
    if (!p)
        return;
    memset(p, 0, sizeof(*p));
    if (ops)
        p->ops = *ops;
    p->ctx = ctx;
    p->ctrl_sess_id = 1u;
    p->ctrl_sess_ver = 2u;
    p->ft_sess_id = 2u;
    p->ft_sess_ver = 1u;
    p->ft_sess_active = 0;
    p->peer_max_pkt = 1024u;
}

void wcp_iap_proto_destroy(struct wcp_iap_proto *p)
{
    if (!p)
        return;
    proto_ft_reset(p, 1);
    wcp_zero_mem(p, sizeof(*p));
}

int wcp_iap_proto_send_detect(struct wcp_iap_proto *p)
{
    if (!p)
        return WCP_kParamErr;
    p->detect_sent = 1;
    return proto_tx_raw(p, k_iap_detect, sizeof(k_iap_detect));
}

int wcp_iap_proto_send_start_np(struct wcp_iap_proto *p, const char *reason)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t sub[160];
    size_t slen = wcp_iap_build_start_nowplaying_5000(sub, sizeof(sub));
    if (slen == 0u)
        return WCP_kUnknownErr;
    int rc = proto_tx_ctrl(p, sub, slen);
    if (rc == 0)
        p->np_sub_sent = 1;
    if (p->ops.log_fn) {
        p->ops.log_fn("IAP_NP_SUB_TX len=%u reason=%s rc=%d",
                      (unsigned)slen, reason ? reason : "-", rc);
    }
    return rc;
}

int wcp_iap_proto_send_stop_np(struct wcp_iap_proto *p)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t msg[6];
    size_t len = wcp_iap_build_stop_nowplaying_5002(msg, sizeof(msg));
    return proto_tx_ctrl(p, msg, len);
}

int wcp_iap_proto_send_start_tel(struct wcp_iap_proto *p, const char *reason)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t sub[32];
    size_t slen = wcp_iap_build_start_comm_4157(sub, sizeof(sub));
    if (slen == 0u)
        return WCP_kUnknownErr;
    int rc = proto_tx_ctrl(p, sub, slen);
    if (rc == 0)
        p->tel_sub_sent = 1;
    if (p->ops.log_fn) {
        p->ops.log_fn("IAP_TEL_SUB_TX len=%u reason=%s rc=%d",
                      (unsigned)slen, reason ? reason : "-", rc);
    }
    return rc;
}

int wcp_iap_proto_send_stop_tel(struct wcp_iap_proto *p)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t msg[6];
    size_t len = wcp_iap_build_stop_comm_4159(msg, sizeof(msg));
    return proto_tx_ctrl(p, msg, len);
}

int wcp_iap_proto_send_start_tel_lists(struct wcp_iap_proto *p, const char *reason)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t sub[112];
    size_t slen = wcp_iap_build_start_tel_lists_4170(WCP_TEL_LIST_MAX, WCP_TEL_LIST_MAX,
                                                     sub, sizeof(sub));
    if (slen == 0u)
        return WCP_kUnknownErr;
    int rc = proto_tx_ctrl(p, sub, slen);
    if (rc == 0)
        p->tel_lists_sub_sent = 1;
    if (p->ops.log_fn) {
        p->ops.log_fn("IAP_TEL_LISTS_SUB_TX len=%u reason=%s rc=%d",
                      (unsigned)slen, reason ? reason : "-", rc);
    }
    return rc;
}

int wcp_iap_proto_send_start_call_state(struct wcp_iap_proto *p, const char *reason)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t sub[16];
    size_t slen = wcp_iap_build_start_call_state_4154(sub, sizeof(sub));
    if (slen == 0u)
        return WCP_kUnknownErr;
    int rc = proto_tx_ctrl(p, sub, slen);
    if (rc == 0)
        p->call_state_sub_sent = 1;
    if (p->ops.log_fn) {
        p->ops.log_fn("IAP_CALL_SUB_TX len=%u reason=%s rc=%d",
                      (unsigned)slen, reason ? reason : "-", rc);
    }
    return rc;
}

int wcp_iap_proto_send_stop_call_state(struct wcp_iap_proto *p)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t msg[6];
    size_t len = wcp_iap_build_stop_call_state_4156(msg, sizeof(msg));
    return proto_tx_ctrl(p, msg, len);
}

int wcp_iap_proto_send_tel_cmd(struct wcp_iap_proto *p, uint8_t cmd, uint8_t arg)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t msg[16];
    uint16_t msg_id = 0u;
    size_t len = wcp_iap_build_tel_cmd(cmd, arg, msg, sizeof(msg), &msg_id);
    if (len == 0u)
        return WCP_kParamErr;
    int rc = proto_tx_ctrl(p, msg, len);
    if (p->ops.log_fn) {
        p->ops.log_fn("IAP_TEL_CMD_TX cmd=%u arg=%u msg=0x%04x rc=%d",
                      (unsigned)cmd, (unsigned)arg, (unsigned)msg_id, rc);
    }
    return rc;
}

int wcp_iap_proto_send_start_rgd(struct wcp_iap_proto *p, const char *reason)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t sub[32];
    size_t slen = wcp_iap_build_start_rgd_5200(WCP_IAP_RGI_COMP_ID, sub, sizeof(sub));
    if (slen == 0u)
        return WCP_kUnknownErr;
    int rc = proto_tx_ctrl(p, sub, slen);
    if (rc == 0)
        p->rgd_sub_sent = 1;
    if (p->ops.log_fn) {
        p->ops.log_fn("IAP_RGD_SUB_TX len=%u comp=0x%04x reason=%s rc=%d",
                      (unsigned)slen, (unsigned)WCP_IAP_RGI_COMP_ID,
                      reason ? reason : "-", rc);
    }
    return rc;
}

int wcp_iap_proto_send_stop_rgd(struct wcp_iap_proto *p)
{
    if (!p || !p->link_up)
        return WCP_kStateErr;
    uint8_t msg[16];
    size_t len = wcp_iap_build_stop_rgd_5203(WCP_IAP_RGI_COMP_ID, msg, sizeof(msg));
    return proto_tx_ctrl(p, msg, len);
}

int wcp_iap_proto_feed(struct wcp_iap_proto *p, const uint8_t *data, size_t len)
{
    if (!p || (!data && len > 0u))
        return WCP_kParamErr;
    size_t pos = 0u;
    while (pos < len) {
        size_t space = sizeof(p->rx_buf) - p->rx_len;
        if (space == 0u) {
            p->rx_len = 0u;
            space = sizeof(p->rx_buf);
        }
        size_t take = len - pos;
        if (take > space)
            take = space;
        memcpy(p->rx_buf + p->rx_len, data + pos, take);
        p->rx_len += take;
        pos += take;

        size_t cur = 0u;
        while (cur < p->rx_len) {
            size_t avail = p->rx_len - cur;
            if (p->rx_buf[cur] != 0xffu) {
                ++cur;
                continue;
            }
            if (avail < 2u)
                break;
            if (p->rx_buf[cur + 1u] == 0x55u) {
                if (avail < sizeof(k_iap_detect))
                    break;
                if (memcmp(p->rx_buf + cur, k_iap_detect, sizeof(k_iap_detect)) == 0) {
                    if (!p->detect_sent)
                        (void)wcp_iap_proto_send_detect(p);
                    if (!p->syn_sent) {
                        p->local_seq = 1u;
                        p->syn_sent = 1;
                        (void)proto_tx_syn(p, 0x80u, 0x00u);
                        if (p->ops.log_fn)
                            p->ops.log_fn("IAP_SYN_TX");
                    }
                    cur += sizeof(k_iap_detect);
                    continue;
                }
                ++cur;
                continue;
            }
            if (p->rx_buf[cur + 1u] != 0x5au) {
                ++cur;
                continue;
            }
            if (avail < 9u)
                break;
            uint16_t pkt_len = iap_read_be16(p->rx_buf + cur + 2u);
            if (pkt_len < 9u || pkt_len > sizeof(p->rx_buf)) {
                ++cur;
                continue;
            }
            if (wcp_iap_checksum(p->rx_buf + cur, 9u) != 0u) {
                ++cur;
                continue;
            }
            if (avail < (size_t)pkt_len)
                break;
            if (pkt_len > 9u &&
                wcp_iap_checksum(p->rx_buf + cur + 9u, (size_t)pkt_len - 9u) != 0u) {
                cur += 2u;
                continue;
            }
            proto_handle_packet(p, p->rx_buf + cur, pkt_len);
            cur += pkt_len;
        }
        if (cur > 0u) {
            size_t rem = p->rx_len - cur;
            if (rem > 0u)
                memmove(p->rx_buf, p->rx_buf + cur, rem);
            p->rx_len = rem;
        }
    }
    return 0;
}

/* ---------------- AirPlayDataStream (32B DataHeader + bplist00) ---------------- */

struct bplist_ctx {
    const uint8_t *bp;
    size_t bp_len;
    size_t off_tbl;
    size_t num_objs;
    size_t top_obj;
    uint8_t off_sz;
    uint8_t ref_sz;
};

static int bp_read_be_u(const uint8_t *p, uint8_t width, uint64_t *out)
{
    if (width == 1u) {
        *out = (uint64_t)p[0];
        return 0;
    }
    if (width == 2u) {
        *out = (uint64_t)iap_read_be16(p);
        return 0;
    }
    if (width == 4u) {
        *out = (uint64_t)iap_read_be32(p);
        return 0;
    }
    if (width == 8u) {
        *out = iap_read_be64(p);
        return 0;
    }
    return WCP_kMalformedErr;
}

static int bp_obj_off(const struct bplist_ctx *c, size_t idx, size_t *off_out)
{
    if (idx >= c->num_objs)
        return WCP_kMalformedErr;
    size_t pos = c->off_tbl + idx * (size_t)c->off_sz;
    if (pos + (size_t)c->off_sz > c->bp_len - 32u)
        return WCP_kMalformedErr;
    uint64_t val = 0ULL;
    if (bp_read_be_u(c->bp + pos, c->off_sz, &val) != 0)
        return WCP_kMalformedErr;
    if (val < 8ULL || val >= (uint64_t)c->off_tbl)
        return WCP_kMalformedErr;
    *off_out = (size_t)val;
    return 0;
}

static int bp_read_count(const struct bplist_ctx *c, size_t off, uint8_t low4,
                         size_t *cnt_out, size_t *hdr_bytes_out)
{
    if (low4 < 0x0fu) {
        *cnt_out = (size_t)low4;
        *hdr_bytes_out = 1u;
        return 0;
    }
    if (off + 2u > c->off_tbl)
        return WCP_kMalformedErr;
    uint8_t im = c->bp[off + 1u];
    if ((im & 0xf0u) != 0x10u || (im & 0x0fu) > 3u)
        return WCP_kMalformedErr;
    uint8_t w = (uint8_t)(1u << (im & 0x0fu));
    if (off + 2u + (size_t)w > c->off_tbl)
        return WCP_kMalformedErr;
    uint64_t lv = 0ULL;
    if (bp_read_be_u(c->bp + off + 2u, w, &lv) != 0)
        return WCP_kMalformedErr;
    if (lv > 0x00100000ULL)
        return WCP_kSizeErr;
    *cnt_out = (size_t)lv;
    *hdr_bytes_out = 2u + (size_t)w;
    return 0;
}

static int bp_str_eq(const struct bplist_ctx *c, size_t str_idx, const char *lit)
{
    size_t off = 0u;
    if (bp_obj_off(c, str_idx, &off) != 0)
        return 0;
    uint8_t m = c->bp[off];
    uint8_t kind = m & 0xf0u;
    size_t len = 0u, hlen = 0u;
    if (bp_read_count(c, off, m & 0x0fu, &len, &hlen) != 0)
        return 0;
    size_t llit = strlen(lit);
    if (kind == 0x50u) {
        if (len != llit || off + hlen + len > c->off_tbl)
            return 0;
        return memcmp(c->bp + off + hlen, lit, len) == 0;
    }
    if (kind == 0x60u) {
        if (len != llit || off + hlen + len * 2u > c->off_tbl)
            return 0;
        const uint8_t *p = c->bp + off + hlen;
        for (size_t i = 0u; i < len; ++i) {
            if (p[i * 2u] != 0u || p[i * 2u + 1u] != (uint8_t)lit[i])
                return 0;
        }
        return 1;
    }
    return 0;
}

static int bp_dict_find(const struct bplist_ctx *c, size_t dict_idx,
                        const char *key, size_t *val_idx_out)
{
    size_t off = 0u;
    if (bp_obj_off(c, dict_idx, &off) != 0)
        return WCP_kMalformedErr;
    uint8_t m = c->bp[off];
    if ((m & 0xf0u) != 0xd0u)
        return WCP_kParamErr;
    size_t cnt = 0u, hlen = 0u;
    if (bp_read_count(c, off, m & 0x0fu, &cnt, &hlen) != 0)
        return WCP_kMalformedErr;
    if (cnt > 1024u)
        return WCP_kSizeErr;
    size_t refs_bytes = cnt * (size_t)c->ref_sz;
    if (off + hlen + 2u * refs_bytes > c->off_tbl)
        return WCP_kMalformedErr;

    const uint8_t *keys_p = c->bp + off + hlen;
    const uint8_t *vals_p = keys_p + refs_bytes;
    for (size_t i = 0u; i < cnt; ++i) {
        uint64_t kref = 0ULL, vref = 0ULL;
        if (bp_read_be_u(keys_p + i * (size_t)c->ref_sz, c->ref_sz, &kref) != 0 ||
            bp_read_be_u(vals_p + i * (size_t)c->ref_sz, c->ref_sz, &vref) != 0)
            return WCP_kMalformedErr;
        if (kref >= (uint64_t)c->num_objs || vref >= (uint64_t)c->num_objs)
            return WCP_kMalformedErr;
        if (bp_str_eq(c, (size_t)kref, key)) {
            *val_idx_out = (size_t)vref;
            return 0;
        }
    }
    return WCP_kNotFoundErr;
}

int wcp_iap_bplist_extract_data(const uint8_t *bp, size_t bp_len,
                                const uint8_t **data_out, size_t *data_len_out)
{
    if (!bp || !data_out || !data_len_out)
        return WCP_kParamErr;
    if (bp_len < 40u || bp_len > 0x00100000u || memcmp(bp, "bplist00", 8u) != 0)
        return WCP_kMalformedErr;

    const uint8_t *tr = bp + (bp_len - 32u);
    uint8_t off_sz = tr[6];
    uint8_t ref_sz = tr[7];
    if ((off_sz != 1u && off_sz != 2u && off_sz != 4u && off_sz != 8u) ||
        (ref_sz != 1u && ref_sz != 2u && ref_sz != 4u && ref_sz != 8u))
        return WCP_kMalformedErr;

    uint64_t num_objs64 = iap_read_be64(tr + 8u);
    uint64_t top_obj64 = iap_read_be64(tr + 16u);
    uint64_t off_tbl64 = iap_read_be64(tr + 24u);
    if (num_objs64 == 0ULL || num_objs64 > 4096ULL || top_obj64 >= num_objs64)
        return WCP_kMalformedErr;
    if (off_tbl64 < 8ULL || off_tbl64 >= (uint64_t)(bp_len - 32u))
        return WCP_kMalformedErr;

    struct bplist_ctx ctx;
    ctx.bp = bp;
    ctx.bp_len = bp_len;
    ctx.off_tbl = (size_t)off_tbl64;
    ctx.num_objs = (size_t)num_objs64;
    ctx.top_obj = (size_t)top_obj64;
    ctx.off_sz = off_sz;
    ctx.ref_sz = ref_sz;
    if (ctx.num_objs * (size_t)ctx.off_sz > (bp_len - 32u) - ctx.off_tbl)
        return WCP_kMalformedErr;

    size_t data_idx = 0u;
    size_t params_idx = 0u;
    int prc = bp_dict_find(&ctx, ctx.top_obj, "params", &params_idx);
    if (prc == 0) {
        size_t p_off = 0u;
        if (bp_obj_off(&ctx, params_idx, &p_off) == 0 && (bp[p_off] & 0xf0u) == 0xd0u)
            prc = bp_dict_find(&ctx, params_idx, "data", &data_idx);
        else
            prc = WCP_kNotFoundErr;
    }
    if (prc != 0) {
        prc = bp_dict_find(&ctx, ctx.top_obj, "data", &data_idx);
        if (prc != 0)
            return prc;
    }

    size_t d_off = 0u;
    if (bp_obj_off(&ctx, data_idx, &d_off) != 0)
        return WCP_kMalformedErr;
    if ((bp[d_off] & 0xf0u) != 0x40u)
        return WCP_kParamErr;
    size_t dlen = 0u, hlen = 0u;
    if (bp_read_count(&ctx, d_off, bp[d_off] & 0x0fu, &dlen, &hlen) != 0)
        return WCP_kMalformedErr;
    if (d_off + hlen + dlen > ctx.off_tbl)
        return WCP_kMalformedErr;

    *data_out = bp + d_off + hlen;
    *data_len_out = dlen;
    return 0;
}

static int iap_bplist_emit(const uint8_t *prefix, size_t prefix_len,
                           const uint32_t *offs, unsigned num_objs,
                           const uint8_t *data, size_t data_len,
                           uint8_t *out, size_t out_cap, size_t *out_len)
{
    size_t data_hdr = 1u;
    if (data_len >= 15u && data_len <= 0xffu)
        data_hdr = 3u;
    else if (data_len > 0xffu && data_len <= 0xffffu)
        data_hdr = 4u;
    else if (data_len > 0xffffu)
        data_hdr = 6u;

    size_t off_tbl = prefix_len + data_hdr + data_len;
    uint8_t off_sz = (off_tbl <= 0xffffu) ? 2u : 4u;
    size_t total = off_tbl + (size_t)num_objs * (size_t)off_sz + 32u;
    if (out_cap < total)
        return WCP_kNoMemoryErr;

    memcpy(out, prefix, prefix_len);
    size_t pos = prefix_len;
    if (data_len < 15u) {
        out[pos++] = (uint8_t)(0x40u | data_len);
    } else if (data_len <= 0xffu) {
        out[pos++] = 0x4fu;
        out[pos++] = 0x10u;
        out[pos++] = (uint8_t)data_len;
    } else if (data_len <= 0xffffu) {
        out[pos++] = 0x4fu;
        out[pos++] = 0x11u;
        iap_write_be16(out + pos, (uint16_t)data_len);
        pos += 2u;
    } else {
        out[pos++] = 0x4fu;
        out[pos++] = 0x12u;
        iap_write_be32(out + pos, (uint32_t)data_len);
        pos += 4u;
    }
    if (data_len > 0u) {
        memcpy(out + pos, data, data_len);
        pos += data_len;
    }

    for (unsigned i = 0u; i < num_objs; ++i) {
        if (off_sz == 2u) {
            iap_write_be16(out + pos, (uint16_t)offs[i]);
            pos += 2u;
        } else {
            iap_write_be32(out + pos, offs[i]);
            pos += 4u;
        }
    }

    memset(out + pos, 0, 32u);
    out[pos + 6u] = off_sz;
    out[pos + 7u] = 1u;
    iap_write_be64(out + pos + 8u, (uint64_t)num_objs);
    iap_write_be64(out + pos + 16u, 0ULL);
    iap_write_be64(out + pos + 24u, (uint64_t)off_tbl);
    *out_len = total;
    return 0;
}

int wcp_iap_bplist_wrap_fmt(int fmt, const uint8_t *data, size_t data_len,
                            uint8_t *out, size_t out_cap, size_t *out_len)
{
    if ((!data && data_len > 0u) || !out || !out_len)
        return WCP_kParamErr;
    if (data_len > 0x00100000u)
        return WCP_kSizeErr;

    if (fmt == WCP_IAP_DS_FMT_PARAMS_DATA) {
        static const uint8_t k_p0[26] = {
            'b', 'p', 'l', 'i', 's', 't', '0', '0',
            0xd1u, 0x01u, 0x02u,
            0x56u, 'p', 'a', 'r', 'a', 'm', 's',
            0xd1u, 0x03u, 0x04u,
            0x54u, 'd', 'a', 't', 'a'
        };
        static const uint32_t k_o0[5] = { 8u, 11u, 18u, 21u, 26u };
        return iap_bplist_emit(k_p0, sizeof(k_p0), k_o0, 5u, data, data_len, out, out_cap, out_len);
    }
    if (fmt == WCP_IAP_DS_FMT_FLAT_DATA) {
        static const uint8_t k_p1[16] = {
            'b', 'p', 'l', 'i', 's', 't', '0', '0',
            0xd1u, 0x01u, 0x02u,
            0x54u, 'd', 'a', 't', 'a'
        };
        static const uint32_t k_o1[3] = { 8u, 11u, 16u };
        return iap_bplist_emit(k_p1, sizeof(k_p1), k_o1, 3u, data, data_len, out, out_cap, out_len);
    }
    if (fmt == WCP_IAP_DS_FMT_IAP_SEND) {
        static const uint8_t k_p2[48] = {
            'b', 'p', 'l', 'i', 's', 't', '0', '0',
            0xd2u, 0x01u, 0x03u, 0x02u, 0x04u,
            0x54u, 't', 'y', 'p', 'e',
            0x5eu, 'i', 'A', 'P', 'S', 'e', 'n', 'd', 'M', 'e', 's', 's', 'a', 'g', 'e',
            0x56u, 'p', 'a', 'r', 'a', 'm', 's',
            0xd1u, 0x05u, 0x06u,
            0x54u, 'd', 'a', 't', 'a'
        };
        static const uint32_t k_o2[7] = { 8u, 13u, 18u, 33u, 40u, 43u, 48u };
        return iap_bplist_emit(k_p2, sizeof(k_p2), k_o2, 7u, data, data_len, out, out_cap, out_len);
    }
    return WCP_kParamErr;
}

int wcp_iap_bplist_wrap_data(const uint8_t *data, size_t data_len,
                             uint8_t *out, size_t out_cap, size_t *out_len)
{
    return wcp_iap_bplist_wrap_fmt(WCP_IAP_DS_FMT_PARAMS_DATA, data, data_len, out, out_cap, out_len);
}

static int ds_is_type(const uint8_t *t)
{
    static const uint8_t k_zeros[8] = { 0 };
    if (memcmp(t + 4u, k_zeros, sizeof(k_zeros)) != 0)
        return 0;
    return (memcmp(t, "sync", 4u) == 0 ||
            memcmp(t, "send", 4u) == 0 ||
            memcmp(t, "rply", 4u) == 0);
}

int wcp_iap_ds_detect_header(const uint8_t *buf, size_t len, int *size_incl_hdr_out)
{
    if (!buf || len < WCP_IAP_DS_HDR_LEN)
        return 0;
    if (!ds_is_type(buf + 4u))
        return 0;
    uint32_t sz = iap_read_be32(buf);
    if (sz > WCP_IAP130_RX_RECORD_MAX)
        return 0;

    int incl = 0;
    if (sz < WCP_IAP_DS_HDR_LEN) {
        incl = 0;
    } else if (len == (size_t)sz) {
        incl = 1;
    } else if (len == WCP_IAP_DS_HDR_LEN + (size_t)sz) {
        incl = 0;
    } else if (len >= 40u && memcmp(buf + WCP_IAP_DS_HDR_LEN, "bplist00", 8u) == 0) {
        incl = 0;
    } else if (len >= 64u && sz == WCP_IAP_DS_HDR_LEN && ds_is_type(buf + 36u)) {
        incl = 1;
    } else {
        return 0;
    }

    if (size_incl_hdr_out)
        *size_incl_hdr_out = incl;
    return 1;
}

void wcp_iap_ds_init(struct wcp_iap_ds *ds)
{
    if (!ds)
        return;
    memset(ds, 0, sizeof(*ds));
    memcpy(ds->tx_cmd, "comm", 4u);
}

static void iap_fmt_hex(const uint8_t *src, size_t len, size_t max_bytes, char *dst)
{
    size_t n = (len < max_bytes) ? len : max_bytes;
    for (size_t i = 0u; i < n; ++i)
        (void)snprintf(dst + i * 2u, 3u, "%02x", (unsigned)src[i]);
    dst[n * 2u] = '\0';
}

int wcp_iap_ds_wrap_send(struct wcp_iap_ds *ds, const uint8_t *data, size_t data_len,
                         uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!ds || (!data && data_len > 0u) || !out || !out_len)
        return WCP_kParamErr;
    size_t pay_len = 0u;
    if (ds->raw_payload) {
        if (data_len > WCP_IAP130_RX_RECORD_MAX)
            return WCP_kSizeErr;
        if (out_cap < WCP_IAP_DS_HDR_LEN + data_len)
            return WCP_kNoMemoryErr;
        if (data_len > 0u)
            memcpy(out + WCP_IAP_DS_HDR_LEN, data, data_len);
        pay_len = data_len;
    } else {
        if (out_cap < WCP_IAP_DS_HDR_LEN + 40u)
            return WCP_kParamErr;
        int rc = wcp_iap_bplist_wrap_fmt(ds->tx_fmt, data, data_len, out + WCP_IAP_DS_HDR_LEN,
                                         out_cap - WCP_IAP_DS_HDR_LEN, &pay_len);
        if (rc != 0)
            return rc;
    }

    uint32_t hdr_sz = (uint32_t)(ds->size_incl_hdr ? (WCP_IAP_DS_HDR_LEN + pay_len) : pay_len);
    memset(out, 0, WCP_IAP_DS_HDR_LEN);
    iap_write_be32(out, hdr_sz);
    memcpy(out + 4u, "sync", 4u);
    memcpy(out + 16u, ds->tx_cmd, 4u);
    iap_write_be64(out + 20u, ds->tx_seqno);
    ++ds->tx_seqno;
    *out_len = WCP_IAP_DS_HDR_LEN + pay_len;
    return 0;
}

int wcp_iap_ds_build_rply(const struct wcp_iap_ds *ds, const uint8_t cmd[4], uint64_t seqno,
                          uint8_t out[WCP_IAP_DS_HDR_LEN])
{
    (void)cmd;
    if (!ds || !out)
        return WCP_kParamErr;
    memset(out, 0, WCP_IAP_DS_HDR_LEN);
    iap_write_be32(out, ds->size_incl_hdr ? WCP_IAP_DS_HDR_LEN : 0u);
    memcpy(out + 4u, "rply", 4u);
    iap_write_be64(out + 20u, seqno);
    return 0;
}

int wcp_iap_ds_feed(struct wcp_iap_ds *ds, const uint8_t *chunk, size_t chunk_len,
                    int (*tx_raw_fn)(void *ctx, const uint8_t *data, size_t len),
                    int (*on_data_fn)(void *ctx, const uint8_t *data, size_t len),
                    void *ctx, wcp_iap_log_fn log_fn)
{
    if (!ds || (!chunk && chunk_len > 0u))
        return WCP_kParamErr;

    size_t pos = 0u;
    while (pos < chunk_len) {
        size_t space = sizeof(ds->rx_buf) - ds->rx_len;
        if (space == 0u) {
            ds->rx_len = 0u;
            space = sizeof(ds->rx_buf);
        }
        size_t take = chunk_len - pos;
        if (take > space)
            take = space;
        memcpy(ds->rx_buf + ds->rx_len, chunk + pos, take);
        ds->rx_len += take;
        pos += take;

        size_t cur = 0u;
        while (ds->rx_len - cur >= WCP_IAP_DS_HDR_LEN) {
            const uint8_t *hdr = ds->rx_buf + cur;
            if (!ds_is_type(hdr + 4u)) {
                ++cur;
                continue;
            }
            uint32_t sz = iap_read_be32(hdr);
            size_t frame_len = 0u;
            if (ds->size_incl_hdr) {
                if (sz < WCP_IAP_DS_HDR_LEN || sz > WCP_IAP_DS_RX_MAX) {
                    ++cur;
                    continue;
                }
                frame_len = (size_t)sz;
            } else {
                if (sz > WCP_IAP_DS_RX_MAX - WCP_IAP_DS_HDR_LEN) {
                    ++cur;
                    continue;
                }
                frame_len = WCP_IAP_DS_HDR_LEN + (size_t)sz;
            }
            if (ds->rx_len - cur < frame_len)
                break;

            uint64_t seqno = iap_read_be64(hdr + 20u);
            const uint8_t *pay = hdr + WCP_IAP_DS_HDR_LEN;
            size_t pay_len = frame_len - WCP_IAP_DS_HDR_LEN;

            if (memcmp(hdr + 4u, "sync", 4u) == 0 || memcmp(hdr + 4u, "send", 4u) == 0) {
                int is_sync = (memcmp(hdr + 4u, "sync", 4u) == 0);
                int printable = 1;
                char cmd_s[5];
                for (unsigned ci = 0u; ci < 4u; ++ci) {
                    uint8_t ch = hdr[16u + ci];
                    if (ch < 0x20u || ch > 0x7eu) {
                        printable = 0;
                        cmd_s[ci] = '.';
                    } else {
                        cmd_s[ci] = (char)ch;
                    }
                }
                cmd_s[4] = '\0';
                if (printable)
                    memcpy(ds->tx_cmd, hdr + 16u, 4u);
                if (is_sync) {
                    uint8_t rply[WCP_IAP_DS_HDR_LEN];
                    (void)wcp_iap_ds_build_rply(ds, hdr + 16u, seqno, rply);
                    if (tx_raw_fn)
                        (void)tx_raw_fn(ctx, rply, sizeof(rply));
                    if (log_fn) {
                        char hex[33];
                        if (pay_len > 0u)
                            iap_fmt_hex(pay, pay_len, 16u, hex);
                        else
                            snprintf(hex, sizeof(hex), "-");
                        log_fn("IAP_DS_SYNC_RPLY pay=%u cmd=%s seq=%llu head=%s",
                               (unsigned)pay_len, cmd_s, (unsigned long long)seqno, hex);
                    }
                }
                if (pay_len > 0u && on_data_fn) {
                    if (pay_len >= 40u && memcmp(pay, "bplist00", 8u) == 0) {
                        const uint8_t *inner = NULL;
                        size_t inner_len = 0u;
                        if (wcp_iap_bplist_extract_data(pay, pay_len, &inner, &inner_len) == 0) {
                            if (inner_len > 0u)
                                (void)on_data_fn(ctx, inner, inner_len);
                        } else if (!is_sync && log_fn) {
                            log_fn("IAP_DS_BPLIST_ERR len=%u", (unsigned)pay_len);
                        }
                    } else {
                        if (!ds->logged_raw_rx && log_fn) {
                            char hex[33];
                            ds->logged_raw_rx = 1;
                            iap_fmt_hex(pay, pay_len, 16u, hex);
                            log_fn("IAP_DS_RAW_RX pay=%u head=%s", (unsigned)pay_len, hex);
                        }
                        (void)on_data_fn(ctx, pay, pay_len);
                    }
                }
            } else if (memcmp(hdr + 4u, "rply", 4u) == 0) {
                if (log_fn) {
                    char hdr16[33];
                    iap_fmt_hex(hdr + 16u, 16u, 16u, hdr16);
                    if (pay_len > 0u) {
                        char hex[33];
                        iap_fmt_hex(pay, pay_len, 16u, hex);
                        log_fn("IAP_DS_RPLY seq=%llu pay=%u hdr16=%s head=%s",
                               (unsigned long long)seqno, (unsigned)pay_len, hdr16, hex);
                    } else {
                        log_fn("IAP_DS_RPLY seq=%llu pay=0 hdr16=%s",
                               (unsigned long long)seqno, hdr16);
                    }
                }
                if (pay_len >= 40u && memcmp(pay, "bplist00", 8u) == 0 && on_data_fn) {
                    const uint8_t *inner = NULL;
                    size_t inner_len = 0u;
                    if (wcp_iap_bplist_extract_data(pay, pay_len, &inner, &inner_len) == 0 && inner_len > 0u)
                        (void)on_data_fn(ctx, inner, inner_len);
                } else if (pay_len >= 6u && pay[0] == 0xffu &&
                           (pay[1] == 0x55u || pay[1] == 0x5au) && on_data_fn) {
                    (void)on_data_fn(ctx, pay, pay_len);
                }
            }
            cur += frame_len;
        }
        if (cur > 0u) {
            size_t rem = ds->rx_len - cur;
            if (rem > 0u)
                memmove(ds->rx_buf, ds->rx_buf + cur, rem);
            ds->rx_len = rem;
        }
    }
    return 0;
}

/* ---------------- Lock-protected Ring Queue for Inbound /command iAP2 ---------------- */

static void rxq_write_wrap(struct wcp_iap_rxq *q, uint32_t pos, const uint8_t *src, size_t len)
{
    size_t first = WCP_IAP_CMD_RXQ_BYTES - (size_t)pos;
    if (first > len)
        first = len;
    if (first > 0u)
        memcpy(q->buf + pos, src, first);
    if (len > first)
        memcpy(q->buf, src + first, len - first);
}

static void rxq_read_wrap(const struct wcp_iap_rxq *q, uint32_t pos, uint8_t *dst, size_t len)
{
    size_t first = WCP_IAP_CMD_RXQ_BYTES - (size_t)pos;
    if (first > len)
        first = len;
    if (first > 0u)
        memcpy(dst, q->buf + pos, first);
    if (len > first)
        memcpy(dst + first, q->buf, len - first);
}

void wcp_iap_rxq_init(struct wcp_iap_rxq *q)
{
    if (!q)
        return;
    memset(q, 0, sizeof(*q));
}

int wcp_iap_rxq_push(struct wcp_iap_rxq *q, const uint8_t *data, size_t len)
{
    if (!q || !data || len == 0u || len > WCP_IAP_CMD_RXQ_MAX_MSG)
        return WCP_kParamErr;
    uint32_t need = (uint32_t)(2u + len);
    if (need > WCP_IAP_CMD_RXQ_BYTES - q->used) {
        ++q->drops;
        return WCP_kNoMemoryErr;
    }
    uint8_t lhdr[2];
    iap_write_le16(lhdr, (uint16_t)len);
    rxq_write_wrap(q, q->tail, lhdr, 2u);
    rxq_write_wrap(q, (q->tail + 2u) % WCP_IAP_CMD_RXQ_BYTES, data, len);
    q->tail = (q->tail + need) % WCP_IAP_CMD_RXQ_BYTES;
    q->used += need;
    return 0;
}

int wcp_iap_rxq_pop(struct wcp_iap_rxq *q, uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!q || !out || !out_len)
        return WCP_kParamErr;
    *out_len = 0u;
    if (q->used < 2u)
        return WCP_kNotFoundErr;
    uint8_t lhdr[2];
    rxq_read_wrap(q, q->head, lhdr, 2u);
    uint16_t mlen = iap_read_le16(lhdr);
    if (mlen == 0u || (uint32_t)(2u + mlen) > q->used) {
        wcp_iap_rxq_init(q);
        return WCP_kMalformedErr;
    }
    if ((size_t)mlen > out_cap)
        return WCP_kSizeErr;
    rxq_read_wrap(q, (q->head + 2u) % WCP_IAP_CMD_RXQ_BYTES, out, (size_t)mlen);
    q->head = (q->head + 2u + (uint32_t)mlen) % WCP_IAP_CMD_RXQ_BYTES;
    q->used -= (uint32_t)(2u + mlen);
    *out_len = (size_t)mlen;
    return 0;
}

/* ---------------- QNX 6.5 TCP Server & /ramdisk/pps/iap2/nowplaying Bridge ---------------- */

#ifndef WCP_HOST_TEST

#define WCP_IAP_PPS_DIR      "/ramdisk/pps/iap2"
#define WCP_IAP_PPS_OPEN     "/ramdisk/pps/iap2/nowplaying?nopersist,critical"
#define WCP_IAP_TEL_PPS_OPEN "/ramdisk/pps/iap2/telephony?nopersist,critical"

static qnx_pthread_mutex_t g_ident_cfg_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static int g_ident_cfg_loaded = 0;
static int g_ident_has_iap2 = 0;
static int g_ident_has_dio = 0;
static struct wcp_iap_ident_cfg g_ident_cfg_cache;

struct iap_pps_state {
    int pps_fd;
    int pps_activated;
    int pps_full_written;
    uint32_t np_upds;
    uint32_t elap_only_upds;
    struct wcp_np_clock clk;
    struct wcp_iap_nowplaying cur_np;
    char pps_buf[WCP_IAP_PPS_BUF_MAX];
};

struct iap_channel_state {
    qnx_pthread_mutex_t lock;
    struct wcp_iap_channel_ops ops;
    int running;
    volatile int stop_req;
    qnx_pthread_t thread;
    uint16_t family;
    uint16_t port;
    int listen_fd;
    int peer_fd;
    int plain_mode;
    int send_as_is;
    struct wcp_iap_proto *proto;
    struct wcp_iap_ds *ds;
    uint8_t read_key[WCP_KEY_LEN];
    uint8_t write_key[WCP_KEY_LEN];
    struct wcp_iap_key_pair key_cands[WCP_IAP_MAX_KEY_CANDS];
    unsigned num_key_cands;
    uint64_t rx_nonce;
    uint64_t tx_nonce;
    uint32_t rx_recs;
    uint32_t tx_recs;
    struct iap_pps_state pps;
};

static struct iap_channel_state g_iap = {
    QNX_PTHREAD_MUTEX_INITIALIZER,
    { NULL, NULL, NULL, NULL, NULL, NULL, NULL },
    0, 0, 0u, QNX_AF_INET, 0u, -1, -1, 0, 1,
    NULL, NULL,
    { 0 }, { 0 }, { { { 0 }, { 0 } } }, 0u, 0ULL, 0ULL, 0u, 0u,
    { -1, 0, 0, 0u, 0u, { 0, 0u, 0u, 0u, 0ULL, 0u, 0, 0u, 0 }, { 0 }, { 0 } }
};

static int iap_read_file_text(const char *path, char *buf, size_t cap, size_t *out_len)
{
    qnx_FILE *fp = fopen(path, "rb");
    if (!fp)
        return 0;
    size_t n = fread(buf, 1u, cap - 1u, fp);
    (void)fclose(fp);
    buf[n] = '\0';
    if (out_len)
        *out_len = n;
    return n > 0u;
}

static void iap_load_runtime_ident_cfg(struct wcp_iap_ident_cfg *out)
{
    int loaded_now = 0, has_iap2 = 0, has_dio = 0;
    pthread_mutex_lock(&g_ident_cfg_lock);
    if (!g_ident_cfg_loaded) {
        wcp_iap_ident_cfg_defaults(&g_ident_cfg_cache);
        char *tmp = (char *)malloc(16384u);
        if (tmp) {
            size_t flen = 0u;
            if (iap_read_file_text("/etc/mm/iap2.cfg", tmp, 16384u, &flen)) {
                wcp_iap_parse_iap2_cfg_text(tmp, flen, &g_ident_cfg_cache);
                has_iap2 = 1;
            }
            if (iap_read_file_text("/etc/eso/production/dio_manager.json", tmp, 16384u, &flen)) {
                wcp_iap_parse_dio_json_text(tmp, flen, &g_ident_cfg_cache);
                has_dio = 1;
            }
            wcp_zero_mem(tmp, 16384u);
            free(tmp);
        }
        g_ident_has_iap2 = has_iap2;
        g_ident_has_dio = has_dio;
        g_ident_cfg_loaded = 1;
        loaded_now = 1;
    }
    *out = g_ident_cfg_cache;
    pthread_mutex_unlock(&g_ident_cfg_lock);
    if (loaded_now && g_iap.ops.log_fn)
        g_iap.ops.log_fn("IAP_IDENT_CFG_LOADED iap2=%d dio=%d", has_iap2, has_dio);
}

static void iap_close_fd(int *fd_p)
{
    int fd = *fd_p;
    if (fd < 0)
        return;
    *fd_p = -1;
    if (g_iap.ops.close_fn)
        (void)g_iap.ops.close_fn(fd);
    else
        (void)close(fd);
}

static int iap_open_listener(uint16_t family, uint16_t *port_out)
{
    static const uint16_t k_ports[2] = {
        WCP_IAP130_PORT_PRIMARY, WCP_IAP130_PORT_ALT1
    };
    (void)family;

    for (unsigned pi = 0u; pi < 2u; ++pi) {
        int fd = socket(QNX_AF_INET, QNX_SOCK_STREAM, 0);
        if (fd < 0)
            continue;
        int yes = 1;
        (void)setsockopt(fd, QNX_SOL_SOCKET, QNX_SO_REUSEADDR, &yes, sizeof(yes));
        (void)setsockopt(fd, QNX_IPPROTO_TCP, QNX_TCP_NODELAY, &yes, sizeof(yes));
        struct qnx_sockaddr_in a4;
        memset(&a4, 0, sizeof(a4));
        a4.sin_len = (uint8_t)sizeof(a4);
        a4.sin_family = (uint8_t)QNX_AF_INET;
        a4.sin_port = qnx_htons(k_ports[pi]);
        int brc = g_iap.ops.bind_fn
                      ? g_iap.ops.bind_fn(fd, (const struct qnx_sockaddr *)&a4, (qnx_socklen_t)sizeof(a4))
                      : bind(fd, (const struct qnx_sockaddr *)&a4, (qnx_socklen_t)sizeof(a4));
        if (brc == 0 && listen(fd, 2) == 0) {
            *port_out = k_ports[pi];
            return fd;
        }
        iap_close_fd(&fd);
    }
    return -1;
}

static int iap_send_exact(int fd, const uint8_t *src, size_t len)
{
    size_t sent = 0u;
    while (sent < len) {
        if (g_iap.stop_req)
            return 0;
        qnx_ssize_t w = send(fd, src + sent, len - sent, 0);
        if (w > 0) {
            sent += (size_t)w;
        } else {
            int err = qnx_errno;
            if (err == QNX_EINTR)
                continue;
            if (err == QNX_EWOULDBLOCK) {
                struct qnx_pollfd pfd = { fd, QNX_POLLOUT, 0 };
                (void)poll(&pfd, 1u, 100);
                continue;
            }
            return 0;
        }
    }
    return 1;
}

static int iap_recv_exact(int fd, uint8_t *dst, size_t len)
{
    size_t got = 0u;
    while (got < len) {
        if (g_iap.stop_req)
            return 0;
        struct qnx_pollfd pfd = { fd, QNX_POLLIN, 0 };
        int prc = poll(&pfd, 1u, 200);
        if (prc == 0)
            continue;
        if (prc < 0) {
            int err = qnx_errno;
            if (err == QNX_EINTR)
                continue;
            if (g_iap.ops.log_fn)
                g_iap.ops.log_fn("IAP_CH_POLL_ERR err=%d rx_recs=%u tx_recs=%u",
                                 err, (unsigned)g_iap.rx_recs, (unsigned)g_iap.tx_recs);
            return 0;
        }
        qnx_ssize_t r = recv(fd, dst + got, len - got, 0);
        if (r > 0) {
            got += (size_t)r;
        } else if (r == 0) {
            if (g_iap.ops.log_fn)
                g_iap.ops.log_fn("IAP_CH_PEER_EOF rx_recs=%u tx_recs=%u",
                                 (unsigned)g_iap.rx_recs, (unsigned)g_iap.tx_recs);
            return 0;
        } else {
            int err = qnx_errno;
            if (err == QNX_EINTR || err == QNX_EWOULDBLOCK)
                continue;
            if (g_iap.ops.log_fn)
                g_iap.ops.log_fn("IAP_CH_RECV_ERR err=%d rx_recs=%u tx_recs=%u",
                                 err, (unsigned)g_iap.rx_recs, (unsigned)g_iap.tx_recs);
            return 0;
        }
    }
    return 1;
}

static int iap_tx_encrypted_raw(struct iap_channel_state *st, const uint8_t *data, size_t len)
{
    int fd = st->peer_fd;
    if (fd < 0)
        return WCP_kConnectionErr;
    if (st->plain_mode) {
        if (!iap_send_exact(fd, data, len))
            return WCP_kConnectionErr;
        ++st->tx_recs;
        return 0;
    }

    size_t off = 0u;
    uint8_t rec[2u + WCP_IAP130_TX_CHUNK + WCP_TAG_LEN];
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > WCP_IAP130_TX_CHUNK)
            chunk = WCP_IAP130_TX_CHUNK;
        size_t rec_len = 0u;
        int erc = wcp_iap_record_encrypt(st->write_key, &st->tx_nonce,
                                         data + off, chunk, rec, sizeof(rec), &rec_len);
        if (erc != 0) {
            wcp_zero_mem(rec, sizeof(rec));
            return erc;
        }
        if (!iap_send_exact(fd, rec, rec_len)) {
            wcp_zero_mem(rec, sizeof(rec));
            return WCP_kConnectionErr;
        }
        ++st->tx_recs;
        off += chunk;
    }
    wcp_zero_mem(rec, sizeof(rec));
    return 0;
}

static int ds_tx_raw_cb(void *ctx, const uint8_t *data, size_t len)
{
    return iap_tx_encrypted_raw((struct iap_channel_state *)ctx, data, len);
}

static int ds_on_data_cb(void *ctx, const uint8_t *data, size_t len)
{
    struct iap_channel_state *st = (struct iap_channel_state *)ctx;
    return st->proto ? wcp_iap_proto_feed(st->proto, data, len) : WCP_kStateErr;
}

static int cb_tx_bytes(void *ctx, const uint8_t *data, size_t len)
{
    struct iap_channel_state *st = (struct iap_channel_state *)ctx;
    if (st->ds && st->ds->active) {
        size_t wlen = 0u;
        int wrc = wcp_iap_ds_wrap_send(st->ds, data, len,
                                       st->ds->tx_buf, sizeof(st->ds->tx_buf), &wlen);
        if (wrc != 0)
            return wrc;
        return iap_tx_encrypted_raw(st, st->ds->tx_buf, wlen);
    }
    return iap_tx_encrypted_raw(st, data, len);
}

static int cb_mfi_cert(void *ctx, uint8_t **out_cert, size_t *out_len)
{
    struct iap_channel_state *st = (struct iap_channel_state *)ctx;
    return st->ops.mfi_copy_cert ? st->ops.mfi_copy_cert(out_cert, out_len) : WCP_kUnsupportedErr;
}

static int cb_mfi_sig(void *ctx, const uint8_t *digest20, size_t len, uint8_t **out_sig, size_t *out_len)
{
    struct iap_channel_state *st = (struct iap_channel_state *)ctx;
    return st->ops.mfi_create_sig ? st->ops.mfi_create_sig(digest20, len, out_sig, out_len) : WCP_kUnsupportedErr;
}

static void cb_mfi_free(void *ctx, void *ptr)
{
    (void)ctx;
    free(ptr);
}

static void pps_write_str(int fd, const char *buf, size_t len)
{
    if (fd < 0 || !buf || len == 0u)
        return;
    size_t off = 0u;
    while (off < len) {
        qnx_ssize_t w = write(fd, buf + off, len - off);
        if (w > 0)
            off += (size_t)w;
        else
            break;
    }
}

static uint64_t iap_monotonic_ms(void)
{
    struct qnx_timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (clock_gettime(QNX_CLOCK_MONOTONIC, &ts) != 0)
        return 0ULL;
    return (uint64_t)(uint32_t)ts.tv_sec * 1000ULL +
           (uint64_t)((uint32_t)ts.tv_nsec / 1000000u);
}

static int iap_is_track_change(const struct iap_pps_state *p,
                               const struct wcp_iap_nowplaying *np)
{
    if (!p->pps_full_written)
        return 1;
    uint32_t m = np->present_mask;
    if ((m & WCP_NP_PERSIST_ID) != 0u &&
        (p->cur_np.present_mask & WCP_NP_PERSIST_ID) != 0u &&
        p->cur_np.persistent_id != np->persistent_id)
        return 1;
    if ((m & WCP_NP_TITLE) != 0u &&
        (p->cur_np.present_mask & WCP_NP_TITLE) != 0u &&
        np->title[0] != '\0' &&
        strcmp(p->cur_np.title, np->title) != 0)
        return 1;
    return 0;
}

static void iap_pps_ident_reset(struct iap_pps_state *p)
{
    memset(&p->cur_np, 0, sizeof(p->cur_np));
    wcp_np_clock_reset(&p->clk);
    p->pps_activated = 0;
    p->pps_full_written = 0;
    p->elap_only_upds = 0u;
}

static void iap_pps_update(struct iap_pps_state *p, const struct wcp_iap_nowplaying *np,
                           wcp_iap_log_fn log_fn, wcp_iap_pps_hook_fn reader_start)
{
    int track_changed = iap_is_track_change(p, np);
    wcp_iap_merge_nowplaying(&p->cur_np, np);
    ++p->np_upds;

    if (!p->pps_activated) {
        p->pps_activated = 1;
        if (log_fn) {
            log_fn("IAP_NP_FIRST_RX mask=0x%x status=%u dur=%u elap=%u",
                   (unsigned)np->present_mask, (unsigned)np->status,
                   (unsigned)np->duration_ms, (unsigned)np->elapsed_ms);
        }
        if (p->pps_fd < 0) {
            if (mkdir(WCP_IAP_PPS_DIR, 0755u) != 0) {
                int err = qnx_errno;
                if (err != QNX_EEXIST && log_fn)
                    log_fn("IAP_PPS_MKDIR_ERR err=%d", err);
            }
            int fd = open64(WCP_IAP_PPS_OPEN, QNX_O_WRONLY | QNX_O_CREAT | QNX_O_TRUNC, 0644);
            int err = (fd < 0) ? qnx_errno : 0;
            p->pps_fd = fd;
            if (log_fn)
                log_fn("IAP_PPS_OPEN fd=%d err=%d", fd, err);
            if (fd >= 0) {
                size_t ilen = wcp_iap_format_nowplaying_clear_pps(p->pps_buf, sizeof(p->pps_buf));
                pps_write_str(fd, p->pps_buf, ilen);
            }
        }
        if (reader_start)
            reader_start();
        (void)usleep(50000u);
    }

    if (p->pps_full_written && np->present_mask == WCP_NP_ARTWORK_FT_ID)
        return;

    uint64_t now_ms = iap_monotonic_ms();
    int elapsed_only = (p->pps_full_written && np->present_mask == WCP_NP_ELAPSED);
    if (elapsed_only) {
        uint32_t pub_ms = 0u;
        if (!wcp_np_clock_on_update(&p->clk, now_ms, &p->cur_np, 0, &pub_ms))
            return;
        size_t plen = wcp_iap_format_nowplaying_elapsed_ms_pps(pub_ms, p->pps_buf, sizeof(p->pps_buf));
        qnx_ssize_t wr = -1;
        if (p->pps_fd >= 0 && plen > 0u)
            wr = write(p->pps_fd, p->pps_buf, plen);
        ++p->elap_only_upds;
        if (wr <= 0) {
            if (log_fn) {
                log_fn("IAP_NP_ELAP_WR_ERR elap=%u wr=%d",
                       (unsigned)pub_ms, (int)wr);
            }
        } else if (log_fn && (p->elap_only_upds == 1u || (p->elap_only_upds % 20u) == 0u)) {
            log_fn("WCP_NP_TICK cnt=%u elap=%u adj=%u wr=%d",
                   (unsigned)p->elap_only_upds, (unsigned)p->cur_np.elapsed_ms,
                   (unsigned)pub_ms, (int)wr);
        }
    } else {
        if (track_changed)
            wcp_np_clock_reset(&p->clk);
        if (track_changed || !p->clk.valid ||
            (np->present_mask & (WCP_NP_ELAPSED | WCP_NP_STATUS | WCP_NP_DURATION)) != 0u) {
            uint32_t dummy_ms = 0u;
            (void)wcp_np_clock_on_update(&p->clk, now_ms, &p->cur_np,
                                         track_changed ? 1 : 0, &dummy_ms);
        }
        size_t plen = wcp_iap_format_nowplaying_pps(&p->cur_np, p->pps_buf, sizeof(p->pps_buf));
        qnx_ssize_t wr = -1;
        if (p->pps_fd >= 0 && plen > 0u)
            wr = write(p->pps_fd, p->pps_buf, plen);
        if (wr > 0) {
            p->pps_full_written = 1;
            if (p->clk.valid) {
                p->clk.last_pub_sec = iap_adjust_elapsed_ms(&p->cur_np) / 1000u;
                p->clk.has_last_pub = 1;
            }
        }
        if (log_fn) {
            log_fn("IAP_NP_UPD mask=0x%x merged=0x%x status=%u dur=%u elap=%u wr=%d",
                   (unsigned)np->present_mask, (unsigned)p->cur_np.present_mask,
                   (unsigned)p->cur_np.status, (unsigned)p->cur_np.duration_ms,
                   (unsigned)p->cur_np.elapsed_ms, (int)wr);
        }
    }
}

static void iap_pps_tick(struct iap_pps_state *p, wcp_iap_log_fn log_fn)
{
    if (!p || !p->pps_full_written || p->pps_fd < 0)
        return;
    uint32_t pub_ms = 0u;
    if (!wcp_np_clock_tick(&p->clk, iap_monotonic_ms(), &pub_ms))
        return;
    size_t plen = wcp_iap_format_nowplaying_elapsed_ms_pps(pub_ms, p->pps_buf, sizeof(p->pps_buf));
    qnx_ssize_t wr = (plen > 0u) ? write(p->pps_fd, p->pps_buf, plen) : -1;
    ++p->elap_only_upds;
    if (wr <= 0) {
        if (log_fn)
            log_fn("IAP_NP_ELAP_WR_ERR elap=%u wr=%d", (unsigned)pub_ms, (int)wr);
    } else if (log_fn && (p->elap_only_upds == 1u || (p->elap_only_upds % 20u) == 0u)) {
        log_fn("WCP_NP_TICK cnt=%u elap=%u adj=%u wr=%d",
               (unsigned)p->elap_only_upds, (unsigned)p->cur_np.elapsed_ms,
               (unsigned)pub_ms, (int)wr);
    }
}

static void iap_pps_cleanup(struct iap_pps_state *p, wcp_iap_pps_hook_fn reader_stop,
                            wcp_iap_close_fn close_fn)
{
    if (p->pps_fd >= 0) {
        size_t clen = wcp_iap_format_nowplaying_clear_pps(p->pps_buf, sizeof(p->pps_buf));
        pps_write_str(p->pps_fd, p->pps_buf, clen);
        (void)usleep(20000u);
    }
    if (reader_stop)
        reader_stop();
    if (p->pps_fd >= 0) {
        int fd = p->pps_fd;
        p->pps_fd = -1;
        if (close_fn)
            (void)close_fn(fd);
        else
            (void)close(fd);
    }
    p->pps_activated = 0;
    p->pps_full_written = 0;
    p->elap_only_upds = 0u;
    wcp_np_clock_reset(&p->clk);
    wcp_zero_mem(&p->cur_np, sizeof(p->cur_np));
}

static void cb_ident_accepted(void *ctx)
{
    struct iap_channel_state *st = (struct iap_channel_state *)ctx;
    iap_pps_ident_reset(&st->pps);
}

static void cb_nowplaying(void *ctx, const struct wcp_iap_nowplaying *np)
{
    struct iap_channel_state *st = (struct iap_channel_state *)ctx;
    iap_pps_update(&st->pps, np, st->ops.log_fn, st->ops.pps_reader_start);
}

static void iap_apply_probe_fmt(struct wcp_iap_ds *ds, unsigned idx)
{
    if (!ds)
        return;
    ds->raw_payload = 0;
    if (idx == 0u) {
        ds->tx_fmt = WCP_IAP_DS_FMT_PARAMS_DATA;
        memcpy(ds->tx_cmd, "comm", 4u);
    } else if (idx == 1u) {
        ds->tx_fmt = WCP_IAP_DS_FMT_FLAT_DATA;
        memcpy(ds->tx_cmd, "comm", 4u);
    } else if (idx == 2u) {
        ds->tx_fmt = WCP_IAP_DS_FMT_IAP_SEND;
        memcpy(ds->tx_cmd, "cmnd", 4u);
    } else {
        ds->tx_fmt = WCP_IAP_DS_FMT_IAP_SEND;
        memcpy(ds->tx_cmd, "comm", 4u);
    }
}

static void *iap_channel_main(void *arg)
{
    (void)arg;
    struct wcp_iap_proto *proto = (struct wcp_iap_proto *)malloc(sizeof(*proto));
    struct wcp_iap_ds *ds = (struct wcp_iap_ds *)malloc(sizeof(*ds));
    uint8_t *rx_rec = (uint8_t *)malloc(2u + WCP_IAP130_RX_RECORD_MAX + WCP_TAG_LEN);
    uint8_t *plain = (uint8_t *)malloc(WCP_IAP130_RX_RECORD_MAX);
    int peer_fd = -1;
    unsigned idle_polls = 0u;

    if (!proto || !ds || !rx_rec || !plain)
        goto cleanup;

    wcp_iap_ds_init(ds);
    g_iap.proto = proto;
    g_iap.ds = ds;

    while (!g_iap.stop_req) {
        pthread_mutex_lock(&g_iap.lock);
        int lfd = g_iap.listen_fd;
        pthread_mutex_unlock(&g_iap.lock);
        if (lfd < 0)
            break;

        struct qnx_pollfd pfd = { lfd, QNX_POLLIN, 0 };
        int prc = poll(&pfd, 1u, 200);
        if (prc <= 0 || (pfd.revents & QNX_POLLIN) == 0)
            continue;

        peer_fd = accept(lfd, NULL, NULL);
        if (peer_fd >= 0) {
            int yes = 1;
            (void)setsockopt(peer_fd, QNX_IPPROTO_TCP, QNX_TCP_NODELAY, &yes, sizeof(yes));
            pthread_mutex_lock(&g_iap.lock);
            g_iap.peer_fd = peer_fd;
            iap_close_fd(&g_iap.listen_fd);
            pthread_mutex_unlock(&g_iap.lock);
            if (g_iap.ops.log_fn)
                g_iap.ops.log_fn("IAP_CH_ACCEPTED port=%u", (unsigned)g_iap.port);
            break;
        }
    }

    if (peer_fd < 0 || g_iap.stop_req)
        goto cleanup;

    {
        struct wcp_iap_proto_ops pops;
        memset(&pops, 0, sizeof(pops));
        pops.log_fn = g_iap.ops.log_fn;
        pops.tx_bytes = cb_tx_bytes;
        pops.mfi_copy_cert = cb_mfi_cert;
        pops.mfi_create_sig = cb_mfi_sig;
        pops.mfi_free = cb_mfi_free;
        pops.on_ident_accepted = cb_ident_accepted;
        pops.on_nowplaying = cb_nowplaying;
        wcp_iap_proto_init(proto, &pops, &g_iap);
    }

    unsigned detect_tries = 0u;
    {
        int peer_spoke = 0;
        for (unsigned wi = 0u; wi < 15u && !g_iap.stop_req; ++wi) {
            struct qnx_pollfd first_pfd = { peer_fd, QNX_POLLIN, 0 };
            int fpr = poll(&first_pfd, 1u, 200);
            if (fpr > 0 && (first_pfd.revents & QNX_POLLIN) != 0) {
                peer_spoke = 1;
                break;
            }
            if (fpr < 0 && qnx_errno != QNX_EINTR)
                break;
        }
        if (!peer_spoke && !g_iap.stop_req) {
            ds->active = 1;
            ds->size_incl_hdr = 1;
            iap_apply_probe_fmt(ds, 0u);
            int drc = wcp_iap_proto_send_detect(proto);
            detect_tries = 1u;
            if (g_iap.ops.log_fn)
                g_iap.ops.log_fn("IAP_CH_TX_DETECT n=%u fmt=%d cmd=%.4s raw=%d as_is=%d rc=%d",
                                 detect_tries, ds->tx_fmt, (const char *)ds->tx_cmd,
                                 ds->raw_payload, g_iap.send_as_is, drc);
        }
    }

    while (!g_iap.stop_req) {
        if (g_iap.plain_mode) {
            struct qnx_pollfd pfd = { peer_fd, QNX_POLLIN, 0 };
            int prc = poll(&pfd, 1u, 200);
            if (prc == 0)
                continue;
            if (prc < 0) {
                if (qnx_errno == QNX_EINTR)
                    continue;
                break;
            }
            qnx_ssize_t r = recv(peer_fd, plain, 4096u, 0);
            if (r > 0) {
                ++g_iap.rx_recs;
                (void)wcp_iap_proto_feed(proto, plain, (size_t)r);
                continue;
            }
            if (r < 0 && (qnx_errno == QNX_EINTR || qnx_errno == QNX_EWOULDBLOCK))
                continue;
            break;
        }

        if (!proto->syn_sent && !proto->link_up && detect_tries > 0u && detect_tries < 4u) {
            struct qnx_pollfd ipfd = { peer_fd, QNX_POLLIN, 0 };
            int iprc = poll(&ipfd, 1u, 200);
            if (iprc == 0) {
                ++idle_polls;
                if (idle_polls >= 12u && !g_iap.stop_req) {
                    iap_apply_probe_fmt(ds, detect_tries);
                    int drc = wcp_iap_proto_send_detect(proto);
                    ++detect_tries;
                    idle_polls = 0u;
                    if (g_iap.ops.log_fn)
                        g_iap.ops.log_fn("IAP_CH_TX_DETECT n=%u fmt=%d cmd=%.4s raw=%d as_is=%d rc=%d",
                                         detect_tries, ds->tx_fmt, (const char *)ds->tx_cmd,
                                         ds->raw_payload, g_iap.send_as_is, drc);
                }
                continue;
            }
            idle_polls = 0u;
        } else if (g_iap.rx_recs > 0u && !proto->detect_sent && !proto->link_up) {
            struct qnx_pollfd ipfd = { peer_fd, QNX_POLLIN, 0 };
            int iprc = poll(&ipfd, 1u, 200);
            if (iprc == 0) {
                ++idle_polls;
                if (idle_polls >= 2u && !g_iap.stop_req) {
                    int drc = wcp_iap_proto_send_detect(proto);
                    idle_polls = 0u;
                    if (g_iap.ops.log_fn)
                        g_iap.ops.log_fn("IAP_CH_TX_DETECT n=1 ds=%d raw=%d as_is=%d rc=%d",
                                         ds->active, ds->raw_payload, g_iap.send_as_is, drc);
                }
                continue;
            }
            idle_polls = 0u;
        }

        if (!iap_recv_exact(peer_fd, rx_rec, 2u))
            break;

        uint16_t plen = iap_read_le16(rx_rec);
        if (g_iap.rx_recs == 0u &&
            (plen == 0u || plen > WCP_IAP130_RX_RECORD_MAX) &&
            rx_rec[0] == 0xffu && (rx_rec[1] == 0x55u || rx_rec[1] == 0x5au)) {
            g_iap.plain_mode = 1;
            ++g_iap.rx_recs;
            if (g_iap.ops.log_fn)
                g_iap.ops.log_fn("IAP_CH_PLAIN_MODE=1");
            (void)wcp_iap_proto_feed(proto, rx_rec, 2u);
            continue;
        }
        if (plen == 0u || plen > WCP_IAP130_RX_RECORD_MAX) {
            uint8_t hbuf[16];
            size_t hlen = 2u;
            hbuf[0] = rx_rec[0];
            hbuf[1] = rx_rec[1];
            struct qnx_pollfd hpfd = { peer_fd, QNX_POLLIN, 0 };
            if (poll(&hpfd, 1u, 20) > 0 && (hpfd.revents & QNX_POLLIN) != 0) {
                qnx_ssize_t hr = recv(peer_fd, hbuf + 2u, 14u, 0);
                if (hr > 0)
                    hlen += (size_t)hr;
            }
            if (g_iap.ops.log_fn) {
                char hex[33];
                for (size_t hi = 0u; hi < hlen; ++hi)
                    (void)snprintf(hex + hi * 2u, 3u, "%02x", (unsigned)hbuf[hi]);
                hex[hlen * 2u] = '\0';
                g_iap.ops.log_fn("IAP_CH_BAD_LEN len=%u head=%s", (unsigned)plen, hex);
            }
            break;
        }

        size_t body_len = (size_t)plen + WCP_TAG_LEN;
        if (!iap_recv_exact(peer_fd, rx_rec + 2u, body_len))
            break;

        size_t out_len = 0u;
        int drc = wcp_iap_record_decrypt(g_iap.read_key, &g_iap.rx_nonce,
                                         rx_rec, 2u + body_len,
                                         plain, WCP_IAP130_RX_RECORD_MAX, &out_len);
        if (drc != 0 && g_iap.rx_recs == 0u) {
            unsigned sel_idx = 0u;
            if (wcp_iap_record_decrypt_select(g_iap.key_cands, g_iap.num_key_cands,
                                              rx_rec, 2u + body_len,
                                              plain, WCP_IAP130_RX_RECORD_MAX,
                                              &out_len, &sel_idx) == 0) {
                memcpy(g_iap.read_key, g_iap.key_cands[sel_idx].read_key, WCP_KEY_LEN);
                memcpy(g_iap.write_key, g_iap.key_cands[sel_idx].write_key, WCP_KEY_LEN);
                g_iap.rx_nonce = 1ULL;
                g_iap.tx_nonce = 0ULL;
                drc = 0;
                if (g_iap.ops.log_fn)
                    g_iap.ops.log_fn("IAP_CH_KEY_SEL idx=%u", sel_idx);
            }
        }
        if (drc != 0) {
            if (g_iap.ops.log_fn) {
                g_iap.ops.log_fn("IAP_CH_AUTH_FAIL rec=%u len=%u rc=%d head=%02x%02x%02x%02x%02x%02x",
                                 (unsigned)g_iap.rx_recs, (unsigned)plen, drc,
                                 rx_rec[0], rx_rec[1], rx_rec[2], rx_rec[3], rx_rec[4], rx_rec[5]);
            }
            break;
        }

        if (g_iap.rx_recs == 0u) {
            if (g_iap.ops.log_fn) {
                size_t hn = out_len < 32u ? out_len : 32u;
                char hex[65];
                for (size_t hi = 0u; hi < hn; ++hi)
                    (void)snprintf(hex + hi * 2u, 3u, "%02x", (unsigned)plain[hi]);
                hex[hn * 2u] = '\0';
                g_iap.ops.log_fn("IAP_CH_RX_FIRST enc=1 len=%u head=%s", (unsigned)out_len, hex);
            }
            int incl = 0;
            if (wcp_iap_ds_detect_header(plain, out_len, &incl)) {
                ds->active = 1;
                ds->size_incl_hdr = incl;
                if (detect_tries == 0u) {
                    if (out_len >= 40u && memcmp(plain + 32u, "bplist00", 8u) == 0)
                        ds->raw_payload = 0;
                    else
                        ds->raw_payload = g_iap.send_as_is ? 1 : 0;
                }
                if (g_iap.ops.log_fn)
                    g_iap.ops.log_fn("IAP_CH_DS_MODE=1 incl_hdr=%d raw=%d fmt=%d",
                                     incl, ds->raw_payload, ds->tx_fmt);
            }
        }
        ++g_iap.rx_recs;
        if (ds->active)
            (void)wcp_iap_ds_feed(ds, plain, out_len, ds_tx_raw_cb, ds_on_data_cb,
                                  &g_iap, g_iap.ops.log_fn);
        else
            (void)wcp_iap_proto_feed(proto, plain, out_len);
    }

cleanup:
    iap_pps_cleanup(&g_iap.pps, g_iap.ops.pps_reader_stop, g_iap.ops.close_fn);
    g_iap.proto = NULL;
    g_iap.ds = NULL;
    if (proto) {
        wcp_iap_proto_destroy(proto);
        free(proto);
    }
    if (ds) {
        wcp_zero_mem(ds, sizeof(*ds));
        free(ds);
    }
    if (rx_rec) {
        wcp_zero_mem(rx_rec, 2u + WCP_IAP130_RX_RECORD_MAX + WCP_TAG_LEN);
        free(rx_rec);
    }
    if (plain) {
        wcp_zero_mem(plain, WCP_IAP130_RX_RECORD_MAX);
        free(plain);
    }
    pthread_mutex_lock(&g_iap.lock);
    if (g_iap.peer_fd >= 0) {
        (void)shutdown(g_iap.peer_fd, QNX_SHUT_RDWR);
        iap_close_fd(&g_iap.peer_fd);
    }
    iap_close_fd(&g_iap.listen_fd);
    wcp_zero_mem(g_iap.read_key, sizeof(g_iap.read_key));
    wcp_zero_mem(g_iap.write_key, sizeof(g_iap.write_key));
    wcp_zero_mem(g_iap.key_cands, sizeof(g_iap.key_cands));
    g_iap.num_key_cands = 0u;
    g_iap.rx_nonce = 0ULL;
    g_iap.tx_nonce = 0ULL;
    g_iap.plain_mode = 0;
    pthread_mutex_unlock(&g_iap.lock);

    if (g_iap.ops.log_fn)
        g_iap.ops.log_fn("IAP_CH_STOP rx_recs=%u tx_recs=%u np_upds=%u",
                         (unsigned)g_iap.rx_recs, (unsigned)g_iap.tx_recs, (unsigned)g_iap.pps.np_upds);
    return NULL;
}

void wcp_iap_channel_init(const struct wcp_iap_channel_ops *ops)
{
    pthread_mutex_lock(&g_iap.lock);
    if (ops)
        g_iap.ops = *ops;
    pthread_mutex_unlock(&g_iap.lock);
}

int wcp_iap_channel_start(uint16_t family,
                          const struct wcp_iap_key_pair *cands,
                          unsigned num_cands,
                          int send_as_is,
                          uint16_t *bound_port_out)
{
    if (!cands || num_cands == 0u || num_cands > WCP_IAP_MAX_KEY_CANDS || !bound_port_out)
        return WCP_kParamErr;
    wcp_iap_channel_stop();

    uint16_t port = 0u;
    int lfd = iap_open_listener(family, &port);
    if (lfd < 0) {
        if (g_iap.ops.log_fn)
            g_iap.ops.log_fn("IAP_CH_LISTEN_ERR fam=%u", (unsigned)family);
        return WCP_kUnknownErr;
    }

    pthread_mutex_lock(&g_iap.lock);
    g_iap.stop_req = 0;
    g_iap.family = QNX_AF_INET;
    g_iap.port = port;
    g_iap.listen_fd = lfd;
    g_iap.peer_fd = -1;
    g_iap.pps.pps_fd = -1;
    g_iap.pps.pps_activated = 0;
    g_iap.pps.np_upds = 0u;
    memset(&g_iap.pps.cur_np, 0, sizeof(g_iap.pps.cur_np));
    g_iap.plain_mode = 0;
    g_iap.send_as_is = send_as_is ? 1 : 0;
    g_iap.rx_nonce = 0ULL;
    g_iap.tx_nonce = 0ULL;
    g_iap.rx_recs = 0u;
    g_iap.tx_recs = 0u;
    memcpy(g_iap.read_key, cands[0].read_key, WCP_KEY_LEN);
    memcpy(g_iap.write_key, cands[0].write_key, WCP_KEY_LEN);
    memset(g_iap.key_cands, 0, sizeof(g_iap.key_cands));
    for (unsigned i = 0u; i < num_cands; ++i)
        g_iap.key_cands[i] = cands[i];
    g_iap.num_key_cands = num_cands;
    if (pthread_create(&g_iap.thread, NULL, iap_channel_main, NULL) == 0) {
        g_iap.running = 1;
        pthread_mutex_unlock(&g_iap.lock);
        *bound_port_out = port;
        if (g_iap.ops.log_fn)
            g_iap.ops.log_fn("IAP_CH_START port=%u fam=%u cands=%u as_is=%d",
                             (unsigned)port, (unsigned)g_iap.family, num_cands, g_iap.send_as_is);
        return 0;
    }

    iap_close_fd(&g_iap.listen_fd);
    wcp_zero_mem(g_iap.read_key, sizeof(g_iap.read_key));
    wcp_zero_mem(g_iap.write_key, sizeof(g_iap.write_key));
    wcp_zero_mem(g_iap.key_cands, sizeof(g_iap.key_cands));
    g_iap.num_key_cands = 0u;
    pthread_mutex_unlock(&g_iap.lock);
    return WCP_kNoMemoryErr;
}

void wcp_iap_channel_stop(void)
{
    pthread_mutex_lock(&g_iap.lock);
    int was_running = g_iap.running;
    qnx_pthread_t th = g_iap.thread;
    g_iap.stop_req = 1;
    if (g_iap.peer_fd >= 0)
        (void)shutdown(g_iap.peer_fd, QNX_SHUT_RDWR);
    g_iap.running = 0;
    pthread_mutex_unlock(&g_iap.lock);

    if (was_running)
        (void)pthread_join(th, NULL);
}

/* ---------------- HTTP /command iAPSendMessage Worker Bridge ---------------- */

struct iap_comm_state {
    struct wcp_iap_comm cur;
    int published;
    uint32_t upds;
    uint32_t bus_err_logs;
};

struct iap_art_state {
    int hello_sent;
    int has_art;
    uint8_t cur_ft_id;
    uint32_t pending_clear_ticks;
    uint32_t upds;
    uint32_t none_upds;
};

struct iap_call_pps_state {
    int pps_fd;
    int published;
    uint32_t upds;
    struct wcp_iap_call_state cur;
    char pps_buf[512];
};

struct iap_cmd_state {
    qnx_pthread_mutex_t lock;
    struct wcp_iap_cmd_ops ops;
    int running;
    volatile int stop_req;
    qnx_pthread_t thread;
    void *session;
    void *owner;
    uint32_t rx_cmds;
    uint32_t tx_cmds;
    uint32_t tx_seq;
    struct iap_pps_state pps;
    struct iap_comm_state comm;
    struct iap_art_state art;
    struct iap_call_pps_state call_pps;
    struct wcp_iap_rgd_state *rgd;
    uint32_t rgd_upds;
    int rgd_first_logged;
    int rgd_last_route_state;
    struct wcp_iap_tel_lists *tel_lists;
    int tel_lists_published;
    uint32_t tel_lists_upds;
    uint32_t tel_lists_bus_err_logs;
    int has_iap_tz;
    int32_t iap_tz_sec;
    int32_t tel_lists_pub_tz_sec;
    int tel_lists_defer_pending;
    unsigned tel_lists_defer_ticks;
    uint32_t tel_cmd_tx;
    struct wcp_bus_cmd_client bus_cmd;
    struct wcp_iap_rxq rxq;
};

static struct iap_cmd_state g_iap_cmd = {
    QNX_PTHREAD_MUTEX_INITIALIZER,
    { NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL },
    0, 0, 0u, NULL, NULL, 0u, 0u, 0u,
    { -1, 0, 0, 0u, 0u, { 0, 0u, 0u, 0u, 0ULL, 0u, 0, 0u, 0 }, { 0 }, { 0 } },
    { { 0, 0, 0, 0, 0, 0, 0, { 0 } }, 0, 0u, 0u },
    { 0, 0, 0u, 0u, 0u, 0u },
    { -1, 0, 0u, { 0u, 0u, 2u, { 0 }, { 0 }, { 0 } }, { 0 } },
    NULL, 0u, 0, -1,
    NULL, 0, 0u, 0u,
    0, 0, 0, 0, 0u, 0u,
    { -1, 0u, 0u, { { 0 }, 0u, 0u, 0u, 0u, 0u, { 0 } } },
    { 0u, 0u, 0u, 0u, { 0 } }
};

static void iap_comm_reset(struct iap_comm_state *c, wcp_iap_log_fn log_fn)
{
    if (!c)
        return;
    if (c->published) {
        int berr = 0;
        int brc = wcp_bus_send_tel_comm(NULL, &berr);
        if (log_fn)
            log_fn("IAP_TEL_COMM_RESET bus_rc=%d err=%d", brc, berr);
    }
    wcp_zero_mem(&c->cur, sizeof(c->cur));
    c->published = 0;
}

static void iap_tel_lists_reset(struct iap_cmd_state *st, const char *reason)
{
    if (!st)
        return;
    if (st->tel_lists_published) {
        int berr = 0;
        int brc = wcp_bus_send_tel_lists(NULL, &berr);
        if (st->ops.log_fn) {
            st->ops.log_fn("IAP_TEL_LISTS_RESET reason=%s bus_rc=%d err=%d",
                           reason ? reason : "disconnect", brc, berr);
        }
    }
    if (st->tel_lists)
        wcp_zero_mem(st->tel_lists, sizeof(*st->tel_lists));
    st->tel_lists_published = 0;
    st->tel_lists_pub_tz_sec = 0;
    st->tel_lists_defer_pending = 0;
    st->tel_lists_defer_ticks = 0u;
}

static void iap_tel_lists_publish_now(struct iap_cmd_state *st)
{
    if (!st || !st->tel_lists)
        return;
    int berr = 0;
    int brc = wcp_bus_send_tel_lists_tz(st->tel_lists, st->has_iap_tz, st->iap_tz_sec, &berr);
    unsigned rec = (unsigned)st->tel_lists->recents.count;
    unsigned fav = (unsigned)st->tel_lists->favorites.count;
    if (brc == 0) {
        st->tel_lists_published = 1;
        st->tel_lists_pub_tz_sec = wcp_bus_resolve_tz_offset(getenv("P0916_WCP_TZ_OFFSET_SEC"),
                                                             st->has_iap_tz, st->iap_tz_sec);
        ++st->tel_lists_upds;
        if (st->ops.log_fn)
            st->ops.log_fn("IAP_TEL_LISTS rec=%u fav=%u", rec, fav);
    } else if (st->ops.log_fn && st->tel_lists_bus_err_logs < 10u) {
        ++st->tel_lists_bus_err_logs;
        st->ops.log_fn("WCP_BUS_TEL_LISTS_ERR rc=%d err=%d rec=%u fav=%u",
                       brc, berr, rec, fav);
    }
}

static void cmd_cb_tel_lists(void *ctx, const struct wcp_iap_tel_lists_delta *delta)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    if (!st || !st->tel_lists || !delta)
        return;
    int changed = wcp_iap_merge_tel_lists(st->tel_lists, delta);
    if (st->tel_lists_published && !changed)
        return;
    if (!st->tel_lists_published && !st->has_iap_tz && !wcp_bus_has_env_tz_override()) {
        if (!st->tel_lists_defer_pending) {
            st->tel_lists_defer_pending = 1;
            st->tel_lists_defer_ticks = WCP_TEL_TZ_WAIT_TICKS;
        }
        return;
    }
    st->tel_lists_defer_pending = 0;
    st->tel_lists_defer_ticks = 0u;
    iap_tel_lists_publish_now(st);
}

static void cmd_cb_device_time(void *ctx, const struct wcp_iap_device_time *dt)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    if (!st || !dt)
        return;
    if (st->ops.log_fn) {
        st->ops.log_fn("IAP_TIME_UPD tz_min=%d tz_sec=%d dst=%d dst_len=%u has_sec=%u",
                       dt->has_tz_min ? (int)dt->tz_offset_min : 0,
                       dt->has_tz_min ? (int)dt->tz_offset_sec : 0,
                       dt->has_dst ? (int)dt->dst_raw : 0,
                       (unsigned)(dt->has_dst ? dt->dst_len : 0u),
                       (unsigned)dt->has_unix_sec);
    }
    if (!dt->has_tz_min)
        return;
    st->has_iap_tz = 1;
    st->iap_tz_sec = dt->tz_offset_sec;
    if (st->tel_lists_defer_pending) {
        st->tel_lists_defer_pending = 0;
        st->tel_lists_defer_ticks = 0u;
        iap_tel_lists_publish_now(st);
    } else if (st->tel_lists_published) {
        int32_t eff_tz = wcp_bus_resolve_tz_offset(getenv("P0916_WCP_TZ_OFFSET_SEC"),
                                                   st->has_iap_tz, st->iap_tz_sec);
        if (eff_tz != st->tel_lists_pub_tz_sec)
            iap_tel_lists_publish_now(st);
    }
}

static void iap_comm_update(struct iap_comm_state *c, const struct wcp_iap_comm *delta,
                            wcp_iap_log_fn log_fn)
{
    if (!c || !delta)
        return;
    struct wcp_iap_comm prev = c->cur;
    wcp_iap_merge_comm(&c->cur, delta);
    if (c->published && memcmp(&prev, &c->cur, sizeof(prev)) == 0)
        return;

    int berr = 0;
    int brc = wcp_bus_send_tel_comm(&c->cur, &berr);
    int sig = c->cur.has_signal ? (int)c->cur.signal : -1;
    int reg = c->cur.has_reg ? (int)c->cur.reg : -1;
    unsigned air = (c->cur.has_airplane && c->cur.airplane) ? 1u : 0u;
    unsigned clen = c->cur.has_carrier ? (unsigned)strlen(c->cur.carrier) : 0u;
    if (brc == 0) {
        c->published = 1;
        ++c->upds;
        if (log_fn)
            log_fn("IAP_TEL_COMM sig=%d reg=%d air=%u clen=%u", sig, reg, air, clen);
    } else if (log_fn && c->bus_err_logs < 10u) {
        ++c->bus_err_logs;
        log_fn("WCP_BUS_TEL_ERR rc=%d err=%d sig=%d reg=%d", brc, berr, sig, reg);
    }
}

static void iap_cmd_ensure_pps_files(struct iap_cmd_state *st)
{
    if (!st)
        return;
    if (st->pps.pps_fd >= 0 && st->call_pps.pps_fd >= 0)
        return;

    if (mkdir(WCP_IAP_PPS_DIR, 0755u) != 0) {
        int merr = qnx_errno;
        if (merr != QNX_EEXIST && st->ops.log_fn)
            st->ops.log_fn("IAP_PPS_MKDIR_ERR err=%d", merr);
    }

    if (st->pps.pps_fd < 0) {
        int fd = open64(WCP_IAP_PPS_OPEN, QNX_O_WRONLY | QNX_O_CREAT | QNX_O_TRUNC, 0644);
        int err = (fd < 0) ? qnx_errno : 0;
        st->pps.pps_fd = fd;
        if (st->ops.log_fn)
            st->ops.log_fn("IAP_PPS_OPEN fd=%d err=%d", fd, err);
        if (fd >= 0) {
            size_t ilen = wcp_iap_format_nowplaying_clear_pps(st->pps.pps_buf,
                                                               sizeof(st->pps.pps_buf));
            pps_write_str(fd, st->pps.pps_buf, ilen);
        }
    }

    if (st->call_pps.pps_fd < 0) {
        int fd = open64(WCP_IAP_TEL_PPS_OPEN, QNX_O_WRONLY | QNX_O_CREAT | QNX_O_TRUNC, 0644);
        int err = (fd < 0) ? qnx_errno : 0;
        st->call_pps.pps_fd = fd;
        if (st->ops.log_fn)
            st->ops.log_fn("IAP_CALL_PPS_OPEN fd=%d err=%d", fd, err);
        if (fd >= 0) {
            struct wcp_iap_call_state init_idle;
            memset(&init_idle, 0, sizeof(init_idle));
            init_idle.present_mask = WCP_CALL_PHONE | WCP_CALL_NAME | WCP_CALL_STATUS |
                                     WCP_CALL_DIR | WCP_CALL_ID;
            init_idle.status = 0u;
            init_idle.direction = 2u;
            size_t ilen = wcp_iap_format_call_state_pps(&init_idle,
                                                        st->call_pps.pps_buf,
                                                        sizeof(st->call_pps.pps_buf));
            pps_write_str(fd, st->call_pps.pps_buf, ilen);
            wcp_zero_mem(st->call_pps.pps_buf, sizeof(st->call_pps.pps_buf));
        }
    }
}

static void iap_call_pps_update(struct iap_cmd_state *st, const struct wcp_iap_call_state *delta)
{
    if (!st || !delta)
        return;
    wcp_iap_merge_call_state(&st->call_pps.cur, delta);
    ++st->call_pps.upds;

    int need_reader_wait = (!st->pps.pps_activated && st->call_pps.pps_fd < 0);
    iap_cmd_ensure_pps_files(st);
    if (st->ops.pps_reader_start)
        st->ops.pps_reader_start();
    if (need_reader_wait)
        (void)usleep(50000u);

    size_t plen = wcp_iap_format_call_state_pps(&st->call_pps.cur,
                                                st->call_pps.pps_buf,
                                                sizeof(st->call_pps.pps_buf));
    qnx_ssize_t wr = -1;
    if (st->call_pps.pps_fd >= 0 && plen > 0u)
        wr = write(st->call_pps.pps_fd, st->call_pps.pps_buf, plen);
    if (wr > 0)
        st->call_pps.published = 1;
    if (st->ops.log_fn) {
        size_t id_len = (st->call_pps.cur.present_mask & WCP_CALL_ID)
                        ? strlen(st->call_pps.cur.call_id) : 0u;
        st->ops.log_fn("IAP_CALL_STATE mask=0x%x status=%u dir=%u id_len=%u wr=%d",
                       (unsigned)delta->present_mask,
                       (unsigned)st->call_pps.cur.status,
                       (unsigned)st->call_pps.cur.direction,
                       (unsigned)id_len, (int)wr);
    }
    wcp_zero_mem(st->call_pps.pps_buf, sizeof(st->call_pps.pps_buf));
}

static void iap_call_pps_reset(struct iap_cmd_state *st, const char *reason, int close_fd)
{
    if (!st)
        return;
    if (st->call_pps.pps_fd >= 0 && st->call_pps.published &&
        (st->call_pps.cur.present_mask & WCP_CALL_STATUS) != 0u &&
        st->call_pps.cur.status != 0u) {
        st->call_pps.cur.status = 0u;
        size_t clen = wcp_iap_format_call_state_pps(&st->call_pps.cur,
                                                    st->call_pps.pps_buf,
                                                    sizeof(st->call_pps.pps_buf));
        qnx_ssize_t wr = (clen > 0u) ? write(st->call_pps.pps_fd, st->call_pps.pps_buf, clen) : -1;
        if (st->ops.log_fn)
            st->ops.log_fn("IAP_CALL_RESET reason=%s wr=%d", reason ? reason : "disconnect", (int)wr);
        (void)usleep(20000u);
    }
    wcp_zero_mem(&st->call_pps.cur, sizeof(st->call_pps.cur));
    st->call_pps.cur.direction = 2u;
    wcp_zero_mem(st->call_pps.pps_buf, sizeof(st->call_pps.pps_buf));
    st->call_pps.published = 0;
    if (close_fd && st->call_pps.pps_fd >= 0) {
        int fd = st->call_pps.pps_fd;
        st->call_pps.pps_fd = -1;
        (void)close(fd);
    }
}

static void cmd_cb_call_state(void *ctx, const struct wcp_iap_call_state *call)
{
    iap_call_pps_update((struct iap_cmd_state *)ctx, call);
}

static int cmd_cb_tx_bytes(void *ctx, const uint8_t *data, size_t len)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    if (!st || st->stop_req || !st->session || !st->ops.send_cmd_fn)
        return WCP_kStateErr;
    uint32_t seq = ++st->tx_seq;
    ++st->tx_cmds;
    return st->ops.send_cmd_fn(st->session, data, len, seq);
}

static int cmd_cb_mfi_cert(void *ctx, uint8_t **out_cert, size_t *out_len)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    return st->ops.mfi_copy_cert ? st->ops.mfi_copy_cert(out_cert, out_len) : WCP_kUnsupportedErr;
}

static int cmd_cb_mfi_sig(void *ctx, const uint8_t *digest20, size_t len, uint8_t **out_sig, size_t *out_len)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    return st->ops.mfi_create_sig ? st->ops.mfi_create_sig(digest20, len, out_sig, out_len) : WCP_kUnsupportedErr;
}

static void iap_art_ensure_hello(struct iap_art_state *a, wcp_iap_log_fn log_fn)
{
    if (!a || a->hello_sent)
        return;
    int berr = 0;
    int brc = wcp_bus_send_hello(&berr);
    if (brc == 0)
        a->hello_sent = 1;
    if (log_fn)
        log_fn("IAP_ART_HELLO rc=%d err=%d", brc, berr);
}

static void iap_art_clear(struct iap_art_state *a, const char *reason,
                          int clear_cache, wcp_iap_log_fn log_fn)
{
    if (!a)
        return;
    a->pending_clear_ticks = 0u;
    if (a->has_art) {
        int berr = 0;
        int brc = wcp_bus_send_coverart_none(reason ? reason : "none", &berr);
        a->has_art = 0;
        ++a->none_upds;
        if (log_fn)
            log_fn("IAP_ART_NONE reason=%s bus_rc=%d err=%d",
                   reason ? reason : "none", brc, berr);
    }
    if (clear_cache) {
        wcp_coverart_reset_cache();
        a->hello_sent = 0;
        a->cur_ft_id = 0u;
    }
}

static void iap_rgd_reset(struct iap_cmd_state *st, const char *reason)
{
    if (!st || !st->rgd)
        return;
    if (st->rgd->published) {
        int berr = 0;
        int brc = wcp_bus_send_rgd_clear(reason, &berr);
        if (st->ops.log_fn)
            st->ops.log_fn("IAP_RGD_RESET reason=%s bus_rc=%d err=%d",
                           reason ? reason : "disconnect", brc, berr);
    }
    wcp_rgd_state_init(st->rgd);
    st->rgd_first_logged = 0;
    st->rgd_last_route_state = -1;
}

static void iap_rgd_publish(struct iap_cmd_state *st, uint16_t msg_id)
{
    if (!st || !st->rgd)
        return;
    int berr = 0;
    int brc = wcp_bus_send_rgd_snapshot(st->rgd, &berr);
    if (brc == 0) {
        st->rgd->published = 1;
        ++st->rgd->bus_tx;
        ++st->rgd_upds;
        int rs = st->rgd->has_route_state ? (int)st->rgd->route_state : 0;
        if (st->ops.log_fn &&
            (rs != st->rgd_last_route_state ||
             (msg_id == 0x5201u && (st->rgd->updates_rx % 30u) == 0u))) {
            st->rgd_last_route_state = rs;
            st->ops.log_fn("IAP_RGD_BUS_TX msg=0x%04x rs=%d man=%u lg=%u bus_tx=%u",
                           (unsigned)msg_id, rs,
                           (unsigned)st->rgd->maneuver_count,
                           (unsigned)(st->rgd->has_lane_guidance_showing ? st->rgd->lane_guidance_showing : 0u),
                           (unsigned)st->rgd->bus_tx);
        }
    } else if (st->ops.log_fn && st->rgd->bus_err_logs < 10u) {
        ++st->rgd->bus_err_logs;
        st->ops.log_fn("WCP_BUS_RGD_ERR msg=0x%04x rc=%d err=%d",
                       (unsigned)msg_id, brc, berr);
    }
}

static void cmd_cb_ident_accepted(void *ctx)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    st->has_iap_tz = 0;
    st->iap_tz_sec = 0;
    iap_pps_ident_reset(&st->pps);
    iap_comm_reset(&st->comm, st->ops.log_fn);
    iap_art_clear(&st->art, "ident_reset", 1, st->ops.log_fn);
    iap_art_ensure_hello(&st->art, st->ops.log_fn);
    iap_rgd_reset(st, "ident_reset");
    iap_tel_lists_reset(st, "ident_reset");
    iap_call_pps_reset(st, "ident_reset", 0);
}

static void cmd_cb_rgd_msg(void *ctx, uint16_t msg_id, const uint8_t *msg, size_t len)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    if (!st || !st->rgd)
        return;
    int should_emit = 0;
    int rc = wcp_rgd_apply_msg(st->rgd, msg_id, msg, len, &should_emit);
    if (rc != 0) {
        if (st->ops.log_fn && st->rgd->bus_err_logs < 10u) {
            ++st->rgd->bus_err_logs;
            st->ops.log_fn("IAP_RGD_PARSE_ERR msg=0x%04x len=%u rc=%d",
                           (unsigned)msg_id, (unsigned)len, rc);
        }
        return;
    }
    if (!st->rgd_first_logged) {
        st->rgd_first_logged = 1;
        if (st->ops.log_fn) {
            st->ops.log_fn("IAP_RGD_FIRST msg=0x%04x rs=%u man=%u",
                           (unsigned)msg_id,
                           (unsigned)(st->rgd->has_route_state ? st->rgd->route_state : 0u),
                           (unsigned)st->rgd->maneuver_count);
        }
    }
    if (should_emit)
        iap_rgd_publish(st, msg_id);
}

static void cmd_cb_nowplaying(void *ctx, const struct wcp_iap_nowplaying *np)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    iap_cmd_ensure_pps_files(st);
    if (st->pps.pps_full_written && iap_is_track_change(&st->pps, np)) {
        if ((np->present_mask & WCP_NP_ARTWORK_FT_ID) != 0u)
            st->art.pending_clear_ticks = 0u;
        else if (st->art.has_art)
            st->art.pending_clear_ticks = 25u;
    } else if ((np->present_mask & WCP_NP_ARTWORK_FT_ID) != 0u) {
        st->art.pending_clear_ticks = 0u;
    }
    iap_pps_update(&st->pps, np, st->ops.log_fn, st->ops.pps_reader_start);
}

static void cmd_cb_comm_update(void *ctx, const struct wcp_iap_comm *comm)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    iap_comm_update(&st->comm, comm, st->ops.log_fn);
}

static void cmd_cb_file_ready(void *ctx, uint8_t file_id, const uint8_t *data, size_t len)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    st->art.pending_clear_ticks = 0u;
    iap_art_ensure_hello(&st->art, st->ops.log_fn);
    uint32_t crc = 0u;
    int prc = wcp_coverart_publish_raw(data, len, &crc, st->ops.log_fn);
    if (prc == 0) {
        st->art.has_art = 1;
        st->art.cur_ft_id = file_id;
        ++st->art.upds;
    } else if (st->art.has_art) {
        iap_art_clear(&st->art, "decode_err", 0, st->ops.log_fn);
    }
}

static void cmd_cb_file_empty(void *ctx, uint8_t file_id)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    (void)file_id;
    iap_art_clear(&st->art, "ft_empty", 0, st->ops.log_fn);
}

static void cmd_cb_link_reset(void *ctx)
{
    struct iap_cmd_state *st = (struct iap_cmd_state *)ctx;
    wcp_bus_cmd_close(&st->bus_cmd, "link_reset", st->ops.log_fn);
    st->has_iap_tz = 0;
    st->iap_tz_sec = 0;
    iap_comm_reset(&st->comm, st->ops.log_fn);
    iap_art_clear(&st->art, "link_reset", 1, st->ops.log_fn);
    iap_rgd_reset(st, "link_reset");
    iap_tel_lists_reset(st, "link_reset");
    iap_call_pps_reset(st, "link_reset", 0);
}

static void cmd_cb_bus_frame(void *ctx, uint16_t type, uint8_t flags,
                             const uint8_t *payload, size_t payload_len)
{
    struct wcp_iap_proto *proto = (struct wcp_iap_proto *)ctx;
    (void)flags;
    if (!proto)
        return;
    if (type == WCP_BUS_CMD_TEL && payload && payload_len >= 2u) {
        if (wcp_iap_proto_send_tel_cmd(proto, payload[0], payload[1]) == 0)
            ++g_iap_cmd.tel_cmd_tx;
    }
}

static void *iap_cmd_main(void *arg)
{
    (void)arg;
    struct wcp_iap_proto *proto = (struct wcp_iap_proto *)malloc(sizeof(*proto));
    uint8_t *msg_buf = (uint8_t *)malloc(WCP_IAP_CMD_RXQ_MAX_MSG);
    struct wcp_iap_rgd_state *rgd = (struct wcp_iap_rgd_state *)malloc(sizeof(*rgd));
    struct wcp_iap_tel_lists *tel_lists = (struct wcp_iap_tel_lists *)malloc(sizeof(*tel_lists));
    if (!proto || !msg_buf || !rgd || !tel_lists)
        goto cleanup;

    wcp_rgd_state_init(rgd);
    g_iap_cmd.rgd = rgd;
    wcp_zero_mem(tel_lists, sizeof(*tel_lists));
    g_iap_cmd.tel_lists = tel_lists;

    {
        struct wcp_iap_proto_ops pops;
        memset(&pops, 0, sizeof(pops));
        pops.log_fn = g_iap_cmd.ops.log_fn;
        pops.tx_bytes = cmd_cb_tx_bytes;
        pops.mfi_copy_cert = cmd_cb_mfi_cert;
        pops.mfi_create_sig = cmd_cb_mfi_sig;
        pops.mfi_free = cb_mfi_free;
        pops.on_ident_accepted = cmd_cb_ident_accepted;
        pops.on_nowplaying = cmd_cb_nowplaying;
        pops.on_comm_update = cmd_cb_comm_update;
        pops.on_file_ready = cmd_cb_file_ready;
        pops.on_file_empty = cmd_cb_file_empty;
        pops.on_rgd_msg = cmd_cb_rgd_msg;
        pops.on_tel_lists = cmd_cb_tel_lists;
        pops.on_call_state = cmd_cb_call_state;
        pops.on_device_time = cmd_cb_device_time;
        pops.on_link_reset = cmd_cb_link_reset;
        wcp_iap_proto_init(proto, &pops, &g_iap_cmd);
    }

    unsigned total_ticks = 0u;
    unsigned bt_rel_ticks = 0u;
    unsigned retry_ticks = 0u;
    unsigned detect_tries = 0u;
    unsigned ident_wait_ticks = 0u;
    unsigned np_wait_ticks = 0u;
    unsigned tel_wait_ticks = 0u;
    unsigned rgd_wait_ticks = 0u;
    unsigned tel_lists_wait_ticks = 0u;
    unsigned call_state_wait_ticks = 0u;
    int np_retried = 0;
    int tel_retried = 0;
    int rgd_retried = 0;
    int tel_lists_retried = 0;
    int call_state_retried = 0;

    while (!g_iap_cmd.stop_req) {
        while (!g_iap_cmd.stop_req) {
            size_t mlen = 0u;
            pthread_mutex_lock(&g_iap_cmd.lock);
            int pop_rc = wcp_iap_rxq_pop(&g_iap_cmd.rxq, msg_buf, WCP_IAP_CMD_RXQ_MAX_MSG, &mlen);
            pthread_mutex_unlock(&g_iap_cmd.lock);
            if (pop_rc != 0 || mlen == 0u)
                break;

            ++g_iap_cmd.rx_cmds;
            if (g_iap_cmd.rx_cmds == 1u && g_iap_cmd.ops.log_fn) {
                char hex[33];
                iap_fmt_hex(msg_buf, mlen, 16u, hex);
                g_iap_cmd.ops.log_fn("IAP_CMD_RX_FIRST len=%u head=%s", (unsigned)mlen, hex);
            }
            (void)wcp_iap_proto_feed(proto, msg_buf, mlen);
        }

        if (g_iap_cmd.stop_req)
            break;

        int bt_rel = (g_iap_cmd.ops.is_bt_released_fn && g_iap_cmd.ops.is_bt_released_fn()) ? 1 : 0;
        if (!proto->syn_sent && !proto->link_up && g_iap_cmd.rx_cmds == 0u) {
            if (detect_tries == 0u) {
                if ((bt_rel && bt_rel_ticks >= 100u) || total_ticks >= 250u) {
                    int drc = wcp_iap_proto_send_detect(proto);
                    detect_tries = 1u;
                    retry_ticks = 0u;
                    if (g_iap_cmd.ops.log_fn)
                        g_iap_cmd.ops.log_fn("IAP_CMD_TX_DETECT n=%u bt_rel=%d rc=%d",
                                             detect_tries, bt_rel, drc);
                }
            } else if (detect_tries < 4u && retry_ticks >= 125u) {
                int drc = wcp_iap_proto_send_detect(proto);
                ++detect_tries;
                retry_ticks = 0u;
                if (g_iap_cmd.ops.log_fn)
                    g_iap_cmd.ops.log_fn("IAP_CMD_TX_DETECT n=%u bt_rel=%d rc=%d",
                                         detect_tries, bt_rel, drc);
            }
        }

        if (proto->ident_ok && !proto->auth_started && !proto->np_sub_sent) {
            if (ident_wait_ticks >= 75u) {
                (void)wcp_iap_proto_send_start_np(proto, "ident_fallback");
                if (!proto->tel_sub_sent)
                    (void)wcp_iap_proto_send_start_tel(proto, "ident_fallback");
                if (!proto->rgd_sub_sent)
                    (void)wcp_iap_proto_send_start_rgd(proto, "ident_fallback");
                if (!proto->tel_lists_sub_sent)
                    (void)wcp_iap_proto_send_start_tel_lists(proto, "ident_fallback");
                if (!proto->call_state_sub_sent)
                    (void)wcp_iap_proto_send_start_call_state(proto, "ident_fallback");
            } else {
                ++ident_wait_ticks;
            }
        } else {
            ident_wait_ticks = 0u;
        }

        if (proto->np_sub_sent && !proto->np_rx_seen && !np_retried) {
            if (np_wait_ticks >= 150u) {
                np_retried = 1;
                (void)wcp_iap_proto_send_start_np(proto, "retry1");
            } else {
                ++np_wait_ticks;
            }
        } else {
            np_wait_ticks = 0u;
        }

        if (proto->tel_sub_sent && !proto->tel_rx_seen && !tel_retried) {
            if (tel_wait_ticks >= 150u) {
                tel_retried = 1;
                (void)wcp_iap_proto_send_start_tel(proto, "retry1");
            } else {
                ++tel_wait_ticks;
            }
        } else {
            tel_wait_ticks = 0u;
        }

        if (proto->rgd_sub_sent && !proto->rgd_rx_seen && !rgd_retried) {
            if (rgd_wait_ticks >= 150u) {
                rgd_retried = 1;
                (void)wcp_iap_proto_send_start_rgd(proto, "retry1");
            } else {
                ++rgd_wait_ticks;
            }
        } else {
            rgd_wait_ticks = 0u;
        }

        if (proto->tel_lists_sub_sent && !proto->tel_lists_rx_seen && !tel_lists_retried) {
            if (tel_lists_wait_ticks >= 150u) {
                tel_lists_retried = 1;
                (void)wcp_iap_proto_send_start_tel_lists(proto, "retry1");
            } else {
                ++tel_lists_wait_ticks;
            }
        } else {
            tel_lists_wait_ticks = 0u;
        }

        if (proto->call_state_sub_sent && !proto->call_state_rx_seen && !call_state_retried) {
            if (call_state_wait_ticks >= 150u) {
                call_state_retried = 1;
                (void)wcp_iap_proto_send_start_call_state(proto, "retry1");
            } else {
                ++call_state_wait_ticks;
            }
        } else {
            call_state_wait_ticks = 0u;
        }

        iap_pps_tick(&g_iap_cmd.pps, g_iap_cmd.ops.log_fn);
        if (wcp_rgd_tick_20ms(rgd)) {
            iap_rgd_publish(&g_iap_cmd, 0x5201u);
            if (g_iap_cmd.ops.log_fn)
                g_iap_cmd.ops.log_fn("IAP_RGD_RESET_DONE");
        }
        if (g_iap_cmd.art.pending_clear_ticks > 0u) {
            --g_iap_cmd.art.pending_clear_ticks;
            if (g_iap_cmd.art.pending_clear_ticks == 0u)
                iap_art_clear(&g_iap_cmd.art, "no_artwork", 0, g_iap_cmd.ops.log_fn);
        }
        if (g_iap_cmd.tel_lists_defer_pending) {
            if (g_iap_cmd.tel_lists_defer_ticks > 0u)
                --g_iap_cmd.tel_lists_defer_ticks;
            if (g_iap_cmd.tel_lists_defer_ticks == 0u) {
                g_iap_cmd.tel_lists_defer_pending = 0;
                iap_tel_lists_publish_now(&g_iap_cmd);
            }
        }
        if (proto->link_up && proto->ident_ok && proto->auth_ok) {
            (void)wcp_bus_cmd_tick(&g_iap_cmd.bus_cmd, cmd_cb_bus_frame,
                                   proto, g_iap_cmd.ops.log_fn);
        } else if (g_iap_cmd.bus_cmd.fd >= 0) {
            wcp_bus_cmd_close(&g_iap_cmd.bus_cmd, "not_ready", g_iap_cmd.ops.log_fn);
        }

        (void)usleep(20000u);
        ++total_ticks;
        if (bt_rel)
            ++bt_rel_ticks;
        if (detect_tries > 0u)
            ++retry_ticks;
    }

cleanup:
    wcp_bus_cmd_close(&g_iap_cmd.bus_cmd, "disconnect", g_iap_cmd.ops.log_fn);
    iap_call_pps_reset(&g_iap_cmd, "disconnect", 1);
    iap_pps_cleanup(&g_iap_cmd.pps, g_iap_cmd.ops.pps_reader_stop, NULL);
    iap_comm_reset(&g_iap_cmd.comm, g_iap_cmd.ops.log_fn);
    iap_art_clear(&g_iap_cmd.art, "disconnect", 1, g_iap_cmd.ops.log_fn);
    iap_rgd_reset(&g_iap_cmd, "disconnect");
    iap_tel_lists_reset(&g_iap_cmd, "disconnect");
    g_iap_cmd.rgd = NULL;
    g_iap_cmd.tel_lists = NULL;
    if (tel_lists) {
        wcp_zero_mem(tel_lists, sizeof(*tel_lists));
        free(tel_lists);
    }
    if (rgd) {
        wcp_zero_mem(rgd, sizeof(*rgd));
        free(rgd);
    }
    if (proto) {
        wcp_iap_proto_destroy(proto);
        free(proto);
    }
    if (msg_buf) {
        wcp_zero_mem(msg_buf, WCP_IAP_CMD_RXQ_MAX_MSG);
        free(msg_buf);
    }

    pthread_mutex_lock(&g_iap_cmd.lock);
    void *sess = g_iap_cmd.session;
    uint32_t drops = g_iap_cmd.rxq.drops;
    uint32_t rx_cmds = g_iap_cmd.rx_cmds;
    uint32_t tx_cmds = g_iap_cmd.tx_cmds;
    uint32_t np_upds = g_iap_cmd.pps.np_upds;
    uint32_t comm_upds = g_iap_cmd.comm.upds;
    uint32_t art_upds = g_iap_cmd.art.upds;
    uint32_t rgd_upds = g_iap_cmd.rgd_upds;
    uint32_t lists_upds = g_iap_cmd.tel_lists_upds;
    uint32_t call_upds = g_iap_cmd.call_pps.upds;
    uint32_t tel_cmd_tx = g_iap_cmd.tel_cmd_tx;
    g_iap_cmd.art.upds = 0u;
    g_iap_cmd.art.none_upds = 0u;
    g_iap_cmd.rgd_upds = 0u;
    g_iap_cmd.rgd_first_logged = 0;
    g_iap_cmd.rgd_last_route_state = -1;
    g_iap_cmd.tel_lists_published = 0;
    g_iap_cmd.tel_lists_upds = 0u;
    g_iap_cmd.tel_lists_bus_err_logs = 0u;
    g_iap_cmd.has_iap_tz = 0;
    g_iap_cmd.iap_tz_sec = 0;
    g_iap_cmd.tel_lists_pub_tz_sec = 0;
    g_iap_cmd.tel_lists_defer_pending = 0;
    g_iap_cmd.tel_lists_defer_ticks = 0u;
    g_iap_cmd.tel_cmd_tx = 0u;
    g_iap_cmd.call_pps.upds = 0u;
    g_iap_cmd.session = NULL;
    g_iap_cmd.owner = NULL;
    wcp_iap_rxq_init(&g_iap_cmd.rxq);
    pthread_mutex_unlock(&g_iap_cmd.lock);

    if (sess && g_iap_cmd.ops.session_release_fn)
        g_iap_cmd.ops.session_release_fn(sess);

    if (g_iap_cmd.ops.log_fn)
        g_iap_cmd.ops.log_fn("IAP_CMD_STOP rx_cmds=%u tx_cmds=%u np_upds=%u comm_upds=%u art_upds=%u rgd_upds=%u lists_upds=%u call_upds=%u tel_cmds=%u drops=%u",
                             (unsigned)rx_cmds, (unsigned)tx_cmds,
                             (unsigned)np_upds, (unsigned)comm_upds,
                             (unsigned)art_upds, (unsigned)rgd_upds,
                             (unsigned)lists_upds, (unsigned)call_upds,
                             (unsigned)tel_cmd_tx, (unsigned)drops);
    return NULL;
}

void wcp_iap_cmd_init(const struct wcp_iap_cmd_ops *ops)
{
    pthread_mutex_lock(&g_iap_cmd.lock);
    if (ops)
        g_iap_cmd.ops = *ops;
    pthread_mutex_unlock(&g_iap_cmd.lock);
}

int wcp_iap_cmd_start(void *session, void *owner)
{
    if (!session)
        return WCP_kParamErr;
    wcp_iap_cmd_stop();

    pthread_mutex_lock(&g_iap_cmd.lock);
    g_iap_cmd.stop_req = 0;
    g_iap_cmd.session = session;
    g_iap_cmd.owner = owner;
    g_iap_cmd.rx_cmds = 0u;
    g_iap_cmd.tx_cmds = 0u;
    g_iap_cmd.tx_seq = 0u;
    g_iap_cmd.pps.pps_fd = -1;
    g_iap_cmd.pps.pps_activated = 0;
    g_iap_cmd.pps.np_upds = 0u;
    memset(&g_iap_cmd.pps.cur_np, 0, sizeof(g_iap_cmd.pps.cur_np));
    memset(&g_iap_cmd.comm, 0, sizeof(g_iap_cmd.comm));
    memset(&g_iap_cmd.call_pps, 0, sizeof(g_iap_cmd.call_pps));
    g_iap_cmd.call_pps.pps_fd = -1;
    g_iap_cmd.call_pps.cur.direction = 2u;
    g_iap_cmd.rgd_upds = 0u;
    g_iap_cmd.rgd_first_logged = 0;
    g_iap_cmd.rgd_last_route_state = -1;
    g_iap_cmd.tel_lists_published = 0;
    g_iap_cmd.tel_lists_upds = 0u;
    g_iap_cmd.tel_lists_bus_err_logs = 0u;
    g_iap_cmd.has_iap_tz = 0;
    g_iap_cmd.iap_tz_sec = 0;
    g_iap_cmd.tel_lists_pub_tz_sec = 0;
    g_iap_cmd.tel_lists_defer_pending = 0;
    g_iap_cmd.tel_lists_defer_ticks = 0u;
    g_iap_cmd.tel_cmd_tx = 0u;
    wcp_bus_cmd_init(&g_iap_cmd.bus_cmd);
    wcp_iap_rxq_init(&g_iap_cmd.rxq);
    if (g_iap_cmd.ops.session_retain_fn)
        g_iap_cmd.ops.session_retain_fn(session);
    if (pthread_create(&g_iap_cmd.thread, NULL, iap_cmd_main, NULL) == 0) {
        g_iap_cmd.running = 1;
        pthread_mutex_unlock(&g_iap_cmd.lock);
        if (g_iap_cmd.ops.log_fn)
            g_iap_cmd.ops.log_fn("IAP_CMD_START");
        return 0;
    }
    g_iap_cmd.session = NULL;
    g_iap_cmd.owner = NULL;
    pthread_mutex_unlock(&g_iap_cmd.lock);

    if (g_iap_cmd.ops.session_release_fn)
        g_iap_cmd.ops.session_release_fn(session);
    return WCP_kNoMemoryErr;
}

int wcp_iap_cmd_enqueue_rx(const uint8_t *data, size_t len)
{
    pthread_mutex_lock(&g_iap_cmd.lock);
    int rc = WCP_kStateErr;
    if (g_iap_cmd.running && !g_iap_cmd.stop_req)
        rc = wcp_iap_rxq_push(&g_iap_cmd.rxq, data, len);
    pthread_mutex_unlock(&g_iap_cmd.lock);
    return rc;
}

void wcp_iap_cmd_stop_for_owner(void *owner)
{
    pthread_mutex_lock(&g_iap_cmd.lock);
    int match = g_iap_cmd.running && (!owner || g_iap_cmd.owner == owner);
    pthread_mutex_unlock(&g_iap_cmd.lock);
    if (match)
        wcp_iap_cmd_stop();
}

void wcp_iap_cmd_stop(void)
{
    pthread_mutex_lock(&g_iap_cmd.lock);
    int was_running = g_iap_cmd.running;
    qnx_pthread_t th = g_iap_cmd.thread;
    g_iap_cmd.stop_req = 1;
    g_iap_cmd.running = 0;
    pthread_mutex_unlock(&g_iap_cmd.lock);

    if (was_running)
        (void)pthread_join(th, NULL);
}

#endif /* !WCP_HOST_TEST */
