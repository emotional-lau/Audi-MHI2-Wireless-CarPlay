#include "iap2_bt_ident.h"

static size_t ident_strlen(const char *s)
{
    size_t n = 0u;
    if (s == NULL)
        return 0u;
    while (s[n] != '\0')
        ++n;
    return n;
}

static int ident_streq_len(const char *a, size_t alen, const char *b)
{
    size_t blen = ident_strlen(b);
    if (alen != blen)
        return 0;
    for (size_t i = 0u; i < alen; ++i) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static void ident_copy_cstr(char *dst, size_t cap, const char *src, size_t slen)
{
    if (dst == NULL || cap == 0u || src == NULL)
        return;
    if (slen >= cap)
        return;
    for (size_t i = 0u; i < slen; ++i)
        dst[i] = src[i];
    dst[slen] = '\0';
}

static void ident_copy_lit(char *dst, size_t cap, const char *lit)
{
    ident_copy_cstr(dst, cap, lit, ident_strlen(lit));
}

static int ident_is_space(char c)
{
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static int ident_valid_printable(const char *s, size_t len)
{
    if (s == NULL || len == 0u)
        return 0;
    int has_nonspace = 0;
    for (size_t i = 0u; i < len; ++i) {
        unsigned char uc = (unsigned char)s[i];
        if (uc < 0x20u || uc == 0x7fu)
            return 0;
        if (uc != ' ' && uc != '\t')
            has_nonspace = 1;
    }
    return has_nonspace;
}

void p0916_bt_ident_cfg_defaults(struct p0916_bt_ident_cfg *cfg)
{
    if (cfg == NULL)
        return;
    volatile uint8_t *p = (volatile uint8_t *)cfg;
    for (size_t i = 0u; i < sizeof(*cfg); ++i)
        p[i] = 0u;
    ident_copy_lit(cfg->name, sizeof(cfg->name), "AUDI MMI");
    ident_copy_lit(cfg->model, sizeof(cfg->model), "CLU8P_MMX2_AU_CN_G21_013PROD");
    ident_copy_lit(cfg->manufacturer, sizeof(cfg->manufacturer), "AISIN");
    ident_copy_lit(cfg->serial, sizeof(cfg->serial), "Media_1.0.61.5");
    ident_copy_lit(cfg->fw_version, sizeof(cfg->fw_version), "CLU8P_MMX2_AU_CN_G21_013PROD");
    ident_copy_lit(cfg->hw_version, sizeof(cfg->hw_version), "1.0.0");
    ident_copy_lit(cfg->cur_lang, sizeof(cfg->cur_lang), "en");
    ident_copy_lit(cfg->sup_langs, sizeof(cfg->sup_langs), "en,fr");
}

void p0916_bt_ident_parse_iap2_cfg(const char *txt, size_t len, struct p0916_bt_ident_cfg *cfg)
{
    if (txt == NULL || len == 0u || cfg == NULL)
        return;
    size_t pos = 0u;
    if (len >= 3u &&
        (unsigned char)txt[0] == 0xefu &&
        (unsigned char)txt[1] == 0xbbu &&
        (unsigned char)txt[2] == 0xbfu) {
        pos = 3u;
    }

    int in_section = 0; /* 0=before section header, 1=[accessory], -1=other */
    while (pos < len) {
        size_t lstart = pos;
        while (pos < len && txt[pos] != '\n')
            ++pos;
        size_t lend = pos;
        if (pos < len && txt[pos] == '\n')
            ++pos;

        while (lstart < lend && ident_is_space(txt[lstart]))
            ++lstart;
        while (lend > lstart && ident_is_space(txt[lend - 1u]))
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
                while (sstart < send && ident_is_space(txt[sstart]))
                    ++sstart;
                while (send > sstart && ident_is_space(txt[send - 1u]))
                    --send;
                if (ident_streq_len(txt + sstart, send - sstart, "accessory")) {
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

        size_t eq_pos = lend;
        for (size_t i = lstart; i < lend; ++i) {
            if (txt[i] == '=') {
                eq_pos = i;
                break;
            }
        }
        if (eq_pos >= lend)
            continue;

        size_t kend = eq_pos;
        while (kend > lstart && ident_is_space(txt[kend - 1u]))
            --kend;
        size_t klen = kend - lstart;
        if (klen == 0u)
            continue;
        const char *kptr = txt + lstart;

        size_t vstart = eq_pos + 1u;
        size_t vend = lend;
        while (vstart < vend && ident_is_space(txt[vstart]))
            ++vstart;
        while (vend > vstart && ident_is_space(txt[vend - 1u]))
            --vend;
        if (vend - vstart >= 2u && txt[vstart] == '"' && txt[vend - 1u] == '"') {
            ++vstart;
            --vend;
        }
        size_t vlen = vend - vstart;
        const char *vptr = txt + vstart;
        if (!ident_valid_printable(vptr, vlen))
            continue;

        if (ident_streq_len(kptr, klen, "name"))
            ident_copy_cstr(cfg->name, sizeof(cfg->name), vptr, vlen);
        else if (ident_streq_len(kptr, klen, "model"))
            ident_copy_cstr(cfg->model, sizeof(cfg->model), vptr, vlen);
        else if (ident_streq_len(kptr, klen, "manufacturer"))
            ident_copy_cstr(cfg->manufacturer, sizeof(cfg->manufacturer), vptr, vlen);
        else if (ident_streq_len(kptr, klen, "serial"))
            ident_copy_cstr(cfg->serial, sizeof(cfg->serial), vptr, vlen);
        else if (ident_streq_len(kptr, klen, "firmware_version") || ident_streq_len(kptr, klen, "fw_version"))
            ident_copy_cstr(cfg->fw_version, sizeof(cfg->fw_version), vptr, vlen);
        else if (ident_streq_len(kptr, klen, "hardware_version") || ident_streq_len(kptr, klen, "hw_version"))
            ident_copy_cstr(cfg->hw_version, sizeof(cfg->hw_version), vptr, vlen);
        else if (ident_streq_len(kptr, klen, "current_language"))
            ident_copy_cstr(cfg->cur_lang, sizeof(cfg->cur_lang), vptr, vlen);
        else if (ident_streq_len(kptr, klen, "supported_languages"))
            ident_copy_cstr(cfg->sup_langs, sizeof(cfg->sup_langs), vptr, vlen);
    }
}

static size_t dio_skip_ws_and_comments(const char *txt, size_t len, size_t p)
{
    while (p < len) {
        if (ident_is_space(txt[p])) {
            ++p;
            continue;
        }
        if (txt[p] == '#') {
            while (p < len && txt[p] != '\n')
                ++p;
            continue;
        }
        break;
    }
    return p;
}

static int dio_read_json_string(const char *txt, size_t len, size_t *pos_io,
                                char *out, size_t cap, size_t *out_len)
{
    size_t p = *pos_io;
    if (p >= len || txt[p] != '"')
        return 0;
    ++p;
    size_t n = 0u;
    int overflow = 0;
    while (p < len) {
        char c = txt[p++];
        if (c == '"') {
            if (out != NULL && cap > 0u)
                out[n < cap ? n : cap - 1u] = '\0';
            if (out_len != NULL)
                *out_len = overflow ? cap : n;
            *pos_io = p;
            return !overflow;
        }
        if (c == '\r' || c == '\n')
            return 0;
        if (c == '\\') {
            if (p >= len)
                return 0;
            char esc = txt[p++];
            if (esc == '"' || esc == '\\' || esc == '/')
                c = esc;
            else
                return 0;
        }
        if (out != NULL) {
            if (n + 1u < cap)
                out[n++] = c;
            else
                overflow = 1;
        } else {
            ++n;
        }
    }
    return 0;
}

void p0916_bt_ident_parse_dio_json(const char *txt, size_t len, struct p0916_bt_ident_cfg *cfg)
{
    static const char k_obj_key[] = "accessoryIdentification";
    if (txt == NULL || len == 0u || cfg == NULL)
        return;

    size_t p = 0u;
    if (len >= 3u &&
        (unsigned char)txt[0] == 0xefu &&
        (unsigned char)txt[1] == 0xbbu &&
        (unsigned char)txt[2] == 0xbfu) {
        p = 3u;
    }

    size_t obj_open = 0u;
    while (p < len) {
        p = dio_skip_ws_and_comments(txt, len, p);
        if (p >= len)
            break;
        if (txt[p] == '"') {
            char kbuf[32];
            size_t klen = 0u;
            size_t next_p = p;
            if (dio_read_json_string(txt, len, &next_p, kbuf, sizeof(kbuf), &klen)) {
                p = dio_skip_ws_and_comments(txt, len, next_p);
                if (ident_streq_len(kbuf, klen, k_obj_key) && p < len && txt[p] == ':') {
                    p = dio_skip_ws_and_comments(txt, len, p + 1u);
                    if (p < len && txt[p] == '{') {
                        obj_open = p + 1u;
                        break;
                    }
                }
                continue;
            }
            /* Skip long or escaped string not matching our key */
            ++p;
            while (p < len && txt[p] != '"') {
                if (txt[p] == '\\' && p + 1u < len)
                    ++p;
                ++p;
            }
            if (p < len)
                ++p;
            continue;
        }
        ++p;
    }
    if (obj_open == 0u)
        return;

    p = obj_open;
    int depth = 1;
    while (p < len && depth > 0) {
        p = dio_skip_ws_and_comments(txt, len, p);
        if (p >= len)
            break;
        char c = txt[p];
        if (c == '{') {
            ++depth;
            ++p;
            continue;
        }
        if (c == '}') {
            --depth;
            ++p;
            continue;
        }
        if (c != '"') {
            ++p;
            continue;
        }

        if (depth != 1) {
            size_t next_p = p;
            if (dio_read_json_string(txt, len, &next_p, NULL, 0u, NULL)) {
                p = next_p;
            } else {
                ++p;
            }
            continue;
        }

        char key[32];
        size_t klen = 0u;
        size_t next_p = p;
        if (!dio_read_json_string(txt, len, &next_p, key, sizeof(key), &klen)) {
            size_t skip_p = p + 1u;
            while (skip_p < len && txt[skip_p] != '"') {
                if (txt[skip_p] == '\\' && skip_p + 1u < len)
                    ++skip_p;
                ++skip_p;
            }
            p = (skip_p < len) ? (skip_p + 1u) : len;
            continue;
        }
        p = dio_skip_ws_and_comments(txt, len, next_p);
        if (p >= len || txt[p] != ':')
            continue;
        p = dio_skip_ws_and_comments(txt, len, p + 1u);
        if (p >= len)
            break;
        if (txt[p] == '"') {
            char val[P0916_BT_IDENT_STR_MAX + 1u];
            size_t vlen = 0u;
            size_t val_end = p;
            int ok = dio_read_json_string(txt, len, &val_end, val, sizeof(val), &vlen);
            p = val_end;
            if (ok && ident_valid_printable(val, vlen)) {
                if (ident_streq_len(key, klen, "manufacturer"))
                    ident_copy_cstr(cfg->manufacturer, sizeof(cfg->manufacturer), val, vlen);
                else if (ident_streq_len(key, klen, "firmwareVersion"))
                    ident_copy_cstr(cfg->fw_version, sizeof(cfg->fw_version), val, vlen);
            }
        }
    }
}

int p0916_bt_mac_is_valid(const uint8_t mac[6])
{
    if (mac == NULL)
        return 0;
    unsigned or_all = 0u;
    unsigned and_all = 0xffu;
    for (size_t i = 0u; i < 6u; ++i) {
        or_all |= mac[i];
        and_all &= mac[i];
    }
    return or_all != 0u && and_all != 0xffu;
}

void p0916_bt_mac_lsb_to_msb(const uint8_t lsb[6], uint8_t msb[6])
{
    if (lsb == NULL || msb == NULL)
        return;
    for (size_t i = 0u; i < 6u; ++i)
        msb[i] = lsb[5u - i];
}

void p0916_bt_mac_format_line(const uint8_t msb[6], char out[18])
{
    static const char hex[] = "0123456789ABCDEF";
    if (msb == NULL || out == NULL)
        return;
    for (size_t i = 0u; i < 6u; ++i) {
        out[i * 3u] = hex[(msb[i] >> 4u) & 0xfu];
        out[i * 3u + 1u] = hex[msb[i] & 0xfu];
        out[i * 3u + 2u] = (i < 5u) ? ':' : '\n';
    }
}

struct ident_writer {
    uint8_t *ptr;
    size_t cap;
    size_t len;
    int ok;
};

static void writer_append_tlv(struct ident_writer *w, uint16_t pid,
                              const uint8_t *val, size_t vlen)
{
    if (!w->ok)
        return;
    size_t total = 4u + vlen;
    if (vlen > 0xfffbu || w->len + total > w->cap) {
        w->ok = 0;
        return;
    }
    uint8_t *dst = w->ptr + w->len;
    dst[0] = (uint8_t)((total >> 8u) & 0xffu);
    dst[1] = (uint8_t)(total & 0xffu);
    dst[2] = (uint8_t)((pid >> 8u) & 0xffu);
    dst[3] = (uint8_t)(pid & 0xffu);
    for (size_t i = 0u; i < vlen; ++i)
        dst[4u + i] = val[i];
    w->len += total;
}

static void writer_append_cstr(struct ident_writer *w, uint16_t pid, const char *s)
{
    if (!w->ok)
        return;
    size_t len = ident_strlen(s);
    if (!ident_valid_printable(s, len) || len > P0916_BT_IDENT_STR_MAX) {
        w->ok = 0;
        return;
    }
    writer_append_tlv(w, pid, (const uint8_t *)s, len + 1u);
}

size_t p0916_bt_ident_encode(const struct p0916_bt_ident_cfg *cfg,
                             const uint8_t bt_mac_msb[6],
                             const uint8_t *sent, size_t sent_len,
                             const uint8_t *recv, size_t recv_len,
                             uint8_t *out, size_t cap)
{
    if (cfg == NULL || out == NULL || cap < 64u || !p0916_bt_mac_is_valid(bt_mac_msb))
        return 0u;
    if ((sent_len > 0u && sent == NULL) || (recv_len > 0u && recv == NULL))
        return 0u;

    static const uint8_t k_pwr_cap = 0x00u;
    static const uint8_t k_pwr_cur[2] = { 0x00u, 0x00u };

    struct ident_writer w = { out, cap, 6u, 1 };
    writer_append_cstr(&w, 0u, cfg->name);
    writer_append_cstr(&w, 1u, cfg->model);
    writer_append_cstr(&w, 2u, cfg->manufacturer);
    writer_append_cstr(&w, 3u, cfg->serial);
    writer_append_cstr(&w, 4u, cfg->fw_version);
    writer_append_cstr(&w, 5u, cfg->hw_version);
    writer_append_tlv(&w, 6u, sent, sent_len);
    writer_append_tlv(&w, 7u, recv, recv_len);
    writer_append_tlv(&w, 8u, &k_pwr_cap, 1u);
    writer_append_tlv(&w, 9u, k_pwr_cur, sizeof(k_pwr_cur));

    const char *cur_lang = (cfg->cur_lang[0] != '\0') ? cfg->cur_lang : "en";
    writer_append_cstr(&w, 12u, cur_lang);
    if (!w.ok)
        return 0u;

    int wrote_lang = 0;
    const char *lp = cfg->sup_langs;
    while (lp != NULL && *lp != '\0' && w.ok) {
        while (*lp == ',' || ident_is_space(*lp))
            ++lp;
        if (*lp == '\0')
            break;
        const char *tok = lp;
        while (*lp != '\0' && *lp != ',')
            ++lp;
        const char *tend = lp;
        while (tend > tok && ident_is_space(tend[-1]))
            --tend;
        if (tend > tok) {
            size_t llen = (size_t)(tend - tok);
            if (llen > P0916_BT_IDENT_LANG_MAX || !ident_valid_printable(tok, llen))
                return 0u;
            char lbuf[P0916_BT_IDENT_LANG_MAX + 1u];
            ident_copy_cstr(lbuf, sizeof(lbuf), tok, llen);
            writer_append_cstr(&w, 13u, lbuf);
            wrote_lang = 1;
        }
    }
    if (!wrote_lang)
        writer_append_cstr(&w, 13u, cur_lang);
    if (!w.ok)
        return 0u;

    /* Param 17: BluetoothTransportComponent (ID=0, Name="Bluetooth", Supports iAP2, BT MAC MSB) */
    uint8_t bt_comp[48];
    struct ident_writer bw = { bt_comp, sizeof(bt_comp), 0u, 1 };
    static const uint8_t k_bt_id[2] = { 0x00u, 0x00u };
    writer_append_tlv(&bw, 0u, k_bt_id, sizeof(k_bt_id));
    writer_append_cstr(&bw, 1u, "Bluetooth");
    writer_append_tlv(&bw, 2u, NULL, 0u);
    writer_append_tlv(&bw, 3u, bt_mac_msb, 6u);
    if (!bw.ok)
        return 0u;
    writer_append_tlv(&w, 17u, bt_comp, bw.len);
    if (!w.ok)
        return 0u;

    /* Param 24: WirelessCarPlayTransportComponent (ID=1, Name="Wireless CarPlay", Supports iAP2) */
    uint8_t wcp_comp[48];
    struct ident_writer ww = { wcp_comp, sizeof(wcp_comp), 0u, 1 };
    static const uint8_t k_wcp_id[2] = { 0x00u, 0x01u };
    writer_append_tlv(&ww, 0u, k_wcp_id, sizeof(k_wcp_id));
    writer_append_cstr(&ww, 1u, "Wireless CarPlay");
    writer_append_tlv(&ww, 4u, NULL, 0u);
    if (!ww.ok || !w.ok)
        return 0u;
    writer_append_tlv(&w, 24u, wcp_comp, ww.len);
    if (!w.ok || w.len > 0xffffu)
        return 0u;

    out[0] = 0x40u;
    out[1] = 0x40u;
    out[2] = (uint8_t)((w.len >> 8u) & 0xffu);
    out[3] = (uint8_t)(w.len & 0xffu);
    out[4] = 0x1du;
    out[5] = 0x01u;
    return w.len;
}
