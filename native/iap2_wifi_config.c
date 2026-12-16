#include "iap2_link_checksum.h"
#include "wifi_config_ipc.h"

static void zero_bytes(volatile void *memory, size_t length)
{
    volatile uint8_t *bytes = memory;
    for (size_t i = 0; i < length; ++i)
        bytes[i] = 0;
}

static int valid_channel(uint8_t ch)
{
    if (ch >= 1u && ch <= 11u)
        return 1;
    switch (ch) {
    case 36u:
    case 40u:
    case 44u:
    case 48u:
    case 149u:
    case 153u:
    case 157u:
    case 161u:
        return 1;
    default:
        return 0;
    }
}

static int read_line(const uint8_t *raw, size_t raw_len, size_t *pos,
                     const uint8_t **start, size_t *len)
{
    size_t begin = *pos;
    size_t i = begin;
    while (i < raw_len && raw[i] != '\n')
        ++i;
    if (i >= raw_len)
        return 0;
    size_t end = i;
    if (end > begin && raw[end - 1] == '\r')
        --end;
    *start = raw + begin;
    *len = end - begin;
    *pos = i + 1;
    return 1;
}

static int parse_u8(const uint8_t *bytes, size_t len, uint8_t *out)
{
    if (len == 0 || len > 3u)
        return 0;
    unsigned value = 0;
    for (size_t i = 0; i < len; ++i) {
        if (bytes[i] < '0' || bytes[i] > '9')
            return 0;
        value = value * 10u + (unsigned)(bytes[i] - '0');
    }
    if (value > 255u)
        return 0;
    *out = (uint8_t)value;
    return 1;
}

static int parse_u16(const uint8_t *bytes, size_t len, uint16_t *out)
{
    if (len == 0 || len > 5u)
        return 0;
    uint32_t value = 0;
    for (size_t i = 0; i < len; ++i) {
        if (bytes[i] < '0' || bytes[i] > '9')
            return 0;
        value = value * 10u + (uint32_t)(bytes[i] - '0');
    }
    if (value == 0 || value > 65535u)
        return 0;
    *out = (uint16_t)value;
    return 1;
}

static int read_token_line(const uint8_t *raw, size_t raw_len, size_t *pos,
                           uint8_t *dst, size_t max_len, uint8_t *out_len)
{
    const uint8_t *line = NULL;
    size_t len = 0;
    if (!read_line(raw, raw_len, pos, &line, &len) || len == 0 || len > max_len)
        return 0;
    for (size_t i = 0; i < len; ++i) {
        if (line[i] <= 0x20u || line[i] >= 0x7fu)
            return 0;
        dst[i] = line[i];
    }
    dst[len] = 0u;
    *out_len = (uint8_t)len;
    return 1;
}

static void write_be16(uint8_t *dst, uint16_t value)
{
    dst[0] = (uint8_t)(value >> 8);
    dst[1] = (uint8_t)(value & 0xffu);
}

static void write_be32(uint8_t *dst, uint32_t value)
{
    dst[0] = (uint8_t)((value >> 24) & 0xffu);
    dst[1] = (uint8_t)((value >> 16) & 0xffu);
    dst[2] = (uint8_t)((value >> 8) & 0xffu);
    dst[3] = (uint8_t)(value & 0xffu);
}

static uint16_t read_be16(const uint8_t *src)
{
    return (uint16_t)(((uint16_t)src[0] << 8) | src[1]);
}

int p0916_wifi_cfg_parse(const uint8_t *raw, size_t raw_len, struct p0916_wifi_cfg *out)
{
    if (out == NULL)
        return 0;
    zero_bytes(out, sizeof *out);
    if (raw == NULL || raw_len == 0 || raw_len > P0916_WIFI_RAW_MAX)
        return 0;

    size_t pos = 0;
    const uint8_t *line = NULL;
    size_t len = 0;

    if (!read_line(raw, raw_len, &pos, &line, &len) || len != 5u ||
        line[0] != 'P' || line[1] != '0' || line[2] != '9' || line[3] != 'W' ||
        (line[4] != '1' && line[4] != '2'))
        goto fail;
    uint8_t has_wcp = (line[4] == '2') ? 1u : 0u;

    uint8_t sec = 0;
    if (!read_line(raw, raw_len, &pos, &line, &len) || !parse_u8(line, len, &sec) ||
        sec != P0916_WIFI_SEC_WPA_WPA2)
        goto fail;

    uint8_t ch = 0;
    if (!read_line(raw, raw_len, &pos, &line, &len) || !parse_u8(line, len, &ch) ||
        !valid_channel(ch))
        goto fail;

    if (!read_line(raw, raw_len, &pos, &line, &len) ||
        len == 0 || len > P0916_WIFI_SSID_MAX)
        goto fail;
    for (size_t i = 0; i < len; ++i) {
        if (line[i] < 0x20u || line[i] == 0x7fu)
            goto fail;
        out->ssid[i] = line[i];
    }
    out->ssid_len = (uint8_t)len;

    if (!read_line(raw, raw_len, &pos, &line, &len) ||
        len < P0916_WIFI_PASS_MIN || len > P0916_WIFI_PASS_MAX)
        goto fail;
    for (size_t i = 0; i < len; ++i) {
        if (line[i] < 0x20u || line[i] > 0x7eu)
            goto fail;
        out->pass[i] = line[i];
    }
    out->pass_len = (uint8_t)len;

    if (has_wcp) {
        if (!read_token_line(raw, raw_len, &pos, out->ip_addr, P0916_WCP_IP_MAX, &out->ip_len))
            goto fail;
        uint16_t port = 0;
        if (!read_line(raw, raw_len, &pos, &line, &len) || !parse_u16(line, len, &port))
            goto fail;
        out->airplay_port = port;
        if (!read_token_line(raw, raw_len, &pos, out->device_id, P0916_WCP_DEVID_MAX, &out->dev_id_len))
            goto fail;
        if (!read_token_line(raw, raw_len, &pos, out->pairing_id, P0916_WCP_PAIRID_MAX, &out->pairing_id_len))
            goto fail;
        if (!read_token_line(raw, raw_len, &pos, out->source_version, P0916_WCP_SRCVER_MAX, &out->srcver_len))
            goto fail;
        out->has_wcp_params = 1u;
    }

    /* Reject any trailing bytes beyond optional blank trailing newlines. */
    while (pos < raw_len) {
        if (raw[pos] != '\n' && raw[pos] != '\r')
            goto fail;
        ++pos;
    }

    out->security_type = sec;
    out->channel = ch;
    return 1;

fail:
    zero_bytes(out, sizeof *out);
    return 0;
}

size_t p0916_wifi_cfg_encode_5703(const struct p0916_wifi_cfg *cfg, uint8_t local_seq,
                                  uint8_t peer_seq, uint8_t session_id,
                                  uint8_t *out, size_t capacity)
{
    if (cfg == NULL || out == NULL || session_id == 0 ||
        cfg->security_type != P0916_WIFI_SEC_WPA_WPA2 || !valid_channel(cfg->channel) ||
        cfg->ssid_len == 0 || cfg->ssid_len > P0916_WIFI_SSID_MAX ||
        cfg->pass_len < P0916_WIFI_PASS_MIN || cfg->pass_len > P0916_WIFI_PASS_MAX)
        return 0;

    size_t ssid_param_len = 5u + cfg->ssid_len;
    size_t pass_param_len = 5u + cfg->pass_len;
    size_t csm_len = 6u + ssid_param_len + pass_param_len + 5u + 5u;
    size_t total = 9u + csm_len + 1u;
    if (total > capacity || total > P0916_WIFI_FRAME_CAP)
        return 0;

    out[0] = 0xffu;
    out[1] = 0x5au;
    write_be16(out + 2, (uint16_t)total);
    out[4] = 0x40u;
    out[5] = local_seq;
    out[6] = peer_seq;
    out[7] = session_id;
    out[8] = checksum(out, 8);

    uint8_t *msg = out + 9;
    size_t at = 0;
    msg[at++] = 0x40u;
    msg[at++] = 0x40u;
    write_be16(msg + at, (uint16_t)csm_len);
    at += 2u;
    msg[at++] = 0x57u;
    msg[at++] = 0x03u;

    /* Param 1: SSID (UTF-8 NUL-terminated) */
    write_be16(msg + at, (uint16_t)ssid_param_len);
    write_be16(msg + at + 2, 1u);
    at += 4u;
    for (size_t i = 0; i < cfg->ssid_len; ++i)
        msg[at++] = cfg->ssid[i];
    msg[at++] = 0u;

    /* Param 2: Passphrase (UTF-8 NUL-terminated) */
    write_be16(msg + at, (uint16_t)pass_param_len);
    write_be16(msg + at + 2, 2u);
    at += 4u;
    for (size_t i = 0; i < cfg->pass_len; ++i)
        msg[at++] = cfg->pass[i];
    msg[at++] = 0u;

    /* Param 3: SecurityType (u8 = 2 for WPA/WPA2) */
    write_be16(msg + at, 5u);
    write_be16(msg + at + 2, 3u);
    msg[at + 4] = cfg->security_type;
    at += 5u;

    /* Param 4: Channel (u8) */
    write_be16(msg + at, 5u);
    write_be16(msg + at + 2, 4u);
    msg[at + 4] = cfg->channel;
    at += 5u;

    out[9u + csm_len] = checksum(msg, csm_len);
    return total;
}

static size_t append_cstr_tlv(uint8_t *dst, uint16_t id, const uint8_t *bytes, uint8_t len)
{
    size_t plen = 5u + len;
    write_be16(dst, (uint16_t)plen);
    write_be16(dst + 2, id);
    for (size_t i = 0; i < len; ++i)
        dst[4u + i] = bytes[i];
    dst[4u + len] = 0u;
    return plen;
}

size_t p0916_carplay_encode_4301_full(const struct p0916_wifi_cfg *cfg, uint8_t local_seq,
                                      uint8_t peer_seq, uint8_t session_id,
                                      uint8_t *out, size_t capacity)
{
    if (out == NULL || session_id == 0)
        return 0;

    if (cfg == NULL || !cfg->has_wcp_params) {
        if (capacity < P0916_CARPLAY_START_FRAME_SIZE)
            return 0;
        out[0] = 0xffu;
        out[1] = 0x5au;
        write_be16(out + 2, (uint16_t)P0916_CARPLAY_START_FRAME_SIZE);
        out[4] = 0x40u;
        out[5] = local_seq;
        out[6] = peer_seq;
        out[7] = session_id;
        out[8] = checksum(out, 8);

        uint8_t *msg = out + 9;
        msg[0] = 0x40u;
        msg[1] = 0x40u;
        msg[2] = 0x00u;
        msg[3] = 0x06u;
        msg[4] = 0x43u;
        msg[5] = 0x01u;
        out[15] = checksum(msg, 6);
        return P0916_CARPLAY_START_FRAME_SIZE;
    }

    if (cfg->security_type != P0916_WIFI_SEC_WPA_WPA2 || !valid_channel(cfg->channel) ||
        cfg->ssid_len == 0 || cfg->ssid_len > P0916_WIFI_SSID_MAX ||
        cfg->pass_len < P0916_WIFI_PASS_MIN || cfg->pass_len > P0916_WIFI_PASS_MAX ||
        cfg->ip_len == 0 || cfg->ip_len > P0916_WCP_IP_MAX ||
        cfg->airplay_port == 0 ||
        cfg->dev_id_len == 0 || cfg->dev_id_len > P0916_WCP_DEVID_MAX ||
        cfg->pairing_id_len == 0 || cfg->pairing_id_len > P0916_WCP_PAIRID_MAX ||
        cfg->srcver_len == 0 || cfg->srcver_len > P0916_WCP_SRCVER_MAX)
        return 0;

    size_t grp_inner = (5u + cfg->ssid_len) + (5u + cfg->pass_len) + 5u + (5u + cfg->ip_len) + 5u;
    size_t grp_len = 4u + grp_inner;
    size_t port_len = 8u;
    size_t dev_len = 5u + cfg->dev_id_len;
    size_t pair_len = 5u + cfg->pairing_id_len;
    size_t ver_len = 5u + cfg->srcver_len;
    size_t csm_len = 6u + grp_len + port_len + dev_len + pair_len + ver_len;
    size_t total = 9u + csm_len + 1u;
    if (total > capacity || total > P0916_CARPLAY_START_FRAME_CAP)
        return 0;

    out[0] = 0xffu;
    out[1] = 0x5au;
    write_be16(out + 2, (uint16_t)total);
    out[4] = 0x40u;
    out[5] = local_seq;
    out[6] = peer_seq;
    out[7] = session_id;
    out[8] = checksum(out, 8);

    uint8_t *msg = out + 9;
    size_t at = 0;
    msg[at++] = 0x40u;
    msg[at++] = 0x40u;
    write_be16(msg + at, (uint16_t)csm_len);
    at += 2u;
    msg[at++] = 0x43u;
    msg[at++] = 0x01u;

    /* Param 1: CarPlayStartSessionWirelessAttributes group */
    write_be16(msg + at, (uint16_t)grp_len);
    write_be16(msg + at + 2u, 1u);
    at += 4u;
    at += append_cstr_tlv(msg + at, 0u, cfg->ssid, cfg->ssid_len);
    at += append_cstr_tlv(msg + at, 1u, cfg->pass, cfg->pass_len);
    write_be16(msg + at, 5u);
    write_be16(msg + at + 2u, 2u);
    msg[at + 4u] = cfg->channel;
    at += 5u;
    at += append_cstr_tlv(msg + at, 3u, cfg->ip_addr, cfg->ip_len);
    write_be16(msg + at, 5u);
    write_be16(msg + at + 2u, 4u);
    msg[at + 4u] = cfg->security_type;
    at += 5u;

    /* Param 2: port (u32 BE) */
    write_be16(msg + at, 8u);
    write_be16(msg + at + 2u, 2u);
    write_be32(msg + at + 4u, (uint32_t)cfg->airplay_port);
    at += 8u;

    /* Param 3: deviceIdentifier (str) */
    at += append_cstr_tlv(msg + at, 3u, cfg->device_id, cfg->dev_id_len);
    /* Param 4: publicKey / persistent pairing identity pi (str) */
    at += append_cstr_tlv(msg + at, 4u, cfg->pairing_id, cfg->pairing_id_len);
    /* Param 5: sourceVersion (str) */
    at += append_cstr_tlv(msg + at, 5u, cfg->source_version, cfg->srcver_len);

    out[9u + csm_len] = checksum(msg, csm_len);
    return total;
}

size_t p0916_carplay_encode_4301(uint8_t local_seq, uint8_t peer_seq, uint8_t session_id,
                                 uint8_t *out, size_t capacity)
{
    return p0916_carplay_encode_4301_full(NULL, local_seq, peer_seq, session_id, out, capacity);
}

int p0916_parse_wcp_update_4e0d(const uint8_t *message, size_t length, uint32_t *status_out)
{
    if (message == NULL || status_out == NULL || length < 6u)
        return 0;
    if (message[0] != 0x40u || message[1] != 0x40u ||
        read_be16(message + 2) != length || read_be16(message + 4) != 0x4e0du)
        return 0;

    for (size_t off = 6u; off + 4u <= length;) {
        uint16_t plen = read_be16(message + off);
        uint16_t pid = read_be16(message + off + 2);
        if (plen < 4u || plen > length - off)
            return 0;
        if (pid == 0u && plen == 5u) {
            *status_out = message[off + 4];
            return 1;
        }
        off += plen;
    }
    return 0;
}

int p0916_parse_carplay_avail_4300(const uint8_t *message, size_t length, uint32_t *wireless_avail_out)
{
    if (message == NULL || wireless_avail_out == NULL || length < 6u)
        return 0;
    if (message[0] != 0x40u || message[1] != 0x40u ||
        read_be16(message + 2) != length || read_be16(message + 4) != 0x4300u)
        return 0;

    for (size_t off = 6u; off + 4u <= length;) {
        uint16_t plen = read_be16(message + off);
        uint16_t pid = read_be16(message + off + 2);
        if (plen < 4u || plen > length - off)
            return 0;
        if (pid == 1u) {
            if (plen == 5u) {
                *wireless_avail_out = message[off + 4] != 0u ? 1u : 0u;
                return 1;
            }
            const uint8_t *grp = message + off;
            for (size_t sub = 4u; sub + 4u <= plen;) {
                uint16_t slen = read_be16(grp + sub);
                uint16_t sid = read_be16(grp + sub + 2);
                if (slen < 4u || slen > plen - sub)
                    return 0;
                if (sid == 0u && slen == 5u) {
                    *wireless_avail_out = grp[sub + 4] != 0u ? 1u : 0u;
                    return 1;
                }
                sub += slen;
            }
            return 0;
        }
        off += plen;
    }
    return 0;
}

static size_t peer_name_emit_space(char *out, size_t limit, size_t n, int *prev_space)
{
    if (n > 0u && !(*prev_space) && n + 1u <= limit) {
        out[n++] = ' ';
        *prev_space = 1;
    }
    return n;
}

static int is_utf8_cont(uint8_t b)
{
    return (b & 0xc0u) == 0x80u;
}

size_t p0916_parse_device_name_4e09(const uint8_t *message, size_t length, char *out, size_t out_cap)
{
    if (out != NULL && out_cap > 0u)
        out[0] = '\0';
    if (message == NULL || out == NULL || out_cap < 2u || length < 6u)
        return 0u;
    if (message[0] != 0x40u || message[1] != 0x40u ||
        read_be16(message + 2) != length || read_be16(message + 4) != 0x4e09u)
        return 0u;

    const uint8_t *raw = NULL;
    size_t raw_len = 0u;
    for (size_t off = 6u; off + 4u <= length;) {
        uint16_t plen = read_be16(message + off);
        uint16_t pid = read_be16(message + off + 2);
        if (plen < 4u || plen > length - off)
            return 0u;
        if (pid == 0u) {
            raw = message + off + 4u;
            raw_len = (size_t)(plen - 4u);
            break;
        }
        off += plen;
    }
    if (raw == NULL || raw_len == 0u)
        return 0u;
    while (raw_len > 0u && raw[raw_len - 1u] == 0u)
        --raw_len;

    size_t limit = out_cap - 1u;
    if (limit > P0916_PEER_NAME_MAX)
        limit = P0916_PEER_NAME_MAX;
    size_t n = 0u;
    int prev_space = 0;

    for (size_t i = 0u; i < raw_len && n < limit;) {
        uint8_t b0 = raw[i];
        if (b0 < 0x80u) {
            ++i;
            if (b0 == ' ' || b0 == '\t' || b0 == '\r' || b0 == '\n') {
                n = peer_name_emit_space(out, limit, n, &prev_space);
            } else if (b0 > 0x20u && b0 < 0x7fu) {
                out[n++] = (char)b0;
                prev_space = 0;
            }
            continue;
        }
        if ((b0 & 0xe0u) == 0xc0u) {
            if (i + 1u >= raw_len || b0 < 0xc2u || !is_utf8_cont(raw[i + 1u])) {
                ++i;
                continue;
            }
            uint8_t b1 = raw[i + 1u];
            i += 2u;
            if (b0 == 0xc2u && b1 == 0xa0u) {
                n = peer_name_emit_space(out, limit, n, &prev_space);
                continue;
            }
            if (b0 == 0xc2u && ((b1 >= 0x80u && b1 <= 0x9fu) || b1 == 0xadu))
                continue;
            if (n + 2u > limit)
                break;
            out[n++] = (char)b0;
            out[n++] = (char)b1;
            prev_space = 0;
            continue;
        }
        if ((b0 & 0xf0u) == 0xe0u) {
            if (i + 2u >= raw_len || !is_utf8_cont(raw[i + 1u]) || !is_utf8_cont(raw[i + 2u])) {
                ++i;
                continue;
            }
            uint8_t b1 = raw[i + 1u];
            uint8_t b2 = raw[i + 2u];
            if ((b0 == 0xe0u && b1 < 0xa0u) || (b0 == 0xedu && b1 >= 0xa0u)) {
                i += 3u;
                continue;
            }
            i += 3u;
            if (b0 == 0xe2u && b1 == 0x80u) {
                if (b2 == 0x98u || b2 == 0x99u) {
                    if (n + 1u > limit)
                        break;
                    out[n++] = '\'';
                    prev_space = 0;
                    continue;
                }
                if (b2 == 0x9cu || b2 == 0x9du) {
                    if (n + 1u > limit)
                        break;
                    out[n++] = '"';
                    prev_space = 0;
                    continue;
                }
                if (b2 >= 0x80u && b2 <= 0x8au) {
                    n = peer_name_emit_space(out, limit, n, &prev_space);
                    continue;
                }
                if ((b2 >= 0x8bu && b2 <= 0x8fu) || (b2 >= 0xaau && b2 <= 0xaeu))
                    continue;
            }
            if ((b0 == 0xe3u && b1 == 0x80u && b2 == 0x80u) ||
                (b0 == 0xe2u && b1 == 0x80u && b2 == 0xafu)) {
                n = peer_name_emit_space(out, limit, n, &prev_space);
                continue;
            }
            if ((b0 == 0xefu && b1 == 0xbbu && b2 == 0xbfu) ||
                (b0 == 0xefu && b1 == 0xb8u && b2 >= 0x80u && b2 <= 0x8fu) ||
                (b0 == 0xe2u && b1 == 0x81u && b2 >= 0xa0u && b2 <= 0xafu)) {
                continue;
            }
            if (n + 3u > limit)
                break;
            out[n++] = (char)b0;
            out[n++] = (char)b1;
            out[n++] = (char)b2;
            prev_space = 0;
            continue;
        }
        if ((b0 & 0xf8u) == 0xf0u) {
            if (i + 3u < raw_len && b0 <= 0xf4u &&
                is_utf8_cont(raw[i + 1u]) && is_utf8_cont(raw[i + 2u]) && is_utf8_cont(raw[i + 3u])) {
                i += 4u; /* Skip 4-byte emoji cleanly */
            } else {
                ++i;
            }
            continue;
        }
        ++i;
    }

    while (n > 0u && out[n - 1u] == ' ')
        --n;
    out[n] = '\0';
    return n;
}
