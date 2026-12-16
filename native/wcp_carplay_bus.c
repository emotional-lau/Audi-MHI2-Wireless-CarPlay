#include "wcp_carplay_bus.h"
#include "wcp_iap_channel.h"

static uint16_t bus_read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t bus_read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void bus_write_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static void bus_write_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)((v >> 24) & 0xffu);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

static void bus_copy_sanitized_line(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t out_n = 0u;
    for (size_t i = 0u; src[i] != '\0' && out_n + 1u < cap; ++i) {
        char c = src[i];
        if (c == '\r' || c == '\n')
            c = ' ';
        dst[out_n++] = c;
    }
    dst[out_n] = '\0';
}

int wcp_bus_encode_frame(uint32_t seq, uint16_t type, uint8_t flags,
                         const uint8_t *payload, size_t payload_len,
                         uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!out || !out_len || (!payload && payload_len > 0u))
        return WCP_kParamErr;
    if (payload_len > WCP_BUS_MAX_PAYLOAD)
        return WCP_kSizeErr;
    if (out_cap < WCP_BUS_HDR_LEN + payload_len)
        return WCP_kNoMemoryErr;

    bus_write_be32(out + 0u, WCP_BUS_MAGIC);
    bus_write_be32(out + 4u, seq);
    bus_write_be16(out + 8u, type);
    out[10] = flags;
    out[11] = 0x00u;
    bus_write_be32(out + 12u, (uint32_t)payload_len);
    if (payload_len > 0u)
        memcpy(out + WCP_BUS_HDR_LEN, payload, payload_len);
    *out_len = WCP_BUS_HDR_LEN + payload_len;
    return 0;
}

size_t wcp_bus_format_hello(int pid, char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return 0u;
    out[0] = '\0';
    int n = snprintf(out, out_cap, "who:s:wcp_hook\npid:n:%d\n", pid);
    if (n <= 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

size_t wcp_bus_format_client_role(int pid, char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return 0u;
    out[0] = '\0';
    int n = snprintf(out, out_cap, "@client\nrole:s:mm-ipod\npid:n:%d\n", pid);
    if (n <= 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

static int32_t bus_clamp_tz_sec(int32_t sec)
{
    if (sec > 50400)
        return 50400;
    if (sec < -43200)
        return -43200;
    return sec;
}

int wcp_bus_parse_tz_env_str(const char *env, int32_t *offset_sec_out)
{
    if (!env || env[0] == '\0')
        return 0;
    const char *p = env;
    int neg = 0;
    if (*p == '-') {
        neg = 1;
        ++p;
    } else if (*p == '+') {
        ++p;
    }
    if (*p < '0' || *p > '9')
        return 0;
    int32_t v = 0;
    while (*p >= '0' && *p <= '9') {
        int32_t d = (int32_t)(*p - '0');
        if (v > (50400 - d) / 10) {
            v = 50400;
            while (*p >= '0' && *p <= '9')
                ++p;
            break;
        }
        v = v * 10 + d;
        ++p;
    }
    if (*p != '\0')
        return 0;
    if (offset_sec_out)
        *offset_sec_out = bus_clamp_tz_sec(neg ? -v : v);
    return 1;
}

int32_t wcp_bus_resolve_tz_offset(const char *env, int has_dynamic, int32_t dynamic_sec)
{
    int32_t env_sec = 0;
    if (wcp_bus_parse_tz_env_str(env, &env_sec))
        return env_sec;
    if (has_dynamic)
        return bus_clamp_tz_sec(dynamic_sec);
    return bus_clamp_tz_sec((int32_t)WCP_BUS_DEFAULT_TZ_OFFSET_SEC);
}

void wcp_bus_cmd_rx_init(struct wcp_bus_cmd_rx *rx)
{
    if (!rx)
        return;
    memset(rx, 0, sizeof(*rx));
}

int wcp_bus_cmd_rx_feed(struct wcp_bus_cmd_rx *rx, const uint8_t *data, size_t len,
                        wcp_bus_cmd_frame_fn cb, void *ctx)
{
    if (!rx || (!data && len > 0u))
        return WCP_kParamErr;
    size_t off = 0u;
    while (off < len) {
        if (rx->hdr_pos < WCP_BUS_HDR_LEN) {
            size_t take = WCP_BUS_HDR_LEN - rx->hdr_pos;
            if (take > len - off)
                take = len - off;
            memcpy(rx->hdr + rx->hdr_pos, data + off, take);
            rx->hdr_pos += take;
            off += take;
            if (rx->hdr_pos < WCP_BUS_HDR_LEN)
                break;

            uint32_t magic = bus_read_be32(rx->hdr + 0u);
            if (magic != WCP_BUS_MAGIC) {
                wcp_bus_cmd_rx_init(rx);
                return WCP_kMalformedErr;
            }
            rx->cur_type = bus_read_be16(rx->hdr + 8u);
            rx->cur_flags = rx->hdr[10];
            rx->cur_len = bus_read_be32(rx->hdr + 12u);
            if (rx->cur_len > WCP_BUS_MAX_PAYLOAD) {
                wcp_bus_cmd_rx_init(rx);
                return WCP_kSizeErr;
            }
            rx->pay_pos = 0u;
            if (rx->cur_len == 0u) {
                if (cb)
                    cb(ctx, rx->cur_type, rx->cur_flags, NULL, 0u);
                rx->hdr_pos = 0u;
            }
        } else {
            uint32_t rem = rx->cur_len - rx->pay_pos;
            size_t take = len - off;
            if (take > (size_t)rem)
                take = (size_t)rem;
            if (rx->cur_len <= WCP_BUS_CMD_RX_BUF_MAX && take > 0u)
                memcpy(rx->pay + rx->pay_pos, data + off, take);
            rx->pay_pos += (uint32_t)take;
            off += take;
            if (rx->pay_pos == rx->cur_len) {
                if (rx->cur_len <= WCP_BUS_CMD_RX_BUF_MAX && cb)
                    cb(ctx, rx->cur_type, rx->cur_flags, rx->pay, (size_t)rx->cur_len);
                rx->hdr_pos = 0u;
                rx->cur_type = 0u;
                rx->cur_flags = 0u;
                rx->cur_len = 0u;
                rx->pay_pos = 0u;
            }
        }
    }
    return 0;
}

size_t wcp_bus_format_tel_comm(const struct wcp_iap_comm *comm, char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return 0u;
    out[0] = '\0';

    int sig = (comm && comm->has_signal) ? (int)comm->signal : -1;
    int reg = (comm && comm->has_reg) ? (int)comm->reg : -1;
    const char *air = (comm && comm->has_airplane && comm->airplane) ? "true" : "false";
    char carrier[WCP_IAP_CARRIER_MAX];
    if (comm && comm->has_carrier)
        bus_copy_sanitized_line(carrier, sizeof(carrier), comm->carrier);
    else
        carrier[0] = '\0';

    int n = snprintf(out, out_cap,
                     "@telephony_comm\n"
                     "signal:n:%d\n"
                     "registration:n:%d\n"
                     "airplane:b:%s\n"
                     "carrier:s:%s\n",
                     sig, reg, air, carrier);
    if (n <= 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

static int bus_append_fmt(char *out, size_t out_cap, size_t *pos_io, const char *fmt, ...);

size_t wcp_bus_format_tel_lists_tz(const struct wcp_iap_tel_lists *lists, int32_t tz_offset_sec,
                                  char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return 0u;
    out[0] = '\0';
    size_t pos = 0u;

    if (tz_offset_sec > 50400)
        tz_offset_sec = 50400;
    else if (tz_offset_sec < -43200)
        tz_offset_sec = -43200;

    unsigned rn = lists ? (unsigned)lists->recents.count : 0u;
    if (rn > WCP_TEL_LIST_MAX)
        rn = WCP_TEL_LIST_MAX;
    if (!bus_append_fmt(out, out_cap, &pos, "@telephony\nr.n:n:%u\n", rn))
        goto fail;

    for (unsigned i = 0u; i < rn; ++i) {
        const struct wcp_iap_tel_entry *e = &lists->recents.items[i];
        char clean_a[WCP_TEL_STR_MAX];
        char clean_b[WCP_TEL_STR_MAX];
        bus_copy_sanitized_line(clean_a, sizeof(clean_a), e->a);
        bus_copy_sanitized_line(clean_b, sizeof(clean_b), e->b);
        uint64_t ts = e->ts;
        if (ts > 0ULL && tz_offset_sec != 0) {
            if (tz_offset_sec > 0) {
                ts += (uint64_t)(uint32_t)tz_offset_sec;
            } else {
                uint64_t sub = (uint64_t)(uint32_t)(-tz_offset_sec);
                ts = (ts > sub) ? (ts - sub) : 0ULL;
            }
        }
        if (!bus_append_fmt(out, out_cap, &pos,
                            "r.%u.a:s:%s\n"
                            "r.%u.b:s:%s\n"
                            "r.%u.type:n:%u\n"
                            "r.%u.ts:n:%llu\n"
                            "r.%u.occ:n:%u\n",
                            i, clean_a,
                            i, clean_b,
                            i, (unsigned)e->type,
                            i, (unsigned long long)ts,
                            i, (unsigned)e->occ))
            goto fail;
    }

    unsigned fn = lists ? (unsigned)lists->favorites.count : 0u;
    if (fn > WCP_TEL_LIST_MAX)
        fn = WCP_TEL_LIST_MAX;
    if (!bus_append_fmt(out, out_cap, &pos, "f.n:n:%u\n", fn))
        goto fail;

    for (unsigned i = 0u; i < fn; ++i) {
        const struct wcp_iap_tel_entry *e = &lists->favorites.items[i];
        char clean_a[WCP_TEL_STR_MAX];
        char clean_b[WCP_TEL_STR_MAX];
        bus_copy_sanitized_line(clean_a, sizeof(clean_a), e->a);
        bus_copy_sanitized_line(clean_b, sizeof(clean_b), e->b);
        if (!bus_append_fmt(out, out_cap, &pos,
                            "f.%u.a:s:%s\n"
                            "f.%u.b:s:%s\n",
                            i, clean_a,
                            i, clean_b))
            goto fail;
    }

    return pos;

fail:
    out[0] = '\0';
    return 0u;
}

size_t wcp_bus_format_tel_lists(const struct wcp_iap_tel_lists *lists, char *out, size_t out_cap)
{
    return wcp_bus_format_tel_lists_tz(lists, 0, out, out_cap);
}

size_t wcp_bus_format_coverart(uint32_t crc, const char *path, char *out, size_t out_cap)
{
    if (!out || out_cap == 0u || !path || path[0] == '\0' || crc == 0u)
        return 0u;
    out[0] = '\0';
    char clean_path[WCP_BUS_TEXT_MAX];
    bus_copy_sanitized_line(clean_path, sizeof(clean_path), path);
    int n = snprintf(out, out_cap, "crc:n:%u\npath:s:%s\n", (unsigned)crc, clean_path);
    if (n <= 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

size_t wcp_bus_format_coverart_none(const char *reason, char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return 0u;
    out[0] = '\0';
    char clean_reason[128];
    bus_copy_sanitized_line(clean_reason, sizeof(clean_reason), reason ? reason : "none");
    int n = snprintf(out, out_cap, "reason:s:%s\n", clean_reason);
    if (n <= 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

static int bus_append_fmt(char *out, size_t out_cap, size_t *pos_io, const char *fmt, ...)
{
    if (!out || !pos_io || *pos_io >= out_cap)
        return 0;
    size_t pos = *pos_io;
    size_t rem = out_cap - pos;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out + pos, rem, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= rem)
        return 0;
    *pos_io = pos + (size_t)n;
    return 1;
}

static int bus_append_sanitized_kv(char *out, size_t out_cap, size_t *pos_io,
                                   const char *key, const char *val)
{
    char clean[WCP_RGD_STR_MAX];
    bus_copy_sanitized_line(clean, sizeof(clean), val ? val : "");
    return bus_append_fmt(out, out_cap, pos_io, "%s:s:%s\n", key, clean);
}

static int bus_append_i16_csv(char *out, size_t out_cap, size_t *pos_io,
                              const int16_t *vals, unsigned cnt)
{
    for (unsigned i = 0u; i < cnt; ++i) {
        if (!bus_append_fmt(out, out_cap, pos_io, "%s%d", (i > 0u) ? "," : "", (int)vals[i]))
            return 0;
    }
    return 1;
}

size_t wcp_bus_format_rgd_clear(const char *reason, char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return 0u;
    out[0] = '\0';
    char clean_reason[128];
    bus_copy_sanitized_line(clean_reason, sizeof(clean_reason),
                            (reason && reason[0]) ? reason : "disconnect");
    int n = snprintf(out, out_cap,
                     "@routeguidance\n"
                     "route_state:n:0\n"
                     "maneuver_count:n:0\n"
                     "disconnect_reason:s:%s\n",
                     clean_reason);
    if (n <= 0 || (size_t)n >= out_cap) {
        out[0] = '\0';
        return 0u;
    }
    return (size_t)n;
}

size_t wcp_bus_format_rgd_snapshot(const struct wcp_iap_rgd_state *rgd, char *out, size_t out_cap)
{
    if (!rgd || !out || out_cap == 0u)
        return 0u;
    out[0] = '\0';
    size_t pos = 0u;

    if (!bus_append_fmt(out, out_cap, &pos, "@routeguidance\n"))
        goto fail;

    unsigned route_state = rgd->has_route_state ? (unsigned)rgd->route_state : 0u;
    if (!bus_append_fmt(out, out_cap, &pos, "route_state:n:%u\n", route_state))
        goto fail;
    if (rgd->has_maneuver_state &&
        !bus_append_fmt(out, out_cap, &pos, "maneuver_state:n:%u\n", (unsigned)rgd->maneuver_state))
        goto fail;
    if (rgd->has_dist_dest &&
        !bus_append_fmt(out, out_cap, &pos, "dist_dest_m:n:%u\n", (unsigned)rgd->dist_dest_m))
        goto fail;
    if (rgd->has_dist_maneuver &&
        !bus_append_fmt(out, out_cap, &pos, "dist_maneuver_m:n:%u\n", (unsigned)rgd->dist_maneuver_m))
        goto fail;
    if (rgd->has_eta &&
        !bus_append_fmt(out, out_cap, &pos, "eta_seconds:n:%llu\n", (unsigned long long)rgd->eta_seconds))
        goto fail;
    if (rgd->has_time_remaining &&
        !bus_append_fmt(out, out_cap, &pos, "time_remaining_seconds:n:%llu\n",
                        (unsigned long long)rgd->time_remaining_seconds))
        goto fail;
    if (rgd->has_current_road &&
        !bus_append_sanitized_kv(out, out_cap, &pos, "current_road", rgd->current_road))
        goto fail;
    if (rgd->has_destination &&
        !bus_append_sanitized_kv(out, out_cap, &pos, "destination", rgd->destination))
        goto fail;
    if (rgd->has_dist_dest_units &&
        !bus_append_fmt(out, out_cap, &pos, "dist_dest_units:n:%u\n", (unsigned)rgd->dist_dest_units))
        goto fail;
    if (rgd->has_dist_maneuver_units &&
        !bus_append_fmt(out, out_cap, &pos, "dist_maneuver_units:n:%u\n", (unsigned)rgd->dist_maneuver_units))
        goto fail;
    if (rgd->has_dist_dest_str &&
        !bus_append_sanitized_kv(out, out_cap, &pos, "dist_dest_str", rgd->dist_dest_str))
        goto fail;
    if (rgd->has_dist_maneuver_str &&
        !bus_append_sanitized_kv(out, out_cap, &pos, "dist_maneuver_str", rgd->dist_maneuver_str))
        goto fail;

    if (rgd->has_lane_guidance_idx) {
        int lg_slot = wcp_rgd_find_lane_slot(rgd, rgd->lane_guidance_index);
        if (!bus_append_fmt(out, out_cap, &pos,
                            "lane_guidance_index:n:%u\n"
                            "lane_guidance_slot:n:%d\n",
                            (unsigned)rgd->lane_guidance_index, lg_slot))
            goto fail;
    }
    if (rgd->has_lane_guidance_total &&
        !bus_append_fmt(out, out_cap, &pos, "lane_guidance_total:n:%u\n", (unsigned)rgd->lane_guidance_total))
        goto fail;
    if (rgd->has_lane_guidance_showing &&
        !bus_append_fmt(out, out_cap, &pos, "lane_guidance_showing:n:%u\n", (unsigned)rgd->lane_guidance_showing))
        goto fail;
    if (rgd->has_source_name &&
        !bus_append_sanitized_kv(out, out_cap, &pos, "source_name", rgd->source_name))
        goto fail;
    if (rgd->has_source_supports_rg &&
        !bus_append_fmt(out, out_cap, &pos, "source_supports_rg:n:%u\n", (unsigned)rgd->source_supports_rg))
        goto fail;
    if (rgd->has_visible_in_app &&
        !bus_append_fmt(out, out_cap, &pos, "visible_in_app:n:%u\n", (unsigned)rgd->visible_in_app))
        goto fail;

    unsigned man_cnt = rgd->has_maneuver_count ? (unsigned)rgd->maneuver_count : 0u;
    if (!bus_append_fmt(out, out_cap, &pos, "maneuver_count:n:%u\nmaneuver_list:s:", man_cnt))
        goto fail;
    {
        unsigned emitted = 0u;
        for (unsigned i = 0u; i < (unsigned)rgd->cur_maneuver_index_cnt && i < WCP_RGD_MAX_SLOTS; ++i) {
            int slot = wcp_rgd_find_maneuver_slot(rgd, rgd->cur_maneuver_indices[i]);
            if (slot >= 0) {
                if (!bus_append_fmt(out, out_cap, &pos, "%s%d", emitted ? "," : "", slot))
                    goto fail;
                ++emitted;
            }
        }
        if (!bus_append_fmt(out, out_cap, &pos, "\n"))
            goto fail;
    }

    for (unsigned s = 0u; s < WCP_RGD_MAX_SLOTS; ++s) {
        const struct wcp_rgd_maneuver_slot *m = &rgd->maneuvers[s];
        if (!m->active)
            continue;
        int turn_ang = m->has_exit_angle ? (int)m->exit_angle : 1000;
        int exit_ang = m->has_exit_angle ? (int)m->exit_angle : 1000;
        char clean_name[WCP_RGD_STR_MAX];
        char clean_after[WCP_RGD_STR_MAX];
        char clean_dstr[WCP_RGD_STR_MAX];
        bus_copy_sanitized_line(clean_name, sizeof(clean_name), m->name);
        bus_copy_sanitized_line(clean_after, sizeof(clean_after), m->after_road);
        bus_copy_sanitized_line(clean_dstr, sizeof(clean_dstr), m->distance_str);

        if (!bus_append_fmt(out, out_cap, &pos,
                            "m%u_type:n:%u\n"
                            "m%u_turn_angle:n:%d\n"
                            "m%u_exit_angle:n:%d\n"
                            "m%u_junction_type:n:%u\n"
                            "m%u_driving_side:n:%u\n"
                            "m%u_distance:n:%u\n"
                            "m%u_distance_str:s:%s\n"
                            "m%u_distance_units:n:%u\n"
                            "m%u_name:s:%s\n"
                            "m%u_after_road:s:%s\n"
                            "m%u_junction_angles:s:",
                            s, (unsigned)m->type,
                            s, turn_ang,
                            s, exit_ang,
                            s, (unsigned)m->junction_type,
                            s, (unsigned)m->driving_side,
                            s, (unsigned)m->distance,
                            s, clean_dstr,
                            s, (unsigned)m->distance_units,
                            s, clean_name,
                            s, clean_after,
                            s))
            goto fail;
        if (!bus_append_i16_csv(out, out_cap, &pos, m->junction_angles, (unsigned)m->junction_angle_cnt))
            goto fail;
        if (!bus_append_fmt(out, out_cap, &pos, "\nm%u_ver:n:%u\n", s, (unsigned)m->ver))
            goto fail;
        if (m->has_linked_lg) {
            int lg_slot = wcp_rgd_find_lane_slot(rgd, m->linked_lg_idx);
            if (!bus_append_fmt(out, out_cap, &pos,
                                "m%u_linked_lane_guidance_index:n:%u\n"
                                "m%u_linked_lane_guidance_slot:n:%d\n",
                                s, (unsigned)m->linked_lg_idx,
                                s, lg_slot))
                goto fail;
        }
        if (m->exit_info[0] != '\0') {
            char clean_exit[WCP_RGD_STR_MAX];
            bus_copy_sanitized_line(clean_exit, sizeof(clean_exit), m->exit_info);
            if (!bus_append_fmt(out, out_cap, &pos, "m%u_exit_info:s:%s\n", s, clean_exit))
                goto fail;
        }
    }

    for (unsigned s = 0u; s < WCP_RGD_MAX_SLOTS; ++s) {
        const struct wcp_rgd_lane_slot *lg = &rgd->lanes[s];
        if (!lg->active)
            continue;
        unsigned lc = (unsigned)lg->lane_count;
        if (lc > WCP_RGD_MAX_LANES)
            lc = WCP_RGD_MAX_LANES;
        if (!bus_append_fmt(out, out_cap, &pos,
                            "lg%u_index:n:%u\n"
                            "lg%u_lane_count:n:%u\n"
                            "lg%u_lane_positions:s:",
                            s, (unsigned)lg->lg_idx,
                            s, lc,
                            s))
            goto fail;
        for (unsigned li = 0u; li < lc; ++li) {
            if (!bus_append_fmt(out, out_cap, &pos, "%s%u", li ? "," : "", (unsigned)lg->lanes[li].position))
                goto fail;
        }
        if (!bus_append_fmt(out, out_cap, &pos, "\nlg%u_lane_directions:s:", s))
            goto fail;
        for (unsigned li = 0u; li < lc; ++li) {
            if (!bus_append_fmt(out, out_cap, &pos, "%s%d", li ? "," : "", (int)lg->lanes[li].direction))
                goto fail;
        }
        if (!bus_append_fmt(out, out_cap, &pos, "\nlg%u_lane_status:s:", s))
            goto fail;
        for (unsigned li = 0u; li < lc; ++li) {
            if (!bus_append_fmt(out, out_cap, &pos, "%s%u", li ? "," : "", (unsigned)lg->lanes[li].status))
                goto fail;
        }
        {
            char clean_desc[WCP_RGD_STR_MAX];
            bus_copy_sanitized_line(clean_desc, sizeof(clean_desc), lg->desc);
            if (!bus_append_fmt(out, out_cap, &pos, "\nlg%u_lane_desc:s:%s\nlg%u_lane_angles:s:",
                                s, clean_desc, s))
                goto fail;
        }
        for (unsigned li = 0u; li < lc; ++li) {
            if (li > 0u && !bus_append_fmt(out, out_cap, &pos, "|"))
                goto fail;
            unsigned ac = (unsigned)lg->lanes[li].angle_cnt;
            if (ac > WCP_RGD_MAX_LANE_ANGLES)
                ac = WCP_RGD_MAX_LANE_ANGLES;
            if (!bus_append_i16_csv(out, out_cap, &pos, lg->lanes[li].angles, ac))
                goto fail;
        }
        if (!bus_append_fmt(out, out_cap, &pos, "\n"))
            goto fail;
    }

    return pos;

fail:
    out[0] = '\0';
    return 0u;
}

uint32_t wcp_coverart_crc32(const uint8_t *data, size_t len)
{
    if (!data && len > 0u)
        return 0u;
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0u; i < len; ++i) {
        crc ^= (uint32_t)data[i];
        for (unsigned b = 0u; b < 8u; ++b) {
            uint32_t mask = (crc & 1u) ? 0xedb88320u : 0u;
            crc = (crc >> 1) ^ mask;
        }
    }
    return crc ^ 0xffffffffu;
}

uint32_t wcp_coverart_positive_crc(uint32_t raw_crc)
{
    uint32_t crc = raw_crc & 0x7fffffffu;
    if (crc == 0u || crc == 0x7fffffffu)
        crc = 1u;
    return crc;
}

int wcp_coverart_resize_rgb170(const uint8_t *src_rgb, int src_w, int src_h,
                               uint8_t *dst_rgb170)
{
    if (!src_rgb || !dst_rgb170 || src_w <= 0 || src_h <= 0 ||
        src_w > 16384 || src_h > 16384)
        return WCP_kParamErr;

    memset(dst_rgb170, 0, WCP_COVERART_RGB_BYTES);

    uint32_t sw = (uint32_t)src_w;
    uint32_t sh = (uint32_t)src_h;
    uint32_t dw = WCP_COVERART_DIM;
    uint32_t dh = WCP_COVERART_DIM;
    if (sw >= sh) {
        dh = (sh * WCP_COVERART_DIM + (sw >> 1)) / sw;
        if (dh < 1u)
            dh = 1u;
        if (dh > WCP_COVERART_DIM)
            dh = WCP_COVERART_DIM;
    } else {
        dw = (sw * WCP_COVERART_DIM + (sh >> 1)) / sh;
        if (dw < 1u)
            dw = 1u;
        if (dw > WCP_COVERART_DIM)
            dw = WCP_COVERART_DIM;
    }

    uint32_t off_x = (WCP_COVERART_DIM - dw) >> 1;
    uint32_t off_y = (WCP_COVERART_DIM - dh) >> 1;
    uint32_t max_sx_fp = (sw - 1u) << 11;
    uint32_t max_sy_fp = (sh - 1u) << 11;

    for (uint32_t dy = 0u; dy < dh; ++dy) {
        uint32_t sy_fp = 0u;
        if (dh > 1u) {
            uint32_t ty = (2u * dy + 1u) * sh;
            uint32_t qy = ty / dh;
            uint32_t ry = ty % dh;
            uint32_t num_y = qy * 1024u + (ry * 1024u) / dh;
            sy_fp = (num_y > 1024u) ? (num_y - 1024u) : 0u;
            if (sy_fp > max_sy_fp)
                sy_fp = max_sy_fp;
        }
        uint32_t y0 = sy_fp >> 11;
        uint32_t fy = sy_fp & 2047u;
        uint32_t y1 = (y0 + 1u < sh) ? (y0 + 1u) : y0;
        uint32_t iy = 2048u - fy;

        const uint8_t *row0 = src_rgb + (size_t)y0 * (size_t)sw * 3u;
        const uint8_t *row1 = src_rgb + (size_t)y1 * (size_t)sw * 3u;
        uint8_t *dst_row = dst_rgb170 + (size_t)(off_y + dy) * (size_t)WCP_COVERART_DIM * 3u +
                           (size_t)off_x * 3u;

        for (uint32_t dx = 0u; dx < dw; ++dx) {
            uint32_t sx_fp = 0u;
            if (dw > 1u) {
                uint32_t tx = (2u * dx + 1u) * sw;
                uint32_t qx = tx / dw;
                uint32_t rx = tx % dw;
                uint32_t num_x = qx * 1024u + (rx * 1024u) / dw;
                sx_fp = (num_x > 1024u) ? (num_x - 1024u) : 0u;
                if (sx_fp > max_sx_fp)
                    sx_fp = max_sx_fp;
            }
            uint32_t x0 = sx_fp >> 11;
            uint32_t fx = sx_fp & 2047u;
            uint32_t x1 = (x0 + 1u < sw) ? (x0 + 1u) : x0;
            uint32_t ix = 2048u - fx;

            uint32_t w00 = ix * iy;
            uint32_t w10 = fx * iy;
            uint32_t w01 = ix * fy;
            uint32_t w11 = fx * fy;

            const uint8_t *p00 = row0 + (size_t)x0 * 3u;
            const uint8_t *p10 = row0 + (size_t)x1 * 3u;
            const uint8_t *p01 = row1 + (size_t)x0 * 3u;
            const uint8_t *p11 = row1 + (size_t)x1 * 3u;

            for (unsigned c = 0u; c < 3u; ++c) {
                uint32_t sum = w00 * (uint32_t)p00[c] +
                               w10 * (uint32_t)p10[c] +
                               w01 * (uint32_t)p01[c] +
                               w11 * (uint32_t)p11[c] +
                               (1u << 21);
                dst_row[dx * 3u + c] = (uint8_t)(sum >> 22);
            }
        }
    }
    return 0;
}

static uint32_t art_adler32(const uint8_t *data, size_t len)
{
    uint32_t s1 = 1u;
    uint32_t s2 = 0u;
    size_t i = 0u;
    while (i < len) {
        size_t blk = len - i;
        if (blk > 3800u)
            blk = 3800u;
        for (size_t j = 0u; j < blk; ++j) {
            s1 += (uint32_t)data[i + j];
            s2 += s1;
        }
        s1 %= 65521u;
        s2 %= 65521u;
        i += blk;
    }
    return (s2 << 16) | s1;
}

static size_t art_encode_stored_zlib(const uint8_t *raw, size_t raw_len,
                                     uint8_t *out, size_t out_cap)
{
    size_t pos = 0u;
    if (out_cap < raw_len + 32u)
        return 0u;
    out[pos++] = 0x78u;
    out[pos++] = 0x01u;
    size_t rem = raw_len;
    size_t off = 0u;
    while (rem > 0u || off == 0u) {
        size_t chunk = (rem > 65535u) ? 65535u : rem;
        int is_last = (chunk == rem) ? 1 : 0;
        if (pos + 5u + chunk + 4u > out_cap)
            return 0u;
        out[pos++] = is_last ? 0x01u : 0x00u;
        uint16_t len16 = (uint16_t)chunk;
        uint16_t nlen16 = (uint16_t)(~len16);
        out[pos++] = (uint8_t)(len16 & 0xffu);
        out[pos++] = (uint8_t)(len16 >> 8);
        out[pos++] = (uint8_t)(nlen16 & 0xffu);
        out[pos++] = (uint8_t)(nlen16 >> 8);
        if (chunk > 0u)
            memcpy(out + pos, raw + off, chunk);
        pos += chunk;
        off += chunk;
        rem -= chunk;
        if (rem == 0u)
            break;
    }
    uint32_t adler = art_adler32(raw, raw_len);
    bus_write_be32(out + pos, adler);
    return pos + 4u;
}

static size_t art_append_png_chunk(uint8_t *out, size_t cap, size_t pos,
                                   const char tag[4], const uint8_t *pay, size_t pay_len)
{
    if (pos + 12u + pay_len > cap)
        return 0u;
    bus_write_be32(out + pos, (uint32_t)pay_len);
    memcpy(out + pos + 4u, tag, 4u);
    if (pay_len > 0u)
        memcpy(out + pos + 8u, pay, pay_len);
    uint32_t crc = wcp_coverart_crc32(out + pos + 4u, 4u + pay_len);
    bus_write_be32(out + pos + 8u + pay_len, crc);
    return pos + 12u + pay_len;
}

static void art_fill_none_scanlines(const uint8_t *rgb170, uint8_t mask, uint8_t *raw)
{
    const size_t row_rgb = (size_t)WCP_COVERART_DIM * 3u;
    for (uint32_t r = 0u; r < WCP_COVERART_DIM; ++r) {
        const uint8_t *src_row = rgb170 + (size_t)r * row_rgb;
        uint8_t *dst_row = raw + (size_t)r * (1u + row_rgb);
        dst_row[0] = 0x00u; /* PNG filter None */
        if (mask == 0xffu) {
            memcpy(dst_row + 1u, src_row, row_rgb);
        } else {
            for (size_t x = 0u; x < row_rgb; ++x)
                dst_row[1u + x] = (uint8_t)(src_row[x] & mask);
        }
    }
}

int wcp_coverart_encode_png170(const uint8_t *rgb170,
                               wcp_coverart_deflate_fn deflate_fn,
                               uint8_t *out, size_t out_cap, size_t *out_len)
{
    if (!rgb170 || !out || !out_len)
        return WCP_kParamErr;
    *out_len = 0u;

    uint8_t *raw = (uint8_t *)malloc(WCP_COVERART_RAW_BYTES);
    uint8_t *zbuf = (uint8_t *)malloc(WCP_COVERART_RAW_BYTES + 1024u);
    if (!raw || !zbuf) {
        free(raw);
        free(zbuf);
        return WCP_kNoMemoryErr;
    }

    art_fill_none_scanlines(rgb170, 0xffu, raw);

    size_t zlen = 0u;
    if (deflate_fn) {
        unsigned long dl = (unsigned long)(WCP_COVERART_RAW_BYTES + 1024u);
        if (deflate_fn(zbuf, &dl, raw, (unsigned long)WCP_COVERART_RAW_BYTES, 1) == 0 &&
            dl > 0u && dl <= WCP_COVERART_RAW_BYTES + 1024u) {
            zlen = (size_t)dl;
        }
        if (zlen > 58000u) {
            uint8_t *zbuf2 = (uint8_t *)malloc(WCP_COVERART_RAW_BYTES + 1024u);
            if (zbuf2) {
                static const uint8_t k_masks[2] = { 0xfcu, 0xf8u };
                for (unsigned mi = 0u; mi < 2u && zlen > 58000u; ++mi) {
                    art_fill_none_scanlines(rgb170, k_masks[mi], raw);
                    unsigned long dl2 = (unsigned long)(WCP_COVERART_RAW_BYTES + 1024u);
                    if (deflate_fn(zbuf2, &dl2, raw, (unsigned long)WCP_COVERART_RAW_BYTES, 1) == 0 &&
                        dl2 > 0u && (size_t)dl2 < zlen) {
                        memcpy(zbuf, zbuf2, (size_t)dl2);
                        zlen = (size_t)dl2;
                    }
                }
                free(zbuf2);
            }
        }
    }
    if (zlen == 0u) {
        zlen = art_encode_stored_zlib(raw, WCP_COVERART_RAW_BYTES,
                                      zbuf, WCP_COVERART_RAW_BYTES + 1024u);
    }
    free(raw);

    if (zlen == 0u) {
        free(zbuf);
        return WCP_kUnknownErr;
    }

    static const uint8_t k_png_sig[8] = {
        0x89u, 0x50u, 0x4eu, 0x47u, 0x0du, 0x0au, 0x1au, 0x0au
    };
    uint8_t ihdr[13];
    bus_write_be32(ihdr + 0u, WCP_COVERART_DIM);
    bus_write_be32(ihdr + 4u, WCP_COVERART_DIM);
    ihdr[8] = 8u; /* bit depth */
    ihdr[9] = 2u; /* RGB */
    ihdr[10] = 0u;
    ihdr[11] = 0u;
    ihdr[12] = 0u;

    size_t need = 8u + (12u + 13u) + (12u + zlen) + 12u;
    if (out_cap < need) {
        free(zbuf);
        return WCP_kSizeErr;
    }

    memcpy(out, k_png_sig, sizeof(k_png_sig));
    size_t pos = sizeof(k_png_sig);
    pos = art_append_png_chunk(out, out_cap, pos, "IHDR", ihdr, sizeof(ihdr));
    if (pos == 0u) {
        free(zbuf);
        return WCP_kSizeErr;
    }
    pos = art_append_png_chunk(out, out_cap, pos, "IDAT", zbuf, zlen);
    free(zbuf);
    if (pos == 0u)
        return WCP_kSizeErr;
    pos = art_append_png_chunk(out, out_cap, pos, "IEND", NULL, 0u);
    if (pos == 0u)
        return WCP_kSizeErr;

    *out_len = pos;
    return 0;
}

#ifndef WCP_HOST_TEST

static qnx_pthread_mutex_t g_bus_seq_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_bus_seq = 0u;

static int bus_send_exact(int fd, const uint8_t *src, size_t len)
{
    size_t sent = 0u;
    unsigned waits = 0u;
    while (sent < len) {
        qnx_ssize_t w = send(fd, src + sent, len - sent, 0);
        if (w > 0) {
            sent += (size_t)w;
            waits = 0u;
        } else {
            int err = qnx_errno;
            if (err == QNX_EINTR)
                continue;
            if (err == QNX_EWOULDBLOCK) {
                if (waits >= 5u)
                    return err;
                struct qnx_pollfd pfd = { fd, QNX_POLLOUT, 0 };
                (void)poll(&pfd, 1u, 100);
                ++waits;
                continue;
            }
            return err ? err : QNX_EIO;
        }
    }
    return 0;
}

static int bus_connect_loopback(int *errno_out)
{
    int fd = socket(QNX_AF_INET, QNX_SOCK_STREAM, 0);
    if (fd < 0) {
        if (errno_out)
            *errno_out = qnx_errno;
        return -1;
    }

    int yes = 1;
    (void)setsockopt(fd, QNX_IPPROTO_TCP, QNX_TCP_NODELAY, &yes, sizeof(yes));

    struct qnx_sockaddr_in a4;
    memset(&a4, 0, sizeof(a4));
    a4.sin_len = (uint8_t)sizeof(a4);
    a4.sin_family = (uint8_t)QNX_AF_INET;
    a4.sin_port = qnx_htons(WCP_BUS_PORT);
    static const uint8_t k_loopback[4] = { 127u, 0u, 0u, 1u };
    memcpy(&a4.sin_addr, k_loopback, 4u);

    if (connect(fd, (const struct qnx_sockaddr *)&a4, (qnx_socklen_t)sizeof(a4)) != 0) {
        if (errno_out)
            *errno_out = qnx_errno;
        (void)close(fd);
        return -1;
    }
    return fd;
}

static int bus_send_on_fd(int fd, uint16_t type, uint8_t flags,
                          const uint8_t *payload, size_t payload_len,
                          int *errno_out)
{
    if (fd < 0 || (!payload && payload_len > 0u) || payload_len > WCP_BUS_MAX_PAYLOAD) {
        if (errno_out)
            *errno_out = QNX_EINVAL;
        return WCP_kParamErr;
    }

    uint8_t hdr[WCP_BUS_HDR_LEN];
    pthread_mutex_lock(&g_bus_seq_lock);
    uint32_t seq = ++g_bus_seq;
    pthread_mutex_unlock(&g_bus_seq_lock);

    bus_write_be32(hdr + 0u, WCP_BUS_MAGIC);
    bus_write_be32(hdr + 4u, seq);
    bus_write_be16(hdr + 8u, type);
    hdr[10] = flags;
    hdr[11] = 0x00u;
    bus_write_be32(hdr + 12u, (uint32_t)payload_len);

    int err = bus_send_exact(fd, hdr, sizeof(hdr));
    if (err == 0 && payload_len > 0u)
        err = bus_send_exact(fd, payload, payload_len);
    if (err != 0) {
        if (errno_out)
            *errno_out = err;
        return WCP_kConnectionErr;
    }
    return 0;
}

int wcp_bus_send_frame(uint16_t type, uint8_t flags,
                       const uint8_t *payload, size_t payload_len,
                       int *errno_out)
{
    if (errno_out)
        *errno_out = 0;
    if ((!payload && payload_len > 0u) || payload_len > WCP_BUS_MAX_PAYLOAD)
        return WCP_kParamErr;

    int fd = bus_connect_loopback(errno_out);
    if (fd < 0)
        return WCP_kConnectionErr;

    int rc = bus_send_on_fd(fd, type, flags, payload, payload_len, errno_out);
    (void)close(fd);
    return rc;
}

int wcp_bus_send_hello(int *errno_out)
{
    char buf[128];
    size_t len = wcp_bus_format_hello(getpid(), buf, sizeof(buf));
    if (len == 0u) {
        if (errno_out)
            *errno_out = QNX_EINVAL;
        return WCP_kParamErr;
    }
    return wcp_bus_send_frame(WCP_BUS_EVT_HELLO, 0u, (const uint8_t *)buf, len, errno_out);
}

int wcp_bus_send_tel_comm(const struct wcp_iap_comm *comm, int *errno_out)
{
    char buf[WCP_BUS_TEXT_MAX];
    size_t len = wcp_bus_format_tel_comm(comm, buf, sizeof(buf));
    if (len == 0u) {
        if (errno_out)
            *errno_out = QNX_EINVAL;
        return WCP_kParamErr;
    }
    return wcp_bus_send_frame(WCP_BUS_EVT_TEL_COMM, WCP_BUS_FLAG_STICKY,
                              (const uint8_t *)buf, len, errno_out);
}

int wcp_bus_has_env_tz_override(void)
{
    int32_t dummy = 0;
    return wcp_bus_parse_tz_env_str(getenv("P0916_WCP_TZ_OFFSET_SEC"), &dummy);
}

int wcp_bus_send_tel_lists_tz(const struct wcp_iap_tel_lists *lists,
                              int has_dynamic_tz, int32_t dynamic_tz_sec,
                              int *errno_out)
{
    char *buf = (char *)malloc(WCP_BUS_TEL_LISTS_TEXT_MAX);
    if (!buf) {
        if (errno_out)
            *errno_out = QNX_ENOMEM;
        return WCP_kNoMemoryErr;
    }
    int32_t tz_sec = wcp_bus_resolve_tz_offset(getenv("P0916_WCP_TZ_OFFSET_SEC"),
                                               has_dynamic_tz, dynamic_tz_sec);
    size_t len = wcp_bus_format_tel_lists_tz(lists, tz_sec,
                                             buf, WCP_BUS_TEL_LISTS_TEXT_MAX);
    if (len == 0u) {
        memset(buf, 0, WCP_BUS_TEL_LISTS_TEXT_MAX);
        free(buf);
        if (errno_out)
            *errno_out = QNX_EINVAL;
        return WCP_kSizeErr;
    }
    int rc = wcp_bus_send_frame(WCP_BUS_EVT_TEL_LISTS, WCP_BUS_FLAG_STICKY,
                                (const uint8_t *)buf, len, errno_out);
    memset(buf, 0, WCP_BUS_TEL_LISTS_TEXT_MAX);
    free(buf);
    return rc;
}

int wcp_bus_send_tel_lists(const struct wcp_iap_tel_lists *lists, int *errno_out)
{
    return wcp_bus_send_tel_lists_tz(lists, 0, 0, errno_out);
}

struct bus_cmd_dispatch_ctx {
    struct wcp_bus_cmd_client *client;
    wcp_bus_cmd_frame_fn user_cb;
    void *user_ctx;
};

static void bus_cmd_on_frame(void *ctx, uint16_t type, uint8_t flags,
                             const uint8_t *payload, size_t payload_len)
{
    struct bus_cmd_dispatch_ctx *dc = (struct bus_cmd_dispatch_ctx *)ctx;
    if (!dc)
        return;
    if (type == WCP_BUS_CMD_PING) {
        int berr = 0;
        (void)bus_send_on_fd(dc->client->fd, WCP_BUS_EVT_PONG, 0u, NULL, 0u, &berr);
        return;
    }
    if (dc->user_cb)
        dc->user_cb(dc->user_ctx, type, flags, payload, payload_len);
}

void wcp_bus_cmd_init(struct wcp_bus_cmd_client *c)
{
    if (!c)
        return;
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

void wcp_bus_cmd_close(struct wcp_bus_cmd_client *c, const char *reason,
                       void (*log_fn)(const char *fmt, ...))
{
    if (!c)
        return;
    if (c->fd >= 0) {
        (void)close(c->fd);
        c->fd = -1;
        if (log_fn)
            log_fn("IAP_BUS_CMD_CLOSE reason=%s", reason ? reason : "close");
    }
    wcp_bus_cmd_rx_init(&c->rx);
}

int wcp_bus_cmd_tick(struct wcp_bus_cmd_client *c, wcp_bus_cmd_frame_fn cb, void *ctx,
                     void (*log_fn)(const char *fmt, ...))
{
    if (!c)
        return WCP_kParamErr;

    if (c->fd < 0) {
        if (c->retry_ticks > 0u) {
            --c->retry_ticks;
            return 0;
        }
        int err = 0;
        int fd = bus_connect_loopback(&err);
        if (fd < 0) {
            c->retry_ticks = 100u;
            if (log_fn && c->err_logs < 5u) {
                ++c->err_logs;
                log_fn("IAP_BUS_CMD_CONN_ERR err=%d", err);
            }
            return WCP_kConnectionErr;
        }
        char role_buf[128];
        size_t rlen = wcp_bus_format_client_role(getpid(), role_buf, sizeof(role_buf));
        if (rlen == 0u ||
            bus_send_on_fd(fd, WCP_BUS_EVT_CLIENT_ROLE, 0u,
                           (const uint8_t *)role_buf, rlen, &err) != 0) {
            (void)close(fd);
            c->retry_ticks = 100u;
            if (log_fn && c->err_logs < 5u) {
                ++c->err_logs;
                log_fn("IAP_BUS_CMD_ROLE_ERR err=%d", err);
            }
            return WCP_kConnectionErr;
        }
        c->fd = fd;
        c->err_logs = 0u;
        wcp_bus_cmd_rx_init(&c->rx);
        if (log_fn)
            log_fn("IAP_BUS_CMD_OPEN fd=%d role=mm-ipod", fd);
        return 0;
    }

    struct qnx_pollfd pfd = { c->fd, QNX_POLLIN, 0 };
    int prc = poll(&pfd, 1u, 0);
    if (prc < 0) {
        int err = qnx_errno;
        if (err == QNX_EINTR)
            return 0;
        wcp_bus_cmd_close(c, "poll_err", log_fn);
        c->retry_ticks = 100u;
        return WCP_kConnectionErr;
    }
    if (prc == 0)
        return 0;

    if ((pfd.revents & QNX_POLLIN) == 0 &&
        (pfd.revents & (QNX_POLLERR | QNX_POLLHUP | QNX_POLLNVAL)) != 0) {
        wcp_bus_cmd_close(c, "hup", log_fn);
        c->retry_ticks = 100u;
        return WCP_kConnectionErr;
    }

    if ((pfd.revents & QNX_POLLIN) != 0) {
        uint8_t buf[WCP_BUS_CMD_RX_BUF_MAX];
        qnx_ssize_t r = recv(c->fd, buf, sizeof(buf), 0);
        if (r == 0) {
            wcp_bus_cmd_close(c, "eof", log_fn);
            c->retry_ticks = 100u;
            return WCP_kConnectionErr;
        }
        if (r < 0) {
            int err = qnx_errno;
            if (err == QNX_EINTR || err == QNX_EAGAIN || err == QNX_EWOULDBLOCK)
                return 0;
            wcp_bus_cmd_close(c, "rx_err", log_fn);
            c->retry_ticks = 100u;
            return WCP_kConnectionErr;
        }
        struct bus_cmd_dispatch_ctx dc;
        dc.client = c;
        dc.user_cb = cb;
        dc.user_ctx = ctx;
        int frc = wcp_bus_cmd_rx_feed(&c->rx, buf, (size_t)r, bus_cmd_on_frame, &dc);
        if (frc != 0) {
            wcp_bus_cmd_close(c, "bad_frame", log_fn);
            c->retry_ticks = 100u;
            return frc;
        }
    }
    return 0;
}

int wcp_bus_send_coverart(uint32_t crc, const char *path, int *errno_out)
{
    char buf[WCP_BUS_TEXT_MAX];
    size_t len = wcp_bus_format_coverart(crc, path, buf, sizeof(buf));
    if (len == 0u) {
        if (errno_out)
            *errno_out = QNX_EINVAL;
        return WCP_kParamErr;
    }
    return wcp_bus_send_frame(WCP_BUS_EVT_COVERART, 0u,
                              (const uint8_t *)buf, len, errno_out);
}

int wcp_bus_send_coverart_none(const char *reason, int *errno_out)
{
    char buf[256];
    size_t len = wcp_bus_format_coverart_none(reason, buf, sizeof(buf));
    if (len == 0u) {
        if (errno_out)
            *errno_out = QNX_EINVAL;
        return WCP_kParamErr;
    }
    return wcp_bus_send_frame(WCP_BUS_EVT_COVERART_NONE, 0u,
                              (const uint8_t *)buf, len, errno_out);
}

int wcp_bus_send_rgd_snapshot(const struct wcp_iap_rgd_state *rgd, int *errno_out)
{
    if (!rgd) {
        if (errno_out)
            *errno_out = QNX_EINVAL;
        return WCP_kParamErr;
    }
    char *buf = (char *)malloc(WCP_BUS_RGD_TEXT_MAX);
    if (!buf) {
        if (errno_out)
            *errno_out = QNX_ENOMEM;
        return WCP_kNoMemoryErr;
    }
    size_t len = wcp_bus_format_rgd_snapshot(rgd, buf, WCP_BUS_RGD_TEXT_MAX);
    if (len == 0u) {
        free(buf);
        if (errno_out)
            *errno_out = QNX_EINVAL;
        return WCP_kSizeErr;
    }
    int rc = wcp_bus_send_frame(WCP_BUS_EVT_RGD_UPDATE, WCP_BUS_FLAG_STICKY,
                                (const uint8_t *)buf, len, errno_out);
    free(buf);
    return rc;
}

int wcp_bus_send_rgd_clear(const char *reason, int *errno_out)
{
    char buf[256];
    size_t len = wcp_bus_format_rgd_clear(reason, buf, sizeof(buf));
    if (len == 0u) {
        if (errno_out)
            *errno_out = QNX_EINVAL;
        return WCP_kParamErr;
    }
    return wcp_bus_send_frame(WCP_BUS_EVT_RGD_UPDATE, WCP_BUS_FLAG_STICKY,
                              (const uint8_t *)buf, len, errno_out);
}

typedef uint8_t *(*wcp_stbi_load_mem_fn)(const uint8_t *buffer, int len,
                                         int *x, int *y, int *comp, int req_comp);
typedef void (*wcp_stbi_free_fn)(void *retval_from_stbi_load);

static qnx_pthread_once_t g_art_sym_once = QNX_PTHREAD_ONCE_INIT;
static wcp_stbi_load_mem_fn g_stbi_load_mem = NULL;
static wcp_stbi_free_fn g_stbi_free = NULL;
static wcp_coverart_deflate_fn g_zlib_compress2 = NULL;

static void art_resolve_syms(void)
{
    g_stbi_load_mem = (wcp_stbi_load_mem_fn)dlsym(QNX_RTLD_DEFAULT, "stbi_load_from_memory");
    g_stbi_free = (wcp_stbi_free_fn)dlsym(QNX_RTLD_DEFAULT, "stbi_image_free");
    g_zlib_compress2 = (wcp_coverart_deflate_fn)dlsym(QNX_RTLD_DEFAULT, "compress2");
}

static qnx_pthread_mutex_t g_art_cache_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_art_cache_crcs[WCP_COVERART_CACHE_SLOTS];
static unsigned g_art_cache_cnt = 0u;
static int g_art_sym_logged = 0;

static void art_format_png_path(uint32_t crc, char *out, size_t cap)
{
    (void)snprintf(out, cap, "%s/coverart_%08x.png", WCP_COVERART_DIR, (unsigned)crc);
}

void wcp_coverart_reset_cache(void)
{
    pthread_mutex_lock(&g_art_cache_lock);
    for (unsigned i = 0u; i < g_art_cache_cnt; ++i) {
        if (g_art_cache_crcs[i] != 0u) {
            char pbuf[160];
            art_format_png_path(g_art_cache_crcs[i], pbuf, sizeof(pbuf));
            (void)unlink(pbuf);
        }
        g_art_cache_crcs[i] = 0u;
    }
    g_art_cache_cnt = 0u;
    pthread_mutex_unlock(&g_art_cache_lock);
}

static int art_write_cached_png(uint32_t crc, const uint8_t *png, size_t png_len,
                                char *path_out, size_t path_cap)
{
    (void)mkdir("/var/app", 0755u);
    (void)mkdir("/var/app/icab", 0755u);
    (void)mkdir("/var/app/icab/tmp", 0755u);
    (void)mkdir(WCP_COVERART_DIR, 0755u);
    (void)chmod(WCP_COVERART_DIR, 0755u);

    art_format_png_path(crc, path_out, path_cap);

    char tmp_path[160];
    (void)snprintf(tmp_path, sizeof(tmp_path), "%s/wcp_art_%08x.tmp",
                   WCP_COVERART_DIR, (unsigned)crc);
    qnx_FILE *fp = fopen(tmp_path, "wb");
    if (!fp)
        return WCP_kConnectionErr;
    size_t wr = fwrite(png, 1u, png_len, fp);
    int ferr = fflush(fp);
    int cerr = fclose(fp);
    if (wr != png_len || ferr != 0 || cerr != 0) {
        (void)unlink(tmp_path);
        return WCP_kUnknownErr;
    }
    if (rename(tmp_path, path_out) != 0) {
        (void)unlink(tmp_path);
        return WCP_kUnknownErr;
    }
    (void)chmod(path_out, 0644u);

    pthread_mutex_lock(&g_art_cache_lock);
    int exists = 0;
    for (unsigned i = 0u; i < g_art_cache_cnt; ++i) {
        if (g_art_cache_crcs[i] == crc) {
            exists = 1;
            break;
        }
    }
    if (!exists) {
        if (g_art_cache_cnt >= WCP_COVERART_CACHE_SLOTS) {
            uint32_t evict = g_art_cache_crcs[0];
            for (unsigned i = 1u; i < WCP_COVERART_CACHE_SLOTS; ++i)
                g_art_cache_crcs[i - 1u] = g_art_cache_crcs[i];
            g_art_cache_crcs[WCP_COVERART_CACHE_SLOTS - 1u] = crc;
            if (evict != 0u && evict != crc) {
                char ep[160];
                art_format_png_path(evict, ep, sizeof(ep));
                (void)unlink(ep);
            }
        } else {
            g_art_cache_crcs[g_art_cache_cnt++] = crc;
        }
    }
    pthread_mutex_unlock(&g_art_cache_lock);
    return 0;
}

int wcp_coverart_publish_raw(const uint8_t *img_data, size_t img_len,
                             uint32_t *crc_out,
                             void (*log_fn)(const char *fmt, ...))
{
    if (crc_out)
        *crc_out = 0u;
    if (!img_data || img_len == 0u)
        return WCP_kParamErr;

    (void)pthread_once(&g_art_sym_once, art_resolve_syms);
    if (!g_art_sym_logged) {
        g_art_sym_logged = 1;
        if (log_fn) {
            log_fn("WCP_ART_SYM stbi_load=%d stbi_free=%d z_compress2=%d",
                   g_stbi_load_mem ? 1 : 0, g_stbi_free ? 1 : 0,
                   g_zlib_compress2 ? 1 : 0);
        }
    }
    if (!g_stbi_load_mem || !g_stbi_free)
        return WCP_kUnsupportedErr;

    int w = 0, h = 0, comp = 0;
    uint8_t *pixels = g_stbi_load_mem(img_data, (int)img_len, &w, &h, &comp, 3);
    if (!pixels || w <= 0 || h <= 0 || w > 8192 || h > 8192) {
        if (pixels)
            g_stbi_free(pixels);
        if (log_fn)
            log_fn("WCP_ART_DECODE_ERR len=%u w=%d h=%d", (unsigned)img_len, w, h);
        return WCP_kMalformedErr;
    }

    uint8_t *rgb170 = (uint8_t *)malloc(WCP_COVERART_RGB_BYTES);
    uint8_t *png_buf = (uint8_t *)malloc(WCP_COVERART_PNG_MAX);
    if (!rgb170 || !png_buf) {
        g_stbi_free(pixels);
        free(rgb170);
        free(png_buf);
        return WCP_kNoMemoryErr;
    }

    int rrc = wcp_coverart_resize_rgb170(pixels, w, h, rgb170);
    g_stbi_free(pixels);
    pixels = NULL;
    if (rrc != 0) {
        free(rgb170);
        free(png_buf);
        return rrc;
    }

    size_t png_len = 0u;
    int prc = wcp_coverart_encode_png170(rgb170, g_zlib_compress2,
                                         png_buf, WCP_COVERART_PNG_MAX, &png_len);
    free(rgb170);
    if (prc != 0 || png_len == 0u) {
        free(png_buf);
        return prc ? prc : WCP_kUnknownErr;
    }

    uint32_t crc = wcp_coverart_positive_crc(wcp_coverart_crc32(png_buf, png_len));

    char final_path[160];
    int wrc = art_write_cached_png(crc, png_buf, png_len, final_path, sizeof(final_path));
    free(png_buf);
    if (wrc != 0) {
        if (log_fn)
            log_fn("WCP_ART_WRITE_ERR rc=%d crc=0x%08x", wrc, (unsigned)crc);
        return wrc;
    }

    int berr = 0;
    int brc = wcp_bus_send_coverart(crc, final_path, &berr);
    if (crc_out)
        *crc_out = crc;
    if (brc != 0) {
        if (log_fn)
            log_fn("WCP_BUS_ART_ERR rc=%d err=%d crc=0x%08x", brc, berr, (unsigned)crc);
        return brc;
    }
    if (log_fn) {
        log_fn("WCP_ART_PUB src=%dx%d raw=%u png=%u crc=0x%08x",
               w, h, (unsigned)img_len, (unsigned)png_len, (unsigned)crc);
    }
    return 0;
}

#endif /* !WCP_HOST_TEST */
