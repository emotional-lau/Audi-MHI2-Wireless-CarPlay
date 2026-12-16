#ifndef P0916_WCP_CARPLAY_BUS_H
#define P0916_WCP_CARPLAY_BUS_H

#include "qnx65_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WCP_BUS_PORT             19810u
#define WCP_BUS_MAGIC            0x43504842u /* "CPHB" */
#define WCP_BUS_HDR_LEN          16u
#define WCP_BUS_MAX_PAYLOAD      131072u
#define WCP_BUS_FLAG_STICKY      0x01u
#define WCP_BUS_FLAG_BINARY      0x02u
#define WCP_BUS_EVT_HELLO        0x0001u
#define WCP_BUS_EVT_PONG         0x0004u
#define WCP_BUS_EVT_CLIENT_ROLE  0x0005u
#define WCP_BUS_EVT_COVERART     0x0010u
#define WCP_BUS_EVT_COVERART_NONE 0x0011u
#define WCP_BUS_EVT_RGD_UPDATE   0x0020u
#define WCP_BUS_EVT_TEL_LISTS    0x0040u
#define WCP_BUS_EVT_TEL_COMM     0x0041u
#define WCP_BUS_CMD_PING         0x0101u
#define WCP_BUS_CMD_TEL          0x0117u
#define WCP_BUS_CMD_RX_BUF_MAX   256u
#define WCP_BUS_TEXT_MAX         512u
#define WCP_BUS_RGD_TEXT_MAX     16384u
#define WCP_BUS_TEL_LISTS_TEXT_MAX 16384u
#define WCP_BUS_DEFAULT_TZ_OFFSET_SEC 0

#define WCP_COVERART_DIM         170u
#define WCP_COVERART_RGB_BYTES   (WCP_COVERART_DIM * WCP_COVERART_DIM * 3u)
#define WCP_COVERART_RAW_BYTES   (WCP_COVERART_DIM * (1u + WCP_COVERART_DIM * 3u))
#define WCP_COVERART_PNG_MAX     (WCP_COVERART_RAW_BYTES + 2048u)
#define WCP_COVERART_CACHE_SLOTS 12u
#define WCP_COVERART_DIR         "/var/app/icab/tmp/37"

struct wcp_iap_comm;
struct wcp_iap_rgd_state;
struct wcp_iap_tel_lists;
typedef int (*wcp_coverart_deflate_fn)(uint8_t *dst, unsigned long *dst_len,
                                       const uint8_t *src, unsigned long src_len,
                                       int level);

typedef void (*wcp_bus_cmd_frame_fn)(void *ctx, uint16_t type, uint8_t flags,
                                     const uint8_t *payload, size_t payload_len);

struct wcp_bus_cmd_rx {
    uint8_t hdr[WCP_BUS_HDR_LEN];
    size_t hdr_pos;
    uint16_t cur_type;
    uint8_t cur_flags;
    uint32_t cur_len;
    uint32_t pay_pos;
    uint8_t pay[WCP_BUS_CMD_RX_BUF_MAX];
};

int wcp_bus_encode_frame(uint32_t seq, uint16_t type, uint8_t flags,
                         const uint8_t *payload, size_t payload_len,
                         uint8_t *out, size_t out_cap, size_t *out_len);

size_t wcp_bus_format_hello(int pid, char *out, size_t out_cap);
size_t wcp_bus_format_client_role(int pid, char *out, size_t out_cap);
size_t wcp_bus_format_tel_comm(const struct wcp_iap_comm *comm, char *out, size_t out_cap);
int wcp_bus_parse_tz_env_str(const char *env, int32_t *offset_sec_out);
int32_t wcp_bus_resolve_tz_offset(const char *env, int has_dynamic, int32_t dynamic_sec);
size_t wcp_bus_format_tel_lists_tz(const struct wcp_iap_tel_lists *lists, int32_t tz_offset_sec,
                                  char *out, size_t out_cap);
size_t wcp_bus_format_tel_lists(const struct wcp_iap_tel_lists *lists, char *out, size_t out_cap);
size_t wcp_bus_format_coverart(uint32_t crc, const char *path, char *out, size_t out_cap);
size_t wcp_bus_format_coverart_none(const char *reason, char *out, size_t out_cap);
size_t wcp_bus_format_rgd_snapshot(const struct wcp_iap_rgd_state *rgd, char *out, size_t out_cap);
size_t wcp_bus_format_rgd_clear(const char *reason, char *out, size_t out_cap);

void wcp_bus_cmd_rx_init(struct wcp_bus_cmd_rx *rx);
int wcp_bus_cmd_rx_feed(struct wcp_bus_cmd_rx *rx, const uint8_t *data, size_t len,
                        wcp_bus_cmd_frame_fn cb, void *ctx);

uint32_t wcp_coverart_crc32(const uint8_t *data, size_t len);
uint32_t wcp_coverart_positive_crc(uint32_t raw_crc);
int wcp_coverart_resize_rgb170(const uint8_t *src_rgb, int src_w, int src_h,
                               uint8_t *dst_rgb170);
int wcp_coverart_encode_png170(const uint8_t *rgb170,
                               wcp_coverart_deflate_fn deflate_fn,
                               uint8_t *out, size_t out_cap, size_t *out_len);

#ifndef WCP_HOST_TEST
struct wcp_bus_cmd_client {
    int fd;
    uint32_t retry_ticks;
    uint32_t err_logs;
    struct wcp_bus_cmd_rx rx;
};

int wcp_bus_send_frame(uint16_t type, uint8_t flags,
                       const uint8_t *payload, size_t payload_len,
                       int *errno_out);
int wcp_bus_send_hello(int *errno_out);
int wcp_bus_send_tel_comm(const struct wcp_iap_comm *comm, int *errno_out);
int wcp_bus_has_env_tz_override(void);
int wcp_bus_send_tel_lists_tz(const struct wcp_iap_tel_lists *lists,
                              int has_dynamic_tz, int32_t dynamic_tz_sec,
                              int *errno_out);
int wcp_bus_send_tel_lists(const struct wcp_iap_tel_lists *lists, int *errno_out);
int wcp_bus_send_coverart(uint32_t crc, const char *path, int *errno_out);
int wcp_bus_send_coverart_none(const char *reason, int *errno_out);
int wcp_bus_send_rgd_snapshot(const struct wcp_iap_rgd_state *rgd, int *errno_out);
int wcp_bus_send_rgd_clear(const char *reason, int *errno_out);
void wcp_bus_cmd_init(struct wcp_bus_cmd_client *c);
void wcp_bus_cmd_close(struct wcp_bus_cmd_client *c, const char *reason,
                       void (*log_fn)(const char *fmt, ...));
int wcp_bus_cmd_tick(struct wcp_bus_cmd_client *c, wcp_bus_cmd_frame_fn cb, void *ctx,
                     void (*log_fn)(const char *fmt, ...));
int wcp_coverart_publish_raw(const uint8_t *img_data, size_t img_len,
                             uint32_t *crc_out,
                             void (*log_fn)(const char *fmt, ...));
void wcp_coverart_reset_cache(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* P0916_WCP_CARPLAY_BUS_H */
