#ifndef P0916_WCP_CTRL_CLIENT_H
#define P0916_WCP_CTRL_CLIENT_H

#include <stddef.h>
#include <stdint.h>

/* Pure protocol helpers (host-tested and QNX target shared) */
int wcp_ctrl_parse_mac(const char *s, uint8_t out[6]);
uint64_t wcp_ctrl_mac_to_u64(const uint8_t mac[6]);
int wcp_ctrl_txt_matches_mac(const uint8_t *txt, size_t txt_len, const uint8_t expected[6]);
int wcp_ctrl_build_connect_req(const char *host, uint64_t receiver_dev_id, const char *srcver,
                               char *out, size_t out_cap, size_t *out_len);
int wcp_ctrl_parse_http_status(const uint8_t *resp, size_t len, uint16_t *status_out);

#ifndef WCP_HOST_TEST
struct wcp_ctrl_client_ops {
    void (*log_fn)(const char *fmt, ...);
    int (*is_mdns_ready_fn)(void);
    int (*has_active_ctrl_fn)(void);
    uint64_t (*fallback_dev_id_fn)(void);
    uint32_t default_if_idx;
};

/* Launch detached CarPlay Control discovery/connect worker once per process. */
void wcp_ctrl_client_start(const struct wcp_ctrl_client_ops *ops);

struct wcp_ctrl_loop_state {
    int logged_wait;
    int logged_manual_pause;
    int logged_wired_pause;
    int dialed_once;
    uint32_t start_ms;
    uint32_t last_dial_ms;
    int logged_not_ready;
    int mdns_down;
};

unsigned int wcp_ctrl_tick_once(const struct wcp_ctrl_client_ops *ops,
                                struct wcp_ctrl_loop_state *st,
                                const char *iface,
                                const char *peer_file,
                                const char *sta_file,
                                const char *dial_file,
                                const char *manual_disc_file,
                                const char *wired_active_file,
                                uint64_t *dev_id_io,
                                uint32_t now_ms,
                                int (*discover_fn)(const char *iface, const uint8_t peer_mac[6], uint64_t dev_id));
#endif

#endif /* P0916_WCP_CTRL_CLIENT_H */
