#ifndef P0916_WCP_IAP_CHANNEL_H
#define P0916_WCP_IAP_CHANNEL_H

#include "qnx65_abi.h"
#include "wcp_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WCP_IAP130_PORT_PRIMARY   6031u
#define WCP_IAP130_PORT_ALT1      6032u
#define WCP_IAP130_TX_CHUNK       1024u
#define WCP_IAP130_RX_RECORD_MAX  16384u
#define WCP_IAP_STR_MAX           256u
#define WCP_IAP_CARRIER_MAX       64u
#define WCP_IAP_PPS_BUF_MAX       2048u
#define WCP_IAP_RX_RING_MAX       16384u
#define WCP_IAP_MAX_KEY_CANDS     6u
#define WCP_IAP_DS_HDR_LEN        32u
#define WCP_IAP_DS_RX_MAX         (WCP_IAP130_RX_RECORD_MAX + 64u)
#define WCP_IAP_CMD_RXQ_BYTES     32768u
#define WCP_IAP_CMD_RXQ_MAX_MSG   4096u
#define WCP_IAP_FT_MAX_BYTES      (2u * 1024u * 1024u)
#define WCP_NP_PLAY_LEAD_MS       350u

#define WCP_IAP_RGI_COMP_ID          0x0002u
#define WCP_RGD_MAX_SLOTS            32u
#define WCP_RGD_MAX_JUNC_ANGLES      16u
#define WCP_RGD_MAX_LANES            16u
#define WCP_RGD_MAX_LANE_ANGLES      8u
#define WCP_RGD_STR_MAX              128u
#define WCP_RGD_RESET_DEBOUNCE_TICKS 60u
#define WCP_TEL_LIST_MAX             20u
#define WCP_TEL_STR_MAX              64u
#define WCP_TEL_CMD_MUTE             1u
#define WCP_TEL_CMD_HOLD             2u
#define WCP_TEL_CMD_ACCEPT           3u
#define WCP_TEL_CMD_END              4u
#define WCP_TEL_CMD_SWAP             5u
#define WCP_TEL_TZ_WAIT_TICKS        15u

struct wcp_iap_key_pair {
    uint8_t read_key[WCP_KEY_LEN];
    uint8_t write_key[WCP_KEY_LEN];
};

/* Bitmask of attributes populated in struct wcp_iap_nowplaying */
#define WCP_NP_TITLE       (1u << 0)
#define WCP_NP_DURATION    (1u << 1)
#define WCP_NP_ALBUM       (1u << 2)
#define WCP_NP_ARTIST      (1u << 3)
#define WCP_NP_GENRE       (1u << 4)
#define WCP_NP_COMPOSER    (1u << 5)
#define WCP_NP_STATUS      (1u << 6)
#define WCP_NP_ELAPSED     (1u << 7)
#define WCP_NP_SHUFFLE     (1u << 8)
#define WCP_NP_REPEAT      (1u << 9)
#define WCP_NP_APPNAME     (1u << 10)
#define WCP_NP_PERSIST_ID  (1u << 11)
#define WCP_NP_ARTWORK_FT_ID (1u << 12)

struct wcp_iap_nowplaying {
    uint32_t present_mask;
    uint64_t persistent_id;
    char title[WCP_IAP_STR_MAX];
    uint32_t duration_ms;
    char album[WCP_IAP_STR_MAX];
    char artist[WCP_IAP_STR_MAX];
    char genre[WCP_IAP_STR_MAX];
    char composer[WCP_IAP_STR_MAX];
    uint8_t status;  /* 0=Stopped, 1=Playing, 2=Paused, 3=SeekForward, 4=SeekBackward */
    uint32_t elapsed_ms;
    uint8_t shuffle; /* 0=Off, 1=Songs, 2=Albums */
    uint8_t repeat;  /* 0=Off, 1=One, 2=All */
    char app_name[WCP_IAP_STR_MAX];
    uint8_t artwork_ft_id;
};

struct wcp_np_clock {
    int valid;
    uint8_t status;
    uint32_t base_elapsed_ms;
    uint32_t duration_ms;
    uint64_t anchor_mono_ms;
    uint32_t last_pub_sec;
    int has_last_pub;
    uint32_t last_raw_elap_ms;
    int has_raw_elap;
};

struct wcp_iap_comm {
    uint8_t has_signal;
    uint8_t has_reg;
    uint8_t has_airplane;
    uint8_t has_carrier;
    uint8_t signal;    /* 0..5 */
    uint8_t reg;       /* iAP2 TelephonyRegistrationStatus 0..5 */
    uint8_t airplane;  /* 0 or 1 */
    char carrier[WCP_IAP_CARRIER_MAX];
};

struct wcp_iap_tel_entry {
    uint8_t type;   /* 1=Incoming, 2=Outgoing, 3=Missed */
    uint8_t occ;    /* combined occurrence count */
    uint64_t ts;    /* UnixTimestamp seconds */
    char a[WCP_TEL_STR_MAX]; /* RemoteID (phone number) */
    char b[WCP_TEL_STR_MAX]; /* DisplayName */
};

struct wcp_iap_tel_list {
    uint16_t count;
    struct wcp_iap_tel_entry items[WCP_TEL_LIST_MAX];
};

struct wcp_iap_tel_lists {
    struct wcp_iap_tel_list recents;
    struct wcp_iap_tel_list favorites;
};

struct wcp_iap_tel_list_delta {
    uint8_t has_count;
    uint16_t count;
    uint32_t present_mask; /* bit i set => items[i] present */
    struct wcp_iap_tel_entry items[WCP_TEL_LIST_MAX];
};

struct wcp_iap_tel_lists_delta {
    struct wcp_iap_tel_list_delta recents;
    struct wcp_iap_tel_list_delta favorites;
};

#define WCP_CALL_PHONE     (1u << 0)
#define WCP_CALL_NAME      (1u << 1)
#define WCP_CALL_STATUS    (1u << 2)
#define WCP_CALL_DIR       (1u << 3)
#define WCP_CALL_ID        (1u << 4)

struct wcp_iap_call_state {
    uint32_t present_mask;
    uint8_t status;    /* 0=Disconnected, 1=Active, 2=Holding, 3=Connecting */
    uint8_t direction; /* 0=Incoming, 1=Outgoing, 2=Unknown */
    char phone[WCP_TEL_STR_MAX];
    char caller[WCP_TEL_STR_MAX];
    char call_id[WCP_TEL_STR_MAX];
};

struct wcp_iap_device_time {
    uint8_t has_unix_sec;
    uint8_t has_tz_min;
    uint8_t has_dst;
    uint8_t dst_len;
    uint64_t unix_sec;
    int16_t tz_offset_min;
    int32_t tz_offset_sec;
    int16_t dst_raw;
};

struct wcp_rgd_maneuver_slot {
    uint8_t active;
    uint16_t man_idx;
    uint32_t ver;
    uint32_t stamp;
    uint8_t type;
    uint8_t junction_type;
    uint8_t driving_side;
    uint32_t distance;
    uint8_t distance_units;
    char distance_str[WCP_RGD_STR_MAX];
    char name[WCP_RGD_STR_MAX];
    char after_road[WCP_RGD_STR_MAX];
    char exit_info[WCP_RGD_STR_MAX];
    uint8_t junction_angle_cnt;
    int16_t junction_angles[WCP_RGD_MAX_JUNC_ANGLES];
    uint8_t has_exit_angle;
    int16_t exit_angle;
    uint8_t has_linked_lg;
    uint16_t linked_lg_idx;
};

struct wcp_rgd_lane_item {
    uint16_t position;
    uint8_t status;
    uint8_t has_direction;
    int16_t direction;
    uint8_t angle_cnt;
    int16_t angles[WCP_RGD_MAX_LANE_ANGLES];
};

struct wcp_rgd_lane_slot {
    uint8_t active;
    uint16_t lg_idx;
    uint32_t stamp;
    uint8_t lane_count;
    struct wcp_rgd_lane_item lanes[WCP_RGD_MAX_LANES];
    char desc[WCP_RGD_STR_MAX];
};

struct wcp_iap_rgd_state {
    uint8_t has_route_state;
    uint8_t has_maneuver_state;
    uint8_t has_dist_dest;
    uint8_t has_dist_maneuver;
    uint8_t has_eta;
    uint8_t has_time_remaining;
    uint8_t has_current_road;
    uint8_t has_destination;
    uint8_t has_dist_dest_units;
    uint8_t has_dist_maneuver_units;
    uint8_t has_dist_dest_str;
    uint8_t has_dist_maneuver_str;
    uint8_t has_lane_guidance_idx;
    uint8_t has_lane_guidance_total;
    uint8_t has_lane_guidance_showing;
    uint8_t has_source_name;
    uint8_t has_source_supports_rg;
    uint8_t has_visible_in_app;
    uint8_t has_maneuver_count;

    uint8_t route_state;
    uint8_t maneuver_state;
    uint32_t dist_dest_m;
    uint32_t dist_maneuver_m;
    uint64_t eta_seconds;
    uint64_t time_remaining_seconds;
    char current_road[WCP_RGD_STR_MAX];
    char destination[WCP_RGD_STR_MAX];
    uint8_t dist_dest_units;
    uint8_t dist_maneuver_units;
    char dist_dest_str[WCP_RGD_STR_MAX];
    char dist_maneuver_str[WCP_RGD_STR_MAX];
    uint16_t lane_guidance_index;
    uint16_t lane_guidance_total;
    uint8_t lane_guidance_showing;
    char source_name[WCP_RGD_STR_MAX];
    uint8_t source_supports_rg;
    uint8_t visible_in_app;
    uint16_t maneuver_count;

    uint8_t cur_maneuver_index_cnt;
    uint16_t cur_maneuver_indices[WCP_RGD_MAX_SLOTS];

    struct wcp_rgd_maneuver_slot maneuvers[WCP_RGD_MAX_SLOTS];
    struct wcp_rgd_lane_slot lanes[WCP_RGD_MAX_SLOTS];

    uint32_t slot_seq;
    uint32_t reset_pending_ticks;
    int published;
    uint32_t updates_rx;
    uint32_t maneuvers_rx;
    uint32_t lanes_rx;
    uint32_t bus_tx;
    uint32_t bus_err_logs;
};

struct wcp_iap_ident_cfg {
    char name[128];
    char model[128];
    char manufacturer[64];
    char serial[64];
    char fw_version[64];
    char hw_version[64];
    char cur_lang[16];
    char sup_langs[128];
};

typedef void (*wcp_iap_log_fn)(const char *fmt, ...);

struct wcp_iap_proto_ops {
    wcp_iap_log_fn log_fn;
    int (*tx_bytes)(void *ctx, const uint8_t *data, size_t len);
    int (*mfi_copy_cert)(void *ctx, uint8_t **out_cert, size_t *out_len);
    int (*mfi_create_sig)(void *ctx, const uint8_t *digest20, size_t digest_len,
                          uint8_t **out_sig, size_t *out_len);
    void (*mfi_free)(void *ctx, void *ptr);
    void (*on_ident_accepted)(void *ctx);
    void (*on_nowplaying)(void *ctx, const struct wcp_iap_nowplaying *np);
    void (*on_comm_update)(void *ctx, const struct wcp_iap_comm *comm);
    void (*on_file_ready)(void *ctx, uint8_t file_id, const uint8_t *data, size_t len);
    void (*on_file_empty)(void *ctx, uint8_t file_id);
    void (*on_rgd_msg)(void *ctx, uint16_t msg_id, const uint8_t *msg, size_t len);
    void (*on_tel_lists)(void *ctx, const struct wcp_iap_tel_lists_delta *delta);
    void (*on_call_state)(void *ctx, const struct wcp_iap_call_state *call);
    void (*on_device_time)(void *ctx, const struct wcp_iap_device_time *dt);
    void (*on_link_reset)(void *ctx);
};

struct wcp_iap_ft_rx {
    int active;
    uint8_t file_id;
    uint32_t expected_size;
    uint32_t received;
    size_t buf_cap;
    uint8_t *buf;
};

struct wcp_iap_proto {
    struct wcp_iap_proto_ops ops;
    void *ctx;
    int detect_sent;
    int syn_sent;
    int link_up;
    int ident_ok;
    int auth_started;
    int auth_ok;
    int np_sub_sent;
    int np_rx_seen;
    int tel_sub_sent;
    int tel_rx_seen;
    int rgd_sub_sent;
    int rgd_rx_seen;
    int tel_lists_sub_sent;
    int tel_lists_rx_seen;
    int call_state_sub_sent;
    int call_state_rx_seen;
    int time_rx_seen;
    uint8_t local_seq;
    uint8_t last_peer_seq;
    uint8_t ctrl_sess_id;
    uint8_t ctrl_sess_ver;
    uint8_t ft_sess_id;
    uint8_t ft_sess_ver;
    int ft_sess_active;
    uint16_t peer_max_pkt;
    uint32_t unknown_msg_logs;
    uint32_t ft_rx_files;
    struct wcp_iap_ft_rx ft_rx;
    size_t rx_len;
    uint8_t rx_buf[WCP_IAP_RX_RING_MAX];
};

#define WCP_IAP_DS_FMT_PARAMS_DATA 0 /* {"params": {"data": <bytes>}} */
#define WCP_IAP_DS_FMT_FLAT_DATA   1 /* {"data": <bytes>} */
#define WCP_IAP_DS_FMT_IAP_SEND    2 /* {"type": "iAPSendMessage", "params": {"data": <bytes>}} */

struct wcp_iap_ds {
    int active;
    int size_incl_hdr;
    int raw_payload;
    int tx_fmt;
    int logged_raw_rx;
    uint8_t tx_cmd[4];
    uint64_t tx_seqno;
    size_t rx_len;
    uint8_t rx_buf[WCP_IAP_DS_RX_MAX];
    uint8_t tx_buf[WCP_IAP_DS_RX_MAX];
};

/* Host-testable HAP 2-byte LE framing + AirPlayDataStream + iAP2 Link/Session/TLV/PPS helpers */
int wcp_iap_record_encrypt(const uint8_t key[WCP_KEY_LEN], uint64_t *nonce_io,
                           const uint8_t *plain, size_t plain_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);

int wcp_iap_record_decrypt(const uint8_t key[WCP_KEY_LEN], uint64_t *nonce_io,
                           const uint8_t *rec, size_t rec_len,
                           uint8_t *out, size_t out_cap, size_t *out_len);

int wcp_iap_record_decrypt_select(const struct wcp_iap_key_pair *cands, unsigned num_cands,
                                  const uint8_t *rec, size_t rec_len,
                                  uint8_t *out, size_t out_cap, size_t *out_len,
                                  unsigned *matched_idx_out);

uint8_t wcp_iap_checksum(const uint8_t *data, size_t len);

void wcp_iap_ident_cfg_defaults(struct wcp_iap_ident_cfg *cfg);
void wcp_iap_parse_iap2_cfg_text(const char *txt, size_t len, struct wcp_iap_ident_cfg *cfg);
void wcp_iap_parse_dio_json_text(const char *txt, size_t len, struct wcp_iap_ident_cfg *cfg);
size_t wcp_iap_build_ident_1d01_cfg(const struct wcp_iap_ident_cfg *cfg, uint8_t *out, size_t cap);
size_t wcp_iap_build_ident_1d01(uint8_t *out, size_t cap);
size_t wcp_iap_build_start_nowplaying_5000(uint8_t *out, size_t cap);
size_t wcp_iap_build_stop_nowplaying_5002(uint8_t *out, size_t cap);
size_t wcp_iap_build_start_comm_4157(uint8_t *out, size_t cap);
size_t wcp_iap_build_stop_comm_4159(uint8_t *out, size_t cap);
size_t wcp_iap_build_start_call_state_4154(uint8_t *out, size_t cap);
size_t wcp_iap_build_stop_call_state_4156(uint8_t *out, size_t cap);
size_t wcp_iap_build_tel_cmd(uint8_t cmd, uint8_t arg, uint8_t *out, size_t cap,
                             uint16_t *msg_id_out);
size_t wcp_iap_build_start_tel_lists_4170(uint16_t recents_count, uint16_t favorites_count,
                                          uint8_t *out, size_t cap);
size_t wcp_iap_build_start_rgd_5200(uint16_t comp_id, uint8_t *out, size_t cap);
size_t wcp_iap_build_stop_rgd_5203(uint16_t comp_id, uint8_t *out, size_t cap);

int wcp_iap_parse_nowplaying_5001(const uint8_t *msg, size_t msg_len,
                                  struct wcp_iap_nowplaying *out);
void wcp_iap_merge_nowplaying(struct wcp_iap_nowplaying *cur,
                              const struct wcp_iap_nowplaying *delta);
int wcp_iap_parse_comm_4158(const uint8_t *msg, size_t msg_len,
                            struct wcp_iap_comm *out);
void wcp_iap_merge_comm(struct wcp_iap_comm *cur,
                        const struct wcp_iap_comm *delta);
int wcp_iap_parse_tel_lists_4171(const uint8_t *msg, size_t msg_len,
                                 struct wcp_iap_tel_lists_delta *out);
int wcp_iap_merge_tel_lists(struct wcp_iap_tel_lists *cur,
                            const struct wcp_iap_tel_lists_delta *delta);
int wcp_iap_parse_call_state_4155(const uint8_t *msg, size_t msg_len,
                                  struct wcp_iap_call_state *out);
void wcp_iap_merge_call_state(struct wcp_iap_call_state *cur,
                              const struct wcp_iap_call_state *delta);
int wcp_iap_parse_device_time_4e0b(const uint8_t *msg, size_t msg_len,
                                   struct wcp_iap_device_time *out);

void wcp_rgd_state_init(struct wcp_iap_rgd_state *st);
int wcp_rgd_find_maneuver_slot(const struct wcp_iap_rgd_state *st, uint16_t man_idx);
int wcp_rgd_find_lane_slot(const struct wcp_iap_rgd_state *st, uint16_t lg_idx);
int wcp_rgd_apply_msg(struct wcp_iap_rgd_state *st, uint16_t msg_id,
                      const uint8_t *msg, size_t msg_len, int *should_emit_out);
int wcp_rgd_tick_20ms(struct wcp_iap_rgd_state *st);

size_t wcp_iap_format_nowplaying_pps(const struct wcp_iap_nowplaying *np,
                                     char *out, size_t out_cap);
size_t wcp_iap_format_nowplaying_elapsed_pps(const struct wcp_iap_nowplaying *np,
                                             char *out, size_t out_cap);
size_t wcp_iap_format_nowplaying_elapsed_ms_pps(uint32_t elapsed_ms,
                                                char *out, size_t out_cap);
size_t wcp_iap_format_nowplaying_clear_pps(char *out, size_t out_cap);
size_t wcp_iap_format_call_state_pps(const struct wcp_iap_call_state *call,
                                     char *out, size_t out_cap);

void wcp_np_clock_reset(struct wcp_np_clock *clk);
int wcp_np_clock_on_update(struct wcp_np_clock *clk, uint64_t now_mono_ms,
                           const struct wcp_iap_nowplaying *np, int force_anchor,
                           uint32_t *elapsed_ms_out);
int wcp_np_clock_tick(struct wcp_np_clock *clk, uint64_t now_mono_ms,
                      uint32_t *elapsed_ms_out);

int wcp_iap_bplist_extract_data(const uint8_t *bp, size_t bp_len,
                                const uint8_t **data_out, size_t *data_len_out);
int wcp_iap_bplist_wrap_fmt(int fmt, const uint8_t *data, size_t data_len,
                            uint8_t *out, size_t out_cap, size_t *out_len);
int wcp_iap_bplist_wrap_data(const uint8_t *data, size_t data_len,
                             uint8_t *out, size_t out_cap, size_t *out_len);
int wcp_iap_ds_detect_header(const uint8_t *buf, size_t len, int *size_incl_hdr_out);
void wcp_iap_ds_init(struct wcp_iap_ds *ds);
int wcp_iap_ds_wrap_send(struct wcp_iap_ds *ds, const uint8_t *data, size_t data_len,
                         uint8_t *out, size_t out_cap, size_t *out_len);
int wcp_iap_ds_build_rply(const struct wcp_iap_ds *ds, const uint8_t cmd[4], uint64_t seqno,
                          uint8_t out[WCP_IAP_DS_HDR_LEN]);
int wcp_iap_ds_feed(struct wcp_iap_ds *ds, const uint8_t *chunk, size_t chunk_len,
                    int (*tx_raw_fn)(void *ctx, const uint8_t *data, size_t len),
                    int (*on_data_fn)(void *ctx, const uint8_t *data, size_t len),
                    void *ctx, wcp_iap_log_fn log_fn);

struct wcp_iap_rxq {
    uint32_t head;
    uint32_t tail;
    uint32_t used;
    uint32_t drops;
    uint8_t buf[WCP_IAP_CMD_RXQ_BYTES];
};

void wcp_iap_rxq_init(struct wcp_iap_rxq *q);
int wcp_iap_rxq_push(struct wcp_iap_rxq *q, const uint8_t *data, size_t len);
int wcp_iap_rxq_pop(struct wcp_iap_rxq *q, uint8_t *out, size_t out_cap, size_t *out_len);

void wcp_iap_proto_init(struct wcp_iap_proto *p, const struct wcp_iap_proto_ops *ops, void *ctx);
void wcp_iap_proto_destroy(struct wcp_iap_proto *p);
int wcp_iap_proto_send_detect(struct wcp_iap_proto *p);
int wcp_iap_proto_feed(struct wcp_iap_proto *p, const uint8_t *data, size_t len);
int wcp_iap_proto_send_start_np(struct wcp_iap_proto *p, const char *reason);
int wcp_iap_proto_send_stop_np(struct wcp_iap_proto *p);
int wcp_iap_proto_send_start_tel(struct wcp_iap_proto *p, const char *reason);
int wcp_iap_proto_send_stop_tel(struct wcp_iap_proto *p);
int wcp_iap_proto_send_start_tel_lists(struct wcp_iap_proto *p, const char *reason);
int wcp_iap_proto_send_start_call_state(struct wcp_iap_proto *p, const char *reason);
int wcp_iap_proto_send_stop_call_state(struct wcp_iap_proto *p);
int wcp_iap_proto_send_tel_cmd(struct wcp_iap_proto *p, uint8_t cmd, uint8_t arg);
int wcp_iap_proto_send_start_rgd(struct wcp_iap_proto *p, const char *reason);
int wcp_iap_proto_send_stop_rgd(struct wcp_iap_proto *p);

#ifndef WCP_HOST_TEST
typedef int (*wcp_iap_bind_fn)(int fd, const struct qnx_sockaddr *addr, qnx_socklen_t len);
typedef int (*wcp_iap_close_fn)(int fd);
typedef int (*wcp_iap_mfi_cert_fn)(uint8_t **out_cert, size_t *out_len);
typedef int (*wcp_iap_mfi_sig_fn)(const uint8_t *digest20, size_t len, uint8_t **out_sig, size_t *out_len);
typedef void (*wcp_iap_pps_hook_fn)(void);
typedef int (*wcp_iap_cmd_tx_fn)(void *session, const uint8_t *data, size_t len, uint32_t seq);
typedef int (*wcp_iap_bt_released_fn)(void);
typedef void (*wcp_iap_session_ref_fn)(void *session);

struct wcp_iap_channel_ops {
    wcp_iap_log_fn log_fn;
    wcp_iap_bind_fn bind_fn;
    wcp_iap_close_fn close_fn;
    wcp_iap_mfi_cert_fn mfi_copy_cert;
    wcp_iap_mfi_sig_fn mfi_create_sig;
    wcp_iap_pps_hook_fn pps_reader_start;
    wcp_iap_pps_hook_fn pps_reader_stop;
};

struct wcp_iap_cmd_ops {
    wcp_iap_log_fn log_fn;
    wcp_iap_cmd_tx_fn send_cmd_fn;
    wcp_iap_bt_released_fn is_bt_released_fn;
    wcp_iap_session_ref_fn session_retain_fn;
    wcp_iap_session_ref_fn session_release_fn;
    wcp_iap_mfi_cert_fn mfi_copy_cert;
    wcp_iap_mfi_sig_fn mfi_create_sig;
    wcp_iap_pps_hook_fn pps_reader_start;
    wcp_iap_pps_hook_fn pps_reader_stop;
};

void wcp_iap_channel_init(const struct wcp_iap_channel_ops *ops);
int wcp_iap_channel_start(uint16_t family,
                          const struct wcp_iap_key_pair *cands,
                          unsigned num_cands,
                          int send_as_is,
                          uint16_t *bound_port_out);
void wcp_iap_channel_stop(void);

void wcp_iap_cmd_init(const struct wcp_iap_cmd_ops *ops);
int wcp_iap_cmd_start(void *session, void *owner);
int wcp_iap_cmd_enqueue_rx(const uint8_t *data, size_t len);
void wcp_iap_cmd_stop_for_owner(void *owner);
void wcp_iap_cmd_stop(void);
#endif /* !WCP_HOST_TEST */

#ifdef __cplusplus
}
#endif

#endif /* P0916_WCP_IAP_CHANNEL_H */
