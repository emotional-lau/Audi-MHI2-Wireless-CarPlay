#define WCP_PROFILE_NEED_AIRPLAY_FP 1
#include "profiles/wcp_profile.h"
#include "qnx65_abi.h"
#include "wcp_altscreen_relay.h"
#include "wcp_audio_relay.h"
#include "wcp_crypto.h"
#include "wcp_ctrl_client.h"
#include "wcp_iap_channel.h"
#include "wcp_pairing.h"

#define WCP_EXPORT __attribute__((visibility("default")))

/* Default libairplay.so (210.81) session/screen offsets (overridable by CLU6 profiles) */
#ifndef WCP_CP210_SESS_EVENT_CLIENT
#define WCP_CP210_SESS_EVENT_CLIENT 0x2c0u
#endif
#ifndef WCP_CP210_SESS_MAIN_AUDIO
#define WCP_CP210_SESS_MAIN_AUDIO 0x2d0u
#endif
#ifndef WCP_CP210_SESS_ALT_AUDIO
#define WCP_CP210_SESS_ALT_AUDIO 0xb50u
#endif
#ifndef WCP_CP210_SESS_TIMING_FD
#define WCP_CP210_SESS_TIMING_FD 0x13d4u
#endif
#ifndef WCP_CP210_SESS_SCREEN
#define WCP_CP210_SESS_SCREEN 0x1414u
#endif
#ifndef WCP_CP210_SCREEN_AES_VALID
#define WCP_CP210_SCREEN_AES_VALID 0x1e4u
#endif

/* Verified libairplay.so object layout constants */
enum {
    CP210_HTTP_SERVER_CREATE_RVA = WCP_CP210_HTTP_SERVER_CREATE_RVA,
    CP210_DELEGATE_WORDS = 11u,

    CP210_CONN_OWNER = 0x08u,
    CP210_CONN_SOCK = 0x38u,
    CP210_CONN_RESP_MSG = 0xc8u,

    CP210_MSG_HDR = 0x10u,
    CP210_MSG_HDR_CAP = 0x2000u,
    CP210_MSG_HDR_LEN = 0x2010u,
    CP210_MSG_EXTRA_PTR = 0x2014u,
    CP210_MSG_EXTRA_LEN = 0x2018u,
    CP210_MSG_METHOD_PTR = 0x201cu,
    CP210_MSG_METHOD_LEN = 0x2020u,
    CP210_MSG_URL_PTR = 0x204cu,
    CP210_MSG_URL_LEN = 0x2050u,
    CP210_MSG_PROTO_PTR = 0x206cu,
    CP210_MSG_PROTO_LEN = 0x2070u,
    CP210_MSG_CONTENT_LENGTH = 0x2088u,
    CP210_MSG_HDR_READ = 0x2098u,
    CP210_MSG_BODY_PTR = 0x209cu,
    CP210_MSG_BODY_LEN = 0x20a0u,
    CP210_MSG_BODY_MAX = 0x20a4u,
    CP210_MSG_BODY_OFF = 0x20a8u,

    CP210_SESS_EVENT_CLIENT = WCP_CP210_SESS_EVENT_CLIENT,
    CP210_SESS_MAIN_AUDIO = WCP_CP210_SESS_MAIN_AUDIO,
    CP210_SESS_ALT_AUDIO = WCP_CP210_SESS_ALT_AUDIO,
    CP210_SESS_TIMING_FD = WCP_CP210_SESS_TIMING_FD,
    CP210_SESS_SCREEN = WCP_CP210_SESS_SCREEN,

    CP210_AUDIO_SOCK = 0x10u,
    CP210_AUDIO_FRAME_BYTES = 0x640u,
    CP210_SCREEN_AES_VALID = WCP_CP210_SCREEN_AES_VALID,
    CP210_NET_READ = 0x14u
};

/* Verified dio_manager fixed ET_EXEC addresses (image base 0x100000, profile-selected) */
enum {
    P0916_DIO_NEW_MGR_RET = WCP_DIO_NEW_MGR_RET,
    P0916_DIO_MGR_SIZE = WCP_DIO_MGR_SIZE,
    P0916_DIO_IFACE_RET = WCP_DIO_IFACE_RET,
    P0916_DIO_FILL_DIMS_ADDR = WCP_DIO_FILL_DIMS_ADDR,
    P0916_DIO_RESTART_MDNSD_ADDR = WCP_DIO_RESTART_MDNSD_ADDR,
    P0916_DIO_START_AIRPLAY_ADDR = WCP_DIO_START_AIRPLAY_ADDR,
    P0916_DIO_DIMS_OFFSET = WCP_DIO_DIMS_OFFSET,
    P0916_DIO_SI_INIT_SHAREDPTR_RET = WCP_DIO_SI_INIT_SHAREDPTR_RET,
    P0916_DIO_AP_PROXY_CTOR_ADDR = WCP_DIO_AP_PROXY_CTOR_ADDR,
    P0916_DIO_AP_PROXY_NOTIFY_ADDR = WCP_DIO_AP_PROXY_NOTIFY_ADDR,
    P0916_DIO_AP_PROXY_DTOR_ADDR = WCP_DIO_AP_PROXY_DTOR_ADDR,
    P0916_DIO_PPS_PROXY_OFF = WCP_DIO_PPS_PROXY_OFF,
    P0916_DIO_PPS_PROXY_STOP_ADDR = WCP_DIO_PPS_PROXY_STOP_ADDR,
    P0916_DIO_PPS_PROXY_START_ADDR = WCP_DIO_PPS_PROXY_START_ADDR,
    P0916_DIO_DSI_CARPLAY_OFF = WCP_DIO_DSI_CARPLAY_OFF,
    P0916_DIO_NIGHTMODE_OFF = WCP_DIO_NIGHTMODE_OFF
};

#define WCP_MAX_CTRL 16u
#define WCP_MAX_SESS 8u
#define WCP_STREAMS 5u
#define WCP_FRAME_LIMIT (16u * 1024u * 1024u)
#define WCP_SETUP_BODY_LIMIT (1024u * 1024u)
#define WCP_MIC_AU_LIMIT (1416u)

/* ---------------- Safe accessors & zero-secret monotonic logging ---------------- */

static uint32_t read_u32(const void *base, size_t off)
{
    uint32_t v;
    memcpy(&v, (const uint8_t *)base + off, sizeof(v));
    return v;
}

static void write_u32(void *base, size_t off, uint32_t v)
{
    memcpy((uint8_t *)base + off, &v, sizeof(v));
}

static uint64_t read_u64(const void *base, size_t off)
{
    uint64_t v;
    memcpy(&v, (const uint8_t *)base + off, sizeof(v));
    return v;
}

static void write_u64(void *base, size_t off, uint64_t v)
{
    memcpy((uint8_t *)base + off, &v, sizeof(v));
}

static void *read_ptr(const void *base, size_t off)
{
    void *p;
    memcpy(&p, (const uint8_t *)base + off, sizeof(p));
    return p;
}

static void write_ptr(void *base, size_t off, const void *p)
{
    memcpy((uint8_t *)base + off, &p, sizeof(p));
}

static uint32_t read_le32_bytes(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void write_le32_bytes(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void le64_bytes(uint64_t v, uint8_t out[8])
{
    for (unsigned i = 0u; i < 8u; ++i)
        out[i] = (uint8_t)(v >> (8u * i));
}

#define WCP_LIVE_LOG_CAP (128u * 1024u)
#define WCP_MAIN_LOG_ROTATE_BYTES (512u * 1024u)

static qnx_pthread_mutex_t g_log_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static qnx_pthread_mutex_t g_live_log_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static qnx_FILE *g_log_fp = NULL;
static qnx_FILE *g_live_log_fp = NULL;
static size_t g_live_log_bytes = 0u;
static size_t g_log_rotate_bytes = WCP_MAIN_LOG_ROTATE_BYTES;
static size_t g_log_bytes = 0u;
static char g_log_path[256];
static int g_log_init_done = 0;
static int g_live_log_init_done = 0;

static int wcp_has_sub(const char *s, const char *sub)
{
    size_t slen = strlen(sub);
    if (!s || slen == 0u)
        return 0;
    for (const char *p = s; *p != '\0'; ++p) {
        if (strncmp(p, sub, slen) == 0)
            return 1;
    }
    return 0;
}

static int wcp_is_live_critical_msg(const char *msg)
{
    static const char *const k_prefixes[] = {
        "SETUP_", "IAP_", "WCP_PPS_", "TEARDOWN", "CONTROL_ENCRYPTED",
        "PAIR_", "WCP_SERVER_READY", "WCP_DIO_MGR", "WCP_ABORT",
        "WCP_FP_", "ALTSCREEN_RELAY_", "SI_IAP2_", "WCP_CONN_",
        "WCP_CTRL_RX_ERR", "WCP_CTRL_TX_ERR", "WCP_EV_TX_ERR",
        "AUDIO_RELAY_START_ERR", "AUDIO_RX_AUTH_FAIL", "SCREEN_AUTH_FAIL",
        "WCP_CTRL_PAUSED_WIRED", "WCP_CTRL_PAUSED_NOT_READY", "WCP_CTRL_PAUSED_MDNS_DOWN"
    };
    if (!msg)
        return 0;
    if (wcp_has_sub(msg, "ERR") || wcp_has_sub(msg, "FAIL"))
        return 1;
    if (strncmp(msg, "AUDIO_RELAY_", 12u) == 0 &&
        strncmp(msg, "AUDIO_RELAY_START_ERR", 21u) != 0)
        return 0;
    if (strncmp(msg, "IAP_CMD_TX_DONE", 15u) == 0 ||
        strncmp(msg, "IAP_NP_UPD", 10u) == 0 ||
        strncmp(msg, "IAP_FT_SETUP", 12u) == 0 ||
        strncmp(msg, "IAP_FT_END", 10u) == 0 ||
        strncmp(msg, "IAP_TEL_LISTS ", 14u) == 0)
        return 0;
    for (size_t i = 0u; i < sizeof(k_prefixes) / sizeof(k_prefixes[0]); ++i) {
        size_t plen = strlen(k_prefixes[i]);
        if (strncmp(msg, k_prefixes[i], plen) == 0)
            return 1;
    }
    return 0;
}

static uint32_t u32_divmod(uint32_t num, uint32_t den, uint32_t *rem_out)
{
    uint32_t q = 0u, r = 0u;
    if (den == 0u) {
        if (rem_out) *rem_out = 0u;
        return 0u;
    }
    for (int i = 31; i >= 0; --i) {
        r = (r << 1) | ((num >> (unsigned)i) & 1u);
        if (r >= den) {
            r -= den;
            q |= (1u << (unsigned)i);
        }
    }
    if (rem_out)
        *rem_out = r;
    return q;
}

static uint64_t wcp_monotonic_ms(void)
{
    struct qnx_timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    if (clock_gettime(QNX_CLOCK_MONOTONIC, &ts) != 0)
        return 0ULL;
    uint32_t sec = ts.tv_sec >= 0 ? (uint32_t)ts.tv_sec : 0u;
    uint32_t ns = ts.tv_nsec >= 0 ? (uint32_t)ts.tv_nsec : 0u;
    return (uint64_t)sec * 1000ULL + (uint64_t)u32_divmod(ns, 1000000u, NULL);
}

static size_t wcp_file_size_bytes(const char *path)
{
    if (!path || path[0] == '\0')
        return 0u;
    qnx_FILE *fp = fopen(path, "rb");
    if (!fp)
        return 0u;
    uint8_t buf[512];
    size_t total = 0u;
    for (;;) {
        size_t nr = fread(buf, 1u, sizeof(buf), fp);
        if (nr == 0u)
            break;
        total += nr;
        if (g_log_rotate_bytes > 0u && total >= g_log_rotate_bytes)
            break;
    }
    (void)fclose(fp);
    return total;
}

static void wcp_main_log_rotate_locked(void)
{
    if (g_log_path[0] == '\0')
        return;
    if (g_log_fp) {
        (void)fclose(g_log_fp);
        g_log_fp = NULL;
    }
    char prev_path[264];
    int pn = snprintf(prev_path, sizeof(prev_path), "%s.prev", g_log_path);
    if (pn > 0 && (size_t)pn < sizeof(prev_path)) {
        (void)unlink(prev_path);
        (void)rename(g_log_path, prev_path);
    }
    g_log_fp = fopen(g_log_path, "wb");
    g_log_bytes = 0u;
}

static void wcp_log(const char *fmt, ...)
{
    struct qnx_timespec ts;
    char msg[256];
    char line[320];
    va_list ap;

    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    (void)clock_gettime(QNX_CLOCK_MONOTONIC, &ts);

    va_start(ap, fmt);
    (void)vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    uint32_t ns = ts.tv_nsec >= 0 ? (uint32_t)ts.tv_nsec : 0u;
    int ms = (int)u32_divmod(ns, 1000000u, NULL);
    int pid = getpid();
    int len = snprintf(line, sizeof(line), "%d.%03d pid=%d %s\n", ts.tv_sec, ms, pid, msg);
    if (len <= 0)
        return;
    if ((size_t)len >= sizeof(line))
        len = (int)(sizeof(line) - 1u);

    pthread_mutex_lock(&g_log_lock);
    if (!g_log_init_done) {
        g_log_init_done = 1;
        const char *path = getenv("P0916_WCP_LOG");
        if (path && path[0] != '\0') {
            snprintf(g_log_path, sizeof(g_log_path), "%s", path);
            g_log_bytes = wcp_file_size_bytes(g_log_path);
            if (g_log_rotate_bytes > 0u && g_log_bytes >= g_log_rotate_bytes)
                wcp_main_log_rotate_locked();
            else
                g_log_fp = fopen(g_log_path, "a");
        }
    }
    if (g_log_fp) {
        if (g_log_rotate_bytes > 0u && g_log_bytes > 0u &&
            g_log_bytes + (size_t)len > g_log_rotate_bytes) {
            wcp_main_log_rotate_locked();
        }
        if (g_log_fp) {
            size_t wn = fwrite(line, 1u, (size_t)len, g_log_fp);
            (void)fflush(g_log_fp);
            g_log_bytes += wn;
        }
    }
    pthread_mutex_unlock(&g_log_lock);

    if (wcp_is_live_critical_msg(msg)) {
        pthread_mutex_lock(&g_live_log_lock);
        if (!g_live_log_init_done) {
            g_live_log_init_done = 1;
            const char *live_path = getenv("P0916_WCP_LIVE_LOG");
            char live_path_buf[256];
            if (!live_path || live_path[0] == '\0') {
                const char *ptr_path = getenv("P0916_WCP_LIVE_LOG_PTR");
                if (!ptr_path || ptr_path[0] == '\0')
                    ptr_path = "/ramdisk/p0916-btstack-trial/wcp_live_log.path";
                qnx_FILE *pfp = fopen(ptr_path, "rb");
                if (pfp) {
                    size_t pn = fread(live_path_buf, 1u, sizeof(live_path_buf) - 1u, pfp);
                    (void)fclose(pfp);
                    live_path_buf[pn] = '\0';
                    while (pn > 0u && (live_path_buf[pn - 1u] == '\n' ||
                                       live_path_buf[pn - 1u] == '\r' ||
                                       live_path_buf[pn - 1u] == ' ' ||
                                       live_path_buf[pn - 1u] == '\t')) {
                        live_path_buf[--pn] = '\0';
                    }
                    if (live_path_buf[0] != '\0')
                        live_path = live_path_buf;
                }
            }
            if (live_path && live_path[0] != '\0')
                g_live_log_fp = fopen(live_path, "a");
        }
        if (g_live_log_fp) {
            if (g_live_log_bytes + (size_t)len <= WCP_LIVE_LOG_CAP) {
                size_t wn = fwrite(line, 1u, (size_t)len, g_live_log_fp);
                if (wn == (size_t)len && fflush(g_live_log_fp) == 0) {
                    g_live_log_bytes += (size_t)len;
                } else {
                    (void)fclose(g_live_log_fp);
                    g_live_log_fp = NULL;
                }
            } else {
                (void)fclose(g_live_log_fp);
                g_live_log_fp = NULL;
            }
        }
        pthread_mutex_unlock(&g_live_log_lock);
    }
}

/* ---------------- Dynamic target resolution (zero DT_NEEDED on libairplay.so) ---------------- */

typedef int (*http_server_create_fn)(void **out, const void *del);
typedef void (*http_server_set_queue_fn)(void *server, void *queue);
typedef int (*http_msg_read_fn)(int fd, void *msg);
typedef int (*socket_write_data_fn)(int fd, void **iov_p, int *count_p);
typedef int (*socket_recvfrom_fn)(int fd, void *buf, size_t cap, size_t *len,
                                  void *from, qnx_socklen_t from_len,
                                  void *to, qnx_socklen_t to_len, int64_t *ts, uint32_t *flags);
typedef qnx_ssize_t (*sendto_fn)(int fd, const void *buf, size_t len, int flags,
                                 const struct qnx_sockaddr *to, qnx_socklen_t to_len);
typedef qnx_ssize_t (*recvfrom_fn)(int fd, void *buf, size_t len, int flags,
                                   struct qnx_sockaddr *from, qnx_socklen_t *from_len);
typedef int (*close_fn)(int fd);
typedef int (*bind_fn)(int fd, const struct qnx_sockaddr *addr, qnx_socklen_t addrlen);
typedef int (*dns_register_fn)(void **sdRef, uint32_t flags, uint32_t ifIdx, const char *name,
                               const char *regtype, const char *domain, const char *host,
                               uint16_t port, uint16_t txtLen, const void *txtRecord,
                               void *callBack, void *context);
typedef int (*txt_set_value_fn)(void *txtRecord, const char *key, uint8_t valueSize, const void *value);
typedef uint64_t (*airplay_features_fn)(void);
typedef uint64_t (*airplay_dev_id_fn)(int *err);
typedef void *(*airplay_copy_info_fn)(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3);
typedef int (*airplay_session_setup_fn)(void *session, void *request, void **response);
typedef int (*airplay_session_teardown_fn)(void *session, void *request, uintptr_t reason, void *done_out);
typedef void (*airplay_cmd_completion_fn)(int status, const void *response, void *ctx);
typedef int (*airplay_session_send_cmd_fn)(void *session, const void *cmd_dict,
                                              airplay_cmd_completion_fn completion, void *ctx);
typedef int (*airplay_session_set_nm_fn)(void *session, int night_mode, void *completion, void *context);
typedef int (*http_client_create_fn)(void **out, int fd);
typedef int (*screen_set_sec_fn)(void *screen, const void *key, const void *iv);
typedef int (*screen_proc_frames_fn)(void *screen, void *net, int timeout);
typedef int (*screen_net_read_fn)(void *net, size_t min_len, size_t max_len,
                                  void *buf, size_t *out_len, int flags, int timeout);
typedef int (*rtp_jb_init_fn)(void *jb, uint32_t sample_rate, uint32_t bytes_per_frame, uint32_t buf_ms);
typedef void (*derive_screen_aes_fn)(const void *master_key, size_t master_len, uint64_t sid,
                                     uint8_t out_key[16], uint8_t out_iv[16]);
typedef int (*aes_ctr_init_fn)(void *ctx, const uint8_t key[16], const uint8_t iv[16]);
typedef int (*aes_ctr_update_fn)(void *ctx, const void *src, size_t len, void *dst);
typedef void (*aes_ctr_final_fn)(void *ctx);

typedef int (*mfi_copy_cert_fn)(uint8_t **out_cert, size_t *out_len);
typedef int (*mfi_create_sig_fn)(const uint8_t *digest20, size_t len, uint8_t **out_sig, size_t *out_len);

typedef void *(*cf_str_create_fn)(void *alloc, const char *cstr, uint32_t encoding);
typedef int (*cf_str_get_cstr_fn)(const void *str, char *buf, long buf_size, uint32_t encoding);
typedef uint32_t (*cf_str_type_fn)(void);
typedef const void *(*cf_retain_fn)(const void *cf);
typedef void (*cf_release_fn)(const void *cf);
typedef uint32_t (*cf_get_type_fn)(const void *cf);
typedef uint32_t (*cf_type_id_fn)(void);
typedef void *(*cf_array_create_mut_fn)(const void *alloc, long cap, const void *callbacks);
typedef void (*cf_array_append_fn)(void *arr, const void *val);
typedef long (*cf_array_count_fn)(const void *arr);
typedef void *(*cf_array_at_fn)(const void *arr, long idx);
typedef void *(*cf_dict_create_mut_fn)(const void *alloc, long cap, const void *kcb, const void *vcb);
typedef long (*cf_dict_count_fn)(const void *dict);
typedef void (*cf_dict_keys_vals_fn)(const void *dict, const void **keys, const void **vals);
typedef void *(*cf_dict_get_fn)(const void *dict, const void *key);
typedef void (*cf_dict_set_val_fn)(void *dict, const void *key, const void *val);
typedef void (*cf_dict_remove_fn)(void *dict, const void *key);
typedef int (*cf_dict_set_cstr_fn)(void *dict, const void *key, const char *val, int len);
typedef int (*cf_dict_set_i64_fn)(void *dict, const void *key, int64_t val);
typedef int64_t (*cf_dict_get_i64_fn)(const void *dict, const void *key, int *err);
typedef void *(*cf_plist_parse_fn)(const void *bytes, size_t len, uint32_t flags, uint32_t req_type, int *err);
typedef void *(*cf_plist_data_fn)(void *alloc, const void *plist, long fmt, long opts, void **err);
typedef void *(*cf_data_create_fn)(void *alloc, const uint8_t *bytes, long length);
typedef const uint8_t *(*cf_data_ptr_fn)(const void *data);
typedef long (*cf_data_len_fn)(const void *data);

typedef int (*http_msg_body_fn)(void *msg, const char *ctype, const void *data, size_t len);
typedef int (*http_msg_bodylen_fn)(void *msg, size_t len);
typedef int (*http_hdr_parse_fn)(void *hdr);
typedef int (*http_hdr_init_resp_fn)(void *hdr, const char *proto, int status, const char *reason);
typedef int (*http_hdr_set_field_fn)(void *hdr, const char *name, const char *fmt, ...);
typedef int (*http_conn_send_resp_fn)(void *conn);

typedef int (*del_open_fn)(void *conn);
typedef void (*del_fin_fn)(void *conn);
typedef int (*del_handle_fn)(void *conn, void *msg);

typedef void *(*cxx_new_fn)(size_t size, const void *tag);
typedef void (*cxx_delete_fn)(void *ptr);
typedef int (*cf_obj_set_cstr_fn)(void *obj, void *queue, void *func, uint32_t flags,
                                  const void *prop, const void *qual, const char *str, int len);
typedef void *(*shared_ptr_assign_fn)(void *dst, const void *src);
typedef void (*dispatch_ret_rel_fn)(void *obj);

struct stock_syms {
    http_server_create_fn http_server_create;
    http_server_set_queue_fn http_server_set_queue;
    http_msg_read_fn http_msg_read;
    socket_write_data_fn socket_write_data;
    socket_recvfrom_fn socket_recvfrom;
    sendto_fn sendto_fn;
    recvfrom_fn recvfrom_fn;
    close_fn close_fn;
    bind_fn bind_fn;
    dns_register_fn dns_register;
    txt_set_value_fn txt_set_value;
    airplay_features_fn airplay_features;
    airplay_dev_id_fn airplay_dev_id;
    airplay_copy_info_fn airplay_copy_info;
    airplay_session_setup_fn session_setup;
    airplay_session_teardown_fn session_teardown;
    airplay_session_send_cmd_fn session_send_cmd;
    airplay_session_set_nm_fn session_set_night_mode;
    http_client_create_fn http_client_create;
    screen_set_sec_fn screen_set_sec;
    screen_proc_frames_fn screen_proc_frames;
    rtp_jb_init_fn rtp_jb_init;
    derive_screen_aes_fn derive_screen_aes;
    aes_ctr_init_fn aes_ctr_init;
    aes_ctr_update_fn aes_ctr_update;
    aes_ctr_final_fn aes_ctr_final;

    mfi_copy_cert_fn mfi_copy_cert;
    mfi_create_sig_fn mfi_create_sig;

    cf_str_create_fn cf_str;
    cf_str_get_cstr_fn cf_str_get_cstr;
    cf_str_type_fn cf_str_type;
    cf_retain_fn cf_retain;
    cf_release_fn cf_rel;
    cf_get_type_fn cf_type;
    cf_type_id_fn cf_dict_type;
    cf_type_id_fn cf_array_type;
    cf_array_create_mut_fn cf_array_create_mut;
    cf_array_append_fn cf_array_append;
    cf_array_count_fn cf_array_count;
    cf_array_at_fn cf_array_at;
    cf_dict_create_mut_fn cf_dict_create_mut;
    cf_dict_count_fn cf_dict_count;
    cf_dict_keys_vals_fn cf_dict_keys_vals;
    cf_dict_get_fn cf_dict_get;
    cf_dict_set_val_fn cf_dict_set_val;
    cf_dict_remove_fn cf_dict_remove;
    const void *kcf_arr_cb;
    const void *kcf_dict_kcb;
    const void *kcf_dict_vcb;
    cf_dict_set_cstr_fn cf_dict_set_cstr;
    cf_dict_set_i64_fn cf_dict_set_i64;
    cf_dict_get_i64_fn cf_dict_get_i64;
    cf_plist_parse_fn cf_plist_parse;
    cf_plist_data_fn cf_plist_data;
    cf_data_create_fn cf_data_create;
    cf_type_id_fn cf_data_type;
    cf_data_ptr_fn cf_data_ptr;
    cf_data_len_fn cf_data_len;

    http_msg_body_fn http_msg_body;
    http_msg_bodylen_fn http_msg_bodylen;
    http_hdr_parse_fn http_hdr_parse;
    http_hdr_init_resp_fn http_hdr_init_resp;
    http_hdr_set_field_fn http_hdr_set_field;
    http_conn_send_resp_fn http_conn_send_resp;

    cxx_new_fn cxx_new;
    cxx_delete_fn cxx_delete;
    cf_obj_set_cstr_fn cf_obj_set_cstr;
    shared_ptr_assign_fn shared_ptr_assign;
    dispatch_ret_rel_fn disp_retain;
    dispatch_ret_rel_fn disp_release;

    uintptr_t libairplay_base;
    int fp_verified;
    int cf_ready;
    int cf_mut_ready;
};

static struct stock_syms g_syms;
static qnx_pthread_once_t g_sym_once = QNX_PTHREAD_ONCE_INIT;
static qnx_pthread_mutex_t g_sym_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static int g_syms_resolved = 0;

static void dio_pps_reader_start(void);
static void dio_pps_reader_stop(void);
static int wcp_iap_send_command(void *session, const uint8_t *data, size_t len, uint32_t seq);
static int wcp_is_bt_released(void);
static void wcp_cf_retain_wrap(void *session);
static void wcp_cf_release_wrap(void *session);

static void do_resolve_syms(void)
{
#define RES(field, name) do { void *p__ = dlsym(QNX_RTLD_NEXT, (name)); memcpy(&g_syms.field, &p__, sizeof(p__)); } while (0)
    RES(http_server_create, "HTTPServerCreate");
    RES(http_server_set_queue, "HTTPServerSetDispatchQueue");
    RES(http_msg_read, "HTTPMessageReadMessage");
    RES(socket_write_data, "SocketWriteData");
    RES(socket_recvfrom, "SocketRecvFrom");
    RES(sendto_fn, "sendto");
    RES(recvfrom_fn, "recvfrom");
    RES(close_fn, "close");
    RES(bind_fn, "bind");
    RES(dns_register, "DNSServiceRegister");
    RES(txt_set_value, "TXTRecordSetValue");
    RES(airplay_features, "AirPlayGetFeatures");
    RES(airplay_dev_id, "AirPlayGetDeviceID");
    RES(airplay_copy_info, "AirPlayCopyServerInfo");
    RES(session_setup, "AirPlayReceiverSessionSetup");
    RES(session_teardown, "AirPlayReceiverSessionTearDown");
    RES(session_send_cmd, "AirPlayReceiverSessionSendCommand");
    RES(session_set_night_mode, "AirPlayReceiverSessionSetNightMode");
    RES(http_client_create, "HTTPClientCreateWithSocket");
    RES(screen_set_sec, "AirPlayReceiverSessionScreen_SetSecurityInfo");
    RES(screen_proc_frames, "AirPlayReceiverSessionScreen_ProcessFrames");
    RES(rtp_jb_init, "RTPJitterBufferInit");
    RES(derive_screen_aes, "AirPlay_DeriveAESKeySHA512ForScreen");
    RES(aes_ctr_init, "AES_CTR_Init");
    RES(aes_ctr_update, "AES_CTR_Update");
    RES(aes_ctr_final, "AES_CTR_Final");

    RES(mfi_copy_cert, "APSMFiPlatform_CopyCertificate");
    RES(mfi_create_sig, "APSMFiPlatform_CreateSignature");

    RES(cf_str, "CFStringCreateWithCString");
    RES(cf_str_get_cstr, "CFStringGetCString");
    RES(cf_str_type, "CFStringGetTypeID");
    RES(cf_retain, "CFRetain");
    RES(cf_rel, "CFRelease");
    RES(cf_type, "CFGetTypeID");
    RES(cf_dict_type, "CFDictionaryGetTypeID");
    RES(cf_array_type, "CFArrayGetTypeID");
    RES(cf_array_create_mut, "CFArrayCreateMutable");
    RES(cf_array_append, "CFArrayAppendValue");
    RES(cf_array_count, "CFArrayGetCount");
    RES(cf_array_at, "CFArrayGetValueAtIndex");
    RES(cf_dict_create_mut, "CFDictionaryCreateMutable");
    RES(cf_dict_count, "CFDictionaryGetCount");
    RES(cf_dict_keys_vals, "CFDictionaryGetKeysAndValues");
    RES(cf_dict_get, "CFDictionaryGetValue");
    RES(cf_dict_set_val, "CFDictionarySetValue");
    RES(cf_dict_remove, "CFDictionaryRemoveValue");
    g_syms.kcf_arr_cb = dlsym(QNX_RTLD_NEXT, "kCFLArrayCallBacksCFLTypes");
    g_syms.kcf_dict_kcb = dlsym(QNX_RTLD_NEXT, "kCFLDictionaryKeyCallBacksCFLTypes");
    g_syms.kcf_dict_vcb = dlsym(QNX_RTLD_NEXT, "kCFLDictionaryValueCallBacksCFLTypes");
    RES(cf_dict_set_cstr, "CFDictionarySetCString");
    RES(cf_dict_set_i64, "CFDictionarySetInt64");
    RES(cf_dict_get_i64, "CFDictionaryGetInt64");
    RES(cf_plist_parse, "CFCreateWithPlistBytes");
    RES(cf_plist_data, "CFPropertyListCreateData");
    RES(cf_data_create, "CFDataCreate");
    RES(cf_data_type, "CFDataGetTypeID");
    RES(cf_data_ptr, "CFDataGetBytePtr");
    RES(cf_data_len, "CFDataGetLength");

    RES(http_msg_body, "HTTPMessageSetBody");
    RES(http_msg_bodylen, "HTTPMessageSetBodyLength");
    RES(http_hdr_parse, "HTTPHeader_Parse");
    RES(http_hdr_init_resp, "HTTPHeader_InitResponse");
    RES(http_hdr_set_field, "HTTPHeader_SetField");
    RES(http_conn_send_resp, "HTTPConnectionSendResponse");

    RES(cxx_new, "_ZnwjRKSt9nothrow_t");
    RES(cxx_delete, "_ZdlPv");
    RES(cf_obj_set_cstr, "CFObjectSetPropertyCString");
    RES(shared_ptr_assign, "_ZN4util20SharedPtrDefaultBaseaSERKS0_");
    RES(disp_retain, "dispatch_retain");
    RES(disp_release, "dispatch_release");
#undef RES

    if (g_syms.http_server_create) {
        uintptr_t fn_addr = (uintptr_t)(const void *)g_syms.http_server_create;
        if (fn_addr > CP210_HTTP_SERVER_CREATE_RVA) {
            uintptr_t base = fn_addr - CP210_HTTP_SERVER_CREATE_RVA;
            int ok = 1;
            size_t count = sizeof(p0916_stock210_fingerprints) / sizeof(p0916_stock210_fingerprints[0]);
            for (size_t i = 0u; i < count; ++i) {
                const uint8_t *p = (const uint8_t *)(base + p0916_stock210_fingerprints[i].rva);
                if (memcmp(p, p0916_stock210_fingerprints[i].bytes, 16u) != 0) {
                    ok = 0;
                    wcp_log("WCP_FP_MISMATCH idx=%u", (unsigned)i);
                    break;
                }
            }
            if (ok) {
                g_syms.libairplay_base = base;
                g_syms.fp_verified = 1;
            }
        }
    }

    g_syms.cf_ready = g_syms.cf_str && g_syms.cf_rel && g_syms.cf_type && g_syms.cf_dict_type &&
                      g_syms.cf_array_type && g_syms.cf_array_count && g_syms.cf_array_at &&
                      g_syms.cf_dict_get && g_syms.cf_dict_remove && g_syms.cf_dict_set_cstr &&
                      g_syms.cf_dict_set_i64 && g_syms.cf_dict_get_i64 && g_syms.cf_plist_parse &&
                      g_syms.cf_plist_data && g_syms.cf_data_ptr && g_syms.cf_data_len &&
                      g_syms.http_msg_body && g_syms.http_msg_bodylen && g_syms.http_hdr_parse &&
                      g_syms.http_hdr_init_resp && g_syms.http_hdr_set_field && g_syms.http_conn_send_resp;
    g_syms.cf_mut_ready = g_syms.cf_ready && g_syms.cf_str_get_cstr && g_syms.cf_str_type &&
                          g_syms.cf_array_create_mut && g_syms.cf_array_append &&
                          g_syms.cf_dict_create_mut && g_syms.cf_dict_set_val &&
                          g_syms.kcf_arr_cb && g_syms.kcf_dict_kcb && g_syms.kcf_dict_vcb;

    struct wcp_audio_relay_ops rops;
    memset(&rops, 0, sizeof(rops));
    rops.log_fn = wcp_log;
    rops.bind_fn = g_syms.bind_fn;
    rops.recvfrom_fn = g_syms.recvfrom_fn;
    rops.sendto_fn = g_syms.sendto_fn;
    rops.close_fn = g_syms.close_fn;
    wcp_audio_relay_init(&rops);

    struct wcp_altscreen_relay_ops altops;
    memset(&altops, 0, sizeof(altops));
    altops.log_fn = wcp_log;
    altops.bind_fn = g_syms.bind_fn;
    altops.close_fn = g_syms.close_fn;
    altops.aes_ctr_init = g_syms.aes_ctr_init;
    altops.aes_ctr_update = g_syms.aes_ctr_update;
    altops.aes_ctr_final = g_syms.aes_ctr_final;
    wcp_altscreen_relay_init(&altops);

    struct wcp_iap_channel_ops iapops;
    memset(&iapops, 0, sizeof(iapops));
    iapops.log_fn = wcp_log;
    iapops.bind_fn = g_syms.bind_fn;
    iapops.close_fn = g_syms.close_fn;
    iapops.mfi_copy_cert = g_syms.mfi_copy_cert;
    iapops.mfi_create_sig = g_syms.mfi_create_sig;
    iapops.pps_reader_start = dio_pps_reader_start;
    iapops.pps_reader_stop = dio_pps_reader_stop;
    wcp_iap_channel_init(&iapops);

    struct wcp_iap_cmd_ops cmdops;
    memset(&cmdops, 0, sizeof(cmdops));
    cmdops.log_fn = wcp_log;
    cmdops.send_cmd_fn = wcp_iap_send_command;
    cmdops.is_bt_released_fn = wcp_is_bt_released;
    cmdops.session_retain_fn = wcp_cf_retain_wrap;
    cmdops.session_release_fn = wcp_cf_release_wrap;
    cmdops.mfi_copy_cert = g_syms.mfi_copy_cert;
    cmdops.mfi_create_sig = g_syms.mfi_create_sig;
    cmdops.pps_reader_start = dio_pps_reader_start;
    cmdops.pps_reader_stop = dio_pps_reader_stop;
    wcp_iap_cmd_init(&cmdops);

    g_syms_resolved = 1;
}

static void ensure_syms(void)
{
    (void)pthread_once(&g_sym_once, do_resolve_syms);
    if (!g_syms_resolved) {
        pthread_mutex_lock(&g_sym_lock);
        if (!g_syms_resolved)
            do_resolve_syms();
        pthread_mutex_unlock(&g_sym_lock);
    }
}

static void *cf_key(const char *s)
{
    return g_syms.cf_str(NULL, s, 0x08000100u);
}

static void *cf_dict_get_str_key(const void *dict, const char *name)
{
    if (!dict || !g_syms.cf_ready || g_syms.cf_type(dict) != g_syms.cf_dict_type())
        return NULL;
    void *k = cf_key(name);
    void *v = k ? g_syms.cf_dict_get(dict, k) : NULL;
    if (k)
        g_syms.cf_rel(k);
    return v;
}

static void cf_dict_remove_str_key(void *dict, const char *name)
{
    void *k = cf_key(name);
    if (k) {
        g_syms.cf_dict_remove(dict, k);
        g_syms.cf_rel(k);
    }
}

static int cf_dict_get_i64_str(const void *dict, const char *name, int64_t *val_out)
{
    void *k = cf_key(name);
    if (!k)
        return WCP_kNoMemoryErr;
    int kerr = 0;
    int64_t val = g_syms.cf_dict_get_i64(dict, k, &kerr);
    g_syms.cf_rel(k);
    if (kerr == 0 && val_out)
        *val_out = val;
    return kerr;
}

static int cf_dict_set_i64_str(void *dict, const char *name, int64_t val)
{
    if (!dict || !name || !g_syms.cf_ready)
        return WCP_kParamErr;
    void *k = cf_key(name);
    if (!k)
        return WCP_kNoMemoryErr;
    int rc = g_syms.cf_dict_set_i64(dict, k, val);
    g_syms.cf_rel(k);
    return rc;
}

static int cf_dict_set_cstr_str(void *dict, const char *name, const char *val)
{
    if (!dict || !name || !val || !g_syms.cf_ready)
        return WCP_kParamErr;
    void *k = cf_key(name);
    if (!k)
        return WCP_kNoMemoryErr;
    int rc = g_syms.cf_dict_set_cstr(dict, k, val, -1);
    g_syms.cf_rel(k);
    return rc;
}

static int cf_dict_get_cstr_str(const void *dict, const char *name, char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return WCP_kParamErr;
    out[0] = '\0';
    if (!g_syms.cf_mut_ready)
        return WCP_kUnsupportedErr;
    void *v = cf_dict_get_str_key(dict, name);
    if (!v || g_syms.cf_type(v) != g_syms.cf_str_type())
        return WCP_kNotFoundErr;
    return g_syms.cf_str_get_cstr(v, out, (long)out_cap, 0x08000100u) ? 0 : WCP_kUnknownErr;
}

static void format_dict_keys(const void *dict, char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return;
    out[0] = '-';
    out[1] = '\0';
    if (out_cap < 2u || !dict || !g_syms.cf_ready || !g_syms.cf_str_get_cstr ||
        !g_syms.cf_str_type || !g_syms.cf_dict_count || !g_syms.cf_dict_keys_vals ||
        g_syms.cf_type(dict) != g_syms.cf_dict_type()) {
        return;
    }
    long n = g_syms.cf_dict_count(dict);
    if (n <= 0)
        return;
    if (n > 16)
        n = 16;
    const void *keys[16];
    const void *vals[16];
    memset(keys, 0, sizeof(keys));
    memset(vals, 0, sizeof(vals));
    g_syms.cf_dict_keys_vals(dict, keys, vals);
    size_t pos = 0u;
    uint32_t str_tid = g_syms.cf_str_type();
    for (long i = 0; i < n; ++i) {
        if (!keys[i] || g_syms.cf_type(keys[i]) != str_tid)
            continue;
        char kbuf[48];
        if (!g_syms.cf_str_get_cstr(keys[i], kbuf, (long)sizeof(kbuf), 0x08000100u))
            continue;
        size_t klen = strlen(kbuf);
        if (klen == 0u)
            continue;
        if (pos + (pos > 0u ? 1u : 0u) + klen + 1u > out_cap)
            break;
        if (pos > 0u)
            out[pos++] = ',';
        memcpy(out + pos, kbuf, klen);
        pos += klen;
    }
    if (pos > 0u)
        out[pos] = '\0';
}

static void format_str_array(const void *arr, char *out, size_t out_cap)
{
    if (!out || out_cap == 0u)
        return;
    out[0] = '-';
    out[1] = '\0';
    if (out_cap < 2u || !arr || !g_syms.cf_ready || !g_syms.cf_str_get_cstr ||
        !g_syms.cf_str_type || g_syms.cf_type(arr) != g_syms.cf_array_type()) {
        return;
    }
    long n = g_syms.cf_array_count(arr);
    if (n <= 0)
        return;
    if (n > 16)
        n = 16;
    size_t pos = 0u;
    uint32_t str_tid = g_syms.cf_str_type();
    for (long i = 0; i < n; ++i) {
        const void *item = g_syms.cf_array_at(arr, i);
        if (!item || g_syms.cf_type(item) != str_tid)
            continue;
        char sbuf[48];
        if (!g_syms.cf_str_get_cstr(item, sbuf, (long)sizeof(sbuf), 0x08000100u))
            continue;
        size_t slen = strlen(sbuf);
        if (slen == 0u)
            continue;
        if (pos + (pos > 0u ? 1u : 0u) + slen + 1u > out_cap)
            break;
        if (pos > 0u)
            out[pos++] = ',';
        memcpy(out + pos, sbuf, slen);
        pos += slen;
    }
    if (pos > 0u)
        out[pos] = '\0';
}

/* ---------------- Pairing store, pinned pi, MFi adapter & RNG ---------------- */

static qnx_pthread_mutex_t g_pair_init_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static wcp_pair_store *g_pair_store = NULL;
static char g_pairing_id[WCP_PAIR_ID_MAX + 1u];
static size_t g_pairing_id_len = 0u;
static uint8_t g_pairing_pk[WCP_ED25519_PK_LEN];
static int g_pairing_pk_valid = 0;
static int g_pair_init_done = 0;

static int env_rand_bytes(void *out, size_t len, void *ctx)
{
    (void)ctx;
    qnx_FILE *fp = fopen("/dev/urandom", "rb");
    if (!fp)
        return WCP_kUnknownErr;
    size_t got = fread(out, 1u, len, fp);
    (void)fclose(fp);
    return got == len ? 0 : WCP_kUnknownErr;
}

static int env_mfi_copy_cert(uint8_t **out_cert, size_t *out_len, void *ctx)
{
    (void)ctx;
    ensure_syms();
    if (!g_syms.mfi_copy_cert)
        return WCP_kUnsupportedErr;
    return g_syms.mfi_copy_cert(out_cert, out_len);
}

static int env_mfi_create_sig(const uint8_t *digest20, size_t digest_len,
                              uint8_t **out_sig, size_t *out_len, void *ctx)
{
    (void)ctx;
    ensure_syms();
    if (!g_syms.mfi_create_sig)
        return WCP_kUnsupportedErr;
    return g_syms.mfi_create_sig(digest20, digest_len, out_sig, out_len);
}

static void env_mfi_free(void *ptr, void *ctx)
{
    (void)ctx;
    free(ptr);
}

static void ensure_pair_store(void)
{
    pthread_mutex_lock(&g_pair_init_lock);
    if (!g_pair_init_done) {
        g_pair_init_done = 1;
        char pinned[WCP_PAIR_ID_MAX + 1u];
        memset(pinned, 0, sizeof(pinned));
        const char *id_path = getenv("P0916_WCP_PAIRING_ID_FILE");
        if (id_path && id_path[0] != '\0') {
            qnx_FILE *fp = fopen(id_path, "rb");
            if (fp) {
                size_t n = fread(pinned, 1u, WCP_PAIR_ID_MAX, fp);
                (void)fclose(fp);
                while (n > 0u && (pinned[n - 1u] == '\n' || pinned[n - 1u] == '\r' ||
                                  pinned[n - 1u] == ' ' || pinned[n - 1u] == '\t')) {
                    pinned[--n] = '\0';
                }
            }
        }
        const char *dir = getenv("P0916_WCP_PAIR_DIR");
        if (!dir || dir[0] == '\0')
            dir = "/ramdisk/p0916-wcp-pair";

        struct wcp_pair_env env;
        memset(&env, 0, sizeof(env));
        env.rand_bytes = env_rand_bytes;
        env.mfi_copy_cert = env_mfi_copy_cert;
        env.mfi_create_sig = env_mfi_create_sig;
        env.mfi_free = env_mfi_free;

        int rc = wcp_pair_store_open(dir, pinned[0] ? pinned : NULL, &env, &g_pair_store);
        wcp_zero_mem(pinned, sizeof(pinned));
        if (rc == 0 && g_pair_store) {
            uint8_t pk[WCP_ED25519_PK_LEN];
            if (wcp_pair_identity(g_pair_store, g_pairing_id, pk) == 0) {
                g_pairing_id_len = strlen(g_pairing_id);
                memcpy(g_pairing_pk, pk, sizeof(g_pairing_pk));
                g_pairing_pk_valid = 1;
            }
            wcp_zero_mem(pk, sizeof(pk));
            wcp_log("WCP_STORE_OPEN ok=1 pi_len=%u", (unsigned)g_pairing_id_len);
        } else {
            wcp_log("WCP_STORE_OPEN ok=0 rc=%d", rc);
        }
    }
    pthread_mutex_unlock(&g_pair_init_lock);
}

/* ---------------- dio_manager standalone / SI-managed bootstrap ---------------- */

static int is_dio_standalone(void)
{
    const char *s = getenv("P0916_WCP_DIO_STANDALONE");
    return s && s[0] == '1' && s[1] == '\0';
}

static int is_dio_si_managed(void)
{
    const char *s = getenv("P0916_WCP_SI_MANAGED");
    return s && s[0] == '1' && s[1] == '\0';
}

static int is_wcp_wireless_dio(void)
{
    return is_dio_standalone() || is_dio_si_managed();
}

static int g_bt_release_touched = 0;

static void wcp_touch_bt_release(const char *reason)
{
    if (!is_wcp_wireless_dio())
        return;
    if (__atomic_exchange_n(&g_bt_release_touched, 1, __ATOMIC_ACQ_REL) != 0)
        return;
    const char *path = getenv("P0916_WCP_BT_RELEASE");
    if (!path || path[0] == '\0')
        path = "/ramdisk/p0916-btstack-trial/wcp_bt_release.flag";
    qnx_FILE *fp = fopen(path, "w");
    int ok = 0;
    if (fp) {
        ok = 1;
        (void)fclose(fp);
    }
    wcp_log("WCP_BT_RELEASE_SET reason=%s ok=%d", reason ? reason : "-", ok);
}

static int wcp_is_bt_released(void)
{
    return __atomic_load_n(&g_bt_release_touched, __ATOMIC_ACQUIRE) != 0;
}

static void wcp_cf_retain_wrap(void *session)
{
    if (session && g_syms.cf_retain)
        (void)g_syms.cf_retain(session);
}

static void wcp_cf_release_wrap(void *session)
{
    if (session && g_syms.cf_rel)
        g_syms.cf_rel(session);
}

static void iap_cmd_tx_done(int status, const void *response, void *ctx)
{
    uint32_t seq = (uint32_t)(uintptr_t)ctx;
    if (status == 0 && seq > 24u)
        return;
    if (response) {
        char kbuf[192];
        format_dict_keys(response, kbuf, sizeof(kbuf));
        wcp_log("IAP_CMD_TX_DONE seq=%u status=%d keys=%s", (unsigned)seq, status, kbuf);
    } else {
        wcp_log("IAP_CMD_TX_DONE seq=%u status=%d", (unsigned)seq, status);
    }
}

static int wcp_iap_send_command(void *session, const uint8_t *data, size_t len, uint32_t seq)
{
    if (!session || (!data && len > 0u) ||
        !g_syms.session_send_cmd || !g_syms.cf_mut_ready || !g_syms.cf_data_create) {
        return WCP_kUnsupportedErr;
    }

    void *cmd_dict = g_syms.cf_dict_create_mut(NULL, 0, g_syms.kcf_dict_kcb, g_syms.kcf_dict_vcb);
    void *params_dict = g_syms.cf_dict_create_mut(NULL, 0, g_syms.kcf_dict_kcb, g_syms.kcf_dict_vcb);
    void *cf_data = g_syms.cf_data_create(NULL, data, (long)len);
    if (!cmd_dict || !params_dict || !cf_data) {
        if (cmd_dict) g_syms.cf_rel(cmd_dict);
        if (params_dict) g_syms.cf_rel(params_dict);
        if (cf_data) g_syms.cf_rel(cf_data);
        return WCP_kNoMemoryErr;
    }

    int err = cf_dict_set_cstr_str(cmd_dict, "type", "iAPSendMessage");
    if (err == 0) {
        void *k_data = cf_key("data");
        if (k_data) {
            g_syms.cf_dict_set_val(params_dict, k_data, cf_data);
            g_syms.cf_rel(k_data);
        } else {
            err = WCP_kNoMemoryErr;
        }
    }
    g_syms.cf_rel(cf_data);

    if (err == 0) {
        void *k_params = cf_key("params");
        if (k_params) {
            g_syms.cf_dict_set_val(cmd_dict, k_params, params_dict);
            g_syms.cf_rel(k_params);
        } else {
            err = WCP_kNoMemoryErr;
        }
    }
    g_syms.cf_rel(params_dict);

    int rc = (err == 0)
                 ? g_syms.session_send_cmd(session, cmd_dict, iap_cmd_tx_done, (void *)(uintptr_t)seq)
                 : err;
    g_syms.cf_rel(cmd_dict);
    return rc;
}

static void wcp_set_airplay_active(int active)
{
    if (!is_wcp_wireless_dio())
        return;
    const char *path = getenv("P0916_WCP_AIRPLAY_ACTIVE");
    if (!path || path[0] == '\0')
        path = "/ramdisk/p0916-btstack-trial/wcp_airplay.active";
    if (active) {
        qnx_FILE *fp = fopen(path, "wb");
        if (fp)
            (void)fclose(fp);
    } else {
        (void)unlink(path);
    }
}

static void wcp_set_manual_disc(int active)
{
    if (!is_wcp_wireless_dio())
        return;
    const char *path = getenv("P0916_WCP_MANUAL_DISC_PATH");
    if (!path || path[0] == '\0')
        path = "/ramdisk/p0916-btstack-trial/wcp_manual_disc.flag";
    if (active) {
        qnx_FILE *fp = fopen(path, "wb");
        if (fp)
            (void)fclose(fp);
        const char *dial_path = getenv("P0916_WCP_BT_DIAL_REQ");
        if (!dial_path || dial_path[0] == '\0')
            dial_path = "/ramdisk/p0916-btstack-trial/wcp_bt_dial.req";
        (void)unlink(dial_path);
    } else {
        (void)unlink(path);
    }
}

static const char *wcp_server_ready_path(void)
{
    const char *path = getenv("P0916_WCP_SERVER_READY_PATH");
    if (!path || path[0] == '\0')
        path = getenv("P0916_WCP_READY_FILE");
    if (!path || path[0] == '\0')
        path = "/ramdisk/p0916-btstack-trial/wcp_server.ready";
    return path;
}

static void wcp_clear_server_ready(void)
{
    if (!is_wcp_wireless_dio())
        return;
    (void)unlink(wcp_server_ready_path());
}

static qnx_pthread_mutex_t g_dio_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static void *g_dio_mgr = NULL;
static int g_dio_starter_launched = 0;
static int g_si_notify_launched = 0;
static int g_pps_reader_started = 0;
static int g_info_night_mode = -1;
static void *g_night_sess = NULL;
static uint32_t g_night_gen = 0u;

static int dio_read_night_mode(void)
{
    int nm = -1;
    pthread_mutex_lock(&g_dio_lock);
    if (g_dio_mgr) {
        void *dsi = read_ptr(g_dio_mgr, P0916_DIO_DSI_CARPLAY_OFF);
        if (dsi)
            nm = (*(const volatile uint8_t *)((const uint8_t *)dsi + P0916_DIO_NIGHTMODE_OFF) != 0u) ? 1 : 0;
    }
    pthread_mutex_unlock(&g_dio_lock);
    return nm;
}

static void *nightmode_watch_thread(void *arg)
{
    uint32_t my_gen = (uint32_t)(uintptr_t)arg;

    for (unsigned step = 0u; step < 60u; ++step) {
        (void)usleep(250000u);

        int info_nm = -1;
        int cur_nm = -1;
        void *sess = NULL;
        pthread_mutex_lock(&g_dio_lock);
        if (g_night_gen != my_gen || !g_night_sess || !g_dio_mgr) {
            pthread_mutex_unlock(&g_dio_lock);
            return NULL;
        }
        info_nm = g_info_night_mode;
        sess = g_night_sess;
        void *dsi = read_ptr(g_dio_mgr, P0916_DIO_DSI_CARPLAY_OFF);
        if (dsi)
            cur_nm = (*(const volatile uint8_t *)((const uint8_t *)dsi + P0916_DIO_NIGHTMODE_OFF) != 0u) ? 1 : 0;
        pthread_mutex_unlock(&g_dio_lock);

        if (step >= 5u && ((step == 5u && cur_nm == 1) || (info_nm >= 0 && cur_nm >= 0 && cur_nm != info_nm))) {
            ensure_syms();
            int rc = g_syms.session_set_night_mode
                         ? g_syms.session_set_night_mode(sess, cur_nm, NULL, NULL)
                         : WCP_kUnsupportedErr;
            pthread_mutex_lock(&g_dio_lock);
            if (g_night_gen == my_gen)
                g_info_night_mode = cur_nm;
            pthread_mutex_unlock(&g_dio_lock);
            wcp_log("WCP_NIGHTMODE_SYNC reason=%s info=%d dsi=%d ms=%u rc=%d",
                    (cur_nm != info_nm) ? "flip" : "init", info_nm, cur_nm,
                    (step + 1u) * 250u, rc);
            return NULL;
        }
    }

    int final_info = -1;
    int final_cur = -1;
    int still_valid = 0;
    pthread_mutex_lock(&g_dio_lock);
    if (g_night_gen == my_gen) {
        still_valid = 1;
        final_info = g_info_night_mode;
        if (g_dio_mgr) {
            void *dsi = read_ptr(g_dio_mgr, P0916_DIO_DSI_CARPLAY_OFF);
            if (dsi)
                final_cur = (*(const volatile uint8_t *)((const uint8_t *)dsi + P0916_DIO_NIGHTMODE_OFF) != 0u) ? 1 : 0;
        }
    }
    pthread_mutex_unlock(&g_dio_lock);
    if (still_valid)
        wcp_log("WCP_NIGHTMODE_WATCH_END info=%d dsi=%d", final_info, final_cur);
    return NULL;
}

static void wcp_nightmode_watch_start(void *session)
{
    if (!session)
        return;
    pthread_mutex_lock(&g_dio_lock);
    g_night_sess = session;
    uint32_t gen = ++g_night_gen;
    pthread_mutex_unlock(&g_dio_lock);

    qnx_pthread_t tid = 0u;
    if (pthread_create(&tid, NULL, nightmode_watch_thread, (void *)(uintptr_t)gen) == 0)
        (void)pthread_detach(tid);
}

static void wcp_nightmode_watch_stop(void *session)
{
    pthread_mutex_lock(&g_dio_lock);
    if (!session || g_night_sess == session) {
        g_night_sess = NULL;
        ++g_night_gen;
    }
    pthread_mutex_unlock(&g_dio_lock);
}

WCP_EXPORT int AirPlayReceiverSessionSetNightMode(void *session, int night_mode, void *completion, void *context)
{
    ensure_syms();
    int rc = g_syms.session_set_night_mode
                 ? g_syms.session_set_night_mode(session, night_mode, completion, context)
                 : WCP_kUnsupportedErr;
    wcp_log("WCP_NIGHTMODE_CALL nm=%d dsi=%d rc=%d", night_mode ? 1 : 0, dio_read_night_mode(), rc);
    return rc;
}

static void dio_pps_reader_start(void)
{
    if (!is_wcp_wireless_dio())
        return;
    void *mgr = NULL;
    int do_start = 0;
    pthread_mutex_lock(&g_dio_lock);
    if (g_dio_mgr && !g_pps_reader_started) {
        mgr = g_dio_mgr;
        g_pps_reader_started = 1;
        do_start = 1;
    }
    pthread_mutex_unlock(&g_dio_lock);
    if (do_start) {
        typedef uint64_t (*pps_proxy_start_fn)(void *);
        pps_proxy_start_fn fn = (pps_proxy_start_fn)(uintptr_t)P0916_DIO_PPS_PROXY_START_ADDR;
        (void)fn((uint8_t *)mgr + P0916_DIO_PPS_PROXY_OFF);
        wcp_log("WCP_PPS_READER_START");
    }
}

static void dio_pps_reader_stop(void)
{
    if (!is_wcp_wireless_dio())
        return;
    void *mgr = NULL;
    int do_stop = 0;
    pthread_mutex_lock(&g_dio_lock);
    if (g_dio_mgr && g_pps_reader_started) {
        mgr = g_dio_mgr;
        g_pps_reader_started = 0;
        do_stop = 1;
    }
    pthread_mutex_unlock(&g_dio_lock);
    if (do_stop) {
        typedef void (*pps_proxy_stop_fn)(void *);
        pps_proxy_stop_fn fn = (pps_proxy_stop_fn)(uintptr_t)P0916_DIO_PPS_PROXY_STOP_ADDR;
        fn((uint8_t *)mgr + P0916_DIO_PPS_PROXY_OFF);
        wcp_log("WCP_PPS_READER_STOP");
    }
}

static void *si_iap2_notify_thread(void *arg)
{
#if WCP_DIO_SI_NOTIFY_DIRECT_CB
    typedef void (*si_state_cb_fn)(void *, int);
    void *mgr = NULL;
    void *launcher = NULL;
    uint32_t cb_fn = 0u;
    uint32_t cb_delta = 0u;

    (void)arg;
    /* Let CSIService::initService -> restartMdnsd -> setupService settle cleanly. */
    (void)usleep(800000u);

    pthread_mutex_lock(&g_dio_lock);
    mgr = g_dio_mgr;
    if (mgr) {
        launcher = read_ptr(mgr, WCP_DIO_SI_LAUNCHER_OFF);
        cb_fn = read_u32(mgr, WCP_DIO_SI_STATE_CB_OFF);
        cb_delta = read_u32(mgr, WCP_DIO_SI_STATE_DELTA_OFF);
    }
    pthread_mutex_unlock(&g_dio_lock);

    if (!mgr) {
        wcp_log("SI_IAP2_NOTIFY_FAIL reason=no_mgr");
        return NULL;
    }
    if (!launcher || cb_fn != WCP_DIO_SI_STATE_CB_ADDR || cb_delta != 0u) {
        wcp_log("SI_IAP2_NOTIFY_FAIL reason=bad_cb launcher=%u cb=0x%x delta=0x%x",
                launcher ? 1u : 0u, (unsigned)cb_fn, (unsigned)cb_delta);
        return NULL;
    }
    {
        si_state_cb_fn cb = (si_state_cb_fn)(uintptr_t)cb_fn;
        cb(launcher, 1); /* SERVICESTATE_SETUP_COMPLETED (1) -> SI transitions INITIALIZING -> INITIALIZED */
    }
    wcp_log("SI_IAP2_NOTIFY_SENT mode=direct_cb");
    return NULL;
#else
    typedef void (*proxy_ctor_fn)(void *, int);
    typedef void (*proxy_notify_fn)(void *, int);
    typedef void (*proxy_dtor_fn)(void *);
    uint64_t proxy_buf[8];

    (void)arg;
    /* Let CSIService::initService -> restartMdnsd -> setupService settle cleanly. */
    (void)usleep(800000u);
    memset(proxy_buf, 0, sizeof(proxy_buf));

    proxy_ctor_fn ctor = (proxy_ctor_fn)(uintptr_t)P0916_DIO_AP_PROXY_CTOR_ADDR;
    proxy_notify_fn notify = (proxy_notify_fn)(uintptr_t)P0916_DIO_AP_PROXY_NOTIFY_ADDR;
    proxy_dtor_fn dtor = (proxy_dtor_fn)(uintptr_t)P0916_DIO_AP_PROXY_DTOR_ADDR;
    ctor(proxy_buf, 1);
    notify(proxy_buf, 1); /* NOTIFY_IAP2_CONNECTED -> CSIService emits SERVICESTATE_SETUP_COMPLETED */
    dtor(proxy_buf);
    wcp_log("SI_IAP2_NOTIFY_SENT");
    return NULL;
#endif
}

WCP_EXPORT void *_ZN4util20SharedPtrDefaultBaseaSERKS0_(void *dst, const void *src)
{
    shared_ptr_assign_fn fn = g_syms.shared_ptr_assign;
    if (!fn) {
        void *p = dlsym(QNX_RTLD_NEXT, "_ZN4util20SharedPtrDefaultBaseaSERKS0_");
        memcpy(&fn, &p, sizeof(p));
        g_syms.shared_ptr_assign = fn;
    }
    void *res = fn ? fn(dst, src) : dst;
    if (is_dio_si_managed() &&
        __builtin_return_address(0) == (void *)(uintptr_t)P0916_DIO_SI_INIT_SHAREDPTR_RET) {
        ensure_syms();
        void *dev_info = dst ? read_ptr(dst, 4u) : NULL;
        int launch = 0;
        wcp_log("SI_INIT_SEEN dev_info=%u", dev_info ? 1u : 0u);
        if (dev_info) {
            uint32_t old_bt = read_u32(dev_info, 0x0cu);
            if (old_bt != 2u)
                write_u32(dev_info, 0x0cu, 2u);
            wcp_log("SI_BRIDGE_PATCHED old=%u new=2", (unsigned)old_bt);
        }
        pthread_mutex_lock(&g_dio_lock);
        if (!g_si_notify_launched) {
            g_si_notify_launched = 1;
            launch = 1;
        }
        pthread_mutex_unlock(&g_dio_lock);
        if (launch) {
            qnx_pthread_t tid = 0u;
            if (pthread_create(&tid, NULL, si_iap2_notify_thread, NULL) == 0)
                (void)pthread_detach(tid);
        }
    }
    return res;
}

static void *dio_starter_thread(void *arg)
{
    (void)arg;
    (void)usleep(1500000u);

    pthread_mutex_lock(&g_dio_lock);
    void *mgr = g_dio_mgr;
    pthread_mutex_unlock(&g_dio_lock);
    if (!mgr) {
        wcp_log("WCP_STARTER_ABORT no_mgr");
        return NULL;
    }

    uint32_t *dims = (uint32_t *)((uint8_t *)mgr + P0916_DIO_DIMS_OFFSET);
    if (dims[0] == 0u || dims[1] == 0u) {
        typedef void (*fill_dims_fn)(uint32_t *, int);
        fill_dims_fn fill = (fill_dims_fn)(uintptr_t)P0916_DIO_FILL_DIMS_ADDR;
        fill(dims, 0);
        if (dims[0] == 0u || dims[1] == 0u) {
            dims[0] = 800u;
            dims[1] = 480u;
        }
    }
    if (dims[2] == 0u || dims[3] == 0u) {
        dims[2] = 155u;
        dims[3] = 93u;
    }

    typedef int (*restart_mdnsd_fn)(void *);
    restart_mdnsd_fn restart_mdns = (restart_mdnsd_fn)(uintptr_t)P0916_DIO_RESTART_MDNSD_ADDR;
    int mrc = restart_mdns(mgr);
    wcp_log("WCP_START_MDNSD rc=%d", mrc);
    (void)usleep(800000u);

    wcp_log("WCP_START_AIRPLAY w=%u h=%u", (unsigned)dims[0], (unsigned)dims[1]);
    typedef void (*start_airplay_fn)(void *, int);
    start_airplay_fn start_ap = (start_airplay_fn)(uintptr_t)P0916_DIO_START_AIRPLAY_ADDR;
    start_ap(mgr, 0);
    return NULL;
}

WCP_EXPORT void *_ZnwjRKSt9nothrow_t(size_t size, const void *tag)
{
    cxx_new_fn fn = g_syms.cxx_new;
    if (!fn) {
        void *p = dlsym(QNX_RTLD_NEXT, "_ZnwjRKSt9nothrow_t");
        memcpy(&fn, &p, sizeof(p));
    }
    void *res = fn ? fn(size, tag) : NULL;
    if (res && size == P0916_DIO_MGR_SIZE &&
        __builtin_return_address(0) == (void *)(uintptr_t)P0916_DIO_NEW_MGR_RET &&
        is_wcp_wireless_dio()) {
        int launch = 0;
        pthread_mutex_lock(&g_dio_lock);
        g_dio_mgr = res;
        if (is_dio_standalone() && !g_dio_starter_launched) {
            g_dio_starter_launched = 1;
            launch = 1;
        }
        pthread_mutex_unlock(&g_dio_lock);
        wcp_log("WCP_DIO_MGR_CAPTURED size=0x%x si_managed=%d",
                (unsigned)size, is_dio_si_managed());
        if (launch) {
            qnx_pthread_t tid = 0u;
            if (pthread_create(&tid, NULL, dio_starter_thread, NULL) == 0)
                (void)pthread_detach(tid);
        }
    }
    return res;
}

WCP_EXPORT void _ZdlPv(void *ptr)
{
    if (ptr) {
        pthread_mutex_lock(&g_dio_lock);
        if (ptr == g_dio_mgr) {
            g_dio_mgr = NULL;
            g_pps_reader_started = 0;
            g_night_sess = NULL;
            ++g_night_gen;
            g_info_night_mode = -1;
        }
        pthread_mutex_unlock(&g_dio_lock);
    }
    cxx_delete_fn fn = g_syms.cxx_delete;
    if (!fn) {
        void *p = dlsym(QNX_RTLD_NEXT, "_ZdlPv");
        memcpy(&fn, &p, sizeof(p));
    }
    if (fn)
        fn(ptr);
}

WCP_EXPORT int CFObjectSetPropertyCString(void *obj, void *queue, void *func, uint32_t flags,
                                          const void *prop, const void *qual, const char *str, int len)
{
    ensure_syms();
    if (!g_syms.cf_obj_set_cstr)
        return WCP_kUnsupportedErr;
    if (is_wcp_wireless_dio() &&
        __builtin_return_address(0) == (void *)(uintptr_t)P0916_DIO_IFACE_RET &&
        str && strcmp(str, "carplay0") == 0) {
        const char *iface = getenv("P0916_WCP_IFACE");
        if (!iface || iface[0] == '\0')
            iface = "uap0";
        wcp_log("WCP_IFACE_OVERRIDE %s->%s", str, iface);
        return g_syms.cf_obj_set_cstr(obj, queue, func, flags, prop, qual, iface, -1);
    }
    if (is_wcp_wireless_dio() && str && strcmp(str, "carplay0") == 0)
        wcp_log("WCP_IFACE_MISS lr=0x%x", (unsigned)(uintptr_t)__builtin_return_address(0));
    return g_syms.cf_obj_set_cstr(obj, queue, func, flags, prop, qual, str, len);
}

static uint16_t g_stock_audio_family[WCP_AUDIO_SLOT_COUNT] = { QNX_AF_INET, QNX_AF_INET };
static volatile int g_alt111_bind_redirect = 0;
static uint16_t g_alt111_ext_port = 0u;
static uint16_t g_alt111_internal_port = 0u;
static uint16_t g_alt111_family = QNX_AF_INET;

WCP_EXPORT int bind(int sockfd, const struct qnx_sockaddr *addr, qnx_socklen_t addrlen)
{
    ensure_syms();
    if (!g_syms.bind_fn) {
        void *p = dlsym(QNX_RTLD_NEXT, "bind");
        memcpy(&g_syms.bind_fn, &p, sizeof(p));
    }
    if (!g_syms.bind_fn) {
        qnx_errno = QNX_ENOSYS;
        return -1;
    }
    if (is_wcp_wireless_dio() && addr && addrlen >= 8u) {
        uint16_t port = 0u;
        if (addr->sa_family == QNX_AF_INET && addrlen >= sizeof(struct qnx_sockaddr_in)) {
            const struct qnx_sockaddr_in *in4 = (const struct qnx_sockaddr_in *)addr;
            port = qnx_ntohs(in4->sin_port);
        } else if (addr->sa_family == QNX_AF_INET6 && addrlen >= sizeof(struct qnx_sockaddr_in6)) {
            const struct qnx_sockaddr_in6 *in6 = (const struct qnx_sockaddr_in6 *)addr;
            port = qnx_ntohs(in6->sin6_port);
        }
        if (port == 5000u) {
            int yes = 1;
            int sret = setsockopt(sockfd, QNX_SOL_SOCKET, QNX_SO_REUSEADDR, &yes, sizeof(yes));
            wcp_log("WCP_BIND_5000 fam=%u reuse_rc=%d", (unsigned)addr->sa_family, sret);
        } else if (port == WCP_AUDIO_EXT_PORT_MAIN || port == WCP_AUDIO_EXT_PORT_ALT) {
            unsigned aslot = (port == WCP_AUDIO_EXT_PORT_ALT) ? WCP_AUDIO_SLOT_ALT : WCP_AUDIO_SLOT_MAIN;
            uint16_t new_port = (port == WCP_AUDIO_EXT_PORT_ALT)
                                    ? WCP_AUDIO_STOCK_PORT_ALT
                                    : WCP_AUDIO_STOCK_PORT_MAIN;
            __atomic_store_n(&g_stock_audio_family[aslot], (uint16_t)addr->sa_family, __ATOMIC_RELEASE);
            int yes = 1;
            (void)setsockopt(sockfd, QNX_SOL_SOCKET, QNX_SO_REUSEADDR, &yes, sizeof(yes));
            if (addr->sa_family == QNX_AF_INET && addrlen >= sizeof(struct qnx_sockaddr_in)) {
                struct qnx_sockaddr_in a4;
                uint8_t lo[4] = { 127u, 0u, 0u, 1u };
                memcpy(&a4, addr, sizeof(a4));
                a4.sin_port = qnx_htons(new_port);
                memcpy(&a4.sin_addr, lo, 4u);
                int brc = g_syms.bind_fn(sockfd, (const struct qnx_sockaddr *)&a4, sizeof(a4));
                wcp_log("WCP_BIND_AUDIO %u->%u fam=4 rc=%d", (unsigned)port, (unsigned)new_port, brc);
                return brc;
            }
            if (addr->sa_family == QNX_AF_INET6 && addrlen >= sizeof(struct qnx_sockaddr_in6)) {
                struct qnx_sockaddr_in6 a6;
                memcpy(&a6, addr, sizeof(a6));
                a6.sin6_port = qnx_htons(new_port);
                memset(a6.sin6_addr, 0, sizeof(a6.sin6_addr));
                a6.sin6_addr[15] = 1u;
                a6.sin6_scope_id = 0u;
                int brc = g_syms.bind_fn(sockfd, (const struct qnx_sockaddr *)&a6, sizeof(a6));
                wcp_log("WCP_BIND_AUDIO %u->%u fam=24 rc=%d", (unsigned)port, (unsigned)new_port, brc);
                return brc;
            }
        } else if (__atomic_load_n(&g_alt111_bind_redirect, __ATOMIC_ACQUIRE) &&
                   wcp_altscreen_is_candidate_port(port)) {
            uint16_t new_port = (uint16_t)(port + WCP_ALT111_PORT_OFFSET);
            int yes = 1;
            (void)setsockopt(sockfd, QNX_SOL_SOCKET, QNX_SO_REUSEADDR, &yes, sizeof(yes));
            if (addr->sa_family == QNX_AF_INET && addrlen >= sizeof(struct qnx_sockaddr_in)) {
                struct qnx_sockaddr_in a4;
                uint8_t lo[4] = { 127u, 0u, 0u, 1u };
                memcpy(&a4, addr, sizeof(a4));
                a4.sin_port = qnx_htons(new_port);
                memcpy(&a4.sin_addr, lo, 4u);
                int brc = g_syms.bind_fn(sockfd, (const struct qnx_sockaddr *)&a4, sizeof(a4));
                if (brc == 0) {
                    g_alt111_ext_port = port;
                    g_alt111_internal_port = new_port;
                    g_alt111_family = QNX_AF_INET;
                }
                wcp_log("WCP_BIND_ALT111 %u->%u fam=4 rc=%d", (unsigned)port, (unsigned)new_port, brc);
                return brc;
            }
            if (addr->sa_family == QNX_AF_INET6 && addrlen >= sizeof(struct qnx_sockaddr_in6)) {
                struct qnx_sockaddr_in6 a6;
                memcpy(&a6, addr, sizeof(a6));
                a6.sin6_port = qnx_htons(new_port);
                memset(a6.sin6_addr, 0, sizeof(a6.sin6_addr));
                a6.sin6_addr[15] = 1u;
                a6.sin6_scope_id = 0u;
                int brc = g_syms.bind_fn(sockfd, (const struct qnx_sockaddr *)&a6, sizeof(a6));
                if (brc == 0) {
                    g_alt111_ext_port = port;
                    g_alt111_internal_port = new_port;
                    g_alt111_family = QNX_AF_INET6;
                }
                wcp_log("WCP_BIND_ALT111 %u->%u fam=24 rc=%d", (unsigned)port, (unsigned)new_port, brc);
                return brc;
            }
        }
    }
    return g_syms.bind_fn(sockfd, addr, addrlen);
}

static volatile int g_mdns_registered = 0;

static int wcp_is_mdns_ready(void)
{
    if (!__atomic_load_n(&g_mdns_registered, __ATOMIC_ACQUIRE))
        return 0;
    qnx_FILE *fp = fopen(wcp_server_ready_path(), "rb");
    if (!fp)
        return 0;
    (void)fclose(fp);
    return 1;
}

static uint64_t wcp_fallback_dev_id(void)
{
    ensure_syms();
    return g_syms.airplay_dev_id ? g_syms.airplay_dev_id(NULL) : 0ULL;
}

static int wcp_has_active_ctrl_conn(void);

WCP_EXPORT int DNSServiceRegister(void **sdRef, uint32_t flags, uint32_t ifIdx, const char *name,
                                  const char *regtype, const char *domain, const char *host,
                                  uint16_t port, uint16_t txtLen, const void *txtRecord,
                                  void *callBack, void *context)
{
    ensure_syms();
    if (!g_syms.dns_register)
        return WCP_kUnsupportedErr;
    int rc = g_syms.dns_register(sdRef, flags, ifIdx, name, regtype, domain, host,
                                 port, txtLen, txtRecord, callBack, context);
    wcp_log("MDNS_REGISTER if=%u type=%s port=%u txt=%u rc=%d",
            (unsigned)ifIdx, regtype ? regtype : "?", (unsigned)qnx_ntohs(port),
            (unsigned)txtLen, rc);
    if (is_wcp_wireless_dio() && rc == 0) {
        wcp_set_airplay_active(0);
        const char *ready_path = wcp_server_ready_path();
        qnx_FILE *rf = fopen(ready_path, "wb");
        if (rf) {
            fclose(rf);
            wcp_log("WCP_READY_MARKER_SET");
        }
        __atomic_store_n(&g_mdns_registered, 1, __ATOMIC_RELEASE);
        struct wcp_ctrl_client_ops ops;
        memset(&ops, 0, sizeof(ops));
        ops.log_fn = wcp_log;
        ops.is_mdns_ready_fn = wcp_is_mdns_ready;
        ops.has_active_ctrl_fn = wcp_has_active_ctrl_conn;
        ops.fallback_dev_id_fn = wcp_fallback_dev_id;
        ops.default_if_idx = ifIdx;
        wcp_ctrl_client_start(&ops);
    }
    return rc;
}

/* ---------------- Media & Event session registry ---------------- */

struct media_stream {
    int active;
    int type;       /* Wire type (100, 101, 102, 110, 111, 130) */
    int stock_type; /* Translated type for stock libairplay.so (100, 101, 110) */
    int relay_owned;
    int has_stream_conn_id;
    int has_stream_id;
    int64_t stream_id;
    uint64_t wire_fmt;
    uint64_t id;
    uint64_t generation;
    uint64_t send_nonce;
    uint64_t receive_nonce;
    int failed;
    uint8_t read_key[32];
    uint8_t write_key[32];
    uint16_t send_sequence;
    int sequence_set;
    int logged_rx;
    int logged_tx;
};

struct media_session {
    void *owner;
    void *session;
    uint64_t generation;
    int retired;
    int timing_fd;
    uint8_t event_read[32];
    uint8_t event_write[32];
    struct media_stream streams[WCP_STREAMS]; /* 0:main(100), 1:alt(101), 2:screen(110), 3:altscreen(111), 4:iap(130) */
    int iap_send_as_is;
    unsigned iap_num_cands;
    struct wcp_iap_key_pair iap_cands[WCP_IAP_MAX_KEY_CANDS];
};

struct event_slot {
    qnx_pthread_mutex_t io_lock;
    int used;
    int fd;
    wcp_pair_conn *transport;
};

struct screen_reader {
    void *net;
    screen_net_read_fn real;
    uint8_t key[32];
    uint8_t aad[128];
    uint64_t nonce;
    size_t body;
    int encrypted;
    int logged_frame;
};

static struct media_session g_sessions[WCP_MAX_SESS];
static struct media_session g_pending_session;
/* Lock order: g_media_tx_lock -> g_media_rx_lock -> g_media_lock -> g_screen_lock */
static qnx_pthread_mutex_t g_media_tx_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static qnx_pthread_mutex_t g_media_rx_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static qnx_pthread_mutex_t g_media_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static qnx_pthread_mutex_t g_screen_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_media_generation = 0u;

static struct event_slot g_events[WCP_MAX_SESS] = {
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, -1, NULL },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, -1, NULL },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, -1, NULL },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, -1, NULL },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, -1, NULL },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, -1, NULL },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, -1, NULL },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, -1, NULL },
};
static qnx_pthread_mutex_t g_event_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static struct screen_reader *g_readers[WCP_MAX_SESS];

static void media_mutation_lock(void)
{
    pthread_mutex_lock(&g_media_tx_lock);
    pthread_mutex_lock(&g_media_rx_lock);
    pthread_mutex_lock(&g_media_lock);
}

static void media_mutation_unlock(void)
{
    pthread_mutex_unlock(&g_media_lock);
    pthread_mutex_unlock(&g_media_rx_lock);
    pthread_mutex_unlock(&g_media_tx_lock);
}

static int slot_for_stream_type(int type)
{
    if (type == 100 || type == 102)
        return 0;
    if (type == 101)
        return 1;
    if (type == 110)
        return 2;
    if (type == 111)
        return 3;
    if (type == 130)
        return 4;
    return -1;
}

static struct media_session *find_session_locked(void *session)
{
    for (unsigned i = 0u; i < WCP_MAX_SESS; ++i) {
        if (g_sessions[i].owner && g_sessions[i].session == session)
            return &g_sessions[i];
    }
    return NULL;
}

static int derive_stream_keys(wcp_pair_conn *pair, struct media_stream *stream)
{
    char salt[48];
    char num[24];
    wcp_u64_to_dec(stream->id, num, sizeof(num));
    (void)snprintf(salt, sizeof(salt), "DataStream-Salt%s", num);
    int err = wcp_pair_derive(pair, salt, "DataStream-Output-Encryption-Key", stream->read_key);
    if (err == 0)
        err = wcp_pair_derive(pair, salt, "DataStream-Input-Encryption-Key", stream->write_key);
    wcp_zero_mem(salt, sizeof(salt));
    return err;
}

static int derive_iap130_key_cands(wcp_pair_conn *pair, int has_key_id, uint64_t key_id,
                                   int is_neg_seed, struct media_session *sess)
{
    unsigned idx = 0u;
    int err = 0;
    struct media_stream *stream = &sess->streams[4];
    memset(sess->iap_cands, 0, sizeof(sess->iap_cands));
    sess->iap_num_cands = 0u;

    if (has_key_id) {
        char salt[48];
        char num[24];
        uint8_t k_out[WCP_KEY_LEN], k_in[WCP_KEY_LEN];
        wcp_u64_to_dec(key_id, num, sizeof(num));
        (void)snprintf(salt, sizeof(salt), "DataStream-Salt%s", num);
        err = wcp_pair_derive(pair, salt, "DataStream-Output-Encryption-Key", k_out);
        if (err == 0)
            err = wcp_pair_derive(pair, salt, "DataStream-Input-Encryption-Key", k_in);
        if (err == 0) {
            memcpy(sess->iap_cands[idx].read_key, k_out, WCP_KEY_LEN);
            memcpy(sess->iap_cands[idx].write_key, k_in, WCP_KEY_LEN);
            ++idx;
            memcpy(sess->iap_cands[idx].read_key, k_in, WCP_KEY_LEN);
            memcpy(sess->iap_cands[idx].write_key, k_out, WCP_KEY_LEN);
            ++idx;
        }
        if (err == 0) {
            if (is_neg_seed) {
                uint64_t abs_id = 0ULL - key_id;
                wcp_u64_to_dec(abs_id, num, sizeof(num));
                (void)snprintf(salt, sizeof(salt), "DataStream-Salt-%s", num);
            } else {
                (void)snprintf(salt, sizeof(salt), "DataStream-Salt");
            }
            err = wcp_pair_derive(pair, salt, "DataStream-Output-Encryption-Key", k_out);
            if (err == 0)
                err = wcp_pair_derive(pair, salt, "DataStream-Input-Encryption-Key", k_in);
            if (err == 0) {
                memcpy(sess->iap_cands[idx].read_key, k_out, WCP_KEY_LEN);
                memcpy(sess->iap_cands[idx].write_key, k_in, WCP_KEY_LEN);
                ++idx;
                memcpy(sess->iap_cands[idx].read_key, k_in, WCP_KEY_LEN);
                memcpy(sess->iap_cands[idx].write_key, k_out, WCP_KEY_LEN);
                ++idx;
            }
        }
        wcp_zero_mem(k_out, sizeof(k_out));
        wcp_zero_mem(k_in, sizeof(k_in));
        wcp_zero_mem(salt, sizeof(salt));
        wcp_zero_mem(num, sizeof(num));
        if (err != 0)
            return err;
    }

    uint8_t c_rd[WCP_KEY_LEN], c_wr[WCP_KEY_LEN];
    err = wcp_pair_derive(pair, "Control-Salt", "Control-Read-Encryption-Key", c_rd);
    if (err == 0)
        err = wcp_pair_derive(pair, "Control-Salt", "Control-Write-Encryption-Key", c_wr);
    if (err == 0 && idx + 2u <= WCP_IAP_MAX_KEY_CANDS) {
        memcpy(sess->iap_cands[idx].read_key, c_wr, WCP_KEY_LEN);
        memcpy(sess->iap_cands[idx].write_key, c_rd, WCP_KEY_LEN);
        ++idx;
        memcpy(sess->iap_cands[idx].read_key, c_rd, WCP_KEY_LEN);
        memcpy(sess->iap_cands[idx].write_key, c_wr, WCP_KEY_LEN);
        ++idx;
    }
    wcp_zero_mem(c_rd, sizeof(c_rd));
    wcp_zero_mem(c_wr, sizeof(c_wr));
    if (err != 0)
        return err;

    sess->iap_num_cands = idx;
    memcpy(stream->read_key, sess->iap_cands[0].read_key, WCP_KEY_LEN);
    memcpy(stream->write_key, sess->iap_cands[0].write_key, WCP_KEY_LEN);
    return 0;
}

static int media_prepare_locked(void *owner, void *session, void *request, wcp_pair_conn *pair,
                                uint32_t *added_mask_out, int *fresh_out)
{
    if (!g_syms.cf_ready || !pair || !wcp_pair_is_encrypted(pair))
        return WCP_kStateErr;
    struct media_session *m = find_session_locked(session);
    int fresh = 0;
    uint32_t added_mask = 0u;
    if (!m) {
        for (unsigned j = 0u; j < WCP_MAX_SESS; ++j) {
            if (g_sessions[j].owner == owner)
                return WCP_kStateErr;
        }
        for (unsigned j = 0u; j < WCP_MAX_SESS; ++j) {
            if (!g_sessions[j].owner) {
                m = &g_sessions[j];
                fresh = 1;
                break;
            }
        }
    }
    if (!m || m->retired)
        return WCP_kStateErr;

    g_pending_session = *m;
    int err = 0;
    if (fresh) {
        memset(&g_pending_session, 0, sizeof(g_pending_session));
        g_pending_session.generation = ++g_media_generation;
        g_pending_session.owner = owner;
        g_pending_session.session = session;
        g_pending_session.timing_fd = -1;
        err = wcp_pair_derive(pair, "Events-Salt", "Events-Read-Encryption-Key", g_pending_session.event_read);
        if (err == 0)
            err = wcp_pair_derive(pair, "Events-Salt", "Events-Write-Encryption-Key", g_pending_session.event_write);
        if (err != 0)
            goto fail;
    }

    void *streams_val = cf_dict_get_str_key(request, "streams");
    if (streams_val && g_syms.cf_type(streams_val) != g_syms.cf_array_type()) {
        err = WCP_kParamErr;
        goto fail;
    }
    long count = streams_val ? g_syms.cf_array_count(streams_val) : 0;
    if (count < 0 || count > (long)WCP_STREAMS) {
        err = WCP_kUnsupportedErr;
        goto fail;
    }
    long fail_idx = -1;
    int fail_type = -1;
    int fail_slot = -1;
    void *fail_desc = NULL;
    for (long i = 0; i < count; ++i) {
        void *desc = g_syms.cf_array_at(streams_val, i);
        fail_idx = i;
        fail_type = -1;
        fail_slot = -1;
        fail_desc = desc;
        if (!desc || g_syms.cf_type(desc) != g_syms.cf_dict_type()) {
            err = WCP_kParamErr;
            goto fail;
        }
        int kerr = 0;
        void *k_type = cf_key("type");
        int type = k_type ? (int)g_syms.cf_dict_get_i64(desc, k_type, &kerr) : 0;
        if (k_type)
            g_syms.cf_rel(k_type);
        else
            kerr = WCP_kNoMemoryErr;
        if (kerr != 0) {
            err = kerr;
            goto fail;
        }
        fail_type = type;
        int slot = slot_for_stream_type(type);
        fail_slot = slot;
        if (slot < 0) {
            err = WCP_kUnsupportedErr;
            goto fail;
        }
        if (slot == 4) {
            char kbuf[192];
            format_dict_keys(desc, kbuf, sizeof(kbuf));
            int64_t sid_val = 0, seed_val = 0, stid_val = 0, ctrl_type = -1;
            int64_t as_is_val = -1, ded_val = -1;
            int has_sid = (cf_dict_get_i64_str(desc, "streamConnectionID", &sid_val) == 0);
            int has_seed = (cf_dict_get_i64_str(desc, "seed", &seed_val) == 0);
            int has_stid = (cf_dict_get_i64_str(desc, "streamID", &stid_val) == 0);
            int has_as_is = (cf_dict_get_i64_str(desc, "sendMessageAsIs", &as_is_val) == 0);
            int seed_neg = (has_seed && seed_val < 0);
            (void)cf_dict_get_i64_str(desc, "controlType", &ctrl_type);
            (void)cf_dict_get_i64_str(desc, "wantsDedicatedSocket", &ded_val);
            char cuuid8[10];
            cuuid8[0] = '-'; cuuid8[1] = '\0';
            {
                char cuuid_tmp[64];
                if (cf_dict_get_cstr_str(desc, "clientTypeUUID", cuuid_tmp, sizeof(cuuid_tmp)) == 0 &&
                    cuuid_tmp[0] != '\0') {
                    size_t cn = strlen(cuuid_tmp);
                    if (cn > 8u) cn = 8u;
                    memcpy(cuuid8, cuuid_tmp, cn);
                    cuuid8[cn] = '\0';
                }
                wcp_zero_mem(cuuid_tmp, sizeof(cuuid_tmp));
            }
            wcp_log("SETUP_IAP130_REQ keys=%s has_sid=%d has_seed=%d seed_neg=%d has_stid=%d stid=%lld ctrl=%lld as_is=%lld ded=%lld cuuid8=%.8s",
                    kbuf, has_sid, has_seed, seed_neg, has_stid, (long long)(has_stid ? stid_val : -1),
                    (long long)ctrl_type, (long long)as_is_val, (long long)ded_val, cuuid8);
            if (g_pending_session.streams[4].active) {
                wcp_zero_mem(&g_pending_session.streams[4], sizeof(g_pending_session.streams[4]));
                wcp_zero_mem(g_pending_session.iap_cands, sizeof(g_pending_session.iap_cands));
                g_pending_session.iap_num_cands = 0u;
                wcp_log("SETUP_IAP130_REPLACE");
            }
            int has_key_id = 0;
            uint64_t key_id = 0u;
            if (has_sid && sid_val != 0) {
                has_key_id = 1;
                key_id = (uint64_t)sid_val;
            } else if (has_seed) {
                has_key_id = 1;
                key_id = (uint64_t)seed_val;
            }
            g_pending_session.iap_send_as_is = has_as_is ? (as_is_val != 0) : 1;
            g_pending_session.streams[4].active = 1;
            g_pending_session.streams[4].type = type;
            g_pending_session.streams[4].stock_type = type;
            g_pending_session.streams[4].relay_owned = 0;
            g_pending_session.streams[4].wire_fmt = 0ULL;
            g_pending_session.streams[4].id = (has_sid && sid_val != 0) ? (uint64_t)sid_val : key_id;
            g_pending_session.streams[4].has_stream_conn_id = (has_sid && sid_val != 0);
            g_pending_session.streams[4].has_stream_id = has_stid || !g_pending_session.streams[4].has_stream_conn_id;
            g_pending_session.streams[4].stream_id = has_stid ? stid_val : 1;
            g_pending_session.streams[4].generation = ++g_media_generation;
            err = derive_iap130_key_cands(pair, has_key_id, key_id, seed_neg, &g_pending_session);
            if (err != 0)
                goto fail;
            added_mask |= (1u << 4);
            wcp_log("WCP_STREAM_DERIVED slot=4 type=%d stock=%d", type, type);
            continue;
        }
        void *k_id = cf_key("streamConnectionID");
        kerr = 0;
        uint64_t sid = k_id ? (uint64_t)g_syms.cf_dict_get_i64(desc, k_id, &kerr) : 0u;
        if (k_id)
            g_syms.cf_rel(k_id);
        else
            kerr = WCP_kNoMemoryErr;
        if (kerr != 0 || sid == 0u || g_pending_session.streams[slot].active) {
            err = (kerr != 0) ? kerr : WCP_kParamErr;
            goto fail;
        }

        int stock_type = type;
        uint64_t wire_fmt = 0ULL;
        if (slot == 0 || slot == 1) {
            int64_t afmt_i64 = 0;
            if (cf_dict_get_i64_str(desc, "audioFormat", &afmt_i64) == 0)
                wire_fmt = (uint64_t)afmt_i64;
            char atype[32];
            if (cf_dict_get_cstr_str(desc, "audioType", atype, sizeof(atype)) != 0)
                snprintf(atype, sizeof(atype), "-");
            int64_t req_cport = -1, req_spf = -1;
            (void)cf_dict_get_i64_str(desc, "controlPort", &req_cport);
            (void)cf_dict_get_i64_str(desc, "spf", &req_spf);
            wcp_log("SETUP_AUDIO_REQ slot=%d type=%d fmt=0x%llx atype=%s cport=%lld spf=%lld",
                    slot, type, (unsigned long long)wire_fmt, atype,
                    (long long)req_cport, (long long)req_spf);

            if (is_wcp_wireless_dio()) {
                cf_dict_remove_str_key(desc, "controlPort");
                cf_dict_remove_str_key(desc, "spf");
                if (type == 102) {
                    stock_type = 100;
                    (void)cf_dict_set_i64_str(desc, "type", 100);
                    (void)cf_dict_set_i64_str(desc, "audioFormat", (int64_t)WCP_AFMT_PCM_48K_STEREO);
                } else if (wire_fmt == WCP_AFMT_OPUS_48K_MONO) {
                    (void)cf_dict_set_i64_str(desc, "audioFormat", (int64_t)WCP_AFMT_PCM_48K_STEREO);
                } else if (wire_fmt == WCP_AFMT_OPUS_16K_MONO) {
                    (void)cf_dict_set_i64_str(desc, "audioFormat", (int64_t)WCP_AFMT_PCM_16K_MONO);
                }
            }
        }

        g_pending_session.streams[slot].active = 1;
        g_pending_session.streams[slot].type = type;
        g_pending_session.streams[slot].stock_type = stock_type;
        g_pending_session.streams[slot].relay_owned = 0;
        g_pending_session.streams[slot].wire_fmt = wire_fmt;
        g_pending_session.streams[slot].id = sid;
        g_pending_session.streams[slot].generation = ++g_media_generation;
        err = derive_stream_keys(pair, &g_pending_session.streams[slot]);
        if (err != 0)
            goto fail;
        added_mask |= (1u << (unsigned)slot);
        wcp_log("WCP_STREAM_DERIVED slot=%d type=%d stock=%d", slot, type, stock_type);
    }

    *m = g_pending_session;
    if (added_mask_out)
        *added_mask_out = added_mask;
    if (fresh_out)
        *fresh_out = fresh;
    wcp_zero_mem(&g_pending_session, sizeof(g_pending_session));
    return 0;

fail:
    if (err != 0) {
        char fkeys[192];
        format_dict_keys(fail_desc, fkeys, sizeof(fkeys));
        wcp_log("SETUP_PREPARE_DETAIL err=%d idx=%ld type=%d slot=%d keys=%s",
                err, fail_idx, fail_type, fail_slot, fkeys);
    }
    wcp_zero_mem(&g_pending_session, sizeof(g_pending_session));
    return err;
}

static struct media_stream *screen_stream_locked(void *screen)
{
    for (unsigned i = 0u; i < WCP_MAX_SESS; ++i) {
        if (g_sessions[i].owner && g_sessions[i].streams[2].active &&
            read_ptr(g_sessions[i].session, CP210_SESS_SCREEN) == screen) {
            return &g_sessions[i].streams[2];
        }
    }
    return NULL;
}

struct audio_ticket {
    struct media_stream *stream;
    void *ctx;
    uint64_t generation;
};

static struct audio_ticket audio_capture_fd(int fd)
{
    struct audio_ticket t;
    memset(&t, 0, sizeof(t));
    if (fd < 0)
        return t;
    pthread_mutex_lock(&g_media_lock);
    for (unsigned i = 0u; i < WCP_MAX_SESS; ++i) {
        if (!g_sessions[i].owner || g_sessions[i].retired)
            continue;
        for (unsigned j = 0u; j < 2u; ++j) {
            void *ctx = (uint8_t *)g_sessions[i].session +
                        (j ? CP210_SESS_ALT_AUDIO : CP210_SESS_MAIN_AUDIO);
            if (g_sessions[i].streams[j].active && !g_sessions[i].streams[j].failed &&
                (int)read_u32(ctx, CP210_AUDIO_SOCK) == fd) {
                t.stream = &g_sessions[i].streams[j];
                t.ctx = ctx;
                t.generation = g_sessions[i].streams[j].generation;
                pthread_mutex_unlock(&g_media_lock);
                return t;
            }
        }
    }
    pthread_mutex_unlock(&g_media_lock);
    return t;
}

static int audio_begin(const struct audio_ticket *t, qnx_pthread_mutex_t *dir_lock)
{
    pthread_mutex_lock(dir_lock);
    pthread_mutex_lock(&g_media_lock);
    int valid = 0;
    for (unsigned i = 0u; i < WCP_MAX_SESS; ++i) {
        if (!g_sessions[i].owner || g_sessions[i].retired)
            continue;
        for (unsigned j = 0u; j < 2u; ++j) {
            if (&g_sessions[i].streams[j] == t->stream &&
                t->stream->active && !t->stream->failed &&
                t->stream->generation == t->generation) {
                valid = 1;
                break;
            }
        }
        if (valid)
            break;
    }
    pthread_mutex_unlock(&g_media_lock);
    if (!valid)
        pthread_mutex_unlock(dir_lock);
    return valid;
}

/* ---------------- Full teardown concurrency serialization ---------------- */

#define WCP_MAX_TD_SLOTS 4u

struct wcp_teardown_slot {
    void *session;
    void *owner;
    int in_progress;
    uint32_t gen;
    uint32_t cross_reentries;
    uint32_t same_reentries;
};

static qnx_pthread_mutex_t g_teardown_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static struct wcp_teardown_slot g_teardown_slots[WCP_MAX_TD_SLOTS];
static uint32_t g_teardown_gen = 0u;
static volatile uint32_t g_td_cross_total = 0u;
static volatile uint32_t g_td_same_total = 0u;

/* ---------------- Control connection registry & HTTP encryption ---------------- */

struct ctrl_slot {
    qnx_pthread_mutex_t io_lock;
    int used;
    void *conn;
    void *owner;
    int fd;
    wcp_pair_conn *pair;
    int commit_pending;
    uint64_t open_ms;
    int seen_modes_changed;
    int seen_feedback;
    uint32_t open_td_cross;
    uint32_t open_td_same;
};

static struct ctrl_slot g_ctrls[WCP_MAX_CTRL] = {
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
    { QNX_PTHREAD_MUTEX_INITIALIZER, 0, NULL, NULL, -1, NULL, 0, 0ULL, 0, 0, 0u, 0u },
};
static qnx_pthread_mutex_t g_ctrl_lock = QNX_PTHREAD_MUTEX_INITIALIZER;

static int wcp_has_active_ctrl_conn(void)
{
    int active = 0;
    pthread_mutex_lock(&g_ctrl_lock);
    for (unsigned i = 0u; i < WCP_MAX_CTRL; ++i) {
        if (g_ctrls[i].used) {
            active = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_ctrl_lock);
    return active;
}

static qnx_pthread_mutex_t g_setup_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static void *g_active_setup_owner = NULL;
static wcp_pair_conn *g_active_setup_pair = NULL;

static struct {
    del_open_fn open;
    del_fin_fn finalize;
    del_handle_fn handle;
    void *server_queue;
} g_del;

static int find_header_end(const uint8_t *buf, size_t len, size_t *end_off)
{
    for (size_t i = 0u; i + 1u < len; ++i) {
        if (buf[i] == '\n') {
            if (buf[i + 1u] == '\n') {
                *end_off = i + 2u;
                return 1;
            }
            if (i + 2u < len && buf[i + 1u] == '\r' && buf[i + 2u] == '\n') {
                *end_off = i + 3u;
                return 1;
            }
        }
    }
    return 0;
}

static int cp210_read_message(wcp_pair_conn *pair, int fd, void *msg)
{
    uint8_t *hdr = (uint8_t *)msg + CP210_MSG_HDR;
    uint8_t *hbuf = hdr;

    if (!((const uint8_t *)msg)[CP210_MSG_HDR_READ]) {
        uint32_t ex_len = read_u32(msg, CP210_MSG_EXTRA_LEN);
        if (ex_len > 0u) {
            if (ex_len > CP210_MSG_HDR_CAP)
                return WCP_kSizeErr;
            void *ex_ptr = read_ptr(msg, CP210_MSG_EXTRA_PTR);
            memmove(hbuf, ex_ptr, ex_len);
            write_u32(msg, CP210_MSG_HDR_LEN, ex_len);
            write_u32(msg, CP210_MSG_EXTRA_LEN, 0u);
        }

        for (;;) {
            size_t hlen = read_u32(msg, CP210_MSG_HDR_LEN);
            size_t hdr_end = 0u;
            if (find_header_end(hbuf, hlen, &hdr_end)) {
                write_u32(msg, CP210_MSG_HDR_LEN, (uint32_t)hdr_end);
                int prc = g_syms.http_hdr_parse(hdr);
                if (prc != 0)
                    return prc;
                write_ptr(msg, CP210_MSG_EXTRA_PTR, hbuf + hdr_end);
                write_u32(msg, CP210_MSG_EXTRA_LEN, (uint32_t)(hlen - hdr_end));
                ((uint8_t *)msg)[CP210_MSG_HDR_READ] = 1u;

                uint64_t clen = read_u64(msg, CP210_MSG_CONTENT_LENGTH);
                uint32_t max_len = read_u32(msg, CP210_MSG_BODY_MAX);
                if (clen > (uint64_t)max_len)
                    return WCP_kSizeErr;
                int blrc = g_syms.http_msg_bodylen(msg, (size_t)clen);
                if (blrc != 0)
                    return blrc;
                break;
            }
            if (hlen >= CP210_MSG_HDR_CAP)
                return WCP_kSizeErr;
            size_t got = 0u;
            int rrc = wcp_pair_read(pair, fd, hbuf + hlen, CP210_MSG_HDR_CAP - hlen, &got);
            write_u32(msg, CP210_MSG_HDR_LEN, (uint32_t)(hlen + got));
            if (rrc == QNX_EWOULDBLOCK)
                return QNX_EWOULDBLOCK;
            if (rrc != 0)
                return rrc;
        }
    }

    uint32_t ex_len = read_u32(msg, CP210_MSG_EXTRA_LEN);
    uint32_t body_len = read_u32(msg, CP210_MSG_BODY_LEN);
    uint32_t body_off = read_u32(msg, CP210_MSG_BODY_OFF);
    if (ex_len > 0u && body_off < body_len) {
        size_t rem = body_len - body_off;
        size_t take = ex_len < rem ? ex_len : rem;
        uint8_t *bp = (uint8_t *)read_ptr(msg, CP210_MSG_BODY_PTR);
        uint8_t *ep = (uint8_t *)read_ptr(msg, CP210_MSG_EXTRA_PTR);
        if (take > 0u && bp && ep) {
            memmove(bp + body_off, ep, take);
            write_ptr(msg, CP210_MSG_EXTRA_PTR, ep + take);
            write_u32(msg, CP210_MSG_EXTRA_LEN, (uint32_t)(ex_len - take));
            body_off += (uint32_t)take;
            write_u32(msg, CP210_MSG_BODY_OFF, body_off);
        }
    }

    while (body_off < body_len) {
        uint8_t *bp = (uint8_t *)read_ptr(msg, CP210_MSG_BODY_PTR);
        size_t got = 0u;
        int rrc = wcp_pair_read(pair, fd, bp + body_off, body_len - body_off, &got);
        body_off += (uint32_t)got;
        write_u32(msg, CP210_MSG_BODY_OFF, body_off);
        if (body_off == body_len)
            return 0;
        if (rrc != 0)
            return rrc;
        if (got == 0u)
            return QNX_EWOULDBLOCK;
    }
    return 0;
}

static struct ctrl_slot *acquire_ctrl_by_conn(void *conn)
{
    pthread_mutex_lock(&g_ctrl_lock);
    for (unsigned i = 0u; i < WCP_MAX_CTRL; ++i) {
        if (g_ctrls[i].used && g_ctrls[i].conn == conn) {
            pthread_mutex_lock(&g_ctrls[i].io_lock);
            pthread_mutex_unlock(&g_ctrl_lock);
            return &g_ctrls[i];
        }
    }
    pthread_mutex_unlock(&g_ctrl_lock);
    return NULL;
}

static struct ctrl_slot *acquire_ctrl_by_fd(int fd)
{
    if (fd < 0)
        return NULL;
    pthread_mutex_lock(&g_ctrl_lock);
    for (unsigned i = 0u; i < WCP_MAX_CTRL; ++i) {
        if (g_ctrls[i].used && g_ctrls[i].fd == fd) {
            pthread_mutex_lock(&g_ctrls[i].io_lock);
            pthread_mutex_unlock(&g_ctrl_lock);
            return &g_ctrls[i];
        }
    }
    pthread_mutex_unlock(&g_ctrl_lock);
    return NULL;
}

static struct event_slot *acquire_event_by_fd(int fd)
{
    if (fd < 0)
        return NULL;
    pthread_mutex_lock(&g_event_lock);
    for (unsigned i = 0u; i < WCP_MAX_SESS; ++i) {
        if (g_events[i].used && g_events[i].fd == fd) {
            pthread_mutex_lock(&g_events[i].io_lock);
            pthread_mutex_unlock(&g_event_lock);
            return &g_events[i];
        }
    }
    pthread_mutex_unlock(&g_event_lock);
    return NULL;
}

static void extract_cseq(const uint8_t *hdr_buf, size_t hdr_len, char *out, size_t out_cap)
{
    out[0] = '\0';
    size_t i = 0u;
    while (i < hdr_len) {
        size_t line_start = i;
        while (i < hdr_len && hdr_buf[i] != '\n')
            ++i;
        size_t line_end = i;
        if (i < hdr_len && hdr_buf[i] == '\n')
            ++i;
        while (line_end > line_start && hdr_buf[line_end - 1u] == '\r')
            --line_end;
        size_t ll = line_end - line_start;
        const uint8_t *ln = hdr_buf + line_start;
        if (ll >= 5u &&
            (ln[0] == 'C' || ln[0] == 'c') &&
            (ln[1] == 'S' || ln[1] == 's') &&
            (ln[2] == 'E' || ln[2] == 'e') &&
            (ln[3] == 'Q' || ln[3] == 'q') &&
            ln[4] == ':') {
            size_t p = 5u;
            while (p < ll && (ln[p] == ' ' || ln[p] == '\t'))
                ++p;
            size_t vlen = ll - p;
            if (vlen >= out_cap)
                vlen = out_cap - 1u;
            memcpy(out, ln + p, vlen);
            out[vlen] = '\0';
            return;
        }
    }
}

static int send_simple_response(void *conn, void *req_msg, int status,
                                const char *ctype, const void *body, size_t body_len)
{
    void *resp_msg = read_ptr(conn, CP210_CONN_RESP_MSG);
    if (!resp_msg || !g_syms.cf_ready)
        return WCP_kStateErr;
    void *resp_hdr = (uint8_t *)resp_msg + CP210_MSG_HDR;

    const char *proto_ptr = (const char *)read_ptr(req_msg, CP210_MSG_PROTO_PTR);
    uint32_t proto_len = read_u32(req_msg, CP210_MSG_PROTO_LEN);
    const char *resp_proto = "HTTP/1.1";
    if (proto_ptr && proto_len >= 4u && strncmp(proto_ptr, "RTSP", 4u) == 0)
        resp_proto = "RTSP/1.0";

    int rc = g_syms.http_hdr_init_resp(resp_hdr, resp_proto, status, NULL);
    if (rc != 0)
        return rc;
    (void)g_syms.http_hdr_set_field(resp_hdr, "Server", "AirTunes/210.81");

    char cseq[32];
    extract_cseq((const uint8_t *)req_msg + CP210_MSG_HDR,
                 read_u32(req_msg, CP210_MSG_HDR_LEN), cseq, sizeof(cseq));
    if (cseq[0] != '\0')
        (void)g_syms.http_hdr_set_field(resp_hdr, "CSeq", "%s", cseq);

    if (body && body_len > 0u) {
        rc = g_syms.http_msg_body(resp_msg, ctype ? ctype : "application/octet-stream",
                                  body, body_len);
    } else {
        write_u32(resp_msg, CP210_MSG_BODY_LEN, 0u);
        write_u32(resp_msg, CP210_MSG_BODY_OFF, 0u);
        rc = g_syms.http_hdr_set_field(resp_hdr, "Content-Length", "0");
    }
    if (rc != 0)
        return rc;
    return g_syms.http_conn_send_resp(conn);
}

static int span_eq(const char *p, size_t n, const char *lit)
{
    size_t l = strlen(lit);
    return p && n == l && strncmp(p, lit, l) == 0;
}

static int url_matches_path(const char *url, size_t len, const char *path)
{
    if (!url || !path)
        return 0;
    size_t base_len = len;
    for (size_t i = 0u; i < len; ++i) {
        if (url[i] == '?') {
            base_len = i;
            break;
        }
    }
    size_t plen = strlen(path);
    if (base_len == plen && strncmp(url, path, plen) == 0)
        return 1;
    if (base_len > plen && memcmp(url + (base_len - plen), path, plen) == 0)
        return 1;
    return 0;
}

static int normalize_setup_message(void *msg)
{
    if (!g_syms.cf_ready)
        return WCP_kUnsupportedErr;
    void *bp = read_ptr(msg, CP210_MSG_BODY_PTR);
    uint32_t blen = read_u32(msg, CP210_MSG_BODY_LEN);
    if (!bp || blen == 0u)
        return 0;

    int err = 0;
    void *dict = g_syms.cf_plist_parse(bp, blen, 1u, g_syms.cf_dict_type(), &err);
    if (!dict)
        return err ? err : WCP_kParamErr;

    cf_dict_remove_str_key(dict, "et");
    cf_dict_remove_str_key(dict, "ekey");
    cf_dict_remove_str_key(dict, "eiv");

    void *data = g_syms.cf_plist_data(NULL, dict, 200L, 0L, NULL);
    g_syms.cf_rel(dict);
    if (!data)
        return WCP_kParamErr;

    long n = g_syms.cf_data_len(data);
    if (n < 0 || (size_t)n > WCP_SETUP_BODY_LIMIT) {
        g_syms.cf_rel(data);
        return WCP_kSizeErr;
    }
    err = g_syms.http_msg_bodylen(msg, (size_t)n);
    if (err == 0) {
        void *new_bp = read_ptr(msg, CP210_MSG_BODY_PTR);
        if (n > 0 && new_bp)
            memcpy(new_bp, g_syms.cf_data_ptr(data), (size_t)n);
        write_u32(msg, CP210_MSG_BODY_LEN, (uint32_t)n);
        write_u32(msg, CP210_MSG_BODY_OFF, (uint32_t)n);
        write_u64(msg, CP210_MSG_CONTENT_LENGTH, (uint64_t)n);
    }
    g_syms.cf_rel(data);
    return err;
}

#define WCP_HTTP_STATS_INTERVAL_SEC 60

static qnx_pthread_mutex_t g_probe_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static uint32_t g_ev_probe_count = 0u;
static uint32_t g_fb_probe_count = 0u;
static char g_last_fb_keys[192];
static uint32_t g_http_cmd_suppressed = 0u;
static uint32_t g_http_fb_suppressed = 0u;
static int g_http_first_cmd_logged = 0;
static int g_http_first_fb_logged = 0;
static int32_t g_http_stats_last_sec = -1;

static int hooked_delegate_open(void *conn)
{
    ensure_syms();
    ensure_pair_store();
    int rc = g_del.open ? g_del.open(conn) : WCP_kUnsupportedErr;
    if (rc != 0)
        return rc;

    if (!g_pair_store)
        return WCP_kStateErr;
    wcp_pair_conn *pc = NULL;
    rc = wcp_pair_conn_create(g_pair_store, &pc);
    if (rc != 0)
        return rc;

    int fd = (int)read_u32(conn, CP210_CONN_SOCK);
    void *owner = read_ptr(conn, CP210_CONN_OWNER);
    uint64_t open_ms = wcp_monotonic_ms();
    uint32_t td_cross_snap = __atomic_load_n(&g_td_cross_total, __ATOMIC_ACQUIRE);
    uint32_t td_same_snap = __atomic_load_n(&g_td_same_total, __ATOMIC_ACQUIRE);

    pthread_mutex_lock(&g_ctrl_lock);
    unsigned idx = 0u;
    while (idx < WCP_MAX_CTRL && g_ctrls[idx].used)
        ++idx;
    if (idx < WCP_MAX_CTRL) {
        pthread_mutex_lock(&g_ctrls[idx].io_lock);
        g_ctrls[idx].used = 1;
        g_ctrls[idx].conn = conn;
        g_ctrls[idx].owner = owner;
        g_ctrls[idx].fd = fd;
        g_ctrls[idx].pair = pc;
        g_ctrls[idx].commit_pending = 0;
        g_ctrls[idx].open_ms = open_ms;
        g_ctrls[idx].seen_modes_changed = 0;
        g_ctrls[idx].seen_feedback = 0;
        g_ctrls[idx].open_td_cross = td_cross_snap;
        g_ctrls[idx].open_td_same = td_same_snap;
        pthread_mutex_unlock(&g_ctrls[idx].io_lock);
    }
    pthread_mutex_unlock(&g_ctrl_lock);

    if (idx == WCP_MAX_CTRL) {
        wcp_pair_conn_free(pc);
        return WCP_kNoMemoryErr;
    }
    wcp_log("WCP_CONN_OPEN fd=%d", fd);
    __atomic_store_n(&g_ev_probe_count, 0u, __ATOMIC_RELEASE);
    pthread_mutex_lock(&g_probe_lock);
    g_http_first_cmd_logged = 0;
    g_http_first_fb_logged = 0;
    g_http_cmd_suppressed = 0u;
    g_http_fb_suppressed = 0u;
    g_http_stats_last_sec = -1;
    pthread_mutex_unlock(&g_probe_lock);
    wcp_set_airplay_active(1);
    wcp_set_manual_disc(0);
    return 0;
}

static void hooked_delegate_finalize(void *conn)
{
    int closed_fd = -1;
    int any_active = 0;
    void *closed_owner = NULL;
    uint64_t closed_open_ms = 0ULL;
    int closed_modes = 0;
    int closed_fb = 0;
    uint32_t closed_open_td_cross = 0u;
    uint32_t closed_open_td_same = 0u;
    pthread_mutex_lock(&g_ctrl_lock);
    for (unsigned i = 0u; i < WCP_MAX_CTRL; ++i) {
        if (g_ctrls[i].used && g_ctrls[i].conn == conn) {
            pthread_mutex_lock(&g_ctrls[i].io_lock);
            closed_fd = g_ctrls[i].fd;
            closed_owner = g_ctrls[i].owner;
            closed_open_ms = g_ctrls[i].open_ms;
            closed_modes = g_ctrls[i].seen_modes_changed;
            closed_fb = g_ctrls[i].seen_feedback;
            closed_open_td_cross = g_ctrls[i].open_td_cross;
            closed_open_td_same = g_ctrls[i].open_td_same;
            wcp_pair_conn_free(g_ctrls[i].pair);
            g_ctrls[i].used = 0;
            g_ctrls[i].conn = NULL;
            g_ctrls[i].owner = NULL;
            g_ctrls[i].fd = -1;
            g_ctrls[i].pair = NULL;
            g_ctrls[i].commit_pending = 0;
            g_ctrls[i].open_ms = 0ULL;
            g_ctrls[i].seen_modes_changed = 0;
            g_ctrls[i].seen_feedback = 0;
            g_ctrls[i].open_td_cross = 0u;
            g_ctrls[i].open_td_same = 0u;
            pthread_mutex_unlock(&g_ctrls[i].io_lock);
        } else if (g_ctrls[i].used) {
            any_active = 1;
        }
    }
    pthread_mutex_unlock(&g_ctrl_lock);
    if (!any_active)
        wcp_set_airplay_active(0);
    if (is_wcp_wireless_dio()) {
        if (closed_owner)
            wcp_iap_cmd_stop_for_owner(closed_owner);
        if (!any_active)
            wcp_iap_cmd_stop();
    }
    if (closed_fd >= 0) {
        uint64_t now_ms = wcp_monotonic_ms();
        uint64_t age_ms = (now_ms >= closed_open_ms) ? (now_ms - closed_open_ms) : 0ULL;
        uint32_t td_cross = __atomic_load_n(&g_td_cross_total, __ATOMIC_ACQUIRE) - closed_open_td_cross;
        uint32_t td_same = __atomic_load_n(&g_td_same_total, __ATOMIC_ACQUIRE) - closed_open_td_same;
        wcp_log("WCP_CONN_CLOSE fd=%d age_ms=%llu modes=%d fb=%d td_cross=%u td_same=%u",
                closed_fd, (unsigned long long)age_ms, closed_modes, closed_fb,
                (unsigned)td_cross, (unsigned)td_same);
    }
    if (g_del.finalize)
        g_del.finalize(conn);
}

static void log_parsed_command_summary(const void *dict, const char *cmd_type)
{
    if (strcmp(cmd_type, "modesChanged") == 0) {
        void *params = cf_dict_get_str_key(dict, "params");
        void *res_arr = params ? cf_dict_get_str_key(params, "resources") : NULL;
        long nres = (res_arr && g_syms.cf_type(res_arr) == g_syms.cf_array_type())
                        ? g_syms.cf_array_count(res_arr)
                        : -1;
        int64_t rid0 = -1, tt0 = -1, rid1 = -1, tt1 = -1;
        if (nres >= 1) {
            void *r0 = g_syms.cf_array_at(res_arr, 0);
            (void)cf_dict_get_i64_str(r0, "resourceID", &rid0);
            if (cf_dict_get_i64_str(r0, "entity", &tt0) != 0)
                (void)cf_dict_get_i64_str(r0, "transferType", &tt0);
        }
        if (nres >= 2) {
            void *r1 = g_syms.cf_array_at(res_arr, 1);
            (void)cf_dict_get_i64_str(r1, "resourceID", &rid1);
            if (cf_dict_get_i64_str(r1, "entity", &tt1) != 0)
                (void)cf_dict_get_i64_str(r1, "transferType", &tt1);
        }
        void *app_arr = params ? cf_dict_get_str_key(params, "appStates") : NULL;
        long napp = (app_arr && g_syms.cf_type(app_arr) == g_syms.cf_array_type())
                        ? g_syms.cf_array_count(app_arr)
                        : -1;
        int64_t aid0 = -1, aent0 = -1;
        if (napp >= 1) {
            void *a0 = g_syms.cf_array_at(app_arr, 0);
            if (a0) {
                (void)cf_dict_get_i64_str(a0, "appStateID", &aid0);
                (void)cf_dict_get_i64_str(a0, "entity", &aent0);
            }
        }
        wcp_log("HTTP_CMD type=modesChanged nres=%ld r0=%lld/%lld r1=%lld/%lld napp=%ld a0=%lld/%lld",
                nres, (long long)rid0, (long long)tt0, (long long)rid1, (long long)tt1,
                napp, (long long)aid0, (long long)aent0);
    } else {
        char kbuf[192];
        void *params = cf_dict_get_str_key(dict, "params");
        format_dict_keys(params ? params : dict, kbuf, sizeof(kbuf));
        if (strcmp(cmd_type, "disableBluetooth") == 0)
            wcp_log("HTTP_CMD type=disableBluetooth deferred=screen_first keys=%s", kbuf);
        else
            wcp_log("HTTP_CMD type=%s keys=%s", cmd_type, kbuf);
    }
}

static int handle_inbound_iap_command_ex(const uint8_t *bp, uint32_t blen, int intercept_iap,
                                         int *saw_modes_changed_out)
{
    if (!bp || blen == 0u || !g_syms.cf_mut_ready)
        return 0;
    int cerr = 0;
    void *dict = g_syms.cf_plist_parse(bp, blen, 0u, g_syms.cf_dict_type(), &cerr);
    if (!dict)
        return 0;
    int handled = 0;
    char cmd_type[40];
    if (cf_dict_get_cstr_str(dict, "type", cmd_type, sizeof(cmd_type)) == 0) {
        if (saw_modes_changed_out && strcmp(cmd_type, "modesChanged") == 0)
            *saw_modes_changed_out = 1;
        if (intercept_iap && strcmp(cmd_type, "iAPSendMessage") == 0) {
            void *params = cf_dict_get_str_key(dict, "params");
            void *dval = params ? cf_dict_get_str_key(params, "data") : NULL;
            if (dval &&
                (!g_syms.cf_data_type || g_syms.cf_type(dval) == g_syms.cf_data_type()) &&
                g_syms.cf_data_ptr && g_syms.cf_data_len) {
                const uint8_t *ptr = g_syms.cf_data_ptr(dval);
                long dlen = g_syms.cf_data_len(dval);
                if (ptr && dlen > 0) {
                    int qrc = wcp_iap_cmd_enqueue_rx(ptr, (size_t)dlen);
                    if (qrc != 0)
                        wcp_log("IAP_CMD_RX_QERR len=%ld rc=%d", dlen, qrc);
                } else {
                    wcp_log("IAP_CMD_RX_NODATA");
                }
            } else {
                wcp_log("IAP_CMD_RX_NODATA");
            }
            handled = 1;
        } else {
            log_parsed_command_summary(dict, cmd_type);
        }
    }
    g_syms.cf_rel(dict);
    return handled;
}

static __attribute__((unused)) int handle_inbound_iap_command(const uint8_t *bp, uint32_t blen, int intercept_iap)
{
    return handle_inbound_iap_command_ex(bp, blen, intercept_iap, NULL);
}

static int send_command_ok_response(void *conn, void *req_msg)
{
    if (g_syms.cf_mut_ready && g_syms.cf_data_ptr && g_syms.cf_data_len) {
        void *resp_dict = g_syms.cf_dict_create_mut(NULL, 0, g_syms.kcf_dict_kcb, g_syms.kcf_dict_vcb);
        if (resp_dict) {
            (void)cf_dict_set_i64_str(resp_dict, "status", 0);
            void *pdata = g_syms.cf_plist_data(NULL, resp_dict, 200L, 0L, NULL);
            g_syms.cf_rel(resp_dict);
            if (pdata) {
                const uint8_t *bytes = g_syms.cf_data_ptr(pdata);
                long plen = g_syms.cf_data_len(pdata);
                int rc = (bytes && plen > 0)
                             ? send_simple_response(conn, req_msg, 200,
                                                    "application/x-apple-binary-plist",
                                                    bytes, (size_t)plen)
                             : send_simple_response(conn, req_msg, 200, NULL, NULL, 0u);
                g_syms.cf_rel(pdata);
                return rc;
            }
        }
    }
    return send_simple_response(conn, req_msg, 200, NULL, NULL, 0u);
}

static void log_feedback_probe(const uint8_t *bp, uint32_t blen)
{
    if (!bp || blen == 0u || !g_syms.cf_mut_ready)
        return;
    int cerr = 0;
    void *dict = g_syms.cf_plist_parse(bp, blen, 0u, g_syms.cf_dict_type(), &cerr);
    if (!dict)
        return;
    char kbuf[192];
    format_dict_keys(dict, kbuf, sizeof(kbuf));
    g_syms.cf_rel(dict);

    int should_log = 0;
    pthread_mutex_lock(&g_probe_lock);
    if (g_fb_probe_count < 5u || strcmp(g_last_fb_keys, kbuf) != 0) {
        should_log = 1;
        ++g_fb_probe_count;
        snprintf(g_last_fb_keys, sizeof(g_last_fb_keys), "%s", kbuf);
    }
    pthread_mutex_unlock(&g_probe_lock);
    if (should_log)
        wcp_log("HTTP_FEEDBACK body=%u keys=%s", (unsigned)blen, kbuf);
}

static void wcp_log_http_req(const char *mbuf, const char *ubuf, uint32_t blen,
                             int enc, int is_enc_cmd, int is_enc_fb)
{
    if (!is_enc_cmd && !is_enc_fb) {
        wcp_log("HTTP_REQ m=%s path=%s body=%u enc=%d", mbuf, ubuf, (unsigned)blen, enc);
        return;
    }

    struct qnx_timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    (void)clock_gettime(QNX_CLOCK_MONOTONIC, &ts);

    int log_direct = 0;
    int log_stats = 0;
    uint32_t elapsed_sec = 0u;
    uint32_t cmd_cnt = 0u;
    uint32_t fb_cnt = 0u;

    pthread_mutex_lock(&g_probe_lock);
    if (is_enc_cmd && !g_http_first_cmd_logged) {
        g_http_first_cmd_logged = 1;
        if (g_http_stats_last_sec < 0)
            g_http_stats_last_sec = ts.tv_sec;
        log_direct = 1;
    } else if (is_enc_fb && !g_http_first_fb_logged) {
        g_http_first_fb_logged = 1;
        if (g_http_stats_last_sec < 0)
            g_http_stats_last_sec = ts.tv_sec;
        log_direct = 1;
    } else {
        if (is_enc_cmd)
            ++g_http_cmd_suppressed;
        if (is_enc_fb)
            ++g_http_fb_suppressed;
        if (g_http_stats_last_sec < 0)
            g_http_stats_last_sec = ts.tv_sec;
    }
    if (ts.tv_sec - g_http_stats_last_sec >= WCP_HTTP_STATS_INTERVAL_SEC &&
        (g_http_cmd_suppressed > 0u || g_http_fb_suppressed > 0u)) {
        elapsed_sec = (uint32_t)(ts.tv_sec - g_http_stats_last_sec);
        cmd_cnt = g_http_cmd_suppressed;
        fb_cnt = g_http_fb_suppressed;
        g_http_cmd_suppressed = 0u;
        g_http_fb_suppressed = 0u;
        g_http_stats_last_sec = ts.tv_sec;
        log_stats = 1;
    }
    pthread_mutex_unlock(&g_probe_lock);

    if (log_direct)
        wcp_log("HTTP_REQ m=%s path=%s body=%u enc=%d", mbuf, ubuf, (unsigned)blen, enc);
    if (log_stats)
        wcp_log("HTTP_REQ_STATS sec=%u cmd=%u fb=%u", (unsigned)elapsed_sec, (unsigned)cmd_cnt, (unsigned)fb_cnt);
}

static int hooked_delegate_handle(void *conn, void *msg)
{
    const char *mptr = (const char *)read_ptr(msg, CP210_MSG_METHOD_PTR);
    uint32_t mlen = read_u32(msg, CP210_MSG_METHOD_LEN);
    const char *uptr = (const char *)read_ptr(msg, CP210_MSG_URL_PTR);
    uint32_t ulen = read_u32(msg, CP210_MSG_URL_LEN);
    uint32_t blen = read_u32(msg, CP210_MSG_BODY_LEN);
    const uint8_t *bp = (const uint8_t *)read_ptr(msg, CP210_MSG_BODY_PTR);

    char mbuf[24], ubuf[64];
    size_t mc = mlen < sizeof(mbuf) - 1u ? mlen : sizeof(mbuf) - 1u;
    size_t uc = ulen < sizeof(ubuf) - 1u ? ulen : sizeof(ubuf) - 1u;
    if (mptr && mc) memcpy(mbuf, mptr, mc);
    mbuf[mc] = '\0';
    if (uptr && uc) memcpy(ubuf, uptr, uc);
    ubuf[uc] = '\0';

    struct ctrl_slot *slot = acquire_ctrl_by_conn(conn);
    int enc = (slot && slot->pair) ? wcp_pair_is_encrypted(slot->pair) : 0;
    int is_post = span_eq(mptr, mlen, "POST");
    int is_enc_cmd = (enc != 0 && is_post && url_matches_path(uptr, ulen, "/command"));
    int is_enc_fb = (enc != 0 && is_post && url_matches_path(uptr, ulen, "/feedback"));
    if (slot && is_post && url_matches_path(uptr, ulen, "/feedback"))
        slot->seen_feedback = 1;
    wcp_log_http_req(mbuf, ubuf, blen, enc, is_enc_cmd, is_enc_fb);

    if (slot && slot->pair && span_eq(mptr, mlen, "POST") &&
        (url_matches_path(uptr, ulen, "/pair-setup") ||
         url_matches_path(uptr, ulen, "/pair-verify"))) {
        int verify = url_matches_path(uptr, ulen, "/pair-verify");
        uint8_t *out = NULL;
        size_t out_len = 0u;
        int done = 0;
        uint8_t state = 0u;
        int ex_rc = wcp_pair_exchange(slot->pair, verify, bp, blen, &out, &out_len, &done, &state);
        wcp_log("%s state=M%u rc=%d out=%u done=%d",
                verify ? "PAIR_VERIFY" : "PAIR_SETUP",
                (unsigned)state, ex_rc, (unsigned)out_len, done);
        if (ex_rc == 0 && verify && done)
            slot->commit_pending = 1;
        pthread_mutex_unlock(&slot->io_lock);

        int send_rc = 0;
        if (ex_rc == 0) {
            send_rc = send_simple_response(conn, msg, 200, "application/octet-stream", out, out_len);
        } else {
            send_rc = send_simple_response(conn, msg, 400, "application/octet-stream", NULL, 0u);
        }
        if (out) {
            wcp_zero_mem(out, out_len);
            free(out);
        }
        return send_rc;
    }

    if (span_eq(mptr, mlen, "SETUP")) {
        if (!enc) {
            if (slot)
                pthread_mutex_unlock(&slot->io_lock);
            wcp_log("SETUP_REJECTED unencrypted");
            return send_simple_response(conn, msg, 403, NULL, NULL, 0u);
        }
        void *owner = slot->owner;
        wcp_pair_conn *pair = slot->pair;
        pthread_mutex_unlock(&slot->io_lock);

        int nrc = normalize_setup_message(msg);
        if (nrc != 0) {
            wcp_log("SETUP_NORMALIZE_ERR rc=%d", nrc);
            return send_simple_response(conn, msg, 400, NULL, NULL, 0u);
        }

        pthread_mutex_lock(&g_setup_lock);
        g_active_setup_owner = owner;
        g_active_setup_pair = pair;
        int hrc = g_del.handle ? g_del.handle(conn, msg) : WCP_kUnsupportedErr;
        g_active_setup_owner = NULL;
        g_active_setup_pair = NULL;
        pthread_mutex_unlock(&g_setup_lock);
        return hrc;
    }

    if (span_eq(mptr, mlen, "POST") && url_matches_path(uptr, ulen, "/command") && bp && blen > 0u) {
        int saw_modes = 0;
        int iap_handled = handle_inbound_iap_command_ex(bp, blen, enc && is_wcp_wireless_dio(), &saw_modes);
        if (slot && saw_modes)
            slot->seen_modes_changed = 1;
        if (iap_handled) {
            if (slot)
                pthread_mutex_unlock(&slot->io_lock);
            return send_command_ok_response(conn, msg);
        }
    } else if (span_eq(mptr, mlen, "POST") && url_matches_path(uptr, ulen, "/feedback") && bp && blen > 0u) {
        log_feedback_probe(bp, blen);
    }

    if (is_wcp_wireless_dio() && span_eq(mptr, mlen, "FLUSH"))
        wcp_audio_relay_flush(WCP_AUDIO_SLOT_MAIN);

    if (slot)
        pthread_mutex_unlock(&slot->io_lock);
    return g_del.handle ? g_del.handle(conn, msg) : WCP_kUnsupportedErr;
}

/* ---------------- Exported Stock 210.81 Interposers ---------------- */

WCP_EXPORT int RTPJitterBufferInit(void *jb, uint32_t sample_rate, uint32_t bytes_per_frame, uint32_t buf_ms)
{
    ensure_syms();
    if (!g_syms.rtp_jb_init) {
        void *p = dlsym(QNX_RTLD_NEXT, "RTPJitterBufferInit");
        memcpy(&g_syms.rtp_jb_init, &p, sizeof(p));
    }
    if (!g_syms.rtp_jb_init)
        return WCP_kUnsupportedErr;
    uint32_t cap_ms = (sample_rate == 48000u) ? 80u : 60u;
    if (is_wcp_wireless_dio() && buf_ms > cap_ms) {
        uint32_t orig_ms = buf_ms;
        buf_ms = cap_ms;
        wcp_log("WCP_JB_CLAMP rate=%u bpf=%u orig_ms=%u use_ms=%u",
                (unsigned)sample_rate, (unsigned)bytes_per_frame,
                (unsigned)orig_ms, (unsigned)buf_ms);
    }
    return g_syms.rtp_jb_init(jb, sample_rate, bytes_per_frame, buf_ms);
}

WCP_EXPORT int HTTPServerCreate(void **out, const void *del)
{
    ensure_syms();
    ensure_pair_store();
    if (!g_syms.http_server_create)
        return WCP_kUnsupportedErr;
    if (!g_syms.fp_verified) {
        wcp_log("WCP_ABORT fp_mismatch");
        return WCP_kUnsupportedErr;
    }
    if (!del)
        return g_syms.http_server_create(out, del);

    const uintptr_t *orig = (const uintptr_t *)del;
    if (orig[9] != g_syms.libairplay_base + P0916_DELEGATE_HANDLE_RVA ||
        orig[7] != g_syms.libairplay_base + P0916_DELEGATE_FIN_RVA ||
        orig[6] != g_syms.libairplay_base + P0916_DELEGATE_OPEN_RVA) {
        return g_syms.http_server_create(out, del);
    }

    uintptr_t copy[CP210_DELEGATE_WORDS];
    memcpy(copy, orig, sizeof(copy));
    memcpy(&g_del.open, &orig[6], sizeof(g_del.open));
    memcpy(&g_del.finalize, &orig[7], sizeof(g_del.finalize));
    memcpy(&g_del.handle, &orig[9], sizeof(g_del.handle));
    copy[6] = (uintptr_t)(const void *)hooked_delegate_open;
    copy[7] = (uintptr_t)(const void *)hooked_delegate_finalize;
    copy[9] = (uintptr_t)(const void *)hooked_delegate_handle;

    int rc = g_syms.http_server_create(out, copy);
    wcp_log("WCP_SERVER_READY rc=%d", rc);
    return rc;
}

WCP_EXPORT void HTTPServerSetDispatchQueue(void *server, void *queue)
{
    ensure_syms();
    if (queue && g_syms.disp_retain) {
        if (g_del.server_queue && g_del.server_queue != queue && g_syms.disp_release)
            g_syms.disp_release(g_del.server_queue);
        if (g_del.server_queue != queue) {
            g_syms.disp_retain(queue);
            g_del.server_queue = queue;
        }
    }
    if (g_syms.http_server_set_queue)
        g_syms.http_server_set_queue(server, queue);
}

static uint64_t adjust_features(uint64_t raw)
{
    uint64_t f = raw & ~((1ULL << 20) | (1ULL << 22));
    if (is_wcp_wireless_dio())
        f |= (1ULL << 20);
    if (g_pairing_id_len == 36u && g_syms.fp_verified)
        f |= (1ULL << 37) | (1ULL << 38);
    return f;
}

WCP_EXPORT uint64_t AirPlayGetFeatures(void)
{
    ensure_syms();
    ensure_pair_store();
    uint64_t f = g_syms.airplay_features ? g_syms.airplay_features() : 0ULL;
    return adjust_features(f);
}

WCP_EXPORT int TXTRecordSetValue(void *txtRecord, const char *key, uint8_t valueSize, const void *value)
{
    ensure_syms();
    ensure_pair_store();
    if (!g_syms.txt_set_value)
        return WCP_kUnsupportedErr;
    int rc = g_syms.txt_set_value(txtRecord, key, valueSize, value);
    if (rc == 0 && g_syms.libairplay_base &&
        __builtin_return_address(0) == (void *)(g_syms.libairplay_base + P0916_TXT_SET_RETURN_RVA) &&
        g_pairing_id_len == 36u) {
        int prc = g_syms.txt_set_value(txtRecord, "pi", 36u, g_pairing_id);
        wcp_log("TXT_PI_INJECTED rc=%d", prc);
    }
    return rc;
}

static void inject_wcp_audio_info(void *dict)
{
    static const struct {
        int64_t type;
        const char *audio_type;
        uint64_t in_fmts;
        uint64_t out_fmts;
    } k_fmts[] = {
        { 100, "compatibility",     WCP_AFMT_PCM_16K_MONO,
                                    WCP_AFMT_PCM_48K_STEREO | WCP_AFMT_PCM_16K_MONO },
        { 101, "compatibility",     0ULL,
                                    WCP_AFMT_PCM_16K_MONO },
        { 100, "default",           WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO,
                                    WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_48K_STEREO | WCP_AFMT_PCM_16K_MONO },
        { 100, "alert",             0ULL,
                                    WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_48K_STEREO | WCP_AFMT_PCM_16K_MONO },
        { 100, "telephony",         WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO,
                                    WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO },
        { 100, "speechRecognition", WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO,
                                    WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO },
        { 101, "default",           0ULL,
                                    WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_PCM_16K_MONO },
        { 102, "media",             0ULL,
                                    WCP_AFMT_AAC_LC_48K_ST },
    };
    static const struct {
        int64_t type;
        const char *audio_type;
        int has_in;
        int64_t out_override;
    } k_lats[] = {
        { 100, "compatibility", 1, 0 },
        { 100, "default",       1, 0 },
        { 100, "alert",         0, 0 },
        { 101, "compatibility", 0, 0 },
        { 101, "default",       0, 0 },
        { 102, "media",         0, 600000 },
    };

    if (!dict || !g_syms.cf_mut_ready)
        return;

    void *afmts = g_syms.cf_array_create_mut(NULL, 0, g_syms.kcf_arr_cb);
    if (afmts) {
        for (size_t i = 0u; i < sizeof(k_fmts) / sizeof(k_fmts[0]); ++i) {
            void *entry = g_syms.cf_dict_create_mut(NULL, 0, g_syms.kcf_dict_kcb, g_syms.kcf_dict_vcb);
            if (!entry)
                continue;
            (void)cf_dict_set_i64_str(entry, "type", k_fmts[i].type);
            (void)cf_dict_set_cstr_str(entry, "audioType", k_fmts[i].audio_type);
            if (k_fmts[i].in_fmts != 0ULL)
                (void)cf_dict_set_i64_str(entry, "audioInputFormats", (int64_t)k_fmts[i].in_fmts);
            if (k_fmts[i].out_fmts != 0ULL)
                (void)cf_dict_set_i64_str(entry, "audioOutputFormats", (int64_t)k_fmts[i].out_fmts);
            g_syms.cf_array_append(afmts, entry);
            g_syms.cf_rel(entry);
        }
        void *kaf = cf_key("audioFormats");
        if (kaf) {
            g_syms.cf_dict_set_val(dict, kaf, afmts);
            g_syms.cf_rel(kaf);
        }
        g_syms.cf_rel(afmts);
    }

    void *lats = g_syms.cf_array_create_mut(NULL, 0, g_syms.kcf_arr_cb);
    if (lats) {
        int64_t base_in = 95000;
        int64_t base_out = 80000;
        int found_base = 0;
        void *old_lats = cf_dict_get_str_key(dict, "audioLatencies");
        if (old_lats && g_syms.cf_type(old_lats) == g_syms.cf_array_type()) {
            long n = g_syms.cf_array_count(old_lats);
            for (long i = 0; i < n; ++i) {
                void *v = g_syms.cf_array_at(old_lats, i);
                if (!v)
                    continue;
                g_syms.cf_array_append(lats, v);
                if (!found_base && g_syms.cf_type(v) == g_syms.cf_dict_type()) {
                    int64_t tmp_t = 0;
                    if (cf_dict_get_i64_str(v, "type", &tmp_t) != 0 &&
                        cf_dict_get_str_key(v, "audioType") == NULL) {
                        int64_t v_in = 0, v_out = 0;
                        if (cf_dict_get_i64_str(v, "inputLatencyMicros", &v_in) == 0 && v_in >= 0)
                            base_in = v_in;
                        if (cf_dict_get_i64_str(v, "outputLatencyMicros", &v_out) == 0 && v_out >= 0)
                            base_out = v_out;
                        found_base = 1;
                    }
                }
            }
        }
        for (size_t i = 0u; i < sizeof(k_lats) / sizeof(k_lats[0]); ++i) {
            void *entry = g_syms.cf_dict_create_mut(NULL, 0, g_syms.kcf_dict_kcb, g_syms.kcf_dict_vcb);
            if (!entry)
                continue;
            (void)cf_dict_set_i64_str(entry, "type", k_lats[i].type);
            (void)cf_dict_set_cstr_str(entry, "audioType", k_lats[i].audio_type);
            if (k_lats[i].has_in)
                (void)cf_dict_set_i64_str(entry, "inputLatencyMicros", base_in);
            (void)cf_dict_set_i64_str(entry, "outputLatencyMicros",
                                      (k_lats[i].out_override > 0) ? k_lats[i].out_override : base_out);
            g_syms.cf_array_append(lats, entry);
            g_syms.cf_rel(entry);
        }
        void *kal = cf_key("audioLatencies");
        if (kal) {
            g_syms.cf_dict_set_val(dict, kal, lats);
            g_syms.cf_rel(kal);
        }
        g_syms.cf_rel(lats);
    }
}

static int read_wcp_bt_mac(char out[18])
{
    char buf[32];
    memset(buf, 0, sizeof(buf));
    const char *env_mac = getenv("P0916_WCP_BT_MAC");
    if (env_mac && env_mac[0] != '\0') {
        size_t n = strlen(env_mac);
        if (n >= sizeof(buf))
            n = sizeof(buf) - 1u;
        memcpy(buf, env_mac, n);
    } else {
        qnx_FILE *fp = fopen("/ramdisk/p0916-btstack-trial/wcp_bt_mac.txt", "rb");
        if (fp) {
            (void)fread(buf, 1u, sizeof(buf) - 1u, fp);
            (void)fclose(fp);
        }
    }
    size_t len = strlen(buf);
    while (len > 0u && (buf[len - 1u] == '\n' || buf[len - 1u] == '\r' ||
                        buf[len - 1u] == ' ' || buf[len - 1u] == '\t')) {
        buf[--len] = '\0';
    }
    int valid = (len == 17u);
    if (valid) {
        for (size_t i = 0u; i < 17u; ++i) {
            char c = buf[i];
            if ((i % 3u) == 2u) {
                if (c != ':') {
                    valid = 0;
                    break;
                }
                out[i] = ':';
            } else {
                if (c >= 'a' && c <= 'f')
                    c = (char)(c - ('a' - 'A'));
                if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F'))) {
                    valid = 0;
                    break;
                }
                out[i] = c;
            }
        }
    }
    if (valid)
        out[17] = '\0';
    else
        wcp_zero_mem(out, 18u);
    wcp_zero_mem(buf, sizeof(buf));
    return valid;
}

WCP_EXPORT void *AirPlayCopyServerInfo(uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3)
{
    ensure_syms();
    ensure_pair_store();
    if (!g_syms.airplay_copy_info)
        return NULL;
    void *dict = g_syms.airplay_copy_info(a0, a1, a2, a3);
    if (dict && g_syms.cf_ready && g_syms.cf_type(dict) == g_syms.cf_dict_type()) {
        if (g_pairing_id_len == 36u) {
            void *kpi = cf_key("pi");
            if (kpi) {
                (void)g_syms.cf_dict_set_cstr(dict, kpi, g_pairing_id, -1);
                g_syms.cf_rel(kpi);
            }
        }
        int pk_ok = 0;
        if (g_pairing_pk_valid && g_syms.cf_mut_ready && g_syms.cf_data_create) {
            void *pk_data = g_syms.cf_data_create(NULL, g_pairing_pk, (long)WCP_ED25519_PK_LEN);
            void *kpk = cf_key("pk");
            if (pk_data && kpk) {
                g_syms.cf_dict_set_val(dict, kpk, pk_data);
                pk_ok = 1;
            }
            if (kpk)
                g_syms.cf_rel(kpk);
            if (pk_data)
                g_syms.cf_rel(pk_data);
        }
        long orig_bt = -1;
        void *orig_bt_arr = cf_dict_get_str_key(dict, "bluetoothIDs");
        if (orig_bt_arr && g_syms.cf_type(orig_bt_arr) == g_syms.cf_array_type())
            orig_bt = g_syms.cf_array_count(orig_bt_arr);
        int64_t sf = -1;
        (void)cf_dict_get_i64_str(dict, "statusFlags", &sf);
        unsigned dev_len = 0u, mac_len = 0u;
        {
            char tmp[64];
            if (cf_dict_get_cstr_str(dict, "deviceID", tmp, sizeof(tmp)) == 0)
                dev_len = (unsigned)strlen(tmp);
            if (cf_dict_get_cstr_str(dict, "macAddress", tmp, sizeof(tmp)) == 0)
                mac_len = (unsigned)strlen(tmp);
            wcp_zero_mem(tmp, sizeof(tmp));
        }
        uint64_t feat_val = 0ULL;
        void *kfeat = cf_key("features");
        if (kfeat) {
            int kerr = 0;
            uint64_t cur = (uint64_t)g_syms.cf_dict_get_i64(dict, kfeat, &kerr);
            if (kerr != 0)
                cur = AirPlayGetFeatures();
            feat_val = adjust_features(cur);
            (void)g_syms.cf_dict_set_i64(dict, kfeat, (int64_t)feat_val);
            g_syms.cf_rel(kfeat);
        }
        int audio_ok = 0;
        int bt_ids_ok = 0;
        if (is_wcp_wireless_dio() && g_syms.cf_mut_ready) {
            inject_wcp_audio_info(dict);
            audio_ok = 1;
            char bt_mac[18];
            if (read_wcp_bt_mac(bt_mac)) {
                void *bt_arr = g_syms.cf_array_create_mut(NULL, 0, g_syms.kcf_arr_cb);
                void *bt_str = g_syms.cf_str(NULL, bt_mac, 0x08000100u);
                void *kbt = cf_key("bluetoothIDs");
                if (bt_arr && bt_str && kbt) {
                    g_syms.cf_array_append(bt_arr, bt_str);
                    g_syms.cf_dict_set_val(dict, kbt, bt_arr);
                    bt_ids_ok = 1;
                }
                if (kbt)
                    g_syms.cf_rel(kbt);
                if (bt_str)
                    g_syms.cf_rel(bt_str);
                if (bt_arr)
                    g_syms.cf_rel(bt_arr);
            }
            wcp_zero_mem(bt_mac, sizeof(bt_mac));
        }
        long disp_cnt = -1;
        void *disp_arr = cf_dict_get_str_key(dict, "displays");
        if (disp_arr && g_syms.cf_type(disp_arr) == g_syms.cf_array_type())
            disp_cnt = g_syms.cf_array_count(disp_arr);
        int nm_val = dio_read_night_mode();
        int has_nm = (cf_dict_get_str_key(dict, "nightMode") != NULL) ? 1 : 0;
        pthread_mutex_lock(&g_dio_lock);
        g_info_night_mode = nm_val;
        pthread_mutex_unlock(&g_dio_lock);
        wcp_log("INFO_SERVED pi_set=%u pk_set=%d wcp_audio=%d bt_ids=%d orig_bt=%ld displays=%ld sf=0x%llx dev_len=%u mac_len=%u nm=%d has_nm=%d feat=0x%llx",
                (unsigned)(g_pairing_id_len == 36u), pk_ok, audio_ok, bt_ids_ok,
                orig_bt, disp_cnt, (unsigned long long)sf, dev_len, mac_len, nm_val, has_nm,
                (unsigned long long)feat_val);
    }
    return dict;
}

WCP_EXPORT int HTTPMessageReadMessage(int fd, void *msg)
{
    ensure_syms();
    struct ctrl_slot *slot = acquire_ctrl_by_fd(fd);
    if (slot) {
        if (slot->pair && wcp_pair_is_encrypted(slot->pair)) {
            int rc = cp210_read_message(slot->pair, fd, msg);
            if (rc != 0 && rc != QNX_EWOULDBLOCK)
                wcp_log("WCP_CTRL_RX_ERR fd=%d rc=%d", fd, rc);
            pthread_mutex_unlock(&slot->io_lock);
            return rc;
        }
        pthread_mutex_unlock(&slot->io_lock);
    }
    struct event_slot *ev = acquire_event_by_fd(fd);
    if (ev) {
        int rc = ev->transport ? cp210_read_message(ev->transport, fd, msg) : WCP_kStateErr;
        if (rc == 0) {
            const char *mp = (const char *)read_ptr(msg, CP210_MSG_METHOD_PTR);
            uint32_t ml = read_u32(msg, CP210_MSG_METHOD_LEN);
            uint32_t bl = read_u32(msg, CP210_MSG_BODY_LEN);
            if (ml > 0u || bl > 0u) {
                uint32_t pcnt = __atomic_fetch_add(&g_ev_probe_count, 1u, __ATOMIC_RELAXED);
                if (pcnt < 30u) {
                    const char *up = (const char *)read_ptr(msg, CP210_MSG_URL_PTR);
                    uint32_t ul = read_u32(msg, CP210_MSG_URL_LEN);
                    const uint8_t *bp = (const uint8_t *)read_ptr(msg, CP210_MSG_BODY_PTR);
                    char mb[24], ub[64], tb[40], kb[192];
                    size_t mc = ml < sizeof(mb) - 1u ? ml : sizeof(mb) - 1u;
                    size_t uc = ul < sizeof(ub) - 1u ? ul : sizeof(ub) - 1u;
                    if (mp && mc) memcpy(mb, mp, mc);
                    mb[mc] = '\0';
                    if (up && uc) memcpy(ub, up, uc);
                    ub[uc] = '\0';
                    tb[0] = '-'; tb[1] = '\0';
                    kb[0] = '-'; kb[1] = '\0';
                    if (bp && bl > 0u && g_syms.cf_mut_ready) {
                        int perr = 0;
                        void *pdict = g_syms.cf_plist_parse(bp, bl, 0u, g_syms.cf_dict_type(), &perr);
                        if (pdict) {
                            if (cf_dict_get_cstr_str(pdict, "type", tb, sizeof(tb)) != 0) {
                                tb[0] = '-'; tb[1] = '\0';
                            }
                            format_dict_keys(pdict, kb, sizeof(kb));
                            g_syms.cf_rel(pdict);
                        }
                    }
                    wcp_log("WCP_EV_RX m=%s path=%s body=%u type=%s keys=%s",
                            mb[0] ? mb : "-", ub[0] ? ub : "-", (unsigned)bl, tb, kb);
                }
            }
        } else if (rc != QNX_EWOULDBLOCK) {
            wcp_log("WCP_EV_RX_ERR fd=%d rc=%d", fd, rc);
        }
        pthread_mutex_unlock(&ev->io_lock);
        return rc;
    }
    return g_syms.http_msg_read ? g_syms.http_msg_read(fd, msg) : WCP_kUnsupportedErr;
}

WCP_EXPORT int SocketWriteData(int fd, void **iov_p, int *count_p)
{
    ensure_syms();
    struct ctrl_slot *slot = acquire_ctrl_by_fd(fd);
    if (slot) {
        if (slot->pair && wcp_pair_is_encrypted(slot->pair)) {
            int rc = wcp_pair_writev(slot->pair, fd, iov_p, count_p);
            if (rc != 0 && rc != QNX_EWOULDBLOCK)
                wcp_log("WCP_CTRL_TX_ERR fd=%d rc=%d", fd, rc);
            pthread_mutex_unlock(&slot->io_lock);
            return rc;
        }
        if (slot->commit_pending) {
            int rc = g_syms.socket_write_data ? g_syms.socket_write_data(fd, iov_p, count_p)
                                              : WCP_kUnsupportedErr;
            /* P0916 UpdateIOVec returns 0 when all iovecs flush without zeroing *count_p,
             * and returns QNX_EWOULDBLOCK (11) when any bytes remain. */
            if (rc == 0 && slot->pair) {
                slot->commit_pending = 0;
                int crc = wcp_pair_commit(slot->pair, fd);
                wcp_log("CONTROL_ENCRYPTED fd=%d rc=%d", fd, crc);
            }
            pthread_mutex_unlock(&slot->io_lock);
            return rc;
        }
        pthread_mutex_unlock(&slot->io_lock);
    }
    struct event_slot *ev = acquire_event_by_fd(fd);
    if (ev) {
        int rc = ev->transport ? wcp_pair_writev(ev->transport, fd, iov_p, count_p) : WCP_kStateErr;
        if (rc != 0 && rc != QNX_EWOULDBLOCK)
            wcp_log("WCP_EV_TX_ERR fd=%d rc=%d", fd, rc);
        pthread_mutex_unlock(&ev->io_lock);
        return rc;
    }
    return g_syms.socket_write_data ? g_syms.socket_write_data(fd, iov_p, count_p)
                                    : WCP_kUnsupportedErr;
}

static void finalize_wcp_audio_setup(void *session, void **response, uint32_t added_mask)
{
    if (!is_wcp_wireless_dio())
        return;

    for (unsigned slot = 0u; slot < 2u; ++slot) {
        if ((added_mask & (1u << slot)) == 0u)
            continue;

        int wire_type = 0;
        uint64_t wire_fmt = 0ULL;
        uint8_t rkey[WCP_KEY_LEN], wkey[WCP_KEY_LEN];

        media_mutation_lock();
        struct media_session *m = find_session_locked(session);
        if (!m || !m->streams[slot].active) {
            media_mutation_unlock();
            continue;
        }
        wire_type = m->streams[slot].type;
        wire_fmt = m->streams[slot].wire_fmt;
        memcpy(rkey, m->streams[slot].read_key, WCP_KEY_LEN);
        memcpy(wkey, m->streams[slot].write_key, WCP_KEY_LEN);
        m->streams[slot].relay_owned = 1;
        media_mutation_unlock();

        uint16_t ext_port = (slot == WCP_AUDIO_SLOT_ALT)
                                ? WCP_AUDIO_EXT_PORT_ALT
                                : WCP_AUDIO_EXT_PORT_MAIN;
        uint16_t stock_port = (slot == WCP_AUDIO_SLOT_ALT)
                                  ? WCP_AUDIO_STOCK_PORT_ALT
                                  : WCP_AUDIO_STOCK_PORT_MAIN;
        uint16_t fam = __atomic_load_n(&g_stock_audio_family[slot], __ATOMIC_ACQUIRE);
        uint8_t *jb_ptr = (uint8_t *)session +
                          (slot == WCP_AUDIO_SLOT_ALT ? CP210_SESS_ALT_AUDIO : CP210_SESS_MAIN_AUDIO) +
                          0x20u;

        int rrc = wcp_audio_relay_start(slot, wire_type, wire_fmt, ext_port, stock_port,
                                        fam, jb_ptr, rkey, wkey);
        wcp_zero_mem(rkey, sizeof(rkey));
        wcp_zero_mem(wkey, sizeof(wkey));
        if (rrc != 0)
            wcp_log("AUDIO_RELAY_START_ERR slot=%u rc=%d", slot, rrc);
    }

    uint64_t sids[WCP_STREAMS] = {0};
    int wire_types[WCP_STREAMS] = {0};
    int active[WCP_STREAMS] = {0};
    uint8_t alt_rkey[WCP_KEY_LEN];
    int start_alt = 0;

    media_mutation_lock();
    {
        struct media_session *m = find_session_locked(session);
        if (m) {
            for (unsigned s = 0u; s < WCP_STREAMS; ++s) {
                if (m->streams[s].active) {
                    active[s] = 1;
                    sids[s] = m->streams[s].id;
                    wire_types[s] = m->streams[s].type;
                }
            }
            if ((added_mask & (1u << 3)) != 0u && m->streams[3].active) {
                memcpy(alt_rkey, m->streams[3].read_key, WCP_KEY_LEN);
                m->streams[3].relay_owned = 1;
                start_alt = 1;
            }
        }
    }
    media_mutation_unlock();

    uint16_t alt_ext_port = g_alt111_ext_port;
    uint16_t alt_int_port = g_alt111_internal_port;
    uint16_t alt_fam = g_alt111_family;
    if (start_alt) {
        if (alt_ext_port != 0u && alt_int_port != 0u && g_syms.derive_screen_aes) {
            uint8_t aes_key[16], aes_iv[16];
            g_syms.derive_screen_aes((const uint8_t *)session + 0x1c8u, 16u,
                                     sids[3], aes_key, aes_iv);
            int arc = wcp_altscreen_relay_start(alt_ext_port, alt_int_port, alt_fam,
                                                alt_rkey, aes_key, aes_iv);
            if (arc != 0)
                wcp_log("ALTSCREEN_RELAY_START_ERR rc=%d", arc);
            wcp_zero_mem(aes_key, sizeof(aes_key));
            wcp_zero_mem(aes_iv, sizeof(aes_iv));
        } else {
            wcp_log("ALTSCREEN_SETUP_NO_PORT ext=%u int=%u derive=%u",
                    (unsigned)alt_ext_port, (unsigned)alt_int_port,
                    g_syms.derive_screen_aes ? 1u : 0u);
        }
    }
    wcp_zero_mem(alt_rkey, sizeof(alt_rkey));

    if (response && *response && g_syms.cf_ready && g_syms.cf_type(*response) == g_syms.cf_dict_type()) {
        void *rstreams = cf_dict_get_str_key(*response, "streams");
        if (rstreams && g_syms.cf_type(rstreams) == g_syms.cf_array_type()) {
            long count = g_syms.cf_array_count(rstreams);
            for (long i = 0; i < count; ++i) {
                void *rdesc = g_syms.cf_array_at(rstreams, i);
                int64_t rtype = 0;
                if (!rdesc || g_syms.cf_type(rdesc) != g_syms.cf_dict_type() ||
                    cf_dict_get_i64_str(rdesc, "type", &rtype) != 0) {
                    continue;
                }
                int slot = -1;
                if (rtype == 100 && (added_mask & 1u) != 0u)
                    slot = 0;
                else if (rtype == 101 && (added_mask & 2u) != 0u)
                    slot = 1;
                else if (rtype == 110 && (added_mask & 4u) != 0u)
                    slot = 2;
                else if (rtype == 111 && (added_mask & 8u) != 0u)
                    slot = 3;
                if (slot < 0 || !active[slot])
                    continue;

                int sid_rc = (sids[slot] != 0u)
                                 ? cf_dict_set_i64_str(rdesc, "streamConnectionID", (int64_t)sids[slot])
                                 : -1;
                if (slot == 0) {
                    if (wire_types[0] == 102) {
                        (void)cf_dict_set_i64_str(rdesc, "type", 102);
                        (void)cf_dict_set_i64_str(rdesc, "controlPort", (int64_t)WCP_AUDIO_EXT_PORT_MAIN);
                    }
                    (void)cf_dict_set_i64_str(rdesc, "dataPort", (int64_t)WCP_AUDIO_EXT_PORT_MAIN);
                } else if (slot == 1) {
                    (void)cf_dict_set_i64_str(rdesc, "dataPort", (int64_t)WCP_AUDIO_EXT_PORT_ALT);
                } else if (slot == 3 && alt_ext_port != 0u) {
                    (void)cf_dict_set_i64_str(rdesc, "dataPort", (int64_t)alt_ext_port);
                }
                int64_t final_type = -1, final_port = -1, final_cport = -1;
                (void)cf_dict_get_i64_str(rdesc, "type", &final_type);
                (void)cf_dict_get_i64_str(rdesc, "dataPort", &final_port);
                (void)cf_dict_get_i64_str(rdesc, "controlPort", &final_cport);
                wcp_log("SETUP_STREAM_RSP slot=%d type=%lld port=%lld cport=%lld sid_set=%u",
                        slot, (long long)final_type, (long long)final_port, (long long)final_cport,
                        (unsigned)(sids[slot] != 0u && sid_rc == 0));
            }
        }
    }
}

static qnx_pthread_mutex_t g_iap130_setup_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static struct wcp_iap_key_pair g_iap130_tmp_cands[WCP_IAP_MAX_KEY_CANDS];

static int finalize_wcp_iap130_setup(void *session, void **response)
{
    if (!is_wcp_wireless_dio() || !response || !g_syms.cf_mut_ready)
        return WCP_kUnsupportedErr;

    pthread_mutex_lock(&g_iap130_setup_lock);
    uint64_t sid = 0u;
    int has_sid = 0;
    int has_stid = 0;
    int64_t stid = 1;
    int send_as_is = 1;
    unsigned num_cands = 0u;
    int active = 0;
    memset(g_iap130_tmp_cands, 0, sizeof(g_iap130_tmp_cands));

    media_mutation_lock();
    {
        struct media_session *m = find_session_locked(session);
        if (m && m->streams[4].active && m->iap_num_cands > 0u) {
            has_sid = m->streams[4].has_stream_conn_id;
            sid = m->streams[4].id;
            has_stid = m->streams[4].has_stream_id;
            stid = m->streams[4].stream_id;
            send_as_is = m->iap_send_as_is;
            num_cands = m->iap_num_cands;
            if (num_cands > WCP_IAP_MAX_KEY_CANDS)
                num_cands = WCP_IAP_MAX_KEY_CANDS;
            memcpy(g_iap130_tmp_cands, m->iap_cands, num_cands * sizeof(g_iap130_tmp_cands[0]));
            m->streams[4].relay_owned = 1;
            active = 1;
        }
    }
    media_mutation_unlock();

    if (!active) {
        wcp_zero_mem(g_iap130_tmp_cands, sizeof(g_iap130_tmp_cands));
        pthread_mutex_unlock(&g_iap130_setup_lock);
        return WCP_kStateErr;
    }

    uint16_t bound_port = 0u;
    int irc = wcp_iap_channel_start(QNX_AF_INET, g_iap130_tmp_cands, num_cands, send_as_is, &bound_port);
    wcp_zero_mem(g_iap130_tmp_cands, sizeof(g_iap130_tmp_cands));
    pthread_mutex_unlock(&g_iap130_setup_lock);
    if (irc != 0) {
        wcp_log("IAP130_START_ERR rc=%d", irc);
        return irc;
    }

    if (!*response) {
        *response = g_syms.cf_dict_create_mut(NULL, 0, g_syms.kcf_dict_kcb, g_syms.kcf_dict_vcb);
        if (!*response) {
            wcp_iap_channel_stop();
            return WCP_kNoMemoryErr;
        }
    }
    if (g_syms.cf_type(*response) != g_syms.cf_dict_type()) {
        wcp_iap_channel_stop();
        return WCP_kStateErr;
    }

    void *rdesc = g_syms.cf_dict_create_mut(NULL, 0, g_syms.kcf_dict_kcb, g_syms.kcf_dict_vcb);
    void *new_streams = g_syms.cf_array_create_mut(NULL, 0, g_syms.kcf_arr_cb);
    if (!rdesc || !new_streams) {
        if (rdesc) g_syms.cf_rel(rdesc);
        if (new_streams) g_syms.cf_rel(new_streams);
        wcp_iap_channel_stop();
        return WCP_kNoMemoryErr;
    }

    void *old_streams = cf_dict_get_str_key(*response, "streams");
    if (old_streams && g_syms.cf_type(old_streams) == g_syms.cf_array_type()) {
        long n = g_syms.cf_array_count(old_streams);
        for (long i = 0; i < n; ++i) {
            void *v = g_syms.cf_array_at(old_streams, i);
            if (v)
                g_syms.cf_array_append(new_streams, v);
        }
    }

    (void)cf_dict_set_i64_str(rdesc, "type", 130);
    (void)cf_dict_set_i64_str(rdesc, "dataPort", (int64_t)bound_port);
    int sid_rc = (has_sid && sid != 0u) ? cf_dict_set_i64_str(rdesc, "streamConnectionID", (int64_t)sid) : -1;
    int stid_rc = has_stid ? cf_dict_set_i64_str(rdesc, "streamID", stid) : -1;
    g_syms.cf_array_append(new_streams, rdesc);
    g_syms.cf_rel(rdesc);

    void *ks = cf_key("streams");
    if (ks) {
        g_syms.cf_dict_set_val(*response, ks, new_streams);
        g_syms.cf_rel(ks);
    }
    g_syms.cf_rel(new_streams);

    wcp_log("SETUP_STREAM_RSP slot=4 type=130 port=%u cport=-1 sid_set=%u stid_set=%u stid=%lld cands=%u",
            (unsigned)bound_port, (unsigned)(has_sid && sid != 0u && sid_rc == 0),
            (unsigned)(has_stid && stid_rc == 0), (long long)(has_stid ? stid : -1),
            num_cands);
    return 0;
}

static void filter_non130_streams(void *dict)
{
    if (!dict || !g_syms.cf_mut_ready)
        return;
    void *streams = cf_dict_get_str_key(dict, "streams");
    if (!streams || g_syms.cf_type(streams) != g_syms.cf_array_type())
        return;
    void *filtered = g_syms.cf_array_create_mut(NULL, 0, g_syms.kcf_arr_cb);
    if (!filtered)
        return;
    long n = g_syms.cf_array_count(streams);
    for (long i = 0; i < n; ++i) {
        void *desc = g_syms.cf_array_at(streams, i);
        int64_t t = 0;
        if (desc && g_syms.cf_type(desc) == g_syms.cf_dict_type() &&
            cf_dict_get_i64_str(desc, "type", &t) == 0 && t == 130) {
            continue;
        }
        if (desc)
            g_syms.cf_array_append(filtered, desc);
    }
    void *ks = cf_key("streams");
    if (ks) {
        g_syms.cf_dict_set_val(dict, ks, filtered);
        g_syms.cf_rel(ks);
    }
    g_syms.cf_rel(filtered);
}

WCP_EXPORT int AirPlayReceiverSessionSetup(void *session, void *request, void **response)
{
    ensure_syms();
    if (!g_syms.session_setup)
        return WCP_kUnsupportedErr;
    void *caller = __builtin_return_address(0);
    int from_req = g_syms.libairplay_base &&
                   caller == (void *)(g_syms.libairplay_base + P0916_SESSION_SETUP_RET_RVA);
    void *owner = NULL;
    wcp_pair_conn *pair = NULL;
    uint32_t added_mask = 0u;
    int fresh = 0;
    int armed_alt_redir = 0;
    int iap_only = 0;
    if (from_req) {
        owner = g_active_setup_owner;
        pair = g_active_setup_pair;
        if (owner && pair) {
            media_mutation_lock();
            int perr = media_prepare_locked(owner, session, request, pair, &added_mask, &fresh);
            media_mutation_unlock();
            if (perr != 0) {
                wcp_log("SETUP_PREPARE_ERR rc=%d", perr);
                return perr;
            }
            if (is_wcp_wireless_dio() && (added_mask & (1u << 3)) != 0u) {
                g_alt111_ext_port = 0u;
                g_alt111_internal_port = 0u;
                g_alt111_family = QNX_AF_INET;
                __atomic_store_n(&g_alt111_bind_redirect, 1, __ATOMIC_RELEASE);
                armed_alt_redir = 1;
            }
            if (is_wcp_wireless_dio() && (added_mask & (1u << 4)) != 0u) {
                if ((added_mask & ~(1u << 4)) == 0u)
                    iap_only = 1;
                else
                    filter_non130_streams(request);
            }
        }
    }
    int rc = iap_only ? 0 : g_syms.session_setup(session, request, response);
    if (armed_alt_redir)
        __atomic_store_n(&g_alt111_bind_redirect, 0, __ATOMIC_RELEASE);
    if (from_req && owner && pair) {
        if (rc == 0 && !iap_only)
            finalize_wcp_audio_setup(session, response, added_mask & ~(1u << 4));
        if (rc == 0 && is_wcp_wireless_dio() && (added_mask & (1u << 4)) != 0u)
            rc = finalize_wcp_iap130_setup(session, response);

        if (rc != 0) {
            media_mutation_lock();
            struct media_session *m = find_session_locked(session);
            if (m) {
                if (fresh) {
                    wcp_zero_mem(m, sizeof(*m));
                } else {
                    for (unsigned s = 0u; s < WCP_STREAMS; ++s) {
                        if ((added_mask & (1u << s)) != 0u) {
                            wcp_zero_mem(&m->streams[s], sizeof(m->streams[s]));
                            if (s == 4u) {
                                wcp_zero_mem(m->iap_cands, sizeof(m->iap_cands));
                                m->iap_num_cands = 0u;
                            }
                        }
                    }
                }
            }
            media_mutation_unlock();
            wcp_log("SETUP_STOCK_ERR rc=%d mask=0x%x", rc, (unsigned)added_mask);
        } else {
            media_mutation_lock();
            struct media_session *m = find_session_locked(session);
            if (m)
                m->timing_fd = (int)read_u32(session, CP210_SESS_TIMING_FD);
            media_mutation_unlock();
            if (request) {
                void *req_feat = cf_dict_get_str_key(request, "features");
                void *rsp_feat = (response && *response) ? cf_dict_get_str_key(*response, "enabledFeatures") : NULL;
                if (req_feat || rsp_feat) {
                    char rqb[192], rsb[192];
                    format_str_array(req_feat, rqb, sizeof(rqb));
                    format_str_array(rsp_feat, rsb, sizeof(rsb));
                    wcp_log("SETUP_FEATURES req=%s rsp=%s", rqb, rsb);
                }
            }
            wcp_log("SETUP_OK timing_fd=%d mask=0x%x",
                    (int)read_u32(session, CP210_SESS_TIMING_FD), (unsigned)added_mask);
        }
    }
    return rc;
}

WCP_EXPORT int AirPlayReceiverSessionTearDown(void *session, void *request, uintptr_t reason, void *done_out)
{
    ensure_syms();

    int partial = 0;
    int has_stock_stream = 0;
    uint32_t tear_mask = 0u;
    void *streams_val = cf_dict_get_str_key(request, "streams");
    if (streams_val && g_syms.cf_type(streams_val) == g_syms.cf_array_type()) {
        long count = g_syms.cf_array_count(streams_val);
        if (count > 0) {
            partial = 1;
            for (long i = 0; i < count; ++i) {
                void *desc = g_syms.cf_array_at(streams_val, i);
                int64_t type_val = 0;
                if (desc && g_syms.cf_type(desc) == g_syms.cf_dict_type() &&
                    cf_dict_get_i64_str(desc, "type", &type_val) == 0) {
                    int s = slot_for_stream_type((int)type_val);
                    if (s >= 0 && (unsigned)s < WCP_STREAMS)
                        tear_mask |= (1u << (unsigned)s);
                    if (type_val != 111 && type_val != 130)
                        has_stock_stream = 1;
                    if (is_wcp_wireless_dio() && type_val == 102)
                        (void)cf_dict_set_i64_str(desc, "type", 100);
                } else {
                    has_stock_stream = 1;
                }
            }
        }
    }

    unsigned td_slot_idx = WCP_MAX_TD_SLOTS;
    if (is_wcp_wireless_dio() && !partial && session != NULL) {
        void *self = (void *)__get_errno_ptr();
        unsigned found_idx = WCP_MAX_TD_SLOTS;
        int is_same_thread = 0;
        uint32_t same_cnt = 0u;
        uint32_t found_gen = 0u;

        pthread_mutex_lock(&g_teardown_lock);
        for (unsigned i = 0u; i < WCP_MAX_TD_SLOTS; ++i) {
            if (g_teardown_slots[i].in_progress && g_teardown_slots[i].session == session) {
                found_idx = i;
                if (g_teardown_slots[i].owner == self) {
                    is_same_thread = 1;
                    same_cnt = ++g_teardown_slots[i].same_reentries;
                    (void)__atomic_add_fetch(&g_td_same_total, 1u, __ATOMIC_RELEASE);
                } else {
                    ++g_teardown_slots[i].cross_reentries;
                    found_gen = g_teardown_slots[i].gen;
                    (void)__atomic_add_fetch(&g_td_cross_total, 1u, __ATOMIC_RELEASE);
                }
                break;
            }
        }
        if (found_idx == WCP_MAX_TD_SLOTS) {
            for (unsigned i = 0u; i < WCP_MAX_TD_SLOTS; ++i) {
                if (!g_teardown_slots[i].in_progress) {
                    td_slot_idx = i;
                    g_teardown_slots[i].session = session;
                    g_teardown_slots[i].owner = self;
                    g_teardown_slots[i].in_progress = 1;
                    g_teardown_slots[i].gen = ++g_teardown_gen;
                    g_teardown_slots[i].cross_reentries = 0u;
                    g_teardown_slots[i].same_reentries = 0u;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&g_teardown_lock);

        if (found_idx < WCP_MAX_TD_SLOTS) {
            if (is_same_thread) {
                wcp_log("TEARDOWN_DEDUP kind=same count=%u reason=%ld",
                        (unsigned)same_cnt, (long)(intptr_t)reason);
                return 0;
            }
            uint64_t wait_start_ms = wcp_monotonic_ms();
            uint32_t waited_ms = 0u;
            int timed_out = 0;
            for (unsigned iter = 0u; iter < 1000u; ++iter) {
                (void)usleep(2000u);
                pthread_mutex_lock(&g_teardown_lock);
                int still_busy = (g_teardown_slots[found_idx].in_progress &&
                                  g_teardown_slots[found_idx].session == session &&
                                  g_teardown_slots[found_idx].gen == found_gen);
                pthread_mutex_unlock(&g_teardown_lock);
                uint64_t now_ms = wcp_monotonic_ms();
                waited_ms = (now_ms >= wait_start_ms) ? (uint32_t)(now_ms - wait_start_ms) : (iter + 1u) * 2u;
                if (!still_busy)
                    break;
                if (waited_ms >= 2000u || iter + 1u >= 1000u) {
                    timed_out = 1;
                    break;
                }
            }
            wcp_log("TEARDOWN_DEDUP kind=cross waited_ms=%u timeout=%d reason=%ld",
                    (unsigned)waited_ms, timed_out, (long)(intptr_t)reason);
            return 0;
        }
    }

    if (is_wcp_wireless_dio()) {
        if (!partial) {
            wcp_nightmode_watch_stop(session);
            wcp_audio_relay_stop_all();
            wcp_altscreen_relay_stop();
            wcp_iap_channel_stop();
            wcp_iap_cmd_stop();
        } else {
            if ((tear_mask & 1u) != 0u)
                wcp_audio_relay_stop(WCP_AUDIO_SLOT_MAIN);
            if ((tear_mask & 2u) != 0u)
                wcp_audio_relay_stop(WCP_AUDIO_SLOT_ALT);
            if ((tear_mask & 8u) != 0u)
                wcp_altscreen_relay_stop();
            if ((tear_mask & 16u) != 0u)
                wcp_iap_channel_stop();
        }
    }

    if (partial && is_wcp_wireless_dio() && !has_stock_stream &&
        (tear_mask & ((1u << 3) | (1u << 4))) != 0u) {
        media_mutation_lock();
        struct media_session *m = find_session_locked(session);
        if (m) {
            if ((tear_mask & (1u << 3)) != 0u)
                wcp_zero_mem(&m->streams[3], sizeof(m->streams[3]));
            if ((tear_mask & (1u << 4)) != 0u) {
                wcp_zero_mem(&m->streams[4], sizeof(m->streams[4]));
                wcp_zero_mem(m->iap_cands, sizeof(m->iap_cands));
                m->iap_num_cands = 0u;
            }
        }
        media_mutation_unlock();
        if (done_out != NULL)
            *(uint8_t *)done_out = 0u;
        wcp_log("TEARDOWN partial=1 mask=0x%x done=0 rc=0 hook_only=1 req=%d reason=%ld",
                (unsigned)tear_mask, request != NULL ? 1 : 0, (long)(intptr_t)reason);
        return 0;
    }

    if (partial && is_wcp_wireless_dio() && (tear_mask & (1u << 4)) != 0u)
        filter_non130_streams(request);

    media_mutation_lock();
    struct media_session *m = find_session_locked(session);
    if (m) {
        if (!partial) {
            m->retired = 1;
        } else {
            for (unsigned s = 0u; s < WCP_STREAMS; ++s) {
                if ((tear_mask & (1u << s)) != 0u)
                    m->streams[s].failed = 1;
            }
        }
    }
    media_mutation_unlock();

    int rc = g_syms.session_teardown
                 ? g_syms.session_teardown(session, request, reason, done_out)
                 : WCP_kUnsupportedErr;

    /* Only partial teardown inspects done_out; full teardown may pass NULL or opaque pointers. */
    int is_done = (!partial) || (done_out != NULL && *(const uint8_t *)done_out != 0u);

    media_mutation_lock();
    m = find_session_locked(session);
    if (m) {
        if (is_done) {
            wcp_nightmode_watch_stop(session);
            wcp_zero_mem(m, sizeof(*m));
            __atomic_store_n(&g_bt_release_touched, 0, __ATOMIC_RELEASE);
            wcp_set_airplay_active(0);
        } else {
            for (unsigned s = 0u; s < WCP_STREAMS; ++s) {
                if ((tear_mask & (1u << s)) != 0u) {
                    wcp_zero_mem(&m->streams[s], sizeof(m->streams[s]));
                    if (s == 4u) {
                        wcp_zero_mem(m->iap_cands, sizeof(m->iap_cands));
                        m->iap_num_cands = 0u;
                    }
                }
            }
        }
    }
    media_mutation_unlock();
    if (is_done && is_wcp_wireless_dio()) {
        wcp_clear_server_ready();
        __atomic_store_n(&g_mdns_registered, 0, __ATOMIC_RELEASE);
    }
    if (td_slot_idx < WCP_MAX_TD_SLOTS) {
        pthread_mutex_lock(&g_teardown_lock);
        g_teardown_slots[td_slot_idx].in_progress = 0;
        g_teardown_slots[td_slot_idx].session = NULL;
        g_teardown_slots[td_slot_idx].owner = NULL;
        pthread_mutex_unlock(&g_teardown_lock);
    }
    wcp_log("TEARDOWN partial=%d mask=0x%x done=%d rc=%d req=%d reason=%ld",
            partial, (unsigned)tear_mask, is_done, rc,
            request != NULL ? 1 : 0, (long)(intptr_t)reason);
    return rc;
}

WCP_EXPORT int HTTPClientCreateWithSocket(void **out, int fd)
{
    ensure_syms();
    if (!g_syms.http_client_create)
        return WCP_kUnsupportedErr;

    uint8_t rkey[32], wkey[32];
    int matched = 0;
    void *matched_sess = NULL;
    void *matched_owner = NULL;
    pthread_mutex_lock(&g_media_lock);
    for (unsigned i = 0u; i < WCP_MAX_SESS; ++i) {
        if (g_sessions[i].owner && !g_sessions[i].retired &&
            (uint8_t *)out == (uint8_t *)g_sessions[i].session + CP210_SESS_EVENT_CLIENT) {
            memcpy(rkey, g_sessions[i].event_read, 32u);
            memcpy(wkey, g_sessions[i].event_write, 32u);
            matched_sess = g_sessions[i].session;
            matched_owner = g_sessions[i].owner;
            matched = 1;
            break;
        }
    }
    pthread_mutex_unlock(&g_media_lock);
    if (!matched)
        return g_syms.http_client_create(out, fd);

    struct wcp_pair_env env;
    memset(&env, 0, sizeof(env));
    wcp_pair_conn *ev_conn = NULL;
    int err = wcp_pair_transport_create(fd, &env, rkey, wkey, &ev_conn);
    wcp_zero_mem(rkey, sizeof(rkey));
    wcp_zero_mem(wkey, sizeof(wkey));
    if (err != 0)
        return err;

    unsigned slot_idx = WCP_MAX_SESS;
    pthread_mutex_lock(&g_event_lock);
    for (unsigned i = 0u; i < WCP_MAX_SESS; ++i) {
        if (!g_events[i].used) {
            slot_idx = i;
            pthread_mutex_lock(&g_events[i].io_lock);
            g_events[i].used = 1;
            g_events[i].fd = fd;
            g_events[i].transport = ev_conn;
            pthread_mutex_unlock(&g_events[i].io_lock);
            break;
        }
    }
    pthread_mutex_unlock(&g_event_lock);
    if (slot_idx == WCP_MAX_SESS) {
        wcp_pair_conn_free(ev_conn);
        return WCP_kNoMemoryErr;
    }

    err = g_syms.http_client_create(out, fd);
    if (err != 0) {
        pthread_mutex_lock(&g_event_lock);
        if (g_events[slot_idx].used && g_events[slot_idx].fd == fd) {
            pthread_mutex_lock(&g_events[slot_idx].io_lock);
            wcp_pair_conn_free(g_events[slot_idx].transport);
            g_events[slot_idx].used = 0;
            g_events[slot_idx].fd = -1;
            g_events[slot_idx].transport = NULL;
            pthread_mutex_unlock(&g_events[slot_idx].io_lock);
        }
        pthread_mutex_unlock(&g_event_lock);
        return err;
    }
    wcp_log("EVENTS_REGISTERED fd=%d", fd);
    if (is_wcp_wireless_dio() && matched_sess) {
        (void)wcp_iap_cmd_start(matched_sess, matched_owner);
        wcp_nightmode_watch_start(matched_sess);
    }
    return 0;
}

WCP_EXPORT int AirPlayReceiverSessionScreen_SetSecurityInfo(void *screen, const void *key, const void *iv)
{
    ensure_syms();
    pthread_mutex_lock(&g_media_lock);
    int matched = (screen_stream_locked(screen) != NULL);
    pthread_mutex_unlock(&g_media_lock);
    if (!matched) {
        return g_syms.screen_set_sec ? g_syms.screen_set_sec(screen, key, iv)
                                    : WCP_kUnsupportedErr;
    }
    return ((const uint8_t *)screen)[CP210_SCREEN_AES_VALID] ? WCP_kStateErr : 0;
}

static int screen_read_hook(void *net, size_t min_len, size_t max_len,
                            void *buf, size_t *out_len, int flags, int timeout)
{
    struct screen_reader *r = NULL;
    pthread_mutex_lock(&g_screen_lock);
    for (unsigned i = 0u; i < WCP_MAX_SESS; ++i) {
        if (g_readers[i] && g_readers[i]->net == net) {
            r = g_readers[i];
            break;
        }
    }
    pthread_mutex_unlock(&g_screen_lock);
    if (out_len)
        *out_len = 0u;
    if (!r || min_len != max_len)
        return WCP_kStateErr;

    size_t got = 0u;
    if (r->body == 0u) {
        if (max_len != sizeof(r->aad))
            return WCP_kStateErr;
        int err = r->real(net, min_len, max_len, buf, &got, flags, timeout);
        if (err != 0)
            return err;
        if (got != max_len)
            return WCP_kStateErr;
        memcpy(r->aad, buf, sizeof(r->aad));
        r->body = read_le32_bytes((const uint8_t *)buf);
        r->encrypted = (r->aad[4] == 0u);
        if (r->body > WCP_FRAME_LIMIT || (r->encrypted && r->body <= WCP_TAG_LEN))
            return WCP_kParamErr;
        if (r->encrypted) {
            r->body -= WCP_TAG_LEN;
            write_le32_bytes((uint8_t *)buf, (uint32_t)r->body);
        }
        if (out_len)
            *out_len = max_len;
        return 0;
    }

    if (max_len != r->body)
        return WCP_kStateErr;
    int err = r->real(net, min_len, max_len, buf, &got, flags, timeout);
    if (err != 0)
        return err;
    if (got != max_len)
        return WCP_kStateErr;
    if (r->encrypted) {
        uint8_t tag[WCP_TAG_LEN], nonce[8];
        if (r->nonce == UINT64_MAX)
            return WCP_kStateErr;
        err = r->real(net, WCP_TAG_LEN, WCP_TAG_LEN, tag, &got, flags, timeout);
        if (err != 0)
            return err;
        if (got != WCP_TAG_LEN)
            return WCP_kStateErr;
        le64_bytes(r->nonce, nonce);
        if (wcp_chacha20_poly1305_decrypt_nonce8(r->key, nonce, r->aad, sizeof(r->aad),
                                                 (const uint8_t *)buf, max_len,
                                                 tag, (uint8_t *)buf) != 0) {
            wcp_log("SCREEN_AUTH_FAIL");
            return WCP_kAuthenticationErr;
        }
        ++r->nonce;
        if (!r->logged_frame) {
            r->logged_frame = 1;
            wcp_log("SCREEN_FRAME_FIRST bytes=%u", (unsigned)max_len);
            wcp_touch_bt_release("screen_first");
        }
    }
    r->body = 0u;
    if (out_len)
        *out_len = max_len;
    return 0;
}

WCP_EXPORT int AirPlayReceiverSessionScreen_ProcessFrames(void *screen, void *net, int timeout)
{
    ensure_syms();
    if (!g_syms.screen_proc_frames)
        return WCP_kUnsupportedErr;

    struct screen_reader r;
    memset(&r, 0, sizeof(r));

    pthread_mutex_lock(&g_media_lock);
    struct media_stream *s = screen_stream_locked(screen);
    if (!s) {
        pthread_mutex_unlock(&g_media_lock);
        return g_syms.screen_proc_frames(screen, net, timeout);
    }
    if (s->failed) {
        pthread_mutex_unlock(&g_media_lock);
        return WCP_kAuthenticationErr;
    }
    pthread_mutex_lock(&g_screen_lock);
    unsigned idx = 0u;
    while (idx < WCP_MAX_SESS && g_readers[idx])
        ++idx;
    if (idx == WCP_MAX_SESS) {
        pthread_mutex_unlock(&g_screen_lock);
        pthread_mutex_unlock(&g_media_lock);
        return WCP_kStateErr;
    }
    r.net = net;
    void *orig_read = read_ptr(net, CP210_NET_READ);
    memcpy(&r.real, &orig_read, sizeof(orig_read));
    memcpy(r.key, s->read_key, 32u);
    r.nonce = s->receive_nonce;
    g_readers[idx] = &r;
    write_ptr(net, CP210_NET_READ, (const void *)screen_read_hook);
    pthread_mutex_unlock(&g_screen_lock);
    pthread_mutex_unlock(&g_media_lock);

    wcp_log("SCREEN_OPEN");
    int res = g_syms.screen_proc_frames(screen, net, timeout);

    pthread_mutex_lock(&g_media_lock);
    pthread_mutex_lock(&g_screen_lock);
    write_ptr(net, CP210_NET_READ, orig_read);
    g_readers[idx] = NULL;
    pthread_mutex_unlock(&g_screen_lock);
    s->receive_nonce = r.nonce;
    s->failed = 1;
    pthread_mutex_unlock(&g_media_lock);
    wcp_zero_mem(&r, sizeof(r));
    return res;
}

WCP_EXPORT int SocketRecvFrom(int fd, void *buf, size_t cap, size_t *len,
                              void *from, qnx_socklen_t from_len,
                              void *to, qnx_socklen_t to_len, int64_t *ts, uint32_t *flags)
{
    ensure_syms();
    if (!g_syms.socket_recvfrom)
        return WCP_kUnsupportedErr;

    struct audio_ticket ticket = audio_capture_fd(fd);
    int err = g_syms.socket_recvfrom(fd, buf, cap, len, from, from_len, to, to_len, ts, flags);
    if (err != 0) {
        int timing_owned = 0;
        pthread_mutex_lock(&g_media_lock);
        for (unsigned i = 0u; i < WCP_MAX_SESS; ++i) {
            if (g_sessions[i].owner && !g_sessions[i].retired && g_sessions[i].timing_fd == fd) {
                timing_owned = 1;
                break;
            }
        }
        pthread_mutex_unlock(&g_media_lock);
        if (timing_owned) {
            int saved = qnx_errno;
            (void)usleep(100000u);
            qnx_errno = saved;
        }
        return err;
    }

    if (!ticket.stream)
        return 0;

    if (!audio_begin(&ticket, &g_media_rx_lock))
        return WCP_kStateErr;

    if (ticket.stream->relay_owned) {
        pthread_mutex_unlock(&g_media_rx_lock);
        return 0;
    }

    size_t n = len ? *len : 0u;
    uint8_t *pkt = (uint8_t *)buf;
    uint32_t frame_bytes = read_u32(ticket.ctx, CP210_AUDIO_FRAME_BYTES);
    uint32_t rem = 1u;
    if (n > 36u && frame_bytes != 0u)
        (void)u32_divmod((uint32_t)(n - 36u), frame_bytes, &rem);
    if (n <= 36u || n > cap || pkt[0] != 0x80u || frame_bytes == 0u || rem != 0u) {
        pthread_mutex_unlock(&g_media_rx_lock);
        return WCP_kMalformedErr;
    }
    if (wcp_chacha20_poly1305_decrypt_nonce8(ticket.stream->read_key, pkt + n - 8u,
                                             pkt + 4u, 8u, pkt + 12u, n - 36u,
                                             pkt + n - 24u, pkt + 12u) != 0) {
        pthread_mutex_unlock(&g_media_rx_lock);
        wcp_log("AUDIO_RX_AUTH_FAIL");
        return WCP_kAuthenticationErr;
    }
    *len = n - 24u;
    if (!ticket.stream->logged_rx) {
        ticket.stream->logged_rx = 1;
        wcp_log("AUDIO_RX_FIRST type=%d bytes=%u", ticket.stream->type, (unsigned)(n - 36u));
    }
    pthread_mutex_unlock(&g_media_rx_lock);
    return 0;
}

WCP_EXPORT qnx_ssize_t sendto(int fd, const void *buf, size_t length, int flags,
                              const struct qnx_sockaddr *to, qnx_socklen_t to_len)
{
    ensure_syms();
    if (!g_syms.sendto_fn) {
        void *p = dlsym(QNX_RTLD_NEXT, "sendto");
        memcpy(&g_syms.sendto_fn, &p, sizeof(p));
    }
    if (!g_syms.sendto_fn) {
        qnx_errno = QNX_ENOSYS;
        return -1;
    }
    struct audio_ticket ticket = audio_capture_fd(fd);
    if (!ticket.stream)
        return g_syms.sendto_fn(fd, buf, length, flags, to, to_len);

    if (!audio_begin(&ticket, &g_media_tx_lock)) {
        qnx_errno = QNX_ECANCELED;
        return -1;
    }

    struct media_stream *s = ticket.stream;
    if (s->relay_owned) {
        unsigned rslot = (s->stock_type == 101) ? WCP_AUDIO_SLOT_ALT : WCP_AUDIO_SLOT_MAIN;
        pthread_mutex_unlock(&g_media_tx_lock);
        return wcp_audio_relay_tx_mic(rslot, buf, length, flags, to, to_len);
    }
    uint32_t frame_bytes = read_u32(ticket.ctx, CP210_AUDIO_FRAME_BYTES);
    const uint8_t *src = (const uint8_t *)buf;
    uint32_t len_rem = 1u;
    if (length > 12u && frame_bytes != 0u)
        (void)u32_divmod((uint32_t)(length - 12u), frame_bytes, &len_rem);
    if (length <= 12u || frame_bytes == 0u || frame_bytes > WCP_MIC_AU_LIMIT || len_rem != 0u) {
        pthread_mutex_unlock(&g_media_tx_lock);
        qnx_errno = QNX_EINVAL;
        return -1;
    }

    if (!s->sequence_set) {
        s->send_sequence = (uint16_t)(((uint16_t)src[2] << 8) | src[3]);
        s->sequence_set = 1;
    }
    uint32_t base_ts = ((uint32_t)src[4] << 24) | ((uint32_t)src[5] << 16) |
                       ((uint32_t)src[6] << 8) | src[7];
    uint32_t limit = u32_divmod(WCP_MIC_AU_LIMIT, frame_bytes, NULL) * frame_bytes;
    uint8_t pkt[12u + WCP_MIC_AU_LIMIT + 24u];
    uint8_t nonce[8];
    size_t offset = 0u;
    qnx_ssize_t res = (qnx_ssize_t)length;

    while (offset < length - 12u) {
        size_t chunk = (length - 12u) - offset;
        if (chunk > limit)
            chunk = limit;
        if (s->send_nonce == UINT64_MAX) {
            qnx_errno = QNX_EOVERFLOW;
            res = -1;
            break;
        }
        memcpy(pkt, src, 12u);
        uint16_t seq = s->send_sequence++;
        pkt[2] = (uint8_t)(seq >> 8);
        pkt[3] = (uint8_t)(seq & 0xffu);
        uint32_t stamp = base_ts + u32_divmod((uint32_t)offset, frame_bytes, NULL);
        pkt[4] = (uint8_t)(stamp >> 24);
        pkt[5] = (uint8_t)((stamp >> 16) & 0xffu);
        pkt[6] = (uint8_t)((stamp >> 8) & 0xffu);
        pkt[7] = (uint8_t)(stamp & 0xffu);
        le64_bytes(s->send_nonce++, nonce);
        wcp_chacha20_poly1305_encrypt_nonce8(s->write_key, nonce, pkt + 4u, 8u,
                                             src + 12u + offset, chunk,
                                             pkt + 12u, pkt + 12u + chunk);
        memcpy(pkt + 12u + chunk + WCP_TAG_LEN, nonce, 8u);
        qnx_ssize_t sent = g_syms.sendto_fn(fd, pkt, 12u + chunk + 24u, flags, to, to_len);
        if (sent != (qnx_ssize_t)(12u + chunk + 24u)) {
            if (sent >= 0)
                qnx_errno = QNX_EIO;
            res = -1;
            break;
        }
        offset += chunk;
    }

    if (res > 0 && !s->logged_tx) {
        s->logged_tx = 1;
        wcp_log("AUDIO_TX_FIRST bytes=%u", (unsigned)(length - 12u));
    }
    wcp_zero_mem(pkt, sizeof(pkt));
    pthread_mutex_unlock(&g_media_tx_lock);
    return res;
}

WCP_EXPORT int close(int fd)
{
    ensure_syms();
    if (!g_syms.close_fn) {
        void *p = dlsym(QNX_RTLD_NEXT, "close");
        memcpy(&g_syms.close_fn, &p, sizeof(p));
    }
    if (!g_syms.close_fn) {
        qnx_errno = QNX_ENOSYS;
        return -1;
    }
    int res = g_syms.close_fn(fd);
    int saved = qnx_errno;
    if (res == 0 || saved == QNX_EBADF) {
        struct event_slot *ev = acquire_event_by_fd(fd);
        if (ev) {
            wcp_pair_conn_free(ev->transport);
            ev->used = 0;
            ev->fd = -1;
            ev->transport = NULL;
            pthread_mutex_unlock(&ev->io_lock);
        }
        struct ctrl_slot *cs = acquire_ctrl_by_fd(fd);
        if (cs) {
            cs->fd = -1;
            pthread_mutex_unlock(&cs->io_lock);
        }
    }
    qnx_errno = saved;
    return res;
}
