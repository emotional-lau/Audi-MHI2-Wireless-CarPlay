#include "btstack_trial_log.h"
#include "rfcomm_probe.h"
#ifdef P0916_IAP2_LINK_TRIAL
#include "iap2_link_checksum.h"
#endif

#if defined(P0916_IAP2_DETECT_TRIAL) || defined(P0916_IAP2_LINK_TRIAL)
#include "iap2_detect.h"
#endif
#ifdef P0916_IAP2_IDENTIFY_TRIAL
#include "iap2_bt_ident.h"
#include "p0916_iap2_identity_payload.h"
#endif
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
#ifndef P0916_AUTH_PEER_AUDIT
#error "P0916_IAP2_AUTH_RESP_TRIAL requires P0916_AUTH_PEER_AUDIT"
#endif
#include "iap2_auth_response.h"
#include "bt_peer_cleanup.h"
#include "iap2_auth_tx.h"
#include "mfi_signer_ipc.h"
#endif
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
#ifndef P0916_IAP2_WIFI_HANDOVER_TRIAL
#error "P0916_IAP2_CARPLAY_START_TRIAL requires P0916_IAP2_WIFI_HANDOVER_TRIAL"
#endif
#endif
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
#ifndef P0916_IAP2_AUTH_RESP_TRIAL
#error "P0916_IAP2_WIFI_HANDOVER_TRIAL requires P0916_IAP2_AUTH_RESP_TRIAL"
#endif
#include "wifi_config_ipc.h"
#endif

extern int p0916_unlink(const char *path);
#ifdef P0916_CARPLAY_DISCOVERY_TRIAL
extern void p0916_carplay_eir_enable(void);
extern void p0916_carplay_eir_disable(void);
#endif

static struct p0916_bluesdk discovery_sdk;
static struct p0916_rfcomm_probe probe = { .sdk = &discovery_sdk };
static int active;
static int first_attempted;
static int armed_once;
static int stop_pending;

static int register_server(struct p0916_rfcomm_descriptor *descriptor, uint8_t *channel, uint16_t options)
{
    (void)P0916_TRIAL_LOG("P0916_RF_REGISTER_BEGIN\n");
    return p0916_native_bluesdk.register_server(descriptor, channel, options);
}

static int add_record(struct p0916_sdp_record *record)
{
    (void)P0916_TRIAL_LOG("P0916_SDP_ADD_BEGIN\n");
    return p0916_native_bluesdk.add_record(record);
}

static void write_hex32(char *target, int value)
{
    static const char hex[] = "0123456789abcdef";
    uint32_t digits = (uint32_t)value;
    for (int index = 7; index >= 0; --index) {
        target[index] = hex[digits & 0xf];
        digits >>= 4;
    }
}

#ifdef P0916_RFCOMM_TRIAL
enum connection_gate { CONNECTION_DISABLED, CONNECTION_READY, CONNECTION_CLAIMED };
static unsigned connection_state;
static unsigned events_logged;

#if defined(P0916_IAP2_DETECT_TRIAL) || defined(P0916_IAP2_LINK_TRIAL)
struct p0916_rf_data_event {
    uint8_t code;
    uint8_t reserved_01;
    uint16_t status;
    uint8_t reserved_04[4];
    uint16_t length;
    uint16_t reserved_0a;
    const void *data;
};

struct p0916_rf_packet {
    void *links[2];
    uint8_t *data;
    uint16_t length;
    uint16_t flags;
    uint8_t sdk_storage[0x54];
};

_Static_assert(offsetof(struct p0916_rf_data_event, status) == 2, "RFCOMM event status offset");
_Static_assert(offsetof(struct p0916_rf_data_event, length) == 8, "RFCOMM event length offset");
_Static_assert(offsetof(struct p0916_rf_data_event, data) == 12, "RFCOMM event data offset");
_Static_assert(offsetof(struct p0916_rf_packet, data) == 8, "RFCOMM packet data offset");
_Static_assert(offsetof(struct p0916_rf_packet, length) == 12, "RFCOMM packet length offset");
_Static_assert(sizeof(struct p0916_rf_packet) == 0x64, "RFCOMM packet storage");

extern int p0916_rf_credit(struct p0916_rfcomm_descriptor *channel, unsigned credits);
extern int p0916_rf_send(struct p0916_rfcomm_descriptor *channel, struct p0916_rf_packet *packet);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
extern int p0916_rf_disconnect(struct p0916_rfcomm_descriptor *channel);
#endif

#define P0916_DETECT_STATUS(label, status) do { \
    char line[] = label " status=0x00000000\n"; \
    write_hex32(line + sizeof(label " status=0x") - 1, (status)); \
    (void)P0916_TRIAL_LOG(line); \
} while (0)
#endif

#ifdef P0916_IAP2_DETECT_TRIAL
static struct p0916_rf_packet detect_reply;
static uint8_t detect_reply_data[sizeof p0916_iap2_detect];
static size_t detect_received;
static int detect_finished;

static void receive_detect(struct p0916_rfcomm_descriptor *channel, const struct p0916_rf_data_event *event)
{
    if (detect_finished)
        return;
    if (event->status != 0 || event->data == NULL ||
        event->length > sizeof p0916_iap2_detect - detect_received) {
        detect_finished = 1;
        P0916_DETECT_STATUS("P0916_IAP2_DETECT_RX_REJECTED", event->status);
        return;
    }

    const uint8_t *received = event->data;
    for (size_t index = 0; index < event->length; ++index) {
        if (received[index] != p0916_iap2_detect[detect_received++]) {
            detect_finished = 1;
            (void)P0916_TRIAL_LOG("P0916_IAP2_DETECT_MISMATCH\n");
            return;
        }
    }
    if (detect_received == sizeof p0916_iap2_detect) {
        detect_finished = 1;
        (void)P0916_TRIAL_LOG("P0916_IAP2_DETECT_RX=ff550200ee10\n");
        /* The SDK owns the queued packet until its completion callback. Use it once. */
        for (size_t index = 0; index < sizeof detect_reply_data; ++index)
            detect_reply_data[index] = p0916_iap2_detect[index];
        detect_reply.data = detect_reply_data;
        detect_reply.length = sizeof detect_reply_data;
        int status = p0916_rf_send(channel, &detect_reply);
        P0916_DETECT_STATUS("P0916_IAP2_DETECT_SEND", status);
    }
}
#endif

#ifdef P0916_IAP2_LINK_TRIAL
enum link_stage {
    LINK_IDLE, LINK_DETECT, LINK_SYNACK, LINK_CONTROL, LINK_IDENTIFY_REPLY,
    LINK_AUTH_REQUEST, LINK_AUTH_CERT_PENDING, LINK_AUTH_CERT_TX, LINK_AUTH_CHALLENGE,
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    LINK_AUTH_SIGNING, LINK_AUTH_RESP_TX, LINK_AUTH_VERDICT, LINK_AUTH_POST,
#endif
    LINK_DONE,
};
enum { LINK_HEADER = 9, LINK_MAX_FRAME = 64, LINK_SEQUENCE = 0x2b };
enum { LINK_RECEIVE_LIMIT = 2048, LINK_CONTROL_SESSION = 2 };

/* Version 1 with one version-2 control session. This is a single SYN offer. */
static const uint8_t link_parameters[] = {
    1, 1, LINK_RECEIVE_LIMIT >> 8, LINK_RECEIVE_LIMIT & 0xff,
    0x03, 0xe8, 0x00, 0x0a, 30, 1, LINK_CONTROL_SESSION, 0, 2,
};
static struct p0916_rf_packet link_detect_packet;
static struct p0916_rf_packet link_syn_packet;
static uint8_t link_detect_data[sizeof p0916_iap2_detect];
static uint8_t link_syn_data[LINK_HEADER + sizeof link_parameters + 1];
#ifdef P0916_IAP2_CONTROL_TRIAL
static struct p0916_rf_packet link_ack_packet;
static uint8_t link_ack_data[LINK_HEADER];
enum { LINK_RX_CAPACITY = LINK_RECEIVE_LIMIT };
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
static uint8_t *link_rx;
#else
static uint8_t link_rx[LINK_RX_CAPACITY];
#endif
static uint8_t link_peer_sequence;
#ifdef P0916_IAP2_IDENTIFY_TRIAL
extern unsigned p0916_rf_max_payload(struct p0916_rfcomm_descriptor *channel);
static struct p0916_rf_packet link_identify_packet;
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
enum {
    AUTH_CERT_LIMIT = 1024,
    AUTH_CERT_OFFSET = LINK_HEADER + 10,
    LINK_IDENTIFY_CAPACITY = AUTH_CERT_OFFSET + AUTH_CERT_LIMIT + 1,
};
static const char auth_cert_path[] = "/ramdisk/p0916-btstack-trial/certificate.once";
extern int p0916_read(int fd, void *bytes, size_t length);
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
static uint8_t *link_identify_data;
#else
static uint8_t link_identify_data[LINK_IDENTIFY_CAPACITY];
#endif
static struct p0916_rf_packet link_identified_ack_packet;
static uint8_t link_identified_ack_data[LINK_HEADER];
static uint16_t auth_cert_length, auth_cert_offset, auth_fragment_limit;
static uint8_t auth_peer_sequence;
static uint8_t auth_cert_queued;
static uint8_t identity_tx_inflight;
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
extern void *p0916_malloc(size_t size);
extern void p0916_free(void *ptr);
static uint8_t *auth_cert_cache;
static uint16_t auth_cert_cache_len;
#endif
#ifdef P0916_AUTH_PEER_AUDIT
/* The SDK owns this object through the current RFCOMM connection. Access it
   only from that channel's callbacks and discard it on disconnect. */
static const volatile uint8_t *auth_peer;

static uint32_t auth_peer_snapshot(void)
{
    if (auth_peer == NULL)
        return UINT32_MAX;
#ifdef P0916_EXPECTED_PEER_FIXED
    unsigned forward = 0;
    unsigned reverse = 0;
    for (size_t index = 0; index < sizeof p0916_expected_peer; ++index) {
        uint8_t byte = auth_peer[0x0d + index];
        forward |= byte ^ p0916_expected_peer[index];
        reverse |= byte ^ p0916_expected_peer[sizeof p0916_expected_peer - 1 - index];
    }
    unsigned match = (forward == 0 ? 1u : 0u) | (reverse == 0 ? 2u : 0u);
#else
    uint8_t peer_lsb[6];
    for (size_t index = 0u; index < 6u; ++index)
        peer_lsb[index] = auth_peer[0x0du + index];
    unsigned valid = p0916_bt_mac_is_valid(peer_lsb) &&
                     auth_peer[0x0cu] == 1u && auth_peer[0x26u] == 3u;
    for (size_t index = 0u; index < 6u; ++index)
        peer_lsb[index] = 0u;
    unsigned match = valid ? 2u : 0u;
#endif
    return ((uint32_t)match << 24) | ((uint32_t)auth_peer[0xee] << 16) |
           ((uint32_t)auth_peer[0xef] << 8) | auth_peer[0xf0];
}
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
struct p0916_evm_task {
    void *links[2];
    uint32_t reserved[2];
    void (*func)(struct p0916_evm_task *task);
    uint8_t priority;
    uint8_t pad[3];
    void *context;
};

struct p0916_evm_timer {
    void *links[2];
    void *context;
    void (*func)(struct p0916_evm_timer *timer);
    uint32_t time;
    uint32_t start_time;
};

_Static_assert(offsetof(struct p0916_evm_task, func) == 0x10, "EvmTask func offset");
_Static_assert(offsetof(struct p0916_evm_task, priority) == 0x14, "EvmTask priority offset");
_Static_assert(offsetof(struct p0916_evm_task, context) == 0x18, "EvmTask context offset");
_Static_assert(offsetof(struct p0916_evm_timer, context) == 0x08, "EvmTimer context offset");
_Static_assert(offsetof(struct p0916_evm_timer, func) == 0x0c, "EvmTimer func offset");
_Static_assert(offsetof(struct p0916_evm_timer, time) == 0x10, "EvmTimer time offset");
_Static_assert(offsetof(struct p0916_evm_timer, start_time) == 0x14, "EvmTimer start_time offset");

extern int p0916_usleep(unsigned useconds);
extern void *p0916_malloc(size_t size);
extern void p0916_free(void *ptr);
extern int p0916_pthread_create(uint32_t *thread, const void *attr, void *(*start_routine)(void *), void *arg);
extern int p0916_pthread_join(uint32_t thread, void **retval);
extern void p0916_evm_schedule_task(struct p0916_evm_task *task);
extern void p0916_evm_start_timer(struct p0916_evm_timer *timer, uint32_t ms, int lock);
extern void p0916_evm_cancel_timer(struct p0916_evm_timer *timer, int lock);

struct p0916_auth_runtime {
    struct p0916_auth_session session;
    struct p0916_auth_tx tx;
    uint64_t token;
    struct p0916_rfcomm_descriptor *channel;
    struct p0916_rf_packet resp_packet;
    struct p0916_rf_packet ack_packet;
    uint8_t ack_data[LINK_HEADER];
    const uint8_t *resp_inflight_ptr;
    uint8_t ack_inflight;
    uint8_t resp_tx_queued;
    uint8_t resp_peer_acked;
    uint8_t post_auth_logged;
    struct p0916_evm_task evm_task;
    struct p0916_evm_timer timeout_timer;
    uint32_t worker_tid;
    uint8_t worker_started;
    uint8_t worker_joined;
    uint8_t worker_scheduled;
    uint8_t worker_collected;
    uint8_t timer_armed;
    int worker_cancel;
    int worker_ready;
    int worker_ok;
    int worker_status;
    uint32_t worker_sig_bytes;
    struct p0916_auth_job job;
    struct p0916_auth_signature signature;
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
    struct p0916_peer_cleanup peer_cleanup;
    uint8_t local_seq;
    uint8_t wifi_seq;
    uint8_t wifi_req_pending;
    uint8_t wifi_tx_started;
    uint8_t wifi_tx_queued;
    uint8_t wifi_tx_done;
    uint8_t wifi_peer_acked;
    uint8_t wifi_ack_deferred;
    uint16_t wifi_frame_len;
    uint16_t wifi_frame_sent;
    uint8_t wcp_cfg_valid;
    struct p0916_wifi_cfg wcp_cfg;
    struct p0916_rf_packet wifi_packet;
    uint8_t wifi_frame[P0916_WIFI_FRAME_CAP];
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    uint8_t carplay_start_seq;
    uint8_t carplay_start_pending;
    uint8_t carplay_start_trigger;
    uint8_t carplay_start_tx_started;
    uint8_t carplay_start_sent_avail;
    uint8_t carplay_start_sent_sta;
    uint8_t carplay_start_tx_queued;
    uint8_t carplay_start_tx_done;
    uint8_t carplay_start_sent_ok;
    uint8_t carplay_start_peer_acked;
    uint8_t wcp_available;
    uint8_t wcp_avail_seen;
    uint8_t wcp_timer_armed;
    uint8_t wcp_timer_ticks;
    uint8_t wcp_sta_ready_ticks;
    uint8_t bt_release_sent;
    uint8_t bt_release_ticks;
    uint16_t carplay_start_frame_len;
    uint16_t carplay_start_frame_sent;
    struct p0916_evm_timer wcp_timer;
    struct p0916_rf_packet carplay_start_packet;
    uint8_t carplay_start_frame[P0916_CARPLAY_START_FRAME_CAP];
#endif
#endif
};

enum {
    SDK_OWN_RF_DESC    = (1u << 0),
    SDK_OWN_SDP_TOK    = (1u << 1),
    SDK_OWN_AUTH_ACK   = (1u << 2),
    SDK_OWN_AUTH_RESP  = (1u << 3),
    SDK_OWN_AUTH_WIFI  = (1u << 4),
    SDK_OWN_AUTH_START = (1u << 5),
    SDK_OWN_AUTH_EVM   = (1u << 6),
    SDK_OWN_IDENT_DATA = (1u << 7),
    SDK_OWN_CMGR       = (1u << 8),
    SDK_OWN_AUTH_ALL   = SDK_OWN_AUTH_ACK | SDK_OWN_AUTH_RESP |
                         SDK_OWN_AUTH_WIFI | SDK_OWN_AUTH_START | SDK_OWN_AUTH_EVM,
    SDK_OWN_CLI_ALL    = SDK_OWN_SDP_TOK,
};

static struct p0916_auth_runtime *auth_rt;
static struct p0916_auth_runtime *auth_retiring;
static uint8_t *link_identify_retiring;
static uint32_t sdk_owned;
static int auth_stopping;
static void try_reclaim_stopped_resources(void);

static void auth_zero_bytes(volatile void *memory, size_t length)
{
    volatile uint8_t *bytes = memory;
    for (size_t i = 0; i < length; ++i)
        bytes[i] = 0;
}

static void sdk_release_tx_packet(const void *pkt)
{
    if (pkt == NULL)
        return;
    if (pkt == &link_identify_packet) {
        __atomic_fetch_and(&sdk_owned, ~SDK_OWN_IDENT_DATA, __ATOMIC_ACQ_REL);
        return;
    }
    struct p0916_auth_runtime *rt = auth_rt != NULL ? auth_rt : auth_retiring;
    if (rt == NULL)
        return;
    int stopping = __atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE);
    if (pkt == &rt->ack_packet) {
        __atomic_fetch_and(&sdk_owned, ~SDK_OWN_AUTH_ACK, __ATOMIC_ACQ_REL);
    } else if (pkt == &rt->resp_packet) {
        __atomic_fetch_and(&sdk_owned, ~SDK_OWN_AUTH_RESP, __ATOMIC_ACQ_REL);
    }
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
    else if (pkt == &rt->wifi_packet) {
        __atomic_fetch_and(&sdk_owned, ~SDK_OWN_AUTH_WIFI, __ATOMIC_ACQ_REL);
        if (stopping || !rt->wifi_tx_queued)
            auth_zero_bytes(rt->wifi_frame, sizeof rt->wifi_frame);
    }
#endif
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    else if (pkt == &rt->carplay_start_packet) {
        __atomic_fetch_and(&sdk_owned, ~SDK_OWN_AUTH_START, __ATOMIC_ACQ_REL);
        if (stopping || !rt->carplay_start_tx_queued)
            auth_zero_bytes(rt->carplay_start_frame, sizeof rt->carplay_start_frame);
    }
#endif
}

static int auth_touch_file(const char *path)
{
    int fd = p0916_open64(path, P0916_QNX_O_WRONLY_CREAT_TRUNC, P0916_QNX_MODE_0600);
    if (fd < 0)
        return 0;
    (void)p0916_close(fd);
    return 1;
}

static int auth_write_exact(const char *path, const uint8_t *src, size_t length)
{
    int fd = p0916_open64(path, P0916_QNX_O_WRONLY_CREAT_TRUNC, P0916_QNX_MODE_0600);
    if (fd < 0)
        return 0;
    size_t sent = 0;
    while (sent < length) {
        int n = p0916_write(fd, src + sent, length - sent);
        if (n <= 0 || (size_t)n > length - sent)
            break;
        sent += (size_t)n;
    }
    (void)p0916_close(fd);
    return sent == length;
}

static int auth_read_exact(const char *path, uint8_t *dst, size_t length)
{
    int fd = p0916_open64(path, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    size_t got = 0;
    while (got < length) {
        int n = p0916_read(fd, dst + got, length - got);
        if (n <= 0 || (size_t)n > length - got)
            break;
        got += (size_t)n;
    }
    (void)p0916_close(fd);
    return got == length;
}
#endif
#endif
#else
enum { LINK_IDENTIFY_CAPACITY = LINK_HEADER + 512 + 1 };
static uint8_t link_identify_data[LINK_IDENTIFY_CAPACITY];
#endif
static unsigned link_peer_receive_limit;
static int link_identify_acknowledged;
extern int p0916_me_read_local_bd_addr(uint8_t out_lsb[6]);
#ifndef P0916_IAP2_AUTH_CERT_TRIAL
extern int p0916_read(int fd, void *bytes, size_t length);
#endif
#ifndef P0916_IAP2_AUTH_RESP_TRIAL
#define P0916_QNX_O_RDONLY_NONBLOCK 0x0080
#define P0916_QNX_O_WRONLY_CREAT_TRUNC 0x0301
#define P0916_QNX_MODE_0600 0x0180
static struct p0916_bt_ident_cfg ident_cfg_static;
static struct p0916_bt_ident_cfg *ident_cfg = &ident_cfg_static;
#else
static struct p0916_bt_ident_cfg *ident_cfg;
#endif
static uint8_t local_bt_msb[6];
static uint8_t local_bt_valid;
static const char local_bt_mac_path[] = "/ramdisk/p0916-btstack-trial/wcp_bt_mac.txt";
static const char iap2_cfg_path[] = "/etc/mm/iap2.cfg";
static const char dio_json_path[] = "/etc/eso/production/dio_manager.json";
#endif
#else
enum { LINK_RX_CAPACITY = LINK_MAX_FRAME };
static uint8_t link_rx[LINK_MAX_FRAME];
#endif
static size_t link_rx_used;
static enum link_stage link_stage;

static void send_link_detect(struct p0916_rfcomm_descriptor *channel)
{
    if (link_stage != LINK_IDLE)
        return;
    link_stage = LINK_DETECT;
    for (size_t index = 0; index < sizeof link_detect_data; ++index)
        link_detect_data[index] = p0916_iap2_detect[index];
    link_detect_packet.data = link_detect_data;
    link_detect_packet.length = sizeof link_detect_data;
    int status = p0916_rf_credit(channel, 12);
    P0916_DETECT_STATUS("P0916_IAP2_LINK_CREDITS", status);
    status = p0916_rf_send(channel, &link_detect_packet);
    P0916_DETECT_STATUS("P0916_IAP2_LINK_DETECT_SEND", status);
    if (status != 2)
        link_stage = LINK_DONE;
}

static void send_link_syn(struct p0916_rfcomm_descriptor *channel)
{
    link_stage = LINK_SYNACK;
    link_rx_used = 0;
    link_syn_data[0] = 0xff;
    link_syn_data[1] = 0x5a;
    link_syn_data[3] = sizeof link_syn_data;
    link_syn_data[4] = 0x80;
    link_syn_data[5] = LINK_SEQUENCE;
    link_syn_data[8] = checksum(link_syn_data, 8);
    for (size_t index = 0; index < sizeof link_parameters; ++index)
        link_syn_data[LINK_HEADER + index] = link_parameters[index];
    link_syn_data[sizeof link_syn_data - 1] = checksum(link_parameters, sizeof link_parameters);
    link_syn_packet.data = link_syn_data;
    link_syn_packet.length = sizeof link_syn_data;
    int status = p0916_rf_send(channel, &link_syn_packet);
    P0916_DETECT_STATUS("P0916_IAP2_LINK_SYN_SEND", status);
    if (status != 2)
        link_stage = LINK_DONE;
}

#ifdef P0916_IAP2_CONTROL_TRIAL
#ifdef P0916_IAP2_IDENTIFY_TRIAL
static void ident_zero_bytes(volatile void *memory, size_t length)
{
    volatile uint8_t *bytes = memory;
    for (size_t i = 0; i < length; ++i)
        bytes[i] = 0;
}

static size_t ident_read_file(const char *path, char *buf, size_t cap)
{
    if (path == NULL || buf == NULL || cap == 0u)
        return 0u;
    int fd = p0916_open64(path, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0u;
    size_t got = 0u;
    while (got < cap) {
        int n = p0916_read(fd, buf + got, cap - got);
        if (n <= 0 || (size_t)n > cap - got)
            break;
        got += (size_t)n;
    }
    (void)p0916_close(fd);
    return got;
}

static int refresh_local_bt_mac(void)
{
    uint8_t lsb[6] = {0};
    uint8_t msb[6] = {0};
    int rc = p0916_me_read_local_bd_addr(lsb);
    if (rc != 0) {
        ident_zero_bytes(lsb, sizeof lsb);
        P0916_DETECT_STATUS("P0916_LOCAL_BT_MAC_FAIL", rc);
        return 0;
    }
    p0916_bt_mac_lsb_to_msb(lsb, msb);
    ident_zero_bytes(lsb, sizeof lsb);
    if (!p0916_bt_mac_is_valid(msb)) {
        ident_zero_bytes(msb, sizeof msb);
        (void)P0916_TRIAL_LOG("P0916_LOCAL_BT_MAC_INVALID\n");
        return 0;
    }
    for (size_t i = 0u; i < 6u; ++i)
        local_bt_msb[i] = msb[i];
    local_bt_valid = 1u;

    char line[18];
    p0916_bt_mac_format_line(msb, line);
    ident_zero_bytes(msb, sizeof msb);
    int fd = p0916_open64(local_bt_mac_path, P0916_QNX_O_WRONLY_CREAT_TRUNC, P0916_QNX_MODE_0600);
    int wrote_ok = 0;
    if (fd >= 0) {
        int n = p0916_write(fd, line, sizeof line);
        (void)p0916_close(fd);
        wrote_ok = (n == (int)(sizeof line));
    }
    ident_zero_bytes(line, sizeof line);
    if (wrote_ok)
        (void)P0916_TRIAL_LOG("P0916_LOCAL_BT_MAC_READY\n");
    else
        (void)P0916_TRIAL_LOG("P0916_LOCAL_BT_MAC_WRITE_FAIL\n");
    return 1;
}

static void load_runtime_ident_cfg(void)
{
    if (ident_cfg == NULL)
        return;
    p0916_bt_ident_cfg_defaults(ident_cfg);
    unsigned has_iap2 = 0u;
    unsigned has_dio = 0u;
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    enum { IDENT_TMP_CAP = 16384u };
    char *tmp = p0916_malloc(IDENT_TMP_CAP);
    if (tmp != NULL) {
        size_t flen = ident_read_file(iap2_cfg_path, tmp, IDENT_TMP_CAP);
        if (flen > 0u) {
            p0916_bt_ident_parse_iap2_cfg(tmp, flen, ident_cfg);
            has_iap2 = 1u;
        }
        flen = ident_read_file(dio_json_path, tmp, IDENT_TMP_CAP);
        if (flen > 0u) {
            p0916_bt_ident_parse_dio_json(tmp, flen, ident_cfg);
            has_dio = 1u;
        }
        ident_zero_bytes(tmp, IDENT_TMP_CAP);
        p0916_free(tmp);
    }
#else
    (void)iap2_cfg_path;
    (void)dio_json_path;
    (void)ident_read_file;
#endif
    P0916_DETECT_STATUS("P0916_IDENT_CFG_LOADED", (int)((has_iap2 << 1u) | has_dio));
}

static void send_identification(struct p0916_rfcomm_descriptor *channel)
{
    if (link_rx == NULL || link_identify_data == NULL || ident_cfg == NULL) {
        link_stage = LINK_DONE;
        return;
    }
    if (!local_bt_valid && !refresh_local_bt_mac()) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_IDENTIFY_NO_BT_MAC\n");
        link_stage = LINK_DONE;
        return;
    }

#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
    static const uint8_t sent_msgs[] = { 0xaa, 0x01, 0xaa, 0x03, 0x57, 0x03, 0x43, 0x01 };
    static const uint8_t recv_msgs[] = {
        0xaa, 0x00, 0xaa, 0x02, 0xaa, 0x04, 0xaa, 0x05,
        0x57, 0x02, 0x43, 0x00, 0x4e, 0x09, 0x4e, 0x0d,
    };
#elif defined(P0916_IAP2_AUTH_RESP_TRIAL)
    static const uint8_t sent_msgs[] = { 0xaa, 0x01, 0xaa, 0x03 };
    static const uint8_t recv_msgs[] = { 0xaa, 0x00, 0xaa, 0x02, 0xaa, 0x04, 0xaa, 0x05 };
#elif defined(P0916_IAP2_AUTH_CERT_TRIAL)
    static const uint8_t sent_msgs[] = { 0xaa, 0x01 };
    static const uint8_t recv_msgs[] = { 0xaa, 0x00, 0xaa, 0x02, 0xaa, 0x04, 0xaa, 0x05 };
#else
    const uint8_t *sent_msgs = NULL;
    const uint8_t *recv_msgs = NULL;
#endif
    size_t sent_len =
#if defined(P0916_IAP2_WIFI_HANDOVER_TRIAL) || defined(P0916_IAP2_AUTH_RESP_TRIAL) || defined(P0916_IAP2_AUTH_CERT_TRIAL)
        sizeof sent_msgs;
#else
        0u;
#endif
    size_t recv_len =
#if defined(P0916_IAP2_WIFI_HANDOVER_TRIAL) || defined(P0916_IAP2_AUTH_RESP_TRIAL) || defined(P0916_IAP2_AUTH_CERT_TRIAL)
        sizeof recv_msgs;
#else
        0u;
#endif

    size_t ident_len = p0916_bt_ident_encode(
        ident_cfg, local_bt_msb, sent_msgs, sent_len, recv_msgs, recv_len,
        link_identify_data + LINK_HEADER, LINK_IDENTIFY_CAPACITY - LINK_HEADER - 1u);
    if (ident_len == 0u) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_IDENTIFY_ENCODE_FAIL\n");
        link_stage = LINK_DONE;
        return;
    }

    size_t frame_size = LINK_HEADER + ident_len + 1u;
    if (frame_size > link_peer_receive_limit) {
        P0916_DETECT_STATUS("P0916_IAP2_IDENTIFY_PEER_LIMIT", link_peer_receive_limit);
        return;
    }
    unsigned capacity = p0916_rf_max_payload(channel);
    if (frame_size > capacity) {
        P0916_DETECT_STATUS("P0916_IAP2_IDENTIFY_RFCOMM_LIMIT", capacity);
        return;
    }
    link_identify_data[0] = 0xff;
    link_identify_data[1] = 0x5a;
    link_identify_data[2] = (uint8_t)((frame_size >> 8u) & 0xffu);
    link_identify_data[3] = (uint8_t)(frame_size & 0xffu);
    link_identify_data[4] = 0x40;
    link_identify_data[5] = LINK_SEQUENCE + 1;
    link_identify_data[6] = link_rx[5];
    link_identify_data[7] = LINK_CONTROL_SESSION;
    link_identify_data[8] = checksum(link_identify_data, 8);
    link_identify_data[frame_size - 1u] = checksum(link_identify_data + LINK_HEADER, ident_len);
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if ((__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_IDENT_DATA) != 0u) {
        link_stage = LINK_DONE;
        return;
    }
#endif
    link_identify_packet = (struct p0916_rf_packet){0};
    link_identify_packet.data = link_identify_data;
    link_identify_packet.length = (uint16_t)frame_size;
    link_rx_used = 0;
    link_stage = LINK_IDENTIFY_REPLY;
    int status = p0916_rf_send(channel, &link_identify_packet);
    P0916_DETECT_STATUS("P0916_IAP2_IDENTIFY_SEND", status);
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
    identity_tx_inflight = (status == 2) ? 1u : 0u;
#endif
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (status == 2)
        __atomic_fetch_or(&sdk_owned, SDK_OWN_IDENT_DATA, __ATOMIC_ACQ_REL);
#endif
    if (status != 2)
        link_stage = LINK_DONE;
}

#ifdef P0916_IAP2_AUTH_CERT_TRIAL
static unsigned read_session_certificate(void)
{
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (link_identify_data == NULL)
        return 0;
#endif
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    if (auth_cert_cache != NULL && auth_cert_cache_len > 0u && auth_cert_cache_len <= AUTH_CERT_LIMIT) {
        for (unsigned i = 0u; i < auth_cert_cache_len; ++i)
            link_identify_data[AUTH_CERT_OFFSET + i] = auth_cert_cache[i];
        return auth_cert_cache_len;
    }
#endif
    int fd = p0916_open64(auth_cert_path, 0x80);  /* RAM file, O_RDONLY | O_NONBLOCK */
    if (fd < 0)
        return 0;
    unsigned length = 0;
    while (length <= AUTH_CERT_LIMIT) {
        unsigned room = AUTH_CERT_LIMIT + 1 - length;
        int count = p0916_read(fd, link_identify_data + AUTH_CERT_OFFSET + length, room);
        if (count == 0)
            break;
        if (count < 0 || (unsigned)count > room) {
            length = 0;
            break;
        }
        length += (unsigned)count;
    }
    (void)p0916_close(fd);
    if (p0916_unlink(auth_cert_path) != 0 || length > AUTH_CERT_LIMIT)
        return 0;
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    if (length > 0u && auth_cert_cache == NULL) {
        uint8_t *buf = p0916_malloc(length);
        if (buf != NULL) {
            for (unsigned i = 0u; i < length; ++i)
                buf[i] = link_identify_data[AUTH_CERT_OFFSET + i];
            auth_cert_cache = buf;
            auth_cert_cache_len = (uint16_t)length;
        }
    }
#endif
    return length;
}

static void queue_certificate_chunk(struct p0916_rfcomm_descriptor *channel)
{
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (link_identify_data == NULL ||
        (__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_IDENT_DATA) != 0u) {
        link_stage = LINK_DONE;
        return;
    }
#endif
    uint16_t remaining = auth_cert_length - auth_cert_offset;
    uint16_t amount = remaining < auth_fragment_limit ? remaining : auth_fragment_limit;
    link_identify_packet = (struct p0916_rf_packet){0};
    link_identify_packet.data = link_identify_data + auth_cert_offset;
    link_identify_packet.length = amount;
    auth_cert_offset += amount;
    auth_cert_queued = 1;
    int status = p0916_rf_send(channel, &link_identify_packet);
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (status == 2)
        __atomic_fetch_or(&sdk_owned, SDK_OWN_IDENT_DATA, __ATOMIC_ACQ_REL);
#endif
    if (status != 2) {
        auth_cert_queued = 0;
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
        if (auth_rt != NULL && auth_rt->token != 0)
            p0916_auth_cert_sent(&auth_rt->session, auth_rt->token, 0);
#endif
        link_stage = LINK_DONE;
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_CERT_QUEUE_FAIL", status);
    }
}

static void send_auth_certificate(struct p0916_rfcomm_descriptor *channel)
{
    link_stage = LINK_DONE;
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (link_identify_data == NULL)
        return;
#endif
    unsigned length = read_session_certificate();
    if (length == 0) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_CERT_RAM_FAIL\n");
        return;
    }
    unsigned total = AUTH_CERT_OFFSET + length + 1;
    unsigned capacity = p0916_rf_max_payload(channel);
    if (capacity == 0 || total > link_peer_receive_limit) {
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_CERT_SEND_LIMIT", capacity);
        return;
    }
    uint8_t *packet = link_identify_data;
    unsigned message_size = length + 10;
    unsigned parameter_size = length + 4;
    packet[0] = 0xff;
    packet[1] = 0x5a;
    packet[2] = total >> 8;
    packet[3] = total & 0xff;
    packet[4] = 0x40;
    packet[5] = LINK_SEQUENCE + 2;
    packet[6] = auth_peer_sequence;
    packet[7] = LINK_CONTROL_SESSION;
    packet[8] = checksum(packet, 8);
    uint8_t *message = packet + LINK_HEADER;
    message[0] = 0x40;
    message[1] = 0x40;
    message[2] = message_size >> 8;
    message[3] = message_size & 0xff;
    message[4] = 0xaa;
    message[5] = 0x01;
    message[6] = parameter_size >> 8;
    message[7] = parameter_size & 0xff;
    message[8] = 0;
    message[9] = 0;
    packet[total - 1] = checksum(message, message_size);
    auth_cert_length = total;
    auth_fragment_limit = capacity < total ? capacity : total;
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (auth_rt == NULL) {
        auth_rt = p0916_malloc(sizeof *auth_rt);
        if (auth_rt == NULL) {
            (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_ALLOC_FAIL\n");
            return;
        }
        auth_zero_bytes(auth_rt, sizeof *auth_rt);
    }
    auth_rt->channel = channel;
    auth_rt->token = p0916_auth_begin(&auth_rt->session);
    if (auth_rt->token == 0) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_BEGIN_FAIL\n");
        return;
    }
#endif
    link_stage = LINK_AUTH_CERT_TX;
    P0916_DETECT_STATUS("P0916_IAP2_AUTH_CERT_BYTES", length);
    queue_certificate_chunk(channel);
}

#ifdef P0916_IAP2_AUTH_RESP_TRIAL
static void auth_cancel_timer(struct p0916_auth_runtime *rt)
{
    if (rt != NULL && rt->timer_armed) {
        rt->timer_armed = 0;
        p0916_evm_cancel_timer(&rt->timeout_timer, 1);
    }
}

#ifdef P0916_IAP2_CARPLAY_START_TRIAL
static void wcp_cancel_timer(struct p0916_auth_runtime *rt)
{
    if (rt != NULL && rt->wcp_timer_armed) {
        rt->wcp_timer_armed = 0;
        p0916_evm_cancel_timer(&rt->wcp_timer, 1);
    }
}
#endif

static void auth_abort_session(enum p0916_peer_end reason)
{
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
    int sent_ok = 0, acked = 0;
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    if (auth_rt != NULL) {
        sent_ok = auth_rt->carplay_start_sent_ok;
        acked = auth_rt->carplay_start_peer_acked;
    }
#endif
    p0916_cleanup_bt_peer(auth_rt ? &auth_rt->peer_cleanup : NULL, reason,
                          auth_rt ? &auth_rt->session : NULL,
                          auth_rt ? auth_rt->token : 0, sent_ok, acked, p0916_unlink);
#else
    (void)reason;
#endif
    if (auth_rt == NULL)
        return;
    auth_cancel_timer(auth_rt);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    wcp_cancel_timer(auth_rt);
    auth_rt->wcp_avail_seen = 0;
    auth_rt->bt_release_sent = 0;
    auth_rt->bt_release_ticks = 0;
    auth_rt->carplay_start_pending = 0;
    auth_rt->carplay_start_tx_queued = 0;
    auth_rt->carplay_start_tx_done = 1;
    auth_rt->carplay_start_frame_len = 0;
    auth_rt->carplay_start_frame_sent = 0;
    if ((__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_AUTH_START) == 0u)
        auth_zero_bytes(auth_rt->carplay_start_frame, sizeof auth_rt->carplay_start_frame);
    (void)p0916_unlink(P0916_CARPLAY_START_ACKED_PATH);
#endif
    __atomic_store_n(&auth_rt->worker_cancel, 1, __ATOMIC_RELEASE);
    if (auth_rt->token != 0)
        p0916_auth_close(&auth_rt->session, auth_rt->token);
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
    auth_rt->wifi_req_pending = 0;
    auth_rt->wifi_tx_queued = 0;
    auth_rt->wifi_tx_done = 1;
    auth_rt->wifi_ack_deferred = 0;
    auth_rt->wcp_cfg_valid = 0;
    auth_zero_bytes(&auth_rt->wcp_cfg, sizeof auth_rt->wcp_cfg);
    if ((__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_AUTH_WIFI) == 0u)
        auth_zero_bytes(auth_rt->wifi_frame, sizeof auth_rt->wifi_frame);
    (void)p0916_unlink(P0916_WIFI_CFG_PATH);
#endif
}

#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
static uint8_t auth_post_local_seq(void)
{
    return auth_rt != NULL && auth_rt->local_seq != 0 ? auth_rt->local_seq
                                                      : (uint8_t)(LINK_SEQUENCE + 3);
}

static int wifi_tx_busy(void)
{
    if (auth_rt == NULL)
        return 0;
    if (auth_rt->ack_inflight || auth_rt->wifi_tx_queued ||
        (auth_rt->wifi_frame_sent > 0 && auth_rt->wifi_frame_sent < auth_rt->wifi_frame_len))
        return 1;
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    if (auth_rt->carplay_start_tx_queued ||
        (auth_rt->carplay_start_frame_sent > 0 &&
         auth_rt->carplay_start_frame_sent < auth_rt->carplay_start_frame_len))
        return 1;
#endif
    return 0;
}
#endif

static void auth_send_bare_ack(struct p0916_rfcomm_descriptor *channel, uint8_t local_seq, uint8_t peer_seq)
{
    if (auth_rt == NULL || channel == NULL)
        return;
    /* Never interleave a bare ACK between RFCOMM fragments of an active iAP2 frame. */
    if (auth_cert_offset < auth_cert_length)
        return;
    if (auth_rt->resp_tx_queued || (auth_rt->tx.sent > 0 && auth_rt->tx.sent < sizeof auth_rt->tx.frame))
        return;
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
    if (wifi_tx_busy()) {
        auth_rt->wifi_ack_deferred = 1;
        return;
    }
#else
    if (auth_rt->ack_inflight)
        return;
#endif
    if ((__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_AUTH_ACK) != 0u)
        return;
    auth_zero_bytes(&auth_rt->ack_packet, sizeof auth_rt->ack_packet);
    auth_zero_bytes(auth_rt->ack_data, sizeof auth_rt->ack_data);
    auth_rt->ack_data[0] = 0xff;
    auth_rt->ack_data[1] = 0x5a;
    auth_rt->ack_data[3] = LINK_HEADER;
    auth_rt->ack_data[4] = 0x40;
    auth_rt->ack_data[5] = local_seq;
    auth_rt->ack_data[6] = peer_seq;
    auth_rt->ack_data[8] = checksum(auth_rt->ack_data, 8);
    auth_rt->ack_packet.data = auth_rt->ack_data;
    auth_rt->ack_packet.length = LINK_HEADER;
    auth_rt->ack_inflight = 1;
    int status = p0916_rf_send(channel, &auth_rt->ack_packet);
    if (status == 2) {
        __atomic_fetch_or(&sdk_owned, SDK_OWN_AUTH_ACK, __ATOMIC_ACQ_REL);
    } else {
        auth_rt->ack_inflight = 0;
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_ACK_SEND_FAIL", status);
    }
}

#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
static void wcp_arm_timer(struct p0916_auth_runtime *rt);
static int wcp_needs_server_ready(void);
#endif
static int wifi_read_and_unlink(uint8_t *raw, size_t capacity, size_t *out_len)
{
    int fd = p0916_open64(P0916_WIFI_CFG_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    size_t got = 0;
    while (got < capacity) {
        int n = p0916_read(fd, raw + got, capacity - got);
        if (n == 0)
            break;
        if (n < 0 || (size_t)n > capacity - got) {
            got = capacity;
            break;
        }
        got += (size_t)n;
    }
    (void)p0916_close(fd);
    if (p0916_unlink(P0916_WIFI_CFG_PATH) != 0 || got == 0 || got >= capacity)
        return 0;
    *out_len = got;
    return 1;
}

#ifdef P0916_IAP2_CARPLAY_START_TRIAL
static void cli_on_peer_authenticated(const uint8_t peer_lsb[6]);
#endif

static void auth_publish_peer_mac(void)
{
    if (auth_peer == NULL || auth_peer_snapshot() != UINT32_C(0x02020202))
        return;
    uint8_t lsb[6];
    uint8_t mac[6];
    for (size_t i = 0u; i < sizeof mac; ++i) {
        lsb[i] = auth_peer[0x0du + i];
        mac[i] = auth_peer[0x0du + (sizeof mac - 1u - i)];
    }
    (void)auth_write_exact(P0916_AUTH_PEER_MAC_PATH, mac, sizeof mac);
    (void)auth_write_exact(P0916_LAST_BT_PEER_PATH, mac, sizeof mac);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    cli_on_peer_authenticated(lsb);
#endif
    auth_zero_bytes(lsb, sizeof lsb);
    auth_zero_bytes(mac, sizeof mac);
}

static int wifi_ensure_cfg_loaded(void)
{
    if (auth_rt == NULL)
        return 0;
    if (auth_rt->wcp_cfg_valid)
        return 1;
    uint8_t raw[P0916_WIFI_RAW_MAX + 1u];
    auth_zero_bytes(raw, sizeof raw);
    size_t raw_len = 0u;
    int loaded = wifi_read_and_unlink(raw, sizeof raw, &raw_len) &&
                 p0916_wifi_cfg_parse(raw, raw_len, &auth_rt->wcp_cfg);
    auth_zero_bytes(raw, sizeof raw);
    if (!loaded) {
        auth_zero_bytes(&auth_rt->wcp_cfg, sizeof auth_rt->wcp_cfg);
        auth_rt->wcp_cfg_valid = 0u;
        return 0;
    }
    auth_rt->wcp_cfg_valid = 1u;
    return 1;
}

static void wifi_queue_chunk(struct p0916_rfcomm_descriptor *channel)
{
    if (auth_rt == NULL || channel == NULL || auth_rt->wifi_tx_queued ||
        (__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_AUTH_WIFI) != 0u)
        return;
    unsigned capacity = p0916_rf_max_payload(channel);
    if (capacity == 0 || auth_rt->wifi_frame_sent >= auth_rt->wifi_frame_len) {
        if (capacity == 0)
            P0916_DETECT_STATUS("P0916_IAP2_WIFI_CFG_LIMIT", capacity);
        auth_rt->wifi_tx_done = 1;
        auth_zero_bytes(auth_rt->wifi_frame, sizeof auth_rt->wifi_frame);
        return;
    }
    uint16_t remaining = (uint16_t)(auth_rt->wifi_frame_len - auth_rt->wifi_frame_sent);
    uint16_t amount = remaining < capacity ? remaining : (uint16_t)capacity;
    auth_zero_bytes(&auth_rt->wifi_packet, sizeof auth_rt->wifi_packet);
    auth_rt->wifi_packet.data = auth_rt->wifi_frame + auth_rt->wifi_frame_sent;
    auth_rt->wifi_packet.length = amount;
    auth_rt->wifi_frame_sent += amount;
    auth_rt->wifi_tx_queued = 1;
    int status = p0916_rf_send(channel, &auth_rt->wifi_packet);
    if (status == 2) {
        __atomic_fetch_or(&sdk_owned, SDK_OWN_AUTH_WIFI, __ATOMIC_ACQ_REL);
    } else {
        auth_rt->wifi_tx_queued = 0;
        auth_rt->wifi_tx_done = 1;
        auth_zero_bytes(auth_rt->wifi_frame, sizeof auth_rt->wifi_frame);
        P0916_DETECT_STATUS("P0916_IAP2_WIFI_CFG_QUEUE_FAIL", status);
    }
}

static void wifi_send_config(struct p0916_rfcomm_descriptor *channel)
{
    if (auth_rt == NULL || channel == NULL || auth_rt->wifi_tx_started ||
        auth_rt->session.phase != P0916_AUTH_ACCEPTED || link_stage != LINK_AUTH_POST)
        return;
    auth_rt->wifi_tx_started = 1;

    uint32_t peer_sec = auth_peer_snapshot();
    P0916_DETECT_STATUS("P0916_BTSEC_WIFI_CFG", peer_sec);
    if (peer_sec != UINT32_C(0x02020202)) {
        (void)p0916_unlink(P0916_WIFI_CFG_PATH);
        auth_rt->wcp_cfg_valid = 0u;
        auth_zero_bytes(&auth_rt->wcp_cfg, sizeof auth_rt->wcp_cfg);
        auth_rt->wifi_tx_done = 1;
        (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_CFG_SEC_REJECT\n");
        return;
    }

    if (!wifi_ensure_cfg_loaded()) {
        auth_rt->wifi_tx_done = 1;
        (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_CFG_LOAD_FAIL\n");
        auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
        return;
    }

    uint8_t next_seq = (uint8_t)(auth_post_local_seq() + 1u);
    size_t frame_len = p0916_wifi_cfg_encode_5703(&auth_rt->wcp_cfg, next_seq, auth_peer_sequence,
                                                  LINK_CONTROL_SESSION,
                                                  auth_rt->wifi_frame, sizeof auth_rt->wifi_frame);
    P0916_DETECT_STATUS("P0916_IAP2_WIFI_CFG_SSID_LEN", auth_rt->wcp_cfg.ssid_len);
    P0916_DETECT_STATUS("P0916_IAP2_WIFI_CFG_CHANNEL", auth_rt->wcp_cfg.channel);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    uint8_t is_wcp_mode = auth_rt->wcp_cfg.has_wcp_params;
    if (frame_len == 0 || !auth_rt->wcp_cfg.has_wcp_params || auth_rt->carplay_start_sent_avail) {
        auth_zero_bytes(&auth_rt->wcp_cfg, sizeof auth_rt->wcp_cfg);
        auth_rt->wcp_cfg_valid = 0u;
    }
#else
    auth_zero_bytes(&auth_rt->wcp_cfg, sizeof auth_rt->wcp_cfg);
    auth_rt->wcp_cfg_valid = 0u;
#endif

    unsigned capacity = p0916_rf_max_payload(channel);
    if (frame_len == 0 || frame_len > link_peer_receive_limit || capacity == 0) {
        auth_zero_bytes(auth_rt->wifi_frame, sizeof auth_rt->wifi_frame);
        auth_rt->wifi_tx_done = 1;
        (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_CFG_FRAME_FAIL\n");
        auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
        return;
    }

    auth_rt->local_seq = next_seq;
    auth_rt->wifi_seq = next_seq;
    auth_rt->wifi_frame_len = (uint16_t)frame_len;
    auth_rt->wifi_frame_sent = 0;
    auth_rt->wifi_ack_deferred = 0;
    (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_CFG_TX_START\n");
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    if (is_wcp_mode) {
        (void)auth_touch_file(P0916_SI_WCP_TRIGGER_PATH);
        if (wcp_needs_server_ready() && !auth_rt->carplay_start_tx_started)
            wcp_arm_timer(auth_rt);
    }
#endif
    wifi_queue_chunk(channel);
}

#ifdef P0916_IAP2_CARPLAY_START_TRIAL
static void carplay_clear_tx_buf(struct p0916_auth_runtime *rt, int release_cfg)
{
    if (rt == NULL)
        return;
    auth_zero_bytes(rt->carplay_start_frame, sizeof rt->carplay_start_frame);
    rt->carplay_start_frame_len = 0;
    rt->carplay_start_frame_sent = 0;
    if (release_cfg) {
        auth_zero_bytes(&rt->wcp_cfg, sizeof rt->wcp_cfg);
        rt->wcp_cfg_valid = 0;
    }
}

static void carplay_queue_chunk(struct p0916_rfcomm_descriptor *channel)
{
    if (auth_rt == NULL || channel == NULL || auth_rt->carplay_start_tx_queued ||
        (__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_AUTH_START) != 0u)
        return;
    unsigned capacity = p0916_rf_max_payload(channel);
    if (capacity == 0 || auth_rt->carplay_start_frame_sent >= auth_rt->carplay_start_frame_len) {
        if (capacity == 0)
            P0916_DETECT_STATUS("P0916_IAP2_CARPLAY_START_LIMIT", capacity);
        auth_rt->carplay_start_tx_done = 1;
        carplay_clear_tx_buf(auth_rt, auth_rt->carplay_start_sent_avail && auth_rt->wifi_tx_started);
        return;
    }
    uint16_t remaining = (uint16_t)(auth_rt->carplay_start_frame_len - auth_rt->carplay_start_frame_sent);
    uint16_t amount = remaining < capacity ? remaining : (uint16_t)capacity;
    auth_zero_bytes(&auth_rt->carplay_start_packet, sizeof auth_rt->carplay_start_packet);
    auth_rt->carplay_start_packet.data = auth_rt->carplay_start_frame + auth_rt->carplay_start_frame_sent;
    auth_rt->carplay_start_packet.length = amount;
    auth_rt->carplay_start_frame_sent += amount;
    auth_rt->carplay_start_tx_queued = 1;
    int status = p0916_rf_send(channel, &auth_rt->carplay_start_packet);
    if (status == 2) {
        __atomic_fetch_or(&sdk_owned, SDK_OWN_AUTH_START, __ATOMIC_ACQ_REL);
    } else {
        auth_rt->carplay_start_tx_queued = 0;
        auth_rt->carplay_start_tx_done = 1;
        carplay_clear_tx_buf(auth_rt, auth_rt->carplay_start_sent_avail && auth_rt->wifi_tx_started);
        P0916_DETECT_STATUS("P0916_IAP2_CARPLAY_START_QUEUE_FAIL", status);
    }
}

static void carplay_send_start_session(struct p0916_rfcomm_descriptor *channel, uint8_t trigger)
{
    if (auth_rt == NULL || channel == NULL ||
        auth_rt->session.phase != P0916_AUTH_ACCEPTED || link_stage != LINK_AUTH_POST)
        return;
    if (trigger == 1u && auth_rt->carplay_start_sent_avail)
        return;
    if (trigger == 2u && (auth_rt->carplay_start_sent_sta || auth_rt->carplay_start_sent_avail))
        return;
    if (wifi_tx_busy() || (auth_rt->wifi_tx_started && !auth_rt->wifi_tx_done)) {
        auth_rt->carplay_start_trigger = trigger;
        auth_rt->carplay_start_pending = 1;
        return;
    }

    wcp_cancel_timer(auth_rt);
    auth_rt->carplay_start_pending = 0;
    auth_rt->carplay_start_tx_started = 1;
    auth_rt->carplay_start_tx_done = 0;
    auth_rt->carplay_start_sent_ok = 0;
    auth_rt->carplay_start_peer_acked = 0;
    auth_rt->carplay_start_trigger = trigger;
    if (trigger == 1u)
        auth_rt->carplay_start_sent_avail = 1u;
    else
        auth_rt->carplay_start_sent_sta = 1u;

    uint32_t peer_sec = auth_peer_snapshot();
    P0916_DETECT_STATUS("P0916_BTSEC_CARPLAY_START", peer_sec);
    if (peer_sec != UINT32_C(0x02020202)) {
        auth_rt->carplay_start_tx_done = 1;
        carplay_clear_tx_buf(auth_rt, 1);
        (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_START_SEC_REJECT\n");
        return;
    }

    const struct p0916_wifi_cfg *wcp = NULL;
    if (wifi_ensure_cfg_loaded() && auth_rt->wcp_cfg_valid)
        wcp = &auth_rt->wcp_cfg;
    uint32_t has_params = (wcp != NULL && wcp->has_wcp_params) ? 1u : 0u;
    uint8_t next_seq = (uint8_t)(auth_post_local_seq() + 1u);
    size_t frame_len = p0916_carplay_encode_4301_full(wcp, next_seq, auth_peer_sequence,
                                                      LINK_CONTROL_SESSION,
                                                      auth_rt->carplay_start_frame,
                                                      sizeof auth_rt->carplay_start_frame);
    unsigned capacity = p0916_rf_max_payload(channel);
    if (frame_len == 0 || frame_len > link_peer_receive_limit || capacity == 0) {
        auth_rt->carplay_start_tx_done = 1;
        carplay_clear_tx_buf(auth_rt, 1);
        (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_START_FRAME_FAIL\n");
        return;
    }

    auth_rt->local_seq = next_seq;
    auth_rt->carplay_start_seq = next_seq;
    auth_rt->carplay_start_frame_len = (uint16_t)frame_len;
    auth_rt->carplay_start_frame_sent = 0;
    auth_rt->wifi_ack_deferred = 0;
    P0916_DETECT_STATUS("P0916_IAP2_CARPLAY_START_TRIGGER", auth_rt->carplay_start_trigger);
    P0916_DETECT_STATUS("P0916_IAP2_CARPLAY_START_HAS_PARAMS", has_params);
    (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_START_TX_START\n");
    (void)auth_touch_file(P0916_SI_WCP_TRIGGER_PATH);
    carplay_queue_chunk(channel);
}

static int wifi_sta_ready_present(void)
{
    int fd = p0916_open64(P0916_WIFI_STA_READY_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    (void)p0916_close(fd);
    return 1;
}

static int si_screen_mode_present(void)
{
    int fd = p0916_open64(P0916_SI_WCP_LOG_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    (void)p0916_close(fd);
    return 1;
}

static int wcp_server_ready_present(void)
{
    int fd = p0916_open64(P0916_WCP_SERVER_READY_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    (void)p0916_close(fd);
    return 1;
}

static int wcp_needs_server_ready(void)
{
    return wifi_ensure_cfg_loaded() && auth_rt != NULL && auth_rt->wcp_cfg_valid &&
           auth_rt->wcp_cfg.has_wcp_params != 0u && si_screen_mode_present();
}

static int wcp_bt_release_present(void)
{
    int fd = p0916_open64(P0916_WCP_BT_RELEASE_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    (void)p0916_close(fd);
    return 1;
}

extern int p0916_me_force_disconnect_link(void *handler, void *rem_dev, uint8_t reason, int force);
extern int p0916_cmgr_register_handler(void *handler, void (*callback)(void *, uint8_t, int));
extern int p0916_cmgr_deregister_handler(void *handler);
extern int p0916_cmgr_create_data_link(void *handler, const uint8_t *bd_addr6);
extern int p0916_cmgr_remove_data_link(void *handler);
extern void *p0916_cmgr_get_remote_device(void *handler);
extern void *p0916_me_find_device(const uint8_t *addr7, int create);
extern int p0916_sdp_query(void *token, uint8_t mode);
extern int p0916_rf_open_client_channel(void *rem_dev, uint8_t server_id,
                                        struct p0916_rfcomm_descriptor *channel,
                                        uint8_t max_credit);
extern void p0916_os_lock_stack(void);
extern void p0916_os_unlock_stack(void);
extern uint8_t p0916_bt_global[];

enum {
    P0916_CLI_IDLE = 0,
    P0916_CLI_WAIT_ACL = 1,
    P0916_CLI_WAIT_SDP = 2,
    P0916_CLI_WAIT_RF = 3,
    P0916_CLI_ACTIVE = 4,
};

enum {
    P0916_CLI_MAX_PEERS = 8u,
    P0916_CLI_LAST_GRACE_TICKS = 6u,
    P0916_CLI_COOLDOWN_S1 = 15u,
    P0916_CLI_COOLDOWN_S2 = 45u,
    P0916_CLI_COOLDOWN_S3 = 150u,
    P0916_CLI_COOLDOWN_NON_IAP2 = 150u,
    P0916_CLI_MAX_EARLY_RETRIES = 2u,
};

struct p0916_cli_peer_slot {
    uint8_t valid;
    uint8_t bd6_lsb[6];
    uint8_t acl_seen;
    uint8_t auto_attempted;
    uint8_t reject_strikes;
    uint8_t early_retries;
    uint16_t cooldown_ticks;
};

struct p0916_cli_scan_entry {
    uint8_t bd6_lsb[6];
    void *rem_dev;
};

struct p0916_bt_cli_runtime {
    uint8_t sdp_tok[0xc0] __attribute__((aligned(8)));
    struct p0916_evm_timer poll_timer;
    struct p0916_evm_timer op_timer;
    void *rem_dev;
    uint8_t last_peer_lsb[6];
    uint8_t has_last_peer;
    uint8_t active_peer_lsb[6];
    uint8_t has_active_peer;
    uint8_t last_grace_ticks;
    uint8_t cmgr_registered;
    uint8_t cmgr_link_held;
    uint8_t poll_armed;
    uint8_t op_armed;
    uint8_t state;
    uint8_t boot_ticks;
    uint8_t cooldown_ticks;
    uint8_t rf_channel;
    uint8_t manual_disc_absent_ticks;
    uint8_t wired_paused;
    struct p0916_cli_peer_slot peers[P0916_CLI_MAX_PEERS];
};

static struct p0916_rfcomm_descriptor cli_rf_desc __attribute__((aligned(8)));
static uint8_t cli_cmgr[0x80] __attribute__((aligned(8)));
static struct p0916_bt_cli_runtime *cli_rt;
static struct p0916_bt_cli_runtime *cli_retiring;
static uint8_t active_is_client;
static void rfcomm_session_event(struct p0916_rfcomm_descriptor *channel,
                                 const struct p0916_rfcomm_event *event,
                                 int is_client);

/* ServiceSearchAttributeRequest for iPhone iAP2 server UUID (...deca-deaf-deca-cafe), Attr 0x0004 */
static const uint8_t sdp_iap2_query_parms[26] = {
    0x35u, 0x11u, 0x1cu,
    0x00u, 0x00u, 0x00u, 0x00u, 0xdeu, 0xcau, 0xfau, 0xdeu,
    0xdeu, 0xcau, 0xdeu, 0xafu, 0xdeu, 0xcau, 0xcau, 0xfeu,
    0x02u, 0x00u,
    0x35u, 0x03u, 0x09u, 0x00u, 0x04u,
};

static int cli_airplay_active_present(void)
{
    int fd = p0916_open64(P0916_WCP_AIRPLAY_ACTIVE_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    (void)p0916_close(fd);
    return 1;
}

static int cli_dial_req_present(void)
{
    int fd = p0916_open64(P0916_WCP_BT_DIAL_REQ_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    (void)p0916_close(fd);
    return 1;
}

static int cli_manual_disc_present(void)
{
    int fd = p0916_open64(P0916_WCP_MANUAL_DISC_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    (void)p0916_close(fd);
    return 1;
}

static int cli_wired_active_present(void)
{
    int fd = p0916_open64(P0916_WCP_WIRED_ACTIVE_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
    if (fd < 0)
        return 0;
    (void)p0916_close(fd);
    return 1;
}

static uint8_t cli_parse_sdp_rfcomm_ch(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len < 5u)
        return 0u;
    for (size_t i = 0u; i + 4u < len; ++i) {
        if (buf[i] == 0x19u && buf[i + 1u] == 0x00u && buf[i + 2u] == 0x03u &&
            buf[i + 3u] == 0x08u && buf[i + 4u] >= 1u && buf[i + 4u] <= 30u) {
            return buf[i + 4u];
        }
    }
    return 0u;
}

static void cli_cancel_op_timer(struct p0916_bt_cli_runtime *cli)
{
    if (cli != NULL && cli->op_armed) {
        cli->op_armed = 0u;
        p0916_evm_cancel_timer(&cli->op_timer, 1);
    }
}

static void cli_cancel_poll_timer(struct p0916_bt_cli_runtime *cli)
{
    if (cli != NULL && cli->poll_armed) {
        cli->poll_armed = 0u;
        p0916_evm_cancel_timer(&cli->poll_timer, 1);
    }
}

static void cli_release_cmgr_link(struct p0916_bt_cli_runtime *cli)
{
    if (cli != NULL && cli->cmgr_link_held) {
        cli->cmgr_link_held = 0u;
        (void)p0916_cmgr_remove_data_link(cli_cmgr);
    }
}

static int cli_mac_eq(const uint8_t a[6], const uint8_t b[6])
{
    for (size_t i = 0u; i < 6u; ++i) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static void cli_mac_copy(uint8_t dst[6], const uint8_t src[6])
{
    for (size_t i = 0u; i < 6u; ++i)
        dst[i] = src[i];
}

static uintptr_t cli_read_ptr(uintptr_t addr)
{
    const volatile uint8_t *p = (const volatile uint8_t *)addr;
    uintptr_t val = 0u;
    for (size_t i = 0u; i < sizeof(uintptr_t); ++i)
        val |= (uintptr_t)p[i] << (8u * i);
    return val;
}

static struct p0916_cli_peer_slot *cli_find_peer(struct p0916_bt_cli_runtime *cli,
                                                 const uint8_t lsb[6])
{
    if (cli == NULL || !p0916_bt_mac_is_valid(lsb))
        return NULL;
    for (size_t i = 0u; i < P0916_CLI_MAX_PEERS; ++i) {
        if (cli->peers[i].valid && cli_mac_eq(cli->peers[i].bd6_lsb, lsb))
            return &cli->peers[i];
    }
    return NULL;
}

static struct p0916_cli_peer_slot *cli_find_or_alloc_peer(struct p0916_bt_cli_runtime *cli,
                                                          const uint8_t lsb[6])
{
    struct p0916_cli_peer_slot *existing = cli_find_peer(cli, lsb);
    if (existing != NULL)
        return existing;
    size_t victim = P0916_CLI_MAX_PEERS;
    for (size_t i = 0u; i < P0916_CLI_MAX_PEERS; ++i) {
        if (!cli->peers[i].valid) {
            victim = i;
            break;
        }
        if (victim == P0916_CLI_MAX_PEERS && !cli->peers[i].acl_seen)
            victim = i;
    }
    if (victim == P0916_CLI_MAX_PEERS)
        victim = 0u;
    struct p0916_cli_peer_slot *slot = &cli->peers[victim];
    auth_zero_bytes(slot, sizeof *slot);
    slot->valid = 1u;
    cli_mac_copy(slot->bd6_lsb, lsb);
    return slot;
}

static void cli_penalize_active_peer(struct p0916_bt_cli_runtime *cli,
                                     uint16_t min_cd, int non_iap2)
{
    if (cli == NULL || !cli->has_active_peer)
        return;
    struct p0916_cli_peer_slot *slot = cli_find_or_alloc_peer(cli, cli->active_peer_lsb);
    if (slot == NULL)
        return;
    if (slot->reject_strikes < 3u)
        ++slot->reject_strikes;
    uint16_t cd = min_cd;
    if (non_iap2) {
        if (cd < P0916_CLI_COOLDOWN_NON_IAP2)
            cd = P0916_CLI_COOLDOWN_NON_IAP2;
    } else {
        uint16_t step = P0916_CLI_COOLDOWN_S1;
        if (slot->reject_strikes == 2u)
            step = P0916_CLI_COOLDOWN_S2;
        else if (slot->reject_strikes >= 3u)
            step = P0916_CLI_COOLDOWN_S3;
        if (cd < step)
            cd = step;
    }
    if (slot->cooldown_ticks < cd)
        slot->cooldown_ticks = cd;
}

static void cli_on_peer_authenticated(const uint8_t peer_lsb[6])
{
    if (cli_rt == NULL || !p0916_bt_mac_is_valid(peer_lsb))
        return;
    int same = cli_rt->has_last_peer && cli_mac_eq(cli_rt->last_peer_lsb, peer_lsb);
    if (!same)
        (void)p0916_unlink(P0916_AUTH_PEER_NAME_PATH);
    cli_mac_copy(cli_rt->last_peer_lsb, peer_lsb);
    cli_rt->has_last_peer = 1u;
    cli_rt->last_grace_ticks = 0u;
    struct p0916_cli_peer_slot *slot = cli_find_or_alloc_peer(cli_rt, peer_lsb);
    if (slot != NULL) {
        slot->reject_strikes = 0u;
        slot->early_retries = 0u;
        slot->cooldown_ticks = 0u;
    }
}

static void cli_load_last_peer(struct p0916_bt_cli_runtime *cli)
{
    if (cli == NULL || cli->has_last_peer)
        return;
#ifdef P0916_EXPECTED_PEER_FIXED
    for (size_t i = 0u; i < 6u; ++i)
        cli->last_peer_lsb[i] = p0916_expected_peer[5u - i];
    if (p0916_bt_mac_is_valid(cli->last_peer_lsb))
        cli->has_last_peer = 1u;
#else
    uint8_t msb[6] = {0};
    if (auth_read_exact(P0916_LAST_BT_PEER_PATH, msb, sizeof msb) && p0916_bt_mac_is_valid(msb)) {
        for (size_t i = 0u; i < 6u; ++i)
            cli->last_peer_lsb[i] = msb[5u - i];
        cli->has_last_peer = 1u;
    }
    auth_zero_bytes(msb, sizeof msb);
#endif
}

static size_t cli_scan_connected_peers(struct p0916_cli_scan_entry out[P0916_CLI_MAX_PEERS])
{
    size_t count = 0u;
    const uintptr_t head = (uintptr_t)(p0916_bt_global + 0xd00u);
    p0916_os_lock_stack();
    uintptr_t cur = cli_read_ptr(head);
    for (unsigned guard = 0u; guard < 64u && cur != 0u && cur != head && count < P0916_CLI_MAX_PEERS; ++guard) {
        uintptr_t rp = cli_read_ptr(cur + 0x2cu);
        if (rp != 0u) {
            const volatile uint8_t *rem = (const volatile uint8_t *)rp;
            if (rem[0x0cu] == 1u && rem[0x26u] == 3u &&
                rem[0xeeu] == 2u && rem[0xefu] == 2u && rem[0xf0u] == 2u) {
                uint8_t lsb[6];
                for (size_t i = 0u; i < 6u; ++i)
                    lsb[i] = rem[0x0du + i];
                if (p0916_bt_mac_is_valid(lsb)) {
                    int dup = 0;
                    for (size_t k = 0u; k < count; ++k) {
                        if (cli_mac_eq(out[k].bd6_lsb, lsb)) {
                            dup = 1;
                            break;
                        }
                    }
                    if (!dup) {
                        cli_mac_copy(out[count].bd6_lsb, lsb);
                        out[count].rem_dev = (void *)(uintptr_t)rp;
                        ++count;
                    }
                }
            }
        }
        cur = cli_read_ptr(cur);
    }
    p0916_os_unlock_stack();
    return count;
}

static void cli_fail_to_idle(struct p0916_bt_cli_runtime *cli, uint8_t cooldown)
{
    if (cli == NULL)
        return;
    cli_cancel_op_timer(cli);
    cli->rem_dev = NULL;
    cli->rf_channel = 0u;
    cli->has_active_peer = 0u;
    cli->state = P0916_CLI_IDLE;
    if (cli->cooldown_ticks < cooldown)
        cli->cooldown_ticks = cooldown;
    cli_release_cmgr_link(cli);
}

static void cli_on_op_timeout_evm(struct p0916_evm_timer *timer)
{
    if (__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE))
        return;
    struct p0916_bt_cli_runtime *cli = timer != NULL ? timer->context : NULL;
    if (cli == NULL || cli != cli_rt)
        return;
    cli->op_armed = 0u;
    if (cli->state == P0916_CLI_IDLE || cli->state == P0916_CLI_ACTIVE)
        return;
    P0916_DETECT_STATUS("P0916_CLI_OP_TIMEOUT", cli->state);
    if (cli->state == P0916_CLI_WAIT_RF)
        (void)p0916_rf_disconnect(&cli_rf_desc);
    cli_penalize_active_peer(cli, P0916_CLI_COOLDOWN_S1, 0);
    cli_fail_to_idle(cli, 4u);
}

static void cli_arm_op_timer(struct p0916_bt_cli_runtime *cli, uint32_t ms)
{
    if (cli == NULL)
        return;
    cli_cancel_op_timer(cli);
    auth_zero_bytes(&cli->op_timer, sizeof cli->op_timer);
    cli->op_timer.context = cli;
    cli->op_timer.func = cli_on_op_timeout_evm;
    cli->op_armed = 1u;
    p0916_evm_start_timer(&cli->op_timer, ms, 1);
}

static void cli_rf_cb(struct p0916_rfcomm_descriptor *channel, const struct p0916_rfcomm_event *event)
{
    if (channel != &cli_rf_desc || event == NULL)
        return;
    const struct p0916_rf_data_event *data_event = (const struct p0916_rf_data_event *)event;
    if (event->code == 6u) {
        sdk_release_tx_packet(data_event->data);
    } else if (event->code == 4u || (event->code == 2u && data_event->status != 0u)) {
        __atomic_fetch_and(&sdk_owned, ~SDK_OWN_RF_DESC, __ATOMIC_ACQ_REL);
    }
    if (__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE)) {
        try_reclaim_stopped_resources();
        return;
    }
    if (cli_rt == NULL)
        return;
    if (event->code == 2u) {
        cli_cancel_op_timer(cli_rt);
        if (data_event->status != 0u || __atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE)) {
            P0916_DETECT_STATUS("P0916_CLI_RF_OPEN_FAIL", data_event->status);
            cli_penalize_active_peer(cli_rt, P0916_CLI_COOLDOWN_S1, 0);
            cli_fail_to_idle(cli_rt, 4u);
            return;
        }
        unsigned expected = CONNECTION_READY;
        if (!__atomic_compare_exchange_n(&connection_state, &expected, CONNECTION_CLAIMED, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            (void)P0916_TRIAL_LOG("P0916_CLI_RF_OPEN_ABORT\n");
            (void)p0916_rf_disconnect(channel);
            cli_fail_to_idle(cli_rt, 4u);
            return;
        }
        cli_rt->state = P0916_CLI_ACTIVE;
        active_is_client = 1u;
        (void)P0916_TRIAL_LOG("P0916_CLI_RF_OPEN\n");
        rfcomm_session_event(channel, event, 1);
        return;
    }
    if (event->code == 4u) {
        cli_cancel_op_timer(cli_rt);
        if (cli_rt->state == P0916_CLI_ACTIVE) {
            if (cli_rt->has_active_peer) {
                struct p0916_cli_peer_slot *slot = cli_find_peer(cli_rt, cli_rt->active_peer_lsb);
                if (slot != NULL) {
                    uint16_t min_cd = 3u;
                    if (link_stage >= LINK_DETECT && link_stage < LINK_AUTH_POST &&
                        slot->early_retries < P0916_CLI_MAX_EARLY_RETRIES) {
                        ++slot->early_retries;
                        slot->auto_attempted = 0u;
                        min_cd = (slot->early_retries == 1u) ? 3u : 8u;
                        P0916_DETECT_STATUS("P0916_CLI_EARLY_RETRY", slot->early_retries);
                    }
                    if (slot->cooldown_ticks < min_cd)
                        slot->cooldown_ticks = min_cd;
                }
            }
            cli_rt->has_active_peer = 0u;
            cli_rt->state = P0916_CLI_IDLE;
            cli_rt->rem_dev = NULL;
            cli_rt->rf_channel = 0u;
            active_is_client = 0u;
            cli_release_cmgr_link(cli_rt);
            if (cli_rt->cooldown_ticks < 3u)
                cli_rt->cooldown_ticks = 3u;
            rfcomm_session_event(channel, event, 1);
        } else {
            P0916_DETECT_STATUS("P0916_CLI_RF_WAIT_CLOSED", data_event->status);
            cli_penalize_active_peer(cli_rt, P0916_CLI_COOLDOWN_S1, 0);
            cli_fail_to_idle(cli_rt, 4u);
        }
        return;
    }
    if (cli_rt->state == P0916_CLI_ACTIVE &&
        __atomic_load_n(&connection_state, __ATOMIC_ACQUIRE) == CONNECTION_CLAIMED) {
        rfcomm_session_event(channel, event, 1);
    }
}

static void cli_sdp_cb(const void *event_raw)
{
    if (event_raw == NULL)
        return;
    const uint8_t *ev = (const uint8_t *)event_raw;
    uint8_t etype = ev[0];
    if (etype == 0x46u || etype == 0x47u || etype == 0x48u)
        __atomic_fetch_and(&sdk_owned, ~SDK_OWN_SDP_TOK, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE)) {
        try_reclaim_stopped_resources();
        return;
    }
    if (cli_rt == NULL || cli_rt->state != P0916_CLI_WAIT_SDP)
        return;
    if (etype == 0x46u) {
        cli_cancel_op_timer(cli_rt);
        const uint8_t *tok = NULL;
        const uint8_t *results = NULL;
        uint16_t rlen = 0u;
        for (size_t i = 0u; i < sizeof tok; ++i)
            ((uint8_t *)&tok)[i] = ev[8u + i];
        if (tok != NULL) {
            for (size_t i = 0u; i < sizeof results; ++i)
                ((uint8_t *)&results)[i] = tok[0x30u + i];
            rlen = (uint16_t)tok[0x34u] | ((uint16_t)tok[0x35u] << 8);
        }
        uint8_t ch = cli_parse_sdp_rfcomm_ch(results, rlen);
        P0916_DETECT_STATUS("P0916_CLI_SDP_CH", ch);
        if (ch < 1u || ch > 30u || cli_rt->rem_dev == NULL ||
            __atomic_load_n(&connection_state, __ATOMIC_ACQUIRE) != CONNECTION_READY) {
            if (ch == 0u) {
                (void)P0916_TRIAL_LOG("P0916_CLI_PEER_NON_IAP2\n");
                cli_penalize_active_peer(cli_rt, P0916_CLI_COOLDOWN_NON_IAP2, 1);
                cli_fail_to_idle(cli_rt, 0u);
            } else {
                cli_penalize_active_peer(cli_rt, P0916_CLI_COOLDOWN_S1, 0);
                cli_fail_to_idle(cli_rt, 4u);
            }
            return;
        }
        if ((__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_RF_DESC) != 0u) {
            (void)P0916_TRIAL_LOG("P0916_CLI_RF_BUSY\n");
            cli_fail_to_idle(cli_rt, 2u);
            return;
        }
        auth_zero_bytes(&cli_rf_desc, sizeof cli_rf_desc);
        cli_rf_desc.callback = cli_rf_cb;
        cli_rf_desc.mtu = 990u;
        cli_rf_desc.priority = 0u;
        cli_rt->rf_channel = ch;
        cli_rt->state = P0916_CLI_WAIT_RF;
        cli_arm_op_timer(cli_rt, 10000u);
        int rc = p0916_rf_open_client_channel(cli_rt->rem_dev, ch, &cli_rf_desc, 7u);
        P0916_DETECT_STATUS("P0916_CLI_RF_OPEN_REQ", rc);
        if (rc == 0 || rc == 2)
            __atomic_fetch_or(&sdk_owned, SDK_OWN_RF_DESC, __ATOMIC_ACQ_REL);
        if (rc != 2) {
            cli_penalize_active_peer(cli_rt, P0916_CLI_COOLDOWN_S1, 0);
            cli_fail_to_idle(cli_rt, 4u);
        }
        return;
    }
    if (etype == 0x47u || etype == 0x48u) {
        P0916_DETECT_STATUS("P0916_CLI_SDP_ERR", etype);
        cli_penalize_active_peer(cli_rt, P0916_CLI_COOLDOWN_NON_IAP2, 1);
        cli_fail_to_idle(cli_rt, 0u);
    }
}

static void cli_start_sdp(struct p0916_bt_cli_runtime *cli, void *rem_dev)
{
    if (cli == NULL || rem_dev == NULL) {
        cli_fail_to_idle(cli, 4u);
        return;
    }
    if ((__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_SDP_TOK) != 0u) {
        cli_fail_to_idle(cli, 2u);
        return;
    }
    auth_zero_bytes(cli->sdp_tok, sizeof cli->sdp_tok);
    uintptr_t p_rem = (uintptr_t)rem_dev;
    uintptr_t p_parms = (uintptr_t)sdp_iap2_query_parms;
    uintptr_t p_cb = (uintptr_t)(const void *)cli_sdp_cb;
    for (size_t i = 0u; i < sizeof(uintptr_t); ++i) {
        cli->sdp_tok[0x08u + i] = (uint8_t)(p_rem >> (8u * i));
        cli->sdp_tok[0x10u + i] = (uint8_t)(p_parms >> (8u * i));
        cli->sdp_tok[0x18u + i] = (uint8_t)(p_cb >> (8u * i));
    }
    cli->sdp_tok[0x0cu] = 6u; /* BSQT_SERVICE_SEARCH_ATTRIBUTE_REQUEST */
    cli->sdp_tok[0x14u] = (uint8_t)(sizeof sdp_iap2_query_parms & 0xffu);
    cli->sdp_tok[0x15u] = (uint8_t)(sizeof sdp_iap2_query_parms >> 8);
    cli->rem_dev = rem_dev;
    cli->state = P0916_CLI_WAIT_SDP;
    cli_arm_op_timer(cli, 10000u);
    int rc = p0916_sdp_query(cli->sdp_tok, 0u);
    P0916_DETECT_STATUS("P0916_CLI_SDP_QUERY", rc);
    if (rc == 2)
        __atomic_fetch_or(&sdk_owned, SDK_OWN_SDP_TOK, __ATOMIC_ACQ_REL);
    if (rc != 2)
        cli_fail_to_idle(cli, 4u);
}

static void cli_cmgr_cb(void *handler, uint8_t event, int status)
{
    if (handler != cli_cmgr)
        return;
    if (__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE)) {
        try_reclaim_stopped_resources();
        return;
    }
    if (cli_rt == NULL)
        return;
    if (cli_rt->state == P0916_CLI_WAIT_ACL && event == 1u) {
        cli_cancel_op_timer(cli_rt);
        if (status == 0) {
            void *rem_dev = p0916_cmgr_get_remote_device(cli_cmgr);
            if (rem_dev != NULL) {
                cli_start_sdp(cli_rt, rem_dev);
                return;
            }
        }
        P0916_DETECT_STATUS("P0916_CLI_ACL_FAIL", status);
        cli_penalize_active_peer(cli_rt, P0916_CLI_COOLDOWN_S1, 0);
        cli_fail_to_idle(cli_rt, 4u);
        return;
    }
    if (event == 3u || event == 5u) {
        cli_rt->cmgr_link_held = 0u;
        if (cli_rt->state == P0916_CLI_WAIT_ACL) {
            P0916_DETECT_STATUS("P0916_CLI_ACL_DISC", event);
            cli_penalize_active_peer(cli_rt, P0916_CLI_COOLDOWN_S1, 0);
            cli_fail_to_idle(cli_rt, 4u);
        }
    }
}

static void cli_arm_poll_timer(struct p0916_bt_cli_runtime *cli, uint32_t ms);

static void cli_begin_peer_sdp(struct p0916_bt_cli_runtime *cli,
                               const struct p0916_cli_scan_entry *entry)
{
    if (cli == NULL || entry == NULL || entry->rem_dev == NULL)
        return;
    cli_mac_copy(cli->active_peer_lsb, entry->bd6_lsb);
    cli->has_active_peer = 1u;
    cli->last_grace_ticks = 0u;
    cli_start_sdp(cli, entry->rem_dev);
}

static void cli_on_poll_evm(struct p0916_evm_timer *timer)
{
    if (__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE))
        return;
    struct p0916_bt_cli_runtime *cli = timer != NULL ? timer->context : NULL;
    if (cli == NULL || cli != cli_rt)
        return;
    cli->poll_armed = 0u;
    cli_arm_poll_timer(cli, 2000u);

    if (!local_bt_valid)
        (void)refresh_local_bt_mac();
    if (!cli->has_last_peer)
        cli_load_last_peer(cli);

    if (cli->cooldown_ticks > 0u)
        --cli->cooldown_ticks;
    for (size_t i = 0u; i < P0916_CLI_MAX_PEERS; ++i) {
        if (cli->peers[i].valid && cli->peers[i].cooldown_ticks > 0u)
            --cli->peers[i].cooldown_ticks;
    }

    int has_dial_req = cli_dial_req_present();
    int airplay_active = cli_airplay_active_present();
    int wired_active = cli_wired_active_present();
    if (__atomic_load_n(&connection_state, __ATOMIC_ACQUIRE) != CONNECTION_READY) {
        if (has_dial_req) {
            if (!airplay_active && auth_rt != NULL && link_stage == LINK_AUTH_POST &&
                auth_rt->carplay_start_tx_done && auth_rt->carplay_start_sent_ok &&
                !auth_rt->bt_release_sent && auth_rt->bt_release_ticks >= 5u &&
                auth_rt->channel != NULL) {
                auth_rt->bt_release_sent = 1u;
                (void)P0916_TRIAL_LOG("P0916_CLI_DIAL_BREAK_STALE\n");
                (void)p0916_rf_disconnect(auth_rt->channel);
                return;
            }
            (void)p0916_unlink(P0916_WCP_BT_DIAL_REQ_PATH);
        }
        return;
    }
    if (cli->state != P0916_CLI_IDLE)
        return;

    if (wired_active) {
        if (!cli->wired_paused) {
            cli->wired_paused = 1u;
            (void)P0916_TRIAL_LOG("P0916_CLI_WIRED_PAUSED\n");
        }
        if (has_dial_req)
            (void)p0916_unlink(P0916_WCP_BT_DIAL_REQ_PATH);
        return;
    }
    if (cli->wired_paused) {
        cli->wired_paused = 0u;
        for (size_t i = 0u; i < P0916_CLI_MAX_PEERS; ++i) {
            if (cli->peers[i].valid) {
                cli->peers[i].auto_attempted = 0u;
                cli->peers[i].reject_strikes = 0u;
                cli->peers[i].early_retries = 0u;
                cli->peers[i].cooldown_ticks = 0u;
            }
        }
        cli->last_grace_ticks = 0u;
        cli->cooldown_ticks = 2u;
        (void)P0916_TRIAL_LOG("P0916_CLI_WIRED_RESUMED\n");
        if (has_dial_req)
            (void)p0916_unlink(P0916_WCP_BT_DIAL_REQ_PATH);
        return;
    }

    struct p0916_cli_scan_entry scan[P0916_CLI_MAX_PEERS];
    size_t n_conn = cli_scan_connected_peers(scan);

    for (size_t i = 0u; i < P0916_CLI_MAX_PEERS; ++i)
        cli->peers[i].acl_seen = 0u;
    for (size_t k = 0u; k < n_conn; ++k) {
        struct p0916_cli_peer_slot *slot = cli_find_or_alloc_peer(cli, scan[k].bd6_lsb);
        if (slot != NULL)
            slot->acl_seen = 1u;
    }
    for (size_t i = 0u; i < P0916_CLI_MAX_PEERS; ++i) {
        if (cli->peers[i].valid && !cli->peers[i].acl_seen) {
            cli->peers[i].auto_attempted = 0u;
            cli->peers[i].early_retries = 0u;
        }
    }

    int manual_disc = cli_manual_disc_present();
    if (manual_disc) {
        if (n_conn == 0u) {
            if (cli->manual_disc_absent_ticks < 255u)
                ++cli->manual_disc_absent_ticks;
            if (cli->manual_disc_absent_ticks >= 15u) {
                (void)p0916_unlink(P0916_WCP_MANUAL_DISC_PATH);
                manual_disc = 0;
                cli->manual_disc_absent_ticks = 0u;
            }
        } else {
            cli->manual_disc_absent_ticks = 0u;
        }
    } else {
        cli->manual_disc_absent_ticks = 0u;
    }

    const struct p0916_cli_scan_entry *last_conn = NULL;
    if (cli->has_last_peer) {
        for (size_t k = 0u; k < n_conn; ++k) {
            if (cli_mac_eq(scan[k].bd6_lsb, cli->last_peer_lsb)) {
                last_conn = &scan[k];
                break;
            }
        }
    }

    if (has_dial_req) {
        (void)p0916_unlink(P0916_WCP_BT_DIAL_REQ_PATH);
        (void)p0916_unlink(P0916_WCP_MANUAL_DISC_PATH);
        cli->manual_disc_absent_ticks = 0u;
        if (airplay_active)
            return;
        cli->cooldown_ticks = 0u;
        cli->last_grace_ticks = 0u;
        for (size_t i = 0u; i < P0916_CLI_MAX_PEERS; ++i) {
            if (cli->peers[i].valid) {
                cli->peers[i].cooldown_ticks = 0u;
                cli->peers[i].auto_attempted = 0u;
                cli->peers[i].early_retries = 0u;
            }
        }
        (void)P0916_TRIAL_LOG("P0916_CLI_DIAL_REQ\n");
        if (last_conn != NULL) {
            struct p0916_cli_peer_slot *slot = cli_find_or_alloc_peer(cli, last_conn->bd6_lsb);
            if (slot != NULL)
                slot->auto_attempted = 1u;
            cli_begin_peer_sdp(cli, last_conn);
            return;
        }
        if (n_conn > 0u) {
            size_t best_k = 0u;
            uint8_t best_strikes = 255u;
            for (size_t k = 0u; k < n_conn; ++k) {
                struct p0916_cli_peer_slot *slot = cli_find_peer(cli, scan[k].bd6_lsb);
                uint8_t st = slot != NULL ? slot->reject_strikes : 0u;
                if (st < best_strikes) {
                    best_strikes = st;
                    best_k = k;
                }
            }
            struct p0916_cli_peer_slot *slot = cli_find_or_alloc_peer(cli, scan[best_k].bd6_lsb);
            if (slot != NULL)
                slot->auto_attempted = 1u;
            cli_begin_peer_sdp(cli, &scan[best_k]);
            return;
        }
        if (cli->has_last_peer) {
            cli_mac_copy(cli->active_peer_lsb, cli->last_peer_lsb);
            cli->has_active_peer = 1u;
            int crc = p0916_cmgr_create_data_link(cli_cmgr, cli->last_peer_lsb);
            P0916_DETECT_STATUS("P0916_CLI_CMGR_CREATE", crc);
            if (crc == 0) {
                cli->cmgr_link_held = 1u;
                void *linked = p0916_cmgr_get_remote_device(cli_cmgr);
                cli_start_sdp(cli, linked);
            } else if (crc == 2) {
                cli->cmgr_link_held = 1u;
                cli->state = P0916_CLI_WAIT_ACL;
                cli_arm_op_timer(cli, 10000u);
            } else {
                cli->cooldown_ticks = 3u;
                cli->has_active_peer = 0u;
            }
        }
        return;
    }

    if (cli->boot_ticks < 2u) {
        ++cli->boot_ticks;
        return;
    }
    if (airplay_active || manual_disc || cli->cooldown_ticks != 0u)
        return;

    if (last_conn != NULL) {
        cli->last_grace_ticks = 0u;
        struct p0916_cli_peer_slot *slot = cli_find_or_alloc_peer(cli, last_conn->bd6_lsb);
        if (slot != NULL && !slot->auto_attempted && slot->cooldown_ticks == 0u) {
            slot->auto_attempted = 1u;
            (void)P0916_TRIAL_LOG("P0916_CLI_AUTO_START\n");
            cli_begin_peer_sdp(cli, last_conn);
            return;
        }
    }

    const struct p0916_cli_scan_entry *alt_conn = NULL;
    for (size_t k = 0u; k < n_conn; ++k) {
        if (cli->has_last_peer && cli_mac_eq(scan[k].bd6_lsb, cli->last_peer_lsb))
            continue;
        struct p0916_cli_peer_slot *slot = cli_find_or_alloc_peer(cli, scan[k].bd6_lsb);
        if (slot != NULL && !slot->auto_attempted && slot->cooldown_ticks == 0u) {
            alt_conn = &scan[k];
            break;
        }
    }
    if (alt_conn == NULL) {
        cli->last_grace_ticks = 0u;
        return;
    }
    if (cli->has_last_peer && last_conn == NULL && cli->last_grace_ticks < P0916_CLI_LAST_GRACE_TICKS) {
        ++cli->last_grace_ticks;
        if (cli->last_grace_ticks == 1u)
            (void)P0916_TRIAL_LOG("P0916_CLI_WAIT_LAST_GRACE\n");
        return;
    }
    struct p0916_cli_peer_slot *slot = cli_find_or_alloc_peer(cli, alt_conn->bd6_lsb);
    if (slot != NULL)
        slot->auto_attempted = 1u;
    (void)P0916_TRIAL_LOG("P0916_CLI_AUTO_START\n");
    cli_begin_peer_sdp(cli, alt_conn);
}

static void cli_arm_poll_timer(struct p0916_bt_cli_runtime *cli, uint32_t ms)
{
    if (cli == NULL || cli->poll_armed)
        return;
    auth_zero_bytes(&cli->poll_timer, sizeof cli->poll_timer);
    cli->poll_timer.context = cli;
    cli->poll_timer.func = cli_on_poll_evm;
    cli->poll_armed = 1u;
    p0916_evm_start_timer(&cli->poll_timer, ms, 1);
}

static void cli_init(void)
{
    if (cli_rt != NULL)
        return;
    struct p0916_bt_cli_runtime *cli = p0916_malloc(sizeof *cli);
    if (cli == NULL) {
        (void)P0916_TRIAL_LOG("P0916_CLI_ALLOC_FAIL\n");
        return;
    }
    if ((__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_CMGR) != 0u) {
        (void)P0916_TRIAL_LOG("P0916_CLI_CMGR_BUSY\n");
        p0916_free(cli);
        return;
    }
    auth_zero_bytes(cli, sizeof *cli);
    auth_zero_bytes(cli_cmgr, sizeof cli_cmgr);
    cli_load_last_peer(cli);
    cli_rt = cli;
    int rc = p0916_cmgr_register_handler(cli_cmgr, cli_cmgr_cb);
    P0916_DETECT_STATUS("P0916_CLI_CMGR_REG", rc);
    if (rc == 0) {
        __atomic_fetch_or(&sdk_owned, SDK_OWN_CMGR, __ATOMIC_ACQ_REL);
        cli->cmgr_registered = 1u;
        cli_arm_poll_timer(cli, 2000u);
    } else {
        auth_zero_bytes(cli, sizeof *cli);
        cli_rt = NULL;
        p0916_free(cli);
    }
}

static void cli_shutdown(void)
{
    struct p0916_bt_cli_runtime *cli = cli_rt;
    (void)p0916_unlink(P0916_WCP_BT_DIAL_REQ_PATH);
    (void)p0916_unlink(P0916_WCP_MANUAL_DISC_PATH);
    if (cli == NULL)
        return;
    cli_cancel_poll_timer(cli);
    cli_cancel_op_timer(cli);
    if ((__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_RF_DESC) != 0u)
        (void)p0916_rf_disconnect(&cli_rf_desc);
    cli_release_cmgr_link(cli);
    if (cli->cmgr_registered) {
        int drc = p0916_cmgr_deregister_handler(cli_cmgr);
        cli->cmgr_registered = 0u;
        if (drc == 0)
            __atomic_fetch_and(&sdk_owned, ~SDK_OWN_CMGR, __ATOMIC_ACQ_REL);
    }
    cli_rt = NULL;
    active_is_client = 0u;
    cli_retiring = cli;
    try_reclaim_stopped_resources();
}

static void wcp_try_bt_release(struct p0916_auth_runtime *rt)
{
    if (rt == NULL || rt->channel == NULL || rt->bt_release_sent || link_stage != LINK_AUTH_POST)
        return;
    if (!wcp_bt_release_present())
        return;
    if (wifi_tx_busy()) {
        wcp_arm_timer(rt);
        return;
    }
    (void)p0916_unlink(P0916_WCP_BT_RELEASE_PATH);
    rt->bt_release_sent = 1u;
    rt->carplay_start_peer_acked = 1u;
    void *rem_dev = (void *)(uintptr_t)auth_peer;
    int rc = p0916_rf_disconnect(rt->channel);
    P0916_DETECT_STATUS("P0916_IAP2_BT_RELEASE_DISC", rc);
    if (rem_dev != NULL) {
        int acl_rc = p0916_me_force_disconnect_link(NULL, rem_dev, 0x13u, 1);
        P0916_DETECT_STATUS("P0916_IAP2_BT_ACL_DISC", acl_rc);
    }
}

static void wcp_on_timer_evm(struct p0916_evm_timer *timer);

static void wcp_arm_timer(struct p0916_auth_runtime *rt)
{
    if (rt == NULL || rt->wcp_timer_armed || link_stage != LINK_AUTH_POST)
        return;
    if (!rt->carplay_start_tx_started) {
        if (rt->wcp_timer_ticks >= 45u)
            return;
    } else {
        if (!rt->carplay_start_sent_ok || rt->bt_release_sent || rt->bt_release_ticks >= 60u)
            return;
    }
    auth_zero_bytes(&rt->wcp_timer, sizeof rt->wcp_timer);
    rt->wcp_timer.context = rt;
    rt->wcp_timer.func = wcp_on_timer_evm;
    rt->wcp_timer_armed = 1;
    p0916_evm_start_timer(&rt->wcp_timer, 1000u, 1);
}

static void wcp_on_timer_evm(struct p0916_evm_timer *timer)
{
    if (__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE))
        return;
    struct p0916_auth_runtime *rt = timer != NULL ? timer->context : NULL;
    if (rt == NULL || rt != auth_rt)
        return;
    rt->wcp_timer_armed = 0;
    if (rt->session.phase != P0916_AUTH_ACCEPTED || link_stage != LINK_AUTH_POST)
        return;
    if (rt->carplay_start_tx_started) {
        if (rt->bt_release_sent)
            return;
        if (rt->carplay_start_tx_done && rt->carplay_start_sent_ok) {
            if (wcp_bt_release_present()) {
                wcp_try_bt_release(rt);
                return;
            }
            ++rt->bt_release_ticks;
            int ap_active = cli_airplay_active_present();
            if (((!ap_active && rt->bt_release_ticks >= 12u) || rt->bt_release_ticks >= 60u) &&
                rt->channel != NULL) {
                rt->bt_release_sent = 1u;
                (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_START_TIMEOUT\n");
                (void)p0916_rf_disconnect(rt->channel);
                return;
            }
            wcp_arm_timer(rt);
        }
        return;
    }
    ++rt->wcp_timer_ticks;
    if (rt->carplay_start_pending) {
        carplay_send_start_session(rt->channel, rt->carplay_start_trigger);
        return;
    }
    if (wcp_needs_server_ready()) {
        if (rt->wcp_available && wcp_server_ready_present()) {
            if (rt->wcp_avail_seen) {
                carplay_send_start_session(rt->channel, 1u);
                return;
            }
            if (active_is_client && wifi_sta_ready_present()) {
                ++rt->wcp_sta_ready_ticks;
                if (rt->wcp_sta_ready_ticks == 1u)
                    (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_STA_READY\n");
                if (rt->wcp_sta_ready_ticks >= 4u) {
                    carplay_send_start_session(rt->channel, 2u);
                    return;
                }
            }
        }
    } else if (active_is_client && rt->wcp_available && wifi_sta_ready_present()) {
        ++rt->wcp_sta_ready_ticks;
        if (rt->wcp_sta_ready_ticks == 1u)
            (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_STA_READY\n");
        if (rt->wcp_sta_ready_ticks >= 4u) {
            carplay_send_start_session(rt->channel, 2u);
            return;
        }
    }
    if (rt->wcp_timer_ticks >= 45u) {
        if (!cli_airplay_active_present() && rt->channel != NULL) {
            (void)P0916_TRIAL_LOG("P0916_IAP2_WAIT_TIMEOUT\n");
            (void)p0916_rf_disconnect(rt->channel);
        }
        return;
    }
    wcp_arm_timer(rt);
}
#endif
#endif

static void auth_queue_resp_chunk(struct p0916_rfcomm_descriptor *channel)
{
    if (auth_rt == NULL || channel == NULL ||
        (__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_AUTH_RESP) != 0u)
        return;
    unsigned capacity = p0916_rf_max_payload(channel);
    const uint8_t *chunk = NULL;
    size_t amount = p0916_auth_tx_next(&auth_rt->tx, &auth_rt->session, auth_rt->token, capacity, &chunk);
    if (amount == 0 || chunk == NULL) {
        if (auth_rt->session.phase == P0916_AUTH_FAILED) {
            P0916_DETECT_STATUS("P0916_IAP2_AUTH_RESP_LIMIT", capacity);
            link_stage = LINK_DONE;
        }
        return;
    }
    auth_zero_bytes(&auth_rt->resp_packet, sizeof auth_rt->resp_packet);
    auth_rt->resp_packet.data = (uint8_t *)chunk;
    auth_rt->resp_packet.length = (uint16_t)amount;
    auth_rt->resp_inflight_ptr = chunk;
    auth_rt->resp_tx_queued = 1;
    int status = p0916_rf_send(channel, &auth_rt->resp_packet);
    if (status == 2) {
        __atomic_fetch_or(&sdk_owned, SDK_OWN_AUTH_RESP, __ATOMIC_ACQ_REL);
    } else {
        auth_rt->resp_tx_queued = 0;
        p0916_auth_tx_complete(&auth_rt->tx, &auth_rt->session, auth_rt->token, chunk, 0);
        auth_rt->resp_inflight_ptr = NULL;
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_RESP_QUEUE_FAIL", status);
        link_stage = LINK_DONE;
    }
}

static void auth_on_timeout_evm(struct p0916_evm_timer *timer)
{
    struct p0916_auth_runtime *rt = timer != NULL ? timer->context : NULL;
    if (rt == NULL || rt != auth_rt)
        return;
    rt->timer_armed = 0;
    if (rt->worker_collected || rt->session.phase != P0916_AUTH_SIGNING)
        return;
    (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_SIGN_TIMEOUT\n");
    __atomic_store_n(&rt->worker_cancel, 1, __ATOMIC_RELEASE);
    p0916_auth_close(&rt->session, rt->token);
    link_stage = LINK_DONE;
}

static void auth_on_worker_evm(struct p0916_evm_task *task)
{
    struct p0916_auth_runtime *rt = task != NULL ? task->context : NULL;
    if (rt == NULL || (rt != auth_rt && rt != auth_retiring))
        return;
    __atomic_fetch_and(&sdk_owned, ~SDK_OWN_AUTH_EVM, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE)) {
        rt->worker_collected = 1;
        if (rt->worker_started && !rt->worker_joined) {
            (void)p0916_pthread_join(rt->worker_tid, NULL);
            rt->worker_joined = 1;
        }
        auth_zero_bytes(rt->signature.bytes, sizeof rt->signature.bytes);
        try_reclaim_stopped_resources();
        return;
    }
    if (rt != auth_rt || rt->worker_collected ||
        !__atomic_load_n(&rt->worker_ready, __ATOMIC_ACQUIRE))
        return;
    rt->worker_collected = 1;
    auth_cancel_timer(rt);
    if (rt->worker_started && !rt->worker_joined) {
        (void)p0916_pthread_join(rt->worker_tid, NULL);
        rt->worker_joined = 1;
    }
    P0916_DETECT_STATUS("P0916_IAP2_AUTH_SIGN_DONE", rt->worker_status);
    P0916_DETECT_STATUS("P0916_IAP2_AUTH_SIGN_BYTES", rt->worker_sig_bytes);

    if (rt->session.generation != rt->token || rt->session.phase != P0916_AUTH_SIGNING ||
        link_stage != LINK_AUTH_SIGNING) {
        auth_zero_bytes(rt->signature.bytes, sizeof rt->signature.bytes);
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_WORKER_DRAINED\n");
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        if (link_stage == LINK_IDLE && !__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&connection_state, __ATOMIC_ACQUIRE) == CONNECTION_CLAIMED) {
            __atomic_store_n(&connection_state, CONNECTION_READY, __ATOMIC_RELEASE);
            (void)P0916_TRIAL_LOG("P0916_RF_REARMED\n");
        }
#endif
        return;
    }

    uint32_t peer_sec = auth_peer_snapshot();
    P0916_DETECT_STATUS("P0916_BTSEC_RESPONSE", peer_sec);
    int secure = (peer_sec == UINT32_C(0x02020202));
    uint8_t message[P0916_AUTH_RESPONSE_SIZE];
    size_t msg_len = p0916_auth_response(&rt->session, &rt->signature, rt->worker_ok, secure,
                                         message, sizeof message);
    auth_zero_bytes(rt->signature.bytes, sizeof rt->signature.bytes);
    if (msg_len != P0916_AUTH_RESPONSE_SIZE) {
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_RESP_ABORT", rt->worker_ok ? (secure ? 3 : 2) : 1);
        auth_zero_bytes(message, sizeof message);
        link_stage = LINK_DONE;
        return;
    }
    if (!p0916_auth_tx_begin(&rt->tx, &rt->session, rt->token,
                             (uint8_t)(LINK_SEQUENCE + 3), auth_peer_sequence,
                             LINK_CONTROL_SESSION, link_peer_receive_limit,
                             message, msg_len)) {
        auth_zero_bytes(message, sizeof message);
        p0916_auth_response_sent(&rt->session, rt->token, 0);
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_RESP_FRAME_FAIL\n");
        link_stage = LINK_DONE;
        return;
    }
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
    rt->local_seq = (uint8_t)(LINK_SEQUENCE + 3);
#endif
    auth_zero_bytes(message, sizeof message);
    link_stage = LINK_AUTH_RESP_TX;
    (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_RESP_TX_START\n");
    auth_queue_resp_chunk(rt->channel);
}

static void *auth_worker_thread(void *arg)
{
    struct p0916_auth_runtime *rt = arg;
    struct p0916_sign_req req;
    struct p0916_sign_rsp rsp;
    auth_zero_bytes(&req, sizeof req);
    auth_zero_bytes(&rsp, sizeof rsp);

    req.magic = P0916_SIGN_REQ_MAGIC;
    req.gen_lo = (uint32_t)(rt->job.generation & UINT32_C(0xffffffff));
    req.gen_hi = (uint32_t)(rt->job.generation >> 32);
    for (size_t i = 0; i < sizeof req.challenge; ++i)
        req.challenge[i] = rt->job.challenge[i];

    int ok = 0;
    int status = -3;
    uint32_t sig_bytes = 0;

    (void)p0916_unlink(P0916_SIGN_DONE_PATH);
    (void)p0916_unlink(P0916_SIGN_RSP_PATH);
    if (auth_write_exact(P0916_SIGN_REQ_PATH, (const uint8_t *)&req, sizeof req) &&
        auth_touch_file(P0916_SIGN_GO_PATH)) {
        status = -4; /* timeout waiting for SIGNER.EXE */
        for (unsigned ticks = 0; ticks < 1200u; ++ticks) {
            if (__atomic_load_n(&rt->worker_cancel, __ATOMIC_ACQUIRE) ||
                __atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE)) {
                (void)p0916_unlink(P0916_SIGN_GO_PATH);
                (void)p0916_unlink(P0916_SIGN_REQ_PATH);
                status = -2;
                break;
            }
            int done_fd = p0916_open64(P0916_SIGN_DONE_PATH, P0916_QNX_O_RDONLY_NONBLOCK);
            if (done_fd >= 0) {
                (void)p0916_close(done_fd);
                (void)p0916_unlink(P0916_SIGN_DONE_PATH);
                int got = auth_read_exact(P0916_SIGN_RSP_PATH, (uint8_t *)&rsp, sizeof rsp);
                (void)p0916_unlink(P0916_SIGN_RSP_PATH);
                if (got && rsp.magic == P0916_SIGN_RSP_MAGIC &&
                    rsp.gen_lo == req.gen_lo && rsp.gen_hi == req.gen_hi) {
                    status = rsp.status;
                    sig_bytes = rsp.sig_len;
                    unsigned nonzero = 0;
                    if (rsp.status == 0 && rsp.sig_len == sizeof rt->signature.bytes) {
                        for (size_t i = 0; i < sizeof rt->signature.bytes; ++i) {
                            rt->signature.bytes[i] = rsp.sig[i];
                            nonzero |= rsp.sig[i];
                        }
                        if (nonzero != 0) {
                            rt->signature.owner = rt->job.owner;
                            rt->signature.generation = rt->job.generation;
                            ok = 1;
                        }
                    }
                } else {
                    status = -5;
                }
                break;
            }
            (void)p0916_usleep(10000u);
        }
    }

    auth_zero_bytes(&req, sizeof req);
    auth_zero_bytes(&rsp, sizeof rsp);
    rt->worker_ok = ok;
    rt->worker_status = status;
    rt->worker_sig_bytes = sig_bytes;
    __atomic_store_n(&rt->worker_ready, 1, __ATOMIC_RELEASE);
    if (!__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE)) {
        __atomic_fetch_or(&sdk_owned, SDK_OWN_AUTH_EVM, __ATOMIC_ACQ_REL);
        rt->worker_scheduled = 1;
        p0916_evm_schedule_task(&rt->evm_task);
    }
    return NULL;
}

static void auth_try_submit(void)
{
    if (auth_rt == NULL || auth_rt->token == 0 || auth_rt->worker_started)
        return;
    if (auth_rt->session.phase != P0916_AUTH_HAVE_CHALLENGE || !auth_rt->session.certificate_sent)
        return;
    uint32_t peer_sec = auth_peer_snapshot();
    int secure = (peer_sec == UINT32_C(0x02020202));
    if (!p0916_auth_take_job(&auth_rt->session, auth_rt->token, secure, &auth_rt->job)) {
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_SUBMIT_REJECT", peer_sec);
        link_stage = LINK_DONE;
        return;
    }
    auth_zero_bytes(&auth_rt->evm_task, sizeof auth_rt->evm_task);
    auth_rt->evm_task.func = auth_on_worker_evm;
    auth_rt->evm_task.priority = 2;
    auth_rt->evm_task.context = auth_rt;

    auth_zero_bytes(&auth_rt->timeout_timer, sizeof auth_rt->timeout_timer);
    auth_rt->timeout_timer.context = auth_rt;
    auth_rt->timeout_timer.func = auth_on_timeout_evm;
    auth_rt->timer_armed = 1;
    p0916_evm_start_timer(&auth_rt->timeout_timer, 15000u, 1);

    int rc = p0916_pthread_create(&auth_rt->worker_tid, NULL, auth_worker_thread, auth_rt);
    if (rc != 0) {
        auth_cancel_timer(auth_rt);
        p0916_auth_close(&auth_rt->session, auth_rt->token);
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_WORKER_SPAWN_FAIL", rc);
        link_stage = LINK_DONE;
        return;
    }
    auth_rt->worker_started = 1;
    link_stage = LINK_AUTH_SIGNING;
    (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_SIGN_SUBMITTED\n");
}
#endif

static void auth_after_identification(struct p0916_rfcomm_descriptor *channel, uint8_t sequence)
{
    auth_peer_sequence = sequence;
    link_identified_ack_data[0] = 0xff;
    link_identified_ack_data[1] = 0x5a;
    link_identified_ack_data[3] = LINK_HEADER;
    link_identified_ack_data[4] = 0x40;
    link_identified_ack_data[5] = LINK_SEQUENCE + 1;
    link_identified_ack_data[6] = sequence;
    link_identified_ack_data[8] = checksum(link_identified_ack_data, 8);
    link_identified_ack_packet.data = link_identified_ack_data;
    link_identified_ack_packet.length = LINK_HEADER;
    link_stage = LINK_AUTH_REQUEST;
    int status = p0916_rf_send(channel, &link_identified_ack_packet);
    P0916_DETECT_STATUS("P0916_IAP2_AUTH_IDENTIFIED_ACK_SEND", status);
    if (status != 2)
        link_stage = LINK_DONE;
}

static void record_auth_message(struct p0916_rfcomm_descriptor *channel, const uint8_t *message, size_t available)
{
    if (available < 6 || message[0] != 0x40 || message[1] != 0x40) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_BAD_MESSAGE_HEADER\n");
        link_stage = LINK_DONE;
        return;
    }
    unsigned length = ((unsigned)message[2] << 8) | message[3];
    if (length < 6 || length > available) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_MESSAGE_PARTIAL\n");
        link_stage = LINK_DONE;
        return;
    }
    unsigned id = ((unsigned)message[4] << 8) | message[5];
    P0916_DETECT_STATUS("P0916_IAP2_AUTH_MESSAGE_ID", id);
    if (link_stage == LINK_AUTH_REQUEST && id == 0xaa00) {
        if (length != 6) {
            P0916_DETECT_STATUS("P0916_IAP2_AUTH_CERT_REQUEST_PARAM_BYTES", length - 6);
            if (length == 10 && message[6] == 0 && message[7] == 4 && message[8] == 0 && message[9] == 0)
                (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_SERIAL_REQUEST\n");
            link_stage = LINK_DONE;
            return;
        }
        link_stage = LINK_AUTH_CERT_PENDING;
        if (!identity_tx_inflight)
            send_auth_certificate(channel);
        return;
    }
    if ((link_stage == LINK_AUTH_CHALLENGE ||
         (link_stage == LINK_AUTH_CERT_TX && auth_cert_offset == auth_cert_length)) && id == 0xaa02) {
        if (length > 10 && (((unsigned)message[6] << 8) | message[7]) == length - 6 &&
            message[8] == 0 && message[9] == 0) {
            P0916_DETECT_STATUS("P0916_IAP2_AUTH_CHALLENGE_BYTES", length - 10);
#ifdef P0916_AUTH_PEER_AUDIT
            P0916_DETECT_STATUS("P0916_BTSEC_CHALLENGE", auth_peer_snapshot());
#endif
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
            if (auth_rt != NULL && auth_rt->token != 0) {
                p0916_auth_receive(&auth_rt->session, auth_rt->token, message, length);
                if (auth_rt->session.phase == P0916_AUTH_FAILED) {
                    (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_CHALLENGE_REJECTED\n");
                    link_stage = LINK_DONE;
                    return;
                }
                auth_send_bare_ack(channel, (uint8_t)(LINK_SEQUENCE + 2), auth_peer_sequence);
                auth_try_submit();
                return;
            }
#endif
        } else {
            (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_CHALLENGE_FORMAT\n");
        }
    }
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (link_stage == LINK_AUTH_POST && id == 0xaa04 && length == 6) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_FAILED_RX\n");
        auth_abort_session(P0916_PEER_REVOKED);
        link_stage = LINK_DONE;
        return;
    }
    if (link_stage == LINK_AUTH_RESP_TX || link_stage == LINK_AUTH_VERDICT) {
        if (auth_rt != NULL && auth_rt->token != 0 && (id == 0xaa05 || id == 0xaa04)) {
            if (id == 0xaa05)
                (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_SUCCEEDED_RX\n");
            else
                (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_FAILED_RX\n");
            p0916_auth_receive(&auth_rt->session, auth_rt->token, message, length);
            if (auth_rt->session.phase == P0916_AUTH_ACCEPTED) {
                (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_ACCEPTED\n");
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
                auth_publish_peer_mac();
#endif
                link_stage = LINK_AUTH_POST;
                auth_send_bare_ack(channel, (uint8_t)(LINK_SEQUENCE + 3), auth_peer_sequence);
                return;
            }
            if (auth_rt->session.phase == P0916_AUTH_EARLY_ACCEPT) {
                (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_EARLY_ACCEPT\n");
                return;
            }
            link_stage = LINK_DONE;
            return;
        }
    }
    if (link_stage == LINK_AUTH_POST ||
        (auth_rt != NULL && auth_rt->session.phase == P0916_AUTH_EARLY_ACCEPT &&
         id != 0xaa04 && id != 0xaa05)) {
        if (auth_rt != NULL && auth_rt->post_auth_logged < 16) {
            ++auth_rt->post_auth_logged;
            P0916_DETECT_STATUS("P0916_IAP2_POST_AUTH_MSG_ID", id);
            P0916_DETECT_STATUS("P0916_IAP2_POST_AUTH_MSG_LEN", length);
        }
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
        if (auth_rt != NULL && id == 0x5702u) {
            if (auth_rt->wifi_tx_started) {
                (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_CFG_DUP_REQ\n");
                auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
            } else if (auth_rt->session.phase == P0916_AUTH_EARLY_ACCEPT) {
                auth_rt->wifi_req_pending = 1;
            } else if (link_stage == LINK_AUTH_POST &&
                       auth_rt->session.phase == P0916_AUTH_ACCEPTED) {
                wifi_send_config(channel);
            } else {
                auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
            }
            return;
        }
        if (id == 0x4e0du) {
            uint32_t wcp_status = 0;
            if (p0916_parse_wcp_update_4e0d(message, length, &wcp_status)) {
                P0916_DETECT_STATUS("P0916_IAP2_WCP_UPDATE", wcp_status);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
                if (auth_rt != NULL && wcp_status == 1u) {
                    auth_rt->wcp_available = 1u;
                    if (auth_rt->wifi_tx_done && !auth_rt->carplay_start_tx_started)
                        wcp_arm_timer(auth_rt);
                }
#endif
            }
            auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
            return;
        }
        if (id == 0x4e09u) {
            char name_buf[P0916_PEER_NAME_MAX + 2u];
            size_t nlen = p0916_parse_device_name_4e09(message, length, name_buf, P0916_PEER_NAME_MAX + 1u);
            if (nlen > 0u) {
                name_buf[nlen] = '\n';
                (void)auth_write_exact(P0916_AUTH_PEER_NAME_PATH, (const uint8_t *)name_buf, nlen + 1u);
                P0916_DETECT_STATUS("P0916_IAP2_PEER_NAME_LEN", (int)nlen);
            } else {
                (void)p0916_unlink(P0916_AUTH_PEER_NAME_PATH);
                (void)P0916_TRIAL_LOG("P0916_IAP2_PEER_NAME_EMPTY\n");
            }
            auth_zero_bytes(name_buf, sizeof name_buf);
            auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
            return;
        }
        if (id == 0x4300u) {
            uint32_t wcp_avail = 0;
            int parsed = p0916_parse_carplay_avail_4300(message, length, &wcp_avail);
            if (parsed) {
                P0916_DETECT_STATUS("P0916_IAP2_CARPLAY_AVAIL", wcp_avail);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
                if (wcp_avail == 0u && active_is_client && cli_rt != NULL)
                    cli_penalize_active_peer(cli_rt, P0916_CLI_COOLDOWN_S2, 0);
#endif
            }
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
            if (auth_rt != NULL && (auth_rt->bt_release_sent || wcp_bt_release_present())) {
                (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_START_SKIP_RELEASED\n");
                auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
                wcp_try_bt_release(auth_rt);
                return;
            }
            if (parsed && wcp_avail != 0u && auth_rt != NULL && !auth_rt->carplay_start_sent_avail) {
                (void)auth_touch_file(P0916_SI_WCP_TRIGGER_PATH);
                auth_rt->wcp_available = 1u;
                auth_rt->wcp_avail_seen = 1u;
                if (!wcp_needs_server_ready() || wcp_server_ready_present()) {
                    carplay_send_start_session(channel, 1u);
                    return;
                }
                (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_WAIT_SERVER\n");
                wcp_arm_timer(auth_rt);
            }
#endif
            auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
            return;
        }
        auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
#else
        auth_send_bare_ack(channel, (uint8_t)(LINK_SEQUENCE + 3), auth_peer_sequence);
#endif
        return;
    }
#endif
    link_stage = LINK_DONE;
}

static void record_auth_frame(struct p0916_rfcomm_descriptor *channel)
{
    unsigned length = link_rx_used;
    link_rx_used = 0;
    uint8_t control = link_rx[4], sequence = link_rx[5], session = link_rx[7];
    if (control == 0x40 && session == 0 && length == LINK_HEADER) {
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        if (link_stage == LINK_AUTH_POST && auth_rt != NULL && auth_rt->carplay_start_tx_started &&
            !auth_rt->carplay_start_peer_acked && link_rx[6] == auth_rt->carplay_start_seq) {
            auth_rt->carplay_start_peer_acked = 1;
            (void)auth_touch_file(P0916_CARPLAY_START_ACKED_PATH);
            (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_START_PEER_ACK\n");
        }
#endif
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
        if (link_stage == LINK_AUTH_POST && auth_rt != NULL && auth_rt->wifi_tx_started &&
            !auth_rt->wifi_peer_acked && link_rx[6] == auth_rt->wifi_seq) {
            auth_rt->wifi_peer_acked = 1;
            (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_CFG_PEER_ACK\n");
        }
#endif
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
        if (link_stage >= LINK_AUTH_RESP_TX && link_rx[6] == (uint8_t)(LINK_SEQUENCE + 3) &&
            auth_rt != NULL && !auth_rt->resp_peer_acked) {
            auth_rt->resp_peer_acked = 1;
            (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_RESP_PEER_ACK\n");
        }
#endif
        return;
    }
    if (control == 0x40 && session == LINK_CONTROL_SESSION && sequence == auth_peer_sequence) {
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
        if (link_stage == LINK_AUTH_SIGNING)
            auth_send_bare_ack(channel, (uint8_t)(LINK_SEQUENCE + 2), auth_peer_sequence);
        else if (link_stage == LINK_AUTH_POST)
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
            auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
#else
            auth_send_bare_ack(channel, (uint8_t)(LINK_SEQUENCE + 3), auth_peer_sequence);
#endif
#endif
        return;  /* retransmission of the last peer packet */
    }
    if (control == 0x10 && session == 0) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_PEER_RESET\n");
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
        auth_abort_session(P0916_PEER_REVOKED);
#endif
        link_stage = LINK_DONE;
        return;
    }
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
    uint8_t expected_ack = link_stage == LINK_AUTH_POST ? auth_post_local_seq()
                         : (uint8_t)(link_stage >= LINK_AUTH_RESP_TX ? LINK_SEQUENCE + 3
                                     : (link_stage >= LINK_AUTH_CERT_TX ? LINK_SEQUENCE + 2 : LINK_SEQUENCE + 1));
    int ack_ok = (link_rx[6] == expected_ack);
    if (!ack_ok && link_stage == LINK_AUTH_POST && auth_rt != NULL &&
        auth_rt->wifi_tx_started && !auth_rt->wifi_peer_acked &&
        link_rx[6] == (uint8_t)(auth_rt->wifi_seq - 1u)) {
        ack_ok = 1;
    }
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    if (!ack_ok && link_stage == LINK_AUTH_POST && auth_rt != NULL &&
        auth_rt->carplay_start_tx_started && !auth_rt->carplay_start_peer_acked &&
        link_rx[6] == (uint8_t)(auth_rt->carplay_start_seq - 1u)) {
        ack_ok = 1;
    }
#endif
    if (control != 0x40 || session != LINK_CONTROL_SESSION || length <= LINK_HEADER ||
        !ack_ok || sequence != (uint8_t)(auth_peer_sequence + 1)) {
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_UNEXPECTED_FRAME", control);
        link_stage = LINK_DONE;
        return;
    }
    if (link_stage == LINK_AUTH_POST && auth_rt != NULL && auth_rt->wifi_tx_started &&
        !auth_rt->wifi_peer_acked && link_rx[6] == auth_rt->wifi_seq) {
        auth_rt->wifi_peer_acked = 1;
        (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_CFG_PEER_ACK\n");
    }
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    if (link_stage == LINK_AUTH_POST && auth_rt != NULL && auth_rt->carplay_start_tx_started &&
        !auth_rt->carplay_start_peer_acked && link_rx[6] == auth_rt->carplay_start_seq) {
        auth_rt->carplay_start_peer_acked = 1;
        (void)auth_touch_file(P0916_CARPLAY_START_ACKED_PATH);
        (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_START_PEER_ACK\n");
    }
#endif
#else
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    unsigned expected_ack = link_stage >= LINK_AUTH_RESP_TX ? LINK_SEQUENCE + 3
                          : (link_stage >= LINK_AUTH_CERT_TX ? LINK_SEQUENCE + 2 : LINK_SEQUENCE + 1);
#else
    unsigned expected_ack = link_stage >= LINK_AUTH_CERT_TX ? LINK_SEQUENCE + 2 : LINK_SEQUENCE + 1;
#endif
    if (control != 0x40 || session != LINK_CONTROL_SESSION || length <= LINK_HEADER ||
        link_rx[6] != (uint8_t)expected_ack || sequence != (uint8_t)(auth_peer_sequence + 1)) {
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_UNEXPECTED_FRAME", control);
        link_stage = LINK_DONE;
        return;
    }
#endif
    auth_peer_sequence = sequence;
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    size_t payload_length = length - LINK_HEADER - 1;
    const uint8_t *payload = link_rx + LINK_HEADER;
    for (size_t offset = 0; offset < payload_length && link_stage != LINK_DONE;) {
        if (payload_length - offset < 6 || payload[offset] != 0x40 || payload[offset + 1] != 0x40) {
            (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_BAD_MESSAGE_HEADER\n");
            link_stage = LINK_DONE;
            return;
        }
        size_t msg_len = ((size_t)payload[offset + 2] << 8) | payload[offset + 3];
        if (msg_len < 6 || msg_len > payload_length - offset) {
            (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_MESSAGE_PARTIAL\n");
            link_stage = LINK_DONE;
            return;
        }
        record_auth_message(channel, payload + offset, msg_len);
        offset += msg_len;
    }
#else
    record_auth_message(channel, link_rx + LINK_HEADER, length - LINK_HEADER - 1);
#endif
}
#endif

static void record_identification_reply(unsigned id, const uint8_t *message, size_t length)
{
    if (id == 0x1d02 && length == 6) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_IDENTIFY_ACCEPTED\n");
    } else if (id == 0x1d03) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_IDENTIFY_REJECTED\n");
        uint32_t fields = 0;
        for (size_t at = 6; at < length;) {
            if (length - at < 4) {
                (void)P0916_TRIAL_LOG("P0916_IAP2_IDENTIFY_REJECT_PARAMS_INVALID\n");
                return;
            }
            unsigned parameter_length = (message[at] << 8) | message[at + 1];
            unsigned parameter = (message[at + 2] << 8) | message[at + 3];
            if (parameter_length < 4 || parameter_length > length - at) {
                (void)P0916_TRIAL_LOG("P0916_IAP2_IDENTIFY_REJECT_PARAMS_INVALID\n");
                return;
            }
            if (parameter < 32)
                fields |= UINT32_C(1) << parameter;
            at += parameter_length;
        }
        P0916_DETECT_STATUS("P0916_IAP2_IDENTIFY_REJECT_FIELDS", fields);
    }
}
#endif

static void send_link_ack(struct p0916_rfcomm_descriptor *channel)
{
    const uint8_t *parameters = link_rx + LINK_HEADER;
    if (link_rx_used != sizeof link_syn_data || parameters[1] == 0 || parameters[1] > 127 ||
        (((unsigned)parameters[2] << 8) | parameters[3]) < 24) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_LINK_PEER_LIMITS_UNSUPPORTED\n");
        return;
    }
    /* Receive window and receive packet size are directional. The version,
       timers, retransmission/ACK limits and control session must agree. */
    for (size_t index = 0; index < sizeof link_parameters; ++index) {
        if ((index == 0 || index >= 4) && parameters[index] != link_parameters[index]) {
            (void)P0916_TRIAL_LOG("P0916_IAP2_LINK_PARAMS_DIFFER\n");
            return;
        }
    }

    link_peer_sequence = link_rx[5];
#ifdef P0916_IAP2_IDENTIFY_TRIAL
    link_peer_receive_limit = ((unsigned)parameters[2] << 8) | parameters[3];
#endif
    link_ack_data[0] = 0xff;
    link_ack_data[1] = 0x5a;
    link_ack_data[3] = sizeof link_ack_data;
    link_ack_data[4] = 0x40;
    link_ack_data[5] = LINK_SEQUENCE;
    link_ack_data[6] = link_peer_sequence;
    link_ack_data[8] = checksum(link_ack_data, 8);
    link_ack_packet.data = link_ack_data;
    link_ack_packet.length = sizeof link_ack_data;
    link_rx_used = 0;
    link_stage = LINK_CONTROL;
    int status = p0916_rf_send(channel, &link_ack_packet);
    P0916_DETECT_STATUS("P0916_IAP2_LINK_ACK_SEND", status);
    if (status != 2)
        link_stage = LINK_DONE;
}

static void record_control_frame(struct p0916_rfcomm_descriptor *channel)
{
    if (checksum(link_rx, LINK_HEADER) != 0 ||
        checksum(link_rx + LINK_HEADER, link_rx_used - LINK_HEADER) != 0) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_CONTROL_BAD_CHECKSUM\n");
        link_stage = LINK_DONE;
        return;
    }
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
    if (link_stage >= LINK_AUTH_REQUEST) {
        record_auth_frame(channel);
        return;
    }
#endif
    uint8_t control = link_rx[4];
    uint8_t session = link_rx[7];
    unsigned sequence_offset = 0;
#ifdef P0916_IAP2_IDENTIFY_TRIAL
    if (link_stage == LINK_IDENTIFY_REPLY) {
        sequence_offset = 1;
        if (control == 0x40 && session == 0 && link_rx_used == LINK_HEADER && link_rx[6] == LINK_SEQUENCE + 1 &&
            !link_identify_acknowledged) {
            (void)P0916_TRIAL_LOG("P0916_IAP2_IDENTIFY_PEER_ACK\n");
            link_identify_acknowledged = 1;
        }
        /* The previous StartIdentification is already acknowledged by our data packet. */
        if (control == 0x40 && session == LINK_CONTROL_SESSION && link_rx[6] == LINK_SEQUENCE &&
            link_rx[5] == (uint8_t)(link_peer_sequence + 1)) {
            link_rx_used = 0;
            return;
        }
    }
#else
    (void)channel;
#endif
    /* A repeated SYN+ACK and a bare ACK carry no control-session message. */
    if (session == 0 && ((control == 0xc0 && link_rx[5] == link_peer_sequence && link_rx[6] == LINK_SEQUENCE) ||
                         (control == 0x40 && link_rx_used == LINK_HEADER))) {
        link_rx_used = 0;
        return;
    }
    link_stage = LINK_DONE;
    if (control == 0x10 && session == 0) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_CONTROL_PEER_RESET\n");
        return;
    }
    if (control != 0x40 || session != LINK_CONTROL_SESSION || link_rx[6] != LINK_SEQUENCE + sequence_offset ||
        link_rx[5] != (uint8_t)(link_peer_sequence + 1 + sequence_offset)) {
        P0916_DETECT_STATUS("P0916_IAP2_CONTROL_UNEXPECTED_FRAME", control);
        return;
    }

    /* Log the message type without the contents of its parameters. */
    const uint8_t *message = link_rx + LINK_HEADER;
    if (link_rx_used < LINK_HEADER + 6 + 1 || message[0] != 0x40 || message[1] != 0x40 ||
        (((unsigned)message[2] << 8) | message[3]) < 6) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_CONTROL_BAD_HEADER\n");
        return;
    }
    char line[] = "P0916_IAP2_CONTROL_ID=0x00000000\n";
    unsigned id = (message[4] << 8) | message[5];
    write_hex32(line + sizeof("P0916_IAP2_CONTROL_ID=0x") - 1, id);
    (void)P0916_TRIAL_LOG(line);
#ifdef P0916_IAP2_IDENTIFY_TRIAL
    size_t message_length = (message[2] << 8) | message[3];
    if (message_length > link_rx_used - LINK_HEADER - 1) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_IDENTIFY_MESSAGE_PARTIAL\n");
    } else if (sequence_offset != 0) {
        record_identification_reply(id, message, message_length);
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
        if (id == 0x1d02 && message_length == 6) {
            size_t tail = link_rx_used - LINK_HEADER - 1 - message_length;
            auth_after_identification(channel, link_rx[5]);
            link_rx_used = 0;
            if (tail > 0 && link_stage == LINK_AUTH_REQUEST)
                record_auth_message(channel, message + message_length, tail);
        }
#endif
    } else if (id == 0x1d00 && message_length == 6) {
        send_identification(channel);
    }
#endif
}
#endif

static void record_link_response(struct p0916_rfcomm_descriptor *channel)
{
    link_stage = LINK_DONE;
    if (checksum(link_rx, LINK_HEADER) != 0 ||
        checksum(link_rx + LINK_HEADER, link_rx_used - LINK_HEADER) != 0) {
        (void)P0916_TRIAL_LOG("P0916_IAP2_LINK_BAD_CHECKSUM\n");
        return;
    }
    if (link_rx[4] != 0xc0 || link_rx[6] != LINK_SEQUENCE || link_rx[7] != 0 ||
        link_rx_used < LINK_HEADER + 10 + 1) {
        P0916_DETECT_STATUS("P0916_IAP2_LINK_UNEXPECTED_CTRL", link_rx[4]);
        P0916_DETECT_STATUS("P0916_IAP2_LINK_PEER_ACK", link_rx[6]);
        return;
    }
    (void)P0916_TRIAL_LOG("P0916_IAP2_LINK_SYNACK_RX\n");
    P0916_DETECT_STATUS("P0916_IAP2_LINK_PEER_SEQ", link_rx[5]);

    /* A validated SYN+ACK contains link parameters only. Session data is ignored. */
    static const char hex[] = "0123456789abcdef";
    char line[sizeof("P0916_IAP2_LINK_PARAMS=") + 2 * LINK_MAX_FRAME];
    const char prefix[] = "P0916_IAP2_LINK_PARAMS=";
    size_t end = 0;
    for (; end < sizeof prefix - 1; ++end)
        line[end] = prefix[end];
    for (size_t index = LINK_HEADER; index < link_rx_used - 1; ++index) {
        line[end++] = hex[link_rx[index] >> 4];
        line[end++] = hex[link_rx[index] & 15];
    }
    line[end++] = '\n';
    (void)p0916_trial_log(line, end);
#ifdef P0916_IAP2_CONTROL_TRIAL
    send_link_ack(channel);
#else
    (void)channel;
#endif
}

static void receive_link(struct p0916_rfcomm_descriptor *channel, const struct p0916_rf_data_event *event)
{
    if (link_stage == LINK_IDLE || link_stage == LINK_DONE)
        return;
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (link_rx == NULL) {
        link_stage = LINK_DONE;
        return;
    }
#endif
    if (event->status != 0 || event->data == NULL) {
        link_stage = LINK_DONE;
        P0916_DETECT_STATUS("P0916_IAP2_LINK_RX_FAIL", event->status);
        return;
    }
    const uint8_t *bytes = event->data;
    for (size_t index = 0; index < event->length && link_stage != LINK_DONE; ++index) {
        uint8_t byte = bytes[index];
        link_rx[link_rx_used++] = byte;
        if (link_stage == LINK_DETECT || (link_rx_used >= 2 && link_rx[1] == 0x55)) {
            if (byte != p0916_iap2_detect[link_rx_used - 1]) {
                link_stage = LINK_DONE;
                (void)P0916_TRIAL_LOG("P0916_IAP2_LINK_DETECT_MISMATCH\n");
            } else if (link_rx_used == sizeof p0916_iap2_detect) {
                link_rx_used = 0;
                if (link_stage == LINK_DETECT) {
                    (void)P0916_TRIAL_LOG("P0916_IAP2_LINK_DETECT_RX=ff550200ee10\n");
                    send_link_syn(channel);
                }
            }
        } else if (link_rx[0] != 0xff || (link_rx_used >= 2 && link_rx[1] != 0x5a)) {
            link_stage = LINK_DONE;
            (void)P0916_TRIAL_LOG("P0916_IAP2_LINK_BAD_PREFIX\n");
        } else if (link_rx_used >= 4) {
            size_t expected = ((size_t)link_rx[2] << 8) | link_rx[3];
            size_t capacity = link_stage >= LINK_CONTROL ? LINK_RX_CAPACITY : LINK_MAX_FRAME;
            if (expected < LINK_HEADER || expected > capacity) {
                link_stage = LINK_DONE;
                (void)P0916_TRIAL_LOG("P0916_IAP2_LINK_BAD_LENGTH\n");
            } else if (link_rx_used == expected) {
#ifdef P0916_IAP2_CONTROL_TRIAL
                if (link_stage >= LINK_CONTROL) {
                    record_control_frame(channel);
                    continue;
                }
#endif
                record_link_response(channel);
            }
        }
    }
}
#endif

static void rfcomm_session_event(struct p0916_rfcomm_descriptor *channel,
                                 const struct p0916_rfcomm_event *event,
                                 int is_client)
{
#ifndef P0916_IAP2_CARPLAY_START_TRIAL
    (void)is_client;
#endif
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (event != NULL && event->code == 6) {
        const struct p0916_rf_data_event *tx_ev = (const struct p0916_rf_data_event *)event;
        sdk_release_tx_packet(tx_ev->data);
    }
    if (__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE)) {
        try_reclaim_stopped_resources();
        return;
    }
#endif
    if (__atomic_load_n(&connection_state, __ATOMIC_ACQUIRE) != CONNECTION_CLAIMED)
        return;
    if (__atomic_fetch_add(&events_logged, 1, __ATOMIC_RELAXED) < 8) {
        char line[] = "P0916_RF_EVENT code=0x00000000\n";
        write_hex32(line + sizeof("P0916_RF_EVENT code=0x") - 1, event->code);
        (void)P0916_TRIAL_LOG(line);
    }
#ifdef P0916_IAP2_DETECT_TRIAL
    const struct p0916_rf_data_event *data_event = (const struct p0916_rf_data_event *)event;
    if (event->code == 2) {
        int status = p0916_rf_credit(channel, sizeof p0916_iap2_detect);
        P0916_DETECT_STATUS("P0916_IAP2_DETECT_CREDITS", status);
    } else if (event->code == 5) {
        receive_detect(channel, data_event);
    } else if (event->code == 6 && data_event->data == &detect_reply) {
        P0916_DETECT_STATUS("P0916_IAP2_DETECT_TX_DONE", data_event->status);
    }
#elif defined(P0916_IAP2_LINK_TRIAL)
    const struct p0916_rf_data_event *data_event = (const struct p0916_rf_data_event *)event;
    if (event->code == 2) {
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
        /* A fresh link must never inherit another phone's published identity. */
        p0916_cleanup_bt_peer(auth_rt ? &auth_rt->peer_cleanup : NULL,
                              P0916_PEER_REVOKED, NULL, 0, 0, 0, p0916_unlink);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        link_rx_used = 0;
        link_peer_sequence = 0;
        link_peer_receive_limit = 0;
        link_identify_acknowledged = 0;
        identity_tx_inflight = 0;
        auth_cert_length = 0;
        auth_cert_offset = 0;
        auth_fragment_limit = 0;
        auth_cert_queued = 0;
        auth_peer_sequence = 0;
        if (auth_rt != NULL) {
            if (auth_rt->worker_started && !auth_rt->worker_joined)
                (void)p0916_pthread_join(auth_rt->worker_tid, NULL);
            if ((__atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE) & SDK_OWN_AUTH_ALL) == 0u) {
                uint64_t saved_gen = auth_rt->session.generation;
                auth_zero_bytes(auth_rt, sizeof *auth_rt);
                auth_rt->session.generation = saved_gen;
            }
        }
        (void)p0916_unlink(P0916_WCP_BT_RELEASE_PATH);
#endif
#endif
#ifdef P0916_AUTH_PEER_AUDIT
        {
            const void *peer_ptr = data_event->status == 0 ? data_event->data : NULL;
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
            if (peer_ptr == NULL && is_client && cli_rt != NULL)
                peer_ptr = cli_rt->rem_dev;
#endif
            auth_peer = peer_ptr;
            P0916_DETECT_STATUS("P0916_BTSEC_CONNECTED", auth_peer_snapshot());
        }
#endif
        send_link_detect(channel);
    } else if (event->code == 5) {
        receive_link(channel, data_event);
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
        if (data_event->status == 0)
            (void)p0916_rf_credit(channel, 1);
#endif
    } else if (event->code == 6 && data_event->data == &link_detect_packet) {
        P0916_DETECT_STATUS("P0916_IAP2_LINK_DETECT_TX_DONE", data_event->status);
    } else if (event->code == 6 && data_event->data == &link_syn_packet) {
        P0916_DETECT_STATUS("P0916_IAP2_LINK_SYN_TX_DONE", data_event->status);
#ifdef P0916_IAP2_CONTROL_TRIAL
    } else if (event->code == 6 && data_event->data == &link_ack_packet) {
        P0916_DETECT_STATUS("P0916_IAP2_LINK_ACK_TX_DONE", data_event->status);
#ifdef P0916_IAP2_IDENTIFY_TRIAL
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
    } else if (event->code == 6 && data_event->data == &link_identified_ack_packet) {
        P0916_DETECT_STATUS("P0916_IAP2_AUTH_IDENTIFIED_ACK_TX_DONE", data_event->status);
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    } else if (event->code == 6 && auth_rt != NULL && data_event->data == &auth_rt->ack_packet) {
        auth_rt->ack_inflight = 0;
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        if (auth_rt->carplay_start_pending && link_stage == LINK_AUTH_POST && !wifi_tx_busy()) {
            carplay_send_start_session(channel, auth_rt->carplay_start_trigger);
        } else
#endif
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
        if (auth_rt->wifi_ack_deferred && link_stage == LINK_AUTH_POST && !wifi_tx_busy()) {
            auth_rt->wifi_ack_deferred = 0;
            auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
        }
#endif
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    } else if (event->code == 6 && auth_rt != NULL && data_event->data == &auth_rt->carplay_start_packet) {
        if (auth_rt->carplay_start_tx_queued) {
            auth_rt->carplay_start_tx_queued = 0;
            if (data_event->status != 0) {
                carplay_clear_tx_buf(auth_rt, 1);
                auth_rt->carplay_start_tx_done = 1;
                P0916_DETECT_STATUS("P0916_IAP2_CARPLAY_START_TX_FAIL", data_event->status);
            } else if (auth_rt->carplay_start_frame_sent < auth_rt->carplay_start_frame_len) {
                carplay_queue_chunk(channel);
            } else {
                carplay_clear_tx_buf(auth_rt, auth_rt->carplay_start_sent_avail && auth_rt->wifi_tx_started);
                auth_rt->carplay_start_tx_done = 1;
                auth_rt->carplay_start_sent_ok = 1;
                (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_START_TX_DONE\n");
                if (auth_rt->carplay_start_pending && link_stage == LINK_AUTH_POST) {
                    carplay_send_start_session(channel, auth_rt->carplay_start_trigger);
                } else {
                    if (link_stage == LINK_AUTH_POST)
                        wcp_arm_timer(auth_rt);
                    if (auth_rt->wifi_ack_deferred && link_stage == LINK_AUTH_POST) {
                        auth_rt->wifi_ack_deferred = 0;
                        auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
                    }
                }
            }
        }
#endif
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
    } else if (event->code == 6 && auth_rt != NULL && data_event->data == &auth_rt->wifi_packet) {
        if (auth_rt->wifi_tx_queued) {
            auth_rt->wifi_tx_queued = 0;
            if (data_event->status != 0) {
                auth_zero_bytes(auth_rt->wifi_frame, sizeof auth_rt->wifi_frame);
                auth_rt->wifi_tx_done = 1;
                P0916_DETECT_STATUS("P0916_IAP2_WIFI_CFG_TX_FAIL", data_event->status);
            } else if (auth_rt->wifi_frame_sent < auth_rt->wifi_frame_len) {
                wifi_queue_chunk(channel);
            } else {
                auth_zero_bytes(auth_rt->wifi_frame, sizeof auth_rt->wifi_frame);
                auth_rt->wifi_tx_done = 1;
                (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_CFG_TX_DONE\n");
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
                wcp_arm_timer(auth_rt);
                if (auth_rt->carplay_start_pending && link_stage == LINK_AUTH_POST) {
                    carplay_send_start_session(channel, auth_rt->carplay_start_trigger);
                } else
#endif
                if (auth_rt->wifi_ack_deferred && link_stage == LINK_AUTH_POST) {
                    auth_rt->wifi_ack_deferred = 0;
                    auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
                }
            }
        }
#endif
    } else if (event->code == 6 && auth_rt != NULL && data_event->data == &auth_rt->resp_packet) {
        if (auth_rt->resp_tx_queued) {
            auth_rt->resp_tx_queued = 0;
            const uint8_t *submitted = auth_rt->resp_inflight_ptr;
            auth_rt->resp_inflight_ptr = NULL;
            p0916_auth_tx_complete(&auth_rt->tx, &auth_rt->session, auth_rt->token,
                                   submitted, data_event->status == 0);
            if (auth_rt->session.phase == P0916_AUTH_SENDING ||
                auth_rt->session.phase == P0916_AUTH_EARLY_ACCEPT) {
                auth_queue_resp_chunk(channel);
            } else if (auth_rt->session.phase == P0916_AUTH_WAIT_VERDICT) {
                (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_RESP_TX_DONE\n");
                link_stage = LINK_AUTH_VERDICT;
            } else if (auth_rt->session.phase == P0916_AUTH_ACCEPTED) {
                (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_RESP_TX_DONE\n");
                (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_ACCEPTED\n");
                link_stage = LINK_AUTH_POST;
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
                auth_publish_peer_mac();
                if (auth_rt->wifi_req_pending) {
                    auth_rt->wifi_req_pending = 0;
                    wifi_send_config(channel);
                } else {
                    auth_send_bare_ack(channel, auth_post_local_seq(), auth_peer_sequence);
                }
#else
                auth_send_bare_ack(channel, (uint8_t)(LINK_SEQUENCE + 3), auth_peer_sequence);
#endif
            } else {
                P0916_DETECT_STATUS("P0916_IAP2_AUTH_RESP_TX_FAIL", data_event->status);
                link_stage = LINK_DONE;
            }
        }
#endif
#endif
    } else if (event->code == 6 && data_event->data == &link_identify_packet) {
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
        if (auth_cert_queued) {
            auth_cert_queued = 0;
            if (data_event->status != 0) {
                P0916_DETECT_STATUS("P0916_IAP2_AUTH_CERT_TX_FAIL", data_event->status);
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
                if (auth_rt != NULL && auth_rt->token != 0)
                    p0916_auth_cert_sent(&auth_rt->session, auth_rt->token, 0);
#endif
                link_stage = LINK_DONE;
            } else if (auth_cert_offset == auth_cert_length) {
                (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_CERT_TX_DONE\n");
                if (link_stage == LINK_AUTH_CERT_TX)
                    link_stage = LINK_AUTH_CHALLENGE;
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
                if (auth_rt != NULL && auth_rt->token != 0) {
                    p0916_auth_cert_sent(&auth_rt->session, auth_rt->token, 1);
                    auth_try_submit();
                }
#endif
            } else if (link_stage == LINK_AUTH_CERT_TX) {
                queue_certificate_chunk(channel);
            }
            return;
        }
        identity_tx_inflight = 0;
#endif
        P0916_DETECT_STATUS("P0916_IAP2_IDENTIFY_TX_DONE", data_event->status);
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
        if (data_event->status != 0)
            link_stage = LINK_DONE;
        if (link_stage == LINK_AUTH_CERT_PENDING)
            send_auth_certificate(channel);
#endif
#endif
#endif
    } else if (event->code == 4) {
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        int need_rearm = (auth_rt != NULL && (auth_rt->wifi_tx_started || auth_rt->carplay_start_tx_started));
#endif
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
        auth_abort_session(P0916_PEER_TRANSPORT_CLOSED);
#endif
#ifdef P0916_AUTH_PEER_AUDIT
        auth_peer = NULL;
#endif
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        link_stage = LINK_IDLE;
        link_rx_used = 0;
        events_logged = 0;
        active_is_client = 0u;
        if (need_rearm && !__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE))
            (void)auth_touch_file(P0916_WCP_REARM_REQ_PATH);
        if (!__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE) &&
            (auth_rt == NULL || !auth_rt->worker_started || auth_rt->worker_collected)) {
            __atomic_store_n(&connection_state, CONNECTION_READY, __ATOMIC_RELEASE);
            (void)P0916_TRIAL_LOG("P0916_RF_REARMED\n");
        }
#else
        link_stage = LINK_DONE;
#endif
    }
#else
    (void)channel;
#endif
}

void p0916_rfcomm_trial_event(struct p0916_rfcomm_probe *active_probe, const struct p0916_rfcomm_event *event)
{
    if (event == NULL)
        return;

    if (event->code == 1) {
        unsigned expected = CONNECTION_READY;
        if (!__atomic_compare_exchange_n(&connection_state, &expected, CONNECTION_CLAIMED, 0,
                                         __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            (void)active_probe->sdk->accept(&active_probe->descriptor, 0);
            return;
        }
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        active_is_client = 0u;
        if (cli_rt != NULL && cli_rt->state != P0916_CLI_IDLE && cli_rt->state != P0916_CLI_ACTIVE) {
            uint8_t prev_state = cli_rt->state;
            cli_cancel_op_timer(cli_rt);
            cli_rt->state = P0916_CLI_IDLE;
            cli_rt->rem_dev = NULL;
            cli_rt->rf_channel = 0u;
            if (cli_rt->cooldown_ticks < 5u)
                cli_rt->cooldown_ticks = 5u;
            if (prev_state == P0916_CLI_WAIT_ACL)
                cli_release_cmgr_link(cli_rt);
            else if (prev_state == P0916_CLI_WAIT_RF)
                (void)p0916_rf_disconnect(&cli_rf_desc);
            (void)P0916_TRIAL_LOG("P0916_CLI_PREEMPTED\n");
        }
#endif
        (void)P0916_TRIAL_LOG("P0916_RF_INCOMING\n");
        int status = active_probe->sdk->accept(&active_probe->descriptor, 1);
        char line[] = "P0916_RF_ACCEPT status=0x00000000\n";
        write_hex32(line + sizeof("P0916_RF_ACCEPT status=0x") - 1, status);
        (void)P0916_TRIAL_LOG(line);
        return;
    }
    rfcomm_session_event(&active_probe->descriptor, event, 0);
}
#endif

void p0916_after_bt_started(void)
{
    if (active)
        return;
    if (!armed_once) {
        if (first_attempted)
            return;
        first_attempted = 1;
        if (!P0916_TRIAL_LOG("P0916_BTSTACK_STARTED\n"))
            return;
        if (p0916_unlink("/ramdisk/p0916-btstack-trial/publish.once") != 0) {
            (void)P0916_TRIAL_LOG("P0916_SDP_NOT_ARMED\n");
            return;
        }
    } else {
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
        try_reclaim_stopped_resources();
        uint32_t busy = __atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE);
        int retiring = (auth_retiring != NULL || link_identify_retiring != NULL
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
                        || cli_retiring != NULL
#endif
                       );
        if (busy != 0u || retiring) {
            P0916_DETECT_STATUS("P0916_BTSTACK_RESTART_BUSY", busy);
            return;
        }
        __atomic_store_n(&auth_stopping, 0, __ATOMIC_RELEASE);
        (void)p0916_unlink(P0916_SIGN_STOP_PATH);
#endif
#ifdef P0916_RFCOMM_TRIAL
        __atomic_store_n(&events_logged, 0, __ATOMIC_RELAXED);
#endif
#ifdef P0916_IAP2_LINK_TRIAL
        link_stage = LINK_IDLE;
        link_rx_used = 0;
#ifdef P0916_IAP2_CONTROL_TRIAL
        link_peer_sequence = 0;
#endif
#ifdef P0916_IAP2_IDENTIFY_TRIAL
        link_peer_receive_limit = 0;
        link_identify_acknowledged = 0;
#endif
#endif
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
        auth_cert_length = 0;
        auth_cert_offset = 0;
        auth_fragment_limit = 0;
        auth_peer_sequence = 0;
        auth_cert_queued = 0;
        identity_tx_inflight = 0;
#endif
#ifdef P0916_AUTH_PEER_AUDIT
        auth_peer = NULL;
#endif
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        active_is_client = 0u;
#endif
        if (!P0916_TRIAL_LOG("P0916_BTSTACK_RESTARTED\n"))
            return;
    }
    if (!P0916_TRIAL_LOG("P0916_SDP_ATTEMPT\n"))
        return;

#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    link_rx = p0916_malloc(LINK_RX_CAPACITY);
    link_identify_data = p0916_malloc(LINK_IDENTIFY_CAPACITY);
    ident_cfg = p0916_malloc(sizeof *ident_cfg);
    if (link_rx == NULL || link_identify_data == NULL || ident_cfg == NULL) {
        if (link_rx != NULL) {
            auth_zero_bytes(link_rx, LINK_RX_CAPACITY);
            p0916_free(link_rx);
            link_rx = NULL;
        }
        if (link_identify_data != NULL) {
            auth_zero_bytes(link_identify_data, LINK_IDENTIFY_CAPACITY);
            p0916_free(link_identify_data);
            link_identify_data = NULL;
        }
        if (ident_cfg != NULL) {
            auth_zero_bytes(ident_cfg, sizeof *ident_cfg);
            p0916_free(ident_cfg);
            ident_cfg = NULL;
        }
        (void)P0916_TRIAL_LOG("P0916_LINK_BUF_ALLOC_FAIL\n");
        return;
    }
    auth_zero_bytes(link_rx, LINK_RX_CAPACITY);
    auth_zero_bytes(link_identify_data, LINK_IDENTIFY_CAPACITY);
#endif
#ifdef P0916_IAP2_IDENTIFY_TRIAL
    load_runtime_ident_cfg();
    (void)refresh_local_bt_mac();
#endif

    discovery_sdk.register_server = register_server;
    discovery_sdk.deregister_server = p0916_native_bluesdk.deregister_server;
    discovery_sdk.accept = p0916_native_bluesdk.accept;
    discovery_sdk.add_record = add_record;
    discovery_sdk.remove_record = p0916_native_bluesdk.remove_record;
    stop_pending = 1;
    int status = p0916_rfcomm_probe_start(&probe);
    if (status == 0) {
        armed_once = 1;
        active = 1;
        char event[] = "P0916_SDP_PUBLISHED channel=0\n";
        event[sizeof(event) - 3] = (char)('0' + probe.channel);
        (void)P0916_TRIAL_LOG(event);
#ifdef P0916_RFCOMM_TRIAL
        __atomic_store_n(&connection_state, CONNECTION_READY, __ATOMIC_RELEASE);
        (void)P0916_TRIAL_LOG("P0916_RFCOMM_TRIAL_READY\n");
#ifdef P0916_IAP2_DETECT_TRIAL
        (void)P0916_TRIAL_LOG("P0916_IAP2_DETECT_READY\n");
#elif defined(P0916_IAP2_LINK_TRIAL)
        (void)P0916_TRIAL_LOG("P0916_IAP2_LINK_READY\n");
#endif
#ifdef P0916_CARPLAY_DISCOVERY_TRIAL
        (void)P0916_TRIAL_LOG("P0916_CARPLAY_SDP_PUBLISHED\n");
        p0916_carplay_eir_enable();
        (void)P0916_TRIAL_LOG("P0916_CARPLAY_DISCOVERY_READY\n");
#ifdef P0916_IAP2_CONTROL_TRIAL
        (void)P0916_TRIAL_LOG("P0916_IAP2_CONTROL_READY\n");
#ifdef P0916_IAP2_IDENTIFY_TRIAL
        (void)P0916_TRIAL_LOG("P0916_IAP2_IDENTIFY_READY\n");
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_CERT_READY\n");
#ifdef P0916_AUTH_PEER_AUDIT
        (void)P0916_TRIAL_LOG("P0916_BTSEC_AUDIT_READY\n");
#endif
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
        (void)P0916_TRIAL_LOG("P0916_IAP2_AUTH_RESP_READY\n");
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
        (void)P0916_TRIAL_LOG("P0916_IAP2_WIFI_HANDOVER_READY\n");
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        (void)P0916_TRIAL_LOG("P0916_IAP2_CARPLAY_START_READY\n");
        cli_init();
#endif
#endif
#endif
#endif
#endif
#endif
#endif
#endif
    } else {
        stop_pending = 0;
        active = 0;
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
        if (ident_cfg != NULL) {
            ident_zero_bytes(ident_cfg, sizeof *ident_cfg);
            p0916_free(ident_cfg);
            ident_cfg = NULL;
        }
        if (link_rx != NULL) {
            auth_zero_bytes(link_rx, LINK_RX_CAPACITY);
            p0916_free(link_rx);
            link_rx = NULL;
        }
        if (link_identify_data != NULL) {
            auth_zero_bytes(link_identify_data, LINK_IDENTIFY_CAPACITY);
            p0916_free(link_identify_data);
            link_identify_data = NULL;
        }
#endif
        char event[] = "P0916_SDP_FAILED status=0x00000000 rollback=0x00000000\n";
        write_hex32(event + sizeof("P0916_SDP_FAILED status=0x") - 1, status);
        write_hex32(event + sizeof("P0916_SDP_FAILED status=0x00000000 rollback=0x") - 1, probe.rollback_status);
        (void)P0916_TRIAL_LOG(event);
    }
}

#ifdef P0916_IAP2_AUTH_RESP_TRIAL
static void try_reclaim_stopped_resources(void)
{
    if (!__atomic_load_n(&auth_stopping, __ATOMIC_ACQUIRE))
        return;
    uint32_t owned = __atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE);
    if (link_identify_retiring != NULL && (owned & SDK_OWN_IDENT_DATA) == 0u) {
        auth_zero_bytes(link_identify_retiring, LINK_IDENTIFY_CAPACITY);
        p0916_free(link_identify_retiring);
        link_identify_retiring = NULL;
    }
    if (auth_retiring != NULL && (owned & SDK_OWN_AUTH_ALL) == 0u &&
        (!auth_retiring->worker_started || auth_retiring->worker_joined)) {
        auth_zero_bytes(&auth_retiring->job, sizeof auth_retiring->job);
        auth_zero_bytes(&auth_retiring->signature, sizeof auth_retiring->signature);
        auth_zero_bytes(&auth_retiring->tx, sizeof auth_retiring->tx);
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
        auth_zero_bytes(auth_retiring->wifi_frame, sizeof auth_retiring->wifi_frame);
        auth_zero_bytes(&auth_retiring->wcp_cfg, sizeof auth_retiring->wcp_cfg);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        auth_zero_bytes(auth_retiring->carplay_start_frame, sizeof auth_retiring->carplay_start_frame);
#endif
#endif
        p0916_free(auth_retiring);
        auth_retiring = NULL;
    }
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    if (cli_retiring != NULL && (owned & SDK_OWN_CLI_ALL) == 0u) {
        auth_zero_bytes(cli_retiring, sizeof *cli_retiring);
        p0916_free(cli_retiring);
        cli_retiring = NULL;
    }
#endif
}
#endif

void p0916_before_bt_stopped(void)
{
    if (!stop_pending)
        return;
    stop_pending = 0;
    active = 0;
#ifdef P0916_RFCOMM_TRIAL
    __atomic_store_n(&connection_state, CONNECTION_DISABLED, __ATOMIC_RELEASE);
#endif
#ifdef P0916_CARPLAY_DISCOVERY_TRIAL
    p0916_carplay_eir_disable();
#endif
#ifdef P0916_IAP2_AUTH_CERT_TRIAL
    (void)p0916_unlink(auth_cert_path);
#endif
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    if (auth_cert_cache != NULL) {
        for (size_t i = 0; i < auth_cert_cache_len; ++i)
            ((volatile uint8_t *)auth_cert_cache)[i] = 0;
        p0916_free(auth_cert_cache);
        auth_cert_cache = NULL;
    }
    auth_cert_cache_len = 0u;
#endif
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    __atomic_store_n(&auth_stopping, 1, __ATOMIC_RELEASE);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
    cli_shutdown();
#endif
    auth_abort_session(P0916_PEER_REVOKED);
    if (auth_rt != NULL) {
        if (auth_rt->worker_started && !auth_rt->worker_joined) {
            (void)p0916_pthread_join(auth_rt->worker_tid, NULL);
            auth_rt->worker_joined = 1;
        }
        uint32_t owned = __atomic_load_n(&sdk_owned, __ATOMIC_ACQUIRE);
        auth_zero_bytes(&auth_rt->job, sizeof auth_rt->job);
        auth_zero_bytes(&auth_rt->signature, sizeof auth_rt->signature);
        if ((owned & SDK_OWN_AUTH_RESP) == 0u)
            auth_zero_bytes(&auth_rt->tx, sizeof auth_rt->tx);
#ifdef P0916_IAP2_WIFI_HANDOVER_TRIAL
        if ((owned & SDK_OWN_AUTH_WIFI) == 0u)
            auth_zero_bytes(auth_rt->wifi_frame, sizeof auth_rt->wifi_frame);
        auth_zero_bytes(&auth_rt->wcp_cfg, sizeof auth_rt->wcp_cfg);
        (void)p0916_unlink(P0916_WIFI_CFG_PATH);
        (void)p0916_unlink(P0916_AUTH_PEER_NAME_PATH);
#ifdef P0916_IAP2_CARPLAY_START_TRIAL
        if ((owned & SDK_OWN_AUTH_START) == 0u)
            auth_zero_bytes(auth_rt->carplay_start_frame, sizeof auth_rt->carplay_start_frame);
        (void)p0916_unlink(P0916_CARPLAY_START_ACKED_PATH);
        (void)p0916_unlink(P0916_WCP_BT_RELEASE_PATH);
        (void)p0916_unlink(P0916_WCP_REARM_REQ_PATH);
#endif
#endif
        auth_retiring = auth_rt;
        auth_rt = NULL;
    }
    (void)p0916_unlink(P0916_SIGN_GO_PATH);
    (void)p0916_unlink(P0916_SIGN_REQ_PATH);
    (void)p0916_unlink(P0916_SIGN_DONE_PATH);
    (void)p0916_unlink(P0916_SIGN_RSP_PATH);
    (void)auth_touch_file(P0916_SIGN_STOP_PATH);
#endif
    (void)P0916_TRIAL_LOG("P0916_BTSTACK_STOPPING\n");
    int status = p0916_rfcomm_probe_stop(&probe);
#ifdef P0916_IAP2_IDENTIFY_TRIAL
    ident_zero_bytes(local_bt_msb, sizeof local_bt_msb);
    local_bt_valid = 0u;
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (ident_cfg != NULL) {
        ident_zero_bytes(ident_cfg, sizeof *ident_cfg);
        p0916_free(ident_cfg);
        ident_cfg = NULL;
    }
#else
    ident_zero_bytes(&ident_cfg_static, sizeof ident_cfg_static);
#endif
#endif
#ifdef P0916_IAP2_AUTH_RESP_TRIAL
    if (link_rx != NULL) {
        auth_zero_bytes(link_rx, LINK_RX_CAPACITY);
        p0916_free(link_rx);
        link_rx = NULL;
    }
    if (link_identify_data != NULL) {
        link_identify_retiring = link_identify_data;
        link_identify_data = NULL;
    }
    try_reclaim_stopped_resources();
#endif
    char event[] = "P0916_SDP_STOP status=0x00000000\n";
    write_hex32(event + sizeof("P0916_SDP_STOP status=0x") - 1, status);
    (void)P0916_TRIAL_LOG(event);
}
