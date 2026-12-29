#include <stddef.h>
#include <stdint.h>

#include "profiles/wcp_profile.h"

#ifndef WCP_SI_DP_DISCOVERED_OFF
#define WCP_SI_DP_DISCOVERED_OFF 0x128u
#endif
#ifndef WCP_SI_DP_PRESENT_COUNT_OFF
#define WCP_SI_DP_PRESENT_COUNT_OFF 0x1d0u
#endif
#ifndef WCP_SI_DP_PRESENT_ENTRIES_OFF
#define WCP_SI_DP_PRESENT_ENTRIES_OFF 0x1d8u
#endif
#ifndef WCP_SI_WATCHER_USE_OSAL_THREAD
#define WCP_SI_WATCHER_USE_OSAL_THREAD 0
#endif

/* Stage 6B-2 pure-RAM graft for Audi MHI2 CN P0916 smartphone_integrator
 * (SHA-256 c891f8bc467ca9a433f6c262d4ce68ef9e9e3a21a01fd65bdc50bc5dae0235bf).
 *
 * Registers and connects a virtual wireless CarPlay device on the controller
 * ActiveObject thread, bypassing USB OTG prepare/cleanup ONLY for
 * P0916_WCP_VIRT_DEV_ID so real wired USB devices stay 100% stock. */

#define P0916_WCP_VIRT_DEV_ID 0x5700 /* 22272 */

#define SI_WCP_LOG_PATH     "/ramdisk/p0916-btstack-trial/si_wcp.log"
#define SI_WCP_TRIGGER_PATH "/ramdisk/p0916-btstack-trial/si_wcp.trigger"
#define SI_WCP_STOP_PATH    "/ramdisk/p0916-btstack-trial/si_wcp.stop"
#define SI_WCP_STA_PATH     "/ramdisk/p0916-btstack-trial/sta.ready"
#define SI_WCP_PEER_PATH    "/ramdisk/p0916-btstack-trial/auth_peer.bin"
#define SI_WCP_MAC_PATH     "/ramdisk/p0916-btstack-trial/wcp_dev_mac.txt"
#define SI_WCP_AIRPLAY_ACTIVE_PATH "/ramdisk/p0916-btstack-trial/wcp_airplay.active"
#define SI_WCP_BT_RELEASE_PATH     "/ramdisk/p0916-btstack-trial/wcp_bt_release.flag"
#define SI_WCP_SERVER_READY_PATH   "/ramdisk/p0916-btstack-trial/wcp_server.ready"
#define SI_WCP_MANUAL_DISC_PATH    "/ramdisk/p0916-btstack-trial/wcp_manual_disc.flag"
#define SI_WCP_WIRED_ACTIVE_PATH   "/ramdisk/p0916-btstack-trial/wired_carplay.active"
#define SI_WCP_BT_DIAL_REQ_PATH    "/ramdisk/p0916-btstack-trial/wcp_bt_dial.req"
#define SI_WCP_PEER_NAME_PATH      "/ramdisk/p0916-btstack-trial/auth_peer_name.txt"
#define SI_WCP_PEER_NAME_MAX       48u
#define SI_WCP_DISPLAY_CAP         64u
#define SI_WCP_WIRED_CLEAR_TICKS   10u /* 10 * 200 ms = 2.0 s unplug debounce */
#define SI_WCP_NAME_WAIT_TICKS     5u  /* 5 * 200 ms = 1.0 s cold-boot wait for 0x4E09 peer name */

/* QNX 6.5 open64 / dlsym constants (verified on P0916) */
#define QNX_O_RDONLY 0x0000
#define QNX_O_WRONLY 0x0001
#define QNX_O_APPEND 0x0008
#define QNX_O_CREAT  0x0100
#define QNX_RTLD_LAZY    0x0001
#define QNX_RTLD_NOW     0x0002
#define QNX_RTLD_NOLOAD  0x0004
#define QNX_RTLD_LOCAL   0x0200
#define QNX_RTLD_DEFAULT ((void *)-2)

#define SI_JOB_INSERT           1u
#define SI_JOB_REMOVE           2u
#define SI_JOB_CONNECT_FALLBACK 3u

/* Stock P0916 smartphone_integrator PLT & internal routines (from si_wireless_graft.ld) */
extern int p0916_si_open64(const char *path, int oflag, ...);
extern int p0916_si_read(int fd, void *buf, size_t n);
extern int p0916_si_write(int fd, const void *buf, size_t n);
extern int p0916_si_close(int fd);
extern int p0916_si_unlink(const char *path);
extern int p0916_si_usleep(uint32_t usec);
extern void *p0916_si_malloc(size_t n);
extern void p0916_si_free(void *p);
extern void *p0916_si_memset(void *p, int c, size_t n);
extern void *p0916_si_memcpy(void *dst, const void *src, size_t n);
#if WCP_SI_WATCHER_USE_OSAL_THREAD
extern void p0916_si_util_thread_ctor(void *thread_obj, void *runnable,
                                      const char *name, uint32_t detached, uint32_t prio);
extern int p0916_si_osal_thread_start(void *thread_obj);
#else
extern void *p0916_si_dlopen(const char *path, int mode);
extern void *p0916_si_dlsym(void *handle, const char *sym);
#endif

/* Verified P0916 ipl::basic_string<char> & ipl::vector<pair<string, string>> layout */
struct ipl_string {
    uint32_t cap;
    uint32_t len;
    char *ptr;
};

struct ipl_env_pair {
    struct ipl_string key;
    struct ipl_string val;
};

struct ipl_env_vec {
    uint32_t size;
    struct ipl_env_pair *data;
    uint32_t cap;
};

/* Stock util::UnicodeString8(const char*, Encoding=3 UTF-8, uint maxLen=0, bool copy=0, uint *out=0) */
extern void p0916_si_ustr8_ctor(void *self, const char *str, uint32_t encoding,
                                uint32_t max_len, uint32_t copy_flag, uint32_t *out_len);
extern void p0916_si_ustr8_dtor(void *self);

/* Stock controller / dataProxy / ActiveObject methods */
extern int p0916_si_ao_enqueue(void *job, uint32_t priority);
extern int p0916_si_ao_event_vptr3(void *job);
extern void p0916_si_insert_present_device(void *data_proxy, int32_t device_id, const void *device_info);
extern void p0916_si_remove_present_device(void *data_proxy, int32_t device_id);
extern void p0916_si_update_discovered(void *dsi_impl, void *devices_arg, uint32_t valid_flag);
extern void p0916_si_connect(void *controller, int32_t device_id, uint32_t app_type);
extern void p0916_si_on_device_removed(void *controller, int32_t device_id, uint32_t reset_flag);

/* Stock global singletons / tables */
extern uint8_t *p0916_si_controller_instance_ptr; /* @ 0x1c6820 */
extern void *p0916_si_listener_array[8];          /* @ 0x1c4c30, valid slots 1..5 */
extern void *p0916_si_ao_reg_array[8];            /* @ 0x1c5ff0, valid slots 1..5 */

#if !WCP_SI_WATCHER_USE_OSAL_THREAD
typedef int (*qnx_pthread_create_fn)(uint32_t *tid, const void *attr, void *(*fn)(void *), void *arg);
typedef int (*qnx_pthread_detach_fn)(uint32_t tid);
#endif

struct p0916_si_job {
    const void *const *vptr; /* +0x00 */
    uint32_t pad04;          /* +0x04 */
    uint32_t listener_id;    /* +0x08 (must be 1..5 for 0x14178c) */
    uint32_t pad0c;          /* +0x0c */
    uint32_t pad10;          /* +0x10 */
    uint32_t pad14;          /* +0x14 */
    uint32_t pad18;          /* +0x18 */
    uint32_t action;         /* +0x1c */
};

/* Keep non-zero initialized writable data in .data so STATE_VA always has file_size > 0
 * (required by SI_LINK.EXE and build_si_wireless_candidate.py layout checks). */
__attribute__((used)) volatile uint32_t p0916_si_state_magic = 0x50395349u; /* "P9SI" */
static volatile uint32_t g_started;
static volatile uint32_t g_virt_inserted;
static volatile uint32_t g_job_pending;
static volatile uint32_t g_user_reconnect_req;
static volatile uint32_t g_wired_cp_present;
static volatile uint32_t g_virt_deactivated;
static volatile uint32_t g_bypass_counts[4];
static char g_inserted_name[SI_WCP_DISPLAY_CAP] __attribute__((aligned(4)));

static uint32_t si_cstr_len(const char *s)
{
    uint32_t len = 0u;

    if (s == NULL)
        return 0u;
    while (s[len] != '\0')
        len++;
    return len;
}

static int si_bytes_eq(const char *a, const char *b, uint32_t n)
{
    uint32_t i;

    for (i = 0u; i < n; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static int si_cstr_eq(const char *a, const char *b)
{
    uint32_t i = 0u;

    if (a == NULL || b == NULL)
        return a == b;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i])
            return 0;
        i++;
    }
    return a[i] == b[i];
}

static int si_is_utf8_cont(uint8_t b)
{
    return (b & 0xc0u) == 0x80u;
}

static int si_is_hex(char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static int si_cstr_contains_dio(const char *s, uint32_t len)
{
    static const char needle[11] = "dio_manager";
    uint32_t i;

    if (s == NULL || len < 11u)
        return 0;
    for (i = 0u; i <= len - 11u; i++) {
        if (si_bytes_eq(s + i, needle, 11u))
            return 1;
    }
    return 0;
}

static int si_env_has_key(const struct ipl_env_vec *vec, const char *key)
{
    uint32_t klen = si_cstr_len(key);
    uint32_t i;

    if (vec == NULL || vec->data == NULL)
        return 0;
    for (i = 0u; i < vec->size; i++) {
        if (vec->data[i].key.len == klen && vec->data[i].key.ptr != NULL &&
            si_bytes_eq(vec->data[i].key.ptr, key, klen))
            return 1;
    }
    return 0;
}

static int si_read_dev_mac(char out[18])
{
    char buf[32];
    int fd;
    int total = 0;
    int n;
    uint32_t i;

    p0916_si_memset(buf, 0, sizeof buf);
    p0916_si_memset(out, 0, 18u);
    fd = p0916_si_open64(SI_WCP_MAC_PATH, QNX_O_RDONLY, 0);
    if (fd < 0)
        return 0;
    while (total < (int)(sizeof buf - 1u)) {
        n = p0916_si_read(fd, buf + total, sizeof buf - 1u - (size_t)total);
        if (n <= 0)
            break;
        total += n;
    }
    (void)p0916_si_close(fd);
    while (total > 0 && (buf[total - 1] == '\n' || buf[total - 1] == '\r' ||
                         buf[total - 1] == ' ' || buf[total - 1] == '\t')) {
        buf[--total] = '\0';
    }
    if (total != 17)
        return 0;
    for (i = 0u; i < 6u; i++) {
        if (!si_is_hex(buf[i * 3u]) || !si_is_hex(buf[i * 3u + 1u]))
            return 0;
        if (i < 5u && buf[i * 3u + 2u] != ':')
            return 0;
    }
    p0916_si_memcpy(out, buf, 18u);
    p0916_si_memset(buf, 0, sizeof buf);
    return 1;
}

static int si_env_upsert(struct ipl_env_vec *vec, const char *key, const char *val)
{
    uint32_t klen;
    uint32_t vlen;
    uint32_t i;
    char *kbuf;
    char *vbuf;

    if (vec == NULL || key == NULL || val == NULL)
        return 0;
    if (vec->size > vec->cap || vec->size > 64u || (vec->size > 0u && vec->data == NULL))
        return 0;

    klen = si_cstr_len(key);
    vlen = si_cstr_len(val);

    for (i = 0u; i < vec->size; i++) {
        if (vec->data[i].key.len == klen && vec->data[i].key.ptr != NULL &&
            si_bytes_eq(vec->data[i].key.ptr, key, klen)) {
            vbuf = (char *)p0916_si_malloc((size_t)vlen + 1u);
            if (vbuf == NULL)
                return 0;
            p0916_si_memcpy(vbuf, val, vlen);
            vbuf[vlen] = '\0';
            if (vec->data[i].val.ptr != NULL)
                p0916_si_free(vec->data[i].val.ptr);
            vec->data[i].val.cap = vlen;
            vec->data[i].val.len = vlen;
            vec->data[i].val.ptr = vbuf;
            return 1;
        }
    }

    if (vec->size == vec->cap) {
        uint32_t new_cap = vec->cap != 0u ? vec->cap * 2u : 16u;
        struct ipl_env_pair *new_data;
        if (new_cap <= vec->size || new_cap > 128u)
            return 0;
        new_data = (struct ipl_env_pair *)p0916_si_malloc((size_t)new_cap * sizeof *new_data);
        if (new_data == NULL)
            return 0;
        p0916_si_memset(new_data, 0, (size_t)new_cap * sizeof *new_data);
        if (vec->size > 0u)
            p0916_si_memcpy(new_data, vec->data, (size_t)vec->size * sizeof *new_data);
        if (vec->data != NULL)
            p0916_si_free(vec->data);
        vec->data = new_data;
        vec->cap = new_cap;
    }

    kbuf = (char *)p0916_si_malloc((size_t)klen + 1u);
    if (kbuf == NULL)
        return 0;
    vbuf = (char *)p0916_si_malloc((size_t)vlen + 1u);
    if (vbuf == NULL) {
        p0916_si_free(kbuf);
        return 0;
    }
    p0916_si_memcpy(kbuf, key, klen);
    kbuf[klen] = '\0';
    p0916_si_memcpy(vbuf, val, vlen);
    vbuf[vlen] = '\0';

    vec->data[vec->size].key.cap = klen;
    vec->data[vec->size].key.len = klen;
    vec->data[vec->size].key.ptr = kbuf;
    vec->data[vec->size].val.cap = vlen;
    vec->data[vec->size].val.len = vlen;
    vec->data[vec->size].val.ptr = vbuf;
    vec->size++;
    return 1;
}

static int si_env_prepend_colon(struct ipl_env_vec *vec, const char *key, const char *prefix)
{
    uint32_t klen;
    uint32_t plen;
    uint32_t i;

    if (vec == NULL || key == NULL || prefix == NULL)
        return 0;
    if (vec->size > vec->cap || vec->size > 64u || (vec->size > 0u && vec->data == NULL))
        return 0;

    klen = si_cstr_len(key);
    plen = si_cstr_len(prefix);

    for (i = 0u; i < vec->size; i++) {
        if (vec->data[i].key.len == klen && vec->data[i].key.ptr != NULL &&
            si_bytes_eq(vec->data[i].key.ptr, key, klen)) {
            uint32_t old_len = vec->data[i].val.len;
            const char *old_ptr = vec->data[i].val.ptr;
            uint32_t new_len;
            char *nbuf;

            if (old_ptr == NULL || old_len == 0u)
                return si_env_upsert(vec, key, prefix);
            if (old_len >= plen && si_bytes_eq(old_ptr, prefix, plen) &&
                (old_len == plen || old_ptr[plen] == ':')) {
                return 1;
            }
            new_len = plen + 1u + old_len;
            nbuf = (char *)p0916_si_malloc((size_t)new_len + 1u);
            if (nbuf == NULL)
                return 0;
            p0916_si_memcpy(nbuf, prefix, plen);
            nbuf[plen] = ':';
            p0916_si_memcpy(nbuf + plen + 1u, old_ptr, old_len);
            nbuf[new_len] = '\0';
            p0916_si_free(vec->data[i].val.ptr);
            vec->data[i].val.cap = new_len;
            vec->data[i].val.len = new_len;
            vec->data[i].val.ptr = nbuf;
            return 1;
        }
    }

    return si_env_upsert(vec, key, prefix);
}

static void si_log_str(const char *msg)
{
    size_t len = 0;
    int fd;

    while (msg[len] != '\0')
        len++;
    fd = p0916_si_open64(SI_WCP_LOG_PATH, QNX_O_WRONLY | QNX_O_CREAT | QNX_O_APPEND, 0600);
    if (fd >= 0) {
        (void)p0916_si_write(fd, msg, len);
        (void)p0916_si_close(fd);
    }
}

static void si_log_name_custom(uint32_t len)
{
    static const char prefix[26] = "P0916_SI_NAME_CUSTOM len=";
    char msg[40];
    char digits[12];
    uint32_t d = 0u;
    uint32_t pos = 25u;

    p0916_si_memcpy(msg, prefix, 25u);
    if (len == 0u) {
        digits[d++] = '0';
    } else {
        while (len > 0u && d < (uint32_t)sizeof digits) {
            digits[d++] = (char)('0' + (len % 10u));
            len /= 10u;
        }
    }
    while (d > 0u && pos + 2u < (uint32_t)sizeof msg)
        msg[pos++] = digits[--d];
    msg[pos++] = '\n';
    msg[pos] = '\0';
    si_log_str(msg);
}

static int si_build_display_name(char out[SI_WCP_DISPLAY_CAP], uint32_t *base_len_out)
{
    static const char suffix[8] = " (WiFi)";
    static const char fallback[17] = "Wireless CarPlay";
    uint8_t raw[SI_WCP_DISPLAY_CAP];
    char clean[SI_WCP_PEER_NAME_MAX + 1u];
    int fd;
    uint32_t raw_len = 0u;
    uint32_t i = 0u;
    uint32_t n = 0u;
    int prev_space = 0;

    p0916_si_memset(out, 0, SI_WCP_DISPLAY_CAP);
    if (base_len_out != NULL)
        *base_len_out = 0u;

    p0916_si_memset(raw, 0, sizeof raw);
    p0916_si_memset(clean, 0, sizeof clean);

    fd = p0916_si_open64(SI_WCP_PEER_NAME_PATH, QNX_O_RDONLY, 0);
    if (fd >= 0) {
        while (raw_len < (uint32_t)sizeof raw) {
            int nr = p0916_si_read(fd, raw + raw_len, (size_t)(sizeof raw - raw_len));
            if (nr <= 0)
                break;
            raw_len += (uint32_t)nr;
        }
        (void)p0916_si_close(fd);
    }

    for (i = 0u; i < raw_len; i++) {
        if (raw[i] == '\r' || raw[i] == '\n' || raw[i] == '\0') {
            raw_len = i;
            break;
        }
    }

    for (i = 0u; i < raw_len && n < SI_WCP_PEER_NAME_MAX;) {
        uint8_t b0 = raw[i];
        if (b0 < 0x80u) {
            i++;
            if (b0 == ' ' || b0 == '\t') {
                if (n > 0u && !prev_space && n < SI_WCP_PEER_NAME_MAX) {
                    clean[n++] = ' ';
                    prev_space = 1;
                }
            } else if (b0 > 0x20u && b0 < 0x7fu) {
                if (n + 1u > SI_WCP_PEER_NAME_MAX)
                    break;
                clean[n++] = (char)b0;
                prev_space = 0;
            }
            continue;
        }
        if ((b0 & 0xe0u) == 0xc0u) {
            uint8_t b1;
            if (i + 1u >= raw_len || b0 < 0xc2u || !si_is_utf8_cont(raw[i + 1u])) {
                i++;
                continue;
            }
            b1 = raw[i + 1u];
            i += 2u;
            if (b0 == 0xc2u && b1 == 0xa0u) {
                if (n > 0u && !prev_space && n < SI_WCP_PEER_NAME_MAX) {
                    clean[n++] = ' ';
                    prev_space = 1;
                }
                continue;
            }
            if (b0 == 0xc2u && ((b1 >= 0x80u && b1 <= 0x9fu) || b1 == 0xad))
                continue;
            if (n + 2u > SI_WCP_PEER_NAME_MAX)
                break;
            clean[n++] = (char)b0;
            clean[n++] = (char)b1;
            prev_space = 0;
            continue;
        }
        if ((b0 & 0xf0u) == 0xe0u) {
            uint8_t b1;
            uint8_t b2;
            if (i + 2u >= raw_len ||
                !si_is_utf8_cont(raw[i + 1u]) ||
                !si_is_utf8_cont(raw[i + 2u])) {
                i++;
                continue;
            }
            b1 = raw[i + 1u];
            b2 = raw[i + 2u];
            if ((b0 == 0xe0u && b1 < 0xa0u) || (b0 == 0xedu && b1 >= 0xa0u)) {
                i += 3u;
                continue;
            }
            i += 3u;
            if (n + 3u > SI_WCP_PEER_NAME_MAX)
                break;
            clean[n++] = (char)b0;
            clean[n++] = (char)b1;
            clean[n++] = (char)b2;
            prev_space = 0;
            continue;
        }
        if ((b0 & 0xf8u) == 0xf0u) {
            if (i + 3u >= raw_len || b0 > 0xf4u ||
                !si_is_utf8_cont(raw[i + 1u]) ||
                !si_is_utf8_cont(raw[i + 2u]) ||
                !si_is_utf8_cont(raw[i + 3u])) {
                i++;
                continue;
            }
            i += 4u;
            continue;
        }
        i++;
    }

    while (n > 0u && clean[n - 1u] == ' ')
        n--;
    clean[n] = '\0';

    p0916_si_memset(raw, 0, sizeof raw);
    if (n > 0u) {
        p0916_si_memcpy(out, clean, n);
        p0916_si_memcpy(out + n, suffix, 7u);
        out[n + 7u] = '\0';
        if (base_len_out != NULL)
            *base_len_out = n;
        p0916_si_memset(clean, 0, sizeof clean);
        return 1;
    }

    p0916_si_memcpy(out, fallback, 17u);
    p0916_si_memset(clean, 0, sizeof clean);
    return 0;
}

static int si_file_exists(const char *path)
{
    int fd = p0916_si_open64(path, QNX_O_RDONLY, 0);
    if (fd >= 0) {
        (void)p0916_si_close(fd);
        return 1;
    }
    return 0;
}

static void si_touch_file(const char *path)
{
    int fd = p0916_si_open64(path, QNX_O_WRONLY | QNX_O_CREAT, 0644);
    if (fd >= 0)
        (void)p0916_si_close(fd);
}

static uint32_t si_scan_wired_cp_present(const uint8_t *data_proxy, int32_t skip_dev_id)
{
    int32_t count = 0;
    uint8_t *const *entries = NULL;
    int32_t i;

    if (data_proxy == NULL)
        return 0u;
    p0916_si_memcpy(&count, data_proxy + (size_t)WCP_SI_DP_PRESENT_COUNT_OFF, sizeof count);
    if (count <= 0 || count > 32)
        return 0u;
    p0916_si_memcpy(&entries, data_proxy + (size_t)WCP_SI_DP_PRESENT_ENTRIES_OFF, sizeof entries);
    if (entries == NULL)
        return 0u;
    for (i = 0; i < count; i++) {
        const uint8_t *entry = NULL;
        int32_t dev_id = -1;
        uint32_t conn_method = 0u;
        p0916_si_memcpy(&entry, entries + i, sizeof entry);
        if (entry == NULL)
            continue;
        p0916_si_memcpy(&dev_id, entry + 0x00u, sizeof dev_id);
        if (dev_id == P0916_WCP_VIRT_DEV_ID || dev_id == skip_dev_id)
            continue;
        p0916_si_memcpy(&conn_method, entry + 0x1cu, sizeof conn_method);
        if ((conn_method & 2u) != 0u)
            return 1u;
    }
    return 0u;
}

void p0916_si_on_insert_present(const void *data_proxy)
{
    g_wired_cp_present = si_scan_wired_cp_present((const uint8_t *)data_proxy, -1);
}

void p0916_si_on_remove_present(const void *data_proxy, int32_t removed_dev_id)
{
    g_wired_cp_present = si_scan_wired_cp_present((const uint8_t *)data_proxy, removed_dev_id);
}
static uint32_t si_find_controller_listener_id(void)
{
    uint32_t id;

    for (id = 1u; id <= 5u; id++) {
        if (p0916_si_listener_array[id] != NULL && p0916_si_ao_reg_array[id] != NULL)
            return id;
    }
    return 0u;
}

static uint8_t *si_get_ready_controller(void)
{
    uint8_t *inst = p0916_si_controller_instance_ptr;
    void *dsi_impl;

    if (inst == NULL)
        return NULL;
    if (inst[0x11c] == 0u && !(inst[0x100] && inst[0x101] && inst[0x102] && inst[0x103]))
        return NULL;
    p0916_si_memcpy(&dsi_impl, inst + (size_t)WCP_SI_CTRL_DSI_IMPL_OFF, sizeof dsi_impl);
    if (dsi_impl == NULL)
        return NULL;
    return inst;
}

static int si_other_app_active(const uint8_t *inst)
{
    const uint8_t *data_proxy = inst + 0x108;
    int32_t active_app = -1;
    int32_t active_dev = -1;

    p0916_si_memcpy(&active_app, data_proxy + (size_t)WCP_SI_DP_ACTIVE_APP_OFF, sizeof active_app);
    p0916_si_memcpy(&active_dev, data_proxy + (size_t)WCP_SI_DP_ACTIVE_DEV_OFF, sizeof active_dev);
    return (active_app != -1 && active_dev != P0916_WCP_VIRT_DEV_ID);
}

static int si_is_virt_active(const uint8_t *inst)
{
    const uint8_t *data_proxy = inst + 0x108;
    int32_t active_dev = -1;

    p0916_si_memcpy(&active_dev, data_proxy + (size_t)WCP_SI_DP_ACTIVE_DEV_OFF, sizeof active_dev);
    return active_dev == P0916_WCP_VIRT_DEV_ID;
}

static int si_wired_busy(const uint8_t *inst)
{
    if (g_wired_cp_present != 0u)
        return 1;
    return inst != NULL && si_other_app_active(inst);
}

void p0916_si_note_bypass(uint32_t kind)
{
    if (kind == 3u)
        (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
    if (kind >= 1u && kind <= 3u) {
        g_bypass_counts[kind]++;
        if (g_bypass_counts[kind] == 1u) {
            if (kind == 1u)
                si_log_str("P0916_SI_BYPASS_PORT\n");
            else if (kind == 2u)
                si_log_str("P0916_SI_BYPASS_PREPARE\n");
            else
                si_log_str("P0916_SI_BYPASS_CLEANUP\n");
        }
    }
}

void p0916_si_on_same_connect(void)
{
    if (!g_started || !g_virt_inserted)
        return;
    __atomic_store_n(&g_virt_deactivated, 0u, __ATOMIC_RELEASE);
    (void)p0916_si_unlink(SI_WCP_MANUAL_DISC_PATH);
    if (!g_user_reconnect_req) {
        g_user_reconnect_req = 1u;
        si_log_str("P0916_SI_USER_RECONNECT\n");
    }
}

void p0916_si_on_user_disconnect(void)
{
    uint8_t *inst;

    if (!g_started)
        return;
    inst = si_get_ready_controller();
    if (inst == NULL)
        return;
    if (!si_is_virt_active(inst)) {
        si_log_str("P0916_SI_USER_DISC_IDLE\n");
        return;
    }
    si_touch_file(SI_WCP_MANUAL_DISC_PATH);
    (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
    (void)p0916_si_unlink(SI_WCP_BT_DIAL_REQ_PATH);
    __atomic_store_n(&g_virt_deactivated, 1u, __ATOMIC_RELEASE);
    si_log_str("P0916_SI_USER_DISCONNECT\n");
}

void p0916_si_on_user_connect(void)
{
    if (!g_started)
        return;
    __atomic_store_n(&g_virt_deactivated, 0u, __ATOMIC_RELEASE);
    (void)p0916_si_unlink(SI_WCP_MANUAL_DISC_PATH);
    si_log_str("P0916_SI_USER_CONNECT\n");
}

uint32_t p0916_si_is_virt_deactivated(void)
{
    if (!g_started)
        return 0u;
    if (__atomic_load_n(&g_virt_deactivated, __ATOMIC_ACQUIRE) != 0u) {
        si_log_str("P0916_SI_DEACT_BLOCK\n");
        return 1u;
    }
    return 0u;
}

void p0916_si_job_d1(struct p0916_si_job *job)
{
    (void)job;
}

void p0916_si_job_d0(struct p0916_si_job *job)
{
    if (job != NULL)
        p0916_si_free(job);
}

/* Executes ON CSmartphoneIntegratorController's ActiveObject thread. */
int p0916_si_job_execute(struct p0916_si_job *job)
{
    uint8_t *inst;
    uint8_t *data_proxy;
    void *dsi_impl = NULL;

    if (job == NULL)
        return 0;

    inst = si_get_ready_controller();
    if (inst == NULL) {
        g_job_pending = 0u;
        return 0;
    }
    data_proxy = inst + 0x108;
    p0916_si_memcpy(&dsi_impl, inst + (size_t)WCP_SI_CTRL_DSI_IMPL_OFF, sizeof dsi_impl);

    if (job->action == SI_JOB_INSERT) {
        if (si_wired_busy(inst) || si_file_exists(SI_WCP_WIRED_ACTIVE_PATH)) {
            si_log_str("P0916_SI_SKIP_WIRED_ACTIVE\n");
            g_job_pending = 0u;
            return 0;
        }
        if (!g_virt_inserted) {
            /* CDeviceInfo exact P0916 layout (0x9c bytes, 8-byte aligned). */
            uint64_t info_storage[20]; /* 160 B >= 0x9c B */
            uint8_t *info = (uint8_t *)info_storage;
            char disp_name[SI_WCP_DISPLAY_CAP];
            uint32_t base_len = 0u;
            int is_custom;
            uint64_t usb_id = (uint64_t)P0916_WCP_VIRT_DEV_ID;
            uint16_t vid = 0x05acu;
            uint16_t pid = 0x12a8u;
            uint32_t conn_type = 1u;   /* USB (stock P0916 MMI HMI compatible) */
            uint32_t conn_method = 2u; /* bit 1 = CarPlay */
            int32_t port_idx = 0xff;
            int32_t dev_state = 0;     /* ready */

            is_custom = si_build_display_name(disp_name, &base_len);

            p0916_si_memset(info, 0, 0x9cu);
            p0916_si_memcpy(info + 0x00, &usb_id, sizeof usb_id);
            p0916_si_memcpy(info + 0x08, &vid, sizeof vid);
            p0916_si_memcpy(info + 0x0a, &pid, sizeof pid);
            p0916_si_memcpy(info + 0x10, &conn_type, sizeof conn_type);
            p0916_si_memcpy(info + 0x14, &conn_method, sizeof conn_method);
            p0916_si_ustr8_ctor(info + 0x18, disp_name, 3u, 0u, 0u, NULL);
            p0916_si_ustr8_ctor(info + 0x40, "WCP:00:00:00:00:57:00", 3u, 0u, 0u, NULL);
            p0916_si_ustr8_ctor(info + 0x68, "P0916WCP0001", 3u, 0u, 0u, NULL);
            p0916_si_memcpy(info + 0x90, &port_idx, sizeof port_idx);
            p0916_si_memcpy(info + 0x94, &dev_state, sizeof dev_state);
            info[0x98] = 0u;

            p0916_si_insert_present_device(data_proxy, P0916_WCP_VIRT_DEV_ID, info);

            p0916_si_ustr8_dtor(info + 0x68);
            p0916_si_ustr8_dtor(info + 0x40);
            p0916_si_ustr8_dtor(info + 0x18);

            p0916_si_memcpy(g_inserted_name, disp_name, sizeof g_inserted_name);
            p0916_si_memset(disp_name, 0, sizeof disp_name);

            g_virt_inserted = 1u;
            si_log_str("P0916_SI_VIRT_INSERTED\n");
            if (is_custom)
                si_log_name_custom(base_len);
            else
                si_log_str("P0916_SI_NAME_FALLBACK\n");
            p0916_si_update_discovered(dsi_impl, data_proxy + (size_t)WCP_SI_DP_DISCOVERED_OFF, 1u);
        }
    } else if (job->action == SI_JOB_REMOVE) {
        (void)p0916_si_unlink(SI_WCP_SERVER_READY_PATH);
        (void)p0916_si_unlink(SI_WCP_AIRPLAY_ACTIVE_PATH);
        (void)p0916_si_unlink(SI_WCP_BT_RELEASE_PATH);
        p0916_si_memset(g_inserted_name, 0, sizeof g_inserted_name);
        if (g_virt_inserted) {
            p0916_si_remove_present_device(data_proxy, P0916_WCP_VIRT_DEV_ID);
            p0916_si_on_device_removed(inst, P0916_WCP_VIRT_DEV_ID, 0u);
#if WCP_SI_CLEAR_RESTART_ON_REMOVE
            data_proxy[(size_t)WCP_SI_DP_INTERNAL_RESTART_OFF] = 0u;
#endif
            g_virt_inserted = 0u;
            si_log_str("P0916_SI_VIRT_REMOVED\n");
        }
    } else if (job->action == SI_JOB_CONNECT_FALLBACK) {
        if (si_wired_busy(inst) || si_file_exists(SI_WCP_WIRED_ACTIVE_PATH)) {
            si_log_str("P0916_SI_SKIP_WIRED_ACTIVE\n");
            g_job_pending = 0u;
            return 0;
        }
        if (g_virt_inserted && !si_is_virt_active(inst)) {
            p0916_si_connect(inst, P0916_WCP_VIRT_DEV_ID, 0u); /* 0 = CARPLAY */
            si_log_str("P0916_SI_CONNECT_FALLBACK\n");
        }
    }

    g_job_pending = 0u;
    return 0;
}

static const void *const g_si_job_vtable[6] = {
    NULL,
    NULL,
    (const void *)p0916_si_job_d1,
    (const void *)p0916_si_job_d0,
    (const void *)p0916_si_job_execute,
    (const void *)p0916_si_ao_event_vptr3,
};

int p0916_si_enqueue_action(uint32_t action)
{
    uint32_t listener_id;
    struct p0916_si_job *job;
    int rc;

    if (g_job_pending)
        return 0;
    listener_id = si_find_controller_listener_id();
    if (listener_id == 0u)
        return 0;
    job = (struct p0916_si_job *)p0916_si_malloc(sizeof *job);
    if (job == NULL)
        return 0;
    p0916_si_memset(job, 0, sizeof *job);
    job->vptr = &g_si_job_vtable[2];
    job->listener_id = listener_id;
    job->action = action;
    g_job_pending = 1u;
    rc = p0916_si_ao_enqueue(job, 0u);
    if (rc == 0) {
        g_job_pending = 0u;
        p0916_si_free(job);
        return 0;
    }
    return 1;
}

static void si_wait_job_done(uint32_t max_ticks)
{
    uint32_t t;

    for (t = 0u; t < max_ticks && g_job_pending; t++)
        (void)p0916_si_usleep(100000u);
}

static int si_wait_hmi_active(uint32_t max_ticks)
{
    uint32_t wait_ticks;
    uint8_t *cur_inst;

    for (wait_ticks = 0u; wait_ticks <= max_ticks; wait_ticks++) {
        if (si_file_exists(SI_WCP_STOP_PATH))
            return 1;
        cur_inst = si_get_ready_controller();
        if (cur_inst == NULL || si_wired_busy(cur_inst) || si_file_exists(SI_WCP_WIRED_ACTIVE_PATH))
            return 1;
        if (si_is_virt_active(cur_inst)) {
            si_log_str("P0916_SI_HMI_CONNECTED\n");
            return 1;
        }
        if (wait_ticks < max_ticks)
            (void)p0916_si_usleep(100000u);
    }
    return 0;
}

static int si_insert_and_wait_hmi(void)
{
    uint8_t *cur_inst;

    if (!p0916_si_enqueue_action(SI_JOB_INSERT))
        return 0;
    si_wait_job_done(10u);
    if (!g_virt_inserted)
        return 0;

    if (si_wait_hmi_active(30u))
        return 1;

    if (g_virt_inserted && p0916_si_enqueue_action(SI_JOB_REMOVE)) {
        si_wait_job_done(20u);
        if (!g_virt_inserted) {
            (void)p0916_si_usleep(600000u);
            if (!si_file_exists(SI_WCP_STOP_PATH)) {
                cur_inst = si_get_ready_controller();
                if (cur_inst != NULL && !si_wired_busy(cur_inst) &&
                    !si_file_exists(SI_WCP_WIRED_ACTIVE_PATH) &&
                    p0916_si_enqueue_action(SI_JOB_INSERT)) {
                    si_wait_job_done(10u);
                    if (g_virt_inserted) {
                        si_log_str("P0916_SI_HMI_RETRY_INSERT\n");
                        if (si_wait_hmi_active(30u))
                            return 1;
                    }
                }
            }
        }
    }

    cur_inst = si_get_ready_controller();
    if (!si_file_exists(SI_WCP_STOP_PATH) && cur_inst != NULL &&
        !si_wired_busy(cur_inst) && !si_file_exists(SI_WCP_WIRED_ACTIVE_PATH) &&
        g_virt_inserted && !si_is_virt_active(cur_inst)) {
        if (p0916_si_enqueue_action(SI_JOB_CONNECT_FALLBACK))
            si_wait_job_done(10u);
    }
    return 1;
}

static int si_bounce_and_wait_hmi(void)
{
    if (p0916_si_enqueue_action(SI_JOB_REMOVE))
        si_wait_job_done(20u);
    if (!g_virt_inserted) {
        (void)p0916_si_usleep(600000u);
        return si_insert_and_wait_hmi();
    }
    return 0;
}

static void *si_watcher_thread(void *arg)
{
    uint32_t wait_ticks;
    uint32_t reconnect_cooldown = 0u;
    uint32_t virt_idle_ticks = 0u;
    uint32_t late_bounce_done = 0u;
    uint32_t wired_active = 0u;
    uint32_t wired_clear_ticks = 0u;
    uint32_t wired_had_manual_disc = 0u;
    uint32_t name_wait_ticks = 0u;

    (void)arg;
    while (si_get_ready_controller() == NULL || si_find_controller_listener_id() == 0u) {
        if (si_file_exists(SI_WCP_STOP_PATH)) {
            (void)p0916_si_unlink(SI_WCP_STOP_PATH);
            si_log_str("P0916_SI_STOPPED\n");
            return NULL;
        }
        (void)p0916_si_usleep(200000u);
    }

    si_log_str("P0916_SI_READY\n");

    for (;;) {
        int has_stop = si_file_exists(SI_WCP_STOP_PATH);
        int has_trigger = si_file_exists(SI_WCP_TRIGGER_PATH);
        int has_sta = si_file_exists(SI_WCP_STA_PATH);
        int has_peer = si_file_exists(SI_WCP_PEER_PATH);
        uint8_t *wired_inst;
        int wired_busy;
        int manual_disc = si_file_exists(SI_WCP_MANUAL_DISC_PATH);

        if (__atomic_load_n(&g_virt_deactivated, __ATOMIC_ACQUIRE) != 0u && !manual_disc) {
            __atomic_store_n(&g_virt_deactivated, 0u, __ATOMIC_RELEASE);
            si_log_str("P0916_SI_DEACT_CLEARED\n");
        }

        if (reconnect_cooldown > 0u)
            reconnect_cooldown--;

        if (has_stop) {
            if (g_virt_inserted) {
                (void)p0916_si_enqueue_action(SI_JOB_REMOVE);
                for (wait_ticks = 0u; wait_ticks < 20u && g_virt_inserted; wait_ticks++)
                    (void)p0916_si_usleep(100000u);
            }
            if (wired_active)
                (void)p0916_si_unlink(SI_WCP_WIRED_ACTIVE_PATH);
            (void)p0916_si_unlink(SI_WCP_STOP_PATH);
            si_log_str("P0916_SI_STOPPED\n");
            return NULL;
        }

        wired_inst = si_get_ready_controller();
        wired_busy = si_wired_busy(wired_inst);
        if (wired_busy) {
            wired_clear_ticks = 0u;
            if (!wired_active) {
                wired_active = 1u;
                wired_had_manual_disc = si_file_exists(SI_WCP_MANUAL_DISC_PATH) ? 1u : 0u;
                si_touch_file(SI_WCP_WIRED_ACTIVE_PATH);
                si_log_str("P0916_SI_WIRED_ACTIVE\n");
            }
            if (has_trigger)
                (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
            g_user_reconnect_req = 0u;
            virt_idle_ticks = 0u;
            late_bounce_done = 0u;
            if (g_virt_inserted) {
                si_log_str("P0916_SI_WIRED_YIELD\n");
                if (p0916_si_enqueue_action(SI_JOB_REMOVE))
                    si_wait_job_done(20u);
            }
            (void)p0916_si_usleep(200000u);
            continue;
        } else if (wired_active) {
            if (has_trigger)
                (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
            g_user_reconnect_req = 0u;
            wired_clear_ticks++;
            if (wired_clear_ticks < SI_WCP_WIRED_CLEAR_TICKS) {
                (void)p0916_si_usleep(200000u);
                continue;
            }
            wired_active = 0u;
            wired_clear_ticks = 0u;
            (void)p0916_si_unlink(SI_WCP_WIRED_ACTIVE_PATH);
            if (!wired_had_manual_disc)
                (void)p0916_si_unlink(SI_WCP_MANUAL_DISC_PATH);
            wired_had_manual_disc = 0u;
            reconnect_cooldown = 0u;
            si_log_str("P0916_SI_WIRED_CLEARED\n");
            (void)p0916_si_usleep(200000u);
            continue;
        }

        if (!g_virt_inserted) {
            virt_idle_ticks = 0u;
            g_user_reconnect_req = 0u;
            late_bounce_done = 0u;
            if (manual_disc) {
                if (has_trigger)
                    (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
                name_wait_ticks = 0u;
            } else if (has_trigger || (has_sta && has_peer)) {
                uint8_t *inst = si_get_ready_controller();
                if (!si_file_exists(SI_WCP_PEER_NAME_PATH) &&
                    name_wait_ticks < SI_WCP_NAME_WAIT_TICKS) {
                    name_wait_ticks++;
                } else if (inst != NULL && !si_other_app_active(inst)) {
                    if (!si_file_exists(SI_WCP_PEER_NAME_PATH) &&
                        name_wait_ticks >= SI_WCP_NAME_WAIT_TICKS) {
                        si_log_str("P0916_SI_NAME_WAIT_TMO\n");
                    }
                    name_wait_ticks = 0u;
                    if (has_trigger)
                        (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
                    if (si_insert_and_wait_hmi()) {
                        reconnect_cooldown = 15u;
                        if (si_file_exists(SI_WCP_STOP_PATH))
                            continue;
                    }
                }
            } else {
                name_wait_ticks = 0u;
            }
        } else {
            uint8_t *inst = si_get_ready_controller();
            int airplay_active = si_file_exists(SI_WCP_AIRPLAY_ACTIVE_PATH);
            int user_req = g_user_reconnect_req != 0u;

            if (user_req) {
                g_user_reconnect_req = 0u;
                if (has_trigger)
                    (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
                if (reconnect_cooldown == 0u && inst != NULL && !si_other_app_active(inst)) {
                    virt_idle_ticks = 0u;
                    late_bounce_done = 0u;
                    if (si_bounce_and_wait_hmi()) {
                        reconnect_cooldown = 25u;
                        if (si_file_exists(SI_WCP_STOP_PATH))
                            continue;
                    }
                    (void)p0916_si_usleep(200000u);
                    continue;
                }
            }

            if (manual_disc) {
                if (has_trigger)
                    (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
                virt_idle_ticks = 0u;
                (void)p0916_si_usleep(200000u);
                continue;
            }

            if (inst != NULL && si_is_virt_active(inst) && !airplay_active) {
                if (virt_idle_ticks < 60000u)
                    virt_idle_ticks++;
            } else if (inst != NULL && si_is_virt_active(inst) && airplay_active) {
                if (virt_idle_ticks >= 70u && !late_bounce_done &&
                    reconnect_cooldown == 0u && !si_other_app_active(inst)) {
                    late_bounce_done = 1u;
                    virt_idle_ticks = 0u;
                    if (has_trigger)
                        (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
                    si_log_str("P0916_SI_LATE_AIRPLAY_BOUNCE\n");
                    if (si_bounce_and_wait_hmi()) {
                        reconnect_cooldown = 25u;
                        if (si_file_exists(SI_WCP_STOP_PATH))
                            continue;
                    }
                    (void)p0916_si_usleep(200000u);
                    continue;
                }
                if (virt_idle_ticks < 70u)
                    late_bounce_done = 0u;
                virt_idle_ticks = 0u;
            } else {
                virt_idle_ticks = 0u;
            }

            if (has_trigger) {
                (void)p0916_si_unlink(SI_WCP_TRIGGER_PATH);
                if (reconnect_cooldown == 0u && inst != NULL && !si_other_app_active(inst)) {
                    int do_bounce = 0;
                    if (!si_is_virt_active(inst)) {
                        do_bounce = 1;
                    } else if (!airplay_active && virt_idle_ticks >= 75u) {
                        si_log_str("P0916_SI_BOUNCE_STALE\n");
                        do_bounce = 1;
                    } else if (!airplay_active && g_inserted_name[0] != '\0') {
                        char cur_name[SI_WCP_DISPLAY_CAP];
                        (void)si_build_display_name(cur_name, NULL);
                        if (!si_cstr_eq(cur_name, g_inserted_name)) {
                            si_log_str("P0916_SI_BOUNCE_NAME_CHANGE\n");
                            do_bounce = 1;
                        }
                        p0916_si_memset(cur_name, 0, sizeof cur_name);
                    }
                    if (do_bounce && si_bounce_and_wait_hmi()) {
                        reconnect_cooldown = 15u;
                        virt_idle_ticks = 0u;
                        late_bounce_done = 0u;
                        if (si_file_exists(SI_WCP_STOP_PATH))
                            continue;
                    }
                }
            }
        }

        (void)p0916_si_usleep(200000u);
    }
}

#if WCP_SI_WATCHER_USE_OSAL_THREAD
static void si_watcher_d1(void *self)
{
    (void)self;
}

static void si_watcher_d0(void *self)
{
    if (self != NULL)
        p0916_si_free(self);
}

static void si_watcher_run(void *self, const void *thread)
{
    (void)self;
    (void)thread;
    (void)si_watcher_thread(NULL);
}

static const void *const g_si_watcher_vtable[5] = {
    NULL,
    NULL,
    (const void *)si_watcher_d1,
    (const void *)si_watcher_d0,
    (const void *)si_watcher_run,
};
#endif

void p0916_si_on_main_start(void)
{
    int fd;
#if !WCP_SI_WATCHER_USE_OSAL_THREAD
    void *handle;
    void *lookup;
    qnx_pthread_create_fn create_fn;
    qnx_pthread_detach_fn detach_fn;
    uint32_t tid = 0u;
#endif

    if (p0916_si_state_magic != 0x50395349u || g_started)
        return;
    /* Activate ONLY when the RAM trial directory already exists. */
    fd = p0916_si_open64(SI_WCP_LOG_PATH, QNX_O_WRONLY | QNX_O_CREAT | QNX_O_APPEND, 0600);
    if (fd < 0)
        return;
    (void)p0916_si_write(fd, "P0916_SI_STARTED\n", 17u);
    (void)p0916_si_close(fd);
    g_started = 1u;
    g_wired_cp_present = 0u;
    g_virt_deactivated = 0u;
    (void)p0916_si_unlink(SI_WCP_WIRED_ACTIVE_PATH);

#if WCP_SI_WATCHER_USE_OSAL_THREAD
    {
        uint8_t *thr_obj = (uint8_t *)p0916_si_malloc(0x104u);
        const void *const *vptr = &g_si_watcher_vtable[2];

        if (thr_obj == NULL) {
            si_log_str("P0916_SI_THREAD_ERR_ALLOC\n");
            return;
        }
        p0916_si_memset(thr_obj, 0, 0x104u);
        p0916_si_memcpy(thr_obj, &vptr, sizeof vptr);
        p0916_si_util_thread_ctor(thr_obj + 4u, thr_obj, "wcp_watch", 0u, 0u);
        if (p0916_si_osal_thread_start(thr_obj + 4u) != 0) {
            si_log_str("P0916_SI_THREAD_ERR_CREATE\n");
            return;
        }
        si_log_str("P0916_SI_THREAD_OK\n");
    }
#else
    /* QNX 6.5 RTLD_DEFAULT resolves against the caller's mapped module, which fails
     * for appended segment 0x1d1000; open an explicit handle on libc.so.3 instead. */
    handle = p0916_si_dlopen("libc.so.3", QNX_RTLD_LAZY | QNX_RTLD_NOLOAD);
    if (handle == NULL)
        handle = p0916_si_dlopen("/proc/boot/libc.so.3", QNX_RTLD_LAZY | QNX_RTLD_NOLOAD);
    if (handle == NULL)
        handle = p0916_si_dlopen("libc.so.3", QNX_RTLD_NOW | QNX_RTLD_LOCAL);
    if (handle == NULL)
        handle = p0916_si_dlopen(NULL, QNX_RTLD_LAZY);
    lookup = handle != NULL ? handle : QNX_RTLD_DEFAULT;

    create_fn = (qnx_pthread_create_fn)p0916_si_dlsym(lookup, "pthread_create");
    if (create_fn == NULL && handle != NULL)
        create_fn = (qnx_pthread_create_fn)p0916_si_dlsym(QNX_RTLD_DEFAULT, "pthread_create");
    if (create_fn == NULL) {
        si_log_str(handle == NULL ? "P0916_SI_THREAD_ERR_DLOPEN\n" : "P0916_SI_THREAD_ERR_SYM\n");
        return;
    }

    detach_fn = (qnx_pthread_detach_fn)p0916_si_dlsym(lookup, "pthread_detach");
    if (detach_fn == NULL && handle != NULL)
        detach_fn = (qnx_pthread_detach_fn)p0916_si_dlsym(QNX_RTLD_DEFAULT, "pthread_detach");

    if (create_fn(&tid, NULL, si_watcher_thread, NULL) != 0) {
        si_log_str("P0916_SI_THREAD_ERR_CREATE\n");
        return;
    }
    if (detach_fn != NULL)
        (void)detach_fn(tid);
    si_log_str("P0916_SI_THREAD_OK\n");
#endif
}

void p0916_si_on_proc_start(void *proc_raw)
{
    struct ipl_string exe;
    struct ipl_env_vec vec;
    int is_dio;
    uint8_t *inst;
    int32_t active_dev = -1;
    char mac_buf[18];
    int ok = 1;

    if (!g_started || proc_raw == NULL)
        return;

    p0916_si_memcpy(&exe, (const uint8_t *)proc_raw + 0x10u, sizeof exe);
    p0916_si_memcpy(&vec, (const uint8_t *)proc_raw + 0x28u, sizeof vec);

    if (vec.size > vec.cap || vec.size > 64u || (vec.size > 0u && vec.data == NULL))
        return;

    is_dio = si_cstr_contains_dio(exe.ptr, exe.len) ||
             si_env_has_key(&vec, "IPL_CONFIG_DIR_DIO_MANAGER");
    if (!is_dio)
        return;

    inst = p0916_si_controller_instance_ptr;
    if (inst != NULL)
        p0916_si_memcpy(&active_dev, inst + 0x108u + (size_t)WCP_SI_DP_ACTIVE_DEV_OFF, sizeof active_dev);
    if (active_dev != P0916_WCP_VIRT_DEV_ID) {
        si_log_str("P0916_SI_PROC_START_WIRED\n");
        return;
    }

    (void)p0916_si_unlink(SI_WCP_SERVER_READY_PATH);
    (void)p0916_si_unlink(SI_WCP_AIRPLAY_ACTIVE_PATH);
    (void)p0916_si_unlink(SI_WCP_BT_RELEASE_PATH);

    if (!si_read_dev_mac(mac_buf)) {
        si_log_str("P0916_SI_PROC_WCP_ENV_NO_MAC\n");
        return;
    }

    ok = ok && si_env_upsert(&vec, "IPL_CONFIG_DIR_DIO_MANAGER", "/ramdisk/p0916-btstack-trial/dio_cfg");
    ok = ok && si_env_prepend_colon(&vec, "LD_PRELOAD", "/ramdisk/p0916-btstack-trial/libp0916_wcp_hook.so");
    ok = ok && si_env_upsert(&vec, "P0916_WCP_SI_MANAGED", "1");
    ok = ok && si_env_upsert(&vec, "P0916_WCP_IFACE", "uap0");
    ok = ok && si_env_upsert(&vec, "P0916_WCP_DEV_MAC", mac_buf);
    ok = ok && si_env_upsert(&vec, "P0916_WCP_PEER_FILE", "/ramdisk/p0916-btstack-trial/auth_peer.bin");
    ok = ok && si_env_upsert(&vec, "P0916_WCP_STA_FILE", "/ramdisk/p0916-btstack-trial/sta.ready");
    ok = ok && si_env_upsert(&vec, "P0916_WCP_PAIR_DIR", "/ramdisk/p0916-btstack-trial/pair_store");
    ok = ok && si_env_upsert(&vec, "P0916_WCP_PAIRING_ID_FILE", "/ramdisk/p0916-btstack-trial/pairing_id.txt");
    ok = ok && si_env_upsert(&vec, "P0916_WCP_LOG", "/ramdisk/p0916-btstack-trial/wcp_receiver.log");
    p0916_si_memset(mac_buf, 0, sizeof mac_buf);

    p0916_si_memcpy((uint8_t *)proc_raw + 0x28u, &vec, sizeof vec);
    si_log_str(ok ? "P0916_SI_PROC_WCP_ENV_OK\n" : "P0916_SI_PROC_WCP_ENV_ERR\n");
}
