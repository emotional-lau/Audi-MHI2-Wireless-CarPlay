#include "wcp_ctrl_client.h"
#include "qnx65_abi.h"
#include "wcp_crypto.h"

#ifdef WCP_HOST_TEST
#include <stdio.h>
#endif

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F')
        return 10 + (c - 'A');
    return -1;
}

static char ascii_tolower(char c)
{
    if (c >= 'A' && c <= 'Z')
        return (char)(c + ('a' - 'A'));
    return c;
}

static int valid_http_header_val(const char *s)
{
    if (!s || s[0] == '\0')
        return 0;
    for (size_t i = 0u; s[i] != '\0'; ++i) {
        uint8_t b = (uint8_t)s[i];
        if (b < 0x20u || b > 0x7eu)
            return 0;
    }
    return 1;
}

int wcp_ctrl_parse_mac(const char *s, uint8_t out[6])
{
    if (!s || !out)
        return 0;
    for (size_t i = 0u; i < 6u; ++i) {
        int hi = hex_nibble(s[i * 3u]);
        int lo = hex_nibble(s[i * 3u + 1u]);
        if (hi < 0 || lo < 0)
            return 0;
        if (i < 5u && s[i * 3u + 2u] != ':')
            return 0;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    if (s[17] != '\0')
        return 0;
    return 1;
}

uint64_t wcp_ctrl_mac_to_u64(const uint8_t mac[6])
{
    if (!mac)
        return 0ULL;
    return ((uint64_t)mac[0] << 40) |
           ((uint64_t)mac[1] << 32) |
           ((uint64_t)mac[2] << 24) |
           ((uint64_t)mac[3] << 16) |
           ((uint64_t)mac[4] << 8) |
           (uint64_t)mac[5];
}

int wcp_ctrl_txt_matches_mac(const uint8_t *txt, size_t txt_len, const uint8_t expected[6])
{
    if (!txt || !expected || txt_len == 0u)
        return 0;

    size_t pos = 0u;
    int seen_id = 0;
    int matched = 0;

    while (pos < txt_len) {
        size_t flen = (size_t)txt[pos++];
        if (flen == 0u || flen > txt_len - pos)
            return 0;
        const uint8_t *field = txt + pos;
        pos += flen;

        if (flen >= 3u &&
            ascii_tolower((char)field[0]) == 'i' &&
            ascii_tolower((char)field[1]) == 'd' &&
            field[2] == '=') {
            if (seen_id)
                return 0;
            seen_id = 1;
            if (flen != 3u + 17u)
                return 0;
            char mac_str[18];
            memcpy(mac_str, field + 3u, 17u);
            mac_str[17] = '\0';
            uint8_t parsed[6];
            if (!wcp_ctrl_parse_mac(mac_str, parsed))
                return 0;
            matched = (memcmp(parsed, expected, 6u) == 0);
        }
    }
    return seen_id && matched;
}

int wcp_ctrl_build_connect_req(const char *host, uint64_t receiver_dev_id, const char *srcver,
                               char *out, size_t out_cap, size_t *out_len)
{
    if (!out || out_cap == 0u || !valid_http_header_val(host) || !valid_http_header_val(srcver))
        return 0;

    char dev_dec[24];
    wcp_u64_to_dec(receiver_dev_id, dev_dec, sizeof(dev_dec));

    int n = snprintf(out, out_cap,
                     "GET /ctrl-int/1/connect HTTP/1.1\r\n"
                     "Host: %s\r\n"
                     "User-Agent: AirPlay/%s\r\n"
                     "AirPlay-Receiver-Device-ID: %s\r\n"
                     "Connection: close\r\n\r\n",
                     host, srcver, dev_dec);
    if (n <= 0 || (size_t)n >= out_cap)
        return 0;
    if (out_len)
        *out_len = (size_t)n;
    return 1;
}

int wcp_ctrl_parse_http_status(const uint8_t *resp, size_t len, uint16_t *status_out)
{
    if (!resp || len < 16u || !status_out)
        return 0;

    size_t hdr_end = 0u;
    size_t line_end = 0u;
    for (size_t i = 0u; i + 1u < len; ++i) {
        if (line_end == 0u && resp[i] == '\r' && resp[i + 1u] == '\n')
            line_end = i;
        if (i + 3u < len && resp[i] == '\r' && resp[i + 1u] == '\n' &&
            resp[i + 2u] == '\r' && resp[i + 3u] == '\n') {
            hdr_end = i + 4u;
            break;
        }
    }
    if (hdr_end == 0u || line_end < 12u)
        return 0;

    if (memcmp(resp, "HTTP/1.0 ", 9u) != 0 && memcmp(resp, "HTTP/1.1 ", 9u) != 0)
        return 0;

    const uint8_t *p = resp + 9u;
    while ((size_t)(p - resp) < line_end && (*p == ' ' || *p == '\t'))
        ++p;
    if ((size_t)(p - resp) + 3u > line_end)
        return 0;

    uint16_t code = 0u;
    for (size_t k = 0u; k < 3u; ++k) {
        if (p[k] < '0' || p[k] > '9')
            return 0;
        code = (uint16_t)(code * 10u + (uint16_t)(p[k] - '0'));
    }
    if ((size_t)(p - resp) + 3u < line_end &&
        p[3] != ' ' && p[3] != '\t')
        return 0;
    if (code < 100u || code > 599u)
        return 0;
    *status_out = code;
    return 1;
}

#ifndef WCP_HOST_TEST

typedef void (*browse_cb_t)(void *sdRef, uint32_t flags, uint32_t ifIdx, int errorCode,
                            const char *name, const char *regtype, const char *domain, void *ctx);
typedef void (*resolve_cb_t)(void *sdRef, uint32_t flags, uint32_t ifIdx, int errorCode,
                             const char *fullName, const char *host, uint16_t port,
                             uint16_t txtLen, const uint8_t *txt, void *ctx);
typedef void (*addr_cb_t)(void *sdRef, uint32_t flags, uint32_t ifIdx, int errorCode,
                          const char *host, const void *addr, uint32_t ttl, void *ctx);

typedef int (*dns_browse_fn)(void **sdRef, uint32_t flags, uint32_t ifIdx,
                             const char *regtype, const char *domain,
                             browse_cb_t cb, void *ctx);
typedef int (*dns_resolve_fn)(void **sdRef, uint32_t flags, uint32_t ifIdx,
                              const char *name, const char *regtype, const char *domain,
                              resolve_cb_t cb, void *ctx);
typedef int (*dns_getaddr_fn)(void **sdRef, uint32_t flags, uint32_t ifIdx,
                              uint32_t protocol, const char *host,
                              addr_cb_t cb, void *ctx);
typedef int (*dns_sockfd_fn)(void *sdRef);
typedef int (*dns_process_fn)(void *sdRef);
typedef void (*dns_dealloc_fn)(void *sdRef);
typedef int (*socket_connect_fn)(int fd, const void *sa, int timeout_secs);

struct dnssd_api {
    dns_browse_fn browse;
    dns_resolve_fn resolve;
    dns_getaddr_fn get_addr;
    dns_sockfd_fn sock_fd;
    dns_process_fn process;
    dns_dealloc_fn dealloc;
    socket_connect_fn socket_connect;
    int loaded;
};

#define CTRL_MAX_HITS 8u
#define CTRL_NAME_CAP 128u
#define CTRL_HOST_CAP 128u

struct browse_hit {
    char name[CTRL_NAME_CAP];
    char regtype[64];
    char domain[64];
    uint32_t ifIdx;
};

struct browse_ctx {
    struct browse_hit hits[CTRL_MAX_HITS];
    unsigned count;
    int err;
};

struct resolve_ctx {
    uint8_t peer_mac[6];
    char host[CTRL_HOST_CAP];
    uint16_t port;
    int done;
    int matched;
    int err;
};

struct addr_ctx {
    uint32_t target_if;
    uint16_t port;
    struct qnx_sockaddr_in v4;
    struct qnx_sockaddr_in6 v6;
    int has_v4;
    int has_v6;
    int err;
};

static struct wcp_ctrl_client_ops g_ops;
static struct dnssd_api g_dns;
static qnx_pthread_mutex_t g_ctrl_cli_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static int g_ctrl_cli_started = 0;
static volatile uint32_t g_ctrl_rearm_gen = 0u;

static int resolve_dnssd_api(void)
{
    if (g_dns.loaded)
        return g_dns.browse && g_dns.resolve && g_dns.get_addr &&
               g_dns.sock_fd && g_dns.process && g_dns.dealloc && g_dns.socket_connect;

#define DRES(field, sym) do { void *p__ = dlsym(QNX_RTLD_NEXT, (sym)); memcpy(&g_dns.field, &p__, sizeof(p__)); } while (0)
    DRES(browse, "DNSServiceBrowse");
    DRES(resolve, "DNSServiceResolve");
    DRES(get_addr, "DNSServiceGetAddrInfo");
    DRES(sock_fd, "DNSServiceRefSockFD");
    DRES(process, "DNSServiceProcessResult");
    DRES(dealloc, "DNSServiceRefDeallocate");
    DRES(socket_connect, "SocketConnect");
#undef DRES
    g_dns.loaded = 1;
    return g_dns.browse && g_dns.resolve && g_dns.get_addr &&
           g_dns.sock_fd && g_dns.process && g_dns.dealloc && g_dns.socket_connect;
}

static int file_exists(const char *path)
{
    qnx_FILE *fp = fopen(path, "rb");
    if (!fp)
        return 0;
    (void)fclose(fp);
    return 1;
}

static int read_exact_6(const char *path, uint8_t out[6])
{
    qnx_FILE *fp = fopen(path, "rb");
    if (!fp)
        return 0;
    uint8_t buf[7];
    size_t got = fread(buf, 1u, sizeof(buf), fp);
    (void)fclose(fp);
    if (got != 6u) {
        wcp_zero_mem(buf, sizeof(buf));
        return 0;
    }
    memcpy(out, buf, 6u);
    wcp_zero_mem(buf, sizeof(buf));
    return 1;
}

static void str_copy_safe(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0u)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= cap)
        len = cap - 1u;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void on_browse(void *sdRef, uint32_t flags, uint32_t ifIdx, int errorCode,
                      const char *name, const char *regtype, const char *domain, void *ctx)
{
    (void)sdRef;
    struct browse_ctx *b = (struct browse_ctx *)ctx;
    if (!b)
        return;
    b->err = errorCode;
    if (errorCode != 0 || (flags & 2u) == 0u || !name || !regtype || !domain)
        return;
    if (b->count >= CTRL_MAX_HITS)
        return;
    for (unsigned i = 0u; i < b->count; ++i) {
        if (b->hits[i].ifIdx == ifIdx && strcmp(b->hits[i].name, name) == 0)
            return;
    }
    struct browse_hit *h = &b->hits[b->count++];
    str_copy_safe(h->name, sizeof(h->name), name);
    str_copy_safe(h->regtype, sizeof(h->regtype), regtype);
    str_copy_safe(h->domain, sizeof(h->domain), domain);
    h->ifIdx = ifIdx;
}

static void on_resolve(void *sdRef, uint32_t flags, uint32_t ifIdx, int errorCode,
                       const char *fullName, const char *host, uint16_t port,
                       uint16_t txtLen, const uint8_t *txt, void *ctx)
{
    (void)sdRef;
    (void)flags;
    (void)ifIdx;
    (void)fullName;
    struct resolve_ctx *r = (struct resolve_ctx *)ctx;
    if (!r)
        return;
    r->err = errorCode;
    r->done = 1;
    if (errorCode != 0 || !host || !txt || port == 0u)
        return;
    if (!wcp_ctrl_txt_matches_mac(txt, (size_t)txtLen, r->peer_mac))
        return;
    r->matched = 1;
    r->port = qnx_ntohs(port);
    str_copy_safe(r->host, sizeof(r->host), host);
}

static void on_addr(void *sdRef, uint32_t flags, uint32_t ifIdx, int errorCode,
                    const char *host, const void *addr, uint32_t ttl, void *ctx)
{
    (void)sdRef;
    (void)host;
    (void)ttl;
    struct addr_ctx *a = (struct addr_ctx *)ctx;
    if (!a)
        return;
    a->err = errorCode;
    if (errorCode != 0 || (flags & 2u) == 0u || !addr || ifIdx != a->target_if)
        return;

    const uint8_t *raw = (const uint8_t *)addr;
    uint8_t fam = raw[1];
    if (fam == QNX_AF_INET) {
        uint8_t ip4[4];
        memcpy(ip4, raw + 4, 4u);
        if ((ip4[0] | ip4[1] | ip4[2] | ip4[3]) == 0u)
            return;
        if (ip4[0] == 169u && ip4[1] == 254u)
            return;
        if (!a->has_v4) {
            memset(&a->v4, 0, sizeof(a->v4));
            a->v4.sin_len = (uint8_t)sizeof(a->v4);
            a->v4.sin_family = QNX_AF_INET;
            a->v4.sin_port = qnx_htons(a->port);
            memcpy(&a->v4.sin_addr, ip4, 4u);
            a->has_v4 = 1;
        }
    } else if (fam == QNX_AF_INET6) {
        uint8_t ip6[16];
        memcpy(ip6, raw + 8, 16u);
        uint8_t any = 0u;
        for (unsigned i = 0u; i < 16u; ++i)
            any |= ip6[i];
        if (any == 0u || ip6[0] == 0xffu)
            return;
        if (!a->has_v6) {
            memset(&a->v6, 0, sizeof(a->v6));
            a->v6.sin6_len = (uint8_t)sizeof(a->v6);
            a->v6.sin6_family = QNX_AF_INET6;
            a->v6.sin6_port = qnx_htons(a->port);
            memcpy(a->v6.sin6_addr, ip6, 16u);
            uint32_t scope = 0u;
            if (ip6[0] == 0xfeu && (ip6[1] & 0xc0u) == 0x80u)
                scope = ifIdx;
            else
                memcpy(&scope, raw + 24, 4u);
            a->v6.sin6_scope_id = scope;
            a->has_v6 = 1;
        }
    }
}

static uint32_t monotonic_ms(void)
{
    struct qnx_timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    (void)clock_gettime(QNX_CLOCK_MONOTONIC, &ts);
    uint32_t ms = (uint32_t)ts.tv_sec * 1000u;
    uint32_t rem = (ts.tv_nsec >= 0) ? (uint32_t)ts.tv_nsec : 0u;
    uint32_t q = 0u, r = 0u;
    for (int i = 31; i >= 0; --i) {
        r = (r << 1) | ((rem >> (unsigned)i) & 1u);
        if (r >= 1000000u) {
            r -= 1000000u;
            q |= (1u << (unsigned)i);
        }
    }
    return ms + q;
}

static int pump_dnssd_until(void *sdRef, uint32_t timeout_ms, int (*stop_pred)(void *), void *pred_ctx)
{
    int fd = g_dns.sock_fd(sdRef);
    if (fd < 0)
        return -1;
    uint32_t start = monotonic_ms();
    while (!stop_pred(pred_ctx)) {
        uint32_t elapsed = monotonic_ms() - start;
        if (elapsed >= timeout_ms)
            return -2;
        uint32_t wait_ms = timeout_ms - elapsed;
        if (wait_ms > 200u)
            wait_ms = 200u;
        struct qnx_pollfd pfd;
        pfd.fd = fd;
        pfd.events = QNX_POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1u, (int)wait_ms);
        if (prc < 0) {
            if (qnx_errno == QNX_EINTR)
                continue;
            return -3;
        }
        if (prc > 0) {
            if ((pfd.revents & QNX_POLLIN) == 0)
                return -4;
            int crc = g_dns.process(sdRef);
            if (crc != 0)
                return crc;
        }
    }
    return 0;
}

static int browse_stop(void *ctx)
{
    struct browse_ctx *b = (struct browse_ctx *)ctx;
    return b->err != 0 || b->count > 0u;
}

static int resolve_stop(void *ctx)
{
    struct resolve_ctx *r = (struct resolve_ctx *)ctx;
    return r->done != 0 || r->err != 0;
}

static int addr_stop(void *ctx)
{
    struct addr_ctx *a = (struct addr_ctx *)ctx;
    return a->err != 0 || a->has_v4 != 0;
}

static int addr_any_stop(void *ctx)
{
    struct addr_ctx *a = (struct addr_ctx *)ctx;
    return a->err != 0 || a->has_v4 != 0 || a->has_v6 != 0;
}

static int send_ctrl_connect_tcp(const struct addr_ctx *actx, const char *host,
                                 uint64_t dev_id, uint16_t *http_status_out)
{
    char req[512];
    size_t req_len = 0u;
    if (!wcp_ctrl_build_connect_req(host, dev_id, "210.81", req, sizeof(req), &req_len))
        return -1;

    int family = actx->has_v4 ? QNX_AF_INET : QNX_AF_INET6;
    const void *sa = actx->has_v4 ? (const void *)&actx->v4 : (const void *)&actx->v6;

    int fd = socket(family, QNX_SOCK_STREAM, 0);
    if (fd < 0)
        return -2;

    int crc = g_dns.socket_connect(fd, sa, 3);
    if (crc != 0) {
        (void)close(fd);
        return crc;
    }

    size_t sent = 0u;
    uint32_t t0 = monotonic_ms();
    while (sent < req_len) {
        qnx_ssize_t n = write(fd, req + sent, req_len - sent);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        int err = qnx_errno;
        if (err == QNX_EINTR)
            continue;
        if ((err == QNX_EAGAIN || err == QNX_EWOULDBLOCK) && (monotonic_ms() - t0) < 3000u) {
            struct qnx_pollfd pfd;
            pfd.fd = fd;
            pfd.events = QNX_POLLOUT;
            pfd.revents = 0;
            (void)poll(&pfd, 1u, 200);
            continue;
        }
        (void)close(fd);
        return -3;
    }

    uint8_t resp[2048];
    size_t rlen = 0u;
    t0 = monotonic_ms();
    while (rlen < sizeof(resp)) {
        uint16_t code = 0u;
        if (wcp_ctrl_parse_http_status(resp, rlen, &code)) {
            *http_status_out = code;
            (void)close(fd);
            return 0;
        }
        uint32_t el = monotonic_ms() - t0;
        if (el >= 3000u)
            break;
        struct qnx_pollfd pfd;
        pfd.fd = fd;
        pfd.events = QNX_POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1u, 250);
        if (prc < 0) {
            if (qnx_errno == QNX_EINTR)
                continue;
            break;
        }
        if (prc == 0)
            continue;
        if ((pfd.revents & QNX_POLLIN) == 0)
            break;
        qnx_ssize_t got = recv(fd, resp + rlen, sizeof(resp) - rlen, 0);
        if (got > 0) {
            rlen += (size_t)got;
            continue;
        }
        if (got < 0 && (qnx_errno == QNX_EINTR || qnx_errno == QNX_EAGAIN || qnx_errno == QNX_EWOULDBLOCK))
            continue;
        break;
    }

    uint16_t final_code = 0u;
    int parsed = wcp_ctrl_parse_http_status(resp, rlen, &final_code);
    (void)close(fd);
    if (parsed) {
        *http_status_out = final_code;
        return 0;
    }
    return -4;
}

static int run_one_discovery_cycle(const char *iface, const uint8_t peer_mac[6], uint64_t dev_id)
{
    static int s_logged_ifidx = 0;
    uint32_t ifIdx = if_nametoindex(iface);
    if (ifIdx == 0u)
        ifIdx = g_ops.default_if_idx;
    if (ifIdx == 0u) {
        if (!s_logged_ifidx && g_ops.log_fn) {
            s_logged_ifidx = 1;
            g_ops.log_fn("WCP_CTRL_IFIDX_ZERO");
        }
        return 0;
    }
    s_logged_ifidx = 0;

    struct browse_ctx bctx;
    memset(&bctx, 0, sizeof(bctx));
    void *bref = NULL;
    int rc = g_dns.browse(&bref, 0u, ifIdx, "_carplay-ctrl._tcp", "local.", on_browse, &bctx);
    if (rc != 0 || !bref) {
        if (g_ops.log_fn)
            g_ops.log_fn("WCP_CTRL_BROWSE_ERR rc=%d", rc);
        if (rc == -65563) /* kDNSServiceErr_ServiceNotRunning */
            return -1;
        return 0;
    }
    int prc = pump_dnssd_until(bref, 2500u, browse_stop, &bctx);
    g_dns.dealloc(bref);
    if (prc == -65563 || bctx.err == -65563) {
        if (g_ops.log_fn)
            g_ops.log_fn("WCP_CTRL_BROWSE_ERR rc=-65563");
        return -1;
    }

    static int s_logged_empty = 0;
    if (bctx.count == 0u) {
        if (!s_logged_empty && g_ops.log_fn) {
            s_logged_empty = 1;
            g_ops.log_fn("WCP_CTRL_BROWSE_EMPTY err=%d", bctx.err);
        }
        return 0;
    }
    s_logged_empty = 0;
    if (g_ops.log_fn)
        g_ops.log_fn("WCP_CTRL_BROWSE_HITS count=%u", (unsigned)bctx.count);

    for (unsigned i = 0u; i < bctx.count; ++i) {
        const struct browse_hit *h = &bctx.hits[i];
        struct resolve_ctx rctx;
        memset(&rctx, 0, sizeof(rctx));
        memcpy(rctx.peer_mac, peer_mac, 6u);

        void *rref = NULL;
        rc = g_dns.resolve(&rref, 0u, h->ifIdx, h->name, h->regtype, h->domain, on_resolve, &rctx);
        if (rc != 0 || !rref) {
            if (g_ops.log_fn)
                g_ops.log_fn("WCP_CTRL_RESOLVE_ERR rc=%d", rc);
            continue;
        }
        (void)pump_dnssd_until(rref, 2000u, resolve_stop, &rctx);
        g_dns.dealloc(rref);
        wcp_zero_mem(rctx.peer_mac, sizeof(rctx.peer_mac));

        if (!rctx.done) {
            if (g_ops.log_fn)
                g_ops.log_fn("WCP_CTRL_RESOLVE_TIMEOUT err=%d", rctx.err);
            continue;
        }
        if (g_ops.log_fn)
            g_ops.log_fn("WCP_CTRL_RESOLVE match=%d port=%u", rctx.matched, (unsigned)rctx.port);
        if (!rctx.matched || rctx.port == 0u)
            continue;

        struct addr_ctx actx;
        memset(&actx, 0, sizeof(actx));
        actx.target_if = h->ifIdx;
        actx.port = rctx.port;

        void *aref = NULL;
        rc = g_dns.get_addr(&aref, 0u, h->ifIdx, 3u, rctx.host, on_addr, &actx);
        if (rc != 0 || !aref) {
            if (g_ops.log_fn)
                g_ops.log_fn("WCP_CTRL_ADDR_ERR rc=%d", rc);
            continue;
        }
        (void)pump_dnssd_until(aref, 1500u, addr_any_stop, &actx);
        if (!actx.has_v4 && actx.has_v6 && actx.err == 0)
            (void)pump_dnssd_until(aref, 400u, addr_stop, &actx);
        g_dns.dealloc(aref);

        if (!actx.has_v4 && !actx.has_v6) {
            if (g_ops.log_fn)
                g_ops.log_fn("WCP_CTRL_ADDR_NONE err=%d", actx.err);
            continue;
        }
        if (g_ops.log_fn)
            g_ops.log_fn("WCP_CTRL_ADDR_OK fam=%d", actx.has_v4 ? QNX_AF_INET : QNX_AF_INET6);

        uint16_t http = 0u;
        int crc = send_ctrl_connect_tcp(&actx, rctx.host, dev_id, &http);
        if (crc == 0) {
            if (g_ops.log_fn)
                g_ops.log_fn("WCP_CTRL_CONNECT http=%u", (unsigned)http);
            if (http == 200u)
                return 1;
        } else if (g_ops.log_fn) {
            g_ops.log_fn("WCP_CTRL_CONNECT_ERR rc=%d", crc);
        }
    }
    return 0;
}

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
                                int (*discover_fn)(const char *iface, const uint8_t peer_mac[6], uint64_t dev_id))
{
    if (!ops || !st || !dev_id_io)
        return 1u;

    if (ops->has_active_ctrl_fn && ops->has_active_ctrl_fn()) {
        st->dialed_once = 0;
        st->logged_manual_pause = 0;
        st->logged_wired_pause = 0;
        st->logged_not_ready = 0;
        st->mdns_down = 0;
        st->start_ms = now_ms;
        return 2u;
    }

    if (wired_active_file && wired_active_file[0] != '\0' && file_exists(wired_active_file)) {
        st->dialed_once = 0;
        st->logged_wait = 0;
        st->start_ms = now_ms;
        if (!st->logged_wired_pause) {
            st->logged_wired_pause = 1;
            if (ops->log_fn)
                ops->log_fn("WCP_CTRL_PAUSED_WIRED");
        }
        return 1u;
    }
    if (st->logged_wired_pause) {
        st->logged_wired_pause = 0;
        st->start_ms = now_ms;
    }

    if (manual_disc_file && manual_disc_file[0] != '\0' && file_exists(manual_disc_file)) {
        st->dialed_once = 0;
        st->logged_wait = 0;
        st->start_ms = now_ms;
        if (!st->logged_manual_pause) {
            st->logged_manual_pause = 1;
            if (ops->log_fn)
                ops->log_fn("WCP_CTRL_PAUSED_MANUAL_DISC");
        }
        return 1u;
    }
    if (st->logged_manual_pause) {
        st->logged_manual_pause = 0;
        st->start_ms = now_ms;
    }

    if (ops->is_mdns_ready_fn && !ops->is_mdns_ready_fn()) {
        st->dialed_once = 0;
        st->logged_wait = 0;
        st->mdns_down = 0;
        st->start_ms = now_ms;
        if (!st->logged_not_ready) {
            st->logged_not_ready = 1;
            if (ops->log_fn)
                ops->log_fn("WCP_CTRL_PAUSED_NOT_READY");
        }
        return 1u;
    }
    if (st->logged_not_ready) {
        st->logged_not_ready = 0;
        st->mdns_down = 0;
        st->start_ms = now_ms;
    }

    if (st->mdns_down) {
        st->dialed_once = 0;
        st->logged_wait = 0;
        st->start_ms = now_ms;
        return 2u;
    }

    if ((!st->dialed_once && (now_ms - st->start_ms) >= 1500u) ||
        (st->dialed_once && (now_ms - st->last_dial_ms) >= 15000u)) {
        if (dial_file && dial_file[0] != '\0') {
            qnx_FILE *dfp = fopen(dial_file, "wb");
            if (dfp)
                (void)fclose(dfp);
        }
        st->dialed_once = 1;
        st->last_dial_ms = now_ms;
        if (ops->log_fn)
            ops->log_fn("WCP_CTRL_BT_DIAL_REQ");
    }

    uint8_t peer_mac[6];
    if (!sta_file || !peer_file || !file_exists(sta_file) || !read_exact_6(peer_file, peer_mac)) {
        if (!st->logged_wait && ops->log_fn) {
            st->logged_wait = 1;
            ops->log_fn("WCP_CTRL_WAIT_PEER");
        }
        return 1u;
    }
    st->logged_wait = 0;
    if (*dev_id_io == 0ULL && ops->fallback_dev_id_fn)
        *dev_id_io = ops->fallback_dev_id_fn();

    int ok = (discover_fn && iface) ? discover_fn(iface, peer_mac, *dev_id_io) : 0;
    wcp_zero_mem(peer_mac, sizeof(peer_mac));
    if (ok < 0) {
        st->dialed_once = 0;
        st->logged_wait = 0;
        st->start_ms = now_ms;
        if (dial_file && dial_file[0] != '\0')
            (void)unlink(dial_file);
        if (!st->mdns_down) {
            st->mdns_down = 1;
            if (ops->log_fn)
                ops->log_fn("WCP_CTRL_PAUSED_MDNS_DOWN");
        }
        return 2u;
    }
    if (!ok && !st->dialed_once)
        return 0u;
    return ok ? 5u : 2u;
}

static void *wcp_ctrl_thread(void *arg)
{
    (void)arg;
    if (g_ops.log_fn)
        g_ops.log_fn("WCP_CTRL_CLIENT_STARTED");

    while (g_ops.is_mdns_ready_fn && !g_ops.is_mdns_ready_fn())
        (void)usleep(500000u);

    if (!resolve_dnssd_api()) {
        if (g_ops.log_fn)
            g_ops.log_fn("WCP_CTRL_API_MISSING");
        return NULL;
    }

    const char *iface = getenv("P0916_WCP_IFACE");
    if (!iface || iface[0] == '\0')
        iface = "uap0";
    const char *peer_file = getenv("P0916_WCP_PEER_FILE");
    if (!peer_file || peer_file[0] == '\0')
        peer_file = "/ramdisk/p0916-btstack-trial/auth_peer.bin";
    const char *sta_file = getenv("P0916_WCP_STA_FILE");
    if (!sta_file || sta_file[0] == '\0')
        sta_file = "/ramdisk/p0916-btstack-trial/sta.ready";

    const char *dial_file = getenv("P0916_WCP_BT_DIAL_REQ");
    if (!dial_file || dial_file[0] == '\0')
        dial_file = "/ramdisk/p0916-btstack-trial/wcp_bt_dial.req";

    const char *manual_disc_file = getenv("P0916_WCP_MANUAL_DISC_PATH");
    if (!manual_disc_file || manual_disc_file[0] == '\0')
        manual_disc_file = "/ramdisk/p0916-btstack-trial/wcp_manual_disc.flag";

    const char *wired_active_file = getenv("P0916_WCP_WIRED_ACTIVE_PATH");
    if (!wired_active_file || wired_active_file[0] == '\0')
        wired_active_file = "/ramdisk/p0916-btstack-trial/wired_carplay.active";

    uint64_t dev_id = 0ULL;
    const char *dev_mac_str = getenv("P0916_WCP_DEV_MAC");
    uint8_t dev_mac[6];
    if (dev_mac_str && wcp_ctrl_parse_mac(dev_mac_str, dev_mac)) {
        dev_id = wcp_ctrl_mac_to_u64(dev_mac);
        wcp_zero_mem(dev_mac, sizeof(dev_mac));
    } else if (g_ops.fallback_dev_id_fn) {
        dev_id = g_ops.fallback_dev_id_fn();
    }

    struct wcp_ctrl_loop_state st;
    memset(&st, 0, sizeof(st));
    st.start_ms = monotonic_ms();
    uint32_t seen_rearm_gen = __atomic_load_n(&g_ctrl_rearm_gen, __ATOMIC_ACQUIRE);
    for (;;) {
        uint32_t cur_rearm_gen = __atomic_load_n(&g_ctrl_rearm_gen, __ATOMIC_ACQUIRE);
        if (cur_rearm_gen != seen_rearm_gen) {
            seen_rearm_gen = cur_rearm_gen;
            st.mdns_down = 0;
            st.logged_not_ready = 0;
            st.dialed_once = 0;
            st.start_ms = monotonic_ms();
        }
        unsigned int s = wcp_ctrl_tick_once(&g_ops, &st, iface, peer_file, sta_file, dial_file,
                                            manual_disc_file, wired_active_file, &dev_id, monotonic_ms(),
                                            run_one_discovery_cycle);
        if (s > 0u)
            (void)sleep(s);
    }
    return NULL;
}

void wcp_ctrl_client_start(const struct wcp_ctrl_client_ops *ops)
{
    if (!ops)
        return;
    pthread_mutex_lock(&g_ctrl_cli_lock);
    (void)__atomic_add_fetch(&g_ctrl_rearm_gen, 1u, __ATOMIC_RELEASE);
    if (!g_ctrl_cli_started) {
        g_ops = *ops;
        qnx_pthread_t tid = 0u;
        if (pthread_create(&tid, NULL, wcp_ctrl_thread, NULL) == 0) {
            (void)pthread_detach(tid);
            g_ctrl_cli_started = 1;
        }
    }
    pthread_mutex_unlock(&g_ctrl_cli_lock);
}

#endif /* !WCP_HOST_TEST */
