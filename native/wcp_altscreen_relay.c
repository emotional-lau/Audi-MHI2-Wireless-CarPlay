#include "wcp_altscreen_relay.h"

static uint32_t alt_read_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void alt_write_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static void alt_le64_bytes(uint64_t v, uint8_t out[8])
{
    for (unsigned i = 0u; i < 8u; ++i)
        out[i] = (uint8_t)(v >> (8u * i));
}

int wcp_altscreen_is_candidate_port(uint16_t port)
{
    static const uint16_t k_ports[8] = {
        7100u, 6200u, 6100u, 7001u, 7000u, 6001u, 6000u, 5010u
    };
    for (unsigned i = 0u; i < 8u; ++i) {
        if (k_ports[i] == port)
            return 1;
    }
    return 0;
}

int wcp_altscreen_transform_frame(const uint8_t chacha_key[WCP_KEY_LEN], uint64_t *nonce_io,
                                  void *aes_ctx, wcp_alt_aes_ctr_update_fn aes_update,
                                  uint8_t hdr128[128], uint8_t *payload,
                                  size_t wire_body_len, size_t *out_body_len)
{
    if (!chacha_key || !nonce_io || !hdr128 || !out_body_len)
        return WCP_kParamErr;
    if (wire_body_len > WCP_ALT111_MAX_FRAME)
        return WCP_kSizeErr;
    if (alt_read_le32(hdr128) != (uint32_t)wire_body_len)
        return WCP_kParamErr;

    uint8_t opcode = hdr128[4];
    if (opcode == 0u) {
        if (!payload || wire_body_len <= WCP_TAG_LEN)
            return WCP_kParamErr;
        if (*nonce_io == UINT64_MAX)
            return WCP_kStateErr;

        uint8_t aad[128];
        uint8_t nonce8[8];
        size_t plain_len = wire_body_len - WCP_TAG_LEN;
        memcpy(aad, hdr128, sizeof(aad));
        alt_le64_bytes(*nonce_io, nonce8);
        if (wcp_chacha20_poly1305_decrypt_nonce8(chacha_key, nonce8, aad, sizeof(aad),
                                                 payload, plain_len,
                                                 payload + plain_len, payload) != 0) {
            wcp_zero_mem(aad, sizeof(aad));
            wcp_zero_mem(nonce8, sizeof(nonce8));
            return WCP_kAuthenticationErr;
        }
        wcp_zero_mem(aad, sizeof(aad));
        wcp_zero_mem(nonce8, sizeof(nonce8));
        ++(*nonce_io);

        if (aes_update && aes_ctx) {
            int arc = aes_update(aes_ctx, payload, plain_len, payload);
            if (arc != 0)
                return arc;
        }
        alt_write_le32(hdr128, (uint32_t)plain_len);
        *out_body_len = plain_len;
        return 0;
    }

    *out_body_len = wire_body_len;
    return 0;
}

#ifndef WCP_HOST_TEST

struct altscreen_state {
    qnx_pthread_mutex_t lock;
    struct wcp_altscreen_relay_ops ops;
    int running;
    volatile int stop_req;
    qnx_pthread_t thread;
    uint16_t ext_port;
    uint16_t internal_port;
    uint16_t family;
    int listen_fd;
    int peer_fd;
    int lo_fd;
    uint8_t chacha_key[WCP_KEY_LEN];
    uint8_t aes_key[16];
    uint8_t aes_iv[16];
    uint64_t aes_ctx_storage[WCP_ALT111_AES_CTX_BYTES / sizeof(uint64_t)];
    uint64_t nonce;
};

static struct altscreen_state g_alt = {
    QNX_PTHREAD_MUTEX_INITIALIZER,
    { NULL, NULL, NULL, NULL, NULL, NULL },
    0, 0, 0u, 0u, 0u, QNX_AF_INET, -1, -1, -1,
    { 0 }, { 0 }, { 0 }, { 0 }, 0ULL
};

static void alt_close_fd(int *fd_p)
{
    int fd = *fd_p;
    if (fd < 0)
        return;
    *fd_p = -1;
    if (g_alt.ops.close_fn)
        (void)g_alt.ops.close_fn(fd);
    else
        (void)close(fd);
}

static void alt_fill_addr(uint16_t family, uint16_t port, int loopback,
                          struct qnx_sockaddr_in6 *sa_buf, qnx_socklen_t *len_out)
{
    memset(sa_buf, 0, sizeof(*sa_buf));
    if (family == QNX_AF_INET6) {
        sa_buf->sin6_len = (uint8_t)sizeof(*sa_buf);
        sa_buf->sin6_family = (uint8_t)QNX_AF_INET6;
        sa_buf->sin6_port = qnx_htons(port);
        if (loopback)
            sa_buf->sin6_addr[15] = 1u;
        *len_out = (qnx_socklen_t)sizeof(*sa_buf);
    } else {
        struct qnx_sockaddr_in *a4 = (struct qnx_sockaddr_in *)(void *)sa_buf;
        a4->sin_len = (uint8_t)sizeof(*a4);
        a4->sin_family = (uint8_t)QNX_AF_INET;
        a4->sin_port = qnx_htons(port);
        if (loopback) {
            uint8_t lo[4] = { 127u, 0u, 0u, 1u };
            memcpy(&a4->sin_addr, lo, 4u);
        }
        *len_out = (qnx_socklen_t)sizeof(*a4);
    }
}

static void alt_set_nodelay(int fd)
{
    int one = 1;
    (void)setsockopt(fd, QNX_IPPROTO_TCP, QNX_TCP_NODELAY, &one, sizeof(one));
}

static int alt_open_listener(uint16_t family, uint16_t port)
{
    int dom = (family == QNX_AF_INET6) ? QNX_AF_INET6 : QNX_AF_INET;
    int fd = socket(dom, QNX_SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    int yes = 1;
    (void)setsockopt(fd, QNX_SOL_SOCKET, QNX_SO_REUSEADDR, &yes, sizeof(yes));
    if (dom == QNX_AF_INET6) {
        int zero = 0;
        (void)setsockopt(fd, QNX_IPPROTO_IPV6, QNX_IPV6_V6ONLY, &zero, sizeof(zero));
    }
    alt_set_nodelay(fd);

    struct qnx_sockaddr_in6 sa;
    qnx_socklen_t salen = 0u;
    alt_fill_addr((uint16_t)dom, port, 0, &sa, &salen);
    int brc = g_alt.ops.bind_fn ? g_alt.ops.bind_fn(fd, (const struct qnx_sockaddr *)&sa, salen)
                                : bind(fd, (const struct qnx_sockaddr *)&sa, salen);
    if (brc != 0 || listen(fd, 2) != 0) {
        alt_close_fd(&fd);
        return -1;
    }
    return fd;
}

static int alt_recv_exact(int fd, uint8_t *dst, size_t len)
{
    size_t got = 0u;
    while (got < len) {
        if (g_alt.stop_req)
            return 0;
        struct qnx_pollfd pfd;
        pfd.fd = fd;
        pfd.events = QNX_POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1u, 200);
        if (prc == 0)
            continue;
        if (prc < 0) {
            if (qnx_errno == QNX_EINTR)
                continue;
            return 0;
        }
        qnx_ssize_t r = recv(fd, dst + got, len - got, 0);
        if (r > 0) {
            got += (size_t)r;
        } else if (r == 0) {
            return 0;
        } else {
            int err = qnx_errno;
            if (err == QNX_EINTR || err == QNX_EWOULDBLOCK)
                continue;
            return 0;
        }
    }
    return 1;
}

static int alt_send_exact(int fd, const uint8_t *src, size_t len)
{
    size_t sent = 0u;
    while (sent < len) {
        if (g_alt.stop_req)
            return 0;
        qnx_ssize_t w = send(fd, src + sent, len - sent, 0);
        if (w > 0) {
            sent += (size_t)w;
        } else {
            int err = qnx_errno;
            if (err == QNX_EINTR)
                continue;
            if (err == QNX_EWOULDBLOCK) {
                struct qnx_pollfd pfd;
                pfd.fd = fd;
                pfd.events = QNX_POLLOUT;
                pfd.revents = 0;
                (void)poll(&pfd, 1u, 100);
                continue;
            }
            return 0;
        }
    }
    return 1;
}

static void *altscreen_relay_main(void *arg)
{
    (void)arg;
    uint16_t ext_port = g_alt.ext_port;
    uint16_t int_port = g_alt.internal_port;
    uint16_t fam = g_alt.family;
    uint32_t enc_frames = 0u;
    uint32_t cfg_frames = 0u;
    uint8_t *buf = NULL;
    size_t buf_cap = 0u;

    int peer_fd = -1;
    while (!g_alt.stop_req) {
        pthread_mutex_lock(&g_alt.lock);
        int lfd = g_alt.listen_fd;
        pthread_mutex_unlock(&g_alt.lock);
        if (lfd < 0)
            break;

        struct qnx_pollfd pfd;
        pfd.fd = lfd;
        pfd.events = QNX_POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1u, 200);
        if (prc <= 0)
            continue;
        if ((pfd.revents & QNX_POLLIN) == 0)
            continue;

        peer_fd = accept(lfd, NULL, NULL);
        if (peer_fd >= 0) {
            alt_set_nodelay(peer_fd);
            pthread_mutex_lock(&g_alt.lock);
            g_alt.peer_fd = peer_fd;
            alt_close_fd(&g_alt.listen_fd);
            pthread_mutex_unlock(&g_alt.lock);
            break;
        }
    }

    if (peer_fd < 0 || g_alt.stop_req)
        goto cleanup;

    int lo_fd = -1;
    int dom = (fam == QNX_AF_INET6) ? QNX_AF_INET6 : QNX_AF_INET;
    for (unsigned attempt = 0u; attempt < 20u && !g_alt.stop_req; ++attempt) {
        lo_fd = socket(dom, QNX_SOCK_STREAM, 0);
        if (lo_fd < 0)
            break;
        alt_set_nodelay(lo_fd);
        struct qnx_sockaddr_in6 sa;
        qnx_socklen_t salen = 0u;
        alt_fill_addr((uint16_t)dom, int_port, 1, &sa, &salen);
        if (connect(lo_fd, (const struct qnx_sockaddr *)&sa, salen) == 0)
            break;
        alt_close_fd(&lo_fd);
        (void)usleep(50000u);
    }

    if (lo_fd < 0) {
        if (g_alt.ops.log_fn)
            g_alt.ops.log_fn("ALTSCREEN_LO_CONNECT_ERR int=%u", (unsigned)int_port);
        goto cleanup;
    }

    pthread_mutex_lock(&g_alt.lock);
    g_alt.lo_fd = lo_fd;
    pthread_mutex_unlock(&g_alt.lock);

    if (g_alt.ops.log_fn)
        g_alt.ops.log_fn("ALTSCREEN_RELAY_CONNECTED ext=%u int=%u",
                         (unsigned)ext_port, (unsigned)int_port);

    buf_cap = 256u * 1024u;
    buf = (uint8_t *)malloc(buf_cap);
    if (!buf)
        goto cleanup;

    while (!g_alt.stop_req) {
        uint8_t hdr[128];
        if (!alt_recv_exact(peer_fd, hdr, sizeof(hdr)))
            break;

        uint32_t wire_body = alt_read_le32(hdr);
        if (wire_body > WCP_ALT111_MAX_FRAME) {
            if (g_alt.ops.log_fn)
                g_alt.ops.log_fn("ALTSCREEN_BAD_LEN len=%u", (unsigned)wire_body);
            break;
        }
        if (wire_body > buf_cap) {
            size_t next_cap = wire_body;
            uint8_t *nb = (uint8_t *)realloc(buf, next_cap);
            if (!nb)
                break;
            buf = nb;
            buf_cap = next_cap;
        }
        if (wire_body > 0u && !alt_recv_exact(peer_fd, buf, wire_body))
            break;

        uint8_t opcode = hdr[4];
        size_t out_body = 0u;
        int trc = wcp_altscreen_transform_frame(
            g_alt.chacha_key, &g_alt.nonce,
            g_alt.aes_ctx_storage, g_alt.ops.aes_ctr_update,
            hdr, wire_body > 0u ? buf : NULL, wire_body, &out_body);
        if (trc != 0) {
            if (g_alt.ops.log_fn)
                g_alt.ops.log_fn("ALTSCREEN_AUTH_FAIL opcode=%u len=%u rc=%d",
                                 (unsigned)opcode, (unsigned)wire_body, trc);
            break;
        }

        if (!alt_send_exact(lo_fd, hdr, sizeof(hdr)))
            break;
        if (out_body > 0u && !alt_send_exact(lo_fd, buf, out_body))
            break;

        if (opcode == 0u) {
            if (enc_frames == 0u && g_alt.ops.log_fn)
                g_alt.ops.log_fn("ALTSCREEN_FRAME_FIRST opcode=0 bytes=%u", (unsigned)out_body);
            ++enc_frames;
        } else {
            if (cfg_frames == 0u && g_alt.ops.log_fn)
                g_alt.ops.log_fn("ALTSCREEN_FRAME_FIRST opcode=%u bytes=%u",
                                 (unsigned)opcode, (unsigned)out_body);
            ++cfg_frames;
        }
    }

cleanup:
    if (buf) {
        wcp_zero_mem(buf, buf_cap);
        free(buf);
    }
    pthread_mutex_lock(&g_alt.lock);
    if (g_alt.peer_fd >= 0) {
        (void)shutdown(g_alt.peer_fd, QNX_SHUT_RDWR);
        alt_close_fd(&g_alt.peer_fd);
    }
    if (g_alt.lo_fd >= 0) {
        (void)shutdown(g_alt.lo_fd, QNX_SHUT_RDWR);
        alt_close_fd(&g_alt.lo_fd);
    }
    alt_close_fd(&g_alt.listen_fd);
    if (g_alt.ops.aes_ctr_final)
        g_alt.ops.aes_ctr_final(g_alt.aes_ctx_storage);
    wcp_zero_mem(g_alt.chacha_key, sizeof(g_alt.chacha_key));
    wcp_zero_mem(g_alt.aes_key, sizeof(g_alt.aes_key));
    wcp_zero_mem(g_alt.aes_iv, sizeof(g_alt.aes_iv));
    wcp_zero_mem(g_alt.aes_ctx_storage, sizeof(g_alt.aes_ctx_storage));
    g_alt.nonce = 0ULL;
    pthread_mutex_unlock(&g_alt.lock);

    if (g_alt.ops.log_fn)
        g_alt.ops.log_fn("ALTSCREEN_RELAY_STOP frames=%u cfg=%u",
                         (unsigned)enc_frames, (unsigned)cfg_frames);
    return NULL;
}

void wcp_altscreen_relay_init(const struct wcp_altscreen_relay_ops *ops)
{
    pthread_mutex_lock(&g_alt.lock);
    if (ops)
        g_alt.ops = *ops;
    pthread_mutex_unlock(&g_alt.lock);
}

int wcp_altscreen_relay_start(uint16_t ext_port, uint16_t internal_port, uint16_t family,
                              const uint8_t chacha_read_key[WCP_KEY_LEN],
                              const uint8_t aes_key[16], const uint8_t aes_iv[16])
{
    if (!chacha_read_key || !aes_key || !aes_iv || ext_port == 0u || internal_port == 0u)
        return WCP_kParamErr;
    if (!g_alt.ops.aes_ctr_init || !g_alt.ops.aes_ctr_update || !g_alt.ops.aes_ctr_final)
        return WCP_kUnsupportedErr;

    wcp_altscreen_relay_stop();

    int lfd = alt_open_listener(family, ext_port);
    if (lfd < 0) {
        if (g_alt.ops.log_fn)
            g_alt.ops.log_fn("ALTSCREEN_LISTEN_ERR ext=%u fam=%u",
                             (unsigned)ext_port, (unsigned)family);
        return WCP_kUnknownErr;
    }

    pthread_mutex_lock(&g_alt.lock);
    g_alt.stop_req = 0;
    g_alt.ext_port = ext_port;
    g_alt.internal_port = internal_port;
    g_alt.family = family;
    g_alt.listen_fd = lfd;
    g_alt.peer_fd = -1;
    g_alt.lo_fd = -1;
    g_alt.nonce = 0ULL;
    memcpy(g_alt.chacha_key, chacha_read_key, WCP_KEY_LEN);
    memcpy(g_alt.aes_key, aes_key, 16u);
    memcpy(g_alt.aes_iv, aes_iv, 16u);
    memset(g_alt.aes_ctx_storage, 0, sizeof(g_alt.aes_ctx_storage));
    int irc = g_alt.ops.aes_ctr_init(g_alt.aes_ctx_storage, g_alt.aes_key, g_alt.aes_iv);
    if (irc != 0) {
        alt_close_fd(&g_alt.listen_fd);
        wcp_zero_mem(g_alt.chacha_key, sizeof(g_alt.chacha_key));
        wcp_zero_mem(g_alt.aes_key, sizeof(g_alt.aes_key));
        wcp_zero_mem(g_alt.aes_iv, sizeof(g_alt.aes_iv));
        pthread_mutex_unlock(&g_alt.lock);
        return irc;
    }
    if (pthread_create(&g_alt.thread, NULL, altscreen_relay_main, NULL) == 0) {
        g_alt.running = 1;
        pthread_mutex_unlock(&g_alt.lock);
        if (g_alt.ops.log_fn)
            g_alt.ops.log_fn("ALTSCREEN_RELAY_START ext=%u int=%u fam=%u",
                             (unsigned)ext_port, (unsigned)internal_port, (unsigned)family);
        return 0;
    }

    g_alt.ops.aes_ctr_final(g_alt.aes_ctx_storage);
    alt_close_fd(&g_alt.listen_fd);
    wcp_zero_mem(g_alt.chacha_key, sizeof(g_alt.chacha_key));
    wcp_zero_mem(g_alt.aes_key, sizeof(g_alt.aes_key));
    wcp_zero_mem(g_alt.aes_iv, sizeof(g_alt.aes_iv));
    wcp_zero_mem(g_alt.aes_ctx_storage, sizeof(g_alt.aes_ctx_storage));
    pthread_mutex_unlock(&g_alt.lock);
    return WCP_kNoMemoryErr;
}

void wcp_altscreen_relay_stop(void)
{
    pthread_mutex_lock(&g_alt.lock);
    int was_running = g_alt.running;
    qnx_pthread_t th = g_alt.thread;
    g_alt.stop_req = 1;
    if (g_alt.peer_fd >= 0)
        (void)shutdown(g_alt.peer_fd, QNX_SHUT_RDWR);
    if (g_alt.lo_fd >= 0)
        (void)shutdown(g_alt.lo_fd, QNX_SHUT_RDWR);
    g_alt.running = 0;
    pthread_mutex_unlock(&g_alt.lock);

    if (was_running)
        (void)pthread_join(th, NULL);
}

#endif /* !WCP_HOST_TEST */
