#ifndef P0916_WCP_ALTSCREEN_RELAY_H
#define P0916_WCP_ALTSCREEN_RELAY_H

#include "qnx65_abi.h"
#include "wcp_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define WCP_ALT111_PORT_OFFSET   10000u
#define WCP_ALT111_MAX_FRAME     (8u * 1024u * 1024u)
#define WCP_ALT111_AES_CTX_BYTES 320u

typedef int (*wcp_alt_aes_ctr_update_fn)(void *ctx, const void *src, size_t len, void *dst);

#ifndef WCP_HOST_TEST
typedef void (*wcp_alt_log_fn)(const char *fmt, ...);
typedef int (*wcp_alt_bind_fn)(int fd, const struct qnx_sockaddr *addr, qnx_socklen_t len);
typedef int (*wcp_alt_close_fn)(int fd);
typedef int (*wcp_alt_aes_ctr_init_fn)(void *ctx, const uint8_t key[16], const uint8_t iv[16]);
typedef void (*wcp_alt_aes_ctr_final_fn)(void *ctx);

struct wcp_altscreen_relay_ops {
    wcp_alt_log_fn log_fn;
    wcp_alt_bind_fn bind_fn;
    wcp_alt_close_fn close_fn;
    wcp_alt_aes_ctr_init_fn aes_ctr_init;
    wcp_alt_aes_ctr_update_fn aes_ctr_update;
    wcp_alt_aes_ctr_final_fn aes_ctr_final;
};

void wcp_altscreen_relay_init(const struct wcp_altscreen_relay_ops *ops);

int wcp_altscreen_relay_start(uint16_t ext_port, uint16_t internal_port, uint16_t family,
                              const uint8_t chacha_read_key[WCP_KEY_LEN],
                              const uint8_t aes_key[16], const uint8_t aes_iv[16]);

void wcp_altscreen_relay_stop(void);
#endif /* !WCP_HOST_TEST */

/* Host-testable helpers */
int wcp_altscreen_is_candidate_port(uint16_t port);

int wcp_altscreen_transform_frame(const uint8_t chacha_key[WCP_KEY_LEN], uint64_t *nonce_io,
                                  void *aes_ctx, wcp_alt_aes_ctr_update_fn aes_update,
                                  uint8_t hdr128[128], uint8_t *payload,
                                  size_t wire_body_len, size_t *out_body_len);

#ifdef __cplusplus
}
#endif

#endif /* P0916_WCP_ALTSCREEN_RELAY_H */
