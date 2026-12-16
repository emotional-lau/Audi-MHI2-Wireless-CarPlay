#ifndef P0916_WCP_PAIRING_H
#define P0916_WCP_PAIRING_H

#include "qnx65_abi.h"
#include "wcp_crypto.h"

#define WCP_PAIR_ID_MAX 252u
#define WCP_PAIR_BODY_MAX 16384u
#define WCP_RECORD_MAX 1024u

typedef struct wcp_pair_store wcp_pair_store;
typedef struct wcp_pair_conn wcp_pair_conn;

struct wcp_pair_env {
    void *ctx;
    int (*rand_bytes)(void *out, size_t len, void *ctx);
    int (*mfi_copy_cert)(uint8_t **cert_out, size_t *len_out, void *ctx);
    int (*mfi_create_sig)(const uint8_t *digest20, size_t len,
                          uint8_t **sig_out, size_t *sig_len_out, void *ctx);
    void (*mfi_free)(void *ptr, void *ctx);
    int64_t (*sock_read)(int fd, void *buf, size_t len, void *ctx);
    int64_t (*sock_write)(int fd, const void *buf, size_t len, void *ctx);
};

/* Open or create pairing identity & peer store in `directory`.
 * If `pinned_id` is non-NULL/non-empty: sets the store identity on initial creation,
 * or verifies it matches an existing `identity.v1`. */
int wcp_pair_store_open(const char *directory, const char *pinned_id,
                        const struct wcp_pair_env *env, wcp_pair_store **out);
void wcp_pair_store_close(wcp_pair_store *store);
int wcp_pair_identity(const wcp_pair_store *store,
                      char id_out[WCP_PAIR_ID_MAX + 1u],
                      uint8_t pk_out[WCP_ED25519_PK_LEN]);

int wcp_pair_conn_create(wcp_pair_store *store, wcp_pair_conn **out);
void wcp_pair_conn_free(wcp_pair_conn *conn);

/* verify=0 -> Pair-Setup (M1..M6); verify=1 -> Pair-Verify (M1..M4).
 * On success, caller owns `*output` and must `free(*output)`.
 * For Pair-Verify M4, `*done == 1` means M4 is ready to send plaintext;
 * caller must call `wcp_pair_commit(conn, fd)` ONLY after M4 has flushed. */
int wcp_pair_exchange(wcp_pair_conn *conn, int verify,
                      const void *input, size_t input_len,
                      uint8_t **output, size_t *output_len,
                      int *done, uint8_t *state_out);

int wcp_pair_commit(wcp_pair_conn *conn, int fd);
int wcp_pair_is_encrypted(const wcp_pair_conn *conn);
int wcp_pair_is_verify_done(const wcp_pair_conn *conn);
int wcp_pair_derive(const wcp_pair_conn *conn, const char *salt,
                    const char *info, uint8_t key_out[WCP_KEY_LEN]);

/* Standalone encrypted HTTP record transport (e.g. Events channel). Owns copied keys. */
int wcp_pair_transport_create(int fd, const struct wcp_pair_env *env,
                              const uint8_t read_key[WCP_KEY_LEN],
                              const uint8_t write_key[WCP_KEY_LEN],
                              wcp_pair_conn **out);

/* Non-blocking encrypted record read & vectored write (iovec semantics match libairplay.so). */
int wcp_pair_read(wcp_pair_conn *conn, int fd, void *buffer, size_t capacity, size_t *out_len);
int wcp_pair_writev(wcp_pair_conn *conn, int fd, void **iov_p, int *count_p);
int wcp_pair_tx_pending(const wcp_pair_conn *conn);

/* Coalesced TLV8 helpers exposed for unit tests and inspection. */
size_t wcp_tlv_encoded_len(size_t value_len);
uint8_t *wcp_tlv_append(uint8_t *dst, uint8_t tag, const void *val, size_t len);
int wcp_tlv_find(const uint8_t *buf, size_t len, uint8_t target_tag,
                 uint8_t *out, size_t max_out, size_t *out_len);

#endif /* P0916_WCP_PAIRING_H */
