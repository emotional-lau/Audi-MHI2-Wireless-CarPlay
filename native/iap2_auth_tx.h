#ifndef P0916_IAP2_AUTH_TX_H
#define P0916_IAP2_AUTH_TX_H

#include "iap2_auth_response.h"

enum { P0916_AUTH_FRAME_SIZE = 9 + P0916_AUTH_RESPONSE_SIZE + 1 };
/* One zero-initialized sender per persistent session owner. Keep this storage
   alive while the transport owns a fragment, including during disconnect. */
struct p0916_auth_tx {
    uint8_t frame[P0916_AUTH_FRAME_SIZE];
    size_t sent, outstanding;
    uint64_t token;
};

/* Call from enqueue_control. local_sequence is the new response sequence;
   peer_sequence acknowledges the challenge. channel_id is the control session. */
int p0916_auth_tx_begin(struct p0916_auth_tx *tx, const struct p0916_auth_session *s, uint64_t token,
                        uint8_t local_sequence, uint8_t peer_sequence, uint8_t channel_id,
                        size_t peer_receive_limit, const uint8_t *control, size_t size);
size_t p0916_auth_tx_next(struct p0916_auth_tx *tx, struct p0916_auth_session *s,
                          uint64_t token, size_t rfcomm_limit, const uint8_t **data);
void p0916_auth_tx_complete(struct p0916_auth_tx *tx, struct p0916_auth_session *s,
                            uint64_t token, const uint8_t *submitted_data, int success);
#endif
