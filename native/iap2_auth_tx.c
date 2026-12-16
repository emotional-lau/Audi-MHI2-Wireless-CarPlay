#include "iap2_auth_tx.h"
#include "iap2_link_checksum.h"

static int sending(const struct p0916_auth_session *s, uint64_t token)
{
    return token && s->generation == token &&
           (s->phase == P0916_AUTH_SENDING || s->phase == P0916_AUTH_EARLY_ACCEPT);
}

int p0916_auth_tx_begin(struct p0916_auth_tx *tx, const struct p0916_auth_session *s, uint64_t token,
                        uint8_t local_sequence, uint8_t peer_sequence, uint8_t channel_id,
                        size_t peer_receive_limit, const uint8_t *control, size_t size)
{
    if (!sending(s, token) || !control || size != P0916_AUTH_RESPONSE_SIZE || !channel_id ||
        peer_receive_limit < sizeof tx->frame || tx->outstanding || tx->token == token)
        return 0;
    tx->token = token;
    tx->sent = 0;
    uint8_t *frame = tx->frame;
    frame[0] = 0xff;
    frame[1] = 0x5a;
    frame[2] = 0;
    frame[3] = sizeof tx->frame;
    frame[4] = 0x40;
    frame[5] = local_sequence;
    frame[6] = peer_sequence;
    frame[7] = channel_id;
    frame[8] = checksum(frame, 8);
    for (size_t i = 0; i < size; ++i)
        frame[9 + i] = control[i];
    frame[9 + size] = checksum(control, size);
    return 1;
}

size_t p0916_auth_tx_next(struct p0916_auth_tx *tx, struct p0916_auth_session *s,
                          uint64_t token, size_t rfcomm_limit, const uint8_t **data)
{
    *data = NULL;
    if (!sending(s, token) || tx->token != token || tx->outstanding)
        return 0;
    if (!rfcomm_limit) {
        p0916_auth_response_sent(s, token, 0);
        return 0;
    }
    size_t remaining = sizeof tx->frame - tx->sent;
    tx->outstanding = remaining < rfcomm_limit ? remaining : rfcomm_limit;
    *data = tx->frame + tx->sent;
    return tx->outstanding;
}

void p0916_auth_tx_complete(struct p0916_auth_tx *tx, struct p0916_auth_session *s,
                            uint64_t token, const uint8_t *submitted_data, int success)
{
    if (tx->token != token || !tx->outstanding || submitted_data != tx->frame + tx->sent)
        return;
    tx->sent += tx->outstanding;
    tx->outstanding = 0;
    if (!success || tx->sent == sizeof tx->frame)
        p0916_auth_response_sent(s, token, success);
}
