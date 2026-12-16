#ifndef P0916_BT_PEER_CLEANUP_H
#define P0916_BT_PEER_CLEANUP_H

#include "iap2_auth_response.h"
#include "wifi_config_ipc.h"

enum p0916_peer_end {
    P0916_PEER_REVOKED,
    P0916_PEER_TRANSPORT_CLOSED
};

struct p0916_peer_cleanup {
    int transport_closed;
    unsigned retry_removals;
};

/* A transport close alone cannot establish why the phone disconnected.
   Keep an existing record only on evidence from the same completed handover.
   An explicit reset, stop or new connection always invalidates the old peer. */
static inline void p0916_cleanup_bt_peer(struct p0916_peer_cleanup *state,
                                         enum p0916_peer_end reason,
                                         const struct p0916_auth_session *session,
                                         uint64_t token, int start_sent_ok, int peer_acked,
                                         int (*remove_file)(const char *))
{
    enum { REMOVE_PEER = 1, REMOVE_MARKER = 2 };
    unsigned pending = REMOVE_PEER | REMOVE_MARKER;
    int closed = reason == P0916_PEER_TRANSPORT_CLOSED;
    if (state && closed && state->transport_closed) {
        pending = state->retry_removals;
    } else if (state && closed && session && token != 0 &&
               session->generation == token && session->phase == P0916_AUTH_ACCEPTED &&
               start_sent_ok && peer_acked) {
        pending = 0;
    }
    if ((pending & REMOVE_PEER) && remove_file(P0916_AUTH_PEER_MAC_PATH) == 0)
        pending &= ~REMOVE_PEER;
    if ((pending & REMOVE_MARKER) && remove_file(P0916_SI_WCP_TRIGGER_PATH) == 0)
        pending &= ~REMOVE_MARKER;
    if (state) {
        state->transport_closed = closed;
        state->retry_removals = pending;
    }
}

#endif
