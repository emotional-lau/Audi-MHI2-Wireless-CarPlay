#ifndef P0916_IAP2_AUTH_RESPONSE_H
#define P0916_IAP2_AUTH_RESPONSE_H

#include <stddef.h>
#include <stdint.h>

enum { P0916_CHALLENGE_SIZE = 20, P0916_SIGNATURE_SIZE = 128,
       P0916_AUTH_RESPONSE_SIZE = 10 + P0916_SIGNATURE_SIZE };

enum p0916_auth_phase {
    P0916_AUTH_IDLE, P0916_AUTH_WAIT_CHALLENGE, P0916_AUTH_HAVE_CHALLENGE,
    P0916_AUTH_SIGNING, P0916_AUTH_SENDING, P0916_AUTH_WAIT_VERDICT,
    P0916_AUTH_EARLY_ACCEPT, P0916_AUTH_ACCEPTED, P0916_AUTH_FAILED
};

/* Zero-initialize once. All session calls run on the connection's event thread.
   The worker takes its own copy of a job; it never refers to the session. */
struct p0916_auth_session {
    uint64_t generation;
    enum p0916_auth_phase phase;
    int certificate_sent;
    uint8_t challenge[P0916_CHALLENGE_SIZE];
};

struct p0916_auth_job {
    const struct p0916_auth_session *owner;
    uint64_t generation;
    uint8_t challenge[P0916_CHALLENGE_SIZE];
};

struct p0916_auth_signature {
    const struct p0916_auth_session *owner;
    uint64_t generation;
    uint8_t bytes[P0916_SIGNATURE_SIZE];
};

/* Begin once identification is accepted and the final certificate fragment is
   queued. Keep this token in every callback. Close on disconnect, reset,
   encryption loss or deadline. Keep the owner alive until all jobs return.
   Reopen only after closing the previous token. */
uint64_t p0916_auth_begin(struct p0916_auth_session *s);
void p0916_auth_close(struct p0916_auth_session *s, uint64_t token);
void p0916_auth_cert_sent(struct p0916_auth_session *s, uint64_t token, int success);

/* Input is one complete control message, after link checksum, sequence and
   session checks and control-message demultiplexing by the transport. */
void p0916_auth_receive(struct p0916_auth_session *s, uint64_t token,
                        const uint8_t *message, size_t size);
int p0916_auth_take_job(struct p0916_auth_session *s, uint64_t token,
                        int expected_peer_encrypted, struct p0916_auth_job *job);

/* Call off the Bluetooth event thread. Returns 1 for a 128-byte response. */
int p0916_auth_sign_job(const struct p0916_auth_job *job, struct p0916_auth_signature *signature);

/* On the event thread, write a complete control message to caller-owned
   storage. Keep it alive through transport completion. Return zero to drop. */
size_t p0916_auth_response(struct p0916_auth_session *s, const struct p0916_auth_signature *signature,
                           int signer_ok, int expected_peer_encrypted, uint8_t *output, size_t capacity);
void p0916_auth_response_sent(struct p0916_auth_session *s, uint64_t token, int success);
#endif
