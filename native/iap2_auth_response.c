#include "iap2_auth_response.h"

static int current(const struct p0916_auth_session *s, uint64_t token)
{
    return token && token == s->generation && s->phase != P0916_AUTH_IDLE;
}

uint64_t p0916_auth_begin(struct p0916_auth_session *s)
{
    if (s->phase != P0916_AUTH_IDLE || s->generation == UINT64_MAX)
        return 0;
    ++s->generation;
    s->phase = P0916_AUTH_WAIT_CHALLENGE;
    return s->generation;
}

void p0916_auth_close(struct p0916_auth_session *s, uint64_t token)
{
    if (current(s, token))
        *s = (struct p0916_auth_session){ .generation = token };
}

void p0916_auth_cert_sent(struct p0916_auth_session *s, uint64_t token, int success)
{
    if (!current(s, token) || s->certificate_sent || s->phase == P0916_AUTH_FAILED)
        return;
    if (success)
        s->certificate_sent = 1;
    else
        s->phase = P0916_AUTH_FAILED;
}

static int be16(const uint8_t *p)
{
    return (p[0] << 8) | p[1];
}

void p0916_auth_receive(struct p0916_auth_session *s, uint64_t token,
                        const uint8_t *message, size_t size)
{
    if (!current(s, token) || s->phase == P0916_AUTH_FAILED || s->phase == P0916_AUTH_ACCEPTED)
        return;
    if (!message || size < 6 || be16(message) != 0x4040 || (size_t)be16(message + 2) != size) {
        s->phase = P0916_AUTH_FAILED;
        return;
    }
    int id = be16(message + 4);
    if (id == 0xaa02) {
        if (size != 10 + P0916_CHALLENGE_SIZE || be16(message + 6) != 4 + P0916_CHALLENGE_SIZE ||
            be16(message + 8) != 0) {
            s->phase = P0916_AUTH_FAILED;
            return;
        }
        for (size_t i = 0; i < P0916_CHALLENGE_SIZE; ++i) {
            if (s->phase == P0916_AUTH_WAIT_CHALLENGE)
                s->challenge[i] = message[10 + i];
            else if (s->challenge[i] != message[10 + i]) {
                s->phase = P0916_AUTH_FAILED;
                return;
            }
        }
        if (s->phase == P0916_AUTH_WAIT_CHALLENGE)
            s->phase = P0916_AUTH_HAVE_CHALLENGE;
        return;
    }
    if (id == 0xaa05 && size == 6) {
        if (s->phase == P0916_AUTH_SENDING || s->phase == P0916_AUTH_EARLY_ACCEPT) {
            s->phase = P0916_AUTH_EARLY_ACCEPT;
            return;
        }
        if (s->phase == P0916_AUTH_WAIT_VERDICT) {
            s->phase = P0916_AUTH_ACCEPTED;
            return;
        }
    }
    /* Includes AuthenticationFailed, a premature verdict and bad control data. */
    s->phase = P0916_AUTH_FAILED;
}

int p0916_auth_take_job(struct p0916_auth_session *s, uint64_t token,
                        int expected_peer_encrypted, struct p0916_auth_job *job)
{
    if (!current(s, token) || s->phase != P0916_AUTH_HAVE_CHALLENGE || !s->certificate_sent)
        return 0;
    if (!expected_peer_encrypted || !job) {
        s->phase = P0916_AUTH_FAILED;
        return 0;
    }
    job->owner = s;
    job->generation = token;
    for (size_t i = 0; i < sizeof job->challenge; ++i)
        job->challenge[i] = s->challenge[i];
    s->phase = P0916_AUTH_SIGNING;
    return 1;
}

size_t p0916_auth_response(struct p0916_auth_session *s, const struct p0916_auth_signature *signature,
                           int signer_ok, int expected_peer_encrypted, uint8_t *output, size_t capacity)
{
    if (!signature || signature->owner != s || !current(s, signature->generation) ||
        s->phase != P0916_AUTH_SIGNING)
        return 0;
    if (!signer_ok || !expected_peer_encrypted || !output || capacity < P0916_AUTH_RESPONSE_SIZE) {
        s->phase = P0916_AUTH_FAILED;
        return 0;
    }
    static const uint8_t header[] = {
        0x40, 0x40, 0, P0916_AUTH_RESPONSE_SIZE, 0xaa, 3, 0, 4 + P0916_SIGNATURE_SIZE, 0, 0
    };
    for (size_t i = 0; i < sizeof header; ++i)
        output[i] = header[i];
    for (size_t i = 0; i < sizeof signature->bytes; ++i)
        output[sizeof header + i] = signature->bytes[i];
    s->phase = P0916_AUTH_SENDING;
    return P0916_AUTH_RESPONSE_SIZE;
}

void p0916_auth_response_sent(struct p0916_auth_session *s, uint64_t token, int success)
{
    if (!current(s, token) || (s->phase != P0916_AUTH_SENDING && s->phase != P0916_AUTH_EARLY_ACCEPT))
        return;
    if (!success)
        s->phase = P0916_AUTH_FAILED;
    else if (s->phase == P0916_AUTH_EARLY_ACCEPT)
        s->phase = P0916_AUTH_ACCEPTED;
    else
        s->phase = P0916_AUTH_WAIT_VERDICT;
}
