#ifndef P0916_WCP_AUDIO_RELAY_H
#define P0916_WCP_AUDIO_RELAY_H

#include "qnx65_abi.h"
#include "wcp_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* AirPlay / CarPlay audioFormat bitmask constants (verified from iOS & AirPlay 210.81). */
#define WCP_AFMT_PCM_16K_MONO   0x00000010ULL
#define WCP_AFMT_PCM_48K_STEREO 0x00008000ULL
#define WCP_AFMT_AAC_LC_48K_ST  0x00800000ULL
#define WCP_AFMT_OPUS_16K_MONO  0x10000000ULL
#define WCP_AFMT_OPUS_48K_MONO  0x40000000ULL

#define WCP_AUDIO_SLOT_MAIN  0u
#define WCP_AUDIO_SLOT_ALT   1u
#define WCP_AUDIO_SLOT_COUNT 2u

#define WCP_AUDIO_STOCK_PORT_MAIN 7072u
#define WCP_AUDIO_STOCK_PORT_ALT  7073u
#define WCP_AUDIO_EXT_PORT_MAIN   7070u
#define WCP_AUDIO_EXT_PORT_ALT    7071u

#ifndef WCP_HOST_TEST
typedef void (*wcp_audio_log_fn)(const char *fmt, ...);
typedef int (*wcp_audio_bind_fn)(int fd, const struct qnx_sockaddr *addr, qnx_socklen_t len);
typedef qnx_ssize_t (*wcp_audio_recvfrom_fn)(int fd, void *buf, size_t len, int flags,
                                             struct qnx_sockaddr *from, qnx_socklen_t *fromlen);
typedef qnx_ssize_t (*wcp_audio_sendto_fn)(int fd, const void *buf, size_t len, int flags,
                                           const struct qnx_sockaddr *to, qnx_socklen_t tolen);
typedef int (*wcp_audio_close_fn)(int fd);

struct wcp_audio_relay_ops {
    wcp_audio_log_fn log_fn;
    wcp_audio_bind_fn bind_fn;
    wcp_audio_recvfrom_fn recvfrom_fn;
    wcp_audio_sendto_fn sendto_fn;
    wcp_audio_close_fn close_fn;
};

void wcp_audio_relay_init(const struct wcp_audio_relay_ops *ops);

int wcp_audio_relay_start(unsigned slot, int wire_type, uint64_t wire_fmt,
                          uint16_t ext_port, uint16_t stock_port, uint16_t stock_family,
                          void *jb_ptr, const uint8_t read_key[WCP_KEY_LEN],
                          const uint8_t write_key[WCP_KEY_LEN]);

void wcp_audio_relay_stop(unsigned slot);
void wcp_audio_relay_stop_all(void);
void wcp_audio_relay_flush(unsigned slot);

/* Encode/encrypt and transmit microphone RTP from stock libairplay.so to peer over relay socket. */
qnx_ssize_t wcp_audio_relay_tx_mic(unsigned slot, const void *rtp_be16, size_t length,
                                   int flags, const struct qnx_sockaddr *to, qnx_socklen_t to_len);
#endif /* !WCP_HOST_TEST */

/* ---------------- Pure-function codec & packet helpers (also host-tested) ---------------- */

int wcp_audio_decrypt_rtp(const uint8_t key[WCP_KEY_LEN],
                          const uint8_t *wire_pkt, size_t wire_len,
                          uint8_t *plain_out, size_t plain_cap, size_t *plain_len_out,
                          uint8_t *pt_out, uint16_t *seq_out,
                          uint32_t *ts_out, uint32_t *ssrc_out);

size_t wcp_audio_pack_stock_pcm_rtp(uint16_t seq, uint32_t ts, uint32_t ssrc,
                                    const int16_t *pcm_le, size_t sample_count,
                                    uint8_t *out_pkt, size_t out_cap);

size_t wcp_audio_extract_aac_aus(const uint8_t *payload, size_t payload_len,
                                 const uint8_t **au_ptrs, size_t *au_lens, size_t max_aus);

/* Host-testable codec wrapper API */
typedef struct wcp_aac_dec wcp_aac_dec;
typedef struct wcp_opus_dec wcp_opus_dec;
typedef struct wcp_opus_enc wcp_opus_enc;

wcp_aac_dec *wcp_aac_dec_create(int sample_rate, int channels);
void wcp_aac_dec_destroy(wcp_aac_dec *dec);
/* A successful first AU may return zero frames while priming the decoder. */
int wcp_aac_dec_decode(wcp_aac_dec *dec, const uint8_t *au, size_t au_len,
                       int16_t *pcm_out, size_t pcm_cap_samples, size_t *out_frames);

wcp_opus_dec *wcp_opus_dec_create(int sample_rate, int channels);
void wcp_opus_dec_destroy(wcp_opus_dec *dec);
int wcp_opus_dec_decode(wcp_opus_dec *dec, const uint8_t *pkt, size_t pkt_len,
                        int upmix_mono_to_stereo, int plc_frames,
                        int16_t *pcm_out, size_t pcm_cap_frames, size_t *out_frames);

wcp_opus_enc *wcp_opus_enc_create(int sample_rate, int channels, int bitrate, int complexity);
void wcp_opus_enc_destroy(wcp_opus_enc *enc);
int wcp_opus_enc_encode(wcp_opus_enc *enc, const int16_t *pcm_le, int frame_samples,
                        uint8_t *out_pkt, size_t out_cap);

/* Pacing calculation for buffered audio feeding into stock RTPJitterBuffer. */
uint32_t wcp_audio_pacing_budget(uint8_t buffering, uint32_t play_ts, uint32_t *tx_ts_io,
                                 uint32_t ring_avail_frames, uint32_t *buf_sent_frames_io,
                                 int *ts_synced_io);

/* Detect missed buffering 1->0->1 cycle or stuck empty JB (startTicks==0) and reset buf_sent_frames.
 * Returns 1 on underrun generation change, 2 on startTicks==0 stall timeout, 0 otherwise. */
int wcp_audio_check_buf_recovery(uint8_t buffering, uint32_t jb_underruns,
                                 uint64_t jb_start_ticks, uint64_t now_ms,
                                 uint32_t *last_underruns_io, uint32_t *buf_sent_frames_io,
                                 uint64_t *last_buf_tx_ms_io);

/* Returns 1 for RTCP/sync/retransmit control or short packets sharing audio dataPort. */
int wcp_audio_is_ctrl_packet(const uint8_t *wire, size_t wire_len);

/* AAC RTP sequence filter: returns 1 to accept, 0 to drop duplicate/stale out-of-order packet. */
int wcp_audio_aac_seq_accept(uint16_t seq, uint16_t *last_seq_io, int *valid_io,
                             uint32_t *seq_gaps_io, uint32_t *seq_dups_io);

/* Periodic 60s stats scheduler: returns 1 when due and advances *next_due_ms_io. */
int wcp_audio_stats_60s_due(uint64_t first_rx_ms, uint64_t now_ms, uint64_t *next_due_ms_io);

#ifdef __cplusplus
}
#endif

#endif /* P0916_WCP_AUDIO_RELAY_H */
