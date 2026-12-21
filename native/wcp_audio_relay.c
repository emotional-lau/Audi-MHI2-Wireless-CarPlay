#include "wcp_audio_relay.h"

#define FAAD_EMBEDDED 1
#include "third_party/faad2/include/neaacdec.h"
#include "opus.h"

#define WCP_RELAY_MAX_WIRE_PKT 2048u
#define WCP_RELAY_MAX_DEC_FRAMES 5760u
#define WCP_RELAY_RING_FRAMES_48K 196608u /* 4.096s @ 48 kHz stereo */
#define WCP_RELAY_RING_FRAMES_16K 65536u  /* 4.096s @ 16 kHz mono */
#define WCP_RELAY_PKT_FRAMES_48K 256u     /* 1024B stereo PCM payload (<1460B stock cap) */
#define WCP_RELAY_PKT_FRAMES_16K 320u     /* 640B mono PCM payload */
#define WCP_RELAY_PREFILL_FRAMES_48K 32768u /* 682.7 ms (32 AAC frames) initial prefill before JB countdown starts */
#define WCP_RELAY_REBUF_MIN_FRAMES_48K 4096u /* 85.3 ms (> 80 ms JB exit) min ring on mid-stream re-buffer */
#define WCP_RELAY_BUF_FILL_FRAMES_48K 10240u /* 213.3 ms (40 pkts > 80 ms JB exit, < 54 nodes) */
#define WCP_RELAY_LEAD_FRAMES_48K 10240u     /* 213.3 ms steady-state lead ahead of jb->outputTimestamp (40 pkts < 54 nodes) */
#define WCP_RELAY_UNDERRUN_LEAD_48K 2048u   /* 42.7 ms sync/underrun snap ahead of playhead */
#define WCP_RELAY_THREAD_PRIO 18            /* > ScreenStream(17) & normal(10), < QNX driver IRQ(21+) */
#define WCP_RELAY_BUF_STALL_MS 150ULL       /* Fallback stall threshold when buffering=1 && startTicks==0 */
#define WCP_RELAY_MIC_FRAME_SAMPLES 320u  /* 20 ms @ 16 kHz mono */
#define WCP_RELAY_ALT_LEADIN_SAMPLES 640u /* 40 ms silence lead-in @ 16 kHz for prompts */

static uint16_t read_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static void write_be16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xffu);
}

static uint32_t read_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void write_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu);
    p[3] = (uint8_t)(v & 0xffu);
}

int wcp_audio_is_ctrl_packet(const uint8_t *wire, size_t wire_len)
{
    if (!wire || wire_len <= 36u)
        return 1;
    /* RTCP (200..215) & AirPlay control/sync/retransmit (192..223); dynamic RTP PT is 96..127 (0x60..0x7f, 0xe0..0xff). */
    return (wire[1] >= 192u && wire[1] <= 223u) ? 1 : 0;
}

int wcp_audio_decrypt_rtp(const uint8_t key[WCP_KEY_LEN],
                          const uint8_t *wire_pkt, size_t wire_len,
                          uint8_t *plain_out, size_t plain_cap, size_t *plain_len_out,
                          uint8_t *pt_out, uint16_t *seq_out,
                          uint32_t *ts_out, uint32_t *ssrc_out)
{
    if (!key || !wire_pkt || !plain_out || wire_len <= 36u)
        return WCP_kMalformedErr;
    if ((wire_pkt[0] & 0xc0u) != 0x80u)
        return WCP_kMalformedErr;

    size_t csrc_cnt = (size_t)(wire_pkt[0] & 0x0fu);
    size_t hdr_len = 12u + 4u * csrc_cnt;
    if ((wire_pkt[0] & 0x10u) != 0u) {
        if (wire_len < hdr_len + 4u + 24u)
            return WCP_kMalformedErr;
        size_t ext_words = (size_t)read_be16(wire_pkt + hdr_len + 2u);
        hdr_len += 4u + 4u * ext_words;
    }
    if (wire_len <= hdr_len + 24u)
        return WCP_kMalformedErr;

    size_t cipher_len = wire_len - hdr_len - 24u;
    if (cipher_len > plain_cap)
        return WCP_kSizeErr;

    const uint8_t *aad = wire_pkt + 4u; /* RTP timestamp(4) + SSRC(4) */
    const uint8_t *tag = wire_pkt + wire_len - 24u;
    const uint8_t *nonce8 = wire_pkt + wire_len - 8u;
    if (wcp_chacha20_poly1305_decrypt_nonce8(key, nonce8, aad, 8u,
                                             wire_pkt + hdr_len, cipher_len,
                                             tag, plain_out) != 0) {
        return WCP_kAuthenticationErr;
    }

    if (plain_len_out)
        *plain_len_out = cipher_len;
    if (pt_out)
        *pt_out = (uint8_t)(wire_pkt[1] & 0x7fu);
    if (seq_out)
        *seq_out = read_be16(wire_pkt + 2u);
    if (ts_out)
        *ts_out = read_be32(wire_pkt + 4u);
    if (ssrc_out)
        *ssrc_out = read_be32(wire_pkt + 8u);
    return 0;
}

size_t wcp_audio_pack_stock_pcm_rtp(uint16_t seq, uint32_t ts, uint32_t ssrc,
                                    const int16_t *pcm_le, size_t sample_count,
                                    uint8_t *out_pkt, size_t out_cap)
{
    if (!pcm_le || !out_pkt || sample_count == 0u)
        return 0u;
    size_t total = 12u + sample_count * 2u;
    if (total > out_cap)
        return 0u;

    out_pkt[0] = 0x80u;
    out_pkt[1] = 0x60u;
    write_be16(out_pkt + 2u, seq);
    write_be32(out_pkt + 4u, ts);
    write_be32(out_pkt + 8u, ssrc);

    /* P0916 libairplay.so RTP receive thread (0x23244) unconditionally calls Swap16Mem
     * on incoming audio payloads, so stock expects big-endian 16-bit PCM on UDP. */
    uint8_t *dst = out_pkt + 12u;
    for (size_t i = 0u; i < sample_count; ++i) {
        uint16_t v = (uint16_t)pcm_le[i];
        dst[i * 2u] = (uint8_t)(v >> 8);
        dst[i * 2u + 1u] = (uint8_t)(v & 0xffu);
    }
    return total;
}

size_t wcp_audio_extract_aac_aus(const uint8_t *payload, size_t payload_len,
                                 const uint8_t **au_ptrs, size_t *au_lens, size_t max_aus)
{
    if (!payload || payload_len == 0u || !au_ptrs || !au_lens || max_aus == 0u)
        return 0u;

    /* Auto-detect RFC 3640 AU-header section (16-bit AU-headers-length followed by 16-bit AU-headers). */
    if (payload_len > 4u) {
        uint16_t au_hdr_bits = read_be16(payload);
        if (au_hdr_bits >= 16u && (au_hdr_bits & 0x0fu) == 0u) {
            size_t n_au = (size_t)(au_hdr_bits >> 4);
            size_t data_off = 2u + n_au * 2u;
            if (n_au >= 1u && n_au <= max_aus && data_off < payload_len) {
                size_t total_au = 0u;
                for (size_t i = 0u; i < n_au; ++i) {
                    uint16_t h = read_be16(payload + 2u + i * 2u);
                    total_au += (size_t)(h >> 3);
                }
                if (data_off + total_au == payload_len) {
                    size_t off = data_off;
                    for (size_t i = 0u; i < n_au; ++i) {
                        uint16_t h = read_be16(payload + 2u + i * 2u);
                        size_t alen = (size_t)(h >> 3);
                        au_ptrs[i] = payload + off;
                        au_lens[i] = alen;
                        off += alen;
                    }
                    return n_au;
                }
            }
        }
    }

    /* Standard CarPlay sends one raw AAC-LC Access Unit directly per RTP packet. */
    au_ptrs[0] = payload;
    au_lens[0] = payload_len;
    return 1u;
}

struct wcp_aac_dec {
    NeAACDecHandle handle;
    int primed;
};

wcp_aac_dec *wcp_aac_dec_create(int sample_rate, int channels)
{
    if (sample_rate != 48000 || channels != 2)
        return NULL;
    wcp_aac_dec *d = (wcp_aac_dec *)calloc(1u, sizeof(*d));
    if (!d)
        return NULL;
    d->handle = NeAACDecOpen();
    NeAACDecConfigurationPtr cfg = NeAACDecGetCurrentConfiguration(d->handle);
    if (!cfg) {
        wcp_aac_dec_destroy(d);
        return NULL;
    }
    cfg->defObjectType = LC;
    cfg->defSampleRate = 48000;
    cfg->outputFormat = FAAD_FMT_16BIT;
    cfg->downMatrix = 0;
    cfg->dontUpSampleImplicitSBR = 1;
    /* MPEG-4 AudioSpecificConfig: AAC-LC, 48 kHz, stereo, 1024 frames. */
    unsigned char asc[] = {0x11, 0x90};
    unsigned long rate = 0;
    unsigned char nch = 0;
    if (!NeAACDecSetConfiguration(d->handle, cfg) ||
        NeAACDecInit2(d->handle, asc, sizeof(asc), &rate, &nch) != 0 ||
        rate != 48000 || nch != 2) {
        wcp_aac_dec_destroy(d);
        return NULL;
    }
    return d;
}

void wcp_aac_dec_destroy(wcp_aac_dec *dec)
{
    if (!dec)
        return;
    if (dec->handle)
        NeAACDecClose(dec->handle);
    free(dec);
}

int wcp_aac_dec_decode(wcp_aac_dec *dec, const uint8_t *au, size_t au_len,
                       int16_t *pcm_out, size_t pcm_cap_samples, size_t *out_frames)
{
    if (out_frames)
        *out_frames = 0u;
    if (!dec || !dec->handle || !au || !au_len || au_len > WCP_RELAY_MAX_WIRE_PKT ||
        !pcm_out || pcm_cap_samples < 2048u)
        return WCP_kParamErr;

    NeAACDecFrameInfo info = {0};
    void *out = pcm_out;
    /* Pass exactly one stereo frame in bytes, even for a larger shared buffer. */
    void *result = NeAACDecDecode2(dec->handle, &info, (unsigned char *)(uintptr_t)au,
                                   (unsigned long)au_len, &out, 2048u * sizeof(*pcm_out));
    if (info.error)
        return info.error;
    if (result != pcm_out || info.channels != 2 || info.samplerate != 48000 ||
        info.object_type != LC || !info.bytesconsumed || info.bytesconsumed > au_len)
        return WCP_kMalformedErr;

    /* The first valid LC block primes overlap. FLUSH keeps this decoder alive. */
    if (info.samples == 0 && !dec->primed) {
        dec->primed = 1;
        return 0;
    }
    if (info.samples != 2048)
        return WCP_kMalformedErr;
    dec->primed = 1;
    if (out_frames)
        *out_frames = 1024u;
    return 0;
}

struct wcp_opus_dec {
    OpusDecoder *st;
};

wcp_opus_dec *wcp_opus_dec_create(int sample_rate, int channels)
{
    wcp_opus_dec *d = (wcp_opus_dec *)calloc(1u, sizeof(*d));
    if (!d)
        return NULL;
    int err = 0;
    d->st = opus_decoder_create((opus_int32)sample_rate, channels, &err);
    if (err != OPUS_OK || !d->st) {
        free(d);
        return NULL;
    }
    return d;
}

void wcp_opus_dec_destroy(wcp_opus_dec *dec)
{
    if (!dec)
        return;
    if (dec->st)
        opus_decoder_destroy(dec->st);
    free(dec);
}

int wcp_opus_dec_decode(wcp_opus_dec *dec, const uint8_t *pkt, size_t pkt_len,
                        int upmix_mono_to_stereo, int plc_frames,
                        int16_t *pcm_out, size_t pcm_cap_frames, size_t *out_frames)
{
    if (out_frames)
        *out_frames = 0u;
    if (!dec || !dec->st || !pcm_out || pcm_cap_frames == 0u)
        return WCP_kParamErr;

    int req_frames = pkt ? (int)pcm_cap_frames : plc_frames;
    if (req_frames <= 0 || (size_t)req_frames > pcm_cap_frames)
        return WCP_kParamErr;

    int got = opus_decode(dec->st, pkt, pkt ? (opus_int32)pkt_len : 0,
                          pcm_out, req_frames, 0);
    if (got < 0)
        return got;

    if (upmix_mono_to_stereo) {
        for (int i = got - 1; i >= 0; --i) {
            int16_t s = pcm_out[i];
            pcm_out[i * 2] = s;
            pcm_out[i * 2 + 1] = s;
        }
    }
    if (out_frames)
        *out_frames = (size_t)got;
    return 0;
}

struct wcp_opus_enc {
    OpusEncoder *st;
};

wcp_opus_enc *wcp_opus_enc_create(int sample_rate, int channels, int bitrate, int complexity)
{
    wcp_opus_enc *e = (wcp_opus_enc *)calloc(1u, sizeof(*e));
    if (!e)
        return NULL;
    int err = 0;
    e->st = opus_encoder_create((opus_int32)sample_rate, channels, OPUS_APPLICATION_VOIP, &err);
    if (err != OPUS_OK || !e->st) {
        free(e);
        return NULL;
    }
    (void)opus_encoder_ctl(e->st, OPUS_SET_BITRATE(bitrate));
    (void)opus_encoder_ctl(e->st, OPUS_SET_COMPLEXITY(complexity));
    return e;
}

void wcp_opus_enc_destroy(wcp_opus_enc *enc)
{
    if (!enc)
        return;
    if (enc->st)
        opus_encoder_destroy(enc->st);
    free(enc);
}

int wcp_opus_enc_encode(wcp_opus_enc *enc, const int16_t *pcm_le, int frame_samples,
                        uint8_t *out_pkt, size_t out_cap)
{
    if (!enc || !enc->st || !pcm_le || frame_samples <= 0 || !out_pkt || out_cap == 0u)
        return WCP_kParamErr;
    opus_int32 rc = opus_encode(enc->st, pcm_le, frame_samples, out_pkt, (opus_int32)out_cap);
    return (int)rc;
}

uint32_t wcp_audio_pacing_budget(uint8_t buffering, uint32_t play_ts, uint32_t *tx_ts_io,
                                 uint32_t ring_avail_frames, uint32_t *buf_sent_frames_io,
                                 int *ts_synced_io)
{
    if (!tx_ts_io || !buf_sent_frames_io || !ts_synced_io)
        return 0u;

    uint32_t avail_chunks = (ring_avail_frames / WCP_RELAY_PKT_FRAMES_48K) * WCP_RELAY_PKT_FRAMES_48K;
    if (avail_chunks == 0u)
        return 0u;

    /* Fresh start / post-FLUSH must always accumulate initial prefill (~2 iPhone bursts)
     * regardless of whether stock RTPJitterBuffer reports buffering=1 or already flipped to 0. */
    if (!*ts_synced_io && ring_avail_frames < WCP_RELAY_PREFILL_FRAMES_48K)
        return 0u;

    if (buffering != 0u) {
        if (*buf_sent_frames_io == 0u && *ts_synced_io != 0) {
            if (ring_avail_frames < WCP_RELAY_REBUF_MIN_FRAMES_48K)
                return 0u;
            int32_t lead = (int32_t)(*tx_ts_io - play_ts);
            if (lead < 0 || lead > 48000)
                *tx_ts_io = play_ts + WCP_RELAY_UNDERRUN_LEAD_48K;
        }
        if (*buf_sent_frames_io >= WCP_RELAY_BUF_FILL_FRAMES_48K)
            return 0u;
        uint32_t room = WCP_RELAY_BUF_FILL_FRAMES_48K - *buf_sent_frames_io;
        uint32_t max_chunks = (room / WCP_RELAY_PKT_FRAMES_48K) * WCP_RELAY_PKT_FRAMES_48K;
        uint32_t take = avail_chunks < max_chunks ? avail_chunks : max_chunks;
        *buf_sent_frames_io += take;
        if (take > 0u)
            *ts_synced_io = 1;
        return take;
    }

    *buf_sent_frames_io = 0u;
    if (!*ts_synced_io) {
        *tx_ts_io = play_ts + WCP_RELAY_UNDERRUN_LEAD_48K; /* 42.7 ms start ahead of active playhead */
        *ts_synced_io = 1;
    }
    int32_t lead = (int32_t)(*tx_ts_io - play_ts);
    if (lead < 0 || lead > 48000) {
        *tx_ts_io = play_ts + WCP_RELAY_UNDERRUN_LEAD_48K;
        lead = (int32_t)WCP_RELAY_UNDERRUN_LEAD_48K;
    }
    if ((uint32_t)lead >= WCP_RELAY_LEAD_FRAMES_48K)
        return 0u;
    uint32_t room = WCP_RELAY_LEAD_FRAMES_48K - (uint32_t)lead;
    uint32_t max_chunks = (room / WCP_RELAY_PKT_FRAMES_48K) * WCP_RELAY_PKT_FRAMES_48K;
    return avail_chunks < max_chunks ? avail_chunks : max_chunks;
}

int wcp_audio_check_buf_recovery(uint8_t buffering, uint32_t jb_underruns,
                                 uint64_t jb_start_ticks, uint64_t now_ms,
                                 uint32_t *last_underruns_io, uint32_t *buf_sent_frames_io,
                                 uint64_t *last_buf_tx_ms_io)
{
    if (!last_underruns_io || !buf_sent_frames_io || !last_buf_tx_ms_io)
        return 0;

    int rc = 0;
    if (jb_underruns != *last_underruns_io) {
        *last_underruns_io = jb_underruns;
        if (buffering != 0u && *buf_sent_frames_io > 0u) {
            *buf_sent_frames_io = 0u;
            *last_buf_tx_ms_io = 0ULL;
            rc = 1;
        }
    }

    if (rc == 0 && buffering != 0u && *buf_sent_frames_io > 0u &&
        jb_start_ticks == 0ULL && *last_buf_tx_ms_io != 0ULL &&
        now_ms >= *last_buf_tx_ms_io + WCP_RELAY_BUF_STALL_MS) {
        *buf_sent_frames_io = 0u;
        *last_buf_tx_ms_io = 0ULL;
        rc = 2;
    }

    if (buffering == 0u)
        *last_buf_tx_ms_io = 0ULL;

    return rc;
}

int wcp_audio_aac_seq_accept(uint16_t seq, uint16_t *last_seq_io, int *valid_io,
                             uint32_t *seq_gaps_io, uint32_t *seq_dups_io)
{
    if (!last_seq_io || !valid_io)
        return 1;
    if (!*valid_io) {
        *last_seq_io = seq;
        *valid_io = 1;
        return 1;
    }

    int16_t delta = (int16_t)(seq - *last_seq_io);
    if (delta <= 0 && delta >= -1024) {
        if (seq_dups_io)
            ++(*seq_dups_io);
        return 0;
    }

    *last_seq_io = seq;
    if (delta == 1)
        return 1;

    if (seq_gaps_io) {
        if (delta > 1 && delta <= 1024)
            *seq_gaps_io += (uint32_t)(delta - 1);
        else
            ++(*seq_gaps_io);
    }
    return 1;
}

int wcp_audio_stats_60s_due(uint64_t first_rx_ms, uint64_t now_ms, uint64_t *next_due_ms_io)
{
    if (first_rx_ms == 0ULL || now_ms == 0ULL || !next_due_ms_io)
        return 0;
    if (*next_due_ms_io == 0ULL)
        *next_due_ms_io = first_rx_ms + 60000ULL;
    if (now_ms < *next_due_ms_io)
        return 0;
    while (*next_due_ms_io <= now_ms)
        *next_due_ms_io += 60000ULL;
    return 1;
}

#ifndef WCP_HOST_TEST

static uint32_t read_le32(const void *base, size_t off)
{
    uint32_t v;
    memcpy(&v, (const uint8_t *)base + off, sizeof(v));
    return v;
}

static uint64_t read_le64(const void *base, size_t off)
{
    uint64_t v;
    memcpy(&v, (const uint8_t *)base + off, sizeof(v));
    return v;
}

static uint64_t relay_now_ms(void)
{
    struct qnx_timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;
    (void)clock_gettime(QNX_CLOCK_MONOTONIC, &ts);
    uint64_t sec = ts.tv_sec >= 0 ? (uint64_t)(uint32_t)ts.tv_sec : 0ULL;
    uint32_t nsec = ts.tv_nsec >= 0 ? (uint32_t)ts.tv_nsec : 0u;
    return sec * 1000ULL + (uint64_t)(nsec / 1000000u);
}

static void le64_bytes(uint64_t v, uint8_t out[8])
{
    for (unsigned i = 0u; i < 8u; ++i)
        out[i] = (uint8_t)(v >> (8u * i));
}

struct pcm_ring {
    int16_t *samples;
    uint32_t cap_frames;
    uint32_t channels;
    uint32_t head; /* write frame index */
    uint32_t tail; /* read frame index */
    uint32_t count;
};

struct relay_slot {
    int active;
    uint32_t generation;
    int wire_type;
    uint64_t wire_fmt;
    uint16_t ext_port;
    uint16_t stock_port;
    uint16_t stock_family;
    int ext_fd;
    int lo_fd;
    uint8_t read_key[WCP_KEY_LEN];
    uint8_t write_key[WCP_KEY_LEN];
    volatile uint8_t *jb_ptr;
    uint32_t stock_channels;
    uint32_t pkt_frames;
    uint32_t dec_rate;

    wcp_aac_dec *aac_dec;
    wcp_opus_dec *opus_dec;
    wcp_opus_enc *opus_enc;
    struct pcm_ring ring;

    uint16_t tx_seq;
    uint32_t tx_ts;
    uint32_t tx_ssrc;
    int ts_synced;
    uint32_t buf_sent_frames;
    uint32_t last_jb_underruns;
    uint64_t last_buf_tx_ms;
    uint8_t buf_recover_log_count;

    uint16_t rx_last_seq;
    int rx_seq_valid;
    int rx_last_frames;
    int logged_rx;
    int logged_dec;
    int logged_tx;
    int leadin_done;
    uint8_t snap_log_count;
    uint32_t err_dec_count;
    uint32_t err_auth_count;
    uint32_t rx_pkts;
    uint32_t seq_gaps;
    uint32_t seq_dups;
    uint32_t max_rx_gap_ms;
    uint32_t snap_total;
    uint64_t first_rx_ms;
    uint64_t last_rx_ms;
    int stats_5s_logged;
    uint64_t stats_next_60s_ms;
    uint32_t gaps_gt100;
    uint32_t ring_min_frames;
    uint8_t gap_log_count;

    /* Microphone TX state */
    uint64_t mic_nonce;
    uint16_t mic_seq;
    int mic_seq_init;
    uint32_t mic_ts;
    int mic_ts_init;
    int16_t mic_pcm[WCP_RELAY_MIC_FRAME_SAMPLES * 4u];
    uint32_t mic_pcm_len;
};

static qnx_pthread_mutex_t g_relay_lock = QNX_PTHREAD_MUTEX_INITIALIZER;
static struct wcp_audio_relay_ops g_ops;
static struct relay_slot g_slots[WCP_AUDIO_SLOT_COUNT];
static uint8_t *g_wire_scratch = NULL;
static uint8_t *g_plain_scratch = NULL;
static uint8_t *g_lo_pkt_scratch = NULL;
static int16_t *g_pcm_scratch = NULL;
static qnx_pthread_t g_relay_thread = 0u;
static int g_relay_thread_running = 0;
static volatile int g_relay_stop_req = 0;

static int ring_ensure(struct pcm_ring *r, uint32_t cap_frames, uint32_t channels)
{
    if (r->samples && r->cap_frames == cap_frames && r->channels == channels)
        return 0;
    if (r->samples) {
        free(r->samples);
        r->samples = NULL;
    }
    size_t total = (size_t)cap_frames * (size_t)channels * sizeof(int16_t);
    r->samples = (int16_t *)malloc(total);
    if (!r->samples)
        return WCP_kNoMemoryErr;
    r->cap_frames = cap_frames;
    r->channels = channels;
    r->head = 0u;
    r->tail = 0u;
    r->count = 0u;
    return 0;
}

static void ring_reset(struct pcm_ring *r)
{
    r->head = 0u;
    r->tail = 0u;
    r->count = 0u;
}

static void ring_push(struct pcm_ring *r, const int16_t *pcm, uint32_t frames)
{
    if (!r->samples || frames == 0u || r->cap_frames == 0u)
        return;
    if (frames > r->cap_frames) {
        pcm += (size_t)(frames - r->cap_frames) * r->channels;
        frames = r->cap_frames;
    }
    if (r->count + frames > r->cap_frames) {
        uint32_t drop = (r->count + frames) - r->cap_frames;
        r->tail = (r->tail + drop) % r->cap_frames;
        r->count -= drop;
    }
    uint32_t first = r->cap_frames - r->head;
    if (first > frames)
        first = frames;
    memcpy(r->samples + (size_t)r->head * r->channels,
           pcm, (size_t)first * r->channels * sizeof(int16_t));
    if (frames > first) {
        memcpy(r->samples,
               pcm + (size_t)first * r->channels,
               (size_t)(frames - first) * r->channels * sizeof(int16_t));
    }
    r->head = (r->head + frames) % r->cap_frames;
    r->count += frames;
}

static void ring_push_silence(struct pcm_ring *r, uint32_t frames)
{
    int16_t zeros[320];
    memset(zeros, 0, sizeof(zeros));
    uint32_t chunk_cap = 320u / (r->channels ? r->channels : 1u);
    while (frames > 0u) {
        uint32_t n = frames < chunk_cap ? frames : chunk_cap;
        ring_push(r, zeros, n);
        frames -= n;
    }
}

static void ring_pop(struct pcm_ring *r, int16_t *dst, uint32_t frames)
{
    if (!r->samples || frames == 0u || frames > r->count)
        return;
    uint32_t first = r->cap_frames - r->tail;
    if (first > frames)
        first = frames;
    memcpy(dst, r->samples + (size_t)r->tail * r->channels,
           (size_t)first * r->channels * sizeof(int16_t));
    if (frames > first) {
        memcpy(dst + (size_t)first * r->channels, r->samples,
               (size_t)(frames - first) * r->channels * sizeof(int16_t));
    }
    r->tail = (r->tail + frames) % r->cap_frames;
    r->count -= frames;
}

static void fill_loopback_addr(uint16_t family, uint16_t port,
                               struct qnx_sockaddr *sa_out, qnx_socklen_t *len_out)
{
    memset(sa_out, 0, sizeof(struct qnx_sockaddr_in6));
    if (family == QNX_AF_INET6) {
        struct qnx_sockaddr_in6 *a6 = (struct qnx_sockaddr_in6 *)(void *)sa_out;
        a6->sin6_len = (uint8_t)sizeof(*a6);
        a6->sin6_family = (uint8_t)QNX_AF_INET6;
        a6->sin6_port = qnx_htons(port);
        a6->sin6_addr[15] = 1u; /* ::1 */
        *len_out = (qnx_socklen_t)sizeof(*a6);
    } else {
        struct qnx_sockaddr_in *a4 = (struct qnx_sockaddr_in *)(void *)sa_out;
        uint8_t lo_ip[4] = { 127u, 0u, 0u, 1u };
        a4->sin_len = (uint8_t)sizeof(*a4);
        a4->sin_family = (uint8_t)QNX_AF_INET;
        a4->sin_port = qnx_htons(port);
        memcpy(&a4->sin_addr, lo_ip, 4u);
        *len_out = (qnx_socklen_t)sizeof(*a4);
    }
}

static int open_bound_udp(uint16_t family, uint16_t port)
{
    int dom = (family == QNX_AF_INET6) ? QNX_AF_INET6 : QNX_AF_INET;
    int fd = socket(dom, QNX_SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    int yes = 1;
    (void)setsockopt(fd, QNX_SOL_SOCKET, QNX_SO_REUSEADDR, &yes, sizeof(yes));
    int rcvbuf = 768 * 1024;
    if (setsockopt(fd, QNX_SOL_SOCKET, QNX_SO_RCVBUF, &rcvbuf, sizeof(rcvbuf)) != 0) {
        rcvbuf = 262144;
        (void)setsockopt(fd, QNX_SOL_SOCKET, QNX_SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    }

    struct qnx_sockaddr_in6 sa_buf;
    memset(&sa_buf, 0, sizeof(sa_buf));
    qnx_socklen_t sa_len = 0u;
    if (dom == QNX_AF_INET6) {
        sa_buf.sin6_len = (uint8_t)sizeof(struct qnx_sockaddr_in6);
        sa_buf.sin6_family = (uint8_t)QNX_AF_INET6;
        sa_buf.sin6_port = qnx_htons(port);
        sa_len = (qnx_socklen_t)sizeof(struct qnx_sockaddr_in6);
    } else {
        struct qnx_sockaddr_in *a4 = (struct qnx_sockaddr_in *)(void *)&sa_buf;
        a4->sin_len = (uint8_t)sizeof(*a4);
        a4->sin_family = (uint8_t)QNX_AF_INET;
        a4->sin_port = qnx_htons(port);
        sa_len = (qnx_socklen_t)sizeof(*a4);
    }

    int brc = g_ops.bind_fn ? g_ops.bind_fn(fd, (const struct qnx_sockaddr *)&sa_buf, sa_len)
                            : bind(fd, (const struct qnx_sockaddr *)&sa_buf, sa_len);
    if (brc != 0) {
        if (g_ops.close_fn)
            (void)g_ops.close_fn(fd);
        else
            (void)close(fd);
        return -1;
    }
    return fd;
}

static void slot_close_resources(struct relay_slot *s)
{
    if (s->aac_dec) {
        wcp_aac_dec_destroy(s->aac_dec);
        s->aac_dec = NULL;
    }
    if (s->opus_dec) {
        wcp_opus_dec_destroy(s->opus_dec);
        s->opus_dec = NULL;
    }
    if (s->opus_enc) {
        wcp_opus_enc_destroy(s->opus_enc);
        s->opus_enc = NULL;
    }
    if (s->ext_fd >= 0) {
        if (g_ops.close_fn)
            (void)g_ops.close_fn(s->ext_fd);
        else
            (void)close(s->ext_fd);
        s->ext_fd = -1;
    }
    if (s->lo_fd >= 0) {
        if (g_ops.close_fn)
            (void)g_ops.close_fn(s->lo_fd);
        else
            (void)close(s->lo_fd);
        s->lo_fd = -1;
    }
    if (s->ring.samples)
        ring_reset(&s->ring);
    wcp_zero_mem(s->read_key, sizeof(s->read_key));
    wcp_zero_mem(s->write_key, sizeof(s->write_key));
    wcp_zero_mem(s->mic_pcm, sizeof(s->mic_pcm));
    s->active = 0;
    s->jb_ptr = NULL;
}

struct relay_stats_snap {
    int wire_type;
    uint32_t rx_pkts;
    uint32_t seq_gaps;
    uint32_t seq_dups;
    uint32_t max_rx_gap_ms;
    uint32_t gaps_gt100;
    uint32_t ring_min_ms;
    uint32_t snap_total;
    uint32_t jb_late;
    uint32_t jb_gaps;
    uint32_t jb_skips;
    uint32_t jb_underruns;
};

static uint32_t slot_rate_khz(const struct relay_slot *s)
{
    return (s->dec_rate >= 1000u) ? (s->dec_rate / 1000u) : 48u;
}

static void slot_capture_stats(const struct relay_slot *s, struct relay_stats_snap *out)
{
    memset(out, 0, sizeof(*out));
    out->wire_type = s->wire_type;
    out->rx_pkts = s->rx_pkts;
    out->seq_gaps = s->seq_gaps;
    out->seq_dups = s->seq_dups;
    out->max_rx_gap_ms = s->max_rx_gap_ms;
    out->gaps_gt100 = s->gaps_gt100;
    out->ring_min_ms = (s->ring_min_frames == 0xffffffffu)
                           ? 0u
                           : (s->ring_min_frames / slot_rate_khz(s));
    out->snap_total = s->snap_total;
    if (s->jb_ptr != NULL) {
        const void *jb = (const void *)(uintptr_t)s->jb_ptr;
        out->jb_late = read_le32(jb, 0x604u);
        out->jb_gaps = read_le32(jb, 0x608u);
        out->jb_skips = read_le32(jb, 0x60cu);
        out->jb_underruns = read_le32(jb, 0x610u);
    }
}

static void log_slot_stats(unsigned slot, const char *tag, const struct relay_stats_snap *st)
{
    if (!g_ops.log_fn)
        return;
    g_ops.log_fn("AUDIO_RELAY_STATS tag=%s slot=%u type=%d rx_pkts=%u seq_gaps=%u seq_dups=%u "
                 "max_rx_gap_ms=%u gaps_gt100=%u ring_min_ms=%u snaps=%u late=%u gaps=%u skips=%u underruns=%u",
                 tag, slot, st->wire_type,
                 (unsigned)st->rx_pkts, (unsigned)st->seq_gaps, (unsigned)st->seq_dups,
                 (unsigned)st->max_rx_gap_ms, (unsigned)st->gaps_gt100, (unsigned)st->ring_min_ms,
                 (unsigned)st->snap_total, (unsigned)st->jb_late, (unsigned)st->jb_gaps,
                 (unsigned)st->jb_skips, (unsigned)st->jb_underruns);
}

static void slot_note_rx_gap(struct relay_slot *s, uint64_t now_ms)
{
    if (now_ms == 0ULL)
        return;
    if (s->last_rx_ms != 0ULL && now_ms > s->last_rx_ms) {
        uint64_t gap_ms = now_ms - s->last_rx_ms;
        uint32_t gap_u32 = gap_ms > 0xffffffffULL ? 0xffffffffu : (uint32_t)gap_ms;
        if (gap_u32 > s->max_rx_gap_ms)
            s->max_rx_gap_ms = gap_u32;
        if (gap_u32 > 100u)
            ++s->gaps_gt100;
        if (gap_u32 > 150u && s->gap_log_count < 5u) {
            ++s->gap_log_count;
            if (g_ops.log_fn) {
                uint32_t ring_ms = s->ring.count / slot_rate_khz(s);
                g_ops.log_fn("AUDIO_RELAY_RX_GAP type=%d ms=%u rx_pkts=%u ring_ms=%u",
                             s->wire_type, (unsigned)gap_u32,
                             (unsigned)s->rx_pkts, (unsigned)ring_ms);
            }
        }
    }
    s->last_rx_ms = now_ms;
}

static void process_decoded_packet(struct relay_slot *s, const uint8_t *plain, size_t plen,
                                   uint8_t pt, uint16_t seq, uint32_t ts, uint32_t ssrc)
{
    uint64_t now_ms = relay_now_ms();
    ++s->rx_pkts;
    if (s->first_rx_ms == 0ULL && now_ms != 0ULL)
        s->first_rx_ms = now_ms;

    if (!s->logged_rx) {
        s->logged_rx = 1;
        if (g_ops.log_fn) {
            g_ops.log_fn("AUDIO_RELAY_RX_FIRST type=%d fmt=0x%llx pt=0x%02x plen=%u b=%02x%02x%02x%02x",
                         s->wire_type, (unsigned long long)s->wire_fmt, (unsigned)pt,
                         (unsigned)plen,
                         plen > 0u ? plain[0] : 0u, plen > 1u ? plain[1] : 0u,
                         plen > 2u ? plain[2] : 0u, plen > 3u ? plain[3] : 0u);
        }
    }

    if (!s->leadin_done) {
        s->leadin_done = 1;
        s->tx_ssrc = ssrc ? ssrc : 0x57435031u;
        s->tx_ts = ts;
        if (s->wire_type == 101)
            ring_push_silence(&s->ring, WCP_RELAY_ALT_LEADIN_SAMPLES);
    }

    if (s->wire_fmt == WCP_AFMT_AAC_LC_48K_ST && s->aac_dec) {
        if (!wcp_audio_aac_seq_accept(seq, &s->rx_last_seq, &s->rx_seq_valid,
                                      &s->seq_gaps, &s->seq_dups)) {
            return;
        }
        slot_note_rx_gap(s, now_ms);
        const uint8_t *au_ptrs[8];
        size_t au_lens[8];
        size_t n_aus = wcp_audio_extract_aac_aus(plain, plen, au_ptrs, au_lens, 8u);
        for (size_t i = 0u; i < n_aus; ++i) {
            size_t out_frames = 0u;
            int drc = wcp_aac_dec_decode(s->aac_dec, au_ptrs[i], au_lens[i],
                                         g_pcm_scratch, WCP_RELAY_MAX_DEC_FRAMES * 2u,
                                         &out_frames);
            if (drc == 0 && out_frames == 0u)
                continue;
            if (drc == 0) {
                ring_push(&s->ring, g_pcm_scratch, (uint32_t)out_frames);
                if (!s->logged_dec) {
                    s->logged_dec = 1;
                    if (g_ops.log_fn)
                        g_ops.log_fn("AUDIO_RELAY_DEC_FIRST codec=aac type=%d frames=%u",
                                     s->wire_type, (unsigned)out_frames);
                }
            } else {
                ++s->err_dec_count;
                if (s->err_dec_count <= 5u && g_ops.log_fn)
                    g_ops.log_fn("AUDIO_RELAY_AAC_ERR rc=%d au_len=%u", drc, (unsigned)au_lens[i]);
            }
        }
        return;
    }

    if ((s->wire_fmt == WCP_AFMT_OPUS_16K_MONO || s->wire_fmt == WCP_AFMT_OPUS_48K_MONO) && s->opus_dec) {
        slot_note_rx_gap(s, now_ms);
        int upmix = (s->wire_fmt == WCP_AFMT_OPUS_48K_MONO) ? 1 : 0;
        if (s->rx_seq_valid) {
            uint16_t gap = (uint16_t)(seq - s->rx_last_seq);
            if (gap > 1u && gap <= 5u && s->rx_last_frames > 0) {
                for (uint16_t g = 1u; g < gap; ++g) {
                    size_t plc_out = 0u;
                    if (wcp_opus_dec_decode(s->opus_dec, NULL, 0u, upmix, s->rx_last_frames,
                                            g_pcm_scratch, WCP_RELAY_MAX_DEC_FRAMES, &plc_out) == 0 &&
                        plc_out > 0u) {
                        ring_push(&s->ring, g_pcm_scratch, (uint32_t)plc_out);
                    }
                }
            }
        }
        size_t out_frames = 0u;
        int drc = wcp_opus_dec_decode(s->opus_dec, plain, plen, upmix, 0,
                                      g_pcm_scratch, WCP_RELAY_MAX_DEC_FRAMES, &out_frames);
        s->rx_last_seq = seq;
        s->rx_seq_valid = 1;
        if (drc == 0 && out_frames > 0u) {
            s->rx_last_frames = (int)out_frames;
            ring_push(&s->ring, g_pcm_scratch, (uint32_t)out_frames);
            if (!s->logged_dec) {
                s->logged_dec = 1;
                if (g_ops.log_fn)
                    g_ops.log_fn("AUDIO_RELAY_DEC_FIRST codec=opus rate=%u upmix=%d frames=%u",
                                 (unsigned)s->dec_rate, upmix, (unsigned)out_frames);
            }
        } else {
            ++s->err_dec_count;
            if (s->err_dec_count <= 5u && g_ops.log_fn)
                g_ops.log_fn("AUDIO_RELAY_OPUS_ERR rc=%d plen=%u", drc, (unsigned)plen);
        }
        return;
    }

    /* PCM pass-through (incoming network PCM is big-endian 16-bit -> host LE for ring). */
    slot_note_rx_gap(s, now_ms);
    if (plen >= 2u && (plen & 1u) == 0u) {
        size_t total_samples = plen / 2u;
        uint32_t frames = (uint32_t)(total_samples / s->stock_channels);
        if (frames > 0u && total_samples <= WCP_RELAY_MAX_DEC_FRAMES * 2u) {
            for (size_t i = 0u; i < total_samples; ++i)
                g_pcm_scratch[i] = (int16_t)(((uint16_t)plain[i * 2u] << 8) | (uint16_t)plain[i * 2u + 1u]);
            ring_push(&s->ring, g_pcm_scratch, frames);
            if (!s->logged_dec) {
                s->logged_dec = 1;
                if (g_ops.log_fn)
                    g_ops.log_fn("AUDIO_RELAY_DEC_FIRST codec=pcm type=%d frames=%u",
                                 s->wire_type, (unsigned)frames);
            }
        }
    }
}

static void slot_update_ring_min(struct relay_slot *s, uint8_t jb_buffering)
{
    if (s->wire_type == 102 && s->jb_ptr != NULL && jb_buffering == 0u) {
        if (s->ring.count < s->ring_min_frames)
            s->ring_min_frames = s->ring.count;
    }
}

static void slot_flush_to_stock(struct relay_slot *s)
{
    if (s->lo_fd < 0)
        return;

    uint8_t jb_buffering = (s->wire_type == 102 && s->jb_ptr != NULL) ? s->jb_ptr[0x601] : 1u;
    if (s->wire_type == 102 && s->jb_ptr != NULL) {
        uint32_t jb_underruns = read_le32((const void *)(uintptr_t)s->jb_ptr, 0x610u);
        uint64_t jb_start_ticks = read_le64((const void *)(uintptr_t)s->jb_ptr, 0x5f8u);
        uint64_t now_ms = (jb_buffering != 0u && s->buf_sent_frames > 0u && jb_start_ticks == 0ULL)
                              ? relay_now_ms()
                              : 0ULL;
        int rec = wcp_audio_check_buf_recovery(jb_buffering, jb_underruns, jb_start_ticks, now_ms,
                                               &s->last_jb_underruns, &s->buf_sent_frames,
                                               &s->last_buf_tx_ms);
        if (rec != 0 && s->buf_recover_log_count < 10u) {
            ++s->buf_recover_log_count;
            if (g_ops.log_fn) {
                g_ops.log_fn("AUDIO_RELAY_BUF_RECOVER reason=%s type=%d underruns=%u ring_ms=%u",
                             rec == 1 ? "underrun" : "stall", s->wire_type,
                             (unsigned)jb_underruns,
                             (unsigned)(s->ring.count / slot_rate_khz(s)));
            }
        }
    }
    if (s->ring.count < s->pkt_frames) {
        slot_update_ring_min(s, jb_buffering);
        return;
    }

    uint32_t send_frames = 0u;
    if (s->wire_type == 102 && s->jb_ptr != NULL) {
        uint32_t play_ts = read_le32((const void *)(uintptr_t)s->jb_ptr, 0x5f0u);
        int prev_synced = s->ts_synced;
        uint32_t prev_tx = s->tx_ts;
        send_frames = wcp_audio_pacing_budget(jb_buffering, play_ts, &s->tx_ts,
                                              s->ring.count, &s->buf_sent_frames,
                                              &s->ts_synced);
        if (send_frames > 0u && jb_buffering != 0u)
            s->last_buf_tx_ms = relay_now_ms();
        if (prev_synced != 0 && s->tx_ts != prev_tx) {
            ++s->snap_total;
            if (s->snap_log_count < 5u) {
                s->snap_log_count++;
                if (g_ops.log_fn)
                    g_ops.log_fn("AUDIO_RELAY_PACING_SNAP type=%d buf=%u play=%u prev_tx=%u new_tx=%u ring=%u",
                                 s->wire_type, (unsigned)jb_buffering, (unsigned)play_ts,
                                 (unsigned)prev_tx, (unsigned)s->tx_ts, (unsigned)s->ring.count);
            }
        }
    } else {
        /* Real-time voice/alerts/prompts: drain all full chunks immediately without adding lag. */
        send_frames = (s->ring.count / s->pkt_frames) * s->pkt_frames;
        if (send_frames > s->pkt_frames * 16u)
            send_frames = s->pkt_frames * 16u;
    }
    if (send_frames == 0u) {
        slot_update_ring_min(s, jb_buffering);
        return;
    }

    struct qnx_sockaddr_in6 lo_sa;
    qnx_socklen_t lo_len = 0u;
    fill_loopback_addr(s->stock_family, s->stock_port, (struct qnx_sockaddr *)&lo_sa, &lo_len);

    int16_t chunk_pcm[WCP_RELAY_PKT_FRAMES_16K * 2u]; /* >= 256 stereo (512) & 320 mono (320) */
    uint32_t sent_so_far = 0u;
    while (sent_so_far + s->pkt_frames <= send_frames) {
        ring_pop(&s->ring, chunk_pcm, s->pkt_frames);
        size_t pkt_len = wcp_audio_pack_stock_pcm_rtp(
            s->tx_seq++, s->tx_ts, s->tx_ssrc,
            chunk_pcm, (size_t)s->pkt_frames * s->stock_channels,
            g_lo_pkt_scratch, WCP_RELAY_MAX_WIRE_PKT);
        s->tx_ts += s->pkt_frames;
        if (pkt_len > 0u) {
            qnx_ssize_t w = g_ops.sendto_fn
                                ? g_ops.sendto_fn(s->lo_fd, g_lo_pkt_scratch, pkt_len, 0,
                                                  (const struct qnx_sockaddr *)&lo_sa, lo_len)
                                : sendto(s->lo_fd, g_lo_pkt_scratch, pkt_len, 0,
                                         (const struct qnx_sockaddr *)&lo_sa, lo_len);
            if (w > 0 && !s->logged_tx) {
                s->logged_tx = 1;
                if (g_ops.log_fn)
                    g_ops.log_fn("AUDIO_RELAY_STOCK_TX type=%d port=%u bytes=%u",
                                 s->wire_type, (unsigned)s->stock_port, (unsigned)w);
            }
        }
        sent_so_far += s->pkt_frames;
    }
    slot_update_ring_min(s, jb_buffering);
}

static void relay_boost_thread_prio(void)
{
    typedef qnx_pthread_t (*self_fn_t)(void);
    typedef int (*setschedprio_fn_t)(qnx_pthread_t, int);
    typedef int (*airplay_prio_fn_t)(int);

    void *p_self = dlsym(QNX_RTLD_DEFAULT, "pthread_self");
    void *p_setprio = dlsym(QNX_RTLD_DEFAULT, "pthread_setschedprio");
    if (p_self && p_setprio) {
        self_fn_t fn_self = NULL;
        setschedprio_fn_t fn_setprio = NULL;
        memcpy(&fn_self, &p_self, sizeof(fn_self));
        memcpy(&fn_setprio, &p_setprio, sizeof(fn_setprio));
        int rc = fn_setprio(fn_self(), WCP_RELAY_THREAD_PRIO);
        if (g_ops.log_fn) {
            g_ops.log_fn("AUDIO_RELAY_PRIO method=setschedprio prio=%d rc=%d",
                         WCP_RELAY_THREAD_PRIO, rc);
        }
        if (rc == 0)
            return;
    }

    void *p_airplay = dlsym(QNX_RTLD_DEFAULT, "SetCurrentThreadPriority");
    if (p_airplay) {
        airplay_prio_fn_t fn_airplay = NULL;
        memcpy(&fn_airplay, &p_airplay, sizeof(fn_airplay));
        int rc = fn_airplay(WCP_RELAY_THREAD_PRIO);
        if (g_ops.log_fn) {
            g_ops.log_fn("AUDIO_RELAY_PRIO method=airplay prio=%d rc=%d",
                         WCP_RELAY_THREAD_PRIO, rc);
        }
        return;
    }

    if (g_ops.log_fn)
        g_ops.log_fn("AUDIO_RELAY_PRIO method=none prio=%d rc=-1", WCP_RELAY_THREAD_PRIO);
}

static void *relay_thread_main(void *arg)
{
    (void)arg;
    relay_boost_thread_prio();
    while (!g_relay_stop_req) {
        struct qnx_pollfd pfds[WCP_AUDIO_SLOT_COUNT];
        unsigned slot_map[WCP_AUDIO_SLOT_COUNT];
        unsigned nfds = 0u;

        pthread_mutex_lock(&g_relay_lock);
        for (unsigned i = 0u; i < WCP_AUDIO_SLOT_COUNT; ++i) {
            if (g_slots[i].active && g_slots[i].ext_fd >= 0) {
                pfds[nfds].fd = g_slots[i].ext_fd;
                pfds[nfds].events = QNX_POLLIN;
                pfds[nfds].revents = 0;
                slot_map[nfds] = i;
                ++nfds;
            }
        }
        pthread_mutex_unlock(&g_relay_lock);

        if (nfds == 0u) {
            (void)usleep(10000u);
            continue;
        }
        int prc = poll(pfds, nfds, 2);
        if (g_relay_stop_req)
            break;

        pthread_mutex_lock(&g_relay_lock);
        if (prc > 0) {
            for (unsigned p = 0u; p < nfds; ++p) {
                if ((pfds[p].revents & QNX_POLLIN) == 0)
                    continue;
                unsigned idx = slot_map[p];
                struct relay_slot *s = &g_slots[idx];
                if (!s->active || s->ext_fd != pfds[p].fd)
                    continue;

                /* Drain all queued datagrams from ext_fd without blocking. */
                for (unsigned burst = 0u; burst < 64u; ++burst) {
                    struct qnx_pollfd check;
                    check.fd = s->ext_fd;
                    check.events = QNX_POLLIN;
                    check.revents = 0;
                    if (poll(&check, 1u, 0) <= 0 || (check.revents & QNX_POLLIN) == 0)
                        break;
                    struct qnx_sockaddr_in6 src_sa;
                    qnx_socklen_t src_len = (qnx_socklen_t)sizeof(src_sa);
                    qnx_ssize_t got = g_ops.recvfrom_fn
                                          ? g_ops.recvfrom_fn(s->ext_fd, g_wire_scratch,
                                                              WCP_RELAY_MAX_WIRE_PKT, 0,
                                                              (struct qnx_sockaddr *)&src_sa, &src_len)
                                          : recvfrom(s->ext_fd, g_wire_scratch,
                                                     WCP_RELAY_MAX_WIRE_PKT, 0,
                                                     (struct qnx_sockaddr *)&src_sa, &src_len);
                    if (got <= 0)
                        break;
                    if (wcp_audio_is_ctrl_packet(g_wire_scratch, (size_t)got))
                        continue;
                    size_t plen = 0u;
                    uint8_t pt = 0u;
                    uint16_t seq = 0u;
                    uint32_t ts = 0u, ssrc = 0u;
                    int dec_rc = wcp_audio_decrypt_rtp(s->read_key, g_wire_scratch, (size_t)got,
                                                       g_plain_scratch, WCP_RELAY_MAX_WIRE_PKT, &plen,
                                                       &pt, &seq, &ts, &ssrc);
                    if (dec_rc == 0) {
                        process_decoded_packet(s, g_plain_scratch, plen, pt, seq, ts, ssrc);
                    } else {
                        ++s->err_auth_count;
                        if (s->err_auth_count <= 5u && g_ops.log_fn)
                            g_ops.log_fn("AUDIO_RELAY_AUTH_ERR type=%d rc=%d got=%d",
                                         s->wire_type, dec_rc, (int)got);
                    }
                }
            }
        }

        for (unsigned i = 0u; i < WCP_AUDIO_SLOT_COUNT; ++i) {
            if (g_slots[i].active)
                slot_flush_to_stock(&g_slots[i]);
        }

        uint64_t check_now_ms = 0ULL;
        for (unsigned i = 0u; i < WCP_AUDIO_SLOT_COUNT; ++i) {
            struct relay_slot *s = &g_slots[i];
            if (!s->active || s->first_rx_ms == 0ULL)
                continue;
            if (check_now_ms == 0ULL)
                check_now_ms = relay_now_ms();
            if (s->wire_type == 102 && !s->stats_5s_logged &&
                check_now_ms >= s->first_rx_ms + 5000ULL) {
                struct relay_stats_snap st;
                s->stats_5s_logged = 1;
                slot_capture_stats(s, &st);
                log_slot_stats(i, "5s", &st);
            }
            if (wcp_audio_stats_60s_due(s->first_rx_ms, check_now_ms, &s->stats_next_60s_ms)) {
                struct relay_stats_snap st;
                slot_capture_stats(s, &st);
                log_slot_stats(i, "60s", &st);
            }
        }
        pthread_mutex_unlock(&g_relay_lock);
    }
    return NULL;
}

void wcp_audio_relay_init(const struct wcp_audio_relay_ops *ops)
{
    pthread_mutex_lock(&g_relay_lock);
    if (ops)
        g_ops = *ops;
    for (unsigned i = 0u; i < WCP_AUDIO_SLOT_COUNT; ++i) {
        if (!g_slots[i].active) {
            g_slots[i].ext_fd = -1;
            g_slots[i].lo_fd = -1;
        }
    }
    pthread_mutex_unlock(&g_relay_lock);
}

int wcp_audio_relay_start(unsigned slot, int wire_type, uint64_t wire_fmt,
                          uint16_t ext_port, uint16_t stock_port, uint16_t stock_family,
                          void *jb_ptr, const uint8_t read_key[WCP_KEY_LEN],
                          const uint8_t write_key[WCP_KEY_LEN])
{
    if (slot >= WCP_AUDIO_SLOT_COUNT || !read_key || !write_key)
        return WCP_kParamErr;

    pthread_mutex_lock(&g_relay_lock);

    if (!g_wire_scratch)
        g_wire_scratch = (uint8_t *)malloc(WCP_RELAY_MAX_WIRE_PKT);
    if (!g_plain_scratch)
        g_plain_scratch = (uint8_t *)malloc(WCP_RELAY_MAX_WIRE_PKT);
    if (!g_lo_pkt_scratch)
        g_lo_pkt_scratch = (uint8_t *)malloc(WCP_RELAY_MAX_WIRE_PKT);
    if (!g_pcm_scratch)
        g_pcm_scratch = (int16_t *)malloc(WCP_RELAY_MAX_DEC_FRAMES * 2u * sizeof(int16_t));
    if (!g_wire_scratch || !g_plain_scratch || !g_lo_pkt_scratch || !g_pcm_scratch) {
        pthread_mutex_unlock(&g_relay_lock);
        return WCP_kNoMemoryErr;
    }

    struct relay_slot *s = &g_slots[slot];
    if (s->active)
        slot_close_resources(s);

    int need_stereo = (wire_type == 102 || wire_fmt == WCP_AFMT_OPUS_48K_MONO ||
                       wire_fmt == WCP_AFMT_PCM_48K_STEREO);
    uint32_t channels = need_stereo ? 2u : 1u;
    uint32_t ring_cap = need_stereo ? WCP_RELAY_RING_FRAMES_48K : WCP_RELAY_RING_FRAMES_16K;
    if (ring_ensure(&s->ring, ring_cap, channels) != 0) {
        pthread_mutex_unlock(&g_relay_lock);
        return WCP_kNoMemoryErr;
    }

    int ext_fd = open_bound_udp(stock_family, ext_port);
    int dom = (stock_family == QNX_AF_INET6) ? QNX_AF_INET6 : QNX_AF_INET;
    int lo_fd = socket(dom, QNX_SOCK_DGRAM, 0);
    if (lo_fd >= 0) {
        int sndbuf = 262144;
        (void)setsockopt(lo_fd, QNX_SOL_SOCKET, QNX_SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    }
    if (ext_fd < 0 || lo_fd < 0) {
        if (ext_fd >= 0) {
            if (g_ops.close_fn) (void)g_ops.close_fn(ext_fd);
            else (void)close(ext_fd);
        }
        if (lo_fd >= 0) {
            if (g_ops.close_fn) (void)g_ops.close_fn(lo_fd);
            else (void)close(lo_fd);
        }
        pthread_mutex_unlock(&g_relay_lock);
        if (g_ops.log_fn)
            g_ops.log_fn("AUDIO_RELAY_SOCK_ERR slot=%u port=%u fam=%u",
                         slot, (unsigned)ext_port, (unsigned)stock_family);
        return WCP_kUnknownErr;
    }

    s->ext_fd = ext_fd;
    s->lo_fd = lo_fd;

    if (wire_fmt == WCP_AFMT_AAC_LC_48K_ST) {
        s->aac_dec = wcp_aac_dec_create(48000, 2);
        if (!s->aac_dec) {
            slot_close_resources(s);
            pthread_mutex_unlock(&g_relay_lock);
            return WCP_kNoMemoryErr;
        }
        s->dec_rate = 48000u;
    } else if (wire_fmt == WCP_AFMT_OPUS_48K_MONO || wire_fmt == WCP_AFMT_OPUS_16K_MONO) {
        int rate = (wire_fmt == WCP_AFMT_OPUS_48K_MONO) ? 48000 : 16000;
        s->opus_dec = wcp_opus_dec_create(rate, 1);
        if (!s->opus_dec) {
            slot_close_resources(s);
            pthread_mutex_unlock(&g_relay_lock);
            return WCP_kNoMemoryErr;
        }
        s->dec_rate = (uint32_t)rate;
    } else {
        s->dec_rate = need_stereo ? 48000u : 16000u;
    }

    s->active = 1;
    ++s->generation;
    s->wire_type = wire_type;
    s->wire_fmt = wire_fmt;
    s->ext_port = ext_port;
    s->stock_port = stock_port;
    s->stock_family = stock_family;
    memcpy(s->read_key, read_key, WCP_KEY_LEN);
    memcpy(s->write_key, write_key, WCP_KEY_LEN);
    s->jb_ptr = (volatile uint8_t *)jb_ptr;
    s->stock_channels = channels;
    s->pkt_frames = need_stereo ? WCP_RELAY_PKT_FRAMES_48K : WCP_RELAY_PKT_FRAMES_16K;

    s->tx_seq = 1u;
    s->tx_ts = 0u;
    s->tx_ssrc = 0x57435031u + slot;
    s->ts_synced = 0;
    s->buf_sent_frames = 0u;
    s->last_jb_underruns = jb_ptr ? read_le32(jb_ptr, 0x610u) : 0u;
    s->last_buf_tx_ms = 0ULL;
    s->buf_recover_log_count = 0u;
    s->rx_last_seq = 0u;
    s->rx_seq_valid = 0;
    s->rx_last_frames = 0;
    s->logged_rx = 0;
    s->logged_dec = 0;
    s->logged_tx = 0;
    s->leadin_done = 0;
    s->snap_log_count = 0u;
    s->err_dec_count = 0u;
    s->err_auth_count = 0u;
    s->rx_pkts = 0u;
    s->seq_gaps = 0u;
    s->seq_dups = 0u;
    s->max_rx_gap_ms = 0u;
    s->snap_total = 0u;
    s->first_rx_ms = 0ULL;
    s->last_rx_ms = 0ULL;
    s->stats_5s_logged = 0;
    s->stats_next_60s_ms = 0ULL;
    s->gaps_gt100 = 0u;
    s->ring_min_frames = 0xffffffffu;
    s->gap_log_count = 0u;
    s->mic_nonce = 0u;
    s->mic_seq = 0u;
    s->mic_seq_init = 0;
    s->mic_ts = 0u;
    s->mic_ts_init = 0;
    s->mic_pcm_len = 0u;

    if (!g_relay_thread_running) {
        g_relay_stop_req = 0;
        if (pthread_create(&g_relay_thread, NULL, relay_thread_main, NULL) == 0) {
            g_relay_thread_running = 1;
        } else {
            slot_close_resources(s);
            pthread_mutex_unlock(&g_relay_lock);
            return WCP_kNoMemoryErr;
        }
    }

    uint32_t jb_rate = jb_ptr ? read_le32(jb_ptr, 0x5e4u) : 0u;
    uint32_t jb_bpf = jb_ptr ? read_le32(jb_ptr, 0x5e8u) : 0u;
    uint32_t jb_bufms = jb_ptr ? read_le32(jb_ptr, 0x5ecu) : 0u;
    pthread_mutex_unlock(&g_relay_lock);

    if (g_ops.log_fn) {
        g_ops.log_fn("AUDIO_RELAY_START slot=%u type=%d fmt=0x%llx ext=%u->%u fam=%u jb=%u/%u/%u",
                     slot, wire_type, (unsigned long long)wire_fmt,
                     (unsigned)ext_port, (unsigned)stock_port, (unsigned)stock_family,
                     (unsigned)jb_rate, (unsigned)jb_bpf, (unsigned)jb_bufms);
    }
    return 0;
}

void wcp_audio_relay_stop(unsigned slot)
{
    if (slot >= WCP_AUDIO_SLOT_COUNT)
        return;
    struct relay_stats_snap st;
    memset(&st, 0, sizeof(st));
    pthread_mutex_lock(&g_relay_lock);
    int was = g_slots[slot].active;
    int wt = g_slots[slot].wire_type;
    if (was)
        slot_capture_stats(&g_slots[slot], &st);
    slot_close_resources(&g_slots[slot]);
    pthread_mutex_unlock(&g_relay_lock);
    if (was && g_ops.log_fn) {
        log_slot_stats(slot, "stop", &st);
        g_ops.log_fn("AUDIO_RELAY_STOP slot=%u type=%d", slot, wt);
    }
}

void wcp_audio_relay_stop_all(void)
{
    struct relay_stats_snap snaps[WCP_AUDIO_SLOT_COUNT];
    int had[WCP_AUDIO_SLOT_COUNT] = { 0, 0 };

    pthread_mutex_lock(&g_relay_lock);
    for (unsigned i = 0u; i < WCP_AUDIO_SLOT_COUNT; ++i) {
        if (g_slots[i].active) {
            had[i] = 1;
            slot_capture_stats(&g_slots[i], &snaps[i]);
        }
        slot_close_resources(&g_slots[i]);
    }
    qnx_pthread_t th = g_relay_thread;
    int running = g_relay_thread_running;
    if (running) {
        g_relay_stop_req = 1;
        g_relay_thread_running = 0;
    }
    pthread_mutex_unlock(&g_relay_lock);
    if (running)
        (void)pthread_join(th, NULL);
    for (unsigned i = 0u; i < WCP_AUDIO_SLOT_COUNT; ++i) {
        if (had[i])
            log_slot_stats(i, "stop", &snaps[i]);
    }
}

void wcp_audio_relay_flush(unsigned slot)
{
    if (slot >= WCP_AUDIO_SLOT_COUNT)
        return;
    pthread_mutex_lock(&g_relay_lock);
    struct relay_slot *s = &g_slots[slot];
    int active = s->active;
    uint32_t dropped = 0u;
    if (active) {
        dropped = s->ring.count;
        if (s->ring.samples)
            ring_reset(&s->ring);
        s->buf_sent_frames = 0u;
        s->last_jb_underruns = s->jb_ptr ? read_le32((const void *)(uintptr_t)s->jb_ptr, 0x610u) : 0u;
        s->last_buf_tx_ms = 0ULL;
        s->buf_recover_log_count = 0u;
        s->ts_synced = 0;
        s->rx_seq_valid = 0;
        s->last_rx_ms = 0ULL;
        s->stats_next_60s_ms = 0ULL;
        s->ring_min_frames = 0xffffffffu;
        s->leadin_done = 0;
        s->snap_log_count = 0u;
    }
    pthread_mutex_unlock(&g_relay_lock);
    if (active && g_ops.log_fn)
        g_ops.log_fn("AUDIO_RELAY_FLUSH slot=%u dropped=%u", slot, (unsigned)dropped);
}

qnx_ssize_t wcp_audio_relay_tx_mic(unsigned slot, const void *rtp_be16, size_t length,
                                   int flags, const struct qnx_sockaddr *to, qnx_socklen_t to_len)
{
    if (slot >= WCP_AUDIO_SLOT_COUNT || !rtp_be16 || length <= 12u || ((length - 12u) & 1u) != 0u) {
        qnx_errno = QNX_EINVAL;
        return -1;
    }

    const uint8_t *src = (const uint8_t *)rtp_be16;
    pthread_mutex_lock(&g_relay_lock);
    struct relay_slot *s = &g_slots[slot];
    if (!s->active || s->ext_fd < 0) {
        pthread_mutex_unlock(&g_relay_lock);
        return (qnx_ssize_t)length;
    }

    int use_opus = ((s->wire_fmt & (WCP_AFMT_OPUS_16K_MONO | WCP_AFMT_OPUS_48K_MONO)) != 0ULL);
    if (!use_opus) {
        /* Plain 16-bit big-endian PCM wire encryption (stock 210.81 fallback). */
        uint8_t pkt[12u + 1416u + 24u];
        uint8_t nonce[8];
        size_t pay_len = length - 12u;
        size_t offset = 0u;
        if (!s->mic_seq_init) {
            s->mic_seq = read_be16(src + 2u);
            s->mic_seq_init = 1;
        }
        uint32_t base_ts = read_be32(src + 4u);
        while (offset < pay_len) {
            size_t chunk = pay_len - offset;
            if (chunk > 1280u)
                chunk = 1280u;
            memcpy(pkt, src, 12u);
            write_be16(pkt + 2u, s->mic_seq++);
            write_be32(pkt + 4u, base_ts + (uint32_t)(offset / 2u));
            le64_bytes(s->mic_nonce++, nonce);
            wcp_chacha20_poly1305_encrypt_nonce8(s->write_key, nonce, pkt + 4u, 8u,
                                                 src + 12u + offset, chunk,
                                                 pkt + 12u, pkt + 12u + chunk);
            memcpy(pkt + 12u + chunk + WCP_TAG_LEN, nonce, 8u);
            if (g_ops.sendto_fn)
                (void)g_ops.sendto_fn(s->ext_fd, pkt, 12u + chunk + 24u, flags, to, to_len);
            offset += chunk;
        }
        if (!s->logged_tx) {
            s->logged_tx = 1;
            if (g_ops.log_fn)
                g_ops.log_fn("AUDIO_MIC_TX_FIRST mode=pcm bytes=%u", (unsigned)pay_len);
        }
        wcp_zero_mem(pkt, sizeof(pkt));
        pthread_mutex_unlock(&g_relay_lock);
        return (qnx_ssize_t)length;
    }

    if (!s->opus_enc) {
        s->opus_enc = wcp_opus_enc_create(16000, 1, 32000, 6);
        if (!s->opus_enc) {
            pthread_mutex_unlock(&g_relay_lock);
            qnx_errno = QNX_ENOMEM;
            return -1;
        }
    }

    if (!s->mic_seq_init) {
        s->mic_seq = read_be16(src + 2u);
        s->mic_seq_init = 1;
    }
    if (!s->mic_ts_init) {
        s->mic_ts = read_be32(src + 4u);
        s->mic_ts_init = 1;
    }

    /* Stock AirPlayReceiverSessionWriteAudio unconditionally Swap16Mem()'d incoming PCM,
     * so src+12 holds big-endian 16-bit mono samples; convert back to LE before Opus encode. */
    size_t in_samples = (length - 12u) / 2u;
    const uint8_t *pcm_be = src + 12u;
    size_t cap_samples = sizeof(s->mic_pcm) / sizeof(s->mic_pcm[0]);
    for (size_t i = 0u; i < in_samples; ++i) {
        int16_t sample_le = (int16_t)(((uint16_t)pcm_be[i * 2u] << 8) | (uint16_t)pcm_be[i * 2u + 1u]);
        if (s->mic_pcm_len < cap_samples)
            s->mic_pcm[s->mic_pcm_len++] = sample_le;

        if (s->mic_pcm_len >= WCP_RELAY_MIC_FRAME_SAMPLES) {
            uint8_t opus_buf[512];
            int elen = wcp_opus_enc_encode(s->opus_enc, s->mic_pcm, (int)WCP_RELAY_MIC_FRAME_SAMPLES,
                                           opus_buf, sizeof(opus_buf));
            s->mic_pcm_len -= WCP_RELAY_MIC_FRAME_SAMPLES;
            if (s->mic_pcm_len > 0u)
                memmove(s->mic_pcm, s->mic_pcm + WCP_RELAY_MIC_FRAME_SAMPLES,
                        (size_t)s->mic_pcm_len * sizeof(int16_t));
            if (elen > 0 && (size_t)elen <= sizeof(opus_buf)) {
                uint8_t wire[12u + 512u + 24u];
                uint8_t nonce[8];
                wire[0] = src[0];
                wire[1] = src[1];
                write_be16(wire + 2u, s->mic_seq++);
                write_be32(wire + 4u, s->mic_ts);
                s->mic_ts += WCP_RELAY_MIC_FRAME_SAMPLES;
                memcpy(wire + 8u, src + 8u, 4u);
                le64_bytes(s->mic_nonce++, nonce);
                wcp_chacha20_poly1305_encrypt_nonce8(s->write_key, nonce, wire + 4u, 8u,
                                                     opus_buf, (size_t)elen,
                                                     wire + 12u, wire + 12u + (size_t)elen);
                memcpy(wire + 12u + (size_t)elen + WCP_TAG_LEN, nonce, 8u);
                if (g_ops.sendto_fn) {
                    (void)g_ops.sendto_fn(s->ext_fd, wire, 12u + (size_t)elen + 24u,
                                          flags, to, to_len);
                }
                if (!s->logged_tx) {
                    s->logged_tx = 1;
                    if (g_ops.log_fn)
                        g_ops.log_fn("AUDIO_MIC_TX_FIRST mode=opus elen=%d", elen);
                }
                wcp_zero_mem(wire, sizeof(wire));
            }
        }
    }

    pthread_mutex_unlock(&g_relay_lock);
    return (qnx_ssize_t)length;
}

#endif /* !WCP_HOST_TEST */
