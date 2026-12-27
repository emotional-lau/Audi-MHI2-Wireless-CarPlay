#ifndef P0916_WCP_WIFI_CFG_CORE_H
#define P0916_WCP_WIFI_CFG_CORE_H

#include <stddef.h>
#include <stdint.h>

#define WCP_WCFG_SHA1_LEN 20u
#define WCP_WCFG_PMK_LEN 32u
#define WCP_WCFG_PBKDF2_ITERS 4096u
#define WCP_WCFG_SSID_MAX 32u
#define WCP_WCFG_PASS_MIN 8u
#define WCP_WCFG_PASS_MAX 63u

struct wcp_sqlite_wlan_ap {
    int has_wlan_active;
    int wlan_active;
    int has_ap_active;
    int ap_active;
    int has_channel;
    int channel;
    int key_number;
    char ssid[64];
    size_t ssid_len;
    char pass[64];
    size_t pass_len;
};

struct wcp_uaputl_cfg {
    int has_ssid;
    char ssid[64];
    size_t ssid_len;
    int has_pmk;
    uint8_t pmk[WCP_WCFG_PMK_LEN];
    int has_channel;
    int channel;
};

void wcp_wcfg_zero_mem(volatile void *ptr, size_t len);
int wcp_wcfg_ct_equal(const void *a, const void *b, size_t len);

void wcp_wcfg_sha1(const uint8_t *data, size_t len, uint8_t out[WCP_WCFG_SHA1_LEN]);
void wcp_wcfg_hmac_sha1(const uint8_t *key, size_t key_len,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t out[WCP_WCFG_SHA1_LEN]);
int wcp_wcfg_pbkdf2_hmac_sha1(const uint8_t *pass, size_t pass_len,
                              const uint8_t *salt, size_t salt_len,
                              uint32_t iterations,
                              uint8_t *dk, size_t dk_len);

int wcp_wcfg_parse_hex32(const char *hex, size_t hex_len, uint8_t out[WCP_WCFG_PMK_LEN]);
int wcp_wcfg_parse_persistence_blob(const uint8_t *blob, size_t blob_len,
                                    struct wcp_sqlite_wlan_ap *out);
int wcp_wcfg_parse_uaputl_cfg(const char *text, size_t text_len,
                              struct wcp_uaputl_cfg *out);
int wcp_wcfg_match_live_ssid(const struct wcp_uaputl_cfg *uap_cfg,
                             const char *env_ssid);

int wcp_wcfg_valid_passphrase(const char *pass, size_t len);
int wcp_wcfg_verify_psk(const struct wcp_sqlite_wlan_ap *ap,
                        const char *live_ssid, size_t live_ssid_len,
                        const uint8_t expected_pmk[WCP_WCFG_PMK_LEN],
                        int *out_ssid_match, int *out_pmk_match);

void wcp_wcfg_format_uuid_v4(const uint8_t rand16[16], char out[37]);

#endif /* P0916_WCP_WIFI_CFG_CORE_H */
