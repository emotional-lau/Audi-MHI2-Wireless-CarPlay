#ifndef P0916_WIFI_CONFIG_IPC_H
#define P0916_WIFI_CONFIG_IPC_H

#include <stddef.h>
#include <stdint.h>

#define P0916_WIFI_CFG_PATH "/ramdisk/p0916-btstack-trial/wifi.once"
#define P0916_WIFI_STA_READY_PATH "/ramdisk/p0916-btstack-trial/sta.ready"
#define P0916_CARPLAY_START_ACKED_PATH "/ramdisk/p0916-btstack-trial/carplay_start.acked"
#define P0916_AUTH_PEER_MAC_PATH "/ramdisk/p0916-btstack-trial/auth_peer.bin"
#define P0916_AUTH_PEER_NAME_PATH "/ramdisk/p0916-btstack-trial/auth_peer_name.txt"
#define P0916_LAST_BT_PEER_PATH "/ramdisk/p0916-btstack-trial/last_bt_peer.bin"
#define P0916_PEER_NAME_MAX 48u
#define P0916_SI_WCP_TRIGGER_PATH "/ramdisk/p0916-btstack-trial/si_wcp.trigger"
#define P0916_SI_WCP_LOG_PATH "/ramdisk/p0916-btstack-trial/si_wcp.log"
#define P0916_WCP_SERVER_READY_PATH "/ramdisk/p0916-btstack-trial/wcp_server.ready"
#define P0916_WCP_BT_RELEASE_PATH "/ramdisk/p0916-btstack-trial/wcp_bt_release.flag"
#define P0916_WCP_REARM_REQ_PATH "/ramdisk/p0916-btstack-trial/wcp_rearm.req"
#define P0916_WCP_AIRPLAY_ACTIVE_PATH "/ramdisk/p0916-btstack-trial/wcp_airplay.active"
#define P0916_WCP_BT_DIAL_REQ_PATH "/ramdisk/p0916-btstack-trial/wcp_bt_dial.req"
#define P0916_WCP_MANUAL_DISC_PATH "/ramdisk/p0916-btstack-trial/wcp_manual_disc.flag"
#define P0916_WCP_WIRED_ACTIVE_PATH "/ramdisk/p0916-btstack-trial/wired_carplay.active"
#define P0916_WIFI_SSID_MAX 32u
#define P0916_WIFI_PASS_MIN 8u
#define P0916_WIFI_PASS_MAX 63u
#define P0916_WIFI_SEC_WPA_WPA2 2u
#define P0916_WIFI_RAW_MAX 384u
#define P0916_WIFI_FRAME_CAP 160u
#define P0916_CARPLAY_START_FRAME_SIZE 16u
#define P0916_CARPLAY_START_FRAME_CAP 384u
#define P0916_WCP_IP_MAX 39u
#define P0916_WCP_DEVID_MAX 19u
#define P0916_WCP_PAIRID_MAX 63u
#define P0916_WCP_SRCVER_MAX 15u

struct p0916_wifi_cfg {
    uint8_t security_type;
    uint8_t channel;
    uint8_t ssid_len;
    uint8_t pass_len;
    uint8_t has_wcp_params;
    uint8_t ip_len;
    uint8_t dev_id_len;
    uint8_t pairing_id_len;
    uint8_t srcver_len;
    uint16_t airplay_port;
    uint8_t ssid[P0916_WIFI_SSID_MAX];
    uint8_t pass[P0916_WIFI_PASS_MAX];
    uint8_t ip_addr[P0916_WCP_IP_MAX + 1u];
    uint8_t device_id[P0916_WCP_DEVID_MAX + 1u];
    uint8_t pairing_id[P0916_WCP_PAIRID_MAX + 1u];
    uint8_t source_version[P0916_WCP_SRCVER_MAX + 1u];
};

int p0916_wifi_cfg_parse(const uint8_t *raw, size_t raw_len, struct p0916_wifi_cfg *out);
size_t p0916_wifi_cfg_encode_5703(const struct p0916_wifi_cfg *cfg, uint8_t local_seq,
                                  uint8_t peer_seq, uint8_t session_id,
                                  uint8_t *out, size_t capacity);
size_t p0916_carplay_encode_4301(uint8_t local_seq, uint8_t peer_seq, uint8_t session_id,
                                 uint8_t *out, size_t capacity);
size_t p0916_carplay_encode_4301_full(const struct p0916_wifi_cfg *cfg, uint8_t local_seq,
                                      uint8_t peer_seq, uint8_t session_id,
                                      uint8_t *out, size_t capacity);
int p0916_parse_wcp_update_4e0d(const uint8_t *message, size_t length, uint32_t *status_out);
int p0916_parse_carplay_avail_4300(const uint8_t *message, size_t length, uint32_t *wireless_avail_out);
size_t p0916_parse_device_name_4e09(const uint8_t *message, size_t length, char *out, size_t out_cap);

#endif
