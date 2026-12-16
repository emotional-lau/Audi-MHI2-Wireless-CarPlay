#ifndef P0916_IAP2_BT_IDENT_H
#define P0916_IAP2_BT_IDENT_H

#include <stddef.h>
#include <stdint.h>

#define P0916_BT_IDENT_STR_MAX 64u
#define P0916_BT_IDENT_LANG_MAX 32u
#define P0916_BT_IDENT_LANGS_MAX 128u

struct p0916_bt_ident_cfg {
    char name[P0916_BT_IDENT_STR_MAX + 1u];
    char model[P0916_BT_IDENT_STR_MAX + 1u];
    char manufacturer[P0916_BT_IDENT_STR_MAX + 1u];
    char serial[P0916_BT_IDENT_STR_MAX + 1u];
    char fw_version[P0916_BT_IDENT_STR_MAX + 1u];
    char hw_version[P0916_BT_IDENT_STR_MAX + 1u];
    char cur_lang[P0916_BT_IDENT_LANG_MAX + 1u];
    char sup_langs[P0916_BT_IDENT_LANGS_MAX + 1u];
};

void p0916_bt_ident_cfg_defaults(struct p0916_bt_ident_cfg *cfg);
void p0916_bt_ident_parse_iap2_cfg(const char *txt, size_t len, struct p0916_bt_ident_cfg *cfg);
void p0916_bt_ident_parse_dio_json(const char *txt, size_t len, struct p0916_bt_ident_cfg *cfg);

int p0916_bt_mac_is_valid(const uint8_t mac[6]);
void p0916_bt_mac_lsb_to_msb(const uint8_t lsb[6], uint8_t msb[6]);
void p0916_bt_mac_format_line(const uint8_t msb[6], char out[18]);

size_t p0916_bt_ident_encode(const struct p0916_bt_ident_cfg *cfg,
                             const uint8_t bt_mac_msb[6],
                             const uint8_t *sent, size_t sent_len,
                             const uint8_t *recv, size_t recv_len,
                             uint8_t *out, size_t cap);

#endif
