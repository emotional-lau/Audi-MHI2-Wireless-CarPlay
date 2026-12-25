#ifndef WCP_PROFILE_AU57X_K1006_2_H
#define WCP_PROFILE_AU57X_K1006_2_H

/* Audi MHI2 CN AU57x K1006_2 (MU1005, CLU8P_MMX2_AU_CN_G11_013PROD) static firmware profile. */

#if !defined(__ASSEMBLER__) && defined(WCP_PROFILE_NEED_AIRPLAY_FP)
#include "../p0916_stock210_fp.h"
#endif

/* libairplay.so (210.81, byte-identical to P0916) HTTPServerCreate RVA */
#define WCP_CP210_HTTP_SERVER_CREATE_RVA 0x0667b4u

/* Verified AU57x K1006_2 dio_manager fixed ET_EXEC addresses (image base 0x100000) */
#define WCP_DIO_NEW_MGR_RET             0x173678u
#define WCP_DIO_MGR_SIZE                0x580u
#define WCP_DIO_IFACE_RET               0x15de24u
#define WCP_DIO_FILL_DIMS_ADDR          0x168fccu
#define WCP_DIO_RESTART_MDNSD_ADDR      0x158be0u
#define WCP_DIO_START_AIRPLAY_ADDR      0x158dd0u
#define WCP_DIO_DIMS_OFFSET             0x268u
#define WCP_DIO_SI_INIT_SHAREDPTR_RET   0x166e10u
#define WCP_DIO_AP_PROXY_CTOR_ADDR      0x123870u
#define WCP_DIO_AP_PROXY_NOTIFY_ADDR    0x1237d0u
#define WCP_DIO_AP_PROXY_DTOR_ADDR      0x123800u
#define WCP_DIO_PPS_PROXY_OFF           0x150u
#define WCP_DIO_PPS_PROXY_STOP_ADDR     0x12c844u
#define WCP_DIO_PPS_PROXY_START_ADDR    0x12c864u
#define WCP_DIO_DSI_CARPLAY_OFF         0x228u
#define WCP_DIO_NIGHTMODE_OFF           0xedu
#define WCP_DIO_SI_NOTIFY_DIRECT_CB     0

/* Verified AU57x K1006_2 smartphone_integrator offsets & hook variant (CLU8P, ASM-safe literals) */
#define WCP_SI_CTRL_DSI_IMPL_OFF        0xc44
#define WCP_SI_DP_ACTIVE_APP_OFF        0x488
#define WCP_SI_DP_ACTIVE_DEV_OFF        0x498
#define WCP_SI_DP_INTERNAL_RESTART_OFF  0x4e4
#define WCP_SI_CLEAR_RESTART_ON_REMOVE  0
#define WCP_SI_HOOK_VARIANT_CLU7        0

/* Verified AU57x K1006_2 btstack BlueSDK table addresses (+0x0 identical to P0916) */
#define WCP_BT_RF_REGISTER_ADDR         0x277a18
#define WCP_BT_RF_DEREGISTER_ADDR       0x2779b4
#define WCP_BT_RF_ACCEPT_ADDR           0x27733c
#define WCP_BT_SDP_ADD_RECORD_ADDR      0x207244
#define WCP_BT_SDP_REMOVE_RECORD_ADDR   0x2071c4

#endif /* WCP_PROFILE_AU57X_K1006_2_H */
