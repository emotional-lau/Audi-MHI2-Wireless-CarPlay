#ifndef WCP_PROFILE_P0916_H
#define WCP_PROFILE_P0916_H

/* Audi MHI2 CN AU37x P0916 (MU0916) / P1003 static firmware profile. */

#if !defined(__ASSEMBLER__) && defined(WCP_PROFILE_NEED_AIRPLAY_FP)
#include "../p0916_stock210_fp.h"
#endif

/* libairplay.so (210.81) HTTPServerCreate RVA */
#define WCP_CP210_HTTP_SERVER_CREATE_RVA 0x0667b4u

/* Verified P0916 dio_manager fixed ET_EXEC addresses (image base 0x100000) */
#define WCP_DIO_NEW_MGR_RET             0x173210u
#define WCP_DIO_MGR_SIZE                0x580u
#define WCP_DIO_IFACE_RET               0x15d9bcu
#define WCP_DIO_FILL_DIMS_ADDR          0x168b64u
#define WCP_DIO_RESTART_MDNSD_ADDR      0x158778u
#define WCP_DIO_START_AIRPLAY_ADDR      0x158968u
#define WCP_DIO_DIMS_OFFSET             0x268u
#define WCP_DIO_SI_INIT_SHAREDPTR_RET   0x1669a8u
#define WCP_DIO_AP_PROXY_CTOR_ADDR      0x12a9c0u
#define WCP_DIO_AP_PROXY_NOTIFY_ADDR    0x12a920u
#define WCP_DIO_AP_PROXY_DTOR_ADDR      0x12a950u
#define WCP_DIO_PPS_PROXY_OFF           0x150u
#define WCP_DIO_PPS_PROXY_STOP_ADDR     0x11f5e0u
#define WCP_DIO_PPS_PROXY_START_ADDR    0x11f600u
#define WCP_DIO_DSI_CARPLAY_OFF         0x228u
#define WCP_DIO_NIGHTMODE_OFF           0xedu
#define WCP_DIO_SI_NOTIFY_DIRECT_CB     0

/* Verified P0916 smartphone_integrator offsets & hook variant (ASM-safe literals) */
#define WCP_SI_CTRL_DSI_IMPL_OFF        0xc44
#define WCP_SI_DP_ACTIVE_APP_OFF        0x488
#define WCP_SI_DP_ACTIVE_DEV_OFF        0x498
#define WCP_SI_DP_INTERNAL_RESTART_OFF  0x4e4
#define WCP_SI_CLEAR_RESTART_ON_REMOVE  0
#define WCP_SI_HOOK_VARIANT_CLU7        0

/* Verified P0916 btstack BlueSDK table addresses */
#define WCP_BT_RF_REGISTER_ADDR         0x277a18
#define WCP_BT_RF_DEREGISTER_ADDR       0x2779b4
#define WCP_BT_RF_ACCEPT_ADDR           0x27733c
#define WCP_BT_SDP_ADD_RECORD_ADDR      0x207244
#define WCP_BT_SDP_REMOVE_RECORD_ADDR   0x2071c4

#endif /* WCP_PROFILE_P0916_H */
