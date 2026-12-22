#include "profiles/wcp_profile.h"
#include "rfcomm_probe.h"

#if !defined(__ARMEL__) || defined(__thumb__) || UINTPTR_MAX != UINT32_MAX
#error Build the P0916 BlueSDK table for little-endian 32-bit ARM in ARM mode
#endif

/* Addresses are selected via native/profiles/wcp_profile.h for the audited ET_EXEC.
 * This source provides a function table and has no executable entry point. */
const struct p0916_bluesdk p0916_native_bluesdk = {
    .register_server = (int (*)(struct p0916_rfcomm_descriptor *, uint8_t *, uint16_t))(uintptr_t)WCP_BT_RF_REGISTER_ADDR,
    .deregister_server = (int (*)(struct p0916_rfcomm_descriptor *, uint8_t *))(uintptr_t)WCP_BT_RF_DEREGISTER_ADDR,
    .accept = (int (*)(struct p0916_rfcomm_descriptor *, int))(uintptr_t)WCP_BT_RF_ACCEPT_ADDR,
    .add_record = (int (*)(struct p0916_sdp_record *))(uintptr_t)WCP_BT_SDP_ADD_RECORD_ADDR,
    .remove_record = (int (*)(struct p0916_sdp_record *))(uintptr_t)WCP_BT_SDP_REMOVE_RECORD_ADDR,
};
