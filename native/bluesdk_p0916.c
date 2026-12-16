#include "rfcomm_probe.h"

#if !defined(__ARMEL__) || defined(__thumb__) || UINTPTR_MAX != UINT32_MAX
#error Build the P0916 BlueSDK table for little-endian 32-bit ARM in ARM mode
#endif

/* Addresses are specific to the P0916 ET_EXEC checked by the offline audit.
 * This source provides a function table and has no executable entry point. */
const struct p0916_bluesdk p0916_native_bluesdk = {
    .register_server = (int (*)(struct p0916_rfcomm_descriptor *, uint8_t *, uint16_t))(uintptr_t)0x277a18,
    .deregister_server = (int (*)(struct p0916_rfcomm_descriptor *, uint8_t *))(uintptr_t)0x2779b4,
    .accept = (int (*)(struct p0916_rfcomm_descriptor *, int))(uintptr_t)0x27733c,
    .add_record = (int (*)(struct p0916_sdp_record *))(uintptr_t)0x207244,
    .remove_record = (int (*)(struct p0916_sdp_record *))(uintptr_t)0x2071c4,
};
