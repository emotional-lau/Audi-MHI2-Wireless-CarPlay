#ifndef P0916_MFI_SIGNER_IPC_H
#define P0916_MFI_SIGNER_IPC_H

#include <stddef.h>
#include <stdint.h>

#define P0916_SIGN_REQ_MAGIC UINT32_C(0x51393050) /* "P09Q" */
#define P0916_SIGN_RSP_MAGIC UINT32_C(0x52393050) /* "P09R" */

#define P0916_SIGN_READY_PATH "/ramdisk/p0916-btstack-trial/signer.ready"
#define P0916_SIGN_STOP_PATH  "/ramdisk/p0916-btstack-trial/signer.stop"
#define P0916_SIGN_REQ_PATH   "/ramdisk/p0916-btstack-trial/sign.req"
#define P0916_SIGN_GO_PATH    "/ramdisk/p0916-btstack-trial/sign.go"
#define P0916_SIGN_RSP_PATH   "/ramdisk/p0916-btstack-trial/sign.rsp"
#define P0916_SIGN_DONE_PATH  "/ramdisk/p0916-btstack-trial/sign.done"

/* QNX 6.5 open64 flags verified directly from stock P0916 btstack callers. */
#define P0916_QNX_O_RDONLY_NONBLOCK 0x0080
#define P0916_QNX_O_WRONLY_CREAT_TRUNC 0x0301
#define P0916_QNX_MODE_0600 0x0180

struct p0916_sign_req {
    uint32_t magic;
    uint32_t gen_lo;
    uint32_t gen_hi;
    uint8_t challenge[20];
};

struct p0916_sign_rsp {
    uint32_t magic;
    uint32_t gen_lo;
    uint32_t gen_hi;
    int32_t status;
    uint32_t sig_len;
    uint8_t sig[128];
};

_Static_assert(sizeof(struct p0916_sign_req) == 32, "sign request packet size");
_Static_assert(offsetof(struct p0916_sign_req, challenge) == 12, "sign request challenge offset");
_Static_assert(sizeof(struct p0916_sign_rsp) == 148, "sign response packet size");
_Static_assert(offsetof(struct p0916_sign_rsp, sig) == 20, "sign response signature offset");

#endif
