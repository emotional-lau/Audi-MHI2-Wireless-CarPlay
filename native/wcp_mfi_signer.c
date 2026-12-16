#include "mfi_signer_ipc.h"
#include "wcp_mfi_dl.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

_Static_assert((O_RDONLY | O_NONBLOCK) == P0916_QNX_O_RDONLY_NONBLOCK,
               "QNX O_RDONLY|O_NONBLOCK mismatch");
_Static_assert((O_WRONLY | O_CREAT | O_TRUNC) == P0916_QNX_O_WRONLY_CREAT_TRUNC,
               "QNX O_WRONLY|O_CREAT|O_TRUNC mismatch");

typedef int (*fn_mfi_create_sig)(const uint8_t *digest, size_t digest_length,
                                 uint8_t **signature, size_t *length);
_Static_assert(sizeof(fn_mfi_create_sig) == sizeof(void *), "fn ptr size");

#define LOG(line) wcp_mfi_write_all(1, (line), sizeof(line) - 1u)

static int file_exists(const char *path)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return 0;
    (void)close(fd);
    return 1;
}

static int touch_file(const char *path)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, P0916_QNX_MODE_0600);
    if (fd < 0)
        return 0;
    (void)close(fd);
    return 1;
}

static int read_exact(const char *path, uint8_t *dst, size_t length)
{
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return 0;
    size_t got = 0u;
    while (got < length) {
        ssize_t n = read(fd, dst + got, length - got);
        if (n <= 0 || (size_t)n > length - got)
            break;
        got += (size_t)n;
    }
    (void)close(fd);
    return got == length;
}

static int write_exact(const char *path, const uint8_t *src, size_t length)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, P0916_QNX_MODE_0600);
    if (fd < 0)
        return 0;
    size_t sent = 0u;
    while (sent < length) {
        ssize_t n = write(fd, src + sent, length - sent);
        if (n <= 0 || (size_t)n > length - sent)
            break;
        sent += (size_t)n;
    }
    (void)close(fd);
    return sent == length;
}

static void handle_one_request(fn_mfi_create_sig create_signature)
{
    struct p0916_sign_req req;
    struct p0916_sign_rsp rsp;
    uint8_t *raw_req = (uint8_t *)&req;
    uint8_t *raw_rsp = (uint8_t *)&rsp;
    for (size_t i = 0u; i < sizeof(req); ++i)
        raw_req[i] = 0u;
    for (size_t i = 0u; i < sizeof(rsp); ++i)
        raw_rsp[i] = 0u;

    (void)unlink(P0916_SIGN_GO_PATH);
    int ok_read = read_exact(P0916_SIGN_REQ_PATH, raw_req, sizeof(req));
    (void)unlink(P0916_SIGN_REQ_PATH);
    if (!ok_read || req.magic != P0916_SIGN_REQ_MAGIC || (req.gen_lo == 0u && req.gen_hi == 0u)) {
        LOG("P0916_MFI_SIGNER_HELPER_BAD_REQ\n");
        wcp_mfi_wipe_bytes(raw_req, sizeof(req));
        return;
    }

    rsp.magic = P0916_SIGN_RSP_MAGIC;
    rsp.gen_lo = req.gen_lo;
    rsp.gen_hi = req.gen_hi;

    uint8_t *signature = NULL;
    size_t sig_length = 0u;
    int status = create_signature(req.challenge, sizeof(req.challenge), &signature, &sig_length);
    wcp_mfi_wipe_bytes(raw_req, sizeof(req));

    wcp_mfi_log_hex32("P0916_MFI_SIGNER_HELPER_STATUS=0x", (uint32_t)status);
    wcp_mfi_log_hex32("P0916_MFI_SIGNER_HELPER_BYTES=0x", (uint32_t)sig_length);

    unsigned nonzero = 0u;
    if (status == 0 && signature != NULL && sig_length == sizeof(rsp.sig)) {
        for (size_t i = 0u; i < sizeof(rsp.sig); ++i) {
            rsp.sig[i] = signature[i];
            nonzero |= signature[i];
        }
    }
    if (signature != NULL)
        free(signature);

    if (status == 0 && sig_length == sizeof(rsp.sig) && nonzero != 0u) {
        rsp.status = 0;
        rsp.sig_len = (uint32_t)sig_length;
        LOG("P0916_MFI_SIGNER_HELPER_RESULT=PASS\n");
    } else {
        rsp.status = status != 0 ? status : -1;
        rsp.sig_len = 0u;
        wcp_mfi_wipe_bytes(rsp.sig, sizeof(rsp.sig));
        LOG("P0916_MFI_SIGNER_HELPER_RESULT=FAIL\n");
    }

    int wrote = write_exact(P0916_SIGN_RSP_PATH, raw_rsp, sizeof(rsp));
    wcp_mfi_wipe_bytes(raw_rsp, sizeof(rsp));
    if (wrote)
        (void)touch_file(P0916_SIGN_DONE_PATH);
    else
        LOG("P0916_MFI_SIGNER_HELPER_WRITE_FAIL\n");
}

int main(void)
{
    LOG("P0916_MFI_SIGNER_HELPER_STARTED\n");
    (void)unlink(P0916_SIGN_REQ_PATH);
    (void)unlink(P0916_SIGN_GO_PATH);
    (void)unlink(P0916_SIGN_RSP_PATH);
    (void)unlink(P0916_SIGN_DONE_PATH);

    void *lib_handle = NULL;
    void *sym = NULL;
    int dl_rc = wcp_mfi_load_symbol("APSMFiPlatform_CreateSignature", &lib_handle, &sym);
    if (dl_rc == WCP_MFI_DL_ERR_OPEN) {
        LOG("P0916_MFI_SIGNER_HELPER_DLOPEN_FAIL\n");
        return 1;
    }
    if (dl_rc != WCP_MFI_DL_OK || sym == NULL) {
        LOG("P0916_MFI_SIGNER_HELPER_DLSYM_FAIL\n");
        return 1;
    }

    fn_mfi_create_sig create_signature = NULL;
    memcpy(&create_signature, &sym, sizeof(create_signature));

    if (!touch_file(P0916_SIGN_READY_PATH)) {
        LOG("P0916_MFI_SIGNER_HELPER_READY_FAIL\n");
        return 1;
    }

    while (!file_exists(P0916_SIGN_STOP_PATH)) {
        if (file_exists(P0916_SIGN_GO_PATH)) {
            handle_one_request(create_signature);
            continue;
        }
        (void)usleep(10000u);
    }

    (void)unlink(P0916_SIGN_STOP_PATH);
    (void)unlink(P0916_SIGN_READY_PATH);
    LOG("P0916_MFI_SIGNER_HELPER_STOPPED\n");
    (void)lib_handle;
    return 0;
}
