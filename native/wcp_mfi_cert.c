#include "wcp_mfi_dl.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef int (*fn_mfi_copy_cert)(uint8_t **certificate, size_t *length);
_Static_assert(sizeof(fn_mfi_copy_cert) == sizeof(void *), "fn ptr size");

#define LOG(line) wcp_mfi_write_all(1, (line), sizeof(line) - 1u)

static int write_session_certificate(const uint8_t *certificate, size_t length)
{
    if (length == 0u || length > 1024u)
        return 0;
    size_t sent = 0u;
    while (sent < length) {
        ssize_t written = write(3, certificate + sent, length - sent);
        if (written <= 0 || (size_t)written > length - sent)
            return 0;
        sent += (size_t)written;
    }
    return 1;
}

int main(void)
{
    LOG("P0916_MFI_PROBE_STARTED\n");

    void *lib_handle = NULL;
    void *sym = NULL;
    int dl_rc = wcp_mfi_load_symbol("APSMFiPlatform_CopyCertificate", &lib_handle, &sym);
    if (dl_rc == WCP_MFI_DL_ERR_OPEN) {
        LOG("P0916_MFI_CERT_RESULT=DLOPEN_FAIL\n");
        return 1;
    }
    if (dl_rc != WCP_MFI_DL_OK || sym == NULL) {
        LOG("P0916_MFI_CERT_RESULT=DLSYM_FAIL\n");
        return 1;
    }

    fn_mfi_copy_cert copy_certificate = NULL;
    memcpy(&copy_certificate, &sym, sizeof(copy_certificate));

    uint8_t *certificate = NULL;
    size_t length = 0u;
    int status = copy_certificate(&certificate, &length);
    wcp_mfi_log_hex32("P0916_MFI_CERT_STATUS=0x", (uint32_t)status);

    int result = 1;
    if (status != 0) {
        LOG("P0916_MFI_CERT_RESULT=COPY_FAILED\n");
    } else if (certificate != NULL && length > 0u && length <= UINT16_MAX) {
        wcp_mfi_log_hex32("P0916_MFI_CERT_BYTES=0x", (uint32_t)length);
        if (length > 1024u) {
            LOG("P0916_MFI_CERT_RESULT=SESSION_PREPARE_FAIL\n");
        } else {
            unsigned nonzero = 0u;
            for (size_t i = 0u; i < length; ++i)
                nonzero |= certificate[i];
            if (nonzero == 0u) {
                LOG("P0916_MFI_CERT_RESULT=INVALID_RESULT\n");
            } else if (write_session_certificate(certificate, length)) {
                LOG("P0916_MFI_CERT_RESULT=PASS\n");
                result = 0;
            } else {
                LOG("P0916_MFI_CERT_RESULT=SESSION_PREPARE_FAIL\n");
            }
        }
    } else {
        LOG("P0916_MFI_CERT_RESULT=INVALID_RESULT\n");
    }

    if (certificate != NULL)
        free(certificate);
    (void)lib_handle;
    return result;
}
