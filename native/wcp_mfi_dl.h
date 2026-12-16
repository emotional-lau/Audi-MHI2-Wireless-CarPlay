#ifndef P0916_WCP_MFI_DL_H
#define P0916_WCP_MFI_DL_H

#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

#define WCP_MFI_DL_OK 0
#define WCP_MFI_DL_ERR_OPEN 1
#define WCP_MFI_DL_ERR_SYM 2

static inline void wcp_mfi_wipe_bytes(volatile uint8_t *buffer, size_t length)
{
    for (size_t i = 0u; i < length; ++i)
        buffer[i] = 0u;
}

static inline void wcp_mfi_write_all(int fd, const void *buffer, size_t length)
{
    const uint8_t *ptr = (const uint8_t *)buffer;
    size_t sent = 0u;
    while (sent < length) {
        ssize_t n = write(fd, ptr + sent, length - sent);
        if (n <= 0 || (size_t)n > length - sent)
            break;
        sent += (size_t)n;
    }
}

static inline void wcp_mfi_log_hex32(const char *prefix, uint32_t value)
{
    static const char hex[] = "0123456789abcdef";
    char line[64];
    size_t length = 0u;
    while (*prefix != '\0' && length + 10u < sizeof(line))
        line[length++] = *prefix++;
    for (unsigned digit = 0u; digit < 8u; ++digit)
        line[length++] = hex[(value >> (28u - 4u * digit)) & 15u];
    line[length++] = '\n';
    wcp_mfi_write_all(1, line, length);
}

static inline int wcp_mfi_load_symbol(const char *sym_name, void **out_handle, void **out_sym)
{
    const char *candidates[3];
    size_t count = 0u;
    const char *override_lib = getenv("WCP_AIRPLAY_LIB");
    if (override_lib != NULL && override_lib[0] != '\0') {
        candidates[count++] = override_lib;
    } else {
        candidates[count++] = "/eso/lib/libairplay.so";
        candidates[count++] = "/mnt/app/eso/lib/libairplay.so";
        candidates[count++] = "libairplay.so";
    }

    int saw_dlopen = 0;
    for (size_t i = 0u; i < count; ++i) {
        void *handle = dlopen(candidates[i], RTLD_LAZY);
        if (handle == NULL)
            continue;
        saw_dlopen = 1;
        void *sym = dlsym(handle, sym_name);
        if (sym != NULL) {
            *out_handle = handle;
            *out_sym = sym;
            return WCP_MFI_DL_OK;
        }
        (void)dlclose(handle);
    }

    *out_handle = NULL;
    *out_sym = NULL;
    return saw_dlopen ? WCP_MFI_DL_ERR_SYM : WCP_MFI_DL_ERR_OPEN;
}

#endif
