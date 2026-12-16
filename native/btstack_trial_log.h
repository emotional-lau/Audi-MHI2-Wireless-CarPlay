#ifndef P0916_BTSTACK_TRIAL_LOG_H
#define P0916_BTSTACK_TRIAL_LOG_H

#include <stddef.h>

extern int p0916_open64(const char *path, int flags, ...);
extern int p0916_write(int fd, const void *buffer, size_t count);
extern int p0916_close(int fd);

static int p0916_trial_log(const char *event, size_t length)
{
    /* QNX O_WRONLY | O_APPEND | O_NONBLOCK. The harness prepares the RAM file. */
    int fd = p0916_open64("/ramdisk/p0916-btstack-trial/lifecycle.log", 0x89);
    if (fd < 0)
        return 0;
    int written = p0916_write(fd, event, length);
    (void)p0916_close(fd);
    return written >= 0 && (size_t)written == length;
}

#define P0916_TRIAL_LOG(event) p0916_trial_log((event), sizeof(event) - 1)

#endif
