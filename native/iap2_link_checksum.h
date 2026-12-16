#ifndef P0916_IAP2_LINK_CHECKSUM_H
#define P0916_IAP2_LINK_CHECKSUM_H

#include <stddef.h>
#include <stdint.h>

static inline uint8_t checksum(const uint8_t *bytes, size_t length)
{
    uint8_t sum = 0;
    for (size_t index = 0; index < length; ++index)
        sum += bytes[index];
    return (uint8_t)(0 - sum);
}
#endif
