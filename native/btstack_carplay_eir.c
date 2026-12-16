#include "btstack_trial_log.h"

#include <stdint.h>

extern void p0916_eir_refresh(void);

enum { EIR_CAPACITY = 240, EIR_UUID128_INCOMPLETE = 6, EIR_UUID128_COMPLETE = 7 };
static const uint8_t carplay_uuid[] = {
    0xd3, 0x1f, 0xbf, 0x50, 0x5d, 0x57, 0x27, 0x97,
    0xa2, 0x40, 0x41, 0xcd, 0x48, 0x43, 0x88, 0xec,
};
static unsigned ready;
static unsigned eir_logged;

void p0916_carplay_eir_enable(void)
{
    __atomic_store_n(&ready, 1, __ATOMIC_RELEASE);
    p0916_eir_refresh();
}

void p0916_carplay_eir_disable(void)
{
    __atomic_store_n(&ready, 0, __ATOMIC_RELEASE);
}

static int matches_carplay(const uint8_t *entry)
{
    for (size_t index = 0; index < sizeof carplay_uuid; ++index) {
        if (entry[index] != carplay_uuid[index])
            return 0;
    }
    return 1;
}

static void log_eir(const char *event, size_t length)
{
    if (__atomic_exchange_n(&eir_logged, 1, __ATOMIC_RELAXED) == 0)
        (void)p0916_trial_log(event, length);
}

#define P0916_EIR_LOG(event) log_eir(event, sizeof(event) - 1)

unsigned p0916_carplay_eir(unsigned length, uint8_t *buffer)
{
    if (__atomic_load_n(&ready, __ATOMIC_ACQUIRE) == 0)
        return length;
    if (buffer == NULL || length > EIR_CAPACITY) {
        P0916_EIR_LOG("P0916_CARPLAY_EIR_MALFORMED\n");
        return length;
    }

    size_t list = EIR_CAPACITY;
    size_t used = 0;
    while (used < length && buffer[used] != 0) {
        size_t field_size = buffer[used];
        if (field_size + 1 > length - used) {
            P0916_EIR_LOG("P0916_CARPLAY_EIR_MALFORMED\n");
            return length;
        }
        uint8_t type = buffer[used + 1];
        if (type == EIR_UUID128_COMPLETE || type == EIR_UUID128_INCOMPLETE) {
            if ((field_size - 1) % sizeof carplay_uuid != 0) {
                P0916_EIR_LOG("P0916_CARPLAY_EIR_MALFORMED\n");
                return length;
            }
            for (size_t index = used + 2; index < used + 1 + field_size; index += sizeof carplay_uuid) {
                if (matches_carplay(buffer + index)) {
                    P0916_EIR_LOG("P0916_CARPLAY_EIR_PRESENT\n");
                    return length;
                }
            }
            if (list == EIR_CAPACITY || type == EIR_UUID128_COMPLETE)
                list = used;
        }
        used += field_size + 1;
    }

    size_t additional = sizeof carplay_uuid + (list == EIR_CAPACITY ? 2 : 0);
    if (additional > EIR_CAPACITY - used) {
        P0916_EIR_LOG("P0916_CARPLAY_EIR_NO_SPACE\n");
        return length;
    }
    size_t insert = used;
    if (list == EIR_CAPACITY) {
        buffer[insert++] = 1 + sizeof carplay_uuid;
        buffer[insert++] = EIR_UUID128_COMPLETE;
    } else {
        insert = list + 1 + buffer[list];
        for (size_t end = used; end > insert; --end)
            buffer[end - 1 + sizeof carplay_uuid] = buffer[end - 1];
        buffer[list] += sizeof carplay_uuid;
    }
    for (size_t index = 0; index < sizeof carplay_uuid; ++index)
        buffer[insert + index] = carplay_uuid[index];
    P0916_EIR_LOG("P0916_CARPLAY_EIR_BUILT\n");
    return used + additional;
}
