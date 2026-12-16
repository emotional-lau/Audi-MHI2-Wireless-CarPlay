#ifndef P0916_RFCOMM_PROBE_H
#define P0916_RFCOMM_PROBE_H

#include <stdint.h>

struct p0916_rfcomm_descriptor;

struct p0916_rfcomm_event {
    uint8_t code;
};

struct p0916_rfcomm_descriptor {
    void *links[2];
    void (*callback)(struct p0916_rfcomm_descriptor *, const struct p0916_rfcomm_event *);
    uint16_t mtu;
    uint8_t priority;
    uint8_t sdk_storage[0xb0 - 0x0f];
};

struct p0916_sdp_attribute {
    uint16_t id;
    uint16_t length;
    const uint8_t *value;
    uint16_t cache;
    uint16_t reserved;
};

struct p0916_sdp_record {
    void *links[2];
    uint8_t attribute_count;
    uint8_t reserved[3];
    struct p0916_sdp_attribute *attributes;
    uint32_t sdk_flags;
    uint32_t handle;
    uint32_t sdk_value;
    uint32_t sdk_storage[2];
};

struct p0916_bluesdk {
    int (*register_server)(struct p0916_rfcomm_descriptor *, uint8_t *, uint16_t);
    int (*deregister_server)(struct p0916_rfcomm_descriptor *, uint8_t *);
    int (*accept)(struct p0916_rfcomm_descriptor *, int);
    int (*add_record)(struct p0916_sdp_record *);
    int (*remove_record)(struct p0916_sdp_record *);
};

enum p0916_probe_status {
    P0916_PROBE_INVALID_API = -1,
    P0916_PROBE_CLEANUP_PENDING = -2,
    P0916_PROBE_INVALID_CHANNEL = -3,
};

/* Allocate at a fixed address for the lifetime of btstack. Call start and
 * stop serially outside SDK callbacks. Initialize with .sdk and zero state. */
struct p0916_rfcomm_probe {
    struct p0916_rfcomm_descriptor descriptor;
    const struct p0916_bluesdk *sdk;
    struct p0916_sdp_record record;
    struct p0916_sdp_attribute attributes[2];
#ifdef P0916_CARPLAY_DISCOVERY_TRIAL
    struct p0916_sdp_record carplay_record;
    struct p0916_sdp_attribute carplay_attribute;
    uint8_t carplay_remove_required;
#endif
    uint8_t protocol[14];
    uint8_t channel;
    uint8_t registered;
    uint8_t remove_required;
    uint8_t running;
    int rollback_status;
};

int p0916_rfcomm_probe_start(struct p0916_rfcomm_probe *probe);
int p0916_rfcomm_probe_stop(struct p0916_rfcomm_probe *probe);

/* Bind only inside the audited P0916 btstack ET_EXEC after BlueSDK startup. */
extern const struct p0916_bluesdk p0916_native_bluesdk;

#endif
