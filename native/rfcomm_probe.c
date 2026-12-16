#include "rfcomm_probe.h"

#include <stddef.h>

#if UINTPTR_MAX == UINT32_MAX
_Static_assert(sizeof(struct p0916_rfcomm_descriptor) == 0xb0, "RFCOMM descriptor size");
_Static_assert(offsetof(struct p0916_rfcomm_descriptor, callback) == 0x08, "RFCOMM callback");
_Static_assert(offsetof(struct p0916_rfcomm_descriptor, mtu) == 0x0c, "RFCOMM MTU");
_Static_assert(offsetof(struct p0916_rfcomm_descriptor, priority) == 0x0e, "RFCOMM priority");
_Static_assert(sizeof(struct p0916_sdp_attribute) == 0x0c, "SDP attribute stride");
_Static_assert(offsetof(struct p0916_sdp_attribute, cache) == 0x08, "SDP cache offset");
_Static_assert(sizeof(struct p0916_sdp_record) == 0x24, "SDP record storage");
_Static_assert(offsetof(struct p0916_sdp_record, attribute_count) == 0x08, "SDP record count");
_Static_assert(offsetof(struct p0916_sdp_record, attributes) == 0x0c, "SDP attribute pointer");
_Static_assert(offsetof(struct p0916_sdp_record, handle) == 0x14, "SDP record handle");
_Static_assert(offsetof(struct p0916_sdp_record, sdk_value) == 0x18, "SDP SDK update");
#endif

static const uint8_t service_class[] = {
    0x35, 0x11, 0x1c, 0x00, 0x00, 0x00, 0x00, 0xde, 0xca, 0xfa,
    0xde, 0xde, 0xca, 0xde, 0xaf, 0xde, 0xca, 0xca, 0xff,
};
static const uint8_t protocol_template[] = {
    0x35, 0x0c, 0x35, 0x03, 0x19, 0x01, 0x00,
    0x35, 0x05, 0x19, 0x00, 0x03, 0x08, 0x00,
};
#ifdef P0916_CARPLAY_DISCOVERY_TRIAL
/* The CarPlay SDP record advertises capability. RFCOMM is on the iAP2 record. */
static const uint8_t carplay_class[] = {
    0x35, 0x11, 0x1c, 0xec, 0x88, 0x43, 0x48, 0xcd, 0x41, 0x40,
    0xa2, 0x97, 0x27, 0x57, 0x5d, 0x50, 0xbf, 0x1f, 0xd3,
};
#endif

#ifdef P0916_RFCOMM_TRIAL
extern void p0916_rfcomm_trial_event(struct p0916_rfcomm_probe *probe, const struct p0916_rfcomm_event *event);
#endif

static void on_rfcomm_event(struct p0916_rfcomm_descriptor *descriptor,
                            const struct p0916_rfcomm_event *event)
{
    /* The descriptor is the first member and the API table outlives callbacks. */
    struct p0916_rfcomm_probe *probe = (struct p0916_rfcomm_probe *)descriptor;
#ifdef P0916_RFCOMM_TRIAL
    p0916_rfcomm_trial_event(probe, event);
#else
    if (event != NULL && event->code == 1)
        probe->sdk->accept(descriptor, 0);
#endif
}

static int valid_sdk(const struct p0916_rfcomm_probe *probe)
{
    if (probe == NULL || probe->sdk == NULL)
        return 0;
    const struct p0916_bluesdk *sdk = probe->sdk;
    return sdk->register_server && sdk->deregister_server && sdk->accept &&
           sdk->add_record && sdk->remove_record;
}

int p0916_rfcomm_probe_stop(struct p0916_rfcomm_probe *probe)
{
    if (!valid_sdk(probe))
        return P0916_PROBE_INVALID_API;

    probe->running = 0;
#ifdef P0916_CARPLAY_DISCOVERY_TRIAL
    if (probe->carplay_remove_required) {
        int status = probe->sdk->remove_record(&probe->carplay_record);
        if (status != 0 && status != 1)
            return status;
        probe->carplay_remove_required = 0;
    }
#endif
    if (probe->remove_required) {
        int status = probe->sdk->remove_record(&probe->record);
        /* Stock code returns 1 for an absent record, or after unlinking
         * when the built-in record needed for the refresh is unavailable. */
        if (status != 0 && status != 1)
            return status;
        probe->remove_required = 0;
    }
    if (probe->registered) {
        int status = probe->sdk->deregister_server(&probe->descriptor, &probe->channel);
        if (status != 0 && status != 1)
            return status;
        probe->registered = 0;
        probe->channel = 0;
    }
    return 0;
}

int p0916_rfcomm_probe_start(struct p0916_rfcomm_probe *probe)
{
    if (!valid_sdk(probe))
        return P0916_PROBE_INVALID_API;
    if (probe->running)
        return 0;
    if (probe->registered || probe->remove_required)
        return P0916_PROBE_CLEANUP_PENDING;

    probe->rollback_status = 0;
    probe->channel = 0;
    probe->descriptor = (struct p0916_rfcomm_descriptor){ .callback = on_rfcomm_event, .mtu = 0x13ab };
    for (size_t index = 0; index < sizeof(protocol_template); ++index)
        probe->protocol[index] = protocol_template[index];
    probe->attributes[0] = (struct p0916_sdp_attribute){ 0x0001, sizeof(service_class), service_class, 0, 0 };
    probe->attributes[1] = (struct p0916_sdp_attribute){ 0x0004, sizeof(probe->protocol), probe->protocol, 0, 0 };
    probe->record = (struct p0916_sdp_record){ .attribute_count = 2, .attributes = probe->attributes };

    int status = probe->sdk->register_server(&probe->descriptor, &probe->channel, 0);
    if (status != 0)
        return status;
    probe->registered = 1;
    if (probe->channel < 1 || probe->channel > 6) {
        probe->rollback_status = p0916_rfcomm_probe_stop(probe);
        return P0916_PROBE_INVALID_CHANNEL;
    }

    probe->protocol[sizeof(probe->protocol) - 1] = probe->channel;
    /* The SDK links the record before its last status checks. Attempt to
     * unlink by pointer even when add_record reports an error. */
    probe->remove_required = 1;
    status = probe->sdk->add_record(&probe->record);
#ifdef P0916_CARPLAY_DISCOVERY_TRIAL
    if (status == 0) {
        probe->carplay_attribute = (struct p0916_sdp_attribute){ 0x0001, sizeof carplay_class, carplay_class, 0, 0 };
        probe->carplay_record = (struct p0916_sdp_record){ .attribute_count = 1, .attributes = &probe->carplay_attribute };
        probe->carplay_remove_required = 1;
        status = probe->sdk->add_record(&probe->carplay_record);
    }
#endif
    if (status != 0) {
        probe->rollback_status = p0916_rfcomm_probe_stop(probe);
        return status;
    }
    probe->running = 1;
    return 0;
}
