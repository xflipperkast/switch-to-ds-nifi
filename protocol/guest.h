#pragma once
#include "association.h"

// Offline model of a fixed SSID for one known Normal Mode guest. The raw
// 20-byte name is the save field, never the rendered, trimmed host label.
// This contains player data. Do not log, advertise or send it to a service.
typedef struct {
    uint32_t length;
    uint8_t bytes[32];
} GuestIdentity;
_Static_assert(sizeof(GuestIdentity)==36,"length plus binary SSID");

static inline int model_guest(GuestIdentity *out,uint16_t session,
                              const uint8_t *raw_name,size_t n) {
    if (!out) return 0;
    *out=(GuestIdentity){0};
    if (!(session&0x8000) || !raw_name || n!=20) return 0;
    mkds_parent_ssid(out->bytes,session);
    memcpy(out->bytes+8,raw_name,n);
    out->length=sizeof(out->bytes);
    return 1;
}

// Exact equality is a separate hypothesis from a retail parent's prefix
// match. Apply only to an already extracted SSID. This is not peer ID.
static inline int model_equal(const GuestIdentity *ap,const uint8_t *ssid,size_t n) {
    return ap && ssid && n==sizeof(ap->bytes) && ap->length==n &&
           !memcmp(ap->bytes,ssid,n);
}
