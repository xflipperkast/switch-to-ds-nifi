#pragma once
#include "beacon.h"
#include "association.h"

// The WLAN 63 record payload layout is cross-checked against NIFM in
// ap_check.c. This summarizes the service's reported SSID, not raw RF bytes.
typedef struct {
    unsigned length, prefix8, room32, exact32, all_zero;
} SsidScanReport;

static inline int room_ssid_report(const ScanSummary *scan, SsidScanReport *out) {
    if (!out) return 0;
    *out=(SsidScanReport){0};
    if (!scan || scan->rooms!=1 || !scan->record || !scan->first ||
        scan->record_size<43) return 0;
    uintptr_t base=(uintptr_t)scan->record, group=(uintptr_t)scan->first;
    if (group<base || group-base<10 || group-base>scan->record_size ||
        scan->record_size-(group-base)<44) return 0;
    unsigned n=scan->record[10];
    if (n>32) return 0;
    const uint8_t *name=scan->record+11;
    uint16_t tgid=(uint16_t)(scan->first[8]|((unsigned)scan->first[9]<<8));
    uint8_t expected[32];
    mkds_parent_ssid(expected,tgid);
    out->length=n;
    out->prefix8=n>=8 && !memcmp(name,expected,8);
    out->room32=n==32 && out->prefix8;
    out->exact32=n==32 && !memcmp(name,expected,32);
    out->all_zero=n!=0;
    for (unsigned i=0;i<n;++i) if(name[i]) out->all_zero=0;
    return 1;
}
