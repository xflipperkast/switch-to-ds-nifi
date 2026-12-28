#pragma once
#include "beacon.h"
#include "room.h"
#include "association.h"

typedef struct {
    unsigned channel, basic, supported, dtim, has_tim, parent_rates_ok;
    size_t start;
} RadioInfo;

// Look only inside the matching WLAN record. Require a supported-rates
// element and a complete tag chain ending exactly at the Nintendo element.
// Bit 0/1 represent 1/2 Mbps. An absent tag is not evidence of a zero value.
static int radio_info(const ScanSummary *scan, RadioInfo *out) {
    *out=(RadioInfo){0};
    if (!scan->first || !scan->record) return 0;
    const uint8_t *p=scan->record;
    size_t end=(size_t)(scan->first-10-p);
    if (end>scan->record_size || scan->record_size-end<ROOM_IE_BYTES) return 0;
    for (size_t start=0; start+3<=end; ++start) {
        if (p[start]!=1 || !p[start+1] || p[start+1]>8) continue;
        RadioInfo r={.start=start};
        size_t i=start;
        while (i+2<=end) {
            unsigned id=p[i], len=p[i+1];
            if (len>end-i-2) break;
            const uint8_t *v=p+i+2;
            if (id==1) {
                if (i!=start) break;
                r.parent_rates_ok=mkds_parent_rates(v,len);
                for (unsigned j=0; j<len; ++j) {
                    unsigned rate=v[j]&127;
                    unsigned bit=rate==2 ? 1 : rate==4 ? 2 : 0;
                    r.supported|=bit;
                    if (v[j]&128) r.basic|=bit;
                }
            } else if (id==3) {
                if (len!=1 || !v[0] || v[0]>14 || r.channel) break;
                r.channel=v[0];
            } else if (id==5) {
                if (len<4 || r.has_tim) break;
                r.has_tim=1;
                r.dtim=v[1];
            }
            i+=2+len;
        }
        if (i==end && r.supported && r.channel) {
            *out=r;
            return 1;
        }
    }
    return 0;
}
