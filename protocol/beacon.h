#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Nintendo vendor IE: OUI/type, two timing fields, WMGameInfo.
// Recognizing bytes in a processed scan is only a candidate, not a received frame.
static unsigned inspect_elements(const uint8_t *p, size_t n, unsigned *nintendo, const uint8_t **first) {
    unsigned matches = 0;
    for (size_t i = 0; i + 10 <= n; i++) {
        if (p[i] != 0xdd || memcmp(p+i+2, "\x00\x09\xbf\x00", 4)) continue;
        size_t len = p[i+1];
        if (len < 8 || len > n-i-2) continue;
        ++*nintendo;
        const uint8_t *g = p+i+10;
        if (len == 8+16+28 && g[0]==1 && !g[1] && g[2]<=1
            && !memcmp(g+3, "\x00\x25\x00\x00\x00", 5)
            && (g[9] & 0x80) && g[10] == 28 && (g[11] & 3)==1
            && !(g[37] & 1) && (g[36] & 15)<7) {
            if (first && !*first) *first=g;
            ++matches;
        }
    }
    return matches;
}

// Horizon 22.1.0 WLAN command 63. Keep all searches within one length-prefixed
// record. Reject the entire snapshot if byte and record counts disagree.
static uint32_t word(const uint8_t *p) {
    uint32_t v;
    memcpy(&v,p,sizeof(v));
    return v;
}

enum { MAX_DISPLAY_ROOMS = 8 };

typedef struct {
    unsigned records, nintendo, rooms;
    const uint8_t *first, *record;
    size_t record_size;
    const uint8_t *hosts[MAX_DISPLAY_ROOMS];
} ScanSummary;

static int parse_scan(const uint8_t *buf, size_t capacity, ScanSummary *out) {
    *out = (ScanSummary){0};
    if (capacity < 12 || word(buf)!=capacity) return 0;
    size_t size=word(buf+4), off=12;
    if (size<12 || size>capacity) return 0;
    ScanSummary result={.records=word(buf+8)};
    for (unsigned j=0; j<result.records; ++j) {
        if (size-off<4) return 0;
        size_t len=word(buf+off);
        if (len<4 || len>size-off) return 0;
        const uint8_t *record=buf+off+4;
        const uint8_t *group=NULL;
        if (inspect_elements(record,len-4,&result.nintendo,&group)) {
            if (result.rooms<MAX_DISPLAY_ROOMS) result.hosts[result.rooms]=group;
            if (!result.rooms) {
                result.first=group;
                result.record=record;
                result.record_size=len-4;
            }
            ++result.rooms;
        }
        off+=len;
    }
    if (off!=size) return 0;
    *out=result;
    return 1;
}
