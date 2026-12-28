#include <assert.h>
#include <stdio.h>
#include "ssid_scan.h"

int main(void) {
    uint8_t snapshot[173]={173,0,0,0,173,0,0,0,1,0,0,0,161};
    uint8_t *payload=snapshot+16;
    static const uint8_t room[54]={
        0xdd,52,0,9,0xbf,0,0,0,0,0,1,0,1,0,0x25,0,0,0,3,0x80,28,1
    };
    payload[4]=2; payload[9]=1;
    memcpy(payload+103,room,sizeof(room));
    ScanSummary s;
    SsidScanReport r;
    assert(parse_scan(snapshot,sizeof(snapshot),&s) && s.rooms==1);
    assert(room_ssid_report(&s,&r) && r.length==0 && !r.prefix8 &&
           !r.room32 && !r.exact32 && !r.all_zero);
    uint8_t expected[32];
    mkds_parent_ssid(expected,0x8003);
    memcpy(payload+11,expected,32);
    payload[10]=1;
    assert(room_ssid_report(&s,&r) && r.length==1 && !r.prefix8 &&
           !r.room32 && !r.exact32 && !r.all_zero);
    payload[10]=8;
    assert(room_ssid_report(&s,&r) && r.prefix8 && !r.room32 && !r.exact32);
    payload[10]=32;
    assert(room_ssid_report(&s,&r) && r.prefix8 && r.room32 && r.exact32 && !r.all_zero);
    payload[11+8]=0x41;
    assert(room_ssid_report(&s,&r) && r.prefix8 && r.room32 && !r.exact32);
    payload[11+4]^=1;
    assert(room_ssid_report(&s,&r) && !r.prefix8 && !r.room32 && !r.exact32);
    memset(payload+11,0,32);
    assert(room_ssid_report(&s,&r) && r.all_zero && !r.prefix8 && !r.exact32);
    payload[10]=33;
    assert(!room_ssid_report(&s,&r) && !r.length);
    payload[10]=32;
    s.rooms=2;
    assert(!room_ssid_report(&s,&r));
    s.rooms=1; s.record_size=42;
    assert(!room_ssid_report(&s,&r));
    s.record_size=157; s.first=payload+150;
    assert(!room_ssid_report(&s,&r));
    puts("PASS: SSID field summary, 11 checks; no device access.");
    return 0;
}
