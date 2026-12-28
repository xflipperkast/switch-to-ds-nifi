#include <assert.h>
#include <stdio.h>
#include "parent_cache.h"

static uint8_t wlan[512],rows[CacheNifmMax][CacheNifmSize],expected[32];
static const uint8_t target[6]={2,0,0,0,0,5},original[6]={2,0,0,0,0,1};
static void put32(uint8_t *p,uint32_t v) { memcpy(p,&v,4); }
static uint8_t *record(unsigned i) { return wlan+12+i*47+4; }
static void setup(void) {
    memset(wlan,0,sizeof(wlan)); memset(rows,0,sizeof(rows));
    put32(wlan,sizeof(wlan)); put32(wlan+4,12+5*47); put32(wlan+8,5);
    for(unsigned i=0;i<5;i++){
        uint8_t *w=record(i),*n=rows[i];
        put32(w-4,47); w[4]=2; w[9]=(uint8_t)(i+1);
        memcpy(n+33,w+4,6);
        if(i<4) { w[10]=n[0]=3; memcpy(w+11,"abc",3); memcpy(n+1,"abc",3); }
    }
    mkds_parent_ssid(expected,0x8103);
}
static ParentCache sample(unsigned n) {
    ParentCache s={0};
    ScanSummary scan;
    s.wlan_ok=cache_wlan(wlan,sizeof(wlan),target,expected,&scan,&s.wlan);
    if(s.wlan_ok){
        s.n47_ok=cache_nifm(&rows[0][0],n,wlan,original,target,expected,&s.n47);
        s.n35_ok=s.n47_ok; s.n35=s.n47;
    }
    s.room_same=true; // test classifiers separately from app's room identity binding
    return s;
}
int main(void) {
    setup();
    ParentCache pre=sample(5);
    assert(cache_pre_empty(&pre));
    rows[4][0]=32; memcpy(rows[4]+1,expected,32);
    ParentCache only_nifm=sample(5);
    assert(only_nifm.n47_ok && only_nifm.n47.exact && !only_nifm.wlan.exact);
    assert(!cache_positive(&pre,&pre,&only_nifm));
    record(4)[10]=32; memcpy(record(4)+11,expected,32);
    ParentCache both=sample(5);
    assert(cache_positive(&pre,&pre,&both));
    assert(!cache_positive(&pre,&only_nifm,&both)); // profile-only insertion
    both.room_same=false;
    assert(!cache_positive(&pre,&pre,&both));
    setup();
    rows[4][0]=32; memcpy(rows[4]+1,expected,32); rows[4][1+9]=0xff;
    ParentCache wrong_suffix=sample(5);
    assert(wrong_suffix.n47.prefix && !wrong_suffix.n47.exact);
    assert(!cache_positive(&pre,&pre,&wrong_suffix));
    setup(); record(3)[10]=1;record(3)[11]=0x25;
    ParentCache foreign=sample(5); assert(foreign.wlan.foreign_match && !cache_pre_empty(&foreign));
    setup(); rows[3][0]=32; memcpy(rows[3]+1,expected,32);
    foreign=sample(5); assert(foreign.n47.foreign_match && !cache_pre_empty(&foreign));
    setup(); memcpy(record(3)+4,target,6);
    assert(!sample(5).wlan_ok);
    setup(); memcpy(rows[3]+33,target,6);
    assert(!sample(5).n47_ok);
    setup(); assert(!sample(CacheNifmMax).n47_ok);
    setup(); rows[1][0]=33; assert(!sample(5).n47_ok);
    setup(); record(1)[10]=33; assert(!sample(5).wlan_ok);
    setup(); assert(!sample(3).n47_ok); // fewer than three ordinary controls
    puts("PASS parent cache classifier: empty baseline, NIFM-only vs both, preSubmit change, room identity, suffix, foreign/duplicate/malformed/saturated/control checks.");
}
