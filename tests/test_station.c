// Offline only. Link the upstream wpa_supplicant 2.11 parser, no radio.
#include "includes.h"
#include "common.h"
#include <assert.h>
#include "station.h"
#include "guest.h"
#include "ssid_vectors.h"

static void dump_hex(const void *p,size_t n) {
    const unsigned char *b=p;
    for (size_t i=0;i<n;++i) printf("%02x",b[i]);
}

static void compare_vectors(void) {
    const uint8_t target[6]={2,0,0,0,0,1};
    for (unsigned i=0;i<VectorCount;++i) {
        SsidVector v=ssid_vector(i);
        StationRequest station;
        assert(station_input(&station,target,1,v.bytes,v.n));
        assert(station.length==v.n && !memcmp(station.ssid,v.bytes,v.n));
        char quoted[35],encoded[SSID_VALUE_CAPACITY];
        int used=snprintf(quoted,sizeof(quoted),"\"%s\"",(const char *)station.ssid);
        assert(used>=2 && (size_t)used<sizeof(quoted));
        assert(ssid_value(encoded,sizeof(encoded),station.ssid,station.length));
        size_t old_len=0,new_len=0;
        char *old=wpa_config_parse_string(quoted,&old_len);
        char *lossless=wpa_config_parse_string(encoded,&new_len);
        assert(old && old_len==strnlen((const char *)station.ssid,v.n));
        assert(!memcmp(old,v.bytes,old_len));
        assert(lossless && new_len==v.n && !memcmp(lossless,v.bytes,new_len));
        printf("REF %s %u ",v.label,v.n);
        dump_hex(v.bytes,v.n);
        printf(" %zu ",old_len);
        dump_hex(quoted,(size_t)used);
        printf(" %s %zu ",encoded,new_len);
        dump_hex(lossless,new_len);
        puts("");
        free(old);
        free(lossless);
    }
}

static void roundtrip(const uint8_t *input,size_t size) {
    char value[SSID_VALUE_CAPACITY];
    assert(!ssid_value(value,2*size,input,size));
    assert(ssid_value(value,sizeof(value),input,size));
    size_t n=0;
    char *result=wpa_config_parse_string(value,&n);
    assert(result && n==size && !memcmp(input,result,n));
    free(result);
}

int main(void) {
    compare_vectors();
    const uint8_t bssid[6]={2,0,0,0,0,1};
    const uint8_t local[20]={'N',0,'X',0,0,0,'Z',[19]=0xff};
    GuestIdentity guest;
    assert(model_guest(&guest,0x8100,local,20));
    StationRequest req;
    assert(!station_request(&req,bssid,1,guest.bytes,1));
    assert(!station_request(&req,bssid,0,guest.bytes,32));
    assert(!station_request(&req,(uint8_t[6]){0},1,guest.bytes,32));
    assert(!station_request(&req,(uint8_t[6]){1},1,guest.bytes,32));
    assert(station_request(&req,bssid,1,guest.bytes,32));
    assert(!memcmp(req.bssid,bssid,6) && req.band==2400 && req.channel==1 && !req.security);
    assert(model_equal(&guest,req.ssid,req.length) && !req.ssid[32]);
    uint8_t parent[33]={0};
    mkds_parent_ssid(parent,0x8100);
    for (int i=0;i<2;++i) {
        const uint8_t *raw=i ? req.ssid : parent;
        char quoted[35];
        assert(snprintf(quoted,sizeof(quoted),"\"%s\"",(const char*)raw)==3);
        size_t n=0;
        char *parsed=wpa_config_parse_string(quoted,&n);
        assert(parsed && n==1 && parsed[0]==0x25);
        free(parsed);
        roundtrip(raw,32);
    }
    uint8_t bytes[32];
    for (unsigned i=0;i<256;i++) {
        memset(bytes,i,sizeof(bytes));
        roundtrip(bytes,32);
    }
    for (size_t i=0;i<32;i++) {
        memset(bytes,'X',32);
        bytes[i]=0;
        roundtrip(bytes,32);
        roundtrip(bytes,i+1);
    }
    puts("Both roles: quoted length 1; binary length 32. 320 boundary cases passed.");
}
