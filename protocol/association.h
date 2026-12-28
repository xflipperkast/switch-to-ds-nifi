#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

// AMCP Normal Mode. This is the binary association identity, independent
// of the SSID element (if any) in a discovery beacon.
static inline void mkds_parent_ssid(uint8_t out[32],uint16_t tgid) {
    memset(out,0,32);
    out[0]=0x25;
    out[4]=(uint8_t)tgid;
    out[5]=(uint8_t)(tgid>>8);
}

// The child owns bytes 8..31. Matching this prefix is a room check only.
// It does not authenticate a peer or imply the WLAN AP uses this rule.
static inline int mkds_room_matches(const uint8_t *ssid,size_t len,uint16_t tgid) {
    uint8_t parent[32];
    mkds_parent_ssid(parent,tgid);
    return len==32 && !memcmp(ssid,parent,8);
}

// Check a Supported Rates element against a retail 1/2 Mbps parent.
// 0x80 marks a basic (mandatory) rate. This says nothing about PHY TX.
static inline int mkds_parent_rates(const uint8_t *rates,size_t n) {
    unsigned supported=0;
    for (size_t i=0;i<n;++i) {
        unsigned code=rates[i]&127;
        if (code==2) supported|=1;
        else if (code==4) supported|=2;
        else if (rates[i]&0x80) return 0;
    }
    return supported==3;
}

// Evaluate the association request body for a Normal Mode parent with
// short preamble and 1/2 Mbps basic rates. The caller must handle station
// state and authentication separately. No AID assignment or radio I/O.
enum {
    MkdsBodyAccepted=0, MkdsWrongRoom=1, MkdsBadCapabilities=10, MkdsBadRates=18,
    MkdsMalformed=-1 // local parse error, never a response status
};
static inline int mkds_parse_association(const uint8_t *body,size_t size,uint16_t tgid,
                                         const uint8_t **child) {
    if (child) *child=NULL;
    if (!body || size<4) return MkdsMalformed;
    unsigned caps=body[0]|((unsigned)body[1]<<8);
    // ESS and short preamble required. CF bits 2 and 3 are ignored.
    if ((caps & 0xfff3)!=0x21) return MkdsBadCapabilities;
    int identity=-1,rates=-1;
    const uint8_t *record=NULL;
    for (size_t i=4; i<size;) {
        if (size-i<2) return MkdsMalformed;
        unsigned id=body[i], n=body[i+1];
        i+=2;
        if (n>size-i) return MkdsMalformed;
        if (id==0) {
            if (identity!=-1 || n>32) return MkdsMalformed;
            identity=mkds_room_matches(body+i,n,tgid);
            if (identity) record=body+i+8;
        } else if (id==1) {
            if (rates!=-1 || n>8) return MkdsMalformed;
            rates=mkds_parent_rates(body+i,n);
        }
        i+=n;
    }
    if (identity!=1) return MkdsWrongRoom;
    if (rates!=1) return MkdsBadRates;
    if (child) *child=record;
    return MkdsBodyAccepted;
}

static inline int mkds_association_status(const uint8_t *body,size_t size,uint16_t tgid) {
    return mkds_parse_association(body,size,tgid,NULL);
}
