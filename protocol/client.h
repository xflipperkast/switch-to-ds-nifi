#pragma once
#include "guest.h"
#include "room.h"

// Normal Mode management bodies only. The radio must bind peer to a
// particular BSSID and attempt, and discard it on cancellation or timeout.
enum { ClientAuthBytes=6, ClientAssocBytes=42 };
typedef enum { ClientIdle, ClientAuthenticating, ClientAssociating, ClientLinked } ClientState;
typedef struct {
    ClientState state;
    uint32_t peer;
    uint16_t tgid,aid;
} MkdsClient;

static inline int client_begin(MkdsClient *c,uint32_t peer,const uint8_t *info,
                               size_t size,uint8_t auth[ClientAuthBytes]) {
    if (!c || c->state!=ClientIdle || !peer || !info || !auth || size!=44 ||
        read16(info)!=1 || info[2]>1 || info[3] || read16(info+4)!=0x25 ||
        read16(info+6) || !(info[9]&0x80) || info[10]!=28 || (info[11]&3)!=1 ||
        (info[36]&15)>=7 || (info[37]&1)) return 0;
    *c=(MkdsClient){.state=ClientAuthenticating,.peer=peer,.tgid=read16(info+8)};
    memcpy(auth,(uint8_t[]){0,0,1,0,0,0},ClientAuthBytes);
    return 1;
}

// The local player's own field belongs here, never the scanned host name.
static inline int client_authenticated(MkdsClient *c,uint32_t peer,const uint8_t *reply,
                                       size_t size,const uint8_t *local,size_t len,
                                       uint8_t request[ClientAssocBytes]) {
    if (!c || c->state!=ClientAuthenticating || peer!=c->peer || !reply || !request ||
        size!=6 || read16(reply) || read16(reply+2)!=2) return 0;
    GuestIdentity identity;
    if (read16(reply+4) || !model_guest(&identity,c->tgid,local,len)) {
        *c=(MkdsClient){0};
        return 0;
    }
    memcpy(request,(uint8_t[]){0x21,0,1,0,0,32},6);
    memcpy(request+6,identity.bytes,32);
    memcpy(request+38,(uint8_t[]){1,2,0x82,0x84},4);
    c->state=ClientAssociating;
    return 1;
}

static inline int client_associated(MkdsClient *c,uint32_t peer,const uint8_t *reply,size_t size) {
    if (!c || c->state!=ClientAssociating || peer!=c->peer || !reply || size<6) return 0;
    if (read16(reply+2)) {
        *c=(MkdsClient){0};
        return 0;
    }
    uint16_t aid=read16(reply+4)&0x3fff;
    if (!aid || aid>7 || (read16(reply)&0xfff3)!=0x21) return 0;
    int rates=0;
    for (size_t i=6;i<size;) {
        if (size-i<2) return 0;
        unsigned id=reply[i],n=reply[i+1];
        i+=2;
        if (n>size-i) return 0;
        if (id==1) {
            if (rates || n>8 || !mkds_parent_rates(reply+i,n)) return 0;
            rates=1;
        }
        i+=n;
    }
    if (!rates) return 0;
    c->aid=aid;
    c->state=ClientLinked;
    return 1;
}
