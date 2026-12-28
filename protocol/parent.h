#pragma once
#include "association.h"
#include "room.h"

// Local, two-player MKDS parent. These functions consume and produce bodies
// only. The caller owns peer IDs, timers, delivery events and the radio.
enum { MKDS_TAG_OFFSET=12+2+32, MKDS_BEACON_BYTES=MKDS_TAG_OFFSET+TAG_BYTES, MKDS_AUTH_BYTES=6, MKDS_ASSOC_BYTES=10 };
typedef enum { ParentOff, ParentWaiting, ParentAuthenticated, ParentPending, ParentLinked } ParentState;
typedef struct {
    RoomFields room;
    uint16_t interval;
    ParentState state;
    uint32_t peer;
    uint8_t child[24];
} MkdsParent;

int mkds_begin(MkdsParent *p,const RoomFields *room,uint16_t interval);
int mkds_beacon(const MkdsParent *p,uint8_t out[MKDS_BEACON_BYTES],
                uint64_t radio_us,unsigned vcount,unsigned dtim_count);
int mkds_authenticate(MkdsParent *p,uint32_t peer,const uint8_t *request,size_t size,
                      uint8_t out[MKDS_AUTH_BYTES]);
int mkds_associate(MkdsParent *p,uint32_t peer,const uint8_t *request,size_t size,
                   uint8_t out[MKDS_ASSOC_BYTES]);
int mkds_confirm(MkdsParent *p,uint32_t peer);
void mkds_leave(MkdsParent *p,uint32_t peer);
