#include "parent.h"

// One guest. The child's identifier occupies slot 1 in the DS polling mask.
enum { ParentCapabilities=0x21, ChildAid=1, StationLimit=19 };

int mkds_begin(MkdsParent *p,const RoomFields *room,uint16_t interval) {
    if (!p) return 0;
    RoomFields fields=room ? *room : (RoomFields){0};
    *p=(MkdsParent){0};
    if (!(fields.tgid&0x8000) || fields.language>15 || fields.children ||
        interval<200 || interval>219) return 0;
    p->room=fields;
    p->interval=interval;
    p->state=ParentWaiting;
    return 1;
}

int mkds_beacon(const MkdsParent *p,uint8_t out[MKDS_BEACON_BYTES],
                uint64_t radio_us,unsigned vcount,unsigned dtim_count) {
    if (!p || !p->state || !out) return 0;
    RoomFields fields=p->room;
    if (!model_room_timing(&fields,radio_us,vcount) ||
        !encode_tags(out+MKDS_TAG_OFFSET,&fields,1,dtim_count,2)) return 0;
    for (unsigned i=0;i<8;i++) out[i]=(uint8_t)(radio_us>>(8*i));
    write16(out+8,p->interval);
    write16(out+10,ParentCapabilities);
    // Encode the binary parent identity directly in the beacon body.
    // The guest supplies its own final 24 bytes during association.
    out[12]=0;
    out[13]=32;
    mkds_parent_ssid(out+14,fields.tgid);
    // A linked guest fills the two-player room. Clear the entry-open bit.
    if (p->state==ParentLinked) out[MKDS_TAG_OFFSET+14+10+11]&=(uint8_t)~1u;
    return 1;
}

int mkds_authenticate(MkdsParent *p,uint32_t peer,const uint8_t *request,size_t size,
                      uint8_t out[MKDS_AUTH_BYTES]) {
    // Open System is the retail local multiplayer exchange. No IP layer.
    static const uint8_t first[6]={0,0,1,0,0,0};
    if (!p || !p->state || !peer || !request || !out ||
        size!=sizeof(first) || memcmp(request,first,sizeof(first))) return 0;
    if (p->state==ParentWaiting) {
        p->peer=peer;
        p->state=ParentAuthenticated;
    }
    write16(out,0);
    write16(out+2,2);
    write16(out+4,p->peer==peer ? 0 : StationLimit);
    return 1;
}

int mkds_associate(MkdsParent *p,uint32_t peer,const uint8_t *request,size_t size,
                   uint8_t out[MKDS_ASSOC_BYTES]) {
    if (!p || !out || p->state<ParentAuthenticated || p->peer!=peer) return 0;
    const uint8_t *record=NULL;
    int status=mkds_parse_association(request,size,p->room.tgid,&record);
    if (status==MkdsMalformed) return 0;
    if (status==MkdsBodyAccepted) {
        if (p->state==ParentAuthenticated) {
            memcpy(p->child,record,sizeof(p->child));
            p->state=ParentPending;
        } else if (memcmp(p->child,record,sizeof(p->child))) {
            status=MkdsWrongRoom; // A retry must identify the same guest.
        }
    }
    write16(out,ParentCapabilities);
    write16(out+2,(uint16_t)status);
    write16(out+4,status ? 0 : (0xc000|ChildAid));
    memcpy(out+6,(uint8_t[]){1,2,0x82,0x84},4);
    return 1;
}

int mkds_confirm(MkdsParent *p,uint32_t peer) {
    if (!p || p->peer!=peer || p->state<ParentPending) return 0;
    p->state=ParentLinked;
    p->room.children=1;
    return 1;
}

// Release on timeout, cancellation or departure, including before confirmation.
void mkds_leave(MkdsParent *p,uint32_t peer) {
    if (!p || !peer || p->peer!=peer) return;
    memset(p->child,0,sizeof(p->child));
    p->room.children=0;
    p->peer=0;
    p->state=ParentWaiting;
}
