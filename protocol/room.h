#pragma once
#include <stdint.h>
#include <string.h>

// The game supplies a ten-code-unit name and packs language and child count
// into the next byte. Only ordinary waiting rooms are supported here.
enum { ROOM_IE_BYTES = 54, ROOM_NAME_BYTES = 20 };
typedef struct {
    uint16_t timing[2]; // Stepping and timestamp in the DS radio clock domain.
    uint16_t tgid;
    uint8_t name[ROOM_NAME_BYTES];
    uint8_t language;
    uint8_t children;
} RoomFields;

// GBATEK's multicart timing model. Synthetic tests only until DS-equivalent
// radio time and scanline are available together at beacon generation time.
static inline int model_room_timing(RoomFields *r, uint64_t radio_us, unsigned vcount) {
    if (vcount > 262) return 0;
    r->timing[0] = 10;
    r->timing[1] = (uint16_t)((radio_us * 2 - (uint64_t)vcount * 127) >> 7);
    return 1;
}

static uint16_t read16(const uint8_t *p) {
    return p[0] | ((uint16_t)p[1] << 8);
}

static void write16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

// Build only the vendor element, without a radio or MKDW transport header.
// Use the version and limits observed on the retail cartridge. FillParentParameter
// clears ghost, kart, course, character and time fields for a new Normal group.
static inline int encode_room(uint8_t out[ROOM_IE_BYTES], const RoomFields *r) {
    if (!(r->tgid & 0x8000) || r->children >= 7 || r->language > 15) return 0;
    memset(out, 0, ROOM_IE_BYTES);
    out[0] = 0xdd;
    out[1] = ROOM_IE_BYTES - 2;
    out[3] = 9;
    out[4] = 0xbf;
    write16(out+6, r->timing[0]);
    write16(out+8, r->timing[1]);
    uint8_t *g = out+10;
    g[0] = 1;
    g[4] = 0x25;
    write16(g+8, r->tgid);
    g[10] = 28;
    g[11] = 1;
    write16(g+12, 444);
    write16(g+14, 54);
    memcpy(g+16, r->name, ROOM_NAME_BYTES);
    g[36] = (r->language << 4) | r->children;
    return 1;
}

// Input points at the WM header of a validated, complete 54-byte element.
// Keep the observed name and session fields in memory only.
static inline RoomFields room_fields(const uint8_t *g) {
    RoomFields r = {
        .timing = {read16(g-4), read16(g-2)},
        .tgid = read16(g+8), .language = g[36] >> 4, .children = g[36] & 15
    };
    memcpy(r.name, g+16, ROOM_NAME_BYTES);
    return r;
}

// Read at most ten UTF-16LE units, including names with no terminator.
// Never pass control characters from the radio to the console.
static inline size_t host_name(const RoomFields *room, uint32_t out[ROOM_NAME_BYTES/2]) {
    size_t n=0;
    for (unsigned i=0; i<ROOM_NAME_BYTES; i+=2) {
        uint32_t c=read16(room->name+i);
        if (!c || c==0xffff) break;
        if (c>=0xd800 && c<=0xdbff && i+2<ROOM_NAME_BYTES) {
            uint32_t low=read16(room->name+i+2);
            if (low>=0xdc00 && low<=0xdfff) {
                c=0x10000+((c-0xd800)<<10)+(low-0xdc00);
                i+=2;
            }
        }
        if (c<32 || (c>=127 && c<160) || (c>=0xd800 && c<=0xdfff)) c='?';
        out[n++]=c;
    }
    while (n && out[n-1]==' ') --n;
    return n;
}

// Waiting-room template for the observed rate, DS parameter and TIM layout.
// The bitmap is empty. A live AP must manage its own buffered traffic and TIM.
enum { TAG_BYTES = 14 + ROOM_IE_BYTES };
static inline int encode_tags(uint8_t out[TAG_BYTES], const RoomFields *room,
                       unsigned channel, unsigned count, unsigned period) {
    if (!channel || channel>14 || count>=period || period>255) return 0;
    const uint8_t tags[14]={1,2,0x82,0x84,3,1,(uint8_t)channel,
                            5,5,(uint8_t)count,(uint8_t)period,0,0,0};
    memcpy(out,tags,sizeof(tags));
    return encode_room(out+sizeof(tags),room);
}
