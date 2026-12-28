#pragma once
#include <stdint.h>
#include <stddef.h>
#include <string.h>

// Horizon 22.1.0 WLAN 100, station input only. These offsets differ
// from CreateBss. No passwords, wildcard joins or persistent profiles.
typedef struct {
    uint8_t length,ssid[33],bssid[6];
    uint16_t band,channel;
    uint32_t security;
    uint8_t remaining[76];
} StationRequest;
_Static_assert(sizeof(StationRequest)==0x7c && offsetof(StationRequest,ssid)==1 &&
               offsetof(StationRequest,bssid)==0x22 && offsetof(StationRequest,band)==0x28 &&
               offsetof(StationRequest,channel)==0x2a && offsetof(StationRequest,security)==0x2c,
               "WLAN 100 input");

static inline int station_input(StationRequest *out,const uint8_t *bssid,
                                  unsigned channel,const uint8_t *ssid,size_t len) {
    if (!out) return 0;
    *out=(StationRequest){0};
    if (!bssid || (bssid[0]&1) || !memcmp(bssid,(uint8_t[6]){0},6) ||
        !channel || channel>13 || !ssid || !len || len>32) return 0;
    out->band=2400;
    out->channel=(uint16_t)channel;
    out->length=(uint8_t)len;
    memcpy(out->ssid,ssid,len);
    memcpy(out->bssid,bssid,6);
    return 1;
}

static inline int station_request(StationRequest *out,const uint8_t *bssid,
                                  unsigned channel,const uint8_t *ssid,size_t len) {
    return station_input(out,bssid,channel,ssid,len==32 ? len : 0);
}

// For a backend that owns the supplicant configuration boundary. This
// representation must never go into the 32-byte WLAN IPC input.
enum { SSID_VALUE_CAPACITY=65 };
static inline int ssid_value(char *out,size_t cap,const uint8_t *ssid,size_t len) {
    static const char digits[]="0123456789abcdef";
    if (!out || !ssid || !len || len>32 || cap<=2*len) return 0;
    for (size_t i=0;i<len;i++) {
        out[2*i]=digits[ssid[i]>>4];
        out[2*i+1]=digits[ssid[i]&15];
    }
    out[2*len]=0;
    return 1;
}
