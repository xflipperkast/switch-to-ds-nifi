#pragma once
#include "formatter.h"

// Operates on a caller-owned snapshot. No target memory is accessed here.
// Caller must identify the request and verify destination ownership separately.
static inline int prepare_join_command(uint8_t out[84], const uint8_t input[32],
                                       const uint8_t old[128]) {
    static const char prefix[] = "SET_NETWORK 0 ssid \"";
    uint8_t expected[128]={0};
    size_t n=0;
    while (n<32 && input[n]) ++n;
    // The stock JOIN bypasses the formatter if its first byte is zero.
    if (!n) return 0;
    memcpy(expected,prefix,sizeof(prefix)-1);
    memcpy(expected+sizeof(prefix)-1,input,n);
    expected[sizeof(prefix)-1+n]='"';
    size_t len=sizeof(prefix)+n;
    if (memcmp(old,expected,len+1)) return 0;
    return binary_ssid_command((char *)out,84,input,32);
}
