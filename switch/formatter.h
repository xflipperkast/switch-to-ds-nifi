#pragma once
#include "station.h"

// A configuration command, never an SSID field or an IPC payload.
// Network 0 matches both formatter call sites on the measured build.
#define SSID_COMMAND_PREFIX "SET_NETWORK 0 ssid "
enum { SsidCommandSize=sizeof(SSID_COMMAND_PREFIX)-1+SSID_VALUE_CAPACITY };

static inline int binary_ssid_command(char *out,size_t cap,const uint8_t *raw,size_t n) {
    const size_t prefix=sizeof(SSID_COMMAND_PREFIX)-1;
    char encoded[SSID_VALUE_CAPACITY];
    if (!out || !ssid_value(encoded,sizeof(encoded),raw,n)) return 0;
    const size_t encoded_size=2*n+1;
    if (cap<prefix+encoded_size) return 0;

    // The automatic buffer belongs to this invocation. The command owns its
    // copy, including the terminator, when the function returns.
    memcpy(out,SSID_COMMAND_PREFIX,prefix);
    memcpy(out+prefix,encoded,encoded_size);
    return 1;
}

// Independent from the old radio test list. None of these are broadcast.
enum { FormatCases=12 };
static inline const char *format_case(unsigned i,uint8_t raw[32]) {
    static const char *const labels[FormatCases]={
        "zero0","zero7","zero8","zero30","zero31","consecutive",
        "controls","printable","allzero","parent","guest","escapes"
    };
    static const unsigned offsets[]={0,7,8,30,31};
    if (i>=FormatCases) return NULL;
    memcpy(raw,"NiFiTest-0123456789abcdef-ABCDEF",32);
    if (i<5) raw[offsets[i]]=0;
    if (i==5) memset(raw+7,0,9);
    if (i==6) for (unsigned j=0;j<32;j++) raw[j]=(uint8_t)(0x80+j);
    if (i==8) memset(raw,0,32);
    if (i==9 || i==10) {
        memset(raw,0,32);
        raw[0]=0x25; raw[4]=0x52; raw[5]=0x81;
        if (i==10) { raw[8]='N'; raw[10]='X'; raw[27]=0xaa; }
    }
    if (i==11) memcpy(raw,"A\\x00B\"\\",8);
    return labels[i];
}
