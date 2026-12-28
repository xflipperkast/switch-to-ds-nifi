#pragma once
#include <stdint.h>
#include <string.h>

typedef struct { const char *label; uint8_t n,bytes[32]; } SsidVector;
enum { VectorCount=9 };
static inline SsidVector ssid_vector(unsigned i) {
    static const char *const labels[VectorCount]={
        "one","text31","text32","nonprint","embedded","last","parent","guest","first"
    };
    SsidVector v={.label=labels[i],.n=32};
    memcpy(v.bytes,"NiFiTest-0123456789abcdef-ABCDEF",32);
    switch (i) {
    case 0: v.n=1; break;
    case 1: v.n=31; break;
    case 3: v.bytes[7]=1; v.bytes[15]=0x7f; v.bytes[29]=0xff; break;
    case 4: v.bytes[8]=v.bytes[24]=0; break;
    case 5: v.bytes[31]=0; break;
    case 6:
    case 7:
        memset(v.bytes,0,32);
        v.bytes[0]=0x25; v.bytes[4]=0x52; v.bytes[5]=0x81;
        if (i==7) { v.bytes[8]='N'; v.bytes[10]='X'; v.bytes[27]=0xaa; }
        break;
    case 8: v.bytes[0]=0; break;
    }
    memset(v.bytes+v.n,0,32-v.n);
    return v;
}
