// WLAN v1476396108 only. Fixed-size IPC input, never a C string for the SSID.
#pragma once
#include <stddef.h>
#include "association.h"

typedef struct {
    u16 band, channel;
    u32 auto_parameter;
    u8 hidden, gap09[3];
    u32 security;
    u8 gap10[8], passphrase[65], gap59[3];
    u8 length, ssid[33], gap7e[2];
} BssRequest;
typedef struct { u8 bytes[0x32]; } BssReply;
typedef enum { BssMismatch, BssTruncated, BssParentName } BssSsidState;

// Check the local CreateBss result at the measured offset. A matching
// name alone cannot establish masked admission or transmitted bytes.
static BssSsidState bss_ssid_state(const BssReply *reply,u16 tgid) {
    const u8 *name=reply->bytes+9;
    unsigned n=reply->bytes[8];
    if (n==1 && name[0]==0x25) return BssTruncated;
    if (!mkds_room_matches(name,n,tgid) || memcmp(name+8,(u8[24]){0},24))
        return BssMismatch;
    return BssParentName;
}

static void check_parent_name(const BssReply *reply,u16 tgid) {
    switch (bss_ssid_state(reply,tgid)) {
    case BssTruncated:
        report("SSID truncated to 1/32 in WLAN reply. Game and session prefix lost.\n");
        break;
    case BssMismatch:
        report("WLAN reply does not preserve the binary parent SSID.\n");
        break;
    case BssParentName:
        report("Parent SSID preserved. Child-specific SSID matching unverified.\n");
        break;
    }
}
_Static_assert(sizeof(BssRequest)==0x80 && sizeof(BssReply)==0x32, "BSS IPC widths");
_Static_assert(offsetof(BssRequest,security)==12 && offsetof(BssRequest,passphrase)==0x18 &&
               offsetof(BssRequest,length)==0x5c && offsetof(BssRequest,ssid)==0x5d,
               "BSS IPC offsets");

static void erase_bytes(void *buf,size_t len) {
    volatile u8 *p=buf;
    while (len--) *p++=0;
}

typedef enum { BssPskCcmp=8, BssSaeCcmp=9 } BssSecurity;

// Each test creates a separate encrypted network with a fresh passphrase.
// No credentials are displayed, logged, saved or reused across groups.
static Result start_bss_len(Service *comm, const u8 *ssid, size_t n, BssSecurity security, BssReply *reply) {
    if (!ssid || !n || n>32 || (security!=BssSaeCcmp && security!=BssPskCcmp)) return 1;
    BssRequest req={.band=2400,.channel=1,.security=security,.length=(u8)n};
    memcpy(req.ssid,ssid,n);
    u8 random_bytes[16]={0};
    Result rc=csrngInitialize();
    if (R_FAILED(rc)) return rc;
    rc=csrngGetRandomBytes(random_bytes,sizeof(random_bytes));
    csrngExit();
    if (R_SUCCEEDED(rc)) {
        const char hex[]="0123456789abcdef";
        for (unsigned i=0;i<sizeof(random_bytes);i++) {
            req.passphrase[i*2]=hex[random_bytes[i]>>4];
            req.passphrase[i*2+1]=hex[random_bytes[i]&15];
        }
        rc=serviceDispatchOut(comm,90,*reply,
            .buffer_attrs={SfBufferAttr_In | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
            .buffers={{&req,sizeof(req)}});
    }
    erase_bytes(random_bytes,sizeof(random_bytes));
    erase_bytes(&req,sizeof(req));
    return rc;
}

static Result start_bss(Service *comm, const u8 ssid[32], BssSecurity security, BssReply *reply) {
    return start_bss_len(comm,ssid,32,security,reply);
}

static bool bss_ready(Service *comm, CommSetting expected) {
    CommSetting setting={0};
    u16 state=0;
    Result rc=serviceDispatchOut(comm,31,setting);
    if (R_SUCCEEDED(rc)) rc=serviceDispatchOut(comm,30,state);
    return R_SUCCEEDED(rc) && state==2 && !memcmp(&setting,&expected,sizeof(expected));
}

static inline void bss_compare(Service *comm, CommSetting expected) {
    // Keep length, channel and security fixed. In each text variant
    // replace just one byte and leave the full suffix in the IPC input.
    const unsigned positions[]={32,8,24,1};
    const char *labels[]={"Text","Zero at 8","Zero at 24","MKDS"};
    report("SSID control, requested length 32. WLAN reply only.\n");
    for (unsigned i=0;i<4;i++) {
        if (!bss_ready(comm,expected)) { report("Direct AP not idle. Stopping.\n"); return; }
        u8 name[]="NiFiTest-0123456789abcdef-ABCDEF";
        _Static_assert(sizeof(name)==33,"SSID control width");
        if (i==3) mkds_parent_ssid(name,0x8152);
        else name[positions[i]]=0;
        BssReply reply={0};
        Result rc=start_bss(comm,name,BssSaeCcmp,&reply);
        if (R_FAILED(rc)) { report("%s CreateBss failed %08x\n",labels[i],rc); return; }
        u16 state=0;
        Result check=serviceDispatchOut(comm,30,state);
        unsigned n=reply.bytes[8];
        bool matches=n && n<=32 && !memcmp(reply.bytes+9,name,n);
        report("%s   state %u (%08x)   returned %u   prefix match %u\n",
               labels[i],state,check,n,matches);
        if (i==3) check_parent_name(&reply,0x8152);
        if (R_SUCCEEDED(check) && state==3) svcSleepThread(500000000);
        rc=serviceDispatch(comm,91);
        report("DestroyBss %08x\n",rc);
        if (R_FAILED(rc) || R_FAILED(check) || state!=3) return;
    }
    report("Returned to direct AP idle %u\n",bss_ready(comm,expected));
}
