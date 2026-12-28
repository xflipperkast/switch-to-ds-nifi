#pragma once
#include "station.h"
#include "ssid_vectors.h"

// One private, short-lived test per launch. No game tag, DS target or profile.
static void live_trial(Service *comm,CommSetting expected,bool host) {
    u32 addr=0,bars=0;
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus status=0;
    LdnState state=LdnState_None;
    if (!bss_ready(comm,expected) || nifmGetCurrentIpAddress(&addr)!=0x2586e || addr ||
        nifmGetInternetConnectionStatus(&type,&bars,&status)!=0xe26e ||
        R_FAILED(ldnGetState(&state)) || state!=LdnState_Initialized) {
        report("Exclusive idle check failed. No request.\n");
        return;
    }
    const SsidVector v=ssid_vector(host ? 6 : 7);
    if (host) {
        BssReply reply={0};
        Result rc=start_bss(comm,v.bytes,BssSaeCcmp,&reply);
        if (R_FAILED(rc)) {report("CreateBss %08x\n",rc); return;}
        Result stop=serviceDispatch(comm,91);
        report("Protected HOST length %u exact %u DestroyBss %08x\n",
               reply.bytes[8],reply.bytes[8]==32 && !memcmp(reply.bytes+9,v.bytes,32),stop);
        return;
    }
    u8 target[6];
    if (R_FAILED(csrngInitialize())) return;
    Result rc=csrngGetRandomBytes(target,sizeof(target));
    csrngExit();
    if (R_FAILED(rc)) return;
    target[0]=(target[0]&0xfc)|2;
    StationRequest req;
    if (!station_request(&req,target,1,v.bytes,v.n)) return;
    // Synthetic destination, no real peer. End the attempt even on an
    // unexpected connection and do not initiate any application traffic.
    rc=serviceDispatchIn(comm,100,req);
    report("Synthetic JOIN submission %08x\n",rc);
    if (R_FAILED(rc)) return;
    svcSleepThread(700000000);
    u16 current=0;
    Result check=serviceDispatchOut(comm,30,current);
    report("State %u (%08x)\n",current,check);
    if (R_SUCCEEDED(check) && current==2) return;
    Result cancel=serviceDispatch(comm,102);
    report("CancelConnect %08x\n",cancel);
    if (!bss_ready(comm,expected)) {
        Result end=serviceDispatch(comm,103);
        report("Disconnect %08x\n",end);
    }
}
