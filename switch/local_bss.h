// Standalone NiFiLocal only. Never change an existing BSS or saved profile.
#pragma once
extern bool local_continue(void);
extern Result station_count(Service *,u32 *);

// These service checks detect an ordinary connection. They do not prove
// isolation from every interface or exclude other devices in radio range.
static bool local_idle(bool show) {
    u32 addr=0, bars=0;
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus status=0;
    LdnState state=LdnState_None;
    Result ip=nifmGetCurrentIpAddress(&addr);
    Result net=nifmGetInternetConnectionStatus(&type,&bars,&status);
    Result ldn=ldnGetState(&state);
    if (show) report("IPv4 %08x reported %u   Internet %08x   LDN %08x state %u\n",
                     ip,!!addr,net,ldn,(unsigned)state);
    // Measured together on HOS 22.1.0 after the radio handoff, before
    // CreateBss. No other error pair is considered an idle interface.
    return !addr && ip==0x2586e && net==0xe26e &&
           R_SUCCEEDED(ldn) && state==LdnState_Initialized;
}

static void compare_local(Service *comm, CommSetting expected, bool live, bool hold) {
    if (!bss_ready(comm,expected) || !local_idle(true)) {
        report("Idle local radio not confirmed. No room started.\n");
        return;
    }
    if (!live) {
        report("Preflight passed. No room started.\n");
        return;
    }
    // Keep the N9 label so the same 2DS build can decode both trials.
    // Use a new TGID, no passphrase, no LDN network, IP setup or data path.
    u16 tgid=0x8000|(ms()&0x7fff);
    BssRequest req={.band=2400,.channel=1,.security=0,.length=32};
    mkds_parent_ssid(req.ssid,tgid);
    BssReply reply={0};
    u32 id=0;
    report("Trial %u comparison   Open DS room   15 seconds maximum   B stops\n",9u);
    Result rc=add_room_ie(comm,'9',1,&id,tgid);
    if (R_FAILED(rc)) { report("Register IE failed %08x\n",rc); return; }
    if (!local_continue() || !bss_ready(comm,expected) || !local_idle(false)) {
        Result del=serviceDispatchIn(comm,51,id);
        report("Cancelled before creation. Remove IE %08x\n",del);
        return;
    }
    unsigned long long start=ms();
    rc=serviceDispatchOut(comm,90,reply,
        .buffer_attrs={SfBufferAttr_In | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{&req,sizeof(req)}});
    if (R_SUCCEEDED(rc)) {
        // Avoid console refresh and file I/O while the room exists.
        // A station event alone gives no peer count. During the optional
        // hold, sample command 94 even after the first event is signalled.
        Handle event=INVALID_HANDLE;
        Result watch=serviceDispatch(comm,93,.out_handle_attrs={SfOutHandleAttr_HipcCopy},
                                     .out_handles=&event);
        u32 count=0;
        unsigned samples=0, linked_samples=0;
        unsigned long long first=0, last=0;
        bool signalled=false;
        const char *why="timeout";
        if (R_FAILED(watch) || event==INVALID_HANDLE) why="event unavailable";
        else {
            while (ms()-start<15000) {
                if (!local_continue()) { why="cancelled"; break; }
                if (!(samples%10) && !local_idle(false)) { why="network changed"; break; }
                watch=station_count(comm,&count);
                if (R_FAILED(watch) || count>8) { why="station query failed"; break; }
                ++samples;
                if (count && !hold) { why="station present"; break; }
                if (count>1) { why="multiple stations"; break; }
                if (count==1) {
                    last=ms()-start;
                    if (!linked_samples++) first=last;
                    if (last-first>=5000) { why="hold complete"; break; }
                } else if (linked_samples) { why="station left"; break; }
                if (signalled) { svcSleepThread(10000000); continue; }
                watch=svcWaitSynchronizationSingle(event,10000000);
                if (R_SUCCEEDED(watch)) {
                    if (!hold) { why="station event"; break; }
                    signalled=true;
                    continue;
                }
                if (watch!=KERNELRESULT(TimedOut)) { why="event error"; break; }
                watch=0;
            }
        }
        Result stop=serviceDispatch(comm,91);
        unsigned long long elapsed=ms()-start;
        if (event!=INVALID_HANDLE) svcCloseHandle(event);
        report("CreateBss succeeded. Stop reason %s after %llu ms. DestroyBss %08x\n",
               why,elapsed,stop);
        report("WLAN snapshots %u   latest count %u   monitor %08x   SSID length %u\n",
               samples,count,watch,reply.bytes[8]);
        if (hold) report("One station in %u samples   first %llu ms   span %llu ms   event %u\n",
                         linked_samples,first,last-first,signalled);
        check_parent_name(&reply,tgid);
        if (R_FAILED(stop)) report("Teardown failed. Check Wi-Fi and reboot if needed.\n");
    } else report("Open CreateBss failed %08x\n",rc);
    rc=serviceDispatchIn(comm,51,id);
    report("Remove IE %08x\n",rc);
}
