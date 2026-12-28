// Compare LDN's effective radio configuration with the LP2P control.
// Only the explicit join test admits one guest.
#include <switch.h>
#include <string.h>

extern void report(const char *, ...);
extern Result add_room_ie(Service *,u8,u32,u32 *,u16);
extern unsigned long long ms(void);
extern void radio_status(void);
extern void tag_test(unsigned trial);

static int last_code=-1;
static int visible_code=-1;

void reveal_code(void) {
    if (visible_code<0) report("No completed numbered test.\n");
    else report("Last test name: NiFi-%04d\n", visible_code);
}

// Horizon 22.1.0, WLAN v1476396108. Verify the shape of the command
// 32 table without printing individual entries or recording identifiers.
static void check_channel_table(Service *comm) {
    struct { u16 band, channel; } pairs[64]={0};
    u32 count=0;
    Result rc=serviceDispatchOut(comm,32,count,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer},
        .buffers={{pairs,sizeof(pairs)}});
    if (R_FAILED(rc) || count>64) { report("WLAN 32 unavailable %08x\n",rc); return; }
    unsigned matched=0;
    for (unsigned i=0;i<count;i++) {
        unsigned b=pairs[i].band, ch=pairs[i].channel;
        matched+=(b==2400 && ch>=1 && ch<=14) ||
                 ((b==5000 || b==6000) && ch>=1 && ch<=233);
    }
    report("WLAN 32 band/channel pairs %u of %u\n",matched,count);
}

// Command 94 returns up to eight 40-byte records. Track only the count.
// Signal measurements and time fields can change for a single peer.
Result station_count(Service *comm, u32 *count) {
    u8 records[8][0x28]={0};
    *count=0;
    return serviceDispatchOut(comm,94,*count,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer},
        .buffers={{records,sizeof(records)}});
}

// Observe the WLAN event without clearing it. Only query LDN history for LDN groups.
// A signal is not proof of association, and an LDN node is not a DS handshake.
void observe_join(Service *comm, unsigned trial) {
    bool direct=trial!=7;
    const int wait_ns=direct ? 10000000 : 50000000;
    Handle event=INVALID_HANDLE;
    Result rc=serviceDispatch(comm,93,.out_handle_attrs={SfOutHandleAttr_HipcCopy},
                              .out_handles=&event);
    report("Station event request %08x\n",rc);
    bool listen=R_SUCCEEDED(rc) && event!=INVALID_HANDLE;
    bool opened=listen;
    check_channel_table(comm);
    u32 previous=0;
    rc=station_count(comm,&previous);
    bool checking=R_SUCCEEDED(rc) && previous<=8;
    if (checking) report("WLAN 94 initial records %u\n",previous);
    if (!checking) report("Station status unavailable %08x\n",rc);
    unsigned snapshots=checking, changes=0, max_count=checking ? previous : 0;
    unsigned peak=1, history=0, samples=0;
    unsigned long long start=ms();
    report("Watch for NiFiTest%u for 30 seconds. Stay on the DS list.\n",trial);
    while (ms()-start<30000) {
        if (listen) {
            rc=svcWaitSynchronizationSingle(event,wait_ns);
            if (R_SUCCEEDED(rc)) {
                report("WLAN event signaled at %llu ms\n",ms()-start);
                listen=false;
            } else if (rc!=KERNELRESULT(TimedOut)) {
                report("Event wait failed %08x\n",rc);
                listen=false;
            }
        } else svcSleepThread(wait_ns);
        if (checking) {
            u32 current;
            rc=station_count(comm,&current);
            if (R_FAILED(rc) || current>8) {
                report("Station status failed %08x\n",rc);
                checking=false;
            } else {
                ++snapshots;
                if (current>max_count) max_count=current;
                if (previous!=current) {
                    if (changes<4) report("WLAN 94 records %u at %llu ms\n",current,ms()-start);
                    ++changes;
                    previous=current;
                }
            }
        }
        if (direct) continue;
        LdnNetworkInfo network={0};
        LdnNodeLatestUpdate updates[8]={0};
        rc=ldnGetNetworkInfoAndHistory(&network,updates,8);
        if (R_FAILED(rc)) { report("History failed %08x\n",rc); break; }
        ++samples;
        if (network.node_count>peak) {
            peak=network.node_count;
            report("LDN nodes %u at %llu ms\n",peak,ms()-start);
        }
        for (unsigned i=1;i<8;i++) history|=updates[i].state_change;
    }
    if (listen) report("No station signal observed.\n");
    if (opened) svcCloseHandle(event);
    report("WLAN snapshots %u changes %u peak %u\n",snapshots,changes,max_count);
    if (!direct) report("LDN samples %u peak nodes %u guest changes %02x\n",samples,peak,history);
}

static bool run_trial(unsigned trial, bool measure) {
    bool join=trial==7;
    int policy=join ? LdnAcceptPolicy_AlwaysAccept : LdnAcceptPolicy_AlwaysReject;
    bool clean=true, registered=false, opened=false;
    Service creator={0}, comm={0};
    u32 id=0;
    report("Trial %u\n",trial);
    LdnSecurityConfig security={.security_mode=LdnSecurityMode_Product,.passphrase_size=32};
    LdnSecurityParameter params={0};
    LdnNetworkConfig config={.intent_id.local_communication_id=-1,.node_count_max=join ? 2 : 1,
                             .channel=trial==4 ? 6 : 1,.local_communication_version=1};
    LdnUserConfig user={.user_name="NiFiTest"};
    LdnNetworkInfo active={0};
    Result rc=csrngInitialize();
    if (R_FAILED(rc)) { report("Random source unavailable %08x\n",rc); return false; }
    rc=csrngGetRandomBytes(security.passphrase,security.passphrase_size);
    if (R_SUCCEEDED(rc)) rc=csrngGetRandomBytes(&params,sizeof(params));
    csrngExit();
    if (R_FAILED(rc)) { report("Random initialization failed %08x\n",rc); return false; }

    rc=ldnInitialize(LdnServiceType_User);
    if (R_FAILED(rc)) report("LDN init %08x\n",rc);
    if (R_FAILED(rc)) return false;
    rc=ldnOpenAccessPoint();
    if (R_FAILED(rc)) report("Open AP %08x\n",rc);
    if (R_FAILED(rc)) goto done;
    rc=ldnSetStationAcceptPolicy(policy);
    if (R_FAILED(rc)) report("Station policy error %08x\n",rc);
    if (R_FAILED(rc)) goto close_ap;
    if (measure) { report("AP open, before creation\n"); radio_status(); }
    if (trial==5 || trial==6 || join) {
        if (hosversionGet()!=MAKEHOSVERSION(22,1,0)) goto close_ap;
        rc=smGetService(&creator,"wlan");
        if (R_FAILED(rc)) { report("WLAN unavailable %08x\n",rc); goto close_ap; }
        rc=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
        serviceClose(&creator);
        if (R_FAILED(rc)) { report("WLAN object %08x\n",rc); goto close_ap; }
        opened=true;
        u16 tgid=0x8000|(ms()&0x7fff);
        if (trial==6) {
            int next=(tgid&0x7fff)%10000;
            if (next==last_code) next=(next+1)%10000;
            tgid=0x8000|next;
            last_code=next;
        }
        rc=add_room_ie(&comm,'0'+trial,1,&id,tgid);
        report("Trial %u before creation add %08x\n",trial,rc);
        if (R_FAILED(rc)) goto close_ap;
        registered=true;
    }
    rc=ldnCreateNetworkPrivate(&security,&params,&user,&config,NULL,0);
    if (R_FAILED(rc)) report("Create network %08x\n",rc);
    if (R_FAILED(rc)) goto close_ap;
    rc=ldnGetNetworkInfo(&active);
    if (R_FAILED(rc)) report("Network info %08x\n",rc);
    if (R_SUCCEEDED(rc)) {
        report("Channel %d   security requested %u actual %u   policy %u   nodes %u/%d\n",
               active.common.channel,security.security_mode,active.security_mode,
               active.station_accept_policy,active.node_count,active.node_count_max);
        // ARM7 join descriptor starts with little-endian GGID 0x25.
        const char *ssid=active.common.ssid.str;
        report("SSID length %u, MKDS GGID prefix %s\n",active.common.ssid.len,
               active.common.ssid.len>=4 && ssid[0]==0x25 && !ssid[1] && !ssid[2] && !ssid[3]
               ? "yes" : "no");
        if (active.station_accept_policy==policy &&
            active.node_count_max==config.node_count_max && active.node_count==1 && active.common.channel==config.channel &&
            active.security_mode==LdnSecurityMode_Product) {
            if (join && registered) observe_join(&comm,7);
            else if (registered) {
                report("Pre-registered tag test window 15 s\n");
                svcSleepThread(15000000000LL);
                if (trial==6) visible_code=last_code;
            } else if (measure) {
                svcSleepThread(500000000);
                report("Active network\n");
                radio_status();
            } else tag_test(trial);
        } else report("Host settings differ. Skipping test tag.\n");
    }
    if (registered) {
        rc=serviceDispatchIn(&comm,51,id);
        report("Pre-registered IE delete %08x\n",rc);
        registered=false;
    }
    rc=ldnDestroyNetwork();
    if (R_FAILED(rc)) clean=false;
    if (R_FAILED(rc)) report("Destroy network %08x\n",rc);
    if (measure && clean) { report("After destroy\n"); radio_status(); }
close_ap:
    if (registered) { rc=serviceDispatchIn(&comm,51,id); report("Rollback IE %08x\n",rc); }
    if (opened) serviceClose(&comm);
    rc=ldnCloseAccessPoint();
    if (R_FAILED(rc)) clean=false;
    if (R_FAILED(rc)) report("Close AP %08x\n",rc);
done:
    ldnExit();
    return clean;
}

void ldn_host_test(bool fourth_only) {
    for (unsigned trial=fourth_only ? 4 : 1; trial<=4; trial++) {
        if (!run_trial(trial,false)) { report("Stopped at trial %u.\n",trial); return; }
    }
    report("Test complete. Check tag results above.\n");
}

void ldn_measure(void) {
    report("Before LDN\n");
    radio_status();
    if (run_trial(1,true) && run_trial(4,true)) report("Measurement sequence complete.\n");
    else report("Measurement interrupted.\n");
    report("After LDN\n");
    radio_status();
}

void ldn_pretest(void) {
    run_trial(5,false);
}

void ldn_numbered(void) {
    visible_code=-1;
    run_trial(6,false);
}

void ldn_join_test(void) {
    run_trial(7,false);
}
