// HOS 22.1.0 PCIe assignment observation ONLY (IManager QueryFunctions=1).
// No PCIe registration/session acquisition, MMIO, config, IOCTL, driver
// access or writes. No change to privileges. Optional normal LDN station
// lifecycle is the same previously validated user operation, not a JOIN.
#include <switch.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    u32 handle,bus;
    u8 dev,func;
    u16 vid,did;
    u8 header_type,reserved0,class_code[4],revision,reserved1[3];
    u32 unknown[3];
    u8 assigned,reserved2[3];
} FunctionState;
_Static_assert(sizeof(FunctionState)==0x28,"FunctionState stride");
_Static_assert(offsetof(FunctionState,bus)==4 && offsetof(FunctionState,dev)==8 &&
               offsetof(FunctionState,func)==9 && offsetof(FunctionState,vid)==0xa &&
               offsetof(FunctionState,did)==0xc && offsetof(FunctionState,class_code)==0x10 &&
               offsetof(FunctionState,assigned)==0x24,"FunctionState fields");

enum { MaxFunctions=64 };
static FunctionState functions[MaxFunctions];
typedef struct { u32 ip; u8 bssid[6]; } WifiStatus;
#define report(...) do { printf(__VA_ARGS__); consoleUpdate(NULL); } while(0)
static unsigned long long ms(void) { return armTicksToNs(armGetSystemTick())/1000000; }
static void wipe(void *ptr,size_t n) {
    volatile u8 *p=ptr;
    while(n--) *p++=0;
}
static bool focus_ok(void) {
    return appletMainLoop() && appletGetFocusState()==AppletFocusState_InFocus;
}
static bool open_manager(Service *manager) {
    // Existing driver.c non-invasive registration query avoids waiting on a
    // missing service. This does not grant SM permissions or change ACLs.
    if(!hosversionIsAtmosphere()) { report("Registration preflight unavailable. Stop.\n"); return false; }
    SmServiceName name=smEncodeName("pcie");
    u8 registered=0;
    Result rc=tipcDispatchInOut(smGetServiceSessionTipc(),65100,name,registered);
    report("PCIe service registration %u rc %08x\n",registered,rc);
    if(R_FAILED(rc) || registered!=1) return false;
    rc=smGetService(manager,"pcie");
    report("Ordinary pcie open %08x\n",rc);
    return R_SUCCEEDED(rc);
}
static bool same_function(const FunctionState *a,const FunctionState *b) {
    return a->handle==b->handle && a->bus==b->bus && a->dev==b->dev &&
        a->func==b->func && a->vid==b->vid && a->did==b->did &&
        !memcmp(a->class_code,b->class_code,sizeof(a->class_code));
}
static bool query(Service *m,FunctionState *target) {
    *target=(FunctionState){0};
    memset(functions,0,sizeof(functions));
    s32 count=0;
    Result rc=serviceDispatchOut(m,1,count,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{functions,sizeof(functions)}});
    report("QueryFunctions %08x count %d\n",rc,count);
    bool ok=R_SUCCEEDED(rc) && count>0 && count<MaxFunctions;
    unsigned hits=0,viddid_hits=0,bdf_hits=0;
    for(s32 i=0;ok && i<count;++i) {
        const FunctionState *f=&functions[i];
        if(f->vid!=0x14e4 || f->did!=0x43ec) continue;
        ++viddid_hits;
        if(f->class_code[2]!=2 || f->class_code[1]!=0x80 ||
           f->bus>255 || f->dev>31 || f->func>7 || f->assigned>1) continue;
        ++hits; *target=*f;
    }
    for(s32 i=0;ok && hits==1 && i<count;++i)
        if(target->bus==functions[i].bus && target->dev==functions[i].dev &&
           target->func==functions[i].func) ++bdf_hits;
    ok=ok && hits==1 && viddid_hits==1 && bdf_hits==1;
    wipe(functions,sizeof(functions));
    if(!ok) { report("No unique expected BCM4356 record. Stop.\n"); return false; }
    report("BCM4356 14e4:43ec 0280, %02x:%02x.%u, assigned %u\n",
           target->bus,target->dev,target->func,target->assigned);
    return true;
}
static bool wlan_mode(u16 *state,u8 mode[3],u8 bssid[6]) {
    Service creator={0},comm={0};
    *state=0; memset(mode,0,3);
    Result rc=smGetService(&creator,"wlan");
    if(R_SUCCEEDED(rc)) rc=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
    if(R_SUCCEEDED(rc)) rc=serviceDispatchOut(&comm,30,*state);
    if(R_SUCCEEDED(rc)) {
        u8 setting[3]={0};
        rc=serviceDispatchOut(&comm,31,setting);
        if(R_SUCCEEDED(rc)) memcpy(mode,setting,3);
    }
    if(R_SUCCEEDED(rc) && bssid) {
        u8 status[50]={0};
        rc=serviceDispatchOut(&comm,105,status);
        if(R_SUCCEEDED(rc)) memcpy(bssid,status+42,6);
        wipe(status,sizeof(status));
    }
    serviceClose(&comm); serviceClose(&creator);
    return R_SUCCEEDED(rc);
}
static bool current_wifi(WifiStatus *out) {
    *out=(WifiStatus){0};
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus state=0;
    u32 bars=0;
    if(R_FAILED(nifmGetInternetConnectionStatus(&type,&bars,&state)) ||
       type!=NifmInternetConnectionType_WiFi || state!=NifmInternetConnectionStatus_Connected ||
       R_FAILED(nifmGetCurrentIpAddress(&out->ip)) || !out->ip) return false;
    u8 ap[52]={0},id[6]={0},mode[3]={0};
    u16 current=0;
    Result rc=serviceDispatch(nifmGetServiceSession_GeneralService(),36,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{ap,sizeof(ap)}});
    bool ok=R_SUCCEEDED(rc) && !(ap[33]&1) && memcmp(ap+33,(const u8[6]){0},6) &&
        wlan_mode(&current,mode,id) && current==3 && !memcmp(mode,(const u8[3]){1,1,0},3) &&
        !memcmp(ap+33,id,6);
    if(ok) memcpy(out->bssid,id,6);
    wipe(ap,sizeof(ap)); wipe(id,sizeof(id));
    return ok;
}
static bool same_wifi(const WifiStatus *a,const WifiStatus *b) {
    return a->ip==b->ip && !memcmp(a->bssid,b->bssid,6);
}
static bool station_ready(void) {
    LdnState ldn=LdnState_None;
    u8 mode[3]={0}; u16 state=0;
    u32 ip=0,bars=0;
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus status=0;
    Result l=ldnGetState(&ldn);
    bool w=wlan_mode(&state,mode,NULL);
    Result i=nifmGetCurrentIpAddress(&ip);
    Result n=nifmGetInternetConnectionStatus(&type,&bars,&status);
    report("LDN %u (%08x), WLAN %u %u %u %u (%u)\n",ldn,l,state,mode[0],mode[1],mode[2],(unsigned)w);
    report("Idle local mode IP rc %08x NIFM rc %08x\n",i,n);
    return R_SUCCEEDED(l) && ldn==LdnState_Station && w && state==2 &&
        !memcmp(mode,(const u8[3]){1,2,0},3) && i==0x2586e && !ip && n==0xe26e;
}
static bool confirm(PadState *pad) {
    report("A: one ordinary LDN station observation\nWi-Fi temporarily disconnects; no JOIN.\nB or + cancels. No PCI device is acquired.\n");
    unsigned long long start=ms();
    while(ms()-start<15000 && focus_ok()) {
        padUpdate(pad);
        u64 down=padGetButtonsDown(pad);
        if(down&(HidNpadButton_B|HidNpadButton_Plus)) return false;
        if(down&HidNpadButton_A) return true;
        svcSleepThread(20000000);
    }
    return false;
}
static void trial(PadState *pad) {
    Service manager={0};
    FunctionState first={0},second={0},during1={0},during2={0},after1={0},after2={0};
    WifiStatus baseline={0},current={0};
    bool nifm=false,ldn=false,opened=false,during_ok=false,after_ok=false,recovered=false;
    Result close_rc=0;
    if(!open_manager(&manager) || !query(&manager,&first)) goto done;
    svcSleepThread(100000000);
    if(!query(&manager,&second) || !same_function(&first,&second) ||
       first.assigned!=second.assigned) {
        report("Unstable baseline function/assignment. No LDN.\n"); goto done;
    }
    if(!first.assigned) {
        report("Baseline not assigned; semantics unexpected. No LDN.\n"); goto done;
    }
    Result rc=nifmInitialize(NifmServiceType_User);
    nifm=R_SUCCEEDED(rc);
    if(!nifm || !current_wifi(&baseline)) {
        report("Normal connected Wi-Fi baseline unavailable %08x. No LDN.\n",rc); goto done;
    }
    report("Baseline 1/1 assigned and normal Wi-Fi.\n");
    if(!confirm(pad) || !current_wifi(&current) || !same_wifi(&baseline,&current) ||
       !focus_ok()) { report("No confirmation or baseline changed.\n"); goto done; }
    // Begin normal, bounded station lifecycle only after confirmation and
    // known same Wi-Fi baseline. No WLAN OpenCommunication/Connect call.
    rc=ldnInitialize(LdnServiceType_User);
    ldn=R_SUCCEEDED(rc);
    report("LDN init %08x\n",rc);
    if(!ldn) goto recover;
    LdnState state=LdnState_None;
    rc=ldnGetState(&state);
    if(R_FAILED(rc) || state!=LdnState_Initialized || !focus_ok()) {
        report("LDN not initialized as expected. No station.\n"); goto recover;
    }
    rc=ldnOpenStation();
    opened=R_SUCCEEDED(rc);
    report("OpenStation %08x\n",rc);
    if(!opened) goto recover;
    for(unsigned i=0;i<40 && focus_ok();++i) {
        rc=ldnGetState(&state);
        if(R_FAILED(rc) || state==LdnState_Station || state==LdnState_Error) break;
        svcSleepThread(50000000);
    }
    if(!focus_ok() || !station_ready()) { report("Exact idle station not confirmed.\n"); goto recover; }
    if(!query(&manager,&during1) || !same_function(&first,&during1)) {
        report("During record unavailable/different. Inconclusive.\n"); goto recover;
    }
    svcSleepThread(100000000);
    during_ok=focus_ok() && station_ready() && query(&manager,&during2) &&
              same_function(&first,&during2) && during1.assigned==during2.assigned;
    if(!during_ok) report("During assignment not stable. Inconclusive.\n");
recover:
    if(opened) {
        close_rc=ldnCloseStation();
        report("CloseStation %08x\n",close_rc);
    }
    if(ldn) ldnExit();
    // Closing the own LDN session allows normal OS Wi-Fi restoration.
    unsigned long long start=ms();
    do {
        recovered=current_wifi(&current) && same_wifi(&baseline,&current);
        if(recovered || !appletMainLoop()) break;
        svcSleepThread(250000000);
    } while(ms()-start<30000);
    report("Original Wi-Fi BSSID + IP restored %u in %llu ms\n",(unsigned)recovered,ms()-start);
    if(recovered && query(&manager,&after1) && same_function(&first,&after1)) {
        svcSleepThread(100000000);
        after_ok=query(&manager,&after2) && same_function(&first,&after2) &&
                after1.assigned==after2.assigned && current_wifi(&current) && same_wifi(&baseline,&current);
    }
    if(during_ok && after_ok && recovered && R_SUCCEEDED(close_rc) && after2.assigned==first.assigned) {
        report("Stable assignment before/during/after %u/%u/%u\n",
               first.assigned,during2.assigned,after2.assigned);
        report(during2.assigned ? "Observed assigned in all sampled stages.\n" :
               "Observed unassigned during this station window.\n");
    } else report("Incomplete assignment/recovery result.\n");
    report("No proof of owner identity or authorization.\nNo PCIe access/acquisition attempted. No JOIN.\n");
    if(!recovered || R_FAILED(close_rc)) report("Check normal Wi-Fi; reboot if needed.\n");
done:
    if(nifm) nifmExit();
    serviceClose(&manager);
    wipe(functions,sizeof(functions)); wipe(&baseline,sizeof(baseline)); wipe(&current,sizeof(current));
}
int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    bool ready=hosversionGet()==MAKEHOSVERSION(22,1,0);
    report("NiFiPcieOwner 0.1  A baseline   + exit\n");
    if(ready) report("Read-only PCIe assignment query first.\nNo driver/register/config access.\n");
    else report("Requires exact Horizon 22.1.0.\n");
    while(appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if(down&HidNpadButton_Plus) break;
        if(ready && (down&HidNpadButton_A) && appletGetFocusState()==AppletFocusState_InFocus) {
            ready=false;
            trial(&pad);
            report("+ exit.\n");
        }
    }
    consoleExit(NULL);
    return 0;
}