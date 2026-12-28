// Ordinary read-only PCIe assignment snapshots across USER-controlled Wi-Fi mode changes. No app state changes or JOIN.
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
typedef enum { SampleUnavailable, SampleAbsent, SamplePresent } SampleStatus;
static SampleStatus query(Service *m,const FunctionState *reference,FunctionState *target) {
    *target=(FunctionState){0};
    memset(functions,0,sizeof(functions));
    s32 count=0;
    Result rc=serviceDispatchOut(m,1,count,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{functions,sizeof(functions)}});
    report("QueryFunctions %08x count %d\n",rc,count);
    bool complete=R_SUCCEEDED(rc) && count>=0 && count<MaxFunctions;
    unsigned hits=0,viddid_hits=0,bdf_hits=0,reference_bdf=0;
    for(s32 i=0;complete && i<count;++i) {
        const FunctionState *f=&functions[i];
        if(reference && f->bus==reference->bus && f->dev==reference->dev && f->func==reference->func)
            ++reference_bdf;
        if(f->vid!=0x14e4 || f->did!=0x43ec) continue;
        ++viddid_hits;
        if(f->class_code[2]!=2 || f->class_code[1]!=0x80 ||
           f->bus>255 || f->dev>31 || f->func>7 || f->assigned>1) continue;
        ++hits; *target=*f;
    }
    for(s32 i=0;complete && hits==1 && i<count;++i)
        if(target->bus==functions[i].bus && target->dev==functions[i].dev &&
           target->func==functions[i].func) ++bdf_hits;
    wipe(functions,sizeof(functions));
    if(complete && !viddid_hits && !reference_bdf) {
        report("Expected BCM function NOT REPORTED.\nThis is not unassigned or acquired.\n");
        return SampleAbsent;
    }
    bool present=complete && hits==1 && viddid_hits==1 && bdf_hits==1 &&
        (!reference || (reference_bdf==1 && same_function(reference,target)));
    if(!present) { report("Function changed/ambiguous or query unavailable.\n"); return SampleUnavailable; }
    report("BCM4356 14e4:43ec 0280 %02x:%02x.%u assigned %u\n",
           target->bus,target->dev,target->func,target->assigned);
    return SamplePresent;
}
static SampleStatus stable_sample(const FunctionState *ref,FunctionState *out) {
    Service m={0};
    FunctionState first={0},second={0};
    SampleStatus result=SampleUnavailable;
    *out=(FunctionState){0};
    if(!open_manager(&m)) goto done;
    SampleStatus a=query(&m,ref,&first);
    if(a==SampleUnavailable || !focus_ok()) goto done;
    svcSleepThread(100000000);
    SampleStatus b=query(&m,ref,&second);
    if(a!=b || !focus_ok() ||
       (a==SamplePresent && (!same_function(&first,&second) || first.assigned!=second.assigned))) {
        report("Two readings did not agree. Inconclusive.\n"); goto done;
    }
    result=a;
    if(a==SamplePresent) *out=second;
    report("Two stable readings.\n");
done:
    serviceClose(&m);
    return result;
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
// Read-only NIFM getter. We do not set or infer global airplane-mode state.
static bool wifi_enabled(bool *enabled) {
    *enabled=false;
    Result rc=nifmIsWirelessCommunicationEnabled(enabled);
    report("Wireless enabled %u rc %08x\n",(unsigned)*enabled,rc);
    return R_SUCCEEDED(rc);
}
static int wifi_disabled(void) {
    bool enabled=false;
    if(!wifi_enabled(&enabled)) return -1;
    if(enabled) return 0;
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus state=0;
    u32 bars=0,ip=0;
    Result net=nifmGetInternetConnectionStatus(&type,&bars,&state);
    Result addr=nifmGetCurrentIpAddress(&ip);
    bool connected=R_SUCCEEDED(net) && type==NifmInternetConnectionType_WiFi &&
                   state==NifmInternetConnectionStatus_Connected;
    bool has_ip=R_SUCCEEDED(addr) && ip!=0;
    report("Wi-Fi connected %u, IPv4 present %u, rc %08x/%08x\n",
           (unsigned)connected,(unsigned)has_ip,net,addr);
    return !connected && !has_ip;
}
typedef enum { StageBaseline, StageOff, StageOn, StageDone } Stage;
typedef struct {
    Stage stage;
    FunctionState baseline,off,on;
    WifiStatus original;
    SampleStatus off_result;
} Compare;
static void ask_off(void) {
    report("Manually turn Wi-Fi OFF using stock quick/settings menu.\n");
    report("Return to app and press A after it is off.\nNo app mode changes; + exits.\n");
}
static void ask_on(void) {
    report("Manually restore Flight Mode/Wi-Fi as originally set.\nReturn here and press A after normal Wi-Fi returns.\n");
}
static void baseline_stage(Compare *c) {
    // First establish the ordinary PCIe read-only observation. If access or
    // target is not confirmed, we ask for no manual radio changes.
    if(stable_sample(NULL,&c->baseline)!=SamplePresent || c->baseline.assigned!=1) {
        report("Expected assigned baseline not confirmed. Stop.\n");
        c->stage=StageDone; return;
    }
    Result rc=nifmInitialize(NifmServiceType_User);
    bool enabled=false;
    bool ok=R_SUCCEEDED(rc);
    if(ok) {
        ok=wifi_enabled(&enabled) && enabled && current_wifi(&c->original) && focus_ok();
        nifmExit();
    }
    if(!ok) {
        report("Normal connected Wi-Fi baseline unavailable %08x. Stop.\n",rc);
        c->stage=StageDone; return;
    }
    report("Normal Wi-Fi baseline exact. No raw identifiers displayed.\n");
    c->stage=StageOff; ask_off();
}
static void off_stage(Compare *c) {
    Result rc=nifmInitialize(NifmServiceType_User);
    if(R_FAILED(rc)) {
        report("Ordinary NIFM unavailable %08x. No PCIe query.\n",rc);
        c->stage=StageOn; ask_on(); return;
    }
    int disabled=wifi_disabled();
    if(disabled<0) {
        report("Wireless getter unavailable. No PCIe query.\n");
        nifmExit(); c->stage=StageOn; ask_on(); return;
    }
    if(!disabled || !focus_ok()) {
        report("Wi-Fi off not confirmed. No PCIe query.\n");
        nifmExit(); ask_off(); return;
    }
    // Only PCIe manager QueryFunctions while the radio is disabled.
    c->off_result=stable_sample(&c->baseline,&c->off);
    if(wifi_disabled()!=1 || !focus_ok()) {
        c->off_result=SampleUnavailable;
        report("Off-state changed during sampling. Inconclusive.\n");
    }
    nifmExit();
    if(c->off_result==SamplePresent)
        report("OFF: same function present, assigned %u.\n",c->off.assigned);
    else if(c->off_result==SampleAbsent)
        report("OFF: function not reported twice; NOT proof of free ownership.\n");
    else report("OFF: unavailable / ambiguous.\n");
    c->stage=StageOn; ask_on();
}
static void on_stage(Compare *c) {
    Result rc=nifmInitialize(NifmServiceType_User);
    if(R_FAILED(rc)) { report("Ordinary NIFM unavailable %08x. Retry A after restoring.\n",rc); return; }
    bool enabled=false;
    if(!wifi_enabled(&enabled)) {
        nifmExit(); report("Wireless getter unavailable. No final query. Restore manually.\n");
        c->stage=StageDone; return;
    }
    if(!enabled) {
        nifmExit(); report("Wi-Fi on not confirmed. No query.\n"); ask_on(); return;
    }
    WifiStatus current={0};
    bool restored=false;
    unsigned long long start=ms();
    do {
        restored=current_wifi(&current) && same_wifi(&c->original,&current);
        if(restored || !focus_ok()) break;
        svcSleepThread(250000000);
    } while(ms()-start<30000);
    report("Original BSSID + IP restored %u in %llu ms\n",(unsigned)restored,ms()-start);
    if(!restored || !focus_ok()) {
        wipe(&current,sizeof(current)); nifmExit();
        report("Original Wi-Fi not confirmed. No PCIe query; A retries observation.\n");
        return;
    }
    SampleStatus after=stable_sample(&c->baseline,&c->on);
    restored=current_wifi(&current) && same_wifi(&c->original,&current) && focus_ok();
    wipe(&current,sizeof(current)); nifmExit();
    bool complete=restored && after==SamplePresent &&
        c->on.assigned==c->baseline.assigned && c->off_result!=SampleUnavailable;
    if(complete && c->off_result==SamplePresent)
        report("Stable assignment ON/OFF/ON: %u/%u/%u\n",
               c->baseline.assigned,c->off.assigned,c->on.assigned);
    else if(complete)
        report("ON/OFF/ON: assigned %u / NOT REPORTED / assigned %u\n",
               c->baseline.assigned,c->on.assigned);
    else report("Incomplete assignment/recovery evidence.\n");
    report("This is not an owner identity, permission or usable backend.\nNo PCIe acquisition, driver control or JOIN.\n");
    c->stage=StageDone;
}
int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    Compare c={.stage=StageBaseline};
    bool ready=hosversionGet()==MAKEHOSVERSION(22,1,0);
    report("NiFiPcieManual 0.1  A baseline   + exit\n");
    if(ready) report("Manual Wi-Fi ON/OFF/ON comparison.\nNo app mode changes. Keep this app open.\n");
    else { report("Requires exact HOS 22.1.0.\n"); c.stage=StageDone; }
    while(appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if(down&HidNpadButton_Plus) {
            if(c.stage==StageOff || c.stage==StageOn)
                report("Remember to restore your original manual Wi-Fi settings.\n");
            break;
        }
        if((down&HidNpadButton_A) && appletGetFocusState()==AppletFocusState_InFocus) {
            if(c.stage==StageBaseline) baseline_stage(&c);
            else if(c.stage==StageOff) off_stage(&c);
            else if(c.stage==StageOn) on_stage(&c);
            else report("+ exit.\n");
        }
    }
    wipe(&c,sizeof(c)); wipe(functions,sizeof(functions));
    consoleExit(NULL);
    return 0;
}