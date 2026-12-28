// Ordinary read-only NIFM/WLAN comparison within one completed scan.
// 22.1.0 NIFM ABI v1476396108: cmd35 out u32 count + map-alias 0x34
// entries; cmd47 input u32 flags=0, same output. See qlaunch-ext wifi.cpp
// for cmd47 semantics. BSSID offset is calibrated by matching the active
// AP from cmd36+33/WLAN105+42 and ordinary WLAN63 controls in this run.
// No JOIN, new profile, admin service, raw identifiers or file writes.
#include <switch.h>
#include <stdio.h>
#include "observe.h"
#include "ssid_scan.h"

enum { MaxEntries=128, EntrySize=0x34 };
static u8 wlan_data[65536] __attribute__((aligned(4096)));
static u8 nifm_data[MaxEntries][EntrySize];
static unsigned long long ms(void) { return armTicksToNs(armGetSystemTick())/1000000; }
#define report(...) do { printf(__VA_ARGS__); consoleUpdate(NULL); } while(0)
#include "request_scan.h"

typedef struct { u8 bytes[52]; u32 ip; } Baseline;
typedef struct { unsigned target_hits, target_length, target_prefix8, supported, auth, cipher; } Match;
static bool valid_addr(const u8 *id) {
    return !(id[0]&1) && memcmp(id,(const u8[6]){0},6)!=0;
}
static bool baseline_ap(Service *general,Service *comm,Baseline *b) {
    *b=(Baseline){0};
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus state=0;
    u32 bars=0;
    if(R_FAILED(nifmGetInternetConnectionStatus(&type,&bars,&state)) ||
       type!=NifmInternetConnectionType_WiFi || state!=NifmInternetConnectionStatus_Connected ||
       R_FAILED(nifmGetCurrentIpAddress(&b->ip)) || !b->ip) return false;
    Result rc=serviceDispatch(general,36,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{b->bytes,sizeof(b->bytes)}});
    u8 status[50]={0},mode[3]={0};
    u16 wlan_state=0;
    Result sr=serviceDispatchOut(comm,105,status);
    Result st=serviceDispatchOut(comm,30,wlan_state);
    Result mr=serviceDispatchOut(comm,31,mode);
    bool ok=R_SUCCEEDED(rc) && R_SUCCEEDED(sr) && R_SUCCEEDED(st) && R_SUCCEEDED(mr) &&
        b->bytes[0]>0 && b->bytes[0]<=32 && valid_addr(b->bytes+33) &&
        !memcmp(b->bytes+33,status+42,6) && wlan_state==3 &&
        !memcmp(mode,(const u8[3]){1,1,0},3);
    wipe_scan(status,sizeof(status));
    return ok;
}
static bool same_baseline(const Baseline *a,const Baseline *b) {
    return a->ip==b->ip && a->bytes[0]==b->bytes[0] &&
        !memcmp(a->bytes+1,b->bytes+1,a->bytes[0]) &&
        !memcmp(a->bytes+33,b->bytes+33,6);
}
// Search length-prefixed WLAN records already validated by parse_scan.
// Require unique address match to use a record as a calibration control.
static unsigned wlan_record(const u8 id[6],const u8 **entry) {
    unsigned hits=0;
    *entry=NULL;
    for(size_t p=12;p<word(wlan_data+4);p+=word(wlan_data+p)) {
        const size_t size=word(wlan_data+p);
        const u8 *r=wlan_data+p+4;
        if(size<47 || r[10]>32 || !valid_addr(r+4)) continue;
        if(!memcmp(r+4,id,6)) { ++hits; *entry=r; }
    }
    return hits;
}
static bool same_name(const u8 *n,const u8 *w) {
    return n[0]==w[10] && !memcmp(n+1,w+11,n[0]);
}
static Result query_list(Service *general,unsigned cmd,u32 *count) {
    memset(nifm_data,0,sizeof(nifm_data));
    *count=0;
    if(cmd==47) {
        const u32 flags=0;
        return serviceDispatchInOut(general,47,flags,*count,
            .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
            .buffers={{nifm_data,sizeof(nifm_data)}});
    }
    return serviceDispatchOut(general,35,*count,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{nifm_data,sizeof(nifm_data)}});
}
static bool classify(u32 n,unsigned cmd,const Baseline *base,const Observation *obs,Match *m) {
    *m=(Match){0};
    if(n>=MaxEntries) { report("NIFM %u count fills/exceeds buffer; incomplete.\n",cmd); return false; }
    unsigned invalid=0,baseline_hits=0,baseline_exact=0,controls=0,matches=0;
    u8 expected[32];
    mkds_parent_ssid(expected,read16(obs->identity));
    for(unsigned i=0;i<n;++i) {
        const u8 *row=nifm_data[i],*id=row+33,*w=NULL;
        if(row[0]>32 || !valid_addr(id)) { ++invalid; continue; }
        unsigned wn=wlan_record(id,&w);
        bool paired=wn==1 && same_name(row,w);
        if(wn==1) ++matches;
        if(!memcmp(id,base->bytes+33,6)) {
            ++baseline_hits;
            if(paired && row[0]==base->bytes[0] &&
               !memcmp(row+1,base->bytes+1,row[0])) ++baseline_exact;
        } else if(!memcmp(id,obs->bssid,6)) {
            ++m->target_hits;
            m->target_length=row[0];
            m->target_prefix8=row[0]>=8 && !memcmp(row+1,expected,8);
            // cmd47 field meanings independently described by qlaunch-ext.
            m->auth=row[0x30]; m->cipher=row[0x31]; m->supported=row[0x33];
        } else if(paired && row[0]) {
            bool distinct=true;
            for(unsigned j=0;j<i;++j)
                if(!memcmp(nifm_data[j]+33,id,6)) { distinct=false; break; }
            if(distinct) ++controls;
        }
    }
    wipe_scan(expected,sizeof(expected));
    bool ok=!invalid && baseline_hits==1 && baseline_exact==1 &&
            controls>=3 && m->target_hits<=1;
    report("NIFM %u count %u, WLAN BSSID pairs %u\n",cmd,n,matches);
    report("Current AP exact %u/%u, controls %u, invalid %u\n",baseline_exact,baseline_hits,controls,invalid);
    if(!ok) { report("Mapping incomplete; target result inconclusive.\n"); return false; }
    report("Target DS BSSID in NIFM %u: %s\n",cmd,m->target_hits?"YES":"NO");
    if(m->target_hits) {
        report("Target scan SSID length %u, parent prefix %u\n",m->target_length,m->target_prefix8);
        if(cmd==47) report("47 target auth %u cipher %u supported(raw) %u\n",m->auth,m->cipher,m->supported);
    }
    return true;
}
static int snapshot(Service *general,Service *comm,const Baseline *before,Observation *obs,
                    bool *sample47,bool *sample35) {
    *sample47=*sample35=false;
    int outcome=-1;
    Baseline check={0};
    if(!request_scan()) return -1;
    Result rc=serviceDispatch(comm,63,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{wlan_data,sizeof(wlan_data)}});
    ScanSummary scan;
    SsidScanReport sr;
    if(R_FAILED(rc) || !parse_scan(wlan_data,sizeof(wlan_data),&scan)) {
        report("WLAN scan unavailable %08x\n",rc); goto done;
    }
    report("WLAN records %u MKDS rooms %u\n",scan.records,scan.rooms);
    if(!scan.rooms) { outcome=0; goto done; }
    if(!observe_station(obs,&scan,true) || !room_ssid_report(&scan,&sr) ||
       !obs->channel || !memcmp(obs->bssid,before->bytes+33,6) ||
       !baseline_ap(general,comm,&check) || !same_baseline(before,&check)) {
        report("Changed/ambiguous room or Wi-Fi baseline. Stop.\n"); goto done;
    }
    report("WLAN target channel %u SSID length %u observation %u/2\n",
           obs->channel,sr.length,obs->samples);
    Match m35,m47;
    u32 count=0;
    // Primary modern getter first; preserve a valid result if legacy fails.
    rc=query_list(general,47,&count);
    report("GetScanData 47 flags=0 rc %08x\n",rc);
    if(R_SUCCEEDED(rc)) *sample47=classify(count,47,before,obs,&m47);
    wipe_scan(nifm_data,sizeof(nifm_data));
    if(R_FAILED(rc)) { report("47 not available via nifm:u. No further calls.\n"); goto done; }
    rc=query_list(general,35,&count);
    report("GetScanData 35 rc %08x\n",rc);
    if(R_SUCCEEDED(rc)) *sample35=classify(count,35,before,obs,&m35);
    wipe_scan(nifm_data,sizeof(nifm_data));
    if(R_FAILED(rc)) {
        report("35 not available via nifm:u. 47 result retained.\n");
        goto done;
    }
    if(*sample35 && *sample47)
        report("Calibrated 35/47 visibility: %u/%u\n",m35.target_hits,m47.target_hits);
    else report("Report calibrated getters individually.\n");
    outcome=1;
    if(!baseline_ap(general,comm,&check) || !same_baseline(before,&check)) {
        report("Original Wi-Fi not confirmed. Stop.\n"); *sample47=*sample35=false; outcome=-1;
    } else report("Original Wi-Fi unchanged.\n");
done:
    wipe_scan(wlan_data,sizeof(wlan_data)); wipe_scan(nifm_data,sizeof(nifm_data));
    wipe_scan(&check,sizeof(check));
    return outcome;
}
static void compare(PadState *pad) {
    Service *general=nifmGetServiceSession_GeneralService();
    Service creator={0},comm={0};
    Baseline base={0};
    Observation obs={0};
    Result rc=smGetService(&creator,"wlan");
    if(R_SUCCEEDED(rc)) rc=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
    if(R_FAILED(rc) || !baseline_ap(general,&comm,&base)) {
        report("Own connected AP calibration unavailable %08x\n",rc); goto done;
    }
    report("Connected AP +33/+42 confirmed.\n");
    unsigned complete47=0,complete35=0;
    bool aborted=false;
    for(unsigned i=0;i<6 && obs.samples<2;++i) {
        if(i) svcSleepThread(1100000000);
        if(!appletMainLoop() || appletGetFocusState()!=AppletFocusState_InFocus) break;
        padUpdate(pad);
        if(padGetButtonsDown(pad)&(HidNpadButton_B|HidNpadButton_Plus)) break;
        bool sample47=false,sample35=false;
        int result=snapshot(general,&comm,&base,&obs,&sample47,&sample35);
        complete47+=sample47; complete35+=sample35;
        if(result<0) { aborted=true; break; }
    }
    report("Calibrated observations 47: %u/2  35: %u/2\n",complete47,complete35);
    if(complete47==2 && !aborted) report("PASS primary comparison only, not a connection.\n");
    else report("Partial or no result. No JOIN or retry.\n");
done:
    serviceClose(&comm); serviceClose(&creator);
    wipe_scan(&base,sizeof(base)); wipe_scan(&obs,sizeof(obs));
    wipe_scan(wlan_data,sizeof(wlan_data)); wipe_scan(nifm_data,sizeof(nifm_data));
}
int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    bool supported=hosversionGet()==MAKEHOSVERSION(22,1,0);
    Result rc=supported?nifmInitialize(NifmServiceType_User):1;
    bool initialized=supported && R_SUCCEEDED(rc),ready=initialized;
    report("NiFiNifmScan 0.1  A compare   + exit\n");
    if(ready) report("Leave only your DS room open.\nNormal scans only; no JOIN, no profile edits.\n");
    else report("Requires HOS 22.1.0 nifm:u %08x\n",rc);
    while(appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if(down&HidNpadButton_Plus) break;
        if(ready && (down&HidNpadButton_A) && appletGetFocusState()==AppletFocusState_InFocus) {
            ready=false;
            compare(&pad);
            report("+ exit.\n");
        }
    }
    if(initialized) nifmExit();
    consoleExit(NULL);
    return 0;
}