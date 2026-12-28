// Cache-only observations around one prior hidden parent JOIN probe. No DS/system/saved-profile writes.
#include <switch.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include "observe.h"
#include "ssid_scan.h"
#include "parent_cache.h"

_Static_assert(sizeof(NifmSfNetworkProfileData)==0x17c, "profile size");
_Static_assert(sizeof(NifmIpSettingData)==0xc2, "IP defaults size");
_Static_assert(sizeof(Uuid)==16 && offsetof(NifmSfNetworkProfileData,uuid)==0xc2, "UUID");
_Static_assert(offsetof(NifmSfNetworkProfileData,network_name)==0xd2, "name");
_Static_assert(offsetof(NifmSfNetworkProfileData,unk_x112)==0x112 &&
               offsetof(NifmSfNetworkProfileData,unk_x113)==0x113 &&
               offsetof(NifmSfNetworkProfileData,unk_x114)==0x114 &&
               offsetof(NifmSfNetworkProfileData,unk_x115)==0x115, "profile flags");
_Static_assert(offsetof(NifmSfNetworkProfileData,wireless_setting_data)==0x116, "wireless");
_Static_assert(sizeof(NifmSfWirelessSettingData)==0x65 &&
               offsetof(NifmSfWirelessSettingData,ssid_len)==0 &&
               offsetof(NifmSfWirelessSettingData,ssid)==1 &&
               sizeof(((NifmSfWirelessSettingData *)0)->ssid)==32, "SSID length plus bytes");
_Static_assert(offsetof(NifmSfWirelessSettingData,unk_x21)==0x21 &&
               offsetof(NifmSfWirelessSettingData,unk_x22)==0x22 &&
               offsetof(NifmSfWirelessSettingData,unk_x23)==0x23 &&
               offsetof(NifmSfWirelessSettingData,passphrase)==0x24, "wireless flags");

enum { ProfileUser=1, ProfileTemporary=4, InterfaceWifi=1, AuthOpen=1, EncNone=1,
       MaxProfiles=128 };
typedef struct { Uuid id; u8 rest[0x65]; } BasicProfile;
_Static_assert(sizeof(BasicProfile)==0x75, "basic profile record");
typedef struct { s32 count; Uuid id[MaxProfiles]; } SavedIds;
typedef struct { u32 ip; u8 bssid[6]; } WifiStatus;
static BasicProfile basic[MaxProfiles];

#define report(...) do { printf(__VA_ARGS__); consoleUpdate(NULL); } while (0)
static void wipe(void *ptr,size_t n) {
    volatile u8 *p=ptr;
    while(n--) *p++=0;
}
static bool zero_bytes(const void *ptr,size_t n) {
    const u8 *p=ptr;
    for(size_t i=0;i<n;++i) if(p[i]) return false;
    return true;
}
static bool contains(const SavedIds *set,const Uuid *id) {
    for(s32 i=0;i<set->count;++i)
        if(!memcmp(&set->id[i],id,sizeof(*id))) return true;
    return false;
}
static bool same_ids(const SavedIds *a,const SavedIds *b) {
    if(a->count!=b->count) return false;
    for(s32 i=0;i<a->count;++i) if(!contains(b,&a->id[i])) return false;
    return true;
}
static bool read_saved_ids(Service *g,SavedIds *ids) {
    u8 filter=ProfileUser;
    s32 count=0;
    *ids=(SavedIds){0};
    Result rc=serviceDispatchInOut(g,7,filter,count,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{basic,sizeof(basic)}});
    bool ok=R_SUCCEEDED(rc) && count>=0 && count<=MaxProfiles;
    for(s32 i=0;ok && i<count;++i) {
        if(zero_bytes(&basic[i].id,sizeof(Uuid)) || contains(ids,&basic[i].id)) ok=false;
        else ids->id[ids->count++]=basic[i].id;
    }
    wipe(basic,sizeof(basic));
    if(!ok) { wipe(ids,sizeof(*ids)); report("Saved user UUID list unavailable %08x\n",rc); }
    return ok;
}
static bool current_wifi(Service *g,WifiStatus *out) {
    *out=(WifiStatus){0};
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus state=0;
    u32 bars=0;
    if(R_FAILED(nifmGetInternetConnectionStatus(&type,&bars,&state)) ||
       type!=NifmInternetConnectionType_WiFi || state!=NifmInternetConnectionStatus_Connected ||
       R_FAILED(nifmGetCurrentIpAddress(&out->ip)) || !out->ip) return false;
    // The existing AP check validated the BSSID at +33 in this 52-byte record.
    u8 ap[52]={0};
    Result rc=serviceDispatch(g,36,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{ap,sizeof(ap)}});
    bool ok=R_SUCCEEDED(rc) && !(ap[33]&1) && !zero_bytes(ap+33,6);
    if(ok) memcpy(out->bssid,ap+33,6);
    wipe(ap,sizeof(ap));
    return ok;
}
static bool default_mtu(Service *g,u16 *mtu) {
    NifmIpSettingData defaults={0};
    Result rc=serviceDispatch(g,27,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{&defaults,sizeof(defaults)}});
    *mtu=defaults.mtu;  // Copy no other default settings (including proxy).
    wipe(&defaults,sizeof(defaults));
    if(R_FAILED(rc) || *mtu<576 || *mtu>1500) {
        report("Default MTU unavailable/invalid %08x. No trial.\n",rc);
        return false;
    }
    return true;
}
static bool unique_uuid(const SavedIds *saved,Uuid *id) {
    Result rc=csrngInitialize();
    if(R_FAILED(rc)) return false;
    rc=csrngGetRandomBytes(id,sizeof(*id));
    csrngExit();
    if(R_FAILED(rc)) return false;
    id->uuid[6]=(id->uuid[6]&15)|0x40;
    id->uuid[8]=(id->uuid[8]&63)|0x80;
    return !contains(saved,id);
}
static void make_profile(NifmSfNetworkProfileData *p,const Uuid *id,u16 mtu,const u8 parent_ssid[32]) {
    *p=(NifmSfNetworkProfileData){0};
    p->uuid=*id;
    // Unique local label; not a player's identity. No credentials in this profile.
    static const char prefix[]="NiFiParentCacheCheck-";
    static const char hex[]="0123456789abcdef";
    memcpy(p->network_name,prefix,sizeof(prefix)-1);
    for(unsigned i=0;i<16;++i) {
        p->network_name[sizeof(prefix)-1+2*i]=hex[id->uuid[i]>>4];
        p->network_name[sizeof(prefix)+2*i]=hex[id->uuid[i]&15];
    }
    p->ip_setting_data.ip_address_setting.is_automatic=1;
    p->ip_setting_data.dns_setting.is_automatic=1;
    p->ip_setting_data.mtu=mtu;
    p->unk_x112=ProfileTemporary;
    p->unk_x113=InterfaceWifi;  // auto-connect, large capacity, proxy all false.
    p->wireless_setting_data.unk_x21=1; // NonBroadcast unchanged from hidden guest trial
    p->wireless_setting_data.unk_x22=AuthOpen;
    p->wireless_setting_data.unk_x23=EncNone;
    p->wireless_setting_data.ssid_len=32;
    memcpy(p->wireless_setting_data.ssid,parent_ssid,32);
}
static Result read_profile(Service *g,Uuid id,NifmSfNetworkProfileData *out) {
    *out=(NifmSfNetworkProfileData){0};
    return serviceDispatchIn(g,8,id,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{out,sizeof(*out)}});
}
// One ordinary temporary-profile request for the user's open DS group.
// The DS's scan SSID can be empty, so matching the generated parent profile
// to this BSSID is NOT guaranteed. Verify the actual link, never assume one.
static u8 scan_data[65536] __attribute__((aligned(4096)));
static unsigned long long ms(void) { return armTicksToNs(armGetSystemTick())/1000000; }
#include "request_scan.h"

typedef struct { u8 bytes[3]; } CommSetting;
typedef struct { u16 state; CommSetting setting; u8 bssid[6]; } WlanSnapshot;
static bool wlan_read(Service *comm,WlanSnapshot *s,Result *state_rc,Result *setting_rc,Result *status_rc) {
    u8 status[50]={0};
    *s=(WlanSnapshot){0};
    *state_rc=serviceDispatchOut(comm,30,s->state);
    *setting_rc=serviceDispatchOut(comm,31,s->setting);
    *status_rc=serviceDispatchOut(comm,105,status);
    if(R_SUCCEEDED(*status_rc)) memcpy(s->bssid,status+42,6);
    wipe(status,sizeof(status));
    return R_SUCCEEDED(*state_rc) && R_SUCCEEDED(*setting_rc) && R_SUCCEEDED(*status_rc);
}
static bool station_link(const WlanSnapshot *s) {
    const CommSetting normal={{1,1,0}};
    return s->state==3 && !memcmp(&s->setting,&normal,sizeof(normal)) &&
           !(s->bssid[0]&1) && !zero_bytes(s->bssid,6);
}
static Result current_ap(Service *g,u8 out[6]) {
    u8 ap[52]={0};
    Result rc=serviceDispatch(g,36,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{ap,sizeof(ap)}});
    if(R_SUCCEEDED(rc)) memcpy(out,ap+33,6);
    wipe(ap,sizeof(ap));
    return rc;
}
static bool normal_baseline(Service *comm,const WifiStatus *wifi) {
    WlanSnapshot s;
    Result a,b,c;
    bool ok=wlan_read(comm,&s,&a,&b,&c) && station_link(&s) &&
        !memcmp(s.bssid,wifi->bssid,6);
    report("Baseline WLAN state %u, profile %u %u %u, rc %08x/%08x/%08x\n",
           s.state,s.setting.bytes[0],s.setting.bytes[1],s.setting.bytes[2],a,b,c);
    wipe(&s,sizeof(s));
    return ok;
}

// Require all records structurally valid, and reject any OTHER BSSID whose
// reported SSID exactly matches this trial. No raw identifiers are displayed.
static bool no_other_match(const ScanSummary *scan,const u8 parent_ssid[32]) {
    unsigned target_hits=0;
    const u8 *target=scan_bssid(scan);
    if(!target) return false;
    size_t end=word(scan_data+4);
    for(size_t p=12;p<end;p+=word(scan_data+p)) {
        const size_t size=word(scan_data+p);
        const u8 *record=scan_data+p+4;
        if(size<47 || record[10]>32) return false;
        const u8 *id=scan_bssid(&(ScanSummary){.record=record,.record_size=size-4});
        if(!id) return false;
        if(!memcmp(id,target,6)) {
            if(++target_hits>1 || record!=scan->record) return false;
        } else if((record[10]==32 && !memcmp(parent_ssid,record+11,32)) || (record[10]==1 && record[11]==0x25)) return false;
    }
    return target_hits==1;
}
static int scan_room(Service *comm,Observation *obs,u8 parent_ssid[32],unsigned *field_len) {
    int outcome=-1;
    if(!request_scan()) return -1;
    Result rc=serviceDispatch(comm,63,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{scan_data,sizeof(scan_data)}});
    ScanSummary scan;
    SsidScanReport sr;
    if(R_FAILED(rc) || !parse_scan(scan_data,sizeof(scan_data),&scan)) {
        report("Scan result %08x invalid.\n",rc);
        goto done;
    }
    report("Scan: records %u MKDS rooms %u\n",scan.records,scan.rooms);
    if(!scan.rooms) { outcome=0; goto done; }
    if(!observe_station(obs,&scan,true) || !room_ssid_report(&scan,&sr) ||
       !obs->channel || obs->channel>13) {
        report("Ambiguous, changed or invalid room.\n");
        goto done;
    }
    // Parent probe/association identity for this observed TGID. No player name.
    // Blank suffix deliberately distinguishes this from the prior guest trial.
    const u16 tgid=read16(obs->identity);
    mkds_parent_ssid(parent_ssid,tgid);
    if(!(tgid&0x8000) || !no_other_match(&scan,parent_ssid)) {
        report("Parent identity / unique network guard failed.\n");
        goto done;
    }
    // The processed result is usually empty. A one-byte '%' or a matching
    // binary prefix is compatible with the known room; anything else is
    // unexplained and a reason to stop, not to try a different network.
    if(sr.length && !(sr.length==1 && scan.record[11]==0x25) && !sr.prefix8) {
        report("Unexpected scan SSID field; no JOIN.\n");
        goto done;
    }
    if(obs->samples==2 && sr.length!=*field_len) {
        report("Scan field changed between observations.\n");
        goto done;
    }
    *field_len=sr.length;
    report("Target channel %u, scan field %u bytes, exact parent %u, samples %u/2\n",
           obs->channel,sr.length,(unsigned)(sr.length==32 && !memcmp(parent_ssid,scan.record+11,32)),obs->samples);
    outcome=1;
done:
    wipe(scan_data,sizeof(scan_data));
    return outcome;
}
static bool focus_ok(void) {
    return appletMainLoop() && appletGetFocusState()==AppletFocusState_InFocus;
}

static u8 cache_nifm_rows[CacheNifmMax][CacheNifmSize];
static Result cache_query(Service *g,unsigned cmd,u32 *n) {
    memset(cache_nifm_rows,0,sizeof(cache_nifm_rows));
    *n=0;
    if(cmd==47) {
        const u32 flags=0;
        return serviceDispatchInOut(g,47,flags,*n,
            .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
            .buffers={{cache_nifm_rows,sizeof(cache_nifm_rows)}});
    }
    return serviceDispatchOut(g,35,*n,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{cache_nifm_rows,sizeof(cache_nifm_rows)}});
}
static bool cache_safe(PadState *pad,Service *comm,const Observation *obs,
                       const WifiStatus *baseline,bool post) {
    if(!focus_ok()) return false;
    padUpdate(pad);
    if(padGetButtonsDown(pad)&(HidNpadButton_B|HidNpadButton_Plus)) return false;
    WlanSnapshot s;
    Result a,b,c;
    bool ok=wlan_read(comm,&s,&a,&b,&c);
    bool linked=ok && station_link(&s);
    bool original=linked && !memcmp(s.bssid,baseline->bssid,6);
    bool target=linked && !memcmp(s.bssid,obs->bssid,6);
    wipe(&s,sizeof(s));
    return R_SUCCEEDED(a) && (post ? (!linked || original || target) : original);
}
static int cache_display_length(bool valid,const CacheName *m) {
    return !valid ? -1 : !m->hits ? -2 : (int)m->length;
}
static void cache_report(const char *label,const ParentCache *s) {
    report("Cache %s W/47/35 len %d/%d/%d exact %u/%u/%u room %u\n",label,
           cache_display_length(s->wlan_ok,&s->wlan),
           cache_display_length(s->n47_ok,&s->n47),
           cache_display_length(s->n35_ok,&s->n35),
           (unsigned)(s->wlan_ok && s->wlan.exact),(unsigned)(s->n47_ok && s->n47.exact),
           (unsigned)(s->n35_ok && s->n35.exact),(unsigned)(s->wlan_ok && s->room_same));
    if(s->wlan.foreign_match || s->n47.foreign_match || s->n35.foreign_match)
        report("Foreign cache match. No inference / no submit.\n");
}
// Read only the three existing cache getters in this order; never submit a
// new scan after the initial two stable room observations.
static bool cache_snapshot(const char *label,PadState *pad,Service *g,Service *comm,
                          const Observation *obs,const WifiStatus *baseline,
                          const u8 expected[32],bool post,ParentCache *out,unsigned long long *read_done) {
    *out=(ParentCache){0};
    unsigned long long started=ms();
    if(!cache_safe(pad,comm,obs,baseline,post)) goto done;
    Result rc=serviceDispatch(comm,63,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{scan_data,sizeof(scan_data)}});
    ScanSummary scan;
    out->wlan_ok=R_SUCCEEDED(rc) && cache_wlan(scan_data,sizeof(scan_data),obs->bssid,expected,&scan,&out->wlan);
    if(!out->wlan_ok || ms()-started>=1000) goto done;
    RadioInfo radio;
    unsigned tags=0;
    const u8 *id=scan_bssid(&scan);
    out->room_same=scan.rooms==1 && scan.first && id && !memcmp(id,obs->bssid,6) &&
        inspect_elements(scan.record,scan.record_size,&tags,NULL)==1 &&
        !memcmp(obs->identity,scan.first+8,2) && !memcmp(obs->identity+2,scan.first+16,20) &&
        radio_info(&scan,&radio) && radio.parent_rates_ok && radio.channel==obs->channel;
    if(!cache_safe(pad,comm,obs,baseline,post)) { out->wlan_ok=false; goto done; }
    u32 count=0;
    rc=cache_query(g,47,&count);
    out->n47_ok=R_SUCCEEDED(rc) && cache_nifm(&cache_nifm_rows[0][0],count,scan_data,
                                    baseline->bssid,obs->bssid,expected,&out->n47);
    wipe(cache_nifm_rows,sizeof(cache_nifm_rows));
    if(R_FAILED(rc) || ms()-started>=1000) goto done;
    if(!cache_safe(pad,comm,obs,baseline,post)) { out->wlan_ok=false; goto done; }
    rc=cache_query(g,35,&count);
    out->n35_ok=R_SUCCEEDED(rc) && cache_nifm(&cache_nifm_rows[0][0],count,scan_data,
                                    baseline->bssid,obs->bssid,expected,&out->n35);
    if(ms()-started>=1000 || !cache_safe(pad,comm,obs,baseline,post)) out->wlan_ok=false;
done:
    wipe(scan_data,sizeof(scan_data)); wipe(cache_nifm_rows,sizeof(cache_nifm_rows));
    if(read_done) *read_done=ms();
    cache_report(label,out);
    return cache_unambiguous(out);
}

static bool confirmation(PadState *pad) {
    report("Only if this is YOUR open DS room:\nA confirm ONE JOIN probe; B or + stops.\nWi-Fi may disconnect briefly. 12s max.\n");
    unsigned long long start=ms();
    while(ms()-start<10000 && focus_ok()) {
        padUpdate(pad);
        u64 down=padGetButtonsDown(pad);
        if(down&(HidNpadButton_B|HidNpadButton_Plus)) return false;
        if(down&HidNpadButton_A) return true;
        svcSleepThread(20000000);
    }
    return false;
}
static bool profile_exact(const NifmSfNetworkProfileData *p,const NifmSfNetworkProfileData *in,
                          const Uuid *id) {
    return !memcmp(&p->uuid,id,sizeof(*id)) &&
           !memcmp(p->network_name,in->network_name,sizeof(in->network_name)) &&
           p->unk_x112==ProfileTemporary && p->unk_x113==InterfaceWifi &&
           !p->unk_x114 && !p->unk_x115 && p->wireless_setting_data.unk_x21==1 &&
           p->wireless_setting_data.unk_x22==AuthOpen &&
           p->wireless_setting_data.unk_x23==EncNone &&
           zero_bytes(p->wireless_setting_data.passphrase,sizeof(p->wireless_setting_data.passphrase)) &&
           p->wireless_setting_data.ssid_len==32 &&
           !memcmp(p->wireless_setting_data.ssid,in->wireless_setting_data.ssid,32);
}

static bool wait_join(PadState *pad,Service *g,Service *comm,NifmRequest *req,
                      const Observation *obs,const WifiStatus *baseline,
                      unsigned long long start,Result pre_result,const u8 expected[32],
                      ParentCache *after_cache,bool *post_sampled) {
    unsigned matches=0,samples=0;
    const char *why="timeout";
    Result state_rc=0,result_rc=0,wlan_rc=0,mode_rc=0,status_rc=0,ap_rc=0;
    u32 state=0,first_state=0;
    Result first_result=0;
    unsigned long long first_sample=~0ULL,first_event=~0ULL,terminal=~0ULL;
    WlanSnapshot s={0};
    bool target=false,changed=false;
    bool post_allowed=false;
    *post_sampled=false;
    Result er=eventWait(&req->event_request_state,0);
    if(R_SUCCEEDED(er)) first_event=ms()-start;
    else if(er!=KERNELRESULT(TimedOut)) { why="event wait failed"; goto done; }
    while(ms()-start<12000) {
        if(!focus_ok()) { why="focus lost"; break; }
        padUpdate(pad);
        if(padGetButtonsDown(pad)&(HidNpadButton_B|HidNpadButton_Plus)) { why="user stop"; break; }
        state_rc=serviceDispatchOut(&req->s,0,state);
        result_rc=serviceDispatch(&req->s,1);
        const unsigned long long observed=ms()-start;
        if(!samples) { first_sample=observed; first_state=state; first_result=result_rc; }
        ++samples;
        if(R_FAILED(state_rc)) { why="state query failed"; break; }
        changed|=state!=NifmRequestState_Unknown1 || result_rc!=pre_result;
        bool read_ok=wlan_read(comm,&s,&wlan_rc,&mode_rc,&status_rc);
        if(R_FAILED(wlan_rc)) { why="WLAN state query failed"; break; }
        // While detaching or connecting, status/mode may be unavailable.
        bool station=read_ok && station_link(&s);
        bool ds=station && !memcmp(s.bssid,obs->bssid,6);
        bool original=station && !memcmp(s.bssid,baseline->bssid,6);
        if(station && !original && !ds) { why="unexpected other BSSID"; break; }
        if(ds) {
            u8 actual[6]={0};
            ap_rc=current_ap(g,actual);
            bool consistent=R_FAILED(ap_rc) || !memcmp(actual,obs->bssid,6);
            wipe(actual,sizeof(actual));
            if(consistent && ++matches==2) { target=true; post_allowed=true; why="target linked"; break; }
            if(!consistent) matches=0;
        } else matches=0;
        // A pre-existing failure is ambiguous without a new state event or
        // change to state/result. Never force a 500 ms observation floor.
        if(!ds && state==NifmRequestState_Unknown1 && R_FAILED(result_rc) &&
           (changed || first_event!=~0ULL)) {
            terminal=observed; post_allowed=result_rc==0x8986e;
            why=post_allowed?"request returned error":"unexpected request error"; break;
        }
        er=eventWait(&req->event_request_state,50000000);
        if(R_SUCCEEDED(er)) { if(first_event==~0ULL) first_event=ms()-start; }
        else if(er!=KERNELRESULT(TimedOut)) { why="event wait failed"; break; }
    }
done:
    // Observe the cache before UI output and cancellation; no new scan.
    if(post_allowed) {
        unsigned long long read_start=ms()-start,read_done=0;
        *post_sampled=true;
        (void)cache_snapshot("post",pad,g,comm,obs,baseline,expected,true,after_cache,&read_done);
        report("Post cache reads +%llu..%llu ms from Submit\n",read_start,read_done-start);
        if(terminal!=~0ULL) report("Terminal to cache start %llu ms\n",read_start-terminal);
    }
    if(first_sample!=~0ULL) report("First sample +%llu ms state %u result %08x\n",first_sample,first_state,first_result);
    if(first_event!=~0ULL) report("First state event observed +%llu ms\n",first_event);
    else report("No new state event observed.\n");
    if(terminal!=~0ULL) report("First attributable terminal error observed +%llu ms\n",terminal);
    report("Observation %s (%llu ms, %u samples)\n",why,ms()-start,samples);
    report("Final req state %u rc %08x result %08x\n",state,state_rc,result_rc);
    report("WLAN state %u profile %u %u %u rc %08x/%08x/%08x\n",
           s.state,s.setting.bytes[0],s.setting.bytes[1],s.setting.bytes[2],wlan_rc,mode_rc,status_rc);
    if(target) report("PASS: WLAN-reported DS association twice.\nNIFM AP corroboration rc %08x. Not a game lobby.\n",ap_rc);
    else report("No target association observed. Not RF evidence.\n");
    wipe(&s,sizeof(s));
    return target;
}

static void trial(PadState *pad) {
    Service *g=nifmGetServiceSession_GeneralService();
    SavedIds before={0},after={0};
    WifiStatus wifi_before={0},wifi_after={0};
    NifmSfNetworkProfileData input={0},readback={0};
    Uuid choose={0},created={0};
    Service creator={0},comm={0},temporary={0};
    NifmRequest req={0};
    Observation obs={0};
    ParentCache before_cache={0},pre_cache={0},after_cache={0};
    u8 parent_ssid[32]={0};
    u16 mtu=0;
    unsigned field_len=0;
    bool created_ok=false,owned=false,request_open=false,submit_attempted=false;
    bool target=false,absent=false,wifi_same=false,user_same=false;
    Result missing=0;
    if(!current_wifi(g,&wifi_before) || !read_saved_ids(g,&before) ||
       !default_mtu(g,&mtu) || !unique_uuid(&before,&choose)) {
        report("No connected baseline/profile preflight.\n"); goto cleanup;
    }
    Result rc=smGetService(&creator,"wlan");
    if(R_SUCCEEDED(rc)) rc=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
    if(R_FAILED(rc) || !normal_baseline(&comm,&wifi_before)) {
        report("WLAN baseline unavailable %08x. No trial.\n",rc); goto cleanup;
    }
    for(unsigned n=1;n<=6 && obs.samples<2;++n) {
        if(!focus_ok()) goto cleanup;
        padUpdate(pad);
        if(padGetButtonsDown(pad)&(HidNpadButton_B|HidNpadButton_Plus)) goto cleanup;
        if(n>1) svcSleepThread(1100000000);
        if(scan_room(&comm,&obs,parent_ssid,&field_len)<0) goto cleanup;
    }
    if(obs.samples!=2 || !memcmp(obs.bssid,wifi_before.bssid,6)) {
        report("No distinct stable DS room. No trial.\n"); goto cleanup;
    }
    report("Unique observed DS vs generated 32-byte parent (zero suffix).\nNIFM cannot pin that BSSID. Test selection only.\n");
    if(!confirmation(pad)) { report("No confirmation.\n"); goto cleanup; }
    if(!current_wifi(g,&wifi_after) || wifi_after.ip!=wifi_before.ip ||
       memcmp(wifi_after.bssid,wifi_before.bssid,6) || !focus_ok()) {
        report("Baseline changed. No trial.\n"); goto cleanup;
    }
    if(!cache_snapshot("before",pad,g,&comm,&obs,&wifi_before,parent_ssid,false,&before_cache,NULL) ||
       !cache_pre_empty(&before_cache)) {
        report("Initial cache not all empty/unique; no request.\n"); goto cleanup;
    }
    missing=read_profile(g,choose,&readback);
    report("Synthetic pre-create lookup %08x\n",missing);
    wipe(&readback,sizeof(readback));
    if(missing!=0x2d06e) { report("Expected absent result not confirmed. No trial.\n"); goto cleanup; }
    make_profile(&input,&choose,mtu,parent_ssid);
    rc=serviceDispatchOut(g,14,created,
        .buffer_attrs={SfBufferAttr_In | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{&input,sizeof(input)}},
        .out_num_objects=1,.out_objects=&temporary);
    report("Create temporary %08x\n",rc);
    if(R_FAILED(rc)) goto teardown;
    created_ok=true;
    if(!serviceIsActive(&temporary) || zero_bytes(&created,sizeof(created)) ||
       contains(&before,&created)) { report("Bad temporary object/UUID. No submit.\n"); goto teardown; }
    rc=read_profile(g,created,&readback);
    owned=R_SUCCEEDED(rc) && !memcmp(&readback.uuid,&created,sizeof(created)) &&
          !memcmp(readback.network_name,input.network_name,sizeof(input.network_name));
    bool exact=owned && profile_exact(&readback,&input,&created);
    report("Read temporary %08x exact parent+flags %u\n",rc,(unsigned)exact);
    if(owned) report("NonBroadcast raw flag %u (required 1)\n",readback.wireless_setting_data.unk_x21);
    wipe(&readback,sizeof(readback));
    if(!exact || !focus_ok()) goto teardown;
    rc=nifmCreateRequest(&req,true);
    report("Create ordinary request %08x\n",rc);
    if(R_FAILED(rc)) goto teardown;
    request_open=true;
    u32 state=0;
    rc=serviceDispatchOut(&req.s,0,state);
    report("Fresh request state %u (%08x)\n",state,rc);
    if(R_FAILED(rc) || state!=NifmRequestState_Unknown1) goto teardown;
    rc=serviceDispatchIn(&req.s,9,created);
    report("SetNetworkProfileId %08x\n",rc);
    if(R_FAILED(rc) || !focus_ok()) goto teardown;
    if(!cache_snapshot("preSubmit",pad,g,&comm,&obs,&wifi_before,parent_ssid,false,&pre_cache,NULL) ||
       !cache_pre_empty(&pre_cache)) {
        report("Cache changed before Submit or unconfirmed; no request.\n"); goto teardown;
    }
    if(!current_wifi(g,&wifi_after) || wifi_after.ip!=wifi_before.ip ||
       memcmp(wifi_after.bssid,wifi_before.bssid,6) || !focus_ok()) goto teardown;
    // Drain any creation-time state signal from our autoclear event only.
    Result er=eventWait(&req.event_request_state,0);
    if(R_SUCCEEDED(er)) er=eventWait(&req.event_request_state,0);
    if(er!=KERNELRESULT(TimedOut)) { report("Fresh event not quiescent; no request.\n"); goto teardown; }
    rc=serviceDispatchOut(&req.s,0,state);
    if(R_FAILED(rc) || state!=NifmRequestState_Unknown1) goto teardown;
    Result pre_result=serviceDispatch(&req.s,1);
    report("PreSubmit state %u result %08x\n",state,pre_result);
    // Capture actual IPC result and monotonic observation timing; no wrapper delay.
    bool post_sampled=false;
    if(eventWait(&req.event_request_state,0)!=KERNELRESULT(TimedOut)) {
        report("State event changed before Submit; no request.\n"); goto teardown;
    }
    const unsigned long long start=ms();
    submit_attempted=true;
    rc=serviceDispatch(&req.s,4);
    const unsigned long long submitted=ms()-start;
    if(R_SUCCEEDED(rc)) target=wait_join(pad,g,&comm,&req,&obs,&wifi_before,start,pre_result,
                                        parent_ssid,&after_cache,&post_sampled);
    report("Submit %08x returned +%llu ms\n",rc,submitted);
    if(post_sampled) {
        if(cache_positive(&before_cache,&pre_cache,&after_cache))
            report("Observed target exact32 cache appearance. Not RF / association proof.\n");
        else report("No confirmed exact32 cache appearance; probe unknown.\n");
    }
teardown:
    if(request_open) {
        if(submit_attempted) report("Cancel %08x\n",nifmRequestCancel(&req));
        nifmRequestClose(&req);
    }
    serviceClose(&temporary);
    if(owned) {
        rc=read_profile(g,created,&readback);
        absent=rc==missing;
        report("Post-close lookup %08x same absent %u\n",rc,(unsigned)absent);
        wipe(&readback,sizeof(readback));
    } else if(created_ok) report("Own temporary lifetime not verified.\n");
    user_same=read_saved_ids(g,&after) && same_ids(&before,&after);
    report("Saved user UUID set unchanged %u\n",(unsigned)user_same);
    // Allow normal Wi-Fi to restore automatically; no saved profile selection
    // or settings mutation and no manual reconnect commands.
    const unsigned long long stop=ms()+30000;
    do {
        wifi_same=current_wifi(g,&wifi_after) && wifi_before.ip==wifi_after.ip &&
                  !memcmp(wifi_before.bssid,wifi_after.bssid,6);
        if(wifi_same) break;
        if(!appletMainLoop()) break;
        svcSleepThread(250000000);
    } while(ms()<stop);
    report("Original Wi-Fi BSSID + IP restored %u\n",(unsigned)wifi_same);
    if(target && absent && user_same && wifi_same) report("PASS bounded WLAN JOIN + cleanup.\n");
    else if(!target) report("No observed target JOIN. No retry.\n");
    else report("Target linked; cleanup not fully confirmed.\n");
    if(!wifi_same || !user_same || (created_ok && !absent))
        report("Stop; check normal Wi-Fi. Reboot if needed.\n");
cleanup:
    serviceClose(&comm);
    serviceClose(&creator);
    wipe(&before,sizeof(before)); wipe(&after,sizeof(after));
    wipe(&input,sizeof(input)); wipe(&readback,sizeof(readback));
    wipe(&choose,sizeof(choose)); wipe(&created,sizeof(created));
    wipe(&wifi_before,sizeof(wifi_before)); wipe(&wifi_after,sizeof(wifi_after));
    wipe(&obs,sizeof(obs)); wipe(parent_ssid,sizeof(parent_ssid));
    wipe(basic,sizeof(basic)); wipe(scan_data,sizeof(scan_data)); wipe(cache_nifm_rows,sizeof(cache_nifm_rows));
}
int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    bool supported=hosversionGet()==MAKEHOSVERSION(22,1,0);
    Result rc=supported?nifmInitialize(NifmServiceType_User):1;
    bool initialized=supported && R_SUCCEEDED(rc),ready=initialized;
    report("NiFiParentCacheCheck 0.1  A own DS  + exit\n");
    if(ready) report("Open only your DS Create Group.\nAfter 2 scans: cached reads only, one JOIN.\nLen -1 invalid, -2 absent. Wi-Fi may disconnect.\n");
    else report("Requires Horizon 22.1.0 user NIFM %08x\n",rc);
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
    if(initialized) nifmExit();
    consoleExit(NULL);
    return 0;
}