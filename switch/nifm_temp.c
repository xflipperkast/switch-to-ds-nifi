// Horizon 22.1.0 temporary-profile storage check. Never connect, submit,
// persist, modify/delete a saved profile, or use a privileged NIFM service.
// ABI: v1476396108 IGeneralService 7, 8, 14, 27 and 36. Compact fields
// follow the public libnx network profile converter and documented enums.
#include <switch.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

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
static void make_profile(NifmSfNetworkProfileData *p,const Uuid *id,u16 mtu) {
    *p=(NifmSfNetworkProfileData){0};
    p->uuid=*id;
    // Unique local label; not a player's identity. No credentials in this profile.
    static const char prefix[]="NiFiTempCheck-";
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
    p->wireless_setting_data.unk_x21=0; // no hidden-SSID request
    p->wireless_setting_data.unk_x22=AuthOpen;
    p->wireless_setting_data.unk_x23=EncNone;
    static const u8 ssid[32]={0x25,0,0,0,0x52,0x81,0,0,'N',0,'I',0,'F',0,'I',0,
                             'T',0,'E',0,'S',0,'T',0,[31]=0xa5};
    p->wireless_setting_data.ssid_len=sizeof(ssid);
    memcpy(p->wireless_setting_data.ssid,ssid,sizeof(ssid));
}
static Result read_profile(Service *g,Uuid id,NifmSfNetworkProfileData *out) {
    *out=(NifmSfNetworkProfileData){0};
    return serviceDispatchIn(g,8,id,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{out,sizeof(*out)}});
}
static void trial(void) {
    Service *g=nifmGetServiceSession_GeneralService();
    SavedIds before={0},after={0};
    WifiStatus wifi_before={0},wifi_after={0};
    NifmSfNetworkProfileData input={0},readback={0};
    Uuid choose={0},created={0};
    Service temporary={0};
    u16 mtu=0;
    bool owned_readback=false,exact=false,failed_after_close=false,user_same=false,wifi_same=false;
    if(!current_wifi(g,&wifi_before)) { report("Connected Wi-Fi baseline unavailable. No trial.\n"); goto cleanup; }
    if(!read_saved_ids(g,&before) || !default_mtu(g,&mtu) ||
       !unique_uuid(&before,&choose)) { report("Preflight failed. No profile creation.\n"); goto cleanup; }
    // Empirically calibrate the absent-record result using our unique synthetic
    // UUID before creation. Never query any UUID in the saved-profile set.
    Result missing=read_profile(g,choose,&readback);
    report("Synthetic pre-create lookup %08x\n",missing);
    wipe(&readback,sizeof(readback));
    if(R_SUCCEEDED(missing)) { report("Synthetic UUID already exists. No trial.\n"); goto cleanup; }
    make_profile(&input,&choose,mtu);
    report("Preflight OK. Saved user UUID count %d\n",before.count);
    Result create=serviceDispatchOut(g,14,created,
        .buffer_attrs={SfBufferAttr_In | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize},
        .buffers={{&input,sizeof(input)}},
        .out_num_objects=1,.out_objects=&temporary);
    report("Create temporary %08x\n",create);
    if(R_SUCCEEDED(create)) {
        if(!serviceIsActive(&temporary) || zero_bytes(&created,sizeof(created)) ||
           contains(&before,&created)) {
            report("Cannot establish own fresh UUID/object. No profile lookup.\n");
        } else {
            Result first=read_profile(g,created,&readback);
            report("Read temporary %08x\n",first);
            if(R_SUCCEEDED(first)) {
                owned_readback=!memcmp(&readback.uuid,&created,sizeof(created)) &&
                    !memcmp(readback.network_name,input.network_name,sizeof(input.network_name));
                bool temporary_open=readback.unk_x112==ProfileTemporary &&
                    readback.unk_x113==InterfaceWifi && !readback.unk_x114 && !readback.unk_x115 &&
                    !readback.wireless_setting_data.unk_x21 &&
                    readback.wireless_setting_data.unk_x22==AuthOpen &&
                    readback.wireless_setting_data.unk_x23==EncNone &&
                    zero_bytes(readback.wireless_setting_data.passphrase,
                               sizeof(readback.wireless_setting_data.passphrase));
                bool ssid_equal=readback.wireless_setting_data.ssid_len==32 &&
                    !memcmp(readback.wireless_setting_data.ssid,
                            input.wireless_setting_data.ssid,32);
                exact=owned_readback && temporary_open && ssid_equal;
                if(owned_readback) {
                    report("Returned length %u   Exact 32 bytes %u\n",
                        readback.wireless_setting_data.ssid_len,(unsigned)ssid_equal);
                    report("Temporary/open/non-auto configuration %u\n",(unsigned)temporary_open);
                } else report("Returned record did not identify this test profile. Stop.\n");
            }
            wipe(&readback,sizeof(readback));
        }
    }
    // Never call a profile mutator. Close only the object returned by create.
    serviceClose(&temporary);
    if(owned_readback) {
        Result second=read_profile(g,created,&readback);
        failed_after_close=R_FAILED(second) && second==missing;
        report("Lookup after close %08x   Same absent result %u\n",second,(unsigned)failed_after_close);
        wipe(&readback,sizeof(readback));
        if(R_SUCCEEDED(second)) report("Record still readable. Stop; no removal attempted.\n");
        else if(!failed_after_close) report("Different error; cleanup inconclusive.\n");
    } else if(R_SUCCEEDED(create)) report("Post-close lifetime not proven.\n");
    user_same=read_saved_ids(g,&after) && same_ids(&before,&after);
    wifi_same=current_wifi(g,&wifi_after) && wifi_before.ip==wifi_after.ip &&
              !memcmp(wifi_before.bssid,wifi_after.bssid,6);
    report("Saved user UUID set unchanged %u\n",(unsigned)user_same);
    report("Current Wi-Fi BSSID + IP unchanged %u\n",(unsigned)wifi_same);
    if(exact && failed_after_close && user_same && wifi_same)
        report("PASS storage readback and absent lookup.\nNot physical erasure, JOIN or a radio test.\n");
    else report("No full PASS. No retry.\n");
cleanup:
    wipe(&before,sizeof(before)); wipe(&after,sizeof(after));
    wipe(&input,sizeof(input)); wipe(&readback,sizeof(readback));
    wipe(&choose,sizeof(choose)); wipe(&created,sizeof(created));
    wipe(&wifi_before,sizeof(wifi_before)); wipe(&wifi_after,sizeof(wifi_after));
    wipe(basic,sizeof(basic));
}
int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    bool supported=hosversionGet()==MAKEHOSVERSION(22,1,0);
    Result rc=supported?nifmInitialize(NifmServiceType_User):1;
    bool initialized=supported && R_SUCCEEDED(rc), ready=initialized;
    report("NiFiTempCheck 0.1  A one trial  + exit\n");
    if(ready) report("No JOIN, no persist, no saved profile writes.\nTemporary synthetic profile only.\n");
    else report("Requires Horizon 22.1.0 NIFM user %08x\n",rc);
    while(appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if(down&HidNpadButton_Plus) break;
        if(ready && (down&HidNpadButton_A) && appletGetFocusState()==AppletFocusState_InFocus) {
            ready=false;
            trial();
            report("+ exit.\n");
        }
    }
    if(initialized) nifmExit();
    consoleExit(NULL);
    return 0;
}
