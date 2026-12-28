// Isolate the Switch's host lifecycle from DS protocol experiments.
// LP2P has its own tags. Test a separate WLAN tag only on our temporary group.
#include <switch.h>
#include <string.h>
#include "room.h"

extern void report(const char *, ...);
extern unsigned long long ms(void);
extern void radio_status(void);

static Result prepare_group(Lp2pGroupInfo *info) {
    u8 key[32];
    Result rc=csrngInitialize();
    if (R_FAILED(rc)) return rc;
    rc=csrngGetRandomBytes(key,sizeof(key));
    csrngExit();
    if (R_FAILED(rc)) return rc;
    lp2pCreateGroupInfo(info);
    lp2pGroupInfoSetServiceName(info,"NiFiTest");
    lp2pGroupInfoSetFrequencyChannel(info,24,1);
    lp2pGroupInfoSetMemberCountMax(info,1);
    info->security_type=2;
    info->static_aes_key_index=1;
    lp2pGroupInfoSetPresharedKey(info,key,sizeof(key));
    return 0;
}

Result add_room_ie(Service *comm, u8 suffix, u32 frame, u32 *out_id, u16 tgid) {
    RoomFields room={.name={'N',0,'i',0,'F',0,'i',0,'T',0,'e',0,'s',0,'t'},
                     .tgid=tgid,.language=1};
    u8 tag[ROOM_IE_BYTES];
    // Single synthetic sample for discovery only. No synchronized clock.
    if (suffix=='6') {
        // A new, non-identifying label distinguishes a real sighting from
        // an old menu entry. Only the operator can reveal it after the trial.
        unsigned code=(tgid & 0x7fff)%10000;
        room.name[8]='-';
        for (int i=16; i>=10; i-=2) {
            room.name[i]='0'+code%10;
            code/=10;
        }
    } else room.name[16]=suffix;
    model_room_timing(&room,ms()*1000,0);
    if (!encode_room(tag,&room)) return 1;
    // Horizon 22.1.0 WLAN 50 copies the first three input bytes as the OUI.
    // Keep DD and length for local IE comparisons only, never inside this payload.
    return serviceDispatchInOut(comm,50,frame,*out_id,
        .buffer_attrs={SfBufferAttr_In | SfBufferAttr_HipcMapAlias},
        .buffers={{tag+2,sizeof(tag)-2}});
}

// Hypothesis: the public WLAN service retained the older AddIe ABI and
// Broadcom's beacon flag. Success is NOT proof of an over-air beacon.
void tag_test(unsigned trial) {
    if (!hosversionAtLeast(22,1,0) || hosversionAtLeast(22,2,0)) return;
    u16 tgid=0x8000|(ms()&0x7fff);
    Service creator={0}, comm={0};
    Result rc=smGetService(&creator,"wlan");
    if (R_FAILED(rc)) { report("WLAN unavailable %08x\n",rc); return; }
    rc=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
    if (R_SUCCEEDED(rc)) {
        // Candidate Broadcom selectors. Horizon semantics are unverified.
        const u32 selectors[]={0,2,3,1,1};
        unsigned repeats=trial==3 ? 15 : trial ? 1 : 2;
        for (unsigned i=0; i<repeats; i++) {
            u32 frame=trial ? selectors[trial] : i;
            u32 id=0;
            u8 suffix=trial ? '0'+trial : 'A'+frame;
            if (!trial) tgid=0x8000|(ms()&0x7fff);
            rc=add_room_ie(&comm,suffix,frame,&id,tgid);
            if (!i || !trial || R_FAILED(rc)) report("NiFiTest%c selector %u add %08x\n",suffix,frame,rc);
            if (R_SUCCEEDED(rc)) {
                svcSleepThread(trial==3 ? 1000000000LL : 15000000000LL);
                rc=serviceDispatchIn(&comm,51,id);
                if (i+1==repeats || !trial || R_FAILED(rc)) report("Vendor IE delete %08x\n",rc);
                if (R_FAILED(rc)) break;
            } else if (trial) break;
        }
        serviceClose(&comm);
    } else report("WLAN session error %08x\n",rc);
    serviceClose(&creator);
}

void host_test(void) {
    Lp2pGroupInfo info={0};
    Result rc=prepare_group(&info);
    if (R_FAILED(rc)) { report("Group setup error %08x\n",rc); return; }
    report("Temporary LP2P host. No DS connection support.\n");
    radio_status();
    rc=lp2pInitialize(Lp2pServiceType_App);
    report("lp2p:app init %08x\n",rc);
    if (R_FAILED(rc)) return;
    u8 role=255;
    rc=lp2pGetRole(&role);
    report("Initial role %08x %u\n",rc,role);
    if (R_SUCCEEDED(rc) && role==0) {
        rc=lp2pCreateGroup(&info);
        report("Create group %08x\n",rc);
        if (R_SUCCEEDED(rc)) {
            unsigned long long start=ms();
            bool checked=false;
            while (ms()-start<8000) {
                svcSleepThread(200000000);
                rc=lp2pGetRole(&role);
                if (R_FAILED(rc)) { report("Role error %08x\n",rc); break; }
                if (role==1 && !checked) {
                    Lp2pGroupInfo active={0};
                    rc=lp2pGetGroupInfo(&active);
                    report("Owner after %llu ms, info %08x, band %u channel %d security %u\n",
                           ms()-start,rc,active.frequency,active.channel,active.security_type);
                    radio_status();
                    if (R_SUCCEEDED(rc) && active.frequency==24 && active.channel==1 &&
                        active.security_type==2 && !memcmp(active.service_name,"NiFiTest",8))
                        tag_test(0);
                    checked=true;
                }
            }
            report("Last role %u  network status %08x\n",role,lp2pGetNetworkInterfaceLastError());
            rc=lp2pDestroyGroup();
            report("Destroy group %08x\n",rc);
            rc=lp2pGetRole(&role);
            report("Final role %08x %u\n",rc,role);
        }
    }
    lp2pExit();
    report("LP2P session closed.\n");
    radio_status();
}
