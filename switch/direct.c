// Only close a session opened by this process. WLAN v1476396108.
#include <switch.h>
#include <string.h>

extern void report(const char *, ...);
extern void radio_status(void);

typedef struct { u8 bytes[3]; } CommSetting;
_Static_assert(sizeof(CommSetting)==3, "WLAN communication setting width");

#include "bss.h"
#include "guest.h"
#ifdef NIFI_BOUNDARY
#include "boundary.h"
#endif

extern unsigned long long ms(void);
extern Result add_room_ie(Service *,u8,u32,u32 *,u16);
extern void observe_join(Service *,unsigned);

#ifdef NIFI_LOCAL
#include "local_bss.h"
#endif

static void direct_room(Service *comm, CommSetting expected, BssSecurity security, bool synthetic) {
    unsigned trial=security==BssPskCcmp ? 9 : 8;
    if (!bss_ready(comm,expected)) { report("Direct AP not idle.\n"); return; }
    u16 tgid=0x8000|(ms()&0x7fff);
    GuestIdentity identity={.length=32};
    if (synthetic) {
        // Fixed test vector only. Never take input from scan results.
        static const u8 marker[20]={'T',0,'E',0,'S',0,'T',0,0,0,'A',0,'B',0,'C',0,'D',0,'Z',0};
        if (!model_guest(&identity,tgid,marker,sizeof(marker))) return;
    } else mkds_parent_ssid(identity.bytes,tgid);
    u32 id=0;
    report("Trial %u\n",trial);
    Result rc=add_room_ie(comm,'0'+trial,1,&id,tgid);
    report("Register NiFiTest%u %08x\n",trial,rc);
    if (R_FAILED(rc)) return;
    BssReply reply={0};
    rc=start_bss(comm,identity.bytes,security,&reply);
    report("Direct CreateBss %08x\n",rc);
    bool active=R_SUCCEEDED(rc);
    if (active) {
        u16 state=0;
        rc=serviceDispatchOut(comm,30,state);
        report("State %u (%08x), SSID length %u at reply +8\n",state,rc,reply.bytes[8]);
        if (synthetic) {
            const u8 *returned=reply.bytes+9;
            report("Synthetic 32-byte request: exact reply %u, marker in raw field %u\n",
                   (unsigned)model_equal(&identity,returned,reply.bytes[8]),
                   (unsigned)!memcmp(returned+8,identity.bytes+8,20));
            report("Record N9 final two digits independently. Do not select the group.\n");
        } else check_parent_name(&reply,tgid);
        report("Protected AP. A privacy bit in the next beacon can block DS authentication.\n");
        if (R_SUCCEEDED(rc) && state==3) observe_join(comm,trial);
    }
    rc=serviceDispatchIn(comm,51,id);
    report("Remove IE %08x\n",rc);
    if (active) {
        rc=serviceDispatch(comm,91);
        report("DestroyBss %08x\n",rc);
    }
}

#ifdef NIFI_LIVE
#include "live_trial.h"
#endif
typedef enum { SessionOnly, CompareNames, Advertise, PskTrial, SyntheticTrial, CheckLocal, CompareLocal, HoldLocal, LiveJoin, LiveHost } DirectAction;

static void session_test(DirectAction action) {
    bool local=action!=SessionOnly;
    if (hosversionGet()!=MAKEHOSVERSION(22,1,0)) {
        report("Direct test requires Horizon 22.1.0.\n");
        return;
    }
    const CommSetting normal={{1,1,0}};
    // Test 9 uses the local profile observed with the LP2P control.
    // These are new direct WLAN sessions, separate from any LDN group.
    const bool profile_zero=action==PskTrial || action==SyntheticTrial || action==CheckLocal || action==CompareLocal || action==HoldLocal;
    // Measured via ldnOpenStation + WLAN 31. AP mode rejects Connect.
    const CommSetting requested={{action==LiveJoin ? 1 : 2,profile_zero ? 0 : 2,0}};
    CommSetting current={0};
    Service creator={0}, comm={0};
    Result rc=smGetService(&creator,"wlan");
    if (R_FAILED(rc)) { report("WLAN unavailable %08x\n",rc); return; }
    rc=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
    if (R_FAILED(rc)) { report("Communication object %08x\n",rc); goto done; }
    rc=serviceDispatchOut(&comm,31,current);
    u16 state=0;
    if (R_SUCCEEDED(rc)) rc=serviceDispatchOut(&comm,30,state);
    report("Before open state %u profile %02x %02x %02x\n",state,
           current.bytes[0],current.bytes[1],current.bytes[2]);
    if (R_FAILED(rc) || (local ? state!=1 || current.bytes[0]!=0 :
                           memcmp(&current,&normal,sizeof(normal))!=0)) {
        report("Expected profile not confirmed (%08x). Skipping open.\n",rc);
        goto release;
    }
    if (!local) radio_status();
    rc=serviceDispatchIn(&comm,0,requested);
    report("OpenCommunication %02x %02x 00 result %08x\n",requested.bytes[0],requested.bytes[1],rc);
    if (R_SUCCEEDED(rc)) {
#ifdef NIFI_LIVE
        if (action==LiveJoin || action==LiveHost)
            live_trial(&comm,requested,action==LiveHost);
        else
#endif
        if (action==PskTrial || action==SyntheticTrial)
            direct_room(&comm,requested,BssPskCcmp,action==SyntheticTrial);
        else if (action==Advertise) direct_room(&comm,requested,BssSaeCcmp,false);
#ifdef NIFI_BOUNDARY
        else if (action==CompareNames) boundary_host(&comm,requested);
#else
        else if (action==CompareNames) bss_compare(&comm,requested);
#endif
#ifdef NIFI_LOCAL
        else if (action==CheckLocal || action==CompareLocal || action==HoldLocal)
            compare_local(&comm,requested,action!=CheckLocal,action==HoldLocal);
#endif
        else radio_status();
        rc=serviceDispatchIn(&comm,1,requested);
        report("CloseCommunication result %08x\n",rc);
    }
release:
    serviceClose(&comm);
done:
    serviceClose(&creator);
    report("After session release\n");
    radio_status();
}

void direct_test(void) { session_test(SessionOnly); }

// Initialize local communication only to request the radio from NIFM.
// Do not use ldnOpenAccessPoint or ldnCreateNetwork.
static void local_test(DirectAction action) {
    if (hosversionGet()!=MAKEHOSVERSION(22,1,0)) return;
    report("Before local communication\n");
    radio_status();
    Result rc=ldnInitialize(LdnServiceType_User);
    if (R_FAILED(rc)) { report("Local init failed %08x\n",rc); return; }
    session_test(action);
    ldnExit();
    report("After local exit\n");
    radio_status();
}

void profile_test(void) { local_test(CompareNames); }
void direct_host_test(void) { local_test(Advertise); }
void psk_test(void) { local_test(PskTrial); }
void synthetic_test(void) { local_test(SyntheticTrial); }
#ifdef NIFI_LIVE
void live_test(bool host) { local_test(host ? LiveHost : LiveJoin); }
#endif
#ifdef NIFI_LOCAL
void local_probe(bool live) { local_test(live ? CompareLocal : CheckLocal); }
void local_hold_test(void) { local_test(HoldLocal); }
#endif
