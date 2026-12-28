#include <switch.h>
#include <stdio.h>
#include "observe.h"

static uint8_t data[65536] __attribute__((aligned(4096)));
static unsigned long long ms(void) { return armTicksToNs(armGetSystemTick())/1000000; }
#define report(...) do { printf(__VA_ARGS__); consoleUpdate(NULL); } while (0)
#include "request_scan.h"

static int snapshot(Observation *obs,bool during) {
    if (!request_scan()) return -1;
    Service creator={0},comm={0};
    Result rc=smGetService(&creator,"wlan");
    if (R_SUCCEEDED(rc)) rc=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
    if (R_SUCCEEDED(rc)) rc=serviceDispatch(&comm,63,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{data,sizeof(data)}});
    serviceClose(&comm);
    serviceClose(&creator);
    ScanSummary s;
    bool ok=R_SUCCEEDED(rc) && parse_scan(data,sizeof(data),&s);
    if (ok) {
        report("Records %u   Nintendo tags %u   MKDS groups %u\n",s.records,s.nintendo,s.rooms);
        ok=s.records && ((during && !s.rooms) || observe_station(obs,&s,during));
        if (ok && during && obs->samples==2) {
            ok=preview_join(obs,&s);
            if (ok) report("Channel %u   Guest ID 32 bytes   Command 84 bytes   Dry run only\n",obs->channel);
            else report("Guest identity, radio or command check failed.\n");
        }
    } else report("WLAN snapshot unavailable %08x\n",rc);
    wipe_scan(data,sizeof(data));
    return ok ? (!during || s.rooms ? 1 : 0) : -1;
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    Observation obs={0};
    const char *steps[]={"Keep DS group closed","Open DS group and leave it waiting","Close DS group"};
    unsigned stage=0;
    Result rc=nifmInitialize(NifmServiceType_User);
    report("NiFiScan 0.49   Normal Mode   + exit   B reset\n");
    if (R_FAILED(rc)) report("NIFM unavailable %08x\n",rc);
    else report("%s. Press A for baseline.\n",steps[0]);
    while (appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if (down&HidNpadButton_Plus) break;
        if (R_FAILED(rc)) continue;
        if (down&HidNpadButton_B) {
            wipe_scan(&obs,sizeof(obs));
            stage=0;
            consoleClear();
            report("%s. Press A for baseline.\n",steps[0]);
        } else if (stage<3 && (down&HidNpadButton_A)) {
            bool ok=false;
            if (stage==1) {
                for (unsigned i=0;i<6 && !ok;i++) {
                    if (i) svcSleepThread(1100000000);
                    if (snapshot(&obs,true)<0) break;
                    ok=obs.samples==2;
                }
            } else ok=snapshot(&obs,false)==1;
            if (!ok) {
                report("FAIL stage %u: missing, ambiguous, stale or invalid scan. B resets.\n",stage+1);
                stage=3;
            } else if (++stage==3) {
                report("PASS   stable BSSID, channel, room and 20-byte name, changing timing.\n");
            } else report("Stage %u OK. %s. Press A.\n",stage,steps[stage]);
            if (stage>=2) wipe_scan(&obs,sizeof(obs));
        }
    }
    wipe_scan(&obs,sizeof(obs));
    if (R_SUCCEEDED(rc)) nifmExit();
    consoleExit(NULL);
    return 0;
}
