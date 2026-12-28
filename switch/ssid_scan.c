// Read-only scan diagnostic. No NiFi broadcast, JOIN, profiles or file writes.
#include <switch.h>
#include <stdio.h>
#include "observe.h"
#include "ssid_scan.h"

static uint8_t data[65536] __attribute__((aligned(4096)));
static unsigned long long ms(void) { return armTicksToNs(armGetSystemTick())/1000000; }
#define report(...) do { printf(__VA_ARGS__); consoleUpdate(NULL); } while (0)
#include "request_scan.h"

static int snapshot(void) {
    if (!request_scan()) return -1;
    int outcome=-1;
    Service creator={0},comm={0};
    Result rc=smGetService(&creator,"wlan");
    if (R_SUCCEEDED(rc)) rc=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
    if (R_SUCCEEDED(rc)) rc=serviceDispatch(&comm,63,
        .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
        .buffers={{data,sizeof(data)}});
    serviceClose(&comm);
    serviceClose(&creator);

    ScanSummary scan;
    Observation temporary={0};
    SsidScanReport result;
    if (R_FAILED(rc) || !parse_scan(data,sizeof(data),&scan)) {
        report("Scan snapshot unavailable %08x\n",rc);
    } else {
        report("Records %u  MKDS rooms %u\n",scan.records,scan.rooms);
        if (!scan.rooms) { outcome=0; report("No room in this scan.\n"); }
        else if (!observe_station(&temporary,&scan,true) ||
                 !room_ssid_report(&scan,&result)) {
            report("Ambiguous/invalid room or SSID field. No result.\n");
        } else {
            report("WLAN scan SSID field, not raw over-air IE:\n");
            report("Length: %u bytes\n",result.length);
            report("Parent prefix (first 8 bytes): %s\n",result.prefix8?"YES":"NO");
            report("32-byte room prefix match: %s\n",result.room32?"YES":"NO");
            report("Exact parent identity (32 bytes): %s\n",result.exact32?"YES":"NO");
            report("Nonempty field all zeros: %s\n",result.all_zero?"YES":"NO");
            report("Ordinary OS scan; no JOIN.\n");
            outcome=1;
        }
    }
    wipe_scan(&temporary,sizeof(temporary));
    wipe_scan(data,sizeof(data));
    return outcome;
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    bool supported=hosversionGet()==MAKEHOSVERSION(22,1,0);
    Result rc=supported?nifmInitialize(NifmServiceType_User):1;
    bool ready=supported && R_SUCCEEDED(rc);
    report("NiFiSsidScan 0.1.1  A scan (up to 6)  + exit\n");
    if (ready) report("Leave the DS Normal Mode group open.\nNo data saved, no connection or room broadcast.\n");
    else report("Requires Horizon 22.1.0, NIFM result %08x\n",rc);
    while (appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if (down&HidNpadButton_Plus) break;
        if (ready && (down&HidNpadButton_A)) {
            int outcome=0;
            for (unsigned attempt=1; attempt<=6 && outcome==0; ++attempt) {
                if (attempt>1) svcSleepThread(1100000000);
                if (!appletMainLoop()) { outcome=-1; break; }
                consoleClear();
                report("NiFiSsidScan 0.1.1  scan %u/6  + exit\n",attempt);
                outcome=snapshot();
            }
            if (outcome==0) report("No room after six scans. A retries.\n");
        }
    }
    wipe_scan(data,sizeof(data));
    if (ready) nifmExit();
    consoleExit(NULL);
    return 0;
}
