// NiFiLocal is a separate opt-in comparison build for the development console.
#include <switch.h>
#include <stdarg.h>
#include <stdio.h>

extern void local_probe(bool live);
extern void local_hold_test(void);
static PadState pad;
static FILE *logfile;
static bool exiting;

unsigned long long ms(void) {
    return armTicksToNs(armGetSystemTick()) / 1000000;
}

void report(const char *fmt, ...) {
    va_list ap;
    va_start(ap,fmt);
    vprintf(fmt,ap);
    va_end(ap);
    if (logfile) {
        fprintf(logfile,"%llu ",ms());
        va_start(ap,fmt);
        vfprintf(logfile,fmt,ap);
        va_end(ap);
        fflush(logfile);
    }
    consoleUpdate(NULL);
}

void radio_status(void) {
    u32 addr=0;
    Result rc=nifmGetCurrentIpAddress(&addr);
    report("NIFM %08x   address present %u\n",rc,!!addr);
}

bool local_continue(void) {
    if (!appletMainLoop()) { exiting=true; return false; }
    padUpdate(&pad);
    return appletGetFocusState()==AppletFocusState_InFocus &&
           !(padGetButtons(&pad) & (HidNpadButton_B|HidNpadButton_Plus));
}

static void menu(void) {
    report("X  Check radio   Y  Stop on join   ZR  Watch one station for 5 s   +  Exit\n");
}

static bool wifi_connected(void) {
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus status=0;
    u32 strength=0, address=0;
    return R_SUCCEEDED(nifmGetInternetConnectionStatus(&type,&strength,&status)) &&
           type==NifmInternetConnectionType_WiFi &&
           status==NifmInternetConnectionStatus_Connected &&
           R_SUCCEEDED(nifmGetCurrentIpAddress(&address)) && address!=0;
}

static void check_session_recovery(void) {
    bool connected=wifi_connected();
    report("Session check   Wi-Fi connected before open %u\n",connected);
    local_probe(false);
    if (!connected) {
        report("No connected Wi-Fi baseline. Recovery unverified.\n");
        return;
    }
    // LDN and the WLAN object have been released. The console owns the
    // reconnect check even while the remote control link is unavailable.
    unsigned long long start=ms();
    while (ms()-start<30000) {
        if (wifi_connected()) {
            report("Wi-Fi and IPv4 restored after %llu ms\n",ms()-start);
            return;
        }
        if (!local_continue()) {
            report("Recovery check cancelled after session release.\n");
            return;
        }
        svcSleepThread(200000000);
    }
    report("Wi-Fi recovery unverified after 30 s.\n");
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    padInitializeDefault(&pad);
    logfile=fopen("sdmc:/switch/NiFiLocal.log","a");
    Result rc=nifmInitialize(NifmServiceType_User);
    bool ready=R_SUCCEEDED(rc) && hosversionGet()==MAKEHOSVERSION(22,1,0);
    report("NiFiLocal 0.39   N9 link tests   Horizon 22.1.0\n");
    if (ready) menu();
    else report("Requires NIFM and Horizon 22.1.0   %08x   +  Exit\n",rc);
    bool armed=false, hold=false;
    while (!exiting && appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if (down & HidNpadButton_Plus) break;
        if (!ready) { consoleUpdate(NULL); continue; }
        if (armed) {
            if ((down & HidNpadButton_B) || appletGetFocusState()!=AppletFocusState_InFocus) {
                armed=false;
                menu();
            } else if (down & HidNpadButton_A) {
                armed=false;
                if (hold) local_hold_test();
                else local_probe(true);
                menu();
            }
        } else if (down & HidNpadButton_X) {
            consoleClear();
            report("NiFiLocal   Radio preflight   Wi-Fi will reconnect\n");
            check_session_recovery();
            menu();
        } else if (down & (HidNpadButton_Y|HidNpadButton_ZR)) {
            consoleClear();
            hold=(down & HidNpadButton_ZR)!=0;
            report("NiFiLocal   N9 open comparison   Channel 1   15 s\n"
                   "Unencrypted. Nearby devices may join and reach console services.\n"
                   "Wi-Fi disconnects. No gameplay.\n");
            if (hold) report("P9 link test   NiFiMP   Watch one station for up to 5 s\n");
            else report("Stop on first station or event\n");
            report("A  Start one trial   B  Cancel\n");
            armed=true;
        }
        consoleUpdate(NULL);
    }
    if (R_SUCCEEDED(rc)) nifmExit();
    if (logfile) fclose(logfile);
    consoleExit(NULL);
    return 0;
}
