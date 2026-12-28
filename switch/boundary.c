#include <switch.h>
#include <stdio.h>
#include <stdarg.h>

extern bool boundary_prepare(void);
extern void profile_test(void);
static FILE *logfile;
static PadState pad;
static bool exiting;

unsigned long long ms(void) { return armTicksToNs(armGetSystemTick())/1000000; }

void report(const char *fmt,...) {
    va_list ap;
    va_start(ap,fmt);
    vprintf(fmt,ap);
    va_end(ap);
    if (logfile) {
        va_start(ap,fmt);
        vfprintf(logfile,fmt,ap);
        va_end(ap);
        fflush(logfile);
    }
    consoleUpdate(NULL);
}

void capture_field(const char *stage,const char *label,unsigned len,const u8 *data,size_t n) {
    if (!logfile) return;
    fprintf(logfile,"FIELD %s %s %u ",stage,label,len);
    for (size_t i=0;i<n;i++) fprintf(logfile,"%02x",data[i]);
    fputc('\n',logfile);
    fflush(logfile);
}

void radio_status(void) {
    u32 addr=0;
    Result rc=nifmGetCurrentIpAddress(&addr);
    report("NIFM %08x address present %u\n",rc,!!addr);
}

bool boundary_continue(void) {
    if (!appletMainLoop()) { exiting=true; return false; }
    padUpdate(&pad);
    return appletGetFocusState()==AppletFocusState_InFocus &&
           !(padGetButtons(&pad)&(HidNpadButton_B|HidNpadButton_Plus));
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    padInitializeDefault(&pad);
    logfile=fopen("sdmc:/switch/NiFiBoundary-046.log","a");
    report("NiFiTest 0.46   SSID boundary   + exit\n");
    Result rc=nifmInitialize(NifmServiceType_User);
    bool ready=boundary_prepare() && R_SUCCEEDED(rc) && logfile &&
        hosversionGet()==MAKEHOSVERSION(22,1,0);
    if (ready) report("Y  Prepare protected HOST series   JOIN serialization only\n");
    else report("Live checks unavailable.\n");
    bool armed=false;
    while (!exiting && appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if (down&HidNpadButton_Plus) break;
        if (!ready) continue;
        if ((down&HidNpadButton_B) || appletGetFocusState()!=AppletFocusState_InFocus) {
            armed=false;
        } else if (armed && (down&HidNpadButton_A)) {
            ready=false;
            profile_test();
            report("Series ended. Check Wi-Fi. + exit\n");
        } else if (down&HidNpadButton_Y) {
            armed=true;
            report("8 protected synthetic APs. Wi-Fi will disconnect. A start / B cancel\n");
        }
    }
    if (R_SUCCEEDED(rc)) nifmExit();
    if (logfile) fclose(logfile);
    consoleExit(NULL);
    return 0;
}
