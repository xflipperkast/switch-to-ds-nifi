#include <switch.h>
#include <stdio.h>
#include <stdarg.h>
extern void live_test(bool host);

unsigned long long ms(void) { return armTicksToNs(armGetSystemTick())/1000000; }
void report(const char *fmt,...) {
    va_list ap;
    va_start(ap,fmt);
    vprintf(fmt,ap);
    va_end(ap);
    consoleUpdate(NULL);
}
static bool connected(void) {
    u32 addr=0,bars=0;
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus status=0;
    return R_SUCCEEDED(nifmGetInternetConnectionStatus(&type,&bars,&status)) &&
        type==NifmInternetConnectionType_WiFi && status==NifmInternetConnectionStatus_Connected &&
        R_SUCCEEDED(nifmGetCurrentIpAddress(&addr)) && addr;
}
void radio_status(void) { report("Wi-Fi connected %u\n",connected()); }
static void station_settings(void) {
    Result r=ldnInitialize(LdnServiceType_User);
    if (R_FAILED(r)) {report("LDN init %08x\n",r);return;}
    r=ldnOpenStation();
    if (R_SUCCEEDED(r)) {
        Service creator={0},comm={0};
        u8 setting[3]={0};
        u16 state=0;
        LdnState ldn=LdnState_None;
        for(unsigned i=0;i<20 && ldn!=LdnState_Station;i++) {
            svcSleepThread(50000000);
            r=ldnGetState(&ldn);
            if (R_FAILED(r)) break;
        }
        if (R_SUCCEEDED(r)) r=smGetService(&creator,"wlan");
        if (R_SUCCEEDED(r)) r=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
        if (R_SUCCEEDED(r)) r=serviceDispatchOut(&comm,31,setting);
        if (R_SUCCEEDED(r)) r=serviceDispatchOut(&comm,30,state);
        serviceClose(&comm);
        serviceClose(&creator);
        report("LDN %u WLAN %u (%08x) station profile %02x %02x %02x\n",
               ldn,state,r,setting[0],setting[1],setting[2]);
        report("CloseStation %08x\n",ldnCloseStation());
    } else report("OpenStation %08x\n",r);
    ldnExit();
}
int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    Result rc=nifmInitialize(NifmServiceType_User);
    bool ready=R_SUCCEEDED(rc) && hosversionGet()==MAKEHOSVERSION(22,1,0) && connected();
    report("NiFiLive 0.50   Synthetic only   + exit\n");
    if (ready) report("X  Random-address JOIN    Y  Protected HOST   ZR Station settings\nWi-Fi will disconnect\n");
    else report("Requires Horizon 22.1.0 and connected Wi-Fi.\n");
    bool armed=false,host=false,settings=false;
    while (appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if (down&HidNpadButton_Plus) break;
        if (!ready) continue;
        if ((down&HidNpadButton_B) || appletGetFocusState()!=AppletFocusState_InFocus) {
            armed=false;
        } else if (armed && (down&HidNpadButton_A) && connected()) {
            ready=false;
            if (settings) station_settings();
            else {
                report("Trial starts in 3 s. B cancels.\n");
                unsigned long long start=ms();
                bool cancel=false;
                while (ms()-start<3000) {
                    if (!appletMainLoop() || appletGetFocusState()!=AppletFocusState_InFocus) {
                        cancel=true;
                        break;
                    }
                    padUpdate(&pad);
                    if (padGetButtons(&pad)&(HidNpadButton_B|HidNpadButton_Plus)) {
                        cancel=true;
                        break;
                    }
                    svcSleepThread(20000000);
                }
                if (!cancel && connected()) live_test(host);
                else report("Skipped.\n");
            }
            unsigned long long t=ms();
            while (!connected() && ms()-t<30000) svcSleepThread(200000000);
            report("Recovery %u after %llu ms. + exit\n",connected(),ms()-t);
        } else if (down&(HidNpadButton_X|HidNpadButton_Y|HidNpadButton_ZR)) {
            settings=(down&HidNpadButton_ZR)!=0;
            host=(down&HidNpadButton_Y)!=0;
            armed=true;
            report("%s   A confirm   B cancel\n",settings?"Station settings":host?"Protected HOST":"Synthetic JOIN");
        }
    }
    if (R_SUCCEEDED(rc)) nifmExit();
    consoleExit(NULL);
    return 0;
}
