#include <stdio.h>
#include "formatter.h"
#ifdef __SWITCH__
#include <switch.h>
#endif

static int vectors(FILE *f) {
    for (unsigned i=0;i<FormatCases;i++) {
        uint8_t raw[32];
        const char *label=format_case(i,raw);
        char cmd[SsidCommandSize+1]={0};
        cmd[SsidCommandSize]='!';
        if (binary_ssid_command(cmd,SsidCommandSize-1,raw,32) ||
            binary_ssid_command(cmd,SsidCommandSize,raw,33) ||
            binary_ssid_command(cmd,SsidCommandSize,raw,0) ||
            !binary_ssid_command(cmd,SsidCommandSize,raw,32) ||
            cmd[SsidCommandSize]!='!' || strlen(cmd)!=SsidCommandSize-1) return 0;
        fprintf(f,"%s,",label);
        for (unsigned j=0;j<32;j++) fprintf(f,"%02x",raw[j]);
        fprintf(f,",%s\n",cmd);
    }
    return !ferror(f);
}

int main(void) {
#ifdef __SWITCH__
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    FILE *f=fopen("sdmc:/switch/NiFiFormat-047.csv","w");
    int ok=f && vectors(f);
    if (f && fclose(f)) ok=0;
    printf("NiFiTest 0.47   Offline formatter input   + exit\n");
    printf("12 synthetic commands and buffer limits: %s\n",ok ? "PASS" : "FAIL");
    printf("No WLAN requests. Horizon parsing and radio delivery not tested here.\n");
    while (appletMainLoop()) {
        padUpdate(&pad);
        if (padGetButtonsDown(&pad)&HidNpadButton_Plus) break;
        consoleUpdate(NULL);
    }
    consoleExit(NULL);
    return !ok;
#else
    return !vectors(stdout);
#endif
}
