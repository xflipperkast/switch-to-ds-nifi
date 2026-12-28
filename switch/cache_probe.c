#include <stdio.h>
#include <switch.h>

// A disposable code patch target. This function only returns a constant.
extern int probe_value(void);
static volatile u64 heartbeat;
__asm__(".pushsection .text\n"
        ".balign 4\n"
        ".global probe_value\n"
        "probe_value: mov w0, #17\n"
        "ret\n"
        ".ascii \"NiFiCacheProbe01\"\n"
        ".popsection\n");

int main(void)
{
    consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);

    u64 pid;
    FILE *target = fopen("sdmc:/switch/NiFiCache-target.txt", "w");
    if (!target || R_FAILED(svcGetProcessId(&pid, CUR_PROCESS_HANDLE))) {
        if (target) fclose(target);
        consoleExit(NULL);
        return 1;
    }
    fprintf(target, "%llx %llx %llx\n", (unsigned long long)pid,
            (unsigned long long)(uintptr_t)probe_value,
            (unsigned long long)(uintptr_t)&heartbeat);
    if (fclose(target)) {
        consoleExit(NULL);
        return 1;
    }

    int observed = -1;
    while (appletMainLoop()) {
        padUpdate(&pad);
        if (padGetButtonsDown(&pad) & HidNpadButton_Plus) break;
        ++heartbeat;
        int value = probe_value();
        if (value != observed) {
            printf("Executed probe returned %d\n", value);
            observed = value;
        }
        consoleUpdate(NULL);
    }
    remove("sdmc:/switch/NiFiCache-target.txt");
    consoleExit(NULL);
    return 0;
}
