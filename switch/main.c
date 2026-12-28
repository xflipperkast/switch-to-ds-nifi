#include <switch.h>
#include <stdio.h>
#include <stdarg.h>
#include "beacon.h"
#include "radio.h"
#include "names.h"

static PrintConsole *screen;

static FILE *logfile;
static uint8_t data[65536] __attribute__((aligned(4096)));

void host_test(void);
void ldn_pretest(void);
void ldn_join_test(void);
void ldn_numbered(void);
void reveal_code(void);
void direct_test(void);
void direct_host_test(void);
void psk_test(void);
void synthetic_test(void);
void profile_test(void);
int replay_check(void);
void driver_report(void);
void ldn_measure(void);
void ldn_host_test(bool fourth_only);
static void fourth_test(void) { ldn_host_test(true); }
static void four_tests(void) { ldn_host_test(false); }

unsigned long long ms(void) {
    return armTicksToNs(armGetSystemTick()) / 1000000;
}

void report(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    if (logfile) {
        fprintf(logfile, "%llu ", ms());
        va_start(ap, fmt);
        vfprintf(logfile, fmt, ap);
        va_end(ap);
        fflush(logfile);
    }
    consoleUpdate(NULL);
}

static void inspect_scan(void) {
    ScanSummary summary;
    if (!parse_scan(data,sizeof(data),&summary)) {
        report("Unrecognized WLAN snapshot; room count unavailable.\n");
        return;
    }
    report("WLAN records %u   Nintendo tags %u   Open MKDS groups %u\n",
           summary.records,summary.nintendo,summary.rooms);
    if (summary.rooms) {
        printf("\n" CONSOLE_CYAN "  MARIO KART DS     NORMAL MODE" CONSOLE_RESET "\n");
        for (unsigned i=0; i<summary.rooms && i<MAX_DISPLAY_ROOMS; ++i) {
            RoomFields room=room_fields(summary.hosts[i]);
            printf("  Host   " CONSOLE_GREEN);
            show_name(screen,&room);
            printf(CONSOLE_RESET "     Players %u/8\n",1u+room.children);
        }
        if (summary.rooms>MAX_DISPLAY_ROOMS) printf("  + %u more\n",summary.rooms-MAX_DISPLAY_ROOMS);
        printf("\n");
        consoleUpdate(NULL);
    } else printf("  No open groups in this scan. Press A to try again.\n");
    const u8 *g=summary.first;
    if (g) {
        RadioInfo info;
        report("Record payload %zu bytes, vendor tag at +%zu\n",
               summary.record_size,(size_t)(g-10-summary.record));
        if (radio_info(&summary,&info)) {
            report("Channel %u   supported 1/2 Mbps %u/%u   basic %u/%u\n",info.channel,
                   info.supported&1,info.supported>>1,info.basic&1,info.basic>>1);
            report("Rates at +%zu   TIM present %u   DTIM period %u\n",
                   info.start,info.has_tim,info.dtim);
            report("Supported Rates IE fits a 1/2 Mbps MKDS parent: %s\n",
                   info.parent_rates_ok ? "yes" : "no");
            const uint8_t *rates=summary.record+info.start;
            size_t span=(size_t)(g-10-rates);
            if (span==14 && rates[7]==5 && rates[8]==5) {
                RoomFields fields=room_fields(g);
                uint8_t tags[TAG_BYTES];
                if (encode_tags(tags,&fields,info.channel,rates[9],info.dtim)) {
                    unsigned matches=0;
                    for (size_t j=0; j<sizeof(tags); ++j) matches+=tags[j]==rates[j];
                    report("Rate/channel/TIM/vendor %u/68 match, TIM count %u\n",matches,rates[9]);
                }
            }
            // Only report offsets and values in the game's known interval range.
            // These are hypotheses until compared across sessions.
            for (size_t j=0; j+2<=info.start; ++j) {
                unsigned v=read16(summary.record+j);
                if (v>=200 && v<=219) report("Interval candidate +%zu: %u TU\n",j,v);
                if (v==0x21) report("Capability candidate +%zu\n",j);
            }
        } else report("No contiguous rate/channel tags found.\n");
        RoomFields r=room_fields(g);
        uint8_t rebuilt[ROOM_IE_BYTES];
        if (encode_room(rebuilt,&r)) {
            unsigned different=0;
            for (unsigned i=0; i<ROOM_IE_BYTES; ++i)
                if (rebuilt[i]!=(g-10)[i]) ++different;
            report("Offline IE comparison: %u/54 bytes match, children %u\n",
                   ROOM_IE_BYTES-different,r.children);
            report("Timing words %04x %04x (observed only)\n",r.timing[0],r.timing[1]);
        }
        report("Mario Kart DS   Normal Mode   GGID %08x   version %u\n",word(g+4),g[2]);
        report("User bytes %u   flags %02x   parent %u   child %u\n",
               g[10],g[11],g[12]+256*g[13],g[14]+256*g[15]);
    }
}

// Read-only compatibility checks. Keep separate sessions so that a rejected
// request cannot invalidate the normal NIFM scan or the other measurements.
static void query(Service *creator, unsigned cmd) {
    Service comm = {0};
    Result rc = serviceDispatch(creator, 0, .out_num_objects=1, .out_objects=&comm);
    if (R_FAILED(rc)) {
        report("WLAN %u create failed %08x\n", cmd, rc);
        return;
    }
    u32 value = 0;
    switch (cmd) {
    case 30: {
        u16 state=0;
        rc = serviceDispatchOut(&comm, 30, state);
        value=state;
        report("GetState %08x  state %u\n", rc, value);
        break;
    }
    case 31: {
        // Exact IPC width for WLAN v1476396108. Field meanings unknown.
        struct { u8 bytes[3]; } settings={0};
        rc=serviceDispatchOut(&comm,31,settings);
        if (R_SUCCEEDED(rc))
            report("GetCommunicationSetting bytes %02x %02x %02x\n",
                   settings.bytes[0],settings.bytes[1],settings.bytes[2]);
        else report("GetCommunicationSetting failed %08x\n",rc);
        break;
    }
    case 94: {
        u8 records[8*0x28]={0};
        rc=serviceDispatchOut(&comm,94,value,
            .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer},
            .buffers={{records,sizeof(records)}});
        if (R_SUCCEEDED(rc)) {
            report("WLAN 94 records %u\n",value);
        } else report("WLAN 94 failed %08x\n",rc);
        break;
    }
    case 62: {
        Handle handle = INVALID_HANDLE;
        rc = serviceDispatch(&comm, 62, .out_handle_attrs={SfOutHandleAttr_HipcCopy},
                             .out_handles=&handle);
        report("GetScanCompleteEvent %08x  handle present %u\n", rc, handle != INVALID_HANDLE);
        if (R_SUCCEEDED(rc) && handle != INVALID_HANDLE) svcCloseHandle(handle);
        break;
    }
    case 63: {
        memset(data, 0, sizeof(data));
        rc = serviceDispatch(&comm, 63,
            .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcMapAlias},
            .buffers={{data,sizeof(data)}});
        size_t end = sizeof(data);
        while (end && !data[end-1]) --end;
        report("GetScanResults %08x  nonzero extent %zu\n", rc, end);
        if (R_SUCCEEDED(rc)) inspect_scan();
        break;
    }
    }
    serviceClose(&comm);
}

void radio_status(void) {
    if (!hosversionAtLeast(15,0,0)) return;
    Service creator={0};
    Result rc=smGetService(&creator,"wlan");
    if (R_FAILED(rc)) { report("WLAN unavailable %08x\n",rc); return; }
    query(&creator,30);
    if (hosversionGet()==MAKEHOSVERSION(22,1,0)) query(&creator,31);
    query(&creator,94);
    serviceClose(&creator);
}

static void probe(void) {
    Service creator = {0};
    bool modern = hosversionAtLeast(15,0,0);
    const char *name = modern ? "wlan" : "wlan:lcl";
    Result rc = smGetService(&creator, name);
    report("%s service %08x\n", name, rc);
    if (R_FAILED(rc)) return;
    if (modern) {
        query(&creator, 30);
        if (hosversionGet()==MAKEHOSVERSION(22,1,0)) {
            query(&creator,31);
            query(&creator,94);
        }
        query(&creator, 62);
        query(&creator, 63);
    }
    serviceClose(&creator);
}



#include "request_scan.h"

static void scan(void) {
    if (request_scan()) probe();
}

// Read only the two LDN policy scalars. Missing or inaccessible is unknown.
static void policy_item(const char *key) {
    u64 size=0, got=0;
    u32 value=0;
    Result rc=setsysGetSettingsItemValueSize("ldn",key,&size);
    if (R_SUCCEEDED(rc) && (size==1 || size==2 || size==4)) {
        rc=setsysGetSettingsItemValue("ldn",key,&value,(size_t)size,&got);
        if (R_SUCCEEDED(rc) && got==size) {
            report("ldn!%s = %u (%u bytes)\n",key,value,(unsigned)size);
            return;
        }
    }
    report("ldn!%s unknown rc=%08x size=%u read=%u\n",key,rc,(unsigned)size,(unsigned)got);
}

int main(void) {
    screen=consoleInit(NULL);
    padConfigureInput(1, HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    logfile = fopen("sdmc:/switch/NiFiTest.log", "a");
    unsigned v = hosversionGet();
    report("NiFiTest 0.45   HOS %u.%u.%u   log %s\n", HOSVER_MAJOR(v), HOSVER_MINOR(v),
           HOSVER_MICRO(v), logfile ? "sdmc:/switch/NiFiTest.log" : "unavailable");
    Result rc = setsysInitialize();
    if (R_SUCCEEDED(rc)) {
        SetSysProductModel model = 0;
        rc = setsysGetProductModel(&model);
        report("Product model %u  result %08x\n", model, rc);
        if (hosversionAtLeast(18,0,0)) {
            policy_item("enable_static_security_mode_configuration");
            policy_item("static_security_mode");
        }
        setsysExit();
    } else report("set:sys %08x\n", rc);
    report("Initial cached snapshot\n");
    probe();
    rc = nifmInitialize(NifmServiceType_User);
    report("nifm:u %08x\n", rc);
    if (R_SUCCEEDED(rc)) {
        bool enabled = false;
        Result status = nifmIsWirelessCommunicationEnabled(&enabled);
        report("Wireless enabled %u  status %08x\n", enabled, status);
    }
    report("A  Search DS groups    X  Cached WLAN results    +  Exit\nY  LP2P host test    L  Four LDN tests    R  Trial 4 only    ZL  Measure WLAN\nZR  Direct NiFiTest8    Up  Pre-register tag\n\n");
    report("Down  Numbered test    Right  Reveal last number   Left  LDN NiFiTest7\n-  Compare SSIDs    Right stick  Direct open/close    B  NiFiTest9 PSK\n");
    report("Click left stick  Offline parent check    Hold X + click stick  Driver info\n");
    report("Hold X + click right stick  Synthetic 32-byte SSID test\n");
    void (*pending)(void)=NULL;
    while (appletMainLoop()) {
        padUpdate(&pad);
        u64 down = padGetButtonsDown(&pad);
        if (down & HidNpadButton_Plus) break;
        if (pending) {
            if (down & HidNpadButton_B) { pending=NULL; report("Cancelled.\n"); }
            else if (down & HidNpadButton_A) {
                pending();
                pending=NULL;
            }
            continue;
        }
        if (down & HidNpadButton_StickL) {
            consoleClear();
            if (padGetButtons(&pad) & HidNpadButton_X) driver_report();
            else replay_check();
            continue;
        }
        if (down & HidNpadButton_B) {
            consoleClear();
            pending=psk_test;
            report("NiFiTest9 direct PSK/CCMP. Discovery only. Do not join on DS.\n"
                   "Wi-Fi may disconnect briefly. A  Start 30 s    B  Cancel\n");
            continue;
        }
        if (down & HidNpadButton_StickR) {
            consoleClear();
            if (padGetButtons(&pad) & HidNpadButton_X) {
                pending=synthetic_test;
                report("N9 synthetic SSID, protected PSK. Scan only. Do not join.\n"
                       "Wi-Fi may disconnect briefly. A  Start 30 s    B  Cancel\n");
                continue;
            }
            pending=direct_test;
            report("Open and close WLAN only. A  Start    B  Cancel\n");
            continue;
        }
        if (down & HidNpadButton_Minus) {
            consoleClear();
            pending=profile_test;
            report("Four short encrypted direct APs. SSID checks only, no game tag.\nWi-Fi may disconnect briefly. A  Start    B  Cancel\n");
            continue;
        }
        if (down & HidNpadButton_Right) { reveal_code(); continue; }
        if (down & (HidNpadButton_Y|HidNpadButton_L|HidNpadButton_R|HidNpadButton_ZL|HidNpadButton_ZR|HidNpadButton_Up|HidNpadButton_Down|HidNpadButton_Left)) {
            bool pre=(down & HidNpadButton_Up)!=0;
            bool direct=(down & HidNpadButton_ZR)!=0;
            bool measure=(down & HidNpadButton_ZL)!=0;
            bool fourth=(down & HidNpadButton_R)!=0;
            bool use_ldn=fourth || (down & HidNpadButton_L)!=0;
            consoleClear();
            if (down & HidNpadButton_Left) {
                pending=ldn_join_test;
                report("NiFiTest7 encrypted channel 1. Discovery only. Do not join on DS.\nWi-Fi may disconnect briefly. A  Start 30 s    B  Cancel\n");
                continue;
            }
            if (down & HidNpadButton_Down) {
                pending=ldn_numbered;
                report("Numbered channel 1 LDN test. No joins. Right reveals name afterward.\nWi-Fi may disconnect briefly. A  Start 15 s    B  Cancel\n");
                continue;
            }
            if (pre) report("NiFiTest5 before network creation. Encrypted LDN. Reject joins.\nWi-Fi may disconnect briefly. A  Start 15 s    B  Cancel\n");
            else if (direct) report("NiFiTest8 direct SAE/CCMP. Discovery only. Do not join on DS.\nWi-Fi may disconnect briefly. A  Start 30 s    B  Cancel\n");
            else if (measure) report("Measure WLAN during two encrypted LDN groups. No test tag.\nWi-Fi may disconnect briefly. Reject joins. A  Start    B  Cancel\n");
            else if (fourth) report("NiFiTest4 encrypted LDN channel 6. Reject joins. Wi-Fi may disconnect.\nA  Start 15 s    B  Cancel\n");
            else if (use_ldn)
                report("Four encrypted LDN tests, channels 1 and 6, reject joins.\n"
                       "Wi-Fi may disconnect for a minute. Discovery only.\n"
                       "A  Start four 15 s tests    B  Cancel    +  Exit\n");
            else report("Temporary encrypted Switch group on 2.4 GHz, channel 1.\n"
                   "Wi-Fi may disconnect briefly. Test DS tag only. No joining.\n"
                   "A  Start two 15 s windows    B  Cancel    +  Exit\n");
            pending=pre ? ldn_pretest : direct ? direct_host_test : measure ? ldn_measure :
                    fourth ? fourth_test : use_ldn ? four_tests : host_test;
            continue;
        }
        if (down & (HidNpadButton_A|HidNpadButton_X)) {
            consoleClear();
            printf(CONSOLE_CYAN "NiFiTest   " CONSOLE_RESET "A  Search DS groups    X  Cached results    +  Exit\n");
            printf("%s\n",down & HidNpadButton_A ? "Searching..." : "Cached snapshot");
        }
        if ((down & HidNpadButton_X) && !(down & HidNpadButton_A)) probe();
        if ((down & HidNpadButton_A) && R_SUCCEEDED(rc)) scan();
        consoleUpdate(NULL);
    }
    if (R_SUCCEEDED(rc)) nifmExit();
    if (logfile) fclose(logfile);
    close_name_fonts();
    consoleExit(NULL);
    return 0;
}
