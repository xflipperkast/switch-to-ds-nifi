// Read-only localhost version probe; no DS traffic, BSS or Connect request.
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

static size_t version_end(const char *line, size_t n) {
    if (!n || line[n-1]!='\n') return 0;
    --n;
    if (n && line[n-1]=='\r') --n;
    if (!n || n>=64) return 0;
    unsigned dots=0, digits=0;
    for (size_t i=0;i<n;++i) {
        if (line[i]>='0' && line[i]<='9') ++digits;
        else if (line[i]=='.' && digits && dots<2) { ++dots; digits=0; }
        else return 0;
    }
    return dots==2 && digits ? n : 0;
}

#ifdef __SWITCH__
#include <switch.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

static unsigned long long ms(void) { return armTicksToNs(armGetSystemTick())/1000000; }

static bool wait_io(int fd, short events, unsigned long long deadline) {
    while (ms()<deadline) {
        unsigned long long now=ms();
        if (now>=deadline) break;
        struct pollfd p={.fd=fd,.events=events};
        int rc=poll(&p,1,(int)(deadline-now));
        if (rc>0) return true;
        if (rc==0) break;
        if (errno!=EINTR) return false;
    }
    errno=ETIMEDOUT;
    return false;
}

static bool probe(const char *label, char version[64]) {
    const char request[]="getVersion\r\n";
    const char *stage="socket";
    char line[64];
    unsigned long long start=ms(),deadline=start+1500;
    int fd=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
    if (fd<0) goto fail;
    stage="nonblocking";
    int flags=fcntl(fd,F_GETFL,0);
    if (flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0) goto fail;
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(6000),
                             .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    stage="connect";
    if (connect(fd,(struct sockaddr *)&addr,sizeof(addr))<0) {
        if (errno!=EINPROGRESS && errno!=EWOULDBLOCK) goto fail;
        if (!wait_io(fd,POLLOUT,deadline)) goto fail;
        int err=0;
        socklen_t len=sizeof(err);
        if (getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&len)<0) goto fail;
        if (err) { errno=err; goto fail; }
    }
    stage="send";
    for (size_t sent=0;sent<sizeof(request)-1;) {
        if (!wait_io(fd,POLLOUT,deadline)) goto fail;
        ssize_t got=send(fd,request+sent,sizeof(request)-1-sent,0);
        if (got>0) sent+=(size_t)got;
        else if (got==0) { errno=EPIPE; goto fail; }
        else if (errno!=EINTR && errno!=EAGAIN && errno!=EWOULDBLOCK) goto fail;
    }
    stage="receive";
    for (size_t used=0;used<sizeof(line);) {
        if (!wait_io(fd,POLLIN,deadline)) goto fail;
        ssize_t got=recv(fd,line+used,sizeof(line)-used,0);
        if (got==0) { errno=ECONNRESET; goto fail; }
        if (got<0) {
            if (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK) continue;
            goto fail;
        }
        used+=(size_t)got;
        const char *nl=memchr(line,'\n',used);
        if (!nl) continue;
        size_t n=version_end(line,(size_t)(nl-line)+1);
        if (!n) { stage="version-format"; errno=EINVAL; goto fail; }
        memcpy(version,line,n);
        version[n]=0;
        close(fd);
        printf("%s: version %s (%llu ms)\n",label,version,ms()-start);
        consoleUpdate(NULL);
        return true;
    }
    stage="response-limit";
    errno=EMSGSIZE;
fail: {
        int error=errno;
        if (fd>=0) close(fd);
        printf("%s: %s failed errno %d (%llu ms)\n",label,stage,error,ms()-start);
        consoleUpdate(NULL);
        return false;
    }
}

static bool connected(void) {
    u32 addr=0,bars=0;
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus status=0;
    return R_SUCCEEDED(nifmGetInternetConnectionStatus(&type,&bars,&status)) &&
        type==NifmInternetConnectionType_WiFi && status==NifmInternetConnectionStatus_Connected &&
        R_SUCCEEDED(nifmGetCurrentIpAddress(&addr)) && addr;
}

typedef struct { u8 bytes[3]; } CommSetting;
_Static_assert(sizeof(CommSetting)==3,"WLAN setting width");

// The same 22.1.0 guarded LDN/WLAN open/close lifecycle as direct.c.
// Never create an AP, send a JOIN or call any other Sys-Agent command.
static bool local_session(const char baseline[64]) {
    const CommSetting requested={{1,2,0}};
    CommSetting setting={0};
    Service creator={0},comm={0};
    u16 state=0;
    Result rc=ldnInitialize(LdnServiceType_User);
    printf("LDN init %08x\n",rc);
    if (R_FAILED(rc)) return false;
    bool opened=false,confirmed=false,match=false,closed=false;
    LdnState ldn=LdnState_None;
    rc=ldnGetState(&ldn);
    if (R_FAILED(rc) || ldn!=LdnState_Initialized) goto cleanup;
    rc=smGetService(&creator,"wlan");
    if (R_FAILED(rc)) goto cleanup;
    rc=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
    if (R_FAILED(rc)) goto cleanup;
    rc=serviceDispatchOut(&comm,31,setting);
    if (R_SUCCEEDED(rc)) rc=serviceDispatchOut(&comm,30,state);
    if (R_FAILED(rc) || state!=1 || setting.bytes[0]!=0) goto cleanup;
    rc=serviceDispatchIn(&comm,0,requested);
    printf("OpenCommunication %08x\n",rc);
    if (R_FAILED(rc)) goto cleanup;
    opened=true;
    rc=serviceDispatchOut(&comm,31,setting);
    if (R_SUCCEEDED(rc)) rc=serviceDispatchOut(&comm,30,state);
    if (R_FAILED(rc) || state!=2 || memcmp(&setting,&requested,sizeof(setting))) goto cleanup;
    u32 addr=0,bars=0;
    NifmInternetConnectionType type=0;
    NifmInternetConnectionStatus status=0;
    Result ip=nifmGetCurrentIpAddress(&addr);
    Result wifi=nifmGetInternetConnectionStatus(&type,&bars,&status);
    // Exact detached results observed in live_trial.h on Horizon 22.1.0.
    confirmed=ip==0x2586e && !addr && wifi==0xe26e;
    printf("During: idle local session; detach %u (IP %08x Wi-Fi %08x)\n",confirmed,ip,wifi);
    char during[64];
    match=probe("During",during) && !strcmp(during,baseline);
    addr=0;
    ip=nifmGetCurrentIpAddress(&addr);
    wifi=nifmGetInternetConnectionStatus(&type,&bars,&status);
    rc=ldnGetState(&ldn);
    if (R_SUCCEEDED(rc)) rc=serviceDispatchOut(&comm,31,setting);
    if (R_SUCCEEDED(rc)) rc=serviceDispatchOut(&comm,30,state);
    confirmed=confirmed && ip==0x2586e && !addr && wifi==0xe26e &&
        R_SUCCEEDED(rc) && ldn==LdnState_Initialized && state==2 &&
        !memcmp(&setting,&requested,sizeof(setting));
    printf("After during probe: detach/session still confirmed %u\n",confirmed);
cleanup:
    if (!opened || R_FAILED(rc) || state!=2 || memcmp(&setting,&requested,sizeof(setting)))
        printf("Session not confirmed: state %u result %08x\n",state,rc);
    if (opened) {
        rc=serviceDispatchIn(&comm,1,requested);
        printf("CloseCommunication %08x\n",rc);
        closed=R_SUCCEEDED(rc);
    }
    serviceClose(&comm);
    serviceClose(&creator);
    ldnExit();
    printf("LDN released. Detached sample %s\n",confirmed && match && closed?"PASS":"INCONCLUSIVE/FAIL");
    consoleUpdate(NULL);
    return confirmed && match && closed;
}

static void trial(void) {
    Result rc=socketInitializeDefault();
    printf("Socket init %08x\n",rc);
    if (R_FAILED(rc)) return;
    char before[64],after[64];
    if (!probe("Before",before)) {
        printf("No baseline; radio unchanged.\n");
        socketExit();
        return;
    }
    if (!connected()) {
        printf("Wi-Fi not confirmed; radio unchanged.\n");
        socketExit();
        return;
    }
    bool during=local_session(before);
    unsigned long long start=ms();
    bool released=probe("After release",after) && !strcmp(after,before);
    while (ms()-start<30000 && !connected()) svcSleepThread(200000000);
    bool restored=connected();
    printf("Wi-Fi recovery %u after %llu ms\n",restored,ms()-start);
    bool final=probe("After recovery",after) && !strcmp(after,before);
    printf("Result: %s (during %u, released %u, restored %u, final %u)\n",
           during && released && restored && final?"PASS":"INCONCLUSIVE/FAIL",during,released,restored,final);
    socketExit();
}

int main(void) {
    consoleInit(NULL);
    padConfigureInput(1,HidNpadStyleSet_NpadStandard);
    PadState pad;
    padInitializeDefault(&pad);
    Result rc=nifmInitialize(NifmServiceType_User);
    bool ready=R_SUCCEEDED(rc) && hosversionGet()==MAKEHOSVERSION(22,1,0) && connected();
    printf("NiFiLoopback 0.51 - local getVersion only\n");
    if (ready) printf("A run once; + exit. Wi-Fi briefly disconnects.\nNo network advertised; no DS join.\n");
    else printf("Requires Horizon 22.1.0 and connected Wi-Fi (%08x).\n",rc);
    while (appletMainLoop()) {
        padUpdate(&pad);
        u64 down=padGetButtonsDown(&pad);
        if (down&HidNpadButton_Plus) break;
        if (ready && (down&HidNpadButton_A) && appletGetFocusState()==AppletFocusState_InFocus) {
            ready=false;
            trial();
            printf("+ exit\n");
        }
        consoleUpdate(NULL);
    }
    if (R_SUCCEEDED(rc)) nifmExit();
    consoleExit(NULL);
    return 0;
}
#else
#include <assert.h>
#include <stdio.h>
int main(void) {
    assert(version_end("2.20.6\n",7)==6);
    assert(version_end("2.20.6\r\n",8)==6);
    assert(version_end("2.20.6",6)==0);
    assert(version_end("ERR\n",4)==0);
    assert(version_end("2..6\n",5)==0);
    assert(version_end("2.20.6.1\n",9)==0);
    assert(version_end("2.20.\n",6)==0);
    assert(version_end("2.20.\x1b\n",7)==0);
    char overlong[65];
    memset(overlong,'1',sizeof(overlong));
    overlong[sizeof(overlong)-1]='\n';
    assert(version_end(overlong,sizeof(overlong))==0);
    puts("NiFiLoopback response checks: 9/9");
    return 0;
}
#endif