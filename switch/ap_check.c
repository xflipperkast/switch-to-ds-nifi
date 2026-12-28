#include <switch.h>
#include <stdio.h>
#include "observe.h"
static u8 data[65536] __attribute__((aligned(4096)));
static unsigned long long ms(void){return armTicksToNs(armGetSystemTick())/1000000;}
#define report(...) do{ printf(__VA_ARGS__); consoleUpdate(NULL); }while(0)
#include "request_scan.h"
// Local libnx serialization only. The service has no handle and nothing is sent.
static int envelope(const u8 id[6],unsigned channel,unsigned i){
    u8 raw[32];
    StationRequest j;
    if(!format_case(i,raw) || !station_request(&j,id,channel,raw,32)) return 0;
    Service local={0};
    SfDispatchParams params={0};
    void *in=serviceMakeRequest(&local,100,0,sizeof(j),false,
        params.buffer_attrs,params.buffers,0,NULL,0,NULL);
    memcpy(in,&j,sizeof(j));
    HipcParsedRequest ipc=hipcParseRequest(armGetTls());
    CmifInHeader *h=cmifGetAlignedDataStart(ipc.data.data_words,armGetTls());
    StationRequest copy;
    memcpy(&copy,h+1,sizeof(copy));
    int ok=h->magic==CMIF_IN_HEADER_MAGIC && h->command_id==100 && in==h+1 &&
        copy.length==32 && !memcmp(copy.ssid,raw,32) && !memcmp(copy.bssid,id,6) &&
        copy.band==2400 && copy.channel==channel;
    wipe_scan(in,sizeof(j));
    wipe_scan(&j,sizeof(j));
    wipe_scan(&copy,sizeof(copy));
    return ok;
}
static u8 list[128][52];
static void check(void){
    if (!request_scan()) return;
    Service creator={0},comm={0};
    u8 status[50]={0},ap[52]={0};
    Result n=serviceDispatch(nifmGetServiceSession_GeneralService(),36,
        .buffer_attrs={SfBufferAttr_Out|SfBufferAttr_HipcPointer|SfBufferAttr_FixedSize},
        .buffers={{ap,sizeof(ap)}});
    Result r=smGetService(&creator,"wlan");
    if(R_SUCCEEDED(r)) r=serviceDispatch(&creator,0,.out_num_objects=1,.out_objects=&comm);
    if(R_SUCCEEDED(r)) r=serviceDispatch(&comm,63,.buffer_attrs={SfBufferAttr_Out|SfBufferAttr_HipcMapAlias},.buffers={{data,sizeof(data)}});
    Result s=R_SUCCEEDED(r)?serviceDispatchOut(&comm,105,status):r;
    serviceClose(&comm); serviceClose(&creator);
    report("Current AP %08x scan %08x status %08x\n",n,r,s);
    ScanSummary scan;
    if(r || !parse_scan(data,sizeof(data),&scan)) return;
    if(n || s || memcmp(ap+33,status+42,6)) return;
    u32 count=0;
    Result l=serviceDispatchOut(nifmGetServiceSession_GeneralService(),35,count,
        .buffer_attrs={SfBufferAttr_Out|SfBufferAttr_HipcMapAlias},
        .buffers={{list,sizeof(list)}});
    report("NIFM list %08x count %u WLAN records %u\n",l,count,scan.records);
    if(l || count>128) return;
    unsigned current=0, matches=0, names=0, invalid=0;
    for(unsigned p=12;p<word(data+4);p+=word(data+p)){
        if(word(data+p)<47) continue;
        const u8 *record=data+p+4;
        const u8 *id=scan_bssid(&(ScanSummary){.record=record,.record_size=word(data+p)-4});
        if(!id){invalid++; continue;}
        if(!memcmp(id,ap+33,6)) current++;
        for(unsigned i=0;i<count;i++){
            if(memcmp(id,list[i]+33,6))continue;
            matches++;
            if(record[10]<=32 && !memcmp(record+10,list[i],1+record[10]))names++;
            break;
        }
    }
    report("AP +33 status +42 payload +4 unique current hits %u\n",current);
    report("Matched addresses %u with same SSID %u invalid %u\n",matches,names,invalid);
    if(current!=1 || matches<3 || names!=matches || invalid) return;
    report("PASS address cross-check\n");
    unsigned passed=0;
    for(unsigned i=0;i<FormatCases;i++)
        for(unsigned ch=1;ch<=7;ch+=6) passed+=envelope(ap+33,ch,i);
    report("JOIN libnx pre-send %u/%u (channels 1,7) No Connect\n",passed,2*FormatCases);
}
int main(void){
    consoleInit(NULL);
    if(!nifmInitialize(NifmServiceType_User)){check();wipe_scan(list,sizeof(list));wipe_scan(data,sizeof(data));nifmExit();}
    report("Done. Returning to menu.\n");
    svcSleepThread(8000000000ULL);consoleExit(NULL);return 0;
}
