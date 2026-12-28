#pragma once
#include <stdio.h>
#include "station.h"
#include "ssid_vectors.h"

extern void capture_field(const char *,const char *,unsigned,const u8 *,size_t);
extern bool boundary_continue(void);

// Mirror libnx serviceDispatchImpl up to its send. Only inspect the
// application-owned request. Never dispatch the synthetic station input.
static int envelope(const SsidVector *v,bool host) {
    const u8 target[6]={2,0,0,0,0,1};
    Service local={0};
    SfDispatchParams params={0};
    BssRequest b={.band=2400,.channel=1,.security=BssSaeCcmp,.length=v->n};
    StationRequest j;
    if (host) {
        memcpy(b.ssid,v->bytes,v->n);
        params.buffer_attrs.attr0=SfBufferAttr_In | SfBufferAttr_HipcPointer | SfBufferAttr_FixedSize;
        params.buffers[0]=(SfBuffer){&b,sizeof(b)};
    } else if (!station_input(&j,target,1,v->bytes,v->n)) return 0;
    u32 id=host ? 90 : 100;
    void *in=serviceMakeRequest(&local,id,0,host ? 0 : sizeof(j),false,
        params.buffer_attrs,params.buffers,0,NULL,0,NULL);
    if (!host) memcpy(in,&j,sizeof(j));
    HipcParsedRequest ipc=hipcParseRequest(armGetTls());
    CmifInHeader *h=cmifGetAlignedDataStart(ipc.data.data_words,armGetTls());
    if (h->magic!=CMIF_IN_HEADER_MAGIC || h->command_id!=id ||
        ipc.meta.num_send_statics!=(unsigned)host) return 0;
    u8 copy[34];
    if (host) {
        const HipcStaticDescriptor *ptr=ipc.data.send_statics;
        if (hipcGetStaticAddress(ptr)!=&b || hipcGetStaticSize(ptr)!=sizeof(b)) return 0;
        memcpy(copy,(const u8 *)&b+offsetof(BssRequest,length),sizeof(copy));
    } else {
        if (in!=h+1 || memcmp(in,&j,sizeof(j))) return 0;
        memcpy(copy,in,sizeof(copy));
    }
    // Output only after the IPC scratch area is no longer needed.
    capture_field(host ? "host-libnx" : "join-libnx",v->label,copy[0],copy+1,33);
    return copy[0]==v->n && !memcmp(copy+1,v->bytes,32) && copy[33]==0;
}

bool boundary_prepare(void) {
    report("HOST %zu align %zu length +%zu SSID +%zu pointer\n",
           sizeof(BssRequest),_Alignof(BssRequest),offsetof(BssRequest,length),offsetof(BssRequest,ssid));
    report("JOIN %zu align %zu length +%zu SSID +%zu inline\n",
           sizeof(StationRequest),_Alignof(StationRequest),offsetof(StationRequest,length),offsetof(StationRequest,ssid));
    unsigned host=0,join=0;
    for (unsigned i=0;i<VectorCount;i++) {
        SsidVector v=ssid_vector(i);
        capture_field("input",v.label,v.n,v.bytes,32);
        host+=envelope(&v,true);
        join+=envelope(&v,false);
    }
    report("libnx pre-send HOST %u/%u  JOIN %u/%u   No Connect call\n",
           host,VectorCount,join,VectorCount);
    return host==VectorCount && join==VectorCount;
}

static void boundary_host(Service *comm,CommSetting expected) {
    for (unsigned i=0;i<VectorCount;i++) {
        SsidVector v=ssid_vector(i);
        // A leading zero would leave the quoted formatter with an empty
        // network name. Keep that case in the serialization tests only.
        if (!v.n || !v.bytes[0]) {
            report("%s skipped for radio, pre-send only\n",v.label);
            continue;
        }
        if (!boundary_continue() || !bss_ready(comm,expected)) {
            report("Stopped before case %u\n",i+1);
            return;
        }
        BssReply reply={0};
        report("Starting %s\n",v.label);
        Result rc=start_bss_len(comm,v.bytes,v.n,BssSaeCcmp,&reply);
        if (R_FAILED(rc)) {
            report("%s CreateBss %08x. Stopping.\n",v.label,rc);
            return;
        }
        u16 state=0;
        Result check=serviceDispatchOut(comm,30,state);
        if (R_SUCCEEDED(check) && state==3) svcSleepThread(500000000);
        Result stop=serviceDispatch(comm,91);
        unsigned n=reply.bytes[8];
        capture_field("host-reply",v.label,n,reply.bytes+9,33);
        report("%-9s %2u -> %2u  exact %u  state %u (%08x) destroy %08x\n",
            v.label,v.n,n,(unsigned)(n==v.n && !memcmp(reply.bytes+9,v.bytes,v.n)),state,check,stop);
        if (R_FAILED(stop) || R_FAILED(check) || state!=3) return;
    }
    report("Returned to idle %u\n",bss_ready(comm,expected));
}
