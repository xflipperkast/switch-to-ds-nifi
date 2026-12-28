"""Host-side control flow tests with simulated libnx results. No radio access."""
from pathlib import Path
import tempfile
import subprocess

root = Path(__file__).resolve().parent
stub = r"""
#pragma once
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32, Result;
typedef int Service;
typedef struct { char service_name[33]; int frequency,channel,security_type,static_aes_key_index; } Lp2pGroupInfo;
#define R_FAILED(x) ((x)!=0)
#define R_SUCCEEDED(x) ((x)==0)
#define Lp2pServiceType_App 0
static unsigned long long clock_ms;
static int trial_num, channel;
static u8 session_id[2];
static u8 direct_tag[52];
static int scenario, owner, destroys, adds, deletes, exits, roles, closes;
static Lp2pGroupInfo current;
static Result csrngInitialize(void){return scenario==37;}
static void csrngExit(void){}
static Result csrngGetRandomBytes(void *p,int n){memset(p,0,n);return scenario==38;}
static void lp2pCreateGroupInfo(Lp2pGroupInfo *i){*i=(Lp2pGroupInfo){0};}
#define lp2pGroupInfoSetServiceName(i,n) strcpy((i)->service_name,n)
#define lp2pGroupInfoSetFrequencyChannel(i,f,c) ((i)->frequency=f,(i)->channel=c)
#define lp2pGroupInfoSetMemberCountMax(i,n) ((void)0)
#define lp2pGroupInfoSetPresharedKey(i,k,n) ((void)0)
static Result lp2pInitialize(int type){return scenario==1;}
static void lp2pExit(void){exits++;}
static Result lp2pGetRole(u8 *role){
    *role=owner || scenario==2; roles++;
    return scenario==4 && roles==2;
}
static Result lp2pCreateGroup(Lp2pGroupInfo *i){
    assert(!owner && i->security_type==2 && i->static_aes_key_index==1);
    if(scenario==3) return 1;
    owner=1; current=*i; return 0;
}
static Result lp2pGetGroupInfo(Lp2pGroupInfo *i){*i=current;return scenario==5;}
static Result lp2pGetNetworkInterfaceLastError(void){return 0;}
static Result lp2pDestroyGroup(void){assert(owner);owner=0;destroys++;return 0;}
static void svcSleepThread(int64_t ns){clock_ms+=ns/1000000;}
static bool hosversionAtLeast(int major,int minor,int micro){return minor==1;}
static Result smGetService(Service *s,const char *name){return 0;}
static void serviceClose(Service *s){closes++;}
#define serviceDispatch(...) (scenario==6)
typedef struct {
    int buffer_attrs[1];
    struct {const void *ptr; size_t len;} buffers[1];
} Request;
enum { SfBufferAttr_FixedSize=16, SfBufferAttr_Out=2, SfBufferAttr_HipcPointer=8, SfBufferAttr_In=1, SfBufferAttr_HipcMapAlias=4 };
static Result add(u32 frame,u32 *id,Request request){
    const u8 *bytes=request.buffers[0].ptr;
    assert(request.buffers[0].len==52 && request.buffer_attrs[0]==5);
    assert((trial_num>=5 ? !owner : owner) && !memcmp(bytes,"\x00\x09\xbf\x00",4));
    if (trial_num==6) {
        int n=0;
        assert(bytes[32]=='-');
        for(int i=34;i<=40;i+=2){
            assert(bytes[i]>='0' && bytes[i]<='9' && !bytes[i+1]);
            n=n*10+bytes[i]-'0';
        }
        assert(n==(bytes[16]|((bytes[17]&127)<<8)));
    } else assert(bytes[40]==(scenario>=10 ? '0'+trial_num : 'A'+frame));
    if(scenario>=10) assert(frame==(trial_num==1 ? 2 : trial_num==2 ? 3 : 1));
    static u8 discovery[52];
    if(trial_num==5 && scenario==19){
        memcpy(discovery,bytes,52);
        assert(fwrite(bytes,1,52,stdout)==52);
    }
    if(trial_num==7 && scenario==19){
        assert(clock_ms==0 && discovery[40]=='5' && bytes[40]=='7');
        assert(!memcmp(discovery,bytes,40) && !memcmp(discovery+41,bytes+41,11));
    }
    memcpy(session_id,bytes+16,2);
    if (trial_num==9 && scenario==40) memcpy(direct_tag,bytes,sizeof(direct_tag));
    adds++; *id=987; return scenario==36 || scenario==7 || (scenario==0 && frame==0);
}
#define serviceDispatchInOut(s,cmd,f,id,...) add(f,&id,(Request){__VA_ARGS__})
static Result remove_ie(u32 id){assert((owner || trial_num==8 || trial_num==9 || (trial_num>=5 && scenario==13)) && id==987);deletes++;return scenario==8;}
#define serviceDispatchIn(s,cmd,id) remove_ie(id)
enum { LdnAcceptPolicy_AlwaysAccept=0, LdnSecurityMode_Product=1, LdnServiceType_User=0, LdnAcceptPolicy_AlwaysReject=1 };
typedef struct { int security_mode,passphrase_size; u8 passphrase[64]; } LdnSecurityConfig;
typedef struct { u8 bytes[32]; } LdnSecurityParameter;
typedef struct { struct { int local_communication_id; } intent_id;
    int channel,node_count_max,local_communication_version; } LdnNetworkConfig;
typedef struct { char user_name[33]; } LdnUserConfig;
typedef struct { struct { int channel; struct {u8 len; char str[33];} ssid; } common;
    int security_mode,station_accept_policy,node_count,node_count_max; } LdnNetworkInfo;
static int opens, releases, created, torn_down, running;
#define MAKEHOSVERSION(a,b,c) 2210
#define hosversionGet() (scenario==26 ? 2200 : 2210)

static Result session_command(unsigned cmd,const void *in){
    if(cmd==51)return remove_ie(*(const u32*)in);
    const u8 *bytes=in;
    assert(bytes[0]==2 && bytes[1]==(scenario>=40 ? 0 : 2) && !bytes[2]);
    if(cmd==0){opens++;return scenario==23 || scenario==41;}
    assert(cmd==1 && opens==1 && scenario!=23);
    releases++;
    return scenario==24;
}
typedef int Handle;
#define INVALID_HANDLE 0
#define KERNELRESULT(x) 1
typedef struct { u8 state_change; } LdnNodeLatestUpdate;
static int reads, policy_seen;
static int waits, released, snapshots, mode, observed;
static Result svcWaitSynchronizationSingle(Handle h,int t){
    assert(h==42 && t==(trial_num>=8 ? 10000000 : 50000000));
    ++waits;
    if(mode==1 && waits==3){clock_ms+=10;return 0;}
    svcSleepThread(t);
    return 1;
}
static void svcCloseHandle(Handle h){assert(h==42);released++;}
typedef struct { int out_handle_attrs[1],out_num_objects; Handle *out_handles; Service *out_objects; } Args;
#define SfOutHandleAttr_HipcCopy 1
static Result dispatch(int cmd,Args args){
    if(cmd==91) {
        assert(running && opens==1 && releases==0);
        torn_down++;
        running=0;
        return scenario==32;
    }
    if(cmd==93){if(mode==2)return 1; *args.out_handles=42;}
    return scenario==6;
}
static Result snapshot(int cmd,u32 *value,Request req){
    assert(req.buffer_attrs[0]==10 && req.buffers[0].len==(cmd==32 ? 256 : 320));
    if(cmd==32){ *value=0; return 0; }
    assert(cmd==94);
    ++snapshots;
    *value=snapshots==4 && (scenario<50 || scenario==51);
    if(scenario>=63) {
        *value=snapshots>=(scenario==67 ? 1401 : 4);
        if(scenario==64 && snapshots>=24)*value=0;
        if(scenario==65 && snapshots>=14)*value=2;
        if(scenario==68 && snapshots>=12)return 1;
    }
    return mode==2 || scenario==56;
}
#undef serviceDispatch
#define serviceDispatch(s,cmd,...) dispatch(cmd,(Args){__VA_ARGS__})
#define serviceDispatchOut(s,cmd,out,...) snapshot(cmd,&(out),(Request){__VA_ARGS__})
static Result ldnGetNetworkInfoAndHistory(LdnNetworkInfo *n,LdnNodeLatestUpdate *u,int count){
    assert(owner && count==8);
    reads++;
    n->node_count=reads==4 ? 2 : 1;
    if (reads==4) u[1].state_change=1;
    return 0;
}
static int ap, rejected;
static Result ldnInitialize(int type){return scenario==10;}
static Result ldnOpenAccessPoint(void){ap=scenario!=11;return !ap;}
static Result ldnSetStationAcceptPolicy(int policy){
    assert(ap && policy==(trial_num==7 ? 0 : 1)); policy_seen=policy;
    rejected=scenario!=12;
    return !rejected;
}
static Result ldnCreateNetworkPrivate(LdnSecurityConfig *s,LdnSecurityParameter *p,
    LdnUserConfig *u,LdnNetworkConfig *cfg,void *list,int size){
    assert(ap && rejected && cfg->node_count_max==(trial_num==7 ? 2 : 1) && cfg->channel==(trial_num==4 ? 6 : 1));
    channel=cfg->channel;
    assert(s->security_mode==1 && !list && !size);
    owner=scenario!=13;
    return !owner;
}
static Result ldnGetNetworkInfo(LdnNetworkInfo *n){
    n->common.channel=scenario==15 ? 11 : channel;
    n->station_accept_policy=scenario==16 ? !policy_seen : policy_seen;
    n->node_count_max=(scenario==17)!=(trial_num==7) ? 2 : 1;
    n->node_count=scenario==18 ? 2 : 1;
    n->security_mode=1;
    return scenario==14;
}
static Result ldnDestroyNetwork(void){assert(owner);owner=0;destroys++;return 0;}
static Result ldnCloseAccessPoint(void){assert(ap && !owner);ap=0;return 0;}
static void ldnExit(void){assert(!ap);exits++;}
"""
checks = r"""
#undef serviceDispatchIn
#define serviceDispatchIn(s,cmd,in) session_command(cmd,&(in))
#undef serviceDispatchOut
static Result session_info(int cmd, void *out,Request req){
    if(cmd==90){
        assert(!running && opens==1 && !releases && !ap && !owner);
        assert(req.buffers[0].len==128 && req.buffer_attrs[0]==25);
        const u8 *p=req.buffers[0].ptr;
        assert(!memcmp(p,"\x60\x09\x01\x00",4) && p[0x5c]==32);
        if(scenario>=50) {
            assert(!memcmp(p+4,(u8[88]){0},88));
            assert(!memcmp(p+0x5d,"\x25\0\0\0",4));
            assert(!memcmp(p+0x63,(u8[29]){0},29));
        } else {
            assert(p[12]==(scenario>=40 ? 8 : 9));
            assert(!memcmp(p+0x18,"00000000000000000000000000000000",33));
        }
        if(scenario>=34)assert(p[0x5d]==0x25 && !memcmp(p+0x61,session_id,2));
        else if(created<3){
            char text[]="NiFiTest-0123456789abcdef-ABCDEF";
            if(created)text[created==1 ? 8 : 24]=0;
            assert(!memcmp(p+0x5d,text,32));
        }else assert(!memcmp(p+0x5d,"\x25\x00\x00\x00\x52\x81",6));
        created++;
        if(scenario>=44 && scenario<=47) {
            const u8 tail[24]={'T',0,'E',0,'S',0,'T',0,0,0,'A',0,'B',0,'C',0,'D',0,'Z'};
            assert(!memcmp(p+0x5d+8,tail,sizeof(tail)));
        }
        if(scenario==31 || scenario==35 || scenario==43 || scenario==54)return 1;
        running=1;
        // Model the measured 0.31 replies. A zero in the binary name
        // ends the name in the direct WLAN response.
        const u8 *zero=memchr(p+0x5d,0,32);
        u8 len=zero ? zero-(p+0x5d) : 32;
        ((u8*)out)[8]=len;
        memcpy((u8*)out+9,p+0x5d,len);
        if(scenario>=45 && scenario<=47) {
            memcpy((u8*)out+9,p+0x5d,32);
            if(scenario!=46) ((u8*)out)[8]=32;
            if(scenario==47) ((u8*)out)[9+31]^=1;
        }
        // Export only the mocked room IE and binary name. Never export
        // the IPC request or credentials. The reply length is simulated.
        if(scenario==40){
            assert(direct_tag[40]=='9' && direct_tag[16]==p[0x61] && direct_tag[17]==p[0x62]);
            assert(fwrite(direct_tag,1,52,stdout)==52);
            assert(fwrite(p+0x5d,1,32,stdout)==32);
        }
        return 0;
    }
    bool local=scenario==11 || scenario>=30;
    if(cmd==30){
        *(u16*)out=local ? (!opens ? 1 : running ? 3 : 2) : 3;
        return running && scenario==33;
    }
    assert(cmd==31);
    memcpy(out, local && !opens ? "\x00\x05\x02" :
           scenario>=40 && scenario!=42 ? "\x02\x00\x00" :
           scenario==22 || (local && opens && scenario!=30) ? "\x02\x02" : "\x01\x01",3);
    return scenario==21;
}
#define serviceDispatchOut(s,cmd,out,...) session_info(cmd,&(out),(Request){__VA_ARGS__})
#define NIFI_LOCAL
typedef int NifmInternetConnectionType, NifmInternetConnectionStatus, LdnState;
enum {LdnState_None=0,LdnState_Initialized=1};
static Result ldnGetState(int *state){ *state=scenario==58 ? 3 : 1; return 0; }
static Result nifmGetCurrentIpAddress(u32 *out){
    *out=scenario==52 || (scenario==53 && running) || (scenario==69 && snapshots>=10);
    return scenario==59 ? 1 : *out ? 0 : 0x2586e;
}
static Result nifmGetInternetConnectionStatus(int *type,u32 *bars,int *status){
    return scenario==57 ? 0 : 0xe26e;
}
bool local_continue(void){return (scenario!=55 && scenario!=66) || clock_ms<50;}
#include "direct.c"
#include <stdarg.h>
static int reports;
void report(const char *fmt,...) {
    if(!strncmp(fmt,"Synthetic 32-byte",17)){
        va_list args;
        va_start(args,fmt);
        assert(va_arg(args,unsigned)==(scenario==45));
        assert(va_arg(args,unsigned)==(scenario!=44));
        va_end(args);
        ++reports;
    }
    if(scenario>=50) assert(!running);
    if(!strncmp(fmt,"WLAN snapshots ",15) && scenario>=50){
        assert(!reads && torn_down==1);
    } else if(!strncmp(fmt,"WLAN snapshots ",15) && trial_num>=8){
        assert(reads==0 && running && snapshots==3001);
        observed++;
    } else if(!strncmp(fmt,"WLAN snapshots ",15)){
        va_list args;
        va_start(args,fmt);
        assert(va_arg(args,unsigned)==(mode==2 ? 0 : reads+1));
        assert(va_arg(args,unsigned)==(mode==2 ? 0 : 2));
        va_end(args);
        observed++;
    }
    if(!strncmp(fmt,"Trial ",6)){
        va_list args;
        va_start(args,fmt);
        trial_num=va_arg(args,unsigned);
        va_end(args);
    }
}
static int readings, hosted;
void radio_status(void) { readings++; hosted+=owner; }
unsigned long long ms(void){return clock_ms;}
int main(void){
    for(scenario=0;scenario<=9;scenario++){
        destroys=adds=deletes=exits=roles=closes=0;
        clock_ms=0;
        host_test();
        assert(!owner);
        assert(exits==(scenario!=1));
        assert(destroys==(scenario==0 || scenario>=4));
        assert(closes==(scenario==6 ? 1 : scenario==0 || scenario>=7 ? 2 : 0));
        assert(adds==(scenario==8 ? 1 : scenario==0 || scenario>=7 ? 2 : 0));
        assert(deletes==(scenario==9 ? 2 : scenario==0 || scenario==8 ? 1 : 0));
        assert(clock_ms<=31000);
    }
    for(scenario=10;scenario<=19;scenario++){
        rejected=destroys=adds=deletes=exits=closes=0;
        clock_ms=0;
        trial_num=1;
        run_trial(trial_num,false);
        assert(!owner && !ap);
        assert(exits==(scenario!=10) && destroys==(scenario>=14));
        assert(adds==(scenario==19) && deletes==adds);
        assert(clock_ms==(scenario==19 ? 15000 : 0));
    }
    destroys=adds=deletes=exits=0;
    clock_ms=0;
    ldn_host_test(false);
    assert(!owner && !ap && destroys==4 && exits==4);
    assert(adds==18 && deletes==18 && clock_ms==60000);
    ldn_host_test(true);
    assert(!owner && !ap && destroys==5 && adds==19 && deletes==19 && clock_ms==75000);
    readings=hosted=adds=deletes=destroys=exits=0;
    ldn_measure();
    assert(readings==8 && hosted==2 && !adds && !deletes);
    assert(!owner && !ap && destroys==2 && exits==2);
    for(scenario=13;scenario<=19;scenario++){
        adds=deletes=destroys=0;
        clock_ms=0;
        ldn_pretest();
        assert(!owner && !ap && adds==1 && deletes==1 && destroys==(scenario!=13));
        assert(clock_ms==(scenario==19 ? 15000 : 0));
    }
    scenario=19;
    clock_ms=4321;
    ldn_numbered();
    assert(visible_code==4321 && !ap && !owner);
    clock_ms=4321;
    ldn_numbered();
    assert(visible_code==4322 && !ap && !owner);
    scenario=13;
    ldn_numbered();
    assert(visible_code==-1 && !ap && !owner);
    for(scenario=13;scenario<=19;scenario++){
        reads=clock_ms=adds=deletes=0;
        ldn_join_test();
        assert(!owner && !ap && adds==1 && deletes==1);
        assert(reads==(scenario==19 ? 600 : 0));
    }
    assert(waits==600 && released==1 && observed==1);
    scenario=19;
    for(mode=1;mode<=2;mode++){
        reads=clock_ms=waits=released=observed=snapshots=0;
        ldn_join_test();
        assert(!owner && !ap && observed==1 && clock_ms>=30000 && clock_ms<30050);
        assert(waits==(mode==1 ? 3 : 0) && released==(mode==1));
    }
    for(scenario=10;scenario<=11;scenario++){
        exits=readings=clock_ms=opens=releases=0;
        profile_test();
        assert(!owner && !ap && readings==(scenario==10 ? 1 : 3));
        assert(exits==(scenario==11) && clock_ms==(scenario==11 ? 2000 : 0) && opens==exits && releases==opens);
    }
    assert(created==4 && torn_down==4 && !running);
    for(scenario=30;scenario<=33;scenario++){
        exits=readings=clock_ms=opens=releases=created=torn_down=0;
        profile_test();
        assert(!owner && !ap && exits==1 && opens==1 && releases==1);
        assert(created==(scenario!=30) && torn_down==(scenario>=32) && !running);
    }
    BssReply fixture={0};
    const u8 name[32]={0x25,0,0,0,0x52,0x81};
    fixture.bytes[8]=1;
    fixture.bytes[9]=name[0];
    assert(bss_ssid_state(&fixture,0x8152)==BssTruncated);
    fixture.bytes[8]=32;
    memcpy(fixture.bytes+9,name,32);
    assert(bss_ssid_state(&fixture,0x8152)==BssParentName);
    assert(bss_ssid_state(&fixture,0x8153)==BssMismatch);
    fixture.bytes[8]=255;
    assert(bss_ssid_state(&fixture,0x8152)==BssMismatch);
    fixture.bytes[8]=32;
    fixture.bytes[18]=7;
    assert(bss_ssid_state(&fixture,0x8152)==BssMismatch);
    fixture.bytes[18]=0;
    for(scenario=34;scenario<=38;scenario++){
        exits=readings=clock_ms=opens=releases=created=torn_down=adds=deletes=0;
        observed=reads=mode=waits=released=snapshots=0;
        direct_host_test();
        assert(!owner && !ap && !running && exits==1 && releases==1);
        assert(adds==1 && deletes==(scenario!=36) && created==(scenario<36));
        assert(torn_down==(scenario==34) && observed==torn_down && released==observed);
        assert(clock_ms==(scenario==34 ? 30000 : 0));
    }
    for(scenario=40;scenario<=43;scenario++){
        exits=readings=clock_ms=opens=releases=created=torn_down=adds=deletes=0;
        observed=reads=mode=waits=released=snapshots=0;
        psk_test();
        assert(!owner && !ap && !running && exits==1 && releases==(scenario!=41));
        assert(adds==(scenario==40 || scenario==43) && deletes==adds && created==adds);
        assert(torn_down==(scenario==40) && observed==torn_down && released==observed);
        assert(clock_ms==(scenario==40 ? 30000 : 0));
    }
    for(scenario=44;scenario<=47;scenario++){
        exits=readings=clock_ms=opens=releases=created=torn_down=adds=deletes=0;
        observed=reads=mode=waits=released=snapshots=reports=0;
        synthetic_test();
        assert(!running && exits==1 && releases==1 && reports==1);
        assert(created==1 && torn_down==1 && adds==1 && deletes==1);
        assert(clock_ms==30000 && observed==1 && released==1);
    }
    for(scenario=50;scenario<=62;scenario++){
        exits=readings=clock_ms=opens=releases=created=torn_down=adds=deletes=0;
        observed=reads=mode=waits=released=snapshots=0;
        if(scenario==61)mode=1;
        if(scenario==62)mode=2;
        local_probe(scenario!=60);
        assert(!owner && !ap && !running && exits==1 && releases==1);
        assert(adds==deletes && created<=1 && torn_down==(created && scenario!=54));
        if(scenario==52 || (scenario>=57 && scenario<=60)) assert(!created);
        else assert(created==1);
        if(scenario==50)assert(clock_ms==15000 && snapshots>1000);
        else assert(clock_ms<500);
        if(scenario==51)assert(snapshots==4);
        if(scenario==61)assert(snapshots==3 && released==1);
        if(scenario==62)assert(!snapshots && !released);
    }
    for(scenario=63;scenario<=70;scenario++){
        exits=readings=clock_ms=opens=releases=created=torn_down=adds=deletes=0;
        observed=reads=mode=waits=released=snapshots=0;
        if(scenario==70) mode=1;
        local_hold_test();
        assert(!owner && !ap && !running && exits==1 && releases==1);
        assert(created==1 && torn_down==1 && adds==1 && deletes==1 && released==1);
        if(scenario==63 || scenario==70)assert(clock_ms==5030 && snapshots==504);
        if(scenario==64)assert(clock_ms==230 && snapshots==24);
        if(scenario==65)assert(clock_ms==130 && snapshots==14);
        if(scenario==66)assert(clock_ms==50);
        if(scenario==67)assert(clock_ms==15000);
        if(scenario==68)assert(snapshots==12);
        if(scenario==69)assert(snapshots==10);
    }
    for(scenario=20;scenario<=26;scenario++){
        opens=releases=closes=0;
        direct_test();
        assert(opens==(scenario==20 || (scenario>=23 && scenario<=25)));
        assert(releases==(opens && scenario!=23));
        assert(closes==(scenario==26 ? 0 : 2));
    }
}
"""
with tempfile.TemporaryDirectory() as tmp:
    path = Path(tmp)
    (path / "switch.h").write_text(stub)
    (path / "test.c").write_text('#include "host.c"\n#include "ldn_host.c"\n' + checks)
    subprocess.run(["cc", "-Wall", "-Werror", "-I", tmp, "-I", str(root),
                    str(path / "test.c"), "-o", str(path / "test")], check=True)
    sample = subprocess.check_output([str(path / "test")])
    # The trial 7 join fixture is checked against this trial 5 discovery sample above.
    assert len(sample)==52+52+32
    sample, direct = sample[:52], sample[52:]
    assert direct[24:44] == "NiFiTest9".encode("utf-16le")+bytes(2)
    assert direct[52:] == direct[12:18]+bytes(26)
    assert sample[24:44] == "NiFiTest5".encode("utf-16le")+bytes(2)
    assert sample[44:] == bytes([0x10])+bytes(7)
    if __name__ == "__main__":
        import sys
        if "--sample" in sys.argv:
            print(sample.hex())
        if "--direct" in sys.argv:
            print(direct.hex())
print("LP2P, LDN, direct WLAN and BSS lifecycle tests passed")
