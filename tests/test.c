#include <assert.h>
#include <stdio.h>
#include "observe.h"
#include "radio.h"
#include "association.h"

int main(int argc,char **argv) {
    int emit=argc==2 && !strcmp(argv[1],"--scan-vectors");
    if (argc!=1 && !emit) return 2;
    uint8_t parent[32], child[32];
    mkds_parent_ssid(parent,0x8100);
    assert(!memcmp(parent,(uint8_t[32]){0x25,0,0,0,0,0x81},32));
    for (unsigned len=0;len<=33;len++)
        assert(mkds_room_matches(parent,len,0x8100)==(len==32));
    assert(!mkds_room_matches(parent,32,0x8101));
    for (unsigned i=0;i<32;i++) {
        memcpy(child,parent,32);
        child[i]^=1;
        assert(mkds_room_matches(child,32,0x8100)==(i>=8));
    }
    // Same rate membership, different mandatory flags. The retail
    // parent distinguishes them. The 1/2 Mbps masks alone do not.
    const uint8_t basic[]={0x82,0x84}, optional[]={0x82,0x84,11,22};
    const uint8_t incompatible[]={0x82,0x84,0x8b,0x96};
    assert(mkds_parent_rates(basic,2) && mkds_parent_rates(optional,4));
    assert(!mkds_parent_rates(incompatible,4) && !mkds_parent_rates(basic,1));
    uint8_t assoc[44]={0x21,0,1,0,0,32,[38]=1,2,0x82,0x84,1,0};
    memcpy(assoc+6,parent,32);
    assoc[14]='A';
    for (unsigned len=0;len<42;++len)
        assert(mkds_association_status(assoc,len,0x8100)!=MkdsBodyAccepted);
    assert(mkds_association_status(assoc,42,0x8100)==MkdsBodyAccepted);
    assert(mkds_association_status(assoc,42,0x8101)==MkdsWrongRoom);
    assert(mkds_association_status(assoc,43,0x8100)==MkdsMalformed);
    assert(mkds_association_status(assoc,44,0x8100)==MkdsMalformed);
    assoc[42]=0;
    assert(mkds_association_status(assoc,44,0x8100)==MkdsMalformed);
    assoc[39]=255;
    assert(mkds_association_status(assoc,42,0x8100)==MkdsMalformed);
    // Synthetic vendor element with timing fields and a Normal Mode WM header.
    uint8_t sample[54] = {0xdd,52,0,9,0xbf,0,0,0,0,0,1,0,1,0,0x25,0,0,0,3,0x80,28,1};
    unsigned hits = 0;
    for (size_t i=0; i<sizeof(sample); ++i)
        assert(inspect_elements(sample, i, &hits,NULL) == 0);
    assert(!hits);
    assert(inspect_elements(sample, sizeof(sample), &hits,NULL) == 1 && hits == 1);
    sample[12] = 0; // Retail DS WM version
    uint8_t scan[70] = {70,0,0,0,70,0,0,0,1,0,0,0,58};
    memcpy(scan+16,sample,sizeof(sample));
    ScanSummary result;
    assert(parse_scan(scan,sizeof(scan),&result) && result.rooms==1 && result.first==scan+26);
    Observation obs={0};
    assert(!observe(&obs,&result,0) && observe(&obs,&result,1));
    assert(!preview_client(&obs,&result));
    assert(!observe(&obs,&result,1));
    scan[24]++;
    scan[61]++;
    assert(!observe(&obs,&result,1));
    scan[61]--;
    result.rooms=2;
    assert(!observe(&obs,&result,1));
    result.rooms=1;
    assert(observe(&obs,&result,1) && obs.samples==2);
    assert(preview_client(&obs,&result));
    scan[34]^=1;
    assert(!preview_client(&obs,&result));
    scan[34]^=1;
    wipe_scan(&obs,sizeof(obs));
    assert(!memcmp(&obs,(uint8_t[sizeof(obs)]){0},sizeof(obs)));
    scan[24]--;
    scan[12]=57;
    assert(!parse_scan(scan,sizeof(scan),&result) && !result.rooms);
    scan[12]=58;
    scan[8]=2;
    assert(!parse_scan(scan,sizeof(scan),&result));
    assert(!result.first && !result.rooms);
    for (size_t n=0; n<sizeof(scan); ++n)
        assert(!parse_scan(scan,n,&result));
    scan[12]=0;
    assert(!parse_scan(scan,sizeof(scan),&result));
    scan[12]=59;
    assert(!parse_scan(scan,sizeof(scan),&result));
    // A plausible signature must never run into a neighboring record.
    scan[12]=40;
    scan[52]=18;
    assert(parse_scan(scan,sizeof(scan),&result) && !result.rooms && !result.first);
    scan[4]=71;
    assert(!parse_scan(scan,sizeof(scan),&result));
    uint8_t empty[12]={12,0,0,0,12};
    assert(parse_scan(empty,sizeof(empty),&result) && !result.records);
    RoomFields r = {.timing={0x1234,0x5678}, .tgid=0x8003, .language=2,
                    .children=1, .name={'N',0,'X'}};
    uint8_t ie[ROOM_IE_BYTES];
    assert(encode_room(ie,&r));
    const uint8_t expected[54] = {
        221,52,0,9,191,0,52,18,120,86,1,0,0,0,37,0,0,0,3,128,28,1,188,1,54,0,
        'N',0,'X',[46]=33
    };
    assert(!memcmp(expected,ie,sizeof(ie)));
    const uint8_t *g=NULL;
    assert(inspect_elements(ie,sizeof(ie),&hits,&g)==1 && g==ie+10);
    RoomFields parsed=room_fields(g);
    assert(parsed.language==2 && parsed.children==1 && parsed.tgid==0x8003);
    assert(encode_room(ie,&parsed) && !memcmp(expected,ie,sizeof(ie)));
    ie[47]=1; // Ghost exchange
    assert(!inspect_elements(ie,sizeof(ie),&hits,NULL));
    ie[47]=0;
    ie[46]=7;
    assert(!inspect_elements(ie,sizeof(ie),&hits,NULL));
    r.children=7;
    assert(!encode_room(ie,&r));
    r.children=0;
    r.tgid=1;
    assert(!encode_room(ie,&r));
    assert(!model_room_timing(&r,0,263));
    assert(model_room_timing(&r,0,0) && r.timing[0]==10 && r.timing[1]==0);
    assert(model_room_timing(&r,127,2) && r.timing[1]==0);
    assert(model_room_timing(&r,191,2) && r.timing[1]==1);
    assert(model_room_timing(&r,4194303,0) && r.timing[1]==65535);
    assert(model_room_timing(&r,4194304,0) && r.timing[1]==0);
    uint8_t radio[83]={83,0,0,0,83,0,0,0,1,0,0,0,71,0,0,0,
                       1,2,130,132,3,1,13,5,4,0,1,0,0};
    memcpy(radio+29,sample,54);
    RadioInfo info;
    assert(parse_scan(radio,sizeof(radio),&result) && radio_info(&result,&info));
    assert(info.channel==13 && info.basic==3 && info.supported==3 && info.dtim==1);
    assert(info.parent_rates_ok);
    radio[19]=0x96;
    assert(radio_info(&result,&info) && !info.parent_rates_ok);
    radio[19]=4;
    assert(radio_info(&result,&info) && info.basic==1);
    radio[22]=15;
    assert(!radio_info(&result,&info));
    radio[22]=1;
    radio[24]=5;
    assert(!radio_info(&result,&info));
    uint8_t tags[TAG_BYTES];
    assert(encode_tags(tags,&parsed,1,1,2));
    assert(!memcmp(tags+14,expected,54));
    assert(!encode_tags(tags,&parsed,1,2,2));
    assert(!encode_tags(tags,&parsed,0,1,2));
    assert(!encode_tags(tags,&parsed,15,1,2));
    // Synthetic WLAN records using both observed channel/interval pairs.
    // No captured identity, SSID or DS player data is needed.
    for (unsigned session=0; session<2; ++session) {
        uint8_t snapshot[173]={173,0,0,0,173,0,0,0,1,0,0,0,161};
        uint8_t *payload=snapshot+16;
        uint8_t channel=session ? 7 : 1;
        payload[54]=session ? 215 : 208;
        payload[56]=0x21;
        const uint8_t prefix[]={1,2,130,132,3,1,channel,5,5,1,2,0,0,0};
        memcpy(payload+89,prefix,sizeof(prefix));
        memcpy(payload+103,expected,54);
        write16(payload+103+18,0x8000+channel);
        assert(parse_scan(snapshot,sizeof(snapshot),&result) && result.rooms==1);
        assert(radio_info(&result,&info) && info.start==89 && info.channel==channel);
        assert(info.dtim==2 && info.basic==3 && info.supported==3);
        RoomFields decoded=room_fields(result.first);
        assert(encode_tags(tags,&decoded,info.channel,1,info.dtim));
        assert(!memcmp(tags,payload+89,TAG_BYTES));
        Observation room={0};
        assert(!observe_station(&room,&result,1));
        payload[4]=1;
        assert(!observe_station(&room,&result,1));
        payload[4]=2;
        payload[9]=channel;
        assert(observe_station(&room,&result,1) && room.channel==channel);
        assert(!preview_join(&room,&result));
        payload[103+8]++;
        payload[9]^=1;
        assert(!observe_station(&room,&result,1) && room.samples==1);
        payload[9]^=1;
        payload[89+6]=channel==1 ? 7 : 1;
        assert(!observe_station(&room,&result,1));
        payload[89+6]=channel;
        assert(observe_station(&room,&result,1) && preview_join(&room,&result));
        payload[9]^=1;
        assert(!preview_join(&room,&result));
        payload[9]^=1;
        uint8_t raw[32],want[32]={0x25,0,0,0,channel,0x80,0,0,
                                  'N',0,'X',0,'T',0,'e',0,'s',0,'t'};
        char command[SsidCommandSize];
        assert(preview_identity(&room,&result,raw) && !memcmp(raw,want,32));
        assert(binary_ssid_command(command,sizeof(command),raw,32));
        if (emit) {
            printf("scan%u,",channel);
            for (unsigned j=0;j<32;j++) printf("%02x",(unsigned)raw[j]);
            printf(",%s\n",command);
        }
        payload[89+3]=0x96;
        assert(!preview_join(&room,&result));
    }
    uint32_t name[10];
    assert(host_name(&parsed,name)==2 && name[0]=='N' && name[1]=='X');
    RoomFields named={.name={0xe9,0,0x42,0x30,0x3d,0xd8,0x80,0xde,27,0,32,0,255,255}};
    assert(host_name(&named,name)==4 && name[0]==0xe9 && name[1]==0x3042);
    assert(name[2]==0x1f680 && name[3]=='?');
    for (unsigned i=0;i<10;i++) write16(named.name+2*i,'0'+i);
    assert(host_name(&named,name)==10 && name[9]=='9');
    write16(named.name+18,0xd800);
    assert(host_name(&named,name)==10 && name[9]=='?');
    named.name[0]=0;
    assert(!host_name(&named,name));
    uint8_t pair[128]={128,0,0,0,128,0,0,0,2,0,0,0,58};
    memcpy(pair+16,expected,54);
    pair[70]=58;
    memcpy(pair+74,expected,54);
    pair[100]='B';
    assert(parse_scan(pair,sizeof(pair),&result) && result.rooms==2);
    assert(result.hosts[0][16]=='N' && result.hosts[1][16]=='B');
    sample[21]=0;
    assert(!inspect_elements(sample,sizeof(sample),&hits,NULL));
    sample[21] = 3;
    assert(!inspect_elements(sample, sizeof(sample), &hits,NULL));
    sample[21] = 1;
    sample[14] = 0;
    assert(!inspect_elements(sample, sizeof(sample), &hits,NULL));
    sample[14] = 0x25;
    sample[1] = 255;
    assert(!inspect_elements(sample, sizeof(sample), &hits,NULL));
    return 0;
}
