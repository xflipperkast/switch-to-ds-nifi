// Run the same synthetic inputs as test_link.py. No WLAN or real peer data.
#include "parent.h"
#include "client.h"
#include "station.h"

extern void report(const char *,...);

static uint32_t update_crc(uint32_t crc,const uint8_t *p,size_t n) {
    for (size_t i=0;i<n;++i) {
        crc^=p[i];
        for (int bit=0;bit<8;bit++)
            crc=(crc>>1)^((crc&1) ? 0xedb88320u : 0);
    }
    return crc;
}

static int replay_room(uint16_t tgid,uint32_t *result) {
    MkdsParent p;
    RoomFields fields={.tgid=tgid,.language=1,
        .name={'N',0,'i',0,'F',0,'i',0,'T',0,'e',0,'s',0,'t'}};
    if (!mkds_begin(&p,&fields,208)) return 0;
    uint32_t crc=0xffffffff;
    for (unsigned peer=1;peer<=2;peer++) {
        uint8_t beacon[MKDS_BEACON_BYTES],reply[MKDS_ASSOC_BYTES];
        MkdsClient client={0};
        uint8_t auth[ClientAuthBytes],request[ClientAssocBytes];
        uint8_t raw[20]={'K',0,'a',0,'r',0,'t',0,'0'+peer};
        for (unsigned i=0;i<2;i++) {
            if (!mkds_beacon(&p,beacon,i*208*1024,0,i)) return 0;
            crc=update_crc(crc,beacon,sizeof(beacon));
        }
        if (!client_begin(&client,peer,beacon+sizeof(beacon)-44,44,auth)) return 0;
        if (!mkds_authenticate(&p,peer,auth,sizeof(auth),reply)) return 0;
        if (!client_authenticated(&client,peer,reply,MKDS_AUTH_BYTES,raw,sizeof(raw),request)) return 0;
        // Check the station input independently of the radio. This address
        // belongs only to the same synthetic fixture used by test_receiver.
        StationRequest station;
        const uint8_t bssid[6]={2,0,0,0,0,1};
        if (!station_request(&station,bssid,1,request+6,request[5])) return 0;
        if (station.length!=32 || memcmp(station.ssid,request+6,32) ||
            memcmp(station.bssid,bssid,6) || station.security) return 0;
        char parent_value[SSID_VALUE_CAPACITY],guest_value[SSID_VALUE_CAPACITY];
        if (!ssid_value(parent_value,sizeof(parent_value),beacon+14,beacon[13]) ||
            !ssid_value(guest_value,sizeof(guest_value),station.ssid,station.length) ||
            strlen(parent_value)!=64 || strlen(guest_value)!=64 ||
            memcmp(parent_value,guest_value,16) || !strcmp(parent_value,guest_value)) return 0;
        GuestIdentity predicted;
        if (!model_guest(&predicted,tgid,raw,sizeof(raw)) ||
            !model_equal(&predicted,request+6,32) || model_equal(&predicted,request+6,1)) return 0;
        raw[8]^=1;
        if (!model_guest(&predicted,tgid,raw,sizeof(raw)) ||
            model_equal(&predicted,request+6,32)) return 0;
        crc=update_crc(crc,auth,sizeof(auth));
        crc=update_crc(crc,reply,MKDS_AUTH_BYTES);
        for (unsigned i=0;i<2;i++) {
            if (!mkds_associate(&p,peer,request,sizeof(request),reply) ||
                read16(reply+2) || read16(reply+4)!=0xc001) return 0;
            crc=update_crc(crc,request,sizeof(request));
            crc=update_crc(crc,reply,sizeof(reply));
            if (!mkds_confirm(&p,peer) || memcmp(p.child,request+14,24)) return 0;
        }
        if (!client_associated(&client,peer,reply,sizeof(reply)) || client.aid!=1) return 0;
        if (!mkds_beacon(&p,beacon,2*208*1024,0,0)) return 0;
        crc=update_crc(crc,beacon,sizeof(beacon));
        mkds_leave(&p,peer);
        if (p.state!=ParentWaiting) return 0;
    }
    *result=~crc;
    return 1;
}

int replay_check(void) {
    static const uint16_t sessions[]={0x8000,0x8100,0x80ff,0xffff};
    // Independent AMCP request bodies and native replies in test_link.py.
    static const uint32_t expected[]={0x67f024e2,0x9cae59e4,0xdf62a4e7,0x58e79c5f};
    unsigned matched=0;
    report("Two-player client and parent check   OFFLINE\nNo room is being broadcast. No DS required.\n\n");
    for (unsigned i=0;i<4;i++) {
        uint32_t crc=0;
        int ok=replay_room(sessions[i],&crc) && crc==expected[i];
        report("Room %u   CRC32 %08x   %s\n",i+1,(unsigned)crc,ok ? "match" : "FAIL");
        matched+=ok;
    }
    report("\n%u/4 exchanges matched the AMCP test cases.\n",matched);
    report("Each case uses slot 1 twice, with a retry and departure.\n");
    report("Guest SSID model (32 bytes, exact vs changed and truncated)   %s\n",
           matched==4 ? "passed" : "unverified");
    report("Station input and binary configuration encoding   %s (offline only)\n",
           matched==4 ? "passed" : "unverified");
    report("No radio link tested.   +  Exit\n");
    return matched==4;
}
