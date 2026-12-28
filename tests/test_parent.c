// Standalone host state checks. No sockets or wireless services.
#include <assert.h>
#include <stdarg.h>
#include <stdio.h>
#include "parent.h"
#include "client.h"

void report(const char *fmt,...) {
    va_list args;
    va_start(args,fmt);
    vprintf(fmt,args);
    va_end(args);
}
int replay_check(void);

static void check_client(const uint8_t *info) {
    MkdsClient c={0};
    uint8_t auth[6],request[ClientAssocBytes],local[20]={'X',[19]=0xfe};
    uint8_t answer[6]={0,0,2};
    uint8_t reply[10]={0x21,0,0,0,7,0xc0,1,2,0x82,0x84};
    for (size_t n=0;n<44;n++) assert(!client_begin(&c,1,info,n,auth));
    assert(client_begin(&c,1,info,44,auth));
    assert(!client_associated(&c,1,reply,sizeof(reply)));
    assert(!client_authenticated(&c,2,answer,6,local,20,request));
    answer[4]=19;
    assert(!client_authenticated(&c,1,answer,6,local,20,request) && c.state==ClientIdle);
    answer[4]=0;
    for (int attempt=0;attempt<2;attempt++) {
        assert(client_begin(&c,1,info,44,auth));
        assert(client_authenticated(&c,1,answer,6,local,20,request));
        assert(!memcmp(request+14,local,20));
        assert(!client_associated(&c,2,reply,10));
        for (size_t n=0;n<10;n++) assert(!client_associated(&c,1,reply,n));
        reply[4]=8;
        assert(!client_associated(&c,1,reply,10));
        reply[4]=7;
        reply[9]=0x96;
        assert(!client_associated(&c,1,reply,10));
        reply[9]=0x84;
        if (!attempt) {
            reply[2]=18;
            assert(!client_associated(&c,1,reply,10) && c.state==ClientIdle && !c.aid);
            reply[2]=0;
        }
    }
    assert(client_associated(&c,1,reply,10) && c.state==ClientLinked && c.aid==7);
    assert(!client_begin(&c,1,info,44,auth));
}

int main(void) {
    assert(replay_check());
    MkdsParent p={0};
    uint8_t beacon[MKDS_BEACON_BYTES],reply[10];
    uint8_t auth[]={0,0,1,0,0,0};
    uint8_t req[42]={0x21,0,1,0,0,32,[38]=1,2,0x82,0x84};
    GuestIdentity guest;
    uint8_t raw[20]={'K',[19]=0xff};
    assert(!model_guest(&guest,0x7fff,raw,20));
    assert(!model_guest(&guest,0x8000,NULL,20));
    assert(!model_guest(&guest,0x8000,raw,19));
    assert(!model_guest(&guest,0x8000,raw,21));
    assert(model_guest(&guest,0x8100,raw,20));
    assert(guest.length==32 && guest.bytes[5]==0x81 && guest.bytes[27]==0xff);
    assert(model_equal(&guest,guest.bytes,32));
    assert(!model_equal(&guest,guest.bytes,33));
    assert(!model_equal(&guest,NULL,32));
    assert(!model_guest(&guest,0x8000,NULL,20) && !guest.length);
    assert(!memcmp(guest.bytes,(uint8_t[32]){0},32));
    RoomFields room={.tgid=0x8176,.language=1,.name={'H'}};
    assert(mkds_begin(&p,&room,208));
    assert(mkds_beacon(&p,beacon,0,0,0));
    check_client(beacon+sizeof(beacon)-44);
    assert(read16(beacon+10)==0x21 && read16(beacon+8)==208);
    assert(beacon[12]==0 && beacon[13]==32);
    assert(mkds_room_matches(beacon+14,32,room.tgid));
    assert(!memcmp(beacon+22,(uint8_t[24]){0},24));
    assert(!memcmp(beacon+MKDS_TAG_OFFSET,(uint8_t[]){1,2,0x82,0x84,3,1,1},7));
    assert(!mkds_beacon(&p,beacon,0,0,2));
    mkds_parent_ssid(req+6,room.tgid);
    req[14]='A';
    assert(!mkds_associate(&p,1,req,sizeof(req),reply));
    assert(!mkds_authenticate(&p,0,auth,6,reply));
    assert(!mkds_authenticate(&p,1,auth,5,reply));
    assert(mkds_authenticate(&p,1,auth,6,reply));
    assert(!memcmp(reply,(uint8_t[]){0,0,2,0,0,0},6));
    assert(!mkds_associate(&p,2,req,sizeof(req),reply));
    for (size_t n=0;n<sizeof(req);n++){
        assert(!mkds_associate(&p,1,req,n,reply) || read16(reply+2));
        assert(!mkds_confirm(&p,1));
    }
    req[10]^=1;
    assert(mkds_associate(&p,1,req,sizeof(req),reply) && read16(reply+2)==1);
    req[10]^=1;
    req[41]=0x96;
    assert(mkds_associate(&p,1,req,sizeof(req),reply) && read16(reply+2)==18);
    req[41]=0x84;
    req[0]=0x31;
    assert(mkds_associate(&p,1,req,sizeof(req),reply) && read16(reply+2)==10);
    req[0]=0x21;
    assert(mkds_associate(&p,1,req,sizeof(req),reply));
    assert(read16(reply+4)==0xc001 && !p.room.children);
    assert(!mkds_confirm(&p,2));
    req[14]='B';
    assert(mkds_associate(&p,1,req,sizeof(req),reply));
    assert(read16(reply+2)==1 && read16(reply+4)==0);
    assert(p.state==ParentPending && p.child[0]=='A' && !p.room.children);
    req[14]='A';
    assert(mkds_associate(&p,1,req,sizeof(req),reply) && read16(reply+4)==0xc001);
    assert(mkds_confirm(&p,1) && p.room.children==1);
    assert(p.child[0]=='A' && p.child[1]==0);
    assert(mkds_associate(&p,1,req,sizeof(req),reply) && read16(reply+4)==0xc001);
    assert(mkds_confirm(&p,1) && p.room.children==1);
    assert(mkds_authenticate(&p,2,auth,6,reply) && read16(reply+4)==19);
    mkds_leave(&p,2);
    assert(p.room.children==1);
    mkds_leave(&p,1);
    assert(!p.room.children && !memcmp(p.child,(uint8_t[24]){0},24));
    assert(!mkds_confirm(&p,1));
    assert(mkds_authenticate(&p,2,auth,6,reply));
    assert(!read16(reply+4));
    assert(mkds_associate(&p,2,req,sizeof(req),reply) && p.state==ParentPending);
    mkds_leave(&p,2);
    assert(p.state==ParentWaiting && !mkds_confirm(&p,2));
    assert(!p.room.children && !memcmp(p.child,(uint8_t[24]){0},24));
    assert(!mkds_begin(&p,&room,0));
    assert(!mkds_beacon(&p,beacon,0,0,0));
    return 0;
}
