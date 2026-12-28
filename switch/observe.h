#pragma once
#include "beacon.h"
#include "client.h"
#include "radio.h"
#include "formatter.h"

typedef struct {
    uint8_t identity[22]; // TGID and all 20 name bytes
    uint8_t timing[2];
    uint8_t bssid[6];
    unsigned samples;
    unsigned channel;
} Observation;

static void wipe_scan(void *buffer,size_t size) {
    volatile uint8_t *p=buffer;
    while (size--) *p++=0;
}

// Dry run only. A real transport must identify the station, deliver its
// actual authentication reply and send the request to that same parent.
static inline int preview_identity(const Observation *obs,const ScanSummary *s,
                                   uint8_t identity[32]) {
    if (obs->samples!=2 || s->rooms!=1 || !s->first ||
        memcmp(obs->identity,s->first+8,2) || memcmp(obs->identity+2,s->first+16,20)) return 0;
    const uint8_t local[20]={'N',0,'X',0,'T',0,'e',0,'s',0,'t'};
    const uint8_t simulated[]={0,0,2,0,0,0};
    uint8_t auth[ClientAuthBytes],req[ClientAssocBytes];
    MkdsClient client={0};
    int ok=client_begin(&client,1,s->first,44,auth) &&
        client_authenticated(&client,1,simulated,sizeof(simulated),local,sizeof(local),req) &&
        mkds_association_status(req,sizeof(req),read16(obs->identity))==MkdsBodyAccepted &&
        !memcmp(req+14,local,sizeof(local)) && req[5]==32;
    if (ok) memcpy(identity,req+6,32);
    wipe_scan(req,sizeof(req));
    wipe_scan(&client,sizeof(client));
    return ok;
}

static inline int preview_client(const Observation *obs,const ScanSummary *s) {
    uint8_t identity[32];
    int ok=preview_identity(obs,s,identity);
    wipe_scan(identity,sizeof(identity));
    return ok;
}

// WLAN 63 payload after the record length. Cross-checked by ap_check.c.
static inline const uint8_t *scan_bssid(const ScanSummary *s) {
    if (!s->record || s->record_size<10) return NULL;
    const uint8_t *id=s->record+4;
    return (id[0]&1) || !memcmp(id,(uint8_t[6]){0},6) ? NULL : id;
}

static inline int preview_join(const Observation *obs,const ScanSummary *s) {
    RadioInfo radio;
    const uint8_t *id=scan_bssid(s);
    if (!id || memcmp(id,obs->bssid,6) || !radio_info(s,&radio) || radio.start<10 ||
        radio.channel!=obs->channel ||
        radio.channel>13 || !radio.parent_rates_ok) return 0;
    uint8_t identity[32]={0};
    char command[SsidCommandSize]={0};
    StationRequest request={0};
    int ok=preview_identity(obs,s,identity) &&
        station_request(&request,id,radio.channel,identity,sizeof(identity)) &&
        request.channel==obs->channel && !memcmp(request.bssid,obs->bssid,6) &&
        request.length==32 && !memcmp(request.ssid,identity,32) &&
        binary_ssid_command(command,sizeof(command),request.ssid,request.length) &&
        strlen(command)==sizeof(command)-1;
    wipe_scan(&request,sizeof(request));
    wipe_scan(identity,sizeof(identity));
    wipe_scan(command,sizeof(command));
    return ok;
}

static int observe(Observation *obs,const ScanSummary *s,int during) {
    if (!during) return !s->rooms;
    if (s->rooms!=1 || !s->first || !s->record || obs->samples>=2) return 0;
    unsigned tags=0;
    if (inspect_elements(s->record,s->record_size,&tags,NULL)!=1) return 0;
    const uint8_t *g=s->first;
    RadioInfo radio;
    unsigned channel=radio_info(s,&radio) && radio.parent_rates_ok ? radio.channel : 0;
    if (!obs->samples) {
        obs->channel=channel;
        memcpy(obs->identity,g+8,2);
        memcpy(obs->identity+2,g+16,20);
        memcpy(obs->timing,g-2,2);
    } else if (obs->channel!=channel || memcmp(obs->identity,g+8,2) || memcmp(obs->identity+2,g+16,20)
               || !memcmp(obs->timing,g-2,2)) return 0;
    ++obs->samples;
    return 1;
}

static inline int observe_station(Observation *obs,const ScanSummary *s,int during) {
    if (!during) return observe(obs,s,0);
    const uint8_t *id=scan_bssid(s);
    if (!id || (obs->samples && memcmp(obs->bssid,id,6))) return 0;
    if (!observe(obs,s,1)) return 0;
    memcpy(obs->bssid,id,6);
    return 1;
}
