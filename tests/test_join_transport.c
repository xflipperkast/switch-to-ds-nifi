// PC-only deterministic fake-driver transaction. No sockets or radio APIs.
#include <assert.h>
#include <stdio.h>
#include "join_transport.h"

enum Failure {
    Success, NoLink, StaleOnly, StaleThenSuccess, WrongLease, WrongBssid,
    WrongChannel, TruncatedIdentity, ModifiedIdentity, Refused, PollError,
    AcquireError, MalformedLease, SubmitError, CancelError, ReleaseError,
    RestoreError, CancelBefore, CancelWhileWaiting, LateLink, FrozenClock,
    MutateCaller, TimeoutAcquiring
};
typedef struct {
    enum Failure failure;
    JoinTarget exact,received,*caller;
    uint64_t now,attempt,lease;
    unsigned acquire,submit,poll,cancel,release,restore;
    bool leased,active;
    char order[140]; unsigned used;
} Mock;
static void mark(Mock *m,char c) {
    assert(m->used<sizeof(m->order)-1);
    m->order[m->used++]=c;
    m->order[m->used]=0;
}
static bool same_target(const JoinTarget *a,const JoinTarget *b) {
    return a->channel==b->channel && a->tgid==b->tgid &&
           !memcmp(a->bssid,b->bssid,6) &&
           model_equal(&a->guest,b->guest.bytes,b->guest.length);
}
static uint64_t m_clock(void *ctx) { return ((Mock *)ctx)->now; }
static bool m_stop(void *ctx) {
    Mock *m=ctx;
    return m->failure==CancelBefore || (m->failure==CancelWhileWaiting && m->poll>0);
}
static bool m_acquire(void *ctx,uint64_t attempt,uint64_t deadline,JoinLease *lease) {
    Mock *m=ctx; ++m->acquire; mark(m,'A');
    assert(attempt && !m->leased && m->now<=deadline);
    if(m->failure==AcquireError) return false;
    m->attempt=attempt; m->lease=attempt+100;
    m->leased=true;
    *lease=(JoinLease){m->lease,123};
    if(m->failure==MalformedLease) lease->token=0;
    if(m->failure==TimeoutAcquiring) m->now=deadline;
    return true;
}
static bool m_submit(void *ctx,const JoinLease *lease,uint64_t attempt,
                     const JoinTarget *target,uint64_t deadline) {
    Mock *m=ctx; ++m->submit; mark(m,'S');
    assert(m->leased && lease->token==m->lease && lease->baseline==123 &&
           attempt==m->attempt && m->now<deadline && same_target(target,&m->exact));
    m->received=*target; m->active=true;
    assert(m->received.guest.length==32 && m->received.guest.bytes[1]==0);
    if(m->failure==MutateCaller) {
        assert(m->caller);
        memset(m->caller,0,sizeof(*m->caller));
    }
    return m->failure!=SubmitError;
}
static bool m_poll(void *ctx,const JoinLease *lease,uint64_t attempt,
                   uint64_t deadline,JoinEvent *ev) {
    Mock *m=ctx; ++m->poll; mark(m,'P');
    assert(m->active && m->leased && lease->token==m->lease &&
           attempt==m->attempt && m->now<deadline);
    if(m->failure!=FrozenClock) m->now+=100;
    if(m->failure==PollError) return false;
    *ev=(JoinEvent){.kind=JoinLinked,.attempt=attempt,.lease=lease->token,
        .channel=m->received.channel,.identity=m->received.guest};
    memcpy(ev->bssid,m->received.bssid,6);
    switch(m->failure) {
    case LateLink: m->now=deadline; break;
    case NoLink: case FrozenClock: case CancelWhileWaiting: ev->kind=JoinWaiting; break;
    case StaleOnly: ev->attempt=attempt-1; break;
    case StaleThenSuccess: if(m->poll==1) ev->attempt=attempt-1; break;
    case WrongLease: ev->lease=lease->token+1; break;
    case WrongBssid: ev->bssid[5]^=1; break;
    case WrongChannel: ev->channel^=1; break;
    case TruncatedIdentity: ev->identity.length=1; break;
    case ModifiedIdentity: ev->identity.bytes[27]^=1; break;
    case Refused: ev->kind=JoinRefused; break;
    default: break;
    }
    return true;
}
static bool m_cancel(void *ctx,const JoinLease *lease,uint64_t attempt,uint64_t deadline) {
    Mock *m=ctx; ++m->cancel; mark(m,'C');
    assert(m->leased && m->active && lease->token==m->lease &&
           attempt==m->attempt && m->now<=deadline);
    m->active=false;
    return m->failure!=CancelError;
}
static bool m_release(void *ctx,const JoinLease *lease,uint64_t deadline) {
    Mock *m=ctx; ++m->release; mark(m,'R');
    assert(m->leased && lease->token==m->lease && !m->active && m->now<=deadline);
    if(m->failure==ReleaseError) return false;
    m->leased=false;
    return true;
}
static bool m_restored(void *ctx,uint64_t baseline,uint64_t deadline) {
    Mock *m=ctx; ++m->restore; mark(m,'V');
    assert(baseline==123 && m->now<=deadline);
    return !m->leased && !m->active && m->failure!=RestoreError;
}
static JoinEndpoint endpoint(Mock *m) {
    return (JoinEndpoint){m,JoinCapsRequired,m_clock,m_stop,m_acquire,m_submit,
        m_poll,m_cancel,m_release,m_restored};
}
// Same validated WLAN-record shape as existing test.c, no captured values.
static void sample(uint8_t dst[173],unsigned timing,unsigned chan,unsigned peer) {
    memset(dst,0,173);
    dst[0]=dst[4]=173; dst[8]=1; dst[12]=161;
    uint8_t *payload=dst+16;
    payload[4]=2; payload[9]=peer;
    payload[54]=208; payload[56]=0x21;
    RoomFields room={.timing={10,timing},.tgid=0x8133,.name={'H',0,'o',0,'s',0,'t'}};
    assert(encode_tags(payload+89,&room,chan,1,2));
}
static JoinTarget selection(void) {
    uint8_t a[173],b[173];
    ScanSummary sa,sb;
    const uint8_t own_name[20]={'N',0,'X',0,'T',0,0,'Z',[19]=0xfe};
    JoinTarget t;
    sample(a,100,13,7); sample(b,101,13,7);
    assert(parse_scan(a,sizeof(a),&sa) && parse_scan(b,sizeof(b),&sb));
    assert(join_target_from_scans(&t,&sa,&sb,own_name));
    assert(t.guest.length==32 && !memcmp(t.guest.bytes+8,own_name,20));
    assert(t.channel==13 && t.bssid[5]==7 && t.tgid==0x8133);
    JoinTarget rejected;
    assert(!join_target_from_scans(&rejected,&sa,&sa,own_name));
    sb.rooms=2;
    assert(!join_target_from_scans(&rejected,&sa,&sb,own_name));
    sb.rooms=1; b[16+9]=8;
    assert(!join_target_from_scans(&rejected,&sa,&sb,own_name));
    b[16+9]=7; b[16+89+6]=1;
    assert(!join_target_from_scans(&rejected,&sa,&sb,own_name));
    return t;
}

static JoinReceipt run_case(JoinTransport *transport,Mock *m,enum Failure failure,JoinTarget *target) {
    *m=(Mock){.failure=failure,.exact=*target,.caller=target,.now=1};
    JoinEndpoint e=endpoint(m);
    return join_run(transport,&e,target,true);
}
static void check_case(JoinTarget target,enum Failure failure,JoinOutcome outcome,
                       bool clean,bool pass,unsigned polls,const char *order) {
    Mock m;
    JoinTransport transport={0};
    JoinReceipt r=run_case(&transport,&m,failure,&target);
    assert(r.outcome==outcome && join_receipt_clean(&r)==clean &&
           join_receipt_pass(&r)==pass && r.polls==polls);
    assert(m.acquire==1 || failure==CancelBefore);
    assert(m.submit==(unsigned)r.submitted);
    assert(m.poll==r.polls);
    assert(m.cancel==(unsigned)r.submitted);
    assert(m.release==(unsigned)(r.acquired && failure!=MalformedLease));
    assert(m.restore==m.release);
    if(order) assert(!strcmp(m.order,order));
    if(r.submitted) assert(same_target(&m.exact,&m.received));
    if(clean) assert(!m.leased && !m.active);
    assert(transport.faulted==(r.acquired && !clean));
    if(transport.faulted) {
        const unsigned calls=m.used;
        JoinEndpoint e=endpoint(&m);
        assert(join_run(&transport,&e,&m.exact,true).outcome==JoinBlocked);
        assert(m.used==calls && transport.next_attempt==1);
    }
    if(failure==MutateCaller) assert(!join_target_valid(&target));
}
int main(void) {
    JoinTarget target=selection(); Mock m={.exact=target}; JoinTransport transport={0};
    JoinEndpoint e=endpoint(&m);
    assert(join_run(&transport,&e,&target,false).outcome==JoinBlocked);
    for(unsigned bit=1;bit<=JoinCapScopedRecovery;bit<<=1) {
        e.capabilities=JoinCapsRequired^bit;
        assert(join_run(&transport,&e,&target,true).outcome==JoinBlocked);
    }
    e.capabilities=JoinCapsRequired;
    e.cancel=NULL;
    assert(join_run(&transport,&e,&target,true).outcome==JoinBlocked);
    e=endpoint(&m);
    JoinTarget bad=target; bad.guest.length=1;
    assert(join_run(&transport,&e,&bad,true).outcome==JoinBlocked);
    bad=target; bad.bssid[0]|=1;
    assert(join_run(&transport,&e,&bad,true).outcome==JoinBlocked);
    bad=target; bad.channel=0;
    assert(join_run(&transport,&e,&bad,true).outcome==JoinBlocked);
    bad=target; bad.tgid^=1;
    assert(join_run(&transport,&e,&bad,true).outcome==JoinBlocked);
    JoinTransport full={.next_attempt=UINT64_MAX};
    assert(join_run(&full,&e,&target,true).outcome==JoinBlocked);
    assert(!m.used && !transport.next_attempt);
    check_case(target,Success,JoinObserved,true,true,1,"ASPCRV");
    check_case(target,StaleThenSuccess,JoinObserved,true,true,2,"ASPPCRV");
    check_case(target,MutateCaller,JoinObserved,true,true,1,"ASPCRV");
    check_case(target,WrongBssid,JoinMismatch,true,false,1,"ASPCRV");
    check_case(target,WrongChannel,JoinMismatch,true,false,1,"ASPCRV");
    check_case(target,TruncatedIdentity,JoinMismatch,true,false,1,"ASPCRV");
    check_case(target,ModifiedIdentity,JoinMismatch,true,false,1,"ASPCRV");
    check_case(target,Refused,JoinFailed,true,false,1,"ASPCRV");
    check_case(target,PollError,JoinFailed,true,false,1,"ASPCRV");
    check_case(target,LateLink,JoinTimedOut,true,false,1,"ASPCRV");
    check_case(target,NoLink,JoinTimedOut,true,false,120,NULL);
    check_case(target,StaleOnly,JoinTimedOut,true,false,120,NULL);
    check_case(target,WrongLease,JoinTimedOut,true,false,120,NULL);
    check_case(target,FrozenClock,JoinTimedOut,true,false,JoinPollLimit,NULL);
    check_case(target,AcquireError,JoinAcquireFailed,false,false,0,"A");
    check_case(target,MalformedLease,JoinFailed,false,false,0,"A");
    check_case(target,TimeoutAcquiring,JoinTimedOut,true,false,0,"ARV");
    check_case(target,SubmitError,JoinSubmitFailed,true,false,0,"ASCRV");
    check_case(target,CancelBefore,JoinCancelled,false,false,0,"");
    check_case(target,CancelWhileWaiting,JoinCancelled,true,false,1,"ASPCRV");
    check_case(target,CancelError,JoinObserved,false,false,1,"ASPCRV");
    check_case(target,ReleaseError,JoinObserved,false,false,1,"ASPCRV");
    check_case(target,RestoreError,JoinObserved,false,false,1,"ASPCRV");
    // A successful cleanup permits a later, separately confirmed attempt.
    Mock later;
    JoinReceipt first=run_case(&transport,&later,Success,&target);
    assert(join_receipt_pass(&first) && later.attempt==1);
    JoinReceipt again=run_case(&transport,&later,StaleThenSuccess,&target);
    assert(join_receipt_pass(&again) && later.attempt==2 && again.polls==2);
    puts("PASS: 23 lifecycle, 11 blocked, 5 scan binding cases, 4 fault latches and 2 sequential attempts.");
    puts("Fake success receipt matches the fixture; it is not independent hardware evidence.");
    puts("Only simulation: no HOS endpoint, association, radio or firmware access.");
    return 0;
}