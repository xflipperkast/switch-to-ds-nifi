#pragma once
#include <stdbool.h>
#include "observe.h"

// App-owned transport CONTRACT only. No Horizon endpoint is implemented.
// An eventual authorized backend must attest these capabilities independently;
// simply setting these bits is not evidence that the hardware supports them.
enum {
    JoinCapBinaryIdentity=1, JoinCapPinnedBssid=2,
    JoinCapBoundReceipt=4, JoinCapScopedRecovery=8,
    JoinCapsRequired=15, JoinTimeoutMs=12000, JoinRecoveryMs=30000,
    JoinPollLimit=128
};
typedef struct {
    uint8_t bssid[6];
    uint16_t channel, tgid;
    GuestIdentity guest;
} JoinTarget;
typedef struct { uint64_t token, baseline; } JoinLease;
typedef enum { JoinWaiting, JoinLinked, JoinRefused, JoinEndpointError } JoinEventKind;
typedef struct {
    JoinEventKind kind;
    uint64_t attempt, lease;
    uint8_t bssid[6];
    uint16_t channel;
    GuestIdentity identity; // Independent transmitted/received identity proof, not an echo.
} JoinEvent;
typedef enum {
    JoinBlocked, JoinCancelled, JoinAcquireFailed, JoinSubmitFailed,
    JoinTimedOut, JoinFailed, JoinMismatch, JoinObserved
} JoinOutcome;
typedef struct {
    JoinOutcome outcome;
    bool acquired, submitted, cancel_ok, release_ok, restore_ok;
    unsigned polls;
} JoinReceipt;
typedef struct { uint64_t next_attempt; bool faulted; } JoinTransport;

typedef struct {
    void *context;
    unsigned capabilities;
    uint64_t (*clock_ms)(void *);
    bool (*stop_requested)(void *);
    // Atomic all-or-nothing acquisition; success must return nonzero unique
    // lease + prior baseline IDs. No global/profile mutation is authorized.
    bool (*acquire)(void *,uint64_t attempt,uint64_t deadline,JoinLease *);
    bool (*submit)(void *,const JoinLease *,uint64_t attempt,
                   const JoinTarget *,uint64_t deadline);
    bool (*poll)(void *,const JoinLease *,uint64_t attempt,uint64_t deadline,JoinEvent *);
    // Idempotent cancellation of this attempt, even if submission returned false.
    bool (*cancel)(void *,const JoinLease *,uint64_t attempt,uint64_t deadline);
    bool (*release)(void *,const JoinLease *,uint64_t deadline);
    // Verify the exact prior baseline after releasing the own lease.
    bool (*restored)(void *,uint64_t baseline,uint64_t deadline);
} JoinEndpoint;

// Existing scan observer validates two unique room sightings, stable
// BSSID/TGID/channel/name and changing timing; no host name in output.
static inline bool join_target_from_scans(JoinTarget *out,const ScanSummary *a,
                                          const ScanSummary *b,const uint8_t own_name[20]) {
    if(!out) return false;
    *out=(JoinTarget){0};
    Observation obs={0};
    bool ok=a && b && own_name &&
        observe_station(&obs,a,true) && observe_station(&obs,b,true) &&
        obs.samples==2 && obs.channel>=1 && obs.channel<=13 &&
        model_guest(&out->guest,read16(obs.identity),own_name,20);
    if(ok) {
        memcpy(out->bssid,obs.bssid,6);
        out->channel=obs.channel;
        out->tgid=read16(obs.identity);
    } else *out=(JoinTarget){0};
    wipe_scan(&obs,sizeof(obs));
    return ok;
}
static inline bool join_target_valid(const JoinTarget *t) {
    return t && !(t->bssid[0]&1) && memcmp(t->bssid,(const uint8_t[6]){0},6) &&
           t->channel>=1 && t->channel<=13 && (t->tgid&0x8000) &&
           mkds_room_matches(t->guest.bytes,t->guest.length,t->tgid);
}
static inline bool join_endpoint_valid(const JoinEndpoint *e) {
    return e && (e->capabilities&JoinCapsRequired)==JoinCapsRequired &&
        e->clock_ms && e->stop_requested && e->acquire && e->submit && e->poll &&
        e->cancel && e->release && e->restored;
}
static inline bool join_receipt_clean(const JoinReceipt *r) {
    return r->acquired && (!r->submitted || r->cancel_ok) &&
        r->release_ok && r->restore_ok;
}
static inline bool join_receipt_pass(const JoinReceipt *r) {
    return r->outcome==JoinObserved && join_receipt_clean(r);
}
static inline uint64_t join_deadline(uint64_t now,uint64_t span) {
    return now>UINT64_MAX-span ? UINT64_MAX : now+span;
}
static inline bool join_event_matches(const JoinTarget *t,const JoinEvent *ev) {
    return !memcmp(t->bssid,ev->bssid,6) && t->channel==ev->channel &&
           model_equal(&t->guest,ev->identity.bytes,ev->identity.length);
}

// A single synchronous transaction. Callback deadline compliance is a backend
// contract, not preemption of a misbehaving/blocking driver. The caller
// bounds polls too, so no loop can spin indefinitely with a frozen clock.
// No submission unless the caller confirmed its own uniquely selected room.
static inline JoinReceipt join_run(JoinTransport *transport,const JoinEndpoint *e,
                                   const JoinTarget *target,bool confirmed) {
    JoinReceipt r={.outcome=JoinBlocked};
    if(!transport || transport->faulted || !confirmed || !join_endpoint_valid(e) ||
       !join_target_valid(target) || transport->next_attempt==UINT64_MAX) return r;
    if(e->stop_requested(e->context)) { r.outcome=JoinCancelled; return r; }

    JoinTarget own=*target; // Never use the caller's mutable scan data after this.
    uint64_t attempt=++transport->next_attempt;
    uint64_t start=e->clock_ms(e->context);
    uint64_t deadline=join_deadline(start,JoinTimeoutMs),last=start;
    JoinLease lease={0};
    if(!e->acquire(e->context,attempt,deadline,&lease)) {
        r.outcome=JoinAcquireFailed; goto done;
    }
    r.acquired=true;
    // A malformed receipt cannot safely identify the acquired resource.
    // Fail closed without operating on a guessed token or calling it restored.
    if(!lease.token || !lease.baseline) { r.outcome=JoinFailed; goto done; }
    uint64_t now=e->clock_ms(e->context);
    if(now<last) { r.outcome=JoinFailed; goto cleanup; }
    last=now;
    if(now>=deadline) { r.outcome=JoinTimedOut; goto cleanup; }
    if(e->stop_requested(e->context)) { r.outcome=JoinCancelled; goto cleanup; }
    r.submitted=true;
    if(!e->submit(e->context,&lease,attempt,&own,deadline)) {
        r.outcome=JoinSubmitFailed; goto cleanup;
    }
    r.outcome=JoinTimedOut;
    while(r.polls<JoinPollLimit) {
        if(e->stop_requested(e->context)) { r.outcome=JoinCancelled; break; }
        now=e->clock_ms(e->context);
        if(now<last) { r.outcome=JoinFailed; break; }
        if(now>=deadline) break;
        last=now;
        JoinEvent ev={0};
        ++r.polls;
        if(!e->poll(e->context,&lease,attempt,deadline,&ev)) {
            r.outcome=JoinFailed; break;
        }
        now=e->clock_ms(e->context);
        if(now<last) { r.outcome=JoinFailed; break; }
        if(now>=deadline) break;
        last=now;
        // Never consume an event belonging to another lease/attempt.
        if(ev.attempt!=attempt || ev.lease!=lease.token) continue;
        if(ev.kind==JoinWaiting) continue;
        if(ev.kind==JoinRefused || ev.kind==JoinEndpointError) { r.outcome=JoinFailed; break; }
        if(ev.kind!=JoinLinked || !join_event_matches(&own,&ev)) { r.outcome=JoinMismatch; break; }
        r.outcome=JoinObserved; break;
    }
cleanup:
    // Release our own resource even after uncertain submit/cancel. No
    // arbitrary reset, retry, saved-profile rewrite or guessed restore pointer.
    deadline=join_deadline(e->clock_ms(e->context),JoinRecoveryMs);
    if(r.submitted) r.cancel_ok=e->cancel(e->context,&lease,attempt,deadline);
    r.release_ok=e->release(e->context,&lease,deadline);
    r.restore_ok=e->restored(e->context,lease.baseline,deadline);
    if(e->clock_ms(e->context)>deadline) r.restore_ok=false;
done:
    // Uncertain resource cleanup must block future attempts until a new
    // externally verified recovery; this contract provides no reset/bypass.
    if(r.acquired && !join_receipt_clean(&r)) transport->faulted=true;
    wipe_scan(&own,sizeof(own));
    wipe_scan(&lease,sizeof(lease));
    return r;
}