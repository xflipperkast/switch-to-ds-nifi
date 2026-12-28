#pragma once
#include <stdbool.h>
#include "beacon.h"
#include "association.h"

// Cache summaries only: no address/name fields retained in the report.
enum { CacheNifmSize=52, CacheNifmMax=128 };
typedef struct {
    unsigned hits,length;
    bool exact,prefix,foreign_match;
} CacheName;
typedef struct {
    CacheName wlan,n47,n35;
    bool wlan_ok,n47_ok,n35_ok,room_same;
} ParentCache;

static inline bool cache_addr(const uint8_t *id) {
    return !(id[0]&1) && memcmp(id,(const uint8_t[6]){0},6)!=0;
}
static inline bool cache_name_exact(const uint8_t *name,unsigned len,const uint8_t expected[32]) {
    return len==32 && !memcmp(name,expected,32);
}
static inline void cache_observe_name(CacheName *m,const uint8_t *name,unsigned len,const uint8_t expected[32]) {
    ++m->hits;
    m->length=len;
    m->exact=cache_name_exact(name,len,expected);
    m->prefix=len>=8 && !memcmp(name,expected,8);
}
static inline bool cache_foreign_match(const uint8_t *name,unsigned len,const uint8_t expected[32]) {
    return cache_name_exact(name,len,expected) || (len==1 && name[0]==0x25);
}
// Caller already validated the complete WLAN cache with cache_wlan().
static inline unsigned cache_wlan_find(const uint8_t *buf,const uint8_t id[6],const uint8_t **out) {
    unsigned hits=0;
    *out=NULL;
    for(size_t p=12;p<word(buf+4);p+=word(buf+p)) {
        const uint8_t *row=buf+p+4;
        if(!memcmp(row+4,id,6)) { ++hits; *out=row; }
    }
    return hits;
}
static inline bool cache_wlan(const uint8_t *buf,size_t capacity,const uint8_t target[6],
                             const uint8_t expected[32],ScanSummary *scan,CacheName *m) {
    *m=(CacheName){0};
    if(!parse_scan(buf,capacity,scan) || word(buf+4)>=capacity) return false;
    for(size_t p=12;p<word(buf+4);p+=word(buf+p)) {
        size_t size=word(buf+p);
        const uint8_t *row=buf+p+4;
        if(size<47 || row[10]>32 || !cache_addr(row+4)) return false;
        if(!memcmp(row+4,target,6)) cache_observe_name(m,row+11,row[10],expected);
        else if(cache_foreign_match(row+11,row[10],expected)) m->foreign_match=true;
    }
    return m->hits<=1;
}
// Calibrate NIFM layout via same known Wi-Fi AP and >=3 distinct ordinary
// controls in the validated WLAN cache. Target match is BSSID-only: the
// two caches are deliberately allowed to disagree about its SSID bytes.
static inline bool cache_nifm(const uint8_t *rows,unsigned n,const uint8_t *wlan,
                              const uint8_t original[6],const uint8_t target[6],
                              const uint8_t expected[32],CacheName *m) {
    *m=(CacheName){0};
    if(n>=CacheNifmMax) return false;
    unsigned baseline=0,baseline_exact=0,controls=0;
    for(unsigned i=0;i<n;++i) {
        const uint8_t *row=rows+i*CacheNifmSize,*id=row+33,*w=NULL;
        if(row[0]>32 || !cache_addr(id)) return false;
        if(!memcmp(id,target,6)) { cache_observe_name(m,row+1,row[0],expected); continue; }
        if(cache_foreign_match(row+1,row[0],expected)) m->foreign_match=true;
        const bool same=cache_wlan_find(wlan,id,&w)==1 && row[0] &&
                        row[0]==w[10] && !memcmp(row+1,w+11,row[0]);
        if(!memcmp(id,original,6)) { ++baseline; baseline_exact+=(unsigned)same; }
        else if(same) {
            bool distinct=true;
            for(unsigned j=0;j<i;++j)
                if(!memcmp(rows+j*CacheNifmSize+33,id,6)) { distinct=false; break; }
            controls+=(unsigned)distinct;
        }
    }
    return baseline==1 && baseline_exact==1 && controls>=3 && m->hits<=1;
}
static inline bool cache_unambiguous(const ParentCache *s) {
    return s->wlan_ok && s->n47_ok && s->n35_ok &&
           !s->wlan.foreign_match && !s->n47.foreign_match && !s->n35.foreign_match;
}
static inline bool cache_pre_empty(const ParentCache *s) {
    return cache_unambiguous(s) && s->room_same &&
           s->wlan.hits==1 && s->wlan.length==0 &&
           s->n47.hits==1 && s->n47.length==0 &&
           s->n35.hits==1 && s->n35.length==0;
}
static inline bool cache_positive(const ParentCache *before,const ParentCache *pre,
                                  const ParentCache *after) {
    return cache_pre_empty(before) && cache_pre_empty(pre) &&
           cache_unambiguous(after) && after->room_same && after->wlan.hits==1 &&
           after->wlan.exact && ((after->n47.hits==1 && after->n47.exact) ||
                                (after->n35.hits==1 && after->n35.exact));
}
