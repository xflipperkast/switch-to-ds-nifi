"""Check the read-only WLAN report's IPC contract and cleanup without a console."""
from pathlib import Path
import subprocess
import tempfile

mock=r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8;
typedef uint64_t u64;
typedef unsigned Service, Result;
typedef const char *SmServiceName;
#define R_FAILED(rc) ((rc)!=0)
#define R_SUCCEEDED(rc) ((rc)==0)
#define MAKEHOSVERSION(a,b,c) ((a)*65536+(b)*256+(c))
#define hosversionGet() (scenario==1 ? 0 : MAKEHOSVERSION(22,1,0))
#define hosversionIsAtmosphere() (scenario!=2)
#define smEncodeName(s) (s)
static int scenario,checks,closes,reads;
static bool private;
static char logtext[1024];
void report(const char *fmt,...) {
    va_list ap;
    va_start(ap,fmt);
    size_t n=strlen(logtext);
    int len=vsnprintf(logtext+n,sizeof(logtext)-n,fmt,ap);
    assert(len>=0 && (size_t)len<sizeof(logtext)-n);
    va_end(ap);
}
static Result mock_registered(unsigned cmd,const char *name,u8 *present) {
    private=checks++==1;
    assert(cmd==65100 && !strcmp(name,private?"wlan:p":"wlan:nd"));
    *present=scenario!=3;
    return scenario==4;
}
#define tipcDispatchInOut(sm,c,n,b) mock_registered(c,n,&b)
static Result smGetService(Service *s,const char *name) {
    assert(!strcmp(name,private?"wlan:p":"wlan:nd"));
    *s=1;
    return scenario==5;
}
static void serviceClose(Service *s) {
    assert(*s==1 || *s==2);
    *s=0;
    closes++;
}
enum { SfBufferAttr_Out=2, SfBufferAttr_HipcPointer=8 };
typedef struct {
    int out_num_objects;
    Service *out_objects;
    int buffer_attrs[1];
    struct { char *ptr; size_t len; } buffers[1];
} Request;
static Result dispatch(Service *s,int cmd,Request req) {
    if (*s==1) {
        assert(cmd==private && req.out_num_objects==1);
        *req.out_objects=2;
        return scenario==6;
    }
    assert(*s==2 && private && cmd==0 && req.buffer_attrs[0]==10 && req.buffers[0].len==256);
    memset(req.buffers[0].ptr,'x',256);
    memcpy(req.buffers[0].ptr,"wl0:\n%s",7);
    reads++;
    return scenario==7;
}
static Result mock_info(Service *s,int cmd,u64 *v) {
    assert(*s==2 && !private && cmd==128);
    reads++;
    *v=123;
    return scenario==7;
}
#define serviceDispatch(s,c,...) dispatch(s,c,(Request){__VA_ARGS__})
#define serviceDispatchOut(s,c,v) mock_info(s,c,&v)
"""
test=r"""
#include "driver.c"
int main(void) {
    for(scenario=0;scenario<8;scenario++) {
        memset(logtext,0,sizeof(logtext));
        checks=closes=reads=0;
        driver_report();
        int skip=scenario==1 || scenario==2;
        int reached=scenario==0 || scenario==7;
        assert(checks==(skip?0:2));
        assert(closes==(reached?4:scenario==6?2:0));
        assert(reads==(reached?2:0));
        if(!scenario) {
            assert(strstr(logtext,"000000000000007b"));
            const char *fw=strstr(logtext,"wl0: %s");
            assert(fw && strcspn(fw,"\n")==256);
        } else assert(!strstr(logtext,"wl0:"));
    }
}
"""
with tempfile.TemporaryDirectory() as work:
    tmp=Path(work)
    (tmp/'switch.h').write_text(mock)
    (tmp/'check.c').write_text(test)
    binary=tmp/'check'
    subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-I',work,
                    '-I',str(Path(__file__).resolve().parent),str(tmp/'check.c'),
                    '-o',str(binary)],check=True)
    subprocess.run([str(binary)],check=True)
print('WLAN report checks passed, including unavailable services and a full 256-byte response')
