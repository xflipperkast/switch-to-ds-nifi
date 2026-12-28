#include <assert.h>
#include <stdio.h>
#include "join_command.h"

#ifdef NDEBUG
#error This test requires assertions
#endif

/* Independent decoder: never calls the formatter under test. */
static unsigned nibble(char ch) {
    if (ch >= '0' && ch <= '9') return (unsigned)(ch-'0');
    if (ch >= 'a' && ch <= 'f') return (unsigned)(ch-'a'+10);
    assert(!"invalid hex digit");
    return 0;
}

static void check_command(const char cmd[84], const uint8_t input[32]) {
    const char prefix[] = "SET_NETWORK 0 ssid ";
    assert(!memcmp(cmd,prefix,sizeof(prefix)-1));
    assert(cmd[83]==0);
    for (unsigned i=0;i<32;i++) {
        unsigned a=nibble(cmd[19+2*i]), b=nibble(cmd[20+2*i]);
        assert((a*16+b)==input[i]);
    }
}

static void check_guard(const uint8_t *buf,size_t len) {
    for (size_t i=0;i<len;i++) assert(buf[i]==0xa5);
}

int main(void) {
    /* Synthetic bytes, including controls and non-ASCII octets. */
    uint8_t input[33], old[128], out[86];
    unsigned accepted=0,rejected=0;
    for (unsigned variant=0;variant<7;variant++) {
        for (unsigned j=0;j<32;j++) input[j]=(uint8_t)(2+8*j);
        input[32]=0;
        switch (variant) {
            case 1: input[1]=0; break;
            case 2: input[15]=0; break;
            case 3: input[31]=0; break;
            case 4: input[7]=input[8]=input[9]=0; break;
            case 5: input[0]=0; break;
            case 6: memset(input,0,sizeof(input)); break;
        }
        memset(old,0,sizeof(old));
        assert(snprintf((char *)old,sizeof(old),"SET_NETWORK 0 ssid \"%s\"",
                        (const char *)input)>0);
        memset(out,0xa5,sizeof(out));
        int ok=prepare_join_command(out+1,input,old);
        if (!input[0]) {
            assert(!ok);
            check_guard(out,sizeof(out));
            ++rejected;
        } else {
            assert(ok);
            check_command((const char *)out+1,input);
            assert(out[0]==0xa5 && out[85]==0xa5);
            ++accepted;
        }
        /* The pure serializer itself can represent leading zero; the join
           helper's separate rejection above is intentional. */
        memset(out,0xa5,sizeof(out));
        assert(binary_ssid_command((char *)out+1,84,input,32));
        check_command((const char *)out+1,input);
        assert(out[0]==0xa5 && out[85]==0xa5);
        memset(out,0xa5,sizeof(out));
        assert(!binary_ssid_command((char *)out+1,83,input,32));
        check_guard(out,sizeof(out));
    }
    printf("%u join cases accepted, %u safely rejected; 7 exact-capacity round trips, 7 undersized-buffer rejections\n",
           accepted,rejected);
    return 0;
}