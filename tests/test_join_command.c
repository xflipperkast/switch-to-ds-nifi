#include <assert.h>
#include <stdio.h>
#include "join_command.h"
int main(void) {
    unsigned passed=0;
    for (unsigned i=0;i<FormatCases;i++) {
        uint8_t raw[32],old[128]={0},out[86];
        format_case(i,raw);
        size_t n=0;
        while(n<32 && raw[n]) ++n;
        memcpy(old,"SET_NETWORK 0 ssid \"",20);
        memcpy(old+20,raw,n);
        old[20+n]='"';
        memset(out,0xa5,sizeof(out));
        int ok=prepare_join_command(out+1,raw,old);
        assert(ok==(n!=0));
        assert(out[0]==0xa5 && out[85]==0xa5);
        if(ok) {
            char want[84];
            assert(binary_ssid_command(want,sizeof(want),raw,32));
            assert(!memcmp(out+1,want,sizeof(want)));
            old[0]^=1;
            memset(out,0xa5,sizeof(out));
            assert(!prepare_join_command(out+1,raw,old));
            for(unsigned j=0;j<sizeof(out);j++) assert(out[j]==0xa5);
            ++passed;
        }
    }
    printf("%u nonzero-leading cases; leading-zero inputs rejected\n",passed);
    return 0;
}
