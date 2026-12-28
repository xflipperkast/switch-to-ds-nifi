// Read-only driver report for the measured 22.1.0 ABI. Do not initialize a
// network interface, request ownership, issue driver ioctls or start a BSS.
#include <switch.h>

extern void report(const char *, ...);

static void read_service(bool firmware) {
    const char *name=firmware ? "wlan:p" : "wlan:nd";
    // Avoid waiting on a missing service. This does not grant SM access.
    SmServiceName encoded=smEncodeName(name);
    u8 registered=0;
    Result rc=tipcDispatchInOut(smGetServiceSessionTipc(),65100,encoded,registered);
    if (R_FAILED(rc) || !registered) {
        report("%s registration %u result %08x\n",name,registered,rc);
        return;
    }
    Service creator={0},object={0};
    rc=smGetService(&creator,name);
    if (R_FAILED(rc)) {
        report("%s open failed %08x\n",name,rc);
        return;
    }
    rc=serviceDispatch(&creator,firmware ? 1 : 0,.out_num_objects=1,.out_objects=&object);
    if (R_FAILED(rc)) {
        report("%s creation failed %08x\n",name,rc);
    } else {
        if (firmware) {
            char version[257]={0};
            rc=serviceDispatch(&object,0,
                .buffer_attrs={SfBufferAttr_Out | SfBufferAttr_HipcPointer},
                .buffers={{version,256}});
            if (R_SUCCEEDED(rc)) {
                for (unsigned i=0;i<256 && version[i];i++)
                    if (version[i]<32 || version[i]>126) version[i]=' ';
                report("%s GetFwVersion\n%s\n",name,*version ? version : "(empty)");
            } else report("%s GetFwVersion failed %08x\n",name,rc);
        } else {
            u64 info=0;
            rc=serviceDispatchOut(&object,128,info);
            if (R_SUCCEEDED(rc))
                report("%s GetDriverInfo %016llx (raw)\n",name,(unsigned long long)info);
            else report("%s GetDriverInfo failed %08x\n",name,rc);
        }
        serviceClose(&object);
    }
    serviceClose(&creator);
}

void driver_report(void) {
    report("NiFiTest 0.37    WLAN driver information    Read only\n");
    if (hosversionGet()!=MAKEHOSVERSION(22,1,0) || !hosversionIsAtmosphere()) {
        report("Requires Horizon 22.1.0 with Atmosphere service queries.\n");
        return;
    }
    read_service(false);
    read_service(true);
    report("Report complete. No join or radio control tested.   + Exit\n");
}
