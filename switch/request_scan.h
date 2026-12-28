#pragma once
static bool request_scan(void) {
    Service *general = nifmGetServiceSession_GeneralService();
    Service req = {0};
    unsigned long long start = ms();
    Result rc = serviceDispatch(general, 2, .out_num_objects=1, .out_objects=&req);
    report("Scan request %08x", rc);
    if (R_FAILED(rc)) { report("\n"); return false; }
    rc = serviceDispatch(&req, 0);
    report("  submit %08x\n", rc);
    u8 busy = 1;
    while (R_SUCCEEDED(rc) && busy && ms()-start < 12000) {
        svcSleepThread(100000000);
        rc = serviceDispatchOut(&req, 1, busy);
    }
    if (R_SUCCEEDED(rc) && !busy) rc = serviceDispatch(&req, 2);
    serviceClose(&req);
    report("Result %08x  busy %u  %llu ms\n", rc, busy, ms()-start);
    if (R_FAILED(rc) || busy) return false;
    return true;
}
