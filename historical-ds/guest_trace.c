// AMCP Normal Mode diagnostic. The default build only changes the display.
// NIFI_NAME is a separate, opt-in association SSID comparison build.
#include <stdint.h>

typedef uint16_t u16;
typedef void (*Callback)(const u16 *);
typedef int (*Connect)(Callback, const u16 *, const void *, int, u16);
typedef int (*ReadName)(u16, u16 *);
typedef const u16 *(*Message)(void *, int);

// decomp/config/eur/arm9/symbols.txt. Thumb function pointers have bit 0 set.
#define WM_CONNECT ((Connect)0x021437d8)
#define READ_NAME ((ReadName)0x0204ff14)
#define GET_MESSAGE ((Message)0x020b3f7d)
#define CONNECTION (*(const uint8_t *volatile *)0x0217aa00)

static volatile struct {
    u16 room, caps, length, basic, wm, cmd, result, detail, linked;
    int queued;
    Callback original;
} trace;
static u16 text[80];

#ifdef NIFI_MP
#define MATCH_LABEL 'P'
typedef int (*Send)(Callback, void *, void *, int, u16, u16, u16);
static volatile struct {
    u16 aid, unlinked, begun, queued, received, buffers, error;
} mp;

// Always dispatch the original callback. Only inspect the fixed header.
static void exchange(const u16 *event) {
    if (trace.room == 'M' && trace.linked) {
        if (event[1]) {
            if (!mp.error) mp.error = event[1];
        } else if (event[2] == 10) mp.begun = 1;
        else if (event[2] == 11 && mp.buffers < 99) ++mp.buffers;
    }
    ((Callback)0x02051958)(event);
}

static void port(const u16 *event) {
    if (trace.room == 'M' && trace.linked && !event[1] && event[2] == 21 && mp.received < 99)
        ++mp.received;
    ((Callback)0x02050764)(event);
}

static int send_data(Callback cb, void *arg, void *data, int len, u16 dest, u16 channel, u16 priority) {
    int rc = ((Send)0x02144048)(cb, arg, data, len, dest, channel, priority);
    if (trace.room == 'M' && trace.linked && rc == 2 && mp.queued < 99) ++mp.queued;
    return rc;
}
#else
#define MATCH_LABEL 'M'
#endif

#ifdef NIFI_NAME
static const uint32_t name_request[6] = {0, 0, 0, 0, 0, 0x9a000000};
static int compare_name(const u16 *desc, u16 room) {
    return room == '9' && desc[0x0a/2] == 1 && (desc[0x0c/2] & 255) == 0x25 &&
           desc[0x2c/2] == 0x0501 && desc[0x2e/2] == 0x0027;
}
#endif

// WMBssDesc, WMGameInfo and the exact synthetic label emitted by host.c.
static u16 trial(const u16 *desc) {
    if (!desc || desc[0x3c/2] != 44 || desc[0x44/2] != 0x25 || desc[0x46/2] ||
        desc[0x4a/2] != 0x011c) return 0;
    const u16 *name = desc + 0x50/2;
    for (unsigned i = 0; i < 8; ++i)
        if (name[i] != "NiFiTest"[i]) return 0;
    return name[8] >= '7' && name[8] <= '9' && !name[9] ? name[8] : 0;
}

static u16 *hex4(u16 *out, u16 value) {
    for (int i = 12; i >= 0; i -= 4) *out++ = "0123456789ABCDEF"[(value >> i) & 15];
    return out;
}

static u16 *decimal(u16 *out, u16 value) {
    static const u16 places[] = {10000, 1000, 100, 10, 1};
    u16 *first = out;
    for (unsigned i = 0; i < 5; ++i) {
        unsigned digit = 0;
        while (value >= places[i]) { value -= places[i]; ++digit; }
        if (digit || first != out || i == 4) *out++ = '0' + digit;
    }
    return out;
}

// This one call in UpdateMemberRowsFromScanSlots writes a display copy.
// TrySelectScanSlot and the actual name/SSID used for connection are untouched.
static int row(u16 slot, u16 *out) {
    int ok = READ_NAME(slot, out);
    const uint8_t *work = CONNECTION;
    if (ok && out && work && slot < 4) {
        const u16 *desc = (const u16 *)(work + 0xac + slot * 0xe0);
        u16 room = trial(desc), length = desc[0x0a/2];
        if (room && length <= 32) {
            out[0] = 'N';
#ifdef NIFI_NAME
            if (compare_name(desc, room)) out[0] = MATCH_LABEL;
#endif
            out[1] = room;
            out[2] = out[7] = ' ';
            hex4(out + 3, desc[0x2c/2]);
            out[8] = '0';
            decimal(out + (length < 10 ? 9 : 8), length);
        }
    }
    return ok;
}

static void observe(const u16 *event) {
    if ((event[0] & 0x7fff) == 12) {
        // Only the refusal callback fills in these three WL fields.
        // Other callbacks can carry stale data in the same union.
        if (event[1] == 1) {
            trace.cmd = event[2];
            trace.result = event[3];
            trace.detail = event[7];
        }
        if (event[1] == 0 && event[4] == 7) trace.linked = 1;
#ifdef NIFI_MP
        if (event[1] == 0 && event[4] == 7) mp.aid = event[5];
        if (event[1] == 0 && event[4] == 9) mp.unlinked = 1;
#endif
        if (event[1]) trace.wm = event[1];
    }
    trace.original(event);
}

static int connect_room(Callback cb, const u16 *desc, const void *record, int power, u16 mode) {
    trace.room = trial(desc);
    if (!trace.room) return WM_CONNECT(cb, desc, record, power, mode);
    trace.original = cb;
    trace.caps = desc[0x2c/2];
    trace.basic = desc[0x2e/2];
    trace.length = desc[0x0a/2];
    trace.wm = trace.linked = 0;
#ifdef NIFI_MP
    mp.aid = mp.unlinked = mp.begun = mp.queued = mp.received = mp.buffers = mp.error = 0;
#endif
#ifdef NIFI_NAME
    if (compare_name(desc, trace.room)) {
        record = name_request;
        trace.room = 'M';
    }
#endif
    trace.queued = WM_CONNECT(observe, desc, record, power, mode);
    return trace.queued;
}

static u16 *word(u16 *out, const char *s) {
    while (*s) *out++ = *s++;
    return out;
}

// Called in the menu thread, never in the WM callback. Both the lobby and
// the generic connection error use UTF-16. Keep the report to two lines.
static const u16 *error_text(void *messages, int index) {
    if (!trace.room) return GET_MESSAGE(messages, index);
    u16 *p = text;
#ifdef NIFI_NAME
    *p++ = trace.room == 'M' ? MATCH_LABEL : 'N';
    *p++ = trace.room == 'M' ? '9' : trace.room;
#else
    *p++ = 'N';
    *p++ = trace.room;
#endif
    *p++ = ' ';
#ifdef NIFI_MP
    if (trace.room == 'M' && trace.linked) {
        p = decimal(word(p, mp.begun ? "MP A" : "LINK A"), mp.aid);
        p = decimal(word(p, " U"), mp.unlinked);
        p = decimal(word(p, "\nQ"), mp.queued);
        p = decimal(word(p, " R"), mp.received);
        p = decimal(word(p, " B"), mp.buffers);
        p = decimal(word(p, " E"), mp.error);
        *p = 0;
        trace.room = 0;
        return text;
    }
#endif
    if (trace.queued != 2) {
        p = decimal(word(p, "QUEUE "), trace.queued);
    } else if (trace.linked) {
        p = word(p, "LINKED");
    } else if (trace.wm == 1) {
        u16 cmd = trace.cmd;
        p = word(p, cmd == 3 ? "JOIN " : cmd == 4 ? "AUTH " : cmd == 6 ? "ASSOC " : "WL ");
        p = decimal(p, cmd);
        *p++ = '/';
        p = decimal(p, trace.result);
        *p++ = '/';
        p = decimal(p, trace.detail);
    } else if (trace.wm) {
        p = decimal(word(p, "WM "), trace.wm);
    } else {
        p = word(p, "PENDING");
    }
    p = hex4(word(p, "\nC"), trace.caps);
    p = decimal(word(p, " S"), trace.length);
    p = hex4(word(p, " R"), trace.basic);
    *p = 0;
    trace.room = 0;
    return text;
}

__attribute__((section(".entries"), used))
static const struct { ReadName row; Connect start; Message error;
#ifdef NIFI_MP
    Callback exchange, port;
    Send send;
#endif
} entries = {
    row, connect_room, error_text
#ifdef NIFI_MP
    , exchange, port, send_data
#endif
};
