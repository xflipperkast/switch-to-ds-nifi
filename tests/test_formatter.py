"""Read-only WLAN 22.1.0 replay. All writes target local Unicorn memory."""

import csv, struct, sys
from hashlib import sha256
from pathlib import Path
from sysagent import SysAgentClient
from trial_1mbps import locate, WINDOW
from wlan_watchdog import PRODUCER_BASELINES
from unicorn import *
from unicorn.arm64_const import *

def main():
    if not __debug__ or len(sys.argv) != 4:
        raise SystemExit(
            "python test_formatter.py SWITCH_IP inputs.csv output_dir (requires assertions)"
        )
    inputs = list(csv.reader(Path(sys.argv[2]).read_text().splitlines()))
    labels = [row[0] for row in inputs]
    required = set("zero0 zero7 zero8 zero30 zero31 consecutive controls printable allzero parent guest escapes".split())
    assert len(labels) == len(set(labels))
    assert set(labels) in (required, required | {"scan1", "scan7"})
    dest = Path(sys.argv[3])
    dest.mkdir(exist_ok=True)
    code_pages = (
        0xE5000,
        0x116000,
        0x18000,
        0x118000,
        0x11C000,
        0x10F000,
        0x110000,
        0x126000,
        0x139000,
        0x111000,
        0x117000,
        0x1F000,
        0x21000,
        0x123000,
        0x124000,
        0x17000,
        0x1D000,
        0x5A000,
        0x11A000,
        0x11B000,
        0x11D000,
    )
    c = SysAgentClient(sys.argv[1], timeout=5, retries=0)
    try:
        pid, x = locate(c)
        base = x - WINDOW
        data = {p: c.debug_read(pid, base + p, 4096) for p in code_pages}
        for role, offset, size, expected in PRODUCER_BASELINES:
            assert (offset | size) % 4 == 0
            page = offset & ~0xFFF
            start = offset - page
            original = data[page][start : start + size]
            if sha256(original).hexdigest() != expected:
                raise RuntimeError(f"{role} producer differs from the verified baseline")
            print(f"{role} instruction window matches")
        descriptor = c.debug_read(pid, base + 0x167538, 56)
        assert locate(c) == (pid, x)
    finally:
        c.close()

    u = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    u.hook_add(
        UC_HOOK_MEM_UNMAPPED,
        lambda cpu, access, addr, *args: print(
            hex(addr), hex(cpu.reg_read(UC_ARM64_REG_PC))
        )
        or False,
    )
    u.mem_map(0x300000, 0x20000)
    for p, block in data.items():
        assert len(block) == 4096
        u.mem_map(p, 4096, UC_PROT_READ | UC_PROT_EXEC)
        u.mem_write(p, block)

    def reg(r, v):
        u.reg_write(r, v)

    def run(a, b):
        u.emu_start(a, b, count=100000)
        assert u.reg_read(UC_ARM64_REG_PC) == b, hex(u.reg_read(UC_ARM64_REG_PC))

    # Model only allocation and the initially empty ring. Execute the actual
    # producer through publication, stopping before it signals the consumer.
    queue_entry = 0x306000
    ring_ref = 0x30A000
    ring = 0x30B000

    def prepare_ring(host):
        u.mem_write(ring_ref, struct.pack("<Q", ring))
        u.mem_write(ring, bytes(0x228))
        u.mem_write(queue_entry, b"\xa5" * 128)
        reg(UC_ARM64_REG_X23 if host else UC_ARM64_REG_X21, ring_ref)

    def published_entry(cmd):
        assert struct.unpack("<II", u.mem_read(ring + 0x220, 8)) == (1, 0)
        assert struct.unpack("<Q", u.mem_read(ring + 0xA8, 8))[0] == queue_entry
        assert struct.unpack("<I", u.mem_read(ring + 0x1A4, 4))[0] == 128
        entry = bytes(u.mem_read(queue_entry, 128))
        assert entry == cmd + b"\0" + b"\xa5" * (127 - len(cmd))
        u.mem_write(0x302000, b"\xcc" * 128)
        return entry

    # Exercise both real caller fragments. In the adapter run only, supply
    # an independent 65-byte value before the first-byte test and a local
    # format argument at the call. No instructions or literals are edited.
    adapted = False

    def format_argument(cpu, addr, size, user):
        assert size == 4 and cpu.reg_read(UC_ARM64_REG_SP) % 16 == 0
        assert cpu.reg_read(UC_ARM64_REG_X1) == 0x126559
        assert (
            cpu.reg_read(UC_ARM64_REG_X0) == 0x302000
            and cpu.reg_read(UC_ARM64_REG_W2) == 0
        )
        if adapted:
            assert cpu.reg_read(UC_ARM64_REG_X3) == 0x302201
            reg(UC_ARM64_REG_X1, 0x302100)
        else:
            assert cpu.reg_read(UC_ARM64_REG_X3) == 0x31F008

    for call in (0x188FC, 0x17928):
        u.hook_add(UC_HOOK_CODE, format_argument, begin=call, end=call)

    def test(raw, host, command):
        nonlocal adapted
        adapted = command is not None
        sp = 0x31F000
        buf = 0x300000
        out = 0x302000
        reg(UC_ARM64_REG_SP, sp)
        reg(UC_ARM64_REG_X19, buf)
        u.mem_write(
            buf, bytes(0x5C if host else 0) + bytes([len(raw)]) + raw + bytes(34)
        )
        u.mem_write(sp + 8, bytes(132))
        run(0xE5E70 if host else 0xE5BEC, 0xE5E80 if host else 0xE5C20)
        assert bytes(u.mem_read(sp + 8, len(raw))) == raw
        reg(UC_ARM64_REG_X19, sp + 8)
        reg(UC_ARM64_REG_X29, out + 0x80)
        u.mem_write(out, b"\xa5" * 128)
        if adapted:
            staged = bytes(u.mem_read(sp + 8, len(raw)))
            assert command == prefix + staged.hex().encode()
            u.mem_write(out + 256, b"SET_NETWORK %d ssid %s\0")
            # Use an odd byte address to exercise the char buffer alignment.
            value = command[len(prefix) :] + b"\0"
            assert len(value) == 65
            u.mem_write(out + 512, b"\xa5" + value + b"\xa5")
            reg(UC_ARM64_REG_X19, out + 513)
        elif not host and raw[0] == 0:
            run(0x1790C, 0x179BC)
            assert bytes(u.mem_read(out, 128)) == b"\xa5" * 128
            return None
        prepare_ring(host)
        run(0x188E8 if host else 0x1790C, 0x18968 if host else 0x17994)
        assert u.reg_read(UC_ARM64_REG_SP) == sp
        assert u.reg_read(UC_ARM64_REG_X29) == out + 0x80
        result = bytes(u.mem_read(out, 128)).split(b"\0")[0]
        if adapted:
            assert bytes(u.mem_read(out + 512, 67)) == b"\xa5" + value + b"\xa5"
            u.mem_write(out + 513, b"\xcc" * 65)
            assert (
                result == command
                and len(result) == 83
                and u.mem_read(out + 84, 1) == b"\xa5"
            )
        return result, published_entry(result)

    u.mem_map(0x2000, 4096)
    u.mem_map(0x167000, 4096)
    metadata = struct.unpack("<7Q", descriptor)
    assert metadata == (base + 0x124412, base + 0x21480, 24, 32, 0, 32, 0)
    u.mem_write(0x167538, struct.pack("<7Q", 0x124412, 0x21480, *metadata[2:]))
    heap = []

    def alloc(cpu, addr, size, unused):
        if addr == 0x2130:
            n = cpu.reg_read(UC_ARM64_REG_X0)
            assert 0 < n < 256 and len(heap) < 4, n
            ptr = 0x304000 + 256 * len(heap)
            heap.append((ptr, n))
            u.mem_write(ptr, b"\xa5" * 256)
            reg(UC_ARM64_REG_X0, ptr)
        elif addr == 0x21B0:
            assert cpu.reg_read(UC_ARM64_REG_X0) == 128
            reg(UC_ARM64_REG_X0, queue_entry)
        elif addr == 0x2150:
            assert cpu.reg_read(UC_ARM64_REG_X0) in [0] + [a for a, n in heap]
        else:
            raise ValueError(hex(addr))
        reg(UC_ARM64_REG_PC, cpu.reg_read(UC_ARM64_REG_LR))

    u.hook_add(UC_HOOK_CODE, alloc, begin=0x2000, end=0x2FFF)

    def capture(cpu, addr, size, user):
        nonlocal decoded
        dptr = u.reg_read(UC_ARM64_REG_X0)
        decoded = None
        if dptr:
            dn = int.from_bytes(
                u.mem_read(u.reg_read(UC_ARM64_REG_X29) + 24, 8), "little"
            )
            assert dn <= 128 and any(dptr == a and dn <= z for a, z in heap), (dn, heap)
            decoded = bytes(u.mem_read(dptr, dn))

    decoded = None
    u.hook_add(UC_HOOK_CODE, capture, begin=0x214C8, end=0x214C8)

    def parse():
        nonlocal decoded
        decoded = None
        heap.clear()
        obj = 0x308000
        msg = 0x306000
        u.mem_write(obj, bytes(0x600))
        reg(UC_ARM64_REG_SP, 0x31F000)
        reg(UC_ARM64_REG_X1, msg + 12)
        run(0x5AE00, 0x5AE50)
        # Substitute an empty record for network lookup, then execute the setter.
        reg(UC_ARM64_REG_X0, obj)
        run(0x5AE68, 0x5AE98)
        status = u.reg_read(UC_ARM64_REG_W0)
        # Model disposal of the queue entry before reading the retained field.
        u.mem_write(msg, b"\xcc" * 128)
        for ptr, n in heap:
            assert bytes(u.mem_read(ptr + n, 1)) == b"\xa5"
        ptr, n = struct.unpack("<QQ", u.mem_read(obj + 24, 16))
        if status == 0xFFFFFFFF:
            return None
        assert n <= 32 and any(ptr == a and n < z for a, z in heap), (n, heap)
        return decoded, bytes(u.mem_read(ptr, n))

    prefix = b"SET_NETWORK 0 ssid "

    def queued(cmd):
        out = 0x302000
        assert len(cmd) < 128
        reg(UC_ARM64_REG_X0, 0x306000)
        reg(UC_ARM64_REG_X1, out)
        reg(UC_ARM64_REG_LR, 0x309000)
        u.mem_write(out, cmd + b"\0")
        u.mem_write(0x306000, b"\xa5" * 128)
        run(0x11AEC0, 0x309000)
        copied = bytes(u.mem_read(0x306000, len(cmd) + 2))
        assert copied == cmd + b"\0\xa5"
        u.mem_write(out, b"\xcc" * 128)
        return parse()

    trace = [
        [
            "role",
            "case",
            "path",
            "input_hex",
            "staged_hex",
            "command_hex",
            "decoded_hex",
            "record_len",
            "record_hex",
            "exact",
        ]
    ]
    queue_trace = [["role", "case", "path", "entry_size", "entry_hex"]]
    for host in (False, True):
        for label, h, command in inputs:
            raw = bytes.fromhex(h)
            assert len(raw) == 32
            for path in ("stock", "adapter"):
                result = test(raw, host, command.encode() if path == "adapter" else None)
                staged = bytes(u.mem_read(0x31F008, 32))
                row = ["HOST" if host else "JOIN", label, path, h, staged.hex()]
                if result is None:
                    assert not host and raw[0] == 0 and path == "stock"
                    trace.append(row + ["skipped", "", "", "", "False"])
                    queue_trace.append(row[:3] + [0, ""])
                    continue
                cmd, entry = result
                queue_trace.append(row[:3] + [len(entry), entry.hex()])
                decoded, record = parse()
                expected = raw if path == "adapter" else raw.split(b"\0")[0]
                assert decoded == record == expected, (label, path, decoded, record)
                trace.append(
                    row
                    + [
                        cmd.hex(),
                        decoded.hex(),
                        len(record),
                        record.hex(),
                        str(raw == record),
                    ]
                )
        print("HOST" if host else "JOIN", len(inputs), "adapter cases passed")
    grammar = [["value", "decoded_hex", "result"]]
    for v, want in [
        (b'"A\\x00B"', b"A\\x00B"),
        (b'P"A\\x00B"', b"A\0B"),
        (b'P"A\\000B"', b"A\0B"),
        (b'P"A\\0B"', b"A\0B"),
        (b'P"A\\nB"', b"A\nB"),
        (b"410042", b"A\0B"),
        (b"41004", None),
        (b"GG", None),
        (b'""', b""),
        (b"00" * 33, None),
    ]:
        result = queued(prefix + v)
        assert result == (None if want is None else (want, want)), (v, result)
        grammar.append(
            [
                v.decode(),
                want.hex() if result else "",
                "accepted" if result else "rejected",
            ]
        )
    for name, rows in [("trace", trace), ("queue", queue_trace), ("grammar", grammar)]:
        with (dest / (name + ".csv")).open("w", newline="") as f:
            csv.writer(f, lineterminator="\n").writerows(rows)
    print("10 grammar cases passed")


if __name__ == "__main__":
    main()
