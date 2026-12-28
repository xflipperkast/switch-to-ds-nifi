"""Exercise the actual AMCP call sites in the finished diagnostic image."""
from pathlib import Path
from struct import pack, unpack_from
import sys

from ndspy import codeCompression
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP)
from test_receiver import load, scan

RAM = 0x02000000
WORK = 0x02200000
DESC = WORK + 0xac + 3 * 0xe0
NAME, EVENT, RECORD, STACK = (WORK + x for x in (0x1000, 0x2000, 0x3000, 0x8000))


def verify(path, name_build=False, mp=False):
    image = path.read_bytes()
    offset, _, base, size = unpack_from('<4I', image, 0x20)
    arm9 = codeCompression.decompress(image[offset:offset+size])
    assert base == RAM
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.mem_map(RAM, 0x400000)
    cpu.mem_map(0x027ff000, 4096)
    cpu.mem_write(RAM, bytes(arm9))
    cpu.mem_write(0x0217aa00, pack('<I', WORK))
    cpu.mem_write(WORK, pack('<I', 2))
    cpu.mem_write(DESC + 0xdc, b'\1')
    cpu.mem_write(DESC + 0xc6, 'NiFiTest9'.encode('utf-16le'))
    cpu.mem_write(DESC + 0x0a, pack('<H', 1))
    cpu.mem_write(DESC + 0x2c, pack('<HH', 0x431, 15))
    cpu.mem_write(DESC + 0x3c, pack('<H', 44))
    cpu.mem_write(DESC + 0x40, pack('<IIHBBHH', 1, 0x25, 0x8100, 28, 1, 444, 54))
    cpu.mem_write(DESC + 0x50, 'NiFiTest9'.encode('utf-16le'))
    regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

    def run(start, end, *args):
        for reg, value in zip(regs, args):
            cpu.reg_write(reg, value)
        cpu.emu_start(start, end, count=20000)
        assert cpu.reg_read(UC_ARM_REG_PC) == end, hex(cpu.reg_read(UC_ARM_REG_PC))
        return cpu.reg_read(UC_ARM_REG_R0)

    def label():
        cpu.reg_write(UC_ARM_REG_SP, STACK)
        cpu.mem_write(NAME, bytes(20) + b'!!')
        assert run(0x0202fe8d, 0x0202fe90, 3, NAME) == 1
        assert cpu.mem_read(NAME + 20, 2) == b'!!'
        return cpu.mem_read(NAME, 20).decode('utf-16le').rstrip('\0')

    assert label() == 'N9 0431 01'
    before = cpu.mem_read(DESC, 0xe0)
    original = 0x02051ad4

    marker = bytes(23) + b'\x9a'

    def start(queue_result=2, match=False):
        cpu.reg_write(UC_ARM_REG_SP, STACK)
        cpu.mem_write(STACK, pack('<I', 0))
        cb = run(0x02051e00, 0x021437d8, original, DESC, RECORD, 1)
        record = cpu.reg_read(UC_ARM_REG_R2)
        if match:
            assert record != RECORD and bytes(cpu.mem_read(record, 24)) == marker
        else:
            assert record == RECORD
        assert [cpu.reg_read(reg) for reg in regs[1:]] == [DESC, record, 1]
        assert cpu.mem_read(cpu.reg_read(UC_ARM_REG_SP), 4) == bytes(4)
        assert run(cpu.reg_read(UC_ARM_REG_LR), 0x02051e04, queue_result) == queue_result
        assert cpu.reg_read(UC_ARM_REG_SP) == STACK
        return cb

    def deliver(cb, raw, target=original):
        cpu.mem_write(EVENT, raw)
        cpu.reg_write(UC_ARM_REG_LR, 0x02001234)
        assert run(cb, target, EVENT) == EVENT
        assert cpu.mem_read(EVENT, len(raw)) == raw
        # Return from the original callback without running the game's scene logic.
        run(cpu.reg_read(UC_ARM_REG_LR), 0x02001234)
        assert cpu.reg_read(UC_ARM_REG_SP) == STACK

    def callback(cb, result, cmd=0, wl=0, detail=0, state=6):
        deliver(cb, pack('<8H', 12, result, cmd, wl, state, 0, 0, detail))

    def message(generic=False):
        site, index = (0x0212b046, 0x82) if generic else (0x02032032, 11)
        ptr = run(site | 1, site+4, 0, index)
        assert 0x02001e54 <= ptr < 0x02003000
        return cpu.mem_read(ptr, 160).decode('utf-16le').split('\0')[0]

    for cmd, wl, detail, stage in [(3, 12, 10, 'JOIN'), (4, 7, 0, 'AUTH'),
                                   (4, 12, 13, 'AUTH'), (6, 12, 18, 'ASSOC')]:
        cb = start()
        callback(cb, 0)
        callback(cb, 1, cmd, wl, detail)
        assert message() == f'N9 {stage} {cmd}/{wl}/{detail}\nC0431 S1 R000F'
    callback(start(), 1, 3, 12, 10)
    assert message(True) == 'N9 JOIN 3/12/10\nC0431 S1 R000F'
    callback(start(), 12, 99, 99, 99)
    assert message().startswith('N9 WM 12\n')
    callback(start(), 0, state=7)
    assert message().startswith('N9 LINKED\n')
    start(6)
    assert message(True).startswith('N9 QUEUE 6\n')
    assert cpu.mem_read(DESC, 0xe0) == before
    cpu.mem_write(DESC + 0x50, b'X')
    cpu.mem_write(DESC + 0xc6, b'X')
    assert label() == 'XiFiTest9'
    assert start() == original
    # Unrelated errors still call the original GetBmgEntry with both arguments.
    assert run(0x02032033, 0x020b3f7c, RECORD, 11) == RECORD
    assert cpu.reg_read(UC_ARM_REG_R1) == 11
    print('AMCP display, queue, callback, status codes and unrelated room checks passed')

    # Feed this build's actual ARM7 scan and refusal buffers to ARM9.
    # The two beacons can disagree. Only the first supplies the displayed C field.
    arm7 = load(path, name_build=name_build)
    ies = (bytes.fromhex('000125010482848b9603010105050002000000dd340009bf000a000000'
                         '010000002500000000801c01bc013600') +
           'NiFiTest9'.encode('utf-16le') + bytes(2) + b'\x10' + bytes(7))
    for caps, second, auth, reason in [(0x511, 0x511, 0, 'JOIN 3/12/10'),
                                       (0x501, 0x511, 0, 'JOIN 3/12/10'),
                                       (0x501, 0x501, 13, 'AUTH 4/12/13'),
                                       (0x501, 0x501, None, 'AUTH 4/7/0')]:
        data = {}
        assert scan(arm7, ies, caps=caps, next_caps=second, join=True,
                    fresh_settings=True, trace=data, auth_status=auth) == (False, None)
        cpu.mem_write(DESC, data['scan_descriptor'])
        cpu.mem_write(DESC + 0xc6, data['scan_descriptor'][0x50:0x64])
        match = name_build and caps == 0x501
        room = ('P9' if mp else 'M9') if match else 'N9'
        assert label() == f'{room} {caps:04X} 01'
        deliver(start(match=match), data['refusal'])
        report = message()
        print('ARM7 to ARM9:', report.replace('\n', '   '))
        assert report == f'{room} {reason}\nC{caps:04X} S1 R0027'

    # Reproduce the measured NiFiLocal case with a synthetic auth response
    # and no association reply. No inference about the cause of the loss.
    data = {}
    ok, body = scan(arm7, ies, caps=0x501, join=True, fresh_settings=True,
                    trace=data, assoc_timeout=True)
    assert not ok and data['auth_result'] == 0 and data['assoc_command'] == 6
    assert data['association_result'] == 7 and data['failed_command'] == 6
    assert body[4:7] == b'\x00\x20\x25'
    cpu.mem_write(DESC, data['scan_descriptor'])
    if name_build:
        assert label() == room + ' 0501 01'
        for offset, value in [(0x0a, 2), (0x0c, 0x26), (0x2c, 0x511), (0x2e, 3), (0x60, ord('8'))]:
            cpu.mem_write(DESC + offset, pack('<H', value))
            assert label().startswith('N')
            start()
            cpu.mem_write(DESC, data['scan_descriptor'])
        # Compare actual command bodies for the same AP with and without
        # the ARM9 marker. Only the SSID IE should differ on the air.
        ok, short = scan(arm7, ies, caps=0x501, join=True, fresh_settings=True,
                         trace=data, assoc_timeout=True, player=marker, expected_ssid=b'%')
        assert not ok and short == body[:4] + b'\x00\x01%' + body[38:]
        assert data['auth_result'] == 0 and data['assoc_command'] == 6
        print('M9 requested one byte, same capabilities, listen interval and rates')
    deliver(start(match=name_build), data['refusal'])
    report = message()
    print('ARM7 to ARM9:', report.replace('\n', '   '))
    assert report == room + ' ASSOC 6/7/0\nC0501 S1 R0027'

    if name_build:
        # Exercise the successful callback with a synthetic AP reply. The
        # actual radio response bytes and AID were not recorded on hardware.
        class OpenRoom:
            def authenticate(self, request):
                assert request == pack('<3H', 0, 1, 0)
                return pack('<3H', 0, 2, 0)

            def associate(self, request):
                assert request == short
                return pack('<3H', 0x501, 0, 0xc001) + b'\x01\x02\x82\x84'

        data = {}
        ok, request = scan(arm7, ies, caps=0x501, join=True, fresh_settings=True,
                           trace=data, native_parent=OpenRoom(), player=marker, expected_ssid=b'%')
        assert ok and request == short and data['callback_state'] == 7 and data['aid'] == 1
        cpu.mem_write(DESC, data['scan_descriptor'])
        cb = start(match=True)
        deliver(cb, data['linked'])
        # A later loss of the AP must not hide that the child was linked.
        callback(cb, 1, 6, 7, 0)
        report = message()
        print('ARM7 to ARM9:', report.replace('\n', '   '))
        if not mp:
            assert report == 'M9 LINKED\nC0501 S1 R0027'
            return
        assert report == 'P9 LINK A1 U0\nQ0 R0 B0 E0'
        mp_cb = unpack_from('<I', arm9, 0x51ad0)[0]
        port_cb = unpack_from('<I', arm9, 0x536d4)[0]
        assert mp_cb & 1 and port_cb & 1
        cb = start(match=True)
        deliver(cb, data['linked'])
        for result, state in [(0,10), (0,11), (0,12), (7,11)]:
            deliver(mp_cb, pack('<4H', 14,result,state,0), 0x02051958)
        for state in (7,21,9):
            deliver(port_cb, pack('<4H', 129,0,state,0), 0x02050764)
        for result in (2,6):
            cpu.mem_write(STACK, pack('<3I', 1,3,2))
            args = (original,0,RECORD,24)
            run(0x02050740, 0x02144048, *args)
            assert tuple(cpu.reg_read(reg) for reg in regs) == args
            assert cpu.mem_read(cpu.reg_read(UC_ARM_REG_SP),12) == pack('<3I',1,3,2)
            assert run(cpu.reg_read(UC_ARM_REG_LR),0x02050744,result) == result
            assert cpu.reg_read(UC_ARM_REG_SP) == STACK
        callback(cb, 0, state=9)
        assert message(True) == 'P9 MP A1 U1\nQ1 R1 B1 E7'
        cb = start(match=True)
        deliver(cb, data['linked'])
        deliver(mp_cb, pack('<4H', 14,0,10,0), 0x02051958)
        assert message() == 'P9 MP A1 U0\nQ0 R0 B0 E0'
        print('MP state, queue arguments, callback forwarding, unlink and reset passed')


if __name__ == '__main__':
    verify(Path(sys.argv[1]), '--name' in sys.argv[2:] or '--mp' in sys.argv[2:], '--mp' in sys.argv[2:])
