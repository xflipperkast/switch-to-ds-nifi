"""Make a separate Normal Mode error readout from a local EU image. Requires ndspy."""
import argparse
from hashlib import sha1, sha256
from pathlib import Path
from struct import pack, pack_into, unpack_from

from ndspy import _common, codeCompression

ROOT = Path(__file__).resolve().parents[2]
BASE = 0x02000000
FILL = 0x1e54


def thumb_bl(site, target):
    displacement = (target & ~1) - (site + 4)
    if not -(1 << 22) <= displacement < (1 << 22):
        raise ValueError('Thumb call out of range')
    return pack('<HH', 0xf000 | ((displacement >> 12) & 0x7ff),
                0xf800 | ((displacement >> 1) & 0x7ff))


def arm_blx(site, target):
    displacement = (target & ~1) - (site + 8)
    if not -(1 << 25) <= displacement < (1 << 25):
        raise ValueError('ARM call out of range')
    return pack('<I', 0xfa000000 | ((displacement & 2) << 23) |
                ((displacement >> 2) & 0xffffff))


def diagnostic(original, payload, *, mp=False):
    # All sites, pointers and struct offsets below are for AMCP only.
    expected = (ROOT / 'decomp/mkds_eur.sha1').read_text().split()[0]
    if sha1(original).hexdigest() != expected or original[12:16] != b'AMCP':
        raise ValueError('Expected the unmodified European image listed in decomp/mkds_eur.sha1')
    start, _, base, old_size = unpack_from('<4I', original, 0x20)
    end = start + old_size
    table = unpack_from('<I', original, 0x50)[0]
    post = original[end:end+12]
    if base != BASE or post[:4] != bytes.fromhex('2106c0de'):
        raise ValueError('Unexpected ARM9 layout')
    code = bytearray(codeCompression.decompress(original[start:end]))
    if not 12 < len(payload) <= 0x3000-FILL or any(code[FILL:0x3000]):
        raise ValueError('Invalid payload or occupied gTextZeroFill')
    entries = unpack_from('<6I' if mp else '<3I', payload)
    row, connect, message = entries[:3]
    for address in entries:
        if not (address & 1 and BASE+FILL+4*len(entries) <= address < BASE+FILL+len(payload)):
            raise ValueError('Invalid diagnostic entry')
    code[FILL:FILL+len(payload)] = payload
    # Call sites in decomp/config/eur/arm9/relocs.txt. Check the original
    # instructions before changing any calls. Keep the original ARM7 intact.
    hooks = [
            (0x0202fe8c, '20f042e8', row, thumb_bl),       # group row
            (0x02051e00, '74c603eb', connect, arm_blx),   # WM_StartConnectEx
            (0x02032032, '81f0a3ff', message, thumb_bl),  # banner 11
            (0x0212b046, '88f799ff', message, thumb_bl)]  # common 130
    if mp:
        def pointer(site, target):
            return pack('<I', target)
        hooks.extend([(0x02051ad0, '58190502', entries[3], pointer),
                      (0x020536d4, '64070502', entries[4], pointer),
                      (0x02050740, '40ce03eb', entries[5], arm_blx)])
    for site, old, target, encode in hooks:
        at = site - BASE
        if code[at:at+4] != bytes.fromhex(old):
            raise ValueError(f'Unexpected AMCP instruction at {site:#x}')
        code[at:at+4] = encode(site, target)

    packed = bytearray(codeCompression.compress(code, isArm9=True))
    if start + len(packed) + len(post) > table or packed[:0x4000] != code[:0x4000]:
        raise ValueError('Compressed ARM9 does not fit the existing layout')
    # The loader reads compressedStaticEnd before in-place decompression.
    field = unpack_from('<I', post, 4)[0] + 5*4
    if unpack_from('<I', code, field)[0] != BASE + old_size:
        raise ValueError('Unexpected compressedStaticEnd')
    for data in (code, packed):
        pack_into('<I', data, field, BASE + len(packed))
    if codeCompression.decompress(packed) != code:
        raise ValueError('ARM9 round trip failed')
    image = bytearray(original)
    image[start:table] = (packed + post).ljust(table-start, b'\xff')
    pack_into('<I', image, 0x2c, len(packed))
    pack_into('<H', image, 0x15e, _common.crc16(image[:0x15e]))
    return image


def name_comparison(image, assembly):
    """Apply the optional SSID choice to the verified AMCP diagnostic copy."""
    start = unpack_from('<I', image, 0x30)[0] + 0xf8f8 + 0x46b0
    expected = bytes.fromhex('2010a0e3020c8de2ba11c0e1541096e5bc11c0e1541096e52118a0e1be11c0e1'
                             'b815d6e1b012c0e10010a0e3b212c0e1080085e2891f8de21820a0e352efffeb')
    if image[start:start+64] != expected or len(assembly) != 48 or sha256(assembly).hexdigest() != (
            '4f83b9f647d276b78c1589869296ec1e9a26d9e918e351d3f804173c88a640f1'):
        raise ValueError('Unexpected AMCP identity builder or comparison assembly')
    image[start:start+48] = assembly


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--name', action='store_true', help='build the separate N9 SSID comparison')
    group.add_argument('--mp', action='store_true', help='include the P9 exchange counters')
    args = parser.parse_args()
    payload, target = (('guest-mp.bin', 'NiFiMP.nds') if args.mp else
                       ('guest-name.bin', 'NiFiName.nds') if args.name else
                       ('guest-trace.bin', 'NiFiJoin.nds'))
    result = diagnostic((ROOT / 'mkds.nds').read_bytes(), (ROOT / 'build' / payload).read_bytes(), mp=args.mp)
    if args.name or args.mp:
        name_comparison(result, (ROOT / 'build/guest-name-arm7.bin').read_bytes())
    output = ROOT / 'build' / target
    output.write_bytes(result)
    print(f'Wrote {output.name} ({len(result)} bytes)')
