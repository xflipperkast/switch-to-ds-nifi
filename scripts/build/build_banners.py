"""Build TWiLight Menu++ custom .nds.bin banners for the diagnostic copies."""
from pathlib import Path
from struct import pack_into, unpack_from
from ndspy import _common

OUT = Path(__file__).resolve().parents[2] / 'build' / 'nifi-icons'
GLYPHS = {
    'N': (17, 25, 25, 21, 19, 19, 17),
    'M': (17, 27, 21, 21, 17, 17, 17),
    'P': (30, 17, 17, 30, 16, 16, 16),
    '9': (14, 17, 17, 15, 1, 2, 12),
}
BANNERS = [
    ('NiFiJoin', 'N9', 'Join trace', (23, 8, 3)),
    ('NiFiName', 'M9', 'Name test', (0, 15, 10)),
    ('NiFiMP', 'P9', 'MP link test', (3, 10, 28)),
]


def build(name, label, title, rgb):
    banner = bytearray(0x840)
    pack_into('<H', banner, 0, 1)
    r, g, b = rgb
    pack_into('<5H', banner, 0x220, 0, 0x2082, r | g << 5 | b << 10, 0x7fff, 0x3fdf)

    def pixel(x, y, colour):
        tile = y // 8 * 4 + x // 8
        offset = 0x20 + 32 * tile + (y % 8) * 4 + x % 8 // 2
        shift = 4 * (x % 2)
        banner[offset] = (banner[offset] & ~(15 << shift)) | colour << shift

    for y in range(32):
        for x in range(32):
            dx, dy = min(x, 31-x), min(y, 31-y)
            if dx + dy >= 4:
                pixel(x, y, 1 if min(dx, dy) < 2 or dx + dy < 6 else 2)
    for i, char in enumerate(label):
        for row, bits in enumerate(GLYPHS[char]):
            for col in range(5):
                if bits & 16 >> col:
                    for j in range(4):
                        pixel(5 + i*12 + col*2 + j%2, 9 + row*2 + j//2, 3 if not i else 4)
    text = f'{label}  {title}\n{name}.nds'.encode('utf-16le')
    assert len(text) <= 254
    for offset in range(0x240, 0x840, 0x100):
        banner[offset:offset+len(text)] = text
    pack_into('<H', banner, 2, _common.crc16(banner[0x20:]))
    return bytes(banner)


if __name__ == '__main__':
    OUT.mkdir(exist_ok=True, parents=True)
    for info in BANNERS:
        path = OUT / (info[0] + '.nds.bin')
        path.write_bytes(build(*info))
        data = path.read_bytes()
        assert len(data) == 0x840 and unpack_from('<HH', data) == (1, _common.crc16(data[32:]))
        for i in range(6):
            label = data[0x240+i*256:0x340+i*256].decode('utf-16le').rstrip('\0')
            assert label.startswith(info[1]) and label.endswith(info[0]+'.nds')
        print(path.name, label.splitlines()[0])
