"""Compare two transmitter-filtered 802.11 captures. Requires Scapy."""
import argparse
from collections import Counter
import json
import struct
from scapy.utils import PcapReader
from scapy.layers.dot11 import Dot11, Dot11FCS, RadioTap

PREFIX = bytes.fromhex("dd340009bf00")


def room(tag):
    if len(tag) != 54 or not tag.startswith(PREFIX):
        return None
    g = tag[10:]
    if (g[:2] != b'\x01\x00' or g[2] > 1 or g[3:8] != b'\x00\x25\x00\x00\x00'
            or not g[9] & 128 or g[10] != 28 or g[11] & 3 != 1
            or g[36] & 15 >= 7 or g[37] & 1):
        return None
    name = g[16:36].decode('utf-16le', errors='replace').rstrip('\0')
    if name.startswith('NiFi-') and len(name)==9 and name[5:].isascii() and name[5:].isdigit():
        return name
    return name if name in ['NiFiTest'+c for c in '12345789LAB'] else 'MKDS'


def management_body(pkt, frame):
    rt = pkt.getlayer(RadioTap)
    if rt and int(rt.Flags or 0) & 64:
        raise ValueError('bad FCS flag')
    if getattr(pkt, 'wirelen', None) and pkt.wirelen > len(pkt.original):
        raise ValueError('truncated')
    data = bytes(frame.original)
    if isinstance(frame, Dot11FCS):
        data = data[:-4]
    if len(data) < 24 or data[1] & 0x84 or data[22] & 15:
        raise ValueError('short, fragmented or ordered')
    if data[1] & 0x40:
        raise ValueError('protected frame')
    return data[24:]


def describe(pkt, transmitter):
    frame = pkt.getlayer(Dot11)
    if (frame is None or frame.type != 0 or frame.subtype not in (5, 8, 13)
            or (frame.addr2 or '').lower() != transmitter.lower()):
        return None
    rt = pkt.getlayer(RadioTap)
    try:
        body = management_body(pkt, frame)
    except ValueError as exc:
        return {'skip': str(exc)}
    info = dict(kind={5:'probe response', 8:'beacon', 13:'action'}[frame.subtype],
                frequency_MHz=rt.ChannelFrequency if rt else None,
                legacy_tx_Mbps=rt.Rate if rt else None)
    if frame.subtype == 13:
        # A match anywhere here is embedded data, never a beacon IE.
        info['visible_room_bytes'] = sorted(set(filter(None, (
            room(body[i:i+54]) for i in range(len(body)-53) if body.startswith(PREFIX, i)))))
        return info
    if len(body) < 12:
        return {'skip': 'short fixed fields'}
    interval, caps = struct.unpack_from('<HH', body, 8)
    info.update(interval_TU=interval, capabilities=hex(caps), privacy=bool(caps & 16),
                ie_order=[], rates_Mbps=[], basic_Mbps=[], vendors=[], rooms=[])
    i = 12
    while i < len(body):
        if i+2 > len(body) or i+2+body[i+1] > len(body):
            return {'skip': 'malformed IE chain'}
        end = i+2+body[i+1]
        key, value = body[i], body[i+2:end]
        info['ie_order'].append([key, len(value)])
        if key in (1, 50):
            for rate in value:
                info['rates_Mbps'].append((rate & 127)/2)
                if rate & 128:
                    info['basic_Mbps'].append((rate & 127)/2)
        elif key == 3 and len(value) == 1:
            info['channel'] = value[0]
        elif key == 221:
            info['vendors'].append(value[:4].hex())
            # The AMCP receiver keeps only the last matching Nintendo IE,
            # even if it is for a different game. Other vendors do not replace it.
            if len(value) >= 8 and value[:4] == PREFIX[2:]:
                label = room(body[i:end])
                info['rooms'] = [label] if label else []
        i = end
    return info


def summarize(path, transmitter):
    counts = Counter()
    with PcapReader(path) as packets:
        for pkt in packets:
            item = describe(pkt, transmitter)
            if item:
                counts[json.dumps(item)] += 1
    return [dict(count=n, **json.loads(k)) for k, n in counts.most_common()]


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for side in ('ds', 'switch'):
        parser.add_argument(side, metavar=side+'.pcapng')
        parser.add_argument('--'+side+'-tx', required=True, metavar='MAC')
    args = parser.parse_args()
    for side in ('ds', 'switch'):
        results = summarize(getattr(args, side), getattr(args, side+'_tx'))
        print(side, json.dumps(results, indent=2) if results else 'No matching frames')
