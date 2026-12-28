"""Check two isolated Switch beacon captures from a single rate-only experiment."""
import argparse
from compare_air import describe, room, Dot11, Dot11FCS, PcapReader


def profile(path, tx, rate):
    stable = None
    count = 0
    with PcapReader(path) as packets:
        for pkt in packets:
            frame = pkt.getlayer(Dot11)
            if frame is None or frame.type != 0 or frame.subtype != 8:
                continue
            info = describe(pkt, tx)
            if info is None:
                continue
            if 'skip' in info:
                raise ValueError(info['skip'])
            if info['legacy_tx_Mbps'] != rate:
                raise ValueError('missing or unexpected radiotap TX rate')
            channel = info.get('channel')
            if channel not in range(1, 14) or info['frequency_MHz'] != 2407 + 5*channel:
                raise ValueError('missing or inconsistent 2.4 GHz channel')
            if len(info['rooms']) != 1 or not info['rooms'][0].startswith(('NiFiTest', 'NiFi-')):
                raise ValueError('expected one top-level NiFiTest room')
            # Keep BSSID, fixed parameters and every IE. Ignore MAC sequence,
            # TSF, TIM countdown and the DS timing sample only.
            body = bytearray(frame.original[24:])
            if isinstance(frame, Dot11FCS):
                del body[-4:]
            i = 12
            while i < len(body):
                end = i+2+body[i+1]  # describe validated the full chain
                if body[i] == 5 and body[i+1] >= 4:
                    body[i+2] = 0
                elif room(body[i:end]):
                    body[i+8:i+10] = b'\0\0'
                i = end
            current = (frame.addr3, bytes(body[8:]))
            if stable is not None and current != stable:
                raise ValueError('beacon parameters changed within sample')
            stable = current
            count += 1
    if count < 2:
        raise ValueError('need multiple matching beacons per sample')
    return stable, count


def compare(a, b, tx, low):
    baseline, n = profile(a, tx, 11)
    candidate, m = profile(b, tx, low)
    if baseline != candidate:
        raise ValueError('BSSID or normalized beacon contents differ across captures')
    return n, m


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline')
    parser.add_argument('candidate')
    parser.add_argument('--tx', required=True)
    parser.add_argument('--low', type=int, choices=[1, 2], required=True)
    opts = parser.parse_args()
    try:
        n, m = compare(opts.baseline, opts.candidate, opts.tx, opts.low)
    except ValueError as exc:
        parser.error(str(exc))
    print(f'Matched beacon parameters: {n} at 11 Mbps and {m} at {opts.low} Mbps.')
    print('DS discovery must be observed separately.')
