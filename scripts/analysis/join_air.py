"""Read the management exchange of one known DS and host from a saved lab capture."""
import argparse
import json
from struct import unpack_from
from compare_air import Dot11, RadioTap, PcapReader, management_body, PREFIX, room


def elements(data, start):
    i=start
    while i<len(data):
        if i+2>len(data) or i+2+data[i+1]>len(data):
            raise ValueError('malformed IE chain')
        end=i+2+data[i+1]
        yield data[i],data[i+2:end]
        i=end


def parent_rates(value):
    # AMCP checks IE 1. Do not mix in the Extended Supported Rates IE.
    return ({2,4}<={r & 127 for r in value} and
            all(r in (0x82,0x84) for r in value if r & 128))


def beacon_evidence(pkt, frame):
    data=management_body(pkt,frame)
    if len(data)<12:
        raise ValueError('short beacon')
    interval,caps=unpack_from('<HH',data,8)
    rt=pkt.getlayer(RadioTap)
    # This is the two-bit network type and the privacy check only. A
    # receiver could have missed this beacon or used another one.
    result=dict(kind='beacon',sender='host',capabilities=hex(caps),interval_TU=interval,
                privacy=bool(caps & 16),fresh_join_caps_match=(caps & 0x13)==1,
                rate_Mbps=rt.Rate if rt else None,ssid_length=None,mkds_parent_rates=False)
    prefix=advertised=None
    for key,value in elements(data,12):
        if key==0:
            if len(value)>32 or result['ssid_length'] is not None:
                raise ValueError('invalid SSID element')
            result['ssid_length']=len(value)
            # A hidden/empty SSID provides no evidence of exact equality.
            if any(value):
                advertised=value
        elif key==1:
            result['mkds_parent_rates']=parent_rates(value)
        elif key==221 and len(value)>=8 and value.startswith(PREFIX[2:]):
            # The last Nintendo IE wins, even if it is for another game.
            tag=bytes([key,len(value)])+value
            prefix=tag[14:20]+bytes(2) if room(tag) else None
    result['mkds_room']=prefix is not None
    return result,prefix,advertised


def event(pkt, host, child, prefix=None, advertised=None):
    frame = pkt.getlayer(Dot11)
    if frame is None or frame.type != 0 or frame.addr3 != host:
        return None
    to_host = frame.addr2 == child and frame.addr1 == host
    from_host = frame.addr2 == host and frame.addr1 == child
    if not (to_host or from_host):
        return None
    subtype = frame.subtype
    if subtype not in (0, 1, 10, 11, 12):
        return None
    data = management_body(pkt, frame)
    rt = pkt.getlayer(RadioTap)
    result = dict(sender='DS' if to_host else 'host', retry=bool(int(frame.FCfield) & 8),
                  rate_Mbps=rt.Rate if rt else None)
    if subtype in (10, 12) and len(data) >= 2:
        result.update(kind='disassociation' if subtype == 10 else 'deauthentication',
                      reason=unpack_from('<H', data)[0])
    elif subtype == 11 and len(data) >= 6:
        algorithm, step, status = unpack_from('<HHH', data)
        result.update(kind='authentication', algorithm=algorithm, transaction=step, status=status)
    elif subtype == 0 and to_host and len(data) >= 4:
        result.update(kind='association request', capabilities=hex(unpack_from('<H', data)[0]))
        result['mkds_parent_rates']=False
        for key,value in elements(data,4):
            if key == 0:
                if len(value)>32 or 'ssid_length' in result:
                    raise ValueError('invalid SSID element')
                result.update(ssid_length=len(value),mkds_prefix=value.startswith(b'\x25\0\0\0'))
                if prefix is not None:
                    result['last_room_prefix_match']=len(value)==32 and value[:8]==prefix
                    if advertised is not None:
                        result['last_room_ssid_exact']=value==advertised
            elif key==1:
                result['mkds_parent_rates']=parent_rates(value)
    elif subtype == 1 and from_host and len(data) >= 6:
        caps, status, raw = unpack_from('<HHH', data)
        result.update(kind='association response', capabilities=hex(caps), status=status)
        if status == 0:
            aid = raw & 0xfff  # AMCP ARM7 association response handler
            result.update(aid=aid, mkds_child_slot=1 <= aid <= 7,
                          aid_high_bits_set=(raw & 0xc000) == 0xc000)
    else:
        raise ValueError('unexpected direction or short management body')
    return result


def exchange(path, host, child, beacons=False):
    host, child = host.lower(), child.lower()
    if host == child:
        raise ValueError('Host and child must be different')
    first = None
    prefix = advertised = None
    with PcapReader(path) as packets:
        for index, pkt in enumerate(packets, 1):
            try:
                frame=pkt.getlayer(Dot11)
                if (beacons and frame is not None and frame.type==0 and frame.subtype==8
                        and frame.addr2==host and frame.addr3==host):
                    prefix=advertised=None
                    item,prefix,advertised=beacon_evidence(pkt,frame)
                else:
                    item=event(pkt,host,child,prefix,advertised)
            except ValueError as exc:
                item = {'skip': str(exc)}
            if item is not None:
                if first is None:
                    first = pkt.time
                yield dict(packet=index, ms=round(float(pkt.time-first)*1000, 3), **item)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture')
    parser.add_argument('--host', required=True, help='Test AP BSSID')
    parser.add_argument('--child', required=True, help='Test DS MAC')
    parser.add_argument('--beacons',action='store_true',help='Include host beacons and compare room prefix')
    args = parser.parse_args()
    seen = False
    for row in exchange(args.capture, args.host, args.child, args.beacons):
        print(json.dumps(row))
        seen = True
    if not seen:
        print('No matching management frames in this capture.')
