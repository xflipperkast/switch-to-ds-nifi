"""Synthetic management frames, no radio operations."""
from tempfile import TemporaryDirectory
from pathlib import Path
from scapy.utils import wrpcap
from scapy.layers.dot11 import RadioTap, Dot11
from rate_ab import compare
from join_air import exchange
from struct import pack
from compare_air import summarize, PREFIX

tx = '02:00:00:00:00:01'
tag = (PREFIX + bytes.fromhex('0a000000010000002500000001801c01bc013600')
       + 'NiFiTest3'.encode('utf-16le') + bytes(10))
fixed = bytes(8) + bytes.fromhex('d0002100 01028284 030107 05050002000000')


def sample(kind, payload, rate=2):
    return (RadioTap(present='Rate+Channel', Rate=rate, ChannelFrequency=2442, ChannelFlags=0)
            / Dot11(type=0, subtype=kind, addr2=tx) / payload)


with TemporaryDirectory() as tmp:
    path = str(Path(tmp)/'synthetic.pcap')
    wrpcap(path, [sample(8, fixed+tag), sample(13, b'\x7f'+tag),
                  sample(8, fixed+b'\xdd\x3a\x00\x22\xaa\x00'+tag),
                  sample(5, fixed+tag), sample(8, fixed+tag[:-1])])
    beacon, action, nested, probe, bad = summarize(path, tx)
    assert beacon['kind']=='beacon' and beacon['rooms']==['NiFiTest3']
    assert beacon['channel']==7 and beacon['basic_Mbps']==[1,2]
    assert beacon['legacy_tx_Mbps']==2 and beacon['capabilities']=='0x21'
    assert action['kind']=='action' and action['visible_room_bytes']==['NiFiTest3']
    assert nested['rooms']==[] and nested['vendors']==['0022aa00']
    assert probe['kind']=='probe response' and probe['rooms']==['NiFiTest3']
    assert bad['skip']=='malformed IE chain'
    assert not summarize(path,'02:00:00:00:00:02')
    duplicate = str(Path(tmp)/'duplicate.pcap')
    unrelated = tag[:14]+b'\x24'+tag[15:]
    wrpcap(duplicate, [sample(8, fixed+tag+unrelated), sample(8, fixed+unrelated+tag)])
    first, last = summarize(duplicate, tx)
    assert first['rooms']==[] and last['rooms']==['NiFiTest3']
    low = str(Path(tmp)/'low.pcap')
    high = str(Path(tmp)/'high.pcap')
    wrpcap(high, [sample(8, fixed+tag, 11) for _ in range(3)])
    for rate in (1, 2):
        wrpcap(low, [sample(8, fixed+tag, rate) for _ in range(3)])
        assert compare(high, low, tx, rate) == (3, 3)
    for payload, rate in [(fixed+tag, 11), (fixed, 2),
                          (fixed[:10]+bytes([49])+fixed[11:]+tag, 2)]:
        wrpcap(low, [sample(8, payload, rate) for _ in range(3)])
        try:
            compare(high, low, tx, 2)
        except ValueError:
            continue
        raise AssertionError('uncontrolled rate comparison accepted')
    direct = tag.replace('NiFiTest3'.encode('utf-16le'), 'NiFiTest8'.encode('utf-16le'))
    wrpcap(low, [sample(8, fixed+direct, 1) for _ in range(2)])
    assert summarize(low,tx)[0]['rooms']==['NiFiTest8']
    wrpcap(high, [sample(8, fixed+direct, 11) for _ in range(2)])
    assert compare(high,low,tx,1)==(2,2)

    direct9 = tag.replace('NiFiTest3'.encode('utf-16le'), 'NiFiTest9'.encode('utf-16le'))
    wrpcap(low, [sample(8, fixed+direct9, 1)])
    assert summarize(low,tx)[0]['rooms']==['NiFiTest9']

    child = '02:00:00:00:00:02'
    def mgmt(subtype, body, source, flags=0):
        dest = tx if source==child else child
        return (RadioTap(present='Rate',Rate=1) /
                Dot11(type=0,subtype=subtype,addr1=dest,addr2=source,addr3=tx,FCfield=flags) /
                body)

    ssid = bytes.fromhex('2500000001800000') + 'Player1'.encode('utf-16le').ljust(24,b'\0')
    request = pack('<HH',33,1)+bytes([0,32])+ssid+bytes.fromhex('01028284')
    wrpcap(path, [
        mgmt(11,pack('<HHH',0,1,0),child),
        mgmt(11,pack('<HHH',0,1,0),child,8),
        mgmt(11,pack('<HHH',0,2,0),tx),
        mgmt(0,request,child),
        mgmt(1,pack('<HHH',33,18,0xc001),tx),
        mgmt(1,pack('<HHH',33,0,0xc007),tx),
        mgmt(1,pack('<HHH',33,0,0xc008),tx),
        mgmt(12,pack('<H',3),child),
        mgmt(0,request[:10],child),
        mgmt(11,bytes(6),'02:00:00:00:00:03'),
        mgmt(11,bytes(6),tx,64)])
    rows = list(exchange(path,tx,child))
    assert len(rows)==10 and 'Player' not in repr(rows) and tx not in repr(rows)
    assert rows[0]['algorithm']==0 and rows[0]['rate_Mbps']==1 and rows[1]['retry']
    assert rows[2]['transaction']==2 and rows[2]['sender']=='host'
    assert rows[3]['ssid_length']==32 and rows[3]['mkds_prefix']
    assert rows[4]['status']==18 and 'aid' not in rows[4]
    assert rows[5]['aid']==7 and rows[5]['mkds_child_slot'] and not rows[6]['mkds_child_slot']
    assert rows[7]['reason']==3 and 'skip' in rows[8] and 'skip' in rows[9]
    assert not list(exchange(path,child,tx))
    # Compare only the matching host beacon with a later child request.
    # Deliberately keep the request's GGID when changing the session.
    def beacon(caps, label=direct9, rates=b'\x82\x84', identity=b'\x25'):
        return (RadioTap(present='Rate',Rate=1) /
                Dot11(type=0,subtype=8,addr1='ff:ff:ff:ff:ff:ff',addr2=tx,addr3=tx) /
                (bytes(8)+pack('<HH',208,caps)+bytes([0,len(identity)])+identity+
                 bytes([1,len(rates)])+rates+fixed[16:]+label))
    wrong_session=direct9[:18]+b'\x02'+direct9[19:]
    wrpcap(path, [beacon(0x431,rates=bytes.fromhex('82848b96')),
                  mgmt(0,request,child),beacon(0x21,wrong_session),mgmt(0,request,child),
                  beacon(0x21,direct9+unrelated),mgmt(0,request,child)])
    checked=list(exchange(path,tx,child,beacons=True))
    assert checked[0]['privacy'] and not checked[0]['fresh_join_caps_match']
    assert not checked[0]['mkds_parent_rates'] and checked[0]['ssid_length']==1
    assert checked[1]['last_room_prefix_match'] and checked[1]['mkds_parent_rates']
    assert not checked[1]['last_room_ssid_exact']
    assert checked[2]['fresh_join_caps_match'] and not checked[3]['last_room_prefix_match']
    assert 'last_room_prefix_match' not in checked[-1]
    assert 'Player' not in repr(checked) and tx not in repr(checked) and 'NiFiTest' not in repr(checked)
    assert len(list(exchange(path,tx,child)))==3
    frames=[]
    for candidate in (ssid,ssid[:8]+bytes(24),b'',bytes(32)):
        frames.extend([beacon(0x21,identity=candidate),mgmt(0,request,child)])
    frames.extend([beacon(0x21,identity=ssid),beacon(0x21,label=direct9[:-1]),mgmt(0,request,child)])
    wrpcap(path,frames)
    rows=list(exchange(path,tx,child,beacons=True))
    assert rows[1]['last_room_ssid_exact'] and rows[1]['last_room_prefix_match']
    assert not rows[3]['last_room_ssid_exact'] and rows[3]['last_room_prefix_match']
    for index in (5,7,10):
        assert 'last_room_ssid_exact' not in rows[index]
    assert 'skip' in rows[9] and 'last_room_prefix_match' not in rows[10]
    assert 'Player' not in repr(rows) and ssid.hex() not in repr(rows) and tx not in repr(rows)
print('Synthetic capture checks passed')
