"""Loop the native two-player parent through the local AMCP child in memory."""
import argparse
import ctypes as ct
import os
from pathlib import Path
import subprocess
import tempfile
import zlib
from hashlib import sha1
from struct import pack, unpack_from
from ndspy import codeCompression
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4,
                               UC_ARM_REG_SP, UC_ARM_REG_PC)
from test_receiver import load, scan

# Small ABI shim. Host and child each build their own messages. No sockets,
# on-console debugger, ROM patches or external transmitter.
shim=r"""
#include "parent.h"
#include "client.h"
int client_request(const uint8_t *info,const uint8_t *local,uint8_t *request) {
    MkdsClient client={0};
    uint8_t auth[ClientAuthBytes];
    const uint8_t accepted[]={0,0,2,0,0,0};
    return client_begin(&client,1,info,44,auth) &&
           client_authenticated(&client,1,accepted,sizeof(accepted),local,20,request);
}
static MkdsParent room;
int host(unsigned tgid,const uint8_t *name) {
    RoomFields fields={.tgid=tgid,.language=1};
    memcpy(fields.name,name,sizeof(fields.name));
    return mkds_begin(&room,&fields,208);
}
int predict(unsigned session,const uint8_t *name,unsigned len,uint8_t *out) {
    GuestIdentity guest;
    if (!model_guest(&guest,session,name,len)) return 0;
    memcpy(out,&guest,sizeof(guest));
    return 1;
}
int start(unsigned tgid) {
    RoomFields fields={.tgid=tgid,.language=1,
        .name={'N',0,'i',0,'F',0,'i',0,'T',0,'e',0,'s',0,'t'}};
    return mkds_begin(&room,&fields,208);
}
unsigned beacon_size(void) {return MKDS_BEACON_BYTES;}
int beacon(unsigned index,uint8_t *out) {
    return mkds_beacon(&room,out,(uint64_t)index*208*1024,0,index%2);
}
int auth(unsigned id,const uint8_t *data,unsigned n,uint8_t *out) {
    return mkds_authenticate(&room,id,data,n,out);
}
int assoc(unsigned id,const uint8_t *data,unsigned n,uint8_t *out) {
    return mkds_associate(&room,id,data,n,out);
}
int confirm(unsigned id) {return mkds_confirm(&room,id);}
int child_matches(const uint8_t *record) {
    return room.state==ParentLinked && !memcmp(room.child,record,24);
}
void leave(unsigned id) {mkds_leave(&room,id);}
"""

class Guest:
    def __init__(self,lib,peer):
        self.lib=lib
        self.peer=peer
        self.transcript=bytearray()

    def authenticate(self,request):
        reply=ct.create_string_buffer(6)
        assert self.lib.auth(self.peer,request,len(request),reply)
        self.transcript.extend(request+reply.raw)
        return reply.raw

    def associate(self,request):
        reply=ct.create_string_buffer(10)
        assert self.lib.assoc(self.peer,request,len(request),reply)
        self.transcript.extend(request+reply.raw)
        return reply.raw

def stock_records(arm9,name):
    # EU AMCP only. Model pointers and a normal cartridge boot, with a
    # separate destination for the hosted WMGameInfo user data.
    cpu=Uc(UC_ARCH_ARM,UC_MODE_ARM)
    cpu.mem_map(0x02000000,0x400000)
    cpu.mem_map(0x027ff000,4096)
    cpu.mem_write(0x02000000,arm9)
    work,backup,block,info,params,stack=range(0x02200000,0x02206000,0x1000)
    def pointer(address,value):
        cpu.mem_write(address,pack('<I',value))
    pointer(0x0217aa00,work)
    pointer(0x0217aa08,backup)
    pointer(backup,block)
    cpu.mem_write(block+12,name)
    pointer(work+0x7c,info+0x10)
    pointer(work+0x24,work+0x800)
    def execute(start,end):
        cpu.emu_start(start,end,count=10000)
        assert cpu.reg_read(UC_ARM_REG_PC)==end

    cpu.reg_write(UC_ARM_REG_SP,stack)
    execute(0x02053fa8,0x02054074)  # ResetConnectionData through MI_CpuCopy8
    hosted=bytes(cpu.mem_read(info+0x10,20))
    cpu.mem_write(stack-128,b'\xa5'*128)
    cpu.reg_write(UC_ARM_REG_SP,stack)
    cpu.reg_write(UC_ARM_REG_R0,0)  # cached parent descriptor
    cpu.reg_write(UC_ARM_REG_R1,0)  # no custom data
    execute(0x02051d24,0x021437f8)  # StartConnect into WM_StartConnectEx
    # Skip WM state checks, cache flush and callback setup. Supply its
    # command buffer and run the real copy to the ARM7 parameter block.
    cpu.reg_write(UC_ARM_REG_R4,params)
    execute(0x02143844,0x02143890)
    return hosted,bytes(cpu.mem_read(params+8,24))

TAG_OFFSET=12+2+32

def check_stock(path,code,lib):
    image=path.read_bytes()
    if sha1(image).hexdigest()!='ce97d9b43f0d3ca0d48b781983e8a16f6393378f':
        raise ValueError('stock ARM9 test requires clean EU AMCP')
    offset,_,base,size=unpack_from('<4I',image,0x20)
    assert base==0x02000000
    arm9=bytes(codeCompression.decompress(image[offset:offset+size]))
    plain='Kart'.encode('utf-16le').ljust(20,b'\0')
    names=[plain,plain[:-1]+b'\x80', 'AB\0CDEFGHI'.encode('utf-16le'),
           '0123456789'.encode('utf-16le')]
    old=0x8abc
    out=ct.create_string_buffer(lib.beacon_size())
    def predict(tgid,raw):
        result=ct.create_string_buffer(36)
        assert lib.predict(tgid,raw,len(raw),result)
        assert unpack_from('<I',result.raw)[0]==32
        return result.raw[4:]
    matches=0
    for name in names:
        assert len(name)==20
        hosted,record=stock_records(arm9,name)
        assert hosted==name and record==name+bytes(4)
        assert lib.host(old,hosted) and lib.beacon(0,out)
        info=scan(code,out.raw[12:])[2]
        assert len(info)==44 and unpack_from('<H',info,8)[0]==old
        raw=info[0x10:0x24]
        assert raw==name
        for fresh in (0x8100,0x92fe):
            assert lib.start(fresh) and lib.beacon(0,out)
            predicted=predict(fresh,raw)
            # Advertise only the truncated byte so the child cannot
            # simply echo the prediction from the beacon.
            ok,body=scan(code,b'\x00\x01\x25'+out.raw[TAG_OFFSET:],join=True,
                         fresh_settings=True,player=record,native_parent=Guest(lib,1))
            lib.leave(1)
            assert ok and body[4:6]==b'\x00\x20'
            actual=body[6:38]
            assert actual==predicted and actual!=b'\x25'
            assert actual!=predict(old,raw) and actual!=predict(fresh^1,raw)
            for i in range(20):
                changed=raw[:i]+bytes([raw[i]^1])+raw[i+1:]
                assert actual!=predict(fresh,changed)
            matches+=1
    print(f'{matches} stock ARM9/ARM7 predictions matched all 32 bytes. '
          'Stale TGID, changed TGID, all name positions and truncation controls passed')

def check_fixed_name(code,lib):
    # Model the raw name field shared by connection_sharing.c and scan.c.
    # ARM9's save read is modeled, ARM7 constructs the association request.
    names=[s.encode('utf-16le').ljust(20,b'\0') for s in ('Kart1','Kart2','あいうえお12345')]
    # Same visible name as Kart1, different raw padding.
    names.append(names[0][:-2]+b'\xff\xff')
    matches=0
    for session in (0x8000,0x81ff,0xffff):
        assert lib.start(session)
        out=ct.create_string_buffer(lib.beacon_size())
        assert lib.beacon(0,out)
        base=out.raw[TAG_OFFSET:]
        vendor=base[-54:]
        parent=vendor[14:20]+bytes(26)
        for i,name in enumerate(names):
            packed=ct.create_string_buffer(36)
            assert lib.predict(session,name,len(name),packed)
            assert unpack_from('<I',packed.raw)[0]==32
            predicted=packed.raw[4:]
            short=predicted.split(b'\0',1)[0]
            assert short==b'\x25'
            def attempt(ssid,raw=name,interval=208,caps=0x21,rates=None):
                ies=bytes((0,len(ssid)))+ssid
                ies+=base if rates is None else bytes([1,len(rates)])+rates+base[4:]
                trace={}
                ok,request=scan(code,ies,caps=caps,interval=interval,join=True,
                                fresh_settings=True,player=raw+bytes(4),trace=trace,
                                native_parent=Guest(lib,1))
                lib.leave(1)
                return ok,request,trace
            ok,request,trace=attempt(predicted)
            assert ok and trace['aid']==1 and trace['callback_state']==7
            assert request[6:38]==predicted and request[6:38]!=parent
            matches+=1
            for other in (short,parent):
                # The DS-style parent accepts its prefix even when an AP
                # comparing the complete network name would see a mismatch.
                ok,body,_=attempt(other)
                assert ok and body==request and other!=body[6:38]
            ok,body,_=attempt(predicted,names[(i+1)%len(names)])
            assert ok and body[6:38]!=predicted and body[6:14]==predicted[:8]
            ok,body,_=attempt(predicted,interval=100)
            assert ok and body==request
            ok,body,t=attempt(predicted,caps=0x31)
            assert not ok and body is None and t['failed_command']==3 and 'auth_command' not in t
            ok,body,t=attempt(predicted,rates=bytes.fromhex('82848b96'))
            assert not ok and body[6:38]==predicted and t['association_status']==18
    print(f'{matches} exact guest SSIDs matched AMCP requests. Truncation, different guest, '
          'interval, privacy and basic-rate controls passed')

def check_client(code,lib):
    # Feed the native client's own bytes to the stock EU parent decision.
    # A second room with the same host name must reject the old request.
    matches=0
    for session in (0x8000,0x8100,0x80ff,0xffff):
        assert lib.start(session)
        out=ct.create_string_buffer(lib.beacon_size())
        assert lib.beacon(0,out)
        ies=out.raw[12:]
        info=scan(code,ies)[2]
        for raw in (b'N\0X\0'+bytes(15)+b'\xff','0123456789'.encode('utf-16le')):
            req=ct.create_string_buffer(42)
            assert lib.client_request(info,raw,req)
            assert req.raw[14:34]==raw and raw!=info[16:36]
            for stale in (False,True):
                proposed=bytearray(req.raw)
                if stale:
                    proposed[10]^=1
                trace={}
                ok,stock=scan(code,ies,join=True,player=raw+bytes(4),parent_test=True,
                              fresh_settings=True,trace=trace,client_request=bytes(proposed))
                assert ok and stock==req.raw and trace['client_status']==int(stale)
            matches+=1
    print(f'{matches} Switch client requests matched stock bytes and passed the EU parent.'
          ' All changed session IDs were refused')

def run(code,lib):
    def beacon(index):
        out=ct.create_string_buffer(lib.beacon_size())
        assert lib.beacon(index,out)
        return out.raw

    for j,tgid in enumerate((0x8000,0x8100,0x80ff,0xffff)):
        crc=0
        assert lib.start(tgid)
        first,second=beacon(0),beacon(1)
        assert first[:8]!=second[:8]
        interval,caps=unpack_from('<HH',first,8)
        assert (interval,caps)==(208,33) and second[8:12]==first[8:12]
        parent_ssid=pack('<IH',0x25,tgid)+bytes(26)
        assert first[12:TAG_OFFSET]==bytes([0,32])+parent_ssid
        assert first[TAG_OFFSET:TAG_OFFSET+4]==b'\x01\x02\x82\x84'
        info=scan(code,first[12:],caps=caps,interval=interval)[2]
        assert len(info)==44 and unpack_from('<H',info,8)[0]==tgid
        for peer,player in [(1,'Kart1'),(2,'Kart2')]:
            record=player.encode('utf-16le').ljust(24,b'\0')
            trace={}
            guest=Guest(lib,peer)
            ok,request=scan(code,first[12:],caps=caps,interval=interval,next_ies=second[12:],
                            next_caps=unpack_from('<H',second,10)[0],join=True,fresh_settings=True,
                            player=record,trace=trace,native_parent=guest)
            assert ok and trace['aid']==1 and trace['callback_state']==7
            desc=trace['scan_descriptor']
            assert unpack_from('<H',desc,10)[0]==32 and desc[12:44]==parent_ssid
            assert request[6:38]==parent_ssid[:8]+record
            assert request[:6]==bytes.fromhex('210001000020')
            assert not lib.child_matches(record)
            # A second scanner may have seen the room still open. Its
            # request must not displace a guest awaiting delivery.
            busy={}
            accepted,_=scan(code,first[12:],caps=caps,interval=interval,join=True,
                            fresh_settings=True,trace=busy,native_parent=Guest(lib,3))
            assert not accepted and busy['auth_detail']==19 and 'assoc_command' not in busy
            assert busy['wm_result']==12 and busy['callback_state']==6
            assert not lib.confirm(3)
            assert lib.confirm(peer) and lib.child_matches(record)
            assert unpack_from('<H',guest.associate(request),4)[0]==0xc001
            linked=beacon(2)
            crc=zlib.crc32(first+second+guest.transcript+linked,crc)
            full=scan(code,linked[12:],caps=caps,interval=interval)[2]
            assert full[36]&15==1 and not full[11]&1
            lib.leave(peer)
            assert not lib.child_matches(record) and not lib.confirm(peer)
            assert beacon(0)==first
        # The old room was discovered, then the host created a new session.
        # Let the real child process the C parent's refusal for the stale TGID.
        assert lib.start(tgid^1)
        trace={}
        ok,_=scan(code,first[12:],caps=caps,interval=interval,join=True,fresh_settings=True,
                  player=record,trace=trace,native_parent=Guest(lib,1))
        assert not ok and trace['association_status']==1 and 'aid' not in trace
        assert trace['failed_command']==6 and trace['wm_result']==1
        assert not lib.confirm(1)
        assert crc==(0x67f024e2,0x9cae59e4,0xdf62a4e7,0x58e79c5f)[j]
        print(f'Room {j+1} CRC32 {crc:08x}, two child callbacks LINKED, AID 1, retry, leave and stale-session refusal passed')

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image',type=Path,nargs='?',default=Path('mkds.nds'))
    path=parser.parse_args().image
    code=load(path)
    root=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as work:
        source=Path(work)/'shim.c'
        library=Path(work)/('parent.dll' if os.name=='nt' else 'parent.so')
        source.write_text(shim,encoding='ascii')
        subprocess.run([os.environ.get('CC','cc'),'-std=c11','-shared','-fPIC','-O2',
                        '-Wall','-Wextra','-Werror','-I',str(root),str(source),
                        str(root/'parent.c'),'-o',str(library)],check=True)
        lib=ct.CDLL(str(library))
        try:
            lib.leave.restype=None
            run(code,lib)
            check_fixed_name(code,lib)
            check_stock(path,code,lib)
            check_client(code,lib)
        finally:
            if os.name=='nt':
                import _ctypes
                _ctypes.FreeLibrary(lib._handle)
