"""Offline AMCP ARM7 scan and join regressions. No radio, firmware or ROM writes."""
import argparse
import os
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R10,
                               UC_ARM_REG_R9, UC_ARM_REG_SP, UC_ARM_REG_PC)

# Restrict addresses to the specific local cartridge build analyzed.
def load(path, *, name_build=False):
    with open(path, 'rb') as f:
        header = f.read(64)
        start, _, _, size = unpack_from('<4I', header, 48)
        f.seek(start)
        code = f.read(min(size, 0x289a4))
    expected=('acba5d10a506c56a25f8d4e3dca6559472779da103985b530cb1fa9b44f682fa' if name_build else
              '00778bd51d96ef14bf278d6b27f6ad063ddc6c343769ca643a5a042baa3f839f')
    if header[12:16] != b'AMCP' or size != 0x289a4 or sha256(code).hexdigest() != expected:
        raise ValueError('unsupported ARM7 revision')
    return code


def scan(code, ies, caps=0x21, rx_match=True, interval=208, wildcard=True,
         join=False, local_caps=0x21, player=bytes(24), next_ies=None, parent_test=False,
         fresh_settings=False, next_caps=None, trace=None, auth_status=0, vectors=None,
         native_parent=None, assoc_timeout=False, expected_ssid=None, client_request=None):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    for base, start, size, capacity in [(0x037f8000, 0x28c, 0xf66c, 0x10000),
                                        (0x06000000, 0xf8f8, 0x19088, 0x1a000)]:
        cpu.mem_map(base, capacity, UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(base, code[start:start+size])
    cpu.mem_map(0x0380f000, 4096)
    w, req, reply, rx, sp = (0x02000000+i*4096 for i in range(5))
    cpu.mem_map(w, 6*4096, UC_PROT_READ | UC_PROT_WRITE)
    def put(addr, v, fmt='<H'):
        cpu.mem_write(addr, pack(fmt, v))
    def half(addr):
        return unpack_from('<H', cpu.mem_read(addr, 2))[0]
    put(0x0380fff4, w, '<I')
    put(w+0x404, 0x13)  # scanning
    put(w+0x408, 256)   # available halfwords
    put(w+0x41c, req, '<I')
    put(w+0x420, reply, '<I')
    put(w+0x344+0x60, 3)  # local basic rates
    put(w+0x344+0x7c, local_caps)
    bssid = bytes.fromhex('020000000001')
    target = bytes([255])*6 if wildcard else bssid
    cpu.mem_write(w+0x3a8, target)
    cpu.mem_write(req+0x10, target)
    put(req+0x38, 1)      # passive scan, wildcard SSID
    put(req+0x4a, 1)
    body = bytes(8)+pack('<HH', interval, caps)+ies
    put(rx+6, len(body))
    put(rx+8, 0x8000 if rx_match else 0)
    cpu.mem_write(rx+0x24, bssid)
    cpu.mem_write(rx+0x2c, body)
    # Enter after the hardware receive and station bookkeeping. Stop before
    # the post-scan side effects. Run the unmodified parser and descriptor copy.
    for reg, value in [(UC_ARM_REG_R7,w+0x404), (UC_ARM_REG_R8,w+0x344),
                       (UC_ARM_REG_R10,rx), (UC_ARM_REG_SP,sp)]:
        cpu.reg_write(reg,value)
    cpu.emu_start(0x0601771c, 0x06017d24, count=50000)
    if cpu.reg_read(UC_ARM_REG_PC) != 0x06017d24:
        raise RuntimeError('scan path did not complete')
    desc = reply+10
    n = half(desc+0x3c)
    if join:
        if assoc_timeout and (not fresh_settings or parent_test or native_parent or auth_status!=0):
            raise ValueError('timeout test requires a fresh child and successful authentication')
        if native_parent is not None and (not fresh_settings or parent_test or auth_status!=0):
            raise ValueError('native parent requires an independent fresh child')
        if auth_status not in (0,13,None) or (auth_status!=0 and not fresh_settings):
            raise ValueError('unsupported authentication fixture')
        # Feed the received descriptor into the retail WM join request builder.
        # Stop just before the wireless command is queued.
        assert n==44 and half(reply+8)==1
        if trace is not None:
            trace['scan_descriptor']=bytes(cpu.mem_read(desc,0xc0))
        work, params, state = req+0x100, req+0x300, w+0x800
        put(work,state,'<I')
        if not fresh_settings:
            put(state+0xe2,2)
        cpu.mem_write(work+16,bytes(cpu.mem_read(desc,192)))
        assert len(player)==24
        cpu.mem_write(params+8,player)
        cpu.reg_write(UC_ARM_REG_R5,params)
        cpu.reg_write(UC_ARM_REG_R6,work)
        cpu.reg_write(UC_ARM_REG_SP,sp)
        # Retail entry permission and channel checks. Model a child with
        # channel 1 available. Stop before the asynchronous WM callback.
        put(state+0x1f0,1<<1)
        cpu.emu_start(0x06004418,0x060044a4,count=40)
        assert cpu.reg_read(UC_ARM_REG_PC)==0x060044a4
        # All hardware register writes below go to private scratch pages.
        cpu.mem_map(0x04808000,4096,UC_PROT_READ | UC_PROT_WRITE)
        cpu.mem_map(0x04805000,4096,UC_PROT_READ | UC_PROT_WRITE)
        def execute(start,end):
            try:
                cpu.emu_start(0x06000000+start,0x06000000+end,count=10000)
            except Exception as exc:
                raise RuntimeError(f'AMCP stopped at {cpu.reg_read(UC_ARM_REG_PC):08x}') from exc
            pc=cpu.reg_read(UC_ARM_REG_PC)
            assert pc==0x06000000+end, f'AMCP {start:x} stopped at {pc:08x}, expected {end:x}'
        def observe(**fields):
            if trace is not None:
                trace.update(fields)
        def verify_refusal(command_id,result,detail):
            # At the callback allocator. Supply scratch space and check
            # the command, WL error and detail carried back to ARM9.
            callback=req+0xb00
            cpu.reg_write(UC_ARM_REG_R0,callback)
            execute(0x4390,0x43ac)
            assert unpack_from('<4H',cpu.mem_read(callback,8))==(12,1,command_id,result)
            assert half(callback+0xe)==detail
            observe(wm_result=half(callback+2),failed_command=half(callback+4),
                    refusal=bytes(cpu.mem_read(callback,16)))
        def apply_settings():
            # WmInitCore clears the status buffer. Let WM choose the mode,
            # build the entire settings request and run the WL handler.
            # Skip only the queue and two RF calibration calls.
            cpu.mem_map(0x0601a000,4096,UC_PROT_READ | UC_PROT_WRITE)
            put(0x0601a5d4,work,'<I')
            settings=req+0x800
            cpu.reg_write(UC_ARM_REG_R4,settings)
            assert half(state+0x192)==0
            execute(0x44c4,0x25ec)
            assert half(state+0xe2)==2 and half(state+0x194)==bool(caps & 0x10)
            assert half(settings+0xc)==0x200 and half(settings+0x20)==0
            put(w+0x34c,0x10)  # idle before settings
            cpu.reg_write(UC_ARM_REG_R0,settings)
            cpu.reg_write(UC_ARM_REG_R1,settings+0xa0)
            execute(0x11db4,0xbbd0)
            execute(0xbbd4,0xb8bc)
            execute(0xb8c0,0x11ea0)
            assert cpu.reg_read(UC_ARM_REG_R0)==0 and half(w+0x32e)==2
            observe(requested_privacy=bool(half(state+0x194)),local_mode=half(w+0x334))
        if fresh_settings:
            before_settings=cpu.context_save()
            apply_settings()
            cpu.context_restore(before_settings)
        execute(0x4690,0x46fc)
        if expected_ssid is None:
            expected_ssid=bytes(cpu.mem_read(desc+0x44,6))+bytes(2)+player
        assert half(sp+0x21a)==len(expected_ssid)
        assert bytes(cpu.mem_read(sp+0x21c,len(expected_ssid)))==expected_ssid
        command, frame = req+0x500, req+0x600
        cpu.reg_write(UC_ARM_REG_R0,command)
        execute(0x2b00,0x2b70)
        cpu.reg_write(UC_ARM_REG_SP,sp)
        join_reply=command+0x54
        assert half(command+0xc)==3 and half(command+0x10)==2000
        if fresh_settings:
            # Validate the actual join command, including BSSID, channel,
            # interval and rates. Omit RF readiness/tuning and scheduling.
            put(w+0x34c,0x20)
            cpu.reg_write(UC_ARM_REG_R0,command)
            cpu.reg_write(UC_ARM_REG_R1,join_reply)
            execute(0x10c14,0x10d40)
            execute(0x10d50,0xb8bc)
            execute(0xb8c0,0x10d94)
            execute(0x10d98,0xaf64)
            execute(0x10da0,0x10db8)
            assert bytes(cpu.mem_read(w+0x3a8,6))==bssid and half(w+0x404)==0x20
            # Follow the join task into the local capability rebuild. Skip
            # hardware reset, radio startup and alarm installation.
            execute(0x1019c,0x9f9c)
            execute(0x9fb8,0x9ff0)
            cpu.reg_write(UC_ARM_REG_R4,w+0x404)
            execute(0x101d0,0x101f0)
            assert half(w+0x404)==0x21
            assert half(w+0x3c0)==(1 | (caps & 0x20))
            observe(local_caps=half(w+0x3c0),basic_mask=half(w+0x3a4))
        else:
            cpu.reg_write(UC_ARM_REG_R6,command)
            execute(0x10d78,0x10d84)
            cpu.reg_write(UC_ARM_REG_R0,command+0x42)
            execute(0xaf34,0xaf64)
            put(w+0x404,0x21)
            put(w+0x408,0xffff)
            put(w+0x344+0xc,2)
            put(w+0x41c,command,'<I')
            put(w+0x420,join_reply,'<I')
            cpu.mem_write(w+0x3a8,bssid)
        # Reparse a second beacon with the child SSID installed, a specific
        # BSSID and the join state. Skip OS alarm cancellation and stop
        # before queueing work. Hardware register writes go to scratch RAM.
        put(w+0x31c,req+0x780,'<I')
        cpu.mem_write(rx+0x1e,bssid)
        if next_caps is not None:
            put(rx+0x36,next_caps)
        if next_ies is None:
            next_ies=ies
        put(rx+6,12+len(next_ies))
        cpu.mem_write(rx+0x38,next_ies)
        for reg,value in [(UC_ARM_REG_R4,0),(UC_ARM_REG_R7,w+0x404),
                          (UC_ARM_REG_R8,w+0x344),(UC_ARM_REG_R10,rx),(UC_ARM_REG_SP,sp)]:
            cpu.reg_write(reg,value)
        execute(0x1771c,0x17818)
        execute(0x1781c,0x17980)
        assert half(w+0x404)==0x25
        observe(match_mask=half(sp+0x26))
        execute(0x1019c,0x10210)
        result,detail=half(join_reply+4),half(join_reply+6)
        observe(join_result=result,detail=detail)
        cpu.reg_write(UC_ARM_REG_SP,sp)
        cpu.reg_write(UC_ARM_REG_R0,join_reply)
        cpu.reg_write(UC_ARM_REG_R6,work)
        if result:
            assert (result,detail)==(12,10)
            execute(0x4700,0x438c)
            verify_refusal(3,result,detail)
            return False,None
        assert half(0x0480808c)==interval
        vendor=next_ies.find(bytes.fromhex('0009bf00'))
        if vendor>=0:
            assert half(0x0380fff0)==unpack_from('<H',next_ies,vendor+6)[0]
            assert half(0x04808134)==unpack_from('<H',next_ies,vendor+4)[0]
        else:
            assert half(0x04808134)==0xffff
        # scan.c calls WM_StartConnectEx(...,1,0). The SDK writes the last
        # argument to StartConnectExRequest.mAuthMode at +0x26. Run the
        # retail authentication command builder up to the reply setup.
        auth=req+0xa00
        put(params+0x26,0)
        cpu.reg_write(UC_ARM_REG_R4,auth)
        cpu.reg_write(UC_ARM_REG_R5,params)
        execute(0x4700,0x2af0)
        cpu.reg_write(UC_ARM_REG_SP,sp)  # stopped inside the builder
        assert bytes(cpu.mem_read(auth+0x10,6))==bssid
        assert half(auth+0xc)==4 and half(auth+0x16)==0 and half(auth+0x18)==2000
        observe(auth_command=half(auth+0xc),auth_mode=half(auth+0x16))
        if fresh_settings:
            # Run the retail Open System task to its send boundary. Model
            # only stock local multiplayer, with no network or key material.
            auth_reply=auth+0x1a
            cpu.reg_write(UC_ARM_REG_R0,auth)
            cpu.reg_write(UC_ARM_REG_R1,auth_reply)
            execute(0x10b38,0x100b4)
            cpu.reg_write(UC_ARM_REG_R0,frame)  # substitute the frame allocator
            execute(0x100e4,0x10108)
            assert half(w+0x404)==0x31 and half(w+0x34c)==0x20
            assert unpack_from('<3H',cpu.mem_read(frame+0x2c,6))==(0,1,0)
            if auth_status is None:
                execute(0x10034,0x1005c)  # timed out
                assert half(auth_reply+4)==7
            else:
                # Synthetic response on a known station. Skip receive
                # bookkeeping, alarm cancellation and queue operations.
                put(rx+2,1)
                put(rx+6,6)
                auth_body=(native_parent.authenticate(bytes(cpu.mem_read(frame+0x2c,6)))
                           if native_parent is not None else pack('<HHH',0,2,auth_status))
                assert len(auth_body)==6
                if native_parent is not None:
                    auth_status=unpack_from('<H',auth_body,4)[0]
                cpu.mem_write(rx+0x2c,auth_body)
                cpu.reg_write(UC_ARM_REG_R7,rx+0x2c)
                cpu.reg_write(UC_ARM_REG_R8,w+0x404)
                cpu.reg_write(UC_ARM_REG_R9,w+0x344)
                cpu.reg_write(UC_ARM_REG_R10,rx)
                execute(0x166e4,0x16830)
                execute(0x16834,0x16880)
                assert half(auth_reply+4)==(12 if auth_status else 0)
                assert half(auth_reply+6)==auth_status
            assert half(w+0x404)==0x35
            observe(auth_result=half(auth_reply+4),auth_detail=half(auth_reply+6))
            cpu.reg_write(UC_ARM_REG_SP,sp)
            cpu.reg_write(UC_ARM_REG_R0,auth_reply)
            if half(auth_reply+4)==12 and half(auth_reply+6)==19:
                # The retail client has a separate station-limit callback.
                execute(0x47c0,0x47dc)
                callback=req+0xb00
                cpu.reg_write(UC_ARM_REG_R0,callback)
                execute(0x47e0,0x47f4)
                assert half(callback)==12 and half(callback+2)==12 and half(callback+8)==6
                observe(wm_result=half(callback+2),callback_state=half(callback+8))
                return False,None
            if half(auth_reply+4):
                execute(0x47c0,0x438c)
                verify_refusal(4,half(auth_reply+4),half(auth_reply+6))
                return False,None
            assert half(w+0x34c)==0x30
            # Use a fresh zeroed command buffer. The alarm only writes the
            # result field, so the detail on a timeout is not an AP status.
            command=req+0xc00
            cpu.reg_write(UC_ARM_REG_R4,command)
            cpu.reg_write(UC_ARM_REG_R6,work)
            execute(0x47c0,0x29e8)
            assert half(command+0xc)==6 and bytes(cpu.mem_read(command+0x10,6))==bssid
            observe(assoc_command=half(command+0xc))
            cpu.reg_write(UC_ARM_REG_SP,sp)
        if native_parent is not None or assoc_timeout:
            # Run MLME_ASSOCIATE validation and the pending task, using
            # scratch storage in place of the packet allocator. Omit the
            # station table reset, queue submission and radio timer.
            reply=command+0x1a
            assert half(reply)==6 and half(reply+2)==3
            cpu.reg_write(UC_ARM_REG_R0,command)
            cpu.reg_write(UC_ARM_REG_R1,reply)
            execute(0x10914,0xaa6c)
            execute(0xaa70,0x13c9c)
            assert half(w+0x404)==0x50
            cpu.reg_write(UC_ARM_REG_R0,frame-16)
            execute(0x13ca0,0xffe0)
            assert half(w+0x404)==0x51 and cpu.reg_read(UC_ARM_REG_R0)==frame
        else:
            # Retail association request body through frame-control assignment.
            cpu.reg_write(UC_ARM_REG_R4,frame)
            cpu.reg_write(UC_ARM_REG_R5,w+0x344)
            put(w+0x344+0x70,1)
            execute(0x13cd0,0x13d18)
        assert half(frame+0x14)==0
        body=bytes(cpu.mem_read(frame+0x2c,half(frame+6)))
        rates_start=6+len(expected_ssid)
        assert body[4:rates_start]==bytes([0,len(expected_ssid)])+expected_ssid
        assert body[rates_start]==1 and len(body)==rates_start+2+body[rates_start+1]
        if assoc_timeout:
            # The alarm callback installed by the task at 0xffec sets
            # result 7. Run it up to work scheduling, with no incoming reply.
            assert unpack_from('<I',code,0xf8f8+0x10030)[0]==0x0600ff2c
            execute(0xff2c,0xff54)
            assert half(reply+4)==7 and half(reply+6)==0
            assert half(0x0480802a)==0
        elif native_parent is not None:
            # Feed the actual C parent reply to the pending DS association.
            # No simulated success status or AID is supplied by the harness.
            response=native_parent.associate(body)
            assert len(response)==10
            put(rx+6,len(response))
            cpu.mem_write(rx+0x2c,response)
            cpu.reg_write(UC_ARM_REG_R0,rx)
            execute(0x172d8,0x17334)
            if half(rx+0x2e):
                execute(0x17338,0x173e0)
                assert half(reply+4)==12 and half(0x0480802a)==0
            else:
                execute(0x17338,0x1735c)
                execute(0x17388,0x173ac)  # omit physical station bookkeeping
                execute(0x173cc,0x173e0)
                assert half(reply+4)==half(reply+6)==0
        if native_parent is not None or assoc_timeout:
            assert half(w+0x404)==0x53
            # Let WM branch on the actual command result. Skip interrupt
            # masking and restoration around the status checks.
            cpu.reg_write(UC_ARM_REG_SP,sp)
            cpu.reg_write(UC_ARM_REG_R0,reply)
            cpu.reg_write(UC_ARM_REG_R6,work)
            execute(0x484c,0x4850)
            if half(reply+4):
                execute(0x4858,0x48ac)
                execute(0x48b0,0x438c)
                verify_refusal(6,half(reply+4),half(reply+6))
                observe(association_result=half(reply+4),association_status=half(reply+6))
                return False,body
            execute(0x4858,0x491c)
            # Omit RSSI history, interrupt masking and callback allocation.
            execute(0x493c,0x4994)
            execute(0x499c,0x49a8)
            callback=req+0xb00
            cpu.reg_write(UC_ARM_REG_R0,callback)
            execute(0x49ac,0x49d4)
            assert half(callback)==12 and half(callback+2)==0
            assert half(callback+8)==7 and half(state)==8
            assert half(callback+10)==half(state+0x184)==half(0x0480802a)
            observe(association_status=0,wm_state=half(state),callback_state=half(callback+8),
                    aid=half(callback+10),linked=bytes(cpu.mem_read(callback,16)))
            return True,body
        if parent_test:
            # Test the separate association response handler. Supply a
            # pending request, with no claim that live authentication ran.
            # Skip OS alarm cancellation, station bookkeeping and scheduling.
            for status,aid in [(1,0),(18,0),(0,1),(0,7)]:
                put(w+0x404,0x51)
                put(w+0x41c,command,'<I')
                put(w+0x420,reply,'<I')
                cpu.mem_write(command+0x10,bssid)
                cpu.mem_write(rx+0x1e,bssid)
                cpu.mem_write(rx+0x2c,pack('<HHH',0x21,status,0xc000|aid))
                cpu.reg_write(UC_ARM_REG_R0,rx)
                execute(0x172d8,0x17334)
                if status:
                    execute(0x17338,0x173e0)
                    assert half(reply+4)==12 and half(reply+6)==status
                    assert half(0x0480802a)==0
                else:
                    execute(0x17338,0x1735c)
                    assert half(0x0480802a)==aid and half(w+0x3ae)==aid
                    execute(0x17388,0x173ac)
                    execute(0x173cc,0x173e0)
                    assert half(reply+4)==half(reply+6)==0 and half(reply+8)==aid
                    cpu.reg_write(UC_ARM_REG_R4,reply)
                    cpu.reg_write(UC_ARM_REG_R6,work)
                    execute(0x48c4,0x48d4)
                    assert half(state+0x184)==aid
                cpu.reg_write(UC_ARM_REG_SP,sp)
            # Switch the isolated fixture to the retail WM parent path.
            # Build the SSID and comparison mask from the original room.
            settings,parent=req+0x800,req+0x900
            cpu.mem_write(parent+8,bytes(cpu.mem_read(desc+0x44,6)))
            cpu.reg_write(UC_ARM_REG_R4,parent)
            cpu.reg_write(UC_ARM_REG_R5,settings)
            cpu.reg_write(UC_ARM_REG_R6,8) # WM_StartParent
            # The full child settings run cached blocks spanning our
            # parent-only stopping points. Re-translate with these boundaries.
            cpu.ctl_flush_tb()
            execute(0x3a0,0x3f4)
            execute(0x11e74,0x11e7c)
            assert bytes(cpu.mem_read(w+0x384,32))==bytes(8)+bytes([255])*24
            # StartParent chooses short preamble and both 1/2 Mbps basic
            # rates independently of what the child fixture advertised.
            cpu.reg_write(UC_ARM_REG_R6,work)
            execute(0x346c,0x347c)
            assert half(state+0x1ea)==1
            execute(0x3524,0x357c)
            host=bytes(cpu.mem_read(sp+0x1c,32))
            assert host==body[6:14]+bytes(24)
            cpu.mem_write(w+0x364,host)
            put(w+0x362,32)
            put(w+0x350,1)
            put(w+0x404,0)
            put(w+0x334,0)
            put(w+0x33a,half(state+0x1ea)<<2)
            put(w+0x3a4,half(sp+8))
            put(w+0x3a6,half(sp+12))
            assert half(w+0x3a4)==half(w+0x3a6)==3
            # Enter after the pre-existing station and authentication checks.
            # Observe the status before response construction. No RF or OS.
            def parent_status(request):
                cpu.mem_write(rx+0x2c,request)
                cpu.reg_write(UC_ARM_REG_R4,0)
                cpu.reg_write(UC_ARM_REG_R5,len(request))
                cpu.reg_write(UC_ARM_REG_R6,rx+0x2c)
                cpu.reg_write(UC_ARM_REG_R7,w+0x31c)
                execute(0x174c4,0x175a4)
                status=cpu.reg_read(UC_ARM_REG_R1)
                if vectors is not None:
                    case=(half(parent+0xc),request)
                    assert vectors.setdefault(case,status)==status
                return status
            observe(parent_status=parent_status(body))
            if client_request is not None:
                assert len(client_request)==42
                observe(client_status=parent_status(client_request))
            # Independent canonical request. Do not assume the generated
            # child request is compatible with a retail parent.
            canonical=pack('<H',0x21)+body[2:38]+bytes.fromhex('01028284')
            assert parent_status(canonical)==0
            for pos in range(6,38):
                wrong=bytearray(canonical)
                wrong[pos]^=1
                assert parent_status(bytes(wrong))==(1 if pos<14 else 0)
            for bit in range(16):
                wrong=bytearray(canonical)
                wrong[bit//8]^=1<<(bit%8)
                assert parent_status(bytes(wrong))==(0 if bit in (2,3) else 10)
            assert parent_status(canonical[:38])==18
            assert parent_status(canonical[:38]+bytes.fromhex('010182'))==18
            assert parent_status(canonical[:38]+bytes.fromhex('010402040b16'))==0
            assert parent_status(canonical[:38]+bytes.fromhex('010482848b96'))==18
            for flags in range(16):
                proposed=bytes(rate|(0x80 if flags&(1<<i) else 0)
                               for i,rate in enumerate((2,4,11,22)))
                assert parent_status(canonical[:38]+b'\x01\x04'+proposed)==(18 if flags&12 else 0)
            for size in (1,8,31):
                short=canonical[:5]+bytes([size])+canonical[6:6+size]+canonical[38:]
                assert parent_status(short)==1
        return True,body
    return half(sp+0x26), half(reply+8), bytes(cpu.mem_read(desc+64,n))


def check_parent(vectors):
    # Compile a temporary C regression using only the in-memory synthetic
    # request bodies and the statuses observed in the AMCP parent. No ROM
    # bytes, cartridge code or real player data are copied into the program.
    cases=[]
    for (tgid,request),status in vectors.items():
        payload=','.join(str(b) for b in request)
        cases.append(f'{{const uint8_t body[]={{{payload}}}; '
                     f'assert(mkds_association_status(body,sizeof(body),{tgid})=={status});}}')
    assert {0,1,10,18}==set(vectors.values())
    with tempfile.TemporaryDirectory() as tmp:
        source=Path(tmp)/'parent.c'
        exe=Path(tmp)/'parent-test.exe'
        source.write_text('#include <assert.h>\n#include "association.h"\nint main(void){\n'
                          +'\n'.join(cases)+'\nreturn 0;\n}\n',encoding='ascii')
        subprocess.run([os.environ.get('CC','cc'),'-std=c11','-Wall','-Wextra','-Werror',
                        '-I',str(Path(__file__).resolve().parent),str(source),'-o',str(exe)],check=True)
        subprocess.run([str(exe)],check=True)
    print(f'C parent matched {len(cases)} distinct retail body decisions')


def check_direct(code,direct,compare_parent):
    # Direct WLAN 50 payload and requested SSID exported by the host mock.
    # Everything beyond that boundary, including the privacy bit, is a model.
    assert len(direct)==84
    tag=b'\xdd\x34'+direct[:52]
    parent=direct[52:]
    assert tag[26:46].decode('utf-16le').rstrip('\0')=='NiFiTest9'
    assert parent==tag[14:20]+bytes(26)
    rates=bytes.fromhex('8284')
    rest=bytes.fromhex('03010105050002000000')
    player='Player1'.encode('utf-16le').ljust(24,b'\0')
    vectors={} if compare_parent else None
    # Synthetic RSN information element with the test profile's selectors.
    # It is kept independent of the capability word to isolate the check.
    rsn=bytes.fromhex('30140100000fac040100000fac040100000fac020000')

    def trial(first=0x21,second=None,advertised=parent[:1],supported=rates,
              extra=b'',auth=0,client=player):
        name=b'' if advertised is None else bytes([0,len(advertised)])+advertised
        ies=name+bytes([1,len(supported)])+supported+rest+extra+tag
        trace={}
        ok,body=scan(code,ies,caps=first,next_caps=second,local_caps=0x31,player=client,
                     join=True,fresh_settings=True,trace=trace,parent_test=True,auth_status=auth,
                     vectors=vectors)
        assert trace['requested_privacy']==bool(first & 16) and trace['local_mode']==0
        assert ok==('assoc_command' in trace)
        if ok:
            assert trace['auth_result']==0 and trace['assoc_command']==6
            assert body[6:38]==parent[:8]+client
        return trace,body

    # Change one input at a time. All four scan/next-beacon combinations
    # yield a visible descriptor, but only two reach authentication.
    for first in (0x21,0x31):
        for second in (0x21,0x31):
            t,body=trial(first,second)
            if second & 16:
                assert (t['failed_command'],t['join_result'],t['detail'],t['wm_result'])==(3,12,10,1)
                assert 'auth_command' not in t and not body
            else:
                assert t['auth_command']==4 and t['auth_mode']==0 and t['parent_status']==0
            print(f"NiFiTest9 scan={first:02x} next={second:02x} local={t['local_caps']:02x} "
                  f"join={t['join_result']}/{t['detail']} auth_built={'auth_command' in t}")
    # Hardware NiFiJoin result on the 2DS: N9 JOIN 3/12/10 C0511 S1 R0027.
    # Reconstruct a minimal Supported Rates IE yielding that mask. We did not
    # capture the actual IE, the second beacon or the Switch's admission policy.
    observed_rates=bytes.fromhex('82848b96')
    t,body=trial(0x0511,supported=observed_rates)
    assert unpack_from('<H',t['scan_descriptor'],0x0a)[0]==1
    assert unpack_from('<HH',t['scan_descriptor'],0x2c)==(0x0511,0x0027)
    assert (t['failed_command'],t['join_result'],t['detail'])==(3,12,10)
    assert t['local_caps']==1 and 'auth_command' not in t and not body
    # Changing either the scan name or the basic rates alone still fails.
    assert trial(0x0511,advertised=parent,supported=observed_rates)[0]['failed_command']==3
    assert trial(0x0511,supported=rates)[0]['failed_command']==3
    # Hold the scan descriptor fixed, change only next-beacon privacy. The
    # following association decisions come from a *retail* short-preamble
    # parent after synthetic authentication success, never from Horizon.
    changed,req=trial(0x0511,0x0501,supported=observed_rates)
    assert changed['scan_descriptor']==t['scan_descriptor']
    assert changed['auth_command']==4 and changed['auth_mode']==0
    assert changed['parent_status']==10 and req[6:38]==parent[:8]+player
    assert trial(0x0501,supported=observed_rates)[0]['parent_status']==10
    assert trial(0x0521,supported=observed_rates)[0]['parent_status']==18
    assert trial(0x0521,supported=rates)[0]['parent_status']==0
    print('2DS N9 0511 / S1 / R0027 reproduced JOIN 3/12/10. Next 0501 reached AUTH.')
    baseline=trial()[1]
    for name in (None,b'',parent[:1],parent):
        assert trial(advertised=name)[1]==baseline
        assert trial(0x31,advertised=name)[0]['failed_command']==3
    assert trial(extra=rsn)[1]==baseline
    assert trial(0x431,extra=rsn)[0]['failed_command']==3
    assert trial(0x421,extra=rsn)[1]==baseline
    assert trial(0x21,0x22)[0]['failed_command']==3  # ESS/IBSS mismatch
    # A full fixed name is still different for each player. Both match
    # the retail parent's eight-byte check, including the reserved bytes.
    other=trial(client='Player2'.encode('utf-16le').ljust(24,b'\0'))[1]
    assert parent!=baseline[6:38] and parent!=other[6:38] and baseline!=other
    for response,expected in [(13,12),(None,7)]:
        t,body=trial(auth=response)
        assert not body and t['failed_command']==4 and t['wm_result']==1
        assert t['auth_result']==expected and t['auth_detail']==(response or 0)
    print('Join mismatch, authentication rejection and timeout all return WM result 1')
    for supported,status in [('8284',0),('82840b16',0),('82848b96',18)]:
        t,body=trial(supported=bytes.fromhex(supported))
        assert body[40:].hex()==supported and t['parent_status']==status
        print(f'Request rates {supported} -> retail parent body status {status}')
    # When the parent omits short preamble, the child mirrors that bit.
    # A separate retail parent configured for short preamble rejects it.
    assert trial(0x401)[0]['parent_status']==10
    if compare_parent:
        check_parent(vectors)


def run(code,sample=None,direct=None,compare_parent=False):
    # Expected complete element with ms()=0. WLAN 50 takes only its payload.
    tag = (bytes.fromhex('dd340009bf000a000000010000002500000000801c01bc013600')
           + 'NiFiTest5'.encode('utf-16le') + bytes(2)+b'\x10'+bytes(7))
    if sample is not None:
        if sample != tag[2:]:
            raise AssertionError("host fixture differs from expected NiFiTest5")
        tag = bytes((0xdd,len(sample)))+sample
    expected=tag[2:42]+b'9'+tag[43:]+tag[14:20]+bytes(26)
    if direct is not None and direct!=expected:
        raise AssertionError('mock NiFiTest9 IE or binary SSID changed')
    check_direct(code,direct if direct is not None else expected,compare_parent)
    rates = bytes.fromhex('01028284')
    rest = bytes.fromhex('03010105050002000000')
    other = bytes.fromhex('dd040022aa00')
    standard = rates+rest+tag
    for local, host, expected in [(0x21,0x21,True),(0x21,0x31,False),(0x31,0x31,True)]:
        passed,_=scan(code,b'\x00\x04Test'+standard,caps=host,local_caps=local,join=True)
        assert passed==expected
        print(f'Join compatibility gate local={local:02x} host={host:02x} pass={passed}')
    for host in (0x21,0x31):
        passed,_=scan(code,standard,caps=host,local_caps=0x31,join=True,fresh_settings=True)
        assert passed==(host==0x21)
        print(f'Fresh simulated WM settings, host={host:02x}, join gate={passed}')
    # scan.c StartConnect default userData is 20 name bytes and four zeros.
    bodies=[]
    for name in ('Player1','Player2'):
        player=name.encode('utf-16le').ljust(24,b'\0')
        trace={}
        passed,body=scan(code,b'\x00\x20'+bytes(32)+standard,join=True,player=player,parent_test=True,
                         fresh_settings=True,trace=trace)
        assert passed and body[38:]==rates and trace['parent_status']==0
        bodies.append(body)
    assert bodies[0][:14]==bodies[1][:14] and bodies[0][14:38]!=bodies[1][14:38]
    print('Child stored AIDs 1 and 7 for success, no AID for status 1 or 18')
    print('Parent accepted both players, rejected wrong game/session/reserved bytes and missing rates')
    print('Association requests for same room differ by child data, rates', bodies[0][38:].hex())
    # Compare a named AP with extra basic rates and a vendor element.
    mixed=b'\x00\x20'+bytes(range(32))+bytes.fromhex('010482848b96')+rest+other+tag
    passed,body=scan(code,mixed,caps=0x31,local_caps=0x31,join=True)
    assert passed and body[38:]==bytes.fromhex('010482848b96')
    print('Mixed AP passed entry and channel checks, request rates',body[38:].hex())
    # After discovery, vary only the Nintendo IE in the next beacon.
    # Check that the clock was actually consumed, even when held constant.
    for title,second in [('static',tag), ('advanced',tag[:8]+pack('<H',0x7729)+tag[10:]),
                         ('no game data',tag[:1]+bytes([8])+tag[2:10]), ('absent',b'')]:
        passed,request=scan(code,mixed,caps=0x31,local_caps=0x31,join=True,
                            next_ies=mixed[:-len(tag)]+second)
        assert passed and request==body
        print(f'Second beacon {title}: join gate passed, same association request')
    # Direct CreateBss returned length 1 and 0x25 rather than 32 bytes.
    # Check what a DS would request if that was the SSID in the beacon.
    # Keep radio reception, BSSID match, and capability agreement synthetic.
    for advertised in (b'\x25',tag[14:20]+bytes(26)):
        passed,request=scan(code,bytes([0,len(advertised)])+advertised+standard,
                            join=True,player=bodies[0][14:38])
        assert passed and request==bodies[0]
    print('Retail Normal Mode authentication command has mode 0')
    print('One-byte and full host SSIDs both led to the same 32-byte child SSID')
    for label, ies, caps, match, count, game in [
        ('DS-like', standard, 0x21, True, 1, tag[10:]),
        ('old double header', rates+rest+bytes((0xdd,len(tag)))+tag, 0x21, True, 1, b''),
        ('privacy', standard, 0x31, True, 1, tag[10:]),
        ('extra basic rates', bytes.fromhex('010482848b96')+rest+tag, 0x21, True, 1, tag[10:]),
        ('different timing', rates+rest+tag[:6]+bytes.fromhex('0000ffff')+tag[10:], 0x21, True, 1, tag[10:]),
        ('named AP + vendor', b'\x00\x04Test'+other+standard, 0x31, True, 1, tag[10:]),
        ('nested vendor', rates+rest+b'\xdd\x3a'+other[2:]+tag, 0x21, True, 1, b''),
        ('no vendor', rates+rest, 0x21, True, 1, b''),
        ('wildcard RX clear', standard, 0x21, False, 1, tag[10:]),
        ('LDN-like mix', b'\x00\x04Test'+bytes.fromhex('010482848b96')+rest+other+tag, 0x31, False, 1, tag[10:]),
        ('duplicate Nintendo', standard+tag[:14]+b'\x24'+tag[15:], 0x21, True, 1, tag[10:14]+b'\x24'+tag[15:]),
    ]:
        flags, actual, data = scan(code, ies, caps, match)
        print(f'{label:20} mask={flags:02x} records={actual} game bytes={len(data)}')
        if (actual,data) != (count,game):
            raise AssertionError(label)
    if scan(code,standard,rx_match=False,wildcard=False)[1] != 0:
        raise AssertionError('targeted scan without BSSID match')
    if scan(code,standard,rx_match=True,wildcard=False)[2] != tag[10:]:
        raise AssertionError('targeted scan with BSSID match')


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image',nargs='?',type=Path,default=Path('mkds.nds'))
    parser.add_argument('sample',nargs='?',type=bytes.fromhex,help='test_host.py --sample hex')
    parser.add_argument('--direct',type=bytes.fromhex,help='test_host.py --direct hex')
    parser.add_argument('--check-parent',action='store_true',help='Compare C parent body checks using CC')
    args=parser.parse_args()
    run(load(args.image),args.sample,args.direct,args.check_parent)
