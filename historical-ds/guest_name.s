@ NiFiName only. AMCP ARM7, 0x060046b0..0x060046ef.
@ WM has already copied the scan descriptor into the join command.
@ Keep its one-byte SSID if the diagnostic ARM9 marked this request.
@ Otherwise construct the standard binary Normal Mode identity.
.syntax unified
.arm
.section .text
    ldr     r0, [r5, #28]
    cmp     r0, #0x9a000000
    ldrheq  r0, [r6, #0x1a]
    cmpeq   r0, #1
    beq     finish
    mov     r1, #32
    add     r0, sp, #0x200
    strh    r1, [r0, #0x1a]
    ldr     r1, [r6, #0x54]
    str     r1, [r0, #0x1c]
    ldrh    r1, [r6, #0x58]
    str     r1, [r0, #0x20]
    @ Keep the final four instructions including the original memcpy call.
finish = . + 16
