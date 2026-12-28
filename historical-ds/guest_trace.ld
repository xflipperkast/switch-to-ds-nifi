/* Existing zero fill in Main/System/text_zero_fill.c, before main. */
PHDRS {
    code PT_LOAD FLAGS(5);
    state PT_LOAD FLAGS(6);
}
SECTIONS {
    . = 0x02001e54;
    .trace : { *(.entries) *(.text*) *(.rodata*) } :code
    .data : { *(.data*) } :state
    ASSERT(SIZEOF(.data) == 0, "Only zero-initialized data can use the ARM9 fill area")
    .bss : { *(.bss*) *(COMMON) } :state
    ASSERT(. <= 0x02003000, "AMCP diagnostic exceeds gTextZeroFill")
}
