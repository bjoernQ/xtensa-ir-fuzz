ENTRY(_reset)

MEMORY {
    reset : org = 0x50000000, len = 0x1000
    iram  : org = 0x40000000, len = 0x00400000
    dram  : org = 0x3ff80000, len = 0x00080000
}

SECTIONS {
    .reset : {
        *(.reset)
        *(.reset.literal)
    } > reset

    .vectors 0x40000000 : {
        KEEP(*(.vectors))
    } > iram

    .text 0x40001000 : {
        *(.literal .literal.* .text .text.*)
    } > iram

    /* Start rodata at a non-256-aligned offset (0x3ff8004c) so static addresses
       don't accidentally land on 0x...00 and mask low-byte pointer bugs. */
    .rodata 0x3ff8004c : {
        *(.rodata .rodata.*)
    } > dram

    .data : ALIGN(4) {
        *(.data .data.*)
    } > dram

    .bss : ALIGN(4) {
        *(.bss .bss.*)
        *(COMMON)
    } > dram
}
