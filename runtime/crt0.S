/* Minimal bare-metal Xtensa LX7 (ESP32-S3 / ESP32) runtime for QEMU -M sim */

.section .reset, "ax"
.global _reset
.align 4
_reset:
    j _reset_trampoline
.align 4
.literal_position
_reset_trampoline:
    movi a2, _start
    jx a2

/* =========================================================================
 * Xtensa Windowed Register Exception Vectors (VECBASE = 0x40000000)
 * Standard LX6/LX7 vector offsets:
 *   0x000: WindowOverflow4
 *   0x040: WindowUnderflow4
 *   0x080: WindowOverflow8
 *   0x0C0: WindowUnderflow8
 *   0x100: WindowOverflow12
 *   0x140: WindowUnderflow12
 *   0x300: KernelException
 *   0x340: UserException
 *   0x3C0: DoubleException
 * ========================================================================= */
.section .vectors, "ax"

.org 0x000
_WindowOverflow4:
    s32e    a0, a5, -16
    s32e    a1, a5, -12
    s32e    a2, a5,  -8
    s32e    a3, a5,  -4
    rfwo

.org 0x040
_WindowUnderflow4:
    l32e    a0, a5, -16
    l32e    a1, a5, -12
    l32e    a2, a5,  -8
    l32e    a3, a5,  -4
    rfwu

.org 0x080
_WindowOverflow8:
    s32e    a0, a9, -16
    l32e    a0, a1, -12
    s32e    a1, a9, -12
    s32e    a2, a9,  -8
    s32e    a3, a9,  -4
    s32e    a4, a0, -32
    s32e    a5, a0, -28
    s32e    a6, a0, -24
    s32e    a7, a0, -20
    rfwo

.org 0x0C0
_WindowUnderflow8:
    l32e    a0, a9, -16
    l32e    a1, a9, -12
    l32e    a2, a9,  -8
    l32e    a7, a1, -12
    l32e    a3, a9,  -4
    l32e    a4, a7, -32
    l32e    a5, a7, -28
    l32e    a6, a7, -24
    l32e    a7, a7, -20
    rfwu

.org 0x100
_WindowOverflow12:
    s32e    a0, a13, -16
    l32e    a0, a1,  -12
    s32e    a1, a13, -12
    s32e    a2, a13,  -8
    s32e    a3, a13,  -4
    s32e    a4, a0,  -48
    s32e    a5, a0,  -44
    s32e    a6, a0,  -40
    s32e    a7, a0,  -36
    s32e    a8, a0,  -32
    s32e    a9, a0,  -28
    s32e    a10, a0, -24
    s32e    a11, a0, -20
    rfwo

.org 0x140
_WindowUnderflow12:
    l32e    a0, a13, -16
    l32e    a1, a13, -12
    l32e    a2, a13,  -8
    l32e    a11, a1, -12
    l32e    a3, a13,  -4
    l32e    a4, a11, -48
    l32e    a5, a11, -44
    l32e    a6, a11, -40
    l32e    a7, a11, -36
    l32e    a8, a11, -32
    l32e    a9, a11, -28
    l32e    a10, a11, -24
    l32e    a11, a11, -20
    rfwu

.org 0x300
_KernelException:
    j _exc_abort

.org 0x340
_UserException:
    j _exc_abort

.org 0x3C0
_DoubleException:
    j _double_exc_abort

/* =========================================================================
 * Startup & Helpers
 * ========================================================================= */
.section .text._start, "ax"
.global _start
.align 4
.literal_position
_start:
    movi    a0, 0
    /* 16-byte aligned stack near top of 4MB DRAM (with valid caller SP slot) */
    movi    a1, 0x3fff0000
    movi    a2, 0x3fff0040
    addi    a3, a1, -12
    s32i    a2, a3, 0
    movi    a2, 0x40000000
    wsr.vecbase a2
    rsync

    movi    a2, 0
    wsr.windowbase a2
    rsync
    movi    a2, 1
    wsr.windowstart a2
    rsync
    /* Enable FPU coprocessor and internal DRAM atomics (s32c1i) */
    wsr.cpenable a2
    rsync
    movi    a2, 0x15
    wsr.atomctl a2
    rsync
    /* PS: WOE=1 (bit 18 = 0x40000), UM=1 (bit 5 = 0x20), EXCM=0, INTLEVEL=0 */
    movi    a2, 0x00040020
    wsr.ps  a2
    rsync

    movi    a4, fuzz_main
    callx4  a4

    /* simcall SYS_exit (1): a2=1, a3=return_value(a6) */
    mov     a3, a6
    movi    a2, 1
    simcall
1:  j       1b

/* Crash handler: emits "R dead0001 <cause> <epc> <vaddr> 00000000\n" */
.align 4
.literal_position
_exc_abort:
    movi    a1, 0x3fffe000
    movi    a2, 0xDEAD0001
    rsr.exccause a3
    rsr.epc1 a4
    rsr.excvaddr a5
    movi    a6, 0
    j       _exc_emit_and_exit

.align 4
.literal_position
_double_exc_abort:
    movi    a1, 0x3fffe000
    movi    a2, 0xDEAD0002
    rsr.exccause a3
    rsr.depc a4
    rsr.excvaddr a5
    movi    a6, 0
    j       _exc_emit_and_exit

.align 4
.literal_position
_exc_emit_and_exit:
    s32i    a2, a1, 0
    s32i    a3, a1, 4
    s32i    a4, a1, 8
    s32i    a5, a1, 12
    s32i    a6, a1, 16
    movi    a7, 0x52       /* 'R' */
    s8i     a7, a1, 20
    addi    a7, a1, 21
    mov     a8, a1
    movi    a9, 5
    movi    a12, _hex_digits
1:  movi    a13, 0x20      /* ' ' */
    s8i     a13, a7, 0
    addi    a7, a7, 1
    l32i    a10, a8, 0
    addi    a8, a8, 4
    movi    a11, 8
2:  extui   a13, a10, 28, 4
    slli    a10, a10, 4
    add     a14, a12, a13
    l8ui    a13, a14, 0
    s8i     a13, a7, 0
    addi    a7, a7, 1
    addi    a11, a11, -1
    bnez    a11, 2b
    addi    a9, a9, -1
    bnez    a9, 1b
    movi    a13, 0x0a      /* '\n' */
    s8i     a13, a7, 0
    movi    a2, 4          /* SYS_write */
    movi    a3, 1          /* stdout */
    addi    a4, a1, 20
    movi    a5, 47
    simcall
    movi    a2, 1          /* SYS_exit */
    movi    a3, 2
    simcall
3:  j       3b

/* void __sim_report(u32 tag, u32 w1, u32 w2, u32 w3, u32 w4)
 * Writes an ASCII hex line: "R <tag> <w1> <w2> <w3> <w4>\n" (47 bytes)
 * immune to Windows CRT LF->CRLF translation.
 * Windowed ABI: args arrive in a2..a6. */
.section .text.__sim_report, "ax"
.global __sim_report
.align 4
.literal_position
__sim_report:
    entry   a1, 96
    s32i    a2, a1, 0
    s32i    a3, a1, 4
    s32i    a4, a1, 8
    s32i    a5, a1, 12
    s32i    a6, a1, 16
    movi    a7, 0x52       /* 'R' */
    s8i     a7, a1, 20
    addi    a7, a1, 21
    mov     a8, a1
    movi    a9, 5
    movi    a12, _hex_digits
1:  movi    a13, 0x20      /* ' ' */
    s8i     a13, a7, 0
    addi    a7, a7, 1
    l32i    a10, a8, 0
    addi    a8, a8, 4
    movi    a11, 8
2:  extui   a13, a10, 28, 4
    slli    a10, a10, 4
    add     a14, a12, a13
    l8ui    a13, a14, 0
    s8i     a13, a7, 0
    addi    a7, a7, 1
    addi    a11, a11, -1
    bnez    a11, 2b
    addi    a9, a9, -1
    bnez    a9, 1b
    movi    a13, 0x0a      /* '\n' */
    s8i     a13, a7, 0
    movi    a2, 4          /* SYS_write */
    movi    a3, 1          /* stdout */
    addi    a4, a1, 20     /* buf */
    movi    a5, 47         /* len */
    simcall
    retw.n

.section .rodata._hex_digits, "a"
_hex_digits:
    .ascii "0123456789abcdef"

/* Opaque identity barriers invisible to LLVM LTO.
 * Windowed ABI: a2 (and a3 for i64) hold both arg0 and return value. */
.section .text.__opaque_ptr, "ax"
.global __opaque_ptr
.align 4
__opaque_ptr:
    entry   a1, 32
    retw.n

.section .text.__opaque_i32, "ax"
.global __opaque_i32
.align 4
__opaque_i32:
    entry   a1, 32
    retw.n

.section .text.__opaque_i64, "ax"
.global __opaque_i64
.align 4
__opaque_i64:
    entry   a1, 32
    retw.n
