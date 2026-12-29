#include "profiles/wcp_profile.h"

#ifndef WCP_BT_EIR_LEN_OFF
#define WCP_BT_EIR_LEN_OFF 0x40c
#endif

.syntax unified
.arm
.text
.align 2

.macro call_preserving_registers target
    push {r0-r3, r12, lr}
    mrs r0, cpsr
    push {r0, r1}
    bl \target
    pop {r0, r1}
    msr APSR_nzcvqg, r0
    pop {r0-r3, r12, lr}
.endm

.global p0916_start_hook
.type p0916_start_hook, %function
p0916_start_hook:
    strb r3, [r5, #0x1b0]
    call_preserving_registers p0916_after_bt_started
    ldr pc, =p0916_stock_start_resume
.size p0916_start_hook, .-p0916_start_hook

.global p0916_stop_hook
.type p0916_stop_hook, %function
p0916_stop_hook:
    call_preserving_registers p0916_before_bt_stopped
    ldr pc, =p0916_stock_shutdown
.size p0916_stop_hook, .-p0916_stop_hook

#ifdef P0916_CARPLAY_DISCOVERY_TRIAL
.global p0916_eir_hook
.type p0916_eir_hook, %function
p0916_eir_hook:
    push {r0-r3, r12, lr}
    mrs r3, cpsr
    push {r3, r4}
    /* The factory builder returns its length in r0 and passes the buffer in r1.
       Keep r0 (length stored in the object) and r2 (length passed to SDK) in sync. */
    bl p0916_carplay_eir
    str r0, [sp, #8]
    str r0, [sp, #16]
    pop {r3, r4}
    msr APSR_nzcvqg, r3
    pop {r0-r3, r12, lr}
    strb r0, [r6, #WCP_BT_EIR_LEN_OFF]
    ldr pc, =p0916_stock_eir_resume
.size p0916_eir_hook, .-p0916_eir_hook
#endif

.ltorg
.section .note.GNU-stack,"",%progbits
