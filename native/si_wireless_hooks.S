#include "profiles/wcp_profile.h"

#ifndef WCP_SI_PREPARE_DP_REG_R5
#define WCP_SI_PREPARE_DP_REG_R5 WCP_SI_HOOK_VARIANT_CLU7
#endif

#ifndef WCP_SI_DP_PRESENT_COUNT_OFF
#define WCP_SI_DP_PRESENT_COUNT_OFF 0x1d0
#endif

.syntax unified
.arm
.text
.align 2

.equ P0916_WCP_VIRT_DEV_ID, 0x5700

/* Patched at 0x163528: bl 0x114b98 (_ZN8servmngt4initEiPPKc), strictly after
 * main()'s CustomerUpdate env setup at 0x1636bc..0x1636e4.
 * Preserves argc/argv (r0/r1) and tail-calls servmngt::init, returning to 0x16352c.
 *
 * OSAL watcher (MU1438): servmngt::init must run first. It creates osal::Osal, which
 * creates the osal::Thread TLS key (Thread::init -> TLS::createKey). A thread started
 * earlier aborts in threadWrapper() with "Key is not initialised!". */
.global p0916_si_main_hook
.type p0916_si_main_hook, %function
p0916_si_main_hook:
#if WCP_SI_WATCHER_USE_OSAL_THREAD
    push {r4, lr}
    bl p0916_si_servmngt_init
    mov r4, r0
    bl p0916_si_on_main_start
    mov r0, r4
    pop {r4, pc}
#else
    push {r0-r3, r4, lr}
    bl p0916_si_on_main_start
    pop {r0-r3, r4, lr}
    b p0916_si_servmngt_init
#endif
.size p0916_si_main_hook, .-p0916_si_main_hook

/* Patched at 0x18c5e0: bl 0x114604 (_ZN4osal10ProcessTNG5startEv).
 * r0 = osal::ProcessTNG *. Injects wireless dio_manager env vars directly into
 * m_envs when activeDeviceId == 0x5700, then tail-calls ProcessTNG::start(). */
.global p0916_si_proc_start_hook
.type p0916_si_proc_start_hook, %function
p0916_si_proc_start_hook:
    push {r0-r3, r4, lr}
    bl p0916_si_on_proc_start
    pop {r0-r3, r4, lr}
    b p0916_si_proc_start_stock
.size p0916_si_proc_start_hook, .-p0916_si_proc_start_hook

/* Patched at 0x169a20 (cmp r1, #0) — CarPlay USB port check.
 * r0 = dataProxy, r1 = app (0 = CARPLAY), r2 = deviceID.
 * Bypass ONLY when r2 == P0916_WCP_VIRT_DEV_ID; real USB devices run stock. */
.global p0916_si_port_check_hook
.type p0916_si_port_check_hook, %function
p0916_si_port_check_hook:
    cmp r2, #P0916_WCP_VIRT_DEV_ID
    beq 1f
    cmp r1, #0
    ldr pc, =p0916_si_port_check_resume
1:
    push {r4, lr}
    mov r0, #1
    bl p0916_si_note_bypass
    mov r0, #1
    pop {r4, pc}
.size p0916_si_port_check_hook, .-p0916_si_port_check_hook

/* MediaConnectorHandler_prepare CarPlay branch.
 * P0916: r5 = handler, r6 = dataProxy, [r6, #0x498] = activeDeviceId.
 * CLU7 (K0730): r6 = handler, r5 = dataProxy, [r5, #0x490] = activeDeviceId. */
.global p0916_si_prepare_hook
.type p0916_si_prepare_hook, %function
p0916_si_prepare_hook:
#if WCP_SI_PREPARE_DP_REG_R5
    ldr r12, [r5, #WCP_SI_DP_ACTIVE_DEV_OFF]
#else
    ldr r12, [r6, #WCP_SI_DP_ACTIVE_DEV_OFF]
#endif
    cmp r12, #P0916_WCP_VIRT_DEV_ID
    beq 1f
    ldr pc, =p0916_si_prepare_stock
1:
    push {r0-r3, r12, lr}
    mov r0, #2
    bl p0916_si_note_bypass
    pop {r0-r3, r12, lr}
    ldr pc, =p0916_si_prepare_fast
.size p0916_si_prepare_hook, .-p0916_si_prepare_hook

/* MediaConnectorHandler_cleanup CarPlay branch.
 * P0916: r4 = handler, r6 = dataProxy, [r6, #0x498] = activeDeviceId.
 * CLU7 (K0730): r6 = handler, r5 = dataProxy, [r5, #0x490] = activeDeviceId. */
.global p0916_si_cleanup_hook
.type p0916_si_cleanup_hook, %function
p0916_si_cleanup_hook:
#if WCP_SI_PREPARE_DP_REG_R5
    ldr r12, [r5, #WCP_SI_DP_ACTIVE_DEV_OFF]
#else
    ldr r12, [r6, #WCP_SI_DP_ACTIVE_DEV_OFF]
#endif
    cmp r12, #P0916_WCP_VIRT_DEV_ID
    beq 1f
    ldr pc, =p0916_si_cleanup_stock
1:
    push {r0-r3, r12, lr}
    mov r0, #3
    bl p0916_si_note_bypass
    pop {r0-r3, r12, lr}
    ldr pc, =p0916_si_cleanup_fast
.size p0916_si_cleanup_hook, .-p0916_si_cleanup_hook

/* CSIStateRunning::onJob_connect same-device split-brain recovery hook.
 * P0916 (0x1890d8): r3 = dataProxy, r5 = requested deviceID, r7 = requested app (0 = CARPLAY).
 * CLU7 K0730 (0x185e2c): r6 = this, r7 = requested deviceID, r5 = requested app (0 = CARPLAY);
 *   must preserve r3 = [r6, #0x60] (dataProxy) when resuming at 0x185e30. */
.global p0916_si_connect_same_hook
.type p0916_si_connect_same_hook, %function
p0916_si_connect_same_hook:
#if WCP_SI_HOOK_VARIANT_CLU7
    ldr r3, [r6, #0x60]
    cmp r7, #P0916_WCP_VIRT_DEV_ID
    bne 1f
    cmp r5, #0
    bne 1f
    ldr r12, [r3, #WCP_SI_DP_ACTIVE_DEV_OFF]
    cmp r12, #P0916_WCP_VIRT_DEV_ID
    bne 1f
    ldr r12, [r3, #WCP_SI_DP_ACTIVE_APP_OFF]
    cmp r12, #0
    bne 1f
    ldrb r12, [r3, #WCP_SI_DP_INTERNAL_RESTART_OFF]
    cmp r12, #0
    bne 1f
    push {r0-r3, r12, lr}
    bl p0916_si_on_same_connect
    pop {r0-r3, r12, lr}
    ldr pc, =p0916_si_connect_same_exit
1:
    ldr pc, =p0916_si_connect_same_resume
#else
    ldrb r3, [r3, #0x4e4]
    cmp r3, #0
    bne 1f
    cmp r5, #P0916_WCP_VIRT_DEV_ID
    bne 1f
    cmp r7, #0
    bne 1f
    push {r0-r3, r12, lr}
    bl p0916_si_on_same_connect
    pop {r0-r3, r12, lr}
    ldr pc, =p0916_si_connect_same_exit
1:
    ldr pc, =p0916_si_connect_same_resume
#endif
.size p0916_si_connect_same_hook, .-p0916_si_connect_same_hook

/* Patched at 0x17ca28 (unique CDeviceDetection USB caller bl 0x16f828).
 * Calls stock insertPresentDevice(data_proxy, device_id, &info), then refreshes
 * g_wired_cp_present on the ActiveObject thread. */
.global p0916_si_insert_present_hook
.type p0916_si_insert_present_hook, %function
p0916_si_insert_present_hook:
    push {r0, lr}
    bl p0916_si_insert_present_device
    pop {r0, lr}
    push {r0-r3, r12, lr}
    bl p0916_si_on_insert_present
    pop {r0-r3, r12, pc}
.size p0916_si_insert_present_hook, .-p0916_si_insert_present_hook

/* Patched at 0x16a158 (removePresentDevice entry ldr r2, [r0, #0x1d0]).
 * Refreshes g_wired_cp_present excluding removed_dev_id (r1) on ActiveObject thread,
 * then executes the replaced ldr and resumes at 0x16a15c. */
.global p0916_si_remove_present_hook
.type p0916_si_remove_present_hook, %function
p0916_si_remove_present_hook:
    push {r0-r3, r12, lr}
    bl p0916_si_on_remove_present
    pop {r0-r3, r12, lr}
    ldr r2, [r0, #WCP_SI_DP_PRESENT_COUNT_OFF]
    ldr pc, =p0916_si_remove_present_resume
.size p0916_si_remove_present_hook, .-p0916_si_remove_present_hook

/* Patched at 0x18138c (unique HMI disconnectDevice caller bl 0x165078).
 * r1 = deviceID. Marks virtual device 0x5700 manually deactivated before
 * calling stock disconnectDevice; real USB devices stay 100% stock. */
.global p0916_si_disconnect_hook
.type p0916_si_disconnect_hook, %function
p0916_si_disconnect_hook:
    cmp r1, #P0916_WCP_VIRT_DEV_ID
    bne 1f
    push {r0-r3, r12, lr}
    bl p0916_si_on_user_disconnect
    pop {r0-r3, r12, lr}
1:
    b p0916_si_disconnect_stock
.size p0916_si_disconnect_hook, .-p0916_si_disconnect_hook

/* Patched at 0x183c74 (unique HMI connectDevice caller bl 0x166a00).
 * r1 = deviceID. Clears manual disconnect state for 0x5700 before calling
 * stock connect(); real USB devices stay 100% stock. */
.global p0916_si_connect_hook
.type p0916_si_connect_hook, %function
p0916_si_connect_hook:
    cmp r1, #P0916_WCP_VIRT_DEV_ID
    bne 1f
    push {r0-r3, r12, lr}
    bl p0916_si_on_user_connect
    pop {r0-r3, r12, lr}
1:
    b p0916_si_connect
.size p0916_si_connect_hook, .-p0916_si_connect_hook

/* onEvent_restartRequest DEACTIVATED guard.
 * P0916 (0x165894): patches bl hasDeviceFlag; returns 1 when 0x5700 is manually deactivated.
 * CLU7 K0730 (0x162a30): patches strb r3, [r0, #0x5e4] with bl; skips strb when 0x5700 is deactivated. */
.global p0916_si_restart_has_flag_hook
.type p0916_si_restart_has_flag_hook, %function
p0916_si_restart_has_flag_hook:
#if WCP_SI_HOOK_VARIANT_CLU7
    ldr r12, [r0, #WCP_SI_CTRL_ACTIVE_DEV_OFF]
    cmp r12, #P0916_WCP_VIRT_DEV_ID
    bne 1f
    push {r0-r3, r12, lr}
    bl p0916_si_is_virt_deactivated
    cmp r0, #0
    pop {r0-r3, r12, lr}
    bxne lr
1:
    strb r3, [r0, #WCP_SI_CTRL_INTERNAL_RESTART_OFF]
    bx lr
#else
    cmp r1, #P0916_WCP_VIRT_DEV_ID
    bne 1f
    push {r0-r3, r12, lr}
    bl p0916_si_is_virt_deactivated
    cmp r0, #0
    pop {r0-r3, r12, lr}
    beq 1f
    mov r0, #1
    bx lr
1:
    b p0916_si_has_device_flag
#endif
.size p0916_si_restart_has_flag_hook, .-p0916_si_restart_has_flag_hook

.ltorg
.section .note.GNU-stack,"",%progbits
