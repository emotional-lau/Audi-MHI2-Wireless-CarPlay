.syntax unified
.arm
.text
.align 2

.equ P0916_WCP_VIRT_DEV_ID, 0x5700

/* Patched at 0x163528: bl 0x114b98 (_ZN8servmngt4initEiPPKc), strictly after
 * main()'s CustomerUpdate env setup at 0x1636bc..0x1636e4.
 * Preserves argc/argv (r0/r1) and tail-calls servmngt::init, returning to 0x16352c. */
.global p0916_si_main_hook
.type p0916_si_main_hook, %function
p0916_si_main_hook:
    push {r0-r3, r4, lr}
    bl p0916_si_on_main_start
    pop {r0-r3, r4, lr}
    b p0916_si_servmngt_init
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

/* Patched at 0x18076c (b 0x180960) — MediaConnectorHandler_prepare CarPlay branch.
 * r5 = handler, r6 = dataProxy, [r6, #0x498] = activeDeviceId.
 * For wireless virtual device, jump to stock non-OTG fast path 0x18080c
 * (calls checkRunningJob(r5, 1) -> emits 0x11 PREPARED). Real USB -> 0x180960. */
.global p0916_si_prepare_hook
.type p0916_si_prepare_hook, %function
p0916_si_prepare_hook:
    ldr r12, [r6, #0x498]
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

/* Patched at 0x1802e0 (b 0x180304) — MediaConnectorHandler_cleanup CarPlay branch.
 * r4 = handler, r6 = dataProxy, [r6, #0x498] = activeDeviceId.
 * For wireless virtual device, jump to stock non-OTG fast path 0x1803d8
 * (calls checkRunningJob(r4, 1) -> emits 0x13 CLEANUP_DONE). Real USB -> 0x180304. */
.global p0916_si_cleanup_hook
.type p0916_si_cleanup_hook, %function
p0916_si_cleanup_hook:
    ldr r12, [r6, #0x498]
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

/* Patched at 0x1890d8 (unique caller 0x188efc in CSIStateRunning::onJob_connect).
 * r3 = dataProxy, r5 = requested deviceID, r7 = requested app (0 = CARPLAY).
 * Under wireless split-brain (r5 == 0x5700, r7 == 0, internalRestartOngoing == 0),
 * notify si_watcher_thread to cleanly bounce instead of throwing asyncException(6),
 * and jump to the stock onJob_connect epilogue at 0x188f80.
 * Real USB devices and non-CarPlay / ongoing internal restarts stay 100% stock. */
.global p0916_si_connect_same_hook
.type p0916_si_connect_same_hook, %function
p0916_si_connect_same_hook:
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
    ldr r2, [r0, #0x1d0]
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

/* Patched at 0x165894 (onEvent_restartRequest bl 0x169018 hasDeviceFlag).
 * r1 = activeDeviceId. Returns 1 (DEACTIVATED) when 0x5700 was manually
 * disconnected so internalRestartOngoing is NOT set; otherwise tail-calls
 * stock hasDeviceFlag (preserving passive-disconnect auto-restart). */
.global p0916_si_restart_has_flag_hook
.type p0916_si_restart_has_flag_hook, %function
p0916_si_restart_has_flag_hook:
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
.size p0916_si_restart_has_flag_hook, .-p0916_si_restart_has_flag_hook

.ltorg
.section .note.GNU-stack,"",%progbits
