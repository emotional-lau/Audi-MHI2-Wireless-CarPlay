ENTRY(p0916_start_hook)

PHDRS {
    code PT_LOAD FLAGS(5);
    state PT_LOAD FLAGS(6);
}

p0916_stock_start_resume = 0x11ec9c;
p0916_stock_shutdown = 0x27b180;
p0916_open64 = 0x117948;
p0916_read = 0x117168;
p0916_close = 0x117444;
p0916_write = 0x11739c;
p0916_unlink = 0x11763c;
p0916_usleep = 0x116e14;
p0916_malloc = 0x116fe8;
p0916_free = 0x1179d8;
p0916_pthread_create = 0x117390;
p0916_pthread_join = 0x117bdc;
p0916_rf_credit = 0x27715c;
p0916_rf_send = 0x2771f8;
p0916_rf_max_payload = 0x277074;
p0916_rf_disconnect = 0x2773f8;
p0916_me_force_disconnect_link = 0x1dd24c;
p0916_cmgr_register_handler = 0x243574;
p0916_cmgr_deregister_handler = 0x243248;
p0916_cmgr_create_data_link = 0x24352c;
p0916_cmgr_remove_data_link = 0x243160;
p0916_cmgr_get_remote_device = 0x242670;
p0916_me_find_device = 0x1da914;
p0916_sdp_query = 0x1d0c08;
p0916_rf_open_client_channel = 0x2774c4;
p0916_eir_refresh = 0x1db4c8;
p0916_me_read_local_bd_addr = 0x1db6c8;
p0916_os_lock_stack = 0x27a12c;
p0916_os_unlock_stack = 0x27a0a0;
p0916_bt_global = 0x2d58d4;
p0916_evm_cancel_timer = 0x1e4bdc;
p0916_evm_schedule_task = 0x1e4cf4;
p0916_evm_start_timer = 0x1e4f10;
p0916_stock_eir_resume = 0x12a6a4;

SECTIONS {
    . = 0x511000;
    .text : { *(.text*) *(.rodata*) } :code
    ASSERT(. <= 0x520000, "probe code overlaps its state")

    . = 0x520000;
    .data : { *(.data*) } :state
    .bss : { *(.bss*) *(COMMON) } :state

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) *(.note*) }
}
