ENTRY(p0916_start_hook)

PHDRS {
    code PT_LOAD FLAGS(5);
    state PT_LOAD FLAGS(6);
}

/* Verified K0730 052PROD btstack (SHA-256 9da02551...) addresses */
p0916_stock_start_resume = 0x11efb0;
p0916_stock_shutdown = 0x27f1f4;
p0916_open64 = 0x117abc;
p0916_read = 0x1172c4;
p0916_close = 0x117594;
p0916_write = 0x1174ec;
p0916_unlink = 0x1177b0;
p0916_usleep = 0x116f70;
p0916_malloc = 0x117144;
p0916_free = 0x117b4c;
p0916_pthread_create = 0x1174e0;
p0916_pthread_join = 0x117d50;
p0916_rf_credit = 0x27b798;
p0916_rf_send = 0x27b834;
p0916_rf_max_payload = 0x27b6b0;
p0916_rf_disconnect = 0x27ba34;
p0916_me_force_disconnect_link = 0x1e0dc4;
p0916_cmgr_register_handler = 0x247bc4;
p0916_cmgr_deregister_handler = 0x247898;
p0916_cmgr_create_data_link = 0x247b7c;
p0916_cmgr_remove_data_link = 0x2477b0;
p0916_cmgr_get_remote_device = 0x246cc0;
p0916_me_find_device = 0x1de48c;
p0916_sdp_query = 0x1d4798;
p0916_rf_open_client_channel = 0x27bb00;
p0916_eir_refresh = 0x1df040;
p0916_me_read_local_bd_addr = 0x1df240;
p0916_os_lock_stack = 0x27e55c;
p0916_os_unlock_stack = 0x27e4d0;
p0916_bt_global = 0x2da464;
p0916_evm_cancel_timer = 0x1e8754;
p0916_evm_schedule_task = 0x1e886c;
p0916_evm_start_timer = 0x1e8a88;
p0916_stock_eir_resume = 0x12c92c;

SECTIONS {
    . = 0x511000;
    .text : { *(.text*) *(.rodata*) } :code
    ASSERT(. <= 0x520000, "probe code overlaps its state")

    . = 0x520000;
    .data : { *(.data*) } :state
    .bss : { *(.bss*) *(COMMON) } :state

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) *(.note*) }
}
