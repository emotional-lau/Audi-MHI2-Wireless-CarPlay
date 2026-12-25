ENTRY(p0916_start_hook)

PHDRS {
    code PT_LOAD FLAGS(5);
    state PT_LOAD FLAGS(6);
}

/* Verified AUG22 MU1438 (K3344/K3346) btstack (SHA-256 c84e4f29...) addresses */
p0916_stock_start_resume = 0x120e88;
p0916_stock_shutdown = 0x289044;
p0916_open64 = 0x119b14;
p0916_read = 0x1191f0;
p0916_close = 0x119538;
p0916_write = 0x119478;
p0916_unlink = 0x1197b4;
p0916_usleep = 0x118e30;
p0916_malloc = 0x119040;
p0916_free = 0x119ba4;
p0916_pthread_create = 0x119460;
p0916_pthread_join = 0x119dd8;
p0916_rf_credit = 0x241cc0;
p0916_rf_send = 0x241d5c;
p0916_rf_max_payload = 0x241bd8;
p0916_rf_disconnect = 0x241f5c;
p0916_me_force_disconnect_link = 0x1e1e58;
p0916_cmgr_register_handler = 0x2534dc;
p0916_cmgr_deregister_handler = 0x2531b0;
p0916_cmgr_create_data_link = 0x253494;
p0916_cmgr_remove_data_link = 0x2530c8;
p0916_cmgr_get_remote_device = 0x2525d8;
p0916_me_find_device = 0x1df520;
p0916_sdp_query = 0x1d582c;
p0916_rf_open_client_channel = 0x242028;
p0916_eir_refresh = 0x1e00d4;
p0916_me_read_local_bd_addr = 0x1e02d4;
p0916_os_lock_stack = 0x2888d4;
p0916_os_unlock_stack = 0x288848;
p0916_bt_global = 0x2e5a64;
p0916_evm_cancel_timer = 0x1e97e8;
p0916_evm_schedule_task = 0x1e9900;
p0916_evm_start_timer = 0x1e9b1c;
p0916_stock_eir_resume = 0x12e56c;

/* Stock RW ends at 0x51897c; relocate grafted segments to 0x520000/0x521000/0x530000. */
SECTIONS {
    . = 0x521000;
    .text : { *(.text*) *(.rodata*) } :code
    ASSERT(. <= 0x530000, "probe code overlaps its state")

    . = 0x530000;
    .data : { *(.data*) } :state
    .bss : { *(.bss*) *(COMMON) } :state

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) *(.note*) }
}
