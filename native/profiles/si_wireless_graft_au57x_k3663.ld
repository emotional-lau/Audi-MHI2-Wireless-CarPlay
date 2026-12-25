ENTRY(p0916_si_main_hook)

PHDRS {
    code PT_LOAD FLAGS(5);
    state PT_LOAD FLAGS(6);
}

/* Verified AU57x K3663 smartphone_integrator (SHA-256 108e2dce...) addresses */
p0916_si_servmngt_init = 0x115100;
p0916_si_proc_start_stock = 0x114b48;
p0916_si_port_check_resume = 0x167364;
p0916_si_prepare_stock = 0x17e768;
p0916_si_prepare_fast = 0x17e6e0;
p0916_si_cleanup_stock = 0x17e400;
p0916_si_cleanup_fast = 0x17e4b0;
p0916_si_connect_same_resume = 0x185f74;
p0916_si_connect_same_exit = 0x185e84;
p0916_si_remove_present_resume = 0x167a9c;

/* Stock C++ ActiveObject & controller methods */
p0916_si_ao_enqueue = 0x140f18;
p0916_si_ao_event_vptr3 = 0x13fd70;
p0916_si_insert_present_device = 0x16d180;
p0916_si_remove_present_device = 0x167a98;
p0916_si_update_discovered = 0x181f8c;
p0916_si_connect = 0x164480;
p0916_si_on_device_removed = 0x163198;
p0916_si_disconnect_stock = 0x162b6c;

/* Stock global singletons / registration tables */
p0916_si_controller_instance_ptr = 0x1c33c0;
p0916_si_listener_array = 0x1c1988;
p0916_si_ao_reg_array = 0x1c2c7c;

/* Stock PLT entries */
p0916_si_usleep = 0x114c20;
p0916_si_memcpy = 0x114c2c;
p0916_si_ustr8_dtor = 0x114ce0;
p0916_si_malloc = 0x114e00;
p0916_si_dlsym = 0x114e78;
p0916_si_read = 0x114f8c;
p0916_si_write = 0x11516c;
p0916_si_close = 0x1151f0;
p0916_si_unlink = 0x115358;
p0916_si_memset = 0x115388;
p0916_si_open64 = 0x11558c;
p0916_si_ustr8_ctor = 0x1155a4;
p0916_si_free = 0x1155f8;
p0916_si_dlopen = 0x1156a0;

SECTIONS {
    . = 0x1d1000;
    .text : { *(.text*) *(.rodata*) } :code
    ASSERT(. <= 0x1d8000, "SI graft code overlaps its state")

    . = 0x1d8000;
    .data : { *(.data*) . = ALIGN(4); } :state
    .bss : { *(.bss*) *(COMMON) } :state

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) *(.note*) }
}
