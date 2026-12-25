ENTRY(p0916_si_main_hook)

PHDRS {
    code PT_LOAD FLAGS(5);
    state PT_LOAD FLAGS(6);
}

/* Verified AU57x K1006_2 smartphone_integrator (SHA-256 2c61e7a1...) addresses */
p0916_si_servmngt_init = 0x114bd4;
p0916_si_proc_start_stock = 0x114640;
p0916_si_port_check_resume = 0x169a94;
p0916_si_prepare_stock = 0x1809d0;
p0916_si_prepare_fast = 0x18087c;
p0916_si_cleanup_stock = 0x180374;
p0916_si_cleanup_fast = 0x180448;
p0916_si_connect_same_resume = 0x18914c;
p0916_si_connect_same_exit = 0x188ff0;
p0916_si_remove_present_resume = 0x16a1cc;

/* Stock C++ ActiveObject & controller methods */
p0916_si_ao_enqueue = 0x1417cc;
p0916_si_ao_event_vptr3 = 0x140470;
p0916_si_insert_present_device = 0x16f898;
p0916_si_remove_present_device = 0x16a1c8;
p0916_si_update_discovered = 0x1842b0;
p0916_si_connect = 0x166a70;
p0916_si_on_device_removed = 0x165730;
p0916_si_disconnect_stock = 0x1650e8;
p0916_si_has_device_flag = 0x169088;

/* Stock global singletons / registration tables */
p0916_si_controller_instance_ptr = 0x1c68a0;
p0916_si_listener_array = 0x1c4be8;
p0916_si_ao_reg_array = 0x1c606c;

/* Stock PLT entries */
p0916_si_usleep = 0x11470c;
p0916_si_memcpy = 0x114718;
p0916_si_ustr8_dtor = 0x1147cc;
p0916_si_malloc = 0x1148e0;
p0916_si_dlsym = 0x114958;
p0916_si_read = 0x114a6c;
p0916_si_write = 0x114c40;
p0916_si_close = 0x114cc4;
p0916_si_unlink = 0x114e38;
p0916_si_memset = 0x114e68;
p0916_si_open64 = 0x115060;
p0916_si_ustr8_ctor = 0x115078;
p0916_si_free = 0x1150cc;
p0916_si_dlopen = 0x115174;

SECTIONS {
    . = 0x1d1000;
    .text : { *(.text*) *(.rodata*) } :code
    ASSERT(. <= 0x1d8000, "SI graft code overlaps its state")

    . = 0x1d8000;
    .data : { *(.data*) . = ALIGN(4); } :state
    .bss : { *(.bss*) *(COMMON) } :state

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) *(.note*) }
}
