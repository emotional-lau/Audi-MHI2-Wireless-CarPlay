ENTRY(p0916_si_main_hook)

PHDRS {
    code PT_LOAD FLAGS(5);
    state PT_LOAD FLAGS(6);
}

/* Verified P0916 smartphone_integrator (SHA-256 c891f8bc...) addresses */
p0916_si_servmngt_init = 0x114b98;
p0916_si_proc_start_stock = 0x114604;
p0916_si_port_check_resume = 0x169a24;
p0916_si_prepare_stock = 0x180960;
p0916_si_prepare_fast = 0x18080c;
p0916_si_cleanup_stock = 0x180304;
p0916_si_cleanup_fast = 0x1803d8;
p0916_si_connect_same_resume = 0x1890dc;
p0916_si_connect_same_exit = 0x188f80;
p0916_si_remove_present_resume = 0x16a15c;

/* Stock C++ ActiveObject & controller methods */
p0916_si_ao_enqueue = 0x14178c;
p0916_si_ao_event_vptr3 = 0x140430;
p0916_si_insert_present_device = 0x16f828;
p0916_si_remove_present_device = 0x16a158;
p0916_si_update_discovered = 0x184240;
p0916_si_connect = 0x166a00;
p0916_si_on_device_removed = 0x1656c0;
p0916_si_disconnect_stock = 0x165078;
p0916_si_has_device_flag = 0x169018;

/* Stock global singletons / registration tables */
p0916_si_controller_instance_ptr = 0x1c6820;
p0916_si_listener_array = 0x1c4c30;
p0916_si_ao_reg_array = 0x1c5ff0;

/* Stock PLT entries */
p0916_si_usleep = 0x1146d0;
p0916_si_memcpy = 0x1146dc;
p0916_si_ustr8_dtor = 0x114790;
p0916_si_malloc = 0x1148a4;
p0916_si_dlsym = 0x11491c;
p0916_si_read = 0x114a30;
p0916_si_write = 0x114c04;
p0916_si_close = 0x114c88;
p0916_si_unlink = 0x114dfc;
p0916_si_memset = 0x114e2c;
p0916_si_open64 = 0x115024;
p0916_si_ustr8_ctor = 0x11503c;
p0916_si_free = 0x115090;
p0916_si_dlopen = 0x115138;

SECTIONS {
    . = 0x1d1000;
    .text : { *(.text*) *(.rodata*) } :code
    ASSERT(. <= 0x1d8000, "SI graft code overlaps its state")

    . = 0x1d8000;
    .data : { *(.data*) . = ALIGN(4); } :state
    .bss : { *(.bss*) *(COMMON) } :state

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) *(.note*) }
}
