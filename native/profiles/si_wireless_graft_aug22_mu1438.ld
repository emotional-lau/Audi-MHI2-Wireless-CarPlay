ENTRY(p0916_si_main_hook)

PHDRS {
    code PT_LOAD FLAGS(5);
    state PT_LOAD FLAGS(6);
}

/* Verified AUG22 MU1438 (K3344/K3346) smartphone_integrator (SHA-256 dabdac3f...) addresses */
p0916_si_servmngt_init = 0x11763c;
p0916_si_proc_start_stock = 0x11706c;
p0916_si_port_check_resume = 0x167da8;
p0916_si_prepare_stock = 0x1827c8;
p0916_si_prepare_fast = 0x182740;
p0916_si_cleanup_stock = 0x182464;
p0916_si_cleanup_fast = 0x1824d0;
p0916_si_connect_same_resume = 0x189a64;
p0916_si_connect_same_exit = 0x189974;
p0916_si_remove_present_resume = 0x1682e4;

/* Stock C++ ActiveObject & controller methods */
p0916_si_ao_enqueue = 0x142fb4;
p0916_si_ao_event_vptr3 = 0x141c58;
p0916_si_insert_present_device = 0x16bae8;
p0916_si_remove_present_device = 0x1682e0;
p0916_si_update_discovered = 0x185b44;
p0916_si_connect = 0x16546c;
p0916_si_on_device_removed = 0x164280;
p0916_si_disconnect_stock = 0x163cec;

/* Stock global singletons / registration tables */
p0916_si_controller_instance_ptr = 0x1c5e58;
p0916_si_listener_array = 0x1c54f8;
p0916_si_ao_reg_array = 0x1c5754;

/* Stock PLT entries (CLU6 lacks dlopen/dlsym; uses util::Thread + osal::Thread::start) */
p0916_si_usleep = 0x117150;
p0916_si_memcpy = 0x11715c;
p0916_si_ustr8_dtor = 0x11721c;
p0916_si_malloc = 0x11733c;
p0916_si_read = 0x1174bc;
p0916_si_write = 0x1176a8;
p0916_si_close = 0x117744;
p0916_si_util_thread_ctor = 0x117864;
p0916_si_unlink = 0x1178a0;
p0916_si_memset = 0x1178d0;
p0916_si_osal_thread_start = 0x1178f4;
p0916_si_open64 = 0x117b04;
p0916_si_ustr8_ctor = 0x117b1c;
p0916_si_free = 0x117b88;

SECTIONS {
    . = 0x1d1000;
    .text : { *(.text*) *(.rodata*) } :code
    ASSERT(. <= 0x1d8000, "SI graft code overlaps its state")

    . = 0x1d8000;
    .data : { *(.data*) . = ALIGN(4); } :state
    .bss : { *(.bss*) *(COMMON) } :state

    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.eh_frame*) *(.comment*) *(.note*) }
}
