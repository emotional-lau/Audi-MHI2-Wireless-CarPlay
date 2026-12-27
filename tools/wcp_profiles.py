"""Static firmware profile registry for Audi MHI2 wireless CarPlay builds.

Supported profiles:
- p0916: Audi MHI2 CN AU37x P0916 (MU0916) / P1003
- k0730_052prod: Audi MHI2 CN AUG22 K0730 (MU0729, CLU7_MMX2_AU_CN_G22_052PROD)
- au57x_k3663: Audi MHI2 EU AU57x K3663 (MU1425, CLU7_MMX2_AU_ER_G11_302PROD)
- aug22_mu1438: Audi MHI2 EU AUG22 K3344 / K3346 (MU1438, CLU6_MMX2_AU_ER_G22_314PROD)
- au57x_k1006_2: Audi MHI2 CN AU57x K1006_2 (MU1005, CLU8P_MMX2_AU_CN_G11_013PROD)

Reserved profiles:
- k0730_053prod: Offline firmware package variant (reserved for future enablement)
"""

from dataclasses import dataclass, replace

from p0916_dio_si_audit import EXPECTED_SI_SHA, SI_PROVEN_WORDS


SUPPORTED_PROFILES = ('p0916', 'k0730_052prod', 'au57x_k3663', 'aug22_mu1438', 'au57x_k1006_2')
RESERVED_PROFILES = ('k0730_053prod',)
ALL_PROFILES = SUPPORTED_PROFILES + RESERVED_PROFILES


@dataclass(frozen=True)
class CmProfile:
    size: int
    sha1: str
    sha256: str
    rx_file_size: int
    proven_words: dict[int, int]
    patches: dict[int, tuple[int, int]]
    count_func: int
    count_caller: int
    pf_path_patches: tuple[tuple[int, bytes, bytes], ...]
    expected_changed_offsets: tuple[int, ...]


@dataclass(frozen=True)
class SiProfile:
    sha256: str
    ld_relpath: str
    table_va: int
    code_va: int
    state_va: int
    write_plt: int
    exit_plt: int
    sites: tuple[tuple[int, str, bool], ...]
    required_plt: dict[int, str]
    proven_words: dict[int, int]


@dataclass(frozen=True)
class BtProfile:
    sha256: str
    ld_relpath: str
    table_va: int
    code_va: int
    state_va: int
    start_site: int
    start_resume: int
    stop_sites: tuple[int, ...]
    stock_shutdown: int
    eir_site: int
    stock_plt: dict[int, str]
    trace_write_plt: int
    discovery_unlink_plt: int
    auth_resp_plt: dict[int, str]
    eir_words: dict[int, int]
    proven_words: dict[int, int]
    use_p0916_audit: bool


@dataclass(frozen=True)
class FirmwareProfile:
    name: str
    c_macro: str
    cm: CmProfile
    si: SiProfile
    bt: BtProfile


P0916_PROFILE = FirmwareProfile(
    name='p0916',
    c_macro='WCP_PROFILE_P0916',
    cm=CmProfile(
        size=758431,
        sha1='34ba56a1f48400f2bb5a9421d16c19422d6a1df3',
        sha256='fc97d4fe20d1a3e8adcf73ab7a00e47baa98552689934fbf8823f6da8417104b',
        rx_file_size=0xb5760,
        proven_words={
            0x160c80: 0xe92d4ff0,
            0x16104c: 0xe59d0024,
            0x161050: 0xe59d1034,
            0x161054: 0xe3a02001,
            0x161058: 0xe5903000,
            0x16105c: 0xe593303c,
            0x161060: 0xe12fff33,
            0x161064: 0xe59d0034,
            0x161068: 0xebfeb941,
            0x1328f8: 0xe59030cc,
            0x1328fc: 0xe59f2068,
            0x132900: 0xe3530000,
            0x132904: 0xe92d4010,
            0x132910: 0x08bd8010,
            0x16e22c: 0xe596015c,
            0x16e230: 0xebff11b0,
            0x16e234: 0xe1a00006,
        },
        patches={
            0x161060: (0xe12fff33, 0xe1a00000),
            0x1328f8: (0xe59030cc, 0xe12fff1e),
        },
        count_func=0x1328f8,
        count_caller=0x16e230,
        pf_path_patches=(
            (0xaa37a, b'/etc/pf.conf\x00', b'/tmp/pf.conf\x00'),
            (0xaaf56, b'/etc/pf.mlan0.conf\x00', b'/tmp/pf.mlan0.conf\x00'),
            (0xab7ee, b'/etc/pf.ppp0.conf\x00', b'/tmp/pf.ppp0.conf\x00'),
            (0xab852, b'/etc/pf.ecm0.conf\x00', b'/tmp/pf.ecm0.conf\x00'),
        ),
        expected_changed_offsets=tuple(
            list(range(0x328f8, 0x328fc))
            + list(range(0x61060, 0x61063))
            + list(range(0xaa37b, 0xaa37e))
            + list(range(0xaaf57, 0xaaf5a))
            + list(range(0xab7ef, 0xab7f2))
            + list(range(0xab853, 0xab856))
        ),
    ),
    si=SiProfile(
        sha256=EXPECTED_SI_SHA,
        ld_relpath='si_wireless_graft.ld',
        table_va=0x1d0000,
        code_va=0x1d1000,
        state_va=0x1d8000,
        write_plt=0x114c04,
        exit_plt=0x114f7c,
        sites=(
            (0x163528, 'p0916_si_main_hook', True),
            (0x18c5e0, 'p0916_si_proc_start_hook', True),
            (0x169a20, 'p0916_si_port_check_hook', False),
            (0x18076c, 'p0916_si_prepare_hook', False),
            (0x1802e0, 'p0916_si_cleanup_hook', False),
            (0x1890d8, 'p0916_si_connect_same_hook', False),
            (0x17ca28, 'p0916_si_insert_present_hook', True),
            (0x16a158, 'p0916_si_remove_present_hook', False),
            (0x18138c, 'p0916_si_disconnect_hook', True),
            (0x183c74, 'p0916_si_connect_hook', True),
            (0x165894, 'p0916_si_restart_has_flag_hook', True),
        ),
        required_plt={
            0x114604: '_ZN4osal10ProcessTNG5startEv',
            0x1146d0: 'usleep',
            0x1146dc: 'memcpy',
            0x114790: '_ZN4util14UnicodeString8D1Ev',
            0x1148a4: 'malloc',
            0x11491c: 'dlsym',
            0x114a30: 'read',
            0x114b98: '_ZN8servmngt4initEiPPKc',
            0x114c04: 'write',
            0x114c88: 'close',
            0x114dfc: 'unlink',
            0x114e2c: 'memset',
            0x114f7c: 'exit',
            0x115024: 'open64',
            0x11503c: '_ZN4util14UnicodeString8C1EPKcNS_20UnicodeString_common8EncodingEjbPj',
            0x115090: 'free',
            0x115138: 'dlopen',
        },
        proven_words=SI_PROVEN_WORDS,
    ),
    bt=BtProfile(
        sha256='7e9b8253a9f55a68c01f2562e6fe696d8ef76c2e3fb991cc2534ea2c3791c296',
        ld_relpath='btstack_probe.ld',
        table_va=0x510000,
        code_va=0x511000,
        state_va=0x520000,
        start_site=0x11ec98,
        start_resume=0x11ec9c,
        stop_sites=(0x11de34, 0x125968),
        stock_shutdown=0x27b180,
        eir_site=0x12a6a0,
        stock_plt={0x117948: 'open64', 0x117168: 'read', 0x117444: 'close'},
        trace_write_plt=0x11739c,
        discovery_unlink_plt=0x11763c,
        auth_resp_plt={
            0x116e14: 'usleep',
            0x116fe8: 'malloc',
            0x1179d8: 'free',
            0x117390: 'pthread_create',
            0x117bdc: 'pthread_join',
        },
        eir_words={},
        proven_words={},
        use_p0916_audit=True,
    ),
)


K0730_052PROD_PROFILE = FirmwareProfile(
    name='k0730_052prod',
    c_macro='WCP_PROFILE_K0730_052PROD',
    cm=CmProfile(
        size=755110,
        sha1='f981f14a4f6da84616c74cacc0bd7c8a759ad89a',
        sha256='242503a380e775963ccdf1308fbd6bc20ddd096942e181a7de4e359f2c5d6741',
        rx_file_size=0xb4a64,
        proven_words={
            0x162acc: 0xe59d0024,
            0x162ad0: 0xe59d1034,
            0x162ad4: 0xe3a02001,
            0x162ad8: 0xe5903000,
            0x162adc: 0xe593303c,
            0x162ae0: 0xe12fff33,
            0x162ae4: 0xe59d0034,
            0x162ae8: 0xebfeb2c5,
            0x133410: 0xe59030cc,
            0x133414: 0xe59f2068,
            0x133418: 0xe3530000,
            0x13341c: 0xe92d4010,
            0x133428: 0x08bd8010,
            0x16ed80: 0xe596015c,
            0x16ed84: 0xebff11a1,
            0x16ed88: 0xe1a00006,
        },
        patches={
            0x162ae0: (0xe12fff33, 0xe1a00000),
            0x133410: (0xe59030cc, 0xe12fff1e),
        },
        count_func=0x133410,
        count_caller=0x16ed84,
        pf_path_patches=(
            (0xaa4ba, b'/etc/pf.conf\x00', b'/tmp/pf.conf\x00'),
            (0xab10e, b'/etc/pf.mlan0.conf\x00', b'/tmp/pf.mlan0.conf\x00'),
            (0xabf4e, b'/etc/pf.ppp0.conf\x00', b'/tmp/pf.ppp0.conf\x00'),
            (0xabfb2, b'/etc/pf.ecm0.conf\x00', b'/tmp/pf.ecm0.conf\x00'),
        ),
        expected_changed_offsets=tuple(
            list(range(0x33410, 0x33414))
            + list(range(0x62ae0, 0x62ae3))
            + list(range(0xaa4bb, 0xaa4be))
            + list(range(0xab10f, 0xab112))
            + list(range(0xabf4f, 0xabf52))
            + list(range(0xabfb3, 0xabfb6))
        ),
    ),
    si=SiProfile(
        sha256='4c6a5beb6e0d6b82ab423166c7f4e5108c7cb41406cc36542d0eddb8f2a4f81b',
        ld_relpath='profiles/si_wireless_graft_k0730_052prod.ld',
        table_va=0x1d0000,
        code_va=0x1d1000,
        state_va=0x1d8000,
        write_plt=0x11516c,
        exit_plt=0x1154e4,
        sites=(
            (0x161030, 'p0916_si_main_hook', True),
            (0x189fa8, 'p0916_si_proc_start_hook', True),
            (0x1672d8, 'p0916_si_port_check_hook', False),
            (0x17e55c, 'p0916_si_prepare_hook', False),
            (0x17e134, 'p0916_si_cleanup_hook', False),
            (0x185e2c, 'p0916_si_connect_same_hook', False),
            (0x17aa64, 'p0916_si_insert_present_hook', True),
            (0x167a10, 'p0916_si_remove_present_hook', False),
            (0x17f034, 'p0916_si_disconnect_hook', True),
            (0x18186c, 'p0916_si_connect_hook', True),
            (0x162a30, 'p0916_si_restart_has_flag_hook', True),
        ),
        required_plt={
            0x114b48: '_ZN4osal10ProcessTNG5startEv',
            0x114c20: 'usleep',
            0x114c2c: 'memcpy',
            0x114ce0: '_ZN4util14UnicodeString8D1Ev',
            0x114e00: 'malloc',
            0x114e78: 'dlsym',
            0x114f8c: 'read',
            0x115100: '_ZN8servmngt4initEiPPKc',
            0x11516c: 'write',
            0x1151f0: 'close',
            0x115358: 'unlink',
            0x115388: 'memset',
            0x1154e4: 'exit',
            0x11558c: 'open64',
            0x1155a4: '_ZN4util14UnicodeString8C1EPKcNS_20UnicodeString_common8EncodingEjbPj',
            0x1155f8: 'free',
            0x1156a0: 'dlopen',
        },
        proven_words={
            0x161030: 0xebfed032,  # bl 0x115100 (_ZN8servmngt4initEiPPKc)
            0x189fa8: 0xebfe2ae6,  # bl 0x114b48 (_ZN4osal10ProcessTNG5startEv)
            0x1672d8: 0xe3510000,  # cmp r1, #0 (CarPlay port check)
            0x17e55c: 0xea00002b,  # prepare CarPlay switch: b 0x17e610
            0x17e588: 0xe1a00006,  # prepare non-OTG fast path: mov r0, r6
            0x17e610: 0xe59f3230,  # prepare stock OTG path
            0x17e134: 0xea00005a,  # cleanup CarPlay switch: b 0x17e2a4
            0x17e2a4: 0xe59f3208,  # cleanup stock OTG path
            0x17e358: 0xe1a00006,  # cleanup non-OTG fast path: mov r0, r6
            0x17e35c: 0xe3a01001,  # mov r1, #1
            0x17e360: 0xebfffcf6,  # bl checkRunningJob (0x17d740)
            0x17aa64: 0xebffc99b,  # bl insertPresentDevice (0x16d0d8)
            0x16d0d8: 0xe92d47f0,  # insertPresentDevice prologue
            0x167a10: 0xe59021d0,  # removePresentDevice entry: ldr r2, [r0, #0x1d0]
            0x167a14: 0xe92d41f0,  # removePresentDevice resume
            0x17f034: 0xebff8edc,  # bl disconnectDevice (0x162bac)
            0x162bac: 0xe92d4010,  # disconnectDevice prologue
            0x18186c: 0xebff8ae8,  # bl connect (0x164414)
            0x164414: 0xe92d41f0,  # connect prologue
            0x185be8: 0xe92d47f0,  # CSIStateRunning::onJob_connect prologue
            0x185e2c: 0xe5963060,  # onJob_connect same-device site: ldr r3, [r6, #0x60]
            0x185e30: 0xe28d5010,  # onJob_connect resume
            0x185d40: 0xe28ddc01,  # onJob_connect epilogue: add sp, sp, #0x100
            0x162a28: 0xe92d4010,  # onEvent_restartRequest prologue
            0x162a2c: 0xe3a03001,  # mov r3, #1
            0x162a30: 0xe5c035e4,  # strb r3, [r0, #0x5e4]
            0x162a34: 0xe1a04000,  # mov r4, r0
            0x1631d8: 0xe92d4070,  # onEvent_deviceRemoved prologue
            0x181e38: 0xe92d4ff0,  # updateDiscoveredDevices prologue
            0x181994: 0xe92d4ff0,  # updateDeviceConnectionState prologue
            0x140f10: 0xe92d4070,  # ActiveObject job enqueue prologue
            0x13fd68: 0xe3a00000,  # ActiveObjectEvent vptr[3]
        },
    ),
    bt=BtProfile(
        sha256='9da02551325a3edfcd7f46ebb4547a5d7731e533ee1a6952cdec770432c4eae1',
        ld_relpath='profiles/btstack_probe_k0730_052prod.ld',
        table_va=0x510000,
        code_va=0x511000,
        state_va=0x520000,
        start_site=0x11efac,
        start_resume=0x11efb0,
        stop_sites=(0x11e128, 0x12a260),
        stock_shutdown=0x27f1f4,
        eir_site=0x12c928,
        stock_plt={0x117abc: 'open64', 0x1172c4: 'read', 0x117594: 'close'},
        trace_write_plt=0x1174ec,
        discovery_unlink_plt=0x1177b0,
        auth_resp_plt={
            0x116f70: 'usleep',
            0x117144: 'malloc',
            0x117b4c: 'free',
            0x1174e0: 'pthread_create',
            0x117d50: 'pthread_join',
        },
        eir_words={
            0x12c910: 0xe2867fc7,  # add r7, r6, #0x31c
            0x12c914: 0xe3a010f0,  # mov r1, #240
            0x12c918: 0xe1a00007,  # mov r0, r7
            0x12c91c: 0xeb02d482,  # bl build_eir
            0x12c920: 0xe1a01007,  # mov r1, r7
            0x12c924: 0xe1a02000,  # mov r2, r0
            0x12c928: 0xe5c6040c,  # strb r0, [r6, #0x40c]
            0x12c92c: 0xe3a00000,  # mov r0, #0
            0x12c930: 0xeb02d0a8,  # bl set_eir
            0x1df040: 0xe92d4010,  # EIR_Refresh
        },
        proven_words={
            0x27c054: 0xe92d4070,  # RF_Register
            0x27bff0: 0xe92d4070,  # RF_Deregister
            0x27b978: 0xe92d4070,  # RF_Accept
            0x20adbc: 0xe92d41f0,  # SDP_AddRecord
            0x20ad3c: 0xe92d4070,  # SDP_RemoveRecord
            0x27b6b0: 0xe92d4070,  # RF_MaxPayload
            0x27b798: 0xe92d4070,  # RF_Credit
            0x27b834: 0xe92d41f0,  # RF_Send
            0x27ba34: 0xe92d4070,  # RF_Disconnect
            0x27bb00: 0xe92d47f0,  # RF_OpenClientChannel
            0x247bc4: 0xe92d47f0,  # CMGR_RegisterHandler
            0x247898: 0xe92d4070,  # CMGR_DeregisterHandler
            0x247b7c: 0xe3510000,  # CMGR_CreateDataLink
            0x2477b0: 0xe92d4070,  # CMGR_RemoveDataLink
            0x246cc0: 0xe92d4010,  # CMGR_GetRemoteDevice
            0x1e0dc4: 0xe92d47f0,  # ME_ForceDisconnectLinkWithReason
            0x1de48c: 0xe92d45f0,  # ME_FindDevice
            0x1d4798: 0xe92d4070,  # SDP_Query
            0x1df040: 0xe92d4010,  # EIR_Refresh
            0x1df240: 0xe92d4070,  # ME_ReadLocalBdAddr
            0x1e8344: 0xe92d4ff0,  # EVM_Process
            0x1e8754: 0xe92d4070,  # EVM_CancelTimer
            0x1e886c: 0xe92d41f0,  # EVM_ScheduleTask
            0x1e8a88: 0xe92d41f0,  # EVM_StartTimer
            0x27e55c: 0xe92d4010,  # OS_LockStack
            0x27e4d0: 0xe92d4010,  # OS_UnlockStack
        },
        use_p0916_audit=False,
    ),
)


AU57X_K3663_PROFILE = FirmwareProfile(
    name='au57x_k3663',
    c_macro='WCP_PROFILE_AU57X_K3663',
    cm=replace(
        K0730_052PROD_PROFILE.cm,
        size=755113,
        sha1='351344c9cc13d7afe83661078df0eb3428131a62',
        sha256='debac69f03a95693109ba0bd39b40444d117889b76d626384c69cf363542b182',
    ),
    si=SiProfile(
        sha256='108e2dce51c5cbdffd7bc7d51d727410447b34237396c9470ab7def8ff1c1cbe',
        ld_relpath='profiles/si_wireless_graft_au57x_k3663.ld',
        table_va=0x1d0000,
        code_va=0x1d1000,
        state_va=0x1d8000,
        write_plt=0x11516c,
        exit_plt=0x1154e4,
        sites=(
            (0x161020, 'p0916_si_main_hook', True),
            (0x18a170, 'p0916_si_proc_start_hook', True),
            (0x167360, 'p0916_si_port_check_hook', False),
            (0x17e6b4, 'p0916_si_prepare_hook', False),
            (0x17e28c, 'p0916_si_cleanup_hook', False),
            (0x185f70, 'p0916_si_connect_same_hook', False),
            (0x17ab7c, 'p0916_si_insert_present_hook', True),
            (0x167a98, 'p0916_si_remove_present_hook', False),
            (0x17f188, 'p0916_si_disconnect_hook', True),
            (0x1819c0, 'p0916_si_connect_hook', True),
            (0x162a1c, 'p0916_si_restart_has_flag_hook', True),
        ),
        required_plt=K0730_052PROD_PROFILE.si.required_plt,
        proven_words={
            0x161020: 0xebfed036,  # bl 0x115100 (_ZN8servmngt4initEiPPKc)
            0x18a170: 0xebfe2a74,  # bl 0x114b48 (_ZN4osal10ProcessTNG5startEv)
            0x167360: 0xe3510000,  # cmp r1, #0 (CarPlay port check)
            0x17e6b4: 0xea00002b,  # prepare CarPlay switch: b 0x17e768
            0x17e6e0: 0xe1a00006,  # prepare non-OTG fast path: mov r0, r6
            0x17e768: 0xe59f322c,  # prepare stock OTG path
            0x17e28c: 0xea00005b,  # cleanup CarPlay switch: b 0x17e400
            0x17e400: 0xe59f3204,  # cleanup stock OTG path
            0x17e4b0: 0xe1a00006,  # cleanup non-OTG fast path: mov r0, r6
            0x17e4b4: 0xe3a01001,  # mov r1, #1
            0x17e4b8: 0xebfffcf4,  # bl checkRunningJob (0x17d890)
            0x17ab7c: 0xebffc97f,  # bl insertPresentDevice (0x16d180)
            0x16d180: 0xe92d47f0,  # insertPresentDevice prologue
            0x167a98: 0xe59021d0,  # removePresentDevice entry: ldr r2, [r0, #0x1d0]
            0x167a9c: 0xe92d41f0,  # removePresentDevice resume
            0x17f188: 0xebff8e77,  # bl disconnectDevice (0x162b6c)
            0x162b6c: 0xe92d4070,  # disconnectDevice prologue
            0x1819c0: 0xebff8aae,  # bl connect (0x164480)
            0x164480: 0xe92d41f0,  # connect prologue
            0x185d34: 0xe92d47f0,  # CSIStateRunning::onJob_connect prologue
            0x185f70: 0xe5963060,  # onJob_connect same-device site: ldr r3, [r6, #0x60]
            0x185f74: 0xe28d5010,  # onJob_connect resume
            0x185e84: 0xe28ddc01,  # onJob_connect epilogue: add sp, sp, #0x100
            0x162a14: 0xe92d4010,  # onEvent_restartRequest prologue
            0x162a18: 0xe3a03001,  # mov r3, #1
            0x162a1c: 0xe5c035ea,  # strb r3, [r0, #0x5ea]
            0x162a20: 0xe1a04000,  # mov r4, r0
            0x163198: 0xe92d4070,  # onEvent_deviceRemoved prologue
            0x181f8c: 0xe92d4ff0,  # updateDiscoveredDevices prologue
            0x181ae8: 0xe92d4ff0,  # updateDeviceConnectionState prologue
            0x140f18: 0xe92d4070,  # ActiveObject job enqueue prologue
            0x13fd70: 0xe3a00000,  # ActiveObjectEvent vptr[3] (0x13fd74: bx lr)
        },
    ),
    bt=replace(
        K0730_052PROD_PROFILE.bt,
        sha256='6b1df55af4cbf7f0970eb84ce464756396a924d7c48342d5b7411b0373fce162',
    ),
)


AUG22_MU1438_PROFILE = FirmwareProfile(
    name='aug22_mu1438',
    c_macro='WCP_PROFILE_AUG22_MU1438',
    cm=CmProfile(
        size=736058,
        sha1='938774fa1884a505026fa741698a424f8e4204ef',
        sha256='34b06d0f9fd0f673ed6acafb5cea3d884f9bf9e55f1af7148ebb65a2bf85b8e3',
        rx_file_size=0xb00dc,
        proven_words={
            0x15fc80: 0xe59d0024,
            0x15fc84: 0xe59d1034,
            0x15fc88: 0xe3a02001,
            0x15fc8c: 0xe5903000,
            0x15fc90: 0xe593303c,
            0x15fc94: 0xe12fff33,
            0x15fc98: 0xe59d0034,
            0x15fc9c: 0xebfebe80,
            0x1318e0: 0xe59030cc,
            0x1318e4: 0xe59f2068,
            0x1318e8: 0xe3530000,
            0x1318ec: 0xe92d4010,
            0x1318f8: 0x08bd8010,
            0x16b330: 0xe596015c,
            0x16b334: 0xebff1969,
            0x16b338: 0xe1a00006,
        },
        patches={
            0x15fc94: (0xe12fff33, 0xe1a00000),
            0x1318e0: (0xe59030cc, 0xe12fff1e),
        },
        count_func=0x1318e0,
        count_caller=0x16b334,
        pf_path_patches=(
            (0xa7372, b'/etc/pf.conf\x00', b'/tmp/pf.conf\x00'),
            (0xa77c6, b'/etc/pf.mlan0.conf\x00', b'/tmp/pf.mlan0.conf\x00'),
            (0xa791e, b'/etc/pf.ppp0.conf\x00', b'/tmp/pf.ppp0.conf\x00'),
            (0xa7982, b'/etc/pf.ecm0.conf\x00', b'/tmp/pf.ecm0.conf\x00'),
        ),
        expected_changed_offsets=tuple(
            list(range(0x318e0, 0x318e4))
            + list(range(0x5fc94, 0x5fc97))
            + list(range(0xa7373, 0xa7376))
            + list(range(0xa77c7, 0xa77ca))
            + list(range(0xa791f, 0xa7922))
            + list(range(0xa7983, 0xa7986))
        ),
    ),
    si=SiProfile(
        sha256='dabdac3fb3625547b4aec91abdc3c217ab369edf7779c72c7823759fcae8ccf7',
        ld_relpath='profiles/si_wireless_graft_aug22_mu1438.ld',
        table_va=0x1d0000,
        code_va=0x1d1000,
        state_va=0x1d8000,
        write_plt=0x1176a8,
        exit_plt=0x117a5c,
        sites=(
            (0x162170, 'p0916_si_main_hook', True),
            (0x18dbc0, 'p0916_si_proc_start_hook', True),
            (0x167da4, 'p0916_si_port_check_hook', False),
            (0x182698, 'p0916_si_prepare_hook', False),
            (0x1822fc, 'p0916_si_cleanup_hook', False),
            (0x189a60, 'p0916_si_connect_same_hook', False),
            (0x17ec58, 'p0916_si_insert_present_hook', True),
            (0x1682e0, 'p0916_si_remove_present_hook', False),
            (0x182d40, 'p0916_si_disconnect_hook', True),
            (0x185578, 'p0916_si_connect_hook', True),
            (0x163b9c, 'p0916_si_restart_has_flag_hook', True),
        ),
        required_plt={
            0x11706c: '_ZN4osal10ProcessTNG5startEv',
            0x117150: 'usleep',
            0x11715c: 'memcpy',
            0x11721c: '_ZN4util14UnicodeString8D1Ev',
            0x11733c: 'malloc',
            0x1174bc: 'read',
            0x11763c: '_ZN8servmngt4initEiPPKc',
            0x1176a8: 'write',
            0x117744: 'close',
            0x117864: '_ZN4util6ThreadC1EPNS_10IRunnableTIKPKS0_EEPKcbt',
            0x1178a0: 'unlink',
            0x1178d0: 'memset',
            0x1178f4: '_ZN4osal6Thread5startEv',
            0x117a5c: 'exit',
            0x117b04: 'open64',
            0x117b1c: '_ZN4util14UnicodeString8C1EPKcNS_20UnicodeString_common8EncodingEjbPj',
            0x117b88: 'free',
        },
        proven_words={
            0x162170: 0xebfed531,  # bl 0x11763c (_ZN8servmngt4initEiPPKc)
            0x18dbc0: 0xebfe2529,  # bl 0x11706c (_ZN4osal10ProcessTNG5startEv)
            0x167da4: 0xe3510000,  # cmp r1, #0 (CarPlay port check)
            0x182698: 0xea00004a,  # prepare CarPlay switch: b 0x1827c8
            0x182740: 0xe1a00005,  # prepare non-OTG fast path: mov r0, r5
            0x1827c8: 0xe59f3238,  # prepare stock OTG path
            0x1822fc: 0xea000058,  # cleanup CarPlay switch: b 0x182464
            0x182464: 0xe59f3198,  # cleanup stock OTG path
            0x1824d0: 0xe1a00005,  # cleanup non-OTG fast path: mov r0, r5
            0x1824d4: 0xe3a01001,  # mov r1, #1
            0x1824d8: 0xebfffd1c,  # bl checkRunningJob (0x181950)
            0x17ec58: 0xebffb3a2,  # bl insertPresentDevice (0x16bae8)
            0x16bae8: 0xe92d47f0,  # insertPresentDevice prologue
            0x1682e0: 0xe5902180,  # removePresentDevice entry: ldr r2, [r0, #0x180]
            0x1682e4: 0xe92d47f0,  # removePresentDevice resume
            0x182d40: 0xebff83e9,  # bl disconnectDevice (0x163cec)
            0x163cec: 0xe92d4070,  # disconnectDevice prologue
            0x185578: 0xebff7fbb,  # bl connect (0x16546c)
            0x16546c: 0xe92d40f0,  # connect prologue
            0x189838: 0xe92d47f0,  # CSIStateRunning::onJob_connect prologue
            0x189a60: 0xe5963060,  # onJob_connect same-device site: ldr r3, [r6, #0x60]
            0x189a64: 0xe28d5010,  # onJob_connect resume
            0x189974: 0xe28dd0d8,  # onJob_connect epilogue: add sp, sp, #0xd8
            0x163b94: 0xe92d4010,  # onEvent_restartRequest prologue
            0x163b98: 0xe3a03001,  # mov r3, #1
            0x163b9c: 0xe5c0355a,  # strb r3, [r0, #0x55a]
            0x163ba0: 0xe1a04000,  # mov r4, r0
            0x164280: 0xe92d4070,  # onEvent_deviceRemoved prologue
            0x185b44: 0xe92d4ff0,  # updateDiscoveredDevices prologue
            0x1856a0: 0xe92d4ff0,  # updateDeviceConnectionState prologue
            0x142fb4: 0xe92d4070,  # ActiveObject job enqueue prologue
            0x141c58: 0xe3a00000,  # ActiveObjectEvent vptr[3] (0x141c5c: bx lr)
        },
    ),
    bt=BtProfile(
        sha256='c84e4f29d5bf6797ee7eae2204a4e1fe11960b1f7213b8c0b7c7f20e4e10a7fd',
        ld_relpath='profiles/btstack_probe_aug22_mu1438.ld',
        table_va=0x520000,
        code_va=0x521000,
        state_va=0x530000,
        start_site=0x120e84,
        start_resume=0x120e88,
        stop_sites=(0x1200d8, 0x12882c),
        stock_shutdown=0x289044,
        eir_site=0x12e568,
        stock_plt={0x119b14: 'open64', 0x1191f0: 'read', 0x119538: 'close'},
        trace_write_plt=0x119478,
        discovery_unlink_plt=0x1197b4,
        auth_resp_plt={
            0x118e30: 'usleep',
            0x119040: 'malloc',
            0x119ba4: 'free',
            0x119460: 'pthread_create',
            0x119dd8: 'pthread_join',
        },
        eir_words={
            0x12e550: 0xe2867fc2,  # add r7, r6, #0x308
            0x12e554: 0xe3a010f0,  # mov r1, #240
            0x12e558: 0xe1a00007,  # mov r0, r7
            0x12e55c: 0xeb02d197,  # bl build_eir
            0x12e560: 0xe1a01007,  # mov r1, r7
            0x12e564: 0xe1a02000,  # mov r2, r0
            0x12e568: 0xe5c603f8,  # strb r0, [r6, #0x3f8]
            0x12e56c: 0xe3a00000,  # mov r0, #0
            0x12e570: 0xeb02cdbd,  # bl set_eir
            0x1e00d4: 0xe92d4010,  # EIR_Refresh
        },
        proven_words={
            0x24257c: 0xe92d4070,  # RF_Register
            0x242518: 0xe92d4070,  # RF_Deregister
            0x241ea0: 0xe92d4070,  # RF_Accept
            0x20be50: 0xe92d41f0,  # SDP_AddRecord
            0x20bdd0: 0xe92d4070,  # SDP_RemoveRecord
            0x241bd8: 0xe92d4070,  # RF_MaxPayload
            0x241cc0: 0xe92d4070,  # RF_Credit
            0x241d5c: 0xe92d41f0,  # RF_Send
            0x241f5c: 0xe92d4070,  # RF_Disconnect
            0x242028: 0xe92d47f0,  # RF_OpenClientChannel
            0x2534dc: 0xe92d47f0,  # CMGR_RegisterHandler
            0x2531b0: 0xe92d4070,  # CMGR_DeregisterHandler
            0x253494: 0xe3510000,  # CMGR_CreateDataLink
            0x2530c8: 0xe92d4070,  # CMGR_RemoveDataLink
            0x2525d8: 0xe92d4010,  # CMGR_GetRemoteDevice
            0x1e1e58: 0xe92d47f0,  # ME_ForceDisconnectLinkWithReason
            0x1df520: 0xe92d45f0,  # ME_FindDevice
            0x1d582c: 0xe92d4070,  # SDP_Query
            0x1e00d4: 0xe92d4010,  # EIR_Refresh
            0x1e02d4: 0xe92d4070,  # ME_ReadLocalBdAddr
            0x1e93d8: 0xe92d4ff0,  # EVM_Process
            0x1e97e8: 0xe92d4070,  # EVM_CancelTimer
            0x1e9900: 0xe92d41f0,  # EVM_ScheduleTask
            0x1e9b1c: 0xe92d41f0,  # EVM_StartTimer
            0x2888d4: 0xe92d4010,  # OS_LockStack
            0x288848: 0xe92d4010,  # OS_UnlockStack
        },
        use_p0916_audit=False,
    ),
)


AU57X_K1006_2_PROFILE = FirmwareProfile(
    name='au57x_k1006_2',
    c_macro='WCP_PROFILE_AU57X_K1006_2',
    cm=replace(
        P0916_PROFILE.cm,
        size=758371,
        sha1='429342c7c5d96887ed6b648fe2a6ee2c9bead81d',
        sha256='018cca040ad6136a09bbd41bcc9de80908cd6a5b94e8d9f1ed31076a23ecb1cb',
        rx_file_size=0xb5724,
    ),
    si=SiProfile(
        sha256='2c61e7a17d5c77df2f97023284b948b66dc4052010acad74be9bfa63b339de0b',
        ld_relpath='profiles/si_wireless_graft_au57x_k1006_2.ld',
        table_va=0x1d0000,
        code_va=0x1d1000,
        state_va=0x1d8000,
        write_plt=0x114c40,
        exit_plt=0x114fb8,
        sites=(
            (0x163598, 'p0916_si_main_hook', True),
            (0x18c650, 'p0916_si_proc_start_hook', True),
            (0x169a90, 'p0916_si_port_check_hook', False),
            (0x1807dc, 'p0916_si_prepare_hook', False),
            (0x180350, 'p0916_si_cleanup_hook', False),
            (0x189148, 'p0916_si_connect_same_hook', False),
            (0x17ca98, 'p0916_si_insert_present_hook', True),
            (0x16a1c8, 'p0916_si_remove_present_hook', False),
            (0x1813fc, 'p0916_si_disconnect_hook', True),
            (0x183ce4, 'p0916_si_connect_hook', True),
            (0x165904, 'p0916_si_restart_has_flag_hook', True),
        ),
        required_plt={
            0x114640: '_ZN4osal10ProcessTNG5startEv',
            0x11470c: 'usleep',
            0x114718: 'memcpy',
            0x1147cc: '_ZN4util14UnicodeString8D1Ev',
            0x1148e0: 'malloc',
            0x114958: 'dlsym',
            0x114a6c: 'read',
            0x114bd4: '_ZN8servmngt4initEiPPKc',
            0x114c40: 'write',
            0x114cc4: 'close',
            0x114e38: 'unlink',
            0x114e68: 'memset',
            0x114fb8: 'exit',
            0x115060: 'open64',
            0x115078: '_ZN4util14UnicodeString8C1EPKcNS_20UnicodeString_common8EncodingEjbPj',
            0x1150cc: 'free',
            0x115174: 'dlopen',
        },
        proven_words={
            0x163598: 0xebfec58d,  # bl 0x114bd4 (_ZN8servmngt4initEiPPKc)
            0x18c650: 0xebfe1ffa,  # bl 0x114640 (_ZN4osal10ProcessTNG5startEv)
            0x169a90: 0xe3510000,  # cmp r1, #0 (CarPlay port check)
            0x1807dc: 0xea00007b,  # prepare CarPlay switch: b 0x1809d0
            0x18087c: 0xe1a00005,  # prepare non-OTG fast path: mov r0, r5
            0x1809d0: 0xe59f323c,  # prepare stock OTG path
            0x180350: 0xea000007,  # cleanup CarPlay switch: b 0x180374
            0x180374: 0xe59f3334,  # cleanup stock OTG path
            0x180448: 0xe1a00004,  # cleanup non-OTG fast path: mov r0, r4
            0x18044c: 0xe3a01001,  # mov r1, #1
            0x180450: 0xebfffd54,  # bl checkRunningJob
            0x17ca98: 0xebffcb7e,  # bl insertPresentDevice (0x16f898)
            0x16f898: 0xe92d47f0,  # insertPresentDevice prologue
            0x16a1c8: 0xe59021d0,  # removePresentDevice entry: ldr r2, [r0, #0x1d0]
            0x16a1cc: 0xe92d41f0,  # removePresentDevice resume
            0x1813fc: 0xebff8f39,  # bl disconnectDevice (0x1650e8)
            0x1650e8: 0xe92d4070,  # disconnectDevice prologue
            0x183ce4: 0xebff8b61,  # bl connect (0x166a70)
            0x166a70: 0xe92d41f0,  # connect prologue
            0x189148: 0xe5d334e4,  # same-device handler: ldrb r3, [r3, #0x4e4]
            0x18914c: 0xe3530000,  # cmp r3, #0
            0x188ff0: 0xe28ddf41,  # onJob_connect epilogue: add sp, sp, #0x104
            0x188ff4: 0xe8bd8ff0,  # pop {r4-r11, pc}
            0x1658e0: 0xe92d4070,  # onEvent_restartRequest prologue
            0x165904: 0xeb000ddf,  # bl hasDeviceFlag (0x169088)
            0x165908: 0xe3500000,  # cmp r0, #0
            0x165910: 0x05c435ec,  # strbeq r3, [r4, #0x5ec]
            0x165730: 0xe92d4070,  # onEvent_deviceRemoved prologue
            0x169088: 0xe52d4004,  # hasDeviceFlag prologue
            0x1842b0: 0xe92d4ff0,  # updateDiscoveredDevices prologue
            0x183e0c: 0xe92d4ff0,  # updateDeviceConnectionState prologue
            0x1417cc: 0xe92d4070,  # ActiveObject job enqueue prologue
            0x140470: 0xe3a00000,  # ActiveObjectEvent vptr[3]
            0x13f9b4: 0xe92d4010,  # stock getpid helper
        },
    ),
    bt=replace(
        P0916_PROFILE.bt,
        sha256='51ecbd44c3581bd69f01ed5bdc053ba28ccc6fef3bf1bd4c3a8f010898ab0566',
        use_p0916_audit=False,
        eir_words={
            0x12a688: 0xe2867fc7,
            0x12a68c: 0xe3a010f0,
            0x12a690: 0xe1a00007,
            0x12a694: 0xeb02ce46,
            0x12a698: 0xe1a01007,
            0x12a69c: 0xe1a02000,
            0x12a6a0: 0xe5c6040c,
            0x12a6a4: 0xe3a00000,
            0x12a6a8: 0xeb02ca6c,
            0x1db4c8: 0xe92d4010,
        },
        proven_words={
            0x277a18: 0xe92d4070,  # RF_Register
            0x2779b4: 0xe92d4070,  # RF_Deregister
            0x27733c: 0xe92d4070,  # RF_Accept
            0x207244: 0xe92d41f0,  # SDP_AddRecord
            0x2071c4: 0xe92d4070,  # SDP_RemoveRecord
            0x277074: 0xe92d4070,  # RF_MaxPayload
            0x27715c: 0xe92d4070,  # RF_Credit
            0x2771f8: 0xe92d41f0,  # RF_Send
            0x2773f8: 0xe92d4070,  # RF_Disconnect
            0x2774c4: 0xe92d47f0,  # RF_OpenClientChannel
            0x243574: 0xe92d47f0,  # CMGR_RegisterHandler
            0x243248: 0xe92d4070,  # CMGR_DeregisterHandler
            0x24352c: 0xe3510000,  # CMGR_CreateDataLink
            0x243160: 0xe92d4070,  # CMGR_RemoveDataLink
            0x242670: 0xe92d4010,  # CMGR_GetRemoteDevice
            0x1dd24c: 0xe92d47f0,  # ME_ForceDisconnectLinkWithReason
            0x1da914: 0xe92d45f0,  # ME_FindDevice
            0x1d0c08: 0xe92d4070,  # SDP_Query
            0x1db4c8: 0xe92d4010,  # EIR_Refresh
            0x1db6c8: 0xe92d4070,  # ME_ReadLocalBdAddr
            0x1e47cc: 0xe92d4ff0,  # EVM_Process
            0x1e4bdc: 0xe92d4070,  # EVM_CancelTimer
            0x1e4cf4: 0xe92d41f0,  # EVM_ScheduleTask
            0x1e4f10: 0xe92d41f0,  # EVM_StartTimer
            0x27a12c: 0xe92d4010,  # OS_LockStack
            0x27a0a0: 0xe92d4010,  # OS_UnlockStack
        },
    ),
)


_PROFILES: dict[str, FirmwareProfile] = {
    'p0916': P0916_PROFILE,
    'k0730_052prod': K0730_052PROD_PROFILE,
    'au57x_k3663': AU57X_K3663_PROFILE,
    'aug22_mu1438': AUG22_MU1438_PROFILE,
    'au57x_k1006_2': AU57X_K1006_2_PROFILE,
}


def resolve_profile(name: str = 'p0916') -> FirmwareProfile:
    if name in RESERVED_PROFILES:
        raise ValueError(
            f"profile '{name}' is reserved; static addresses are documented in "
            f"docs/K0730-PORTING-ASSESSMENT.md but build profile is not yet enabled"
        )
    if name not in _PROFILES:
        raise ValueError(f"unknown profile '{name}' (supported: {', '.join(SUPPORTED_PROFILES)})")
    return _PROFILES[name]
