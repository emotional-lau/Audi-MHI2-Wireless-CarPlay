"""Verify P0916 btstack owner offset, OPP/SDP registration, and RFCOMM entry points.

Usage:
    py -3.12 tools/p0916_btstack_rfcomm_sdp_audit.py <MU0916-appimg>/eso/bin/apps/btstack
"""

from hashlib import sha256
from pathlib import Path
import sys

from p0916_arm_view import load_view

EXPECTED_BTSTACK_SHA = '7e9b8253a9f55a68c01f2562e6fe696d8ef76c2e3fb991cc2534ea2c3791c296'

EIR_WORDS = {
    0x12a688: 0xe2867fc7,  # add r7, r6, #0x31c (240-byte buffer before length at +0x40c)
    0x12a68c: 0xe3a010f0,  # mov r1, #240
    0x12a690: 0xe1a00007,  # mov r0, r7
    0x12a694: 0xeb02ce46,  # build EIR, return length in r0
    0x12a698: 0xe1a01007,  # mov r1, r7 (buffer)
    0x12a69c: 0xe1a02000,  # mov r2, r0 (length)
    0x12a6a0: 0xe5c6040c,  # store length, displaced instruction
    0x12a6a4: 0xe3a00000,  # resume: mov r0, #0 (controller index)
    0x12a6a8: 0xeb02ca6c,  # call factory SDK with controller, buffer, length
    0x1db4c8: 0xe92d4010,  # queue EIR refresh, already used by both stock SDP calls
}

PEER_SECURITY_WORDS = {
    0x203df4: 0xe58d3014,  # connection callback peer pointer
    0x248554: 0xe594300c,  # factory HFP uses event +0x0c for BdAddr
    0x24855c: 0xe5d3200d,  # first BdAddr byte at peer +0x0d
    0x248588: 0xe5d33012,  # sixth BdAddr byte at peer +0x12
    0x1e1350: 0xe5d230ee,  # original security processing consults peer +0xee
    0x1e21c0: 0x05c010ef,  # encryption disabled clears the state
    0x1e228c: 0xe3a01002,  # encryption enabled sets state 2
    0x1e2290: 0xe5c010ef,
    0x1e2e24: 0xe5d730f0,  # link-key event consults peer +0xf0
}

EVM_WORDS = {
    0x1e47cc: 0xe92d4ff0,  # EVM_Process entry
    0x1e47e0: 0xeb025651,  # EVM_Process -> OS_LockStack (0x27a12c)
    0x1e4830: 0xe5973010,  # EvmTask->func at +0x10
    0x1e4834: 0xe12fff33,  # blx r3 (call EvmTask->func(task) on EVM thread)
    0x1e4b34: 0xe596300c,  # EvmTimer->func at +0x0c
    0x1e4b38: 0xe12fff33,  # blx r3 (call EvmTimer->func(timer) on EVM thread)
    0x1e4bdc: 0xe92d4070,  # EVM_CancelTimer(timer, lock)
    0x1e4c58: 0xeb025642,  # EVM_CancelTimer -> lock timer mutex (0x27a568)
    0x1e4cf4: 0xe92d41f0,  # EVM_ScheduleTask(task)
    0x1e4d04: 0xeb0255d1,  # EVM_ScheduleTask -> lock task mutex (0x27a450)
    0x1e4d8c: 0xea025509,  # EVM_ScheduleTask -> OS_NotifyEvm (0x27a1b8)
    0x1e4f10: 0xe92d41f0,  # EVM_StartTimer(timer, ms, lock)
    0x1e4f98: 0xeb025572,  # EVM_StartTimer -> lock timer mutex (0x27a568)
}

ME_LOCAL_BDADDR_WORDS = {
    0x1db6c8: 0xe92d4070,  # ME_ReadLocalBdAddr entry
    0x1db6e4: 0xe5d13271,  # mec->stackState byte
    0x1db6e8: 0xe3530001,  # cmp r3, #1 (BSS_READY)
    0x1db708: 0xe3a02006,  # copy 6-byte BD_ADDR
    0x1db718: 0xebfcedc0,  # memcpy(out, &mec->bdAddr, 6)
}

BDC_LIST_WORDS = {
    0x27a12c: 0xe92d4010,  # OS_LockStack entry
    0x27a0a0: 0xe92d4010,  # OS_UnlockStack entry
    0x1da914: 0xe92d45f0,  # ME_FindDevice entry
    0x1da950: 0xe7943007,  # ldr r3, [got, #0x73c] (&bt = 0x2d58d4)
    0x1da954: 0xe5b38d00,  # ldr r8, [r3, #0xd00]! (bt+0xd00 BDC list head)
    0x1da974: 0xe5988000,  # ldr r8, [r8, #0x0] (node->Flink)
    0x1da978: 0xe2833c0d,  # add r3, r3, #0xd00
}

# Proven P0916 A32 instruction words across owner init/dtor, OPP register/rollback, and SDP_AddRecord.
PROVEN_WORDS = {
    # BluetoothServices ctor (0x12c0f0) and dtor (0x126be8): proxy_this at 0x12c974 is owner + 0x1a4
    0x12c10c: 0xe2801f69,  # add r1, r0, #0x1a4
    0x12c120: 0xe58d100c,  # str r1, [sp, #0x0c]
    0x12c1d4: 0xe2840f66,  # add r0, r4, #0x198 (separate proxy subobject)
    0x12c970: 0xe59d000c,  # ldr r0, [sp, #0x0c]
    0x12c974: 0xebffa96e,  # bl 0x116f34 (_ZN4comm5Proxy7connectEv), return address 0x12c978
    0x126d70: 0xe2840f69,  # add r0, r4, #0x1a4 (dtor tears down owner + 0x1a4)
    0x126d88: 0xebffc333,  # bl 0x117a5c (_ZN4comm5ProxyD2Ev)

    # OPP registration & rollback chain: 0x1b7cf4 -> 0x252a84 -> 0x252998
    0x1b7cf4: 0xeb026b62,  # bl 0x252a84
    0x252af8: 0xebffffa6,  # bl 0x252998
    0x252a50: 0xebfffae7,  # bl 0x2515f4 (register server channel)
    0x252a60: 0xebffff91,  # bl 0x2528ac (populate & add SDP record)
    0x252a70: 0xebfff9d4,  # bl 0x2511c8 (rollback server channel on SDP failure)
    0x252928: 0xebfff934,  # bl 0x250e00 (query granted RFCOMM channel)
    0x25295c: 0xebfed238,  # bl 0x207244 (SDP_AddRecord)

    # SDP_RemoveRecord (0x2071c4 .. 0x207238)
    0x2071c4: 0xe92d4070,  # push {r4,r5,r6,lr}
    0x2071dc: 0xeb01cbd2,  # bl 0x27a12c (lock stack mutex)
    0x2071f8: 0xebff15d1,  # bl 0x1cc944 (list contains check)
    0x207218: 0xebff15c0,  # bl 0x1cc920 (list remove)
    0x207220: 0xebfff6b3,  # bl 0x204cf4
    0x207224: 0xebfff647,  # bl 0x204b48
    0x207228: 0xebfff604,  # bl 0x204a40
    0x207234: 0xebff50a3,  # bl 0x1db4c8 (queue EIR refresh)
    0x207208: 0xeb01cba4,  # bl 0x27a0a0 (unlock stack mutex)

    # SDP_AddRecord (0x207244 .. 0x207348)
    0x207244: 0xe92d41f0,  # push {r4,r5,r6,r7,r8,lr}
    0x207258: 0xebfff616,  # bl 0x204ab8 (validate SDP record; returns 0x12 on error)
    0x207264: 0xe3a04012,  # mov r4, #0x12
    0x207274: 0xeb01cbac,  # bl 0x27a12c (lock stack mutex)
    0x207290: 0xebff15ab,  # bl 0x1cc944 (list contains check)
    0x2072b4: 0xebff1585,  # bl 0x1cc8d0 (list insert at +0x1bb184)
    0x207330: 0xebfff604,  # bl 0x204b48
    0x207334: 0xebfff5c1,  # bl 0x204a40
    0x207340: 0xebff5060,  # bl 0x1db4c8 (queue EIR refresh)
    0x207344: 0xeb01cb55,  # bl 0x27a0a0 (unlock stack mutex)

    # BlueSDK RFCOMM public API (rfcomm.c, shifted -0x18 from MU1440, -0x180 from MU1316)
    0x277074: 0xe92d4070,  # RF_MaxPayload (tx_capacity)
    0x2770b0: 0xe5d5305c,  # RF_MaxPayload verifies the connected channel state
    0x2770b4: 0xe3530001,
    0x27715c: 0xe92d4070,  # RF_Credit (add_credit)
    0x2771dc: 0xebfe2f15,  # RF_Credit -> bl 0x202e38
    0x2771f8: 0xe92d41f0,  # RF_Send (send)
    0x2772f4: 0xebfd5575,  # RF_Send -> bl 0x1cc8d0 (queue packet)
    0x277324: 0xe3a04002,  # RF_Send -> mov r4, #2 (RF_RC_QUEUED)
    0x277328: 0xebfe2df5,  # RF_Send -> bl 0x202b04
    0x27733c: 0xe92d4070,  # RF_Accept (accept: channel, bool accept)
    0x277378: 0xe3530003,  # RF_Accept -> cmp r3, #3 (channel->state == 3)
    0x277388: 0xe3a00073,  # RF_Accept -> mov r0, #0x73 (UA accept)
    0x277394: 0xebfe50cc,  # RF_Accept -> queue UA
    0x277398: 0xe3500002,  # return 2 advances accepted channel state
    0x2773c8: 0xe3a0001f,  # RF_Accept -> mov r0, #0x1f (DM reject)
    0x2773f8: 0xe92d4070,  # RF_Disconnect (disconnect)
    0x2774ac: 0xebfe2f81,  # RF_Disconnect -> bl 0x2032b8
    0x2779b4: 0xe92d4070,  # RF_Deregister (deregister_server)
    0x277a04: 0xebfe322c,  # RF_Deregister -> bl 0x2042bc
    0x277a18: 0xe92d4070,  # RF_Register (register_server)
    0x277a88: 0xebfe2ec6,  # RF_Register -> bl 0x2035a8

    # RFCOMM callback for data (event 5) and queued packet completion (event 6).
    0x203d08: 0xea00003b,  # event 5 dispatch branch
    0x203d0c: 0xea00005a,  # event 6 dispatch branch
    0x203d3c: 0xe28d1018,  # form event pointer before the predecrement store
    0x203d44: 0xe1cd70ba,  # strh r7, [sp, #0x0a] -> event status at +2
    0x203d4c: 0xe5616010,  # strb r6, [r1, #-0x10]! -> event base sp+8
    0x203d50: 0xe12fff33,  # callback(channel, event)
    0x203dcc: 0xe5d5205d,  # RFCOMM channel's mux index for connection events
    0x203e2c: 0xe58d3014,  # data pointer at event +0x0c
    0x203e38: 0xe1cd31b0,  # strh r3, [sp, #0x10] -> length at event +8
    0x203ea0: 0xe58d3014,  # completed packet pointer at event +0x0c
    0x2482ac: 0xe594100c,  # factory HFP connection callback reads the peer pointer
    0x2482c0: 0xe5851f30,  # and stores that peer for the active connection
    0x248454: 0xeb00bb40,  # factory HFP data callback issues RF_Credit

    # BluetoothServices::startBtStack (0x11e9b0) post-SDK-init hook & EIR builder hook
    0x11e9b0: 0xe92d4ff0,  # BluetoothServices::startBtStack entry
    0x11ec60: 0xe5d53764,  # ldrb r3, [r5, #0x764] (startBtStack convergence point; resume 0x11ec64)
    **EIR_WORDS,
    **PEER_SECURITY_WORDS,
    **EVM_WORDS,
    **ME_LOCAL_BDADDR_WORDS,
    **BDC_LIST_WORDS,
}


def main():
    if len(sys.argv) < 2:
        print(f'Configured {len(PROVEN_WORDS)} proven P0916 btstack instruction assertions.')
        print('Pass <MU0916-appimg>/eso/bin/apps/btstack to verify binary.')
        return

    path = Path(sys.argv[1])
    ctx = load_view(path)
    image = ctx['e']
    arm = ctx['arm']
    assert sha256(image.data).hexdigest() == EXPECTED_BTSTACK_SHA

    for addr, expected in PROVEN_WORDS.items():
        actual = image.word(addr)
        assert actual == expected, f'{addr:#x}: actual {actual:#x} != expected {expected:#x}'
    print(f'Verified {len(PROVEN_WORDS)} P0916 btstack instructions (owner+0x1a4, OPP, SDP, RFCOMM, startBtStack/EIR hooks).')

    if '--dump' in sys.argv[2:]:
        for label, start, end in (
            ('SDP_RemoveRecord .. SDP_AddRecord', 0x2071c4, 0x207350),
            ('BlueSDK RFCOMM public API (rfcomm.c)', 0x277074, 0x277aa0),
        ):
            print(f'\n=== {label}: {start:#x} .. {end:#x} ===')
            for pc in range(start, end, 4):
                w = image.word(pc)
                op = arm(pc)
                print(f'{pc:#x} {w:08x} {op}')


if __name__ == '__main__':
    main()
