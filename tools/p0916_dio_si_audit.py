"""Verify P0916 dio_manager and smartphone_integrator wireless integration anchors.

Usage:
    py -3.12 tools/p0916_dio_si_audit.py <MU0916-appimg> [--dump]
"""

from hashlib import sha256
from pathlib import Path
import struct
import sys

from p0916_arm_view import load_view

EXPECTED_DIO_SHA = '4f07e8dd683a226e033d61dcb5e525ebd3565d28c1da6f539bf6d1fc569c9b63'
EXPECTED_SI_SHA = 'c891f8bc467ca9a433f6c262d4ce68ef9e9e3a21a01fd65bdc50bc5dae0235bf'

DIO_PROVEN_WORDS = {
    # Controller init CDIOManager allocation & ctor (MU1316 0x171c10 -> P0916 0x1731d8)
    0x1731d8: 0xe92d45f0,  # push {r4-r8,r10,lr}
    0x173200: 0xe3a00d16,  # mov r0, #0x580 (CDIOManager size in P0916 = 0x580, vs MU1316 0x2f0)
    0x17320c: 0xebfe7c6f,  # bl 0x1123d0 (_ZnwjRKSt9nothrow_t), MANAGER_NEW_RETURN = 0x173210
    0x173218: 0xebffa0d3,  # bl 0x15b56c (CDIOManager::CDIOManager)
    0x173220: 0xe5848038,  # str r8, [r4, #0x38] (controller + 0x38)
    0x173228: 0xe3a00070,  # mov r0, #0x70
    0x173230: 0xebfe7c66,  # bl 0x1123d0 (_ZnwjRKSt9nothrow_t), NEXT_NEW_RETURN = 0x173234

    # CProcessHandler kill seam (MU1316 0x1472e8 -> P0916 0x147c50)
    0x147c50: 0xe3580000,  # cmp r8, #0
    0x147c58: 0x13a0100f,  # movne r1, #15 (SIGTERM)
    0x147c5c: 0x03a01009,  # moveq r1, #9 (SIGKILL)
    0x147c60: 0xebff2bc0,  # bl 0x112b68 (kill), return address = 0x147c64

    # AirPlay setup & CFObjectSetPropertyCString / AirPlayReceiverServerSetDelegate
    0x15d954: 0xebfed2b8,  # bl 0x11243c (AirPlayReceiverServerCreate), return = 0x15d958
    0x15d9b8: 0xebfed2b4,  # bl 0x112490 (CFObjectSetPropertyCString "interfaceName"="carplay0"), return = 0x15d9bc (P0916_DIO_IFACE_RET)
    0x15d9c0: 0xe5913244,  # ldr r3, [r1, #0x244] (manager->model_override at +0x244)
    0x15da14: 0xebfed29d,  # bl 0x112490 (CFObjectSetPropertyCString "model"="AirPlayGeneric1,1"), return = 0x15da18
    0x15db00: 0xebfed283,  # bl 0x112514 (AirPlayReceiverServerSetDelegate), return = 0x15db04

    # CopyProperty synchronization & handoff (MU1316 +0x190/+0x1f0 -> P0916 +0x1d8/+0x234)
    0x159b98: 0xe92d43f0,  # CDIOManager::s_serverCopyPropertyCallback entry
    0x159c00: 0xebfffb55,  # bl 0x15895c (wait_wrapper)
    0x159c18: 0x15943238,  # ldrne r3, [r4, #0x238] (property error slot)
    0x159c1c: 0xe5944234,  # ldr r4, [r4, #0x234] (property value slot)
    0x15895c: 0xe2800f76,  # add r0, r0, #0x1d8 (signal object at manager + 0x1d8)
    0x158964: 0xea007c49,  # b 0x177a90 (wait_entry)
    0x158778: 0xe92d40f0,  # CDIOManager::restartMDNSD entry (spawns mdnsd via CBonjourController)
    0x158968: 0xe92d40f0,  # StartAirPlay event enqueue (MU1316 0x157460 -> P0916 0x158968)
    0x161d4c: 0xe5840234,  # str r0, [r4, #0x234] (worker stores property result)
    0x161d50: 0xe2840f76,  # add r0, r4, #0x1d8 (signal object)
    0x161d5c: 0xea00570c,  # b 0x177994 (signal_entry)
    0x177994: 0xe92d40f0,  # signal_entry (mutex at signal + 0x10 = manager + 0x1e8)
    0x177a90: 0xe92d4ff0,  # wait_entry (flag at signal + 0x01 = manager + 0x1d9)

    # CDIOManager vtable & destructor
    0x1a5290: 0x0015cd08,  # DIO_MANAGER_VPTR (_ZTVN3dio11CDIOManagerE + 8) -> DIO_MANAGER_DTOR (0x15cd08)
    0x15ce7c: 0xe5940234,  # dtor loads [r4, #0x234] before CFRelease
    0x15ce94: 0xe5843234,  # dtor zeroes [r4, #0x234]

    # Stage 6B-2 SI-managed dio_manager CSIService, CAirPlayStatusEventProxy & CDSICarplayImpl::startService
    0x1668fc: 0xe5913000,  # CSIService::initService entry
    0x1669a4: 0xebfeadd8,  # bl 0x11210c (_ZN4util20SharedPtrDefaultBaseaSERKS0_), return = 0x1669a8
    0x1669b8: 0xebffc76e,  # bl 0x158778 (CDIOManager::restartMDNSD)
    0x167adc: 0xe92d4ff0,  # CSIService::setupService entry (checks bridgeType == 1)
    0x1666b0: 0xe92d41f0,  # CSIService::onEvent_notify entry
    0x165f18: 0xe92d40f0,  # CSIService::sendServiceState
    0x12a9c0: 0xe92d4070,  # CAirPlayStatusEventProxy::ctor(proxy, listenerId)
    0x12a920: 0xe92d4070,  # CAirPlayStatusEventProxy::notify(proxy, event)
    0x12a950: 0xe59f3024,  # CAirPlayStatusEventProxy::dtor(proxy)
    0x16bd88: 0xe5913000,  # CDSICarplayImpl::startService entry
    0x16bfa4: 0xebffb26f,  # bl 0x158968 (StartAirPlay)

    # CIpodAP2PPSService / CPPSServiceJobProxy start & stop anchors
    0x11f5e0: 0xe92d4010,  # CPPSServiceJobProxy::stop entry
    0x11f600: 0xe92d41f0,  # CPPSServiceJobProxy::start entry
    0x156dd8: 0xe59f3070,  # CDIOManager::notifyiAP2DeviceDisconnected entry
    0x156e60: 0xe59f30c8,  # CDIOManager::notifyiAP2DeviceConnected entry
}

SI_PROVEN_WORDS = {
    # Stage 1 & 2 hook prologues in P0916 smartphone_integrator
    0x1806d8: 0xe92d4ff0,  # MediaConnectorHandler_prepare (MU1316 0x1800b0 -> P0916 0x1806d8)
    0x1806dc: 0xe5906028,  # ldr r6, [r0, #0x28]
    0x180238: 0xe92d4ff0,  # MediaConnectorHandler_cleanup (MU1316 0x17fc48 -> P0916 0x180238)
    0x18023c: 0xe5906028,  # ldr r6, [r0, #0x28]
    0x1308ac: 0xe92d4010,  # FakeConnectDevice::execute (MU1316 0x128dbc -> P0916 0x1308ac)
    0x1308b4: 0xe5900008,  # ldr r0, [r0, #0x8]
    0x130c60: 0xe59f302c,  # FakeConnectDevice deleting dtor (MU1316 0x129050 -> P0916 0x130c60)
    0x169a20: 0xe3510000,  # Stage 2 carplay_device hook (MU1316 0x169518 -> P0916 0x169a20)

    # FakeConnectDevice vtable (_ZTVN10smartphone40CControllerInternalJob_FakeConnectDeviceE = 0x1c0878)
    0x1c0880: 0x00130c9c,  # D1 destructor
    0x1c0884: 0x00130c60,  # D0 deleting destructor
    0x1c0888: 0x001308ac,  # execute (job dispatch)

    # Stage 6B-2 smartphone_integrator graft patch sites & ActiveObject/HMI helpers
    0x163494: 0xebff7136,  # main+0x4c: bl 0x13f974 (after sigprocmask)
    0x163528: 0xebfec59a,  # main: bl 0x114b98 (_ZN8servmngt4initEiPPKc, strictly after 0x1636e4 CU overwrite)
    0x13f974: 0xe92d4010,  # stock getpid helper
    0x18c5e0: 0xebfe2007,  # CProcessHandling: bl 0x114604 (_ZN4osal10ProcessTNG5startEv)
    0x18076c: 0xea00007b,  # prepare CarPlay switch branch: b 0x180960
    0x18080c: 0xe1a00005,  # prepare non-OTG fast path (calls checkRunningJob)
    0x1802e0: 0xea000007,  # cleanup CarPlay switch branch: b 0x180304
    0x1803d0: 0xe35a0000,  # cleanup portResetNeeded test
    0x1803d8: 0xe1a00004,  # cleanup non-OTG fast path: mov r0, r4
    0x1803dc: 0xe3a01001,  # cleanup non-OTG fast path: mov r1, #1
    0x1803e0: 0xebfffd54,  # cleanup non-OTG fast path: bl checkRunningJob
    0x17f938: 0xe92d47f0,  # MediaConnectorHandler::checkRunningJob
    0x16f828: 0xe92d47f0,  # CSmartphoneIntegratorDataProxy::insertPresentDevice
    0x17ca28: 0xebffcb7e,  # CDeviceDetection unique USB caller: bl insertPresentDevice
    0x16a158: 0xe59021d0,  # CSmartphoneIntegratorDataProxy::removePresentDevice
    0x16a15c: 0xe92d41f0,  # removePresentDevice resume after ldr r2, [r0, #0x1d0]
    0x184240: 0xe92d4ff0,  # CDSISmartphoneIntegrationImpl::updateDiscoveredDevices
    0x166a00: 0xe92d41f0,  # CSmartphoneIntegratorController::connect
    0x1656c0: 0xe92d4070,  # CSmartphoneIntegratorController::onEvent_deviceRemoved
    0x14178c: 0xe92d4070,  # ActiveObject job enqueue
    0x140430: 0xe3a00000,  # ActiveObjectEvent vptr[3]
    0x183d9c: 0xe92d4ff0,  # CDSISmartphoneIntegrationImpl::updateDeviceConnectionState
    0x1883f0: 0xebffee69,  # SERVICESTATE_SETUP_COMPLETED -> bl 0x183d9c
    0x188ee4: 0xe5963060,  # CSIStateRunning::onJob_connect ldr r3, [r6, #0x60] (dataProxy)
    0x188ee8: 0xe5936498,  # ldr r6, [r3, #0x498] (activeDeviceId)
    0x188eec: 0xe1560005,  # cmp r6, r5 (requested deviceID)
    0x188ef4: 0xe5930488,  # ldr r0, [r3, #0x488] (activeApp)
    0x188ef8: 0xe1500007,  # cmp r0, r7 (requested app)
    0x188efc: 0x0a000075,  # beq 0x1890d8 (same-device same-app handler)
    0x188f80: 0xe28ddf41,  # onJob_connect epilogue: add sp, sp, #0x104
    0x188f84: 0xe8bd8ff0,  # onJob_connect epilogue: pop {r4-r11, pc}
    0x1890d8: 0xe5d334e4,  # same-device handler: ldrb r3, [r3, #0x4e4] (internalRestartOngoing)
    0x1890dc: 0xe3530000,  # cmp r3, #0
    0x15e6fc: 0xe3a02003,  # util::UnicodeString8 UTF-8 encoding=3 in stock USB SDeviceInfo
    0x18138c: 0xebff8f39,  # bl 0x165078 (HMI disconnectDevice unique external caller)
    0x183c74: 0xebff8b61,  # bl 0x166a00 (HMI connectDevice unique external caller)
    0x165894: 0xeb000ddf,  # bl 0x169018 (onEvent_restartRequest hasDeviceFlag(DEACTIVATED))
    0x165898: 0xe3500000,  # cmp r0, #0
    0x1658a0: 0x05c435ec,  # strbeq r3, [r4, #0x5ec] (internalRestartOngoing = 1)
}


def main():
    if len(sys.argv) < 2:
        print(f'Configured {len(DIO_PROVEN_WORDS)} dio_manager and {len(SI_PROVEN_WORDS)} smartphone_integrator assertions.')
        return

    app = Path(sys.argv[1])
    dio = load_view(app / 'eso/bin/apps/dio_manager')['e']
    si = load_view(app / 'eso/bin/apps/smartphone_integrator')['e']

    assert sha256(dio.data).hexdigest() == EXPECTED_DIO_SHA
    assert sha256(si.data).hexdigest() == EXPECTED_SI_SHA

    for addr, expected in DIO_PROVEN_WORDS.items():
        actual = dio.word(addr)
        assert actual == expected, f'dio_manager {addr:#x}: actual {actual:#x} != expected {expected:#x}'

    for addr, expected in SI_PROVEN_WORDS.items():
        actual = si.word(addr)
        assert actual == expected, f'smartphone_integrator {addr:#x}: actual {actual:#x} != expected {expected:#x}'

    print(f'Verified {len(DIO_PROVEN_WORDS)} dio_manager and {len(SI_PROVEN_WORDS)} smartphone_integrator P0916 anchors.')


if __name__ == '__main__':
    main()
