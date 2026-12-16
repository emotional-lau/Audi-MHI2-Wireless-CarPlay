"""Check the target-specific layout and error paths used by the RFCOMM probe."""

import argparse
from hashlib import sha256
from pathlib import Path
import struct

from p0916_arm_calls import Exec
from p0916_btstack_rfcomm_sdp_audit import EXPECTED_BTSTACK_SHA, PROVEN_WORDS


# These checks supplement the imported entry-point audit with instructions
# at the sites that access the storage or determine ownership on failure.
FIELDS_AND_FAILURE_PATHS = {
    0x277a2c: 0xe5943008,  # descriptor callback at +0x08
    0x277a40: 0xe1d420bc,  # descriptor MTU at +0x0c
    0x277a6c: 0xe5c4608b,  # low initial-credit byte stored at +0x8b
    0x2035ac: 0xe5d15000,  # requested server-channel byte is read through r1
    0x2035b8: 0xe3550000,  # requesting channel zero selects automatic assignment
    0x2035d4: 0xe3a07006,  # automatic search starts at channel 6
    0x203618: 0x05ca7000,  # assigned channel stored through original r1
    0x204308: 0x03a00001,  # descriptor absent from RFCOMM list returns 1
    0x204318: 0x13a0000b,  # descriptor still in use returns 11
    0x2481f4: 0xe5d13000,  # stock HFP callback reads event code from r1+0
    0x2483dc: 0xe1a0000b,  # stock HFP forwards original descriptor on reject
    0x2483e0: 0xe3a01000,  # accept flag 0 rejects the request
    0x2483e4: 0xeb00bbd4,  # stock reject calls 0x27733c
    0x2072d0: 0xe5852010,  # SDP SDK flags storage at +0x10
    0x2072d8: 0xe5852014,  # SDP SDK handle storage at +0x14
    0x2072ec: 0xe5d53008,  # attribute count byte at +0x08
    0x207300: 0xe5850018,  # SDP SDK writes a full word at +0x18
    0x207308: 0xe595200c,  # attribute pointer at +0x0c
    0x20730c: 0xe0843084,  # attribute stride multiplication before addition
    0x207318: 0xe0823103,
    0x207320: 0xe1c310b8,  # clear attribute halfword at +0x08
    0x20733c: 0x1affffd7,  # on refresh error returns without undoing the list insert
    0x207200: 0x03a04001,  # absent SDP record returns 1
    0x207230: 0x1afffff4,  # refresh failure after unlink does not reinsert the record
    0x204a7c: 0x03a00001,  # missing built-in refresh record returns 1
    0x1dd24c: 0xe92d47f0,  # ME_ForceDisconnectLinkWithReason prologue
    0x1dd250: 0xe1a07002,  # mov r7, r2 (reason)
    0x1dd258: 0xe1a08003,  # mov r8, r3 (force)
    0x1dd25c: 0xe1a06000,  # mov r6, r0 (handler)
    0x1dd260: 0xe1a05001,  # mov r5, r1 (BtRemoteDevice*)
    0x1dd264: 0xeb0273b0,  # bl OS_LockStack
    0x13a2e0: 0xeb028bd9,  # stock caller 1 bl ME_ForceDisconnectLinkWithReason
    0x140910: 0xeb02724d,  # stock caller 2 bl ME_ForceDisconnectLinkWithReason
    0x243574: 0xe92d47f0,  # CMGR_RegisterHandler prologue
    0x2435d8: 0xe3a0207c,  # sizeof(CmgrHandler) == 0x7c
    0x2435fc: 0xe5856008,  # handler callback stored at +0x08
    0x243248: 0xe92d4070,  # CMGR_DeregisterHandler prologue
    0x243260: 0xeb00dbb1,  # bl OS_LockStack
    0x24352c: 0xe3510000,  # CMGR_CreateDataLink prologue
    0x243554: 0xe3a03020,  # BR/EDR address type 0x20
    0x243560: 0xebffffe2,  # bl 0x2434f0
    0x243160: 0xe92d4070,  # CMGR_RemoveDataLink prologue
    0x243178: 0xeb00dbeb,  # bl OS_LockStack
    0x242670: 0xe92d4010,  # CMGR_GetRemoteDevice prologue
    0x24268c: 0x1594300c,  # ldrne r3, [r4, #0xc] (bdcLink)
    0x242690: 0x1593402c,  # ldrne r4, [r3, #0x2c] (remDev)
    0x1da914: 0xe92d45f0,  # ME_FindDevice prologue
    0x1da928: 0xeb027dff,  # bl OS_LockStack
    0x1da984: 0xe2881011,  # add r1, r8, #0x11 (BtDeviceContext + 0x11 BD_ADDR)
    0x1d0c08: 0xe92d4070,  # SDP_Query prologue
    0x1d0c20: 0xeb02a541,  # bl OS_LockStack
    0x1d0230: 0xe5948030,  # SdpQueryToken results at +0x30
    0x1d023c: 0xe1d473b4,  # SdpQueryToken rLen at +0x34
    0x2774c4: 0xe92d47f0,  # RF_OpenClientChannel prologue
    0x2774fc: 0xe5952008,  # RfChannel callback at +0x08
    0x277514: 0xe1d520bc,  # RfChannel max_frame_size at +0x0c
    0x277540: 0xeb000af9,  # bl OS_LockStack
}


def verify(path):
    image = Exec(path)
    if sha256(image.data).hexdigest() != EXPECTED_BTSTACK_SHA:
        raise ValueError('btstack does not match the audited MU0916 SHA-256')
    if struct.unpack_from('<H', image.data, 16)[0] != 2:
        raise ValueError('expected P0916 fixed-address ET_EXEC input')

    checks = PROVEN_WORDS | FIELDS_AND_FAILURE_PATHS
    for address, expected in checks.items():
        actual = image.word(address)
        if not image.in_exec(address) or actual != expected:
            raise ValueError(f'{address:#x}: expected {expected:#x}, found {actual!r}')
    print(f'Verified {len(checks)} P0916 RFCOMM/SDP instruction sites, including layout and rollback paths.', flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('btstack', type=Path)
    verify(parser.parse_args().btstack)
