"""Verify P0916 libairplay.so (AirPlay 210.81) fingerprint table and callsite offsets.

Usage:
    py -3.12 tools/p0916_airplay210_audit.py <MU0916-appimg>/eso/lib/libairplay.so
"""

from hashlib import sha256
from pathlib import Path
import struct
import sys

from p0916_arm_view import load_view

EXPECTED_AIRPLAY_SHA = '193a4fd9101ec2aa05e7159cfa307b96500810d379ca74a194f172adc13a46b5'

# Exact 1-to-1 mapping from MU1316 cp210_fingerprints to P0916 libairplay.so:
MU1316_TO_P0916 = [
    (0x6c324, 0x667b4, 'HTTPServerCreate', bytes.fromhex('f0452de90cd04de20140a0e100a0a0e1')),
    (0x302e0, 0x2d080, '_AirPlayHTTPServer_handleRequest (slots[9])', bytes.fromhex('f04f2de91c3002e3a1df4de2202002e3')),
    (0x6a3cc, 0x6485c, 'HTTPMessageReadMessage', bytes.fromhex('f0412de9986002e30140a0e10050a0e1')),
    (0x7d208, 0x775f8, 'SocketWriteData', bytes.fromhex('f0412de90260a0e1002092e50050a0e1')),
    (0x6b9a4, 0x65e34, 'HTTPConnectionSendResponse', bytes.fromhex('f04f2de9c0b090e514d04de2f0319fe5')),
    (0x2ebc4, 0x2b964, '_AirPlayHTTPServer_openConnection (slots[6])', bytes.fromhex('f0402de9084090e59c519fe514d04de2')),
    (0x272b8, 0x24058, 'AirPlayReceiverSessionSetup', bytes.fromhex('f04f2de9028b2ded008050e243df4de2')),
    (0x26b60, 0x23868, 'AirPlayReceiverSessionTeardown', bytes.fromhex('f04f2de9028b2ded006050e244d04de2')),
    (0x26f9c, 0x23d40, 'AirPlayReceiverSessionControl', bytes.fromhex('f04f2de94cd04de234708de224a08de2')),
    (0x25278, 0x21f80, 'AirPlayCopyServerInfo', bytes.fromhex('f04f2de9028b2ded306a9fe5308a9fe5')),
    (0x6a1d0, 0x64660, 'HTTPMessageSetBody', bytes.fromhex('30402de90cd04de20040a0e104008de2')),
    (0x2a9d8, 0x27778, 'AirPlayReceiverSessionScreen_SetSecurityInfo', bytes.fromhex('70402de9e431d0e5bc409fe510d04de2')),
    (0x2b154, 0x27ef4, 'AirPlayReceiverSessionScreen_ProcessFrames', bytes.fromhex('f04f2de9dcd04de20060a0e10100a0e1')),
    (0x261c4, 0x22ecc, 'AirPlayReceiverSessionStart', bytes.fromhex('f04f2de9ec149fe584d04de2e8649fe5')),
    (0x23948, 0x20650, 'AirPlayReceiverServerControl', bytes.fromhex('f04f2de90040a0e15fde4de260339fe5')),
    (0x7dbac, 0x77f9c, 'SocketRecvFrom', bytes.fromhex('f04f2de94bdf4de20360a0e10040a0e1')),
    (0x7da2c, 0x77e1c, 'NetSocket_Wait', bytes.fromhex('f84f2de9006050e20190a0e128a09de5')),
    (0x69b50, 0x63fe0, 'HTTPClientCreateWithSocket', bytes.fromhex('1c3090e5f0402de9000053e394639fe5')),
    (0x31764, 0x2e504, '_AirPlayHTTPServer_closeConnection (slots[7])', bytes.fromhex('0c309fe50c209fe503308fe0020093e7')),
    (0x220d0, 0x1edd8, 'RTPJitterBufferInit', bytes.fromhex('f04f2de964419fe564719fe504d04de2')),
    (0x201e4, 0x1ceec, 'APSMFiPlatform_CreateSignature', bytes.fromhex('04402de50140a0e110c080e20f00b4e8')),
    (0x6c094, 0x66524, 'HTTPServerSetDispatchQueue', bytes.fromhex('70402de9005051e20040a0e10700000a')),
    (0x20d24, 0x1da2c, 'AirPlayGetFeatures', bytes.fromhex('68009fe500c0a0e364209fe50c10a0e1')),
]

MFI_SIGNER_ENTRY = 0x6d4a8
MFI_SIGNER_WORDS = {
    0x6d4fc: 0xe3570014,  # cmp r7, #20 (length copied from r1)
    0x6d500: 0x1a000048,  # branch to the unsupported-length result
    0x6d5ec: 0x05897000,  # on success store signature through argument 3
    0x6d5f0: 0x058a6000,  # on success store length through argument 4
    0x390d4: 0xe3a01014,  # factory caller supplies a 20-byte digest
}


def verify_signer_abi(ctx):
    symbol = 'APSMFiPlatform_CreateSignature'
    image = ctx['e']
    entries = [
        value for name, value, _, info, section in ctx['symbols']
        if name == symbol and section and info & 15 == 2
    ]
    if entries != [MFI_SIGNER_ENTRY]:
        raise ValueError('unexpected P0916 MFi signer export')
    for address, word in MFI_SIGNER_WORDS.items():
        if image.word(address) != word:
            raise ValueError(f'P0916 MFi signer fingerprint mismatch at {address:#x}')
    calls = [target for address, target, _ in image.a32_calls() if address == 0x390e0]
    if len(calls) != 1 or ctx['slots'].get(calls[0]) != symbol:
        raise ValueError('unexpected P0916 MFi signer call')


def main():
    if len(sys.argv) < 2:
        print(f'Configured {len(MU1316_TO_P0916)} P0916 libairplay.so 210.81 fingerprints.')
        return

    path = Path(sys.argv[1])
    ctx = load_view(path)
    image = ctx['e']
    arm = ctx['arm']
    digest = sha256(image.data).hexdigest()
    print('libairplay.so sha256:', digest)
    assert digest == EXPECTED_AIRPLAY_SHA

    for mu1316_rva, p0916_rva, name, expected_bytes in MU1316_TO_P0916:
        actual = struct.pack('<4I', *(image.word(p0916_rva + i * 4) for i in range(4)))
        assert actual == expected_bytes, f'{name} at {p0916_rva:#x}: {actual.hex()} != {expected_bytes.hex()}'

    # Verify TXTRecordSetValue("srcvers", 6, "210.81") callsite at 0x1ded0 (return address 0x1ded4)
    assert image.word(0x1dec4) == 0xe3a02006  # mov r2, #6
    assert image.word(0x1ded0) == 0xebffe568  # bl 0x17478 (TXTRecordSetValue)
    assert image.word(0x1ded4) == 0xe2506000  # subs r6, r0, #0 (return address checked by cp210_callsite)
    print(f'Verified {len(MU1316_TO_P0916)} P0916 libairplay.so 210.81 fingerprints and TXTRecordSetValue callsite (0x1ded4).')
    verify_signer_abi(ctx)
    print('Verified the P0916 MFi signer export, 20-byte digest guard and signature output arguments.')

    if '--dump' in sys.argv[2:]:
        print('\n=== Disassembly around P0916 TXTRecordSetValue("srcvers", 6, "210.81") callsite (0x1de90..0x1df00) ===')
        for pc in range(0x1de90, 0x1df00, 4):
            print(f'{pc:#x} {image.word(pc):08x} {arm(pc)}')


if __name__ == '__main__':
    main()
