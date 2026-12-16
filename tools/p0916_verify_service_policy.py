from hashlib import sha256
import sys

from p0916_arm_calls import Exec, imm12, signed


def verify_call(image, address, target):
    word = image.word(address)
    assert word >> 24 == 0xeb, hex(address)
    assert address + 8 + (signed(word & 0xffffff, 24) << 2) == target, hex(address)


def verify_immediate(image, address, instruction, operand):
    word = image.word(address)
    assert word & 0xfffff000 == instruction and imm12(word & 0xfff) == operand, hex(address)


def verify_pic_string(image, address, text):
    word = image.word(address)
    assert word & 0xffff0000 == 0xe59f0000, hex(address)
    literal = image.word(address + 8 + (word & 0xfff))
    location = (image.sections['.got'][3] + literal) & 0xffffffff
    assert image.at(location, len(text) + 1) == text.encode('ascii') + b'\0'


bluetooth, btstack = (Exec(path) for path in sys.argv[1:])
assert sha256(bluetooth.data).hexdigest() == '65203085baf9ea686c2ebb6633b6524146bb7d830ef746a425cbc6693e9bd56f'
assert sha256(btstack.data).hexdigest() == '7e9b8253a9f55a68c01f2562e6fe696d8ef76c2e3fb991cc2534ea2c3791c296'

# The string initialization and both readers address the same iapEnabled property.
verify_pic_string(bluetooth, 0x148d0c, 'iapEnabled')
verify_pic_string(bluetooth, 0x1562dc, 'bluetooth.enableIap')
verify_immediate(bluetooth, 0x148ccc, 0xe2843000, 0x1a8)
assert bluetooth.word(0x148cfc) == 0xe58d304c
assert bluetooth.word(0x148d1c) == 0xe59d004c
verify_call(bluetooth, 0x148d40, 0x21f84c)
verify_call(bluetooth, 0x149188, 0x1562d0)
assert bluetooth.word(0x149198) == 0xe58d0070
assert bluetooth.word(0x149224) == 0xe59d1070
assert bluetooth.word(0x149230) == 0xe59d004c
verify_call(bluetooth, 0x149234, 0x21f8cc)
verify_immediate(bluetooth, 0x1480b4, 0xe2800000, 0x1a8)
verify_immediate(bluetooth, 0x123e7c, 0xe3510000, 0x40000000)
verify_call(bluetooth, 0x123f60, 0x1480b4)
verify_call(bluetooth, 0x122fdc, 0x1480b4)
verify_immediate(bluetooth, 0x122ffc, 0xe3a01000, 0x4000)
assert bluetooth.word(0x123000) == 0xe5dd2010
verify_call(bluetooth, 0x123004, 0x118750)

# Compare the outgoing service call with the stock btstack receiver vtable.
verify_call(bluetooth, 0x1187dc, 0x1ebb3c)
assert bluetooth.word(0x1187d0) == 0xe1a01007
assert bluetooth.word(0x1ebba8) == 0xe1a01007
assert bluetooth.word(0x1ebbcc) == 0xe59cc050
assert bluetooth.word(0x1ebbd0) == 0xe12fff3c
owner_vtable = next(address for name, address, *_ in btstack.symbol_table(btstack.sections['.dynsym'])
                    if name == '_ZTVN7btstack17BluetoothServicesE')
assert btstack.word(owner_vtable + 8 + 0x50) == 0x11f820
print('Verified iapEnabled property, both caller constants and matching service vtable slots.')
