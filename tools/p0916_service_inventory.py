from hashlib import sha256
import sys

from p0916_arm_view import load_view
from p0916_dispatch_fixture import ADDRESSBOOK_MATCHER, MATCHER, Fixture


context = load_view(sys.argv[1])
image = context['e']
assert sha256(image.data).hexdigest() == '7e9b8253a9f55a68c01f2562e6fe696d8ef76c2e3fb991cc2534ea2c3791c296'
decode = context['arm']
got = image.sections['.got'][3]
relocations = {addr: (kind, name) for _, _, addr, kind, name in image.imports()}
symbols = {name: (value, size) for name, value, size, _, _ in context['symbols']}

if sys.argv[2] == '--window':
    ranges = [tuple(int(value, 16) for value in pair.split(':')) for pair in sys.argv[3:]]
    for first, last in ranges:
        print(f'{first:#x} through {last:#x}')
        for pc in range(first, last, 4):
            print(f'{pc:#x} {image.word(pc):08x} {decode(pc)}')
elif sys.argv[2] == '--slots':
    for value in sys.argv[3:]:
        offset = int(value, 16)
        location = got + offset
        word = image.word(location)
        rel = relocations.get(location)
        label = rel[1] if rel else ''
        print(f'GOT {offset:#x}: {word:#x} {rel} definition={symbols.get(label)}')
elif sys.argv[2] == '--virtual':
    for value in sys.argv[3:]:
        offset, adjustment = (int(part, 16) for part in value.split(':'))
        name = relocations[got + offset][1]
        start, size = symbols[name]
        assert adjustment + 0x34 <= size
        address = start + adjustment
        print(f'{name} address point={address:#x}')
        for offset in (0, 4, 0x14, 0x30):
            method = image.word(address + offset)
            print(f'  +{offset:#x} = {method:#x} {context["near"](method)}')
elif sys.argv[2] == '--verify':
    # Each tuple records the constructor evidence for the base pointer, type and vtable.
    classes = (
        ('MAP', 0x20, 0x1997e4, 0x199800, 0xe5858018, 0xbb8, 0xa0, MATCHER),
        ('PBAP', 0x100, 0x1bfb18, 0x1bfb1c, 0xe5879028, 0xccc, 0xbc, ADDRESSBOOK_MATCHER),
        ('OPP', 0x400, 0x1b5af4, 0x1b5afc, 0xe584c014, 0x900, 0x40, MATCHER),
        ('HFP', 0x1, 0x18fae8, 0x18faec, 0xe5843024, 0xcb0, 0xd8, MATCHER),
        ('SIM Access', 0x2, 0x12e914, 0x12e91c, 0xe5802004, 0xb74, 0x8, MATCHER),
        ('A2DP Sink', 0x8, 0x1540cc, 0x1540d4, 0xe5840004, 0xc0c, 0x8, MATCHER),
    )
    resolved = []
    for name, type_id, load, store, store_word, slot, adjustment, matcher in classes:
        mov = image.word(load)
        assert mov & 0xffff0000 == 0xe3a00000
        assert context['imm12'](mov & 0xfff) == type_id
        assert (store_word >> 12) & 15 == (mov >> 12) & 15
        assert image.word(store) == store_word
        kind, vtable_name = relocations[got + slot]
        assert kind == 21
        vtable, size = symbols[vtable_name]
        assert adjustment + 0x34 <= size
        assert image.word(vtable + adjustment + 0x30) == matcher
        print(f'{name}: type={type_id:#x}, matcher={matcher:#x}, {vtable_name}')
        resolved.append((type_id, matcher))

    calls = {pc: destination for pc, destination, _ in image.a32_calls(tails=True)}
    inserts = (0x12c824, 0x12c854, 0x12c884, 0x12c8b0, 0x12c8dc, 0x12c908, 0x12c934, 0x12c958, 0x12c96c)
    assert tuple(pc for pc, target in calls.items() if target == 0x11d1e0) == inserts
    for pc, destination in ((0x12c80c, 0x199780), (0x12c83c, 0x199780),
                            (0x12c868, 0x1bfab0), (0x12c898, 0x1bfab0), (0x12c8c4, 0x1b5ac0),
                            (0x12c8f0, 0x18fa50), (0x12c91c, 0x18fa50), (0x12c948, 0x12e8e8),
                            (0x12c95c, 0x15683c), (0x1568a8, 0x154098)):
        assert calls[pc] == destination

    service_types, matchers = map(list, zip(*(resolved[index] for index in (0, 0, 1, 1, 2, 3, 3, 4, 5))))
    for requested, expected in ((0x1, [1, 1]), (0x2, [2]), (0x8, [8]), (0x20, [0x20, 0x20]),
                                (0x100, [0x100, 0x100]), (0x400, [0x400]),
                                (0x800, [0x100, 0x100]), (0x4000, [])):
        callbacks, status = Fixture(image, service_types, requested, 1, 0, 0, matchers).execute()
        assert callbacks == [(service_id, 1, 0) for service_id in expected]
        assert status == 0
        print(f'request {requested:#x}: {len(callbacks)} callback(s), status {status}')

    assert image.word(0x11f8a4) == 0xe3a0a000  # default status = 0
    assert image.word(0x11f8a8) == 0xe58da010
    assert image.word(0x11f938) == 0xe59d2010  # get status for response
    assert image.word(0x11f940) == 0xe3520000
    assert image.word(0x11f944) == 0xe1a01002
    assert image.word(0x11f94c) == 0x13a01002  # success status is preserved at zero
    print('Verified 9 factory list entries and 8 native matcher cases; no 0x4000 match.')
