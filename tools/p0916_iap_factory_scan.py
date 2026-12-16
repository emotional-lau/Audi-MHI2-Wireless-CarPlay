from hashlib import sha256
from pathlib import Path
import re
import struct
import sys
from uuid import UUID

from p0916_arm_calls import Exec


def wide_move(halfword, register, top=False):
    opcode = 0xe3400000 if top else 0xe3000000
    return struct.pack('<I', opcode | ((halfword & 0xf000) << 4) | (register << 12) | (halfword & 0xfff))


def scan_uuid(image, uuid):
    signatures = {
        'text': str(uuid).encode('ascii'),
        'bytes': uuid.bytes,
        'guid': uuid.bytes_le,
        'uint32 fields': struct.pack('<IIIH', *uuid.fields[:3], uuid.fields[3] << 8 | uuid.fields[4]) + uuid.bytes[10:],
    }
    encodings = [name for name, value in signatures.items() if value in image.data]
    section = image.sections.get('.text')
    if not section:
        return encodings
    text = image.bytes(section)
    first = uuid.time_low & 0xffff
    second = uuid.time_low >> 16
    starters = {wide_move(first, register): wide_move(second, register, top=True) for register in range(15)}
    pattern = re.compile(b'|'.join(re.escape(value) for value in starters))
    for match in pattern.finditer(text):
        if match.start() % 4 != 0:
            continue
        top = starters[match.group()]
        if any(text[pos:pos+4] == top for pos in range(match.end(), min(match.end() + 128, len(text)), 4)):
            encodings.append(f'A32 first GUID field at {section[3] + match.start():#x}')
    return encodings


root = Path(sys.argv[1])
descriptor = UUID('59b50458-c282-42bd-bb46-16770019a762')
companion = UUID('c823c7e8-9b73-562c-bff7-ceeeffa917e8')
factory = root / 'eso/lib/factories/libasimmxconnectivity_bluetooth_iapproxy.so'
factory_image = Exec(factory)
factory_sha = sha256(factory_image.data).hexdigest()
assert factory_sha == '20375511e396e00b09f64362f1ed7034326c77609ae342fbbffa73699860c04b'
assert b'asi.connectivity.bluetooth.iap.IapDeviceServices\x00' in factory_image.data
assert all(scan_uuid(factory_image, uuid) for uuid in (descriptor, companion))

directories = ('eso/bin', 'eso/lib', 'armle/bin', 'armle/sbin', 'armle/lib', 'armle/usr/bin',
               'armle/usr/sbin', 'armle/usr/lib')
count = 0
for branch in directories:
    for path in (root / branch).rglob('*'):
        if not path.is_file():
            continue
        with path.open('rb') as stream:
            header = stream.read(20)
        if header[:7] != b'\x7fELF\x01\x01\x01' or header[18:20] != b'\x28\x00':
            continue
        image = Exec(path)
        count += 1
        found = {str(uuid): encodings for uuid in (descriptor, companion) if (encodings := scan_uuid(image, uuid))}
        marker = b'asi.connectivity.bluetooth.iap.IapDeviceServices\x00' in image.data
        if found or marker:
            same = sha256(image.data).hexdigest() == factory_sha
            print(path.relative_to(root).as_posix(), 'proxy alias' if same else 'different binary',
                  'exact name' if marker else '', found, flush=True)
print(f'Scanned {count} ARM ELF files.')
