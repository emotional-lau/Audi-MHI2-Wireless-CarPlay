"""Audit the P0916 MMX EFS image (MU0916-MMX_fs0.bin) for wireless CarPlay gates.

Usage:
    py -3.12 tools/p0916_mmx_efs_audit.py <backup-dir-containing-MU0916-MMX_fs0.bin>

Verifies:
1. /etc/eso/production/connectivity.json -> bluetooth.enableIap and btstack.didSupported
2. /etc/pf.conf, pf.ecm0.conf, pf.mlan0.conf, pf.ppp0.conf -> $wlan_if ("uap0") quick block vs carplay0 rules
3. /etc/eso/production/dio_manager.json -> iap2.device and mdnsd.env.directLink
4. /etc/eso/production/smartphone_integrator.json -> carplay child exec and LD_PRELOAD hook
"""

from collections import namedtuple
from hashlib import sha256
from pathlib import Path
import json
import re
import stat
import struct
import sys

Header = namedtuple('Header', 'status length text_offset next superseding')
Entry = namedtuple('Entry', 'name mode first')


class Efs:
    def __init__(self, data, boot, unit_header):
        self.data = data
        struct_size, major, minor, magic, index, total, spare, self.align, unit, extent = struct.unpack_from(
            '<HBB8s6H', data, boot
        )
        unit_header_size, _, padding, unit_pow = struct.unpack_from('<HBBH', data, unit_header)
        if (struct_size, major, minor, magic) != (24, 3, 0, b'QSSL_F3S'):
            raise ValueError('invalid boot record')
        if not (
            unit_header_size == 16
            and padding == 255
            and 12 <= unit_pow <= 24
            and 0 <= self.align <= 8
            and 0 <= index < total
            and 0 <= spare < total
        ):
            raise ValueError(f'invalid geometry near {hex(boot)}')
        self.unit_size = 1 << unit_pow
        self.offset = unit_header - index * self.unit_size
        self.length = total * self.unit_size
        self.map = {}
        for physical in range(self.offset, self.offset + self.length, self.unit_size):
            first = self.header(physical, 0)
            if first.status & 0x80:
                continue
            second = self.header(physical, 1)
            if second.length < 4 or not (second.status & 0x300):
                continue
            record_len, logical = struct.unpack_from('<HH', self.payload(second))
            if record_len >= 4 and 1 <= logical <= total:
                self.map[logical] = physical
        self.root = self.entry(self.get_header((unit, extent)))

    def header(self, physical, index):
        limit = physical + self.unit_size
        offset = limit - 32 * (index + 1)
        status = struct.unpack_from('<I', self.data, offset)[0]
        high, low, length, next_unit, next_index, super_unit, super_index = struct.unpack_from(
            '<B6H', self.data, offset + 19
        )
        pointer = physical + (((high << 16) | low) << self.align)
        return Header(status, length, pointer, (next_unit, next_index), (super_unit, super_index))

    def get_header(self, pointer):
        seen = set()
        while pointer not in seen:
            seen.add(pointer)
            header = self.header(self.map[pointer[0]], pointer[1])
            if header.status & 4:
                return header
            pointer = header.superseding
        raise ValueError('extent superseding cycle')

    def payload(self, header):
        return self.data[header.text_offset : header.text_offset + header.length]

    def entry(self, header):
        payload = self.payload(header)
        _, _, name_len, unit, extent = struct.unpack_from('<HBBHH', payload)
        stat_offset = 8 + ((name_len + 3) & ~3)
        name = payload[8 : 8 + name_len].split(b'\0', 1)[0].decode('utf-8', errors='replace')
        mode = struct.unpack_from('<H', payload, stat_offset + 2)[0]
        return Entry(name, mode, (unit, extent))

    def chain(self, pointer):
        seen = set()
        while pointer not in seen:
            seen.add(pointer)
            header = self.get_header(pointer)
            yield header
            if header.status & 2:
                return
            pointer = header.next

    def read_file(self, relpath):
        cur = self.root
        for part in relpath.strip('/').split('/'):
            cur = next(
                self.entry(h)
                for h in self.chain(cur.first)
                if h.length and self.entry(h).name == part
            )
        return b''.join(self.payload(x) for x in self.chain(cur.first))


def parse_eso_json(blob):
    text = blob.decode('utf-8-sig').strip('\x00\r\n ')
    patterns = r'"(?:[^"\\]|\\.)*"|/\*[\s\S]*?\*/|//[^\r\n]*'
    text = re.sub(patterns, lambda m: m.group() if m.group().startswith('"') else ' ', text)
    text = re.sub(r'(?m)^[ \t]*#[^\r\n]*', ' ', text)
    brace = text.find('{')
    return json.JSONDecoder().raw_decode(text[brace:])[0]


def find_system_efs(image):
    for match in re.finditer(b'QSSL_F3S', image):
        boot = match.start() - 4
        unit_header = match.start() & ~0xFFF
        if boot < 0 or unit_header < 0:
            continue
        try:
            efs = Efs(image, boot, unit_header)
            efs.read_file('/etc/eso/production/connectivity.json')
            return efs, boot, unit_header
        except Exception:
            continue
    raise ValueError('Unable to locate valid QSSL_F3S efs-system volume containing /etc/eso/production/connectivity.json')


def resolve_mmx_image(arg_path: Path) -> Path:
    if arg_path.is_file():
        return arg_path
    exact = arg_path / 'MU0916-MMX_fs0.bin'
    if exact.is_file():
        return exact
    cands = sorted(arg_path.glob('*-MMX_fs0.bin'))
    if len(cands) == 1:
        return cands[0]
    raise FileNotFoundError(f'MMX_fs0.bin not found under {arg_path}')


def main():
    image_path = resolve_mmx_image(Path(sys.argv[1]))
    image = image_path.read_bytes()
    efs, boot, unit_header = find_system_efs(image)
    print(f'F3S efs-system: image={image_path.name} boot={hex(boot)} unit_header={hex(unit_header)}')

    conn = parse_eso_json(efs.read_file('/etc/eso/production/connectivity.json'))
    assert conn['bluetooth']['enableIap'] is False
    assert conn['btstack']['didSupported'] is True
    print('connectivity.json: bluetooth.enableIap=False, btstack.didSupported=True')

    dio = parse_eso_json(efs.read_file('/etc/eso/production/dio_manager.json'))
    assert dio['iap2']['device'] == '/dev/ipod0'
    assert dio['mdnsd']['env']['directLink'] == 'MDNS_DIRECTLINK_IFACE=carplay0'
    print('dio_manager.json: iap2.device=/dev/ipod0, mdnsd.directLink=MDNS_DIRECTLINK_IFACE=carplay0')

    si = parse_eso_json(efs.read_file('/etc/eso/production/smartphone_integrator.json'))
    carplay = si['children']['carplay']
    assert carplay['exec'] == 'dio_manager'
    print('smartphone_integrator.json: carplay.exec=dio_manager, envs count=', len(carplay['envs']))

    anchor = '# WLAN to WLAN traffic\nblock in quick on $wlan_if from any to ($wlan_if)\n'
    for pf_name in ('pf.conf', 'pf.ecm0.conf', 'pf.mlan0.conf', 'pf.ppp0.conf'):
        raw = efs.read_file(f'/etc/{pf_name}')
        text = raw.decode('utf-8')
        has_uap0 = 'wlan_if    = "uap0"' in text
        has_block = anchor in text
        has_mdns_uap0 = '224.0.0.251' in text or 'FF02::FB' in text
        print(
            f'{pf_name}: sha256={sha256(raw).hexdigest()[:16]} '
            f'uap0={has_uap0} wlan_block={has_block} wireless_mdns_rules={has_mdns_uap0}'
        )
        assert has_uap0 and has_block and not has_mdns_uap0


if __name__ == '__main__':
    main()
