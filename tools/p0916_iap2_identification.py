"""Encode one P0916 IdentificationInformation message from the user's backup."""

from configparser import ConfigParser
from pathlib import Path
import re
import struct

from p0916_mmx_efs_audit import Efs, parse_eso_json


def tlv(parameter_id, value=b''):
    return struct.pack('>HH', len(value) + 4, parameter_id) + value


def text_field(value):
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError('missing or invalid factory iAP2 string')
    encoded = value.encode('utf-8')
    if len(encoded) > 64:
        raise ValueError('factory iAP2 string exceeds 64 bytes')
    return encoded + b'\0'


def load_factory_identity(image_path):
    image = image_path.read_bytes()
    boot = next((match.start() for match in re.finditer(b'QSSL_F3S', image)
                 if (match.start() & ~0x1ffff) == 0x3600000), None)
    if boot is None:
        raise ValueError('expected the P0916 MMX configuration EFS')
    efs = Efs(image, boot - 4, boot & ~0xfff)
    config = efs.read_file('/etc/mm/iap2.cfg').decode('utf-8-sig')
    accessory = re.search(r'^\[accessory\][ \t]*\r?\n.*?(?=^\[|\Z)', config, re.MULTILINE | re.DOTALL)
    if accessory is None:
        raise ValueError('stock iAP2 accessory section is missing')
    ini = ConfigParser(interpolation=None)
    ini.read_string(accessory.group())
    identity = ini['accessory']
    dio = parse_eso_json(efs.read_file('/etc/eso/production/dio_manager.json'))['iap2']['accessoryIdentification']
    if identity['manufacturer'] != dio['manufacturer']:
        raise ValueError('stock DIO and iAP2 driver manufacturer fields differ')
    return (identity['name'], identity['model'], dio['manufacturer'], identity['serial'],
            dio['firmwareVersion'], identity['hardware_version'], identity['current_language'],
            [item.strip() for item in identity['supported_languages'].split(',')])


def bluetooth_address_bytes(bluetooth_address):
    if re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', bluetooth_address) is None:
        raise ValueError('Bluetooth address must use six colon-separated octets')
    address = bytes.fromhex(bluetooth_address.replace(':', ''))
    if address in (bytes(6), b'\xff' * 6):
        raise ValueError('invalid local Bluetooth address')
    return address


def build_identification(image_path, bluetooth_address, *, certificate_trial=False,
                         auth_response_trial=False, wifi_handover_trial=False):
    address = bluetooth_address_bytes(bluetooth_address)
    *identity, current_language, supported_languages = load_factory_identity(Path(image_path))
    if current_language not in supported_languages:
        raise ValueError('stock current language is missing from the supported list')

    parameters = bytearray()
    for parameter, value in enumerate(identity):
        parameters += tlv(parameter, text_field(value))
    # This trial implements the intrinsic identification exchange. It offers no
    # optional control messages and does not request or provide phone power.
    if wifi_handover_trial:
        sent = b'\xaa\x01\xaa\x03\x57\x03\x43\x01'
        received = b'\xaa\x00\xaa\x02\xaa\x04\xaa\x05\x57\x02\x43\x00\x4e\x09\x4e\x0d'
    elif auth_response_trial:
        sent = b'\xaa\x01\xaa\x03'
        received = b'\xaa\x00\xaa\x02\xaa\x04\xaa\x05'
    elif certificate_trial:
        sent = b'\xaa\x01'
        received = b'\xaa\x00\xaa\x02\xaa\x04\xaa\x05'
    else:
        sent = b''
        received = b''
    parameters += tlv(6, sent) + tlv(7, received) + tlv(8, b'\0') + tlv(9, b'\0\0')
    parameters += tlv(12, text_field(current_language))
    for language in supported_languages:
        parameters += tlv(13, text_field(language))

    bluetooth = tlv(0, b'\0\0') + tlv(1, text_field('Bluetooth')) + tlv(2) + tlv(3, address)
    wifi = tlv(0, b'\0\x01') + tlv(1, text_field('Wireless CarPlay')) + tlv(4)
    parameters += tlv(17, bluetooth) + tlv(24, wifi)
    return struct.pack('>HHH', 0x4040, len(parameters) + 6, 0x1d01) + parameters


def write_payload_header(destination, message=None, *, expected_peer=None):
    lines = ['/* Runtime 0x1D01 identification payload enabled. */']
    if message is not None:
        rows = ['    ' + ', '.join(f'0x{value:02x}' for value in message[index:index + 12]) + ','
                for index in range(0, len(message), 12)]
        lines = ['static const uint8_t p0916_identification[] = {', *rows, '};']
    lines.append('#define P0916_AUTH_PEER_AUDIT 1')
    if expected_peer is not None:
        values = ', '.join(f'0x{value:02x}' for value in expected_peer)
        lines.append('#define P0916_EXPECTED_PEER_FIXED 1')
        lines.append(f'static const uint8_t p0916_expected_peer[] = {{ {values} }};')
    destination.write_text('\n'.join(lines) + '\n', encoding='ascii')
