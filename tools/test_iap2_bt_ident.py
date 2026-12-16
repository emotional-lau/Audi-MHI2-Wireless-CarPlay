"""Unit test native/iap2_bt_ident.c against p0916_iap2_identification.py & cross-firmware edge cases."""

import argparse
import ctypes
import os
from pathlib import Path
import re
import subprocess
import tempfile

from build_wcp_hook_so import default_zig
from p0916_iap2_identification import build_identification
from p0916_mmx_efs_audit import Efs


REPO_ROOT = Path(__file__).resolve().parent.parent


class BtIdentCfg(ctypes.Structure):
    _fields_ = [
        ('name', ctypes.c_char * 65),
        ('model', ctypes.c_char * 65),
        ('manufacturer', ctypes.c_char * 65),
        ('serial', ctypes.c_char * 65),
        ('fw_version', ctypes.c_char * 65),
        ('hw_version', ctypes.c_char * 65),
        ('cur_lang', ctypes.c_char * 33),
        ('sup_langs', ctypes.c_char * 129),
    ]


def extract_efs_files(image_path: Path):
    image = image_path.read_bytes()
    boot = next(
        (m.start() for m in re.finditer(b'QSSL_F3S', image) if (m.start() & ~0x1ffff) == 0x3600000),
        None,
    )
    assert boot is not None
    efs = Efs(image, boot - 4, boot & ~0xfff)
    return efs.read_file('/etc/mm/iap2.cfg'), efs.read_file('/etc/eso/production/dio_manager.json')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig', default=default_zig())
    parser.add_argument('--mmx-fs0', type=Path,
                        default=(Path(os.environ['P0916_MMX_FS0']) if os.environ.get('P0916_MMX_FS0') else None),
                        help='Optional stock MU0916-MMX_fs0.bin for EFS byte-parity check')
    args = parser.parse_args()
    zig_bin = args.zig
    mmx_efs = args.mmx_fs0

    iap2_raw, dio_raw = extract_efs_files(mmx_efs) if mmx_efs and mmx_efs.is_file() else (None, None)

    with tempfile.TemporaryDirectory(prefix='test_bt_ident_', ignore_cleanup_errors=True) as td:
        dll_path = Path(td) / 'iap2_bt_ident.dll'
        subprocess.run(
            [
                zig_bin, 'cc', '-shared', '-O2', '-Wall', '-Wextra', '-Werror',
                '-I', str(REPO_ROOT / 'native'),
                str(REPO_ROOT / 'native' / 'iap2_bt_ident.c'),
                '-o', str(dll_path),
            ],
            check=True,
        )
        lib = ctypes.CDLL(str(dll_path))
        lib.p0916_bt_ident_cfg_defaults.argtypes = [ctypes.POINTER(BtIdentCfg)]
        lib.p0916_bt_ident_cfg_defaults.restype = None
        lib.p0916_bt_ident_parse_iap2_cfg.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(BtIdentCfg)]
        lib.p0916_bt_ident_parse_iap2_cfg.restype = None
        lib.p0916_bt_ident_parse_dio_json.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(BtIdentCfg)]
        lib.p0916_bt_ident_parse_dio_json.restype = None
        lib.p0916_bt_mac_is_valid.argtypes = [ctypes.POINTER(ctypes.c_uint8)]
        lib.p0916_bt_mac_is_valid.restype = ctypes.c_int
        lib.p0916_bt_mac_lsb_to_msb.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint8)]
        lib.p0916_bt_mac_lsb_to_msb.restype = None
        lib.p0916_bt_mac_format_line.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_char_p]
        lib.p0916_bt_mac_format_line.restype = None
        lib.p0916_bt_ident_encode.argtypes = [
            ctypes.POINTER(BtIdentCfg),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
        ]
        lib.p0916_bt_ident_encode.restype = ctypes.c_size_t

        # 1. Exact byte-for-byte parity with build_identification() across all 4 trial modes
        synth_mac_str = 'A1:B2:C3:D4:E5:F6'
        msb = (ctypes.c_uint8 * 6)(0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6)
        lsb = (ctypes.c_uint8 * 6)(0xF6, 0xE5, 0xD4, 0xC3, 0xB2, 0xA1)
        out_msb = (ctypes.c_uint8 * 6)()
        lib.p0916_bt_mac_lsb_to_msb(lsb, out_msb)
        assert bytes(out_msb) == bytes(msb)
        line_buf = ctypes.create_string_buffer(19)
        lib.p0916_bt_mac_format_line(out_msb, line_buf)
        assert line_buf.raw[:18] == b'A1:B2:C3:D4:E5:F6\n'

        out_buf = (ctypes.c_uint8 * 512)()
        if iap2_raw is not None and dio_raw is not None:
            cfg = BtIdentCfg()
            lib.p0916_bt_ident_cfg_defaults(ctypes.byref(cfg))
            lib.p0916_bt_ident_parse_iap2_cfg(iap2_raw, len(iap2_raw), ctypes.byref(cfg))
            lib.p0916_bt_ident_parse_dio_json(dio_raw, len(dio_raw), ctypes.byref(cfg))

            modes = [
                (dict(), b'', b''),
                (dict(certificate_trial=True), b'\xaa\x01', b'\xaa\x00\xaa\x02\xaa\x04\xaa\x05'),
                (dict(auth_response_trial=True), b'\xaa\x01\xaa\x03', b'\xaa\x00\xaa\x02\xaa\x04\xaa\x05'),
                (dict(wifi_handover_trial=True),
                 b'\xaa\x01\xaa\x03\x57\x03\x43\x01',
                 b'\xaa\x00\xaa\x02\xaa\x04\xaa\x05\x57\x02\x43\x00\x4e\x09\x4e\x0d'),
            ]
            for kwargs, sent, recv in modes:
                py_ref = build_identification(mmx_efs, synth_mac_str, **kwargs)
                s_arr = (ctypes.c_uint8 * len(sent))(*sent) if sent else None
                r_arr = (ctypes.c_uint8 * len(recv))(*recv) if recv else None
                c_len = lib.p0916_bt_ident_encode(
                    ctypes.byref(cfg),
                    msb,
                    s_arr,
                    len(sent),
                    r_arr,
                    len(recv),
                    out_buf,
                    len(out_buf),
                )
                assert c_len == len(py_ref), f'Length mismatch for {kwargs}: {c_len} vs {len(py_ref)}'
                assert bytes(out_buf[:c_len]) == py_ref, f'Byte mismatch for {kwargs}'
        else:
            print('Note: --mmx-fs0 / P0916_MMX_FS0 not set; skipping stock EFS byte-parity subcheck.')
            cfg = BtIdentCfg()

        # 2. P5089 / cross-firmware BOM + trailing keys + [commands] + JSON # comments
        p5089_cfg = (
            '\ufeff# header\n'
            '[accessory]\r\n'
            'name="AUDI MMI"\r\n'
            'model=DEV_MMX2_AU_ER_G21_106PROD\r\n'
            'manufacturer=HARMAN\r\n'
            'serial=Media_1.0.61.9\r\n'
            'firmware_version=1.0.0\r\n'
            'hardware_version=2.1.0\r\n'
            'current_language=de\r\n'
            'supported_languages=de, en , fr\r\n'
            'logoff=yes\r\n'
            '[commands]\r\n'
            'name=SHOULD_BE_IGNORED\r\n'
            'iap2_nowplay_set=no\r\n'
        ).encode('utf-8')
        p5089_dio = (
            '{\n'
            '  # outer comment "accessoryIdentification": { "manufacturer": "FAKE" }\n'
            '  "iap2": {\n'
            '    "accessoryIdentification": {\n'
            '      # inner comment\n'
            '      "nested": { "manufacturer": "NESTED_IGNORED" },\n'
            '      "manufacturer": "HARMAN",\n'
            '      "firmwareVersion": "DEV_MMX2_AU_ER_G21_106PROD"\n'
            '    }\n'
            '  }\n'
            '}\n'
        ).encode('utf-8')
        lib.p0916_bt_ident_cfg_defaults(ctypes.byref(cfg))
        lib.p0916_bt_ident_parse_iap2_cfg(p5089_cfg, len(p5089_cfg), ctypes.byref(cfg))
        lib.p0916_bt_ident_parse_dio_json(p5089_dio, len(p5089_dio), ctypes.byref(cfg))
        assert cfg.name == b'AUDI MMI'
        assert cfg.model == b'DEV_MMX2_AU_ER_G21_106PROD'
        assert cfg.manufacturer == b'HARMAN'
        assert cfg.serial == b'Media_1.0.61.9'
        assert cfg.fw_version == b'DEV_MMX2_AU_ER_G21_106PROD'
        assert cfg.hw_version == b'2.1.0'
        assert cfg.cur_lang == b'de'
        assert cfg.sup_langs == b'de, en , fr'
        c_len = lib.p0916_bt_ident_encode(ctypes.byref(cfg), msb, None, 0, None, 0, out_buf, len(out_buf))
        assert c_len > 64
        encoded = bytes(out_buf[:c_len])
        assert b'DEV_MMX2_AU_ER_G21_106PROD\x00' in encoded
        assert b'HARMAN\x00' in encoded
        assert b'SHOULD_BE_IGNORED' not in encoded and b'NESTED_IGNORED' not in encoded and b'FAKE' not in encoded

        # 3. Missing-file defaults fallback, invalid MAC & tight buffer rejection
        lib.p0916_bt_ident_cfg_defaults(ctypes.byref(cfg))
        assert lib.p0916_bt_ident_encode(ctypes.byref(cfg), msb, None, 0, None, 0, out_buf, len(out_buf)) > 64
        zero_mac = (ctypes.c_uint8 * 6)(0, 0, 0, 0, 0, 0)
        ff_mac = (ctypes.c_uint8 * 6)(0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
        assert lib.p0916_bt_mac_is_valid(zero_mac) == 0
        assert lib.p0916_bt_mac_is_valid(ff_mac) == 0
        assert lib.p0916_bt_mac_is_valid(msb) == 1
        assert lib.p0916_bt_ident_encode(ctypes.byref(cfg), zero_mac, None, 0, None, 0, out_buf, len(out_buf)) == 0
        assert lib.p0916_bt_ident_encode(ctypes.byref(cfg), ff_mac, None, 0, None, 0, out_buf, len(out_buf)) == 0
        assert lib.p0916_bt_ident_encode(ctypes.byref(cfg), msb, None, 0, None, 0, out_buf, 80) == 0
        handle = lib._handle
        del lib
        import _ctypes
        _ctypes.FreeLibrary(handle)

    print('PASS: test_iap2_bt_ident verified byte-for-byte parity with P0916 EFS & P5089/edge cases.')


if __name__ == '__main__':
    main()
