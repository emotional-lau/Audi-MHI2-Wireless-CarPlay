"""Host C unit test for p0916_parse_device_name_4e09() in native/iap2_wifi_config.c."""

import ctypes
from pathlib import Path
import struct
import subprocess
import tempfile

from build_wcp_hook_so import default_zig


REPO_ROOT = Path(__file__).resolve().parent.parent


def make_4e09(name_bytes: bytes) -> bytes:
    tlv = struct.pack('>HH', len(name_bytes) + 4, 0) + name_bytes
    return struct.pack('>HHH', 0x4040, len(tlv) + 6, 0x4e09) + tlv


def main():
    zig_bin = default_zig()
    with tempfile.TemporaryDirectory(prefix='test_4e09_', ignore_cleanup_errors=True) as td:
        dll_path = Path(td) / 'iap2_wifi_config.dll'
        subprocess.run(
            [
                zig_bin, 'cc', '-shared', '-O2', '-Wall', '-Wextra', '-Werror',
                '-I', str(REPO_ROOT / 'native'),
                str(REPO_ROOT / 'native' / 'iap2_wifi_config.c'),
                '-o', str(dll_path),
            ],
            check=True,
        )
        lib = ctypes.CDLL(str(dll_path))
        lib.p0916_parse_device_name_4e09.argtypes = [
            ctypes.POINTER(ctypes.c_uint8),
            ctypes.c_size_t,
            ctypes.c_char_p,
            ctypes.c_size_t,
        ]
        lib.p0916_parse_device_name_4e09.restype = ctypes.c_size_t

        def run_case(msg: bytes, cap: int = 64) -> str:
            buf = (ctypes.c_uint8 * len(msg))(*msg)
            out = ctypes.create_string_buffer(cap)
            n = lib.p0916_parse_device_name_4e09(buf, len(msg), out, cap)
            raw = out.value
            assert n == len(raw)
            return raw.decode('utf-8')

        # 1. Curly apostrophe, NBSP, emoji, zero-width & control stripping
        msg1 = make_4e09(' \tAlice\u2019s\u00a0iPhone \U0001f697\u200b\u202ePro\x07\x00'.encode('utf-8'))
        assert run_case(msg1) == "Alice's iPhone Pro"

        # 2. Chinese + English mix & 48-byte UTF-8 codepoint boundary (never split CJK char)
        # 17 CJK chars = 51 UTF-8 bytes -> truncated cleanly to 16 chars = 48 bytes!
        msg2 = make_4e09(('车主手机一二三四五六七八九十甲乙丙').encode('utf-8') + b'\x00')
        res2 = run_case(msg2)
        assert len(res2.encode('utf-8')) == 48
        assert res2 == '车主手机一二三四五六七八九十甲乙'

        # 3. Curly double quotes + German umlaut (2-byte UTF-8) + ideographic space
        msg3 = make_4e09('\u201cJürgen\u201d\u3000Car\x00'.encode('utf-8'))
        assert run_case(msg3) == '"Jürgen" Car'

        # 4. Only emojis/controls -> empty (length 0)
        msg4 = make_4e09('\U0001f34e\U0001f698\u200b\x01\x02\x00'.encode('utf-8'))
        assert run_case(msg4) == ''

        # 5. Bad headers / non-0x4E09 / missing Param 0 -> empty
        assert run_case(struct.pack('>HHH', 0x4040, 6, 0x4e09)) == ''
        assert run_case(struct.pack('>HHH', 0x4040, 6, 0x4e0d)) == ''
        bad_tlv = struct.pack('>HHHH', 0x4040, 11, 0x4e09, 5) + b'\x00\x01\x41'
        assert run_case(bad_tlv) == ''

        handle = lib._handle
        del lib
        import _ctypes
        _ctypes.FreeLibrary(handle)

    print('PASS: test_iap2_device_name verified 0x4E09 UTF-8 sanitization & boundaries.')


if __name__ == '__main__':
    main()
