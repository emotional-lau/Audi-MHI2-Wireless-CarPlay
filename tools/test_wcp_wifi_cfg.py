"""Host C unit tests, SQLite schema end-to-end check, QNX ELF audit, and Unicorn ARM32 SCTLR.A=1 check for wcp_wifi_cfg."""

from hashlib import pbkdf2_hmac
import os
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_wcp_wifi_cfg import build_wifi_cfg, default_zig
from p0916_arm_calls import Exec


HOST_TEST_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "wcp_wifi_cfg_core.h"

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "CHECK failed at line %d: %s\n", __LINE__, #cond); \
        exit(1); \
    } \
} while (0)

static void expect_hex(const uint8_t *got, size_t len, const char *hex_expected)
{
    uint8_t exp[64];
    CHECK(len <= sizeof(exp));
    CHECK(strlen(hex_expected) == len * 2u);
    for (size_t i = 0u; i < len; ++i) {
        unsigned v = 0u;
        CHECK(sscanf(hex_expected + i * 2u, "%2x", &v) == 1);
        exp[i] = (uint8_t)v;
    }
    CHECK(memcmp(got, exp, len) == 0);
}

static void test_sha1_hmac_pbkdf2(void)
{
    uint8_t d20[20];
    wcp_wcfg_sha1((const uint8_t *)"", 0u, d20);
    expect_hex(d20, 20u, "da39a3ee5e6b4b0d3255bfef95601890afd80709");

    wcp_wcfg_sha1((const uint8_t *)"abc", 3u, d20);
    expect_hex(d20, 20u, "a9993e364706816aba3e25717850c26c9cd0d89d");

    /* Exact 64-byte block boundary */
    const char *b64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    wcp_wcfg_sha1((const uint8_t *)b64, 64u, d20);
    expect_hex(d20, 20u, "ce4303f6b22257d9c9cf314ef1dee4707c6e1c13");

    /* RFC 2202 HMAC-SHA1 test case 1 & 2 */
    uint8_t key1[20];
    memset(key1, 0x0b, 20u);
    wcp_wcfg_hmac_sha1(key1, 20u, (const uint8_t *)"Hi There", 8u, d20);
    expect_hex(d20, 20u, "b617318655057264e28bc0b6fb378c8ef146be00");

    wcp_wcfg_hmac_sha1((const uint8_t *)"Jefe", 4u,
                       (const uint8_t *)"what do ya want for nothing?", 28u, d20);
    expect_hex(d20, 20u, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");

    /* RFC 6070 PBKDF2-HMAC-SHA1 vectors */
    uint8_t dk[32];
    CHECK(wcp_wcfg_pbkdf2_hmac_sha1((const uint8_t *)"password", 8u,
                                    (const uint8_t *)"salt", 4u, 1u, dk, 20u) == 1);
    expect_hex(dk, 20u, "0c60c80f961f0e71f3a9b524af6012062fe037a6");

    CHECK(wcp_wcfg_pbkdf2_hmac_sha1((const uint8_t *)"password", 8u,
                                    (const uint8_t *)"salt", 4u, 2u, dk, 20u) == 1);
    expect_hex(dk, 20u, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");

    CHECK(wcp_wcfg_pbkdf2_hmac_sha1((const uint8_t *)"password", 8u,
                                    (const uint8_t *)"salt", 4u, 4096u, dk, 20u) == 1);
    expect_hex(dk, 20u, "4b007901b765489abead49d926f721d065a429c1");

    /* IEEE 802.11i WPA2-PSK test vector */
    CHECK(wcp_wcfg_pbkdf2_hmac_sha1((const uint8_t *)"password", 8u,
                                    (const uint8_t *)"IEEE", 4u, 4096u, dk, 32u) == 1);
    expect_hex(dk, 32u, "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");
}

static void test_blob_and_cfg_parsers(void)
{
    struct wcp_sqlite_wlan_ap ap;

    /* 1. Realistic Harman persistence blob with 3-byte header + trailing spaces */
    const char *j1 = "{ \"Role\": 1\n, \"WLANAP\": { \"Active\": true\n, \"AuthenticationModel\": 1\n, "
                     "\"Channel\": 11\n, \"CryptoModel\": 7\n, \"Identifier\": 1\n, "
                     "\"Key0\": \"TestPass!123\"\n, \"KeyNumber\": 0\n, \"Name\": \"Default WLAN Name\"\n, "
                     "\"SSID\": \"TestCarSSID\"\n, \"SSIDBroadcast\": true\n }\n, \"WLANActive\": false\n, "
                     "\"WLANClient\": [ 1, {\"nested\": true} ]\n }";
    uint8_t blob1[512];
    size_t j1_len = strlen(j1);
    blob1[0] = 0x00u;
    blob1[1] = (uint8_t)(j1_len >> 8);
    blob1[2] = (uint8_t)(j1_len & 0xffu);
    memcpy(blob1 + 3u, j1, j1_len);
    CHECK(wcp_wcfg_parse_persistence_blob(blob1, 3u + j1_len, &ap) == 1);
    CHECK(ap.has_wlan_active == 1 && ap.wlan_active == 0);
    CHECK(ap.has_ap_active == 1 && ap.ap_active == 1);
    CHECK(ap.has_channel == 1 && ap.channel == 11);
    CHECK(ap.key_number == 0);
    CHECK(ap.ssid_len == 11u && strcmp(ap.ssid, "TestCarSSID") == 0);
    CHECK(ap.pass_len == 12u && strcmp(ap.pass, "TestPass!123") == 0);

    /* 2. Prefix byte equals 0x7b ('{') in u16be length: 0x00 0x00 0x7b (123 bytes) */
    const char *j2 = "{\"WLANActive\":true,\"WLANAP\":{\"Channel\":6,\"KeyNumber\":1,"
                     "\"Key0\":\"OldPass1\",\"Key1\":\"Esc\\\"Pass\\\\\\u0041\",\"SSID\":\"My Car\"}}      ";
    size_t j2_len = strlen(j2);
    CHECK(j2_len == 123u);
    uint8_t blob2[256];
    blob2[0] = 0x00u;
    blob2[1] = 0x00u;
    blob2[2] = 0x7bu;
    memcpy(blob2 + 3u, j2, j2_len);
    CHECK(wcp_wcfg_parse_persistence_blob(blob2, 3u + j2_len, &ap) == 1);
    CHECK(ap.wlan_active == 1 && ap.channel == 6 && ap.key_number == 1);
    CHECK(strcmp(ap.ssid, "My Car") == 0);
    CHECK(strcmp(ap.pass, "Esc\"Pass\\A") == 0);

    /* 3. KeyNumber=2 absent -> falls back to Key0 */
    const char *j3 = "{\"WLANAP\":{\"KeyNumber\":2,\"Key0\":\"FallbackKey0\",\"SSID\":\"CarAP\"}}";
    CHECK(wcp_wcfg_parse_persistence_blob((const uint8_t *)j3, strlen(j3), &ap) == 1);
    CHECK(strcmp(ap.pass, "FallbackKey0") == 0);

    /* 4. Reject missing WLANAP or empty Key0 or oversized SSID */
    const char *j_bad1 = "{\"WLANActive\":true}";
    CHECK(wcp_wcfg_parse_persistence_blob((const uint8_t *)j_bad1, strlen(j_bad1), &ap) == 0);
    const char *j_bad2 = "{\"WLANAP\":{\"Key0\":\"\",\"SSID\":\"CarAP\"}}";
    CHECK(wcp_wcfg_parse_persistence_blob((const uint8_t *)j_bad2, strlen(j_bad2), &ap) == 0);
    const char *j_bad3 = "{\"WLANAP\":{\"Key0\":\"ValidPass1\",\"SSID\":\"012345678901234567890123456789012\"}}";
    CHECK(wcp_wcfg_parse_persistence_blob((const uint8_t *)j_bad3, strlen(j_bad3), &ap) == 0);

    /* 5. /tmp/uaputl.cfg parsing */
    const char *cfg_txt =
        "ap_config={\n"
        " RadioControl=1\n"
        " Channel=11\r\n"
        " SSID=\"Audi Test AP\"\r\n"
        " BroadcastSSID=1\n"
        " Protocol=32\n"
        " PSK=f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e\r\n"
        "}\n";
    struct wcp_uaputl_cfg uap;
    CHECK(wcp_wcfg_parse_uaputl_cfg(cfg_txt, strlen(cfg_txt), &uap) == 1);
    CHECK(uap.has_ssid == 1 && strcmp(uap.ssid, "Audi Test AP") == 0);
    CHECK(uap.has_channel == 1 && uap.channel == 11);
    CHECK(uap.has_pmk == 1);
    expect_hex(uap.pmk, 32u, "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e");

    const char *cfg_bad = "SSID=\"OnlySSID\"\nPSK=1234\n";
    CHECK(wcp_wcfg_parse_uaputl_cfg(cfg_bad, strlen(cfg_bad), &uap) == 1);
    CHECK(uap.has_ssid == 1 && uap.has_pmk == 0);

    /* 5b. Comma-separated Channel=N,M forms and malformed rejection */
    const char *cfg_ch03 = "Channel=0,3\nSSID=\"CLU7AP\"\n";
    CHECK(wcp_wcfg_parse_uaputl_cfg(cfg_ch03, strlen(cfg_ch03), &uap) == 1);
    CHECK(uap.has_channel == 1 && uap.channel == 0);

    const char *cfg_ch01 = "Channel=0,1\r\n";
    CHECK(wcp_wcfg_parse_uaputl_cfg(cfg_ch01, strlen(cfg_ch01), &uap) == 1);
    CHECK(uap.has_channel == 1 && uap.channel == 0);

    const char *cfg_ch62 = "Channel=6,2\n";
    CHECK(wcp_wcfg_parse_uaputl_cfg(cfg_ch62, strlen(cfg_ch62), &uap) == 1);
    CHECK(uap.has_channel == 1 && uap.channel == 6);

    const char *cfg_ch114 = "Channel=11,4\n";
    CHECK(wcp_wcfg_parse_uaputl_cfg(cfg_ch114, strlen(cfg_ch114), &uap) == 1);
    CHECK(uap.has_channel == 1 && uap.channel == 11);

    const char *bad_ch_cases[] = {
        "Channel=0,\n",
        "Channel=,1\n",
        "Channel=0,1,2\n",
        "Channel=0,abc\n",
        "Channel=abc,1\n",
    };
    for (size_t i = 0u; i < sizeof(bad_ch_cases) / sizeof(bad_ch_cases[0]); ++i) {
        CHECK(wcp_wcfg_parse_uaputl_cfg(bad_ch_cases[i], strlen(bad_ch_cases[i]), &uap) == 0);
        CHECK(uap.has_channel == 0);
    }

    /* 5c. Live SSID vs /tmp/uaputl.cfg SSID cross-check */
    CHECK(wcp_wcfg_parse_uaputl_cfg(cfg_txt, strlen(cfg_txt), &uap) == 1);
    CHECK(wcp_wcfg_match_live_ssid(&uap, "Audi Test AP") == 1);
    CHECK(wcp_wcfg_match_live_ssid(&uap, "Audi Test AQ") == 0);
    CHECK(wcp_wcfg_match_live_ssid(&uap, "MarvellDefault16") == 0);
    CHECK(wcp_wcfg_match_live_ssid(&uap, "0123456789012345678901234567890123") == 0);
    CHECK(wcp_wcfg_match_live_ssid(&uap, NULL) == -1);
    CHECK(wcp_wcfg_match_live_ssid(&uap, "") == -1);
    memset(&uap, 0, sizeof(uap));
    CHECK(wcp_wcfg_match_live_ssid(&uap, "Audi Test AP") == -1);
}

static void test_verify_psk(void)
{
    struct wcp_sqlite_wlan_ap ap;
    memset(&ap, 0, sizeof(ap));
    memcpy(ap.ssid, "IEEE", 5u);
    ap.ssid_len = 4u;
    memcpy(ap.pass, "password", 9u);
    ap.pass_len = 8u;

    uint8_t ieee_pmk[32];
    CHECK(wcp_wcfg_parse_hex32("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e", 64u, ieee_pmk) == 1);

    int sm = 0, pm = 0;
    CHECK(wcp_wcfg_verify_psk(&ap, "IEEE", 4u, ieee_pmk, &sm, &pm) == 1);
    CHECK(sm == 1 && pm == 1);

    /* Wrong SSID */
    CHECK(wcp_wcfg_verify_psk(&ap, "OTHER", 5u, ieee_pmk, &sm, &pm) == 0);
    CHECK(sm == 0 && pm == 0);

    /* Wrong passphrase */
    memcpy(ap.pass, "passworx", 9u);
    CHECK(wcp_wcfg_verify_psk(&ap, "IEEE", 4u, ieee_pmk, &sm, &pm) == 0);
    CHECK(sm == 1 && pm == 0);

    /* Passphrase validity boundary checks */
    CHECK(wcp_wcfg_valid_passphrase("1234567", 7u) == 0);
    CHECK(wcp_wcfg_valid_passphrase("12345678", 8u) == 1);
    char max63[64];
    memset(max63, 'A', 63u);
    max63[63] = '\0';
    CHECK(wcp_wcfg_valid_passphrase(max63, 63u) == 1);
    CHECK(wcp_wcfg_valid_passphrase("1234567\n", 8u) == 0);
    char p64[65];
    memset(p64, 'a', 64u);
    p64[64] = '\0';
    CHECK(wcp_wcfg_valid_passphrase(p64, 64u) == 0);
}

static void test_format_uuid_v4(void)
{
    uint8_t z[16];
    uint8_t ff[16];
    uint8_t sample[16] = {
        0x01u, 0x23u, 0x45u, 0x67u, 0x89u, 0xabu, 0xcdu, 0xefu,
        0xfeu, 0xdcu, 0xbau, 0x98u, 0x76u, 0x54u, 0x32u, 0x10u,
    };
    char out[37];

    memset(z, 0x00, sizeof(z));
    memset(ff, 0xff, sizeof(ff));

    wcp_wcfg_format_uuid_v4(z, out);
    CHECK(strlen(out) == 36u);
    CHECK(strcmp(out, "00000000-0000-4000-8000-000000000000") == 0);

    wcp_wcfg_format_uuid_v4(ff, out);
    CHECK(strlen(out) == 36u);
    CHECK(strcmp(out, "ffffffff-ffff-4fff-bfff-ffffffffffff") == 0);

    wcp_wcfg_format_uuid_v4(sample, out);
    CHECK(strlen(out) == 36u);
    CHECK(strcmp(out, "01234567-89ab-4def-bedc-ba9876543210") == 0);
    /* Verify input array was not mutated */
    CHECK(sample[6] == 0xcdu && sample[8] == 0xfeu);

    /* Variant nibbles 8, 9, a, b */
    for (uint8_t hi = 0u; hi < 4u; ++hi) {
        uint8_t v[16];
        memset(v, 0x00, sizeof(v));
        v[8] = (uint8_t)(hi << 4);
        wcp_wcfg_format_uuid_v4(v, out);
        CHECK(out[14] == '4');
        CHECK(out[19] == "89ab"[hi]);
    }
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--e2e-check") == 0) {
        FILE *fb = fopen(argv[2], "rb");
        FILE *fc = fopen(argv[3], "rb");
        CHECK(fb != NULL && fc != NULL);
        uint8_t blob[4096];
        char cfg[4096];
        size_t blen = fread(blob, 1u, sizeof(blob), fb);
        size_t clen = fread(cfg, 1u, sizeof(cfg), fc);
        fclose(fb);
        fclose(fc);

        struct wcp_sqlite_wlan_ap ap;
        struct wcp_uaputl_cfg uap;
        CHECK(wcp_wcfg_parse_persistence_blob(blob, blen, &ap) == 1);
        CHECK(wcp_wcfg_parse_uaputl_cfg(cfg, clen, &uap) == 1);
        CHECK(uap.has_ssid && uap.has_pmk);
        int sm = 0, pm = 0;
        CHECK(wcp_wcfg_verify_psk(&ap, uap.ssid, uap.ssid_len, uap.pmk, &sm, &pm) == 1);
        printf("%s\n", ap.pass);
        return 0;
    }

    test_sha1_hmac_pbkdf2();
    test_blob_and_cfg_parsers();
    test_verify_psk();
    test_format_uuid_v4();
    printf("PASS: Host wcp_wifi_cfg_core unit tests passed.\n");
    return 0;
}
"""


def make_persistence_blob(ssid: str, psk: str, *, wlan_active: bool = True, channel: int = 11) -> bytes:
    import json
    payload = json.dumps(
        {
            'Role': 1,
            'WLANAP': {
                'Active': True,
                'AuthenticationModel': 1,
                'Channel': channel,
                'CryptoModel': 7,
                'Identifier': 1,
                'Key0': psk,
                'KeyNumber': 0,
                'Name': 'Default WLAN Name',
                'SSID': ssid,
                'SSIDBroadcast': True,
            },
            'WLANActive': wlan_active,
            'WLANClient': [],
        }
    ).encode('utf-8')
    return b'\x00' + struct.pack('>H', len(payload)) + payload


def create_synthetic_db(db_path: Path, part_name: int, key: int, blob: bytes):
    con = sqlite3.connect(db_path)
    cur = con.cursor()
    cur.execute('CREATE TABLE "persistence-partitions"( name UNIQUE ON CONFLICT REPLACE, id INTEGER PRIMARY KEY, version )')
    cur.execute('CREATE TABLE "persistence-data"( partition, key, type, value, PRIMARY KEY(partition, key) ON CONFLICT REPLACE )')
    cur.execute('INSERT INTO "persistence-partitions"(name, id, version) VALUES (?, 1, ?)', (part_name, 'DSI-unversioned'))
    cur.execute('INSERT INTO "persistence-data"(partition, key, type, value) VALUES (1, 0, 2, ?)', (b'\x00\x00\x02{}',))
    cur.execute('INSERT INTO "persistence-data"(partition, key, type, value) VALUES (1, ?, 2, ?)', (key, blob))
    con.commit()
    con.close()


def run_host_tests(zig: str, native: Path, td_path: Path):
    harness_c = td_path / 'host_test.c'
    harness_exe = td_path / 'host_test.exe'
    harness_c.write_text(HOST_TEST_C, encoding='utf-8')
    subprocess.run(
        [
            zig, 'cc', '-std=c99', '-O2', '-Wall', '-Wextra', '-Werror',
            '-I', str(native),
            str(harness_c),
            str(native / 'wcp_wifi_cfg_core.c'),
            '-o', str(harness_exe),
        ],
        check=True,
    )
    subprocess.run([str(harness_exe)], check=True)

    # Test B: SQLite schema queries (exact P0916 + cross-firmware scan) + C core PBKDF2 match
    dummy_ssid = 'TestCarHotspot'
    dummy_pass = 'DummyTestPass123!'
    pmk_hex = pbkdf2_hmac('sha1', dummy_pass.encode('utf-8'), dummy_ssid.encode('utf-8'), 4096, 32).hex()
    cfg_path = td_path / 'uaputl.cfg'
    cfg_path.write_text(
        f'ap_config={{\n Channel=11\n SSID="{dummy_ssid}"\n Protocol=32\n PSK={pmk_hex}\n}}\n',
        encoding='utf-8',
    )

    for label, part_name, key in (('exact_p0916', 1062713629, 2), ('scan_fallback', 9999999, 7)):
        db_path = td_path / f'{label}.sqlite'
        blob = make_persistence_blob(dummy_ssid, dummy_pass, wlan_active=True, channel=11)
        create_synthetic_db(db_path, part_name, key, blob)

        con = sqlite3.connect(f'file:{db_path}?mode=ro', uri=True)
        cur = con.cursor()
        row = cur.execute(
            'SELECT d.value FROM "persistence-data" d '
            'JOIN "persistence-partitions" p ON p.id = d.partition '
            'WHERE p.name = 1062713629 AND d.key = 2 AND d.type = 2 LIMIT 1'
        ).fetchone()
        if row is None:
            rows = cur.execute(
                'SELECT d.value FROM "persistence-data" d '
                'WHERE d.type = 2 AND length(d.value) >= 16 AND length(d.value) <= 65536'
            ).fetchall()
            fetched = next(r[0] for r in rows if b'WLANAP' in r[0])
        else:
            fetched = row[0]
        con.close()

        blob_file = td_path / f'{label}.blob'
        blob_file.write_bytes(fetched)
        res = subprocess.run(
            [str(harness_exe), '--e2e-check', str(blob_file), str(cfg_path)],
            text=True,
            capture_output=True,
            check=True,
        )
        assert res.stdout.strip() == dummy_pass

    print('PASS: End-to-end SQLite query (exact + fallback scan) -> C core PBKDF2 match passed.')


def run_unicorn_arm32_test(elf_path: Path):
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm_const import (
        UC_ARM_REG_CP_REG, UC_ARM_REG_LR, UC_ARM_REG_PC,
        UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )

    ex = Exec(elf_path)
    raw = elf_path.read_bytes()
    syms = {
        name: val for name, val, _sz, _info, sec in ex.symbol_table(ex.sections['.symtab'])
        if name and sec != 0
    }
    fn_parse = syms['wcp_wcfg_parse_persistence_blob']
    fn_parse_cfg = syms['wcp_wcfg_parse_uaputl_cfg']
    fn_match_live = syms['wcp_wcfg_match_live_ssid']
    fn_verify = syms['wcp_wcfg_verify_psk']
    fn_uuid = syms['wcp_wcfg_format_uuid_v4']

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    e_phoff, e_phentsz, e_phnum = struct.unpack_from('<I', raw, 28)[0], struct.unpack_from('<H', raw, 42)[0], struct.unpack_from('<H', raw, 44)[0]
    mapped_pages = set()
    for i in range(e_phnum):
        p_type, p_off, p_vaddr, _pa, p_filesz, p_memsz, _fl, _al = struct.unpack_from('<8I', raw, e_phoff + i * e_phentsz)
        if p_type == 1:
            base = p_vaddr & ~0xfff
            end = (p_vaddr + p_memsz + 0xfff) & ~0xfff
            for pg in range(base, end, 0x1000):
                if pg not in mapped_pages:
                    uc.mem_map(pg, 0x1000)
                    mapped_pages.add(pg)
            uc.mem_write(p_vaddr, raw[p_off:p_off + p_filesz])

    # Wire R_ARM_JUMP_SLOT PLT entries to Unicorn libc stubs
    stub_base = 0x400000
    uc.mem_map(stub_base, 0x1000)
    dynsym = list(ex.symbol_table(ex.sections['.dynsym']))
    rel_plt = ex.bytes(ex.sections['.rel.plt'])
    stub_map = {}
    for idx in range(len(rel_plt) // 8):
        r_off, r_info = struct.unpack_from('<II', rel_plt, idx * 8)
        if (r_info & 0xff) == 22:  # R_ARM_JUMP_SLOT
            sym_idx = r_info >> 8
            sym_name = dynsym[sym_idx][0]
            stub_addr = stub_base + idx * 4
            uc.mem_write(r_off, struct.pack('<I', stub_addr))
            uc.mem_write(stub_addr, struct.pack('<I', 0xe12fff1e))  # bx lr
            stub_map[stub_addr] = sym_name

    def hook_libc(u, addr, _size, _user_data):
        name = stub_map.get(addr)
        if not name:
            return
        r0 = u.reg_read(UC_ARM_REG_R0)
        r1 = u.reg_read(UC_ARM_REG_R1)
        r2 = u.reg_read(UC_ARM_REG_R2)
        if name == 'memcpy':
            if r2 > 0:
                u.mem_write(r0, bytes(u.mem_read(r1, r2)))
        elif name == 'memset':
            if r2 > 0:
                u.mem_write(r0, bytes([r1 & 0xff]) * r2)
        elif name == 'memcmp':
            b0 = bytes(u.mem_read(r0, r2))
            b1 = bytes(u.mem_read(r1, r2))
            res = 0
            for x, y in zip(b0, b1):
                if x != y:
                    res = -1 if x < y else 1
                    break
            u.reg_write(UC_ARM_REG_R0, res & 0xffffffff)
        elif name == 'strcmp':
            i = 0
            res = 0
            while True:
                c0 = u.mem_read(r0 + i, 1)[0]
                c1 = u.mem_read(r1 + i, 1)[0]
                if c0 != c1:
                    res = -1 if c0 < c1 else 1
                    break
                if c0 == 0:
                    break
                i += 1
            u.reg_write(UC_ARM_REG_R0, res & 0xffffffff)
        u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

    uc.hook_add(UC_HOOK_CODE, hook_libc, begin=stub_base, end=stub_base + 0xfff)

    # Stack + scratch arena
    stack_base = 0x200000
    uc.mem_map(stack_base, 0x20000)
    scratch = 0x300000
    uc.mem_map(scratch, 0x10000)

    # Enable SCTLR.A (CP15 c1,0,c0,0 bit 1)
    sctlr = uc.reg_read(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0))
    uc.reg_write(UC_ARM_REG_CP_REG, (15, 0, 0, 1, 0, 0, 0, sctlr | 2))

    stop_addr = 0x200000

    # Test parse_persistence_blob at unaligned +1 offset
    blob = make_persistence_blob('IEEE', 'password', wlan_active=True, channel=6)
    blob_addr = scratch + 1  # deliberate unaligned address
    ap_addr = scratch + 0x1000
    uc.mem_write(blob_addr, blob)
    uc.reg_write(UC_ARM_REG_SP, stack_base + 0x10000)
    uc.reg_write(UC_ARM_REG_LR, stop_addr)
    uc.reg_write(UC_ARM_REG_R0, blob_addr)
    uc.reg_write(UC_ARM_REG_R1, len(blob))
    uc.reg_write(UC_ARM_REG_R2, ap_addr)
    uc.emu_start(fn_parse, stop_addr)
    assert uc.reg_read(UC_ARM_REG_R0) == 1, 'ARM32 parse_persistence_blob failed'

    # Test wcp_wcfg_verify_psk with IEEE 802.11i 4096-iter PBKDF2 vector on ARM32
    ssid_addr = scratch + 0x2001  # deliberate unaligned
    pmk_addr = scratch + 0x2101   # deliberate unaligned
    sm_addr = scratch + 0x2200
    pm_addr = scratch + 0x2204
    uc.mem_write(ssid_addr, b'IEEE\x00')
    uc.mem_write(pmk_addr, bytes.fromhex('f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e'))

    sp_args = stack_base + 0x10000 - 16
    uc.mem_write(sp_args, struct.pack('<II', sm_addr, pm_addr))
    uc.reg_write(UC_ARM_REG_SP, sp_args)
    uc.reg_write(UC_ARM_REG_LR, stop_addr)
    uc.reg_write(UC_ARM_REG_R0, ap_addr)
    uc.reg_write(UC_ARM_REG_R1, ssid_addr)
    uc.reg_write(UC_ARM_REG_R2, 4)
    uc.reg_write(UC_ARM_REG_R3, pmk_addr)
    uc.emu_start(fn_verify, stop_addr)
    assert uc.reg_read(UC_ARM_REG_R0) == 1, 'ARM32 verify_psk failed'
    assert struct.unpack('<I', uc.mem_read(sm_addr, 4))[0] == 1
    assert struct.unpack('<I', uc.mem_read(pm_addr, 4))[0] == 1

    # Test wcp_wcfg_format_uuid_v4 at unaligned +1 offsets under SCTLR.A=1
    uuid_in_addr = scratch + 0x2301
    uuid_out_addr = scratch + 0x2341
    uc.mem_write(uuid_in_addr, bytes.fromhex('0123456789abcdeffedcba9876543210'))
    uc.mem_write(uuid_out_addr, b'\xaa' * 40)
    uc.reg_write(UC_ARM_REG_SP, stack_base + 0x10000)
    uc.reg_write(UC_ARM_REG_LR, stop_addr)
    uc.reg_write(UC_ARM_REG_R0, uuid_in_addr)
    uc.reg_write(UC_ARM_REG_R1, uuid_out_addr)
    uc.emu_start(fn_uuid, stop_addr)
    uuid_got = bytes(uc.mem_read(uuid_out_addr, 37))
    assert uuid_got == b'01234567-89ab-4def-bedc-ba9876543210\x00', f'ARM32 format_uuid_v4 mismatch: {uuid_got!r}'

    # Test wcp_wcfg_parse_uaputl_cfg (Channel=0,1) & wcp_wcfg_match_live_ssid at unaligned +1 offsets under SCTLR.A=1
    cfg_bytes = b'ap_config={\n Channel=0,1\n SSID="TestAP"\n}\n'
    cfg_addr = scratch + 0x2401  # deliberate unaligned
    uap_struct_addr = scratch + 0x2500
    uc.mem_write(cfg_addr, cfg_bytes)
    uc.reg_write(UC_ARM_REG_SP, stack_base + 0x10000)
    uc.reg_write(UC_ARM_REG_LR, stop_addr)
    uc.reg_write(UC_ARM_REG_R0, cfg_addr)
    uc.reg_write(UC_ARM_REG_R1, len(cfg_bytes))
    uc.reg_write(UC_ARM_REG_R2, uap_struct_addr)
    uc.emu_start(fn_parse_cfg, stop_addr)
    assert uc.reg_read(UC_ARM_REG_R0) == 1, 'ARM32 parse_uaputl_cfg failed'

    for label, env_bytes, expected_rc in (
        ('match', b'TestAP\x00', 1),
        ('mismatch', b'Default16SSID000\x00', 0),
        ('empty', b'\x00', 0xffffffff),
    ):
        env_addr = scratch + 0x2601  # deliberate unaligned
        uc.mem_write(env_addr, env_bytes)
        uc.reg_write(UC_ARM_REG_SP, stack_base + 0x10000)
        uc.reg_write(UC_ARM_REG_LR, stop_addr)
        uc.reg_write(UC_ARM_REG_R0, uap_struct_addr)
        uc.reg_write(UC_ARM_REG_R1, env_addr)
        uc.emu_start(fn_match_live, stop_addr)
        assert uc.reg_read(UC_ARM_REG_R0) == expected_rc, f'ARM32 match_live_ssid ({label}) unexpected rc'

    print('PASS: Unicorn ARM32 (SCTLR.A=1) parse_persistence_blob, parse_uaputl_cfg, match_live_ssid, 4096-iter PBKDF2 verify_psk & format_uuid_v4 passed.')


def main():
    repo = Path(__file__).resolve().parents[1]
    native = repo / 'native'
    zig = default_zig()
    with tempfile.TemporaryDirectory(prefix='wcp_wcfg_test_') as td:
        td_path = Path(td)
        run_host_tests(zig, native, td_path)
        build_dir = Path(os.environ.get('WCP_BUILD_DIR') or repo / 'local').resolve()
        elf_out = build_dir / 'wcp_wifi_cfg'
        build_wifi_cfg(elf_out, zig=zig)
        run_unicorn_arm32_test(elf_out)


if __name__ == '__main__':
    main()
