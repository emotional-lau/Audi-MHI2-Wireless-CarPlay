"""Run the grafted P0916 Wi-Fi handover btstack binary (and optional mfi_signer) in Unicorn ARM."""

import argparse
from pathlib import Path
import struct

from test_btstack_auth_resp_arm import (
    BtstackAuthFixture,
    HEAP_BASE,
    RAM_DIR,
    SIGN_DONE,
    SIGN_GO,
    SIGN_REQ,
    SIGN_RSP,
    assert_no_secrets,
    csm_msg,
    finish_and_check_cleanup,
    make_frame,
    parse_frame,
    set_active_bt_profile,
)
from wcp_profiles import ALL_PROFILES

WIFI_CFG_PATH = RAM_DIR + 'wifi.once'


def tlv(pid, val=b''):
    return struct.pack('>HH', len(val) + 4, pid) + val


def parse_tlvs(blob):
    out = {}
    off = 0
    while off < len(blob):
        plen, pid = struct.unpack_from('>HH', blob, off)
        assert plen >= 4 and off + plen <= len(blob)
        out[pid] = blob[off + 4:off + plen]
        off += plen
    return out


def wcp_update_msg(status):
    return csm_msg(0x4e0d, tlv(0, bytes([status])))


def carplay_avail_msg(avail, *, include_wired=True):
    params = bytearray()
    if include_wired:
        params += tlv(0, tlv(0, b'\x00') + tlv(1, b'usbid\x00'))
    params += tlv(1, tlv(0, bytes([1 if avail else 0])))
    return csm_msg(0x4300, bytes(params))


def device_name_msg(name):
    return csm_msg(0x4e09, tlv(0, name.encode('utf-8') + b'\x00'))


def expected_5703(ssid, password, channel, sec=2):
    return csm_msg(
        0x5703,
        tlv(1, ssid.encode('utf-8') + b'\x00')
        + tlv(2, password.encode('ascii') + b'\x00')
        + tlv(3, bytes([sec]))
        + tlv(4, bytes([channel])),
    )


def assert_no_wifi_secrets(fixture, ssid, password, *, check_heap=True):
    raw_log = fixture.files[RAM_DIR + 'lifecycle.log']
    assert ssid.encode('utf-8') not in raw_log
    assert password.encode('ascii') not in raw_log
    if check_heap and fixture.heap > HEAP_BASE:
        heap_bytes = bytes(fixture.arm.mem_read(HEAP_BASE, fixture.heap - HEAP_BASE))
        assert ssid.encode('utf-8') not in heap_bytes, 'SSID remained in heap memory'
        assert password.encode('ascii') not in heap_bytes, 'passphrase remained in heap memory'


def make_wifi_blob(ssid, password, channel=11, sec=2, *, crlf=False):
    nl = '\r\n' if crlf else '\n'
    return f'P09W1{nl}{sec}{nl}{channel}{nl}{ssid}{nl}{password}{nl}'.encode('utf-8')


def setup_authenticated(candidate, fake_cert, challenge, expected_sig, *, rfcomm_mtu=48,
                        signer_bytes=None, on_usleep=None, wifi_blob=None, check_ident=False, profile=None):
    f = BtstackAuthFixture(
        candidate,
        fake_cert,
        rfcomm_mtu=rfcomm_mtu,
        signer_bytes=signer_bytes,
        expected_sig=expected_sig,
        on_usleep=on_usleep,
        profile=profile,
    )
    if wifi_blob is not None:
        f.files[WIFI_CFG_PATH] = bytearray(wifi_blob)

    f.start()
    assert 'P0916_IAP2_WIFI_HANDOVER_READY\n' in f.logs()
    f.connect()
    f.tx_bytes.clear()
    f.drain_tx()

    f.rx_bytes(bytes.fromhex('ff550200ee10'))
    _, seq, ack, sess, params = f.consume_tx_frame()
    assert (seq, ack, sess) == (0x2b, 0x00, 0x00)
    f.drain_tx()

    peer_params = bytearray(params)
    peer_params[2] = f.peer_receive_limit >> 8
    peer_params[3] = f.peer_receive_limit & 0xff
    f.rx_bytes(make_frame(0xc0, 0x40, 0x2b, 0x00, bytes(peer_params)))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2b, 0x40, 0x00)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x41, 0x2b, 0x02, csm_msg(0x1d00)))
    ctrl, seq, ack, sess, id_msg = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2c, 0x41, 0x02)
    if check_ident:
        assert id_msg[:4] == b'\x40\x40' + struct.pack('>H', len(id_msg))
        assert id_msg[4:6] == b'\x1d\x01'
        tlvs = parse_tlvs(id_msg[6:])
        sent_ids = [struct.unpack_from('>H', tlvs[6], i)[0] for i in range(0, len(tlvs[6]), 2)]
        recv_ids = [struct.unpack_from('>H', tlvs[7], i)[0] for i in range(0, len(tlvs[7]), 2)]
        assert sent_ids == [0xaa01, 0xaa03, 0x5703, 0x4301]
        assert recv_ids == [0xaa00, 0xaa02, 0xaa04, 0xaa05, 0x5702, 0x4300, 0x4e09, 0x4e0d]
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x42, 0x2c, 0x02, csm_msg(0x1d02)))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2c, 0x42, 0x00)
    f.drain_tx()

    f.rfcomm_mtu = f.post_identify_mtu
    f.rx_bytes(make_frame(0x40, 0x43, 0x2c, 0x02, csm_msg(0xaa00)))
    f.drain_tx()
    f.tx_bytes.clear()

    challenge_msg = csm_msg(0xaa02, struct.pack('>HH', 24, 0) + challenge)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2d, 0x44, 0x00)
    f.drain_tx()
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    return f


def finish_auth(f, *, defer_last_aa03_tx=False):
    if defer_last_aa03_tx:
        while len(f.tx_bytes) < 148:
            assert f.tx_queue
            f.drain_tx(count=1)
        assert len(f.tx_queue) == 1
        f.tx_bytes.clear()
        return
    f.drain_tx()
    f.tx_bytes.clear()


def verify_all(candidate, signer_bytes=None, profile='p0916'):
    prev_profile = set_active_bt_profile(profile)
    try:
        _verify_all_impl(candidate, signer_bytes=signer_bytes, profile=profile)
    finally:
        set_active_bt_profile(prev_profile)


def _verify_all_impl(candidate, signer_bytes=None, profile='p0916'):
    fake_cert = bytes((i * 7 + 3) & 0xff for i in range(908))
    challenge = bytes(range(10, 30))
    expected_sig = bytes((255 - (i * 3)) & 0xff for i in range(128))
    accept_msg = csm_msg(0xaa05)
    wifi_req_msg = csm_msg(0x5702)

    def mock_responder(status=0, sig=expected_sig, sig_len=128):
        def _cb(fix, tick):
            if tick == 1:
                assert SIGN_GO in fix.files and SIGN_REQ in fix.files
                req = fix.files.pop(SIGN_REQ)
                fix.files.pop(SIGN_GO)
                magic, glo, ghi, ch = struct.unpack('<III20s', req)
                assert magic == 0x51393050 and ch == challenge
                fix.files[SIGN_RSP] = bytearray(
                    struct.pack('<IIIiI128s', 0x52393050, glo, ghi, status, sig_len, sig)
                )
                fix.files[SIGN_DONE] = bytearray()
        return _cb

    # 1. Happy path: coupled real mfi_signer + MTU=48 multi-chunk + special chars in passphrase +
    #    0x5702 -> 0x5703 -> PEER_ACK -> 0x4E0D -> 0x4300 + zero heap/log secrets.
    ssid1 = 'TestCarPlayAP'
    pass1 = 'Pass!\\-123456'
    ch1 = 11
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=48,
        signer_bytes=signer_bytes,
        on_usleep=None if signer_bytes is not None else mock_responder(),
        wifi_blob=make_wifi_blob(ssid1, pass1, ch1),
        check_ident=True,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert 'P0916_IAP2_AUTH_ACCEPTED\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()

    credits_before = f.channel_credits
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    assert f.channel_credits == credits_before + 1
    assert WIFI_CFG_PATH not in f.files, 'wifi.once was not unlinked immediately on read'
    assert f.tx_queue and 'P0916_IAP2_WIFI_CFG_TX_START\n' in f.logs()
    assert 'P0916_IAP2_WIFI_CFG_TX_DONE\n' not in f.logs()
    f.drain_tx()
    assert 'P0916_IAP2_WIFI_CFG_TX_DONE\n' in f.logs()
    assert f'P0916_IAP2_WIFI_CFG_SSID_LEN status=0x{len(ssid1):08x}\n' in f.logs()
    assert f'P0916_IAP2_WIFI_CFG_CHANNEL status=0x{ch1:08x}\n' in f.logs()
    ctrl, seq, ack, sess, wifi_rsp = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2f, 0x46, 0x02)
    assert wifi_rsp == expected_5703(ssid1, pass1, ch1)
    # Cross-check against exact iap2-csm vectors.txt style (param lengths & IDs).
    assert wifi_rsp[:6] == b'\x40\x40' + struct.pack('>HH', 26 + len(ssid1) + len(pass1), 0x5703)

    # Bare ACK for 0x5703, then 0x4E0D status=1, then 0x4300 wireless.available=1
    f.rx_bytes(make_frame(0x40, 0x46, 0x2f, 0x00))
    assert 'P0916_IAP2_WIFI_CFG_PEER_ACK\n' in f.logs()

    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, wcp_update_msg(1)))
    assert 'P0916_IAP2_WCP_UPDATE status=0x00000001\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x47, 0x00)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x48, 0x2f, 0x02, carplay_avail_msg(True)))
    assert 'P0916_IAP2_CARPLAY_AVAIL status=0x00000001\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x48, 0x00)
    f.drain_tx()

    assert_no_secrets(f, fake_cert, challenge, expected_sig)
    assert_no_wifi_secrets(f, ssid1, pass1, check_heap=True)
    finish_and_check_cleanup(f)

    # 2. Early/piggybacked 0xAA05 + 0x5702 before last chunk of 0xAA03 completes TX
    ssid2 = 'Audi_MMI_Test'
    pass2 = 'MyTestPass99'
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=48,
        on_usleep=mock_responder(),
        wifi_blob=make_wifi_blob(ssid2, pass2, 6, crlf=True),
    )
    finish_auth(f, defer_last_aa03_tx=True)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg + wifi_req_msg))
    assert 'P0916_IAP2_AUTH_EARLY_ACCEPT\n' in f.logs()
    assert 'P0916_IAP2_WIFI_CFG_TX_START\n' not in f.logs()
    # Finish last 0xAA03 chunk -> immediately queues chunk 1 of 0x5703!
    f.drain_tx(count=1)
    assert 'P0916_IAP2_AUTH_ACCEPTED\n' in f.logs()
    assert 'P0916_IAP2_WIFI_CFG_TX_START\n' in f.logs()
    f.drain_tx()
    assert 'P0916_IAP2_WIFI_CFG_TX_DONE\n' in f.logs()
    ctrl, seq, ack, sess, wifi_rsp = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2f, 0x45, 0x02)
    assert wifi_rsp == expected_5703(ssid2, pass2, 6)
    assert_no_secrets(f, fake_cert, challenge, expected_sig)
    assert_no_wifi_secrets(f, ssid2, pass2, check_heap=True)
    finish_and_check_cleanup(f)

    # 3. 0x4E09 + 0x4E0D before 0x5702, plus concurrent 0x4E0D arriving while 0x5703 is mid-TX
    #    (with peer ACK still 0x2e), followed by 0x4300 ACKing 0x2f.
    ssid3 = 'ConcurrentAP'
    pass3 = 'SecretKey007!'
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=48,
        on_usleep=mock_responder(),
        wifi_blob=make_wifi_blob(ssid3, pass3, 1),
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, device_name_msg('Test iPhone') + wcp_update_msg(0)))
    assert 'P0916_IAP2_POST_AUTH_MSG_ID status=0x00004e09\n' in f.logs()
    assert 'P0916_IAP2_WCP_UPDATE status=0x00000000\n' in f.logs()
    assert 'Test iPhone' not in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x46, 0x00)
    f.drain_tx()
    f.tx_bytes.clear()

    # Now 0x5702 -> 0x5703 starts (3 chunks for 75B @ MTU=48 -> 48 + 27 or 2 chunks!)
    f.rx_bytes(make_frame(0x40, 0x47, 0x2e, 0x02, wifi_req_msg))
    assert len(f.tx_queue) == 1 and 'P0916_IAP2_WIFI_CFG_TX_DONE\n' not in f.logs()
    f.drain_tx(count=1)  # chunk 1 finishes -> queues chunk 2
    assert len(f.tx_queue) == 1 and 'P0916_IAP2_WIFI_CFG_TX_DONE\n' not in f.logs()

    # Concurrent 0x4E0D arrives MID-0x5703 TX with peer ACK still 0x2e!
    f.rx_bytes(make_frame(0x40, 0x48, 0x2e, 0x02, wcp_update_msg(1)))
    assert 'P0916_IAP2_AUTH_UNEXPECTED_FRAME' not in f.logs()
    assert 'P0916_IAP2_WCP_UPDATE status=0x00000001\n' in f.logs()
    assert len(f.tx_queue) == 1, 'bare ACK must be deferred, never interleaved into 0x5703!'

    # Complete remaining 0x5703 chunk -> verify 0x5703 intact AND deferred bare ACK queued immediately after!
    f.drain_tx(count=1)
    assert 'P0916_IAP2_WIFI_CFG_TX_DONE\n' in f.logs()
    assert len(f.tx_queue) == 1  # deferred bare ACK for seq=0x2f, ack=0x48
    assert len(f.tx_bytes) > 9
    frame_5703 = bytes(f.tx_bytes[:-9])
    ack_frame = bytes(f.tx_bytes[-9:])
    f.tx_bytes.clear()
    f.drain_tx(count=1)
    assert parse_frame(ack_frame)[:4] == (0x40, 0x2f, 0x48, 0x00)
    assert parse_frame(frame_5703)[4] == expected_5703(ssid3, pass3, 1)

    # Next frame 0x4300 ACKs 0x2f
    f.rx_bytes(make_frame(0x40, 0x49, 0x2f, 0x02, carplay_avail_msg(True, include_wired=False)))
    assert 'P0916_IAP2_WIFI_CFG_PEER_ACK\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_AVAIL status=0x00000001\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x49, 0x00)
    f.drain_tx()

    assert_no_wifi_secrets(f, ssid3, pass3, check_heap=True)
    finish_and_check_cleanup(f)

    # 4. Duplicate 0x5702 -> logs DUP_REQ and cleanly bare-ACKs with seq=0x2f
    ssid4 = 'DupSSID'
    pass4 = 'DupPass888'
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=256,
        on_usleep=mock_responder(),
        wifi_blob=make_wifi_blob(ssid4, pass4, 11),
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    f.drain_tx()
    f.tx_bytes.clear()
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x46, 0x02)
    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, wifi_req_msg))
    assert 'P0916_IAP2_WIFI_CFG_DUP_REQ\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x47, 0x00)
    f.drain_tx()
    assert_no_wifi_secrets(f, ssid4, pass4, check_heap=True)
    finish_and_check_cleanup(f)

    # 5. Peer security drop (peer[0xef] = 0) before 0x5702 -> rejects, unlinks wifi.once, sends NO 0x5703!
    ssid5 = 'SecDropAP'
    pass5 = 'ShouldNotLeak1'
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=256,
        on_usleep=mock_responder(),
        wifi_blob=make_wifi_blob(ssid5, pass5, 11),
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    f.drain_tx()
    f.tx_bytes.clear()
    f.peer_data[0xef] = 0
    f.update_peer()
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    assert 'P0916_BTSEC_WIFI_CFG status=0x02020002\n' in f.logs()
    assert 'P0916_IAP2_WIFI_CFG_SEC_REJECT\n' in f.logs()
    assert WIFI_CFG_PATH not in f.files
    assert not f.tx_bytes
    assert_no_wifi_secrets(f, ssid5, pass5, check_heap=True)
    finish_and_check_cleanup(f)

    # 6. Missing or malformed wifi.once -> logs LOAD_FAIL, sends NO 0x5703, keeps link alive & ACKs!
    for bad_blob in (None, b'BAD\n2\n11\nSSID\nPassword8\n', make_wifi_blob('ShortPassAP', 'short', 11)):
        f = setup_authenticated(
            candidate,
            fake_cert,
            challenge,
            expected_sig,
            rfcomm_mtu=256,
            on_usleep=mock_responder(),
            wifi_blob=bad_blob,
        )
        finish_auth(f)
        f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
        f.drain_tx()
        f.tx_bytes.clear()
        f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
        assert 'P0916_IAP2_WIFI_CFG_LOAD_FAIL\n' in f.logs()
        assert WIFI_CFG_PATH not in f.files
        assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x46, 0x00)
        f.drain_tx()
        finish_and_check_cleanup(f)

    # 7. Disconnect (event 4) mid-0x5703 TX -> zeroes wifi_frame in heap, unlinks wifi.once, zero leaks
    ssid7 = 'DropMidTxAP'
    pass7 = 'MidTxSecret999'
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=48,
        on_usleep=mock_responder(),
        wifi_blob=make_wifi_blob(ssid7, pass7, 11),
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    f.drain_tx()
    f.tx_bytes.clear()
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    assert len(f.tx_queue) == 1
    f.files[WIFI_CFG_PATH] = bytearray(b'stale')
    f.send_rf_event(4)
    assert WIFI_CFG_PATH not in f.files
    assert_no_wifi_secrets(f, ssid7, pass7, check_heap=True)
    finish_and_check_cleanup(f)

    mode_label = 'coupled mfi_signer + btstack' if signer_bytes is not None else 'btstack (mocked IPC)'
    print(f'PASS: [{profile}] All 7 Wi-Fi handover ARM Unicorn scenarios passed ({mode_label}).')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--signer', type=Path, help='optional mfi_signer for coupled end-to-end IPC check')
    args = parser.parse_args()
    verify_all(args.candidate.read_bytes(), args.signer.read_bytes() if args.signer else None, profile=args.profile)
