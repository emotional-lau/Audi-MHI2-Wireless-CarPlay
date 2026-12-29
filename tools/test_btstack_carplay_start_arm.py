"""Run the grafted P0916 CarPlayStartSession btstack binary (and optional mfi_signer) in Unicorn ARM."""

import argparse
from pathlib import Path
import struct

from test_btstack_auth_resp_arm import (
    CERT_PATH,
    DETECT_BYTES,
    HEAP_BASE,
    PEER_OBJ,
    SIGN_DONE,
    SIGN_GO,
    SIGN_REQ,
    SIGN_RSP,
    STACK,
    STOP_SITES,
    WCP_BT_MAC_PATH,
    assert_no_secrets,
    csm_msg,
    finish_and_check_cleanup,
    make_frame,
    set_active_bt_profile,
)
from wcp_profiles import ALL_PROFILES, resolve_profile
from test_btstack_wifi_handover_arm import (
    WIFI_CFG_PATH,
    assert_no_wifi_secrets,
    carplay_avail_msg,
    device_name_msg,
    expected_5703,
    finish_auth,
    make_wifi_blob,
    setup_authenticated,
    tlv,
    wcp_update_msg,
)

STA_READY_PATH = '/ramdisk/p0916-btstack-trial/sta.ready'
CARPLAY_START_ACKED_PATH = '/ramdisk/p0916-btstack-trial/carplay_start.acked'
AUTH_PEER_MAC_PATH = '/ramdisk/p0916-btstack-trial/auth_peer.bin'
SI_WCP_TRIGGER_PATH = '/ramdisk/p0916-btstack-trial/si_wcp.trigger'
WCP_BT_RELEASE_PATH = '/ramdisk/p0916-btstack-trial/wcp_bt_release.flag'
WCP_REARM_REQ_PATH = '/ramdisk/p0916-btstack-trial/wcp_rearm.req'
WCP_AIRPLAY_ACTIVE_PATH = '/ramdisk/p0916-btstack-trial/wcp_airplay.active'
WCP_BT_DIAL_REQ_PATH = '/ramdisk/p0916-btstack-trial/wcp_bt_dial.req'
WCP_MANUAL_DISC_PATH = '/ramdisk/p0916-btstack-trial/wcp_manual_disc.flag'
WCP_WIRED_ACTIVE_PATH = '/ramdisk/p0916-btstack-trial/wired_carplay.active'
LAST_BT_PEER_PATH = '/ramdisk/p0916-btstack-trial/last_bt_peer.bin'
AUTH_PEER_NAME_PATH = '/ramdisk/p0916-btstack-trial/auth_peer_name.txt'
PEER_OBJ_2 = STACK + 0x33000
SDP_CH_FMT = bytes.fromhex('350c3503190100350519000308')


def make_rem_dev(mac_msb, *, sec=b'\x02\x02\x02', state=3, link_type=1):
    buf = bytearray(0x100)
    buf[0x0c] = link_type
    buf[0x0d:0x13] = bytes(reversed(mac_msb))
    buf[0x26] = state
    buf[0xee:0xf1] = sec
    return buf


def complete_iap2_handshake(f, fake_cert, challenge, *, client=False):
    from test_btstack_auth_resp_arm import csm_msg, DETECT_BYTES, PEER_OBJ
    if not client:
        f.connect()
    assert f.tx_bytes == DETECT_BYTES
    f.tx_bytes.clear()
    f.drain_tx(client=client)

    f.rx_bytes(DETECT_BYTES, client=client)
    ctrl, seq, ack, sess, params = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x80, 0x2b, 0x00, 0x00)
    f.drain_tx(client=client)

    peer_params = bytearray(params)
    peer_params[2] = f.peer_receive_limit >> 8
    peer_params[3] = f.peer_receive_limit & 0xff
    f.rx_bytes(make_frame(0xc0, 0x40, 0x2b, 0x00, bytes(peer_params)), client=client)
    assert f.consume_tx_frame()[:4] == (0x40, 0x2b, 0x40, 0x00)
    f.drain_tx(client=client)

    f.rx_bytes(make_frame(0x40, 0x41, 0x2b, 0x02, csm_msg(0x1d00)), client=client)
    ctrl, seq, ack, sess, id_msg = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2c, 0x41, 0x02)
    assert b'\xaa\x01\xaa\x03' in id_msg
    f.drain_tx(client=client)

    f.rx_bytes(make_frame(0x40, 0x42, 0x2c, 0x02, csm_msg(0x1d02)), client=client)
    assert f.consume_tx_frame()[:4] == (0x40, 0x2c, 0x42, 0x00)
    f.drain_tx(client=client)

    f.rfcomm_mtu = f.post_identify_mtu
    f.rx_bytes(make_frame(0x40, 0x43, 0x2c, 0x02, csm_msg(0xaa00)), client=client)
    f.drain_tx(client=client)
    ctrl, seq, ack, sess, cert_msg = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2d, 0x43, 0x02)
    assert cert_msg == csm_msg(0xaa01, struct.pack('>HH', len(fake_cert) + 4, 0) + fake_cert)

    challenge_msg = csm_msg(0xaa02, struct.pack('>HH', 24, 0) + challenge)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg), client=client)
    assert f.consume_tx_frame()[:4] == (0x40, 0x2d, 0x44, 0x00)
    f.drain_tx(client=client)
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    f.drain_tx(client=client)
    f.tx_bytes.clear()


def make_outbound_fixture(candidate, fake_cert, challenge, expected_sig, mock_responder,
                          wifi_blob, *, sdp_ch=4, via_dial_req=False):
    from test_btstack_auth_resp_arm import BtstackAuthFixture, PEER_OBJ
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder,
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi_blob)
    if not via_dial_req:
        f.me_acl_up = True
    f.start()
    assert f.cmgr_handler is not None
    if via_dial_req:
        f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
        f.fire_timer(ms=2000)
        assert WCP_BT_DIAL_REQ_PATH not in f.files
        assert 'P0916_CLI_DIAL_REQ\n' in f.logs()
        assert f.cmgr_create_calls == 1 and f.cmgr_link_held
        f.send_cmgr_event(1, 0)
    else:
        f.fire_timer(ms=2000)
        f.fire_timer(ms=2000)
        assert 'P0916_CLI_AUTO_START\n' not in f.logs()
        f.fire_timer(ms=2000)
        assert 'P0916_CLI_AUTO_START\n' in f.logs()
    assert len(f.sdp_queries) == 1
    assert bytes.fromhex('00000000decafadedecadeafdecacafe') in f.sdp_queries[0][3]
    f.send_sdp_event(0x46, SDP_CH_FMT + bytes([sdp_ch]))
    assert len(f.rf_client_opens) == 1 and f.rf_client_opens[0][1] == sdp_ch
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    assert 'P0916_CLI_RF_OPEN\n' in f.logs()
    return f


def make_wcp_wifi_blob(ssid, password, channel=11, ip_addr='10.173.189.1', port=5000,
                       dev_id=None, pairing_id='550e8400-e29b-41d4-a716-446655440000',
                       srcver='210.81', sec=2, *, crlf=False):
    if dev_id is None:
        dev_id = ':'.join(('00', '11', '22', '33', '44', '55'))
    nl = '\r\n' if crlf else '\n'
    return (
        f'P09W2{nl}{sec}{nl}{channel}{nl}{ssid}{nl}{password}{nl}'
        f'{ip_addr}{nl}{port}{nl}{dev_id}{nl}{pairing_id}{nl}{srcver}{nl}'
    ).encode('utf-8')


def expected_full_4301(ssid, password, channel, ip_addr, port, dev_id, pairing_id, srcver, sec=2):
    wireless_grp = (
        tlv(0, ssid.encode('utf-8') + b'\x00')
        + tlv(1, password.encode('ascii') + b'\x00')
        + tlv(2, bytes([channel]))
        + tlv(3, ip_addr.encode('ascii') + b'\x00')
        + tlv(4, bytes([sec]))
    )
    return csm_msg(
        0x4301,
        tlv(1, wireless_grp)
        + tlv(2, struct.pack('>I', port))
        + tlv(3, dev_id.encode('ascii') + b'\x00')
        + tlv(4, pairing_id.encode('ascii') + b'\x00')
        + tlv(5, srcver.encode('ascii') + b'\x00'),
    )


def assert_no_wcp_secrets(fixture, ssid, password, dev_id, pairing_id, *, check_heap=True):
    assert_no_wifi_secrets(fixture, ssid, password, check_heap=check_heap)
    raw_log = fixture.files['/ramdisk/p0916-btstack-trial/lifecycle.log']
    for secret in (dev_id, pairing_id):
        assert secret.encode('ascii') not in raw_log
    if check_heap and fixture.heap > 0x521000:
        from test_btstack_auth_resp_arm import HEAP_BASE
        heap_bytes = bytes(fixture.arm.mem_read(HEAP_BASE, fixture.heap - HEAP_BASE))
        for secret in (dev_id, pairing_id):
            assert secret.encode('ascii') not in heap_bytes, f'{secret} remained in heap'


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
    expected_4301 = csm_msg(0x4301)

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

    # 1. Direct 0x4300 (group TLV) after 0x5703 -> immediately sends 0x4301 (trigger=1) -> PEER_ACK
    ssid1 = 'Audi_MMI_6541'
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
    assert 'P0916_IAP2_CARPLAY_START_READY\n' in f.logs()
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()
    assert bytes(f.files[AUTH_PEER_MAC_PATH]) == bytes(reversed(f.peer_data[0x0d:0x13]))

    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    ctrl, seq, ack, sess, wifi_rsp = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2f, 0x46, 0x02)
    assert wifi_rsp == expected_5703(ssid1, pass1, ch1)

    f.rx_bytes(make_frame(0x40, 0x46, 0x2f, 0x00))
    assert 'P0916_IAP2_WIFI_CFG_PEER_ACK\n' in f.logs()

    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, wcp_update_msg(1)))
    assert 'P0916_IAP2_WCP_UPDATE status=0x00000001\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x47, 0x00)
    f.drain_tx()

    # Receive 0x4300 wireless.available=1 -> must immediately transmit 0x4301 (seq=0x30, ack=0x48)!
    f.rx_bytes(make_frame(0x40, 0x48, 0x2f, 0x02, carplay_avail_msg(True)))
    assert 'P0916_IAP2_CARPLAY_AVAIL status=0x00000001\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_TRIGGER status=0x00000001\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_TX_START\n' in f.logs()
    f.drain_tx()
    assert 'P0916_IAP2_CARPLAY_START_TX_DONE\n' in f.logs()
    ctrl, seq, ack, sess, cp_msg = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x30, 0x48, 0x02)
    assert cp_msg == expected_4301

    # Peer bare-ACKs 0x4301 (ack=0x30)
    f.rx_bytes(make_frame(0x40, 0x48, 0x30, 0x00))
    assert 'P0916_IAP2_CARPLAY_START_PEER_ACK\n' in f.logs()

    assert_no_secrets(f, fake_cert, challenge, expected_sig)
    assert_no_wifi_secrets(f, ssid1, pass1, check_heap=True)
    finish_and_check_cleanup(f)

    # 2. Passive incoming MUST NOT fire premature trigger=2 on sta.ready without 0x4300
    #    (protects iPhone "Connect CarPlay" sheet); must wait for 0x4300 -> trigger=1!
    ssid2 = 'Audi_MMI_6541'
    pass2 = 'RealCarPass9'
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=128,
        on_usleep=mock_responder(),
        wifi_blob=make_wifi_blob(ssid2, pass2, 11),
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()
    assert bytes(f.files[AUTH_PEER_MAC_PATH]) == bytes(reversed(f.peer_data[0x0d:0x13]))

    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x46, 0x02)
    assert any(ms == 1000 for ms, _ in f.active_timers.values())

    f.rx_bytes(make_frame(0x40, 0x46, 0x2f, 0x00))
    assert 'P0916_IAP2_WIFI_CFG_PEER_ACK\n' in f.logs()

    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, wcp_update_msg(1)))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x47, 0x00)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x48, 0x2f, 0x02, device_name_msg('Test-iPhone')))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x48, 0x00)
    f.drain_tx()

    f.files[STA_READY_PATH] = bytearray()
    for _ in range(5):
        f.fire_timer(ms=1000)
        assert 'P0916_IAP2_CARPLAY_START_TX_START\n' not in f.logs()

    # Now iPhone user taps Connect -> sends 0x4300 -> immediately transmits 0x4301 (trigger=1)!
    f.rx_bytes(make_frame(0x40, 0x49, 0x2f, 0x02, carplay_avail_msg(True)))
    assert 'P0916_IAP2_CARPLAY_START_TRIGGER status=0x00000001\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_TX_START\n' in f.logs()
    f.drain_tx()
    assert 'P0916_IAP2_CARPLAY_START_TX_DONE\n' in f.logs()
    ctrl, seq, ack, sess, cp_msg = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x30, 0x49, 0x02)
    assert cp_msg == expected_4301

    f.rx_bytes(make_frame(0x40, 0x4a, 0x30, 0x02, device_name_msg('Test-iPhone')))
    assert 'P0916_IAP2_CARPLAY_START_PEER_ACK\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x30, 0x4a, 0x00)
    f.drain_tx()

    assert_no_wifi_secrets(f, ssid2, pass2, check_heap=True)
    finish_and_check_cleanup(f)

    # 3. 0x4300 (scalar TLV pid=1, plen=5) arriving mid-0x5703 TX -> defers 0x4301 until 0x5703 finishes TX!
    ssid3 = 'MidTxCarPlayAP'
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
    assert bytes(f.files[AUTH_PEER_MAC_PATH]) == bytes(reversed(f.peer_data[0x0d:0x13]))

    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx(count=1)  # chunk 1 of 0x5703 sent, chunk 2 queued
    assert len(f.tx_queue) == 1

    scalar_4300 = csm_msg(0x4300, tlv(1, b'\x01'))
    f.rx_bytes(make_frame(0x40, 0x47, 0x2e, 0x02, scalar_4300))
    assert 'P0916_IAP2_CARPLAY_AVAIL status=0x00000001\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_TX_START\n' not in f.logs()
    assert len(f.tx_queue) == 1, '0x4301 must not interleave into multi-chunk 0x5703!'

    # Drain chunk 2 of 0x5703 -> immediately queues 0x4301!
    f.drain_tx(count=1)
    assert 'P0916_IAP2_WIFI_CFG_TX_DONE\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_TX_START\n' in f.logs()
    assert len(f.tx_queue) == 1
    assert len(f.tx_bytes) > 16
    frame_5703 = bytes(f.tx_bytes[:-16])
    frame_4301 = bytes(f.tx_bytes[-16:])
    f.tx_bytes.clear()
    f.drain_tx(count=1)
    assert 'P0916_IAP2_CARPLAY_START_TX_DONE\n' in f.logs()

    from test_btstack_auth_resp_arm import parse_frame
    ctrl, seq, ack, sess, wifi_rsp = parse_frame(frame_5703)
    assert (ctrl, seq, ack, sess) == (0x40, 0x2f, 0x46, 0x02)
    assert wifi_rsp == expected_5703(ssid3, pass3, 1)
    ctrl, seq, ack, sess, cp_msg = parse_frame(frame_4301)
    assert (ctrl, seq, ack, sess) == (0x40, 0x30, 0x47, 0x02)
    assert cp_msg == expected_4301

    assert_no_wifi_secrets(f, ssid3, pass3, check_heap=True)
    finish_and_check_cleanup(f)

    # 4. 0x4300 with wireless_avail=0 -> bare ACKs, does NOT send 0x4301;
    #    then peer security drops before valid 0x4300 -> logs SEC_REJECT, sends NO 0x4301!
    ssid4 = 'SecCheckAP'
    pass4 = 'SecCheckPass1'
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=128,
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

    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(False)))
    assert 'P0916_IAP2_CARPLAY_AVAIL status=0x00000000\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_TX_START\n' not in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x47, 0x00)
    f.drain_tx()

    f.peer_data[0xef] = 0
    f.update_peer()
    f.rx_bytes(make_frame(0x40, 0x48, 0x2f, 0x02, carplay_avail_msg(True)))
    assert 'P0916_BTSEC_CARPLAY_START status=0x02020002\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_SEC_REJECT\n' in f.logs()
    assert not f.tx_bytes

    assert_no_wifi_secrets(f, ssid4, pass4, check_heap=True)
    finish_and_check_cleanup(f)

    # 5. P09W2 full 0x4301 TLVs (group 1 + port 2 + dev_id 3 + pi 4 + srcver 5) over multi-chunk RFCOMM MTU=48
    ssid5 = 'Audi_MMI_TEST'
    pass5 = 'FullWcpSecret2026!'
    ip5 = '10.173.189.1'
    port5 = 5000
    dev5 = ':'.join(('02', '11', '22', '33', '44', '55'))
    pi5 = '550e8400-e29b-41d4-a716-446655440000'
    ver5 = '210.81'
    expected_full = expected_full_4301(ssid5, pass5, 11, ip5, port5, dev5, pi5, ver5)
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=48,
        signer_bytes=signer_bytes,
        on_usleep=None if signer_bytes is not None else mock_responder(),
        wifi_blob=make_wcp_wifi_blob(ssid5, pass5, 11, ip5, port5, dev5, pi5, ver5, crlf=True),
        check_ident=True,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()
    assert bytes(f.files[AUTH_PEER_MAC_PATH]) == bytes(reversed(f.peer_data[0x0d:0x13]))

    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    assert SI_WCP_TRIGGER_PATH in f.files
    f.drain_tx()
    ctrl, seq, ack, sess, wifi_rsp = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2f, 0x46, 0x02)
    assert wifi_rsp == expected_5703(ssid5, pass5, 11)

    f.files.pop(SI_WCP_TRIGGER_PATH, None)
    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)))
    assert SI_WCP_TRIGGER_PATH in f.files
    assert 'P0916_IAP2_CARPLAY_START_TRIGGER status=0x00000001\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_HAS_PARAMS status=0x00000001\n' in f.logs()
    assert len(f.tx_queue) == 1
    f.drain_tx()
    assert 'P0916_IAP2_CARPLAY_START_TX_DONE\n' in f.logs()
    ctrl, seq, ack, sess, cp_msg = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x30, 0x47, 0x02)
    assert cp_msg == expected_full

    f.rx_bytes(make_frame(0x40, 0x47, 0x30, 0x00))
    assert 'P0916_IAP2_CARPLAY_START_PEER_ACK\n' in f.logs()
    assert CARPLAY_START_ACKED_PATH in f.files
    assert AUTH_PEER_MAC_PATH in f.files
    # Stage 6B-2: RFCOMM disconnect after Wi-Fi handover MUST retain auth_peer.bin & si_wcp.trigger
    # for _carplay-ctrl._tcp reconnect until p0916_before_bt_stopped().
    f.send_rf_event(4)
    assert AUTH_PEER_MAC_PATH in f.files
    assert SI_WCP_TRIGGER_PATH in f.files
    assert_no_wcp_secrets(f, ssid5, pass5, dev5, pi5, check_heap=True)
    finish_and_check_cleanup(f)
    assert CARPLAY_START_ACKED_PATH not in f.files
    assert AUTH_PEER_MAC_PATH not in f.files
    assert SI_WCP_TRIGGER_PATH not in f.files

    # 6. Outbound client 0x4301 trigger=2 fallback after 4s grace + non-interleaving trigger=1 mid-TX:
    #    Outbound RFCOMM -> 0x5702 -> 0x5703 -> 0x4E0D -> sta.ready -> 4 ticks -> trigger=2 (seq=0x30) ->
    #    0x4300 arrives mid-TX -> defers trigger=1 (seq=0x31) until trigger=2 completes!
    f = make_outbound_fixture(
        candidate, fake_cert, challenge, expected_sig, mock_responder(),
        make_wcp_wifi_blob(ssid5, pass5, 11, ip5, port5, dev5, pi5, ver5), sdp_ch=6,
    )
    complete_iap2_handshake(f, fake_cert, challenge, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg), client=True)
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx(client=True)
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg), client=True)
    f.drain_tx(client=True)
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x46, 0x02)
    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, wcp_update_msg(1)), client=True)
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x47, 0x00)
    f.drain_tx(client=True)

    f.files[STA_READY_PATH] = bytearray()
    for _ in range(3):
        f.fire_timer(ms=1000)
        assert 'P0916_IAP2_CARPLAY_START_TX_START\n' not in f.logs()
    f.fire_timer(ms=1000)
    assert 'P0916_IAP2_CARPLAY_START_TRIGGER status=0x00000002\n' in f.logs()
    assert len(f.tx_queue) == 1
    f.drain_tx(count=1, client=True)
    assert len(f.tx_queue) == 1
    f.rx_bytes(make_frame(0x40, 0x48, 0x2f, 0x02, carplay_avail_msg(True)), client=True)
    assert 'P0916_IAP2_CARPLAY_AVAIL status=0x00000001\n' in f.logs()
    assert len(f.tx_queue) == 1
    assert 'P0916_IAP2_CARPLAY_START_TRIGGER status=0x00000001\n' not in f.logs()

    while 'P0916_IAP2_CARPLAY_START_TRIGGER status=0x00000001\n' not in f.logs():
        assert f.tx_queue
        f.drain_tx(count=1, client=True)
    assert len(f.tx_queue) == 1
    f.drain_tx(client=True)
    frame_len = 10 + len(expected_full)
    assert len(f.tx_bytes) == 2 * frame_len
    from test_btstack_auth_resp_arm import parse_frame
    assert parse_frame(bytes(f.tx_bytes[:frame_len])) == (0x40, 0x30, 0x47, 0x02, expected_full)
    assert parse_frame(bytes(f.tx_bytes[frame_len:])) == (0x40, 0x31, 0x48, 0x02, expected_full)
    f.tx_bytes.clear()

    f.rx_bytes(make_frame(0x40, 0x48, 0x31, 0x00), client=True)
    assert f.logs().count('P0916_IAP2_CARPLAY_START_PEER_ACK\n') >= 1
    assert CARPLAY_START_ACKED_PATH in f.files
    assert AUTH_PEER_MAC_PATH in f.files
    assert_no_wcp_secrets(f, ssid5, pass5, dev5, pi5, check_heap=True)
    finish_and_check_cleanup(f)
    assert AUTH_PEER_MAC_PATH not in f.files

    # 7. Early 0x4300 BEFORE 0x5702 (e.g. iPhone with saved Wi-Fi profile):
    #    Must send full parameterized 0x4301 (HAS_PARAMS=1) immediately, keep wcp_cfg for
    #    subsequent 0x5702 -> 0x5703, then wipe all heap secrets & unlink auth_peer.bin on stop!
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=48,
        signer_bytes=signer_bytes,
        on_usleep=None if signer_bytes is not None else mock_responder(),
        wifi_blob=make_wcp_wifi_blob(ssid5, pass5, 11, ip5, port5, dev5, pi5, ver5),
        check_ident=True,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()
    assert bytes(f.files[AUTH_PEER_MAC_PATH]) == bytes(reversed(f.peer_data[0x0d:0x13]))

    # iPhone sends 0x4300 BEFORE 0x5702!
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, carplay_avail_msg(True)))
    assert 'P0916_IAP2_CARPLAY_START_TRIGGER status=0x00000001\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_HAS_PARAMS status=0x00000001\n' in f.logs()
    f.drain_tx()
    assert 'P0916_IAP2_CARPLAY_START_TX_DONE\n' in f.logs()
    assert f.consume_tx_frame() == (0x40, 0x2f, 0x46, 0x02, expected_full)

    f.rx_bytes(make_frame(0x40, 0x46, 0x2f, 0x00))
    assert 'P0916_IAP2_CARPLAY_START_PEER_ACK\n' in f.logs()
    assert CARPLAY_START_ACKED_PATH in f.files

    # Subsequent 0x5702 must still transmit full 0x5703 and wipe wcp_cfg from heap!
    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, wifi_req_msg))
    f.drain_tx()
    assert f.consume_tx_frame() == (0x40, 0x30, 0x47, 0x02, expected_5703(ssid5, pass5, 11))

    assert_no_wcp_secrets(f, ssid5, pass5, dev5, pi5, check_heap=True)
    finish_and_check_cleanup(f)
    assert CARPLAY_START_ACKED_PATH not in f.files
    assert AUTH_PEER_MAC_PATH not in f.files

    # 8. Stage 6B-2 (si_wcp.log present): 0x4300 arrives before dio_manager writes wcp_server.ready ->
    #    must touch si_wcp.trigger, log CARPLAY_WAIT_SERVER, bare-ACK 0x4300, and arm 1s timer WITHOUT
    #    sending 0x4301 early; then once wcp_server.ready appears, timer sends full 0x4301 (trigger=1)!
    si_wcp_log = '/ramdisk/p0916-btstack-trial/si_wcp.log'
    wcp_server_ready = '/ramdisk/p0916-btstack-trial/wcp_server.ready'
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=48,
        on_usleep=mock_responder(),
        wifi_blob=make_wcp_wifi_blob(ssid5, pass5, 11, ip5, port5, dev5, pi5, ver5),
    )
    f.files[si_wcp_log] = bytearray()
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    assert SI_WCP_TRIGGER_PATH in f.files
    f.drain_tx()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x46, 0x02)
    f.files.pop(SI_WCP_TRIGGER_PATH, None)

    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)))
    assert SI_WCP_TRIGGER_PATH in f.files
    assert 'P0916_IAP2_CARPLAY_WAIT_SERVER\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_TX_START\n' not in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x47, 0x00)
    f.drain_tx()
    assert f.active_timers

    # Timer tick while wcp_server.ready still absent -> stays armed, no 0x4301 yet
    f.fire_timer()
    assert 'P0916_IAP2_CARPLAY_START_TX_START\n' not in f.logs()
    assert f.active_timers

    # dio_manager finishes WCP_BIND_5000 + MDNS_REGISTER and creates wcp_server.ready
    f.files[wcp_server_ready] = bytearray()
    f.fire_timer()
    assert 'P0916_IAP2_CARPLAY_START_TRIGGER status=0x00000001\n' in f.logs()
    assert 'P0916_IAP2_CARPLAY_START_HAS_PARAMS status=0x00000001\n' in f.logs()
    f.drain_tx()
    assert 'P0916_IAP2_CARPLAY_START_TX_DONE\n' in f.logs()
    assert f.consume_tx_frame() == (0x40, 0x30, 0x47, 0x02, expected_full)

    f.rx_bytes(make_frame(0x40, 0x47, 0x30, 0x00))
    assert 'P0916_IAP2_CARPLAY_START_PEER_ACK\n' in f.logs()
    assert CARPLAY_START_ACKED_PATH in f.files
    assert_no_wcp_secrets(f, ssid5, pass5, dev5, pi5, check_heap=True)
    finish_and_check_cleanup(f)

    # 9. Post-start BT release watcher & late-0x4300 guard:
    #    After 0x4301 TX_DONE, timer stays armed waiting for wcp_bt_release.flag;
    #    once flag appears, RF_Disconnect fires, flag is unlinked, late 0x4300 is skipped
    #    with bare ACK only, and RFCOMM disconnect retains auth_peer.bin & si_wcp.trigger.
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=48,
        on_usleep=mock_responder(),
        wifi_blob=make_wcp_wifi_blob(ssid5, pass5, 11, ip5, port5, dev5, pi5, ver5),
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    assert f.consume_tx_frame()[:4] == (0x40, 0x2f, 0x46, 0x02)

    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)))
    f.drain_tx()
    assert 'P0916_IAP2_CARPLAY_START_TX_DONE\n' in f.logs()
    assert f.consume_tx_frame() == (0x40, 0x30, 0x47, 0x02, expected_full)
    assert f.active_timers, 'BT release watcher timer should arm after 0x4301 TX_DONE'

    # Timer tick before wcp_bt_release.flag -> stays armed, no disconnect yet
    f.fire_timer()
    assert f.disconnect_calls == 0
    assert f.active_timers

    # Hook touches wcp_bt_release.flag -> next timer tick disconnects RFCOMM channel + Classic BT ACL
    f.files[WCP_BT_RELEASE_PATH] = bytearray()
    f.fire_timer(ms=1000)
    assert f.disconnect_calls == 1
    assert len(f.acl_disconnect_calls) == 1
    assert WCP_BT_RELEASE_PATH not in f.files
    assert 'P0916_IAP2_BT_RELEASE_DISC status=0x00000002\n' in f.logs()
    assert 'P0916_IAP2_BT_ACL_DISC status=0x00000002\n' in f.logs()
    assert all(ms != 1000 for ms, _ in f.active_timers.values())

    # Late 0x4300 after BT release -> bare ACK only, NO duplicate 0x4301
    f.rx_bytes(make_frame(0x40, 0x48, 0x30, 0x02, carplay_avail_msg(True)))
    assert 'P0916_IAP2_CARPLAY_START_SKIP_RELEASED\n' in f.logs()
    assert f.consume_tx_frame()[:4] == (0x40, 0x30, 0x48, 0x00)
    f.drain_tx()
    assert f.disconnect_calls == 1

    # RFCOMM disconnect after release MUST retain auth_peer.bin & si_wcp.trigger until btstack stop
    f.send_rf_event(4)
    assert AUTH_PEER_MAC_PATH in f.files
    assert SI_WCP_TRIGGER_PATH in f.files
    assert WCP_REARM_REQ_PATH in f.files
    assert 'P0916_RF_REARMED\n' in f.logs()
    assert_no_wcp_secrets(f, ssid5, pass5, dev5, pi5, check_heap=True)
    finish_and_check_cleanup(f)
    assert CARPLAY_START_ACKED_PATH not in f.files
    assert AUTH_PEER_MAC_PATH not in f.files
    assert SI_WCP_TRIGGER_PATH not in f.files
    assert WCP_REARM_REQ_PATH not in f.files

    # 10. Multi-session reconnect without reboot:
    #     Session 1 finishes -> wcp_bt_release -> RF_Disconnect (event 4) -> P0916_RF_REARMED & wcp_rearm.req;
    #     keeper re-arms wifi.once (WITHOUT certificate.once on RAMDisk, exercising cert cache);
    #     Session 2 connects over RFCOMM on same btstack/SIGNER process and completes full CarPlay start!
    def mock_multi_responder(fix, tick):
        if SIGN_GO in fix.files and SIGN_REQ in fix.files:
            req = fix.files.pop(SIGN_REQ)
            fix.files.pop(SIGN_GO)
            magic, glo, ghi, ch = struct.unpack('<III20s', req)
            assert magic == 0x51393050 and ch == challenge
            fix.files[SIGN_RSP] = bytearray(
                struct.pack('<IIIiI128s', 0x52393050, glo, ghi, 0, 128, expected_sig)
            )
            fix.files[SIGN_DONE] = bytearray()

    wifi5_blob = make_wcp_wifi_blob(ssid5, pass5, 11, ip5, port5, dev5, pi5, ver5)
    f = setup_authenticated(
        candidate,
        fake_cert,
        challenge,
        expected_sig,
        rfcomm_mtu=48,
        signer_bytes=signer_bytes,
        on_usleep=None if signer_bytes is not None else mock_multi_responder,
        wifi_blob=wifi5_blob,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    assert f.consume_tx_frame() == (0x40, 0x2f, 0x46, 0x02, expected_5703(ssid5, pass5, 11))

    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)))
    f.drain_tx()
    assert f.consume_tx_frame() == (0x40, 0x30, 0x47, 0x02, expected_full)
    f.rx_bytes(make_frame(0x40, 0x47, 0x30, 0x00))
    assert 'P0916_IAP2_CARPLAY_START_PEER_ACK\n' in f.logs()

    f.files[WCP_BT_RELEASE_PATH] = bytearray()
    f.fire_timer()
    assert f.disconnect_calls == 1
    assert len(f.acl_disconnect_calls) == 1
    assert 'P0916_IAP2_BT_ACL_DISC status=0x00000002\n' in f.logs()
    f.send_rf_event(4)
    assert 'P0916_RF_REARMED\n' in f.logs()
    assert WCP_REARM_REQ_PATH in f.files

    # Simulate keeper re-arming wifi.once while certificate.once stays unlinked (uses in-memory cache).
    f.files.pop(WCP_REARM_REQ_PATH)
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.tx_bytes.clear()
    f.rfcomm_mtu = 320

    # Session 2 reconnect on same btstack & SIGNER process
    f.connect()
    f.tx_bytes.clear()
    f.drain_tx()

    f.rx_bytes(bytes.fromhex('ff550200ee10'))
    _, seq, ack, sess, params2 = f.consume_tx_frame()
    assert (seq, ack, sess) == (0x2b, 0x00, 0x00)
    f.drain_tx()

    peer_params2 = bytearray(params2)
    peer_params2[2] = f.peer_receive_limit >> 8
    peer_params2[3] = f.peer_receive_limit & 0xff
    f.rx_bytes(make_frame(0xc0, 0x40, 0x2b, 0x00, bytes(peer_params2)))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2b, 0x40, 0x00)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x41, 0x2b, 0x02, csm_msg(0x1d00)))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2c, 0x41, 0x02)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x42, 0x2c, 0x02, csm_msg(0x1d02)))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2c, 0x42, 0x00)
    f.drain_tx()

    f.rfcomm_mtu = f.post_identify_mtu
    f.rx_bytes(make_frame(0x40, 0x43, 0x2c, 0x02, csm_msg(0xaa00)))
    f.drain_tx()
    ctrl, seq, ack, sess, cert2 = f.consume_tx_frame()
    assert (ctrl, seq, ack, sess) == (0x40, 0x2d, 0x43, 0x02)
    assert cert2 == csm_msg(0xaa01, struct.pack('>HH', len(fake_cert) + 4, 0) + fake_cert)

    challenge_msg = csm_msg(0xaa02, struct.pack('>HH', 24, 0) + challenge)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2d, 0x44, 0x00)
    f.drain_tx()
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    finish_auth(f)

    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()

    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    assert f.consume_tx_frame() == (0x40, 0x2f, 0x46, 0x02, expected_5703(ssid5, pass5, 11))

    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)))
    f.drain_tx()
    assert f.consume_tx_frame() == (0x40, 0x30, 0x47, 0x02, expected_full)

    f.rx_bytes(make_frame(0x40, 0x47, 0x30, 0x00))
    assert f.logs().count('P0916_IAP2_CARPLAY_START_PEER_ACK\n') >= 2
    assert len(f.joined_tids) == 2
    assert_no_wcp_secrets(f, ssid5, pass5, dev5, pi5, check_heap=True)
    finish_and_check_cleanup(f, allow_unjoined=True)
    assert WCP_REARM_REQ_PATH not in f.files

    # 11. Connection Manager explicit dial (wcp_bt_dial.req) -> op_timer timeout recovery ->
    #     2nd dial -> CMGR_CreateDataLink(PENDING) -> SDP_Query -> RF_OpenClientChannel(ch=9) ->
    #     full iAP2 -> 0x4301 -> wcp_bt_release -> clean ACL disc & rearm!
    from test_btstack_auth_resp_arm import BtstackAuthFixture, PEER_OBJ
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.files[LAST_BT_PEER_PATH] = bytearray(f.expected_peer)
    f.start()
    f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
    f.fire_timer(ms=2000)
    assert 'P0916_CLI_DIAL_REQ\n' in f.logs()
    assert any(ms == 10000 for ms, _ in f.active_timers.values())
    f.fire_timer(ms=10000)
    assert 'P0916_CLI_OP_TIMEOUT status=0x00000001\n' in f.logs()
    assert f.cmgr_remove_calls == 1 and not f.cmgr_link_held

    for _ in range(4):
        f.fire_timer(ms=2000)
    f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
    f.fire_timer(ms=2000)
    assert f.cmgr_create_calls == 2 and f.cmgr_link_held
    f.send_cmgr_event(1, 0)
    assert len(f.sdp_queries) == 1
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    assert len(f.rf_client_opens) == 1 and f.rf_client_opens[0][1] == 9
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    complete_iap2_handshake(f, fake_cert, challenge, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg), client=True)
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx(client=True)
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg), client=True)
    f.drain_tx(client=True)
    assert f.consume_tx_frame() == (0x40, 0x2f, 0x46, 0x02, expected_5703(ssid5, pass5, 11))
    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)), client=True)
    f.drain_tx(client=True)
    assert f.consume_tx_frame() == (0x40, 0x30, 0x47, 0x02, expected_full)
    f.files[WCP_BT_RELEASE_PATH] = bytearray()
    f.fire_timer(ms=1000)
    assert f.disconnect_calls == 1 and len(f.acl_disconnect_calls) == 1
    f.send_rf_event(4, client=True)
    f.send_cmgr_event(3, 0)
    assert 'P0916_RF_REARMED\n' in f.logs()
    finish_and_check_cleanup(f)

    # 12. Passive incoming preemption while outbound is waiting on CMGR ACL:
    #     Cancels op_timer, releases CMGR link, yields cleanly to passive RFCOMM!
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.files[LAST_BT_PEER_PATH] = bytearray(f.expected_peer)
    f.start()
    f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
    f.fire_timer(ms=2000)
    assert f.cmgr_link_held and any(ms == 10000 for ms, _ in f.active_timers.values())
    f.connect()
    assert 'P0916_CLI_PREEMPTED\n' in f.logs()
    assert f.cmgr_remove_calls == 1 and not f.cmgr_link_held
    assert all(ms != 10000 for ms, _ in f.active_timers.values())
    finish_and_check_cleanup(f)

    # 13. Post-0x4301 12s timeout when wcp_airplay.active is absent:
    #     disconnects RFCOMM ONLY (preserves HFP/A2DP ACL) and rearms to CONNECTION_READY.
    f = setup_authenticated(
        candidate, fake_cert, challenge, expected_sig,
        rfcomm_mtu=48, on_usleep=mock_responder(), wifi_blob=wifi5_blob,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    f.consume_tx_frame()
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    f.consume_tx_frame()
    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)))
    f.drain_tx()
    f.consume_tx_frame()
    for _ in range(11):
        f.fire_timer(ms=1000)
        assert f.disconnect_calls == 0
    f.fire_timer(ms=1000)
    assert f.disconnect_calls == 1
    assert len(f.acl_disconnect_calls) == 0
    assert 'P0916_IAP2_CARPLAY_START_TIMEOUT\n' in f.logs()
    f.send_rf_event(4)
    assert 'P0916_RF_REARMED\n' in f.logs()
    finish_and_check_cleanup(f)

    # 14. wcp_bt_dial.req arriving while stuck in post-0x4301 CONNECTION_CLAIMED (!wcp_airplay.active):
    #     breaks stale RFCOMM, preserves wcp_bt_dial.req, then dials immediately once rearmed.
    f = setup_authenticated(
        candidate, fake_cert, challenge, expected_sig,
        rfcomm_mtu=48, on_usleep=mock_responder(), wifi_blob=wifi5_blob,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    f.consume_tx_frame()
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    f.consume_tx_frame()
    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)))
    f.drain_tx()
    f.consume_tx_frame()
    f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
    f.fire_timer(ms=2000)
    assert f.disconnect_calls == 0 and len(f.acl_disconnect_calls) == 0
    assert 'P0916_CLI_DIAL_BREAK_STALE\n' not in f.logs()
    assert WCP_BT_DIAL_REQ_PATH not in f.files
    for _ in range(5):
        f.fire_timer(ms=1000)
    f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
    f.fire_timer(ms=2000)
    assert 'P0916_CLI_DIAL_BREAK_STALE\n' in f.logs()
    assert f.disconnect_calls == 1 and len(f.acl_disconnect_calls) == 0
    assert WCP_BT_DIAL_REQ_PATH in f.files
    f.send_rf_event(4)
    assert 'P0916_RF_REARMED\n' in f.logs()
    f.me_acl_up = True
    f.fire_timer(ms=2000)
    assert 'P0916_CLI_DIAL_REQ\n' in f.logs()
    assert WCP_BT_DIAL_REQ_PATH not in f.files
    assert len(f.sdp_queries) == 1
    f.send_sdp_event(0x48)
    finish_and_check_cleanup(f)

    # 15. Option 1 manual_disc.flag: suppresses auto-start across brief drops,
    #     yields immediately to wcp_bt_dial.req, and auto-clears after 15 absent ticks (30s).
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.files[WCP_MANUAL_DISC_PATH] = bytearray()
    f.me_acl_up = True
    f.start()
    for _ in range(4):
        f.fire_timer(ms=2000)
    assert 'P0916_CLI_AUTO_START\n' not in f.logs()
    f.me_acl_up = False
    for _ in range(5):
        f.fire_timer(ms=2000)
    assert WCP_MANUAL_DISC_PATH in f.files
    f.me_acl_up = True
    f.fire_timer(ms=2000)
    assert 'P0916_CLI_AUTO_START\n' not in f.logs()
    f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
    f.fire_timer(ms=2000)
    assert 'P0916_CLI_DIAL_REQ\n' in f.logs()
    assert WCP_MANUAL_DISC_PATH not in f.files
    f.send_sdp_event(0x48)
    finish_and_check_cleanup(f)

    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.files[WCP_MANUAL_DISC_PATH] = bytearray()
    f.me_acl_up = False
    f.start()
    for _ in range(15):
        f.fire_timer(ms=2000)
    assert WCP_MANUAL_DISC_PATH not in f.files
    f.me_acl_up = True
    f.fire_timer(ms=2000)
    assert 'P0916_CLI_AUTO_START\n' in f.logs()
    assert len(f.sdp_queries) == 1
    f.send_sdp_event(0x48)
    finish_and_check_cleanup(f)

    # 16. Multi-device Android/non-iAP2 skip -> next 2s tick connects iPhone #2,
    #     writes sanitized 0x4E09 device name to auth_peer_name.txt (length-only log, zero PII),
    #     updates last_bt_peer.bin, and clears auth_peer_name.txt on stop().
    mac_a = bytes.fromhex('112233445566')
    mac_b = bytes.fromhex('223344556677')
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.bdc_peers = [
        (PEER_OBJ_2, make_rem_dev(mac_b)),
        (PEER_OBJ, make_rem_dev(mac_a)),
    ]
    f.start()
    for _ in range(2):
        f.fire_timer(ms=2000)
        assert len(f.sdp_queries) == 0
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1 and f.sdp_queries[0][1] == PEER_OBJ_2
    f.send_sdp_event(0x46, b'')
    assert 'P0916_CLI_PEER_NON_IAP2\n' in f.logs()

    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 2 and f.sdp_queries[1][1] == PEER_OBJ
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    assert len(f.rf_client_opens) == 1 and f.rf_client_opens[0][1] == 9
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    complete_iap2_handshake(f, fake_cert, challenge, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg), client=True)
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx(client=True)
    assert f.files.get(LAST_BT_PEER_PATH) == bytearray(mac_a)
    f.rx_bytes(
        make_frame(0x40, 0x46, 0x2e, 0x02, device_name_msg("Alice\u2019s\u00a0iPhone \U0001f697\x07")),
        client=True,
    )
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x46, 0x00)
    f.drain_tx(client=True)
    assert f.files.get(AUTH_PEER_NAME_PATH) == bytearray(b"Alice's iPhone\n")
    assert 'P0916_IAP2_PEER_NAME_LEN status=0x0000000e\n' in f.logs()
    assert 'Alice' not in f.logs()
    finish_and_check_cleanup(f)
    assert AUTH_PEER_NAME_PATH not in f.files
    assert f.stack_lock_depth == 0

    # 17. Dual-iPhone last_bt_peer.bin priority + 12s (6x2s) grace fallback + stale name clear on switch:
    # 17a: last peer missing -> waits 6 ticks -> 7th tick connects PEER_B, clears stale name, updates last_bt_peer.bin
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.files[LAST_BT_PEER_PATH] = bytearray(mac_a)
    f.files[AUTH_PEER_NAME_PATH] = bytearray(b'StalePhone\n')
    f.bdc_peers = [(PEER_OBJ_2, make_rem_dev(mac_b))]
    f.start()
    for _ in range(2):
        f.fire_timer(ms=2000)
        assert len(f.sdp_queries) == 0
    for _ in range(6):
        f.fire_timer(ms=2000)
        assert len(f.sdp_queries) == 0
    assert 'P0916_CLI_WAIT_LAST_GRACE\n' in f.logs()
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1 and f.sdp_queries[0][1] == PEER_OBJ_2
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ_2, client=True)
    complete_iap2_handshake(f, fake_cert, challenge, client=True)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg), client=True)
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx(client=True)
    assert f.files.get(LAST_BT_PEER_PATH) == bytearray(mac_b)
    assert AUTH_PEER_NAME_PATH not in f.files
    finish_and_check_cleanup(f)
    assert f.stack_lock_depth == 0

    # 17b: both connected (non-last first in bt+0xd00) -> 1st tick selects last_bt_peer immediately
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.files[LAST_BT_PEER_PATH] = bytearray(mac_a)
    f.bdc_peers = [
        (PEER_OBJ_2, make_rem_dev(mac_b)),
        (PEER_OBJ, make_rem_dev(mac_a)),
    ]
    f.start()
    for _ in range(2):
        f.fire_timer(ms=2000)
        assert len(f.sdp_queries) == 0
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1 and f.sdp_queries[0][1] == PEER_OBJ
    assert 'P0916_CLI_WAIT_LAST_GRACE\n' not in f.logs()
    f.send_sdp_event(0x48)
    finish_and_check_cleanup(f)
    assert f.stack_lock_depth == 0

    # 18. Early 2s cli_on_poll_evm local BT MAC refresh recovers initial ME_ReadLocalBdAddr failure.
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.local_bt_rc = 1
    f.start()
    assert WCP_BT_MAC_PATH not in f.files
    f.local_bt_rc = 0
    f.local_bt_msb = bytearray(bytes.fromhex('aabbccddeeff'))
    f.fire_timer(ms=2000)
    assert f.files.get(WCP_BT_MAC_PATH) == bytearray(b'AA:BB:CC:DD:EE:FF\n')
    finish_and_check_cleanup(f)
    assert f.stack_lock_depth == 0

    # 19. B1: Stop during P0916_CLI_WAIT_RF + stock RF teardown (and SDP pending across stop).
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.me_acl_up = True
    f.start()
    for _ in range(3):
        f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    assert len(f.rf_client_opens) == 1 and f.client_bound
    f.stop(f.stop_sites[1])
    assert f.disconnect_calls >= 1
    f.assert_rf_txqueue_intact(f.client_channel)
    f.simulate_stock_rf_teardown()
    assert not f.client_bound
    assert not f.allocs, f'leaked allocs after WAIT_RF stop: {f.allocs}'
    assert f.stack_lock_depth == 0

    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.me_acl_up = True
    f.start()
    for _ in range(3):
        f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1
    f.stop(f.stop_sites[1])
    assert f.allocs  # cli_retiring held while SDK_OWN_SDP_TOK is active
    f.send_sdp_event(0x48)
    f.simulate_stock_rf_teardown()
    assert not f.allocs, f'leaked allocs after WAIT_SDP stop: {f.allocs}'

    # 20. B1: Stop during P0916_CLI_ACTIVE + stock RF teardown (exact 0x001cc910 reproducer).
    f = make_outbound_fixture(
        candidate, fake_cert, challenge, expected_sig, mock_responder(), wifi5_blob, sdp_ch=9,
    )
    complete_iap2_handshake(f, fake_cert, challenge, client=True)
    f.stop(f.stop_sites[1])
    assert f.disconnect_calls >= 1
    f.assert_rf_txqueue_intact(f.client_channel)
    f.simulate_stock_rf_teardown()
    assert not f.client_bound
    assert not f.allocs, f'leaked allocs after CLI_ACTIVE stop: {f.allocs}'
    assert f.stack_lock_depth == 0

    # 21. B1: Stop during MFi auth with link_identify_packet & auth_rt->resp_packet in-flight.
    # 21a: cert chunk in-flight -> link_identify_retiring kept live until DATA_SENT.
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.handshake_until_cert(fake_cert, defer_last_cert_tx_done=True)
    _chan, _pkt, data_ptr, length = f.inflight_tx[-1]
    f.stop(f.stop_sites[1])
    assert f.allocs
    f.assert_ptr_live(data_ptr, length)
    f.simulate_stock_rf_teardown()
    assert not f.allocs, f'leaked allocs after cert in-flight stop: {f.allocs}'
    assert_no_secrets(f, fake_cert, challenge, expected_sig)

    # 21b: auth_rt->resp_packet in-flight -> auth_retiring kept live until DATA_SENT.
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.handshake_until_cert(fake_cert)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2d, 0x44, 0x00)
    f.drain_tx()
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    assert len(f.inflight_tx) >= 1
    _chan, _pkt, data_ptr, length = f.inflight_tx[-1]
    f.stop(f.stop_sites[1])
    assert f.allocs
    f.assert_ptr_live(data_ptr, length)
    f.simulate_stock_rf_teardown()
    assert not f.allocs, f'leaked allocs after resp in-flight stop: {f.allocs}'
    assert_no_secrets(f, fake_cert, challenge, expected_sig)

    # 22. B1: Stop during Wi-Fi handover with wifi_packet & carplay_start_packet in-flight.
    # 22a: wifi_packet in-flight -> wifi_frame NOT zeroed while SDK owns it, wiped & freed on DATA_SENT.
    f = setup_authenticated(
        candidate, fake_cert, challenge, expected_sig,
        rfcomm_mtu=48, on_usleep=mock_responder(), wifi_blob=wifi5_blob,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    assert len(f.inflight_tx) >= 1
    _chan, _pkt, data_ptr, length = f.inflight_tx[-1]
    orig_wifi_bytes = bytes(f.arm.mem_read(data_ptr, length))
    f.stop(f.stop_sites[1])
    assert f.allocs
    assert bytes(f.arm.mem_read(data_ptr, length)) == orig_wifi_bytes
    f.simulate_stock_rf_teardown()
    assert not f.allocs, f'leaked allocs after wifi_packet in-flight stop: {f.allocs}'
    assert_no_wcp_secrets(f, ssid5, pass5, dev5, pi5, check_heap=True)

    # 22b: carplay_start_packet in-flight -> carplay_start_frame NOT zeroed until DATA_SENT.
    f = setup_authenticated(
        candidate, fake_cert, challenge, expected_sig,
        rfcomm_mtu=48, on_usleep=mock_responder(), wifi_blob=wifi5_blob,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2e, 0x45, 0x00)
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    f.consume_tx_frame()
    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)))
    assert len(f.inflight_tx) >= 1
    _chan, _pkt, data_ptr, length = f.inflight_tx[-1]
    orig_start_bytes = bytes(f.arm.mem_read(data_ptr, length))
    f.stop(f.stop_sites[1])
    assert f.allocs
    assert bytes(f.arm.mem_read(data_ptr, length)) == orig_start_bytes
    f.simulate_stock_rf_teardown()
    assert not f.allocs, f'leaked allocs after carplay_start_packet in-flight stop: {f.allocs}'
    assert_no_wcp_secrets(f, ssid5, pass5, dev5, pi5, check_heap=True)

    # 23. B1: Re-dial before RF_EVENT_CLOSED after op_timeout logs P0916_CLI_RF_BUSY & recovers after CLOSED.
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.me_acl_up = True
    f.start()
    for _ in range(3):
        f.fire_timer(ms=2000)
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    assert len(f.rf_client_opens) == 1 and f.client_bound
    f.fire_timer(ms=10000)
    assert f.disconnect_calls == 1 and f.client_bound
    f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 2
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    assert 'P0916_CLI_RF_BUSY\n' in f.logs()
    assert len(f.rf_client_opens) == 1
    f.assert_rf_txqueue_intact(f.client_channel)
    f.send_rf_event(4, status=0, client=True)
    assert not f.client_bound
    f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 3
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    assert len(f.rf_client_opens) == 2 and f.client_bound
    finish_and_check_cleanup(f)

    # 24. B1: Missing RF_EVENT_CLOSED at stop -> no crash, no double-free, cli_rf_desc intact in .bss.
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.me_acl_up = True
    f.start()
    for _ in range(3):
        f.fire_timer(ms=2000)
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    assert f.client_bound
    f.stop(f.stop_sites[1])
    f.simulate_stock_rf_teardown(deliver_closed=False)
    f.assert_rf_txqueue_intact(f.client_channel)
    assert not f.allocs, f'leaked allocs with missing CLOSED: {f.allocs}'
    assert not f.records and f.listener is None

    # 25. B1: Immediate RF_Send failure (rf_send_rc=1) clears in-flight flags without hanging stop reclaim.
    # 25a: send_identification failure
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048)
    f.start()
    f.connect()
    f.tx_bytes.clear()
    f.drain_tx()
    f.rx_bytes(DETECT_BYTES)
    _, _, _, _, params = f.consume_tx_frame()
    f.drain_tx()
    peer_params = bytearray(params)
    peer_params[2] = f.peer_receive_limit >> 8
    peer_params[3] = f.peer_receive_limit & 0xff
    f.rx_bytes(make_frame(0xc0, 0x40, 0x2b, 0x00, bytes(peer_params)))
    f.consume_tx_frame()
    f.drain_tx()
    f.rf_send_rc = 1
    f.rx_bytes(make_frame(0x40, 0x41, 0x2b, 0x02, csm_msg(0x1d00)))
    f.rf_send_rc = 2
    assert not f.inflight_tx
    f.stop(f.stop_sites[1])
    assert not f.allocs, f'SDK_OWN_IDENT_DATA stuck after immediate RF_Send fail: {f.allocs}'
    f.simulate_stock_rf_teardown()

    # 25b: wifi_queue_chunk failure
    f = setup_authenticated(
        candidate, fake_cert, challenge, expected_sig,
        rfcomm_mtu=48, on_usleep=mock_responder(), wifi_blob=wifi5_blob,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    f.consume_tx_frame()
    f.drain_tx()
    f.rf_send_rc = 1
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.rf_send_rc = 2
    assert not f.inflight_tx
    f.stop(f.stop_sites[1])
    assert not f.allocs, f'SDK_OWN_AUTH_WIFI stuck after immediate RF_Send fail: {f.allocs}'
    f.simulate_stock_rf_teardown()

    # 25c: carplay_queue_chunk failure
    f = setup_authenticated(
        candidate, fake_cert, challenge, expected_sig,
        rfcomm_mtu=48, on_usleep=mock_responder(), wifi_blob=wifi5_blob,
    )
    finish_auth(f)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    f.consume_tx_frame()
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg))
    f.drain_tx()
    f.consume_tx_frame()
    f.rf_send_rc = 1
    f.rx_bytes(make_frame(0x40, 0x47, 0x2f, 0x02, carplay_avail_msg(True)))
    f.rf_send_rc = 2
    assert not f.inflight_tx
    f.stop(f.stop_sites[1])
    assert not f.allocs, f'SDK_OWN_AUTH_START stuck after immediate RF_Send fail: {f.allocs}'
    f.simulate_stock_rf_teardown()

    # 25d: queue_certificate_chunk failure
    f = BtstackAuthFixture(candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048)
    f.start()
    f.connect()
    f.tx_bytes.clear()
    f.drain_tx()
    f.rx_bytes(DETECT_BYTES)
    _, _, _, _, params = f.consume_tx_frame()
    f.drain_tx()
    peer_params = bytearray(params)
    peer_params[2] = f.peer_receive_limit >> 8
    peer_params[3] = f.peer_receive_limit & 0xff
    f.rx_bytes(make_frame(0xc0, 0x40, 0x2b, 0x00, bytes(peer_params)))
    f.consume_tx_frame()
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x41, 0x2b, 0x02, csm_msg(0x1d00)))
    f.consume_tx_frame()
    f.drain_tx()
    f.rx_bytes(make_frame(0x40, 0x42, 0x2c, 0x02, csm_msg(0x1d02)))
    f.consume_tx_frame()
    f.drain_tx()
    f.rfcomm_mtu = f.post_identify_mtu
    f.rf_send_rc = 1
    f.rx_bytes(make_frame(0x40, 0x43, 0x2c, 0x02, csm_msg(0xaa00)))
    f.rf_send_rc = 2
    assert 'P0916_IAP2_AUTH_CERT_QUEUE_FAIL' in f.logs()
    assert not f.inflight_tx
    f.stop(f.stop_sites[1])
    assert not f.allocs, f'SDK_OWN_IDENT_DATA stuck after cert RF_Send fail: {f.allocs}'
    f.simulate_stock_rf_teardown()

    # 25e: auth_send_bare_ack failure
    f = setup_authenticated(
        candidate, fake_cert, challenge, expected_sig,
        rfcomm_mtu=48, on_usleep=mock_responder(), wifi_blob=wifi5_blob,
    )
    finish_auth(f)
    f.rf_send_rc = 1
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    f.rf_send_rc = 2
    assert 'P0916_IAP2_AUTH_ACK_SEND_FAIL' in f.logs()
    assert not f.inflight_tx
    f.stop(f.stop_sites[1])
    assert not f.allocs, f'SDK_OWN_AUTH_ACK stuck after immediate RF_Send fail: {f.allocs}'
    f.simulate_stock_rf_teardown()

    # 25f: auth_queue_resp_chunk failure
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.handshake_until_cert(fake_cert)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2d, 0x44, 0x00)
    f.drain_tx()
    f.run_worker_to_completion()
    f.rf_send_rc = 1
    f.run_scheduled_evm()
    f.rf_send_rc = 2
    assert 'P0916_IAP2_AUTH_RESP_QUEUE_FAIL' in f.logs()
    assert not f.inflight_tx
    f.stop(f.stop_sites[1])
    assert not f.allocs, f'SDK_OWN_AUTH_RESP stuck after immediate RF_Send fail: {f.allocs}'
    f.simulate_stock_rf_teardown()

    # 26. B1: Genuine multi-packet out-of-order & duplicate DATA_SENT + duplicate CLOSED during stop.
    from test_btstack_auth_resp_arm import DETECT_BYTES as _DB  # already imported above
    _ = _DB
    f = make_outbound_fixture(
        candidate, fake_cert, challenge, expected_sig, mock_responder(), wifi5_blob, sdp_ch=9,
    )
    f.connect() if False else None
    assert f.tx_bytes == DETECT_BYTES
    f.tx_bytes.clear()
    f.drain_tx(client=True)
    f.rx_bytes(DETECT_BYTES, client=True)
    _, _, _, _, params = f.consume_tx_frame()
    f.drain_tx(client=True)
    peer_params = bytearray(params)
    peer_params[2] = f.peer_receive_limit >> 8
    peer_params[3] = f.peer_receive_limit & 0xff
    f.rx_bytes(make_frame(0xc0, 0x40, 0x2b, 0x00, bytes(peer_params)), client=True)
    f.consume_tx_frame()
    f.drain_tx(client=True)
    f.rx_bytes(make_frame(0x40, 0x41, 0x2b, 0x02, csm_msg(0x1d00)), client=True)
    f.consume_tx_frame()
    f.drain_tx(client=True)
    f.rx_bytes(make_frame(0x40, 0x42, 0x2c, 0x02, csm_msg(0x1d02)), client=True)
    f.consume_tx_frame()
    f.drain_tx(client=True)
    f.rfcomm_mtu = f.post_identify_mtu
    f.rx_bytes(make_frame(0x40, 0x43, 0x2c, 0x02, csm_msg(0xaa00)), client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    # Keep ack_packet in-flight while worker finishes and queues resp_packet too -> 2 distinct TX packets!
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg), client=True)
    f.run_worker_to_completion()
    f.run_scheduled_evm()
    assert len(f.inflight_tx) == 2
    assert len({pkt for _c, pkt, _d, _l in f.inflight_tx}) == 2
    f.stop(f.stop_sites[1])
    assert f.allocs
    f.simulate_stock_rf_teardown(out_of_order=True, duplicate=True, post_callback_read=True)
    assert not f.allocs, f'leaked allocs after multi-packet ooo/dup teardown: {f.allocs}'
    assert not f.client_bound

    # 27. B1: Post-callback stock read of cli_rf_desc + late CMGR events on cli_cmgr (.bss outside heap).
    f = make_outbound_fixture(
        candidate, fake_cert, challenge, expected_sig, mock_responder(), wifi5_blob, sdp_ch=9,
    )
    complete_iap2_handshake(f, fake_cert, challenge, client=True)
    assert not (HEAP_BASE <= f.client_channel < f.heap)
    assert not (HEAP_BASE <= f.last_cmgr_handler < f.heap)
    f.stop(f.stop_sites[1])
    f.simulate_stock_rf_teardown(post_callback_read=True)
    f.send_late_cmgr_event(3, 0)
    f.send_late_cmgr_event(5, 0)
    f.assert_ptr_live(f.client_channel, 0x6c)
    f.assert_ptr_live(f.last_cmgr_handler, 0x80)
    assert not f.allocs

    # 28. B1: Worker finished & scheduled evm_task, stop() runs BEFORE run_scheduled_evm().
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.handshake_until_cert(fake_cert)
    f.rx_bytes(make_frame(0x40, 0x44, 0x2d, 0x02, challenge_msg))
    assert f.consume_tx_frame()[:4] == (0x40, 0x2d, 0x44, 0x00)
    f.drain_tx()
    f.run_worker_to_completion()
    assert len(f.scheduled_tasks) == 1
    task_ptr = f.scheduled_tasks[0][1]
    f.stop(f.stop_sites[1])
    assert f.allocs
    f.assert_ptr_live(task_ptr, 0x18)
    f.run_scheduled_evm()
    f.simulate_stock_rf_teardown()
    assert not f.allocs, f'leaked allocs after pre-EVM stop: {f.allocs}'
    assert_no_secrets(f, fake_cert, challenge, expected_sig)

    # 29. B1: Same-process multi-round stop & restart + restart-while-busy guard.
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.me_acl_up = True
    f.start()
    assert f.cmgr_handler is not None
    for _ in range(3):
        f.fire_timer(ms=2000)
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    complete_iap2_handshake(f, fake_cert, challenge, client=True)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg), client=True)
    f.consume_tx_frame()
    f.drain_tx(client=True)
    f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg), client=True)
    f.drain_tx(client=True)
    f.consume_tx_frame()
    f.stop(f.stop_sites[1])
    # Attempting restart BEFORE stock RF teardown must log RESTART_BUSY and stay disarmed.
    f.start()
    assert 'P0916_BTSTACK_RESTART_BUSY' in f.logs()
    assert f.listener is None
    f.assert_rf_txqueue_intact(f.client_channel)
    f.simulate_stock_rf_teardown()
    assert not f.allocs and not f.client_bound and not f.records
    assert f.cmgr_handler is None and not f.active_timers and f.stack_lock_depth == 0

    for round_idx in (2, 3):
        f.files[CERT_PATH] = bytearray(fake_cert)
        f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
        f.worker_sleep_count = 0
        f.tx_bytes.clear()
        f.rfcomm_mtu = max(48, 320)
        prev_sdp = len(f.sdp_queries)
        prev_rf_opens = len(f.rf_client_opens)
        f.start()
        assert 'P0916_BTSTACK_RESTARTED\n' in f.logs()
        assert f.listener is not None and f.cmgr_handler is not None
        f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
        f.fire_timer(ms=2000)
        assert len(f.sdp_queries) == prev_sdp + 1
        f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
        assert len(f.rf_client_opens) == prev_rf_opens + 1 and f.client_bound
        f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
        f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
        complete_iap2_handshake(f, fake_cert, challenge, client=True)
        f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg), client=True)
        f.consume_tx_frame()
        f.drain_tx(client=True)
        f.rx_bytes(make_frame(0x40, 0x46, 0x2e, 0x02, wifi_req_msg), client=True)
        f.drain_tx(client=True)
        f.consume_tx_frame()
        f.stop(f.stop_sites[1])
        f.simulate_stock_rf_teardown()
        assert not f.allocs, f'round {round_idx} leaked allocs: {f.allocs}'
        assert not f.client_bound and not f.records and f.listener is None
        assert f.cmgr_handler is None and not f.active_timers and f.stack_lock_depth == 0
    assert_no_wcp_secrets(f, ssid5, pass5, dev5, pi5, check_heap=True)

    # 30. Step 2D-2: wired_carplay.active pauses SDP & consumes wcp_bt_dial.req;
    #     unplug resets auto_attempted/reject_strikes, settles 2 ticks, then auto-dials on tick 3.
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.me_acl_up = True
    f.start()
    for _ in range(3):
        f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1
    # Abort SDP once so peer has auto_attempted=1, reject_strikes=1, cooldown_ticks>0
    f.send_sdp_event(0x48)

    f.files[WCP_WIRED_ACTIVE_PATH] = bytearray()
    f.files[WCP_BT_DIAL_REQ_PATH] = bytearray()
    for _ in range(4):
        f.fire_timer(ms=2000)
    assert f.logs().count('P0916_CLI_WIRED_PAUSED\n') == 1
    assert WCP_BT_DIAL_REQ_PATH not in f.files
    assert len(f.sdp_queries) == 1

    f.files.pop(WCP_WIRED_ACTIVE_PATH, None)
    # Tick +1: unplug edge -> logs P0916_CLI_WIRED_RESUMED, arms cooldown_ticks=2
    f.fire_timer(ms=2000)
    assert f.logs().count('P0916_CLI_WIRED_RESUMED\n') == 1
    assert len(f.sdp_queries) == 1
    # Tick +2: settle tick (cooldown_ticks 2->1) -> still paused
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1
    # Tick +3: cooldown expires (1->0) -> auto-dials SDP
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 2
    assert f.logs().count('P0916_CLI_AUTO_START\n') == 2
    f.send_sdp_event(0x48)
    finish_and_check_cleanup(f)

    # 31. Step 2D-2: wired_carplay.active + pre-existing wcp_manual_disc.flag preserves manual_disc
    #     across wired unplug and suppresses auto-dial until wcp_manual_disc.flag is removed.
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.files[WCP_MANUAL_DISC_PATH] = bytearray()
    f.files[WCP_WIRED_ACTIVE_PATH] = bytearray()
    f.me_acl_up = False
    f.start()
    for _ in range(18):
        f.fire_timer(ms=2000)
    assert WCP_MANUAL_DISC_PATH in f.files
    f.me_acl_up = True
    f.files.pop(WCP_WIRED_ACTIVE_PATH, None)
    for _ in range(5):
        f.fire_timer(ms=2000)
    assert f.logs().count('P0916_CLI_WIRED_RESUMED\n') == 1
    assert len(f.sdp_queries) == 0
    f.files.pop(WCP_MANUAL_DISC_PATH, None)
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1
    f.send_sdp_event(0x48)
    finish_and_check_cleanup(f)

    # 32. Early pre-auth RFCOMM disconnect auto-retry (export-03 reproducer):
    #     6s (3 ticks) -> 16s (8 ticks) backoff, max 2 retries (3 total attempts), then stops.
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.me_acl_up = True
    f.start()
    for _ in range(2):
        f.fire_timer(ms=2000)
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1
    assert f.logs().count('P0916_CLI_AUTO_START\n') == 1
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    # Early close while still in LINK_DETECT -> retry #1 armed with 3-tick (6s) cooldown
    f.send_rf_event(4, client=True)
    assert 'P0916_CLI_EARLY_RETRY status=0x00000001\n' in f.logs()
    assert 'P0916_RF_REARMED\n' in f.logs()
    for _ in range(2):
        f.fire_timer(ms=2000)
        assert len(f.sdp_queries) == 1
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 2
    assert f.logs().count('P0916_CLI_AUTO_START\n') == 2
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    # Advance to LINK_SYNACK then early close -> retry #2 armed with 8-tick (16s) cooldown
    f.rx_bytes(DETECT_BYTES, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    f.send_rf_event(4, client=True)
    assert 'P0916_CLI_EARLY_RETRY status=0x00000002\n' in f.logs()
    for _ in range(7):
        f.fire_timer(ms=2000)
        assert len(f.sdp_queries) == 2
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 3
    assert f.logs().count('P0916_CLI_AUTO_START\n') == 3
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    # 3rd early close hits max retries -> no retry #3, auto_attempted stays 1
    f.send_rf_event(4, client=True)
    assert 'P0916_CLI_EARLY_RETRY status=0x00000003\n' not in f.logs()
    for _ in range(15):
        f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 3
    finish_and_check_cleanup(f)

    # 33. Early-retry negative guards: LINK_AUTH_POST normal close and LINK_DONE protocol error
    #     must NOT trigger P0916_CLI_EARLY_RETRY and must keep auto_attempted=1.
    # 33a: LINK_AUTH_POST close
    f = make_outbound_fixture(
        candidate, fake_cert, challenge, expected_sig, mock_responder(), wifi5_blob, sdp_ch=9,
    )
    complete_iap2_handshake(f, fake_cert, challenge, client=True)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg), client=True)
    f.consume_tx_frame()
    f.drain_tx(client=True)
    f.send_rf_event(4, client=True)
    assert 'P0916_CLI_EARLY_RETRY' not in f.logs()
    for _ in range(10):
        f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1
    finish_and_check_cleanup(f)

    # 33b: LINK_DONE protocol mismatch close
    f = make_outbound_fixture(
        candidate, fake_cert, challenge, expected_sig, mock_responder(), wifi5_blob, sdp_ch=9,
    )
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    f.rx_bytes(b'\xde\xad\xbe\xef\x00\x00', client=True)
    f.send_rf_event(4, client=True)
    assert 'P0916_IAP2_LINK_DETECT_MISMATCH\n' in f.logs()
    assert 'P0916_CLI_EARLY_RETRY' not in f.logs()
    for _ in range(10):
        f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 1
    finish_and_check_cleanup(f)

    # 34. Early-retry counter reset on ACL drop/reconnect and on cli_on_peer_authenticated.
    # 34a: ACL offline -> online resets early_retries and auto_attempted
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.me_acl_up = True
    f.start()
    for _ in range(3):
        f.fire_timer(ms=2000)
    for wait_ticks in (3, 8, 10):
        f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
        f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
        f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
        f.drain_tx(client=True)
        f.tx_bytes.clear()
        f.send_rf_event(4, client=True)
        for _ in range(wait_ticks):
            f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 3
    f.me_acl_up = False
    f.fire_timer(ms=2000)
    f.me_acl_up = True
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 4
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    f.send_rf_event(4, client=True)
    assert f.logs().count('P0916_CLI_EARLY_RETRY status=0x00000001\n') == 2
    finish_and_check_cleanup(f)

    # 34b: cli_on_peer_authenticated resets early_retries & slot cooldown without ACL drop
    f = BtstackAuthFixture(
        candidate, fake_cert, rfcomm_mtu=48, peer_receive_limit=2048, on_usleep=mock_responder(),
    )
    f.files[WIFI_CFG_PATH] = bytearray(wifi5_blob)
    f.me_acl_up = True
    f.start()
    for _ in range(3):
        f.fire_timer(ms=2000)
    # Early drop #1 -> retry #1 after 3 ticks
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    f.send_rf_event(4, client=True)
    for _ in range(3):
        f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 2
    # Early drop #2 -> early_retries=2, auto_attempted=0, slot cooldown=8, cli cooldown=3
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    f.send_rf_event(4, client=True)
    assert 'P0916_CLI_EARLY_RETRY status=0x00000002\n' in f.logs()
    for _ in range(3):
        f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 2
    # Passive auth succeeds for same peer -> cli_on_peer_authenticated resets early_retries & slot cooldown
    f.tx_bytes.clear()
    complete_iap2_handshake(f, fake_cert, challenge, client=False)
    f.rx_bytes(make_frame(0x40, 0x45, 0x2e, 0x02, accept_msg))
    f.consume_tx_frame()
    f.drain_tx()
    f.send_rf_event(4)
    # Next poll auto-dials immediately (slot cooldown cleared); early drop logs EARLY_RETRY=1 again
    f.fire_timer(ms=2000)
    assert len(f.sdp_queries) == 3
    f.send_sdp_event(0x46, SDP_CH_FMT + b'\x09')
    f.arm.mem_write(PEER_OBJ, bytes(f.peer_data))
    f.send_rf_event(2, status=0, data_ptr=PEER_OBJ, client=True)
    f.drain_tx(client=True)
    f.tx_bytes.clear()
    f.send_rf_event(4, client=True)
    assert f.logs().count('P0916_CLI_EARLY_RETRY status=0x00000001\n') == 2
    finish_and_check_cleanup(f)

    mode_label = 'coupled mfi_signer + btstack' if signer_bytes is not None else 'btstack (mocked IPC)'
    print(f'PASS: [{profile}] All 34 Stage 6A/6B/2C/2D-2 CarPlayStartSession ARM Unicorn scenarios passed ({mode_label}).')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--profile', choices=ALL_PROFILES, default='p0916', help='firmware profile (default: p0916)')
    parser.add_argument('--signer', type=Path, help='optional mfi_signer for coupled end-to-end IPC check')
    args = parser.parse_args()
    verify_all(args.candidate.read_bytes(), args.signer.read_bytes() if args.signer else None, profile=args.profile)
