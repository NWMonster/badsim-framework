"""Tests for the BadSIM BLE relay protocol (v1) codecs."""

from __future__ import annotations

import struct

import pytest

from badsim_framework.ccm_protocol import (
    CardResponse,
    CcmAbortReason,
    CcmDirectDir,
    CcmFrame,
    CcmMode,
    CcmMsgType,
    CcmPaOp,
    CcmProtocolError,
    CcmStatus,
    DirectPacket,
    PaResponse,
    PongResponse,
    build_act_need_data,
    build_act_passthrough,
    build_act_reply,
    build_card_resp,
    build_card_xfer,
    build_ctrl_atr_resp,
    build_ctrl_atr_set,
    build_ctrl_mode_resp,
    build_ctrl_mode_set,
    build_ctrl_pa,
    build_ctrl_pa_resp,
    build_ctrl_ping,
    build_ctrl_pong,
    build_ctrl_timeout_resp,
    build_ctrl_timeout_set,
    describe_request,
    describe_response,
    is_direct_packet,
    parse_atr_hex,
    parse_card_resp,
    parse_cmd_data,
    parse_cmd_hdr,
    parse_ctrl_pong,
    parse_direct_packet,
    parse_evt_abort,
    parse_evt_reset,
    parse_pa_resp,
)


def test_ctrl_mode_set_example() -> None:
    frame = build_ctrl_mode_set(1, CcmMode.PROXY)
    assert frame.to_bytes() == bytes.fromhex("FF01210101")


def test_parse_cmd_hdr_and_data() -> None:
    raw_hdr = bytes.fromhex("FF0101020100A4040003")
    evt = parse_cmd_hdr(CcmFrame.from_bytes(raw_hdr))
    assert evt.cmd_seq == 2
    assert evt.sess_id == 1
    assert evt.hdr == bytes.fromhex("00A4040003")
    assert evt.ins == 0xA4
    assert evt.p3 == 3

    raw_data = bytes.fromhex("FF01020201A00001")
    data_evt = parse_cmd_data(CcmFrame.from_bytes(raw_data))
    assert data_evt.cmd_seq == 2
    assert data_evt.sess_id == 1
    assert data_evt.data == bytes.fromhex("A00001")


def test_parse_evt_reset_and_abort() -> None:
    atr = bytes.fromhex("3B9F96")
    payload = struct.pack(">BIBB", 7, 3_571_200, int(CcmMode.PROXY), len(atr)) + atr
    reset_evt = parse_evt_reset(CcmFrame(CcmMsgType.EVT_RESET, 0, payload))
    assert reset_evt.sess_id == 7
    assert reset_evt.clk_hz == 3_571_200
    assert reset_evt.mode == CcmMode.PROXY
    assert reset_evt.atr == atr

    abort_evt = parse_evt_abort(CcmFrame(CcmMsgType.EVT_ABORT, 9, bytes((7, 0x04))))
    assert abort_evt.cmd_seq == 9
    assert abort_evt.sess_id == 7
    assert abort_evt.reason == CcmAbortReason.INVALID_ACTION_OR_LEN


def test_action_builders() -> None:
    assert build_act_need_data(2).to_bytes() == bytes.fromhex("FF018102")
    assert build_act_reply(1, bytes.fromhex("112233449000")).to_bytes() == bytes.fromhex(
        "FF018201112233449000"
    )
    assert build_act_passthrough(3).to_bytes() == bytes.fromhex("FF018303")


def test_request_builders_check_what_the_device_accepts() -> None:
    assert build_ctrl_timeout_set(1, 1500).to_bytes() == bytes.fromhex("FF01240105DC")
    assert build_ctrl_atr_set(2, b"\x3b\x9f\x96").to_bytes() == bytes.fromhex("FF0122023B9F96")
    assert build_card_xfer(3, bytes.fromhex("00A4000C023F00")).payload == bytes.fromhex(
        "00A4000C023F00"
    )
    assert build_ctrl_pa(
        4, CcmPaOp.SET, 0x00, bytes.fromhex("8103018100")
    ).to_bytes() == bytes.fromhex("FF01250400008103018100")

    with pytest.raises(CcmProtocolError, match="1000, 60000"):
        build_ctrl_timeout_set(1, 999)
    with pytest.raises(CcmProtocolError, match="starting with 0x3B"):
        build_ctrl_atr_set(2, b"\x00\x9f")
    with pytest.raises(CcmProtocolError, match="at least 5 bytes"):
        build_card_xfer(3, b"\x00\xa4")
    with pytest.raises(CcmProtocolError, match=r"5\.\.255 bytes"):
        build_ctrl_pa(4, CcmPaOp.SET, 0x00, b"\x81\x03\x01")


def test_atr_hex_reads_spacing_like_an_apdu() -> None:
    """``3BDF96``, ``3B DF 96`` and ``3b:df:96`` are one ATR; empty text is no ATR."""
    for text in ("3BDF96", "3B DF 96", "3b:df:96", " 3B DF 96 "):
        assert parse_atr_hex(text) == b"\x3b\xdf\x96"
    assert parse_atr_hex("") == b""
    assert parse_atr_hex("   ") == b""
    # As long as the device takes, and not a byte longer.
    assert len(parse_atr_hex("3B" + "00" * 32)) == 33
    with pytest.raises(CcmProtocolError, match="starting with 0x3B"):
        parse_atr_hex("3B" + "00" * 33)

    with pytest.raises(CcmProtocolError, match="Invalid hex ATR: '3B DF 9'"):
        parse_atr_hex("3B DF 9")  # half a byte
    with pytest.raises(CcmProtocolError, match="Invalid hex ATR: '3B ZZ'"):
        parse_atr_hex("3B ZZ")
    # What is not an ATR at all, as far as the device is concerned.
    for text in ("0096", "3B"):
        with pytest.raises(CcmProtocolError, match="starting with 0x3B"):
            parse_atr_hex(text)


def test_response_builders() -> None:
    """The responses the device sends, as the builders spell them out for the fakes."""
    ok = CcmStatus.OK
    assert build_ctrl_pong(7, ok, CcmMode.DIRECT, sess_id=1, clock_locked=1, atr_len=3) == CcmFrame(
        CcmMsgType.CTRL_PONG, 7, bytes((0, 0, 1, 1, 3))
    )
    assert build_ctrl_mode_resp(7, ok, CcmMode.PROXY) == CcmFrame(
        CcmMsgType.CTRL_MODE_RESP, 7, bytes((0, 1))
    )
    assert build_ctrl_atr_resp(7, ok, 26) == CcmFrame(CcmMsgType.CTRL_ATR_RESP, 7, bytes((0, 26)))
    assert build_ctrl_timeout_resp(7, ok, 5000) == CcmFrame(
        CcmMsgType.CTRL_TIMEOUT_RESP, 7, bytes.fromhex("001388")
    )
    assert build_card_resp(7, CcmStatus.CARD_IO_FAILED, sw=b"\x90\x00") == CcmFrame(
        CcmMsgType.CARD_RESP, 7, bytes.fromhex("029000")
    )


def test_parse_card_resp() -> None:
    card = CcmFrame(CcmMsgType.CARD_RESP, 5, bytes.fromhex("0062029000"))
    assert parse_card_resp(card) == CardResponse(CcmStatus.OK, b"\x62\x02", b"\x90\x00")
    with pytest.raises(CcmProtocolError, match="at least 3 bytes"):
        parse_card_resp(CcmFrame(CcmMsgType.CARD_RESP, 5, b"\x00\x90"))


def test_parse_ctrl_pong() -> None:
    """The ping's answer is where the device says which mode it is in."""
    pong = CcmFrame(CcmMsgType.CTRL_PONG, 5, bytes((0, 0, 7, 1, 3)) + b"\xaa\xbb")
    assert parse_ctrl_pong(pong) == PongResponse(
        status=CcmStatus.OK,
        mode=CcmMode.DIRECT,
        sess_id=7,
        clock_locked=1,
        atr_len=3,
        echo=b"\xaa\xbb",
    )
    with pytest.raises(CcmProtocolError, match="at least 5 bytes"):
        parse_ctrl_pong(CcmFrame(CcmMsgType.CTRL_PONG, 5, b"\x00\x01\x02"))


def test_ctrl_pa_frames_round_trip_through_the_channel_types() -> None:
    """CTRL_PA and its answer are first-class control types: built, answered and split."""
    assert int(CcmMsgType.CTRL_PA) == 0x25
    assert int(CcmMsgType.CTRL_PA_RESP) == 0xA5
    assert int(CcmStatus.UNSUPPORTED) == 0x05

    # The request goes out as one frame the channel can wait on; the answer is handed
    # to the request by type and sequence number, as every control answer is.
    req = build_ctrl_pa(2, CcmPaOp.READ_TR, 0x00)
    assert CcmFrame.from_bytes(req.to_bytes()) == req
    resp = build_ctrl_pa_resp(2, CcmPaOp.READ_TR, CcmStatus.OK, tr=b"\x81\x03\x01\x02\x00")
    assert parse_pa_resp(resp, CcmPaOp.READ_TR) == PaResponse(
        op=CcmPaOp.READ_TR, status=CcmStatus.OK, tr=b"\x81\x03\x01\x02\x00"
    )
    # A poll answer carries the switch whatever param asked; a set/clear answer carries
    # nothing but the status, and a parse against another op's shape refuses it.
    assert parse_pa_resp(
        build_ctrl_pa_resp(3, CcmPaOp.POLL, CcmStatus.OK, poll=True), CcmPaOp.POLL
    ) == PaResponse(op=CcmPaOp.POLL, status=CcmStatus.OK, poll=True)
    with pytest.raises(CcmProtocolError, match="exactly 1 byte"):
        parse_pa_resp(build_ctrl_pa_resp(3, CcmPaOp.POLL, CcmStatus.OK, poll=True), CcmPaOp.CLEAR)
    with pytest.raises(CcmProtocolError, match="not a CTRL_PA_RESP"):
        parse_pa_resp(build_ctrl_pong(3, CcmStatus.OK, CcmMode.PROXY, 1, 1, 3), CcmPaOp.CLEAR)


def test_describe_request_and_response() -> None:
    ok = CcmStatus.OK
    assert describe_request(build_ctrl_mode_set(1, CcmMode.PROXY)) == (
        "→ CTRL_MODE_SET seq=1 mode=PROXY"
    )
    assert describe_request(build_ctrl_ping(2)) == "→ CTRL_PING seq=2"
    assert describe_request(build_ctrl_atr_set(3)) == "→ CTRL_ATR_SET seq=3 atr=default"
    assert describe_request(build_ctrl_timeout_set(4, 2500)) == (
        "→ CTRL_TIMEOUT_SET seq=4 timeoutMs=2500"
    )
    assert describe_request(build_card_xfer(5, bytes.fromhex("00A4000C023F00"))) == (
        "→ CARD_XFER seq=5 00 A4 00 0C 02 3F 00"
    )

    assert describe_response(build_ctrl_pong(2, ok, CcmMode.PROXY, 1, 1, 3)) == (
        "← CTRL_PONG seq=2 status=OK mode=PROXY sessId=1 clkLocked=1 atrLen=3",
        "ok",
    )
    assert describe_response(build_ctrl_atr_resp(3, ok, 26)) == (
        "← CTRL_ATR_RESP seq=3 status=OK customAtrLen=26",
        "ok",
    )
    assert describe_response(build_ctrl_timeout_resp(4, ok, 2500)) == (
        "← CTRL_TIMEOUT_RESP seq=4 status=OK timeoutMs=2500",
        "ok",
    )
    assert describe_response(build_card_resp(5, ok, b"\x62\x02", b"\x90\x00")) == (
        "← CARD_RESP seq=5 status=OK resp=62 02 sw=90 00",
        "ok",
    )
    # A refusal is an error, and so is a late answer to a request already given up on.
    refused = build_ctrl_mode_resp(1, CcmStatus.INVALID_PARAM, CcmMode.PROXY)
    assert describe_response(refused) == (
        "← CTRL_MODE_RESP seq=1 status=INVALID_PARAM mode=PROXY",
        "err",
    )
    assert describe_response(build_ctrl_mode_resp(9, ok, CcmMode.PROXY), late=True) == (
        "← CTRL_MODE_RESP seq=9 status=OK mode=PROXY (late, after its request timed out)",
        "ok",
    )
    assert describe_response(CcmFrame(CcmMsgType.CTRL_PONG, 9)) == (
        "← CTRL_PONG seq=9 EMPTY RESPONSE",
        "err",
    )


def test_direct_packets_are_recognised_and_split() -> None:
    """In DIRECT mode the device relays ``dir + cmdLen + command + response`` instead of frames."""
    assert not is_direct_packet(build_ctrl_mode_set(1, CcmMode.PROXY).to_bytes())
    assert not is_direct_packet(b"\x00")
    # The reader's GET CHALLENGE relayed: 2 bytes of response data, then SW.
    get_challenge = bytes.fromhex("0100050084000002A2649000")
    assert is_direct_packet(get_challenge)
    assert parse_direct_packet(get_challenge) == DirectPacket(
        dir=CcmDirectDir.READER_RELAY,
        hdr=bytes.fromhex("0084000002"),
        cmd_data=b"",
        resp_data=bytes.fromhex("a264"),
        sw=bytes.fromhex("9000"),
    )
    # Case 1: no command data, an empty response.
    assert parse_direct_packet(bytes.fromhex("01000580F2000C009000")) == DirectPacket(
        dir=CcmDirectDir.READER_RELAY,
        hdr=bytes.fromhex("80F2000C00"),
        cmd_data=b"",
        resp_data=b"",
        sw=bytes.fromhex("9000"),
    )
    # Case 4: cmdLen covers header and command data; what follows is the response.
    assert parse_direct_packet(bytes.fromhex("01000700A40400023F0062029000")) == DirectPacket(
        dir=CcmDirectDir.READER_RELAY,
        hdr=bytes.fromhex("00A4040002"),
        cmd_data=bytes.fromhex("3F00"),
        resp_data=bytes.fromhex("6202"),
        sw=bytes.fromhex("9000"),
    )
    # A case-3 command the card answered with SW only: cmdLen ends the command,
    # so the data is no longer mistaken for response data.
    assert parse_direct_packet(bytes.fromhex("01000700A40400023F009000")) == DirectPacket(
        dir=CcmDirectDir.READER_RELAY,
        hdr=bytes.fromhex("00A4040002"),
        cmd_data=bytes.fromhex("3F00"),
        resp_data=b"",
        sw=bytes.fromhex("9000"),
    )
    # A BLE-side injection, told apart by its dir byte.
    assert parse_direct_packet(bytes.fromhex("02000500B0000004112233449000")) == DirectPacket(
        dir=CcmDirectDir.BLE_INJECT,
        hdr=bytes.fromhex("00B0000004"),
        cmd_data=b"",
        resp_data=bytes.fromhex("11223344"),
        sw=bytes.fromhex("9000"),
    )
    # An empty response is allowed: the command alone.
    assert parse_direct_packet(bytes.fromhex("02000500C0000013")) == DirectPacket(
        dir=CcmDirectDir.BLE_INJECT,
        hdr=bytes.fromhex("00C0000013"),
        cmd_data=b"",
        resp_data=b"",
        sw=b"",
    )
    # Too short for a direction byte, a cmdLen and a command header.
    assert parse_direct_packet(bytes.fromhex("010000008400")) is None
    # A cmdLen that does not fit what follows.
    assert parse_direct_packet(bytes.fromhex("01000A0084000002")) is None
    # A direction the protocol does not define.
    assert parse_direct_packet(bytes.fromhex("0300070084000002a2649000")) is None
