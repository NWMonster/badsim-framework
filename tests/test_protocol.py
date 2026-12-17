"""Unit tests for swICC binary protocol framing and validation."""

from __future__ import annotations

import re
import struct

import pytest

from badsim_framework import (
    SWICC_BUF_MAX,
    SwiccContact,
    SwiccNetCtrl,
    SwiccNetMessage,
    SwiccProtocolError,
)
from badsim_framework.protocol import DEFAULT_HOST, DEFAULT_PORT, parse_swsim_address


def test_wire_layout_matches_c_struct() -> None:
    payload = bytes([0x00, 0xA4, 0x00, 0x04, 0x02])
    msg = SwiccNetMessage(
        cont_state=SwiccContact.VCC | SwiccContact.VALID_VCC | SwiccContact.RST,
        buf_len_exp=5,
        ctrl=SwiccNetCtrl.NONE,
        buf=payload,
    )
    raw = msg.to_bytes()

    # hdr.size (uint32) + cont_state (uint32) + buf_len_exp (uint32) + ctrl (uint8) + buf
    expected = struct.pack("<IIIB", 9 + len(payload), int(msg.cont_state), 5, 0) + payload
    assert raw == expected

    decoded = SwiccNetMessage.from_bytes(raw)
    assert decoded == msg
    assert decoded.contacts == (SwiccContact.VCC | SwiccContact.VALID_VCC | SwiccContact.RST)


def test_empty_buf_control_frame() -> None:
    msg = SwiccNetMessage(ctrl=SwiccNetCtrl.KEEPALIVE)
    raw = msg.to_bytes()
    assert len(raw) == 4 + 9
    decoded = SwiccNetMessage.from_bytes(raw)
    assert decoded.ctrl == SwiccNetCtrl.KEEPALIVE
    assert decoded.buf == b""


def test_max_buf_length_allowed() -> None:
    buf = bytes(range(256)) + b"\x90\x00"
    assert len(buf) == SWICC_BUF_MAX
    msg = SwiccNetMessage(ctrl=SwiccNetCtrl.SUCCESS, buf=buf)
    decoded = SwiccNetMessage.from_bytes(msg.to_bytes())
    assert decoded.buf == buf
    assert decoded.is_success
    assert not decoded.is_failure


def test_buf_too_long_rejected() -> None:
    with pytest.raises(SwiccProtocolError):
        SwiccNetMessage(buf=b"\x00" * (SWICC_BUF_MAX + 1))


def test_parse_swsim_address_takes_a_numeric_ipv4_address() -> None:
    assert parse_swsim_address("127.0.0.1", "37324") == ("127.0.0.1", 37324)
    # Whitespace around either field is the boxes' to leave, not the caller's to strip.
    assert parse_swsim_address(" 192.168.1.10 ", " 40000 ") == ("192.168.1.10", 40000)
    # Listening on every interface is a valid thing to ask a swSIM to dial into.
    assert parse_swsim_address("0.0.0.0", "1") == ("0.0.0.0", 1)


def test_parse_swsim_address_falls_back_to_what_swsim_dials() -> None:
    assert parse_swsim_address("", "") == (DEFAULT_HOST, DEFAULT_PORT)
    assert parse_swsim_address("10.0.0.2", "") == ("10.0.0.2", DEFAULT_PORT)
    assert parse_swsim_address("", "40000") == (DEFAULT_HOST, 40000)


@pytest.mark.parametrize(
    ("host", "port", "said"),
    [
        # swsim's connect() takes numeric addresses only
        ("localhost", "37324", "'localhost' is not an IPv4 address"),
        ("::1", "37324", "'::1' is not an IPv4 address"),
        ("127.0.0.1", "0", "Port must be in 1..65535, got 0"),
        ("127.0.0.1", "65536", "Port must be in 1..65535, got 65536"),
        ("127.0.0.1", "37324x", "Port '37324x' is not a number"),
    ],
)
def test_parse_swsim_address_refuses_the_rest(host: str, port: str, said: str) -> None:
    with pytest.raises(ValueError, match=re.escape(said)):
        parse_swsim_address(host, port)


def test_invalid_frame_size_rejected() -> None:
    # size < 9 (offsetof(swicc_net_msg_data_st, buf))
    too_small = struct.pack("<I", 4) + b"\x00" * 4
    with pytest.raises(SwiccProtocolError):
        SwiccNetMessage.from_bytes(too_small)

    # size > 9 + 258
    too_large = struct.pack("<I", 9 + SWICC_BUF_MAX + 1) + b"\x00" * (9 + SWICC_BUF_MAX + 1)
    with pytest.raises(SwiccProtocolError):
        SwiccNetMessage.from_bytes(too_large)
