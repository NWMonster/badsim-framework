"""Tests for BadSIM BLE fragmentation and reassembly."""

from __future__ import annotations

import pytest

from badsim_framework.ble_framing import (
    BLE_MAX_PAYLOAD_LEN,
    BleFramingError,
    BleReassembler,
    calc_frag_cap,
    fragment_packet,
)


def test_calc_frag_cap() -> None:
    assert calc_frag_cap(23) == 18
    assert calc_frag_cap(247) == 242
    assert calc_frag_cap(517) == 242
    with pytest.raises(BleFramingError):
        calc_frag_cap(5)


def test_single_fragment_example() -> None:
    payload = bytes.fromhex("AABBCCDD")
    frags = fragment_packet(payload, calc_frag_cap(23))
    assert frags == [bytes.fromhex("0101AABBCCDD")]

    r = BleReassembler()
    assert r.feed(frags[0]) == payload


def test_multi_fragment_example_40_bytes_mtu23() -> None:
    payload = bytes(range(40))
    frags = fragment_packet(payload, calc_frag_cap(23))
    assert len(frags) == 3
    assert frags[0][:2] == b"\x03\x01"
    assert len(frags[0]) == 20
    assert frags[1][:2] == b"\x03\x02"
    assert len(frags[1]) == 20
    assert frags[2][:2] == b"\x03\x03"
    assert len(frags[2]) == 6

    r = BleReassembler()
    assert r.feed(frags[0]) is None
    assert r.feed(frags[1]) is None
    assert r.feed(frags[2]) == payload


def test_reassembler_edge_cases() -> None:
    r = BleReassembler()
    # Short (<2B) ignored
    assert r.feed(b"\x01") is None
    # total==0 or seq==0 or seq>total ignored
    assert r.feed(b"\x00\x01\xaa") is None
    assert r.feed(b"\x01\x00\xaa") is None
    assert r.feed(b"\x01\x02\xaa") is None
    # Empty payload rejected
    assert r.feed(b"\x01\x01") is None

    # seq==1 resets previous incomplete packet
    assert r.feed(b"\x02\x01\xaa\xbb") is None
    assert r.feed(b"\x01\x01\xcc\xdd") == b"\xcc\xdd"

    # Out-of-order seq drops current packet
    assert r.feed(b"\x03\x01\xaa") is None
    assert r.feed(b"\x03\x03\xcc") is None

    # Oversized (>512B) dropped
    big_frags = fragment_packet(b"\x55" * BLE_MAX_PAYLOAD_LEN, 242)
    assert len(big_frags) == 3
    for f in big_frags[:-1]:
        assert r.feed(f) is None
    assert r.feed(big_frags[-1]) == b"\x55" * BLE_MAX_PAYLOAD_LEN
