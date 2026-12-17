"""Tests for what SELECT says about a file: the FCP (TS 102 221) and the FCI (GSM 11.11)."""

from __future__ import annotations

from badsim_framework.card.fcp import FileMeta, decode_fdb, iter_tlv, parse_fcp
from badsim_framework.card.spec import TYPE_CYCLIC, TYPE_LINEAR_FIXED, TYPE_TRANSPARENT
from tests.fake_card import FCP_LINEAR, FCP_TRANSPARENT


def test_parse_fcp_usim_transparent() -> None:
    meta = parse_fcp(FCP_TRANSPARENT)
    assert meta.ftype == TYPE_TRANSPARENT
    assert meta.size == 10
    # TS 102 221 SFI coding: bits b8..b4 -> byte 0x18 >> 3 = 3.
    assert meta.sfi == 3
    assert (meta.rec_len, meta.rec_count, meta.file_id, meta.df_name) == (None, None, None, None)


def test_parse_fcp_usim_linear_fixed() -> None:
    meta = parse_fcp(FCP_LINEAR)
    assert meta.ftype == TYPE_LINEAR_FIXED
    assert meta.size == 12
    assert (meta.rec_len, meta.rec_count) == (4, 3)


def test_parse_fcp_usim_file_id_and_df_name() -> None:
    # Tags 83 (file ID) and 84 (DF name / AID).
    fcp = bytes.fromhex("620D83026F078407A0000000871002")
    meta = parse_fcp(fcp)
    assert meta.file_id == b"\x6f\x07"
    assert meta.df_name == bytes.fromhex("A0000000871002")


def test_parse_fcp_gsm_11_11() -> None:
    # GSM 11.11 SELECT response for EF.ADN: size=90 (0x005A), fid=6F3A, type=04(EF),
    # struct=01(linear-fixed), rec_len=30 (0x1E).
    gsm_fci = bytes.fromhex("0000 005A 6F3A 04 00 11 00 11 01 02 01 1E".replace(" ", ""))
    meta = parse_fcp(gsm_fci)
    assert meta.ftype == TYPE_LINEAR_FIXED
    assert meta.size == 90
    assert meta.rec_len == 30
    assert meta.rec_count == 3
    assert meta.file_id == b"\x6f\x3a"


def test_parse_fcp_without_a_usable_file_type_guesses_nothing() -> None:
    """No answer, an empty template, or a file type the card does not explain."""
    for data in (b"", b"\x62\x00", bytes.fromhex("6203820100")):
        assert parse_fcp(data) == FileMeta()


def test_decode_fdb() -> None:
    assert decode_fdb(0x38) == "df"
    assert decode_fdb(0x3F) == "df"
    assert decode_fdb(0x01) == TYPE_TRANSPARENT
    assert decode_fdb(0x02) == TYPE_LINEAR_FIXED
    assert decode_fdb(0x06) == TYPE_CYCLIC
    # Only the structure bits decide the type; the shareable bit (0x20) does not.
    assert decode_fdb(0x21) == TYPE_TRANSPARENT
    assert decode_fdb(0x00) == "unknown"
    assert decode_fdb(0x07) == "unknown"


def test_iter_tlv() -> None:
    assert list(iter_tlv(b"")) == []
    assert list(iter_tlv(bytes.fromhex("61034F01AA80010A"))) == [
        (0x61, bytes.fromhex("4F01AA")),
        (0x80, b"\x0a"),
    ]


def test_iter_tlv_long_length_forms() -> None:
    # 81 XX: one length byte follows; 82 XX XX: two.
    assert list(iter_tlv(bytes.fromhex("808103AABBCC"))) == [(0x80, bytes.fromhex("AABBCC"))]
    assert list(iter_tlv(bytes.fromhex("80820002AABB"))) == [(0x80, bytes.fromhex("AABB"))]
    # Cut short: only what is completely there is yielded.
    assert list(iter_tlv(bytes.fromhex("8005AABB"))) == [(0x80, b"\xaa\xbb")]
