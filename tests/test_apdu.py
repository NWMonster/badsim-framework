"""Tests for the APDU know-how shared by the console, the TUI, the capture and the card dumper."""

from __future__ import annotations

import pytest

from badsim_framework.apdu import (
    describe_apdu_command,
    describe_sw,
    explain_sw,
    fmt_hex,
    parse_apdu_hex,
)


def test_fmt_hex_is_uppercase_and_spaced() -> None:
    assert fmt_hex(b"") == ""
    assert fmt_hex(bytes.fromhex("00a404")) == "00 A4 04"


def test_parse_apdu_hex_reads_a_command_however_it_is_spaced() -> None:
    apdu = bytes.fromhex("00A4000C023F00")
    assert parse_apdu_hex("00A4000C023F00") == apdu
    assert parse_apdu_hex(" 00 A4 00 0C 02 3F 00 ") == apdu
    assert parse_apdu_hex("00:a4:00:0c:02:3f:00") == apdu

    # What is wrong with it is said, to be shown next to where it was typed.
    with pytest.raises(ValueError, match="Invalid hex APDU: '00 A4 00 0C 02 3F 0Z'"):
        parse_apdu_hex("00 A4 00 0C 02 3F 0Z")
    with pytest.raises(ValueError, match=r"at least 5 bytes \(got 2\)"):
        parse_apdu_hex("00A4")


def test_describe_apdu_command_names_the_common_instructions() -> None:
    assert describe_apdu_command(bytes.fromhex("00A4040003")) == "SELECT"
    assert describe_apdu_command(bytes.fromhex("A0A4000002")) == "SELECT"  # GSM 11.11 CLA
    assert describe_apdu_command(bytes.fromhex("80F2000C00")) == "STATUS"
    # GSM authentication has an instruction of its own, whatever the CLA suggests.
    assert describe_apdu_command(bytes.fromhex("A088000010")) == "RUN GSM ALGO"
    # The reader's local maintenance commands.
    assert describe_apdu_command(bytes.fromhex("F013000100")) == "LOCAL_MODE_CTRL"
    assert describe_apdu_command(bytes.fromhex("F0F6000000")) == "LOCAL_BOOT"
    assert describe_apdu_command(bytes.fromhex("F084000000")) == "LOCAL_DIAG"
    assert describe_apdu_command(bytes.fromhex("F022000000")) == "LOCAL_MAINT(0x22)"
    # Anything else is shown by its code.
    assert describe_apdu_command(bytes.fromhex("00FF000000")) == "INS_0xFF"
    assert describe_apdu_command(b"") == "UNKNOWN"


def test_describe_sw_classifies_the_status_word() -> None:
    assert describe_sw(b"\x90\x00") == ("OK", "ok")
    assert describe_sw(b"\x61\x10") == ("MORE DATA (16B)", "ok")
    assert describe_sw(b"\x91\x02") == ("PROACTIVE (2B)", "ok")
    assert describe_sw(b"\x9f\x0f") == ("GSM RESPONSE (15B)", "ok")
    assert describe_sw(b"\x6c\x08") == ("WRONG Le (expect 8B)", "warn")
    assert describe_sw(b"\x62\x83") == ("WARNING", "warn")
    assert describe_sw(b"\x6a\x82") == ("FILE NOT FOUND", "err")
    assert describe_sw(b"\x6d\x00") == ("INS NOT SUPPORTED", "err")
    # Not in the table: the code itself, and still an error.
    assert describe_sw(b"\x6f\xff") == ("SW=6FFF", "err")
    assert describe_sw(b"\x90") == ("INVALID SW", "err")


def test_explain_sw_names_the_error_with_its_code() -> None:
    assert explain_sw(b"\x6a\x82") == "FILE NOT FOUND [SW 6A82]"
    assert explain_sw(b"\x12\x34") == "error [SW 1234]"
