"""Tests for the console front end: what each bridge record looks like on a terminal."""

from __future__ import annotations

import io
import re
from dataclasses import dataclass

from badsim_framework.ccm_protocol import CcmAbortReason, CcmMode
from badsim_framework.console import ConsoleSink
from badsim_framework.events import (
    AbortRecord,
    BridgeRecord,
    EventKind,
    LogRecord,
    Peer,
    ResetRecord,
    Severity,
    TrafficKind,
)
from tests.fakes import apdu_record

T0 = 1_700_000_000_123_456  # fixed, so that lines differ only in what they say


def _lines(*records: BridgeRecord, use_color: bool = False) -> list[str]:
    """The console lines ``records`` produce, one per line of output."""
    out = io.StringIO()
    sink = ConsoleSink(out, use_color=use_color)
    for record in records:
        sink.emit(record)
    return out.getvalue().splitlines()


def _body(line: str) -> str:
    """A console line without its timestamp (local time, so only its shape is fixed)."""
    assert re.fullmatch(r"\d\d:\d\d:\d\d\.\d{3} ", line[:13])
    return line[13:]


def test_console_log_line_shows_kind_and_message() -> None:
    (line,) = _lines(LogRecord(EventKind.SYS, "Bridge running", timestamp_us=T0))
    assert _body(line) == "[SYS   ] Bridge running"


def test_console_reset_and_abort_are_log_lines() -> None:
    reset = ResetRecord(1, 3_571_200, CcmMode.PROXY, b"\x3b\x9f\x96", timestamp_us=T0)
    abort = AbortRecord(1, 4, CcmAbortReason.BLE_TIMEOUT, timestamp_us=T0)

    first, second = _lines(reset, abort)
    assert _body(first) == "[RESET ] RESET sess=1 clk=3.57MHz mode=PROXY ATR(3B): 3B 9F 96"
    assert _body(second) == "[ERROR ] ABORT sess=1 seq=4 reason=BLE_TIMEOUT"


def test_console_apdu_is_a_command_line_and_an_answer_under_its_flow() -> None:
    select = apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "00A4040003",
        cmd_data="A00001",
        sw="6110",
        sess_id=1,
        seq=2,
        timestamp_us=T0,
    )

    command, answer = _lines(select)
    # Badge, then a 16-column flow, an 18-column command name, and the bytes sent.
    assert _body(command) == (
        f"[PROXY ] {'Reader -> swSIM':<16} {'SELECT':<18} (s=1 #2)  00 A4 04 00 03 | A0 00 01"
    )
    assert answer.strip() == f"{'swSIM -> Reader':<16} 61 10 (MORE DATA (16B))"
    assert answer.index("swSIM") == command.index("Reader")


def test_console_apdu_shows_data_status_word_and_note() -> None:
    read = apdu_record(
        TrafficKind.PASS,
        Peer.READER,
        Peer.REAL_CARD,
        "00B0000004",
        resp_data="11223344",
        sw="9000",
        note="swSIM 6F00 -> RealCard",
        timestamp_us=T0,
    )

    command, answer = _lines(read)
    assert _body(command) == (
        f"[PASS  ] {'Reader -> RealCard':<16} {'READ BINARY':<18}  00 B0 00 00 04"
    )
    assert answer.strip() == (
        f"{'RealCard -> Reader':<16} 11 22 33 44 | 90 00 (OK)  [swSIM 6F00 -> RealCard]"
    )


def test_console_apdu_without_status_word_says_so() -> None:
    """A record with no SW (a relay packet that carried none) is flagged, not shown as OK."""
    bare = apdu_record(TrafficKind.DIRECT, Peer.READER, Peer.CARD, "0084000002", timestamp_us=T0)

    command, answer = _lines(bare)
    assert _body(command) == (
        f"[DIRECT] {'Reader -> Card':<16} {'GET CHALLENGE':<18}  00 84 00 00 02"
    )
    assert answer.strip() == f"{'Card -> Reader':<16} -- -- (NO SW)"


def test_console_color_wraps_the_text_and_changes_nothing_else() -> None:
    records: tuple[BridgeRecord, ...] = (
        LogRecord(EventKind.ERROR, "boom", Severity.ERR, timestamp_us=T0),
        ResetRecord(1, 3_571_200, CcmMode.PROXY, b"\x3b\x9f\x96", timestamp_us=T0),
        apdu_record(
            TrafficKind.PASS,
            Peer.READER,
            Peer.REAL_CARD,
            "00B0000004",
            resp_data="11223344",
            sw="9000",
            timestamp_us=T0,
        ),
    )

    plain = _lines(*records)
    colored = _lines(*records, use_color=True)
    assert all("\033[" not in line for line in plain)
    assert all("\033[" in line for line in colored)
    assert [re.sub(r"\033\[\d+m", "", line) for line in colored] == plain


@dataclass(frozen=True, slots=True)
class _UnheardOf(BridgeRecord):
    """A record from a newer bridge, which this console does not know."""


def test_console_reports_a_record_it_does_not_know() -> None:
    (line,) = _lines(_UnheardOf())
    assert _body(line).startswith("[WARN  ] Unknown record: _UnheardOf(")
