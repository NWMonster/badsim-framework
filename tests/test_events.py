"""Tests for what the bridge reports: the records, and the fan-out that delivers them."""

from __future__ import annotations

import dataclasses
import re
import time

import pytest

from badsim_framework.ccm_protocol import CcmAbortReason, CcmMode
from badsim_framework.events import (
    AbortRecord,
    BridgeRecord,
    EventKind,
    FanOutSink,
    LogRecord,
    Peer,
    ResetRecord,
    TrafficKind,
)
from tests.fakes import apdu_record


class _Sink:
    def __init__(self) -> None:
        self.records: list[BridgeRecord] = []

    def emit(self, record: BridgeRecord) -> None:
        self.records.append(record)


class _Broken(_Sink):
    def emit(self, record: BridgeRecord) -> None:
        raise RuntimeError("front end broke")


def test_fanout_gives_every_record_to_every_sink(
    caplog: pytest.LogCaptureFixture,
) -> None:
    first, second = _Sink(), _Sink()
    records: list[BridgeRecord] = [
        LogRecord(EventKind.SYS, "a"),
        apdu_record(TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00A4000402", sw="9000"),
        ResetRecord(1, 3_571_200, CcmMode.PROXY, b"\x3b\x9f\x96"),
        AbortRecord(1, 4, CcmAbortReason.BLE_TIMEOUT),
    ]

    fanout = FanOutSink(first, second)
    for record in records:
        fanout.emit(record)

    # The very same records, in order: nothing is copied or changed on the way.
    assert first.records == second.records == records
    assert fanout.sinks == (first, second)
    assert caplog.text == ""


def test_fanout_does_not_let_a_broken_sink_stop_the_others(
    caplog: pytest.LogCaptureFixture,
) -> None:
    healthy = _Sink()
    fanout = FanOutSink(_Broken(), healthy)
    record = LogRecord(EventKind.SYS, "still delivered")

    fanout.emit(record)

    assert healthy.records == [record]
    assert "_Broken failed on LogRecord" in caplog.text
    assert "front end broke" in caplog.text


def test_records_cannot_be_changed_after_the_fact() -> None:
    record = LogRecord(EventKind.SYS, "a")
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.message = "b"  # type: ignore[misc]


def test_records_stamp_their_own_time() -> None:
    before = time.time_ns() // 1000
    record = LogRecord(EventKind.SYS, "a")
    after = time.time_ns() // 1000

    assert before <= record.timestamp_us <= after
    assert re.fullmatch(r"\d\d:\d\d:\d\d\.\d{3}", record.timestamp)


def test_reset_and_abort_summaries() -> None:
    reset = ResetRecord(1, 3_571_200, CcmMode.DIRECT, b"\x3b\x9f\x96")
    assert reset.summary == "RESET sess=1 clk=3.57MHz mode=DIRECT ATR(3B): 3B 9F 96"
    bare = ResetRecord(2, 1_000_000, CcmMode.PROXY, b"")
    assert bare.summary == "RESET sess=2 clk=1.00MHz mode=PROXY ATR(0B)"
    abort = AbortRecord(1, 4, CcmAbortReason.READER_RESET)
    assert abort.summary == "ABORT sess=1 seq=4 reason=READER_RESET"


def test_apdu_record_describes_itself() -> None:
    record = apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "00A4040003",
        cmd_data="A00001",
        sw="6110",
        sess_id=1,
        seq=2,
    )
    assert record.cmd_name == "SELECT"
    assert record.hdr_hex == "00 A4 04 00 03"
    assert (record.sw_hex, record.sw_desc, record.sw_severity) == (
        "61 10",
        "MORE DATA (16B)",
        "ok",
    )

    # Without a status word nothing pretends there was one.
    bare = apdu_record(TrafficKind.DIRECT, Peer.READER, Peer.CARD, "0084000002")
    assert (bare.sw_hex, bare.sw_desc, bare.sw_severity) == ("-- --", "NO SW", "err")


def test_apdu_record_matches_the_tui_filters() -> None:
    record = apdu_record(
        TrafficKind.PASS,
        Peer.READER,
        Peer.REAL_CARD,
        "00B0000004",
        resp_data="11223344",
        sw="6A82",
        note="swSIM 6F00 -> RealCard",
    )

    assert record.matches_filter("ALL", "")
    assert record.matches_filter("PASS", "")
    assert not record.matches_filter("PROXY", "")
    # The search covers everything shown about the exchange, ignoring case.
    for needle in ("read binary", "b0 00", "11 22", "6a 82", "not found", "6f00 -> realcard"):
        assert record.matches_filter("PASS", needle), needle
    assert not record.matches_filter("ALL", "select")
    assert not record.matches_filter("ALL", "6a 83")
    # Hex is found however it is typed: ``00B0…`` as one word finds ``00 B0 00 00 04``.
    for needle in ("00b0000004", "11223344", "6A82"):
        assert record.matches_filter("ALL", needle), needle
    assert not record.matches_filter("ALL", "00b0000005")
