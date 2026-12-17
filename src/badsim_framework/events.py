"""What the bridge reports, and the interface it reports through.

The bridge itself neither prints, nor writes files, nor drives a UI.  It emits immutable
records through a :class:`BridgeSink`.  The terminal console, the PCAPNG capture, the TUI
and the web GUI are sinks, and :class:`FanOutSink` feeds several of them at once.

``emit`` may be called from the event loop thread and from worker threads alike, so a
sink has to be thread-safe.  A sink must not let exceptions escape into the bridge.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from time import time_ns
from typing import Protocol

from badsim_framework.apdu import describe_apdu_command, describe_sw, fmt_hex
from badsim_framework.ccm_protocol import CcmAbortReason, CcmMode

logger = logging.getLogger(__name__)


class TrafficKind(StrEnum):
    """Which path an APDU exchange took.  The value is the badge shown for it."""

    PROXY = "PROXY"  # between the reader and swSIM
    PASS = "PASS"  # between the reader (or the TUI) and the real card
    DIRECT = "DIRECT"  # between the reader and the real card, device in DIRECT mode


class EventKind(StrEnum):
    """Category of a log line.  The value is the badge shown for it."""

    SYS = "SYS"
    CTRL = "CTRL"
    RESET = "RESET"
    WARN = "WARN"
    ERROR = "ERROR"
    DEBUG = "DEBUG"


class Severity(StrEnum):
    """How serious a log line is."""

    INFO = "info"
    WARN = "warn"
    ERR = "err"


class Peer(StrEnum):
    """End points of an APDU exchange.  The value is the name shown for it."""

    READER = "Reader"
    SWSIM = "swSIM"
    REAL_CARD = "RealCard"
    CARD = "Card"
    TUI = "TUI"
    BRIDGE = "swicc-bridge"


def _now_us() -> int:
    return time_ns() // 1000


@dataclass(slots=True, frozen=True)
class BridgeRecord:
    """Base of everything the bridge reports: when it happened."""

    timestamp_us: int = field(kw_only=True, default_factory=_now_us)

    @property
    def timestamp(self) -> str:
        """Local wall-clock time of the record, ``HH:MM:SS.mmm``."""
        whole, frac = divmod(self.timestamp_us, 1_000_000)
        return datetime.fromtimestamp(whole).strftime("%H:%M:%S") + f".{frac // 1000:03d}"


@dataclass(slots=True, frozen=True)
class LogRecord(BridgeRecord):
    """One line of the bridge's life: progress, control traffic, warnings, errors."""

    kind: EventKind
    message: str
    severity: Severity = Severity.INFO


@dataclass(slots=True, frozen=True)
class ResetRecord(BridgeRecord):
    """The reader reset the card in its slot (``EVT_RESET``)."""

    sess_id: int
    clk_hz: int
    mode: CcmMode
    atr: bytes

    @property
    def summary(self) -> str:
        clk_mhz = self.clk_hz / 1_000_000.0
        atr = f"ATR({len(self.atr)}B)" + (f": {fmt_hex(self.atr)}" if self.atr else "")
        return f"RESET sess={self.sess_id} clk={clk_mhz:.2f}MHz mode={self.mode.name} {atr}"


@dataclass(slots=True, frozen=True)
class AbortRecord(BridgeRecord):
    """The reader aborted the command it was running (``EVT_ABORT``)."""

    sess_id: int
    cmd_seq: int
    reason: CcmAbortReason

    @property
    def summary(self) -> str:
        return f"ABORT sess={self.sess_id} seq={self.cmd_seq} reason={self.reason.name}"


@dataclass(slots=True, frozen=True)
class ApduRecord(BridgeRecord):
    """One command/response exchange, as seen on one of the bridge's paths."""

    kind: TrafficKind
    source: Peer  # who sent the command
    target: Peer  # who answered it
    cmd_hdr: bytes
    cmd_data: bytes = b""
    resp_data: bytes = b""
    sw: bytes = b""
    sess_id: int | None = None
    seq: int | None = None
    note: str | None = None
    index: int = 0  # sequence number assigned by the front end (the TUI's table key)

    @property
    def cmd_name(self) -> str:
        return describe_apdu_command(self.cmd_hdr)

    @property
    def hdr_hex(self) -> str:
        return fmt_hex(self.cmd_hdr)

    @property
    def sw_desc(self) -> str:
        if len(self.sw) != 2:
            return "NO SW"
        return describe_sw(self.sw)[0]

    @property
    def sw_severity(self) -> str:
        if len(self.sw) != 2:
            return "err"
        return describe_sw(self.sw)[1]

    @property
    def sw_hex(self) -> str:
        return fmt_hex(self.sw) if self.sw else "-- --"

    def matches_filter(self, kind_filter: str, query: str) -> bool:
        """Whether the exchange passes the TUI's mode filter and text search.

        Hex is found however it is typed: ``00A4`` and ``00 A4`` both match a header
        that is shown as ``00 A4 …``.
        """
        if kind_filter != "ALL" and self.kind != kind_filter:
            return False
        needle = query.lower()
        if not needle:
            return True
        haystack = " ".join(
            part
            for part in (
                self.kind,
                self.cmd_name,
                self.hdr_hex,
                fmt_hex(self.cmd_data),
                fmt_hex(self.resp_data),
                self.sw_hex,
                self.sw_desc,
                self.note or "",
                self.source,
                self.target,
            )
            if part
        ).lower()
        return needle in haystack or needle.replace(" ", "") in haystack.replace(" ", "")


class BridgeSink(Protocol):
    """Anything that receives the bridge's records."""

    def emit(self, record: BridgeRecord) -> None: ...


class FanOutSink:
    """Delivers every record to each sink in turn.

    A sink that raises is logged and skipped: a broken front end must not take the
    bridge down with it.
    """

    def __init__(self, *sinks: BridgeSink) -> None:
        self._sinks = tuple(sinks)

    @property
    def sinks(self) -> tuple[BridgeSink, ...]:
        return self._sinks

    def emit(self, record: BridgeRecord) -> None:
        for sink in self._sinks:
            try:
                sink.emit(record)
            except Exception:
                logger.exception("%s failed on %s", type(sink).__name__, type(record).__name__)
