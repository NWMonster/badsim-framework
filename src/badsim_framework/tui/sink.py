"""Bridge sinks of the TUI: one for the bridge's records, one for Python log records."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import replace

from badsim_framework.events import (
    AbortRecord,
    ApduRecord,
    BridgeRecord,
    BridgeSink,
    EventKind,
    LogRecord,
    ResetRecord,
    Severity,
)

ApduCallback = Callable[[ApduRecord], None]
LogCallback = Callable[[LogRecord], None]
ResetCallback = Callable[[ResetRecord], None]


class TuiSink:
    """Turns bridge records into the callbacks the app posts to its widgets.

    Thread-safe: the bridge may emit from any thread.  Every APDU gets the next
    ``index`` so the table has a stable key for each of its rows.
    """

    def __init__(
        self,
        *,
        on_apdu: ApduCallback | None = None,
        on_log: LogCallback | None = None,
        on_reset: ResetCallback | None = None,
    ) -> None:
        self._on_apdu = on_apdu
        self._on_log = on_log
        self._on_reset = on_reset
        self._lock = threading.Lock()
        self._apdu_seq = 0

    def emit(self, record: BridgeRecord) -> None:
        if isinstance(record, ApduRecord):
            with self._lock:
                self._apdu_seq += 1
                index = self._apdu_seq
            if self._on_apdu is not None:
                self._on_apdu(replace(record, index=index))
        elif isinstance(record, ResetRecord):
            self._log(record.timestamp_us, EventKind.RESET, record.summary)
            if self._on_reset is not None:
                self._on_reset(record)
        elif isinstance(record, AbortRecord):
            self._log(record.timestamp_us, EventKind.ERROR, record.summary, Severity.ERR)
        elif isinstance(record, LogRecord) and self._on_log is not None:
            self._on_log(record)

    def _log(
        self,
        timestamp_us: int,
        kind: EventKind,
        message: str,
        severity: Severity = Severity.INFO,
    ) -> None:
        if self._on_log is not None:
            self._on_log(LogRecord(kind, message, severity, timestamp_us=timestamp_us))

    def reset_counter(self) -> None:
        """Start the APDU index again at 1 (the table was cleared)."""
        with self._lock:
            self._apdu_seq = 0


class TuiLoggingHandler(logging.Handler):
    """Routes Python log records into the TUI as ``DEBUG`` lines (``-v``)."""

    def __init__(self, sink: BridgeSink) -> None:
        super().__init__(level=logging.DEBUG)
        self._sink = sink

    def emit(self, record: logging.LogRecord) -> None:
        try:
            if record.levelno >= logging.ERROR:
                severity = Severity.ERR
            elif record.levelno >= logging.WARNING:
                severity = Severity.WARN
            else:
                severity = Severity.INFO
            self._sink.emit(
                LogRecord(EventKind.DEBUG, f"{record.name}: {self.format(record)}", severity)
            )
        except Exception:
            pass  # never let logging break the UI
