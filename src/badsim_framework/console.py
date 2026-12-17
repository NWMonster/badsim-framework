"""Terminal front end: prints bridge records as timestamped, coloured lines."""

from __future__ import annotations

import sys
import threading
from typing import TextIO

from badsim_framework.apdu import fmt_hex
from badsim_framework.events import (
    AbortRecord,
    ApduRecord,
    BridgeRecord,
    EventKind,
    LogRecord,
    ResetRecord,
    Severity,
    TrafficKind,
)

# ANSI color codes
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"
_CYAN = "\033[36m"
_GREEN = "\033[32m"
_WHITE = "\033[97m"
_BRIGHT_BLUE = "\033[94m"
_BRIGHT_CYAN = "\033[96m"
_BRIGHT_YELLOW = "\033[93m"
_BRIGHT_MAGENTA = "\033[95m"
_BRIGHT_RED = "\033[91m"
_BRIGHT_GREEN = "\033[92m"

_BADGE_COLORS: dict[str, str] = {
    str(TrafficKind.PROXY): _BOLD + _BRIGHT_CYAN,
    str(TrafficKind.PASS): _BOLD + _BRIGHT_MAGENTA,
    str(TrafficKind.DIRECT): _BOLD + _BRIGHT_YELLOW,
    str(EventKind.RESET): _BOLD + _BRIGHT_BLUE,
    str(EventKind.CTRL): _BOLD + _CYAN,
    str(EventKind.SYS): _BOLD + _WHITE,
    str(EventKind.WARN): _BOLD + _BRIGHT_YELLOW,
    str(EventKind.ERROR): _BOLD + _BRIGHT_RED,
    str(EventKind.DEBUG): _DIM + _WHITE,
}

_MESSAGE_COLORS: dict[str, str] = {
    str(Severity.INFO): "",
    str(Severity.WARN): _BRIGHT_YELLOW,
    str(Severity.ERR): _BRIGHT_RED,
}

_SW_COLORS: dict[str, str] = {
    "ok": _BOLD + _BRIGHT_GREEN,
    "warn": _BOLD + _BRIGHT_YELLOW,
    "err": _BOLD + _BRIGHT_RED,
}


def _enable_windows_ansi() -> None:
    """Enable Virtual Terminal Processing on Windows consoles."""
    if sys.platform != "win32":
        return
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            kernel32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


class ConsoleSink:
    """Prints bridge records to a terminal.

    Thread-safe: lines are written and flushed under a lock, so records from the event
    loop and from worker threads never interleave.
    """

    def __init__(self, stream: TextIO | None = None, *, use_color: bool = True) -> None:
        self._stream = stream or sys.stdout
        self._use_color = use_color
        self._lock = threading.Lock()
        if use_color:
            _enable_windows_ansi()

    def emit(self, record: BridgeRecord) -> None:
        match record:
            case LogRecord():
                self._print(self._log_line(record))
            case ResetRecord():
                self._print(self._log_line(self._reset_line(record)))
            case AbortRecord():
                self._print(
                    self._log_line(
                        LogRecord(
                            EventKind.ERROR,
                            record.summary,
                            Severity.ERR,
                            timestamp_us=record.timestamp_us,
                        )
                    )
                )
            case ApduRecord():
                self._print(self._apdu_lines(record))
            case _:
                self._print(
                    self._log_line(
                        LogRecord(
                            EventKind.WARN,
                            f"Unknown record: {record!r}",
                            Severity.WARN,
                            timestamp_us=record.timestamp_us,
                        )
                    )
                )

    def _c(self, code: str, text: str) -> str:
        if not self._use_color or not code:
            return text
        return f"{code}{text}{_RESET}"

    def _print(self, text: str) -> None:
        with self._lock:
            self._stream.write(text + "\n")
            self._stream.flush()

    def _log_line(self, record: LogRecord) -> str:
        badge = f"[{record.kind!s:<6}]"
        return (
            f"{self._c(_DIM, record.timestamp)} "
            f"{self._c(_BADGE_COLORS.get(str(record.kind), _WHITE), badge)} "
            f"{self._c(_MESSAGE_COLORS.get(str(record.severity), ''), record.message)}"
        )

    @staticmethod
    def _reset_line(record: ResetRecord) -> LogRecord:
        return LogRecord(
            EventKind.RESET, record.summary, Severity.INFO, timestamp_us=record.timestamp_us
        )

    def _apdu_lines(self, rec: ApduRecord) -> str:
        badge = f"[{rec.kind!s:<6}]"
        meta_parts: list[str] = []
        if rec.sess_id is not None:
            meta_parts.append(f"s={rec.sess_id}")
        if rec.seq is not None:
            meta_parts.append(f"#{rec.seq}")
        meta = f" ({' '.join(meta_parts)})" if meta_parts else ""

        cmd_hex = f"{rec.hdr_hex} | {fmt_hex(rec.cmd_data)}" if rec.cmd_data else rec.hdr_hex
        if len(rec.sw) == 2:
            sw_desc, severity = rec.sw_desc, rec.sw_severity
        else:
            sw_desc, severity = "NO SW", "err"
        resp_part = f"{fmt_hex(rec.resp_data)} | " if rec.resp_data else ""
        note_part = f"  [{rec.note}]" if rec.note else ""

        # Line 1: the command; line 2: the answer, aligned under it.
        flow_in = f"{rec.source} -> {rec.target}"
        flow_out = f"{rec.target} -> {rec.source}"
        c_in = (
            f"{self._c(_DIM, rec.timestamp)} "
            f"{self._c(_BADGE_COLORS.get(str(rec.kind), _WHITE), badge)} "
            f"{self._c(_BRIGHT_BLUE, f'{flow_in:<16}')} "
            f"{self._c(_BOLD + _WHITE, f'{rec.cmd_name:<18}')}{self._c(_DIM, meta)}  "
            f"{self._c(_CYAN, cmd_hex)}"
        )
        indent = " " * (len(rec.timestamp) + 1 + len(badge) + 1)
        c_out = (
            f"{indent}"
            f"{self._c(_GREEN, f'{flow_out:<16}')} "
            f"{self._c(_WHITE, resp_part)}"
            f"{self._c(_SW_COLORS[severity], f'{rec.sw_hex} ({sw_desc})')}"
            f"{self._c(_DIM, note_part)}"
        )
        return f"{c_in}\n{c_out}"
