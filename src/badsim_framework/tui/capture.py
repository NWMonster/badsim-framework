"""The TUI's session capture: the session's APDUs as PCAPNG, streamed or kept until saved.

What a front end clears leaves a buffered capture: a later save holds what is still there."""

from __future__ import annotations

import re
import threading
from collections import deque
from datetime import datetime
from pathlib import Path

from badsim_framework.events import ApduRecord, BridgeRecord
from badsim_framework.pcapng import ApduPcapngWriter

# Characters that cannot appear in a file name on Windows (the strictest of the
# platforms in use); replacing them keeps default capture names portable.
_INVALID_FILENAME_CHARS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def _safe_filename(text: str) -> str:
    """Turn arbitrary text (e.g. a BLE device name) into a portable file name part."""
    return _INVALID_FILENAME_CHARS.sub("_", text).strip(" .") or "capture"


def capture_path_from_text(raw: str) -> Path:
    """Normalize a path typed into the save dialog.

    Surrounding whitespace and quotes (as produced by Explorer's *Copy as path*)
    are stripped, ``~`` is expanded, and a name without extension gets ``.pcapng``.

    Raises:
        ValueError: If nothing usable was entered.
    """
    text = raw.strip().strip('"').strip()
    if not text:
        raise ValueError("Enter a file path")
    path = Path(text).expanduser()
    if not path.suffix:
        path = path.with_suffix(".pcapng")
    return path


def capture_path_status(raw: str) -> tuple[str, str]:
    """Describe what saving to ``raw`` would do, or why it cannot be.

    Returns ``(level, message)``: ``level`` is ``ok`` (nothing to remark), ``warn`` (the
    file exists and will be replaced), ``dim`` (a directory will be created) or ``err``
    (the path cannot be used); ``message`` is the sentence a save dialog shows.
    """
    try:
        target = capture_path_from_text(raw)
        if target.is_dir():
            return "err", "This is a directory — enter a file name."
        if target.exists():
            return "warn", "File exists — it will be overwritten."
        if not target.parent.is_dir():
            return "dim", f"Directory {target.parent} will be created."
    except (OSError, ValueError) as exc:
        return "err", str(exc)
    return "ok", ""


def load_path_status(raw: str) -> tuple[str, str]:
    """Describe the capture ``raw`` is, or why it cannot be read.

    Returns ``(level, message)`` as :func:`capture_path_status` does, for a load
    dialog: the file's size where there is one to say, a note where its name does not
    say it is a capture, and why not where nothing is there to read.
    """
    try:
        target = capture_path_from_text(raw)
        if target.is_dir():
            return "err", "This is a directory — enter a capture file."
        if not target.exists():
            return "err", "No such file — the path is read as typed, so check it."
        size = target.stat().st_size
        message = f"A capture of {format_size(size)}."
        if target.suffix.lower() != ".pcapng":
            message += " Its name does not end in .pcapng; reading it anyway."
        return "ok", message
    except OSError as exc:
        return "err", str(exc)
    except ValueError as exc:
        return "err", str(exc)


def format_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes / (1024 * 1024):.1f} MiB"


class SessionCapture:
    """A ``BridgeSink`` recording the session's APDUs as PCAPNG, and remembering what was saved.

    A capture file holds APDU exchanges and only those: resets, aborts and log lines
    are the front ends' to show, and are not recorded.  With a path the capture streams
    to that file (``-o``): a recording of the whole session, which clearing in a front
    end takes nothing out of, and there is nothing left to save.  Without one the APDUs
    themselves are kept, every one and in order, until :meth:`save` writes out those
    still there: what a front end cleared (:meth:`clear_records`) is no part of a later
    save.  :attr:`has_unsaved` tells whether APDUs arrived since the last one.

    Thread-safe: the bridge may emit from any thread, while a front end clears, saves or
    closes from its own.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path is not None else None
        self._writer: ApduPcapngWriter | None = None
        if self._path is not None:
            self._writer = ApduPcapngWriter(self._path)
        self._lock = threading.Lock()
        self._records: deque[ApduRecord] = deque()  # what a buffered session still holds
        self._unsaved = False  # APDUs came in that no save wrote
        self._emitted = 0  # APDUs received in all, saved or cleared or neither
        self._closed = False
        self.last_path: Path | None = None
        self.started_at = datetime.now()

    @property
    def path(self) -> Path | None:
        """File the capture streams to, or ``None`` when it is only buffered."""
        return self._path

    @property
    def is_live(self) -> bool:
        """True when the capture streams straight to a file, so there is nothing to save."""
        return self._path is not None

    @property
    def packet_count(self) -> int:
        """APDUs of the session: written to its file, or kept until it is saved."""
        if self._writer is not None:
            return self._writer.packet_count
        with self._lock:
            return len(self._records)

    @property
    def has_unsaved(self) -> bool:
        """True when records still kept are not part of the last saved file."""
        with self._lock:
            return self._writer is None and self._unsaved and bool(self._records)

    def emit(self, record: BridgeRecord) -> None:
        if not isinstance(record, ApduRecord):
            return  # only an APDU exchange is a capture's to hold
        if self._writer is not None:
            self._writer.emit(record)
            return
        with self._lock:
            if self._closed:
                return
            self._records.append(record)
            self._unsaved = True
            self._emitted += 1

    def clear_records(self) -> None:
        """The traffic was cleared in the front end: no later save holds it.

        The log lines were never part of the capture, so clearing them changes nothing
        here.
        """
        with self._lock:
            self._records.clear()

    def summary(self) -> str:
        """APDU count and session start, as the save and quit dialogs show it."""
        return f"{self.packet_count} APDUs captured since {self.started_at:%H:%M:%S}"

    def default_path(self, device_name: str) -> Path:
        """Path offered by the save dialog: the last file used, else a fresh default.

        The default is ``<device>_<session start>.pcapng`` in the working directory.
        """
        if self.last_path is not None:
            return self.last_path
        # Long device names are cut short so the full path stays within OS limits.
        name = f"{_safe_filename(device_name)[:64]}_{self.started_at:%Y%m%d-%H%M%S}.pcapng"
        return Path.cwd() / name

    def save(self, raw_path: str) -> tuple[Path, int, int]:
        """Write the session's APDUs as kept to ``raw_path``; returns ``(path, packets, bytes)``.

        Raises:
            ValueError: For unusable input.
            OSError: If the file cannot be written.
            RuntimeError: If this capture is not buffered (live or closed).
        """
        path = capture_path_from_text(raw_path)
        with self._lock:
            if self._writer is not None or self._closed:
                raise RuntimeError("save() requires a buffered capture")
            records, taken = list(self._records), self._emitted
        # Recorded again, APDU by APDU, into a capture of its own: the packets come
        # out as they would have the first time, those cleared never among them.
        with ApduPcapngWriter() as kept:
            for record in records:
                kept.write_apdu(record)
            packets, size = kept.save_to(path)
        self.last_path = path
        with self._lock:
            self._unsaved = self._emitted != taken  # what came in while writing
        return path, packets, size

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._writer is not None:
                self._writer.close()
