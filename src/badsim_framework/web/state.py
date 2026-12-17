"""What the web front end shows, kept on the server: the latest status and the recent records.

The controller reports from any thread, so everything here is behind a lock.  A browser page
is a *subscriber*: a queue that receives every outgoing event, already in the form
server-sent events take on the wire.
"""

from __future__ import annotations

import contextlib
import json
import queue
import threading
from collections import deque
from dataclasses import asdict
from typing import Any

from badsim_framework import fileinfo
from badsim_framework.apdu import fmt_hex
from badsim_framework.apdu_fs import CardFileTracker, FileEntry, FileOp, OpView
from badsim_framework.cat import (
    CatDecoded,
    decode_proactive_command,
    decode_terminal_response,
    is_fetch,
    is_terminal_response,
)
from badsim_framework.events import ApduRecord, LogRecord
from badsim_framework.fetch_log import FetchedCommand, FetchLog, FetchRef
from badsim_framework.fileinfo import DIM, Field, Reading
from badsim_framework.terminal_profile import (
    decode_terminal_profile,
    is_terminal_profile,
    summarize_terminal_profile,
    terminal_profile_to_json,
)
from badsim_framework.tui.models import BridgeSnapshot

#: What a page may look back at: as many rows as the TUI's table holds, lines as its log.
MAX_APDUS = 5000
MAX_LOG_LINES = 1000

#: Entries of the BIP RUN list a page may look back at: a line is an entry, and so is the end
#: of the click that said it.
MAX_BIP_ENTRIES = 2000

#: Events a subscriber may fall behind by before its stream is ended; the page then
#: reconnects, and is brought up to date.
MAX_BACKLOG = 256

#: Ends a subscriber's stream.
_END = b""


def snapshot_to_json(snapshot: BridgeSnapshot) -> dict[str, Any]:
    """The status snapshot as a page reads it: its fields, the ATRs as hex, the mode's label."""
    data: dict[str, Any] = asdict(snapshot)
    data["atr"] = fmt_hex(snapshot.atr) if snapshot.atr else ""
    data["custom_atr"] = fmt_hex(snapshot.custom_atr) if snapshot.custom_atr else ""
    data["proactive_armed"] = fmt_hex(snapshot.proactive_armed) if snapshot.proactive_armed else ""
    data["mode_label"] = snapshot.mode.label
    if snapshot.terminal_profile is None:
        data["terminal_profile"] = None
    else:
        tp = snapshot.terminal_profile
        decoded = decode_terminal_profile(tp.data)
        encoded = terminal_profile_to_json(decoded)
        rfu_masks = {entry.byte_num: entry.rfu_mask for entry in decoded.bytes}
        for entry_json in encoded["bytes"]:
            entry_json["rfu_mask"] = rfu_masks.get(entry_json["byte"], 0)
        data["terminal_profile"] = {
            **encoded,
            "raw_hex": fmt_hex(tp.data),
            "raw_bytes": [f"{byte:02X}" for byte in tp.data],
            "highlights": [
                {"label": h.label, "value": h.value, "tone": h.tone}
                for h in summarize_terminal_profile(decoded)
            ],
            "timestamp": tp.timestamp,
            "kind": tp.kind,
            "sw_hex": tp.sw_hex,
            "count": tp.count,
        }
    return data


def apdu_to_json(record: ApduRecord) -> dict[str, Any]:
    """An APDU exchange as a page reads it; the bytes as hex, the way the TUI shows them."""
    data: dict[str, Any] = {
        "index": record.index,
        "timestamp": record.timestamp,
        "kind": record.kind.value,
        "source": record.source.value,
        "target": record.target.value,
        "cmd_name": record.cmd_name,
        "hdr_hex": record.hdr_hex,
        "cmd_data": fmt_hex(record.cmd_data),
        "resp_data": fmt_hex(record.resp_data),
        "sw_hex": record.sw_hex,
        "sw_desc": record.sw_desc,
        "sw_severity": record.sw_severity,
        "sess_id": record.sess_id,
        "seq": record.seq,
        "note": record.note,
    }
    if is_terminal_profile(record.cmd_hdr):
        data["terminal_profile"] = terminal_profile_to_json(
            decode_terminal_profile(record.cmd_data)
        )
    if (
        is_terminal_response(record.cmd_hdr)
        and record.cmd_data
        and (said := decode_terminal_response(record.cmd_data)) is not None
    ):
        data["terminal_response"] = cat_to_json(said)
    if (
        is_fetch(record.cmd_hdr)
        and record.resp_data
        and (said := decode_proactive_command(record.resp_data)) is not None
    ):
        data["proactive"] = cat_to_json(said)
    return data


def cat_to_json(decoded: CatDecoded) -> dict[str, Any]:
    """What pySim read of a proactive command or of a TERMINAL RESPONSE, as a page reads it:
    the command's name, and its fields as the file decodings come."""
    encoded: dict[str, Any] = {"fields": [_field_to_json(field) for field in decoded.fields]}
    if decoded.name:
        encoded["name"] = decoded.name
    if decoded.note:
        encoded["note"] = decoded.note
    return encoded


def log_to_json(record: LogRecord) -> dict[str, Any]:
    """A log line as a page reads it."""
    return {
        "timestamp": record.timestamp,
        "kind": record.kind.value,
        "message": record.message,
        "severity": record.severity.value,
    }


def _path_step(step: int | bytes) -> str:
    """One step of a file's path as the page reads it: a file id, or an application's AID."""
    if isinstance(step, bytes):
        return f"AID:{step.hex().upper()}"
    return f"{step:04X}"


def path_to_json(path: tuple[int | bytes, ...]) -> list[str]:
    """A file's path as the page reads it."""
    return [_path_step(step) for step in path]


def path_from_json(steps: list[str]) -> tuple[int | bytes, ...]:
    """A path as the page sends it back, as the tracker's own steps: a file id an int, an
    application's AID bytes."""
    return tuple(
        bytes.fromhex(step[4:]) if step.startswith("AID:") else int(step, 16)
        for step in steps
        if step
    )


def _field_to_json(field: Field) -> dict[str, Any]:
    """One decoded field as a page reads it: its name, its value where it is a leaf, the fields
    under it, and whether it is to be shown dim."""
    return {
        "name": field.name,
        "value": field.value,
        "dim": field.tone == DIM,
        "children": [_field_to_json(child) for child in field.children],
    }


def _reading_to_json(reading: Reading | None) -> dict[str, Any] | None:
    """What a file's — or one record's — content was read as, as a page reads it."""
    if reading is None:
        return None
    return {
        "status": reading.status,
        "note": reading.note,
        "summary": reading.summary,
        "fields": [_field_to_json(field) for field in reading.fields],
    }


def entry_to_json(entry: FileEntry) -> dict[str, Any]:
    """One of the card's files as a page reads it: where it sits, all the traffic on it, and
    what the specifications say of it.

    The ops go whole — a GET RESPONSE grows the last one's data — and the content the
    traffic left is read by its specification here, so the page only renders what the server
    already knows: a line beside the bytes, and the fields under it.  Without pySim, or for
    a file no specification names, there is a name by the file's id alone and no reading.
    """
    ops = [
        {
            "index": op.index,
            "op": op.op,
            "mode": op.mode,
            "offset_or_record": op.offset_or_record,
            "length": op.length,
            "sw_hex": fmt_hex(op.sw) if op.sw else "-- --",
            "sw_desc": op.sw_desc,
            "sw_severity": op.sw_severity,
            "timestamp": op.timestamp,
            "data": fmt_hex(op.data),
        }
        for op in entry.ops
    ]
    info = fileinfo.lookup(entry.path)
    reading = fileinfo.read(entry) if entry.structure != "df" else fileinfo.FileReading()
    records = reading.records or {}
    return {
        "path": path_to_json(entry.path),
        "label": entry.label,
        "name": entry.name,
        "desc": info.desc,
        "kind": fileinfo.KIND_TEXT.get(info.kind, ""),
        "name_source": info.source,
        "found": entry.found,
        "structure": entry.structure,
        "sfi": entry.sfi,
        "size": entry.size,
        "select_index": entry.select_index,
        "read_count": entry.read_count,
        "write_count": entry.write_count,
        "ops": ops,
        "decoded": reading.file.summary if reading.file else None,
        "decoded_records": {str(n): said.summary for n, said in records.items() if said.summary},
        "content": _reading_to_json(reading.file),
        "records": {str(n): _reading_to_json(said) for n, said in records.items()},
    }


def op_to_json(entry: FileEntry, op: FileOp) -> dict[str, Any]:
    """One exchange on a file as a page reads it: its own bytes, and what the specifications
    read of them alone — the exchange's own decode, not the file's merged reading, which the
    page already has with the entry.

    Where the bytes read as nothing but the specifications could have read them, ``note``
    says why — the page shows it under the bytes, as the TUI does.
    """
    said = OpView(entry, op).reading()
    note = ""
    if (
        said is None
        and op.mode == "bin"
        and op.offset_or_record
        and fileinfo.lookup(entry.path).spec is not None
    ):
        note = (
            f"the layout runs from the file's first byte; this slice starts at off"
            f" {op.offset_or_record:04X}"
        )
    return {"data": fmt_hex(op.data), "reading": _reading_to_json(said), "note": note}


def fetch_to_json(ref: FetchRef) -> dict[str, Any]:
    """One FETCH that delivered a proactive command, as a page reads it: the exchange's own
    line, the command's bytes, and what pySim read of them — nothing where pySim is not in."""
    said = ref.decoded()
    return {
        "index": ref.index,
        "timestamp": ref.timestamp,
        "data": fmt_hex(ref.data),
        "sw_hex": fmt_hex(ref.sw) if ref.sw else "-- --",
        "sw_desc": ref.sw_desc,
        "sw_severity": ref.sw_severity,
        "proactive": None if said is None else cat_to_json(said),
    }


def command_to_json(entry: FetchedCommand, refs: list[FetchRef] | None = None) -> dict[str, Any]:
    """A proactive command the FETCHes delivered, as a page reads it: its name, how many FETCHes
    delivered it — of them all — and the FETCHes the page is to list: the newest, oldest first,
    where ``refs`` is not given; else just those."""
    return {
        "type": entry.type_of_command,
        "name": entry.name,
        "count": entry.count,
        "fetches": [fetch_to_json(ref) for ref in (entry.newest() if refs is None else refs)],
    }


def event_frame(event: str, data: dict[str, Any]) -> bytes:
    """One server-sent event, on the wire."""
    return f"event: {event}\ndata: {json.dumps(data, ensure_ascii=False)}\n\n".encode()


class WebState:
    """The web front end's copy of what the bridge reported, and the pages listening for more.

    Thread-safe: :class:`~badsim_framework.tui.controller.BridgeController` calls the ``on_*``
    methods from any thread.  Every subscriber receives each event as it happens, starting
    with a ``sync`` event that carries the status and all that is still remembered.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._state = snapshot_to_json(BridgeSnapshot())
        self._apdus: deque[dict[str, Any]] = deque(maxlen=MAX_APDUS)
        self._logs: deque[dict[str, Any]] = deque(maxlen=MAX_LOG_LINES)
        self._bip: deque[dict[str, Any]] = deque(maxlen=MAX_BIP_ENTRIES)
        self._files = CardFileTracker()
        self._fetches = FetchLog()
        self._subscribers: set[queue.Queue[bytes]] = set()

    # -- What the bridge reports (the controller's callbacks) ------------------

    def on_apdu(self, record: ApduRecord) -> None:
        with self._lock:
            # The tree grows first: the exchange says which file it was on, and the page
            # hears that with the exchange itself — as it hears which proactive command
            # the exchange's FETCH delivered, where it delivered one.
            touched = self._files.apply(record)
            fetched = self._fetches.apply(record)
            data = apdu_to_json(record)
            if touched:
                data["file"] = path_to_json(touched[-1].path)
            if fetched is not None:
                data["command"] = fetched.type_of_command
            self._apdus.append(data)
            self._publish_locked("apdu", data)
            if touched:
                # A page hears only of the files the exchange touched.
                self._publish_locked(
                    "files", {"entries": [entry_to_json(entry) for entry in touched]}
                )
            if fetched is not None:
                # And of the command the FETCH delivered, with the FETCH itself: a page keeps
                # the command's other FETCHes as they are.
                self._publish_locked("proactive", command_to_json(fetched, fetched.fetches[-1:]))

    def on_log(self, record: LogRecord) -> None:
        data = log_to_json(record)
        with self._lock:
            self._logs.append(data)
            self._publish_locked("log", data)

    def on_state(self, snapshot: BridgeSnapshot) -> None:
        data = snapshot_to_json(snapshot)
        with self._lock:
            self._state = data
            self._publish_locked("state", data)

    def on_bip(self, entry: dict[str, Any]) -> None:
        """An entry of the BIP RUN list: a line as the click that is running says it, from the
        bridge's loop, or the end of that click."""
        with self._lock:
            self._bip.append(entry)
            self._publish_locked("bip", entry)

    def clear_bip(self) -> None:
        """Forget the BIP RUN list; a page clears its list, as every page does."""
        with self._lock:
            self._bip.clear()
            self._publish_locked("bip_cleared", {})

    def clear_records(self) -> None:
        """Forget the traffic; a page clears its table.  The TUI's clear does the same."""
        with self._lock:
            self._apdus.clear()
            self._files.clear()  # what the traffic said about the card's files goes too
            self._fetches.clear()  # and what it said about the FETCHes
            self._publish_locked("cleared", {"apdus": True, "log": False})

    def clear_log(self) -> None:
        """Forget the log; a page clears its event log."""
        with self._lock:
            self._logs.clear()
            self._publish_locked("cleared", {"apdus": False, "log": True})

    def publish(self, event: str, data: dict[str, Any]) -> None:
        """Send an event of the front end's own to every page (``stopped``)."""
        with self._lock:
            self._publish_locked(event, data)

    def files_renamed(self) -> None:
        """The specifications' file names are in: every file is said again, whole.  It comes
        from the thread pySim was read on, as the lock is kept for."""
        with self._lock:
            self._publish_locked(
                "files",
                {"entries": [entry_to_json(entry) for entry in self._files.entries.values()]},
            )

    # -- What a page reads ------------------------------------------------------

    def state(self) -> dict[str, Any]:
        """The latest status snapshot."""
        with self._lock:
            return self._state

    def op(self, path: tuple[int | bytes, ...], index: int) -> dict[str, Any]:
        """One exchange on the file at ``path``, the flow's ``#index`` one, as a page reads
        it for the inspector's op detail.

        Raises:
            LookupError: No file sits at ``path``, or the file has no exchange numbered
                ``index``.
        """
        with self._lock:
            entry = self._files.entries.get(path)
            if entry is None:
                raise LookupError("no such file")
            op = next((op for op in entry.ops if op.index == index), None)
            if op is None:
                raise LookupError("no such exchange on the file")
            return op_to_json(entry, op)

    def subscribe(self) -> queue.Queue[bytes]:
        """A new subscriber's queue of frames: the ``sync`` first, every later event after it."""
        subscriber: queue.Queue[bytes] = queue.Queue(maxsize=MAX_BACKLOG)
        with self._lock:
            subscriber.put_nowait(
                event_frame(
                    "sync",
                    {
                        "state": self._state,
                        "apdus": list(self._apdus),
                        "logs": list(self._logs),
                        "bip": list(self._bip),
                        "files": {
                            "entries": [
                                entry_to_json(entry) for entry in self._files.entries.values()
                            ]
                        },
                        "proactive": {
                            "entries": [
                                command_to_json(entry) for entry in self._fetches.entries.values()
                            ]
                        },
                    },
                )
            )
            self._subscribers.add(subscriber)
        return subscriber

    def unsubscribe(self, subscriber: queue.Queue[bytes]) -> None:
        with self._lock:
            self._subscribers.discard(subscriber)

    def close(self) -> None:
        """End every page's stream, once it has been sent what is still queued for it."""
        with self._lock:
            subscribers, self._subscribers = self._subscribers, set()
            for subscriber in subscribers:
                try:
                    subscriber.put_nowait(_END)
                except queue.Full:
                    self._let_go_locked(subscriber)

    def _publish_locked(self, event: str, data: dict[str, Any]) -> None:
        frame = event_frame(event, data)
        for subscriber in tuple(self._subscribers):
            try:
                subscriber.put_nowait(frame)
            except queue.Full:
                # Too far behind to catch up: end its stream; the page reconnects and syncs.
                self._subscribers.discard(subscriber)
                self._let_go_locked(subscriber)

    @staticmethod
    def _let_go_locked(subscriber: queue.Queue[bytes]) -> None:
        """End the stream of a page that fell too far behind to catch up."""
        with contextlib.suppress(queue.Empty):
            while True:
                subscriber.get_nowait()
        subscriber.put_nowait(_END)
