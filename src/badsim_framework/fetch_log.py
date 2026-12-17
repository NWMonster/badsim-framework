"""What the APDU traffic says about the proactive commands: which ones the reader's FETCHes
delivered, how many times each, and where in the flow each of those FETCHes was.

Every FETCH is filed by what it brought — the proactive command its answer carries, known by
the type of command in its command details (ETSI TS 102 223 §6.6) — and a FETCH that brought
no command, or bytes that are none, is filed apart from the commands.  The entries are stable
objects, grown in place, so a view holding one stays current as more FETCHes deliver its
command.  The bytes are read for their type alone, here, with no pySim: a command is named
the same whether it is in or not.  There is no Textual in this, so the widgets stay thin and
the filing is easy to test on its own.

What the bytes of a command mean is not the traffic's to say: that is
:mod:`badsim_framework.cat`'s, read by pySim where it is in.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field

from badsim_framework.cat import CatDecoded, decode_proactive_command, is_fetch
from badsim_framework.cat_build import COMMANDS
from badsim_framework.events import ApduRecord

#: What a FETCH is filed under that brought no command to file it by: the status word alone —
#: the card had nothing to say — or bytes that are no proactive command.
NO_COMMAND = -1
UNREADABLE = -2

#: How many of a command's FETCHes a view lists: the newest, in a list that stays short enough
#: to be remade as they come — the count a view shows is of them all.
LISTED_FETCHES = 100

#: The commands as the specifications name them (TS 102 223 Table 6.4-1, 3GPP TS 31.111
#: §6.6): the builder's catalog names the ones it composes, and the rest are named here as it
#: names them.
COMMAND_NAMES: dict[int, str] = {spec.type_of_command: spec.name for spec in COMMANDS} | {
    0x01: "REFRESH",
    0x03: "POLL INTERVAL",
    0x04: "POLLING OFF",
    0x05: "SET UP EVENT LIST",
    0x10: "SET UP CALL",
    0x16: "GEO LOCATION REQUEST",
    0x24: "SELECT ITEM",
    0x25: "SET UP MENU",
    0x27: "TIMER MANAGEMENT",
    0x30: "PERFORM CARD APDU",
    0x31: "POWER ON CARD",
    0x32: "POWER OFF CARD",
    0x33: "GET READER STATUS",
    0x35: "LANGUAGE NOTIFICATION",
    0x45: "SERVICE SEARCH",
    0x46: "GET SERVICE INFO",
    0x47: "DECLARE SERVICE",
    0x50: "SET FRAMES",
    0x51: "GET FRAMES STATUS",
    0x60: "RETRIEVE MMS",
    0x61: "SUBMIT MMS",
    0x62: "DISPLAY MMS",
    0x70: "ACTIVATE",
    0x71: "CONTACTLESS STATE CHANGED",
    0x72: "COMMAND CONTAINER",
    0x73: "ENCAPSULATED SESSION CONTROL",
}

#: The tag of the command details, whose first byte is the type of command.
_TAG_COMMAND_DETAILS = 0x81


class _Unread:
    """What a FETCH's reading is until it is read: neither a reading, nor the ``None`` pySim
    being out leaves."""


_UNREAD = _Unread()


def command_name(kind: int) -> str:
    """What an entry is called: the command as the specifications name it, its number where
    they name none, or what a FETCH brought that was no command."""
    if kind == NO_COMMAND:
        return "(no command)"
    if kind == UNREADABLE:
        return "(unreadable)"
    return COMMAND_NAMES.get(kind, f"TYPE {kind:02X}")


def _comprehension_tlvs(data: bytes) -> bytes:
    """The comprehension TLVs of a proactive command: out of the ``D0`` BER-TLV container a card
    delivers them in, where they are in one; as they are otherwise — the way the hijack arms
    them, bare."""
    if data[:1] != b"\xd0" or len(data) < 2:
        return data
    if not data[1] & 0x80:
        return data[2:]  # the length is a byte of its own
    return data[2 + (data[1] & 0x7F) :]  # the length is that many bytes, after the byte saying so


def _tlvs(data: bytes) -> Iterator[tuple[int, bytes]]:
    """The TLVs of ``data`` in order, tag and value (TS 102 223 annex C): a length past 127 is
    its byte count, then that many bytes.  What is cut short at the end is left out."""
    at = 0
    while at < len(data):
        tag = data[at]
        at += 1
        if tag & 0x1F == 0x1F:  # the tag runs on: its last byte is the one with b8 clear
            while at < len(data) and data[at] & 0x80:
                at += 1
            if at >= len(data):
                return
            at += 1
        if at >= len(data):
            return
        length = data[at]
        at += 1
        if length & 0x80:
            count = length & 0x7F
            if count == 0 or at + count > len(data):
                return
            length = int.from_bytes(data[at : at + count], "big")
            at += count
        if at + length > len(data):
            return
        yield tag, data[at : at + length]
        at += length


def type_of_command(data: bytes) -> int:
    """The type of command a FETCH's answer carries, as its command details say — their
    second byte, after the command's number; ``UNREADABLE`` where the bytes hold no command
    details."""
    for tag, value in _tlvs(_comprehension_tlvs(data)):
        if tag == _TAG_COMMAND_DETAILS and len(value) >= 2:
            return value[1]
    return UNREADABLE


@dataclass(slots=True)
class FetchRef:
    """One FETCH, as the flow's ``#``number saw it: the proactive command it delivered, or
    nothing, and what the card said."""

    index: int  # the flow's number, the table's row key
    timestamp: str
    data: bytes = b""  # the command as the card delivered it; empty where it brought none
    sw: bytes = b""
    sw_desc: str = ""
    sw_severity: str = "err"
    _decoded: CatDecoded | _Unread | None = field(default=_UNREAD, repr=False, compare=False)

    def decoded(self) -> CatDecoded | None:
        """What pySim read of the command, read the once; ``None`` where pySim is not in, or
        nothing was brought."""
        if isinstance(self._decoded, _Unread):
            self._decoded = decode_proactive_command(self.data) if self.data else None
        return self._decoded


@dataclass(slots=True)
class FetchedCommand:
    """A proactive command the FETCHes delivered: every FETCH that did, in the order they
    came, and what each brought."""

    type_of_command: int  # as the command details carry it, else NO_COMMAND or UNREADABLE
    name: str
    fetches: list[FetchRef] = field(default_factory=list)

    @property
    def count(self) -> int:
        """How many FETCHes delivered it."""
        return len(self.fetches)

    @property
    def is_command(self) -> bool:
        """Whether the entry is a proactive command, and not what a FETCH brought that was none."""
        return self.type_of_command >= 0

    def newest(self, count: int = LISTED_FETCHES) -> list[FetchRef]:
        """The ``count`` FETCHes that delivered it last, oldest first; fewer where it has."""
        return self.fetches[-count:]


class FetchLog:
    """Files the reader's FETCHes by the proactive command each delivered, as the records come.

    ``apply`` returns the entry a FETCH was filed on — grown in place, or made where its
    command is fetched for the first time — for a view to add or relabel that one; ``None``
    where the exchange was no FETCH.  Entries are stable objects, so a view holding one stays
    current as its FETCHes come in.  Every FETCH is filed by the flow's number: :attr:`filed`
    is the way back, from a row of the flow, to the command its FETCH delivered.
    """

    def __init__(self) -> None:
        #: The entries in the order their commands were first fetched, by type of command.
        self.entries: dict[int, FetchedCommand] = {}
        #: The entry each FETCH was filed on, by the flow's number; no entry for other exchanges.
        self.filed: dict[int, FetchedCommand] = {}

    def clear(self) -> None:
        """All the traffic has said about the FETCHes is gone."""
        self.entries.clear()
        self.filed.clear()

    def apply(self, record: ApduRecord) -> FetchedCommand | None:
        """One exchange read in: the entry its FETCH was filed on; ``None`` where it was no
        FETCH."""
        if not is_fetch(record.cmd_hdr):
            return None
        data = record.resp_data
        kind = type_of_command(data) if data else NO_COMMAND
        entry = self.entries.get(kind)
        if entry is None:
            entry = self.entries[kind] = FetchedCommand(kind, command_name(kind))
        entry.fetches.append(
            FetchRef(
                index=record.index,
                timestamp=record.timestamp,
                data=data,
                sw=record.sw,
                sw_desc=record.sw_desc,
                sw_severity=record.sw_severity,
            )
        )
        self.filed[record.index] = entry
        return entry
