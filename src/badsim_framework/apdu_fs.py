"""What the APDU traffic says about the card's files: what the reader selects, and the
reads and writes it does on them.

A SELECT tells the hierarchy (the MF and DFs by their file ids, an application by its AID)
and which file is current; the reads and writes that follow are filed on that file.  What a
SELECT's FCI says about the file — whether it is a directory, its short file id, its size —
is read where the card gives one, and the exchanges that name a file by its short id are
filed on the file it names.  An exchange answered with a status word that holds data back
(``61xx``, ``9Fxx``) has its data fetched by the GET RESPONSE that follows, so nothing of what
the card said is lost.  The card keeps a selection of its own on every logical channel, so
does this.  There is no Textual here, so the tree widgets stay thin and the parsing is easy
to test on its own.

What a file is called, and what its content means, is not the traffic's to say: that is
:mod:`badsim_framework.fileinfo`'s, read from the specifications.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import ClassVar

from badsim_framework import fileinfo
from badsim_framework.events import ApduRecord

#: The instructions that build or use a file, and the one that opens and closes the channels
#: they go on; the rest of the traffic is not the card's file system's business.
_INS_SELECT = 0xA4
_INS_READ_BINARY = 0xB0
_INS_READ_RECORD = 0xB2
_INS_SEARCH_RECORD = 0xA2
_INS_MANAGE_CHANNEL = 0x70
_INS_GET_RESPONSE = 0xC0
_INS_UPDATE_BINARY = 0xD6
_INS_UPDATE_RECORD = 0xDC

#: GSM 11.11's class byte.  Its SEEK has SEARCH RECORD's instruction byte, and is another
#: command altogether.
_CLA_GSM = 0xA0

#: Selecting the MF reaches it wherever the card is; 7FFF names the parent directory, and
#: the application a channel selected last where a path starts with it.
_FID_MF = 0x3F00
_FID_PARENT = 0x7FFF

#: SW1 values whose data a GET RESPONSE fetches (0x91 is proactive: a FETCH, not these).
_SW_MORE_DATA = (0x61, 0x9F)

#: What P2's mode (b3-b1) says a record exchange does (GSM 11.11 §9.2.5).  Both absolute
#: codings are honoured: GSM's 0x04 and ISO 7816-4's 0x03.
_REC_NEXT = 0x00
_REC_PREVIOUS = 0x01
_REC_ABSOLUTE = (0x03, 0x04)


@dataclass(slots=True)
class FileOp:
    """One exchange on a file, as the flow's ``#``number saw it: a read, a write, or a
    search for a string."""

    index: int  # the flow's number, the table's row key
    op: str  # "R", "W" or "S"
    mode: str  # "bin" or "rec"
    offset_or_record: int
    length: int
    sw: bytes
    sw_desc: str
    sw_severity: str
    timestamp: str
    data: bytes = (
        b""  # what the exchange carried: a read's response, a write's or a search's command
    )


@dataclass(slots=True)
class FileEntry:
    """A file the traffic has selected: where it sits, and what has been done with it."""

    path: tuple[int | bytes, ...]  # the file ids walked from the root, or an AID at it
    select_index: int  # the flow's number of the select that spoke of it last
    found: bool = True
    ops: list[FileOp] = field(default_factory=list)
    structure: str = ""  # "df", "bin" or "rec" — "" until an FCI or the exchanges say
    sfi: int | None = None  # the short file id its FCI declared, once known
    size: int | None = None  # its bytes, or one record's length, as the FCI said
    current_record: int = 0  # where a next/previous record step starts from

    @property
    def fid(self) -> int | None:
        """The file identifier; an application selected by its AID has none."""
        last = self.path[-1] if self.path else None
        return last if isinstance(last, int) else None

    @property
    def aid(self) -> bytes | None:
        """The application's AID, for a file selected by it; none otherwise."""
        last = self.path[-1] if self.path else None
        return last if isinstance(last, bytes) else None

    @property
    def name(self) -> str:
        """The file's name as the specifications write it, where pySim is in and knows the
        file by where it sits; nothing otherwise."""
        return fileinfo.lookup(self.path).name

    @property
    def label(self) -> str:
        """The file's own text: its identifier, and its name where one is known.

        An AID is shown whole, run together as an AID is written — no spaces, and none
        of it left out.
        """
        aid = self.aid
        if aid is not None:
            name = self.name
            return f"AID {aid.hex().upper()} {name}" if name else f"AID {aid.hex().upper()}"
        fid = self.fid
        assert fid is not None, "a file is either by its id or by its AID"
        name = self.name
        return f"{fid:04X} {name}" if name else f"{fid:04X}"

    @property
    def path_label(self) -> str:
        """The file's place in the card, e.g. ``3F00/7F20/6F07``."""
        parts: list[str] = []
        for step in self.path:
            if isinstance(step, bytes):
                parts.append(f"AID:{step.hex().upper()}")
            else:
                parts.append(f"{step:04X}")
        return "/".join(parts)

    @property
    def read_count(self) -> int:
        return sum(1 for op in self.ops if op.op == "R")

    @property
    def write_count(self) -> int:
        return sum(1 for op in self.ops if op.op == "W")

    def known_bytes(self) -> dict[int, int]:
        """The file's last known content, byte by byte, as the exchanges left it.

        An exchange the card refused (``err``) never touched the file, so it is not
        heard from here.
        """
        known: dict[int, int] = {}
        for op in self.ops:
            if op.mode != "bin" or op.sw_severity == "err" or not op.data:
                continue
            for i, byte in enumerate(op.data):
                known[op.offset_or_record + i] = byte
        return known

    def known_records(self) -> dict[int, bytes]:
        """The record file's last known content, record by record.

        A search's answer is not a record's content — it tells where a string was found
        — so a search is not heard from here.
        """
        records: dict[int, bytes] = {}
        for op in self.ops:
            if op.mode != "rec" or op.op == "S" or op.sw_severity == "err" or not op.data:
                continue
            records[op.offset_or_record] = op.data
        return records


@dataclass(slots=True)
class OpView:
    """One exchange on a file, as the specifications read it: that exchange's bytes are all
    the content there is, so what a decoder says is the exchange's own decode, not the
    file's merged one.

    A search is not content — it says where a string was, not what the file holds — and a
    status word that refused the exchange is no reason to keep quiet about what it
    carried: a write the card refused still says what it would have stored.
    """

    entry: FileEntry
    op: FileOp

    @property
    def path(self) -> tuple[int | bytes, ...]:
        return self.entry.path

    @property
    def structure(self) -> str:
        """The layout the exchange worked in: a record's, or a transparent file's."""
        return "rec" if self.op.mode == "rec" else "bin"

    @property
    def size(self) -> int | None:
        return self.entry.size

    @property
    def ops(self) -> tuple[FileOp, ...]:
        return (self.op,)

    def known_bytes(self) -> dict[int, int]:
        """The exchange's bytes, where they sat in the file."""
        op = self.op
        if op.mode != "bin" or op.op == "S":
            return {}
        return {op.offset_or_record + i: byte for i, byte in enumerate(op.data)}

    def known_records(self) -> dict[int, bytes]:
        """The record the exchange was on, as it left it or found it."""
        op = self.op
        if op.mode != "rec" or op.op == "S":
            return {}
        return {op.offset_or_record: op.data}

    def reading(self) -> fileinfo.Reading | None:
        """What the specifications read of the exchange's bytes: the record it was on, or
        a transparent file's run from its first byte.  Nothing where the bytes are not a
        whole enough run of the layout to say anything."""
        reading = fileinfo.read(self)
        if self.op.mode == "rec":
            return (reading.records or {}).get(self.op.offset_or_record)
        return reading.file


# -- What the card says about a file, in its FCI ---------------------------------


def _parse_tlv(data: bytes) -> dict[int, bytes]:
    """The TLVs of an FCI: tag to value, the first of each tag.

    An FCP template (``62``, ``6F``) holds the file's TLVs inside it; without one, the
    bytes are the TLVs themselves.
    """
    if data and data[0] in (0x62, 0x6F) and 2 + data[1] <= len(data):
        data = data[2 : 2 + data[1]]
    out: dict[int, bytes] = {}
    i = 0
    while i + 2 <= len(data):
        tag, length = data[i], data[i + 1]
        if i + 2 + length > len(data):
            break
        out.setdefault(tag, data[i + 2 : i + 2 + length])
        i += 2 + length
    return out


def _is_directory(entry: FileEntry) -> bool:
    """Whether the file selects like a directory does.

    Its FCI's file descriptor tells it, where the card gave one.  Without it (a 2G SIM
    answers many a select with its status word alone), GSM's naming does: ``3Fxx`` are
    masters, ``5Fxx`` and ``7Fxx`` are the dedicated directories, and an application,
    selected by its AID, is one too.
    """
    if entry.structure == "df":
        return True
    if entry.structure in ("bin", "rec"):
        return False
    fid = entry.fid
    if fid is None:
        return True
    return fid == _FID_MF or (fid & 0xFF00) in (0x5F00, 0x7F00)


def _lchan_nr(cla: int) -> int:
    """The logical channel a class byte speaks on (TS 102 221 §10.1.1, Tables 10.3 and
    10.4a): b2b1 for the first four, or b4b1 counting from four where b7 and b5 of the first
    nibble say so.  A class byte of neither coding is taken as the basic channel's."""
    if cla >> 4 in (0x0, 0xA, 0x8):
        return cla & 0x03
    if cla & 0xD0 in (0x40, 0xC0):
        return 4 + (cla & 0x0F)
    return 0


@dataclass(slots=True)
class _Channel:
    """What one logical channel has selected (TS 102 221 §8.3): the channels keep their own."""

    df: tuple[int | bytes, ...] = ()  # where a relative SELECT lands
    ef: FileEntry | None = None  # what the reads and writes work on
    adf: bytes | None = None  # the application selected last, which 7FFF names in a path
    fci: FileEntry | None = None  # what a GET RESPONSE is to bring: a select's FCI …
    tail: tuple[FileEntry, FileOp] | None = None  # … or the rest of a read


class CardFileTracker:
    """Grows the card's file hierarchy out of the APDU records, as they come.

    ``apply`` returns the entries an exchange touched, ancestors first: a view adds or
    relabels just those.  Entries are stable objects, changed in place, so a view holding
    one stays current as its reads and writes come in.  Every exchange that touched a file
    is filed on the one it ends on, by the flow's number: :attr:`filed` is the way back,
    from a row of the flow, to the file that exchange was on.
    """

    #: The instruction bytes that read, write or search in a file, with the verb and the
    #: addressing each says.
    _RW: ClassVar[dict[int, tuple[str, str]]] = {
        _INS_READ_BINARY: ("R", "bin"),
        _INS_READ_RECORD: ("R", "rec"),
        _INS_UPDATE_BINARY: ("W", "bin"),
        _INS_UPDATE_RECORD: ("W", "rec"),
        _INS_SEARCH_RECORD: ("S", "rec"),
    }

    def __init__(self) -> None:
        self.entries: dict[tuple[int | bytes, ...], FileEntry] = {}
        #: The file each exchange was on, by the flow's number: the select that named it,
        #: the read, write or search that worked on it, or the GET RESPONSE that brought
        #: more of its answer.  No entry where the exchange was on no file.
        self.filed: dict[int, FileEntry] = {}
        #: The short file ids the FCIs declared, by the directory they live in.
        self._sfi_by_df: dict[tuple[int | bytes, ...], dict[int, FileEntry]] = {}
        #: What each logical channel has selected.  The basic one is always there; another
        # is there once the reader opened it.
        self._channels: dict[int, _Channel] = {0: _Channel()}
        self._sess_id: int | None = None
        #: The channel a MANAGE CHANNEL opened, whose number the card held back with 61xx:
        #: the GET RESPONSE that follows on it brings the number.
        self._opening: int | None = None

    def clear(self) -> None:
        """All the traffic has said about the card is gone."""
        self.entries.clear()
        self.filed.clear()
        self._sfi_by_df.clear()
        self._channels = {0: _Channel()}
        self._sess_id = None
        self._opening = None

    def apply(self, record: ApduRecord) -> list[FileEntry]:
        """One exchange read in: the entries it touched, ancestors first.  The exchange is
        filed on the one it ends on, by the flow's number."""
        touched = self._apply(record)
        if touched:
            self.filed[record.index] = touched[-1]
        return touched

    def _apply(self, record: ApduRecord) -> list[FileEntry]:
        """One exchange read in: the entries it touched, ancestors first."""
        hdr = record.cmd_hdr
        if len(hdr) < 5 or hdr[0] == 0xF0:  # the device's local maintenance is not the card's
            return []
        if record.sess_id is not None and record.sess_id != self._sess_id:
            # A new session is a reset card: what it had selected, on any channel, it has not.
            self._sess_id = record.sess_id
            self._channels = {0: _Channel()}
            self._opening = None
        ins = hdr[1]
        lchan = _lchan_nr(hdr[0])
        channel = self._channels.get(lchan)
        if channel is None:
            # A channel the traffic never saw opened (a capture begun mid-session): it is
            # open to the card, with nothing known of what it selected.
            channel = self._channels[lchan] = _Channel()
        if ins == _INS_GET_RESPONSE:
            return self._apply_get_response(record, channel, lchan)
        if self._opening == lchan:
            self._opening = None  # any other command ends the wait for the channel number
        # Any other command ends whatever was waiting to be fetched.
        channel.fci = None
        channel.tail = None
        if ins == _INS_MANAGE_CHANNEL:
            return self._apply_manage_channel(record, lchan)
        if ins == _INS_SELECT:
            return self._apply_select(record, channel)
        if ins in self._RW:
            return self._apply_read_write(record, channel)
        return []

    # -- Logical channels ---------------------------------------------------------

    @staticmethod
    def _done(record: ApduRecord) -> bool:
        """Whether the card did a command of the channels': it said so with its status word,
        or has more of its answer to give (``61xx``, ``9Fxx``)."""
        return len(record.sw) == 2 and record.sw[0] in (0x90, 0x61, 0x9F)

    def _apply_manage_channel(self, record: ApduRecord, lchan: int) -> list[FileEntry]:
        """MANAGE CHANNEL (TS 102 221 §11.1.6): a channel opened — its own from now on — or
        closed, what it had selected gone with it."""
        _cla, _ins, p1, p2, _p3 = record.cmd_hdr
        if not self._done(record):
            return []
        number = p2 & 0x1F
        if p1 & 0x80:  # close
            if number:  # the basic channel is not closed
                self._channels.pop(number, None)
            return []
        if number == 0:  # the card picks the number, and says which in its answer
            if not record.resp_data:
                self._opening = lchan
                return []
            number = record.resp_data[0]
        self._open(lchan, number)
        return []

    def _open(self, opened_from: int, number: int) -> None:
        """Channel ``number`` is open.  TS 102 221 Table 8.3: a channel opened from another
        than the basic one starts where that one is; one opened from the basic channel starts
        with nothing selected."""
        if number == 0:  # the basic channel is not opened
            return
        opener = self._channels.get(opened_from)
        self._channels[number] = (
            replace(opener) if opener is not None and opened_from else _Channel()
        )

    # -- SELECT ------------------------------------------------------------------

    @staticmethod
    def _select_accepted(record: ApduRecord) -> bool:
        """Whether the card took the select: it said so with its status word."""
        if len(record.sw) != 2:
            return False
        # 90 00 is plain success; 61/9F answer with more to come; 6C with a wrong Le;
        # 62/63 warn of a state, but the file is there.
        return record.sw[0] in (0x90, 0x61, 0x9F, 0x91, 0x6C, 0x62, 0x63)

    def _apply_select(self, record: ApduRecord, channel: _Channel) -> list[FileEntry]:
        _cla, _ins, p1, _p2, p3 = record.cmd_hdr
        data = record.cmd_data[:p3] if p3 else b""
        found = self._select_accepted(record)

        # The selection method is P1's; P2 only says what the card should answer with.
        if p1 == 0x04 and data:
            # By DF name: an application of the card's, at the top of the tree.
            if not found:
                # A probe for an application the card does not have: it would only pile
                # up at the top of the tree.
                return []
            path: tuple[int | bytes, ...] = (bytes(data),)
        elif p1 in (0x08, 0x09) and len(data) >= 2:
            # By path: from the MF (0x08), or from wherever the card is (0x09).
            steps = [int.from_bytes(data[i : i + 2], "big") for i in range(0, len(data) - 1, 2)]
            path = self._resolve_path(steps, channel, from_mf=p1 == 0x08)
        elif p1 in (0x00, 0x02, 0x03) and len(data) >= 2:
            path = self._step(channel.df, int.from_bytes(data[:2], "big"))
        else:
            return []  # a select with nothing to select by changes nothing

        touched = self._walk(path, record, found)
        if found:
            selected = touched[-1]
            self._read_fci(selected, record)
            channel.ef = selected
            # The card is left in the last directory the select walked through (§11.1.2): the
            # file itself where it is one, else the one it sits in.
            channel.df = selected.path if _is_directory(selected) else selected.path[:-1]
            if p1 == 0x04 and data:
                channel.adf = bytes(data)
            if len(record.sw) == 2 and record.sw[0] in _SW_MORE_DATA and not record.resp_data:
                # The card holds its FCI back: a GET RESPONSE brings it.
                channel.fci = selected
        return touched

    def _step(self, cur: tuple[int | bytes, ...], fid: int) -> tuple[int | bytes, ...]:
        """Where one file id takes the card from the directory ``cur``.

        Into a child of that id, where the tree has one; to a directory of that id the
        path already runs through (``cur`` itself, or one above it); to the MF wherever the
        card is.  Where the card has it nowhere yet, it is taken as a child of ``cur``, a
        file the traffic is the first to speak of.
        """
        if fid == _FID_MF:
            return (_FID_MF,)
        if fid == _FID_PARENT:  # the directory above, which at the top is the MF itself
            return cur[:-1] if len(cur) > 1 else (_FID_MF,)
        if (*cur, fid) in self.entries:
            return (*cur, fid)
        for depth in range(len(cur), 0, -1):
            if cur[depth - 1] == fid:
                return cur[:depth]
        return (*cur, fid)

    def _resolve_path(
        self, steps: list[int], channel: _Channel, *, from_mf: bool
    ) -> tuple[int | bytes, ...]:
        """The path the card walks, an id at a time.

        One from the MF starts at the MF, without the MF's own id where the path names it
        first.  One that starts with 7FFF runs from the application the channel selected
        last.  One from wherever the card is starts at that directory.
        """
        if steps and steps[0] == _FID_PARENT and channel.adf is not None:
            return (channel.adf, *steps[1:])
        path = (_FID_MF,) if from_mf else channel.df
        for step in steps:
            path = self._step(path, step)
        return path

    def _walk(
        self, path: tuple[int | bytes, ...], record: ApduRecord, found: bool
    ) -> list[FileEntry]:
        """The entries along ``path``, each one present; ancestors first, the file last."""
        touched: list[FileEntry] = []
        for depth in range(1, len(path) + 1):
            prefix = path[:depth]
            entry = self.entries.get(prefix)
            if entry is None:
                entry = self.entries[prefix] = FileEntry(prefix, record.index, found=found)
                touched.append(entry)
            if depth == len(path):
                # The selected file itself: this exchange is its latest word.  A select
                # that once found it is not undone by one that did not.
                entry.select_index = record.index
                entry.found = entry.found or found
                if not any(t is entry for t in touched):
                    touched.append(entry)
        return touched

    def _read_fci(self, entry: FileEntry, record: ApduRecord) -> None:
        """What the select's answer says about the file, where the card gave one."""
        data = record.resp_data
        if not data:
            return
        fd = _parse_tlv(data).get(0x82)
        if not fd:
            return
        b1 = fd[0]
        if (b1 & 0x38) == 0x38 or (b1 & 0x1F) == 0x1F:
            # USIM's directories are b5-b3 = 111 (0x38); GSM's are bits 5-1 set (0x1F).
            entry.structure = "df"
        elif (b1 & 0x07) in (0x02, 0x03) or ((b1 >> 3) & 0x07) in (0x01, 0x02):
            # A record file: linear fixed or cyclic, by either coding of it.
            entry.structure = "rec"
            if len(fd) >= 4:
                entry.size = int.from_bytes(fd[2:4], "big")  # the length of one record
        else:
            entry.structure = "bin"
            if len(fd) >= 4:
                entry.size = int.from_bytes(fd[2:4], "big")
        if len(fd) >= 2 and fd[1] & 0x80:
            entry.sfi = fd[1] & 0x7F
            self._sfi_by_df.setdefault(entry.path[:-1], {})[entry.sfi] = entry

    # -- GET RESPONSE: the answer a status word held back --------------------------

    def _apply_get_response(
        self, record: ApduRecord, channel: _Channel, lchan: int
    ) -> list[FileEntry]:
        if self._opening == lchan:
            self._opening = None
            if self._done(record) and record.resp_data:
                self._open(lchan, record.resp_data[0])
            return []
        if channel.fci is not None:
            entry = channel.fci
            self._read_fci(entry, record)
            if len(record.sw) != 2 or record.sw[0] not in _SW_MORE_DATA:
                channel.fci = None
            return [entry]
        if channel.tail is not None:
            ef, op = channel.tail
            if record.resp_data:
                op.data = op.data + record.resp_data
            if len(record.sw) != 2 or record.sw[0] not in _SW_MORE_DATA:
                channel.tail = None
            return [ef]
        return []  # a fetch for something else: a proactive command's business

    # -- Read, write and search ------------------------------------------------------

    def _apply_read_write(self, record: ApduRecord, channel: _Channel) -> list[FileEntry]:
        cla, ins, p1, p2, p3 = record.cmd_hdr
        if ins == _INS_SEARCH_RECORD and cla == _CLA_GSM:
            return []  # GSM 11.11's SEEK searches a transparent file; not a record's business
        op, mode_kind = self._RW[ins]
        # A file named by its short id: in P1 for a binary exchange, in P2's upper bits
        # for a record one (beside the mode P2 always carries in its low bits).
        if mode_kind == "bin" and p1 & 0x80:
            ef = self._sfi_by_df.get(channel.df, {}).get(p1 & 0x7F)
            number = None
        elif mode_kind == "rec" and (p1 & 0x80 or p2 & 0xF8):
            sfi = (p1 & 0x7F) if p1 & 0x80 else ((p2 >> 3) & 0x1F)
            ef = self._sfi_by_df.get(channel.df, {}).get(sfi)
            number = None if p1 & 0x80 else p1
        else:
            ef = channel.ef
            number = p1
        if ef is None:
            return []  # no file to file the exchange on
        if mode_kind == "bin":
            where = p2 if p1 & 0x80 else ((p1 & 0x7F) << 8) | p2
        else:
            where = self._record_number(ef, p2, number)
        # A read of Le 0 asks for the whole 256 bytes; a write's, or a search's, length is
        # its data's.
        length = (p3 or 256) if op == "R" else len(record.cmd_data)
        file_op = FileOp(
            index=record.index,
            op=op,
            mode=mode_kind,
            offset_or_record=where,
            length=length,
            sw=record.sw,
            sw_desc=record.sw_desc,
            sw_severity=record.sw_severity,
            timestamp=record.timestamp,
            # A search looks for its command's data; its answer tells where it was found.
            data=record.resp_data if op == "R" else record.cmd_data,
        )
        ef.ops.append(file_op)
        if op == "R" and len(record.sw) == 2 and record.sw[0] in _SW_MORE_DATA:
            # The card holds part of the answer back: a GET RESPONSE brings the rest.
            channel.tail = (ef, file_op)
        return [ef]

    @staticmethod
    def _record_number(ef: FileEntry, p2: int, number: int | None) -> int:
        """The record the exchange works on, from P2's mode and where a number sat.

        ``number`` is the record P1 named, or None where P1 carried the file's short id.
        Next and previous step from where the file's exchanges last were; an absolute
        exchange says its number and moves there.
        """
        mode = p2 & 0x07
        if mode == _REC_NEXT:
            ef.current_record = max(1, ef.current_record + 1)
        elif mode == _REC_PREVIOUS:
            ef.current_record = max(1, ef.current_record - 1)
        elif number is not None:  # the absolute modes, and any other that named one
            ef.current_record = max(1, number)
        return max(1, ef.current_record)
