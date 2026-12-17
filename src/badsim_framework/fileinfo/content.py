"""A file's last known content, read by its specification's decoder — where the traffic has
shown enough of it for the decoder to be fed.

pySim's decoders take a whole file, or a whole record: fed less than that, they fail or — worse —
make something up.  So what the exchanges left of the content is weighed first: one run from
offset 0 for a transparent file, record by record for a record file.  What comes of it is one of
:data:`OK`, :data:`PARTIAL`, :data:`ERROR`, :data:`RAW` or :data:`EMPTY`, with a note where it is
not OK.

A card's bytes are not always what the specification lays out, so a decoder may raise: that is
:data:`ERROR`, not a failure of the program.  Where it answers without raising, but with nothing
— a record the card left free — that is :data:`EMPTY`.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import Any, Protocol

from badsim_framework.fileinfo.knowledge import RECORD_KINDS, SpecFile
from badsim_framework.fileinfo.shape import Field, shape
from badsim_framework.fileinfo.summary import one_line

OK = "ok"  # decoded, of content the traffic showed whole
PARTIAL = "partial"  # too little of the content known to decode, or decoded of only part of it
ERROR = "error"  # the card's bytes are not what the specification lays out
RAW = "raw"  # pySim gives no layout for this file
EMPTY = "empty"  # decoded, and nothing in it is the file's content: a record left free

#: How many decodings are kept: a file is read again for every exchange on it.
_CACHE = 4096


@dataclass(frozen=True, slots=True)
class Reading:
    """What one body of content says: a whole file, or one record of one."""

    status: str = RAW
    note: str = ""  # why it is not OK
    summary: str = ""  # the one line the views show beside the content
    fields: tuple[Field, ...] = ()  # the content's fields, to list under the summary


@dataclass(frozen=True, slots=True)
class FileReading:
    """A file's last known content, read by its specification: nothing where there is none."""

    file: Reading | None = None  # a transparent file's
    records: dict[int, Reading] | None = None  # a record file's, by record number


class HasContent(Protocol):
    """What :func:`read` needs of a file the traffic found — a ``FileEntry`` is one, so this
    package does not have to import the tracker to read one, and neither needs the file
    whole: a view of one exchange on it is one too.  Everything here is only read."""

    @property
    def path(self) -> tuple[int | bytes, ...]: ...

    @property
    def structure(self) -> str: ...

    @property
    def size(self) -> int | None: ...

    @property
    def ops(self) -> Sequence[Any]: ...

    def known_bytes(self) -> dict[int, int]: ...

    def known_records(self) -> dict[int, bytes]: ...


def read(spec: SpecFile, entry: HasContent) -> FileReading:
    """``entry``'s last known content, read by ``spec``'s decoder.

    Nothing is read where there is nothing to read: the traffic went another way than the
    specification lays the file out, or showed none of its content yet.
    """
    as_records = spec.kind in RECORD_KINDS
    # A record file's decoder takes a record at a time, a transparent file's the whole file;
    # a BER-TLV file has none: pySim defines none of their layouts.
    decode = "decode_record_hex" if as_records else "decode_hex"
    if spec.decoder is None or not hasattr(spec.decoder, decode):
        return FileReading()
    if as_records != (entry.structure == "rec" or any(op.mode == "rec" for op in entry.ops)):
        return FileReading()  # the card and the specification disagree
    if as_records:
        records = _records(spec, entry)
        return FileReading(records=records) if records else FileReading()
    whole = _binary(spec, entry)
    return FileReading(file=whole) if whole else FileReading()


def _binary(spec: SpecFile, entry: HasContent) -> Reading | None:
    """A transparent file's content: one run of known bytes from offset 0."""
    known = entry.known_bytes()
    data = bytearray()
    while len(data) in known:
        data.append(known[len(data)])
    if not data:
        return None
    if spec.kind == "trans-rec":
        return _trans_rec(spec, bytes(data), entry.size)
    least = spec.size[0] or 1
    whole = entry.size or spec.size[1] or least
    if len(data) < least:
        return Reading(PARTIAL, f"{len(data)} of the {least} bytes the layout needs are known")
    ok, value = _decode_hex(spec.decoder, bytes(data))
    if not ok:
        if len(data) < whole:
            return Reading(PARTIAL, f"{len(data)} of {whole} bytes are known: too little to decode")
        return Reading(ERROR, str(value))
    return _reading(value, len(data), whole)


def _trans_rec(spec: SpecFile, data: bytes, size: int | None) -> Reading:
    """A transparent file of fixed-length records: each record stands alone, so the whole ones
    are decoded and a part of one at the end is not."""
    record_length = spec.record_length[0] or 1
    whole = len(data) // record_length
    if whole == 0:
        return Reading(
            PARTIAL, f"{len(data)} of the first record's {record_length} bytes are known"
        )
    ok, value = _decode_hex(spec.decoder, data[: whole * record_length])
    if not ok:
        return Reading(ERROR, str(value))
    least = spec.size[0] or 0
    known_bytes = whole * record_length
    if known_bytes < least or (size is not None and known_bytes < size):
        return _reading(value, known_bytes, max(least, size or 0))
    return _reading(value, known_bytes, known_bytes)


def _reading(value: object, known: int, whole: int) -> Reading:
    """What a decoder's answer says, given how many of the file's bytes were known."""
    if isinstance(value, dict) and list(value) == ["raw"]:
        return Reading(RAW)
    # A decoder that makes nothing of its bytes answers None, or every field of it as None,
    # rather than raise — as it does of a record the card left free, but not with all of it FF.
    nothing = value is None or (
        isinstance(value, dict) and bool(value) and all(item is None for item in value.values())
    )
    if known >= whole:
        if nothing:
            return Reading(EMPTY, "nothing in it reads as this file's content")
        return Reading(OK, summary=one_line(value), fields=shape(value))
    note = (
        f"only {known} of {whole} bytes are known"
        if nothing
        else f"{known} of {whole} bytes are known"
    )
    return Reading(
        PARTIAL, note, "" if nothing else one_line(value), () if nothing else shape(value)
    )


def _records(spec: SpecFile, entry: HasContent) -> dict[int, Reading]:
    """A record file's content, record by record.  A record never written — all FF, or all 00 —
    has nothing to read, so it is not listed."""
    least = spec.record_length[0] or 1
    readings: dict[int, Reading] = {}
    for number, data in sorted(entry.known_records().items()):
        if set(data) <= {0xFF} or set(data) <= {0x00}:
            continue
        if len(data) < least:
            readings[number] = Reading(
                PARTIAL, f"the record is {len(data)} bytes, {least} needed to decode"
            )
            continue
        ok, value = _decode_record(spec.decoder, data, number)
        if not ok:
            readings[number] = Reading(ERROR, str(value))
        else:
            readings[number] = _reading(value, len(data), len(data))
    return readings


@lru_cache(maxsize=_CACHE)
def _decode_hex(decoder: Any, data: bytes) -> tuple[bool, object]:
    """A transparent file decoded whole; False and the reason where its decoder refused."""
    try:
        return True, _plain(decoder.decode_hex(data.hex()))
    except Exception as exc:  # a card's bytes are not the specification's
        return False, _why(exc)


@lru_cache(maxsize=_CACHE)
def _decode_record(decoder: Any, data: bytes, number: int) -> tuple[bool, object]:
    """One record decoded; False and the reason where its decoder refused."""
    try:
        return True, _plain(decoder.decode_record_hex(data.hex(), number))
    except Exception as exc:
        return False, _why(exc)


def _why(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"


def _plain(value: Any) -> object:
    """What pySim returned as plain data: bytes as lower-case hex, keys as strings, and its
    own container and enum classes as the dict, list and name they stand for."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return value.name
    return str(value)
