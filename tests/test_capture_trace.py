"""A card's session as a modem ran it — pySim's own test capture, off GSMTAP — through the
tracker.

pySim keeps a trace of a modem talking to a card, and what its pySim-trace makes of it: the
``.ok`` listing beside the capture.  Fed to the tracker exchange by exchange, it shows the
tracker keeping up with a real reader — twenty-five sessions, three logical channels, selects by
file id and by path, searches.  What needs no pySim pins where the tracker files the traffic;
what does lines that up with pySim-trace's listing, exchange by exchange.

Skipped without the capture: set ``SWICC_PYSIM_PCAPNG`` to the ``.pcapng`` file, with pySim-trace's
``.ok`` listing beside it (by default a pySim checkout beside this repository is used).
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import struct
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

import badsim_framework.fileinfo as fileinfo
from badsim_framework.apdu_fs import CardFileTracker, FileEntry
from badsim_framework.events import ApduRecord, Peer, TrafficKind
from badsim_framework.fileinfo import content
from badsim_framework.fileinfo.content import EMPTY, OK, PARTIAL

_REPO = Path(__file__).resolve().parents[1]
CAPTURE = Path(
    os.environ.get(
        "SWICC_PYSIM_PCAPNG",
        _REPO.parent / "pysim" / "tests" / "pySim-trace_test" / "pySim-trace_test_gsmtap.pcapng",
    )
)

needs_pysim = pytest.mark.skipif(
    importlib.util.find_spec("pySim") is None, reason="pySim not installed (README, Install)"
)

if not CAPTURE.is_file():
    pytest.skip(
        "pySim's trace capture not available (set SWICC_PYSIM_PCAPNG)",
        allow_module_level=True,
    )

#: The instructions whose P3 says how much to read, not how long their command data is.
_RESPONSE_ONLY = frozenset({0xB0, 0xB2, 0xC0, 0x84, 0x12, 0xF2, 0x88, 0x89, 0x78, 0x7A, 0x76})
#: The instructions that read, write or search in a file.
_IN_A_FILE = frozenset({0xB0, 0xB2, 0xD6, 0xDC, 0xA2})
#: A GSMTAP header is 16 bytes; the TPDU of the exchange follows it.
_GSMTAP_HDR = 16

#: The applications the card holds, as the reader selected them.
USIM = bytes.fromhex("A0000000871002FFFFFFFF8907090000")
ISIM = bytes.fromhex("A0000000871004FFFFFFFF8907090000")
ARA_M = bytes.fromhex("A00000015141434C00")
MF, DF_TELECOM, DF_PHONEBOOK = 0x3F00, 0x7F10, 0x5F3A


def _gsmtap_payloads(raw: bytes) -> Iterator[bytes]:
    """Every packet's GSMTAP payload out of a pcapng file: Enhanced Packet Blocks to IPv4, to
    UDP, to GSMTAP.  Lenient, as a reader of someone else's capture has to be — the reader of
    this project's own captures (tests/pcapng_reader.py) checks strictly what it wrote itself."""
    pos, order = 0, "<"
    while pos + 12 <= len(raw):
        kind = struct.unpack_from(order + "I", raw, pos)[0]
        if kind == 0x0A0D0D0A:  # a section header block: its byte-order magic says which order
            order = "<" if struct.unpack_from("<I", raw, pos + 8)[0] == 0x1A2B3C4D else ">"
        total = struct.unpack_from(order + "I", raw, pos + 4)[0]
        if kind == 6:  # an enhanced packet block
            cap_len = struct.unpack_from(order + "I", raw, pos + 20)[0]
            packet = raw[pos + 28 : pos + 28 + cap_len]
            if (packet[0] & 0xF0) != 0x40 and packet[12:14] == b"\x08\x00":
                packet = packet[14:]  # Ethernet, as a capture off a Linux interface has it
            yield packet[(packet[0] & 0x0F) * 4 + 8 :]  # past IPv4's header and UDP's
        pos += total


def _exchanges(capture: Path) -> list[ApduRecord]:
    """The capture's exchanges, a TPDU packet each: numbered as a flow numbers them, and each
    with the session it belongs to — a new one at every ATR, as the reader resets the card."""
    records: list[ApduRecord] = []
    session = 0
    for payload in _gsmtap_payloads(capture.read_bytes()):
        if payload[12] == 1:  # GSMTAP sub-type: an ATR
            session += 1
        elif payload[12] == 0:  # an APDU: the command and its answer in one packet
            tpdu = payload[_GSMTAP_HDR:]
            body, sw = tpdu[5:-2], tpdu[-2:]
            if tpdu[1] in _RESPONSE_ONLY:
                cmd, resp = b"", body
            else:
                cmd, resp = body[: tpdu[4]], body[tpdu[4] :]
            records.append(
                ApduRecord(
                    TrafficKind.DIRECT,
                    Peer.READER,
                    Peer.CARD,
                    tpdu[:5],
                    cmd,
                    resp,
                    sw,
                    index=len(records) + 1,
                    sess_id=session,
                )
            )
    return records


def _listing(path: Path) -> list[tuple[str, str, str, str]]:
    """pySim-trace's listing, exchange by exchange — of all but the SELECTs and GET RESPONSEs:
    its command, the file pySim-trace filed it on, its status word, and what it decoded."""
    listed = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if re.match(r"^\d\d \S", line):
            status, decoded = line[65:].strip().split(" ", 1)
            listed.append((line[3:19].strip(), line[20:55].strip(), status, decoded))
    return listed


def _named(path: tuple[int | bytes, ...]) -> str:
    """A path as pySim-trace writes it: the names the specifications give, file ids where they
    give none — and an application's path starts at the MF, as pySim-trace writes it, although
    the application was selected by its AID."""
    said = []
    for depth in range(1, len(path) + 1):
        step = path[depth - 1]
        name = fileinfo.lookup(path[:depth]).name
        if not name:
            name = f"{step:04X}" if isinstance(step, int) else step.hex()
        said.append("MF/" + name if depth == 1 and isinstance(step, bytes) else name)
    return "/".join(said).lower()


def _tracked() -> tuple[CardFileTracker, dict[int, FileEntry]]:
    """The whole capture through a tracker, with the file each exchange was filed on."""
    tracker = CardFileTracker()
    for record in EXCHANGES:
        tracker.apply(record)
    filed = {op.index: entry for entry in tracker.entries.values() for op in entry.ops}
    return tracker, filed


EXCHANGES = _exchanges(CAPTURE)


def test_the_capture_is_read_exchange_by_exchange() -> None:
    """A TPDU a packet: the header, as much command data as P3 says, the answer and its status
    word — for the instructions that only read, P3 saying how much of an answer to expect."""
    assert len(EXCHANGES) == 932
    assert EXCHANGES[-1].sess_id == 25  # the modem reset the card twenty-four times
    select, fci, by_path = EXCHANGES[0:3]
    assert (select.cmd_hdr, select.cmd_data, select.sw) == (
        bytes.fromhex("00A4000402"),
        b"\x3f\x00",
        b"\x61\x2f",
    )
    assert (fci.cmd_hdr, len(fci.resp_data), fci.sw) == (
        bytes.fromhex("00C000002F"),
        0x2F,
        b"\x90\x00",
    )
    assert (by_path.cmd_hdr, by_path.cmd_data, by_path.sw) == (
        bytes.fromhex("00A4080402"),
        b"\x2f\xe2",
        b"\x61\x21",
    )
    assert EXCHANGES[4].resp_data.hex() == "988812010000405600f8"  # EF.ICCID, read in one go
    # A command with data of its own: TERMINAL PROFILE, with what the terminal is.
    profile = EXCHANGES[8]
    assert (profile.cmd_hdr, len(profile.cmd_data), profile.resp_data) == (
        bytes.fromhex("801000001E"),
        30,
        b"",
    )
    assert profile.cmd_data[:4] == b"\xff\xff\xff\xff"  # the first byte of each class, switched on


def test_the_tracker_keeps_up_with_the_modem() -> None:
    """Every read, write and search of the capture — one hundred and eighty-six of them — is
    filed on the file the reader's selects named, on the channel that named it: a file is known
    by where it sits, not by its id; a path is walked from where it starts; a search is a
    search; and a reset forgets what was selected."""
    tracker, filed = _tracked()
    in_a_file = [record for record in EXCHANGES if record.cmd_hdr[1] in _IN_A_FILE]
    assert len(in_a_file) == 186
    assert sorted(filed) == [record.index for record in in_a_file]

    def path_of(index: int) -> tuple[int | bytes, ...]:
        return filed[index].path

    # The reader's opening on the basic channel: the MF's own files, then the USIM application.
    assert [path_of(index) for index in (5, 8, 12)] == [(MF, 0x2FE2), (MF, 0x2F05), (MF, 0x2F00)]
    assert [path_of(index) for index in (27, 44, 56)] == [
        (USIM, 0x6FB7),
        (USIM, 0x6F07),
        (USIM, 0x6F38),
    ]
    # A directory under the application, reached by a path from the application itself (7FFF).
    assert path_of(77) == (USIM, 0x5F3B, 0x4F20)
    # DF.TELECOM's phone book: walked by its file ids, and reached by paths from the MF.
    assert path_of(168) == (MF, DF_TELECOM, DF_PHONEBOOK, 0x4F30)
    assert path_of(370) == (MF, DF_TELECOM, DF_PHONEBOOK, 0x4F22)
    assert [path_of(index) for index in (349, 357, 379)] == [
        (MF, DF_TELECOM, DF_PHONEBOOK, fid) for fid in (0x4F53, 0x4F4B, 0x4F09)
    ]
    # The same file id under two directories is two files — EF.FDN of ADF.USIM (6F3B) and of
    # DF.TELECOM — and the reader names which before every exchange on either.
    assert (path_of(308), path_of(328)) == ((USIM, 0x6F3B), (MF, DF_TELECOM, 0x6F3B))
    assert (path_of(314), path_of(336)) == ((USIM, 0x6F3B), (MF, DF_TELECOM, 0x6F3B))
    assert (path_of(332), path_of(339)) == ((USIM, 0x6F40), (USIM, 0x6F40))

    # Three logical channels at once, each with a file of its own selected: on channel 1, where
    # the ISIM was selected, EF.IMPI and EF.IMPU are read — by turns with ADF.USIM's EF.ARR on
    # the basic channel — and later EF.MSISDN is read on the basic channel while channel 1 goes
    # on with the ISIM's.  Channel 2 was opened for the ARA-M alone.
    assert (path_of(438), path_of(478)) == ((USIM, 0x6F06), (ISIM, 0x6F06))
    assert (path_of(554), path_of(557), path_of(566)) == (
        (ISIM, 0x6F02),
        (ISIM, 0x6F04),
        (ISIM, 0x6F07),
    )
    assert path_of(596) == (USIM, 0x6F40)
    assert (ARA_M,) in tracker.entries

    # A search is filed on the file it searched, carrying what it looked for — not the record
    # numbers the card answered with — and one the card could not answer is kept as that.
    (search,) = filed[146].ops
    assert (search.op, search.offset_or_record, search.data) == ("S", 1, b"\xff" * 0x18)
    assert filed[146].known_records() == {}
    refused = next(op for op in filed[224].ops if op.index == 224)
    assert (refused.op, refused.sw_severity) == ("S", "err")

    # What the reader looked for and the card had not is kept as looked for.
    missing = {path for path, entry in tracker.entries.items() if not entry.found}
    assert (USIM, 0x7F66, 0x5F30, 0x4F36) in missing
    assert (MF, 0x7F43) in missing

    # A reset forgets what was selected — each later session starts from the MF again, and reads
    # the ICCID there — but the tree keeps what it grew: it is the same file each time.
    assert [path_of(index) for index in (489, 503, 918)] == [(MF, 0x2FE2)] * 3
    assert filed[918] is filed[5]

    # The tracker's own way back agrees with what the test derived: every in-file exchange
    # is filed, by the flow's number, on the very entry its ops were found on.
    assert all(tracker.filed[index] is entry for index, entry in filed.items())


@needs_pysim
@pytest.mark.usefixtures("bare")
def test_pySim_trace_agrees_with_what_is_filed_and_read_here() -> None:
    """pySim-trace's listing of the same capture, exchange by exchange: every file is named as
    pySim-trace names it, and what pySim's decoders read here of every read is what they read
    there — save where pySim-trace itself lost track of a select."""
    assert fileinfo.load_now() is True
    _, filed = _tracked()
    listed = _listing(CAPTURE.with_name(CAPTURE.name + ".ok"))
    shown = [record for record in EXCHANGES if record.cmd_hdr[1] not in (0xA4, 0xC0)]
    assert len(listed) == len(shown) == 279

    same: set[int] = set()
    stale: Counter[str] = Counter()
    for record, (_, theirs, _, _) in zip(shown, listed, strict=True):
        if record.cmd_hdr[1] not in _IN_A_FILE:
            assert record.index not in filed  # no file's business: TERMINAL PROFILE, PINs…
            continue
        entry = filed[record.index]
        if _named(entry.path) == theirs.lower():
            same.add(record.index)
        else:
            stale[theirs.lower()] += 1
            assert entry.name == ""
    assert len(same) == 151
    # pySim-trace's other thirty-five: of a file selected by its id that pySim's tree does not
    # hold there, it keeps the file it had — the phone book's under DF.PHONEBOOK, and two files
    # more the tree gives no name.  Here each is on the file the reader named.
    assert stale == {
        "mf/df.telecom/df.phonebook": 17,
        "mf/df.telecom/df.phonebook/ef.cc": 16,
        "mf/adf.usim/ef.ehplmnpi": 1,
        "mf/df.telecom": 1,
    }

    # What the decoders make of what was read on the files both agree on: the same, byte for
    # byte of JSON, as pySim-trace printed — of every read it decoded, raw ones included.
    decoded = 0
    for record, (_, _, _, theirs) in zip(shown, listed, strict=True):
        if record.index not in same:
            continue
        if record.cmd_hdr[1] not in (0xB0, 0xB2) or not theirs.startswith(("{", "[")):
            continue
        spec = fileinfo.lookup(filed[record.index].path).spec
        assert spec is not None
        op = next(op for op in filed[record.index].ops if op.index == record.index)
        # The product's own cached decodings, that this be of what a view is shown.
        ok, mine = (
            content._decode_record(spec.decoder, op.data, op.offset_or_record)
            if op.mode == "rec"
            else content._decode_hex(spec.decoder, op.data)
        )
        assert ok, record.index
        assert json.dumps(mine, sort_keys=True) == json.dumps(json.loads(theirs), sort_keys=True)
        decoded += 1
    assert decoded == 129

    # And what a view reads of what the session left of a few files.
    imsi = fileinfo.read(filed[44]).file
    assert imsi is not None
    assert (imsi.status, imsi.summary) == (OK, "IMSI 901-70-0000046734")
    spn = fileinfo.read(filed[140]).file
    assert spn is not None
    assert (spn.status, spn.summary) == (OK, "SPN Magic")
    # EF.AD read as four of its six bytes: read as far as they go, and said to be no more.
    ad = fileinfo.read(filed[41]).file
    assert ad is not None
    assert (ad.status, ad.note, ad.summary) == (
        PARTIAL,
        "4 of 6 bytes are known",
        "ms_operation_mode normal; mnc_len 2",
    )
    # A record the card left free — a length that says nothing, then FF — is no error.
    impu = fileinfo.read(filed[557]).records
    assert impu is not None
    assert (impu[2].status, impu[2].note) == (EMPTY, "nothing in it reads as this file's content")


@pytest.fixture
def bare(monkeypatch: pytest.MonkeyPatch) -> None:
    """No specifications in, and this test's own to read: as it is before pySim is loaded."""
    monkeypatch.setattr(fileinfo, "_state", fileinfo._State())
