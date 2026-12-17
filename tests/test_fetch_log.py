"""FetchLog: the reader's FETCHes filed by the proactive command each delivered — what is no
FETCH, what brought no command, and how a command is known and named without pySim.  The pane
that shows it in the TUI is in tests/test_tui.py, the page's in tests/test_web.py."""

from __future__ import annotations

import pytest

import badsim_framework.cat as cat
import badsim_framework.fetch_log as fetch_log
from badsim_framework.cat import CatDecoded
from badsim_framework.cat_build import COMMANDS
from badsim_framework.events import ApduRecord, Peer, TrafficKind
from badsim_framework.fetch_log import (
    COMMAND_NAMES,
    LISTED_FETCHES,
    NO_COMMAND,
    UNREADABLE,
    FetchLog,
    command_name,
    type_of_command,
)
from tests.fakes import apdu_record

#: DISPLAY TEXT as a card's FETCH answer carries it: the ``D0`` container, command details,
#: device identities, and the text in an 8-bit alphabet.
DISPLAY_TEXT = bytes.fromhex("D0118103012100820202828D060448656C6C6F")
#: MORE TIME bare, as the hijack arms it and the idle poll offers it.
MORE_TIME = bytes.fromhex("810301020082020282")


def fetch(index: int, resp: bytes = b"", *, hdr: str = "8012000017") -> ApduRecord:
    """A FETCH the reader sent, answered with ``resp`` and 90 00."""
    return apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        hdr,
        resp_data=resp.hex(),
        sw="9000",
        index=index,
    )


def reader_exchange(hdr: str, index: int, *, cmd: bytes = b"") -> ApduRecord:
    """Another exchange of the reader's, with ``cmd`` as its data, answered 90 00."""
    return apdu_record(
        TrafficKind.PROXY, Peer.READER, Peer.SWSIM, hdr, cmd_data=cmd.hex(), sw="9000", index=index
    )


def test_fetches_are_filed_by_the_command_each_delivered() -> None:
    """Every FETCH is filed under the command its answer carries, and the entry of a command
    fetched again is the one grown; a FETCH that brought nothing is filed apart, and what is
    no FETCH is filed nowhere."""
    log = FetchLog()

    # The session's start: TERMINAL PROFILE is no FETCH's business, and a FETCH the card
    # answers with its status word alone brought no command.
    assert log.apply(reader_exchange("801000001E", 1, cmd=b"\x00" * 10)) is None
    none = log.apply(fetch(2))
    assert none is not None
    assert (none.type_of_command, none.name, none.count, none.is_command) == (
        NO_COMMAND,
        "(no command)",
        1,
        False,
    )
    assert [(ref.index, ref.data, ref.sw_severity) for ref in none.fetches] == [(2, b"", "ok")]

    # A DISPLAY TEXT fetched, then MORE TIME fetched twice — bare, as the poll offers it, and
    # in the card's container: one entry, grown.
    display = log.apply(fetch(3, DISPLAY_TEXT))
    more = log.apply(fetch(4, MORE_TIME))
    assert display is not None
    assert more is not None
    assert log.apply(fetch(5, b"\xd0\x09" + MORE_TIME)) is more
    assert (display.type_of_command, display.name, display.count) == (0x21, "DISPLAY TEXT", 1)
    assert (more.type_of_command, more.name, more.count, more.is_command) == (
        0x02,
        "MORE TIME",
        2,
        True,
    )
    assert [ref.index for ref in more.fetches] == [4, 5]
    assert (more.fetches[0].data, more.fetches[0].sw.hex()) == (MORE_TIME, "9000")
    assert (more.fetches[1].sw_desc, more.fetches[1].sw_severity) == ("OK", "ok")
    assert more.fetches[1].timestamp  # when it came, as the flow's row says it

    # A TERMINAL RESPONSE is the reader's answer to a command, not a command fetched; and the
    # hijack's own local command shares FETCH's instruction byte without being one.
    assert log.apply(reader_exchange("801400000C", 6, cmd=MORE_TIME)) is None
    assert log.apply(fetch(7, MORE_TIME, hdr="F012000000")) is None

    # The entries sit in the order their commands were first fetched; each FETCH finds its
    # way back from the flow's number to its command, and nothing else is filed.
    assert [entry.name for entry in log.entries.values()] == [
        "(no command)",
        "DISPLAY TEXT",
        "MORE TIME",
    ]
    assert log.filed == {2: none, 3: display, 4: more, 5: more}

    # Bytes that are no command are filed apart too.
    unreadable = log.apply(fetch(8, bytes.fromhex("00FF01")))
    assert unreadable is not None
    assert (unreadable.type_of_command, unreadable.name) == (UNREADABLE, "(unreadable)")
    assert log.filed[8] is unreadable

    log.clear()
    assert (log.entries, log.filed) == ({}, {})


def test_a_command_is_known_by_its_type_however_it_was_fetched() -> None:
    """The type of command is read out of the command details wherever the FETCH went — any
    class byte fetches — and however the command is laid out: in the card's ``D0`` container,
    bare as the hijack arms it, behind a data object longer than a byte of length can say."""
    for hdr in ("8012000017", "A012000017", "0112000017"):  # UICC, GSM 11.14, logical channel 1
        entry = FetchLog().apply(fetch(1, DISPLAY_TEXT, hdr=hdr))
        assert entry is not None
        assert entry.name == "DISPLAY TEXT"
    assert type_of_command(MORE_TIME) == 0x02
    assert type_of_command(b"\xd0\x81\x14\x81\x03\x01\x40\x00\x82\x02\x02\x82") == 0x40
    # A long alpha identifier (200 bytes) comes first: its length is 81 C8, then the bytes.
    long_alpha = b"\x85\x81\xc8" + b"A" * 200 + b"\x81\x03\x01\x2a\x00\x82\x02\x02\x82"
    assert type_of_command(b"\xd0\x81\xd1" + long_alpha) == 0x2A
    assert type_of_command(long_alpha) == 0x2A  # bare, behind the same long data object


def test_every_command_of_the_catalog_is_named_as_the_catalog_names_it() -> None:
    named = [COMMAND_NAMES[spec.type_of_command] for spec in COMMANDS]
    assert named == [spec.name for spec in COMMANDS]
    # The types of command are the specifications's: none but 00 is named twice.
    assert sorted(COMMAND_NAMES) == sorted(
        {
            0x01,
            0x02,
            0x03,
            0x04,
            0x05,
            0x10,
            0x11,
            0x12,
            0x13,
            0x14,
            0x15,
            0x16,
            0x20,
            0x21,
            0x22,
            0x23,
            0x24,
            0x25,
            0x26,
            0x27,
            0x28,
            0x30,
            0x31,
            0x32,
            0x33,
            0x34,
            0x35,
            0x40,
            0x41,
            0x42,
            0x43,
            0x44,
            0x45,
            0x46,
            0x47,
            0x50,
            0x51,
            0x60,
            0x61,
            0x62,
            0x70,
            0x71,
            0x72,
            0x73,
        }
    )


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (b"", UNREADABLE),
        (b"\x81", UNREADABLE),  # the tag alone
        (b"\x81\x03\x01", UNREADABLE),  # cut short inside the value
        (b"\x81\x01\x21", UNREADABLE),  # no more of the details than the command's number
        (b"\x81\x83\x01\x02\x00", UNREADABLE),  # three length bytes are past what a FETCH carries
        (b"\xd0", UNREADABLE),
        (b"\x82\x02\x02\x82\x81\x03\x01\x21\x00", 0x21),  # the identities before the details
        (b"\xbf\x1f\x02\x02\x82\x81\x03\x01\x21\x00", 0x21),  # a two-byte tag among them
        (b"\xbf\x81\x1f", UNREADABLE),  # a tag that runs on to the end
        (b"\xbf\x81\x1f\x02\x02\x82\x81\x03\x01\x21\x00", 0x21),  # a tag of three bytes
    ],
)
def test_what_holds_no_command_details_reads_as_unreadable(data: bytes, kind: int) -> None:
    assert type_of_command(data) == kind


def test_a_command_is_named_as_the_specifications_name_it() -> None:
    assert command_name(0x21) == "DISPLAY TEXT"  # the builder's own name
    assert command_name(0x13) == "SEND SMS"
    assert command_name(0x10) == "SET UP CALL"  # named here, as the builder would
    assert command_name(0x7F) == "TYPE 7F"  # the specifications name none
    assert command_name(NO_COMMAND) == "(no command)"
    assert command_name(UNREADABLE) == "(unreadable)"


def test_a_command_is_known_and_named_without_pysim(monkeypatch: pytest.MonkeyPatch) -> None:
    """pySim not in: a command is filed and named the same, and nothing is read of its bytes."""
    monkeypatch.setattr(cat, "_parsers", None)
    entry = FetchLog().apply(fetch(1, DISPLAY_TEXT))
    assert entry is not None
    assert (entry.name, entry.count) == ("DISPLAY TEXT", 1)
    assert entry.fetches[0].decoded() is None


def test_what_pysim_read_of_a_command_is_read_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """The reading is asked of pySim the once, the first time it is wanted, and kept."""
    asked: list[bytes] = []
    real = cat.decode_proactive_command

    def counting(data: bytes) -> CatDecoded | None:
        asked.append(data)
        return real(data)

    monkeypatch.setattr(fetch_log, "decode_proactive_command", counting)
    display = FetchLog().apply(fetch(1, DISPLAY_TEXT))
    none = FetchLog().apply(fetch(2))
    assert display is not None
    assert none is not None
    assert asked == []  # filing alone reads nothing
    first = display.fetches[0].decoded()
    assert first is not None
    assert first.name == "DISPLAY TEXT"
    assert display.fetches[0].decoded() is first
    assert asked == [DISPLAY_TEXT]
    # Nothing brought is nothing read.
    assert none.fetches[0].decoded() is None
    assert asked == [DISPLAY_TEXT]


def test_the_newest_of_a_command_are_what_a_view_lists() -> None:
    """A command fetched more times than a list holds is listed by its last FETCHes: as many as
    the list takes, oldest first — and the count stays of them all."""
    log = FetchLog()
    for index in range(1, 305):
        log.apply(fetch(index, MORE_TIME))
    (more,) = log.entries.values()
    assert (more.count, len(more.newest()), len(more.newest(7))) == (304, LISTED_FETCHES, 7)
    assert [ref.index for ref in more.newest(7)] == [298, 299, 300, 301, 302, 303, 304]
    assert more.newest()[-1].index == 304
