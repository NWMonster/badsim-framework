"""CardFileTracker: what the traffic says about the card's files, where it goes by more than
one logical channel, selects by more than a file id, and does more than read and write.

The tracker's walk through a session — selects, reads and writes, GET RESPONSEs, a new
session — is in tests/test_tui.py, beside the tree that shows it."""

from __future__ import annotations

import pytest

import badsim_framework.fileinfo as fileinfo
from badsim_framework.apdu_fs import CardFileTracker, FileEntry, OpView
from badsim_framework.events import ApduRecord, Peer, TrafficKind
from tests.fake_pysim import ISIM_AID, USIM_AID, knowledge, number_record

ADN_RECORD = number_record(b"alice", "13800138000")


def rec(
    hdr: str,
    index: int,
    *,
    cmd: str = "",
    resp: str = "",
    sw: str = "9000",
    sess: int = 1,
) -> ApduRecord:
    """An exchange the reader sent the card, built from hex strings."""
    return ApduRecord(
        TrafficKind.DIRECT,
        Peer.READER,
        Peer.CARD,
        bytes.fromhex(hdr),
        bytes.fromhex(cmd),
        bytes.fromhex(resp),
        bytes.fromhex(sw),
        index=index,
        sess_id=sess,
    )


# -- Logical channels (TS 102 221 §8.3) -----------------------------------------------


def test_each_logical_channel_keeps_its_own_selection() -> None:
    """What is selected is selected on one channel: the others keep their own, told apart by
    the class byte's channel bits."""
    tracker = CardFileTracker()
    usim = tracker.apply(rec("00A4040407", 1, cmd="A0000000871002"))[-1]
    assert usim.path == (USIM_AID,)
    imsi = tracker.apply(rec("00A4000C02", 2, cmd="6F07"))[-1]
    assert tracker.apply(rec("00B0000009", 3)) == [imsi]

    # A channel opened from the basic one starts with nothing selected.
    assert tracker.apply(rec("0070000001", 4, resp="01")) == []
    assert tracker.apply(rec("01B0000009", 5)) == []

    # It selects an application of its own: the same file id is another file there.
    isim = tracker.apply(rec("01A4040407", 6, cmd="A0000000871004"))[-1]
    assert isim.path == (ISIM_AID,)
    ist = tracker.apply(rec("01A4000C02", 7, cmd="6F07"))[-1]
    assert ist.path == (*isim.path, 0x6F07)
    assert ist is not imsi
    assert tracker.apply(rec("01B0000009", 8)) == [ist]

    # The basic channel is where it was, and its file still takes the reads.
    assert tracker.apply(rec("00B0000009", 9)) == [imsi]
    assert (imsi.read_count, ist.read_count) == (2, 1)

    # Closed, a channel's selection is gone with it: nothing is selected there until
    # something is again.
    assert tracker.apply(rec("0070800100", 10)) == []
    assert tracker.apply(rec("01B0000009", 11)) == []
    assert tracker.apply(rec("01A4000C02", 12, cmd="3F00"))[-1].path == (0x3F00,)

    # The basic channel is not closed.
    assert tracker.apply(rec("0070800000", 13)) == []
    assert tracker.apply(rec("00B0000009", 14)) == [imsi]


def test_a_channel_opened_with_data_held_back_takes_its_number_from_the_get_response() -> None:
    """MANAGE CHANNEL answered 61xx: the number of the channel it opened comes with the GET
    RESPONSE that follows, on the same channel."""
    tracker = CardFileTracker()
    assert tracker.apply(rec("0070000001", 1, sw="6101")) == []
    assert tracker.apply(rec("00C0000001", 2, resp="02")) == []
    assert tracker.apply(rec("02B0000009", 3)) == []  # channel 2 is open, nothing selected on it
    assert tracker.apply(rec("03B0000009", 4)) == []  # and nothing is selected anywhere else


def test_a_channel_number_waited_for_is_forgotten_by_the_next_command() -> None:
    """Where the GET RESPONSE never comes, the next command ends the wait: the one after is
    not taken for it."""
    tracker = CardFileTracker()
    assert tracker.apply(rec("0070000001", 1, sw="6101")) == []
    tracker.apply(rec("00A4000C02", 2, cmd="3F00"))
    assert tracker.apply(rec("00C0000001", 3, resp="02")) == []
    assert tracker.apply(rec("02B0000002", 4)) == []  # not a read of the MF, on channel 2


def test_a_channel_that_was_not_opened_is_taken_as_open_with_nothing_selected() -> None:
    """A capture may begin mid-session: a channel the traffic never saw opened is still one
    the card has, with nothing known of what it selected."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    # Channel 4, by the second coding of the class byte (b7 and b5 of its first nibble).
    assert tracker.apply(rec("40B0000009", 2)) == []
    # Nothing is known of what it had selected: a file id is taken at the top there, as it is
    # where nothing is selected at all.
    assert tracker.apply(rec("40A4000C02", 3, cmd="7F20"))[-1].path == (0x7F20,)


def test_a_channel_opened_from_another_starts_where_that_one_is() -> None:
    """TS 102 221 Table 8.3: a channel opened from a channel other than the basic one starts
    where that one is; the basic channel is not one to inherit from."""
    tracker = CardFileTracker()
    usim = tracker.apply(rec("00A4040407", 1, cmd="A0000000871002"))[-1]
    assert tracker.apply(rec("00A4000C02", 2, cmd="6F07"))[-1].path == (*usim.path, 0x6F07)
    assert tracker.apply(rec("0070000001", 3, resp="01")) == []
    isim = tracker.apply(rec("01A4040407", 4, cmd="A0000000871004"))[-1]
    ist = tracker.apply(rec("01A4000C02", 5, cmd="6F07"))[-1]
    # Opened from channel 1: channel 2 starts with what channel 1 has selected.
    assert tracker.apply(rec("0170000200", 6)) == []
    assert tracker.apply(rec("02B0000009", 7)) == [ist]
    assert ist.path == (*isim.path, 0x6F07)
    # By a path from the application channel 2 is in, as by the one channel 1 selected last.
    again = tracker.apply(rec("02A4080C04", 8, cmd="7FFF6F07"))[-1]
    assert again is ist


def test_a_new_session_resets_every_channel() -> None:
    """A reset card has nothing selected, on any channel; the channels it had are gone."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    tracker.apply(rec("00A4000C02", 2, cmd="7F20"))
    tracker.apply(rec("00A4000C02", 3, cmd="6F07"))
    tracker.apply(rec("0070000001", 4, resp="01"))
    tracker.apply(rec("01A4000C02", 5, cmd="6F07", sw="6A82"))  # a file the card has not

    assert tracker.apply(rec("00B0000009", 6, sess=2)) == []
    assert tracker.apply(rec("01B0000009", 7, sess=2)) == []
    # Until something selects on the basic channel again, as after any reset.
    assert tracker.apply(rec("00A4000C02", 8, sess=2, cmd="6F07"))[-1].path == (0x6F07,)


# -- Selecting: by path, by the current directory's own id -----------------------------


def test_a_path_select_ending_on_a_file_leaves_its_directory_current() -> None:
    """TS 102 221 §11.1.2: the card is left in the last directory the path walked through,
    which is the file's own where the path ends on a file."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    tracker.apply(rec("00A4000C02", 2, cmd="7F20"))
    tracker.apply(rec("00A4000C02", 3, cmd="6F07", resp="6206820407870009"))

    # From the MF, by path, to a file under DF.TELECOM.
    sms = tracker.apply(rec("00A4080C04", 4, cmd="7F106F3C"))[-1]
    assert sms.path == (0x3F00, 0x7F10, 0x6F3C)
    # A select by file id now lands in DF.TELECOM, not where the card was before.
    assert tracker.apply(rec("00A4000C02", 5, cmd="6F42"))[-1].path == (0x3F00, 0x7F10, 0x6F42)
    # A relative path starts from that directory too.
    assert tracker.apply(rec("00A4090C02", 6, cmd="6F3A"))[-1].path == (0x3F00, 0x7F10, 0x6F3A)
    # The path's directories are there to be selected by their ids, one above the other.
    assert tracker.apply(rec("00A4000C02", 7, cmd="7F10"))[-1].path == (0x3F00, 0x7F10)

    # A path ending on a directory leaves that one current, as before.
    assert tracker.apply(rec("00A4080C04", 8, cmd="3F007F20"))[-1].path == (0x3F00, 0x7F20)
    assert tracker.apply(rec("00A4000C02", 9, cmd="6F05"))[-1].path == (0x3F00, 0x7F20, 0x6F05)


def test_a_path_starting_with_7fff_runs_from_the_channels_application() -> None:
    """7FFF at the start of a path names the application the channel selected last, as a
    reader says "this application's file" without naming the application again."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4040407", 1, cmd="A0000000871002"))
    imsi = tracker.apply(rec("00A4000C02", 2, cmd="6F07"))[-1]
    assert imsi.path == (USIM_AID, 0x6F07)
    tracker.apply(rec("00A4000C02", 3, cmd="3F00"))  # off to the MF: the application stays known

    # By a path from the MF, and by one from wherever the card is.
    assert tracker.apply(rec("00A4080C04", 4, cmd="7FFF6F07")) == [imsi]
    tracker.apply(rec("00A4000C02", 5, cmd="3F00"))
    assert tracker.apply(rec("00A4090C04", 6, cmd="7FFF6F07")) == [imsi]
    assert (0x3F00, 0x7FFF) not in tracker.entries  # no directory of that id was made
    assert tracker.apply(rec("00B0000009", 7)) == [imsi]

    # On a channel that selected no application, 7FFF leads back to the MF.
    tracker.apply(rec("0070000001", 8, resp="01"))
    assert tracker.apply(rec("01A4080C04", 9, cmd="7FFF7F20"))[-1].path == (0x3F00, 0x7F20)


def test_selecting_the_directory_the_card_is_in_or_one_above_it_selects_that_one() -> None:
    """A file id the path already runs through names that directory — the one the card is
    in, or one above it — rather than a new file under the current one."""
    tracker = CardFileTracker()
    mf = tracker.apply(rec("00A4000C02", 1, cmd="3F00"))[-1]
    telecom = tracker.apply(rec("00A4000C02", 2, cmd="7F10"))[-1]
    phonebook = tracker.apply(rec("00A4000C02", 3, cmd="5F3A"))[-1]
    assert phonebook.path == (0x3F00, 0x7F10, 0x5F3A)

    # Its own id: the card is left where it is, and no second directory appears under it.
    assert tracker.apply(rec("00A4000C02", 4, cmd="5F3A")) == [phonebook]
    assert (0x3F00, 0x7F10, 0x5F3A, 0x5F3A) not in tracker.entries
    # The directory above it, and the MF by its id from anywhere.
    assert tracker.apply(rec("00A4000C02", 5, cmd="7F10")) == [telecom]
    assert tracker.apply(rec("00A4000C02", 6, cmd="3F00")) == [mf]
    assert (0x3F00, 0x7F10, 0x7F10) not in tracker.entries
    # 7FFF, the parent: from the MF it is the MF itself.
    assert tracker.apply(rec("00A4000C02", 7, cmd="7F10")) == [telecom]
    assert tracker.apply(rec("00A4000C02", 8, cmd="7FFF")) == [mf]
    assert (0x3F00, 0x7FFF) not in tracker.entries


# -- Searching a record file -----------------------------------------------------------


def test_a_search_record_is_filed_on_the_record_file_and_leaves_its_content_be() -> None:
    """SEARCH RECORD looks for a string in the records of the file selected: it is filed
    there, carrying what it looked for — its answer is not a record's content."""
    tracker = CardFileTracker()
    for number, step in enumerate(("3F00", "7F10", "5F3A", "4F3A"), start=1):
        tracker.apply(rec("00A4000C02", number, cmd=step))
    adn = tracker.apply(rec("00A4000C02", 4, cmd="4F3A", resp="62068204421F001E"))[-1]
    tracker.apply(rec("00B201041E", 5, resp=ADN_RECORD.hex()))

    # From record 1, forward, for the two bytes of an empty record's start.
    assert tracker.apply(rec("00A2010402", 6, cmd="FFFF", resp="02", sw="9000")) == [adn]
    search = adn.ops[-1]
    assert (search.op, search.mode, search.offset_or_record, search.length) == ("S", "rec", 1, 2)
    assert search.data == b"\xff\xff"
    assert adn.known_records() == {1: ADN_RECORD}
    assert (adn.read_count, adn.write_count) == (1, 0)

    # GSM 11.11's SEEK: the same instruction byte under GSM's class byte, a search in a
    # transparent file, not a record file's business.
    assert tracker.apply(rec("A0A2010402", 7, cmd="FFFF")) == []
    assert len(adn.ops) == 2


def test_a_short_id_names_the_file_of_a_record_exchange_on_any_channel() -> None:
    """A file named by its short id is looked for in the directory the channel is in, not in
    the one another channel is in."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    tracker.apply(rec("00A4000C02", 2, cmd="7F10"))
    sms = tracker.apply(rec("00A4000C02", 3, cmd="6F3C", resp="6206820442810014"))[-1]
    assert (sms.structure, sms.sfi, sms.size) == ("rec", 1, 20)
    tracker.apply(rec("0070000001", 4, resp="01"))
    tracker.apply(rec("01A4000C02", 5, cmd="7F20"))
    # Short id 1 is a file of DF.TELECOM: on channel 1, in DF.GSM, there is none such.
    assert tracker.apply(rec("01B2010C04", 6)) == []
    assert tracker.apply(rec("00B2010C04", 7, resp="01020304")) == [sms]


# -- The way back: from an exchange to the file it was on ------------------------------


def test_every_exchange_is_filed_on_the_file_it_ended_on() -> None:
    """``filed`` maps the flow's number of an exchange to the file it was on: the file a
    select selected — not the directories its path walked through — the file a read or a
    write worked on, and the same file for the GET RESPONSE that brought more of its
    answer."""
    tracker = CardFileTracker()
    mf = tracker.apply(rec("00A4000C02", 1, cmd="3F00"))[-1]
    assert tracker.filed == {1: mf}
    adn = tracker.apply(rec("00A4080C04", 2, cmd="7F105F3A4F3A"))[-1]
    assert tracker.filed[2] is adn  # the select's own file, not a directory along its path

    assert tracker.apply(rec("00B201041E", 3, resp=ADN_RECORD.hex())) == [adn]
    assert tracker.filed[3] is adn

    # A read the card holds back: the GET RESPONSE that brings the rest is filed there too.
    assert tracker.apply(rec("00B0000002", 4, sw="61E0", resp="FFFF")) == [adn]
    assert tracker.apply(rec("00C00000E0", 5, resp="FF" * 0xE0)) == [adn]
    assert tracker.filed[4] is tracker.filed[5] is adn

    # An exchange on no file is filed on none.
    assert tracker.apply(rec("0084000004", 6, resp="AABBCCDD")) == []
    assert 6 not in tracker.filed


def test_what_was_filed_where_is_forgotten_with_the_rest() -> None:
    """The flow's numbering starts again when the traffic is cleared, and so does the
    filing: no exchange of the old numbering points anywhere."""
    tracker = CardFileTracker()
    adn = tracker.apply(rec("00A4000C02", 1, cmd="4F3A"))[-1]
    assert tracker.filed == {1: adn}
    tracker.clear()
    assert tracker.filed == {}


# -- One exchange's own decode ---------------------------------------------------------


@pytest.fixture
def specs(monkeypatch: pytest.MonkeyPatch) -> None:
    """The specifications of tests/fake_pysim.py, for this test alone — as the loader puts
    pySim's in."""
    monkeypatch.setattr(fileinfo, "_state", fileinfo._State())
    fileinfo.install(knowledge())


def _phone_book(tracker: CardFileTracker) -> FileEntry:
    """The card's way into the phone book's records, selected through to EF.ADN."""
    for number, step in enumerate(("3F00", "7F10", "5F3A", "4F3A"), start=1):
        tracker.apply(rec("00A4000C02", number, cmd=step))
    adn = tracker.filed[4]
    assert adn.name == "EF.ADN"
    return adn


def test_a_record_exchange_decodes_on_its_own(specs: None) -> None:
    """One exchange's decode is that exchange's, not the file's merged content: a record
    read says its own line, said just as the file's reading says of that record."""
    tracker = CardFileTracker()
    adn = _phone_book(tracker)
    tracker.apply(rec("00B201041E", 5, resp=ADN_RECORD.hex()))

    view = OpView(adn, adn.ops[-1])
    said = view.reading()
    reading = fileinfo.read(adn)
    assert reading.records is not None
    assert said is not None
    assert said.summary == "alice 13800138000"
    assert said == reading.records[1]


def test_a_write_the_card_refused_still_says_what_it_would_have_stored(specs: None) -> None:
    """A refused write never touched the file, but the exchange still carried what it
    would have stored — the specifications read that too."""
    tracker = CardFileTracker()
    adn = _phone_book(tracker)
    tracker.apply(rec("00DC01041E", 5, cmd=number_record(b"bob", "13900139000").hex(), sw="6982"))

    assert adn.known_records() == {}  # the card refused: the file never held it
    said = OpView(adn, adn.ops[-1]).reading()
    assert said is not None
    assert said.summary == "bob 13900139000"


def test_a_transparent_file_read_from_its_start_decodes_whole(specs: None) -> None:
    """A read of a transparent file from its first byte, whole: the exchange alone says
    everything the file does."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    iccid = tracker.apply(rec("00A4000C02", 2, cmd="2FE2"))[-1]
    tracker.apply(rec("00B000000A", 3, resp="98680011223344556677"))

    said = OpView(iccid, iccid.ops[-1]).reading()
    assert said is not None
    assert said.summary == "ICCID 89860011223344556677"


def test_a_slice_from_further_into_a_transparent_file_reads_as_nothing(specs: None) -> None:
    """A transparent file's layout runs from its first byte: a slice that starts further
    in is no run of it, so the specifications say nothing of it on its own."""
    tracker = CardFileTracker()
    for number, step in enumerate(("3F00", "7F20", "6F07"), start=1):
        tracker.apply(rec("00A4000C02", number, cmd=step))
    imsi = tracker.filed[3]
    tracker.apply(rec("00B0040005", 4, resp="1234567890"))  # off 0400, five bytes

    assert OpView(imsi, imsi.ops[-1]).reading() is None


def test_a_search_is_not_content_to_a_decoder(specs: None) -> None:
    """A search carries a pattern, not content: no byte of the file is said to have
    changed, and nothing is read of it."""
    tracker = CardFileTracker()
    adn = _phone_book(tracker)
    tracker.apply(rec("00B201041E", 5, resp=ADN_RECORD.hex()))
    tracker.apply(rec("00A2010402", 6, cmd="FFFF", resp="02"))

    search = adn.ops[-1]
    assert (search.op, search.mode) == ("S", "rec")
    view = OpView(adn, search)
    assert view.known_records() == {}
    assert view.reading() is None
