"""What the specifications say of the card's files: their names by where they sit, and their
content as pySim's decoders read it.

The tree is the stand-in of tests/fake_pysim.py, put in place as the loader puts pySim's, and
each test keeps it to itself.  The one test that wants pySim itself skips without it."""

from __future__ import annotations

import importlib.util
import logging
import subprocess
import sys
import threading

import pytest

import badsim_framework.fileinfo as fileinfo
import badsim_framework.fileinfo.knowledge as pysim_knowledge
from badsim_framework.apdu_fs import CardFileTracker
from badsim_framework.events import ApduRecord, Peer, TrafficKind
from badsim_framework.fileinfo.content import EMPTY, ERROR, OK, PARTIAL, RAW
from badsim_framework.fileinfo.shape import DIM, Field, shape
from badsim_framework.fileinfo.summary import one_line
from tests.fake_pysim import ISIM_AID, USIM_AID, knowledge, number_record

#: The IMSI of the tests' traffic, as EF.IMSI holds it: nine bytes, a parity nibble first.
IMSI = "084906202143658709"

has_pysim = importlib.util.find_spec("pySim") is not None
needs_pysim = pytest.mark.skipif(
    not has_pysim, reason="pySim not installed (README, Install: the pysim extra)"
)


@pytest.fixture
def bare(monkeypatch: pytest.MonkeyPatch) -> None:
    """No specifications in: as it is with pySim not installed."""
    monkeypatch.setattr(fileinfo, "_state", fileinfo._State())


@pytest.fixture
def specs(monkeypatch: pytest.MonkeyPatch) -> fileinfo.Knowledge:
    """The specifications in — the stand-in tree — for this test alone."""
    monkeypatch.setattr(fileinfo, "_state", fileinfo._State())
    tree = knowledge()
    fileinfo.install(tree)
    return tree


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


def count(node: fileinfo.SpecDir | fileinfo.SpecFile) -> int:
    """How many files and directories there are at ``node`` and under it."""
    if isinstance(node, fileinfo.SpecFile):
        return 1
    return 1 + sum(count(child) for child in node.children.values())


class Refuses:
    """A decoder that cannot make anything of what the card holds, as pySim's raise."""

    def decode_hex(self, raw_hex: str) -> dict[str, object]:
        raise ValueError("not this file's bytes")


# -- Without pySim: nothing is named, nothing is read -------------------------------


def test_nothing_is_named_or_read_without_pysim(bare: None) -> None:
    """pySim not installed: a file is known by its id alone, and its content stays bytes."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    tracker.apply(rec("00A4000C02", 2, cmd="7F20"))
    imsi = tracker.apply(rec("00A4000C02", 3, cmd="6F07"))[-1]
    tracker.apply(rec("00B0000009", 4, resp=IMSI))
    app = tracker.apply(rec("00A4040407", 5, cmd="A0000000871002"))[-1]

    assert fileinfo.ready() is False
    assert fileinfo.lookup((0x3F00, 0x7F20, 0x6F07)) == fileinfo.FileInfo()
    assert fileinfo.lookup((USIM_AID,)) == fileinfo.FileInfo()
    assert (imsi.label, imsi.name) == ("6F07", "")
    assert (app.label, app.name) == ("AID A0000000871002", "")
    assert fileinfo.read(imsi) == fileinfo.FileReading()


def test_load_now_without_pysim_says_so_and_goes_on(
    bare: None, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """pySim not installed is a quiet matter, and pySim failing is logged a little louder:
    either way nothing is named, and nothing raises."""

    def missing() -> fileinfo.Knowledge:
        raise ModuleNotFoundError("No module named 'pySim'", name="pySim")

    def broken() -> fileinfo.Knowledge:
        raise ValueError("pySim's tree is not as it was")

    monkeypatch.setattr(fileinfo, "from_pysim", missing)
    with caplog.at_level(logging.INFO, logger="badsim_framework.fileinfo"):
        assert fileinfo.load_now() is False
    assert "pySim is not installed" in caplog.text
    assert fileinfo.ready() is False

    monkeypatch.setattr(fileinfo, "from_pysim", broken)
    with caplog.at_level(logging.WARNING, logger="badsim_framework.fileinfo"):
        assert fileinfo.load_now() is False
    assert "could not be read" in caplog.text
    assert fileinfo.lookup((0x3F00,)) == fileinfo.FileInfo()


def test_listeners_are_told_once_the_specifications_are_in(bare: None) -> None:
    """A front end hears of the specifications from wherever it asked: after, on the thread
    that read them, or at once where they already are.  One that fails is skipped."""

    def gone() -> None:
        raise RuntimeError("a front end gone")

    told: list[str] = []
    fileinfo.on_ready(lambda: told.append("early"))
    fileinfo.on_ready(gone)
    assert told == []

    fileinfo.install(knowledge())
    assert told == ["early"]
    fileinfo.on_ready(lambda: told.append("late"))  # they are in: told at once
    assert told == ["early", "late"]


def test_start_loading_reads_on_a_thread_of_its_own(
    bare: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The loading is asked for once, however often it is called, and goes on elsewhere."""
    reads: list[int] = []

    def read() -> fileinfo.Knowledge:
        reads.append(1)
        return knowledge()

    monkeypatch.setattr(fileinfo, "from_pysim", read)
    done = threading.Event()
    fileinfo.on_ready(done.set)
    fileinfo.start_loading()
    fileinfo.start_loading()
    assert done.wait(5)
    assert reads == [1]
    assert fileinfo.ready() is True
    assert fileinfo.lookup((0x3F00, 0x7F20, 0x6F07)).name == "EF.IMSI"


# -- Names: by where a file sits, an application by its AID ---------------------------


def test_a_file_is_named_by_where_it_sits(specs: fileinfo.Knowledge) -> None:
    """The same file id is another file under another directory: the path says which."""
    assert fileinfo.ready() is True
    named = fileinfo.lookup((0x3F00, 0x7F20, 0x6F07))
    assert (named.name, named.desc, named.kind, named.source) == (
        "EF.IMSI",
        "IMSI",
        "transparent",
        "path",
    )
    assert named.spec is not None
    assert (named.spec.size, named.spec.kind) == ((9, 9), "transparent")
    assert fileinfo.lookup((USIM_AID, 0x6F07)).name == "EF.IMSI"
    assert fileinfo.lookup((ISIM_AID, 0x6F07)).name == "EF.IST"
    assert fileinfo.lookup((0x3F00, 0x7F10, 0x5F3A, 0x4F3A)).name == "EF.ADN"

    # Directories are named too, and say what kind they are.
    mf = fileinfo.lookup((0x3F00,))
    assert (mf.name, mf.desc, mf.kind) == ("MF", "Master File (directory root)", "mf")
    gsm = fileinfo.lookup((0x3F00, 0x7F20))
    assert (gsm.name, gsm.kind, gsm.spec) == ("DF.GSM", "df", None)
    # A file the traffic reached without selecting the MF first still sits under it.
    assert fileinfo.lookup((0x2FE2,)).name == "EF.ICCID"
    # A file no specification names: nothing is said of it.
    assert fileinfo.lookup((0x3F00, 0x7F20, 0x6FF0)) == fileinfo.FileInfo()
    assert fileinfo.lookup(()) == fileinfo.FileInfo()


def test_an_application_is_named_by_its_aid(specs: fileinfo.Knowledge) -> None:
    """An application is known by the start of its AID, whichever way round the select
    sent it; an application pySim only names is named, and has no files to say."""
    usim = fileinfo.lookup((USIM_AID,))
    assert (usim.name, usim.desc, usim.kind, usim.source) == (
        "ADF.USIM",
        "USIM Application",
        "adf",
        "path",
    )
    # The whole AID, as the card lists it in EF.DIR: the defined part is its start.
    whole = USIM_AID + bytes.fromhex("FFFFFFFF8900001000")
    assert fileinfo.lookup((whole, 0x6F38)).name == "EF.UST"
    assert fileinfo.lookup((ISIM_AID, 0x6F07)).name == "EF.IST"
    # A path that starts with 7FFF names the application the channel selected last.
    assert fileinfo.lookup((USIM_AID, 0x7FFF, 0x6F07)).name == "EF.IMSI"

    isd_r = bytes.fromhex("A0000005591010FFFFFFFF8900000100")
    named = fileinfo.lookup((isd_r,))
    assert (named.name, named.kind, named.source, named.spec) == ("ADF.ISD-R", "adf", "aid", None)
    assert fileinfo.lookup((isd_r, 0x6F07)) == fileinfo.FileInfo()  # no files are known there

    # An application nothing names.
    assert fileinfo.lookup((bytes.fromhex("A1B2C3"),)) == fileinfo.FileInfo()
    assert fileinfo.lookup((bytes.fromhex("A1B2C3"), 0x6F07)) == fileinfo.FileInfo()


def test_the_traffic_entries_take_their_names_from_the_specifications(
    specs: fileinfo.Knowledge,
) -> None:
    """The tree's entries say what the specifications call them, each by where it sits."""
    tracker = CardFileTracker()
    mf = tracker.apply(rec("00A4000C02", 1, cmd="3F00"))[-1]
    df_gsm = tracker.apply(rec("00A4000C02", 2, cmd="7F20"))[-1]
    imsi = tracker.apply(rec("00A4000C02", 3, cmd="6F07"))[-1]
    assert [mf.label, df_gsm.label, imsi.label] == ["3F00 MF", "7F20 DF.GSM", "6F07 EF.IMSI"]
    assert (mf.name, imsi.name) == ("MF", "EF.IMSI")

    usim = tracker.apply(rec("00A4040407", 4, cmd="A0000000871002"))[-1]
    assert (usim.label, usim.name) == ("AID A0000000871002 ADF.USIM", "ADF.USIM")
    assert tracker.apply(rec("00A4000C02", 5, cmd="6F07"))[-1].label == "6F07 EF.IMSI"
    isim = tracker.apply(rec("00A4040407", 6, cmd="A0000000871004"))[-1]
    assert (isim.label, tracker.apply(rec("00A4000C02", 7, cmd="6F07"))[-1].label) == (
        "AID A0000000871004 ADF.ISIM",
        "6F07 EF.IST",
    )
    # A file no specification names stays by its id.
    assert tracker.apply(rec("00A4000C02", 8, cmd="6FF0"))[-1].label == "6FF0"


# -- Content: read where the traffic showed enough of it -------------------------------


def test_a_whole_file_is_read_once_enough_of_it_is_known(specs: fileinfo.Knowledge) -> None:
    """A transparent file is decoded from the bytes known in one run from offset 0: too
    little of them, and it is only said how little; enough, and it says its thing."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    tracker.apply(rec("00A4000C02", 2, cmd="7F20"))
    imsi = tracker.apply(rec("00A4000C02", 3, cmd="6F07", resp="6206820407870009"))[-1]

    # Four bytes: too little for a layout that needs nine.
    tracker.apply(rec("00B0000004", 4, resp="08490620"))
    reading = fileinfo.read(imsi)
    assert reading.records is None
    assert reading.file is not None
    assert (reading.file.status, reading.file.note, reading.file.fields) == (
        PARTIAL,
        "4 of the 9 bytes the layout needs are known",
        (),
    )

    # The rest of it, from offset 4: whole, and read.
    tracker.apply(rec("00B0000405", 5, resp="2143658709"))
    whole = fileinfo.read(imsi).file
    assert whole is not None
    assert (whole.status, whole.note, whole.summary) == (OK, "", "IMSI 460-02-1234567890")
    assert whole.fields == (Field("imsi", "460021234567890"),)

    # Rewritten with bytes whose length byte says another length: the layout makes nothing of
    # them, and says so — no IMSI is shown that is not there.
    tracker.apply(rec("00D6000009", 6, cmd="024906202143658709"))
    wrong = fileinfo.read(imsi).file
    assert wrong is not None
    assert (wrong.status, wrong.note, wrong.summary, wrong.fields) == (
        EMPTY,
        "nothing in it reads as this file's content",
        "",
        (),
    )


def test_what_the_card_said_of_a_file_weighs_too(specs: fileinfo.Knowledge) -> None:
    """The FCI's size is the card's word of how long a file is: less known than that is
    only part of it, read as such."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    tracker.apply(rec("00A4000C02", 2, cmd="7F20"))
    # The service table, 16 bytes by the card's FCI; the layout needs two.
    sst = tracker.apply(rec("00A4000C02", 3, cmd="6F38", resp="6206820401000010"))[-1]
    tracker.apply(rec("00B0000002", 4, resp="FF03"))
    reading = fileinfo.read(sst).file
    assert reading is not None
    assert (reading.status, reading.note) == (PARTIAL, "2 of 16 bytes are known")
    assert reading.summary == "10 services switched on: 1, 2, 3, 4, 5, 6 … (10)"
    assert [field.name for field in reading.fields][:3] == ["service 1", "service 2", "service 3"]
    assert all(field.value == f"service {number}" for number, field in enumerate(reading.fields, 1))


def test_nothing_is_read_of_what_pySim_gives_no_layout_for(specs: fileinfo.Knowledge) -> None:
    """A file pySim holds no layout for says its bytes are raw; one whose kind pySim does not
    decode at all is left alone."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    ad = tracker.apply(rec("00A4000C02", 2, cmd="6FAD"))[-1]
    tracker.apply(rec("00B0000004", 3, resp="00000000"))
    raw = fileinfo.read(ad).file
    assert raw is not None
    assert (raw.status, raw.note, raw.summary, raw.fields) == (RAW, "", "", ())

    directory = tracker.apply(rec("00A4000C02", 4, cmd="2F00"))[-1]  # EF.DIR, a BER-TLV file
    tracker.apply(rec("00B0000004", 5, resp="6F258405"))
    assert fileinfo.read(directory) == fileinfo.FileReading()


def test_a_decoder_that_refuses_what_the_card_holds_is_an_error_of_the_content(
    bare: None,
) -> None:
    """pySim's decoders raise where the bytes are not as the specification lays them out:
    that is said, not raised — and of too little to decode, only the little is said."""
    refusing = fileinfo.SpecFile(
        0x6F07, "EF.X", "", fileinfo.TRANSPARENT, size=(1, 2), decoder=Refuses()
    )
    mf = fileinfo.SpecDir(0x3F00, "MF", "", fileinfo.MF, children={0x6F07: refusing})
    fileinfo.install(fileinfo.Knowledge(mf=mf, apps={}))
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    x = tracker.apply(rec("00A4000C02", 2, cmd="6F07"))[-1]

    tracker.apply(rec("00B0000001", 3, resp="01"))
    little = fileinfo.read(x).file
    assert little is not None
    assert (little.status, little.note) == (PARTIAL, "1 of 2 bytes are known: too little to decode")
    tracker.apply(rec("00B0000002", 4, resp="0102"))
    refused = fileinfo.read(x).file
    assert refused is not None
    assert (refused.status, refused.note) == (ERROR, "ValueError: not this file's bytes")


def test_a_transparent_file_of_records_is_read_by_whole_records(specs: fileinfo.Knowledge) -> None:
    """EF.PL is a transparent file of two-byte records: each stands alone, so the whole ones
    are read, and a part of one at the end is not."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    pl = tracker.apply(rec("00A4000C02", 2, cmd="2F05"))[-1]

    tracker.apply(rec("00B0000001", 3, resp="64"))
    little = fileinfo.read(pl).file
    assert little is not None
    assert (little.status, little.note) == (PARTIAL, "1 of the first record's 2 bytes are known")

    tracker.apply(rec("00B0000003", 4, resp="64656E"))
    read = fileinfo.read(pl).file
    assert read is not None
    assert (read.status, read.summary, read.fields) == (OK, "de", (Field("", "de"),))

    # A record never written — all FF — is None among them: nothing is said of it.
    tracker.apply(rec("00B0000004", 5, resp="6465FFFF"))
    unwritten = fileinfo.read(pl).file
    assert unwritten is not None
    assert (unwritten.summary, unwritten.fields) == ("de", (Field("", "de"),))


def test_a_record_left_free_says_nothing_is_in_it(specs: fileinfo.Knowledge) -> None:
    """A card leaves a record free with all of it FF, or — as the card of pySim's own trace does
    — with a length byte that says nothing in front of FF.  The first is not listed; the second
    is decoded, and the decoder's nothing is said as what it is: not an error, not a reading."""
    tracker = CardFileTracker()
    tracker.apply(rec("00A4040407", 1, cmd=ISIM_AID.hex().upper()))
    impu = tracker.apply(rec("00A4000C02", 2, cmd="6F04", resp="62068204421F0004"))[-1]
    assert (impu.label, impu.structure) == ("6F04 EF.IMPU", "rec")
    alice = b"sip:alice@ims.example.com"
    alice = bytes([len(alice)]) + alice.ljust(127, b"\xff")  # a length byte, then the URI
    tracker.apply(rec("00B2010480", 3, resp=alice.hex().upper()))
    tracker.apply(rec("00B2020480", 4, resp=("8000" + "FF" * 126)))
    tracker.apply(rec("00B2030480", 5, resp="FF" * 128))

    readings = fileinfo.read(impu).records
    assert readings is not None
    assert sorted(readings) == [1, 2]  # the third was never written
    assert (readings[1].status, readings[1].summary) == (OK, "impu sip:alice@ims.example.com")
    assert (readings[2].status, readings[2].summary, readings[2].fields) == (EMPTY, "", ())
    assert readings[2].note == "nothing in it reads as this file's content"


def test_a_record_file_is_read_record_by_record(specs: fileinfo.Knowledge) -> None:
    """Each record is read on its own: one never written is not listed, one too short is
    only said to be, and one that is whole says its thing, with its fields under it."""
    tracker = CardFileTracker()
    for number, step in enumerate(("3F00", "7F10", "5F3A"), start=1):
        tracker.apply(rec("00A4000C02", number, cmd=step))
    adn = tracker.apply(rec("00A4000C02", 4, cmd="4F3A", resp="62068204421F001E"))[-1]
    assert (adn.structure, adn.size) == ("rec", 30)
    tracker.apply(rec("00B201041E", 5, resp=number_record(b"alice", "13800138000").hex()))
    tracker.apply(rec("00B202041E", 6, resp="FF" * 30))
    tracker.apply(rec("00B203040A", 7, resp="0102030405060708090A"))
    tracker.apply(
        rec("00B204041E", 8, resp=number_record(b"", "491721217212", international=True).hex())
    )

    reading = fileinfo.read(adn)
    assert reading.file is None
    assert reading.records is not None
    assert sorted(reading.records) == [1, 3, 4]  # the second was never written
    alice, short, unnamed = (reading.records[n] for n in (1, 3, 4))
    assert (alice.status, alice.summary) == (OK, "alice 13800138000")
    assert alice.fields == (
        Field("alpha_id", "alice"),
        Field("len_of_bcd", 12),
        Field(
            "ton_npi",
            None,
            (
                Field("ext", "on"),
                Field("type_of_number", "unknown"),
                Field("numbering_plan_id", "isdn_e164"),
            ),
        ),
        Field("dialing_nr", "13800138000"),
        Field("cap_conf_id", 255),
        Field("ext1_record_id", 255),
    )
    assert (short.status, short.note, short.fields) == (
        PARTIAL,
        "the record is 10 bytes, 14 needed to decode",
        (),
    )
    assert (unnamed.status, unnamed.summary) == (OK, "+491721217212")


def test_nothing_is_read_where_the_card_went_another_way_than_the_specification(
    specs: fileinfo.Knowledge,
) -> None:
    """The traffic says how a file was read; where that is not how its specification lays it
    out, its decoder is not fed."""
    tracker = CardFileTracker()
    for number, step in enumerate(("3F00", "7F10", "5F3A", "4F3A"), start=1):
        tracker.apply(rec("00A4000C02", number, cmd=step))  # no FCI: the exchanges say
    adn = tracker.entries[(0x3F00, 0x7F10, 0x5F3A, 0x4F3A)]
    tracker.apply(rec("00B000000A", 5, resp=number_record(b"alice", "13800138000")[:10].hex()))
    assert fileinfo.read(adn) == fileinfo.FileReading()  # a record file, read as binary

    for number, step in enumerate(("3F00", "7F20", "6F07"), start=6):
        tracker.apply(rec("00A4000C02", number, cmd=step))
    imsi = tracker.entries[(0x3F00, 0x7F20, 0x6F07)]
    tracker.apply(rec("00B2010409", 9, resp=IMSI))
    assert fileinfo.read(imsi) == fileinfo.FileReading()  # a transparent file, read in records


# -- pySim itself ----------------------------------------------------------------------


@needs_pysim
def test_pysims_own_tree_names_the_card_and_reads_its_files(bare: None) -> None:
    """With pySim installed, its own tree is read: the whole of it, and its decoders answer
    from the bytes as pySim-trace's do."""
    assert fileinfo.load_now() is True
    assert fileinfo.lookup((0x3F00, 0x7F20, 0x6F07)).name == "EF.IMSI"
    assert fileinfo.lookup((USIM_AID, 0x6F07)).name == "EF.IMSI"
    assert fileinfo.lookup((ISIM_AID, 0x6F07)).name == "EF.IST"
    assert fileinfo.lookup((0x3F00, 0x7F10, 0x6F3A)).name == "EF.ADN"  # under DF.TELECOM
    assert fileinfo.lookup((0x3F00, 0x7F10, 0x5F3A)).name == "DF.PHONEBOOK"
    tree = fileinfo._state.knowledge
    assert tree is not None
    assert count(tree.mf) + sum(count(app) for app in tree.apps.values()) > 300

    tracker = CardFileTracker()
    tracker.apply(rec("00A4000C02", 1, cmd="3F00"))
    tracker.apply(rec("00A4000C02", 2, cmd="7F20"))
    imsi = tracker.apply(rec("00A4000C02", 3, cmd="6F07"))[-1]
    tracker.apply(rec("00B0000009", 4, resp=IMSI))
    assert imsi.label == "6F07 EF.IMSI"
    read = fileinfo.read(imsi).file
    assert read is not None
    assert (read.status, read.summary) == (OK, "IMSI 460-02-1234567890")

    # A phone book record, from pySim's own test vector for EF.ADN.
    for number, step in enumerate(("3F00", "7F10", "6F3A"), start=5):
        tracker.apply(rec("00A4000C02", number, cmd=step))
    adn = tracker.entries[(0x3F00, 0x7F10, 0x6F3A)]
    tracker.apply(
        rec("00B201041E", 8, resp="42204841203120536963FFFFFFFFFFFF06810628560810FFFFFFFFFFFFFF")
    )
    records = fileinfo.read(adn).records
    assert records is not None
    assert records[1].status == OK
    assert records[1].summary == "B HA 1 Sic 6082658001"

    # A service table, its seventeen bytes by its specification (EF.UST): the services that
    # are switched on, one a line.
    usim = tracker.apply(rec("00A4040407", 9, cmd="A0000000871002"))[-1]
    assert usim.label == "AID A0000000871002 ADF.USIM"
    ust = tracker.apply(rec("00A4000C02", 10, cmd="6F38"))[-1]
    assert ust.label == "6F38 EF.UST"  # EF.SST is the same file id under DF.GSM
    tracker.apply(rec("00B0000011", 11, resp="FF03" + "00" * 15))
    table = fileinfo.read(ust).file
    assert table is not None
    assert table.status == OK
    assert table.summary.startswith("10 services switched on")
    assert table.fields[0] == Field("service 1", "Local Phone Book")


def test_readline_is_kept_out_while_pySim_is_read(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """On Windows, where the readline cmd2 would read is pyreadline3's, it is refused while
    pySim is read, and what is said on stderr meanwhile is not said on the screen: both are
    as they were after.  Elsewhere nothing is kept out, and nothing is hushed."""
    absent = object()
    finders = list(sys.meta_path)
    # readline may be read already (pytest's own debugger reads it), and a module read is not
    # looked for again: it is forgotten for the test, as a front end's own process has not.
    monkeypatch.delitem(sys.modules, "readline", raising=False)
    monkeypatch.setattr(sys, "platform", "win32")
    with pysim_knowledge._readline_kept_out():
        with pytest.raises(ModuleNotFoundError, match="kept out while pySim is read"):
            importlib.import_module("readline")
        print("said while pySim is read", file=sys.stderr)
    assert sys.modules.get("readline", absent) is absent  # the refusal left no module behind
    assert sys.meta_path == finders
    assert capsys.readouterr().err == ""

    monkeypatch.setattr(sys, "platform", "linux")
    with pysim_knowledge._readline_kept_out():
        assert sys.meta_path == finders
        print("said elsewhere", file=sys.stderr)
    assert capsys.readouterr().err == "said elsewhere\n"


@pytest.mark.skipif(sys.platform != "win32", reason="the console is taken on Windows alone")
@needs_pysim
def test_reading_pysim_brings_no_readline_in() -> None:
    """In a process of its own, as a front end's: pySim is read, and neither readline nor
    pyreadline3 comes in with it -- imported, it took the console's input mode from under the
    TUI, its mouse and escape keys with it -- and nothing is said on the console."""
    read = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; import badsim_framework.fileinfo as fileinfo; "
            "print(fileinfo.load_now(), 'readline' in sys.modules, 'pyreadline3' in sys.modules)",
        ],
        capture_output=True,
        check=True,
        text=True,
        timeout=60,
    )
    assert read.stdout.split() == ["True", "False", "False"]
    assert read.stderr == ""


# -- How decoded content is arranged, and what it says in one line ----------------------


def test_decoded_content_is_arranged_into_fields() -> None:
    """The shape the specification's syntax has is not the shape to read: fields are
    named by their key, bytes are hex, what is off or unused is dim, a list of one-key
    dictionaries is the dictionary it reads as, a list of plain values is one line of them, a
    service table keeps what is on, and a wide word of flags is one line."""
    assert shape(
        {
            "imsi": "460021234567890",
            "rfu": 3,
            "hide": False,
            "empty": "",
            "nothing": None,
            "kc": b"\x01\x02",
        }
    ) == (
        Field("imsi", "460021234567890"),
        Field("rfu", 3, tone=DIM),
        Field("hide", "off", tone=DIM),
        Field("empty", None, tone=DIM),
        Field("nothing", None, tone=DIM),
        Field("kc", "0102"),
    )
    assert shape(["de", "en", None]) == (Field("", "de, en"),)
    assert shape({"act": ["GSM", "UTRAN"], "n": None}) == (
        Field("act", "GSM, UTRAN"),
        Field("n", None, tone=DIM),
    )
    # A list with a value left out keeps each on its own line, that it may be seen which is.
    assert shape(["", "en"]) == (Field("[0]", None, tone=DIM), Field("[1]", "en"))
    assert shape([[65535], [65535]]) == (Field("[0]", "65535"), Field("[1]", "65535"))
    assert shape({"always": None, "access_mode": ["read"]}) == (
        Field("always", None),
        Field("access_mode", "read"),
    )
    assert shape([{"application_id": b"\xa0\x00"}, {"application_label": "Import"}]) == (
        Field("application_id", "a000"),
        Field("application_label", "Import"),
    )
    on = {"activated": True, "description": "Local Phone Book"}
    off = {"activated": False, "description": "Fixed Dialling Numbers (FDN)"}
    assert shape({1: on, 2: off}) == (Field("service 1", "Local Phone Book"),)
    assert shape({1: off, 2: off}) == (Field("", "no service switched on", tone=DIM),)
    flags = {f"ACC{n}": n in (3, 8) for n in range(16)}
    assert shape(flags) == (Field("", "ACC3 ACC8"),)
    assert shape({"access": flags}) == (Field("access", "ACC3 ACC8"),)
    assert shape({f"f{n}": False for n in range(16)}) == (Field("", "none set", tone=DIM),)
    assert shape({"ton_npi": {"ext": True, "type_of_number": "international"}}) == (
        Field("ton_npi", None, (Field("ext", "on"), Field("type_of_number", "international"))),
    )
    assert shape([]) == ()  # nothing came: nothing to list
    assert shape({"under": {}}) == (Field("under", None, tone=DIM),)
    assert shape("a string of its own") == (Field("", "a string of its own"),)


def test_a_reading_says_its_thing_in_one_line() -> None:
    """A few files are read for one thing, and each gets its line in the shape the views
    have always shown; the rest say what their first fields say, bytes left to the dump."""
    assert one_line({"imsi": "460021234567890"}) == "IMSI 460-02-1234567890"
    # The network code is two digits, as the line has always taken it: an IMSI of fifteen
    # digits may have a three-digit one, and does not say.
    assert one_line({"imsi": "262011106487504"}) == "IMSI 262-01-1106487504"
    assert one_line({"iccid": "89860021123456789012"}) == "ICCID 89860021123456789012"
    assert one_line({"spn": "CMCC@@@@@@@@"}) == "SPN CMCC"
    record: dict[str, object] = {"alpha_id": "alice@@@@@@@@", "dialing_nr": "13800138000"}
    assert one_line(record) == "alice 13800138000"
    assert (
        one_line(
            {
                "alpha_id": "",
                "dialing_nr": "491721217212",
                "ton_npi": {"type_of_number": "international"},
            }
        )
        == "+491721217212"
    )
    assert one_line({"mcc": "460", "mnc": "02", "act": ["GSM", "UTRAN"]}) == "460-02 GSM UTRAN"
    assert (
        one_line({"lu_status": "updated", "tmsi_time": 0, "tmsi": "a1b2c3d4"})
        == "lu_status updated; tmsi_time 0"
    )
    assert (
        one_line(
            [{"mcc": "460", "mnc": "02", "act": []}, {"mcc": "460", "mnc": "00", "act": ["GSM"]}]
        )
        == "460-02, 460-00 GSM"
    )
    assert one_line({"a": b"\x01"}) == ""  # nothing but bytes: the dump says it
    assert one_line(None) == ""
    assert one_line("a string of its own") == "a string of its own"
    # An application in EF.DIR, as pySim gives it: a collection under its tag, read as the one
    # thing it is — the AID, and its label.
    assert (
        one_line(
            {
                "application_template": [
                    {"application_id": "a0000000871002ffffffff8907090000"},
                    {"application_label": "USim1"},
                ]
            }
        )
        == "AID A0000000871002FFFFFFFF8907090000 USim1"
    )
    assert one_line({"application_template": None}) == ""
    assert (
        one_line({"eps_nas__security__context": [{"ksi_asme": 7}, {"k_asme": "ff" * 16}]})
        == "ksi_asme 7"
    )
    # A word of flags says which are set; what is reserved for future use is not insisted on.
    assert one_line({"ACC0": True, "ACC1": False}) == "ACC0 set"
    assert one_line({"ACC0": False}) == "none set"
    assert one_line({"ms_operation_mode": "normal", "rfu": 0, "mnc_len": 2}) == (
        "ms_operation_mode normal; mnc_len 2"
    )
    # The access rules of EF.ARR: each as what it allows, and by whose leave.
    assert (
        one_line(
            [
                [{"access_mode": ["read_search_compare"]}, {"always": None}],
                [
                    {"access_mode": ["update_erase", "read_search_compare"]},
                    {"control_reference_template": "PIN1"},
                ],
                [{"command_header": {"INS": 212}}, {"control_reference_template": "ADM1"}],
            ]
        )
        == "read_search_compare: always; update_erase read_search_compare: PIN1; INS D4: ADM1"
    )


def test_kind_text_covers_every_kind() -> None:
    kinds = {
        fileinfo.MF,
        fileinfo.DF,
        fileinfo.ADF,
        fileinfo.TRANSPARENT,
        fileinfo.LINEAR_FIXED,
        fileinfo.CYCLIC,
        fileinfo.TRANS_REC,
        fileinfo.BER_TLV,
    }
    assert set(fileinfo.KIND_TEXT) == kinds
    assert all(text for text in fileinfo.KIND_TEXT.values())


def test_reading_a_directory_says_nothing(specs: fileinfo.Knowledge) -> None:
    """A directory holds files, not content: nothing is read of it, whatever was done on it."""
    tracker = CardFileTracker()
    mf = tracker.apply(rec("00A4000C02", 1, cmd="3F00", resp="6203820138"))[-1]
    assert mf.structure == "df"
    assert fileinfo.read(mf) == fileinfo.FileReading()
