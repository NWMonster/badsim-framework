"""Tests for ``badsim-card-read``, with a fake card where Bluetooth would be."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from badsim_framework.ccm_protocol import CcmMode
from badsim_framework.cli import card_read as cli
from tests.fake_card import (
    IMSI,
    TEST_AID,
    FakeCard,
    UsimCard,
    card_factory,
    usim_disk_document,
    write_json,
)
from tests.fake_pcsc import READERS, FakePcscCard, pcsc_factory

#: Reading over BLE takes the device's name on the command line: nothing here lists the
#: devices in range to choose from, as the bridge's TUI and web GUI do.
OVER_BLE = ("--device-name", "BadSIM-1337")


@pytest.fixture(autouse=True)
def _quiet_logging(monkeypatch: pytest.MonkeyPatch) -> None:
    """main() configures Python's logging for a console run; keep that out of the test run."""
    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: None)


def _spec(tmp_path: Path) -> Path:
    """A read spec for the test card: EF.IMSI, EF.ADN, a file it lacks, and one switched off."""
    return write_json(
        tmp_path / "read_spec.json",
        {
            "directories": {"3F00": {"name": "MF"}, "3F00/7F20": {"name": "DF.GSM"}},
            "files": [
                {"name": "EF.IMSI", "path": "3F00/7F20", "id": "6F07", "type": "transparent"},
                {"name": "EF.ADN", "path": "3F00/7F10", "id": "6F3A", "type": "linear-fixed"},
                {"name": "EF.LOCI", "path": "3F00/7F20", "id": "6F7E", "type": "transparent"},
                {"name": "EF switched off", "path": "3F00", "id": "6F07", "read": False},
            ],
        },
    )


def test_cli_learn_writes_a_read_spec(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    swsim_data = tmp_path / "swsim" / "data"
    write_json(swsim_data / "usim.json", usim_disk_document())
    out = tmp_path / "specs" / "read_spec.json"

    assert cli.main(["learn", "--swsim-data", str(swsim_data), "--out", str(out)]) == 0

    document = json.loads(out.read_text(encoding="utf-8"))
    assert [(f["path"], f["id"]) for f in document["files"]] == [
        ("3F00", "2FE2"),
        ("3F00/7F20", "6F07"),
        ("3F00/7F20", "6F3A"),
        (f"ADF:{TEST_AID}", "6F07"),
    ]
    assert document["version"] == 1
    assert document["files"][2] == {
        "name": "EF.ADN",
        "path": "3F00/7F20",
        "id": "6F3A",
        "type": "linear-fixed",
        "rcrd_size": 4,
        "max_records": 3,
        "read": True,
    }

    printed = capsys.readouterr().out
    assert f"Learned 4 EFs (4 enabled) -> {out}" in printed
    assert "EF.ADN" in printed
    assert "rcrd_size=4 records=3" in printed


def test_cli_learn_reports_what_went_wrong(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["learn", "--swsim-data", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("Error: No swsim disk JSON files found")

    broken = tmp_path / "broken.json"
    broken.write_text("not json", encoding="utf-8")
    assert cli.main(["learn", "--swsim-data", str(broken)]) == 1
    assert capsys.readouterr().err.startswith("Error: ")


def test_cli_read_dumps_the_card(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    created: list[FakeCard] = []
    dump = tmp_path / "out" / "card_dump.json"

    rc = cli.main(
        [
            "read",
            *OVER_BLE,
            "--spec",
            str(_spec(tmp_path)),
            "--output",
            str(dump),
            "--xfer-timeout",
            "0.5",
        ],
        ble_factory=card_factory(created, UsimCard),
    )

    assert rc == 0
    (card,) = created
    assert card.connects == 1
    assert not card.is_connected
    (mf,) = json.loads(dump.read_text(encoding="utf-8"))["disk"]
    gsm, other_df = mf["contents"]
    assert (gsm["id"], gsm["meta"]) == ("7F20", {"name": "DF.GSM"})
    assert gsm["contents"] == [
        {
            "meta": {"name": "EF.IMSI"},
            "type": "file_ef_transparent",
            "id": "6F07",
            "sid": "03",
            "contents": {"type": "hex", "contents": IMSI.hex().upper()},
        }
    ]
    (adn,) = other_df["contents"]
    assert (other_df["id"], adn["id"], adn["rcrd_size"]) == ("7F10", "6F3A", 4)
    assert adn["contents"][0] == {"type": "hex", "contents": "01020304"}

    printed = capsys.readouterr().out
    assert "Scanning for BLE device 'BadSIM-1337'..." in printed
    assert "Device ping OK." in printed
    # The FCP asks for 10 bytes; the card has 9, and reports what it gave.
    assert f"[1/3] 3F00/7F20/6F07 EF.IMSI: {len(IMSI)}B" in printed
    assert "[2/3] 3F00/7F10/6F3A EF.ADN: 3 records x 4B" in printed
    assert (
        "[3/3] 3F00/7F20/6F7E EF.LOCI: FAILED - "
        "READ BINARY at offset 0 failed: FILE NOT FOUND [SW 6A82]"
    ) in printed
    assert f"Wrote 2/3 files to {dump}" in printed
    assert "Failures:" in printed


def test_cli_read_exits_with_1_when_nothing_could_be_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = write_json(
        tmp_path / "read_spec.json",
        {"files": [{"path": "3F00", "id": "6F40", "type": "transparent"}]},
    )
    dump = tmp_path / "card_dump.json"

    rc = cli.main(
        ["read", *OVER_BLE, "--spec", str(spec), "--output", str(dump), "--no-ping"],
        ble_factory=card_factory([], UsimCard),
    )

    assert rc == 1
    assert "No files could be read from the card." in capsys.readouterr().out
    assert not dump.exists()


def test_cli_read_with_everything_switched_off(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = write_json(
        tmp_path / "read_spec.json", {"files": [{"path": "3F00", "id": "6F07", "read": False}]}
    )
    created: list[FakeCard] = []

    rc = cli.main(
        ["read", *OVER_BLE, "--spec", str(spec), "--output", str(tmp_path / "d.json")],
        ble_factory=card_factory(created, UsimCard),
    )

    assert rc == 1
    assert 'No enabled files in the spec (all have "read": false).' in capsys.readouterr().out
    assert created == []  # no point in looking for the device


def test_cli_read_direct_mode_is_restored_at_exit(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    created: list[FakeCard] = []

    rc = cli.main(
        [
            "read",
            *OVER_BLE,
            "--spec",
            str(_spec(tmp_path)),
            "--output",
            str(tmp_path / "d.json"),
            "--direct",
        ],
        ble_factory=card_factory(created, UsimCard),
    )

    assert rc == 0
    assert created[0].modes == [CcmMode.DIRECT, CcmMode.PROXY]
    printed = capsys.readouterr().out
    assert "Device set to DIRECT mode." in printed
    assert "Device restored to PROXY mode." in printed


def test_cli_read_leaves_the_device_mode_alone_unless_asked(tmp_path: Path) -> None:
    created: list[FakeCard] = []
    args = [*OVER_BLE, "--spec", str(_spec(tmp_path)), "--output", str(tmp_path / "d.json")]

    assert cli.main(["read", *args], ble_factory=card_factory(created, UsimCard)) == 0

    assert created[0].modes == []


def test_cli_read_over_ble_needs_the_device_named(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Which device to read is said on the command line: nothing lists the ones in range here."""
    args = ["read", "--spec", str(_spec(tmp_path)), "--output", str(tmp_path / "d.json")]

    with pytest.raises(SystemExit) as exit_info:
        cli.main(args, ble_factory=card_factory([], UsimCard))
    assert exit_info.value.code == 2
    assert "read over BLE needs --device-name NAME or --address ADDR" in capsys.readouterr().err

    # Its address says which device as well as its name would.
    created: list[FakeCard] = []
    assert (
        cli.main(
            [*args, "--address", "AA:BB:CC:DD:EE:FF"], ble_factory=card_factory(created, UsimCard)
        )
        == 0
    )
    assert "Scanning for BLE device 'AA:BB:CC:DD:EE:FF'..." in capsys.readouterr().out
    assert created[0].connects == 1


def test_cli_read_takes_a_swsim_disk_json_as_the_spec(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """No ``learn`` step needed: swSIM's own disk JSON names the files just as well."""
    disk = write_json(tmp_path / "usim.json", usim_disk_document())
    dump = tmp_path / "card_dump.json"

    rc = cli.main(
        ["read", *OVER_BLE, "--spec", str(disk), "--output", str(dump)],
        ble_factory=card_factory([], UsimCard),
    )

    # The test card has both IMSIs and EF.ADN, but no EF.ICCID.
    assert rc == 0
    assert f"Wrote 3/4 files to {dump}" in capsys.readouterr().out
    assert [tree["type"] for tree in json.loads(dump.read_text(encoding="utf-8"))["disk"]] == [
        "file_mf",
        "file_adf",
    ]


def test_cli_read_reports_a_missing_spec(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc = cli.main(
        [
            "read",
            *OVER_BLE,
            "--spec",
            str(tmp_path / "nope.json"),
            "--output",
            str(tmp_path / "d.json"),
        ],
        ble_factory=card_factory([], UsimCard),
    )

    assert rc == 1
    assert capsys.readouterr().err.startswith("Error: [Errno 2] No such file or directory")


def test_cli_interrupted_is_exit_code_130(tmp_path: Path) -> None:
    class Interrupted(FakeCard):
        async def connect(self) -> None:
            raise KeyboardInterrupt

    rc = cli.main(
        ["read", *OVER_BLE, "--spec", str(_spec(tmp_path)), "--output", str(tmp_path / "d.json")],
        ble_factory=card_factory([], Interrupted),
    )

    assert rc == 130


def test_cli_read_from_a_pcsc_reader(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """``--reader`` reads the card from a PC/SC reader of this machine, no BLE involved."""
    spec = _spec(tmp_path)
    dump = tmp_path / "card_dump.json"
    created: list[FakePcscCard] = []
    monkeypatch.setattr(cli, "list_readers", lambda: list(READERS))

    rc = cli.main(
        ["read", "--reader", "ACS", "--spec", str(spec), "--output", str(dump), "--direct"],
        pcsc_factory=pcsc_factory(created, reader=1),
    )

    assert rc == 0
    (pcsc,) = created
    assert pcsc.reader == READERS[1]  # 'ACS' matched by substring
    assert pcsc.connects == 1
    assert not pcsc.is_connected
    (mf,) = json.loads(dump.read_text(encoding="utf-8"))["disk"]
    gsm, _other_df = mf["contents"]
    assert (gsm["id"], gsm["meta"]) == ("7F20", {"name": "DF.GSM"})
    printed = capsys.readouterr().out
    assert "Scanning for BLE" not in printed
    assert f"PC/SC connected ({READERS[1]})" in printed
    # No device to ping and no mode to switch: both quiet.
    assert "Device ping OK." not in printed
    assert "Device set to DIRECT mode." not in printed
    assert f"Wrote 2/3 files to {dump}" in printed


def test_cli_read_asks_which_reader_when_there_are_several(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    created: list[FakePcscCard] = []
    monkeypatch.setattr(cli, "list_readers", lambda: list(READERS))
    answers = iter(["nope", "2"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))

    rc = cli.main(
        ["read", "--reader", "--spec", str(_spec(tmp_path)), "--output", str(tmp_path / "d.json")],
        pcsc_factory=pcsc_factory(created, reader=1),
    )

    assert rc == 0
    (pcsc,) = created
    assert pcsc.reader == READERS[1]  # the second answer, after rejecting 'nope'
    printed = capsys.readouterr().out
    assert "PC/SC readers found:" in printed
    for idx, name in enumerate(READERS, start=1):
        assert f"  {idx}. {name}" in printed
    assert "Please enter a number between 1 and 2." in printed


def test_cli_read_takes_the_only_reader_without_asking(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    created: list[FakePcscCard] = []
    monkeypatch.setattr(cli, "list_readers", lambda: [READERS[0]])
    asked: list[str] = []

    def _ask(*_args: object) -> str:
        asked.append("asked")
        return "1"

    monkeypatch.setattr("builtins.input", _ask)

    rc = cli.main(
        ["read", "--reader", "--spec", str(_spec(tmp_path)), "--output", str(tmp_path / "d.json")],
        pcsc_factory=pcsc_factory(created, reader=0),
    )

    assert rc == 0
    assert asked == []  # one reader: no question
    assert f"PC/SC reader: {READERS[0]}" in capsys.readouterr().out


def test_cli_read_reports_a_reader_it_cannot_match(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "list_readers", lambda: list(READERS))

    rc = cli.main(
        ["read", "--reader", "nonexistent", "--spec", str(_spec(tmp_path)), "--output", "d.json"],
        pcsc_factory=pcsc_factory([]),
    )

    assert rc == 1
    assert capsys.readouterr().err.startswith(
        "Error: No PC/SC reader matches 'nonexistent'; this machine has:"
    )


def test_cli_read_reports_a_machine_without_readers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "list_readers", list)

    rc = cli.main(
        ["read", "--reader", "--spec", str(_spec(tmp_path)), "--output", "d.json"],
        pcsc_factory=pcsc_factory([]),
    )

    assert rc == 1
    assert "Error: No PC/SC reader found on this machine" in capsys.readouterr().err


def test_cli_read_pcsc_without_a_card_is_an_error(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cli, "list_readers", lambda: [READERS[0]])
    factory = pcsc_factory([], reader=0)

    def _no_card(*args: object, **kwargs: object) -> FakePcscCard:
        card = factory(*args, **kwargs)
        card.card_present = False
        return card

    rc = cli.main(
        ["read", "--reader", "--spec", str(_spec(tmp_path)), "--output", "d.json"],
        pcsc_factory=_no_card,
    )

    assert rc == 1
    assert capsys.readouterr().err.startswith("Error: No card in the reader")


def test_cli_defaults(tmp_path: Path) -> None:
    parser = cli.build_parser()
    read = parser.parse_args(["read"])
    # No device is gone for by default: over BLE its name (or address) has to be given.
    assert (read.spec, read.output, read.device_name, read.address) == (
        "read_spec.json",
        "card_dump.json",
        None,
        None,
    )
    assert (
        read.ping,
        read.direct,
        read.pin,
        read.chunk,
        read.max_bytes,
        read.max_records,
        read.reader,
        read.reader_index,
    ) == (True, False, None, 255, 8192, 255, None, None)
    learn = parser.parse_args(["learn", "--swsim-data", "a", "b"])
    assert (learn.swsim_data, learn.out) == (["a", "b"], "read_spec.json")
    with pytest.raises(SystemExit):
        parser.parse_args([])  # a subcommand is required


def test_load_and_save_spec_are_inverse(tmp_path: Path) -> None:
    spec = cli.load_spec(write_json(tmp_path / "usim.json", usim_disk_document()))
    path = tmp_path / "again.json"
    cli.save_spec(spec, path)
    assert cli.load_spec(path).files == spec.files
