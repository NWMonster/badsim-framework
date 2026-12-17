"""Tests for swSIM's disk JSON: learning a file layout from one, and writing a dump as one."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from badsim_framework.card.spec import (
    TYPE_CYCLIC,
    TYPE_LINEAR_FIXED,
    TYPE_TRANSPARENT,
    EfSpec,
    ReadResult,
    spec_from_json,
    spec_to_json,
)
from badsim_framework.card.swsim_disk import (
    SPEC_TO_SWICC_TYPE,
    SWICC_TO_SPEC_TYPE,
    build_disk_json,
    learn_from_swsim_data,
    walk_swsim_disk,
)
from tests.fake_card import TEST_AID, usim_disk_document, write_json


def test_learn_from_swsim_disk(tmp_path: Path) -> None:
    path = write_json(tmp_path / "usim.json", usim_disk_document())
    spec = learn_from_swsim_data([path])

    by_key = {(e.path, e.id): e for e in spec.files}
    iccid = by_key[("3F00", "2FE2")]
    assert iccid.name == "EF.ICCID"
    assert iccid.type == TYPE_TRANSPARENT
    assert iccid.size == 10

    imsi = by_key[("3F00/7F20", "6F07")]
    assert imsi.sid == "07"
    assert imsi.size == 9

    adn = by_key[("3F00/7F20", "6F3A")]
    assert adn.type == TYPE_LINEAR_FIXED
    assert adn.rcrd_size == 4
    assert adn.max_records == 3

    # Same EF under ADF.USIM is a separate entry.
    assert ("ADF:" + TEST_AID, "6F07") in by_key
    assert spec.directories["3F00/7F20"] == {"name": "DF.GSM"}
    assert spec.directories[f"ADF:{TEST_AID}"] == {"name": "ADF.USIM", "aid": TEST_AID}

    # The learned spec is a document like any other: it survives a JSON round trip.
    reparsed = spec_from_json(json.loads(json.dumps(spec_to_json(spec))))
    assert [(e.path, e.id) for e in reparsed.files] == [(e.path, e.id) for e in spec.files]


def test_learn_from_a_directory_merges_the_files_and_skips_duplicates(
    tmp_path: Path,
) -> None:
    data = tmp_path / "data"
    write_json(data / "usim.json", usim_disk_document())
    write_json(
        data / "gsm.json",
        {
            "disk": [
                {
                    "type": "file_mf",
                    "id": "3F00",
                    "contents": [
                        {
                            "meta": {"name": "GSM"},
                            "type": "file_df",
                            "id": "7F20",
                            "contents": [
                                {
                                    "type": "file_ef_transparent",
                                    "id": "6F07",
                                    "contents": {"type": "hex", "contents": "0899"},
                                },
                                {
                                    "meta": {"name": "EF.SST"},
                                    "type": "file_ef_transparent",
                                    "id": "6F3B",
                                    "contents": {"type": "hex", "contents": "00" * 10},
                                },
                            ],
                        },
                        # A DF without an ID cannot be found again: skipped.
                        {
                            "type": "file_df",
                            "id": "",
                            "contents": [{"type": "file_mf", "id": "3F00"}],
                        },
                    ],
                },
                # A DF outside the MF has no path: skipped.
                {"type": "file_df", "id": "5F50", "contents": []},
            ]
        },
    )

    # The files are read in name order: gsm.json first.
    spec = learn_from_swsim_data([data])

    assert [(e.path, e.id) for e in spec.files] == [
        ("3F00/7F20", "6F07"),  # from gsm.json: 2 bytes only
        ("3F00/7F20", "6F3B"),
        ("3F00", "2FE2"),
        # ("3F00/7F20", "6F07") again, from usim.json: a duplicate, skipped
        ("3F00/7F20", "6F3A"),
        (f"ADF:{TEST_AID}", "6F07"),
    ]
    assert (spec.files[0].size, spec.files[1].size) == (2, 10)
    # The directory names of the later file win.
    assert spec.directories["3F00/7F20"] == {"name": "DF.GSM"}


def test_learn_needs_something_to_learn_from(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="No swsim disk JSON files found"):
        learn_from_swsim_data([tmp_path])
    with pytest.raises(FileNotFoundError):
        learn_from_swsim_data([tmp_path / "missing.json"])


def test_ef_type_names_map_both_ways() -> None:
    assert SPEC_TO_SWICC_TYPE == {
        TYPE_TRANSPARENT: "file_ef_transparent",
        TYPE_LINEAR_FIXED: "file_ef_linear-fixed",
        TYPE_CYCLIC: "file_ef_cyclic",
    }
    assert {v: k for k, v in SPEC_TO_SWICC_TYPE.items()} == SWICC_TO_SPEC_TYPE
    # EF types the reader cannot read are ignored rather than guessed at.
    disk = {
        "disk": [
            {"type": "file_mf", "id": "3F00", "contents": [{"type": "file_ef_boot", "id": "2FE2"}]}
        ]
    }
    assert walk_swsim_disk(disk, source="<test>").files == []


def _read_results() -> list[ReadResult]:
    return [
        ReadResult(
            entry=EfSpec(id="2FE2", path="3F00", name="EF.ICCID"),
            ftype=TYPE_TRANSPARENT,
            data=bytes.fromhex("981001234567890123F4"),
        ),
        ReadResult(
            entry=EfSpec(id="6F07", path="3F00/7F20", name="EF.IMSI", sid="07"),
            ftype=TYPE_TRANSPARENT,
            data=bytes.fromhex("089999990000000010"),
        ),
        ReadResult(
            entry=EfSpec(id="6F3A", path="3F00/7F20", name="EF.ADN"),
            ftype=TYPE_LINEAR_FIXED,
            records=[b"\x01\x02\x03\x04", b"\xa0\xa1\xa2\xa3", b"\xff" * 4],
            rec_len=4,
        ),
        ReadResult(
            entry=EfSpec(id="6F07", path=f"ADF:{TEST_AID}", name="EF.IMSI"),
            ftype=TYPE_TRANSPARENT,
            data=bytes.fromhex("089999990000000010"),
        ),
    ]


def test_build_disk_json_structure() -> None:
    spec = spec_from_json(
        {
            "directories": {
                "3F00": {"name": "MF"},
                "3F00/7F20": {"name": "DF.GSM"},
                f"ADF:{TEST_AID}": {"name": "ADF.USIM", "aid": TEST_AID},
            },
            "files": [],
        }
    )

    disk = build_disk_json(_read_results(), spec)

    assert set(disk.keys()) == {"disk"}
    trees = disk["disk"]
    mf = trees[0]
    assert mf["type"] == "file_mf"
    assert mf["id"] == "3F00"
    assert mf["name"] == {"type": "ascii", "contents": "MF"}

    iccid = mf["contents"][0]
    assert iccid["id"] == "2FE2"
    assert iccid["contents"] == {"type": "hex", "contents": "981001234567890123F4"}

    gsm = mf["contents"][1]
    assert (gsm["type"], gsm["id"]) == ("file_df", "7F20")
    # The SFI is kept, as upper-case hex.
    assert gsm["contents"][0]["sid"] == "07"
    adn = gsm["contents"][1]
    assert adn["type"] == "file_ef_linear-fixed"
    assert adn["rcrd_size"] == 4
    assert adn["contents"][0] == {"type": "hex", "contents": "01020304"}

    adf = trees[1]
    assert adf["type"] == "file_adf"
    assert adf["name"] == {"type": "hex", "contents": TEST_AID}
    assert adf["contents"][0]["id"] == "6F07"

    # The dump can be used again as a spec.
    parsed = walk_swsim_disk(disk, source="<dump>")
    assert {(e.path, e.id) for e in parsed.files} >= {
        ("3F00", "2FE2"),
        (f"ADF:{TEST_AID}", "6F07"),
    }


def test_build_disk_json_names_an_adf_by_its_aid_when_the_spec_does_not_know_it() -> None:
    spec = spec_from_json({"files": []})  # knows no directory
    isim_aid = "A0000000871004FFFFFFFF89170000"
    results = [
        ReadResult(entry=EfSpec(id="6F07", path=f"ADF:{TEST_AID}", name="EF.IMSI"), data=b"\x08"),
        ReadResult(entry=EfSpec(id="6F05", path=f"ADF:{isim_aid}", name="EF.IMSI"), data=b"\x08"),
    ]

    usim, other = build_disk_json(results, spec)["disk"]

    # The USIM AID gets its usual name, and any other ADF is named after its RID.
    assert (usim["id"], usim["meta"]) == ("FF01", {"name": "ADF.USIM"})
    assert (other["id"], other["meta"]) == ("FF02", {"name": "ADF.A0000000871004"})
    assert other["name"] == {"type": "hex", "contents": isim_aid}


def test_build_disk_json_keeps_one_node_per_file() -> None:
    def imsi(data: bytes) -> ReadResult:
        return ReadResult(entry=EfSpec(id="6F07", path="3F00/7F20", name="EF.IMSI"), data=data)

    # A result without a path has nowhere to go; a second result for a file replaces the first.
    (mf,) = build_disk_json(
        [imsi(b"\x08"), imsi(b"\x08\x99"), ReadResult(entry=EfSpec(id="6F07", path=""))]
    )["disk"]

    (gsm,) = mf["contents"]
    assert gsm["contents"] == [
        {
            "meta": {"name": "EF.IMSI"},
            "type": "file_ef_transparent",
            "id": "6F07",
            "contents": {"type": "hex", "contents": "0899"},
        }
    ]
