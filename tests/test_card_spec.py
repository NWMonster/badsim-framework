"""Tests for the read spec: its JSON form, and the path elements it is written with."""

from __future__ import annotations

from typing import Any

import pytest

from badsim_framework.card.errors import CardError
from badsim_framework.card.spec import (
    SPEC_VERSION,
    TYPE_CYCLIC,
    TYPE_LINEAR_FIXED,
    TYPE_TRANSPARENT,
    EfSpec,
    ReadResult,
    is_file_id,
    parse_aid_part,
    resolve_dir_name,
    spec_from_json,
    spec_to_json,
)

TEST_AID = "A0000000871002FFFFFFFF8917050000"


def _document() -> dict[str, Any]:
    return {
        "directories": {
            "3F00/7F20": {"name": "DF.GSM"},
            f"ADF:{TEST_AID}": {"name": "ADF.USIM", "aid": TEST_AID},
        },
        "files": [
            {
                "name": "EF.IMSI",
                "path": "3F00/7F20",
                "id": "6F07",
                "type": "transparent",
                "size": 9,
                "sid": "07",
                "read": True,
            },
            {"path": f"ADF:{TEST_AID}", "id": "6F07", "read": False},
            {"path": "3F00/7F20", "id": "6F3A", "type": "linear-fixed", "rcrd_size": 30},
        ],
    }


def test_spec_json_round_trip() -> None:
    spec = spec_from_json(_document())
    assert [(e.path, e.id) for e in spec.files] == [
        ("3F00/7F20", "6F07"),
        (f"ADF:{TEST_AID}", "6F07"),
        ("3F00/7F20", "6F3A"),
    ]
    imsi, usim_imsi, adn = spec.files
    assert (imsi.name, imsi.type, imsi.size, imsi.sid, imsi.read) == (
        "EF.IMSI",
        TYPE_TRANSPARENT,
        9,
        "07",
        True,
    )
    assert (usim_imsi.name, usim_imsi.type, usim_imsi.read) == ("", None, False)
    assert (adn.type, adn.rcrd_size, adn.max_records) == (TYPE_LINEAR_FIXED, 30, None)

    document = spec_to_json(spec)
    assert document["version"] == SPEC_VERSION
    assert document["directories"] == _document()["directories"]
    assert document["files"][0] == _document()["files"][0]
    # The type is always written; hints that were never set are left out, not written as null.
    assert document["files"][1] == {
        "name": "",
        "path": f"ADF:{TEST_AID}",
        "id": "6F07",
        "type": None,
        "read": False,
    }
    assert document["files"][2] == {
        "name": "",
        "path": "3F00/7F20",
        "id": "6F3A",
        "type": "linear-fixed",
        "rcrd_size": 30,
        "read": True,
    }
    assert spec_to_json(spec_from_json(document)) == document


def test_spec_from_json_normalizes_ids_and_tolerates_sloppy_flags() -> None:
    spec = spec_from_json({"files": [{"id": "6f07", "path": "3F00", "read": "no"}]})
    (entry,) = spec.files
    assert entry.id == "6F07"
    # Only an explicit boolean false disables a file.
    assert entry.read is True
    assert spec.directories == {}


def test_spec_from_json_rejects_what_is_not_a_spec() -> None:
    with pytest.raises(ValueError, match="'files' array"):
        spec_from_json({"directories": {}})
    with pytest.raises(ValueError, match="'files' array"):
        spec_from_json({"files": "6F07"})
    with pytest.raises(ValueError, match="'id' and 'path'"):
        spec_from_json({"files": [{"id": "6F07"}]})
    with pytest.raises(ValueError, match="'id' and 'path'"):
        spec_from_json({"files": ["6F07"]})


def test_ef_spec_derives_its_directory_and_display_name() -> None:
    entry = EfSpec(id="6F07", path="/3F00/7F20/")
    assert entry.dir_parts == ["3F00", "7F20"]
    assert entry.display_name == "EF-6F07"
    assert EfSpec(id="6F07", path="3F00", name="EF.IMSI").display_name == "EF.IMSI"


def test_dir_name_falls_back_to_the_id() -> None:
    spec = spec_from_json(_document())
    assert spec.dir_name("3F00/7F20", "7F20") == "DF.GSM"
    assert spec.dir_name("3F00/7F10", "7F10") == "DF-7F10"
    # Known, but without a name of its own.
    spec.directories["3F00"] = {}
    assert spec.dir_name("3F00", "3F00") == "DF-3F00"


def test_read_result_tells_files_apart_by_type() -> None:
    transparent = EfSpec(id="6F07", path="3F00")
    cyclic = EfSpec(id="6F3A", path="3F00", type=TYPE_CYCLIC)
    # The type the card reported wins over the spec's; the spec's wins over the default.
    assert ReadResult(entry=transparent, ftype=TYPE_LINEAR_FIXED).is_record_file
    assert ReadResult(entry=cyclic, ftype=None).is_record_file
    assert not ReadResult(entry=transparent, ftype=None).is_record_file


def test_is_file_id() -> None:
    assert is_file_id("3F00")
    assert is_file_id("6f07")
    assert not is_file_id("3F0")
    assert not is_file_id("3F000")
    assert not is_file_id("MF")
    assert not is_file_id("ADF:A0000000871002")


def test_parse_aid_part() -> None:
    aid = bytes.fromhex(TEST_AID)
    assert parse_aid_part(f"ADF:{TEST_AID}") == aid
    assert parse_aid_part(f"adf:{TEST_AID}") == aid
    assert parse_aid_part(TEST_AID) == aid  # a bare AID
    # A file ID is not an AID, nor is anything that is not even hex.
    assert parse_aid_part("3F00") is None
    assert parse_aid_part("A000000087100") is None
    # "ADF:auto" is not an AID; the reader resolves it before it ever gets here.
    with pytest.raises(CardError, match="Invalid AID"):
        parse_aid_part("ADF:auto")
    with pytest.raises(CardError, match="Invalid AID"):
        parse_aid_part("ADF:NOTHEX")


def test_resolve_dir_name() -> None:
    spec = spec_from_json(_document())
    assert resolve_dir_name("MF", None) == "3F00"
    assert resolve_dir_name("mf", spec) == "3F00"
    # Directory names are matched as written in the spec, with or without its DF./ADF. prefix.
    assert resolve_dir_name("GSM", spec) == "7F20"
    assert resolve_dir_name("DF.GSM", spec) == "7F20"
    assert resolve_dir_name("USIM", spec) == f"ADF:{TEST_AID}"
    # File IDs and AIDs are already what they are; unknown names resolve to nothing.
    assert resolve_dir_name("7F20", spec) is None
    assert resolve_dir_name(f"ADF:{TEST_AID}", spec) is None
    assert resolve_dir_name("ADF:auto", spec) is None
    assert resolve_dir_name("ISIM", spec) is None
    assert resolve_dir_name("GSM", None) is None
