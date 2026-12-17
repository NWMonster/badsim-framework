"""The CAT decoding the inspector shows: pySim's parsers at work on a FETCH's answer and on
a TERMINAL RESPONSE, the two ways the answer arrives, and what the views make of the reading."""

from __future__ import annotations

import json

import pytest

import badsim_framework.cat as cat
from badsim_framework.cat import (
    decode_proactive_command,
    decode_terminal_response,
    is_fetch,
    is_terminal_response,
)
from badsim_framework.cat_build import build_proactive
from badsim_framework.events import Peer, TrafficKind
from badsim_framework.fileinfo import Field
from badsim_framework.tui.widgets.inspector import InspectorPanel
from badsim_framework.web.state import apdu_to_json
from tests.fakes import apdu_record

#: DISPLAY TEXT with its text string, as a card's FETCH answer carries it: the ``D0``
#: BER-TLV container, command details, device identities, the text in an 8-bit alphabet.
DISPLAY_TEXT = bytes.fromhex("D0118103012100820202828D060448656C6C6F")

#: MORE TIME bare, as the hijack arms it: command details and device identities, no
#: container.  Wrapped, it is what a card's FETCH answer of the same command carries.
MORE_TIME_BARE = bytes.fromhex("810301020082020282")
MORE_TIME_WRAPPED = bytes.fromhex("D009810301020082020282")

#: The TERMINAL RESPONSE a reader gives a MORE TIME it performed: the command details
#: echoed, the identities swapped, and a result of performed successfully.
TERMINAL_RESPONSE = bytes.fromhex("810301020082028281830100")


def _field(fields: tuple[Field, ...], name: str) -> Field:
    """One field of a decoding, by its name."""
    return next(field for field in fields if field.name == name)


# -- What is a FETCH and what is a TERMINAL RESPONSE -----------------------------


def test_a_fetch_is_known_by_its_ins_whatever_cla_but_the_local_one() -> None:
    assert is_fetch(bytes.fromhex("8012000017")) is True  # UICC (ETSI TS 102 223)
    assert is_fetch(bytes.fromhex("A012000017")) is True  # GSM 11.14
    assert is_fetch(bytes.fromhex("0112000017")) is True  # logical channel 1
    assert is_fetch(bytes.fromhex("F012000000")) is False  # the hijack's own local command
    assert is_fetch(bytes.fromhex("801000001E")) is False  # TERMINAL PROFILE
    assert is_fetch(bytes.fromhex("801400000B")) is False  # TERMINAL RESPONSE
    assert is_fetch(b"\x80") is False


def test_a_terminal_response_is_known_by_its_ins_whatever_cla_but_the_local_one() -> None:
    assert is_terminal_response(bytes.fromhex("801400000B")) is True
    assert is_terminal_response(bytes.fromhex("A01400000B")) is True
    assert is_terminal_response(bytes.fromhex("F014000000")) is False
    assert is_terminal_response(bytes.fromhex("8012000017")) is False
    assert is_terminal_response(b"\x80") is False


# -- What pySim reads of the bytes -----------------------------------------------


def test_a_fetch_answer_reads_as_its_command_and_its_fields() -> None:
    said = decode_proactive_command(DISPLAY_TEXT)
    assert said is not None
    assert said.name == "DISPLAY TEXT"
    assert said.note == ""
    container = said.fields[0]
    assert container.name == "display_text"
    assert tuple(child.name for child in container.children) == (
        "command_details",
        "device_identities",
        "text_string",
    )
    details = _field(container.children, "command_details")
    assert _field(details.children, "type_of_command").value == "display_text"
    text = _field(container.children, "text_string")
    assert _field(text.children, "text_string").value == "48656c6c6f"  # "Hello", as hex


def test_a_hijacked_command_reads_the_same_bare_as_wrapped() -> None:
    bare = decode_proactive_command(MORE_TIME_BARE)
    wrapped = decode_proactive_command(MORE_TIME_WRAPPED)
    assert bare is not None
    assert wrapped is not None
    assert bare.name == wrapped.name == "MORE TIME"
    assert bare.fields[0].name == wrapped.fields[0].name == "more_time"


def test_a_url_and_a_text_attribute_are_read_though_pysim_reads_neither() -> None:
    """pySim as installed reads no URL — every LAUNCH BROWSER fails on the call its class is
    built on — and no text attribute at all.  Both are mended to be read: the URL as its text,
    the attribute as its formatting items, so that what the builder writes reads back whole."""
    launched = decode_proactive_command(build_proactive("launch_browser", {"url": "http://x.y"}))
    assert launched is not None
    assert (launched.name, launched.note) == ("LAUNCH BROWSER", "")
    assert _field(launched.fields[0].children, "url").value == "http://x.y"

    decorated = decode_proactive_command(
        build_proactive(
            "display_text", {"text": "Hi", "icon": "01", "text_attr": "00 03 10 F0 00 05 20 0F"}
        )
    )
    assert decorated is not None
    assert (decorated.name, decorated.note) == ("DISPLAY TEXT", "")
    attribute = _field(decorated.fields[0].children, "text_attribute")
    first, second = attribute.children
    assert (first.name, second.name) == ("item_1", "item_2")
    assert {leaf.name: leaf.value for leaf in first.children} == {
        "position": 0,
        "length": 3,
        "mode": 0x10,
        "colour": 0xF0,
    }


def test_a_terminal_response_reads_as_the_details_the_identities_and_the_result() -> None:
    said = decode_terminal_response(TERMINAL_RESPONSE)
    assert said is not None
    assert said.name == "MORE TIME"
    assert tuple(field.name for field in said.fields) == (
        "command_details",
        "device_identities",
        "result",
    )
    result = _field(said.fields, "result")
    assert _field(result.children, "general_result").value == "performed_successfully"


def test_bytes_that_are_not_as_the_spec_lays_them_out_are_said_so() -> None:
    said = decode_proactive_command(bytes.fromhex("00FF01"))
    assert said is not None
    assert said.name == ""
    assert said.fields == ()
    assert "pySim could not read it" in said.note


def test_nothing_is_read_of_nothing() -> None:
    assert decode_proactive_command(b"") is None
    assert decode_terminal_response(b"") is None


def test_without_pysim_the_hex_speaks_alone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cat, "_parsers", None)
    assert decode_proactive_command(DISPLAY_TEXT) is None
    assert decode_terminal_response(TERMINAL_RESPONSE) is None


# -- What the views make of the reading ------------------------------------------


def test_a_page_gets_the_command_its_name_and_its_fields() -> None:
    fetch = apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "8012000017",
        resp_data=DISPLAY_TEXT.hex(),
        sw="9000",
    )
    data = apdu_to_json(fetch)
    assert data["proactive"]["name"] == "DISPLAY TEXT"
    assert data["proactive"]["fields"][0]["name"] == "display_text"
    assert json.dumps(data)  # the whole record reads as JSON, bytes and all


def test_a_page_gets_the_terminal_response_its_fields_too() -> None:
    response = apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "801400000C",
        cmd_data=TERMINAL_RESPONSE.hex(),
        sw="9000",
    )
    data = apdu_to_json(response)
    assert data["terminal_response"]["name"] == "MORE TIME"
    assert data["terminal_response"]["fields"][2]["name"] == "result"
    assert json.dumps(data)


def test_no_page_keys_for_an_exchange_that_carries_neither() -> None:
    select = apdu_record(TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00A4040002", sw="6A82")
    data = apdu_to_json(select)
    assert "proactive" not in data
    assert "terminal_response" not in data


def test_the_tui_lists_the_command_under_the_fetched_bytes() -> None:
    fetch = apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "8012000017",
        resp_data=DISPLAY_TEXT.hex(),
        sw="9000",
    )
    t = InspectorPanel._render_record(fetch, None)
    assert "PROACTIVE COMMAND (DISPLAY TEXT)" in t.plain
    assert "display_text" in t.plain
    assert "48656c6c6f" in t.plain


def test_the_tui_lists_the_terminal_response_under_the_answered_bytes() -> None:
    response = apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "801400000C",
        cmd_data=TERMINAL_RESPONSE.hex(),
        sw="9000",
    )
    t = InspectorPanel._render_record(response, None)
    assert "TERMINAL RESPONSE (MORE TIME)" in t.plain
    assert "performed_successfully" in t.plain
