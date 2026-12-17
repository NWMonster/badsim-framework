"""The CAT building under the proactive box: what the builder writes for what was filled in,
byte by byte, and that what it writes reads back as the inspector reads a FETCH's answer."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import cast

import pytest

from badsim_framework.cat import decode_proactive_command
from badsim_framework.cat_build import (
    AUTO,
    COMMANDS,
    build_proactive,
    command_by_id,
    commands_to_json,
)

#: DISPLAY TEXT saying "Hello", as the builder writes it with its defaults: the text in the
#: 8-bit default alphabet, left there until the user clears it.
DISPLAY_TEXT_HELLO = bytes.fromhex("D0 11 81 03 01 21 80 82 02 81 82 8D 06 04 48 65 6C 6C 6F")


def _tlv(command: bytes, tag: int) -> bytes:
    """The value of the comprehension TLV tagged ``tag`` in ``command``, read as pySim reads
    one: the container's length and every other is a byte, or ``81`` and the byte past 127."""
    body = command[3 if command[1] == 0x81 else 2 :]
    at = 0
    while at < len(body):
        length = body[at + 1]
        head = 2
        if length == 0x81:
            length = body[at + 2]
            head = 3
        if body[at] == tag:
            return body[at + head : at + head + length]
        at += head + length
    raise AssertionError(f"no TLV {tag:#04x} in {command.hex()}")


def _details(command: bytes) -> bytes:
    """The command details: the number, the type of command and the qualifier."""
    return _tlv(command, 0x81)


# -- DISPLAY TEXT, the example the builder is asked to reproduce -------------------


def test_display_text_with_its_defaults_is_the_example_byte_for_byte() -> None:
    assert build_proactive("display_text", {"text": "Hello"}) == DISPLAY_TEXT_HELLO
    # What the defaults are, said one by one, builds the same bytes.
    assert (
        build_proactive(
            "display_text",
            {
                "text": "Hello",
                "coding": AUTO,
                "high_priority": False,
                "user_clear": True,
                "command_number": "01",
                "source": "81",
                "destination": "82",
            },
        )
        == DISPLAY_TEXT_HELLO
    )
    # The whole of it: the container around the details, the identities and the text.
    assert DISPLAY_TEXT_HELLO[:2] == b"\xd0\x11"
    assert _details(DISPLAY_TEXT_HELLO) == bytes.fromhex("01 21 80")
    assert _tlv(DISPLAY_TEXT_HELLO, 0x82) == bytes.fromhex("81 82")
    assert _tlv(DISPLAY_TEXT_HELLO, 0x8D) == bytes.fromhex("04 48 65 6C 6C 6F")


@pytest.mark.parametrize(
    ("text", "coding", "coded"),
    [
        ("Hello", 0x00, "00 C8 32 9B FD 06"),  # packed seven bits a character, as an SMS packs it
        ("Hello", 0x04, "04 48 65 6C 6C 6F"),  # the 8-bit default alphabet, a character an octet
        ("Hello", 0x08, "08 00 48 00 65 00 6C 00 6C 00 6F"),  # UCS2
        ("Hello", AUTO, "04 48 65 6C 6C 6F"),  # AUTO takes the default alphabet where it is in it
        ("[", AUTO, "04 1B 3C"),  # the extension table: the escape septet, then its own
        ("€", AUTO, "04 1B 65"),
        ("你好", AUTO, "08 4F 60 59 7D"),  # outside the default alphabet: UCS2 by itself
    ],
)
def test_a_text_is_written_by_its_coding(text: str, coding: int, coded: str) -> None:
    built = build_proactive("display_text", {"text": text, "coding": coding})
    assert _tlv(built, 0x8D) == bytes.fromhex(coded)


def test_a_long_text_takes_the_long_length_forms() -> None:
    """Past 127, a length is ``81`` and the byte: the text string's, and the container's own."""
    built = build_proactive("display_text", {"text": "A" * 130})
    assert built[:3] == bytes.fromhex("D0 81 8F")  # 143 bytes in the container
    assert built[12:15] == bytes.fromhex("8D 81 83")  # the coding scheme and 130 characters
    assert _tlv(built, 0x8D) == b"\x04" + b"A" * 130


def test_what_one_request_cannot_carry_is_not_built() -> None:
    # The command as a whole is past the 255 bytes one request carries: 258 of them.
    with pytest.raises(ValueError, match=r"5..255 bytes \(got 258\)"):
        build_proactive("display_text", {"text": "A" * 242})
    # A data object on its own is past what a length can say.
    with pytest.raises(ValueError, match=r"a data object of 301 bytes"):
        build_proactive("display_text", {"text": "A" * 300})


def test_the_qualifier_is_the_switches_bits_or_what_was_typed() -> None:
    def qualifier(**values: object) -> bytes:
        return _details(build_proactive("display_text", {"text": "Hi", **values}))[2:]

    assert qualifier() == b"\x80"  # normal priority, the user clears it
    assert qualifier(user_clear=False) == b"\x00"
    assert qualifier(user_clear=False, high_priority=True) == b"\x01"
    assert qualifier(high_priority=True) == b"\x81"
    # The qualifier typed in hex stands as typed, whatever the switches say.
    assert qualifier(qualifier="05", high_priority=True) == b"\x05"


def test_the_number_and_the_devices_are_theirs_to_set() -> None:
    built = build_proactive(
        "display_text",
        {"text": "Hi", "command_number": "07", "source": "83", "destination": "02"},
    )
    assert _details(built) == bytes.fromhex("07 21 80")
    assert _tlv(built, 0x82) == bytes.fromhex("83 02")


def test_the_decoration_follows_the_text_in_the_orders_order() -> None:
    """Icon, immediate response, duration, text attribute and frame identifier, each where the
    command lays it out, and each left out while blank or off."""
    everything = build_proactive(
        "display_text",
        {
            "text": "Hi",
            "icon": "01",
            "icon_with_text": False,
            "immediate": True,
            "duration": "05",
            "duration_unit": 0x00,
            "text_attr": "000310F0",
            "frame": "03",
        },
    )
    assert everything == bytes.fromhex(
        "D0 21 "
        "81 03 01 21 80 82 02 81 82 "
        "8D 03 04 48 69 "  # the text
        "9E 02 00 01 "  # the icon, standing in for the text
        "AB 00 "  # the immediate response
        "84 02 00 05 "  # five minutes
        "D0 04 00 03 10 F0 "  # one text formatting item
        "E8 01 03"
    )
    assert build_proactive("display_text", {"text": "Hi", "icon": "01"}) == bytes.fromhex(
        "D0 12 81 03 01 21 80 82 02 81 82 8D 03 04 48 69 9E 02 01 01"
    )
    # The units of a duration: minutes, seconds and tenths of a second.
    tenths = build_proactive("display_text", {"text": "Hi", "duration": "02", "duration_unit": 2})
    assert _tlv(tenths, 0x84) == bytes.fromhex("02 02")


# -- What is wrong with what was filled in ------------------------------------------


@pytest.mark.parametrize(
    ("command_id", "values", "said"),
    [
        ("display_text", {"text": "  "}, "TEXT is needed"),
        ("display_text", {}, "TEXT is needed"),
        ("display_text", {"text": "😀"}, "TEXT: a character of it is outside UCS2"),
        (
            "display_text",
            {"text": "你好", "coding": 0x00},
            "TEXT: '你' is not in the GSM 7-bit alphabet",
        ),
        ("display_text", {"text": "Hi", "coding": 0x7F}, "CODING must be one of its choices"),
        ("display_text", {"text": "Hi", "coding": "04"}, "CODING must be one of its choices"),
        ("display_text", {"text": "Hi", "source": "zz"}, "SRC DEV is not hex: 'zz'"),
        ("display_text", {"text": "Hi", "source": "0"}, "SRC DEV is not hex: '0'"),
        ("display_text", {"text": "Hi", "source": ""}, "SRC DEV is needed"),
        ("display_text", {"text": "Hi", "source": "8182"}, "SRC DEV is one byte, like 81, not 2"),
        ("display_text", {"text": "Hi", "user_clear": "yes"}, "USER CLEAR is on or off"),
        ("display_text", {"text": 5}, "TEXT must be text"),
        ("display_text", {"text": "Hi", "icon": "0300"}, "ICON is one byte, like 81, not 2"),
        (
            "display_text",
            {"text": "Hi", "duration": "00", "duration_unit": 9},
            "DUR UNIT must be one of its choices",
        ),
        ("no_such_command", {}, "Unknown proactive command: 'no_such_command'"),
        ("more_time", [], '"values" must be an object'),
    ],
)
def test_what_a_parameter_will_not_take_is_said_by_its_label(
    command_id: str, values: object, said: str
) -> None:
    # The values go in as a page may send them, well-formed or not; nothing here vouches for them.
    with pytest.raises(ValueError, match=re.escape(said)):
        build_proactive(command_id, cast("Mapping[str, object]", values))


# -- The strings of the other commands ----------------------------------------------


def test_an_ss_string_is_the_type_of_number_then_the_digits_in_bcd() -> None:
    built = build_proactive("send_ss", {"ss": "*123#"})
    assert _tlv(built, 0x89) == bytes.fromhex("91 1A 32 FB")
    typed = build_proactive("send_ss", {"ss": "*123#", "ton_npi": "81"})
    assert _tlv(typed, 0x89) == bytes.fromhex("81 1A 32 FB")
    with pytest.raises(ValueError, match="SS STRING: 'x' is not one of 0-9"):
        build_proactive("send_ss", {"ss": "x"})


def test_a_ussd_string_is_coded_by_its_scheme() -> None:
    """TS 29.002 leaves the string's structure to the scheme, by TS 23.038: ``0F`` is the
    default alphabet, packed; ``08`` is UCS2."""
    packed = build_proactive("send_ussd", {"ussd": "*123#"})
    assert _tlv(packed, 0x8A) == bytes.fromhex("0F AA 98 6C 36 02")
    ucs2 = build_proactive("send_ussd", {"ussd": "你好"})
    assert _tlv(ucs2, 0x8A) == bytes.fromhex("08 4F 60 59 7D")
    with pytest.raises(ValueError, match="USSD: '你' is not in the GSM 7-bit alphabet"):
        build_proactive("send_ussd", {"ussd": "你好", "coding": 0x0F})


def test_a_dtmf_string_is_bcd_as_a_dialling_number_is() -> None:
    assert _tlv(build_proactive("send_dtmf", {"dtmf": "12#"}), 0xAC) == bytes.fromhex("21 FB")
    with pytest.raises(ValueError, match="DTMF: 'x' is not one of 0-9"):
        build_proactive("send_dtmf", {"dtmf": "x"})


def test_an_at_command_is_ascii() -> None:
    assert _tlv(build_proactive("run_at_command", {"at_command": "ATI"}), 0xA8) == b"ATI"
    with pytest.raises(ValueError, match="AT CMD: ASCII only"):
        build_proactive("run_at_command", {"at_command": "ATé"})


# -- SEND SMS: the SMS-SUBMIT -------------------------------------------------------


def test_a_short_message_is_written_as_an_sms_submit() -> None:
    """The receiver behind a digit count and the international type of number, the protocol and
    the coding the text asks for, and the user data behind its length (3GPP TS 23.040)."""
    assert _tlv(build_proactive("send_sms", {"to": "1234", "text": "Hi"}), 0x8B) == bytes.fromhex(
        "01 "  # SMS-SUBMIT, nothing else asked
        "00 "  # the reference
        "04 91 21 43 "  # four digits, an international number, in BCD
        "00 00 "  # the protocol; the GSM 7-bit alphabet, packed
        "02 C8 34"  # two septets: "Hi", packed
    )
    # A leading + is not a digit: it is the international type of number that says it.
    abroad = build_proactive("send_sms", {"to": "+3581234567", "text": "Hi"})
    assert _tlv(abroad, 0x8B) == bytes.fromhex("01 00 0A 91 53 18 32 54 76 00 00 02 C8 34")
    # UCS2: the scheme is 08, and the length counts octets.
    ucs2 = build_proactive("send_sms", {"to": "1234", "text": "你好"})
    assert _tlv(ucs2, 0x8B) == bytes.fromhex("01 00 04 91 21 43 00 08 04 4F 60 59 7D")


def test_a_short_messages_flags_and_its_validity_period() -> None:
    # A relative validity period is one byte behind the coding scheme; its format is 10.
    relative = build_proactive("send_sms", {"to": "1234", "text": "Hi", "validity": "0A"})
    assert _tlv(relative, 0x8B) == bytes.fromhex("11 00 04 91 21 43 00 00 0A 02 C8 34")
    # An absolute one is seven; the format 11.  The report, the header and the reply path are
    # bits of the first octet.
    absolute = build_proactive(
        "send_sms",
        {
            "to": "1234",
            "text": "Hi",
            "srr": True,
            "udhi": True,
            "reply_path": True,
            "validity": "20 60 10 00 00 00 00",
        },
    )
    assert _tlv(absolute, 0x8B) == bytes.fromhex(
        "F9 00 04 91 21 43 00 00 20 60 10 00 00 00 00 02 C8 34"
    )
    with pytest.raises(ValueError, match="TP-VP is one byte"):
        build_proactive("send_sms", {"to": "1234", "text": "Hi", "validity": "01 02"})


def test_a_short_messages_user_data_as_typed_and_its_service_centre() -> None:
    """The user data typed as hex stands as it is, behind the 8-bit scheme and its length in
    octets; the service centre is an Address before the TPDU: the type of number, then BCD."""
    built = build_proactive(
        "send_sms", {"to": "1234", "ud": "01 02", "udhi": True, "smsc": "91 53 18 21 43 65 F7"}
    )
    assert _tlv(built, 0x86) == bytes.fromhex("91 53 18 21 43 65 F7")
    assert _tlv(built, 0x8B) == bytes.fromhex("41 00 04 91 21 43 00 04 02 01 02")
    # The packing qualifier is no switch here: the qualifier stays as the switches leave it.
    assert _details(build_proactive("send_sms", {"to": "1", "text": "Hi"}))[-1:] == b"\x00"
    with pytest.raises(ValueError, match="TEXT is needed"):
        build_proactive("send_sms", {"to": "1234"})
    with pytest.raises(ValueError, match="an SMS carries at most 140 bytes"):
        build_proactive("send_sms", {"to": "1234", "text": "A" * 161})
    with pytest.raises(ValueError, match="TO: a number is digits"):
        build_proactive("send_sms", {"to": "x", "text": "Hi"})


# -- The rest of the catalog --------------------------------------------------------


def test_provide_local_information_is_its_qualifier_alone() -> None:
    imei = build_proactive("provide_local_information", {"information": 0x01})
    assert imei == bytes.fromhex("D0 09 81 03 01 26 01 82 02 81 82")
    # Left alone, it asks for the location.
    assert _details(build_proactive("provide_local_information"))[-1:] == b"\x00"


def test_launch_browser_lists_its_data_objects_as_the_command_lays_them_out() -> None:
    built = build_proactive(
        "launch_browser",
        {
            "url": "http://example.com",
            "mode": 0x03,
            "browser": 0x02,
            "bearers": "00 01 03",
            "prov_file": "3F 00 7F 10 6F 52",
            "network": "internet",
            "gateway": "1.2.3.4",
            "alpha": "Go",
        },
    )
    assert built == bytes.fromhex(
        "D0 46 "
        "81 03 01 15 03 82 02 81 82 "  # close what is running, then launch
        "B0 01 02 "  # the HTML browser
        "B1 12 68 74 74 70 3A 2F 2F 65 78 61 6D 70 6C 65 2E 63 6F 6D "
        "B2 03 00 01 03 "  # a short message, circuit switched data, then packet switched
        "B3 06 3F 00 7F 10 6F 52 "
        "C7 09 08 69 6E 74 65 72 6E 65 74 "  # the APN: a label behind its length
        "8D 08 04 31 2E 32 2E 33 2E 34 "  # the gateway
        "85 02 47 6F"
    )
    # Only the URL is needed: the rest is left out while blank.
    assert build_proactive("launch_browser", {"url": "x"}) == bytes.fromhex(
        "D0 0C 81 03 01 15 00 82 02 81 82 B1 01 78"
    )
    with pytest.raises(ValueError, match=r"NETWORK: labels of 1\.\.255"):
        build_proactive("launch_browser", {"url": "x", "network": "a..b"})


def test_play_tone_get_inkey_and_get_input_carry_their_own_data_objects() -> None:
    assert build_proactive("play_tone") == bytes.fromhex(
        "D0 0C 81 03 01 20 00 82 02 81 82 8E 01 10"
    )
    tone = build_proactive("play_tone", {"tone": 0x01, "vibrate": True, "duration": "02"})
    assert _details(tone)[2:] == b"\x01"
    assert _tlv(tone, 0x8E) == b"\x01"
    assert _tlv(tone, 0x84) == bytes.fromhex("01 02")  # two seconds

    inkey = build_proactive("get_inkey", {"text": "OK?", "yes_no": True, "help": True})
    assert _details(inkey) == bytes.fromhex("01 22 84")  # a yes or a no, with help at hand
    assert _tlv(inkey, 0x8D) == bytes.fromhex("04 4F 4B 3F")

    answer = build_proactive(
        "get_input", {"text": "PIN?", "default_text": "Hi", "min_len": "04", "max_len": "08"}
    )
    assert answer == bytes.fromhex(
        "D0 19 "
        "81 03 01 23 00 82 02 81 82 "  # unpacked, shown, no help
        "8D 05 04 50 49 4E 3F "
        "91 02 04 08 "  # four to eight characters
        "97 03 04 48 69"
    )
    packed = build_proactive("get_input", {"text": "PIN?", "hidden": True, "packed": True})
    assert _details(packed) == bytes.fromhex("01 23 14")  # bits 3 and 4: hidden, packed


def test_more_time_and_the_idle_mode_text() -> None:
    assert build_proactive("more_time") == bytes.fromhex("D0 09 81 03 01 02 00 82 02 81 82")
    assert build_proactive("set_up_idle_mode_text", {"text": "Hi"}) == bytes.fromhex(
        "D0 0E 81 03 01 28 00 82 02 81 82 8D 03 04 48 69"
    )


# -- The bearer independent protocol ------------------------------------------------


def test_open_channel_lists_its_data_objects_as_the_command_lays_them_out() -> None:
    """OPEN CHANNEL as pySim's own BIP relay has a terminal open one: the default bearer, the
    buffer, the address, and the transport level with its port."""
    built = build_proactive(
        "open_channel",
        {
            "buffer": "02 00",
            "network": "internet",
            "dest_addr": "21 C0 A8 01 0A",
            "transport": 0x02,
            "port": "1F 90",
            "alpha": "Go",
            "immediate": True,
        },
    )
    assert built == bytes.fromhex(
        "D0 2B "
        "81 03 01 40 01 82 02 81 82 "  # the link at once; the UICC to the terminal
        "85 02 47 6F "
        "B5 01 03 "  # the default bearer, which has no parameters
        "B9 02 02 00 "  # 512 bytes of buffer
        "C7 09 08 69 6E 74 65 72 6E 65 74 "  # the APN: a label behind its length
        "BE 05 21 C0 A8 01 0A "  # IPv4, 192.168.1.10
        "BC 03 02 1F 90"  # TCP, the UICC a client of somewhere remote; port 8080
    )
    # The bearer description is the one data object always there: the rest is left out
    # while blank, the link made on demand.
    assert build_proactive("open_channel") == bytes.fromhex(
        "D0 0C 81 03 01 40 00 82 02 81 82 B5 01 03"
    )

    # The qualifier is three switches: the link at once, made again when dropped, and in the
    # background.
    def qualifier(**values: object) -> bytes:
        return _details(build_proactive("open_channel", values))[2:]

    assert qualifier() == b"\x00"
    assert qualifier(immediate=True) == b"\x01"
    assert qualifier(auto_reconn=True) == b"\x02"
    assert qualifier(background=True) == b"\x04"
    assert qualifier(immediate=True, auto_reconn=True, background=True) == b"\x07"

    # Another bearer carries its parameters, an IPv6 address its sixteen bytes, and UDP is
    # the other transport the RUN panel offers.
    packet = build_proactive(
        "open_channel",
        {
            "bearer": 0x02,
            "bearer_par": "05",
            "dest_addr": "57 20 01 0D B8 00 00 00 00 00 00 00 00 00 00 01",
            "transport": 0x01,
            "port": "1F 90",
        },
    )
    assert packet[11:] == bytes.fromhex(
        "B5 02 02 05 "  # GPRS, UTRAN or E-UTRAN, and a byte of its parameters
        "BE 10 57 20 01 0D B8 00 00 00 00 00 00 00 00 00 00 01 "
        "BC 03 01 1F 90"
    )
    assert _tlv(
        build_proactive("open_channel", {"bearer": 0x01, "bearer_par": "00 00 00 00"}), 0xB5
    ) == bytes.fromhex("01 00 00 00 00")

    # A port left blank leaves the transport level out altogether, whatever the transport: an
    # object without its port is not one pySim reads.
    assert b"\xbc" not in build_proactive("open_channel", {"transport": 0x03})
    assert build_proactive("open_channel", {"transport": 0x06, "port": "1F 90"}).endswith(
        bytes.fromhex("BC 03 06 1F 90")
    )

    with pytest.raises(ValueError, match=re.escape("BUFFER is 2 bytes, like 02 00, not 1 of them")):
        build_proactive("open_channel", {"buffer": "02"})
    with pytest.raises(ValueError, match=re.escape("PORT is 2 bytes, like 1F 90, not 3 of them")):
        build_proactive("open_channel", {"port": "1F 90 00"})
    with pytest.raises(ValueError, match="BEARER must be one of its choices"):
        build_proactive("open_channel", {"bearer": 0x09})
    with pytest.raises(ValueError, match="TRANSPORT must be one of its choices"):
        build_proactive("open_channel", {"transport": 0x09})
    with pytest.raises(ValueError, match="BEARER PAR is not hex"):
        build_proactive("open_channel", {"bearer_par": "zz"})


def test_the_commands_on_an_open_channel_address_it_as_a_device() -> None:
    """CLOSE CHANNEL, SEND DATA and RECEIVE DATA go to the channel they name — device ``20+n``,
    where the rest go to the terminal — and GET CHANNEL STATUS to whoever is asked."""
    assert build_proactive("close_channel", {"channel": 0x21}) == bytes.fromhex(
        "D0 09 81 03 01 41 00 82 02 81 21"
    )
    assert _details(build_proactive("close_channel", {"channel": 0x24, "same_network": True})) == (
        bytes.fromhex("01 41 01")
    )
    assert build_proactive(
        "send_data", {"channel": 0x21, "data": "48 65 6C 6C 6F"}
    ) == bytes.fromhex(
        "D0 10 81 03 01 43 01 82 02 81 21 B6 05 48 65 6C 6C 6F"  # sent at once, by default
    )
    assert _details(
        build_proactive("send_data", {"channel": 0x21, "data": "01", "immediate": False})
    ) == (bytes.fromhex("01 43 00"))
    assert build_proactive("receive_data", {"channel": 0x27}) == bytes.fromhex(
        "D0 0C 81 03 01 42 00 82 02 81 27 B7 01 FF"
    )
    assert build_proactive("get_channel_status") == bytes.fromhex(
        "D0 09 81 03 01 44 00 82 02 81 82"
    )

    # The channel is one of the seven, not the terminal or a device of another kind.
    with pytest.raises(ValueError, match="CHANNEL must be one of its choices"):
        build_proactive("close_channel", {"channel": 0x82})
    with pytest.raises(ValueError, match="DATA is needed"):
        build_proactive("send_data", {"channel": 0x21})
    with pytest.raises(ValueError, match=re.escape("DATA is not hex: 'zz'")):
        build_proactive("send_data", {"channel": 0x21, "data": "zz"})


# -- The catalog, as the views read it ----------------------------------------------


def test_the_catalog_reads_as_json_and_its_forms_hold_their_defaults() -> None:
    catalog = commands_to_json()
    assert json.dumps(catalog)
    assert [command["id"] for command in catalog][:6] == [
        "display_text",
        "run_at_command",
        "send_ss",
        "send_sms",
        "provide_local_information",
        "launch_browser",
    ]
    assert command_by_id("send_sms") is COMMANDS[3]
    assert command_by_id("no_such_command") is None
    # The BIP commands come last, a session's order: open, close, receive, send, and ask.
    assert [command["id"] for command in catalog][-5:] == [
        "open_channel",
        "close_channel",
        "receive_data",
        "send_data",
        "get_channel_status",
    ]
    for spec in COMMANDS:
        names = [param.name for param in spec.params]
        assert len(names) == len(set(names))  # a parameter is one field, by its name
        # The TUI's label column is twelve cells: the name, then a space.
        assert all(len(param.label) <= 11 for param in spec.params), spec.id
        # What a form holds untouched builds, wherever nothing is left to be typed.
        if not any(param.required and not param.default for param in spec.params):
            assert build_proactive(spec.id)


@pytest.mark.parametrize(
    ("command_id", "values", "name"),
    [
        ("display_text", {"text": "Hello"}, "DISPLAY TEXT"),
        (
            "display_text",
            {
                "text": "Hi",
                "icon": "01",
                "immediate": True,
                "duration": "05",
                "text_attr": "00 03 10 F0",
                "frame": "03",
            },
            "DISPLAY TEXT",
        ),
        ("run_at_command", {"at_command": "ATI", "alpha": "Ask"}, "RUN AT COMMAND"),
        ("send_ss", {"ss": "*123#"}, "SEND SS"),
        ("send_sms", {"to": "1234", "text": "Hi", "alpha": "Send"}, "SEND SHORT MESSAGE"),
        ("provide_local_information", {"information": 0x03}, "PROVIDE LOCAL INFO"),
        (
            "launch_browser",
            {"url": "http://example.com", "network": "internet"},
            "LAUNCH BROWSER",
        ),
        ("more_time", None, "MORE TIME"),
        ("play_tone", {"tone": 0x08, "duration": "01"}, "PLAY TONE"),
        ("get_inkey", {"text": "OK?"}, "GET INKEY"),
        ("get_input", {"text": "PIN?", "default_text": "Hi"}, "GET INPUT"),
        ("send_ussd", {"ussd": "*123#"}, "SEND USSD"),
        ("send_dtmf", {"dtmf": "12"}, "SEND DTMF"),
        ("set_up_idle_mode_text", {"text": "Hi"}, "SET UP IDLE MODE TEXT"),
        (
            "open_channel",
            {
                "buffer": "02 00",
                "network": "internet",
                "dest_addr": "21 C0 A8 01 0A",
                "transport": 0x02,
                "port": "1F 90",
            },
            "OPEN CHANNEL",
        ),
        ("close_channel", {"channel": 0x21}, "CLOSE CHANNEL"),
        ("receive_data", {"channel": 0x21}, "RECEIVE DATA"),
        ("send_data", {"channel": 0x21, "data": "48 65 6C 6C 6F"}, "SEND DATA"),
        ("get_channel_status", None, "GET CHANNEL STATUS"),
    ],
)
def test_what_is_built_reads_back_under_the_box(
    command_id: str, values: dict[str, object] | None, name: str
) -> None:
    """pySim reads what the builder wrote, as the inspector reads a FETCH's answer: the command
    by its name, and nothing it could not make out."""
    said = decode_proactive_command(build_proactive(command_id, values))
    assert said is not None
    assert (said.name, said.note) == (name, "")
    assert said.fields
