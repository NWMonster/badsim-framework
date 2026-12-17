"""Tests for the ETSI TS 102 223 TERMINAL PROFILE bitmap decoder."""

from __future__ import annotations

from badsim_framework.terminal_profile import (
    _BYTE_SPECS,
    _CLASS_SPECS,
    _EVENT_BITS,
    _PROACTIVE_BITS,
    _BitSpec,
    _FieldSpec,
    decode_terminal_profile,
    is_terminal_profile,
    summarize_terminal_profile,
    terminal_profile_to_json,
)

#: The classes a profile speaks of, by letter, in the order they are listed: those the table
#: names — never f, p, v, w or y, which it does not.
_CLASS_LETTERS = "a b c d e g h i j k l m n o q r s t u x z aa ac ad af ag ah ai al am"

#: A Motorola XT1642, the worked example of the terminal profile database
#: (terminal-profile.tsaitgaist.info), which decodes it as supporting classes ``e``, ``l`` and
#: ``m``, and class ``ac`` partly.
_XT1642 = bytes.fromhex("FFFFFFFF7F9F00DFFF00001FE2000000C3FB000706116800710000000018")


def _support(data: bytes) -> dict[str, str]:
    """The classes of a profile's bitmap by name, each as the word shown for it."""
    profile = decode_terminal_profile(data)
    return {profile_class.name: profile_class.support.value for profile_class in profile.classes}


def test_byte_specs_cover_every_bit_1_to_8_without_overlap_or_gap() -> None:
    """Every byte 1..39 in the spec table partitions bits b1..b8 (0xFF) cleanly."""
    assert len(_BYTE_SPECS) == 39
    for idx, spec in enumerate(_BYTE_SPECS, start=1):
        seen = 0
        for field in spec.fields:
            if isinstance(field, _BitSpec):
                assert 1 <= field.bit <= 8, f"Byte {idx}: bad bit {field.bit}"
                mask = 1 << (field.bit - 1)
            else:
                assert isinstance(field, _FieldSpec)
                assert 1 <= field.low_bit <= field.high_bit <= 8, f"Byte {idx}: bad range"
                mask = ((1 << (field.high_bit - field.low_bit + 1)) - 1) << (field.low_bit - 1)
            assert (seen & mask) == 0, f"Byte {idx}: overlapping mask 0x{mask:02X}"
            seen |= mask
        assert seen == 0xFF, f"Byte {idx}: incomplete coverage 0x{seen:02X}"


def test_is_terminal_profile_recognizes_standard_clas_and_rejects_local() -> None:
    assert is_terminal_profile(bytes.fromhex("801000001E")) is True  # USIM (ETSI TS 102 221)
    assert is_terminal_profile(bytes.fromhex("A010000014")) is True  # GSM 11.14
    assert is_terminal_profile(bytes.fromhex("811000001E")) is True  # logical channel 1
    assert is_terminal_profile(bytes.fromhex("C01000001E")) is True  # extended logical channel
    assert is_terminal_profile(bytes.fromhex("F010000000")) is False  # local maintenance CLA
    assert is_terminal_profile(bytes.fromhex("8012000010")) is False  # FETCH
    assert is_terminal_profile(bytes.fromhex("00A4040002")) is False  # SELECT
    assert is_terminal_profile(b"\x80") is False
    assert is_terminal_profile(b"") is False


def test_decode_empty_and_all_zero_profiles() -> None:
    empty = decode_terminal_profile(b"")
    assert (empty.length, empty.bytes, empty.feature_count, empty.rfu_count) == (0, (), 0, 0)

    zeros = decode_terminal_profile(bytes(20))
    assert (zeros.length, zeros.bytes, zeros.feature_count, zeros.rfu_count) == (20, (), 0, 0)


def test_decode_boolean_flags_and_multibit_numeric_fields() -> None:
    # A 39-byte profile exercising boolean flags, multi-bit numeric fields, RFU, and 5G bytes:
    # Byte  1: 0x0B -> b1 Profile download, b2 SMS-PP, b4 Menu selection
    # Byte  3: 0x81 -> b1 DISPLAY TEXT, b8 REFRESH
    # Byte 11: 0x02 -> 2 soft keys
    # Byte 13: 0xE2 -> b2 GPRS + b6-b8 7 channels supported
    # Byte 14: 0xD6 -> b1-b5 22 chars down, b7 No keypad, b8 Screen Sizing Parameters
    # Byte 15: 0xD0 -> b1-b7 80 chars across, b8 Variable size fonts
    # Byte 16: 0x43 -> b1 Display resize, b2 Text wrapping, b6-b8 width reduction = 2
    # Byte 19: 0x05 -> b1-b4 Protocol Version support 5
    # Byte 20: 0xAB -> b1-b8 3GPP2 CCAT reserved 0xAB
    # Byte 24: 0x03 -> b1-b4 max frames = 3
    # Byte 36: 0x8B -> b1 PDU conn, b2 NG-RAN reject, b4 Slice info, b8 Slices status change
    # Byte 39: 0x01 -> b1 NG-RAN / Satellite NG-RAN Timing Advance
    raw = bytearray(39)
    raw[0] = 0x0B
    raw[2] = 0x81
    raw[10] = 0x02
    raw[12] = 0xE2
    raw[13] = 0xD6
    raw[14] = 0xD0
    raw[15] = 0x43
    raw[18] = 0x05
    raw[19] = 0xAB
    raw[23] = 0x03
    raw[35] = 0x8B
    raw[38] = 0x01

    profile = decode_terminal_profile(bytes(raw))
    assert profile.length == 39
    assert profile.rfu_count == 0
    by_num = {entry.byte_num: entry for entry in profile.bytes}
    assert list(by_num) == [1, 3, 11, 13, 14, 15, 16, 19, 20, 24, 36, 39]

    assert [(i.bits, i.name) for i in by_num[1].items] == [
        ("b1", "Profile download"),
        ("b2", "3GPP: SMS-PP data download"),
        ("b4", "Menu selection"),
    ]
    assert [(i.bits, i.name) for i in by_num[3].items] == [
        ("b1", "DISPLAY TEXT"),
        ("b8", "REFRESH"),
    ]

    assert [(i.bits, i.name, i.formatted_value) for i in by_num[11].items] == [
        ("b1-b8", "Maximum number of soft keys available", "2"),
    ]
    assert [(i.bits, i.name, i.formatted_value) for i in by_num[13].items] == [
        ("b2", "GPRS", None),
        ("b6-b8", "Number of channels supported by terminal", "7"),
    ]
    assert [(i.bits, i.name, i.formatted_value) for i in by_num[14].items] == [
        ("b1-b5", "Number of characters supported down the terminal display", "22"),
        ("b7", "No keypad available", None),
        ("b8", "Screen Sizing Parameters supported", None),
    ]
    assert [(i.bits, i.name, i.formatted_value) for i in by_num[15].items] == [
        ("b1-b7", "Number of characters supported across the terminal display", "80"),
        ("b8", "Variable size fonts", None),
    ]
    assert [(i.bits, i.name, i.formatted_value) for i in by_num[16].items] == [
        ("b1", "Display can be resized", None),
        ("b2", "Text Wrapping supported", None),
        ("b6-b8", "Width reduction when in a menu", "2"),
    ]
    assert [(i.bits, i.name, i.formatted_value) for i in by_num[19].items] == [
        ("b1-b4", "Protocol Version support", "5")
    ]
    assert [(i.bits, i.formatted_value) for i in by_num[20].items] == [("b1-b8", "0xAB")]
    assert [(i.bits, i.name, i.formatted_value) for i in by_num[24].items] == [
        (
            "b1-b4",
            "Maximum number of frames supported (including frames created in existing frames)",
            "3",
        )
    ]
    assert [i.bits for i in by_num[36].items] == ["b1", "b2", "b4", "b8"]
    assert by_num[39].items[0].bits == "b1"
    assert "NG-RAN" in by_num[39].items[0].name


def test_wording_is_the_tables_own() -> None:
    """Titles and descriptions are ETSI TS 102 223 V18.2.0 §5.2 as ``terminal_profile.rb``
    transcribes it, its own spelling kept: the stray bracket, the dropped letter, the dash."""
    category = {idx: spec.category for idx, spec in enumerate(_BYTE_SPECS, start=1)}
    assert category[6] == "Event driven information extensions (for class a)"
    assert category[7] == "Multiple card proactive commands (for class a) (Proactive UICC)"
    assert (
        category[12]
        == "Bearer Independent protocol proactive commands (for class e) (Proactive UICC)"
    )
    assert category[17] == (
        "Bearer independent protocol supported transport interface/bearers (for class e)"
    )
    assert category[19] == "reserved for TIA/EIA-136-270 facilities"
    assert category[20] == "reserved for 3GPP2 C.S0035-B CCAT"
    assert category[21] == "Extended Launch Browser Capability (for class ac)"
    assert category[24] == "(for class i)"
    # The table leaves these untitled; what they say here is this module's own.
    assert category[22] == "Proactive UICC / Multimedia"
    assert category[38] == "Reserved for 3GPP"

    raw = bytearray(39)
    for index in (21, 24, 25, 31, 32, 33, 34, 35, 36):  # (0-based) Bytes 22, 25, 26, 32..37
        raw[index] = 0xFF
    by_num = {entry.byte_num: entry for entry in decode_terminal_profile(bytes(raw)).bytes}
    names = {
        entry.byte_num: {item.bits: item.name for item in entry.items} for entry in by_num.values()
    }
    assert names[22]["b2"] == (
        "Proactive UICC: PROVIDE LOCAL INFORMATION (battery state), (i.e. class g is supported)"
    )
    assert names[25]["b7"] == "3GPP: E-UTRAN support in Event Network Rejection)"
    assert names[26]["b1"] == "Event : CSG Cell Selection (if class q is supported"
    assert names[32]["b2"] == "Support of PROVIDE LOCALINFORMATION, H(e)NB IP address"
    assert names[32]["b6"] == (
        "Proactive UICC: Security for Profile Container, Envelope Container, "
        'COMMAND CONTAINER and ENCAPSULATED SESSION CONTROL (if classes \\"u\\" and \\"x\\" '
        "are supported)"
    )
    assert names[35]["b2"] == "Data Connection Status Change Event support – PDP Connection"
    assert (
        names[36]["b3"]
        == 'Non-IP Data Delivery support (if class "e" and class "ai" are supported)'
    )
    assert names[37]["b2"] == (
        "upport of Extended information for PLI (Location Information), "
        "Event: Location Status, Event: Network Rejection"
    )


def test_decode_flags_rfu_deprecated_and_extension_bytes_beyond_39() -> None:
    raw = bytearray(40)
    raw[6] = 0x20  # Byte 7 b6: RFU
    raw[10] = 0xFF  # Byte 11 0xFF: reserved for future use
    raw[33] = 0x81  # Byte 34 b1 (URI SMS) + b8 (Deprecated)
    raw[39] = 0x05  # Byte 40 (beyond Byte 39): b1 and b3

    profile = decode_terminal_profile(bytes(raw))
    assert profile.length == 40
    assert profile.feature_count == 1  # only Byte 34 b1
    assert profile.rfu_count == 5  # Byte 7 b6 + Byte 11 0xFF + Byte 34 b8 + Byte 40 b1, b3

    by_num = {entry.byte_num: entry for entry in profile.bytes}
    assert by_num[7].items == (by_num[7].items[0],)
    assert (by_num[7].items[0].bits, by_num[7].items[0].rfu) == ("b6", True)
    assert (by_num[11].items[0].formatted_value, by_num[11].items[0].rfu) == ("0xFF", True)
    assert [(i.bits, i.rfu) for i in by_num[34].items] == [("b1", False), ("b8", True)]
    assert by_num[40].category == "Extension (beyond Byte 39)"
    assert [(i.bits, i.name, i.rfu) for i in by_num[40].items] == [
        ("b1", "Unknown bit", True),
        ("b3", "Unknown bit", True),
    ]


def test_classes_follow_the_bits_that_name_them() -> None:
    """A class is supported once any bit that names it is set, those of the bytes headed
    "(for class …)" included; a group of facilities is only partly supported while some of its
    bits are clear."""
    nothing = _support(bytes(39))
    assert nothing == dict.fromkeys(nothing, "no")
    assert " ".join(nothing) == _CLASS_LETTERS

    # Byte 7 on its own: POWER ON CARD is one of the multiple card commands' five.
    one_command = bytearray(7)
    one_command[6] = 0x01
    assert _support(bytes(one_command)) == {**nothing, "a": "partial"}
    all_commands = bytearray(7)
    all_commands[6] = 0x1F
    assert _support(bytes(all_commands)) == {**nothing, "a": "yes"}

    # Byte 6 is headed "(for class a)" as well, but says nothing of the multiple card commands:
    # the terminal profile database reads Byte 6 set and Byte 7 clear as class "a" not supported.
    extensions_only = bytearray(7)
    extensions_only[5] = 0x9F
    assert _support(bytes(extensions_only)) == nothing

    both_soft_keys = bytearray(10)
    both_soft_keys[9] = 0x03
    assert _support(bytes(both_soft_keys)) == {**nothing, "d": "yes"}
    both_soft_keys[9] = 0x02
    assert _support(bytes(both_soft_keys)) == {**nothing, "d": "partial"}

    every_browser = bytearray(21)
    every_browser[20] = 0x0F
    assert _support(bytes(every_browser)) == {**nothing, "ac": "yes"}

    # The first bit named by each class, set on its own, supports that class.
    groups = {"a", "d", "ac"}
    for name, ranges, _can_be_partial in _CLASS_SPECS:
        byte_num, first, _last = ranges[0]
        raw = bytearray(byte_num)
        raw[byte_num - 1] = 1 << (first - 1)
        assert _support(bytes(raw))[name] == ("partial" if name in groups else "yes"), name

    # A bit naming two classes supports both.
    containers = bytearray(32)
    containers[31] = 0x20  # Byte 32 b6: the security for the containers, classes "u" and "x"
    assert _support(bytes(containers)) == {**nothing, "u": "yes", "x": "yes"}
    ims_events = bytearray(31)
    ims_events[30] = 0x20  # Byte 31 b6: classes "e" and "t"
    assert _support(bytes(ims_events)) == {**nothing, "e": "yes", "t": "yes"}

    assert set(_support(bytes([0xFF]) * 39).values()) == {"yes"}
    assert set(_support(bytes(39)).values()) == {"no"}
    assert decode_terminal_profile(b"").classes == ()


def test_located_bits_are_described_capabilities() -> None:
    """Every bit the classes, the proactive commands and the events are located by is one the
    table describes, and is not RFU; no bit announces a command and an event alike."""
    described: set[tuple[int, int]] = set()
    for byte_num, spec in enumerate(_BYTE_SPECS, start=1):
        for field in spec.fields:
            if isinstance(field, _BitSpec):
                low, high = field.bit, field.bit
            else:
                low, high = field.low_bit, field.high_bit
            if not field.rfu:
                described |= {(byte_num, bit) for bit in range(low, high + 1)}
    class_bits = {
        (byte_num, bit)
        for _name, ranges, _can_be_partial in _CLASS_SPECS
        for byte_num, first, last in ranges
        for bit in range(first, last + 1)
    }
    assert class_bits <= described
    assert described >= _PROACTIVE_BITS
    assert described >= _EVENT_BITS
    assert not _PROACTIVE_BITS & _EVENT_BITS


def test_decodes_the_terminal_profile_databases_worked_example() -> None:
    """The Motorola XT1642 decodes to the capabilities the terminal profile database lists for
    it — every "supported" line of its page, and no "not supported" one — and to its classes,
    with the letters the table gives them (its page shows the ACTIVATE class as "ab")."""
    all_eight = [f"b{bit}" for bit in range(1, 9)]
    profile = decode_terminal_profile(_XT1642)
    assert profile.length == 30
    assert [(entry.byte_num, [item.bits for item in entry.items]) for entry in profile.bytes] == [
        (1, all_eight),
        (2, all_eight),
        (3, all_eight),
        (4, all_eight),
        (5, all_eight[:7]),
        (6, ["b1", "b2", "b3", "b4", "b5", "b8"]),
        (8, ["b1", "b2", "b3", "b4", "b5", "b7", "b8"]),
        (9, all_eight),
        (12, all_eight[:5]),
        (13, ["b2", "b6-b8"]),
        (17, ["b1", "b2", "b7", "b8"]),
        (18, ["b1", "b2", "b4", "b5", "b6", "b7", "b8"]),
        (20, ["b1-b8"]),
        (21, ["b2", "b3"]),
        (22, ["b1", "b5"]),
        (23, ["b4", "b6", "b7"]),
        (25, ["b1", "b5", "b6", "b7"]),
        (30, ["b4", "b5"]),
    ]
    assert _support(_XT1642) == {
        **_support(bytes(39)),
        "c": "yes",
        "e": "yes",
        "l": "yes",
        "m": "yes",
        "ac": "partial",
    }


def test_terminal_profile_to_json_preserves_counts_values_rfu_flags_and_classes() -> None:
    raw = bytearray(13)
    raw[0] = 0x01  # Byte 1 b1: Profile download
    raw[6] = 0x40  # Byte 7 b7: RFU
    raw[12] = 0x62  # Byte 13 b2: GPRS, b6-b8: 3 channels — BIP, so class "e"

    payload = terminal_profile_to_json(decode_terminal_profile(bytes(raw)))
    assert payload == {
        "length": 13,
        "feature_count": 3,
        "rfu_count": 1,
        "bytes": [
            {
                "byte": 1,
                "hex": "01",
                "category": "Download",
                "items": [{"bits": "b1", "name": "Profile download"}],
            },
            {
                "byte": 7,
                "hex": "40",
                "category": "Multiple card proactive commands (for class a) (Proactive UICC)",
                "items": [{"bits": "b7", "name": "RFU", "rfu": True}],
            },
            {
                "byte": 13,
                "hex": "62",
                "category": "Bearer Independent protocol proactive commands (for class e)",
                "items": [
                    {"bits": "b2", "name": "GPRS"},
                    {
                        "bits": "b6-b8",
                        "name": "Number of channels supported by terminal",
                        "value": "3",
                    },
                ],
            },
        ],
        "classes": [
            {"name": name, "support": "yes" if name == "e" else "no"}
            for name in _support(bytes(39))
        ],
    }


def test_profile_byte_rfu_mask_and_highlights_summary() -> None:
    assert summarize_terminal_profile(decode_terminal_profile(b"")) == ()
    assert summarize_terminal_profile(decode_terminal_profile(bytes(16))) == ()

    raw = bytearray(36)
    raw[2] = 0x81  # Byte 3: 2 proactive cmds (DISPLAY TEXT, REFRESH)
    raw[4] = 0x16  # Byte 5: 3 events (MT call, Call connected, Location status)
    raw[6] = 0x21  # Byte 7: b1 POWER ON CARD (proactive) + b6 RFU
    raw[10] = 0xFF  # Byte 11: 0xFF multi-bit RFU
    raw[12] = 0x62  # Byte 13: GPRS + 3 channels
    raw[13] = 0x96  # Byte 14: 22 rows + Screen sizing
    raw[14] = 0xD0  # Byte 15: 80 cols + VarFont
    raw[16] = 0x43  # Byte 17: TCP, UDP, E-UTRAN
    raw[30] = 0x09  # Byte 31: b1 Contactless + b4 IMS
    raw[33] = 0x20  # Byte 34: b6 eUICC
    raw[35] = 0x09  # Byte 36: b1 Event PDU conn + b4 Slice info (proactive)

    profile = decode_terminal_profile(bytes(raw))
    by_num = {entry.byte_num: entry for entry in profile.bytes}
    assert by_num[3].rfu_mask == 0x00
    assert by_num[7].rfu_mask == 0x20
    assert by_num[11].rfu_mask == 0xFF

    summary = {h.label: h.value for h in summarize_terminal_profile(profile)}
    assert summary["Proactive"] == "5 cmds"
    assert summary["Events"] == "4"
    assert summary["Display"] == "22x80 · VarFont"
    assert summary["BIP"] == "3ch · GPRS/TCP/UDP/E-UTRAN"
    assert summary["Tech"] == "5G/NG-RAN · eUICC · IMS · Contactless"
