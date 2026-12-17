"""The BIP RUN panel's arithmetic: the command each click arms, what the terminal answered read
off its TERMINAL RESPONSE, and both as the RUN list says them — in order, an exchange under
the last."""

from __future__ import annotations

import re

import pytest

from badsim_framework import bip
from badsim_framework.bip import answer_lines, armed_lines, build_step, read_answer, wait_of

#: What the panel's boxes hold for a session: a channel to one address, a request to send
#: over it, and the box's own command.
OPTIONS = {
    "host": "192.168.1.10",
    "port": "8080",
    "transport": "tcp",
    "link": "immediate",
    "buffer": "512",
    "channel": "1",
    "data": "47 45 54 20 2F 0D 0A",
    "coding": "hex",
    "rx_len": "255",
    "wait": "10",
    "box": "D0 09 81 03 01 02 00 82 02 81 82",
}


def _response(kind: int, number: int = 1, qualifier: int = 0, result: bytes = b"\x00") -> bytes:
    """The head of a TERMINAL RESPONSE, as pySim's own BIP relay writes it: the command details
    echoed, the terminal to the UICC, and the result."""
    return (
        bytes((0x81, 0x03, number, kind, qualifier))
        + bytes.fromhex("82 02 82 81")
        + bytes((0x83, len(result)))
        + result
    )


def _said(lines: list[bip.Line]) -> list[str]:
    return [line.text for line in lines]


# -- What a click arms ---------------------------------------------------------------


def test_connect_opens_a_channel_to_the_boxes_address() -> None:
    """OPEN CHANNEL: the default bearer, the buffer asked for, the address and the port behind
    the transport — the shape pySim's own BIP relay opens a socket on."""
    command = build_step("connect", OPTIONS, number=1)
    assert command.data == bytes.fromhex(
        "D0 1C 81 03 01 40 01 82 02 81 82 "
        "B5 01 03 B9 02 02 00 "  # the default bearer; 512 bytes of buffer
        "BE 05 21 C0 A8 01 0A "  # 192.168.1.10
        "BC 03 02 1F 90"  # TCP, the UICC a client of somewhere remote; port 8080
    )
    assert (command.step, command.type_of_command) == ("connect", 0x40)
    assert command.says == "CONNECT · OPEN CHANNEL · TCP 192.168.1.10:8080 · link at once"


@pytest.mark.parametrize(
    ("choices", "qualifier", "transport"),
    [
        ({}, "01", "02 1F 90"),  # the link at once, over TCP
        ({"link": "on demand"}, "00", "02 1F 90"),  # by the first SEND DATA
        ({"link": "background"}, "05", "02 1F 90"),  # at once, and in the background
        ({"transport": "udp"}, "01", "01 1F 90"),
        ({"buffer": "65535"}, "01", "02 1F 90"),
    ],
)
def test_the_qualifier_and_the_transport_follow_their_boxes(
    choices: dict[str, str], qualifier: str, transport: str
) -> None:
    command = build_step("connect", {**OPTIONS, **choices}, number=1)
    details = command.data[4:7].hex(" ").upper()
    assert details.endswith(f"40 {qualifier}")
    assert command.data.hex(" ").upper().endswith(f"BC 03 {transport}")
    if choices.get("buffer"):
        assert "B9 02 FF FF" in command.data.hex(" ").upper()


def test_the_steps_on_an_open_channel_address_the_channel() -> None:
    """CLOSE CHANNEL, SEND DATA and RECEIVE DATA go to the channel as a device: channel ``n``
    is ``20+n``, where a command to the terminal says ``82``."""
    for channel, device in ((1, "21"), (7, "27")):
        options = {**OPTIONS, "channel": str(channel)}
        close = build_step("disconnect", options, number=4)
        send = build_step("send", options, number=5)
        receive = build_step("receive", options, number=6)
        assert close.data == bytes.fromhex(f"D0 09 81 03 04 41 00 82 02 81 {device}")
        assert send.data == bytes.fromhex(
            f"D0 12 81 03 05 43 01 82 02 81 {device} B6 07 47 45 54 20 2F 0D 0A"
        )
        assert receive.data == bytes.fromhex(f"D0 0C 81 03 06 42 00 82 02 81 {device} B7 01 FF")
        assert [command.type_of_command for command in (close, send, receive)] == [0x41, 0x43, 0x42]
    assert build_step("receive", {**OPTIONS, "rx_len": "32"}).data.endswith(
        bytes.fromhex("B7 01 20")
    )


def test_arm_arms_the_boxs_command_as_it_is() -> None:
    """The box's hex, in the ``D0`` container or bare, armed as it is — the catalog names what
    its command details say, and where they say nothing readable the device still judges."""
    wrapped = build_step("arm", OPTIONS)
    assert wrapped.data == bytes.fromhex("D0 09 81 03 01 02 00 82 02 81 82")
    assert (wrapped.type_of_command, wrapped.says) == (0x02, "ARM · MORE TIME")
    bare = build_step("arm", {**OPTIONS, "box": "81 03 01 75 00 82 02 81 82"})
    assert (bare.type_of_command, bare.says) == (0x75, "ARM · command 75")
    odd = build_step("arm", {**OPTIONS, "box": "01 02 03 04 05"})
    assert (odd.type_of_command, odd.says) == (None, "ARM · the box's command")


def test_a_command_carries_its_number_and_the_bytes_can_be_sent_as_text() -> None:
    sent = build_step(
        "send", {**OPTIONS, "data": "GET / HTTP/1.0\r\n\r\n", "coding": "text"}, number=300
    )
    assert sent.data == bytes.fromhex(
        "D0 1D 81 03 2C 43 01 82 02 81 21 B6 12 "
        "47 45 54 20 2F 20 48 54 54 50 2F 31 2E 30 0D 0A 0D 0A"
    )
    assert sent.says == "SEND · SEND DATA · channel 1 · 18 bytes"


def test_a_choice_left_empty_holds_what_is_offered_first_and_a_number_its_default() -> None:
    command = build_step(
        "connect", {"host": "10.0.0.1", "port": "80", "transport": "", "link": "", "buffer": ""}
    )
    assert command.data == bytes.fromhex(
        "D0 1C 81 03 01 40 01 82 02 81 82 B5 01 03 B9 02 02 00 BE 05 21 0A 00 00 01 BC 03 02 00 50"
    )
    assert build_step("receive", {"channel": "", "rx_len": ""}).data == bytes.fromhex(
        "D0 0C 81 03 01 42 00 82 02 81 21 B7 01 FF"
    )


@pytest.mark.parametrize(
    ("step", "options", "said"),
    [
        (
            "connect",
            {"host": "10.0.0.256"},
            "HOST is an IPv4 address, like 192.168.1.10, not '10.0.0.256'",
        ),
        (
            "connect",
            {"host": "example.com"},
            "HOST is an IPv4 address, like 192.168.1.10, not 'example.com'",
        ),
        ("connect", {"host": "::1"}, "HOST is an IPv4 address, like 192.168.1.10, not '::1'"),
        ("connect", {"host": ""}, "HOST is an IPv4 address, like 192.168.1.10, not ''"),
        # Both left empty, as a panel nobody filled in has them: the host is said first, the
        # panel asking for it first.
        ("connect", {"host": "", "port": ""}, "HOST is an IPv4 address, like 192.168.1.10, not ''"),
        ("connect", {"port": ""}, "PORT is a number 1..65535, not ''"),
        ("connect", {"port": "0"}, "PORT is a number 1..65535, not 0"),
        ("connect", {"port": "65536"}, "PORT is a number 1..65535, not 65536"),
        ("connect", {"port": "1F 90"}, "PORT is a number 1..65535, not '1F 90'"),
        ("connect", {"port": "+80"}, "PORT is a number 1..65535, not '+80'"),
        ("connect", {"transport": "sctp"}, "TRANSPORT is one of tcp, udp, not 'sctp'"),
        (
            "connect",
            {"link": "later"},
            "LINK is one of immediate, on demand, background, not 'later'",
        ),
        ("connect", {"buffer": "0x200"}, "BUFFER is a number 0..65535, not '0x200'"),
        ("disconnect", {"channel": "0"}, "CHANNEL is a number 1..7, not 0"),
        ("send", {"channel": "8"}, "CHANNEL is a number 1..7, not 8"),
        # The channel as a device is coded, not the channel: that is the builder's to write.
        ("send", {"channel": "21"}, "CHANNEL is a number 1..7, not 21"),
        ("send", {"data": "Hello"}, "DATA is not hex: 'Hello'"),
        ("send", {"data": "48 6"}, "DATA is not hex: '48 6'"),
        ("send", {"coding": "base64"}, "CODING is one of hex, text, not 'base64'"),
        ("receive", {"rx_len": "256"}, "RX LEN is a number 1..255, not 256"),
        ("receive", {"rx_len": "0"}, "RX LEN is a number 1..255, not 0"),
        ("arm", {"box": ""}, "the proactive box is empty: type a command's hex, or Generate one"),
        (
            "arm",
            {"box": "   "},
            "the proactive box is empty: type a command's hex, or Generate one",
        ),
        ("arm", {"box": "ZZ"}, "Invalid proactive command hex: 'ZZ'"),
        ("arm", {"box": "81 03"}, "Proactive command must be 5..255 bytes (got 2)"),
    ],
)
def test_what_a_box_holds_that_cannot_be_written_is_said_with_its_name(
    step: str, options: dict[str, str], said: str
) -> None:
    with pytest.raises(ValueError, match=re.escape(said)):
        build_step(step, {**OPTIONS, **options})


def test_a_step_there_is_no_button_for_and_a_wait_that_is_not_seconds_are_refused() -> None:
    with pytest.raises(ValueError, match="No such BIP step: 'status'"):
        build_step("status", OPTIONS)
    assert wait_of({}) == bip.DEFAULT_WAIT
    assert wait_of({"wait": " 30 "}) == 30.0
    with pytest.raises(ValueError, match=re.escape("WAIT is a number 1..3600, not 'soon'")):
        wait_of({"wait": "soon"})
    with pytest.raises(ValueError, match=re.escape("WAIT is a number 1..3600, not 3601")):
        wait_of({"wait": "3601"})


# -- What the terminal answered ------------------------------------------------------


def test_an_open_channels_answer_says_the_channel_the_link_and_the_buffer() -> None:
    answer = read_answer(_response(0x40, 1, 1) + bytes.fromhex("B8 02 81 00 B5 01 03 B9 02 02 00"))
    assert (answer.type_of_command, answer.result, answer.detail) == (0x40, 0x00, b"")
    assert (answer.channel, answer.link_up, answer.buffer) == (1, True, 512)
    assert answer.raw == _response(0x40, 1, 1) + bytes.fromhex("B8 02 81 00 B5 01 03 B9 02 02 00")
    assert answer.off == ()

    # A link that could not be made: a BIP error with its cause, and no channel in the status.
    refused = read_answer(_response(0x40, 1, 1, b"\x3a\x07") + bytes.fromhex("B8 02 00 00"))
    assert (refused.result, refused.detail) == (0x3A, b"\x07")
    assert (refused.channel, refused.link_up) == (0, False)

    # The status of more channels than one: the first is read, and the rest said.
    several = read_answer(_response(0x44) + bytes.fromhex("B8 04 82 00 00 00"))
    assert (several.channel, several.link_up) == (2, True)
    assert several.off == ("the status of 2 channels; the first is read",)


def test_a_receive_datas_answer_carries_what_came_and_what_is_still_waiting() -> None:
    answer = read_answer(
        _response(0x42, 3, 0, b"\x02") + bytes.fromhex("B6 05 48 65 6C 6C 6F B7 01 0A")
    )
    assert (answer.result, answer.data, answer.data_length) == (0x02, b"Hello", 10)
    # More channel data than one object carries — past 255 bytes, say — is joined.
    joined = read_answer(_response(0x42) + bytes.fromhex("B6 03 01 02 03 B6 02 04 05 B7 01 00"))
    assert joined.data == bytes.fromhex("01 02 03 04 05")


def test_a_long_channel_data_takes_the_long_length() -> None:
    payload = bytes(range(128))
    answer = read_answer(_response(0x42) + bytes((0xB6, 0x81, len(payload))) + payload)
    assert answer.data == payload


def test_a_send_datas_answer_carries_the_room_left_in_the_tx_buffer() -> None:
    answer = read_answer(_response(0x43, 2, 1) + bytes.fromhex("B7 01 E9"))
    assert (answer.data_length, answer.data, answer.channel) == (0xE9, b"", None)
    # Nothing but the head is an answer too: a CLOSE CHANNEL is answered with no more than it.
    closed = read_answer(_response(0x41))
    assert (closed.result, closed.data, closed.data_length, closed.off) == (0x00, b"", None, ())


@pytest.mark.parametrize(
    ("tr", "off"),
    [
        (bytes.fromhex("81 03 04 41"), "tag 81 says 3 bytes, 2 follow"),
        (bytes.fromhex("81 03 04 41 00 83"), "tag 83 at byte 5 has no length"),
        (bytes.fromhex("81 03 04 41 00 83 01 00 B8 81"), "tag B8 at byte 8 has no long length"),
        (bytes.fromhex("81 03 04 41 00 83 01 00 B9 81 05"), "tag B9 says 5 bytes, 0 follow"),
    ],
)
def test_a_response_that_does_not_read_as_tlvs_is_said_not_to(tr: bytes, off: str) -> None:
    answer = read_answer(tr)
    assert answer.off == (f"the response does not read as TLVs: {off}",)
    assert answer.result is None


@pytest.mark.parametrize(
    ("tr", "off", "kind", "result"),
    [
        (
            bytes.fromhex("81 04 04 41 00 00 83 01 00"),
            "command details of 4 bytes, not 3",
            None,
            0x00,
        ),
        (bytes.fromhex("83 00"), "a result with no general result", None, None),
        (
            bytes.fromhex("81 03 04 41 00 83 01 00 B8 01 81"),
            "a channel status of 1 byte, not 2",
            0x41,
            0x00,
        ),
        (
            bytes.fromhex("81 03 04 41 00 83 01 00 B7 02 00 01"),
            "a channel data length of 2 bytes, not 1",
            0x41,
            0x00,
        ),
        (
            bytes.fromhex("81 03 04 41 00 83 01 00 B9 03 00 00 01"),
            "a buffer size of 3 bytes, not 2",
            0x41,
            0x00,
        ),
    ],
)
def test_a_data_object_not_as_laid_out_is_said_and_the_rest_is_read(
    tr: bytes, off: str, kind: int | None, result: int | None
) -> None:
    """One data object off is said, and the answer is still read around it."""
    answer = read_answer(tr)
    assert answer.off == (off,)
    assert (answer.type_of_command, answer.result) == (kind, result)


def test_an_empty_response_answers_nothing() -> None:
    answer = read_answer(b"")
    assert answer == bip.Answer()


# -- The RUN list --------------------------------------------------------------------


def test_the_run_list_says_what_was_armed_then_what_was_answered() -> None:
    command = build_step("connect", OPTIONS, number=1)
    armed = armed_lines(command)
    assert _said(armed) == [
        "CONNECT · OPEN CHANNEL · TCP 192.168.1.10:8080 · link at once",
        "armed  D0 1C 81 03 01 40 01",
        "       82 02 81 82 B5 01 03",
        "       B9 02 02 00 BE 05 21",
        "       C0 A8 01 0A BC 03 02",
        "       1F 90",
    ]
    assert [line.tone for line in armed] == ["title"] + ["hex"] * 5

    tr = _response(0x40, 1, 1) + bytes.fromhex("B8 02 81 00 B9 02 02 00")
    lines = answer_lines(command, read_answer(tr))
    assert _said(lines) == [
        "TR     81 03 01 40 01 82 02",
        "       82 81 83 01 00 B8 02",
        "       81 00 B9 02 02 00",
        "performed successfully",
        "channel 1 · link up",
        "buffer 512 bytes",
    ]
    assert [line.tone for line in lines] == ["hex", "hex", "hex", "ok", "ok", ""]


def test_a_refusal_is_red_with_its_cause_and_a_partial_answer_yellow() -> None:
    command = build_step("disconnect", OPTIONS, number=4)
    refused = answer_lines(command, read_answer(_response(0x41, 4, 0, b"\x3a\x07")))
    assert _said(refused)[-1] == "bearer independent protocol error · remote device not reachable"
    assert refused[-1].tone == "err"
    # A terminal problem's cause is named as a BIP error's is.
    unable = answer_lines(command, read_answer(_response(0x41, 4, 0, b"\x20\x04")))
    assert _said(unable)[-1] == "terminal currently unable to process the command · no service"
    assert unable[-1].tone == "warn"
    # A cause the specifications do not name is said as a byte.
    odd = answer_lines(command, read_answer(_response(0x41, 4, 0, b"\x3a\x7f")))
    assert _said(odd)[-1] == "bearer independent protocol error · cause 7F"


def test_another_commands_answer_is_noticed_and_a_result_without_a_cause_is_left_plain() -> None:
    command = build_step("disconnect", OPTIONS, number=4)
    other = answer_lines(command, read_answer(_response(0x44, 4)))
    assert "answers get channel status, not the close channel that was armed" in _said(other)
    assert [line.tone for line in other].count("warn") == 1
    # What is the matter with the response is said with it.
    short = answer_lines(command, read_answer(_response(0x41, 4) + bytes.fromhex("B8 01 81")))
    assert "a channel status of 1 byte, not 2" in _said(short)
    none = answer_lines(command, read_answer(bytes.fromhex("81 03 04 41 00 82 02 82 81")))
    assert _said(none)[-1] == "no result in the response"


def test_what_was_received_is_listed_as_hex_and_as_the_text_it_mostly_is() -> None:
    command = build_step("receive", OPTIONS, number=3)
    tr = _response(0x42, 3) + bytes.fromhex("B6 07 48 65 6C 6C 6F 0D 0A B7 01 0A")
    lines = answer_lines(command, read_answer(tr))
    assert _said(lines)[:4] == [
        "TR     81 03 03 42 00 82 02",
        "       82 81 83 01 00 B6 07",
        "       48 65 6C 6C 6F 0D 0A",
        "       B7 01 0A",
    ]
    assert _said(lines)[4:] == [
        "performed successfully",
        "still waiting in the Rx buffer: 10 bytes",
        "received 7 bytes",
        "rx     48 65 6C 6C 6F 0D 0A",
        '"Hello··"',
    ]
    assert [line.tone for line in lines[-2:]] == ["hex", "dim"]


def test_what_a_send_has_left_in_the_tx_buffer_is_said_and_ff_is_many() -> None:
    sent = build_step("send", OPTIONS, number=2)
    for length, said in ((0xFF, "255 or more"), (0xE9, "233")):
        lines = answer_lines(sent, read_answer(_response(0x43, 2, 1) + bytes((0xB7, 0x01, length))))
        assert _said(lines)[-1] == f"Tx buffer free: {said} bytes"


def test_a_link_not_up_is_as_asked_only_where_it_was_asked_for_on_demand() -> None:
    status = _response(0x40, 1, 0) + bytes.fromhex("B8 02 01 00")
    on_demand = build_step("connect", {**OPTIONS, "link": "on demand"})
    lines = answer_lines(on_demand, read_answer(status))
    assert _said(lines)[-1] == "channel 1 · link not up (on demand: the first SEND DATA makes it)"
    assert lines[-1].tone == "ok"

    at_once = build_step("connect", OPTIONS)
    lines = answer_lines(at_once, read_answer(status))
    assert (_said(lines)[-1], lines[-1].tone) == ("channel 1 · link not up", "warn")

    # No channel at all is said so, whatever was asked.
    lines = answer_lines(at_once, read_answer(_response(0x40) + bytes.fromhex("B8 02 00 00")))
    assert (_said(lines)[-1], lines[-1].tone) == ("no channel · link not up", "warn")


def test_hex_lines_fold_seven_bytes_a_line_under_a_label() -> None:
    assert _said(bip.hex_lines("TR", bytes(9))) == ["TR     00 00 00 00 00 00 00", "       00 00"]
    assert _said(bip.hex_lines("armed", b"")) == ["armed  "]
    assert [line.tone for line in bip.hex_lines("TR", b"\x01")] == ["hex"]
