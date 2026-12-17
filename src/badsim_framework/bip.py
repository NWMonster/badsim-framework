"""The Bearer Independent Protocol over the proactive hijack: what the RUN panel under the
builder drives.

A BIP session is a run of proactive commands (ETSI TS 102 223 §6.6.27–31): OPEN CHANNEL asks
the terminal for a channel to an address, SEND DATA writes to it, RECEIVE DATA reads from it,
GET CHANNEL STATUS asks after it, and CLOSE CHANNEL drops it.  Each is a command the builder
writes (:mod:`badsim_framework.cat_build`), armed on the device as any proactive command is,
fetched by the reader and answered with a TERMINAL RESPONSE — which the device keeps.  So one
click of the panel is one exchange: the command built from the panel's boxes, armed, waited
for and read back; and a session is those exchanges listed in order, each under the last.

This module is the arithmetic of that, with no device in it.  :func:`build_step` is what a
click arms, :func:`read_answer` is what the terminal answered, read off its TERMINAL RESPONSE,
and :func:`armed_lines` and :func:`answer_lines` say both as the RUN list shows them.  The
reading is this module's own, byte by byte, as the writing is the builder's: an answer is a
handful of comprehension TLVs — the result, the channel status, the channel data and its
length, the buffer size — and the list wants them as facts, in few words, with or without pySim.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Literal

from badsim_framework.apdu import fmt_hex
from badsim_framework.cat_build import COMMANDS, build_proactive
from badsim_framework.proactive import parse_proactive_hex

#: The buttons of the RUN panel: the box's own command armed as it is, and the four commands a
#: session is made of, built from the boxes.
Step = Literal["arm", "connect", "disconnect", "send", "receive"]

#: Each step as its button reads.
STEPS: tuple[tuple[str, str], ...] = (
    ("arm", "Arm"),
    ("connect", "Connect"),
    ("disconnect", "Disconnect"),
    ("send", "Send"),
    ("receive", "Receive"),
)

#: How a line of the RUN list is to look: a step's title, the hex of what went to or came from
#: the device, something that went well, something to watch, something that went wrong, a word
#: in passing — or plain.
Tone = Literal["title", "hex", "ok", "warn", "err", "dim", ""]

#: What the panel's TRANSPORT box offers (§8.59), as the transport level's protocol type codes
#: it: the UICC as a client, a connection to somewhere remote.
TRANSPORTS: Mapping[str, tuple[int, str]] = {"tcp": (0x02, "TCP"), "udp": (0x01, "UDP")}

#: What the panel's LINK box offers, as OPEN CHANNEL's qualifier has it (§6.6.27): the link made
#: at once, or on demand by the first SEND DATA, or at once and in the background.
LINKS: Mapping[str, str] = {
    "immediate": "link at once",
    "on demand": "link on demand",
    "background": "link in the background",
}

#: What the panel's CODING box offers for the bytes to send.
CODINGS: Mapping[str, str] = {"hex": "hex", "text": "text (UTF-8)"}

#: Seconds a click waits for the reader's TERMINAL RESPONSE where the WAIT box holds nothing:
#: the reader has to fetch the command, and answer it.
DEFAULT_WAIT = 10

#: The types of command a session is made of.
_OPEN, _CLOSE, _RECEIVE, _SEND = 0x40, 0x41, 0x42, 0x43

#: Bytes of hex on a line of the RUN list: with the line's indent and its label, a line takes
#: 27 cells, whole in the list where the controls are at their percent width in a mid-sized
#: terminal — and wraps where the panel is narrower (a narrow terminal, or a dragged seam).
_HEX_A_LINE = 7

#: The general result (§8.12.1), as the specifications word it.
_RESULTS: Mapping[int, str] = {
    0x00: "performed successfully",
    0x01: "performed with partial comprehension",
    0x02: "performed with missing information",
    0x03: "refresh performed, with additional EFs read",
    0x04: "performed successfully, but the required item was not displayed",
    0x05: "performed, but modified by call control by the NAA",
    0x06: "performed successfully, with limited service",
    0x07: "performed with modification",
    0x08: "refresh performed, but the indicated NAA was not active",
    0x09: "performed successfully, but the tone was not played",
    0x10: "proactive UICC session terminated by the user",
    0x11: "backward move in the proactive UICC session requested by the user",
    0x12: "no response from the user",
    0x13: "help information required by the user",
    0x14: "USSD or SS transaction terminated by the user",
    0x20: "terminal currently unable to process the command",
    0x21: "network currently unable to process the command",
    0x22: "user did not accept the proactive command",
    0x23: "user cleared down the call before connection or release",
    0x24: "action in contradiction with the current timer state",
    0x25: "interaction with call control by NAA, temporary",
    0x26: "launch browser generic error",
    0x27: "MMS temporary problem",
    0x30: "command beyond the terminal's capabilities",
    0x31: "command type not understood by the terminal",
    0x32: "command data not understood by the terminal",
    0x33: "command number not known by the terminal",
    0x34: "SS return error",
    0x35: "SMS RP-error",
    0x36: "error, required values are missing",
    0x37: "USSD return error",
    0x38: "multiple card commands error",
    0x39: "interaction with call control by the USIM, or MO short message control by the USIM, "
    "permanent",
    0x3A: "bearer independent protocol error",
    0x3B: "access technology unable to process command",
    0x3C: "frames error",
    0x3D: "MMS error",
}

#: What a terminal problem's additional information says (§8.12.2, and TS 31.111 §8.12).
_TERMINAL_CAUSES: Mapping[int, str] = {
    0x00: "no specific cause",
    0x01: "screen is busy",
    0x02: "terminal currently busy on a call",
    0x03: "ME currently busy on an SS transaction",
    0x04: "no service",
    0x05: "access control class barred",
    0x06: "radio resource not granted",
    0x07: "not in a speech call",
    0x08: "ME currently busy on a USSD transaction",
    0x09: "terminal currently busy on SEND DTMF",
    0x10: "no NAA active",
}

#: What a BIP error's additional information says (§8.12.11).
_BIP_CAUSES: Mapping[int, str] = {
    0x00: "no specific cause",
    0x01: "no channel available",
    0x02: "channel closed",
    0x03: "channel identifier not valid",
    0x04: "requested buffer size not available",
    0x05: "security error",
    0x06: "requested UICC/terminal interface transport level not available",
    0x07: "remote device not reachable",
    0x08: "service error",
    0x09: "service identifier unknown",
    0x10: "port not available",
    0x11: "launch parameters missing or incorrect",
    0x12: "application launch failed",
}

#: The results whose additional information the specifications name, and what each value says.
_CAUSES: Mapping[int, Mapping[int, str]] = {0x20: _TERMINAL_CAUSES, 0x3A: _BIP_CAUSES}


@dataclass(frozen=True, slots=True)
class Line:
    """One line of the RUN list: what it says, and how it is to look (:data:`Tone`)."""

    text: str
    tone: Tone = ""


@dataclass(frozen=True, slots=True)
class Command:
    """What one click of the RUN panel arms: the step, the type of command it carries —
    ``None`` where its command details cannot be read — its bytes, and what it asks in a word."""

    step: str
    type_of_command: int | None
    data: bytes
    says: str
    link_on_demand: bool = False
    """Whether an OPEN CHANNEL asks for its link on demand: its answer's link not being up is
    then as asked, not something to watch."""


@dataclass(frozen=True, slots=True)
class Answer:
    """What the terminal answered, read off the TERMINAL RESPONSE it gave the armed command.

    Each field is ``None`` where the response does not say it; ``off`` says what is the matter
    with the response, where anything is.  The rest is read all the same.
    """

    raw: bytes = b""
    """The response, as the device kept it."""
    type_of_command: int | None = None
    """The type of command the response echoes."""
    result: int | None = None
    """The general result."""
    detail: bytes = b""
    """The result's additional information, where it carries any."""
    channel: int | None = None
    """The channel a channel status names first: 1..7, or 0 where it names none."""
    link_up: bool | None = None
    """Whether that status says the link is up."""
    data: bytes = b""
    """The channel data: every channel data object of the response, joined."""
    data_length: int | None = None
    """The channel data length: what it counts is the command's to say."""
    buffer: int | None = None
    """The buffer size."""
    off: tuple[str, ...] = ()
    """What is the matter with the response, where anything is."""


# -- What a click arms ---------------------------------------------------------------


def build_step(step: str, options: Mapping[str, str], *, number: int = 1) -> Command:
    """The command one click of the RUN panel arms.

    ``step`` is one of :data:`STEPS`.  ``options`` is what the panel's boxes hold, by name:
    ``host``, ``port``, ``transport`` (:data:`TRANSPORTS`), ``link`` (:data:`LINKS`),
    ``buffer``, ``channel``, ``data`` with its ``coding`` (:data:`CODINGS`) and ``rx_len`` —
    and, for ``arm``, ``box``: the hex the proactive box holds, armed as it is.  Every command
    but that one carries ``number``, 1..255, as its command number, which the response echoes.

    A box left empty holds what the panel fills it with — a choice its first option, a number
    its default — but HOST and PORT, which are the session's to say, and DATA on a send.

    Raises:
        ValueError: For a step there is no button for, or for what a box holds that cannot be
            written — said with the box's name.
    """
    number_hex = f"{number & 0xFF:02X}"
    match step:
        case "arm":
            box = options.get("box", "")
            if not box.strip():
                raise ValueError(
                    "the proactive box is empty: type a command's hex, or Generate one"
                )
            data = parse_proactive_hex(box)
            kind = _type_of(data)
            said = "the box's command" if kind is None else _named(kind)
            return Command(step, kind, data, f"ARM · {said}")
        case "connect":
            host = options.get("host", "").strip()
            address = fmt_hex(_ipv4(host))  # said first, as the panel asks for it first
            port = _number(options.get("port", ""), "PORT", 1, 65535)
            protocol, protocol_name = TRANSPORTS[
                _chosen(options, "transport", "TRANSPORT", TRANSPORTS)
            ]
            link = _chosen(options, "link", "LINK", LINKS)
            buffer = _number(options.get("buffer", ""), "BUFFER", 0, 65535, 512)
            data = build_proactive(
                "open_channel",
                {
                    "immediate": link != "on demand",
                    "background": link == "background",
                    "buffer": f"{buffer >> 8:02X} {buffer & 0xFF:02X}",
                    "dest_addr": f"21 {address}",
                    "transport": protocol,
                    "port": f"{port >> 8:02X} {port & 0xFF:02X}",
                    "command_number": number_hex,
                },
            )
            return Command(
                step,
                _OPEN,
                data,
                f"CONNECT · OPEN CHANNEL · {protocol_name} {host}:{port} · {LINKS[link]}",
                link_on_demand=link == "on demand",
            )
        case "disconnect":
            channel = _channel(options)
            data = build_proactive(
                "close_channel", {"channel": 0x20 + channel, "command_number": number_hex}
            )
            return Command(step, _CLOSE, data, f"DISCONNECT · CLOSE CHANNEL · channel {channel}")
        case "send":
            channel = _channel(options)
            payload = _payload(options)
            data = build_proactive(
                "send_data",
                {"data": fmt_hex(payload), "channel": 0x20 + channel, "command_number": number_hex},
            )
            return Command(
                step, _SEND, data, f"SEND · SEND DATA · channel {channel} · {len(payload)} bytes"
            )
        case "receive":
            channel = _channel(options)
            length = _number(options.get("rx_len", ""), "RX LEN", 1, 255, 255)
            data = build_proactive(
                "receive_data",
                {
                    "length": f"{length:02X}",
                    "channel": 0x20 + channel,
                    "command_number": number_hex,
                },
            )
            return Command(
                step,
                _RECEIVE,
                data,
                f"RECEIVE · RECEIVE DATA · channel {channel} · up to {length} bytes",
            )
    raise ValueError(f"No such BIP step: {step!r}")


def _chosen(
    options: Mapping[str, str], name: str, label: str, choices: Mapping[str, object]
) -> str:
    """The choice the box ``name`` holds, among ``choices``; an empty box holds the first."""
    typed = options.get(name, "").strip()
    if not typed:
        return next(iter(choices))
    if typed not in choices:
        raise ValueError(f"{label} is one of {', '.join(choices)}, not {typed!r}")
    return typed


def _number(text: str, label: str, low: int, high: int, default: int | None = None) -> int:
    """What a box holds as a whole number in ``low``..``high``, in decimal digits; an empty box
    holds ``default``, where the box has one."""
    typed = text.strip()
    if not typed and default is not None:
        return default
    if not (typed.isascii() and typed.isdigit()):
        raise ValueError(f"{label} is a number {low}..{high}, not {typed!r}")
    value = int(typed)
    if not low <= value <= high:
        raise ValueError(f"{label} is a number {low}..{high}, not {value}")
    return value


def _ipv4(text: str) -> bytes:
    """A host as the four bytes of an IPv4 address."""
    parts = text.split(".")
    if len(parts) == 4 and all(
        part.isascii() and part.isdigit() and len(part) <= 3 for part in parts
    ):
        octets = [int(part) for part in parts]
        if all(octet <= 255 for octet in octets):
            return bytes(octets)
    raise ValueError(f"HOST is an IPv4 address, like 192.168.1.10, not {text!r}")


def _channel(options: Mapping[str, str]) -> int:
    """The channel the commands on an open one go down: 1..7, as the CHANNEL box holds it."""
    return _number(options.get("channel", ""), "CHANNEL", 1, 7, 1)


def _payload(options: Mapping[str, str]) -> bytes:
    """What SEND sends: the DATA box as hex, or as the text it is in UTF-8, as CODING says."""
    coding = _chosen(options, "coding", "CODING", CODINGS)
    typed = options.get("data", "")
    if coding == "text":
        return typed.encode("utf-8")
    try:
        return bytes.fromhex(typed.replace(" ", "").replace(":", ""))
    except ValueError:
        raise ValueError(f"DATA is not hex: {typed.strip()!r}") from None


def wait_of(options: Mapping[str, str]) -> float:
    """The seconds a click waits for the TERMINAL RESPONSE, as the WAIT box holds them: whole
    seconds, 1..3600.  An empty box is :data:`DEFAULT_WAIT`.

    Raises:
        ValueError: For what the box holds that is not that.
    """
    return float(_number(options.get("wait", ""), "WAIT", 1, 3600, DEFAULT_WAIT))


# -- What the terminal answered ------------------------------------------------------


def read_answer(tr: bytes) -> Answer:
    """What the terminal answered, read off the TERMINAL RESPONSE it gave the armed command.

    The response is the comprehension TLVs the terminal sent (§6.8): the command details echo
    the command, the result says how it went, and the BIP commands are answered with what each
    asks after — the channel status (§8.56), the buffer size (§8.55), the channel data (§8.53)
    and its length (§8.54).  What cannot be read, or is not as the specifications lay it out,
    is said in ``off``; the rest is read all the same.
    """
    off: list[str] = []
    kind: int | None = None
    result: int | None = None
    detail = b""
    channel: int | None = None
    link_up: bool | None = None
    data = bytearray()
    length: int | None = None
    buffer: int | None = None
    try:
        tlvs = _tlvs(tr)
    except ValueError as exc:
        return Answer(raw=tr, off=(f"the response does not read as TLVs: {exc}",))
    for tag, value in tlvs:
        match tag:
            case 0x81:  # command details: the number, the type and the qualifier
                if len(value) == 3:
                    kind = value[1]
                else:
                    off.append(f"command details of {len(value)} bytes, not 3")
            case 0x83:  # the result: the general result, and what it adds
                if value:
                    result, detail = value[0], value[1:]
                else:
                    off.append("a result with no general result")
            case 0xB8:  # the channel status: two bytes a channel, the first read
                if len(value) >= 2:
                    channel, link_up = value[0] & 0x07, bool(value[0] & 0x80)
                    if len(value) > 2:
                        off.append(f"the status of {len(value) // 2} channels; the first is read")
                else:
                    off.append(f"a channel status of {len(value)} byte, not 2")
            case 0xB6:  # the channel data: what was received, in as many objects as it takes
                data += value
            case 0xB7:  # the channel data length
                if len(value) == 1:
                    length = value[0]
                else:
                    off.append(f"a channel data length of {len(value)} bytes, not 1")
            case 0xB9:  # the buffer size
                if len(value) == 2:
                    buffer = int.from_bytes(value, "big")
                else:
                    off.append(f"a buffer size of {len(value)} bytes, not 2")
    return Answer(
        raw=tr,
        type_of_command=kind,
        result=result,
        detail=detail,
        channel=channel,
        link_up=link_up,
        data=bytes(data),
        data_length=length,
        buffer=buffer,
        off=tuple(off),
    )


def _tlvs(data: bytes) -> list[tuple[int, bytes]]:
    """The comprehension TLVs of ``data``, each its tag and its value.

    Raises:
        ValueError: Where the bytes do not run whole as tag, length — a byte, or ``81`` and the
            byte past 127 (annex C) — and value.
    """
    tlvs: list[tuple[int, bytes]] = []
    at = 0
    while at < len(data):
        if at + 2 > len(data):
            raise ValueError(f"tag {data[at]:02X} at byte {at} has no length")
        tag, length, head = data[at], data[at + 1], 2
        if length == 0x81:
            if at + 3 > len(data):
                raise ValueError(f"tag {tag:02X} at byte {at} has no long length")
            length, head = data[at + 2], 3
        value = data[at + head : at + head + length]
        if len(value) != length:
            raise ValueError(f"tag {tag:02X} says {length} bytes, {len(value)} follow")
        tlvs.append((tag, value))
        at += head + length
    return tlvs


def _type_of(command: bytes) -> int | None:
    """The type of command ``command`` carries, read off its command details — in the ``D0``
    container a card answers a FETCH with, or bare.  ``None`` where there are none to read:
    the device may still take the bytes."""
    try:
        tlvs = _tlvs(command)
        if tlvs and tlvs[0][0] == 0xD0:
            tlvs = _tlvs(tlvs[0][1])
    except ValueError:
        return None
    details = next((value for tag, value in tlvs if tag == 0x81), b"")
    return details[1] if len(details) == 3 else None


def _named(kind: int) -> str:
    """A command's name as the catalog has it, else its type as a byte."""
    return next(
        (spec.name for spec in COMMANDS if spec.type_of_command == kind), f"command {kind:02X}"
    )


# -- The RUN list --------------------------------------------------------------------


def armed_lines(command: Command) -> list[Line]:
    """The lines a step opens with in the RUN list: what it asks, and the bytes it arms."""
    return [Line(command.says, "title"), *hex_lines("armed", command.data)]


def answer_lines(command: Command, answer: Answer) -> list[Line]:
    """The lines a TERMINAL RESPONSE adds to the RUN list: its bytes, then what it says — how
    the command went, and what the answer carries for the command that was armed."""
    lines = hex_lines("TR", answer.raw)
    if (
        command.type_of_command is not None
        and answer.type_of_command is not None
        and answer.type_of_command != command.type_of_command
    ):
        lines.append(
            Line(
                f"answers {_named(answer.type_of_command).lower()}, not the "
                f"{_named(command.type_of_command).lower()} that was armed",
                "warn",
            )
        )
    if answer.result is None:
        lines.append(Line("no result in the response", "err"))
    else:
        lines.append(Line(_result_said(answer.result, answer.detail), _tone_of(answer.result)))
    lines += _channel_lines(command, answer)
    lines += [Line(said, "warn") for said in answer.off]
    return lines


def hex_lines(label: str, data: bytes) -> list[Line]:
    """``data`` as hex, a label of five cells before its first line and the same room left
    blank before the rest: :data:`_HEX_A_LINE` bytes a line, so that a line is whole in the
    RUN list at the width the controls usually are, however long the bytes."""
    starts = range(0, len(data), _HEX_A_LINE)
    chunks = [fmt_hex(data[at : at + _HEX_A_LINE]) for at in starts] or [""]
    return [
        Line(f"{label if at == 0 else '':<5}  {chunk}", "hex") for at, chunk in enumerate(chunks)
    ]


def _result_said(result: int, detail: bytes) -> str:
    """The result in words, and what its additional information adds — by name where the
    specifications name its values, as hex otherwise."""
    said = _RESULTS.get(result, f"result {result:02X}")
    causes = _CAUSES.get(result)
    if len(detail) == 1 and causes is not None:
        said += f" · {causes.get(detail[0], f'cause {detail[0]:02X}')}"
    elif detail:
        said += f" · {fmt_hex(detail)}"
    return said


def _tone_of(result: int) -> Tone:
    """How a result is to look: performed as asked, or performed in a way worth a look, or
    worth another try — or not worth one."""
    if result == 0x00:
        return "ok"
    return "warn" if result < 0x30 else "err"


def _channel_lines(command: Command, answer: Answer) -> list[Line]:
    """What the answer says of the channel and of the data, as the command armed asks after it."""
    lines: list[Line] = []
    if answer.channel is not None:
        said = f"channel {answer.channel}" if answer.channel else "no channel"
        if answer.link_up is not None:
            said += " · link up" if answer.link_up else " · link not up"
        if (
            command.step == "connect"
            and command.link_on_demand
            and answer.channel
            and not answer.link_up
        ):
            said += " (on demand: the first SEND DATA makes it)"
        # A channel with its link down is as asked only where it was asked for on demand.
        as_asked = bool(answer.channel) and (answer.link_up is not False or command.link_on_demand)
        lines.append(Line(said, "ok" if as_asked else "warn"))
    if answer.buffer is not None:
        lines.append(Line(f"buffer {answer.buffer} bytes"))
    if answer.data_length is not None:
        length = "255 or more" if answer.data_length == 0xFF else str(answer.data_length)
        if command.type_of_command == _SEND:  # the room left in the terminal's Tx buffer
            lines.append(Line(f"Tx buffer free: {length} bytes"))
        elif command.type_of_command == _RECEIVE:  # what is still waiting in the Rx buffer
            lines.append(Line(f"still waiting in the Rx buffer: {length} bytes"))
        else:
            lines.append(Line(f"channel data length {answer.data_length}"))
    if answer.data:
        lines.append(Line(f"received {len(answer.data)} bytes"))
        lines += hex_lines("rx", answer.data)
        lines.append(Line(_printable(answer.data), "dim"))
    return lines


def _printable(data: bytes) -> str:
    """The bytes as the text they mostly are: the printable ASCII as it is, the rest a dot."""
    return '"' + "".join(chr(byte) if 0x20 <= byte <= 0x7E else "·" for byte in data) + '"'
