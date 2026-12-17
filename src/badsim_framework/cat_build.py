"""Card Application Toolkit building: the proactive commands the builder under the proactive
box composes (ETSI TS 102 223, 3GPP TS 31.111, and what they lean on: the alphabets of 3GPP
TS 23.038, the strings of TS 24.080, the short message of TS 23.040, and the channels of the
Bearer Independent Protocol, which :mod:`badsim_framework.bip` then drives).

One catalog says what there is to build.  A command is a list of the parameters a person can
set — a text, a byte, a choice among named values, a switch — and of the data objects they
fill, in the order the specifications lay them out.  The TUI draws its form straight from the
catalog, the web page gets the same as JSON, and both hand back what was filled:
:func:`build_proactive` judges it and writes the bytes, the ``D0`` BER-TLV container a card
answers a FETCH with.

The writing is this module's own, byte by byte: pySim is not needed to build.  Reading what
was built is pySim's (:mod:`badsim_framework.cat`), so the tags and the fields are laid out as its
CAT classes expect them, and a command built here reads back under the box.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, cast

from badsim_framework.cat import d0_wrapped
from badsim_framework.proactive import parse_proactive_hex

#: How a parameter is asked for: a line of text, one byte, any number of bytes, one of named
#: values, or a switch.
Kind = Literal["text", "byte", "hex", "choice", "flag"]

#: What a parameter holds once taken: the text as typed, a byte (``None`` where the field was
#: left blank), hex as the bytes it wrote, a choice as the value chosen, a switch as on or off.
Value = str | bytes | int | None | bool
Taken = Mapping[str, Value]

#: What a coding asks for when it leaves the choice to the text: whichever form holds it.
AUTO = -1

#: The source and the destination a command goes by default: the UICC to the terminal.
SOURCE_UICC = "81"
DESTINATION_TERMINAL = "82"


@dataclass(frozen=True, slots=True)
class Param:
    """One parameter of a command, as the views ask for it and :func:`build_proactive` takes it.

    ``kind`` says the box it fills: ``text`` a line of text, ``byte`` one byte as two hex
    digits, ``hex`` any number of bytes, ``choice`` one of ``choices`` (a label and its value),
    ``flag`` a switch.  ``required`` refuses a blank; ``default`` is what an untouched box
    holds.  ``qualifier`` is the mask of the command qualifier's bits the parameter fills in: a
    switch sets its bit when on, and a choice whose mask is the whole byte is the qualifier.
    """

    name: str
    label: str
    kind: Kind
    default: str | int | bool = ""
    choices: tuple[tuple[str, int], ...] = ()
    required: bool = False
    qualifier: int = 0
    hint: str = ""


@dataclass(frozen=True, slots=True)
class DataObject:
    """One comprehension TLV of a command: its tag, and what fills its value from the parameters
    taken — ``None`` to leave the data object out."""

    tag: int
    build: Callable[[Taken], bytes | None]


@dataclass(frozen=True, slots=True)
class CommandSpec:
    """One command of the catalog: what it is called, its type of command, the parameters to ask
    for, and the data objects after the command details and the device identities."""

    id: str
    name: str
    type_of_command: int
    params: tuple[Param, ...]
    data_objects: tuple[DataObject, ...]
    on_channel: bool = False
    """Whether the command goes down an open BIP channel instead of to the terminal: its
    destination device is then the channel the ``channel`` parameter picks (``21``..``27``),
    not the ``destination`` one."""


# -- The alphabets and the strings ------------------------------------------------


#: The GSM 7-bit default alphabet by septet value (3GPP TS 23.038 §6.2.1): one character a
#: septet, the line feed, the carriage return and the escape written as escapes.
_GSM7 = (
    "@£$¥èéùìòÇ\nØø\rÅå"
    "Δ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ"
    " !\"#¤%&'()*+,-./0123456789:;<=>?"
    "¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§"
    "¿abcdefghijklmnopqrstuvwxyzäöñüà"
)

#: Each character by its septet, the escape left out: it only ever introduces the next one.
_SEPTET = {char: value for value, char in enumerate(_GSM7) if char != "\x1b"}

#: The extension table (§6.2.1): each of these characters is the escape septet, then its own.
_EXT_SEPTET = {
    "\f": 0x0A,
    "^": 0x14,
    "{": 0x28,
    "}": 0x29,
    "\\": 0x2F,
    "[": 0x3C,
    "~": 0x3D,
    "]": 0x3E,
    "|": 0x40,
    "€": 0x65,
}

#: The characters a dialling string is made of, as TS 24.008 codes them, a nibble each.
_NIBBLES: dict[str, int] = {str(digit): digit for digit in range(10)} | {
    "*": 0x0A,
    "#": 0x0B,
    "a": 0x0C,
    "b": 0x0D,
    "c": 0x0E,
}


def _septets(text: str) -> list[int]:
    """The text as septets of the GSM default alphabet; a character of the extension table is
    the escape septet and its own."""
    septets: list[int] = []
    for char in text:
        if char in _SEPTET:
            septets.append(_SEPTET[char])
        elif char in _EXT_SEPTET:
            septets += [0x1B, _EXT_SEPTET[char]]
        else:
            raise ValueError(f"{char!r} is not in the GSM 7-bit alphabet")
    return septets


def _packed(septets: Sequence[int]) -> bytes:
    """Septets packed eight to seven octets (TS 23.038 §6.1.2), a carriage return padded in
    where seven bits would be left over, so that the end does not read as an ``@``."""
    if len(septets) % 8 == 7:
        septets = [*septets, 0x0D]
    out = bytearray()
    carry, bits = 0, 0
    for septet in septets:
        carry |= septet << bits
        bits += 7
        if bits >= 8:
            out.append(carry & 0xFF)
            carry >>= 8
            bits -= 8
    if bits:
        out.append(carry)
    return bytes(out)


def _ucs2(text: str) -> bytes:
    """The text in UCS2 (TS 23.038 §6.2.3): two bytes a character, the big end first.  What
    UCS2 has no code for is refused."""
    if any(ord(char) > 0xFFFF for char in text):
        raise ValueError("a character of it is outside UCS2")
    return text.encode("utf-16-be")


def _text_string(text: str, coding: int) -> tuple[int, bytes]:
    """A text string's data coding scheme and its bytes (TS 102 223 §8.49) under ``coding``.
    ``AUTO`` writes the text in the default alphabet, one character an octet, where it is in
    that alphabet at all, and in UCS2 where it is not."""
    if coding == AUTO:
        try:
            return 0x04, bytes(_septets(text))
        except ValueError:
            return 0x08, _ucs2(text)
    if coding == 0x00:
        return 0x00, _packed(_septets(text))
    if coding == 0x04:
        return 0x04, bytes(_septets(text))
    if coding == 0x08:
        return 0x08, _ucs2(text)
    raise ValueError(f"no such coding: {coding:#04x}")


def _alpha(text: str) -> bytes:
    """An alpha identifier, as the alpha identifier of EF ADN is coded: the default alphabet
    one character an octet, or UCS2 behind the ``80`` of TS 102 221 Annex A where the text is
    not in that alphabet."""
    try:
        return bytes(_septets(text))
    except ValueError:
        return b"\x80" + _ucs2(text)


def _ascii(text: str) -> bytes:
    """A text the specifications write in plain ASCII; anything else is refused."""
    try:
        return text.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("ASCII only") from exc


def _bcd(text: str) -> bytes:
    """A string of the dialling characters as BCD nibbles, the low nibble first, an ``F``
    padded in where they number an odd one."""
    nibbles: list[int] = []
    for char in text:
        nibble = _NIBBLES.get(char.lower())
        if nibble is None:
            raise ValueError(f"{char!r} is not one of 0-9, *, #, a, b, c")
        nibbles.append(nibble)
    if len(nibbles) % 2:
        nibbles.append(0x0F)
    return bytes(low | high << 4 for low, high in zip(nibbles[::2], nibbles[1::2], strict=True))


def _digits(text: str) -> str:
    """The digits of a called number: a leading ``+`` is not carried, the type of number
    says it."""
    digits = text.strip().removeprefix("+")
    if not (digits.isascii() and digits.isdigit()):
        raise ValueError("a number is digits, with a leading + at most")
    return digits


def _network_access_name(text: str) -> bytes:
    """A network access name as an APN is written (3GPP TS 23.003 §9.1): each label behind a
    byte saying how long it is."""
    out = bytearray()
    for label in text.strip().split("."):
        try:
            coded = label.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("ASCII only") from exc
        if not 1 <= len(coded) <= 0xFF:
            raise ValueError("labels of 1..255 ASCII characters, joined by dots")
        out.append(len(coded))
        out += coded
    return bytes(out)


def _sms_text(text: str, coding: int) -> tuple[int, bytes, int]:
    """The text as a short message carries it (TS 23.040 §9.2.3.16): the default alphabet
    packed, with the data coding scheme ``00`` and the length in septets, or UCS2 with ``08``
    and the length in octets.  ``AUTO`` takes the alphabet where the text is in it."""
    septets: list[int] | None = None
    if coding != 0x08:
        try:
            septets = _septets(text)
        except ValueError:
            if coding == 0x00:
                raise
    if septets is not None:
        return 0x00, _packed(septets), len(septets)
    coded = _ucs2(text)
    return 0x08, coded, len(coded)


def _sms_submit(v: Taken) -> bytes:
    """An SMS-SUBMIT (3GPP TS 23.040 §9.2.2.2) to the number given: its flags, its reference,
    the receiver, the protocol and the coding, the validity where one is given, then the user
    data behind its length."""
    validity = _octets(v, "validity")
    validity_format = 0  # no validity period
    match len(validity):
        case 0:
            pass
        case 1:
            validity_format = 0b10  # relative
        case 7:
            validity_format = 0b11  # absolute
        case _:
            raise ValueError("TP-VP is one byte (relative) or seven (absolute), or blank")
    first = 0x01  # SMS-SUBMIT; a duplicate is not rejected
    if _on(v, "srr"):
        first |= 0x20
    if _on(v, "udhi"):
        first |= 0x40
    if _on(v, "reply_path"):
        first |= 0x80
    if validity:
        first |= validity_format << 3
    try:
        receiver = _digits(_text_of(v, "to"))
        tpdu = bytearray((first, _chosen(v, "mr"), len(receiver), _chosen(v, "ton_npi")))
        tpdu += _bcd(receiver)
    except ValueError as exc:
        raise ValueError(f"TO: {exc}") from exc
    # The user data as typed stands as it is; otherwise the text is coded into it.
    data = _octets(v, "ud")
    text = _text_of(v, "text")
    if data:
        default_dcs = 0x04  # 8-bit data
        length = len(data)
    elif text:
        try:
            default_dcs, data, length = _sms_text(text, _chosen(v, "coding"))
        except ValueError as exc:
            raise ValueError(f"TEXT: {exc}") from exc
    else:
        raise ValueError("TEXT is needed")
    if length > 140:
        raise ValueError("an SMS carries at most 140 bytes of user data")
    coded = _octet(v, "dcs")
    tpdu += bytes((_chosen(v, "pid"), default_dcs if coded is None else coded))
    tpdu += validity
    tpdu.append(length)
    tpdu += data
    return bytes(tpdu)


# -- Parameters taken -------------------------------------------------------------


def _hex_of(value: object) -> bytes:
    """The bytes a hex field writes, spaced and prefixed as it likes; blank is none."""
    if isinstance(value, bytes):
        return value
    if not isinstance(value, str):
        raise ValueError("not hex")
    compact = value.strip().removeprefix("0x").replace(" ", "").replace(":", "")
    try:
        return bytes.fromhex(compact)
    except ValueError:
        raise ValueError(f"not hex: {value.strip()!r}") from None


def _one(param: Param, value: object) -> Value:
    """One parameter as filled in, judged by its kind; what is wrong with it is said by its
    label."""
    match param.kind:
        case "text":
            if not isinstance(value, str):
                raise ValueError(f"{param.label} must be text")
            if param.required and not value.strip():
                raise ValueError(f"{param.label} is needed")
            return value
        case "byte" | "hex":
            try:
                data = _hex_of(value)
            except ValueError as exc:
                raise ValueError(f"{param.label} is {exc}") from exc
            if param.kind == "hex":
                if param.required and not data:
                    raise ValueError(f"{param.label} is needed")
                return data
            if not data:
                if param.required:
                    raise ValueError(f"{param.label} is needed")
                return None
            if len(data) != 1:
                raise ValueError(f"{param.label} is one byte, like 81, not {len(data)}")
            return data[0]
        case "choice":
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError(f"{param.label} must be one of its choices")
            if value not in {chosen for _, chosen in param.choices}:
                raise ValueError(f"{param.label} must be one of its choices")
            return value
        case "flag":
            if not isinstance(value, bool):
                raise ValueError(f"{param.label} is on or off")
            return value
    raise AssertionError(param.kind)


def _qualifier(spec: CommandSpec, v: Taken) -> int:
    """The command qualifier: the one filled in where it was; else the bits the command's
    switches set, and the choice that is the qualifier itself."""
    typed = _octet(v, "qualifier")
    if typed is not None:
        return typed
    bits = 0
    for param in spec.params:
        if param.kind == "flag" and param.qualifier and _on(v, param.name):
            bits |= param.qualifier
        elif param.kind == "choice" and param.qualifier == 0xFF:
            bits |= _chosen(v, param.name)
    return bits


def _tlv(tag: int, value: bytes) -> bytes:
    """A comprehension TLV: the tag, the length — one byte, or ``81`` and the byte once past
    127 (TS 102 223 annex C) — then the value.  A value past what a length can say is past
    what one request carries altogether, and is said so."""
    if len(value) > 0xFF:
        raise ValueError(f"a data object of {len(value)} bytes: one request carries 5..255 bytes")
    if len(value) < 0x80:
        return bytes((tag, len(value))) + value
    return bytes((tag, 0x81, len(value))) + value


# -- What the views need of the catalog -------------------------------------------


def command_by_id(command_id: str) -> CommandSpec | None:
    """The command of the catalog with that id; ``None`` where there is none."""
    return next((spec for spec in COMMANDS if spec.id == command_id), None)


def field_id(param: Param) -> str:
    """The id of a parameter's box in a view, the same in the TUI and in the web page."""
    return f"pa-build-{param.name}"


def commands_to_json() -> list[dict[str, Any]]:
    """The catalog as a page reads it: each command with the parameters to ask for."""
    return [
        {
            "id": spec.id,
            "name": spec.name,
            "params": [_param_to_json(param) for param in spec.params],
        }
        for spec in COMMANDS
    ]


def _param_to_json(param: Param) -> dict[str, Any]:
    return {
        "name": param.name,
        "label": param.label,
        "kind": param.kind,
        "default": param.default,
        "required": param.required,
        "choices": [[label, value] for label, value in param.choices],
        "hint": param.hint,
    }


def build_proactive(command_id: str, values: Mapping[str, object] | None = None) -> bytes:
    """The proactive command ``command_id`` names, built from ``values`` by parameter name, as
    the bytes a card answers a FETCH with: the ``D0`` BER-TLV container around the command
    details, the device identities and the command's own data objects.  Every length is the
    builder's to fill in.  A parameter left out of ``values`` — of ``values`` left out whole —
    holds its default.

    Raises:
        ValueError: If the command is not in the catalog, or a parameter's value is not one
            it takes — said with the parameter's label — or the whole does not fit the
            5..255 bytes one request carries.
    """
    spec = command_by_id(command_id)
    if spec is None:
        raise ValueError(f"Unknown proactive command: {command_id!r}")
    if values is None:
        values = {}
    if not isinstance(values, Mapping):
        raise ValueError('"values" must be an object')
    v: dict[str, Value] = {
        param.name: _one(param, values.get(param.name, param.default)) for param in spec.params
    }
    details = bytes((_chosen(v, "command_number"), spec.type_of_command, _qualifier(spec, v)))
    # A command on an open channel addresses the channel, as the device it goes to.
    destination = _chosen(v, "channel") if spec.on_channel else _chosen(v, "destination")
    identities = bytes((_chosen(v, "source"), destination))
    tlvs = [_tlv(0x81, details), _tlv(0x82, identities)]
    for data_object in spec.data_objects:
        value = data_object.build(v)
        if value is not None:
            tlvs.append(_tlv(data_object.tag, value))
    cmd = d0_wrapped(b"".join(tlvs))
    # The box's own bounds: what is built is what one request can carry, or it is not built.
    parse_proactive_hex(cmd.hex())
    return cmd


# -- What the data objects are filled with ----------------------------------------


def _text_of(v: Taken, name: str) -> str:
    return cast(str, v[name])


def _octets(v: Taken, name: str) -> bytes:
    return cast(bytes, v[name])


def _octet(v: Taken, name: str) -> int | None:
    return cast("int | None", v[name])


def _chosen(v: Taken, name: str) -> int:
    return cast(int, v[name])


def _on(v: Taken, name: str) -> bool:
    return cast(bool, v[name])


def _text_object(v: Taken) -> bytes | None:
    """A text string: its data coding scheme, then the text coded by it."""
    try:
        dcs, data = _text_string(_text_of(v, "text"), _chosen(v, "coding"))
    except ValueError as exc:
        raise ValueError(f"TEXT: {exc}") from exc
    return bytes((dcs,)) + data


def _default_text_object(v: Taken) -> bytes | None:
    """The default text of a GET INPUT, coded as its text string is; left out where blank."""
    text = _text_of(v, "default_text")
    if not text:
        return None
    dcs, data = _text_string(text, AUTO)
    return bytes((dcs,)) + data


def _icon_object(v: Taken) -> bytes | None:
    """An icon identifier: whether it is not self-explanatory, and which record of EF IMG."""
    icon = _octet(v, "icon")
    if icon is None:
        return None
    return bytes((0x01 if _on(v, "icon_with_text") else 0x00, icon))


def _duration_object(v: Taken) -> bytes | None:
    interval = _octet(v, "duration")
    if interval is None:
        return None
    return bytes((_chosen(v, "duration_unit"), interval))


def _alpha_object(v: Taken) -> bytes | None:
    coded = _alpha(_text_of(v, "alpha"))
    return coded or None


def _ussd_object(v: Taken) -> bytes | None:
    """A USSD string (3GPP TS 31.111 §8.17): the data coding scheme, then the string as its
    scheme codes it — TS 29.002 leaves the string's structure to the scheme, by TS 23.038 —
    the default alphabet packed seven bits a character under ``0F``, or UCS2 under ``08``;
    ``AUTO`` takes the alphabet the string is written in."""
    text = _text_of(v, "ussd")
    coding = _chosen(v, "coding")
    try:
        if coding != 0x08:
            return b"\x0f" + _packed(_septets(text))
    except ValueError as exc:
        if coding == 0x0F:
            raise ValueError(f"USSD: {exc}") from exc
    try:
        return b"\x08" + _ucs2(text)
    except ValueError as exc:
        raise ValueError(f"USSD: {exc}") from exc


def _ss_object(v: Taken) -> bytes | None:
    """An SS string: the type and numbering plan, then the string in BCD."""
    try:
        return bytes((_chosen(v, "ton_npi"),)) + _bcd(_text_of(v, "ss"))
    except ValueError as exc:
        raise ValueError(f"SS STRING: {exc}") from exc


def _dtmf_object(v: Taken) -> bytes | None:
    try:
        return _bcd(_text_of(v, "dtmf"))
    except ValueError as exc:
        raise ValueError(f"DTMF: {exc}") from exc


def _tone_object(v: Taken) -> bytes | None:
    return bytes((_chosen(v, "tone"),))


def _url_object(v: Taken) -> bytes | None:
    try:
        return _ascii(_text_of(v, "url"))
    except ValueError as exc:
        raise ValueError(f"URL: {exc}") from exc


def _at_command_object(v: Taken) -> bytes | None:
    try:
        return _ascii(_text_of(v, "at_command"))
    except ValueError as exc:
        raise ValueError(f"AT CMD: {exc}") from exc


def _gateway_object(v: Taken) -> bytes | None:
    text = _text_of(v, "gateway")
    if not text:
        return None
    dcs, data = _text_string(text, AUTO)
    return bytes((dcs,)) + data


def _network_object(v: Taken) -> bytes | None:
    text = _text_of(v, "network")
    if not text:
        return None
    try:
        return _network_access_name(text)
    except ValueError as exc:
        raise ValueError(f"NETWORK: {exc}") from exc


def _browser_object(v: Taken) -> bytes | None:
    browser = _chosen(v, "browser")
    return None if browser == AUTO else bytes((browser,))


def _octet_object(name: str) -> Callable[[Taken], bytes | None]:
    """A data object of the one byte a parameter holds; ``None`` where it was left blank."""

    def build(v: Taken) -> bytes | None:
        octet = _octet(v, name)
        return None if octet is None else bytes((octet,))

    return build


def _octets_object(name: str) -> Callable[[Taken], bytes | None]:
    """A data object holding a parameter's bytes as they were typed; ``None`` where blank."""

    def build(v: Taken) -> bytes | None:
        return _octets(v, name) or None

    return build


def _switch_object(name: str) -> Callable[[Taken], bytes | None]:
    """A data object with no value, there where a switch is on."""

    def build(v: Taken) -> bytes | None:
        return b"" if _on(v, name) else None

    return build


def _bearer_object(v: Taken) -> bytes | None:
    """A bearer description: the type of bearer, then the parameters its bearer asks after —
    which the default bearer and a local link do not."""
    return bytes((_chosen(v, "bearer"),)) + _octets(v, "bearer_par")


def _two_bytes_object(name: str, label: str) -> Callable[[Taken], bytes | None]:
    """A data object of the two bytes a parameter holds; ``None`` where it was left blank."""

    def build(v: Taken) -> bytes | None:
        data = _octets(v, name)
        if not data:
            return None
        if len(data) != 2:
            raise ValueError(f"{label} is 2 bytes, like 02 00, not {len(data)} of them")
        return data

    return build


def _transport_object(v: Taken) -> bytes | None:
    """The UICC/terminal interface transport level: the protocol, then the port.  Left out
    where no port is given: the command then names no transport level, and the link is the
    UICC's own to make."""
    port = _octets(v, "port")
    if not port:
        return None
    if len(port) != 2:
        raise ValueError(f"PORT is 2 bytes, like 1F 90, not {len(port)} of them")
    return bytes((_chosen(v, "transport"),)) + port


# -- The catalog ------------------------------------------------------------------

_TEXT_CODING = (
    ("AUTO", AUTO),
    ("GSM 7-bit (04)", 0x04),
    ("GSM 7-bit packed (00)", 0x00),
    ("UCS2 (08)", 0x08),
)
_CODING_HINT = (
    "AUTO: the GSM 7-bit alphabet, one character an octet, where the text is in it; UCS2 where not"
)

_SMS_CODING = (
    ("AUTO", AUTO),
    ("GSM 7-bit packed (00)", 0x00),
    ("UCS2 (08)", 0x08),
)
_SMS_CODING_HINT = "AUTO: the GSM 7-bit alphabet, packed, where the text is in it; UCS2 where not"

#: A USSD string's scheme: TS 29.002 gives the string's structure to the scheme, by TS 23.038,
#: so ``0F`` — the default alphabet, as a cell broadcast names it — carries it packed.
_USSD_CODING = (
    ("AUTO", AUTO),
    ("GSM 7-bit packed (0F)", 0x0F),
    ("UCS2 (08)", 0x08),
)
_USSD_CODING_HINT = "AUTO: GSM 7-bit packed where the string is in it, UCS2 where not"

_TIME_UNITS = (("minutes", 0x00), ("seconds", 0x01), ("tenths of a second", 0x02))

_LOCAL_INFORMATION = (
    ("location info (00)", 0x00),
    ("IMEI (01)", 0x01),
    ("network measures (02)", 0x02),
    ("date, time, zone (03)", 0x03),
    ("language (04)", 0x04),
    ("access technology (06)", 0x06),
    ("ESN (07)", 0x07),
    ("IMEISV (08)", 0x08),
    ("search mode (09)", 0x09),
    ("battery state (0A)", 0x0A),
    ("MEID (0B)", 0x0B),
    ("broadcast info (0D)", 0x0D),
    ("access technologies (0E)", 0x0E),
    ("location, multi RAT (0F)", 0x0F),
    ("measures, multi RAT (10)", 0x10),
    ("supported RATs (1A)", 0x1A),
)

_LAUNCH_MODES = (
    ("if not running (00)", 0x00),
    ("use existing (02)", 0x02),
    ("close and relaunch (03)", 0x03),
)

_BROWSERS = (
    ("none", AUTO),
    ("default (00)", 0x00),
    ("WML (01)", 0x01),
    ("HTML (02)", 0x02),
    ("XHTML (03)", 0x03),
    ("CHTML (04)", 0x04),
)

#: The bearers a channel can go by (§8.52): the default one is whatever suits the transport
#: the command asks for, and a local link needs no network at all.
_BEARERS = (
    ("default (03)", 0x03),
    ("local link (04)", 0x04),
    ("CSD (01)", 0x01),
    ("GPRS, UTRAN, E-UTRAN (02)", 0x02),
    ("Bluetooth (05)", 0x05),
    ("IrDA (06)", 0x06),
    ("RS232 (07)", 0x07),
    ("CDMA2000 (08)", 0x08),
    ("USB (10)", 0x10),
)

#: How the UICC and the terminal's interface speak over a channel (§8.59): a protocol, and
#: where the connection goes.
_TRANSPORTS = (
    ("TCP client, remote (02)", 0x02),
    ("UDP client, remote (01)", 0x01),
    ("TCP client, local (05)", 0x05),
    ("UDP client, local (04)", 0x04),
    ("TCP server (03)", 0x03),
    ("direct channel (06)", 0x06),
)

#: The open channels a command can go down, as devices (§8.7): channel ``n`` is ``20+n``.
_CHANNELS = tuple(
    (f"channel {number} ({0x20 + number:02X})", 0x20 + number) for number in range(1, 8)
)

#: The tones a terminal knows (TS 102 223 §8.16); the general beep is the one by default.
_TONES = (
    ("general beep (10)", 0x10),
    ("dial tone (01)", 0x01),
    ("called subscriber busy (02)", 0x02),
    ("congestion (03)", 0x03),
    ("radio path acknowledge (04)", 0x04),
    ("radio path unavailable (05)", 0x05),
    ("error / special information (06)", 0x06),
    ("call waiting (07)", 0x07),
    ("ringing tone (08)", 0x08),
    ("positive acknowledgement (11)", 0x11),
    ("negative acknowledgement (12)", 0x12),
    ("ringing, the user's (13)", 0x13),
    ("SMS alert, the user's (14)", 0x14),
    ("critical alert (15)", 0x15),
    ("vibrate only (20)", 0x20),
    ("happy (30)", 0x30),
    ("sad (31)", 0x31),
    ("urgent action (32)", 0x32),
    ("question (33)", 0x33),
    ("message received (34)", 0x34),
    ("melody 1 (40)", 0x40),
    ("melody 2 (41)", 0x41),
    ("melody 3 (42)", 0x42),
    ("melody 4 (43)", 0x43),
    ("melody 5 (44)", 0x44),
    ("melody 6 (45)", 0x45),
    ("melody 7 (46)", 0x46),
    ("melody 8 (47)", 0x47),
)

_DEVICES = "81 UICC · 82 terminal · 83 network · 01 keypad · 02 display · 03 earpiece"


def _text(name: str, label: str, hint: str = "") -> Param:
    """A line of text the command cannot go without."""
    return Param(name, label, "text", hint=hint, required=True)


def _line(name: str, label: str, hint: str = "") -> Param:
    """A line of text that may be left blank."""
    return Param(name, label, "text", hint=hint)


def _byte(
    name: str,
    label: str,
    *,
    default: str = "",
    hint: str = "",
    required: bool = False,
) -> Param:
    """One byte as two hex digits; its default only ever named, so a hint cannot pass for it."""
    return Param(name, label, "byte", default, hint=hint, required=required)


def _hex(name: str, label: str, hint: str = "") -> Param:
    return Param(name, label, "hex", hint=hint)


def _choice(
    name: str,
    label: str,
    choices: Sequence[tuple[str, int]],
    default: int,
    *,
    qualifier: int = 0,
    hint: str = "",
) -> Param:
    return Param(name, label, "choice", default, tuple(choices), qualifier=qualifier, hint=hint)


def _switch(name: str, label: str, *, on: bool = False, bit: int = 0, hint: str = "") -> Param:
    return Param(name, label, "flag", on, qualifier=bit, hint=hint)


_CODING = _choice("coding", "CODING", _TEXT_CODING, AUTO, hint=_CODING_HINT)
_DURATION = _byte("duration", "DURATION", hint="01..FF units; blank = the terminal's own")
_DURATION_UNIT = _choice("duration_unit", "DUR UNIT", _TIME_UNITS, 0x01)
_ICON = _byte("icon", "ICON", hint="a record of EF IMG, 01..FF; blank = no icon")
_ICON_WITH_TEXT = _switch(
    "icon_with_text",
    "ICON+TEXT",
    on=True,
    hint="on: the icon is shown with the text; off: it stands in for the text",
)
#: A text formatting item as TS 23.040 §9.2.3.24.10.1.1 codes it: where the format starts,
#: how many characters it covers (``00``: the rest of the text), the formatting mode — bits 0
#: and 1 the alignment, bits 2 and 3 the size, bit 4 bold, 5 italic, 6 underlined, 7 struck
#: through — and the colours, a nibble each of the sixteen the clause names.
_TEXT_ATTR = _hex(
    "text_attr",
    "TEXT ATTR",
    "4 bytes an item: start, length, style (b4 bold, b5 italic, b6 underline, b7 strike), "
    "colour (high nibble background, low foreground)",
)
_FRAME = _byte("frame", "FRAME", hint="01..0F; blank = the default frame")
_ALPHA = _line("alpha", "ALPHA", "what the terminal may tell the user it is doing")
_NETWORK = _line("network", "NETWORK", "the APN, labels joined by dots, like internet")
_ALPHABET = _switch(
    "alphabet", "ALPHABET", bit=0x01, hint="off: digits only; on: the UCS2 switch's alphabet"
)
_UCS2 = _switch("ucs2", "UCS2", bit=0x02, hint="on: UCS2; off: the GSM 7-bit default alphabet")
_HELP = _switch("help", "HELP", bit=0x80, hint="help information is at hand")

#: OPEN CHANNEL's qualifier, a bit a switch (§6.6.27): whether the link is made at once, whether
#: the terminal reconnects by itself, and whether the link is made in the background.
_LINK_AT_ONCE = _switch(
    "immediate",
    "IMMEDIATE",
    bit=0x01,
    hint="on: the link is established at once; off: on demand, by the first SEND DATA",
)
_AUTO_RECONN = _switch(
    "auto_reconn",
    "AUTO RECONN",
    bit=0x02,
    hint="on: the terminal reconnects by itself should the link drop",
)
_BACKGROUND = _switch(
    "background",
    "BACKGROUND",
    bit=0x04,
    hint="on: with IMMEDIATE, the link is made in the background and the answer comes at once",
)
_BEARER = _choice("bearer", "BEARER", _BEARERS, 0x03, hint="the network the channel goes by")
_BEARER_PAR = _hex(
    "bearer_par",
    "BEARER PAR",
    "the parameters the bearer asks after, as it lays them out; blank = none",
)
_BUFFER = _hex(
    "buffer", "BUFFER", "2 bytes, how much of the terminal's buffer is asked for, like 02 00"
)
_DEST_ADDR = _hex(
    "dest_addr", "DEST ADDR", "21 and 4 bytes of IPv4, or 57 and 16 of IPv6: where the link goes"
)
_TRANSPORT = _choice(
    "transport",
    "TRANSPORT",
    _TRANSPORTS,
    0x02,
    hint="the protocol of the UICC/terminal interface, and which way the connection goes",
)
_PORT = _hex("port", "PORT", "2 bytes, like 1F 90 for 8080; blank names no transport level")
#: SEND DATA's qualifier: sent at once, or kept in the terminal's Tx buffer (§6.6.30).
_SEND_AT_ONCE = _switch(
    "immediate",
    "IMMEDIATE",
    on=True,
    bit=0x01,
    hint="on: sent at once; off: kept in the terminal's Tx buffer until a SEND DATA sends it",
)
_DATA = Param("data", "DATA", "hex", hint="the bytes to send, as hex", required=True)
#: RECEIVE DATA asks for this many bytes of the channel's receive buffer (§8.54).
_RX_LEN = _byte(
    "length",
    "RX LEN",
    default="FF",
    required=True,
    hint="01..FF: how many bytes to read; FF: as many as the buffer holds",
)
#: CLOSE CHANNEL's qualifier, for a packet data bearer (§6.6.28).
_SAME_NETWORK = _switch(
    "same_network",
    "SAME NET",
    bit=0x01,
    hint="on: the next command opens a channel on the same network and bearer; packet data only",
)

#: The start of what every command ends with: the qualifier, the command number, and the
#: source device.
_TAIL_LEAD = (
    _byte("qualifier", "QUALIFIER", hint="hex; blank = as the switches above set it"),
    _byte("command_number", "CMD NUM", default="01", required=True),
    _byte("source", "SRC DEV", default=SOURCE_UICC, required=True, hint=_DEVICES),
)

#: What every command to the terminal ends with: the lead, then the destination device.
_TAIL = (
    *_TAIL_LEAD,
    _byte("destination", "DST DEV", default=DESTINATION_TERMINAL, required=True, hint=_DEVICES),
)

#: What a command on an open channel ends with: the lead, then the channel it goes down —
#: picked from the open ones, in the place of a destination device.
_CHANNEL = _choice(
    "channel", "CHANNEL", _CHANNELS, 0x21, hint="the open channel the command goes down"
)
_CHANNEL_TAIL = (*_TAIL_LEAD, _CHANNEL)

_DECORATION = (
    DataObject(0x9E, _icon_object),
    DataObject(0xD0, _octets_object("text_attr")),
    DataObject(0xE8, _octet_object("frame")),
)


def _decorated(*params: Param) -> tuple[Param, ...]:
    return (*params, _ICON, _ICON_WITH_TEXT, _TEXT_ATTR, _FRAME)


def _with_duration(*params: Param) -> tuple[Param, ...]:
    return (*params, _DURATION, _DURATION_UNIT)


#: The commands of the catalog, as the dropdown lists them.
COMMANDS: tuple[CommandSpec, ...] = (
    CommandSpec(
        id="display_text",
        name="DISPLAY TEXT",
        type_of_command=0x21,
        params=(
            _text("text", "TEXT"),
            _CODING,
            _switch(
                "high_priority",
                "HIGH PRI",
                bit=0x01,
                hint="the text goes over what is on the screen",
            ),
            _switch(
                "user_clear",
                "USER CLEAR",
                on=True,
                bit=0x80,
                hint="on: the text stays until the user clears it; off: it goes after a delay",
            ),
            _switch(
                "immediate",
                "IMMEDIATE",
                hint="the terminal answers at once and keeps the text up",
            ),
            *_with_duration(),
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0x8D, _text_object),
            *_DECORATION[:1],
            DataObject(0xAB, _switch_object("immediate")),
            DataObject(0x84, _duration_object),
            *_DECORATION[1:],
        ),
    ),
    CommandSpec(
        id="run_at_command",
        name="RUN AT COMMAND",
        type_of_command=0x34,
        params=(
            _text("at_command", "AT CMD"),
            _ALPHA,
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0x85, _alpha_object),
            DataObject(0xA8, _at_command_object),
            *_DECORATION,
        ),
    ),
    CommandSpec(
        id="send_ss",
        name="SEND SS",
        type_of_command=0x11,
        params=(
            _text("ss", "SS STRING", "a service code, like *#06#"),
            _byte("ton_npi", "TON/NPI", default="91", required=True),
            _ALPHA,
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0x85, _alpha_object),
            DataObject(0x89, _ss_object),
            *_DECORATION,
        ),
    ),
    CommandSpec(
        id="send_sms",
        name="SEND SMS",
        type_of_command=0x13,
        params=(
            _text("to", "TO", "the receiver's digits"),
            _byte("ton_npi", "TON/NPI", default="91", required=True, hint="91: international"),
            _line("text", "TEXT"),
            _choice("coding", "CODING", _SMS_CODING, AUTO, hint=_SMS_CODING_HINT),
            _byte("dcs", "TP-DCS", hint="blank = 00 for 7-bit, 08 for UCS2, 04 for typed data"),
            _byte("pid", "TP-PID", default="00", required=True),
            _byte("mr", "TP-MR", default="00", required=True),
            # Command qualifier bit 1, "SMS packing by the terminal required", is no switch
            # here: it asks for the TPDU in another shape — a user data header, the text
            # unpacked — that is not written in this module.  QUALIFIER sets it by hand.
            _switch("srr", "SRR", hint="a status report is asked of the network"),
            _switch("reply_path", "RP", hint="the reply goes by the service centre"),
            _switch("udhi", "UDHI", hint="the typed user data starts with a header"),
            _hex("validity", "TP-VP", "1 byte relative, 7 bytes absolute; blank: none"),
            _hex("ud", "TP-UD HEX", "the user data as typed, instead of the text"),
            _hex("smsc", "SMSC", "the service centre: TON/NPI, then the digits in BCD"),
            _ALPHA,
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0x85, _alpha_object),
            DataObject(0x86, _octets_object("smsc")),
            DataObject(0x8B, _sms_submit),
            *_DECORATION,
        ),
    ),
    CommandSpec(
        id="provide_local_information",
        name="PROVIDE LOCAL INFORMATION",
        type_of_command=0x26,
        params=(
            _choice("information", "INFORMATION", _LOCAL_INFORMATION, 0x00, qualifier=0xFF),
            *_TAIL,
        ),
        data_objects=(),
    ),
    CommandSpec(
        id="launch_browser",
        name="LAUNCH BROWSER",
        type_of_command=0x15,
        params=(
            _text("url", "URL"),
            _choice("mode", "LAUNCH MODE", _LAUNCH_MODES, 0x00, qualifier=0xFF),
            _choice("browser", "BROWSER", _BROWSERS, AUTO),
            _hex(
                "bearers",
                "BEARERS",
                "in order of liking: 00 SMS · 01 CSD · 03 packet switched; blank = none",
            ),
            _NETWORK,
            _line("gateway", "GATEWAY", "the gateway or proxy's identity, for the bearer"),
            _hex("prov_file", "PROV FILE", "path to the provisioning file, like 3F007F106F52"),
            _ALPHA,
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0xB0, _browser_object),
            DataObject(0xB1, _url_object),
            DataObject(0xB2, _octets_object("bearers")),
            DataObject(0xB3, _octets_object("prov_file")),
            DataObject(0xC7, _network_object),
            DataObject(0x8D, _gateway_object),  # the gateway or proxy's identity
            DataObject(0x85, _alpha_object),
            *_DECORATION,
        ),
    ),
    CommandSpec(
        id="more_time",
        name="MORE TIME",
        type_of_command=0x02,
        params=_TAIL,
        data_objects=(),
    ),
    CommandSpec(
        id="play_tone",
        name="PLAY TONE",
        type_of_command=0x20,
        params=(
            _choice("tone", "TONE", _TONES, 0x10),
            _switch("vibrate", "VIBRATE", bit=0x01, hint="vibrate too, where the terminal can"),
            _ALPHA,
            *_with_duration(),
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0x85, _alpha_object),
            DataObject(0x8E, _tone_object),
            DataObject(0x84, _duration_object),
            *_DECORATION,
        ),
    ),
    CommandSpec(
        id="get_inkey",
        name="GET INKEY",
        type_of_command=0x22,
        params=(
            _text("text", "TEXT"),
            _CODING,
            _ALPHABET,
            _UCS2,
            _switch("yes_no", "YES/NO", bit=0x04, hint="a yes or a no is asked, not a character"),
            _switch(
                "immediate_digit",
                "IMMED DIGIT",
                bit=0x08,
                hint="one key of 0-9, * and # answers at once, not shown",
            ),
            _HELP,
            *_with_duration(),
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0x8D, _text_object),
            *_DECORATION[:1],
            DataObject(0x84, _duration_object),
            *_DECORATION[1:],
        ),
    ),
    CommandSpec(
        id="get_input",
        name="GET INPUT",
        type_of_command=0x23,
        params=(
            _text("text", "TEXT"),
            _CODING,
            _ALPHABET,
            _UCS2,
            _switch("hidden", "HIDDEN", bit=0x04, hint="what is entered is not revealed"),
            _switch("packed", "PACKED", bit=0x10, hint="the answer comes packed, as an SMS is"),
            _HELP,
            _byte("min_len", "MIN LEN", default="00", required=True, hint="00: no minimum"),
            _byte("max_len", "MAX LEN", default="FF", required=True, hint="FF: no maximum"),
            _line("default_text", "DEFAULT", "offered to the user to take, change or drop"),
            *_with_duration(),
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0x8D, _text_object),
            DataObject(0x91, lambda v: bytes((_chosen(v, "min_len"), _chosen(v, "max_len")))),
            DataObject(0x97, _default_text_object),
            *_DECORATION,
            DataObject(0x84, _duration_object),
        ),
    ),
    CommandSpec(
        id="send_ussd",
        name="SEND USSD",
        type_of_command=0x12,
        params=(
            _text("ussd", "USSD STRING", "like *#06#"),
            _choice("coding", "CODING", _USSD_CODING, AUTO, hint=_USSD_CODING_HINT),
            _ALPHA,
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0x85, _alpha_object),
            DataObject(0x8A, _ussd_object),
            *_DECORATION,
        ),
    ),
    CommandSpec(
        id="send_dtmf",
        name="SEND DTMF",
        type_of_command=0x14,
        params=(_text("dtmf", "DTMF", "0-9, *, #, a, b, c"), _ALPHA, *_decorated(), *_TAIL),
        data_objects=(
            DataObject(0x85, _alpha_object),
            DataObject(0xAC, _dtmf_object),
            *_DECORATION,
        ),
    ),
    CommandSpec(
        id="set_up_idle_mode_text",
        name="SET UP IDLE MODE TEXT",
        type_of_command=0x28,
        params=(_text("text", "TEXT"), _CODING, *_decorated(), *_TAIL),
        data_objects=(DataObject(0x8D, _text_object), *_DECORATION),
    ),
    # -- The Bearer Independent Protocol: a channel opened, written to, read from, asked
    #    after and closed (§6.6.27–31).  Only OPEN CHANNEL goes to the terminal; the rest go
    #    down the channel it opened.
    CommandSpec(
        id="open_channel",
        name="OPEN CHANNEL",
        type_of_command=0x40,
        params=(
            _ALPHA,
            _LINK_AT_ONCE,
            _AUTO_RECONN,
            _BACKGROUND,
            _BEARER,
            _BEARER_PAR,
            _BUFFER,
            _NETWORK,
            _DEST_ADDR,
            _TRANSPORT,
            _PORT,
            *_decorated(),
            *_TAIL,
        ),
        data_objects=(
            DataObject(0x85, _alpha_object),
            DataObject(0xB5, _bearer_object),
            DataObject(0xB9, _two_bytes_object("buffer", "BUFFER")),
            DataObject(0xC7, _network_object),
            DataObject(0xBE, _octets_object("dest_addr")),
            DataObject(0xBC, _transport_object),
            *_DECORATION,
        ),
    ),
    CommandSpec(
        id="close_channel",
        name="CLOSE CHANNEL",
        type_of_command=0x41,
        params=(_SAME_NETWORK, _ALPHA, *_decorated(), *_CHANNEL_TAIL),
        data_objects=(DataObject(0x85, _alpha_object), *_DECORATION),
        on_channel=True,
    ),
    CommandSpec(
        id="receive_data",
        name="RECEIVE DATA",
        type_of_command=0x42,
        params=(_RX_LEN, _ALPHA, *_decorated(), *_CHANNEL_TAIL),
        data_objects=(
            DataObject(0x85, _alpha_object),
            DataObject(0xB7, _octet_object("length")),
            *_DECORATION,
        ),
        on_channel=True,
    ),
    CommandSpec(
        id="send_data",
        name="SEND DATA",
        type_of_command=0x43,
        params=(
            _DATA,
            _SEND_AT_ONCE,
            _ALPHA,
            *_decorated(),
            *_CHANNEL_TAIL,
        ),
        data_objects=(
            DataObject(0x85, _alpha_object),
            DataObject(0xB6, _octets_object("data")),
            *_DECORATION,
        ),
        on_channel=True,
    ),
    CommandSpec(
        id="get_channel_status",
        name="GET CHANNEL STATUS",
        type_of_command=0x44,
        params=_TAIL,
        data_objects=(),
    ),
)
