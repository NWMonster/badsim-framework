"""ISO 7816 / GSM 11.11 / 3GPP know-how shared by every part that talks about APDUs.

Instruction names, status words and their meanings live here, so that the console, the TUI,
the capture and the card dumper describe them the same way.
"""

from __future__ import annotations

# Common ISO 7816-4 / GSM 11.11 / 3GPP TS 31.102 / ETSI TS 102 221 INS names
_INS_NAMES: dict[int, str] = {
    0x04: "DEACTIVATE FILE",
    0x10: "TERMINAL PROFILE",
    0x12: "FETCH",
    0x14: "TERMINAL RESPONSE",
    0x20: "VERIFY PIN",
    0x24: "CHANGE PIN",
    0x26: "DISABLE PIN",
    0x28: "ENABLE PIN",
    0x2C: "UNBLOCK PIN",
    0x44: "ACTIVATE FILE",
    0x70: "MANAGE CHANNEL",
    0x84: "GET CHALLENGE",
    0x88: "AUTHENTICATE",
    0xA2: "SEARCH RECORD",
    0xA4: "SELECT",
    0xB0: "READ BINARY",
    0xB2: "READ RECORD",
    0xC0: "GET RESPONSE",
    0xC2: "ENVELOPE",
    0xCA: "GET DATA",
    0xD6: "UPDATE BINARY",
    0xDC: "UPDATE RECORD",
    0xF2: "STATUS",
}

#: Status words that mean one particular thing, by ``(SW1, SW2)``.
_SW_MEANINGS: dict[tuple[int, int], str] = {
    (0x67, 0x00): "WRONG LENGTH",
    (0x69, 0x82): "SECURITY NOT SATISFIED",
    (0x69, 0x85): "CONDITIONS NOT SATISFIED",
    (0x69, 0x86): "COMMAND NOT ALLOWED (NO EF SELECTED)",
    (0x6A, 0x80): "INCORRECT DATA",
    (0x6A, 0x82): "FILE NOT FOUND",
    (0x6A, 0x83): "RECORD NOT FOUND",
    (0x6A, 0x86): "INCORRECT P1/P2",
    (0x6A, 0x88): "REFERENCED DATA NOT FOUND",
    (0x6A, 0x87): "Lc INCONSISTENT WITH P1-P2",
    (0x6B, 0x00): "WRONG OFFSET (BEYOND EOF)",
    (0x6D, 0x00): "INS NOT SUPPORTED",
    (0x6E, 0x00): "CLA NOT SUPPORTED",
    (0x6F, 0x00): "INTERNAL / ABORT",
    (0x94, 0x04): "FILE NOT FOUND (GSM)",
    (0x98, 0x04): "REFERENCE DATA NOT FOUND (PIN)",
}

#: SW1 values meaning "data is waiting", with what kind of data.
_DATA_PENDING: dict[int, str] = {
    0x61: "MORE DATA",
    0x91: "PROACTIVE",
    0x9F: "GSM RESPONSE",
}


def fmt_hex(data: bytes) -> str:
    """Format bytes as uppercase space-separated hex."""
    return " ".join(f"{b:02X}" for b in data)


#: A command is at least its header: CLA INS P1 P2 P3.
_APDU_HEADER_LEN = 5


def parse_apdu_hex(text: str) -> bytes:
    """The bytes of a command typed as hex.

    ``00A4000C023F00``, ``00 A4 00 0C 02 3F 00`` and ``00:a4:00:0c:02:3f:00`` all read the
    same, so that a command can be pasted the way it is written anywhere else.

    Raises:
        ValueError: If ``text`` is not hex, or is shorter than a command's 5-byte header.
    """
    compact = text.strip().replace(" ", "").replace(":", "")
    try:
        apdu = bytes.fromhex(compact)
    except ValueError as exc:
        raise ValueError(f"Invalid hex APDU: {text.strip()!r}") from exc
    if len(apdu) < _APDU_HEADER_LEN:
        raise ValueError(f"APDU must be at least 5 bytes (got {len(apdu)})")
    return apdu


#: The instructions whose P3 says how much of an answer to expect, not how long their
#: command data is: everything after the header is the card's answer (a GET RESPONSE
#: waits on a 61xx, a READ BINARY on its Le, and so on).  Every other instruction's P3
#: is the length of the command data that follows the header.  The set is the one that
#: reads a real modem's session whole (tests/test_capture_trace.py).
RESPONSE_ONLY_INS = frozenset(
    {
        0x76,  # INTERSECT
        0x78,  # GET CHANNEL STATUS / ERASE BINARY
        0x7A,  # SET LIMIT / RESIZE FILE
        0x84,  # GET CHALLENGE
        0x88,  # AUTHENTICATE (3G, answer-only on the wire as a modem runs it)
        0x89,  # AUTHENTICATE (GSM 11.11's own)
        0xB0,  # READ BINARY
        0xB2,  # READ RECORD
        0xC0,  # GET RESPONSE
        0xF2,  # STATUS
        0x12,  # FETCH
    }
)


def split_apdu_exchange(tpdu: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    """Split a whole exchange — the command's TPDU and the card's answer in one run of
    bytes — into its header, command data, response data and status word.

    That run of bytes is what a capture file holds in each of its packets: the header
    CLA INS P1 P2 P3, then whatever the command carried, then the card's answer, then
    its status word.  Where the command carried nothing of its own, everything between
    the header and the status word is the card's answer; where it did, P3 says how
    much of it was command data and the rest is the answer.

    An exchange cut short (no status word of its own) is split as well as it can be:
    a lone byte after the header cannot be a status word, so it is taken for answer.
    """
    if len(tpdu) < _APDU_HEADER_LEN:
        return tpdu, b"", b"", b""
    hdr = tpdu[:_APDU_HEADER_LEN]
    rest = tpdu[_APDU_HEADER_LEN:]
    if len(rest) >= 2:
        sw, body = rest[-2:], rest[:-2]
    else:  # nothing but a lone byte, or nothing at all: no status word came
        sw, body = b"", rest
    if hdr[1] in RESPONSE_ONLY_INS:
        return hdr, b"", body, sw
    p3 = hdr[4]
    return hdr, body[:p3], body[p3:], sw


def describe_apdu_command(hdr: bytes) -> str:
    """Return a concise human-readable name for a 5-byte APDU header."""
    if len(hdr) < 2:
        return "UNKNOWN"
    cla, ins = hdr[0], hdr[1]
    if cla == 0xF0:
        if ins == 0x12:
            return "LOCAL_PROACTIVE"
        if ins == 0x13:
            return "LOCAL_MODE_CTRL"
        if ins == 0xF6:
            return "LOCAL_BOOT"
        if ins == 0x84:
            return "LOCAL_DIAG"
        return f"LOCAL_MAINT(0x{ins:02X})"
    if cla == 0xA0 and ins == 0x88:
        return "RUN GSM ALGO"
    return _INS_NAMES.get(ins, f"INS_0x{ins:02X}")


def describe_sw(sw: bytes) -> tuple[str, str]:
    """Return ``(description, severity)`` for a status word.

    ``severity`` is ``ok``, ``warn`` or ``err``.
    """
    if len(sw) != 2:
        return ("INVALID SW", "err")
    sw1, sw2 = sw[0], sw[1]
    if (sw1, sw2) == (0x90, 0x00):
        return ("OK", "ok")
    if sw1 in _DATA_PENDING:
        return (f"{_DATA_PENDING[sw1]} ({sw2}B)", "ok")
    if sw1 == 0x6C:
        return (f"WRONG Le (expect {sw2}B)", "warn")
    if sw1 in (0x62, 0x63):
        return ("WARNING", "warn")
    return (_SW_MEANINGS.get((sw1, sw2), f"SW={sw1:02X}{sw2:02X}"), "err")


def explain_sw(sw: bytes) -> str:
    """Why a status word is an error, in words, followed by its hex value."""
    description, _severity = describe_sw(sw)
    if description.startswith("SW=") or description == "INVALID SW":
        return f"error [SW {sw.hex().upper()}]"
    return f"{description} [SW {sw.hex().upper()}]"
