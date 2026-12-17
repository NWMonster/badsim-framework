"""Card Application Toolkit decoding for the inspector: the proactive command a FETCH
delivers, and the TERMINAL RESPONSE the reader answers it with (ETSI TS 102 223, 3GPP
TS 31.111).

pySim's own CAT parsers do the reading — ``pySim.cat.ProactiveCommand`` finds a command's
command details first, then reads the rest of it by the command's type; ``pySim.cat.
TerminalResponse`` reads the reply's comprehension TLVs as they come.  What pySim makes of
the bytes is arranged for reading by ``fileinfo.shape``, the same shaping a card file's
content gets, so the TUI and the web list a proactive exchange's fields as they list a
file's.  A FETCH's answer arrives two ways here: in the ``D0`` BER-TLV container a card
delivers it in — the way the builder under the proactive box writes it too — or as the bare
comprehension TLVs, which have the container wrapped around them before pySim sees them.

pySim not installed is a quiet matter: one line says so, once, and the inspector keeps to
the hex dump, as before it.
"""

from __future__ import annotations

import logging
import sys
import threading
from dataclasses import dataclass
from typing import Any, cast

from badsim_framework.fileinfo.shape import Field, shape

logger = logging.getLogger(__name__)

#: Instruction byte of FETCH and of TERMINAL RESPONSE (ETSI TS 102 221 §11.2 / GSM 11.14).
_INS_FETCH = 0x12
_INS_TERMINAL_RESPONSE = 0x14

#: CLA reserved for the BadSIM local maintenance commands (never the card's own FETCH).
_CLA_LOCAL_MAINT = 0xF0


def is_fetch(cmd_hdr: bytes) -> bool:
    """Whether ``cmd_hdr`` is a FETCH command (``INS = 0x12``, non-local CLA)."""
    return len(cmd_hdr) >= 2 and cmd_hdr[0] != _CLA_LOCAL_MAINT and cmd_hdr[1] == _INS_FETCH


def is_terminal_response(cmd_hdr: bytes) -> bool:
    """Whether ``cmd_hdr`` is a TERMINAL RESPONSE command (``INS = 0x14``, non-local CLA)."""
    return (
        len(cmd_hdr) >= 2
        and cmd_hdr[0] != _CLA_LOCAL_MAINT
        and cmd_hdr[1] == _INS_TERMINAL_RESPONSE
    )


@dataclass(frozen=True, slots=True)
class CatDecoded:
    """What pySim read of a proactive command or of a TERMINAL RESPONSE.

    ``name`` is the command the bytes carry ("MORE TIME"), as the command details say it.
    What could not be read is said in ``note`` — pySim was in, but the bytes were not as
    the specifications lay them out.  ``fields`` is the tree the views list.
    """

    name: str = ""
    fields: tuple[Field, ...] = ()
    note: str = ""


@dataclass(frozen=True, slots=True)
class _Parsers:
    """The two pySim classes the decoding goes by, read once and kept."""

    proactive: Any  # pySim.cat.ProactiveCommand
    terminal_response: Any  # pySim.cat.TerminalResponse


#: Read without the lock once pySim's CAT is in: it arrives whole, or not at all.
_parsers: Any = object()  # an object() is neither a _Parsers nor None: not read yet
_lock = threading.Lock()


def _parsers_in() -> _Parsers | None:
    """pySim's CAT parsers, read the once; ``None`` where pySim is not in."""
    global _parsers
    if not isinstance(_parsers, _Parsers) and _parsers is not None:
        with _lock:
            if not isinstance(_parsers, _Parsers) and _parsers is not None:
                try:
                    from pySim.cat import ProactiveCommand, TerminalResponse
                except ModuleNotFoundError as exc:
                    logger.info(
                        "pySim is not installed (%s): proactive commands stay as their hex", exc
                    )
                    _parsers = None
                except Exception as exc:
                    logger.warning(
                        "pySim's CAT parsers could not be read (%s: %s): "
                        "proactive commands stay as their hex",
                        type(exc).__name__,
                        exc,
                    )
                    _parsers = None
                else:
                    _parsers = _Parsers(
                        proactive=ProactiveCommand, terminal_response=TerminalResponse
                    )
                    _mend(sys.modules[ProactiveCommand.__module__])
    return cast("_Parsers | None", _parsers)


#: A LAUNCH BROWSER of a one-character URL, and a DISPLAY TEXT of one character with one text
#: formatting item: the least that makes pySim read each of the two data objects it fails on.
_LAUNCH_BROWSER = bytes.fromhex("D0 0C 81 03 01 15 00 82 02 81 82 B1 01 78")
_TEXT_ATTRIBUTE = bytes.fromhex("D0 13 81 03 01 21 80 82 02 81 82 8D 02 04 61 D0 04 00 00 00 00")


def _reads(pysim_cat: Any, command: bytes) -> bool:
    """Whether pySim, as it is, reads ``command`` through."""
    try:
        pysim_cat.ProactiveCommand().from_tlv(command)
    except Exception:
        return False
    return True


def _text_formatting_items(do: bytes) -> dict[str, dict[str, int]]:
    """A text attribute's value as what it holds: its text formatting items of four bytes each —
    where the format starts, how many characters it covers, the formatting mode, the colours
    (3GPP TS 23.040 §9.2.3.24.10.1.1) — each under a name of its own, and in a dictionary and
    not a list: pySim flattens a list of dictionaries on its way to the fields, and loses them."""
    return {
        f"item_{number}": {
            "position": do[at],
            "length": do[at + 1],
            "mode": do[at + 2],
            "colour": do[at + 3],
        }
        for number, at in enumerate(range(0, len(do) - 3, 4), start=1)
    }


def _text_attribute_bytes(mended: Any) -> bytes:
    """A text attribute that was mended to its items, written back as the bytes they are."""
    return b"".join(
        bytes((item["position"], item["length"], item["mode"], item["colour"]))
        for item in mended.decoded.values()
    )


def _mend(pysim_cat: Any) -> None:
    """Mend what the installed pySim cannot read of what a card sends, where it cannot read it.

    Two data objects pySim fails on as installed: ``Url``, built on ``GsmString(GreedyBytes)``
    — a call that asks construct for as many octets as ``GreedyBytes`` counts, so that every
    LAUNCH BROWSER fails on it — and ``TextAttribute``, of which it reads nothing, so that every
    command with a text attribute fails.  Each is tried on a command carrying it, and mended
    only where that fails: the URL as the string of the GSM default alphabet it is, the text
    attribute as its formatting items.  A pySim that reads either by itself is not touched, and
    one that will not take the mending reads the rest as before: a command is still said whole,
    or said unreadable.
    """
    if not _reads(pysim_cat, _LAUNCH_BROWSER):
        try:
            # The adapter pySim's own alpha identifiers are read by, out of the construct
            # module pySim itself was loaded from.
            construct = sys.modules["osmocom.construct"]
            pysim_cat.Url._construct = construct.GsmStringAdapter(construct.GreedyBytes)
        except Exception as exc:
            logger.info(
                "pySim's reading of a URL could not be mended (%s: %s)", type(exc).__name__, exc
            )
    if not _reads(pysim_cat, _TEXT_ATTRIBUTE):
        try:
            pysim_cat.TextAttribute._from_bytes = lambda self, do: _text_formatting_items(do)
            pysim_cat.TextAttribute._to_bytes = _text_attribute_bytes
        except Exception as exc:
            logger.info(
                "pySim's reading of a text attribute could not be mended (%s: %s)",
                type(exc).__name__,
                exc,
            )


def decode_proactive_command(data: bytes) -> CatDecoded | None:
    """The proactive command a FETCH brought, read by pySim; ``None`` where pySim is not in.

    A card delivers the command in its ``D0`` BER-TLV container, and the box may hold it
    that way — the builder writes it so — or as the bare comprehension TLVs, which have the
    container wrapped around them here.  Bytes pySim cannot read come back as a note: the
    hex dump beside them speaks for itself.
    """
    parsers = _parsers_in()
    if parsers is None or not data:
        return None
    try:
        pcmd = parsers.proactive()
        pcmd.from_tlv(data if data[0] == 0xD0 else d0_wrapped(data))
    except Exception as exc:
        return CatDecoded(note=f"pySim could not read it ({type(exc).__name__}: {exc})")
    return CatDecoded(name=_command_name(pcmd.decoded), fields=shape(pcmd.to_dict()))


def decode_terminal_response(data: bytes) -> CatDecoded | None:
    """The TERMINAL RESPONSE a reader gave a proactive command, read by pySim; ``None``
    where pySim is not in."""
    parsers = _parsers_in()
    if parsers is None or not data:
        return None
    try:
        tr = parsers.terminal_response()
        tr.from_tlv(data)
    except Exception as exc:
        return CatDecoded(note=f"pySim could not read it ({type(exc).__name__}: {exc})")
    return CatDecoded(name=_command_name(tr), fields=shape(tr.to_dict()))


def _command_name(parsed: Any) -> str:
    """A command's name from its command details, as the specifications write it: "MORE
    TIME", not the number the byte carries.  Nothing is said where no command details came."""
    for child in getattr(parsed, "children", ()):
        if type(child).__name__ != "CommandDetails":
            continue
        said = str(child.decoded.get("type_of_command") or "")
        return "" if said.isdigit() else said.replace("_", " ").upper()
    return ""


def d0_wrapped(data: bytes) -> bytes:
    """The ``D0`` BER-TLV container around bare comprehension TLVs: the tag, then the
    length — one byte while it fits, a count of length bytes then the length when it does
    not — then the bytes."""
    if len(data) < 0x80:
        return bytes((0xD0, len(data))) + data
    length = len(data).to_bytes((len(data).bit_length() + 7) // 8, "big")
    return bytes((0xD0, 0x80 | len(length))) + length + data
