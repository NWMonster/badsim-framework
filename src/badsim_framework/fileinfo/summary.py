"""One line on what a file's decoded content says, to show beside its bytes.

A few files are read for one thing — the IMSI, who the provider is, a number in the phone book —
and each gets its line, in the shape the views have always shown.  The rest say what their first
few fields say; bytes are left to the hex dump, and a file with nothing but bytes says nothing.
"""

from __future__ import annotations

import re
from typing import Any

from badsim_framework.fileinfo.shape import merged

#: A run of hex digits: how a field's bytes are given.
_HEX = re.compile(r"[0-9a-f]+")

#: How many of a file's fields its line speaks of, where the file has no line of its own.
_MOST_FIELDS = 3


def one_line(value: object) -> str:
    """What decoded content says, in one line; "" where it says nothing."""
    if isinstance(value, list):
        rules = _rules(value)
        if rules is not None:
            return rules
        said = [line for line in (one_line(item) for item in value) if line]
        return ", ".join(said)
    if not isinstance(value, dict):
        return "" if value is None else str(value)
    # A collection given under its tag — an application in EF.DIR — is the one thing it reads as.
    if len(value) == 1:
        spread = merged(next(iter(value.values())))
        if spread is not None:
            value = spread
    if value.get("imsi"):
        return f"IMSI {_imsi(str(value['imsi']))}"
    if value.get("iccid"):
        return f"ICCID {value['iccid']}"
    if value.get("spn"):
        return f"SPN {_text(str(value['spn']))}"
    if "dialing_nr" in value:
        return _number(value)
    if value.get("application_id"):
        label = _text(str(value.get("application_label") or ""))
        aid = _hex_of(value["application_id"]).upper()
        return f"AID {aid} {label}".rstrip()
    if value.get("mcc") and value.get("mnc"):
        acts = " ".join(str(act) for act in value.get("act") or [])
        return f"{value['mcc']}-{value['mnc']} {acts}".rstrip()
    if value and all(isinstance(item, dict) and "activated" in item for item in value.values()):
        on = [str(number) for number, item in value.items() if item["activated"]]
        if not on:
            return "no service switched on"
        more = f" … ({len(on)})" if len(on) > _MOST_FIELDS * 2 else ""
        return f"{len(on)} services switched on: " + ", ".join(on[: _MOST_FIELDS * 2]) + more
    if value and all(isinstance(flag, bool) for flag in value.values()):
        on = [str(flag) for flag, set_to in value.items() if set_to]
        return " ".join(on) + " set" if on else "none set"
    return _fields_of(value)


#: How many digits of an IMSI are its network code, as the line has always taken them.  An
#: IMSI does not say how long its network code is — two digits or three — and a table of which
#: countries use which is the specifications' business, not this line's.
_NETWORK_DIGITS = 2


def _imsi(digits: str) -> str:
    """An IMSI as it is written: the mobile country code, the network code, the rest."""
    return f"{digits[:3]}-{digits[3 : 3 + _NETWORK_DIGITS]}-{digits[3 + _NETWORK_DIGITS :]}"


def _number(record: dict[str, object]) -> str:
    """A phone book record: the name, then the number, with a ``+`` where it is international."""
    name = _text(str(record.get("alpha_id") or ""))
    digits = str(record.get("dialing_nr") or "")
    ton_npi = record.get("ton_npi")
    if digits and isinstance(ton_npi, dict) and ton_npi.get("type_of_number") == "international":
        digits = "+" + digits
    return f"{name} {digits}".strip()


def _fields_of(value: dict[str, object]) -> str:
    """What a file's first few fields say, skipping its bytes, what is off and what is unused."""
    said = []
    for name, item in value.items():
        if not isinstance(item, (int, str)) or isinstance(item, bool):
            continue
        if isinstance(item, str) and (not item or (_HEX.fullmatch(item) and len(item) % 2 == 0)):
            continue
        if name.startswith("rfu"):
            continue
        said.append(f"{name} {item}")
        if len(said) == _MOST_FIELDS:
            break
    return "; ".join(said)


def _rules(value: list[Any]) -> str | None:
    """An access rule table — EF.ARR — rule by rule, each as what it allows and by whose leave;
    None where the list is not one."""
    lines = []
    for item in value:
        rule = merged(item) if isinstance(item, list) else item
        if not isinstance(rule, dict) or not ("access_mode" in rule or "command_header" in rule):
            return None
        modes = rule.get("access_mode")
        allows = " ".join(str(mode) for mode in modes) if isinstance(modes, list) else ""
        head = rule.get("command_header")
        if not allows:
            allows = f"INS {head['INS']:02X}" if isinstance(head, dict) and "INS" in head else ""
        by = (
            str(rule["control_reference_template"])
            if "control_reference_template" in rule
            else "always"
            if "always" in rule
            else "never"
            if "never" in rule
            else ""
        )
        lines.append(f"{allows}: {by}" if by else allows)
    return "; ".join(lines)


def _text(value: str) -> str:
    """A name as stored, without the padding pySim reads as ``@``, or as nothing."""
    return value.rstrip("@").strip()


def _hex_of(value: object) -> str:
    """An application identifier as pySim gives it — bytes, or hex already — as hex."""
    return value.hex() if isinstance(value, (bytes, bytearray)) else str(value)
