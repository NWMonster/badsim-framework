"""pySim's decoded content, arranged for reading: a tree of fields a screen lists.

What a decoder returns is plain data — dictionaries, lists, bytes and scalars — in the shape the
specification's syntax has, which is not always the shape to read.  So:

* a dictionary's entries each are a field, named by their key;
* a list of one-key dictionaries — how pySim gives a BER-TLV collection — reads as the one
  dictionary it is; a list of plain values reads as one line of them; any other list's items each
  are a field, ``[n]``, without those that are None;
* a table of services keeps only the services that are switched on, and a word of flags at least
  nine bits wide is one line saying which are set;
* bytes are given as hex, and what is off, empty or unused is given a dim ``tone``.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

#: The one tone there is: what is off, empty or unused in the content.
DIM = "dim"

#: From this many boolean members on, a dictionary is read as a word of flags.
_FLAGS_LEAST = 9

#: What a list holds for it to read as one line of its values.
_SCALARS = (str, int, float, bytes, bytearray, Enum)


@dataclass(frozen=True, slots=True)
class Field:
    """One line of decoded content: a leaf carries its text, a container its fields."""

    name: str  # "" where the content is one value of its own
    value: str | int | None = None
    children: tuple[Field, ...] = ()
    tone: str = ""


def merged(items: list[Any]) -> dict[Any, Any] | None:
    """A list of one-key dictionaries as the one dictionary it reads as, or None where it is
    not one (an empty list, items of another shape, or a key that comes twice)."""
    if not items or not all(isinstance(item, dict) and len(item) == 1 for item in items):
        return None
    table: dict[Any, Any] = {}
    for item in items:
        table.update(item)
    return table if len(table) == len(items) else None


def shape(value: object) -> tuple[Field, ...]:
    """pySim's decoded content as the fields to list."""
    return _fields("", value)


def _fields(name: str, value: Any) -> tuple[Field, ...]:
    """What ``value`` comes to below a field called ``name``."""
    if isinstance(value, dict):
        if value and all(isinstance(item, dict) and "activated" in item for item in value.values()):
            return _services(value)
        if _is_flags(value):
            on = [str(key) for key, flag in value.items() if flag]
            return (Field(name, " ".join(on) or "none set", tone="" if on else DIM),)
        return tuple(_field(key, item) for key, item in value.items())
    if isinstance(value, list):
        table = merged(value)
        if table is not None:
            return _fields(name, table)
        items = [item for item in value if item is not None]
        if items and all(isinstance(item, _SCALARS) for item in items):
            leaves = [_leaf(item) for item in items]
            # One line of the values — unless some are left out, when each is a line of its own,
            # that it may be seen which.
            if all(tone == "" for tone, _ in leaves):
                return (Field(name, ", ".join(str(text) for _, text in leaves)),)
        return tuple(_field(f"[{i}]", item) for i, item in enumerate(value) if item is not None)
    tone, text = _leaf(value)
    return (Field(name, text, tone=tone),)


def _field(name: Any, value: Any) -> Field:
    """A dictionary's entry, or a list's item."""
    name = str(name)
    if isinstance(value, (dict, list)) and value:
        under = _fields(name, value)
        if len(under) == 1 and under[0].name == name and not under[0].children:
            return under[0]  # a word of flags: the one line it is, under its own name
        return Field(name, children=under)
    tone, text = _leaf(value)
    if name.startswith("rfu"):
        tone = DIM  # reserved for future use: said, but not insisted on
    elif name in ("always", "never") and value is None:
        tone = ""  # an access rule's word, not a value left out
    return Field(name, text, tone=tone)


def _leaf(value: Any) -> tuple[str, str | int | None]:
    """A value's text, and its tone."""
    if isinstance(value, (bytes, bytearray)):
        return "", bytes(value).hex()
    if value is None or value is False or (isinstance(value, str) and not value):
        return DIM, "off" if value is False else None
    if value is True:
        return "", "on"
    if isinstance(value, (dict, list)):
        return DIM, None  # empty: nothing came under it
    if isinstance(value, Enum):
        return "", value.name
    if isinstance(value, (int, str)):
        return "", value
    return "", str(value)


def _is_flags(value: dict[Any, Any]) -> bool:
    return len(value) >= _FLAGS_LEAST and all(isinstance(flag, bool) for flag in value.values())


def _services(table: dict[Any, Any]) -> tuple[Field, ...]:
    """A service table, as the services that are switched on."""
    on = [(number, item) for number, item in table.items() if item["activated"]]
    if not on:
        return (Field("", "no service switched on", tone=DIM),)
    return tuple(
        Field(f"service {number}", str(item.get("description") or "")) for number, item in on
    )
