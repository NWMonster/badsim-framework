"""A stand-in for pySim's file tree, for the tests that need the specifications in without
pySim.

* :func:`knowledge` builds what ``fileinfo.from_pysim()`` would of a few files: the MF with
  DF.GSM, DF.TELECOM and its phone book, and the applications ADF.USIM and ADF.ISIM.
* :class:`Decoder` is what ``fileinfo`` calls of a pySim file object: it answers from the
  bytes, as pySim's decoders do, for the few layouts there are here.

A test puts the tree in place with ``fileinfo.install(knowledge())``, as the loader puts
pySim's, and keeps it to itself with
``monkeypatch.setattr(fileinfo, "_state", fileinfo._State())``.
"""

from __future__ import annotations

from collections.abc import Iterator

import badsim_framework.fileinfo as fileinfo

#: The AIDs of the two applications the tree holds, as the specifications write them.
USIM_AID = bytes.fromhex("A0000000871002")
ISIM_AID = bytes.fromhex("A0000000871004")

#: The layouts :class:`Decoder` answers for.
IMSI = "imsi"
ICCID = "iccid"
SPN = "spn"
SERVICES = "services"
NUMBER = "number"
LANGUAGES = "languages"  # a transparent file of two-byte records (EF.PL, EF.LI)
IDENTITY = "identity"  # a record file of URIs, a length byte first (EF.IMPU)
NONE = "none"  # pySim gives no layout for the file: it says so, and the bytes


def _bcd(data: bytes) -> str:
    """The digits of BCD ``data``, low nibble first, as a number is stored on the card."""
    return "".join(f"{byte & 0x0F:x}{byte >> 4:x}" for byte in data)


def _services(data: bytes) -> Iterator[tuple[int, bool]]:
    """The service table ``data``, service by service: service *n* is bit *n* of the table,
    counted from its lowest bit."""
    for i, byte in enumerate(data):
        for bit in range(8):
            yield i * 8 + bit + 1, bool(byte >> bit & 1)


class Decoder:
    """What ``fileinfo`` calls of a pySim file object — ``decode_hex``, and for a record file
    ``decode_record_hex`` — answering for one layout, as pySim's decoders answer from the
    bytes: with ``None`` where the bytes do not say, and raising where they cannot be."""

    def __init__(self, layout: str) -> None:
        self.layout = layout

    def decode_hex(self, raw_hex: str) -> dict[str | int, object] | list[str | None]:
        data = bytes.fromhex(raw_hex)
        if self.layout == NONE:
            return {"raw": raw_hex}
        if self.layout == IMSI:
            # A length in bytes, then the digits in BCD, a parity nibble first.
            digits = _bcd(data[1:])[1:].rstrip("f")
            return {"imsi": digits if data and data[0] * 2 - 1 == len(digits) else None}
        if self.layout == ICCID:
            return {"iccid": _bcd(data).rstrip("f")}
        if self.layout == SPN:
            return {
                "show_in_hplmn": bool(data[0] & 0x01),
                "spn": data[1:].split(b"\xff")[0].decode("ascii", "replace").rstrip("@"),
            }
        if self.layout == SERVICES:
            return {
                number: {"activated": on, "description": f"service {number}"}
                for number, on in _services(data)
            }
        if self.layout == LANGUAGES:  # fixed-length records in a transparent file
            if len(data) % 2:
                raise ValueError("a language is two bytes")
            return [
                None if data[i : i + 2] == b"\xff\xff" else data[i : i + 2].decode("ascii")
                for i in range(0, len(data), 2)
            ]
        raise ValueError(f"no layout {self.layout} for a whole file")

    def decode_record_hex(self, raw_hex: str, record_nr: int = 1) -> dict[str, object]:
        data = bytes.fromhex(raw_hex)
        if self.layout == IDENTITY:
            # A record left free may carry a length that says nothing in front of its FF — as
            # the card of pySim's own trace leaves EF.IMPU — and pySim answers its field as None.
            if data[0] == 0x80:
                return {"impu": None}
            return {"impu": data[1 : 1 + data[0]].decode("utf-8")}
        if self.layout != NUMBER:
            raise ValueError(f"no layout {self.layout} for a record")
        if len(data) < 14:
            raise ValueError("a number record is 14 bytes at least")
        # A name, then 14 bytes: the number's length, its type and plan, the number in BCD,
        # a capability, and the record of an extension.
        length, ton_npi = data[-14], data[-13]
        return {
            "alpha_id": data[:-14].rstrip(b"\x00\xff").decode("utf-8", "replace"),
            "len_of_bcd": length,
            "ton_npi": {
                "ext": bool(ton_npi & 0x80),
                "type_of_number": "international" if ton_npi >> 4 & 0x07 == 1 else "unknown",
                "numbering_plan_id": "isdn_e164" if ton_npi & 0x0F == 1 else "unknown",
            },
            "dialing_nr": _bcd(data[-12:-2])[: max(0, 2 * length - 1)].rstrip("f"),
            "cap_conf_id": data[-2],
            "ext1_record_id": data[-1],
        }


def knowledge() -> fileinfo.Knowledge:
    """A small tree as ``fileinfo.from_pysim()`` builds pySim's: what a UICC, a USIM and an
    ISIM hold, as far as the tests need it."""
    imsi = fileinfo.SpecFile(
        0x6F07, "EF.IMSI", "IMSI", fileinfo.TRANSPARENT, size=(9, 9), decoder=Decoder(IMSI)
    )
    spn = fileinfo.SpecFile(
        0x6F46,
        "EF.SPN",
        "Service Provider Name",
        fileinfo.TRANSPARENT,
        size=(17, 17),
        decoder=Decoder(SPN),
    )
    usim = fileinfo.SpecDir(
        None,
        "ADF.USIM",
        "USIM Application",
        fileinfo.ADF,
        children={
            0x6F07: imsi,
            0x6F38: fileinfo.SpecFile(
                0x6F38,
                "EF.UST",
                "USIM Service Table",
                fileinfo.TRANSPARENT,
                size=(2, None),
                decoder=Decoder(SERVICES),
            ),
            0x6F46: spn,
        },
    )
    isim = fileinfo.SpecDir(
        None,
        "ADF.ISIM",
        "ISIM Application",
        fileinfo.ADF,
        children={
            0x6F07: fileinfo.SpecFile(
                0x6F07,
                "EF.IST",
                "ISIM Service Table",
                fileinfo.TRANSPARENT,
                size=(1, 12),
                decoder=Decoder(SERVICES),
            ),
            0x6F04: fileinfo.SpecFile(
                0x6F04,
                "EF.IMPU",
                "IMS public user identity",
                fileinfo.LINEAR_FIXED,
                record_length=(1, 128),
                decoder=Decoder(IDENTITY),
            ),
        },
    )
    phonebook = fileinfo.SpecDir(
        0x5F3A,
        "DF.PHONEBOOK",
        "Phonebook",
        fileinfo.DF,
        children={
            0x4F3A: fileinfo.SpecFile(
                0x4F3A,
                "EF.ADN",
                "Abbreviated Dialing Numbers",
                fileinfo.LINEAR_FIXED,
                record_length=(14, 30),
                decoder=Decoder(NUMBER),
            ),
        },
    )
    mf = fileinfo.SpecDir(
        0x3F00,
        "MF",
        "Master File (directory root)",
        fileinfo.MF,
        children={
            0x2FE2: fileinfo.SpecFile(
                0x2FE2,
                "EF.ICCID",
                "ICC Identification",
                fileinfo.TRANSPARENT,
                size=(10, 10),
                decoder=Decoder(ICCID),
            ),
            0x2F05: fileinfo.SpecFile(
                0x2F05,
                "EF.PL",
                "Preferred Languages",
                fileinfo.TRANS_REC,
                size=(2, None),
                record_length=(2, 2),
                decoder=Decoder(LANGUAGES),
            ),
            0x2F00: fileinfo.SpecFile(0x2F00, "EF.DIR", "Application Directory", fileinfo.BER_TLV),
            0x6FAD: fileinfo.SpecFile(
                0x6FAD, "EF.AD", "Administrative Data", fileinfo.TRANSPARENT, decoder=Decoder(NONE)
            ),
            0x7F10: fileinfo.SpecDir(
                0x7F10, "DF.TELECOM", "Telecom", fileinfo.DF, children={0x5F3A: phonebook}
            ),
            0x7F20: fileinfo.SpecDir(
                0x7F20,
                "DF.GSM",
                "GSM Network related files",
                fileinfo.DF,
                children={
                    0x6F07: imsi,
                    0x6F38: fileinfo.SpecFile(
                        0x6F38,
                        "EF.SST",
                        "SIM Service Table",
                        fileinfo.TRANSPARENT,
                        size=(2, None),
                        decoder=Decoder(SERVICES),
                    ),
                    0x6F46: spn,
                },
            ),
        },
    )
    return fileinfo.Knowledge(mf=mf, apps={USIM_AID: usim, ISIM_AID: isim})


def number_record(name: bytes, digits: str, *, international: bool = False) -> bytes:
    """A 30-byte record of EF.ADN as the card stores it: ``name`` padded with FF, then the
    number's length, its type and plan, the number in BCD, and what comes after it."""
    ton_npi = 0x91 if international else 0x81
    padded = digits + ("f" if len(digits) % 2 else "")  # an odd count is padded with F
    number = bytes.fromhex("".join(padded[i + 1] + padded[i] for i in range(0, len(padded), 2)))
    return (
        name.ljust(16, b"\xff")
        + bytes((len(digits) + 1, ton_npi))
        + number.ljust(10, b"\xff")
        + b"\xff\xff"
    )
