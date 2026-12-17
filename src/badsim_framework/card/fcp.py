"""What SELECT says about a file: the USIM FCP template (TS 102 221) or the GSM 11.11 FCI."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

from badsim_framework.card.spec import TYPE_CYCLIC, TYPE_LINEAR_FIXED, TYPE_TRANSPARENT


@dataclass(slots=True)
class FileMeta:
    """File attributes parsed from an FCP / FCI returned by SELECT."""

    ftype: str | None = None  # "df" | transparent | linear-fixed | cyclic
    size: int | None = None
    rec_len: int | None = None
    rec_count: int | None = None
    sfi: int | None = None
    file_id: bytes | None = None
    df_name: bytes | None = None


def decode_fdb(fdb: int) -> str:
    """Decode a UICC file descriptor byte (ETSI TS 102 221 §11.1.1.4.3)."""
    if fdb & 0x38 == 0x38:
        return "df"
    return {0x01: TYPE_TRANSPARENT, 0x02: TYPE_LINEAR_FIXED, 0x06: TYPE_CYCLIC}.get(
        fdb & 0x07, "unknown"
    )


def iter_tlv(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Iterate over a BER-TLV sequence (single-byte tags only)."""
    i = 0
    while i + 2 <= len(data):
        tag = data[i]
        i += 1
        length = data[i]
        i += 1
        if length == 0x81 and i < len(data):
            length = data[i]
            i += 1
        elif length == 0x82 and i + 1 < len(data):
            length = (data[i] << 8) | data[i + 1]
            i += 2
        yield tag, data[i : i + length]
        i += length


def _decode_sfi(raw_byte: int) -> int:
    """Decode FCP tag 0x88 SFI byte (TS 102 221 uses bits 8..4; swSIM uses low 5 bits)."""
    if raw_byte >= 0x08 and (raw_byte & 0x07) == 0:
        return raw_byte >> 3
    return raw_byte & 0x1F


def parse_fcp(data: bytes) -> FileMeta:
    """Parse a SELECT response: USIM FCP template (TS 102 221) or GSM 11.11 FCI."""
    meta = FileMeta()
    if data[:1] == b"\x62":
        template = next((v for t, v in iter_tlv(data) if t == 0x62), b"")
        for tag, val in iter_tlv(template):
            if (tag == 0x80 and val) or (  # file size (data bytes)
                tag == 0x81 and len(val) >= 2 and meta.size is None
            ):
                meta.size = int.from_bytes(val, "big")
            elif tag == 0x82 and val:  # file descriptor
                meta.ftype = decode_fdb(val[0])
                if meta.ftype in (TYPE_LINEAR_FIXED, TYPE_CYCLIC):
                    if len(val) >= 4:
                        meta.rec_len = int.from_bytes(val[2:4], "big")
                    if len(val) >= 5:
                        meta.rec_count = val[4]
            elif tag == 0x83 and len(val) >= 2:  # file identifier
                meta.file_id = val
            elif tag == 0x84:  # DF name (AID)
                meta.df_name = val
            elif tag == 0x88 and val:  # short file identifier
                meta.sfi = _decode_sfi(val[0])
    elif len(data) >= 14:
        # GSM 11.11 §9.2.1 SELECT response (no FCP template).
        meta.size = (data[2] << 8) | data[3]
        meta.file_id = data[4:6]
        gsm_ftype = data[6]
        if gsm_ftype in (0x01, 0x02):
            meta.ftype = "df"
        elif gsm_ftype == 0x04:
            meta.ftype = {
                0x00: TYPE_TRANSPARENT,
                0x01: TYPE_LINEAR_FIXED,
                0x03: TYPE_CYCLIC,
            }.get(data[13], "unknown")
            if meta.ftype in (TYPE_LINEAR_FIXED, TYPE_CYCLIC) and len(data) >= 15:
                meta.rec_len = data[14]
                if meta.rec_len:
                    meta.rec_count = meta.size // meta.rec_len
    if meta.ftype == "unknown":
        meta.ftype = None
    return meta
