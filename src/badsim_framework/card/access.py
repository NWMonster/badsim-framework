"""The physical card: selecting its files and reading them.

Every APDU reaches the card through the transport the card was given: over the BadSIM
``CARD_XFER`` control message of a :class:`~badsim_framework.ccm_channel.CcmControlChannel`
(behind which :class:`PhysicalCard` has no use for the BLE stack itself), or straight
through the :class:`~badsim_framework.card.pcsc.PcscCardChannel` of a PC/SC reader.  Whichever
it is, :class:`PhysicalCard` only sends APDUs and looks at status words.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Protocol

from badsim_framework.apdu import explain_sw
from badsim_framework.card.errors import CardError
from badsim_framework.card.fcp import FileMeta, iter_tlv, parse_fcp
from badsim_framework.card.spec import (
    TYPE_LINEAR_FIXED,
    TYPE_TRANSPARENT,
    EfSpec,
    ReadResult,
    Spec,
    is_file_id,
    parse_aid_part,
    resolve_dir_name,
)
from badsim_framework.ccm_channel import CcmControlChannel
from badsim_framework.ccm_protocol import (
    CcmFrame,
    CcmMode,
    CcmMsgType,
    CcmProtocolError,
    CcmStatus,
    build_card_xfer,
    build_ctrl_mode_set,
    build_ctrl_ping,
    ctrl_status,
    parse_card_resp,
)

logger = logging.getLogger(__name__)

#: CLA byte for UICC (TS 102 221 / TS 31.102).
CLA_UICC = 0x00
#: CLA byte for classic GSM SIM (GSM 11.11).
CLA_GSM = 0xA0

#: The card has no such file (or application).
_SW_FILE_NOT_FOUND = b"\x6a\x82"

#: SW1 of the 61 XX / 9F XX that offer response data.
_DATA_PENDING_SW1 = (0x61, 0x9F)


def _refused(what: str, sw: bytes) -> CardError:
    """The card answered, but not with what was asked for."""
    return CardError(f"{what}: {explain_sw(sw)}", sw=sw)


class ApduTransport(Protocol):
    """How APDUs reach the card: one ``xfer`` per exchange, wherever the card is.

    :class:`~badsim_framework.card.pcsc.PcscCardChannel` provides it for a PC/SC reader:
    ``connect`` opens the reader and powers the card, and ``disconnect`` gives it up.
    The BLE device's :class:`~badsim_framework.ccm_channel.CcmControlChannel` is not one of
    these -- its APDUs travel inside ``CARD_XFER`` frames, and its link is driven by the
    BLE client itself -- so :class:`PhysicalCard` tells it from a transport and frames
    the exchange itself.
    """

    async def xfer(self, apdu: bytes, timeout: float) -> tuple[bytes, bytes]: ...

    async def connect(self) -> None: ...

    async def disconnect(self) -> None: ...

    @property
    def reader(self) -> str: ...


class PhysicalCard:
    """The physical card, for selecting and reading its files.

    The CLA byte is tried as UICC first and as GSM 11.11 when the card rejects the former
    with 6E 00; whichever worked is kept for the commands that follow.

    ``ctrl`` carries the APDUs: a :class:`~badsim_framework.ccm_channel.CcmControlChannel` of
    the BLE device, or any :class:`ApduTransport` -- a PC/SC reader's channel -- directly.
    ``ping`` and ``set_mode`` exist only for the device; for a card read straight from a
    PC/SC reader they are no-ops.
    """

    def __init__(self, ctrl: ApduTransport | CcmControlChannel, xfer_timeout: float = 10.0) -> None:
        self._ctrl = ctrl
        self._device: CcmControlChannel | None = (
            ctrl if isinstance(ctrl, CcmControlChannel) else None
        )
        self.xfer_timeout = xfer_timeout
        self._xfer_lock = asyncio.Lock()
        self._cla = CLA_UICC
        # AIDs found in 3F00/2F00 (EF.DIR), keyed by the prefix they were looked up with.
        self._discovered_aids: dict[str, bytes] = {}

    # -- Requests to the device -------------------------------------------------

    async def _request(self, req: CcmFrame, resp_type: CcmMsgType, timeout: float) -> CcmFrame:
        """One exchange with the device; an answer that does not come is a ``CardError``."""
        try:
            assert self._device is not None  # only called when there is a device
            return await self._device.request(req, resp_type, timeout)
        except TimeoutError:
            raise CardError(
                f"{req.msg_type.name} seq={req.seq} timed out after {timeout:.1f}s"
            ) from None

    async def ping(self, timeout: float = 5.0) -> None:
        """Ask the device whether it is there (``CTRL_PING``); nothing to ask a PC/SC card."""
        if self._device is None:
            return
        req = build_ctrl_ping(self._device.next_seq())
        resp = await self._request(req, CcmMsgType.CTRL_PONG, timeout)
        if ctrl_status(resp) != int(CcmStatus.OK):
            raise CardError(f"Ping failed: status={ctrl_status(resp)}")

    async def set_mode(self, mode: CcmMode, timeout: float = 5.0) -> None:
        """Put the device into ``mode`` (``CTRL_MODE_SET``); a PC/SC card has no modes."""
        if self._device is None:
            return
        req = build_ctrl_mode_set(self._device.next_seq(), mode)
        resp = await self._request(req, CcmMsgType.CTRL_MODE_RESP, timeout)
        if ctrl_status(resp) != int(CcmStatus.OK):
            raise CardError(f"Set mode {mode.name} failed: status={ctrl_status(resp)}")

    # -- APDU transport ----------------------------------------------------------

    async def _xfer_once(self, apdu: bytes) -> tuple[bytes, bytes]:
        """One round trip with the card as it is reached: returns ``(resp_data, sw)``.

        Over CCM the answer comes as ``CARD_RESP``, whose status is not the card's: a
        transport error is a ``CardError`` without a status word.
        """
        device = self._device
        if device is None:  # PC/SC reader: the transport is the card's own
            ctrl = self._ctrl
            assert not isinstance(ctrl, CcmControlChannel)  # a channel is no transport
            return await ctrl.xfer(apdu, self.xfer_timeout)
        req = build_card_xfer(device.next_seq(), apdu)
        resp = await self._request(req, CcmMsgType.CARD_RESP, self.xfer_timeout)
        try:
            card = parse_card_resp(resp)
        except CcmProtocolError:
            raise CardError(
                f"CARD_RESP too short for {apdu.hex().upper()}: {resp.payload.hex()}"
            ) from None
        if card.status is not CcmStatus.OK:
            raise CardError(
                f"CARD_XFER failed with status {int(card.status)} for {apdu.hex().upper()}"
            )
        return card.data, card.sw

    async def transceive(self, apdu: bytes) -> tuple[bytes, bytes]:
        """Send an APDU, handling 61XX/9FXX (GET RESPONSE) and 6CXX (wrong Le).

        Returns ``(data, sw)`` with ``sw`` being the final, fully consumed SW.
        """
        async with self._xfer_lock:
            return await self._transceive_locked(apdu)

    async def _transceive_locked(self, apdu: bytes) -> tuple[bytes, bytes]:
        cla = self._cla
        resp = b""
        sw = b""

        # Handle CLA flip (UICC <-> GSM) and 6CXX (wrong Le) retries.
        flipped_cla = False
        for _ in range(3):
            resp, sw = await self._xfer_once(_set_cla_le(apdu, cla))
            if len(sw) == 2 and sw[0] == 0x6C:
                apdu = _set_cla_le(apdu, cla, le=sw[1])
                continue
            if not flipped_cla and sw in (b"\x6e\x00", b"\x6d\x00"):
                cla = CLA_GSM if cla == CLA_UICC else CLA_UICC
                flipped_cla = True
                continue
            break
        self._cla = cla

        data = resp
        # 61XX (UICC) / 9FXX (GSM): response data ready, fetch with GET RESPONSE.
        rounds = 0
        while len(sw) == 2 and sw[0] in _DATA_PENDING_SW1 and rounds < 8:
            gr = bytes((cla, 0xC0, 0x00, 0x00, sw[1]))
            gr_resp, sw = await self._xfer_once(gr)
            data += gr_resp
            rounds += 1
        return data, sw

    async def verify_pin(self, pin: str, *, pin_ref: int = 0x01) -> None:
        """Send VERIFY PIN (CHV1 by default), padded to 8 bytes with 0xFF."""
        pin_bytes = pin.encode("ascii")
        if not (4 <= len(pin_bytes) <= 8):
            raise CardError("PIN must be 4..8 ASCII characters")
        padded = pin_bytes + b"\xff" * (8 - len(pin_bytes))
        apdu = bytes((self._cla, 0x20, 0x00, pin_ref, 8)) + padded
        _data, sw = await self.transceive(apdu)
        if sw != b"\x90\x00":
            raise _refused("VERIFY PIN failed", sw)

    async def discover_usim_aid(self, *, prefix: bytes = b"") -> bytes:
        """Read 3F00/2F00 (EF.DIR) and extract a matching AID (cached per session)."""
        cache_key = prefix.hex().upper()
        cached = self._discovered_aids.get(cache_key)
        if cached is not None:
            return cached

        await self.select(bytes.fromhex("3F00"))
        meta = await self._select_ef_for_meta(
            EfSpec(id="2F00", path="3F00", name="EF.DIR", type=TYPE_LINEAR_FIXED)
        )
        rec_len = meta.rec_len if meta and meta.rec_len else None
        max_recs = meta.rec_count if meta and meta.rec_count else 16
        records, _len, _trunc = await self.read_records(
            rec_len=rec_len, max_records=max_recs, hard_cap=32
        )
        aids: list[bytes] = []
        for rec in records:
            if not rec or rec[0] == 0xFF:
                continue
            for tag, val in iter_tlv(rec):
                if tag == 0x61:
                    for sub_tag, sub_val in iter_tlv(val):
                        if sub_tag == 0x4F and sub_val:
                            aids.append(sub_val)
        if not aids:
            raise CardError("No application AID found in 3F00/2F00 (EF.DIR)")

        chosen: bytes | None = None
        if prefix:
            for aid in aids:
                if aid.startswith(prefix):
                    chosen = aid
                    break
        if chosen is None:
            usim_prefix = bytes.fromhex("A0000000871002")
            for aid in aids:
                if aid.startswith(usim_prefix):
                    chosen = aid
                    break
        if chosen is None:
            chosen = aids[0]

        self._discovered_aids[cache_key] = chosen
        return chosen

    # -- File system navigation ----------------------------------------------------

    async def select(
        self, data: bytes, *, by_name: bool = False, want_fcp: bool = False
    ) -> tuple[bytes, bytes]:
        """SELECT an MF/DF/EF by file ID or an ADF/DF by name (AID)."""
        p1 = 0x04 if by_name else 0x00
        uicc_p2 = 0x04 if want_fcp else 0x0C  # 0x0C: no response data (UICC)
        p2 = 0x00 if self._cla == CLA_GSM else uicc_p2
        apdu = bytes((self._cla, 0xA4, p1, p2, len(data))) + data
        fcp, sw = await self.transceive(apdu)
        if sw == b"\x6a\x86" and p2 != 0x00:
            # Card prefers P2=0x00 (e.g. classic GSM SIM or non-FCP UICC).
            apdu = bytes((self._cla, 0xA4, p1, 0x00, len(data))) + data
            fcp, sw = await self.transceive(apdu)
        if sw != b"\x90\x00":
            raise _refused(f"SELECT {'name' if by_name else 'ID'} {data.hex().upper()} failed", sw)
        return fcp, sw

    async def select_path(self, path: list[str], spec: Spec | None = None) -> list[str]:
        """Select the MF/DF/ADF chain leading to the target EF.

        Returns the resolved canonical path parts (e.g. ``ADF:auto`` resolved to
        the real card's ``ADF:<AID>``).
        """
        resolved_parts: list[str] = []
        for part in path:
            resolved = resolve_dir_name(part, spec) or part
            if resolved.upper() in ("ADF:AUTO", "ADF:USIM"):
                discovered = await self.discover_usim_aid()
                await self.select(discovered, by_name=True)
                resolved_parts.append(f"ADF:{discovered.hex().upper()}")
                continue
            aid = parse_aid_part(resolved)
            if aid is not None:
                resolved_parts.append(await self._select_aid(aid))
                continue
            if not is_file_id(resolved):
                raise CardError(
                    f"Cannot resolve path element '{part}' (not a file ID or AID); "
                    "use 4-hex-digit IDs or 'ADF:<AID>' (or 'ADF:auto'), or provide "
                    "directories in the spec"
                )
            await self.select(bytes.fromhex(resolved))
            resolved_parts.append(resolved.upper())
        return resolved_parts

    async def _select_aid(self, aid: bytes) -> str:
        """SELECT the ADF ``aid``; returns the path part it resolved to.

        The AID a spec names is often a sample (swSIM's own, from ``usim.json``) whose PIX
        differs from the card's.  When the card does not know it, its AID with the same
        7-byte RID + application code is used instead, as EF.DIR lists it.
        """
        try:
            await self.select(aid, by_name=True)
        except CardError as exc:
            if exc.sw != _SW_FILE_NOT_FOUND or len(aid) < 7:
                raise
            aid = await self.discover_usim_aid(prefix=aid[:7])
            await self.select(aid, by_name=True)
        return f"ADF:{aid.hex().upper()}"

    async def read_transparent(
        self,
        *,
        size: int | None = None,
        chunk: int = 255,
        max_bytes: int = 8192,
    ) -> tuple[bytes, bool]:
        """READ BINARY the currently selected EF.

        Returns ``(data, truncated)``. Reads exactly ``size`` bytes when given,
        otherwise chunk-wise until the card reports EOF (short read or 6B00),
        stopping at ``max_bytes`` as a safety cap.
        """
        out = bytearray()
        offset = 0
        truncated = False
        while size is None or offset < size:
            le = chunk if size is None else min(chunk, size - offset)
            apdu = bytes((self._cla, 0xB0, (offset >> 8) & 0xFF, offset & 0xFF, le & 0xFF))
            resp, sw = await self.transceive(apdu)
            if sw != b"\x90\x00":
                if size is None and offset > 0 and sw in (b"\x6b\x00", b"\x67\x00"):
                    break  # offset beyond EOF: we are done
                raise _refused(f"READ BINARY at offset {offset} failed", sw)
            out += resp
            offset += len(resp)
            if len(resp) == 0 or len(resp) < le:  # card clipped: EOF reached
                break
            if max_bytes and offset >= max_bytes and size is None:
                truncated = True
                logger.warning("Transparent read stopped at %d byte cap", offset)
                break
        return bytes(out[: size or len(out)]), truncated

    async def read_records(
        self,
        *,
        rec_len: int | None = None,
        max_records: int | None = None,
        hard_cap: int = 255,
    ) -> tuple[list[bytes], int | None, bool]:
        """READ RECORD (absolute) the currently selected linear-fixed/cyclic EF.

        Returns ``(records, rec_len_used, truncated)``. When ``rec_len`` is
        unknown, it is probed from record 1 with ``Le=255`` (6CXX adjusts Le).
        Records are read until the card signals EOF (6A83/9402/9404), the
        ``max_records`` count is reached, or ``hard_cap`` is hit.
        """
        records: list[bytes] = []
        hit_eof = False
        limit = min(max_records, hard_cap) if max_records else hard_cap
        rec_len_used = rec_len
        for rec_no in range(1, limit + 1):
            le = rec_len_used or 255
            apdu = bytes((self._cla, 0xB2, rec_no, 0x04, le & 0xFF))
            resp, sw = await self.transceive(apdu)
            if sw != b"\x90\x00":
                if records and sw in (b"\x6a\x83", b"\x94\x02", b"\x94\x04", b"\x6b\x00"):
                    hit_eof = True
                    break
                if rec_len_used is None and sw in (b"\x67\x00", b"\x6c\x00"):
                    raise CardError(
                        "READ RECORD Le probing failed; provide 'rcrd_size' in the spec"
                    )
                raise _refused(f"READ RECORD #{rec_no} failed", sw)
            if rec_len_used is None:
                if not resp:
                    hit_eof = True
                    break
                rec_len_used = len(resp)
                logger.debug("Probed record length: %d", rec_len_used)
            if not resp:
                hit_eof = True
                break
            records.append(resp)
        if not records:
            raise CardError("No records could be read from the file")
        truncated = (max_records is None) and (not hit_eof) and (len(records) >= hard_cap)
        return records, rec_len_used, truncated

    async def read_entry(
        self,
        entry: EfSpec,
        spec: Spec | None = None,
        *,
        chunk: int = 255,
        max_bytes: int = 8192,
        hard_cap_records: int = 255,
    ) -> ReadResult:
        """Select the entry's MF/DF/EF path and read the EF from the card."""
        resolved_parts = await self.select_path(entry.dir_parts, spec)

        # Prefer the card's own attributes from the FCP over the learned hints.
        meta = await self._select_ef_for_meta(entry)

        meta_ftype = meta.ftype if meta and meta.ftype != "df" else None
        ftype = meta_ftype or entry.type
        if ftype is None:
            raise CardError(
                f"EF {entry.display_name} ({entry.id}): unknown file type; set 'type' in the spec"
            )

        sid = entry.sid
        if sid is None and meta and meta.sfi is not None and meta.sfi != 0:
            sid = f"{meta.sfi:02X}"

        resolved_entry = EfSpec(
            id=entry.id,
            path="/".join(resolved_parts),
            name=entry.name,
            type=ftype,
            size=entry.size,
            rcrd_size=entry.rcrd_size,
            max_records=entry.max_records,
            sid=sid,
            read=entry.read,
        )
        result = ReadResult(entry=resolved_entry, ftype=ftype, sid=sid)
        if ftype == TYPE_TRANSPARENT:
            size = (meta.size if meta and meta.size else None) or entry.size
            data, truncated = await self.read_transparent(
                size=size, chunk=chunk, max_bytes=max_bytes
            )
            if not data:
                raise CardError(f"EF {entry.display_name}: read 0 bytes")
            result.data = data
            result.truncated = truncated
        else:
            rec_len = (meta.rec_len if meta and meta.rec_len else None) or entry.rcrd_size
            count = (meta.rec_count if meta and meta.rec_count else None) or entry.max_records
            records, rec_len_used, truncated = await self.read_records(
                rec_len=rec_len,
                max_records=count,
                hard_cap=hard_cap_records,
            )
            result.records = records
            result.rec_len = rec_len_used
            result.truncated = truncated
        return result

    async def _select_ef_for_meta(self, entry: EfSpec) -> FileMeta | None:
        """Select the EF requesting FCP/FCI; returns parsed meta or None."""
        try:
            fcp, _sw = await self.select(bytes.fromhex(entry.id), want_fcp=True)
            if fcp:
                meta = parse_fcp(fcp)
                logger.debug("FCP for %s: %r", entry.id, meta)
                return meta
        except CardError as exc:
            logger.debug("No FCP for %s (%s); falling back to spec hints", entry.id, exc)
        # Without an FCP we must make sure the EF is still selected.
        await self.select(bytes.fromhex(entry.id))
        return None


def _set_cla_le(apdu: bytes, cla: int, le: int | None = None) -> bytes:
    """Rebuild an APDU with a given CLA byte and (optionally) a new Le (P3)."""
    out = bytes((cla,)) + apdu[1:5]
    if le is not None:
        out = out[:4] + bytes((le & 0xFF,))
    return out + apdu[5:]
