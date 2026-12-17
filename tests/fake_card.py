"""A tiny UICC-style card on a loopback BLE link, for the card dumper and its command line."""

from __future__ import annotations

import inspect
import json
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

from badsim_framework.ble_framing import BLE_DEVICE_NAME
from badsim_framework.ccm_protocol import (
    CcmFrame,
    CcmMode,
    CcmMsgType,
    CcmStatus,
    build_card_resp,
    build_ctrl_mode_resp,
    build_ctrl_pong,
)

# FCP template for a transparent EF of 10 bytes with SFI 3.
FCP_TRANSPARENT = bytes.fromhex("620A8002000A820101880118")
# FCP template for a linear-fixed EF: rec_len=4, rec_count=3.
FCP_LINEAR = bytes.fromhex("620B820502000004038002000C")

#: EF.IMSI as the test card holds it: 9 bytes, although its FCP claims 10 (the card clips the read).
IMSI = bytes.fromhex("089999990000000010")


class FakeCard:
    """``BleLink`` and card in one: every packet sent is answered at once, from a fixed file map.

    The card speaks UICC: SELECT answers with the file's FCP, delivered through
    61 XX + GET RESPONSE; READ BINARY and READ RECORD serve whatever was put into
    :attr:`files`.  A file that is not there is answered with 6A 82.
    """

    peer_name = BLE_DEVICE_NAME
    frag_cap = 242

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.is_connected = False
        self.connects = 0
        self.sent: list[bytes] = []
        self.apdus: list[bytes] = []
        self._on_packet: Callable[[bytes], Awaitable[None] | None] | None = None
        #: file ID (upper-case hex) -> ``{"data": bytes}`` or ``{"records": [bytes, ...]}``
        self.files: dict[str, dict[str, Any]] = {}
        #: file ID -> FCP the card answers to SELECT with (none: no response data)
        self.fcps: dict[str, bytes] = {}
        #: Modes of every CTRL_MODE_SET received, in order.
        self.modes: list[CcmMode] = []
        self.selected: str | None = None
        self._pending_get_response: bytes | None = None

    def set_on_packet(self, callback: Callable[[bytes], Awaitable[None] | None] | None) -> None:
        self._on_packet = callback

    async def connect(self) -> None:
        self.connects += 1
        self.is_connected = True

    async def disconnect(self) -> None:
        self.is_connected = False

    async def send_packet(self, payload: bytes) -> None:
        self.sent.append(payload)
        response = self._respond(CcmFrame.from_bytes(payload))
        if response is not None:
            await self.deliver(response)

    async def deliver(self, payload: bytes) -> None:
        """Hand ``payload`` to the host's packet callback, as the BLE client would."""
        assert self._on_packet is not None
        delivered = self._on_packet(payload)
        if inspect.isawaitable(delivered):
            await delivered

    def _respond(self, frame: CcmFrame) -> bytes | None:
        if frame.msg_type == CcmMsgType.CTRL_PING:
            return build_ctrl_pong(
                frame.seq, CcmStatus.OK, CcmMode.PROXY, sess_id=0, clock_locked=0, atr_len=0
            ).to_bytes()
        if frame.msg_type == CcmMsgType.CTRL_MODE_SET:
            mode = CcmMode(frame.payload[0])
            self.modes.append(mode)
            return build_ctrl_mode_resp(frame.seq, CcmStatus.OK, mode).to_bytes()
        if frame.msg_type != CcmMsgType.CARD_XFER:
            return None

        apdu = frame.payload
        self.apdus.append(apdu)
        if self._pending_get_response is not None:
            # The card only accepts GET RESPONSE while 61 XX is pending.
            data, self._pending_get_response = self._pending_get_response, None
            if apdu[1] == 0xC0:
                return build_card_resp(frame.seq, CcmStatus.OK, data, b"\x90\x00").to_bytes()
        if apdu[1] == 0xA4:
            return self._select(frame.seq, apdu)
        if apdu[1] == 0xB0:
            return self._read_binary(frame.seq, apdu)
        if apdu[1] == 0xB2:
            return self._read_record(frame.seq, apdu)
        return build_card_resp(frame.seq, CcmStatus.OK, b"", b"\x6d\x00").to_bytes()

    def _select(self, seq: int, apdu: bytes) -> bytes:
        if apdu[2] == 0x04:  # SELECT by AID: the application's first EF stands in for it
            self.selected = next(iter(self.files), "")
        else:
            self.selected = apdu[5 : 5 + apdu[4]].hex().upper()
        fcp = self.fcps.get(self.selected)
        if apdu[3] == 0x0C or fcp is None:
            return build_card_resp(seq, CcmStatus.OK, b"", b"\x90\x00").to_bytes()
        # Emulate 61 XX + GET RESPONSE for FCP delivery.
        self._pending_get_response = fcp
        return build_card_resp(seq, CcmStatus.OK, b"", bytes((0x61, len(fcp)))).to_bytes()

    def _read_binary(self, seq: int, apdu: bytes) -> bytes:
        info = self.files.get(self.selected or "")
        if info is None or "data" not in info:
            return build_card_resp(seq, CcmStatus.OK, b"", b"\x6a\x82").to_bytes()
        offset = (apdu[2] << 8) | apdu[3]
        le = apdu[4] or 256
        chunk = info["data"][offset : offset + le]
        return build_card_resp(seq, CcmStatus.OK, chunk, b"\x90\x00").to_bytes()

    def _read_record(self, seq: int, apdu: bytes) -> bytes:
        info = self.files.get(self.selected or "")
        if info is None or "records" not in info:
            return build_card_resp(seq, CcmStatus.OK, b"", b"\x6a\x82").to_bytes()
        rec_no = apdu[2]
        le = apdu[4] or 255
        records: list[bytes] = info["records"]
        if rec_no > len(records):
            return build_card_resp(seq, CcmStatus.OK, b"", b"\x6a\x83").to_bytes()
        return build_card_resp(seq, CcmStatus.OK, records[rec_no - 1][:le], b"\x90\x00").to_bytes()


class UsimCard(FakeCard):
    """The card most tests use: EF.IMSI (transparent) and EF.ADN (3 records of 4 bytes)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.files["6F07"] = {"data": IMSI}
        self.files["6F3A"] = {"records": [b"\x01\x02\x03\x04", b"\xa0\xa1\xa2\xa3", b"\xff" * 4]}
        self.fcps["6F07"] = FCP_TRANSPARENT
        self.fcps["6F3A"] = FCP_LINEAR


def usim_card() -> UsimCard:
    return UsimCard()


def ef_dir_record(aid_hex: str) -> bytes:
    """One EF.DIR record: application template (61) holding the AID (4F), padded with FF."""
    aid = bytes.fromhex(aid_hex)
    aid_tlv = bytes((0x4F, len(aid))) + aid
    return bytes((0x61, len(aid_tlv))) + aid_tlv + b"\xff" * 10


def card_factory(
    created: list[FakeCard], card_cls: type[FakeCard] = FakeCard
) -> Callable[..., FakeCard]:
    """A ``ble_factory`` that builds ``card_cls`` and appends each one to ``created``."""

    def factory(*args: Any, **kwargs: Any) -> FakeCard:
        card = card_cls(*args, **kwargs)
        created.append(card)
        return card

    return factory


#: AID of the USIM application in :func:`usim_disk_document`.
TEST_AID = "A0000000871002FFFFFFFF8917050000"


def usim_disk_document() -> dict[str, Any]:
    """A small ``usim.json``: MF with EF.ICCID and DF.GSM (EF.IMSI, EF.ADN), and ADF.USIM."""
    return {
        "disk": [
            {
                "meta": {"name": "MF"},
                "type": "file_mf",
                "id": "3F00",
                "name": {"type": "ascii", "contents": "MF"},
                "contents": [
                    {
                        "meta": {"name": "EF.ICCID"},
                        "type": "file_ef_transparent",
                        "id": "2FE2",
                        "contents": {"type": "hex", "contents": "981001234567890123F4"},
                    },
                    {
                        "meta": {"name": "DF.GSM"},
                        "type": "file_df",
                        "id": "7F20",
                        "name": {"type": "ascii", "contents": "GSM"},
                        "contents": [
                            {
                                "meta": {"name": "EF.IMSI"},
                                "type": "file_ef_transparent",
                                "id": "6F07",
                                "sid": "07",
                                "contents": {"type": "hex", "contents": "089999990000000010"},
                            },
                            {
                                "meta": {"name": "EF.ADN"},
                                "type": "file_ef_linear-fixed",
                                "id": "6F3A",
                                "rcrd_size": 4,
                                "contents": [
                                    {"type": "hex", "contents": "01020304"},
                                    {"type": "hex", "contents": "A0A1A2A3"},
                                    {"type": "hex", "contents": "FFFFFFFF"},
                                ],
                            },
                        ],
                    },
                ],
            },
            {
                "meta": {"name": "ADF.USIM"},
                "type": "file_adf",
                "id": "FF01",
                "name": {"type": "hex", "contents": TEST_AID},
                "contents": [
                    {
                        "meta": {"name": "EF.IMSI"},
                        "type": "file_ef_transparent",
                        "id": "6F07",
                        "sid": "07",
                        "contents": {"type": "hex", "contents": "089999990000000010"},
                    }
                ],
            },
        ]
    }


def write_json(path: Path, document: dict[str, Any]) -> Path:
    """Write ``document`` to ``path`` (creating folders) and return ``path``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")
    return path
