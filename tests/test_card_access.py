"""Tests for selecting and reading files on the card over CARD_XFER, behind a fake device."""

from __future__ import annotations

from typing import Any

import pytest

from badsim_framework.card.access import CLA_GSM, PhysicalCard
from badsim_framework.card.errors import CardError
from badsim_framework.card.spec import TYPE_LINEAR_FIXED, TYPE_TRANSPARENT, EfSpec, spec_from_json
from badsim_framework.ccm_channel import CcmControlChannel
from badsim_framework.ccm_protocol import (
    CcmFrame,
    CcmMode,
    CcmMsgType,
    CcmStatus,
    build_card_resp,
    build_ctrl_pong,
)
from tests.fake_card import FCP_TRANSPARENT, IMSI, TEST_AID, FakeCard, ef_dir_record, usim_card
from tests.fakes import cmd_hdr_frame


def _card(device: FakeCard, **card_kwargs: float) -> PhysicalCard:
    """The card behind ``device``, wired the way the command line wires them."""
    ctrl = CcmControlChannel(device)
    device.set_on_packet(ctrl.handle_packet)
    return PhysicalCard(ctrl, **card_kwargs)


async def test_select_fetches_the_fcp_through_get_response() -> None:
    card = _card(usim_card())

    fcp, sw = await card.select(bytes.fromhex("6F07"), want_fcp=True)

    assert (fcp, sw) == (FCP_TRANSPARENT, b"\x90\x00")


async def test_transceive_retries_with_the_le_the_card_wants() -> None:
    class SixC(FakeCard):
        """Answers 6C 04 to every READ BINARY whose Le is not 4."""

        async def send_packet(self, payload: bytes) -> None:
            frame = CcmFrame.from_bytes(payload)
            if (
                frame.msg_type == CcmMsgType.CARD_XFER
                and frame.payload[1] == 0xB0
                and frame.payload[4] != 4
            ):
                self.sent.append(payload)
                await self.deliver(
                    build_card_resp(frame.seq, CcmStatus.OK, b"", b"\x6c\x04").to_bytes()
                )
                return
            await super().send_packet(payload)

    device = SixC()
    device.files["6F07"] = {"data": b"\x01\x02\x03\x04"}
    card = _card(device)
    await card.select(bytes.fromhex("6F07"))

    data, sw = await card.transceive(bytes.fromhex("00B0000000"))  # Le = 256

    assert (data, sw) == (b"\x01\x02\x03\x04", b"\x90\x00")


async def test_ping_and_mode_set() -> None:
    device = usim_card()
    card = _card(device)

    await card.ping()
    await card.set_mode(CcmMode.DIRECT)

    assert device.modes == [CcmMode.DIRECT]


async def test_ping_reports_a_refusing_device() -> None:
    class Refusing(FakeCard):
        def _respond(self, frame: CcmFrame) -> bytes | None:
            if frame.msg_type == CcmMsgType.CTRL_PING:
                pong = build_ctrl_pong(frame.seq, CcmStatus.CARD_IO_FAILED, CcmMode.PROXY, 0, 0, 0)
                return pong.to_bytes()
            return super()._respond(frame)

    with pytest.raises(CardError, match="Ping failed: status=2") as refusing:
        await _card(Refusing()).ping()

    assert refusing.value.sw is None  # the device refused, not the card


async def test_read_entry_transparent_and_records() -> None:
    card = _card(usim_card())

    imsi = await card.read_entry(
        EfSpec(id="6F07", path="3F00/7F20", name="EF.IMSI", type=TYPE_TRANSPARENT)
    )
    assert imsi.data == IMSI
    assert imsi.entry.path == "3F00/7F20"

    adn = await card.read_entry(
        EfSpec(id="6F3A", path="3F00/7F10", name="EF.ADN", type=TYPE_LINEAR_FIXED)
    )
    assert adn.records[0] == b"\x01\x02\x03\x04"
    assert len(adn.records) == 3
    assert adn.rec_len == 4


async def test_read_entry_transparent_multichunk_unknown_size() -> None:
    device = FakeCard()
    # 600 bytes and no FCP: the size is found out chunk-wise (chunk=255).
    contents = bytes(i % 256 for i in range(600))
    device.files["6F3E"] = {"data": contents}
    card = _card(device)

    result = await card.read_entry(
        EfSpec(id="6F3E", path="3F00", name="EF.GID1", type=TYPE_TRANSPARENT)
    )

    assert (result.data, result.truncated) == (contents, False)
    reads = [a for a in device.apdus if a[1] == 0xB0]
    assert [(a[2], a[3]) for a in reads] == [(0x00, 0x00), (0x00, 0xFF), (0x01, 0xFE)]


async def test_read_entry_reports_a_file_the_card_does_not_have() -> None:
    with pytest.raises(
        CardError, match=r"READ BINARY at offset 0 failed: FILE NOT FOUND \[SW 6A82\]"
    ) as missing:
        await _card(usim_card()).read_entry(EfSpec(id="6F40", path="3F00", type=TYPE_TRANSPARENT))

    assert missing.value.sw == b"\x6a\x82"


async def test_read_entry_needs_a_type_when_neither_card_nor_spec_says() -> None:
    device = FakeCard()
    device.files["6F3E"] = {"data": b"\x01\x02"}  # no FCP: the card does not say either
    card = _card(device)

    with pytest.raises(CardError, match="unknown file type; set 'type' in the spec"):
        await card.read_entry(EfSpec(id="6F3E", path="3F00", name="EF.GID1"))


async def test_select_path_rejects_an_element_it_cannot_resolve() -> None:
    with pytest.raises(CardError, match="Cannot resolve path element 'PHONE'"):
        await _card(usim_card()).select_path(["3F00", "PHONE", "6F07"])


async def test_a_silent_device_is_an_error_not_a_hang() -> None:
    class Silent(FakeCard):
        def _respond(self, frame: CcmFrame) -> bytes | None:
            return None

    with pytest.raises(CardError, match=r"CARD_XFER seq=1 timed out after 0\.2s") as timed_out:
        await _card(Silent(), xfer_timeout=0.2).select(bytes.fromhex("3F00"))

    assert timed_out.value.sw is None  # nothing answered: there is no status word


async def test_packets_nobody_waits_for_are_ignored() -> None:
    device = usim_card()
    ctrl = CcmControlChannel(device)
    device.set_on_packet(ctrl.handle_packet)
    card = PhysicalCard(ctrl)

    # DIRECT-mode relay traffic, a truncated frame, an unknown message type, an answer to
    # a request that was never made, and the traffic of a phone attached to the device.
    ctrl.handle_packet(bytes.fromhex("0084000002A2649000"))
    ctrl.handle_packet(bytes.fromhex("FF0100"))
    ctrl.handle_packet(bytes.fromhex("FF019907009000"))
    ctrl.handle_packet(build_card_resp(99, CcmStatus.OK, b"\x01", b"\x90\x00").to_bytes())
    ctrl.handle_packet(cmd_hdr_frame(1, bytes.fromhex("00A4000402")))

    await card.ping()  # the card is none the worse for it


async def test_adf_auto_discovery_and_dir_name_resolution() -> None:
    device = usim_card()
    # EF.DIR with one application: the USIM.
    dir_rec = ef_dir_record(TEST_AID)
    device.files["2F00"] = {"records": [dir_rec, b"\xff" * len(dir_rec)]}
    card = _card(device)
    spec = spec_from_json(
        {"directories": {"3F00": {"name": "MF"}, "3F00/7F20": {"name": "GSM"}}, "files": []}
    )

    # 1. Directory name resolution: "MF/GSM" -> 3F00/7F20
    imsi_gsm = await card.read_entry(EfSpec(id="6F07", path="MF/GSM", name="EF.IMSI"), spec)
    assert imsi_gsm.entry.path == "3F00/7F20"
    assert imsi_gsm.data == IMSI
    assert imsi_gsm.sid == "03"  # taken from the FCP

    # 2. "ADF:auto" finds the card's AID in 3F00/2F00.
    imsi_usim = await card.read_entry(EfSpec(id="6F07", path="ADF:auto", name="EF.IMSI"), spec)
    assert imsi_usim.entry.path == f"ADF:{TEST_AID}"
    assert imsi_usim.data == IMSI


async def test_gsm_cla_auto_fallback() -> None:
    class GsmOnly(FakeCard):
        """Answers 6E 00 to every command that carries the UICC CLA byte."""

        def _respond(self, frame: CcmFrame) -> bytes | None:
            if frame.msg_type == CcmMsgType.CARD_XFER and frame.payload[0] == 0x00:
                return build_card_resp(frame.seq, CcmStatus.OK, b"", b"\x6e\x00").to_bytes()
            return super()._respond(frame)

    device = GsmOnly()
    device.files["6F07"] = {"data": IMSI}
    card = _card(device)

    res = await card.read_entry(
        EfSpec(id="6F07", path="3F00/7F20", name="EF.IMSI", type=TYPE_TRANSPARENT, size=9)
    )

    assert res.data == IMSI
    assert card._cla == CLA_GSM  # the CLA that worked is kept for what follows


class _NoApplications(FakeCard):
    """Answers every SELECT by AID with the status word ``reject_with``."""

    reject_with = b"\x6a\x82"

    def _select(self, seq: int, apdu: bytes) -> bytes:
        if apdu[2] == 0x04:  # SELECT by AID
            return build_card_resp(seq, CcmStatus.OK, b"", self.reject_with).to_bytes()
        return super()._select(seq, apdu)


async def test_adf_sample_aid_falls_back_to_ef_dir() -> None:
    real_aid = "A0000000871002FF86FFFF89FFFFFFFF"

    class StrictAid(FakeCard):
        def _select(self, seq: int, apdu: bytes) -> bytes:
            if apdu[2] == 0x04:  # SELECT by AID
                requested = apdu[5 : 5 + apdu[4]].hex().upper()
                if requested != real_aid:
                    return build_card_resp(seq, CcmStatus.OK, b"", b"\x6a\x82").to_bytes()
            return super()._select(seq, apdu)

    device = StrictAid()
    device.files["2F00"] = {"records": [ef_dir_record(real_aid)]}
    device.files["6F07"] = {"data": IMSI}
    device.fcps["6F07"] = FCP_TRANSPARENT
    card = _card(device)

    # The spec uses swsim's sample AID.  The card rejects it with 6A82, so the AID is
    # looked up in EF.DIR instead, matching the first 7 bytes (RID + application code).
    res = await card.read_entry(EfSpec(id="6F07", path=f"ADF:{TEST_AID}", name="EF.IMSI"))

    assert res.entry.path == f"ADF:{real_aid}"
    assert res.data == IMSI


async def test_an_unknown_short_aid_is_not_looked_up() -> None:
    """Only a full-length AID can be matched by its RID + application code."""

    class Recording(_NoApplications):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.selects: list[str] = []

        def _select(self, seq: int, apdu: bytes) -> bytes:
            self.selects.append(apdu[5 : 5 + apdu[4]].hex().upper())
            return super()._select(seq, apdu)

    device = Recording()
    device.files["2F00"] = {"records": [ef_dir_record(TEST_AID)]}
    card = _card(device)

    with pytest.raises(
        CardError, match=r"SELECT name A000000087 failed: FILE NOT FOUND \[SW 6A82\]"
    ) as not_found:
        await card.select_path(["ADF:A000000087"])

    assert not_found.value.sw == b"\x6a\x82"
    assert "2F00" not in device.selects  # EF.DIR was never read for it


async def test_an_adf_error_other_than_not_found_is_not_papered_over() -> None:
    device = _NoApplications()
    device.reject_with = b"\x6a\x80"

    with pytest.raises(CardError, match=r"SELECT name .* failed: INCORRECT DATA \[SW 6A80\]"):
        await _card(device).select_path([f"ADF:{TEST_AID}"])


async def test_verify_pin() -> None:
    class RejectingPin(FakeCard):
        def _respond(self, frame: CcmFrame) -> bytes | None:
            if frame.msg_type == CcmMsgType.CARD_XFER and frame.payload[1] == 0x20:
                return build_card_resp(frame.seq, CcmStatus.OK, b"", b"\x98\x04").to_bytes()
            return super()._respond(frame)

    card = _card(RejectingPin())

    with pytest.raises(CardError, match=r"PIN must be 4\.\.8 ASCII characters") as too_short:
        await card.verify_pin("12")
    assert too_short.value.sw is None

    with pytest.raises(
        CardError, match=r"VERIFY PIN failed: REFERENCE DATA NOT FOUND \(PIN\) \[SW 9804\]"
    ) as rejected:
        await card.verify_pin("1234")
    assert rejected.value.sw == b"\x98\x04"
