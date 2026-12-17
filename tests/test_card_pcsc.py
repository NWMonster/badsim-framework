"""Tests for the PC/SC transport: listing readers, and a card read through it."""

from __future__ import annotations

import logging
import sys

import pytest

from badsim_framework.card.access import PhysicalCard
from badsim_framework.card.errors import CardError
from badsim_framework.card.pcsc import PcscCardChannel, list_readers
from badsim_framework.card.spec import TYPE_TRANSPARENT, EfSpec
from badsim_framework.ccm_protocol import CcmMode
from tests.fake_card import IMSI
from tests.fake_pcsc import READERS, FakePcscCard


@pytest.fixture(autouse=True)
def _quiet_logging(monkeypatch: pytest.MonkeyPatch) -> None:
    """The card read logs its connection; keep that out of the test output."""
    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: None)


def test_list_readers(monkeypatch: pytest.MonkeyPatch) -> None:
    class _Reader(str):  # what smartcard.System.readers() hands out
        pass

    monkeypatch.setattr(
        "smartcard.System.readers", lambda: [_Reader(r) for r in READERS], raising=False
    )
    assert list_readers() == READERS


def test_list_readers_without_pyscard(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "smartcard", None)
    monkeypatch.setitem(sys.modules, "smartcard.System", None)

    with pytest.raises(CardError, match="pyscard is not installed"):
        list_readers()


def test_list_readers_reports_a_machine_without_any(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("smartcard.System.readers", list, raising=False)

    with pytest.raises(CardError, match="No PC/SC reader found"):
        list_readers()


async def test_read_a_file_through_the_pcsc_card() -> None:
    """The card read over the fake PC/SC channel serves the same file as over BLE."""
    pcsc = FakePcscCard(0)
    await pcsc.connect()
    card = PhysicalCard(pcsc, xfer_timeout=1.0)

    # A PC/SC card has no device to ping and no mode to set: both are no-ops.
    await card.ping()
    await card.set_mode(CcmMode.DIRECT)

    result = await card.read_entry(
        EfSpec(id="6F07", path="3F00/7F20", name="EF.IMSI", type=TYPE_TRANSPARENT)
    )
    assert result.data == IMSI
    assert pcsc.apdus  # every APDU went through xfer
    await pcsc.disconnect()


async def test_pcsc_card_channel_rejects_xfer_before_connect() -> None:
    channel = PcscCardChannel(0)

    with pytest.raises(CardError, match="PC/SC reader is not connected"):
        await channel.xfer(bytes.fromhex("00A4000000"), timeout=0.1)
    assert not channel.is_connected


async def test_pcsc_connect_fails_without_a_card(monkeypatch: pytest.MonkeyPatch) -> None:
    def _fail(*args: object, **kwargs: object) -> None:
        raise RuntimeError("card is not present")

    monkeypatch.setattr("badsim_framework.card.pcsc._open_connection", _fail)
    channel = PcscCardChannel("Some Reader")

    with pytest.raises(CardError, match="Could not open PC/SC reader 'Some Reader': card is not"):
        await channel.connect()
