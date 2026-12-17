"""A tiny UICC-style card on a fake PC/SC channel, for the card dumper and its command line.

The same fixed file map as :class:`tests.fake_card.FakeCard`, but reached the PC/SC way:
:class:`FakePcscCard` is an ``ApduTransport`` (``connect`` / ``xfer``) rather than a BLE
link, so it stands in for :class:`badsim_framework.card.pcsc.PcscCardChannel`.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from badsim_framework.card.errors import CardError
from tests.fake_card import UsimCard

#: Readers this fake machine offers, as ``list_readers`` would report them.
READERS = ["ACS ACR38 00 00", "Virtual Smart Card Architecture Virtual PCD 0"]


class FakePcscCard:
    """``PcscCardChannel`` and card in one: every APDU sent is answered from the file map.

    The APDU logic is :class:`tests.fake_card.FakeCard`'s; only the transport differs:
    instead of BLE packets with CARD_XFER/CARD_RESP framing, ``xfer`` takes and returns
    plain APDU/response pairs.
    """

    def __init__(self, reader: str | int = 0) -> None:
        self.reader = reader if isinstance(reader, str) else READERS[reader]
        self.is_connected = False
        self.connects = 0
        self.xfers = 0
        self.apdus: list[bytes] = []
        #: Whether a card is in the reader; when not, connecting fails.
        self.card_present = True
        # The APDU behaviour of the BLE fake card, driven without the BLE framing.
        self._inner = UsimCard()

    async def connect(self) -> None:
        if not self.card_present:
            raise CardError("No card in the reader")
        self.connects += 1
        self.is_connected = True

    async def disconnect(self) -> None:
        self.is_connected = False

    async def xfer(self, apdu: bytes, timeout: float = 10.0) -> tuple[bytes, bytes]:
        if not self.is_connected:
            raise RuntimeError("Card not connected")
        self.xfers += 1
        self.apdus.append(apdu)
        return self._respond(apdu)

    def _respond(self, apdu: bytes) -> tuple[bytes, bytes]:
        """What the card answers to ``apdu``, as a plain ``(data, sw)`` pair."""
        frame = self._inner._respond(_xfer_frame(apdu))
        assert frame is not None
        return _resp_parts(frame)

    @property
    def files(self) -> dict[str, dict[str, Any]]:
        return self._inner.files

    @property
    def fcps(self) -> dict[str, bytes]:
        return self._inner.fcps


def _xfer_frame(apdu: bytes) -> Any:
    """A CARD_XFER CcmFrame carrying ``apdu``, as ``FakeCard._respond`` expects one."""
    from badsim_framework.ccm_protocol import CcmFrame, CcmMsgType

    return CcmFrame(msg_type=CcmMsgType.CARD_XFER, seq=1, payload=apdu)


def _resp_parts(frame: bytes) -> tuple[bytes, bytes]:
    """The ``(data, sw)`` of a CARD_RESP frame the BLE fake card built."""
    from badsim_framework.ccm_protocol import CcmFrame, CcmMsgType, CcmStatus, parse_card_resp

    parsed_frame = CcmFrame.from_bytes(frame)
    assert parsed_frame.msg_type == CcmMsgType.CARD_RESP
    card = parse_card_resp(parsed_frame)
    assert card.status is CcmStatus.OK
    return card.data, card.sw


def pcsc_factory(created: list[FakePcscCard], reader: str | int = 0) -> Callable[..., FakePcscCard]:
    """A factory that builds a :class:`FakePcscCard` for ``reader`` and records each one."""

    def factory(*args: Any, **kwargs: Any) -> FakePcscCard:
        card = FakePcscCard(reader)
        created.append(card)
        return card

    return factory
