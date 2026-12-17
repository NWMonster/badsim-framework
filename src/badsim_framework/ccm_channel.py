"""Request/response exchanges with the BadSIM device.

The bridge and the card dumper both send control requests that the device answers one at a
time.  :class:`CcmControlChannel` keeps that straight for either: it numbers the requests,
hands each answer to the request waiting for it, and gives up when none comes.  What it sees
on the way it reports to a :class:`CcmChannelObserver`; only a front end that shows the
traffic provides one.

The channel knows nothing of the bridge's records or the card dumper's errors: it raises
``TimeoutError`` and ``ConnectionError``, and leaves the wording to its owner.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Protocol

from badsim_framework.ccm_protocol import CcmFrame, CcmMsgType, CcmProtocolError

if TYPE_CHECKING:
    # Only needed for annotations: the channel itself does not use the BLE stack.
    from badsim_framework.ble_transport import BlePacketTransport

#: Message types that answer a request (MCU -> BLE).
RESPONSE_TYPES = frozenset(
    {
        CcmMsgType.CTRL_PONG,
        CcmMsgType.CTRL_MODE_RESP,
        CcmMsgType.CTRL_ATR_RESP,
        CcmMsgType.CARD_RESP,
        CcmMsgType.CTRL_TIMEOUT_RESP,
        CcmMsgType.CTRL_PA_RESP,
    }
)


class CcmChannelObserver(Protocol):
    """What a channel does, for an owner that shows it."""

    def on_request(self, req: CcmFrame) -> None: ...

    def on_response(self, resp: CcmFrame) -> None: ...

    def on_timeout(self, req: CcmFrame, timeout: float) -> None: ...

    def on_late_response(self, resp: CcmFrame) -> None: ...


class _Silent:
    """The observer of a channel whose owner shows nothing."""

    def on_request(self, req: CcmFrame) -> None:
        pass

    def on_response(self, resp: CcmFrame) -> None:
        pass

    def on_timeout(self, req: CcmFrame, timeout: float) -> None:
        pass

    def on_late_response(self, resp: CcmFrame) -> None:
        pass


class CcmControlChannel:
    """One request sequence number space and one waiting list, over one packet transport."""

    def __init__(
        self, transport: BlePacketTransport, *, observer: CcmChannelObserver | None = None
    ) -> None:
        self._transport = transport
        self._observer: CcmChannelObserver = observer if observer is not None else _Silent()
        self._last_seq = 0
        self._pending: dict[tuple[CcmMsgType, int], asyncio.Future[CcmFrame]] = {}
        self._timed_out: set[tuple[CcmMsgType, int]] = set()

    @property
    def pending(self) -> int:
        """Requests waiting for their answer right now."""
        return len(self._pending)

    def next_seq(self) -> int:
        """The sequence number of the next request: 1..255, then from the start again."""
        self._last_seq = self._last_seq % 255 + 1
        return self._last_seq

    def handle_response(self, frame: CcmFrame) -> bool:
        """Hand in a frame of one of the ``RESPONSE_TYPES``.

        Returns whether a request was waiting for it.  Otherwise it answers a request that
        was already given up on, which the observer hears about, or nothing at all.
        """
        key = (frame.msg_type, frame.seq)
        fut = self._pending.get(key)
        if fut is not None and not fut.done():
            fut.set_result(frame)
            return True
        if key in self._timed_out:
            self._timed_out.discard(key)
            self._observer.on_late_response(frame)
        return False

    def handle_packet(self, payload: bytes) -> None:
        """Hand in a packet as the BLE client delivers it; suitable as its packet callback.

        An answer to a pending request completes it.  Anything else, a DIRECT-mode relay
        packet or a broken frame included, is of no concern to the channel.
        """
        try:
            frame = CcmFrame.from_bytes(payload)
        except CcmProtocolError:
            return
        if frame.msg_type in RESPONSE_TYPES:
            self.handle_response(frame)

    async def request(self, req: CcmFrame, resp_type: CcmMsgType, timeout: float) -> CcmFrame:
        """Send ``req`` and wait up to ``timeout`` seconds for the device's ``resp_type`` answer.

        Raises:
            TimeoutError: If no answer came in time.  The request is remembered, so that a
                late answer is reported to the observer rather than taken for noise.
            ConnectionError: If the link was reset while the request was waiting.
        """
        key = (resp_type, req.seq)
        fut: asyncio.Future[CcmFrame] = asyncio.get_running_loop().create_future()
        self._pending[key] = fut
        self._timed_out.discard(key)
        self._observer.on_request(req)
        try:
            await self._transport.send_packet(req.to_bytes())
            resp = await asyncio.wait_for(fut, timeout=timeout)
        except TimeoutError:
            self._timed_out.add(key)
            self._observer.on_timeout(req, timeout)
            raise
        finally:
            self._pending.pop(key, None)
        self._observer.on_response(resp)
        return resp

    def reset(self) -> None:
        """Forget the link's state: nothing waits any more, and late answers are not reported."""
        self._timed_out.clear()
        for fut in self._pending.values():
            if not fut.done():
                fut.set_exception(ConnectionError("BLE link reset"))
        self._pending.clear()
