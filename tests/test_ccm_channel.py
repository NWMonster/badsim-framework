"""Tests for the request/response channel that the bridge and the card dumper share."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
from typing import Any

import pytest

from badsim_framework.ccm_channel import CcmControlChannel
from badsim_framework.ccm_protocol import (
    CcmFrame,
    CcmMode,
    CcmMsgType,
    CcmStatus,
    build_ctrl_mode_resp,
    build_ctrl_mode_set,
    build_ctrl_ping,
    build_ctrl_pong,
)


class _Link:
    """``BlePacketTransport`` that keeps what is sent, and never answers by itself."""

    is_connected = True

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    async def send_packet(self, payload: bytes) -> None:
        self.sent.append(payload)


class _BrokenLink(_Link):
    async def send_packet(self, payload: bytes) -> None:
        raise RuntimeError("BLE client is not connected")


class _Log:
    """Remembers what the channel reports, in order: ``(what, message type, sequence)``."""

    def __init__(self) -> None:
        self.events: list[tuple[str, CcmMsgType, int]] = []

    def on_request(self, req: CcmFrame) -> None:
        self.events.append(("request", req.msg_type, req.seq))

    def on_response(self, resp: CcmFrame) -> None:
        self.events.append(("response", resp.msg_type, resp.seq))

    def on_timeout(self, req: CcmFrame, timeout: float) -> None:
        self.events.append(("timeout", req.msg_type, req.seq))

    def on_late_response(self, resp: CcmFrame) -> None:
        self.events.append(("late", resp.msg_type, resp.seq))


def _pong(seq: int) -> CcmFrame:
    return build_ctrl_pong(seq, CcmStatus.OK, CcmMode.PROXY, sess_id=1, clock_locked=1, atr_len=3)


async def _started(request: Coroutine[Any, Any, CcmFrame]) -> asyncio.Task[CcmFrame]:
    """Start ``request`` and let it get as far as waiting for its answer."""
    task = asyncio.create_task(request)
    await asyncio.sleep(0)
    return task


async def test_a_request_is_answered_by_type_and_sequence_number() -> None:
    link, log = _Link(), _Log()
    channel = CcmControlChannel(link, observer=log)

    ping = await _started(channel.request(build_ctrl_ping(7), CcmMsgType.CTRL_PONG, 1.0))
    assert link.sent == [bytes.fromhex("FF012007")]
    assert channel.pending == 1

    # Another type of answer, or the right type with another number, completes nothing.
    other_type = build_ctrl_mode_resp(7, CcmStatus.OK, CcmMode.PROXY)
    assert channel.handle_response(other_type) is False
    assert channel.handle_response(_pong(8)) is False
    assert not ping.done()

    assert channel.handle_response(_pong(7)) is True
    assert await ping == _pong(7)
    assert channel.pending == 0
    assert log.events == [
        ("request", CcmMsgType.CTRL_PING, 7),
        ("response", CcmMsgType.CTRL_PONG, 7),
    ]


async def test_requests_of_different_types_wait_at_the_same_time() -> None:
    channel = CcmControlChannel(_Link())

    ping = await _started(channel.request(build_ctrl_ping(1), CcmMsgType.CTRL_PONG, 1.0))
    mode = await _started(
        channel.request(build_ctrl_mode_set(1, CcmMode.DIRECT), CcmMsgType.CTRL_MODE_RESP, 1.0)
    )
    assert channel.pending == 2  # same sequence number, another type: no clash

    channel.handle_response(build_ctrl_mode_resp(1, CcmStatus.OK, CcmMode.DIRECT))
    mode_resp = await mode
    assert mode_resp.msg_type is CcmMsgType.CTRL_MODE_RESP
    assert not ping.done()

    channel.handle_response(_pong(1))
    assert (await ping).msg_type is CcmMsgType.CTRL_PONG


async def test_a_request_without_an_answer_times_out_and_a_late_one_is_reported() -> None:
    link, log = _Link(), _Log()
    channel = CcmControlChannel(link, observer=log)

    with pytest.raises(TimeoutError):
        await channel.request(build_ctrl_ping(9), CcmMsgType.CTRL_PONG, 0.01)

    assert channel.pending == 0
    assert log.events == [
        ("request", CcmMsgType.CTRL_PING, 9),
        ("timeout", CcmMsgType.CTRL_PING, 9),
    ]

    # The answer does come after all: it is neither matched to anything nor dropped unheard.
    assert channel.handle_response(_pong(9)) is False
    assert log.events[-1] == ("late", CcmMsgType.CTRL_PONG, 9)
    # A repeat of it is just noise.
    assert channel.handle_response(_pong(9)) is False
    assert len(log.events) == 3


async def test_reset_fails_every_request_that_is_waiting() -> None:
    channel = CcmControlChannel(_Link())
    first = await _started(channel.request(build_ctrl_ping(1), CcmMsgType.CTRL_PONG, 5.0))
    second = await _started(channel.request(build_ctrl_ping(2), CcmMsgType.CTRL_PONG, 5.0))

    channel.reset()

    assert channel.pending == 0
    for task in (first, second):
        with pytest.raises(ConnectionError, match="BLE link reset"):
            await task


async def test_reset_forgets_what_had_timed_out() -> None:
    """After a reconnect nothing of the old link is "late": the device starts over too."""
    link, log = _Link(), _Log()
    channel = CcmControlChannel(link, observer=log)
    with pytest.raises(TimeoutError):
        await channel.request(build_ctrl_ping(3), CcmMsgType.CTRL_PONG, 0.01)

    channel.reset()
    assert channel.handle_response(_pong(3)) is False

    assert [event[0] for event in log.events] == ["request", "timeout"]


async def test_a_send_failure_leaves_nothing_waiting() -> None:
    channel = CcmControlChannel(_BrokenLink())

    with pytest.raises(RuntimeError, match="not connected"):
        await channel.request(build_ctrl_ping(1), CcmMsgType.CTRL_PONG, 1.0)

    assert channel.pending == 0


async def test_sequence_numbers_run_from_1_to_255_and_start_over() -> None:
    channel = CcmControlChannel(_Link())

    assert [channel.next_seq() for _ in range(255)] == list(range(1, 256))
    assert channel.next_seq() == 1
