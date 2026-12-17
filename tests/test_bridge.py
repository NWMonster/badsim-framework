"""End-to-end tests for BleSwiccBridge without requiring real BLE hardware.

The card side is ``mock_swsim.MockSwSim``, a port of swSIM's ``lib/swicc`` state
machine, so the bridge has to get the same multi-frame exchanges right that the
real swSIM binary needs.  What the bridge reports is checked through a
``RecordingSink``: the bridge itself neither prints nor logs.
"""

from __future__ import annotations

import asyncio
import threading
from typing import Any

import pytest

from badsim_framework import SwiccNetCtrl, SwiccNetMessage, SwiccServer
from badsim_framework.bridge import BleSwiccBridge, _CtrlLog
from badsim_framework.ccm_protocol import (
    CcmAbortReason,
    CcmFrame,
    CcmMode,
    CcmMsgType,
    CcmPaOp,
    CcmStatus,
    build_ctrl_pa,
    build_ctrl_pa_resp,
)
from badsim_framework.config import BridgeMode
from badsim_framework.events import (
    BridgeRecord,
    BridgeSink,
    EventKind,
    LogRecord,
    Peer,
    Severity,
    TrafficKind,
)
from tests.fakes import (
    MockBleDevice,
    RecordingBleTransport,
    RecordingSink,
    cmd_data_frame,
    cmd_hdr_frame,
    evt_reset_frame,
)
from tests.mock_swsim import (
    SELECT_FCP,
    SW1_NO_DIAGNOSIS,
    SW1_PROC_ACK_ALL,
    Apdu,
    FsmState,
    MockSwSim,
    serve_mock_swsim,
    wait_for_session,
)

ICCID = bytes.fromhex("988812010000500180F4")
SELECT_MF = bytes.fromhex("00A4000402")
SELECT_ICCID = bytes.fromhex("00A4000402")
STATUS = bytes.fromhex("80F2000C00")
GET_RESPONSE = bytes.fromhex("00C0000013")
READ_ICCID = bytes.fromhex("00B000000A")
UNKNOWN_INS = bytes.fromhex("0084000000")

#: Contact state the card reports once reset: I/O asserted and valid.
CARD_IO_CONTACTS = 0x6000


class _Harness:
    """A SwiccServer with one MockSwSim card and a BleSwiccBridge on slot 0."""

    def __init__(self, card: MockSwSim, **bridge_kwargs: Any) -> None:
        self.card = card
        self.server = SwiccServer(host="127.0.0.1", port=0, client_timeout=2.0)
        self.transport = RecordingBleTransport()
        self.records = RecordingSink()
        self.bridge = BleSwiccBridge(
            self.server, self.transport, slot=0, sink=self.records, **bridge_kwargs
        )

    async def __aenter__(self) -> _Harness:
        self.server.start()
        threading.Thread(
            target=serve_mock_swsim,
            args=(self.card, *self.server.bound_address),
            daemon=True,
        ).start()
        self.session = await wait_for_session(self.server)
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        self.server.stop()

    @property
    def last(self) -> CcmFrame:
        return CcmFrame.from_bytes(self.transport.sent[-1])

    async def select(self, seq: int, data: bytes) -> None:
        """Run a Case-3 SELECT MF/EF to its "61 13"."""
        await self.bridge.handle_ble_packet(cmd_hdr_frame(seq, SELECT_ICCID))
        await self.bridge.handle_ble_packet(cmd_data_frame(seq, data))
        assert self.last.payload == b"\x61\x13"


def _card() -> MockSwSim:
    card = MockSwSim()
    card.files = {bytes.fromhex("3F00"): b"", bytes.fromhex("2FE2"): ICCID}
    return card


def _bridged(server: SwiccServer, device: MockBleDevice, records: BridgeSink) -> BleSwiccBridge:
    """A bridge on ``device``, connected the way the runner connects them."""
    bridge = BleSwiccBridge(server, device, slot=0, sink=records)
    device.set_on_packet(bridge.handle_ble_packet)
    return bridge


async def test_bridge_case3_select_then_case2_get_response() -> None:
    async with _Harness(_card()) as h:
        # The reader resets: the bridge resets swSIM, which then waits for a command.
        await h.bridge.handle_ble_packet(evt_reset_frame())
        assert h.session.command_ready
        assert (h.session.last_cont_state, h.session.expected_rx_len) == (
            CARD_IO_CONTACTS,
            0,
        )

        # Case-3 SELECT: swSIM needs stepping to produce the INS procedure
        # byte, then asks for the data.
        await h.bridge.handle_ble_packet(cmd_hdr_frame(1, SELECT_MF))
        assert h.last == CcmFrame(CcmMsgType.ACT_NEED_DATA, 1, b"")
        assert h.card.calls == [(SELECT_MF, 0)]

        # Command data: swSIM answers "61 XX" (FCP available); ACT_REPLY
        # carries SW1 SW2 only.
        await h.bridge.handle_ble_packet(cmd_data_frame(1, bytes.fromhex("3F00")))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 1, b"\x61\x13")

        # Case-2 GET RESPONSE: swSIM acknowledges with a lone procedure byte
        # before the data. The bridge waits for the data and strips the INS.
        await h.bridge.handle_ble_packet(cmd_hdr_frame(2, GET_RESPONSE))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 2, SELECT_FCP + b"\x90\x00")


async def test_bridge_case2_read_binary_and_case1_status() -> None:
    async with _Harness(_card()) as h:
        await h.bridge.handle_ble_packet(evt_reset_frame())
        await h.select(1, bytes.fromhex("2FE2"))

        # READ BINARY (lib/swicc style): procedure byte first, data afterwards.
        await h.bridge.handle_ble_packet(cmd_hdr_frame(2, READ_ICCID))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 2, ICCID + b"\x90\x00")

        # Case-1 STATUS: swSIM answers straight away, no procedure byte.
        await h.bridge.handle_ble_packet(cmd_hdr_frame(3, STATUS))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 3, b"\x90\x00")


async def test_bridge_forwards_status_words_of_unsupported_commands() -> None:
    async with _Harness(_card()) as h:
        await h.bridge.handle_ble_packet(evt_reset_frame())
        await h.bridge.handle_ble_packet(cmd_hdr_frame(1, UNKNOWN_INS))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 1, b"\x6d\x00")


async def test_bridge_first_command_without_reader_reset() -> None:
    """swSIM only reacts to data frames after a reset, so the bridge must not rely on EVT_RESET."""

    async with _Harness(_card()) as h:
        assert not h.session.command_ready
        await h.bridge.handle_ble_packet(cmd_hdr_frame(1, STATUS))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 1, b"\x90\x00")
        assert h.session.command_ready
        assert h.card.fsm_state is FsmState.CMD_WAIT


async def test_bridge_aborted_command_does_not_desync_swsim() -> None:
    card = _card()
    async with _Harness(card) as h:
        await h.bridge.handle_ble_packet(evt_reset_frame())
        await h.select(1, bytes.fromhex("2FE2"))

        # The reader aborts a command after swSIM asked for its data...
        await h.bridge.handle_ble_packet(cmd_hdr_frame(2, SELECT_MF))
        assert h.last.msg_type is CcmMsgType.ACT_NEED_DATA
        await h.bridge.handle_ble_packet(
            CcmFrame(
                CcmMsgType.EVT_ABORT, 2, bytes((1, int(CcmAbortReason.READER_RESET)))
            ).to_bytes()
        )
        # ...and sends a new header, which must not be taken for the missing
        # data of the aborted SELECT.
        await h.bridge.handle_ble_packet(cmd_hdr_frame(3, READ_ICCID))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 3, ICCID + b"\x90\x00")
        assert card.selected == b"\x2f\xe2"
        assert (SELECT_MF + b"\x3f\x00", 1) not in card.calls


async def test_bridge_reader_moving_on_without_abort_event() -> None:
    """Recovery must not depend on the device reporting the abort."""

    async with _Harness(_card()) as h:
        await h.bridge.handle_ble_packet(evt_reset_frame())
        await h.bridge.handle_ble_packet(cmd_hdr_frame(1, SELECT_MF))
        assert h.last.msg_type is CcmMsgType.ACT_NEED_DATA

        await h.bridge.handle_ble_packet(cmd_hdr_frame(2, STATUS))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 2, b"\x90\x00")


async def test_bridge_unexpected_cmd_data_is_not_forwarded() -> None:
    """After a BLE reconnect the command the reader was told to continue is gone."""

    async with _Harness(_card()) as h:
        await h.bridge.handle_ble_packet(evt_reset_frame())
        await h.bridge.handle_ble_packet(cmd_hdr_frame(1, SELECT_MF))
        frames_seen = list(h.card.frames_rx)

        h.bridge.reset_link_state()
        await h.bridge.handle_ble_packet(cmd_data_frame(1, bytes.fromhex("3F00")))
        assert "Unexpected CMD_DATA seq=1" in h.records.messages()
        assert h.card.frames_rx == frames_seen

        # The card still waits for the data of the dropped command; the next
        # command discards it first.
        await h.bridge.handle_ble_packet(cmd_hdr_frame(2, STATUS))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 2, b"\x90\x00")


async def test_bridge_no_card_fallback_passthrough() -> None:
    """Without swSIM connected, the bridge defaults to ACT_PASSTHROUGH to the real card."""

    async with _Harness(MockSwSim()) as h:
        assert h.bridge.fallback_passthrough is True
        h.server.disconnect_slot(0)
        await h.bridge.handle_ble_packet(cmd_hdr_frame(3, bytes.fromhex("00C0000004")))
        assert h.last == CcmFrame(CcmMsgType.ACT_PASSTHROUGH, 3, b"")
        # The MCU reports what the real card answered.
        await h.bridge.handle_ble_packet(bytes.fromhex("FF0104030100112233449000"))

    [apdu] = h.records.apdus
    assert (apdu.kind, apdu.source, apdu.target) == (
        TrafficKind.PASS,
        Peer.READER,
        Peer.REAL_CARD,
    )
    assert apdu.note == "no swSIM -> RealCard"
    assert (apdu.hdr_hex, apdu.sess_id, apdu.seq) == ("00 C0 00 00 04", 1, 3)
    assert (apdu.resp_data, apdu.sw) == (b"\x11\x22\x33\x44", b"\x90\x00")


async def test_bridge_no_card_replies_6f00() -> None:
    async with _Harness(MockSwSim(), fallback_passthrough=False) as h:
        h.server.disconnect_slot(0)
        await h.bridge.handle_ble_packet(cmd_hdr_frame(1, STATUS))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 1, b"\x6f\x00")
        [apdu] = h.records.apdus
        assert (apdu.kind, apdu.sw, apdu.note) == (
            TrafficKind.PROXY,
            b"\x6f\x00",
            "no swSIM connected",
        )


def _always_6f00(card: MockSwSim, cmd: Apdu, procedure_count: int) -> tuple[int, int, bytes]:
    if procedure_count == 0 and cmd.p3 > 0:
        return (SW1_PROC_ACK_ALL, 0, b"\x00" * cmd.p3)
    return (SW1_NO_DIAGNOSIS, 0, b"")


async def test_bridge_passthrough_on_6f00() -> None:
    """swSIM's own 6F00 (e.g. commands it does not implement) is left to the real card."""

    async with _Harness(MockSwSim(_always_6f00), mode=BridgeMode.PROXY_PASSTHROUGH) as h:
        await h.bridge.handle_ble_packet(evt_reset_frame())

        # Case-2: 6F00 straight away -> ACT_PASSTHROUGH (seq=5)
        await h.bridge.handle_ble_packet(cmd_hdr_frame(5, bytes.fromhex("0084000000")))
        assert h.transport.sent[-1] == bytes.fromhex("FF018305")

        # The MCU answers with the real card's data.
        await h.bridge.handle_ble_packet(bytes.fromhex("FF0104050100AABBCCDD9000"))

        # Case-3: swSIM ACKs the header, then answers 6F00 after the data.
        await h.bridge.handle_ble_packet(cmd_hdr_frame(6, bytes.fromhex("00A4040003")))
        assert h.transport.sent[-1] == bytes.fromhex("FF018106")
        await h.bridge.handle_ble_packet(bytes.fromhex("FF01020601A00001"))
        assert h.transport.sent[-1] == bytes.fromhex("FF018306")
        await h.bridge.handle_ble_packet(bytes.fromhex("FF0104060103A000019000"))

    first, second = h.records.apdus
    assert first.note == second.note == "swSIM 6F00 -> RealCard"
    assert (first.kind, first.target) == (TrafficKind.PASS, Peer.REAL_CARD)
    assert (first.seq, first.resp_data, first.sw) == (5, b"\xaa\xbb\xcc\xdd", b"\x90\x00")
    # The exchange is reported with the command the reader sent and the card's answer.
    assert (second.seq, second.hdr_hex, second.cmd_data) == (6, "00 A4 04 00 03", b"\xa0\x00\x01")
    assert (second.resp_data, second.sw) == (b"", b"\x90\x00")


async def test_bridge_pure_proxy_answers_swsim_6f00() -> None:
    """In pure PROXY mode the real card is never involved: the reader gets swSIM's 6F00."""

    async with _Harness(MockSwSim(_always_6f00), mode=BridgeMode.PROXY) as h:
        assert h.bridge.passthrough_on_6f00 is False
        await h.bridge.handle_ble_packet(evt_reset_frame())
        await h.bridge.handle_ble_packet(cmd_hdr_frame(5, bytes.fromhex("0084000000")))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 5, b"\x6f\x00")

    [apdu] = h.records.apdus
    assert (apdu.kind, apdu.source, apdu.target) == (TrafficKind.PROXY, Peer.READER, Peer.SWSIM)
    assert (apdu.cmd_name, apdu.sw_hex, apdu.sw_desc) == (
        "GET CHALLENGE",
        "6F 00",
        "INTERNAL / ABORT",
    )


async def test_bridge_card_that_stays_silent_gets_6f00() -> None:
    """A broken card exchange is answered instead of raised into the BLE receive loop."""

    class _Silent(MockSwSim):
        """Accepts the mock reset but never says anything about a command."""

        def handle(self, msg: SwiccNetMessage) -> SwiccNetMessage:
            if msg.ctrl != SwiccNetCtrl.NONE:
                return super().handle(msg)
            self.frames_rx.append(msg.buf)
            return SwiccNetMessage(ctrl=SwiccNetCtrl.SUCCESS)

    async with _Harness(_Silent()) as h:
        await h.bridge.handle_ble_packet(cmd_hdr_frame(1, STATUS))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 1, b"\x6f\x00")

        # The next command starts over with a reset and fails just as gracefully.
        await h.bridge.handle_ble_packet(cmd_hdr_frame(2, STATUS))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 2, b"\x6f\x00")


async def test_bridge_swsim_disconnect_after_asking_for_data() -> None:
    """swSIM dropping mid-command still passes the command through to the real card."""

    async with _Harness(_card()) as h:
        await h.bridge.handle_ble_packet(evt_reset_frame())
        await h.bridge.handle_ble_packet(cmd_hdr_frame(1, SELECT_MF))
        assert h.last.msg_type is CcmMsgType.ACT_NEED_DATA

        h.server.disconnect_slot(0)
        await h.bridge.handle_ble_packet(cmd_data_frame(1, bytes.fromhex("3F00")))
        assert h.last == CcmFrame(CcmMsgType.ACT_PASSTHROUGH, 1, b"")


async def test_bridge_reports_its_control_traffic_including_a_late_answer() -> None:
    server = SwiccServer(host="127.0.0.1", port=0)

    # A device that answers: request and answer are each a CTRL line.
    records = RecordingSink()
    await _bridged(server, MockBleDevice(), records).ping()
    assert [(record.message, record.severity) for record in records.logs] == [
        ("→ CTRL_PING seq=1", Severity.INFO),
        ("← CTRL_PONG seq=1 status=OK mode=PROXY sessId=1 clkLocked=1 atrLen=3", Severity.INFO),
    ]

    # A refusal by the device is an error line.
    class _Refusing(MockBleDevice):
        def _respond(self, frame: CcmFrame) -> CcmFrame | None:
            if frame.msg_type == CcmMsgType.CTRL_PING:
                return CcmFrame(CcmMsgType.CTRL_PONG, frame.seq, bytes((2, 1, 1, 1, 3)))
            return super()._respond(frame)

    records = RecordingSink()
    await _bridged(server, _Refusing(), records).ping()
    assert records.logs[-1].message == (
        "← CTRL_PONG seq=1 status=CARD_IO_FAILED mode=PROXY sessId=1 clkLocked=1 atrLen=3"
    )
    assert records.logs[-1].severity is Severity.ERR

    # A device that does not answer: the timeout is a warning, and an answer that comes
    # after all is reported as late instead of being taken for the next one.
    records = RecordingSink()
    bridge = BleSwiccBridge(server, RecordingBleTransport(), slot=0, sink=records)
    with pytest.raises(TimeoutError):
        await bridge.ping(timeout=0.2)
    assert [(record.message, record.severity) for record in records.logs] == [
        ("→ CTRL_PING seq=1", Severity.INFO),
        ("CTRL_PING seq=1 timed out after 0.2s", Severity.WARN),
    ]

    await bridge.handle_ble_packet(
        CcmFrame(CcmMsgType.CTRL_PONG, 1, bytes((0, 1, 1, 1, 3))).to_bytes()
    )
    assert records.logs[-1].message == (
        "← CTRL_PONG seq=1 status=OK mode=PROXY sessId=1 clkLocked=1 atrLen=3 "
        "(late, after its request timed out)"
    )
    # An answer nobody ever asked for is not reported at all.
    await bridge.handle_ble_packet(
        CcmFrame(CcmMsgType.CTRL_PONG, 2, bytes((0, 1, 1, 1, 3))).to_bytes()
    )
    assert len(records.logs) == 3


async def test_bridge_asks_the_device_for_its_mode() -> None:
    """No request asks for the mode alone: a ping's answer carries it."""

    class _InDirectMode(MockBleDevice):
        mode = CcmMode.DIRECT

    server = SwiccServer(host="127.0.0.1", port=0)
    records = RecordingSink()
    device = _InDirectMode()
    bridge = _bridged(server, device, records)

    assert await bridge.device_mode() is CcmMode.DIRECT
    # The device is asked, not told.
    assert device.sent_types() == [CcmMsgType.CTRL_PING]
    await asyncio.sleep(0)  # let the mode follow-up scheduled by the pong run
    assert [record.message for record in records.logs] == [
        "→ CTRL_PING seq=1",
        "← CTRL_PONG seq=1 status=OK mode=DIRECT sessId=1 clkLocked=1 atrLen=3",
        # The answer puts the bridge in step with the mode it reports.
        "Device is in DIRECT mode; running DIRECT (was PROXY+PASS)",
    ]


@pytest.mark.parametrize(
    "payload",
    [bytes((2, 1, 1, 1, 3)), bytes((0, 1)), bytes((0, 7, 1, 1, 3))],
    ids=["refused", "too short", "unknown mode"],
)
async def test_bridge_device_mode_is_none_on_an_answer_that_holds_no_mode(payload: bytes) -> None:
    class _AnswersOddly(MockBleDevice):
        def _respond(self, frame: CcmFrame) -> CcmFrame | None:
            if frame.msg_type == CcmMsgType.CTRL_PING:
                return CcmFrame(CcmMsgType.CTRL_PONG, frame.seq, payload)
            return super()._respond(frame)

    server = SwiccServer(host="127.0.0.1", port=0)
    bridge = _bridged(server, _AnswersOddly(), RecordingSink())
    assert await bridge.device_mode() is None


async def test_bridge_device_mode_asks_again_on_a_timeout_then_gives_up() -> None:
    transport = RecordingBleTransport()
    bridge = BleSwiccBridge(SwiccServer(host="127.0.0.1", port=0), transport, slot=0)

    assert await bridge.device_mode(retries=2, timeout=0.05) is None
    assert [CcmFrame.from_bytes(sent).msg_type for sent in transport.sent] == [
        CcmMsgType.CTRL_PING,
        CcmMsgType.CTRL_PING,
    ]


async def test_bridge_ensure_mode_retries_on_timeout_and_reset_fails_pending_ctrl() -> None:
    """ensure_mode retries a dropped first CTRL_MODE_SET; reset_link_state cancels pending ctrl."""

    class _FlakyCtrlTransport(RecordingBleTransport):
        def __init__(self) -> None:
            super().__init__()
            self.is_connected = True
            self.bridge: BleSwiccBridge | None = None
            self.mode_calls = 0

        async def send_packet(self, payload: bytes) -> None:
            await super().send_packet(payload)
            frame = CcmFrame.from_bytes(payload)
            if frame.msg_type == CcmMsgType.CTRL_MODE_SET and self.bridge is not None:
                self.mode_calls += 1
                if self.mode_calls >= 2:
                    resp = CcmFrame(
                        CcmMsgType.CTRL_MODE_RESP,
                        frame.seq,
                        bytes((0, frame.payload[0])),
                    )
                    await self.bridge.handle_ble_packet(resp.to_bytes())

    server = SwiccServer(host="127.0.0.1", port=0)
    transport = _FlakyCtrlTransport()
    bridge = BleSwiccBridge(server, transport, slot=0)
    transport.bridge = bridge

    resp = await bridge.ensure_mode(CcmMode.PROXY, retries=2, timeout=0.05)
    assert resp is not None
    assert resp.msg_type is CcmMsgType.CTRL_MODE_RESP
    assert transport.mode_calls == 2

    # Pending CTRL_PING fails immediately on reset_link_state() instead of waiting for timeout.
    ping_task = asyncio.create_task(bridge.ping(timeout=5.0))
    await asyncio.sleep(0.01)
    bridge.reset_link_state()
    with pytest.raises(ConnectionError):
        await ping_task


async def test_bridge_malformed_ccm_payload_and_send_error_do_not_crash() -> None:
    """Malformed CCM event payloads or BLE write errors are handled without escaping."""

    class _FailingTransport(RecordingBleTransport):
        async def send_packet(self, payload: bytes) -> None:
            raise RuntimeError("BLE client is not connected")

    server = SwiccServer(host="127.0.0.1", port=0)
    bridge = BleSwiccBridge(server, _FailingTransport(), slot=0)

    # Truncated CMD_HDR payload (must be 6 bytes) and invalid EVT_RESET payload.
    await bridge.handle_ble_packet(CcmFrame(CcmMsgType.CMD_HDR, 1, b"\x01\x00").to_bytes())
    await bridge.handle_ble_packet(CcmFrame(CcmMsgType.EVT_RESET, 0, b"\x01").to_bytes())
    # Valid CMD_HDR whose ACT_PASSTHROUGH send fails due to BLE disconnect.
    await bridge.handle_ble_packet(cmd_hdr_frame(2, STATUS))


@pytest.mark.parametrize(
    ("raw", "hdr_hex", "resp", "source", "note"),
    [
        (
            bytes.fromhex("0100050084000002A2649000"),
            "00 84 00 00 02",
            bytes.fromhex("A264"),
            Peer.READER,
            None,
        ),
        (
            bytes.fromhex("02000500B0000004112233449000"),
            "00 B0 00 00 04",
            bytes.fromhex("11223344"),
            Peer.BRIDGE,
            "BLE inject",
        ),
    ],
    ids=["reader relay", "ble inject"],
)
async def test_bridge_reports_direct_packets_by_direction(
    raw: bytes, hdr_hex: str, resp: bytes, source: Peer, note: str | None
) -> None:
    """DIRECT relays are split by cmdLen, and their dir byte tells who sent the command."""
    wired = RecordingSink()
    bridge = BleSwiccBridge(SwiccServer(host="127.0.0.1", port=0), RecordingBleTransport(), slot=0)
    bridge._sink = wired

    await bridge.handle_ble_packet(raw)

    [apdu] = wired.apdus
    assert apdu.kind is TrafficKind.DIRECT
    assert (apdu.source, apdu.target) == (source, Peer.CARD)
    assert apdu.hdr_hex == hdr_hex
    assert (apdu.resp_data, apdu.sw) == (resp, bytes.fromhex("9000"))
    assert apdu.note == note


async def test_bridge_command_dropped_by_reset_during_exchange(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A reader reset that arrives while swSIM is busy cancels the pending answer."""

    async with _Harness(_card()) as h:
        entered = threading.Event()
        release = threading.Event()
        real_start = h.session.start_command

        def slow_start(hdr: bytes) -> SwiccNetMessage:
            entered.set()
            release.wait(timeout=2.0)
            return real_start(hdr)

        monkeypatch.setattr(h.session, "start_command", slow_start)
        task = asyncio.create_task(h.bridge.handle_ble_packet(cmd_hdr_frame(1, STATUS)))
        await asyncio.to_thread(entered.wait, 2.0)

        await h.bridge.handle_ble_packet(evt_reset_frame())
        release.set()
        await task
        # Nothing was told to the reader about the stale command.
        assert h.transport.sent == []

        # The bridge keeps working afterwards.
        await h.bridge.handle_ble_packet(cmd_hdr_frame(2, STATUS))
        assert h.last == CcmFrame(CcmMsgType.ACT_REPLY, 2, b"\x90\x00")


@pytest.mark.parametrize(
    ("hdr", "mode", "expected"),
    [
        (SELECT_MF, BridgeMode.PROXY, CcmFrame(CcmMsgType.ACT_REPLY, 1, b"\x6f\x00")),
        # With passthrough on, the real card gets its turn, as for any other 6F00.
        (SELECT_MF, BridgeMode.PROXY_PASSTHROUGH, CcmFrame(CcmMsgType.ACT_PASSTHROUGH, 1, b"")),
        # Le=1 would let the bogus procedure reply pass for "data + SW" by its length.
        (
            bytes.fromhex("00A4040001"),
            BridgeMode.PROXY,
            CcmFrame(CcmMsgType.ACT_REPLY, 1, b"\x6f\x00"),
        ),
    ],
)
async def test_bridge_procedure_byte_length_must_match_p3(
    hdr: bytes, mode: BridgeMode, expected: CcmFrame
) -> None:
    """A card expecting another data length than P3 cannot be served by the reader."""

    def wants_three(card: MockSwSim, cmd: Apdu, procedure_count: int) -> tuple[int, int, bytes]:
        if procedure_count == 0:
            return (SW1_PROC_ACK_ALL, 0, b"\x00" * 3)  # P3 says 2, or 1
        return (SW1_NO_DIAGNOSIS, 0, b"")

    async with _Harness(MockSwSim(wants_three), mode=mode) as h:
        await h.bridge.handle_ble_packet(cmd_hdr_frame(1, hdr))
        assert h.last == expected
        assert h.bridge._pending_cmd is None  # nothing waits for data

        p3 = hdr[4]
        assert h.records.messages(EventKind.WARN) == [
            f"swSIM expects 3 bytes for seq=1 but P3 is {p3}; answering 6F00"
        ]


# -- The bridge follows the mode the device reports ---------------------------


class _ModeChanges:
    """The mode-change notices the bridge sends its owner, with what made them."""

    def __init__(self) -> None:
        self.count = 0

    def __call__(self) -> None:
        self.count += 1


async def test_bridge_follows_the_mode_a_pong_reports() -> None:
    """A ping's answer says which mode the device is in, and the bridge steps into it."""

    class _InDirectMode(MockBleDevice):
        mode = CcmMode.DIRECT

    server = SwiccServer(host="127.0.0.1", port=0)
    records = RecordingSink()
    changes = _ModeChanges()
    device = _InDirectMode()
    bridge = BleSwiccBridge(server, device, slot=0, sink=records, on_mode_changed=changes)
    device.set_on_packet(bridge.handle_ble_packet)

    await bridge.ping()
    await asyncio.sleep(0)  # let the mode follow-up scheduled by the pong run

    assert bridge.mode is BridgeMode.DIRECT
    assert changes.count == 1
    assert "Device is in DIRECT mode; running DIRECT (was PROXY+PASS)" in records.messages(
        EventKind.SYS
    )


async def test_bridge_follows_the_mode_a_reset_reports() -> None:
    """An EVT_RESET carries the mode the device is in; the bridge steps into it."""
    bridge = BleSwiccBridge(SwiccServer(host="127.0.0.1", port=0), RecordingBleTransport(), slot=0)
    records = RecordingSink()
    bridge._sink = records

    await bridge.handle_ble_packet(evt_reset_frame(mode=CcmMode.DIRECT))

    assert bridge.mode is BridgeMode.DIRECT


async def test_bridge_follows_a_direct_relay_into_direct() -> None:
    """A DIRECT relay is the device speaking DIRECT mode; the bridge steps into it."""
    bridge = BleSwiccBridge(SwiccServer(host="127.0.0.1", port=0), RecordingBleTransport(), slot=0)

    await bridge.handle_ble_packet(bytes.fromhex("0100050084000002A2649000"))

    assert bridge.mode is BridgeMode.DIRECT


async def test_bridge_follows_a_proxied_command_back_into_proxy() -> None:
    """A proxied command is the device speaking PROXY; the bridge steps back into it."""

    server = SwiccServer(host="127.0.0.1", port=0)
    records = RecordingSink()
    bridge = BleSwiccBridge(
        server, RecordingBleTransport(), slot=0, mode=BridgeMode.DIRECT, sink=records
    )

    await bridge.handle_ble_packet(cmd_hdr_frame(1, STATUS))

    assert bridge.mode is BridgeMode.PROXY_PASSTHROUGH
    assert "Device is in PROXY mode; running PROXY+PASS (was DIRECT)" in records.messages(
        EventKind.SYS
    )


async def test_bridge_keeps_a_chosen_proxy_flavour_when_the_device_reports_proxy() -> None:
    """The device cannot tell the two PROXY flavours apart; either one stays as chosen."""

    server = SwiccServer(host="127.0.0.1", port=0)
    records = RecordingSink()
    changes = _ModeChanges()
    device = MockBleDevice()
    bridge = BleSwiccBridge(
        server,
        device,
        slot=0,
        mode=BridgeMode.PROXY,
        sink=records,
        on_mode_changed=changes,
    )
    device.set_on_packet(bridge.handle_ble_packet)

    await bridge.handle_ble_packet(evt_reset_frame())  # says PROXY
    await bridge.ping()  # the pong says PROXY as well

    assert bridge.mode is BridgeMode.PROXY
    assert changes.count == 0
    assert records.messages(EventKind.SYS) == []


async def test_bridge_does_nothing_when_the_reported_mode_is_already_in_step() -> None:
    """A message that confirms the mode in step is not one to announce or notify about."""

    server = SwiccServer(host="127.0.0.1", port=0)
    records = RecordingSink()
    changes = _ModeChanges()
    device = MockBleDevice()
    bridge = BleSwiccBridge(server, device, slot=0, sink=records, on_mode_changed=changes)
    device.set_on_packet(bridge.handle_ble_packet)

    await bridge.ping()  # the pong says PROXY, and the bridge is in PROXY + passthrough

    assert bridge.mode is BridgeMode.PROXY_PASSTHROUGH
    assert changes.count == 0
    assert records.messages(EventKind.SYS) == []


async def test_bridge_ignores_a_mode_byte_it_does_not_know() -> None:
    """A pong with a mode byte outside the protocol is not one to follow."""

    class _OddModeByte(MockBleDevice):
        def _respond(self, frame: CcmFrame) -> CcmFrame | None:
            if frame.msg_type == CcmMsgType.CTRL_PING:
                return CcmFrame(CcmMsgType.CTRL_PONG, frame.seq, bytes((0, 7, 1, 1, 3)))
            return super()._respond(frame)

    server = SwiccServer(host="127.0.0.1", port=0)
    records = RecordingSink()
    changes = _ModeChanges()
    device = _OddModeByte()
    bridge = BleSwiccBridge(server, device, slot=0, sink=records, on_mode_changed=changes)
    device.set_on_packet(bridge.handle_ble_packet)

    await bridge.ping()

    assert bridge.mode is BridgeMode.PROXY_PASSTHROUGH
    assert changes.count == 0
    assert records.messages(EventKind.SYS) == []


# -- A proactive TR read, told of or quiet --------------------------------------------


async def test_bridge_tells_of_a_proactive_read_unless_it_is_asked_quietly() -> None:
    """A quiet TR read — one of the polls a BIP step waits by — logs nothing of itself, its
    timeout included: the RUN list reports the wait.  Asked for as any exchange is, it is told
    of as one: the request and its answer, or the timeout."""
    records = RecordingSink()
    device = MockBleDevice()
    bridge = _bridged(SwiccServer(host="127.0.0.1", port=0), device, records)

    # Nothing kept is not a failure: the device answers with trLen=0 — and quietly here.
    empty = await bridge.pa_read_tr(quiet=True)
    assert empty is not None
    assert empty.tr == b""
    device.proactive_tr = bytes.fromhex("8103010200820183")
    kept = await bridge.pa_read_tr(quiet=True)
    assert kept is not None
    assert kept.tr == bytes.fromhex("8103010200820183")
    assert records.messages() == []

    # The same read, asked for as any exchange is: a CTRL line for the request, one for the
    # answer.
    assert await bridge.pa_read_tr() is not None
    assert [message.split(" seq=")[0] for message in records.messages(EventKind.CTRL)] == [
        "→ CTRL_PA",
        "← CTRL_PA_RESP",
    ]

    # A device that does not answer: the quiet read gives up as silently, and the other is told
    # of — the request, and its timeout twice over, as any exchange's is.
    silent = BleSwiccBridge(
        SwiccServer(host="127.0.0.1", port=0), RecordingBleTransport(), slot=0, sink=records
    )
    assert await silent.pa_read_tr(timeout=0.05, quiet=True) is None
    assert len(records.messages()) == 2
    assert await silent.pa_read_tr(timeout=0.05) is None
    assert records.messages()[-3:] == [
        "→ CTRL_PA seq=2 op=READ_TR param=0x00",
        "CTRL_PA seq=2 timed out after 0.1s",
        "CTRL_PA(READ_TR) seq=2 timed out after 0s",
    ]


def test_a_muted_request_is_not_told_of_and_its_number_is_let_go() -> None:
    """The mute is the request's number, held while its exchange runs.  Its lines are not told;
    the number goes with its answer or its timeout — or, where neither comes because the link
    reset while it waited, when the asker lets it go.  The numbers wrap at 255: one held back
    would silence the next request to wear it."""
    told: list[str] = []

    def tell(record: BridgeRecord) -> None:
        assert isinstance(record, LogRecord)  # what a control exchange tells of is a log line
        told.append(record.message)

    log = _CtrlLog(tell)
    asked = build_ctrl_pa(7, CcmPaOp.READ_TR, 0x00)
    answered = build_ctrl_pa_resp(7, CcmPaOp.READ_TR, CcmStatus.OK, tr=b"\x81")
    request = "→ CTRL_PA seq=7 op=READ_TR param=0x00"

    # Answered: the same number, asked for again, is told of as any other.
    log.mute(7)
    log.on_request(asked)
    log.on_response(answered)
    assert told == []
    log.on_request(asked)
    log.on_response(answered)
    assert told == [request, "← CTRL_PA_RESP seq=7 status=OK data=01 81"]

    # Given up on: its timeout is not told either, and its number goes the same way.
    told.clear()
    log.mute(7)
    log.on_request(asked)
    log.on_timeout(asked, 0.25)
    assert told == []
    log.on_request(asked)
    log.on_timeout(asked, 0.25)
    assert told == [request, "CTRL_PA seq=7 timed out after 0.2s"]

    # Neither an answer nor a timeout — the link resetting while it waited: the asker lets the
    # number go, and the next request to wear it is told of.
    told.clear()
    log.mute(7)
    log.on_request(asked)
    log.unmute(7)
    log.on_request(asked)
    assert told == [request]
