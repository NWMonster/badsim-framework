"""End-to-end tests for SwiccServer and SwiccCardSession against a swICC-faithful mock."""

from __future__ import annotations

import logging
import threading

import pytest

from badsim_framework import (
    SwiccCardSession,
    SwiccContact,
    SwiccDisconnectedError,
    SwiccServer,
    SwiccServerHandler,
)
from tests.mock_swsim import SWICC_ATR, FsmState, MockSwSim, fsm_state, start_mock_swsim

#: Contact state the card reports once reset: I/O asserted and valid.
CARD_IO_CONTACTS = int(SwiccContact.IO | SwiccContact.VALID_IO)
READY_CONTACTS = int(
    SwiccContact.RST
    | SwiccContact.VCC
    | SwiccContact.IO
    | SwiccContact.CLK
    | SwiccContact.VALID_ALL
)


class RecordingHandler(SwiccServerHandler):
    def __init__(self) -> None:
        self.connected_events: list[tuple[int, SwiccCardSession]] = []
        self.disconnected_events: list[tuple[int, SwiccCardSession]] = []
        self.connected_signal = threading.Event()
        self.disconnected_signal = threading.Event()

    def on_client_connected(self, slot: int, session: SwiccCardSession) -> None:
        self.connected_events.append((slot, session))
        self.connected_signal.set()

    def on_client_disconnected(self, slot: int, session: SwiccCardSession) -> None:
        self.disconnected_events.append((slot, session))
        self.disconnected_signal.set()


def _connected(
    card: MockSwSim, *handlers: SwiccServerHandler
) -> tuple[SwiccServer, SwiccCardSession]:
    server = SwiccServer(host="127.0.0.1", port=0, client_timeout=2.0, handlers=handlers)
    server.start()
    try:
        start_mock_swsim(card, server)
    except BaseException:
        server.stop()
        raise
    session = server.get_session(0)
    assert session is not None
    return server, session


def test_server_client_full_exchange() -> None:
    handler = RecordingHandler()
    card = MockSwSim()
    server, session = _connected(card, handler)

    try:
        assert handler.connected_signal.wait(timeout=2.0)
        assert len(handler.connected_events) == 1
        slot, connected = handler.connected_events[0]
        assert slot == 0
        assert connected is session

        # 1. Keepalive
        ka_reply = session.keepalive()
        assert ka_reply.is_success
        assert ka_reply.buf == b""

        # 2. Mock cold reset: swICC answers with its ATR, reports the I/O contact
        #    and, PPS being done, expects nothing before the first command header.
        reset_reply = session.mock_reset(cold=True, pps=True)
        assert reset_reply.is_success
        assert reset_reply.buf == SWICC_ATR
        assert reset_reply.cont_state == CARD_IO_CONTACTS
        assert reset_reply.buf_len_exp == 0
        assert session.last_contacts == SwiccContact(CARD_IO_CONTACTS)
        assert session.expected_rx_len == 0
        assert session.command_ready
        assert fsm_state(card) is FsmState.CMD_WAIT

        # 3. Raw transceive is a single step: the header only moves the card on
        #    to processing; the status word comes with the following step.
        io_reply = session.transceive(bytes.fromhex("80F2000C00"))
        assert io_reply.is_success
        assert (io_reply.buf, io_reply.buf_len_exp) == (b"", 0)
        io_reply = session.transceive()
        assert io_reply.is_success
        assert io_reply.buf == b"\x90\x00"
        assert io_reply.buf_len_exp == 5  # a new command header is expected
        assert session.expected_rx_len == 5

        # 4. Disconnect slot
        assert server.disconnect_slot(0) is True
        assert handler.disconnected_signal.wait(timeout=2.0)
        assert handler.disconnected_events[0][1] is session
        assert server.get_session(0) is None
        assert not session.connected

        with pytest.raises(SwiccDisconnectedError):
            session.keepalive()
    finally:
        server.stop()


def test_server_tells_every_handler_and_survives_a_failing_one(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Handlers are independent: one that raises must not keep the others uninformed."""

    class _Failing(SwiccServerHandler):
        def on_client_connected(self, slot: int, session: SwiccCardSession) -> None:
            raise RuntimeError("handler broke")

        def on_client_disconnected(self, slot: int, session: SwiccCardSession) -> None:
            raise RuntimeError("handler broke")

    healthy, late = RecordingHandler(), RecordingHandler()
    server = SwiccServer(
        host="127.0.0.1", port=0, client_timeout=2.0, handlers=[_Failing(), healthy]
    )
    server.add_handler(late)  # registered after construction, before the client came
    try:
        server.start()
        start_mock_swsim(MockSwSim(), server)
        assert healthy.connected_signal.wait(timeout=2.0)
        assert late.connected_signal.wait(timeout=2.0)

        assert server.disconnect_slot(0)
        assert healthy.disconnected_signal.wait(timeout=2.0)
        assert late.disconnected_signal.wait(timeout=2.0)
    finally:
        server.stop()

    # Each failure is logged once, with the handler and the slot it concerns.
    errors = [record.getMessage() for record in caplog.records if record.levelno == logging.ERROR]
    assert errors == [
        "_Failing failed on client connect in slot 0",
        "_Failing failed on client disconnect in slot 0",
    ]


def test_server_removed_handler_hears_nothing_more() -> None:
    removed, kept = RecordingHandler(), RecordingHandler()
    server = SwiccServer(host="127.0.0.1", port=0, client_timeout=2.0, handlers=[removed, kept])
    server.remove_handler(removed)
    server.remove_handler(removed)  # was not registered twice: no error
    server.remove_handler(RecordingHandler())  # never registered: no error
    try:
        server.start()
        start_mock_swsim(MockSwSim(), server)
        assert kept.connected_signal.wait(timeout=2.0)
        assert removed.connected_events == []
    finally:
        server.stop()
    assert len(kept.disconnected_events) == 1
    assert removed.disconnected_events == []


def test_server_one_frame_is_one_fsm_step() -> None:
    """A command takes several frames: each frame is exactly one ``swicc_io()`` call."""
    card = MockSwSim()
    card.files = {bytes.fromhex("3F00"): b""}
    server, session = _connected(card)
    try:
        session.mock_reset(cold=True, pps=True)

        steps = [
            # (sent, reply buf, reply buf_len_exp)
            (bytes.fromhex("00A4000402"), b"", 0),  # CMD_WAIT -> CMD_PROCEDURE
            (b"", b"\xa4", 2),  # procedure byte INS: the 2 data bytes are expected
            (bytes.fromhex("3F00"), b"", 0),  # CMD_DATA -> CMD_PROCEDURE
            (b"", b"\x61\x13", 5),  # "61 XX": FCP available, next header is 5 bytes
        ]
        for data, want_buf, want_exp in steps:
            reply = session.transceive(data)
            assert reply.is_success
            assert (reply.buf, reply.buf_len_exp) == (want_buf, want_exp)
        assert card.frames_rx == [data for data, _, _ in steps]
    finally:
        server.stop()


def test_server_data_frame_contact_state_is_not_applied() -> None:
    """swICC ignores cont_state of data frames; only a mock reset activates the card."""
    card = MockSwSim()
    server, session = _connected(card)
    try:
        assert not session.command_ready
        reply = session.transceive(bytes.fromhex("80F2000C00"), cont_state=READY_CONTACTS)
        assert reply.is_success
        assert (reply.buf, reply.buf_len_exp) == (b"", 0)
        assert fsm_state(card) is FsmState.OFF
        assert card.cont_state_rx == 0
    finally:
        server.stop()


def test_server_reset_without_pps_expects_a_single_byte() -> None:
    card = MockSwSim()
    server, session = _connected(card)
    try:
        reset_reply = session.mock_reset(cold=True, pps=False)
        assert reset_reply.is_success
        assert reset_reply.buf == SWICC_ATR
        assert reset_reply.buf_len_exp == 1
        assert not session.command_ready
        assert fsm_state(card) is FsmState.ATR_RES

        # A whole command header is not the expected single byte: the card deactivates.
        reply = session.transceive(bytes.fromhex("80F2000C00"))
        assert (reply.buf, reply.buf_len_exp) == (b"", 0)
        assert fsm_state(card) is FsmState.OFF
    finally:
        server.stop()
