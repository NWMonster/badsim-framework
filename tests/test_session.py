"""Tests for the FSM-aware command API of SwiccCardSession (see mock_swsim.py for the card)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

import pytest

from badsim_framework import (
    SWICC_DATA_MAX,
    SwiccCardSession,
    SwiccDisconnectedError,
    SwiccProtocolError,
    SwiccServer,
)
from badsim_framework.session import MAX_FSM_STEPS
from tests.mock_swsim import SELECT_FCP, FsmState, MockSwSim, start_mock_swsim

ICCID = bytes.fromhex("988812010000500180F4")
SELECT_MF = bytes.fromhex("00A4000402")
SELECT_ICCID = bytes.fromhex("00A4000402")
STATUS = bytes.fromhex("80F2000C00")
GET_RESPONSE = bytes.fromhex("00C0000013")
READ_ICCID = bytes.fromhex("00B000000A")


def _card() -> MockSwSim:
    card = MockSwSim()
    card.files = {bytes.fromhex("3F00"): b"", bytes.fromhex("2FE2"): ICCID}
    return card


@contextmanager
def _connected(
    card: MockSwSim,
) -> Iterator[tuple[SwiccServer, MockSwSim, SwiccCardSession]]:
    server = SwiccServer(host="127.0.0.1", port=0, client_timeout=2.0)
    server.start()
    try:
        start_mock_swsim(card, server)
        session = server.get_session(0)
        assert session is not None
        yield server, card, session
    finally:
        server.stop()


def test_start_command_resets_the_card_first() -> None:
    with _connected(_card()) as (_, card, session):
        assert not session.command_ready
        reply = session.start_command(STATUS)
        assert (reply.buf, reply.buf_len_exp) == (b"\x90\x00", 5)
        assert session.command_ready
        assert not session.command_in_progress
        assert card.fsm_state is FsmState.CMD_WAIT


def test_case_3_4_command_waits_for_data() -> None:
    with _connected(_card()) as (_, card, session):
        ack = session.start_command(SELECT_MF)
        assert (ack.buf, ack.buf_len_exp) == (b"\xa4", 2)
        assert session.command_in_progress
        assert card.calls == [(SELECT_MF, 0)]  # data requested, nothing executed yet

        reply = session.continue_command(bytes.fromhex("3F00"))
        assert (reply.buf, reply.buf_len_exp) == (b"\x61\x13", 5)
        assert not session.command_in_progress
        assert card.calls[-1] == (SELECT_MF + b"\x3f\x00", 1)
        assert card.selected == b"\x3f\x00"


def test_case_2_command_acknowledges_before_answering() -> None:
    with _connected(_card()) as (_, _, session):
        session.start_command(SELECT_ICCID)
        session.continue_command(b"\x2f\xe2")

        ack = session.start_command(GET_RESPONSE)
        assert (ack.buf, ack.buf_len_exp) == (b"\xc0", 0)
        assert session.command_in_progress
        reply = session.continue_command()
        assert (reply.buf, reply.buf_len_exp) == (SELECT_FCP + b"\x90\x00", 5)
        assert not session.command_in_progress

        ack = session.start_command(READ_ICCID)
        assert (ack.buf, ack.buf_len_exp) == (b"\xb0", 0)
        reply = session.continue_command()
        assert reply.buf == ICCID + b"\x90\x00"


def test_command_without_procedure_byte() -> None:
    with _connected(_card()) as (_, _, session):
        reply = session.start_command(STATUS)
        assert reply.buf == b"\x90\x00"
        assert not session.command_in_progress

        # Unknown instructions are rejected straight away with 6D 00.
        reply = session.start_command(bytes.fromhex("0084000004"))
        assert reply.buf == b"\x6d\x00"


def test_abandon_command_discards_without_running_it() -> None:
    with _connected(_card()) as (_, card, session):
        session.start_command(SELECT_ICCID)
        session.continue_command(b"\x2f\xe2")

        ack = session.start_command(SELECT_MF)
        assert (ack.buf, ack.buf_len_exp) == (b"\xa4", 2)
        session.abandon_command()
        assert not session.command_in_progress
        assert session.command_ready
        assert card.fsm_state is FsmState.CMD_WAIT

        # The card is back to waiting for a header and kept its file selected.
        ack = session.start_command(READ_ICCID)
        assert (ack.buf, ack.buf_len_exp) == (b"\xb0", 0)
        reply = session.continue_command()
        assert reply.buf == ICCID + b"\x90\x00"
        assert card.selected == b"\x2f\xe2"


def test_start_command_abandons_a_stale_command() -> None:
    with _connected(_card()) as (_, card, session):
        session.start_command(SELECT_MF)  # the reader never sends the data
        assert session.command_in_progress

        reply = session.start_command(STATUS)
        assert reply.buf == b"\x90\x00"
        assert not session.command_in_progress
        # The oversized chunk makes swICC drop the stale command before the header.
        assert card.frames_rx[-3:] == [b"\x00" * (SWICC_DATA_MAX + 1), STATUS, b""]


def test_silent_card_is_reported_and_reset_on_the_next_command() -> None:
    with _connected(_card()) as (_, card, session):
        session.mock_reset(cold=True, pps=True)
        card.fsm_state = FsmState.OFF  # input the card could not make sense of

        with pytest.raises(SwiccProtocolError):
            session.start_command(STATUS)
        assert not session.command_ready
        # Pumping is bounded: the header plus a few empty frames.
        assert card.frames_rx == [STATUS] + [b""] * MAX_FSM_STEPS

        reply = session.start_command(STATUS)
        assert reply.buf == b"\x90\x00"
        assert session.command_ready


def test_failed_mock_reset_is_reported() -> None:
    class _Dead(MockSwSim):
        def mock_reset_cold(self, mock_pps: bool) -> bool:
            return False

    with _connected(_Dead()) as (_, _, session):
        with pytest.raises(SwiccProtocolError):
            session.start_command(STATUS)
        assert not session.command_ready


def test_continue_command_needs_a_command_in_progress() -> None:
    with _connected(_card()) as (_, _, session), pytest.raises(SwiccProtocolError):
        session.continue_command(b"\x3f\x00")


def test_start_command_needs_a_5_byte_header() -> None:
    with _connected(_card()) as (_, _, session), pytest.raises(ValueError, match="5 bytes"):
        session.start_command(b"\x00\xa4")


def test_disconnected_session_rejects_commands() -> None:
    with _connected(_card()) as (server, _, session):
        server.disconnect_slot(0)
        with pytest.raises(SwiccDisconnectedError):
            session.start_command(STATUS)
        with pytest.raises(SwiccDisconnectedError):
            session.abandon_command()
