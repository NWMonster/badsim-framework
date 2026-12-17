"""In-process stand-in for the real swSIM binary, for tests.

This is a port of the card side of the swICC network protocol as swSIM implements
it through ``lib/swicc``: the state machine in ``src/fsm.c``, the mock reset in
``src/mock.c`` and the receive loop ``swicc_net_client()`` in ``src/net.c``.
Tests drive ``badsim_framework`` against it over a real TCP socket, so they see the
same multi-frame behaviour as with the real card: one frame advances the card's
state machine by one step, state transitions answer with empty frames, and every
procedure byte arrives in a frame of its own.
"""

from __future__ import annotations

import asyncio
import enum
import socket
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import ClassVar

from badsim_framework import (
    SWICC_BUF_MAX,
    SWICC_DATA_MAX,
    SwiccCardSession,
    SwiccContact,
    SwiccDisconnectedError,
    SwiccNetCtrl,
    SwiccNetMessage,
    SwiccServer,
    recv_message,
    send_message,
)

#: ``swicc_atr`` from lib/swicc/src/atr.c.
SWICC_ATR = bytes.fromhex("3BDF960090103F07008031E0677377696363000073FE210006")
#: The PPS request ``swicc_mock_reset_cold()`` performs on the card's behalf.
MOCK_PPS_REQUEST = bytes.fromhex("FF10947B")
#: FCP the default handler answers a SELECT with (19 bytes, hence "61 13").
SELECT_FCP = bytes.fromhex("62118202010083022FE288010280000A8A0105")

# SW1 values used below (lib/swicc/include/swicc/apdu.h).
SW1_OK = 0x90
SW1_BYTES_AVAILABLE = 0x61
SW1_WARN_NVM_CHGN = 0x62
SW1_WRONG_LENGTH = 0x67
SW1_CMD_NOT_ALLOWED = 0x69
SW1_P1P2_INFO = 0x6A
SW1_INS_NOT_SUPPORTED = 0x6D
SW1_NO_DIAGNOSIS = 0x6F
SW1_PROC_NULL = 0x60
SW1_PROC_ACK_ONE = 0xFE
SW1_PROC_ACK_ALL = 0xFF
_PROCEDURE_BYTES = (SW1_PROC_NULL, SW1_PROC_ACK_ONE, SW1_PROC_ACK_ALL)

_VCC = int(SwiccContact.VCC)
_VALID_VCC = int(SwiccContact.VALID_VCC)
_RST = int(SwiccContact.RST)
_CLK = int(SwiccContact.CLK)
_IO = int(SwiccContact.IO)
_VALID_IO = int(SwiccContact.VALID_IO)
_VALID_ALL = int(SwiccContact.VALID_ALL)
#: FSM_STATE_CONT_READY in lib/swicc/include/swicc/fsm.h.
_READY = _RST | _VCC | _IO | _CLK | _VALID_ALL


class FsmState(enum.IntEnum):
    """``swicc_fsm_state_et`` in lib/swicc/include/swicc/fsm.h."""

    OFF = 0
    ACTIVATION = 1
    RESET_COLD = 2
    ATR_REQ = 3
    ATR_RES = 4
    RESET_WARM = 5
    PPS_REQ = 6
    CMD_WAIT = 7
    CMD_PROCEDURE = 8
    CMD_DATA = 9


#: (state, expected rx length) after each step of ``swicc_mock_reset_cold()``.
_MOCK_RESET_STEPS = (
    (FsmState.OFF, 0),
    (FsmState.ACTIVATION, 0),
    (FsmState.ACTIVATION, 0),
    (FsmState.RESET_COLD, 0),
    (FsmState.ATR_REQ, 0),
    (FsmState.ATR_RES, 1),
    (FsmState.PPS_REQ, 0),
    (FsmState.PPS_REQ, 1),
    (FsmState.PPS_REQ, 2),
    (FsmState.CMD_WAIT, 0),
)

_MOCK_RESETS = frozenset(
    {
        SwiccNetCtrl.MOCK_RESET_COLD_PPS_Y,
        SwiccNetCtrl.MOCK_RESET_WARM_PPS_Y,
        SwiccNetCtrl.MOCK_RESET_COLD_PPS_N,
        SwiccNetCtrl.MOCK_RESET_WARM_PPS_N,
    }
)


@dataclass
class Apdu:
    """The command being handled (``swicc_apdu_cmd_st``)."""

    cla: int
    ins: int
    p1: int
    p2: int
    p3: int
    data: bytearray

    def to_bytes(self) -> bytes:
        return bytes((self.cla, self.ins, self.p1, self.p2, self.p3)) + self.data


def default_apdu_handler(
    card: MockSwSim, cmd: Apdu, procedure_count: int
) -> tuple[int, int, bytes]:
    """A few commands with the procedure-byte behaviour of the real handlers
    (``swsim/src/apduh.c`` and ``lib/swicc/src/apduh.c``).

    Returns ``(sw1, sw2, data)`` like ``swicc_apdu_res_st``: for a procedure
    byte, ``data`` is the *expected* amount of command data, not bytes to send.
    """
    card.calls.append((cmd.to_bytes(), procedure_count))
    # Any command but GET RESPONSE invalidates the pending response data.
    if cmd.ins != 0xC0:
        card.rc = b""
        card.rc_offset = 0

    if cmd.ins == 0xA4:
        # 3GPP SELECT by file ID: ACK ALL for the data, then "61 XX" with the FCP.
        if procedure_count == 0:
            if cmd.data:
                return (SW1_NO_DIAGNOSIS, 0, b"")
            if cmd.p3 > 0:
                return (SW1_PROC_ACK_ALL, 0, b"\x00" * cmd.p3)
        if len(cmd.data) != cmd.p3:
            return (SW1_WRONG_LENGTH, 0x02, b"")
        fid = bytes(cmd.data[:2])
        if fid not in card.files:
            return (SW1_P1P2_INFO, 0x82, b"")
        card.selected = fid
        card.rc = SELECT_FCP
        return (SW1_BYTES_AVAILABLE, len(SELECT_FCP), b"")

    if cmd.ins == 0xC0:
        # GET RESPONSE (lib/swicc): an ACK with nothing expected, then the data.
        if procedure_count == 0:
            return (SW1_PROC_ACK_ALL, 0, b"")
        data = card.rc[card.rc_offset : card.rc_offset + cmd.p3]
        if len(data) < cmd.p3:
            return (SW1_WARN_NVM_CHGN, 0x82, b"")
        card.rc_offset += len(data)
        return (SW1_OK, 0, data)

    if cmd.ins == 0xB0:
        # READ BINARY (lib/swicc): same two-step acknowledgement as GET RESPONSE.
        if procedure_count == 0:
            return (SW1_PROC_ACK_ALL, 0, b"")
        if card.selected is None:
            return (SW1_CMD_NOT_ALLOWED, 0x86, b"")
        return (SW1_OK, 0, card.files[card.selected][: cmd.p3 or 256])

    if cmd.ins == 0xF2 and cmd.p2 == 0x0C:
        # 3GPP STATUS: no procedure byte, the status word comes straight away.
        return (SW1_OK, 0, b"")

    return (SW1_INS_NOT_SUPPORTED, 0, b"")


ApduHandler = Callable[["MockSwSim", Apdu, int], tuple[int, int, bytes]]


def _deparse_response(cmd: Apdu, sw1: int, sw2: int, data: bytes, capacity: int) -> bytes | None:
    """``swicc_apdu_res_deparse()``: the raw response, or ``None`` when invalid."""
    status_len = 1 if sw1 in _PROCEDURE_BYTES else 2
    if capacity < len(data) + status_len or len(data) > SWICC_DATA_MAX:
        return None
    if sw1 == SW1_PROC_NULL:
        return b"\x60" if not data and sw2 == 0 else None
    if sw1 in (SW1_PROC_ACK_ONE, SW1_PROC_ACK_ALL):
        if sw2 != 0:
            return None
        return bytes([cmd.ins ^ 0xFF if sw1 == SW1_PROC_ACK_ONE else cmd.ins])
    if sw1 in (SW1_OK, 0x6B, SW1_INS_NOT_SUPPORTED, 0x6E, SW1_NO_DIAGNOSIS) and sw2 != 0:
        return None
    return data + bytes((sw1, sw2))


def _pps_response(pps: bytes) -> bytes | None:
    """``swicc_pps()``: the PPS response, or ``None`` when the request is invalid.

    The exchange only succeeds when the response equals the request.
    """
    if len(pps) < 2 or pps[0] != 0xFF or swicc_ck(pps) != 0 or pps[1] & 0x80:
        return None
    pps0 = pps[1]
    out = bytearray((0xFF, pps0))
    fi_idx = di_idx = 1
    spu = 0
    idx = 2
    for pps_idx, mask in enumerate((0x10, 0x20, 0x40), start=1):
        if pps0 & mask and idx < len(pps):
            ppsi = pps[idx]
            idx += 1
            if pps_idx == 1:
                fi_idx, di_idx = ppsi & 0x0F, ppsi >> 4
            elif pps_idx == 2:
                spu = ppsi
            elif ppsi != 0:
                return None
        elif pps0 & mask:
            return None
    if (fi_idx == 1 and di_idx == 1) or not pps0 & 0x10:
        # PPS1 is dropped, the defaults stay in use.
        out[1] &= ~0x10
    else:
        out.append((di_idx << 4) | fi_idx)
    if pps0 & 0x20:
        out.append(spu)
    if pps0 & 0x40:
        out.append(0)
    out.append(swicc_ck(out))
    return bytes(out)


def swicc_ck(buf: bytes | bytearray) -> int:
    """``swicc_ck()``: XOR of all bytes."""
    ck = 0
    for byte in buf:
        ck ^= byte
    return ck


class MockSwSim:
    """The swICC card: state machine, mock reset, and network receive loop."""

    def __init__(self, handler: ApduHandler | None = None) -> None:
        self._handler = handler or default_apdu_handler
        # Card contents for the default handler: file bodies by file ID.
        self.files: dict[bytes, bytes] = {}
        self.selected: bytes | None = None
        # (command APDU, procedure count) of every handler call.
        self.calls: list[tuple[bytes, int]] = []
        # Data frames received from the server, in order.
        self.frames_rx: list[bytes] = []
        self.cont_state_rx = 0
        self._hard_reset()

    @property
    def rx_expected(self) -> int:
        """``buf_rx_len`` after the last step: how many bytes the card wants next."""
        return self._rx_exp

    def _hard_reset(self) -> None:
        """``swicc_reset()``: forget everything but the contact state."""
        self.fsm_state = FsmState.OFF
        self.tpdu_hdr = b""
        self.tpdu_processed = False
        self.pps = b""
        self.procedure_count = 0
        self.command: Apdu | None = None
        self.rc = b""
        self.rc_offset = 0
        self.cont_state_tx = 0
        self._rx = b""
        self._tx = bytearray()
        self._tx_len = 0
        self._rx_exp = 0

    def io(self, buf_rx: bytes = b"", *, tx_size: int = SWICC_BUF_MAX) -> bytes:
        """One ``swicc_io()`` call: feed ``buf_rx``, return what the card put in its TX buffer."""
        self._rx = buf_rx
        self._tx = bytearray(tx_size)
        self._tx_len = 0
        self._HANDLERS[self.fsm_state](self)
        return bytes(self._tx[: self._tx_len])

    def handle(self, msg: SwiccNetMessage) -> SwiccNetMessage:
        """Answer one network message like ``swicc_net_client()`` does."""
        if msg.ctrl != SwiccNetCtrl.NONE:
            # Control request: success or failure in ctrl. Contact state and
            # expected length always reflect the card after the request.
            ctrl = SwiccNetCtrl.FAILURE
            buf = b""
            if msg.ctrl == SwiccNetCtrl.KEEPALIVE:
                ctrl = SwiccNetCtrl.SUCCESS
            elif msg.ctrl in _MOCK_RESETS:
                with_pps = msg.ctrl in (
                    SwiccNetCtrl.MOCK_RESET_COLD_PPS_Y,
                    SwiccNetCtrl.MOCK_RESET_WARM_PPS_Y,
                )
                if self.mock_reset_cold(with_pps):
                    ctrl = SwiccNetCtrl.SUCCESS
                    buf = SWICC_ATR
            return SwiccNetMessage(
                cont_state=self.cont_state_tx, buf_len_exp=self._rx_exp, ctrl=ctrl, buf=buf
            )

        # Data frame: its contact state is not applied to the card.
        self.frames_rx.append(msg.buf)
        buf = self.io(msg.buf)
        return SwiccNetMessage(
            cont_state=self.cont_state_tx,
            buf_len_exp=self._rx_exp,
            ctrl=SwiccNetCtrl.SUCCESS,
            buf=buf,
        )

    def mock_reset_cold(self, mock_pps: bool) -> bool:
        """``swicc_mock_reset_cold()``: replay activation, optionally with a PPS exchange."""
        self._hard_reset()
        self.cont_state_rx = _VALID_ALL
        for step in range(len(_MOCK_RESET_STEPS)):
            if step == 0:
                self.cont_state_rx &= ~_RST
            elif step == 1:
                self.cont_state_rx |= _VCC
            elif step == 2:
                self.cont_state_rx |= _IO
            elif step == 3:
                self.cont_state_rx |= _CLK
            elif step == 4:
                self.cont_state_rx |= _RST
            buf_rx = {
                6: MOCK_PPS_REQUEST[0:1],
                8: MOCK_PPS_REQUEST[1:2],
                9: MOCK_PPS_REQUEST[2:4],
            }.get(step, b"")
            self.io(buf_rx, tx_size=SWICC_DATA_MAX)
            if (self.fsm_state, self._rx_exp) != _MOCK_RESET_STEPS[step]:
                return False
            if step == 5 and not mock_pps:
                return True
        return True

    def _inactive(self) -> None:
        self.fsm_state = FsmState.OFF
        self._tx_len = 0
        self._rx_exp = 0

    def _back_to_cmd_wait(self) -> None:
        self.tpdu_processed = True
        self.fsm_state = FsmState.CMD_WAIT
        self._rx_exp = 5

    def _s_off(self) -> None:
        if self.cont_state_rx == _VCC | _VALID_ALL:
            self.fsm_state = FsmState.ACTIVATION
        self._tx_len = 0
        self._rx_exp = 0

    def _s_activation(self) -> None:
        if self.cont_state_rx == _VCC | _IO | _CLK | _VALID_ALL:
            self.fsm_state = FsmState.RESET_COLD
        elif self.cont_state_rx & (_VCC | _VALID_VCC):
            pass  # keep waiting as long as VCC stays on
        else:
            self.fsm_state = FsmState.OFF
        self._tx_len = 0
        self._rx_exp = 0

    def _s_reset_cold(self) -> None:
        if self.cont_state_rx == _READY:
            self.cont_state_tx |= _IO | _VALID_IO
            self.fsm_state = FsmState.ATR_REQ
        elif self.cont_state_rx == _READY & ~_RST:
            pass  # RST is still low
        else:
            self.fsm_state = FsmState.OFF
        self._tx_len = 0
        self._rx_exp = 0

    def _s_atr_req(self) -> None:
        if self.cont_state_rx == _READY and len(self._tx) >= len(SWICC_ATR):
            self._tx[: len(SWICC_ATR)] = SWICC_ATR
            self._tx_len = len(SWICC_ATR)
            self._rx_exp = 1  # first byte of a PPS or of a command
            self.fsm_state = FsmState.ATR_RES
            return
        self._inactive()

    def _s_atr_res(self) -> None:
        if self.cont_state_rx == _READY and len(self._rx) == 1:
            if self._rx[0] == 0xFF:
                self.pps = bytes(self._rx)
                self.fsm_state = FsmState.PPS_REQ
            else:
                self.tpdu_hdr = bytes(self._rx)
                self.fsm_state = FsmState.CMD_WAIT
            self._tx_len = 0
            self._rx_exp = 0
            return
        self._inactive()

    def _s_pps_req(self) -> None:
        if self.cont_state_rx != _READY or len(self.pps) + len(self._rx) > 6:
            self._inactive()
            return
        self.pps += self._rx
        if len(self.pps) < 2:
            self._tx_len = 0
            self._rx_exp = 2 - len(self.pps)
            return
        pps0 = self.pps[1]
        exp_len = 3 + bool(pps0 & 0x10) + bool(pps0 & 0x20) + bool(pps0 & 0x40)
        if len(self.pps) < exp_len:
            self._tx_len = 0
            self._rx_exp = exp_len - len(self.pps)
            return
        response = _pps_response(self.pps)
        if response is None:
            self._tx_len = 0
            self._wait_for_another_pps()
            return
        self._tx[: len(response)] = response
        self._tx_len = len(response)
        if response == self.pps:
            self.fsm_state = FsmState.CMD_WAIT
            self.tpdu_processed = False
            self._rx_exp = 0
            return
        self._wait_for_another_pps()  # parameters not supported

    def _wait_for_another_pps(self) -> None:
        self.fsm_state = FsmState.ATR_RES
        self._rx_exp = 1

    def _s_reset_warm(self) -> None:
        self._hard_reset()
        self._tx_len = 0
        self._rx_exp = 0

    def _s_cmd_wait(self) -> None:
        if self.cont_state_rx != _READY:
            self._inactive()
            return
        if self.tpdu_processed:
            self.command = None
            self.tpdu_hdr = b""
            self.procedure_count = 0
            self.tpdu_processed = False
        hdr_len = len(self._rx) + len(self.tpdu_hdr)
        if hdr_len <= 5:
            self.tpdu_hdr += self._rx
            if hdr_len == 5:
                hdr = self.tpdu_hdr
                self.command = Apdu(hdr[0], hdr[1], hdr[2], hdr[3], hdr[4], bytearray())
                self.fsm_state = FsmState.CMD_PROCEDURE
                self._tx_len = 0
                self._rx_exp = 0
                return
            self._tx_len = 0
            self._rx_exp = 5 - hdr_len
            return
        # Not a header: dropped, a new header is expected.
        self._back_to_cmd_wait()
        self._tx_len = 0

    def _s_cmd_procedure(self) -> None:
        if self.cont_state_rx != _READY:
            self._inactive()
            return
        assert self.command is not None
        sw1, sw2, data = self._handler(self, self.command, self.procedure_count)
        response = _deparse_response(self.command, sw1, sw2, data, len(self._tx))
        self._tx_len = 0
        if response is None:
            # The response cannot be encoded: send a status word so the
            # reader's transaction does not hang.
            self._tx[:2] = b"\x6f\x00"
            self._tx_len = 2
        else:
            self._tx[: len(response)] = response
            self._tx_len = len(response)
            if sw1 in (SW1_PROC_ACK_ONE, SW1_PROC_ACK_ALL):
                if self.procedure_count < 4:  # sizeof(uint32_t) in fsm.c
                    self.procedure_count += 1
                    self.fsm_state = FsmState.CMD_DATA
                    self._rx_exp = len(data)
                    return
                self._tx_len = 0
        self._back_to_cmd_wait()

    def _s_cmd_data(self) -> None:
        if self.cont_state_rx != _READY:
            self._inactive()
            return
        assert self.command is not None
        if len(self.command.data) + len(self._rx) <= SWICC_DATA_MAX:
            self.command.data += self._rx
            self.tpdu_processed = True
            self.fsm_state = FsmState.CMD_PROCEDURE
            self._tx_len = 0
            self._rx_exp = 0
            return
        # Would not fit in one APDU: the command is dropped without being run.
        self._back_to_cmd_wait()
        self._tx_len = 0

    _HANDLERS: ClassVar[dict[FsmState, Callable[[MockSwSim], None]]] = {
        FsmState.OFF: _s_off,
        FsmState.ACTIVATION: _s_activation,
        FsmState.RESET_COLD: _s_reset_cold,
        FsmState.ATR_REQ: _s_atr_req,
        FsmState.ATR_RES: _s_atr_res,
        FsmState.RESET_WARM: _s_reset_warm,
        FsmState.PPS_REQ: _s_pps_req,
        FsmState.CMD_WAIT: _s_cmd_wait,
        FsmState.CMD_PROCEDURE: _s_cmd_procedure,
        FsmState.CMD_DATA: _s_cmd_data,
    }


def fsm_state(card: MockSwSim) -> FsmState:
    """Current state of the card; a call, so type narrowing of one read does not stick."""
    return card.fsm_state


def serve_mock_swsim(card: MockSwSim, host: str, port: int) -> None:
    """Connect ``card`` to the swICC server at ``host:port`` and serve it until the
    server closes the connection (blocking; run in a thread)."""
    with socket.create_connection((host, port), timeout=5.0) as sock:
        while True:
            try:
                reply = card.handle(recv_message(sock))
                send_message(sock, reply)
            except SwiccDisconnectedError:
                return


async def wait_for_session(
    server: SwiccServer, slot: int = 0, timeout: float = 5.0
) -> SwiccCardSession:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        session = server.get_session(slot)
        if session is not None:
            return session
        await asyncio.sleep(0.01)
    raise AssertionError(f"mock swSIM did not connect to slot {slot}")


def start_mock_swsim(card: MockSwSim, server: SwiccServer, *, slot: int = 0) -> threading.Thread:
    """Connect ``card`` to ``server`` in a daemon thread and wait until it occupies ``slot``."""
    thread = threading.Thread(
        target=serve_mock_swsim,
        args=(card, *server.bound_address),
        daemon=True,
        name="mock-swsim",
    )
    thread.start()

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        session = server.get_session(slot)
        if session is not None:
            return thread
        time.sleep(0.01)
    raise AssertionError(f"mock swSIM did not connect to slot {slot}")
