"""Per-client session wrapper for synchronous swICC request-response exchanges."""

from __future__ import annotations

import contextlib
import socket
import threading
from collections.abc import Callable

from badsim_framework.protocol import (
    SWICC_DATA_MAX,
    SwiccContact,
    SwiccDisconnectedError,
    SwiccNetCtrl,
    SwiccNetMessage,
    SwiccProtocolError,
    recv_message,
    send_message,
)

#: Consecutive silent answers (no data, nothing expected) tolerated while stepping the card.
MAX_FSM_STEPS = 4


class SwiccCardSession:
    """Represents a single connected swICC/swSIM card client on a server slot.

    The swICC wire protocol is strictly request-response driven by the server.
    This class serializes concurrent callers with a lock and tracks the latest
    contact state and expected receive length reported by the card.

    Every data frame advances the card's state machine by exactly one step
    (``lib/swicc/src/net.c`` calls ``swicc_io()`` once per frame), so a command
    is never done after a single :meth:`transceive`: the card acknowledges a
    command header with an empty frame and only reports the procedure byte when
    stepped again. :meth:`start_command` and :meth:`continue_command` hide this
    by sending empty "pump" frames until the card has something to say.
    """

    def __init__(
        self,
        slot: int,
        sock: socket.socket,
        peer_addr: tuple[str, int],
        *,
        timeout: float | None = None,
        on_close: Callable[[int, SwiccCardSession], None] | None = None,
    ) -> None:
        self.slot = slot
        self.peer_addr = peer_addr
        self._sock = sock
        self._lock = threading.Lock()
        self._connected = True
        self._on_close = on_close
        self._command_ready = False
        self._command_in_progress = False

        self.last_cont_state: int = 0
        self.expected_rx_len: int = 0

        if timeout is not None:
            self._sock.settimeout(timeout)

    @property
    def connected(self) -> bool:
        return self._connected

    @property
    def last_contacts(self) -> SwiccContact:
        return SwiccContact(self.last_cont_state)

    @property
    def command_ready(self) -> bool:
        """True once a reset with PPS succeeded, i.e. the card waits for a command header."""
        return self._command_ready

    @property
    def command_in_progress(self) -> bool:
        """True while the card is waiting for (the rest of) the current command."""
        return self._command_in_progress

    def exchange(self, msg: SwiccNetMessage) -> SwiccNetMessage:
        """Send a raw ``SwiccNetMessage`` and wait for the client's reply."""
        with self._lock:
            self._ensure_connected_locked()
            return self._send_recv_locked(msg)

    def keepalive(self) -> SwiccNetMessage:
        """Send a KEEPALIVE control frame to verify the client is alive."""
        return self.exchange(SwiccNetMessage(ctrl=SwiccNetCtrl.KEEPALIVE))

    def mock_reset(self, *, cold: bool = True, pps: bool = True) -> SwiccNetMessage:
        """Request a simulated cold/warm reset and return the reply (with ATR in ``buf``).

        Without ``pps`` the card is left waiting for the first byte of a PPS or
        command, so only a reset with ``pps`` makes it :attr:`command_ready`.
        """
        if cold and pps:
            ctrl = SwiccNetCtrl.MOCK_RESET_COLD_PPS_Y
        elif cold and not pps:
            ctrl = SwiccNetCtrl.MOCK_RESET_COLD_PPS_N
        elif not cold and pps:
            ctrl = SwiccNetCtrl.MOCK_RESET_WARM_PPS_Y
        else:
            ctrl = SwiccNetCtrl.MOCK_RESET_WARM_PPS_N
        with self._lock:
            self._ensure_connected_locked()
            return self._mock_reset_locked(ctrl=ctrl, pps=pps)

    def transceive(
        self,
        data: bytes = b"",
        *,
        cont_state: int | SwiccContact = 0,
    ) -> SwiccNetMessage:
        """Send one card I/O frame (PPS, TPDU, APDU bytes, or nothing to step the card).

        This is a single state machine step: the reply is often empty (``buf``
        and ``buf_len_exp`` both 0) while the card transitions between states.
        The ``cont_state`` of data frames is not applied by swICC clients.
        """
        return self.exchange(
            SwiccNetMessage(
                cont_state=int(cont_state),
                buf_len_exp=0,
                ctrl=SwiccNetCtrl.NONE,
                buf=data,
            )
        )

    def start_command(self, hdr: bytes) -> SwiccNetMessage:
        """Send a 5-byte command header (CLA INS P1 P2 P3) and step the card until it answers.

        The card is reset first if it is not (known to be) waiting for a command,
        and a command left half-done (e.g. the reader aborted after the card asked
        for data) is abandoned so the header is not taken for its missing data.

        The reply is either a procedure byte alone (``len(buf) == 1``: INS means
        the card wants ``buf_len_exp`` more command bytes, or 0 bytes when it is
        about to answer with data) or the final response ``data + SW1 SW2`` or
        ``SW1 SW2``.
        """
        if len(hdr) != 5:
            raise ValueError("command header must be 5 bytes (CLA INS P1 P2 P3)")
        with self._lock:
            self._ensure_connected_locked()
            if self._command_in_progress:
                self._abandon_locked()
            self._ensure_command_ready_locked()
            return self._advance_locked(hdr)

    def continue_command(self, data: bytes = b"") -> SwiccNetMessage:
        """Finish the command started with :meth:`start_command`.

        ``data`` is the command data the card asked for; leave it empty after a
        procedure byte with nothing expected to let a Case-1/2 command answer.
        Returns the final response (``data + SW1 SW2`` or ``SW1 SW2``).
        """
        with self._lock:
            self._ensure_connected_locked()
            if not self._command_in_progress:
                raise SwiccProtocolError(f"Slot {self.slot} has no command in progress")
            return self._advance_locked(data)

    def abandon_command(self) -> None:
        """Discard the command in progress without letting the card run it.

        swICC drops a command, without executing it, when a data chunk arrives
        that no APDU could hold, so that is what gets sent. Afterwards the card
        either waits for a new header or, should it not answer as expected,
        :attr:`command_ready` is cleared so the next command starts with a reset.
        """
        with self._lock:
            self._ensure_connected_locked()
            self._abandon_locked()

    def close(self) -> None:
        """Close the client socket and mark this session disconnected."""
        callback: Callable[[int, SwiccCardSession], None] | None = None
        with self._lock:
            if self._connected:
                callback = self._mark_closed_locked(invoke_callback=False)
        if callback is not None:
            callback(self.slot, self)

    def _ensure_connected_locked(self) -> None:
        if not self._connected:
            raise SwiccDisconnectedError(f"Slot {self.slot} is disconnected")

    def _send_recv_locked(self, msg: SwiccNetMessage) -> SwiccNetMessage:
        try:
            send_message(self._sock, msg)
            reply = recv_message(self._sock)
        except SwiccDisconnectedError:
            self._mark_closed_locked()
            raise
        self.last_cont_state = reply.cont_state
        self.expected_rx_len = reply.buf_len_exp
        return reply

    def _step_locked(self, data: bytes) -> SwiccNetMessage:
        """Advance the card by one step and record whether a command is under way."""
        reply = self._send_recv_locked(SwiccNetMessage(ctrl=SwiccNetCtrl.NONE, buf=data))
        # A one-byte answer is a procedure byte.
        self._command_in_progress = reply.is_success and len(reply.buf) == 1
        return reply

    def _advance_locked(self, data: bytes) -> SwiccNetMessage:
        """Send ``data``, then pump the card with empty frames until it has something to say."""
        reply = self._step_locked(data)
        for _ in range(MAX_FSM_STEPS):
            if not (reply.is_success and not reply.buf and reply.buf_len_exp == 0):
                return reply
            reply = self._step_locked(b"")
        # Only a card that dropped out of its active states stays silent; make
        # the next command reset it.
        self._command_ready = False
        raise SwiccProtocolError(
            f"Slot {self.slot} card stayed silent for {MAX_FSM_STEPS + 1} frames"
        )

    def _ensure_command_ready_locked(self) -> None:
        if self._command_ready:
            return
        reply = self._mock_reset_locked(ctrl=SwiccNetCtrl.MOCK_RESET_COLD_PPS_Y, pps=True)
        if not reply.is_success:
            raise SwiccProtocolError(f"Slot {self.slot} card rejected the mock reset")

    def _mock_reset_locked(self, *, ctrl: int, pps: bool) -> SwiccNetMessage:
        reply = self._send_recv_locked(SwiccNetMessage(ctrl=ctrl))
        self._command_in_progress = False
        self._command_ready = reply.is_success and pps
        return reply

    def _abandon_locked(self) -> None:
        reply = self._step_locked(b"\x00" * (SWICC_DATA_MAX + 1))
        self._command_in_progress = False
        if not (reply.is_success and not reply.buf and reply.buf_len_exp > 0):
            # Not the "send me a new header" answer, so the card's state is unknown.
            self._command_ready = False

    def _mark_closed_locked(
        self, *, invoke_callback: bool = True
    ) -> Callable[[int, SwiccCardSession], None] | None:
        if not self._connected:
            return None
        self._connected = False
        with contextlib.suppress(OSError):
            self._sock.shutdown(socket.SHUT_RDWR)
        with contextlib.suppress(OSError):
            self._sock.close()
        callback = self._on_close
        self._on_close = None
        if invoke_callback and callback is not None:
            callback(self.slot, self)
            return None
        return callback
