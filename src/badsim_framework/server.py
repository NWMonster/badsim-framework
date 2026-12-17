"""Multi-slot TCP server implementing the swICC server side."""

from __future__ import annotations

import contextlib
import logging
import socket
import threading
from collections.abc import Sequence
from types import TracebackType

from badsim_framework.handler import SwiccServerHandler
from badsim_framework.protocol import DEFAULT_HOST, DEFAULT_PORT, MAX_CLIENT_SLOTS
from badsim_framework.session import SwiccCardSession

logger = logging.getLogger(__name__)


class SwiccServer:
    """TCP server that accepts swICC/swSIM clients into fixed slots.

    Each connected client is wrapped in a ``SwiccCardSession`` and stored in slot
    ``0 .. max_slots - 1``.  Slot changes are reported to every registered
    ``SwiccServerHandler`` (:meth:`add_handler`); sessions can also be pulled on
    demand with ``get_session(slot)`` / ``list_sessions()``.

    Threads: :meth:`start` launches an accept thread, and handlers are called on it.
    All public methods may be used from any thread.
    """

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        *,
        max_slots: int = MAX_CLIENT_SLOTS,
        handlers: Sequence[SwiccServerHandler] = (),
        client_timeout: float | None = None,
    ) -> None:
        if not (1 <= max_slots <= MAX_CLIENT_SLOTS):
            raise ValueError(f"max_slots must be in [1, {MAX_CLIENT_SLOTS}]")

        self.host = host
        self.port = port
        self.max_slots = max_slots
        self.client_timeout = client_timeout

        self._handlers: list[SwiccServerHandler] = list(handlers)
        self._handlers_lock = threading.Lock()
        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._slots_lock = threading.Lock()
        self._slots: dict[int, SwiccCardSession] = {}

    @property
    def bound_address(self) -> tuple[str, int]:
        if self._server_sock is None:
            return (self.host, self.port)
        addr = self._server_sock.getsockname()
        return (str(addr[0]), int(addr[1]))

    @property
    def running(self) -> bool:
        return self._server_sock is not None and not self._stop_event.is_set()

    def add_handler(self, handler: SwiccServerHandler) -> None:
        """Report slot changes to ``handler`` too, from now on."""
        with self._handlers_lock:
            self._handlers.append(handler)

    def remove_handler(self, handler: SwiccServerHandler) -> None:
        with self._handlers_lock, contextlib.suppress(ValueError):
            self._handlers.remove(handler)

    def start(self) -> None:
        """Bind, listen, and start the background accept thread."""
        if self._server_sock is not None:
            return

        self._stop_event.clear()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.host, self.port))
        sock.listen(self.max_slots)
        sock.settimeout(0.2)
        self._server_sock = sock

        self._accept_thread = threading.Thread(
            target=self._accept_loop,
            name="badsim-framework-accept",
            daemon=True,
        )
        self._accept_thread.start()

    def stop(self) -> None:
        """Stop accepting new clients and close all active sessions."""
        self._stop_event.set()
        if self._server_sock is not None:
            with contextlib.suppress(OSError):
                self._server_sock.close()
            self._server_sock = None

        if self._accept_thread is not None:
            self._accept_thread.join(timeout=2.0)
            self._accept_thread = None

        with self._slots_lock:
            sessions = list(self._slots.values())
        for session in sessions:
            session.close()

    def get_session(self, slot: int) -> SwiccCardSession | None:
        """Return the active session in ``slot``, or ``None`` if empty."""
        with self._slots_lock:
            return self._slots.get(slot)

    def list_sessions(self) -> dict[int, SwiccCardSession]:
        """Return a shallow snapshot of ``{slot: session}`` for active clients."""
        with self._slots_lock:
            return dict(self._slots)

    def disconnect_slot(self, slot: int) -> bool:
        """Disconnect the client in ``slot`` if present. Returns True if closed."""
        session = self.get_session(slot)
        if session is None:
            return False
        session.close()
        return True

    def _allocate_slot_locked(self) -> int | None:
        for slot in range(self.max_slots):
            if slot not in self._slots:
                return slot
        return None

    def _notify(self, slot: int, session: SwiccCardSession, connected: bool) -> None:
        """Tell every handler about a slot change; a failing handler is logged, not fatal."""
        with self._handlers_lock:
            handlers = tuple(self._handlers)
        for handler in handlers:
            try:
                if connected:
                    handler.on_client_connected(slot, session)
                else:
                    handler.on_client_disconnected(slot, session)
            except Exception:
                logger.exception(
                    "%s failed on client %s in slot %d",
                    type(handler).__name__,
                    "connect" if connected else "disconnect",
                    slot,
                )

    def _on_session_closed(self, slot: int, session: SwiccCardSession) -> None:
        removed = False
        with self._slots_lock:
            if self._slots.get(slot) is session:
                del self._slots[slot]
                removed = True
        if removed:
            self._notify(slot, session, connected=False)

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._server_sock
            if sock is None:
                break
            try:
                client_sock, peer_addr = sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break

            with self._slots_lock:
                slot = self._allocate_slot_locked()
                if slot is None:
                    with contextlib.suppress(OSError):
                        client_sock.close()
                    continue
                session = SwiccCardSession(
                    slot=slot,
                    sock=client_sock,
                    peer_addr=(str(peer_addr[0]), int(peer_addr[1])),
                    timeout=self.client_timeout,
                    on_close=self._on_session_closed,
                )
                self._slots[slot] = session

            self._notify(slot, session, connected=True)

    def __enter__(self) -> SwiccServer:
        self.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()
