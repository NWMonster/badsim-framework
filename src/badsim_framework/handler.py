"""Extension hook interface for external I/O and control sources."""

from __future__ import annotations

from abc import ABC
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from badsim_framework.session import SwiccCardSession


class SwiccServerHandler(ABC):
    """Base handler for plugging external I/O and control sources into ``SwiccServer``.

    Subclass this and override the lifecycle hooks to bridge connected swSIM
    sessions with PC/SC, SIMtrace, serial interfaces, or custom test scripts.
    """

    def on_client_connected(self, slot: int, session: SwiccCardSession) -> None:
        """Called when a swICC/swSIM client connects and is assigned ``slot``."""

    def on_client_disconnected(self, slot: int, session: SwiccCardSession) -> None:
        """Called when a swICC/swSIM client on ``slot`` disconnects or is closed."""
