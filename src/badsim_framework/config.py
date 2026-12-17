"""Configuration of the console, shared by the CLI and the TUI."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from badsim_framework.ble_framing import BLE_DEVICE_NAME
from badsim_framework.ccm_protocol import CcmMode
from badsim_framework.protocol import DEFAULT_HOST, DEFAULT_PORT


class BridgeMode(StrEnum):
    """How the bridge handles the reader's commands.

    * ``PROXY_PASSTHROUGH``: swSIM answers; what it rejects goes to the real card.
    * ``PROXY``: swSIM answers everything, rejected commands included.
    * ``DIRECT``: the device talks to the real card itself, the bridge only listens.
    """

    PROXY_PASSTHROUGH = "proxy-passthrough"
    PROXY = "proxy"
    DIRECT = "direct"

    @property
    def ccm_mode(self) -> CcmMode:
        """Mode the device is put in."""
        return CcmMode.DIRECT if self is BridgeMode.DIRECT else CcmMode.PROXY

    @property
    def passthrough_on_6f00(self) -> bool:
        """Whether a command swSIM rejects is left to the real card."""
        return self is BridgeMode.PROXY_PASSTHROUGH

    @classmethod
    def following(cls, mode: CcmMode) -> BridgeMode:
        """The bridge mode that follows a device in ``mode``.

        The device cannot tell the two PROXY modes apart, so its PROXY is run as the
        default one, PROXY + passthrough.
        """
        return cls.DIRECT if mode is CcmMode.DIRECT else cls.PROXY_PASSTHROUGH

    @property
    def label(self) -> str:
        """Short badge for the TUI."""
        return _LABELS[self]


_LABELS: dict[BridgeMode, str] = {
    BridgeMode.PROXY_PASSTHROUGH: "PROXY+PASS",
    BridgeMode.PROXY: "PROXY",
    BridgeMode.DIRECT: "DIRECT",
}

#: The modes in the order the TUI cycles through them.
BRIDGE_MODES: tuple[BridgeMode, ...] = (
    BridgeMode.PROXY_PASSTHROUGH,
    BridgeMode.PROXY,
    BridgeMode.DIRECT,
)

#: Bounds of the proxy wait timeout, as the device takes it.
MIN_TIMEOUT_MS = 1000
MAX_TIMEOUT_MS = 60000


@dataclass(slots=True)
class BridgeConfig:
    """Everything the bridge and its runner need, whichever front end started them."""

    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    slot: int = 0
    """Server slot whose swSIM session the bridge serves."""
    device_name: str | None = BLE_DEVICE_NAME
    """Name of the BLE device to scan for, or ``None`` to list the devices in range and choose."""
    address: str | None = None
    """Address of the BLE device instead, which skips looking for it by name."""
    scan_timeout: float = 10.0
    reconnect_interval: float = 2.0
    """Seconds to wait before retrying the BLE connection."""
    timeout_ms: int | None = None
    """Proxy wait timeout to set on the device (1000..60000), if any."""
    mode: BridgeMode | None = None
    """Mode to put the device in on every link, or ``None`` to run in whatever mode it is in."""
    sync_atr: bool = True
    """Push the ATR in effect to the device on every link and whenever a swSIM session is on it."""
    custom_atr: bytes = b""
    """ATR the device presents in place of swSIM's own; empty for none."""
    fallback_passthrough: bool = True
    """With no swSIM connected, let the real card answer instead of rejecting the command."""
    capture_path: str | None = None
    """Stream a PCAPNG capture to this file (``None``: no capture)."""
    offline: bool = False
    """Start with no BLE link wanted: none is looked for until the front end asks for
    one (its device list, or its reconnect).  The CLI starts ``--tui`` and ``--web`` this
    way unless ``--connect`` is given; the console, with no way to ask, always connects."""
    verbose: bool = False
    """Also show the bridge's debug logging in the event log."""
