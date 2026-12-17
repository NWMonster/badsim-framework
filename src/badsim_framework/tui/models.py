"""State the TUI shows: traffic counters and the snapshot its widgets are refreshed from."""

from __future__ import annotations

from dataclasses import dataclass, field

from badsim_framework.ble_transport import DiscoveredDevice
from badsim_framework.config import BridgeMode
from badsim_framework.events import ApduRecord, TrafficKind
from badsim_framework.protocol import DEFAULT_HOST, DEFAULT_PORT
from badsim_framework.runner import BleLinkState


@dataclass(slots=True)
class TrafficStats:
    """Running counters of the APDU exchanges seen since the last clear."""

    total: int = 0
    proxy: int = 0
    passthrough: int = 0
    direct: int = 0
    ok: int = 0
    warn: int = 0
    err: int = 0

    def record(self, apdu: ApduRecord) -> None:
        self.total += 1
        if apdu.kind is TrafficKind.PROXY:
            self.proxy += 1
        elif apdu.kind is TrafficKind.PASS:
            self.passthrough += 1
        elif apdu.kind is TrafficKind.DIRECT:
            self.direct += 1

        severity = apdu.sw_severity
        if severity == "ok":
            self.ok += 1
        elif severity == "warn":
            self.warn += 1
        else:
            self.err += 1

    def reset(self) -> None:
        self.total = self.proxy = self.passthrough = self.direct = 0
        self.ok = self.warn = self.err = 0


@dataclass(slots=True, frozen=True)
class TerminalProfileCapture:
    """Most recent TERMINAL PROFILE command observed on the bridge."""

    data: bytes
    timestamp: str
    kind: str
    sw_hex: str
    count: int = 1


@dataclass(slots=True)
class BridgeSnapshot:
    """Point-in-time copy of the bridge status, built by the controller for the widgets."""

    ble_state: BleLinkState = BleLinkState.IDLE
    ble_device: str = ""
    """Name of the device the link goes to (its address while it says none); empty if there
    is none."""
    ble_address: str = ""
    """Address of that device once one is known: what tells two of the same name apart."""
    ble_choosing: bool = False
    """The devices in range are listed for a choice."""
    ble_error: str = ""
    """Why the last try to link a device came to nothing; empty since the last link."""
    ble_devices: tuple[DiscoveredDevice, ...] = ()
    """The devices the scan lists, while they are listed for a choice."""
    ble_frag_cap: int = 0
    server_host: str = DEFAULT_HOST
    server_port: int = DEFAULT_PORT
    server_running: bool = False
    slot: int = 0
    swsim_connected: bool = False
    swsim_peer: str = ""
    swsim_error: str = ""
    """Why the swICC server last failed to listen on its address; empty since it managed."""
    mode: BridgeMode = BridgeMode.PROXY_PASSTHROUGH
    fallback_passthrough: bool = True
    sync_atr: bool = True
    timeout_ms: int | None = None
    """The BadSIM proxy wait timeout in effect; ``None`` for the device's own default."""
    verbose: bool = False
    """Whether the front end shows the package's debug log lines."""
    custom_atr: bytes = b""
    proactive_armed: bytes = b""
    """Command the device has armed, as the controller took it to be; empty for none."""
    proactive_poll: bool | None = None
    """Whether the device's idle FETCH poll is on; ``None`` until a link has asked."""
    sess_id: int | None = None
    clk_hz: int | None = None
    atr: bytes = b""
    terminal_profile: TerminalProfileCapture | None = None
    """Latest TERMINAL PROFILE payload seen on the bridge, or ``None`` until one arrives."""
    capture_path: str | None = None
    capture_packets: int = 0
    capture_unsaved: bool = False
    stats: TrafficStats = field(default_factory=TrafficStats)
