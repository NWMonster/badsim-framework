"""Unified bottom status panel displaying BLE, swSIM, Mode, and Traffic+Capture."""

from pathlib import Path

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.widgets import Static

from badsim_framework.runner import BleLinkState
from badsim_framework.tui.models import BridgeSnapshot
from badsim_framework.tui.theme import MODE_STYLES

#: End of a device's address the status bar has room for.
_ADDRESS_TAIL = 8


def _named(snap: BridgeSnapshot) -> str:
    """The device the status bar names: by name, with the end of its address once one is known.

    Two devices go by the same name often enough; it is the address that tells them apart,
    and its last bytes are enough to see which is which.
    """
    if not snap.ble_address or snap.ble_address == snap.ble_device:
        return snap.ble_device
    return f"{snap.ble_device} ({snap.ble_address[-_ADDRESS_TAIL:]})"


class StatusBar(Vertical):
    """Unified bottom status panel pinned directly above the Footer.

    Two columns across two rows (BLE | swSIM, MODE+Card | APDUs+CAP); the ATR the card
    gave lives in the Controls panel's ATR tab, not here.
    """

    def compose(self) -> ComposeResult:
        with Horizontal(id="status-row-1", classes="status-row"):
            yield Static(id="stat-ble", classes="status-cell status-left")
            yield Static("│", classes="status-sep")
            yield Static(id="stat-swsim", classes="status-cell status-right")
        with Horizontal(id="status-row-2", classes="status-row"):
            yield Static(id="stat-card", classes="status-cell status-left")
            yield Static("│", classes="status-sep")
            yield Static(id="stat-traffic", classes="status-cell status-right")

    def on_mount(self) -> None:
        self.border_title = "STATUS"

    def update_snapshot(self, snap: BridgeSnapshot) -> None:
        self.query_one("#stat-ble", Static).update(self._render_ble(snap))
        self.query_one("#stat-swsim", Static).update(self._render_swsim(snap))
        self.query_one("#stat-card", Static).update(self._render_card(snap))
        self.query_one("#stat-traffic", Static).update(self._render_traffic(snap))

    @staticmethod
    def _render_ble(snap: BridgeSnapshot) -> Text:
        state = snap.ble_state
        t = Text()
        t.append("BLE ", style="bold dim")
        if state is BleLinkState.CONNECTED:
            t.append("● CONNECTED ", style="bold bright_green")
            t.append(_named(snap) or "…", style="white")
            if snap.ble_frag_cap:
                t.append(f" frag {snap.ble_frag_cap}B", style="dim")
        elif state is BleLinkState.OFFLINE:
            # No link is wanted: nothing is wrong, nothing is being tried.
            t.append("○ OFFLINE ", style="bold bright_cyan")
            t.append(_named(snap) or "no link wanted", style="dim")
        elif state in (
            BleLinkState.CHOOSING,
            BleLinkState.SCANNING,
            BleLinkState.RECONNECTING,
        ):
            t.append(f"◐ {state.value} ", style="bold bright_yellow")
            t.append(_named(snap) or "no device chosen", style="dim")
            if snap.ble_error:
                # Said here in short; the event log has it whole.
                t.append(f" — {snap.ble_error}", style="bright_red")
        else:
            t.append(f"○ {state.value} ", style="bold bright_red")
            t.append(_named(snap) or "no device chosen", style="dim")
        return t

    @staticmethod
    def _render_swsim(snap: BridgeSnapshot) -> Text:
        t = Text()
        t.append(f"swSIM [slot {snap.slot}] ", style="bold dim")
        if snap.swsim_connected:
            t.append("● ONLINE ", style="bold bright_green")
            t.append(snap.swsim_peer, style="white")
        elif snap.server_running:
            t.append("○ WAITING ", style="bold yellow")
            t.append(f"{snap.server_host}:{snap.server_port}", style="dim")
        elif snap.swsim_error:
            # A listen that could not be had: the link is offline, and here is why.
            t.append("○ OFFLINE ", style="bold red")
            t.append(f"{snap.server_host}:{snap.server_port}", style="dim")
            # Said here in short; the event log has it whole.
            t.append(f" — {snap.swsim_error}", style="bright_red")
        else:
            t.append("○ STOPPED ", style="dim red")
            t.append(f"{snap.server_host}:{snap.server_port}", style="dim")
        return t

    @staticmethod
    def _render_card(snap: BridgeSnapshot) -> Text:
        t = Text()
        t.append("MODE ", style="bold dim")
        t.append(snap.mode.label, style=MODE_STYLES[snap.mode])
        if snap.fallback_passthrough:
            t.append(" FB:PASS", style="bold bright_magenta")
        if snap.atr or snap.sess_id is not None or snap.clk_hz:
            clk_str = f"{snap.clk_hz / 1_000_000:.2f}MHz" if snap.clk_hz else "--"
            sess_str = f"s={snap.sess_id}" if snap.sess_id is not None else "s=-"
            t.append(f" {sess_str} {clk_str}", style="bright_blue")
        return t

    @staticmethod
    def _render_traffic(snap: BridgeSnapshot) -> Text:
        s = snap.stats
        t = Text()
        t.append("APDUs ", style="bold dim")
        t.append(f"{s.total}", style="bold white")
        t.append(" OK ", style="dim")
        t.append(f"{s.ok}", style="bold bright_green")
        t.append(" W ", style="dim")
        t.append(f"{s.warn}", style="bold bright_yellow")
        t.append(" E ", style="dim")
        t.append(f"{s.err}", style="bold bright_red")
        t.append("  PRX ", style="cyan")
        t.append(f"{s.proxy}", style="white")
        t.append(" PASS ", style="magenta")
        t.append(f"{s.passthrough}", style="white")
        t.append(" DIR ", style="yellow")
        t.append(f"{s.direct}", style="white")
        t.append("  CAP ", style="bold dim")
        t.append(f"{snap.capture_packets}", style="white")
        if snap.capture_path is not None:
            # A capture streamed with -o: it is being written to that file as it comes.
            name = Path(snap.capture_path).name
            if len(name) > 16:
                name = name[:15] + "…"
            t.append(f" ● {name}", style="bright_red")
        elif snap.capture_packets == 0:
            t.append(" · empty", style="dim")
        elif snap.capture_unsaved:
            t.append(" ● unsaved", style="bold bright_yellow")
        else:
            t.append(" ✓ saved", style="bold bright_green")
        return t
