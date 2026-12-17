"""Modal dialogs: saving and loading captures, confirming exit, choosing a BLE device,
the swSIM connection, the proxy wait timeout, and the keyboard shortcuts."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Literal, TypeVar

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalGroup
from textual.screen import ModalScreen
from textual.widgets import Button, Input, OptionList, Static

from badsim_framework.ble_transport import DiscoveredDevice
from badsim_framework.protocol import parse_swsim_address
from badsim_framework.runner import BleLinkState
from badsim_framework.tui.capture import capture_path_status, load_path_status
from badsim_framework.tui.models import BridgeSnapshot
from badsim_framework.tui.widgets.menu_bar import EXTRA_KEYS, MENUS

QuitChoice = Literal["save", "discard"]
LoadResult = tuple[Path, int, int]
ResultT = TypeVar("ResultT")

#: Rich style of the save dialog's status line, by the level ``capture_path_status`` reports.
_STATUS_STYLES = {"err": "bright_red", "warn": "bright_yellow", "dim": "dim"}

#: The mark of a toggle, as the menu bar's rows show it.
_CHECK_MARK = "✓"

_DIALOG_CSS = """
CaptureDialog {
    align: center middle;
}

.dialog {
    width: 76;
    height: auto;
    padding: 1 2;
    background: #161b22;
    border: round #30363d;
}

.dialog Static {
    width: 1fr;
}

.dialog-title {
    color: #79c0ff;
    text-style: bold;
    margin-bottom: 1;
}

.dialog-body {
    margin-bottom: 1;
}

#save-path {
    border: round #30363d;
    background: #0d1117;
}

.dialog-inputs {
    height: 3;
    margin-bottom: 1;
}

.dialog-inputs > Input {
    border: round #30363d;
    background: #0d1117;
}

#swsim-host {
    width: 1fr;
}

#swsim-port {
    width: 12;
}

.dialog-status {
    min-height: 1;
}

.dialog-buttons {
    height: 1;
    margin-top: 1;
    align-horizontal: right;
}

.dialog-buttons > Button {
    width: 12;
    min-width: 12;
    height: 1;
    border: none;
    margin-left: 2;
    padding: 0;
    background: #21262d;
    color: #c9d1d9;
}

.dialog-buttons > Button.-primary {
    background: #1f6feb;
    color: #ffffff;
}

.dialog-buttons > Button:hover {
    background: #30363d;
    color: #ffffff;
}

.dialog-buttons > Button:focus {
    background: #388bfd;
    color: #ffffff;
    text-style: bold;
}

.dialog-hint {
    color: #8b949e;
    margin-top: 1;
}

.keys-group {
    margin-top: 1;
}

.keys-row {
    height: 1;
}
"""


class CaptureDialog(ModalScreen[ResultT]):
    """Base of the TUI's modal dialogs: a centered dark slate box over a dimmed screen."""

    CSS = _DIALOG_CSS
    # Screen CSS is normally limited to its own type name, which would silently drop
    # the `CaptureDialog` selector above for every concrete dialog class.
    SCOPED_CSS = False
    BINDINGS = [Binding("escape", "dismiss", "Cancel")]


class QuitPromptScreen(CaptureDialog[QuitChoice | None]):
    """Asks whether to save the session capture before the app exits.

    Dismissed with ``"save"``, ``"discard"``, or ``None`` (Esc / Cancel: keep running).
    """

    AUTO_FOCUS = "#quit-save"

    def __init__(self, summary: str) -> None:
        super().__init__()
        self._summary = summary

    def compose(self) -> ComposeResult:
        with VerticalGroup(classes="dialog"):
            yield Static("QUIT", classes="dialog-title")
            with VerticalGroup(classes="dialog-body"):
                yield Static("Save the session capture before quitting?", markup=False)
                yield Static(self._summary, markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Save…", id="quit-save", variant="primary")
                yield Button("Discard", id="quit-discard")
                yield Button("Cancel", id="quit-cancel")
            yield Static("Enter to confirm · Esc to keep running", classes="dialog-hint")

    @on(Button.Pressed, "#quit-save")
    def _on_save(self) -> None:
        self.dismiss("save")

    @on(Button.Pressed, "#quit-discard")
    def _on_discard(self) -> None:
        self.dismiss("discard")

    @on(Button.Pressed, "#quit-cancel")
    def _on_cancel(self) -> None:
        self.dismiss(None)


class SaveCaptureScreen(CaptureDialog[Path | None]):
    """Asks for a destination path and exports the buffered session capture to it.

    ``save`` receives the entered text and returns the path actually written; an
    ``OSError`` or ``ValueError`` keeps the dialog open with the error shown. The
    screen is dismissed with that path, or ``None`` when cancelled.
    """

    AUTO_FOCUS = "#save-path"

    def __init__(
        self,
        *,
        summary: str,
        path: Path,
        save: Callable[[str], Path],
    ) -> None:
        super().__init__()
        self._summary = summary
        self._path = path
        self._save = save

    def compose(self) -> ComposeResult:
        with VerticalGroup(classes="dialog"):
            yield Static("SAVE SESSION CAPTURE", classes="dialog-title")
            yield Static(self._summary, markup=False, classes="dialog-body")
            yield Input(value=str(self._path), id="save-path")
            yield Static("", markup=False, classes="dialog-status", id="save-status")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Save", id="save-confirm", variant="primary")
                yield Button("Cancel", id="save-cancel")
            yield Static("Enter to save · Esc to cancel", classes="dialog-hint")

    def on_mount(self) -> None:
        self._refresh_status(self.query_one("#save-path", Input).value)

    @on(Input.Changed, "#save-path")
    def _on_path_changed(self, event: Input.Changed) -> None:
        self._refresh_status(event.value)

    @on(Input.Submitted, "#save-path")
    def _on_path_submitted(self, event: Input.Submitted) -> None:
        self._confirm()

    @on(Button.Pressed, "#save-confirm")
    def _on_confirm_pressed(self) -> None:
        self._confirm()

    @on(Button.Pressed, "#save-cancel")
    def _on_cancel_pressed(self) -> None:
        self.dismiss(None)

    def _refresh_status(self, raw: str) -> None:
        """Describe what saving to the entered path would do (or why it is invalid)."""
        level, message = capture_path_status(raw)
        self.query_one("#save-status", Static).update(
            Text(message, style=_STATUS_STYLES.get(level, ""))
        )

    def _confirm(self) -> None:
        raw = self.query_one("#save-path", Input).value
        try:
            path = self._save(raw)
        except (OSError, ValueError) as exc:
            self.query_one("#save-status", Static).update(Text(str(exc), style="bright_red"))
            return
        self.dismiss(path)


class LoadCaptureScreen(CaptureDialog[LoadResult | None]):
    """Asks for a capture file and reads its exchanges into the session.

    ``load`` receives the entered text and returns ``(path, loaded, skipped)``; an
    ``OSError``, ``ValueError`` or ``RuntimeError`` keeps the dialog open with the
    error shown.  The screen is dismissed with that tuple, or ``None`` when cancelled.
    """

    AUTO_FOCUS = "#load-path"

    def __init__(
        self,
        *,
        summary: str,
        path: str,
        load: Callable[[str], LoadResult],
    ) -> None:
        super().__init__()
        self._summary = summary
        self._path = path
        self._load = load

    def compose(self) -> ComposeResult:
        with VerticalGroup(classes="dialog"):
            yield Static("LOAD CAPTURE", classes="dialog-title")
            yield Static(self._summary, markup=False, classes="dialog-body")
            yield Input(
                value=self._path or "",
                placeholder="Path of a saved .pcapng capture",
                id="load-path",
            )
            yield Static("", markup=False, classes="dialog-status", id="load-status")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Load", id="load-confirm", variant="primary")
                yield Button("Cancel", id="load-cancel")
            yield Static("Enter to load · Esc to cancel", classes="dialog-hint")

    def on_mount(self) -> None:
        self._refresh_status(self.query_one("#load-path", Input).value)

    @on(Input.Changed, "#load-path")
    def _on_path_changed(self, event: Input.Changed) -> None:
        self._refresh_status(event.value)

    @on(Input.Submitted, "#load-path")
    def _on_path_submitted(self, event: Input.Submitted) -> None:
        self._confirm()

    @on(Button.Pressed, "#load-confirm")
    def _on_confirm_pressed(self) -> None:
        self._confirm()

    @on(Button.Pressed, "#load-cancel")
    def _on_cancel_pressed(self) -> None:
        self.dismiss(None)

    def _refresh_status(self, raw: str) -> None:
        """Describe the capture the entered path is (or why it cannot be read)."""
        level, message = load_path_status(raw)
        self.query_one("#load-status", Static).update(
            Text(message, style=_STATUS_STYLES.get(level, ""))
        )

    def _confirm(self) -> None:
        raw = self.query_one("#load-path", Input).value
        try:
            result = self._load(raw)
        except (OSError, RuntimeError, ValueError) as exc:
            self.query_one("#load-status", Static).update(Text(str(exc), style="bright_red"))
            return
        self.dismiss(result)


#: Cells a device's name takes in the list; a longer one is cut short.
_NAME_WIDTH = 24

_PICKER_CSS = """
#device-list {
    height: auto;
    max-height: 12;
    background: #0d1117;
    border: round #30363d;
}
"""


def _device_row(device: DiscoveredDevice) -> Text:
    """One row of the list: the device's name, its address, and how strongly it is heard."""
    name = device.name
    if len(name) > _NAME_WIDTH:
        name = name[: _NAME_WIDTH - 1] + "…"
    row = Text()
    row.append("● " if device.candidate else "  ", style="bright_green")
    row.append(f"{name:<{_NAME_WIDTH}}", style="bold white" if device.candidate else "white")
    row.append(f" {device.address:<17}", style="dim")
    row.append(f" {device.rssi:>4} dBm", style="bright_blue")
    return row


class DevicePickerScreen(CaptureDialog[None]):
    """Lists the BLE devices in range, to choose the one the bridge links to.

    Up while the runner wants a choice, which the app reads off its status, and down by
    itself once a link is made.  ``Esc`` and ``Back`` put it away only where there is a
    device to go back to trying, as each new status says.  ``o`` wants no link at all:
    offline, the list goes down until a device is asked for again.  A device chosen is
    linked to in the runner's own time; until the status says how that went, no other
    is taken.
    """

    CSS = CaptureDialog.CSS + _PICKER_CSS
    AUTO_FOCUS = "#device-list"
    # `escape` here takes the place of the base's dismiss: with no device to go back to,
    # there is no way back — but there is offline.
    BINDINGS = [
        Binding("escape", "back", "Back", show=False),
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("o", "offline", "Offline", show=False),
        Binding("r", "rescan", "Rescan", show=False),
    ]

    def __init__(
        self,
        *,
        choose: Callable[[str], bool],
        hide: Callable[[], None],
        rescan: Callable[[], None],
        offline: Callable[[], None],
    ) -> None:
        super().__init__()
        self._choose = choose
        self._hide = hide
        self._rescan = rescan
        self._offline = offline
        self._closable = False
        self._picked = False
        self._snapshot = BridgeSnapshot()
        self._addresses: list[str] = []

    def compose(self) -> ComposeResult:
        with VerticalGroup(classes="dialog"):
            yield Static("CHOOSE A BLE DEVICE", classes="dialog-title")
            yield Static("", id="device-status", markup=False, classes="dialog-body")
            yield OptionList(id="device-list", markup=False)
            with Horizontal(classes="dialog-buttons"):
                yield Button("Rescan", id="device-rescan", variant="primary")
                yield Button("Back", id="device-back")
                yield Button("Offline", id="device-offline")
            yield Static("", id="device-hint", markup=False, classes="dialog-hint")

    def update_snapshot(self, snap: BridgeSnapshot) -> None:
        """Show what the runner makes of it: the devices in range, and what is being linked to.

        Taken as given until the list is up, and shown on its first moment then.
        """
        self._snapshot = snap
        if self.is_mounted:
            self._show(snap)

    def on_mount(self) -> None:
        self._show(self._snapshot)

    def _show(self, snap: BridgeSnapshot) -> None:
        if snap.ble_error or snap.ble_state is BleLinkState.CHOOSING:
            self._picked = False  # how the last choice went has been said
        self._closable = bool(snap.ble_device)
        self.query_one("#device-status", Static).update(self._status(snap))
        self.query_one("#device-back", Button).display = self._closable
        # No link is wanted either way: it says so on the button, which is always there.
        offline_btn = self.query_one("#device-offline", Button)
        offline_btn.label = "Disconnect" if snap.ble_state is BleLinkState.CONNECTED else "Offline"
        self.query_one("#device-hint", Static).update(
            "↑/k ↓/j move · Enter connect · r rescan · o offline · "
            + ("Esc back" if self._closable else "Ctrl+Q quit")
        )
        self._show_devices(snap.ble_devices)

    @staticmethod
    def _status(snap: BridgeSnapshot) -> Text:
        """One line on what is going on: the last error, the link being made, or the scan."""
        if snap.ble_error:
            text = Text(snap.ble_error, style="bright_red")
            if snap.ble_device:
                text.append(f" — still trying {snap.ble_device}, or choose another", style="dim")
            return text
        if snap.ble_state is BleLinkState.CONNECTED:
            return Text(f"Linked to {snap.ble_device}. Choose another to switch.", style="dim")
        if snap.ble_device:
            return Text(f"Connecting to {snap.ble_device}…", style="bright_yellow")
        found = len(snap.ble_devices)
        if not found:
            return Text("Scanning… no device found yet. Is it switched on?", style="dim")
        plural = "" if found == 1 else "s"
        return Text(f"Scanning… {found} device{plural} found", style="dim")

    def _show_devices(self, devices: tuple[DiscoveredDevice, ...]) -> None:
        """List ``devices``; the highlight stays on the device it was on, not on the row."""
        addresses = [device.address for device in devices]
        if addresses == self._addresses:
            return  # only the signal strength moved on: nothing to redraw for
        option_list = self.query_one("#device-list", OptionList)
        highlighted = option_list.highlighted
        was_on = self._addresses[highlighted] if highlighted is not None else None
        self._addresses = addresses
        option_list.set_options(_device_row(device) for device in devices)
        if addresses:
            option_list.highlighted = addresses.index(was_on) if was_on in addresses else 0

    @on(OptionList.OptionSelected, "#device-list")
    def _on_device_selected(self, event: OptionList.OptionSelected) -> None:
        event.stop()
        if self._picked:
            return
        self._picked = True
        if not self._choose(self._addresses[event.option_index]):
            self._picked = False  # not taken, gone unheard most likely: another is

    @on(Button.Pressed, "#device-rescan")
    def _on_rescan_pressed(self) -> None:
        self.action_rescan()

    @on(Button.Pressed, "#device-back")
    def _on_back_pressed(self) -> None:
        self.action_back()

    @on(Button.Pressed, "#device-offline")
    def _on_offline_pressed(self) -> None:
        self.action_offline()

    def action_back(self) -> None:
        """Put the list away, which only a device to go back to lets."""
        if self._closable:
            self._hide()

    def action_offline(self) -> None:
        """No link wanted: the list goes down until a device is asked for again."""
        self._offline()

    def action_rescan(self) -> None:
        """Have the list made afresh."""
        self._rescan()

    def action_cursor_down(self) -> None:
        self.query_one("#device-list", OptionList).action_cursor_down()

    def action_cursor_up(self) -> None:
        self.query_one("#device-list", OptionList).action_cursor_up()


class SwsimConfigScreen(CaptureDialog[tuple[str, int, bool] | None]):
    """Asks for the address a swSIM dials into, and whether to listen on it.

    ``apply`` receives the entered host and port and whether to listen, and returns why
    the swICC server did not take it (not a listenable address, or one that cannot be
    bound), or ``None`` once it did.  A refusal keeps the dialog open with the error
    shown — the server is then stopped, the link offline, as the status bar says.  The
    screen is dismissed with ``(host, port, listen)`` as parsed, or ``None`` when
    cancelled.
    """

    AUTO_FOCUS = "#swsim-host"

    def __init__(
        self,
        *,
        summary: str,
        host: str,
        port: str,
        apply: Callable[[str, str, bool], str | None],
    ) -> None:
        super().__init__()
        self._summary = summary
        self._host = host
        self._port = port
        self._apply = apply

    def compose(self) -> ComposeResult:
        with VerticalGroup(classes="dialog"):
            yield Static("swSIM CONNECTION", classes="dialog-title")
            yield Static(self._summary, markup=False, classes="dialog-body")
            with Horizontal(classes="dialog-inputs"):
                yield Input(
                    value=self._host,
                    placeholder="IP the swSIM dials into",
                    id="swsim-host",
                )
                yield Input(value=self._port, placeholder="Port", id="swsim-port")
            yield Static("", markup=False, classes="dialog-status", id="swsim-status")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Connect", id="swsim-connect", variant="primary")
                yield Button("Disconnect", id="swsim-disconnect")
                yield Button("Cancel", id="swsim-cancel")
            yield Static(
                "Enter to connect · Esc to cancel · changing the address drops a"
                " connected swSIM; its process must dial in again",
                classes="dialog-hint",
            )

    def on_mount(self) -> None:
        self._refresh_status()

    @on(Input.Changed, "#swsim-host")
    def _on_host_changed(self, event: Input.Changed) -> None:
        self._refresh_status()

    @on(Input.Changed, "#swsim-port")
    def _on_port_changed(self, event: Input.Changed) -> None:
        self._refresh_status()

    @on(Input.Submitted, "#swsim-host")
    def _on_host_submitted(self, event: Input.Submitted) -> None:
        self._confirm(listen=True)

    @on(Input.Submitted, "#swsim-port")
    def _on_port_submitted(self, event: Input.Submitted) -> None:
        self._confirm(listen=True)

    @on(Button.Pressed, "#swsim-connect")
    def _on_connect_pressed(self) -> None:
        self._confirm(listen=True)

    @on(Button.Pressed, "#swsim-disconnect")
    def _on_disconnect_pressed(self) -> None:
        self._confirm(listen=False)

    @on(Button.Pressed, "#swsim-cancel")
    def _on_cancel_pressed(self) -> None:
        self.dismiss(None)

    def _refresh_status(self) -> None:
        """Say what listening on the entered address would do (or why it is invalid)."""
        try:
            host, port = self._address()
        except ValueError as exc:
            self.query_one("#swsim-status", Static).update(Text(str(exc), style="bright_red"))
            return
        self.query_one("#swsim-status", Static).update(
            Text(f"Will listen on {host}:{port} — the address a swSIM dials into", style="dim")
        )

    def _address(self) -> tuple[str, int]:
        """The entered address as parsed; raises ``ValueError`` with the reason."""
        host = self.query_one("#swsim-host", Input).value
        port = self.query_one("#swsim-port", Input).value
        return parse_swsim_address(host, port)

    def _confirm(self, *, listen: bool) -> None:
        try:
            address = self._address()
        except ValueError as exc:
            self.query_one("#swsim-status", Static).update(Text(str(exc), style="bright_red"))
            return
        refused = self._apply(
            self.query_one("#swsim-host", Input).value,
            self.query_one("#swsim-port", Input).value,
            listen,
        )
        if refused is not None:
            self.query_one("#swsim-status", Static).update(Text(refused, style="bright_red"))
            return
        self.dismiss((*address, listen))


class ProxyTimeoutScreen(CaptureDialog[str | None]):
    """Asks how long the device waits for the proxy to answer, in ms; empty clears it.

    ``apply`` receives the entered text, takes the value to the bridge (on the device
    now where a link is up, else on the next one), and returns why it was not taken, or
    ``None`` once it was.  A refusal keeps the dialog open with the error shown.  The
    screen is dismissed with the entered text, or ``None`` when cancelled.
    """

    AUTO_FOCUS = "#timeout-ms"

    def __init__(
        self, *, summary: str, value: str, apply: Callable[[str], Awaitable[str | None]]
    ) -> None:
        super().__init__()
        self._summary = summary
        self._value = value
        self._apply = apply

    def compose(self) -> ComposeResult:
        with VerticalGroup(classes="dialog"):
            yield Static("PROXY WAIT TIMEOUT", classes="dialog-title")
            yield Static(self._summary, markup=False, classes="dialog-body")
            yield Input(
                value=self._value,
                placeholder="Milliseconds (1000..60000), empty = device default",
                id="timeout-ms",
            )
            yield Static("", markup=False, classes="dialog-status", id="timeout-status")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Set", id="timeout-set", variant="primary")
                yield Button("Cancel", id="timeout-cancel")
            yield Static("Enter to set · Esc to cancel", classes="dialog-hint")

    @on(Input.Submitted, "#timeout-ms")
    async def _on_ms_submitted(self) -> None:
        await self._confirm()

    @on(Button.Pressed, "#timeout-set")
    async def _on_set_pressed(self) -> None:
        await self._confirm()

    @on(Button.Pressed, "#timeout-cancel")
    def _on_cancel_pressed(self) -> None:
        self.dismiss(None)

    async def _confirm(self) -> None:
        raw = self.query_one("#timeout-ms", Input).value
        refused = await self._apply(raw)
        if refused is not None:
            self.query_one("#timeout-status", Static).update(Text(refused, style="bright_red"))
            return
        self.dismiss(raw)


class KeysScreen(CaptureDialog[None]):
    """Every action of the menus with the key that runs it, read off the menu bar.

    A row starting with a ✓ is a toggle, on and off; the keys after it run the action
    without the menu.
    """

    def compose(self) -> ComposeResult:
        with VerticalGroup(classes="dialog"):
            yield Static("KEYBOARD SHORTCUTS", classes="dialog-title")
            with VerticalGroup(classes="dialog-body"):
                for menu in MENUS:
                    yield Static(Text(menu.label, style="bold #79c0ff"), classes="keys-group")
                    for item in menu.items:
                        if item is None:
                            continue
                        row = Text()
                        if item.check is not None:
                            row.append(f"{_CHECK_MARK} ", style="bright_green")
                        else:
                            row.append("  ", style="dim")
                        row.append(item.label)
                        if item.key:
                            row.append(f"  {item.key}", style="dim")
                        yield Static(row, classes="keys-row")
                if EXTRA_KEYS:
                    yield Static(Text("ELSEWHERE", style="bold #79c0ff"), classes="keys-group")
                    for key, what in EXTRA_KEYS:
                        row = Text()
                        row.append("   ", style="dim")
                        row.append(what)
                        row.append(f"  {key}", style="dim")
                        yield Static(row, classes="keys-row")
            with Horizontal(classes="dialog-buttons"):
                yield Button("Close", id="keys-close", variant="primary")
            yield Static("✓ marks a toggle · Esc to close", classes="dialog-hint")

    @on(Button.Pressed, "#keys-close")
    def _on_close_pressed(self) -> None:
        self.dismiss(None)
