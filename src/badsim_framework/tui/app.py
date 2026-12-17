"""Main Textual Application for the BadSIM console's CUI/TUI."""

from __future__ import annotations

import contextlib
import logging
import threading
from collections.abc import Awaitable, Callable, Iterable, Sequence
from typing import Any

from textual import on, work
from textual.app import App, ComposeResult, SystemCommand
from textual.binding import Binding
from textual.containers import Horizontal
from textual.css.query import NoMatches
from textual.css.scalar import Scalar
from textual.message import Message
from textual.screen import Screen
from textual.theme import Theme
from textual.widgets import DataTable, Footer, Header

from badsim_framework import fileinfo
from badsim_framework.ble_transport import ScanningBleLink
from badsim_framework.config import BRIDGE_MODES, BridgeConfig
from badsim_framework.events import ApduRecord, LogRecord
from badsim_framework.server import SwiccServer
from badsim_framework.tui.controller import BridgeController
from badsim_framework.tui.models import BridgeSnapshot
from badsim_framework.tui.screens import (
    DevicePickerScreen,
    KeysScreen,
    LoadCaptureScreen,
    ProxyTimeoutScreen,
    QuitPromptScreen,
    SaveCaptureScreen,
    SwsimConfigScreen,
)
from badsim_framework.tui.sink import TuiLoggingHandler
from badsim_framework.tui.theme import GITHUB_DARK, GITHUB_DARK_TERMINAL
from badsim_framework.tui.widgets import (
    ApduFlowPanel,
    ControlsPanel,
    ControlTab,
    EventLogPanel,
    FileTreePanel,
    InspectorPanel,
    MenuBar,
    MenuTitle,
    ProactivePanel,
    StatusBar,
)
from badsim_framework.tui.widgets.controls import APDU_PANEL_MIN_WIDTH, CONTROLS_MIN_WIDTH
from badsim_framework.tui.widgets.event_log import EVENT_LOG_MIN_HEIGHT, WORKSPACE_MIN_HEIGHT
from badsim_framework.tui.widgets.file_tree import APDU_LEFT_MIN_WIDTH, FILES_MIN_WIDTH
from badsim_framework.tui.widgets.inspector import APDU_TABLE_MIN_HEIGHT, INSPECTOR_MIN_HEIGHT
from badsim_framework.tui.widgets.proactive_tree import FILES_MIN_HEIGHT, PROACTIVE_MIN_HEIGHT


class _ApduArrived(Message):
    def __init__(self, record: ApduRecord) -> None:
        super().__init__()
        self.record = record


class _LogArrived(Message):
    def __init__(self, record: LogRecord) -> None:
        super().__init__()
        self.record = record


class _StateUpdated(Message):
    def __init__(self, snapshot: BridgeSnapshot) -> None:
        super().__init__()
        self.snapshot = snapshot


class _FilesNamed(Message):
    """The specifications' file names are in: every file in the tree is to say its name."""


#: How far each dragged border goes is the ``drag_minimum`` and ``drag_reserve`` of the
#: panels themselves (``widgets/border_drag.py``); the limits are imported from there and
#: re-exported here, for the tests and the callers that speak of the TUI's layout.

__all__ = [
    "APDU_LEFT_MIN_WIDTH",
    "APDU_PANEL_MIN_WIDTH",
    "APDU_TABLE_MIN_HEIGHT",
    "CONTROLS_MIN_WIDTH",
    "EVENT_LOG_MIN_HEIGHT",
    "FILES_MIN_HEIGHT",
    "FILES_MIN_WIDTH",
    "INSPECTOR_MIN_HEIGHT",
    "PROACTIVE_MIN_HEIGHT",
    "WORKSPACE_MIN_HEIGHT",
    "BridgeTuiApp",
    "run_tui",
]


class BridgeTuiApp(App[None]):
    """Textual terminal interface for monitoring and controlling the BadSIM console."""

    TITLE = "BadSIM Console"
    SUB_TITLE = "BadSIM ⇄ swSIM"
    CSS_PATH = "styles.tcss"

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("p", "ping", "Ping"),
        Binding("m", "cycle_mode", "Mode"),
        Binding("f", "focus_filter", "Filter"),
        Binding("s", "toggle_follow", "Follow"),
        Binding("o", "toggle_apdu_flow", "Flow"),
        Binding("i", "toggle_inspector", "Inspector"),
        Binding("e", "toggle_files", "Files"),
        Binding("x", "swap_workspace", "Swap"),
        Binding("l", "toggle_log", "Log"),
        Binding("ctrl+s", "save_capture", "Save"),
        Binding("ctrl+o", "load_capture", "Load"),
        # The footer shows its keys from the left and cuts what does not fit, so the clears
        # come last: in a terminal 130 columns wide, Save and `c` are still in view.
        Binding("c", "clear_records", "Clear"),
        Binding("C", "clear_log", "Clear log", key_display="Shift+C"),
        # Shown by no footer, like the tab keys: their buttons sit in the controls, always there.
        Binding("a", "sync_atr", "Sync ATR", show=False),
        Binding("t", "focus_atr", "ATR", show=False),
        Binding("r", "reconnect", "Reconnect", show=False),
        Binding("d", "show_devices", "Device", show=False),
        Binding("w", "swsim_config", "swSIM", show=False),
        Binding("P", "toggle_proactive", "Proactive", show=False, key_display="Shift+P"),
        Binding("question_mark", "shortcuts", "Keys", show=False),
        # Esc swaps the focus between the Controls panel and the bar's File menu, so the
        # keyboard alone walks into the menus (Enter opens, the arrows and Enter pick).
        Binding("escape", "toggle_menu_focus", "Menu", show=False),
        *(
            Binding(str(n), f"select_controls_tab({n})", f"Tab {n}", show=False)
            for n in range(1, 10)
        ),
    ]

    def __init__(
        self,
        config: BridgeConfig,
        *,
        ble_factory: Callable[..., ScanningBleLink] | None = None,
        server_factory: Callable[..., SwiccServer] | None = None,
        extra_control_tabs: Sequence[ControlTab] = (),
    ) -> None:
        super().__init__()
        self.config = config
        # GitHub Dark is the one scheme: the app wears it from the first frame, and the
        # widgets' colour names mean its colours on a terminal of any palette.
        self.register_theme(GITHUB_DARK)
        self.theme = GITHUB_DARK.name
        self.ansi_theme_dark = GITHUB_DARK_TERMINAL
        self._extra_control_tabs: tuple[ControlTab, ...] = tuple(extra_control_tabs)
        self._controls_on_left: bool = True
        self._saved_controls_width: Scalar | None = None
        self._app_thread_id: int | None = None
        self._log_handler: logging.Handler | None = None
        self._prev_pkg_propagate: bool | None = None
        self._prev_pkg_level: int = logging.NOTSET
        # The device list, while the runner wants a choice.
        self._picker: DevicePickerScreen | None = None
        self.controller = BridgeController(
            config,
            on_apdu=self._dispatch_apdu,
            on_log=self._dispatch_log,
            on_state=self._dispatch_state,
            ble_factory=ble_factory,
            server_factory=server_factory,
        )

    @property
    def controls_on_left(self) -> bool:
        """Whether Controls is currently positioned on the left side of the workspace."""
        return self._controls_on_left

    @property
    def available_themes(self) -> dict[str, Theme]:
        """The one theme there is: GitHub Dark, and no scheme to pick instead of it."""
        return {GITHUB_DARK.name: GITHUB_DARK}

    def get_theme(self, theme_name: str) -> Theme | None:
        """Any scheme asked of the themes answers GitHub Dark: it is the only one."""
        return GITHUB_DARK

    def get_system_commands(self, screen: Screen[object]) -> Iterable[SystemCommand]:
        """The system commands, save the theme's: the palette offers no scheme to pick."""
        for command in super().get_system_commands(screen):
            if command.callback != self.action_change_theme:
                yield command

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield MenuBar(self._menu_checks)
        with Horizontal(id="workspace"):
            yield ControlsPanel(id="controls-panel", extra_tabs=self._extra_control_tabs)
            yield ApduFlowPanel(id="apdu-panel")
        yield EventLogPanel(id="event-panel")
        yield StatusBar(id="status-bar")
        yield Footer()

    def on_mount(self) -> None:
        self._app_thread_id = threading.get_ident()
        self._configure_logging()
        snap = self.controller.snapshot()
        self.query_one("#status-bar", StatusBar).update_snapshot(snap)
        self.query_one("#controls-panel", ControlsPanel).update_snapshot(snap)
        # The menu titles take the focus now, and the app's auto-focus would give it to the
        # first one at startup: the controls keep it, as it was before the titles could.
        self.query_one("#controls-panel", ControlsPanel).focus_active_tab()
        self.controller.start()
        # The files' names are the specifications', which pySim reads while the screen comes
        # up; the tree is told when they are in — at once, where they already are.
        fileinfo.on_ready(self._files_named)

    def _files_named(self) -> None:
        """The specifications are in: the FILES tree says every file's name again.  It comes
        from the thread pySim was read on, or from this one."""
        self._post_threadsafe(_FilesNamed())

    async def on_unmount(self) -> None:
        self._restore_logging()
        await self.controller.stop()

    def _configure_logging(self) -> None:
        pkg_logger = logging.getLogger("badsim_framework")
        self._prev_pkg_propagate = pkg_logger.propagate
        self._prev_pkg_level = pkg_logger.level
        pkg_logger.propagate = False
        self._set_verbose_logging(self.config.verbose)

    def _set_verbose_logging(self, enabled: bool) -> None:
        """Move the package's log lines into the event log, or put them back to silence."""
        pkg_logger = logging.getLogger("badsim_framework")
        if self._log_handler is not None:
            pkg_logger.removeHandler(self._log_handler)
            self._log_handler = None
        if enabled:
            pkg_logger.setLevel(logging.DEBUG)
            handler: logging.Handler = TuiLoggingHandler(self.controller.sink)
            handler.setFormatter(logging.Formatter("%(message)s"))
            pkg_logger.addHandler(handler)
            self._log_handler = handler
        else:
            pkg_logger.setLevel(self._prev_pkg_level)
            self._log_handler = logging.NullHandler()
            pkg_logger.addHandler(self._log_handler)

    def _restore_logging(self) -> None:
        pkg_logger = logging.getLogger("badsim_framework")
        if self._log_handler is not None:
            pkg_logger.removeHandler(self._log_handler)
            self._log_handler = None
        if self._prev_pkg_propagate is not None:
            pkg_logger.propagate = self._prev_pkg_propagate
            self._prev_pkg_propagate = None

    # -- Thread-safe event dispatch from BridgeController ---------------------

    def _post_threadsafe(self, msg: Message) -> None:
        if not self.is_running:
            return
        if threading.get_ident() == self._app_thread_id:
            self.post_message(msg)
        else:
            with contextlib.suppress(RuntimeError):
                self.call_from_thread(self.post_message, msg)

    def _dispatch_apdu(self, record: ApduRecord) -> None:
        self._post_threadsafe(_ApduArrived(record))

    def _dispatch_log(self, record: LogRecord) -> None:
        self._post_threadsafe(_LogArrived(record))

    def _dispatch_state(self, snapshot: BridgeSnapshot) -> None:
        self._post_threadsafe(_StateUpdated(snapshot))

    # -- Message handlers -----------------------------------------------------

    @on(_ApduArrived)
    def _on_apdu_arrived(self, event: _ApduArrived) -> None:
        with contextlib.suppress(NoMatches):
            self.query_one("#apdu-panel", ApduFlowPanel).add_record(event.record)

    @on(_LogArrived)
    def _on_log_arrived(self, event: _LogArrived) -> None:
        with contextlib.suppress(NoMatches):
            self.query_one("#event-panel", EventLogPanel).append_record(event.record)

    @on(_FilesNamed)
    def _on_files_named(self, event: _FilesNamed) -> None:
        with contextlib.suppress(NoMatches):
            self.query_one("#apdu-panel", ApduFlowPanel).relabel_files()

    @on(_StateUpdated)
    def _on_state_updated(self, event: _StateUpdated) -> None:
        with contextlib.suppress(NoMatches):
            self.query_one("#status-bar", StatusBar).update_snapshot(event.snapshot)
            self.query_one("#controls-panel", ControlsPanel).update_snapshot(event.snapshot)
            # One of Save and Load sits in the APDU Flow toolbar; either is dead while
            # a `-o` capture streams and there is nothing left to save.
            self.query_one("#apdu-panel", ApduFlowPanel).set_capture_state(
                event.snapshot.capture_path is not None, event.snapshot.capture_packets
            )
        self._sync_device_list(event.snapshot)

    # -- The menu bar ---------------------------------------------------------

    def _menu_checks(self) -> dict[str, bool]:
        """What the menus' checkable rows show: the panes as they are, the bridge as it is."""
        snap = self.controller.snapshot()
        flow = self.query_one("#apdu-panel", ApduFlowPanel)
        return {
            "apdu_flow": not flow.has_class("-hidden"),
            "inspector": not self.query_one("#inspector-panel", InspectorPanel).has_class(
                "-hidden"
            ),
            "files": not self.query_one("#file-panel", FileTreePanel).has_class("-hidden"),
            "proactive": not self.query_one("#proactive-panel", ProactivePanel).has_class(
                "-hidden"
            ),
            "log": not self.query_one("#event-panel", EventLogPanel).has_class("-hidden"),
            "follow": flow.auto_scroll,
            "fallback": snap.fallback_passthrough,
            "sync_atr": snap.sync_atr,
            "verbose": snap.verbose,
        }

    @on(MenuBar.MenuSelected)
    async def _on_menu_selected(self, event: MenuBar.MenuSelected) -> None:
        await self.run_action(event.action)

    def _sync_device_list(self, snap: BridgeSnapshot) -> None:
        """The device list is up exactly while the runner wants a choice, and shows why."""
        picker = self._picker
        if snap.ble_choosing:
            if picker is None:
                picker = self._picker = DevicePickerScreen(
                    choose=self.controller.choose_device,
                    hide=self.controller.hide_devices,
                    rescan=self.controller.rescan_devices,
                    offline=self.controller.go_offline,
                )
                # Shown what it is about before it comes up: it reads on its first moment.
                picker.update_snapshot(snap)
                self.push_screen(picker)
            else:
                picker.update_snapshot(snap)
        elif picker is not None:
            # A modal screen keeps every key and click to itself: nothing comes up over the
            # list, so when it is to go it is always the screen on top.
            self._picker = None
            self.pop_screen()

    @on(ApduFlowPanel.ApduSelected)
    def _on_apdu_selected(self, event: ApduFlowPanel.ApduSelected) -> None:
        with contextlib.suppress(NoMatches):
            panel = self.query_one("#apdu-panel", ApduFlowPanel)
            record = event.record
            if record is None:
                entry = command = None
            else:
                # The file the exchange was on, and the command its FETCH delivered, where
                # it was on one and delivered one: the record's face carries each as a link.
                entry = panel.file_of(record.index)
                command = panel.command_of(record.index)
            self.query_one("#inspector-panel", InspectorPanel).show_record(record, entry, command)

    @on(FileTreePanel.FileSelected)
    def _on_file_selected(self, event: FileTreePanel.FileSelected) -> None:
        with contextlib.suppress(NoMatches):
            self.query_one("#inspector-panel", InspectorPanel).show_file(event.entry)

    @on(FileTreePanel.FileJumpRequested)
    def _on_file_jump(self, event: FileTreePanel.FileJumpRequested) -> None:
        """A file picked in the tree: the flow goes to the exchange that selected it."""
        self._jump_to_flow(event.entry.select_index)

    @on(ProactivePanel.CommandSelected)
    def _on_command_selected(self, event: ProactivePanel.CommandSelected) -> None:
        with contextlib.suppress(NoMatches):
            self.query_one("#inspector-panel", InspectorPanel).show_command(event.entry)

    @on(ProactivePanel.CommandJumpRequested)
    def _on_command_jump(self, event: ProactivePanel.CommandJumpRequested) -> None:
        """A command picked in the tree: the flow goes to the FETCH that delivered it last."""
        self._jump_to_flow(event.entry.fetches[-1].index)

    def _jump_to_flow(self, index: int) -> None:
        """Bring the flow's ``#index`` exchange under the table's cursor, or say why not."""
        panel = self.query_one("#apdu-panel", ApduFlowPanel)
        if panel.jump_to(index):
            return
        self.notify(
            f"Flow #{index} is not in the table (filtered out, or gone)",
            title="FILES",
            severity="warning",
            markup=False,
        )

    # -- The inspector's links: a number to its row, a record to its file or command ----

    def action_jump_to_flow(self, index: int) -> None:
        """A flow number clicked as a link: the flow's cursor goes to that exchange."""
        self._jump_to_flow(index)

    def action_reveal_file(self, index: int) -> None:
        """The record's FILE link: the FILES tree goes to the file the exchange was on."""
        with contextlib.suppress(NoMatches):
            panel = self.query_one("#apdu-panel", ApduFlowPanel)
            entry = panel.file_of(index)
            if entry is not None:
                panel.reveal_file(entry)

    def action_reveal_command(self, index: int) -> None:
        """The record's PROACTIVE COMMAND link: the PROACTIVE CMDS tree goes to the command the
        exchange's FETCH delivered."""
        with contextlib.suppress(NoMatches):
            panel = self.query_one("#apdu-panel", ApduFlowPanel)
            entry = panel.command_of(index)
            if entry is not None:
                panel.reveal_command(entry)

    @on(ApduFlowPanel.SaveCaptureRequested)
    @work
    async def _on_save_capture_requested(self) -> None:
        """The Save button in the APDU Flow toolbar opens the save dialog."""
        await self._save_capture_dialog()

    @on(ApduFlowPanel.LoadCaptureRequested)
    @work
    async def _on_load_capture_requested(self) -> None:
        """The Load button in the APDU Flow toolbar opens the load dialog."""
        await self._load_capture_dialog()

    @on(ControlsPanel.ModeRequested)
    async def _on_mode_requested(self, event: ControlsPanel.ModeRequested) -> None:
        await self.controller.set_mode(event.mode)

    @on(ControlsPanel.ActionRequested)
    async def _on_action_requested(self, event: ControlsPanel.ActionRequested) -> None:
        match event.action:
            case ControlsPanel.Action.PING:
                await self.controller.ping()
            case ControlsPanel.Action.SYNC_ATR:
                await self.controller.sync_atr()
            case ControlsPanel.Action.RECONNECT:
                self.controller.reconnect_ble()
            case ControlsPanel.Action.SHOW_DEVICES:
                self.controller.show_devices()
            case ControlsPanel.Action.SWSIM_CONFIG:
                self.action_swsim_config()
            case ControlsPanel.Action.TOGGLE_FALLBACK:
                self.controller.toggle_fallback_passthrough()
            case ControlsPanel.Action.PROACTIVE_CLEAR:
                await self._proactive("PROACTIVE clear", self.controller.proactive_clear())
            case ControlsPanel.Action.PROACTIVE_READ:
                await self._proactive("PROACTIVE TR", self.controller.proactive_read_tr())
            case ControlsPanel.Action.PROACTIVE_POLL:
                await self._proactive("PROACTIVE poll", self.controller.proactive_poll_toggle())

    @on(ControlsPanel.CardXferRequested)
    async def _on_card_xfer_requested(self, event: ControlsPanel.CardXferRequested) -> None:
        refused = await self.controller.send_card_xfer(event.raw_hex)
        if refused is not None:
            # The bridge could not take the command: it stays in the box, to be sent again.
            self.query_one("#controls-panel", ControlsPanel).restore_xfer(event.raw_hex)
            self.notify(refused, title="CARD_XFER", severity="warning", markup=False)

    @on(ControlsPanel.AtrRequested)
    async def _on_atr_requested(self, event: ControlsPanel.AtrRequested) -> None:
        refused = await self.controller.set_custom_atr(event.raw_hex)
        if refused is not None:
            # Not an ATR the device takes: it stays in the box, to be corrected.
            self.notify(refused, title="ATR", severity="warning", markup=False)

    @on(ControlsPanel.ProactiveArmRequested)
    async def _on_proactive_arm_requested(self, event: ControlsPanel.ProactiveArmRequested) -> None:
        await self._proactive("PROACTIVE arm", self.controller.proactive_arm(event.raw_hex))

    @on(ControlsPanel.BipRunRequested)
    async def _on_bip_run_requested(self, event: ControlsPanel.BipRunRequested) -> None:
        # One click of the BIP RUN panel, from its arming to the terminal's answer; the panel
        # takes no second click meanwhile, and says each step of it as it goes.
        controls = self.query_one("#controls-panel", ControlsPanel)
        controls.bip_busy(True)
        try:
            answered = await self.controller.bip_run(
                event.step, event.options, on_line=controls.bip_say
            )
            controls.bip_answered(answered)
        finally:
            controls.bip_busy(False)

    async def _proactive(self, title: str, op: Awaitable[str | None]) -> None:
        """Run one proactive control and say why it was not taken, on the screen too."""
        refused = await op
        if refused is not None:
            # What the device refused stays in the box (the arm) or is simply said here.
            self.notify(refused, title=title, severity="warning", markup=False)

    # -- Keybinding actions ---------------------------------------------------

    def _apdu_flow_visible(self) -> bool:
        return not self.query_one("#apdu-panel", ApduFlowPanel).has_class("-hidden")

    async def action_ping(self) -> None:
        await self.controller.ping()

    async def action_sync_atr(self) -> None:
        await self.controller.sync_atr()

    def action_toggle_fallback(self) -> None:
        self.controller.toggle_fallback_passthrough()

    async def action_toggle_sync_atr(self) -> None:
        await self.controller.toggle_sync_atr()

    def action_toggle_verbose(self) -> None:
        """The bridge's own debug logging, on the event log or not."""
        enabled = not self.config.verbose
        self.controller.set_verbose(enabled)
        self._set_verbose_logging(enabled)

    def action_focus_atr(self) -> None:
        self.query_one("#controls-panel", ControlsPanel).focus_atr()

    def action_select_controls_tab(self, index: int) -> None:
        self.query_one("#controls-panel", ControlsPanel).select_tab_index(index)

    async def action_cycle_mode(self) -> None:
        modes = BRIDGE_MODES
        idx = modes.index(self.controller.mode)
        await self.controller.set_mode(modes[(idx + 1) % len(modes)])

    def action_reconnect(self) -> None:
        self.controller.reconnect_ble()

    def action_show_devices(self) -> None:
        """List the devices in range, to choose the one the bridge links to."""
        self.controller.show_devices()

    def action_shortcuts(self) -> None:
        """Every action of the menus, with the key that runs it."""
        self.push_screen(KeysScreen())

    # -- The swSIM connection --------------------------------------------------

    @work
    async def action_swsim_config(self) -> None:
        """Open the swSIM dialog: the address a swSIM dials into, to listen on or not."""
        await self._swsim_config_dialog()

    async def _swsim_config_dialog(self) -> bool:
        """Run the swSIM dialog; returns True when the swICC server took the address."""
        snap = self.controller.snapshot()
        if snap.swsim_connected:
            summary = (
                f"swSIM connected from {snap.swsim_peer}; listening on "
                f"{snap.server_host}:{snap.server_port}."
            )
        elif snap.server_running:
            summary = (
                f"Listening on {snap.server_host}:{snap.server_port}; no swSIM on slot "
                f"{snap.slot} yet."
            )
        else:
            summary = f"Not listening — swSIM offline on {snap.server_host}:{snap.server_port}."
        if snap.swsim_error:
            summary += f" Last failure: {snap.swsim_error}"
        result = await self.push_screen(
            SwsimConfigScreen(
                summary=summary,
                host=snap.server_host,
                port=str(snap.server_port),
                apply=self.controller.configure_swsim,
            ),
            wait_for_dismiss=True,
        )
        if result is None:
            return False
        host, port, listen = result
        if listen:
            self.notify(f"swSIM: listening on {host}:{port}", title="swSIM", markup=False)
        else:
            self.notify(f"swSIM: nothing listens on {host}:{port}", title="swSIM", markup=False)
        return True

    @work
    async def action_proxy_timeout(self) -> None:
        """Set the BadSIM proxy wait timeout: how long the device waits for the proxy."""
        snap = self.controller.snapshot()
        if snap.timeout_ms is not None:
            summary = f"{snap.timeout_ms} ms is set; empty clears it."
        else:
            summary = "The device's own default is in effect; empty leaves it so."
        result = await self.push_screen(
            ProxyTimeoutScreen(
                summary=summary,
                value=str(snap.timeout_ms) if snap.timeout_ms is not None else "",
                apply=self.controller.set_timeout_ms,
            ),
            wait_for_dismiss=True,
        )
        if result is None:
            return
        ms = result.strip()
        if ms:
            self.notify(f"Proxy wait timeout: {ms} ms", title="Settings", markup=False)
        else:
            self.notify("Proxy wait timeout cleared", title="Settings", markup=False)

    def action_focus_filter(self) -> None:
        if self._apdu_flow_visible():
            self.query_one("#apdu-panel", ApduFlowPanel).focus_search()

    def action_toggle_menu_focus(self) -> None:
        """Swap the focus between the Controls panel and the bar's File menu, so every
        menu row is the keyboard's reach: Enter opens, the arrows walk, Enter picks, and
        Esc from the title (or a closed menu) hands the focus back to the controls."""
        if isinstance(self.focused, MenuTitle):
            self.query_one("#controls-panel", ControlsPanel).focus_active_tab()
        else:
            self.query_one(MenuBar).focus_first()

    def action_toggle_follow(self) -> None:
        if self._apdu_flow_visible():
            self.query_one("#apdu-panel", ApduFlowPanel).toggle_auto_scroll()

    def action_toggle_apdu_flow(self) -> None:
        """Show or hide APDU Flow (and its embedded inspector); Controls always stays visible."""
        apdu = self.query_one("#apdu-panel", ApduFlowPanel)
        controls = self.query_one("#controls-panel", ControlsPanel)
        hidden = apdu.toggle_class("-hidden").has_class("-hidden")
        if hidden:
            self._saved_controls_width = (
                controls.styles.width if controls.styles.inline.has_rule("width") else None
            )
            controls.styles.width = "1fr"
            if self.focused is not None and apdu in self.focused.ancestors_with_self:
                controls.focus_active_tab()
        else:
            controls.styles.width = self._saved_controls_width

    def action_toggle_inspector(self) -> None:
        """Toggle the embedded inspector only while APDU Flow is present."""
        if not self._apdu_flow_visible():
            return
        self.query_one("#inspector-panel", InspectorPanel).toggle_class("-hidden")

    def action_toggle_files(self) -> None:
        """Toggle the FILES pane only while APDU Flow is present."""
        if not self._apdu_flow_visible():
            return
        files = self.query_one("#file-panel", FileTreePanel)
        hidden = files.toggle_class("-hidden").has_class("-hidden")
        if hidden and self.focused is not None and files in self.focused.ancestors_with_self:
            # The pane that went away takes the focus with it: the table reads it instead.
            self.query_one("#apdu-table", DataTable).focus()
        self.query_one("#apdu-panel", ApduFlowPanel).sync_side_column()

    def action_toggle_proactive(self) -> None:
        """Toggle the PROACTIVE CMDS pane only while APDU Flow is present."""
        if not self._apdu_flow_visible():
            return
        proactive = self.query_one("#proactive-panel", ProactivePanel)
        hidden = proactive.toggle_class("-hidden").has_class("-hidden")
        if hidden and self.focused is not None and proactive in self.focused.ancestors_with_self:
            # The pane that went away takes the focus with it: the table reads it instead.
            self.query_one("#apdu-table", DataTable).focus()
        self.query_one("#apdu-panel", ApduFlowPanel).sync_side_column()

    def action_swap_workspace(self) -> None:
        """Swap Controls and APDU Flow between left and right sides of the workspace."""
        workspace = self.query_one("#workspace", Horizontal)
        controls = self.query_one("#controls-panel", ControlsPanel)
        apdu = self.query_one("#apdu-panel", ApduFlowPanel)
        self._controls_on_left = not self._controls_on_left
        # The seam crosses over with Controls: the inner border is the one that drags it.
        controls.drag_edges = frozenset({"right"} if self._controls_on_left else {"left"})
        if self._controls_on_left:
            workspace.move_child(controls, before=apdu)
        else:
            workspace.move_child(apdu, before=controls)

    def action_toggle_log(self) -> None:
        self.query_one("#event-panel", EventLogPanel).toggle_class("-hidden")

    def action_clear_records(self) -> None:
        # The session goes first: what leaves the table leaves a later save too.
        self.controller.clear_records()
        self.query_one("#apdu-panel", ApduFlowPanel).clear_records()

    def action_clear_log(self) -> None:
        self.controller.clear_log()
        self.query_one("#event-panel", EventLogPanel).clear_log()

    # -- Session capture / exit ------------------------------------------------

    @work
    async def action_save_capture(self) -> None:
        """Export the buffered session capture to a PCAPNG file chosen by the user."""
        await self._save_capture_dialog()

    async def _save_capture_dialog(self) -> bool:
        """Run the save dialog; returns True when the capture was written to disk."""
        if self.controller.capture.is_live:
            self.notify(
                f"Capture is already recording to {self.config.capture_path}",
                title="Session capture",
                markup=False,
            )
            return False
        path = await self.push_screen(
            SaveCaptureScreen(
                summary=self.controller.capture.summary(),
                path=self.controller.capture_save_path(),
                save=self.controller.save_capture,
            ),
            wait_for_dismiss=True,
        )
        if path is None:
            return False
        self.notify(f"Session capture saved to {path}", title="Session capture", markup=False)
        return True

    # -- Loading a saved capture ------------------------------------------------

    @work
    async def action_load_capture(self) -> None:
        """Read a saved PCAPNG capture into the session, to be analysed like live traffic."""
        await self._load_capture_dialog()

    async def _load_capture_dialog(self) -> bool:
        """Run the load dialog; returns True when the capture's exchanges were read in."""
        if self.controller.capture.is_live:
            self.notify(
                f"Capture is recording to {self.config.capture_path} — live traffic only",
                title="Load capture",
                markup=False,
            )
            return False
        result = await self.push_screen(
            LoadCaptureScreen(
                summary=(
                    "The file's exchanges land in the flow and the FILES tree, and are kept\n"
                    "as part of the session; whatever follows — live traffic among it —\n"
                    "comes after them."
                ),
                path=self.controller.capture_load_path(),
                load=self.controller.load_capture,
            ),
            wait_for_dismiss=True,
        )
        if result is None:
            return False
        path, loaded, skipped = result
        note = f"Loaded {loaded} APDUs from {path}"
        if skipped:
            note += f" ({skipped} packets passed over)"
        self.notify(note, title="Load capture", markup=False)
        return True

    # Overriding Textual's own action_quit is deliberate, so that Ctrl+Q (like `q`) offers to
    # save the session first.  It must be a worker: the dialogs are awaited.
    @work
    async def action_quit(self) -> None:  # type: ignore[override]
        """Offer to save unsaved session packets, then stop the bridge and exit."""
        if self.controller.capture.has_unsaved:
            choice = await self.push_screen(
                QuitPromptScreen(self.controller.capture.summary()),
                wait_for_dismiss=True,
            )
            if choice is None or (choice == "save" and not await self._save_capture_dialog()):
                return  # Cancelled: keep running.
        await self.controller.stop()
        self.exit()


def run_tui(config: BridgeConfig, **kwargs: Any) -> int:
    """Launch the Textual CUI/TUI app and return process exit code."""
    # Prevent standard logging from writing raw lines onto the Textual screen.
    logging.basicConfig(level=logging.CRITICAL + 1, handlers=[logging.NullHandler()])
    # pySim takes a moment to import: the files' names are read while the screen comes up.
    fileinfo.start_loading()
    app = BridgeTuiApp(config, **kwargs)
    app.run()
    return 0
