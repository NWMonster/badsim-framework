"""The bridge controls: full-height tabbed side panel with multi-row panes."""

from __future__ import annotations

import contextlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, ClassVar

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.css.query import NoMatches
from textual.events import Resize
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Button, ContentSwitcher, Input, Static

from badsim_framework import bip
from badsim_framework.apdu import fmt_hex, parse_apdu_hex
from badsim_framework.cat import decode_proactive_command
from badsim_framework.ccm_protocol import parse_atr_hex
from badsim_framework.config import BridgeMode
from badsim_framework.proactive import parse_proactive_hex
from badsim_framework.terminal_profile import (
    ProfileByte,
    decode_terminal_profile,
    summarize_terminal_profile,
)
from badsim_framework.tui.models import BridgeSnapshot, TerminalProfileCapture
from badsim_framework.tui.widgets.atr_scroller import AtrScroller
from badsim_framework.tui.widgets.bip_runner import BipRunner
from badsim_framework.tui.widgets.border_drag import DragBorder, Edge
from badsim_framework.tui.widgets.inspector import append_cat, append_classes
from badsim_framework.tui.widgets.pa_builder import PaBuilder
from badsim_framework.tui.widgets.vim_keys import VimScroll

#: How far the controls go when their inner border is dragged.  Dragged narrow they still
#: hold their tab rows and action groups; dragged wide they leave the APDU Flow panel room
#: for its toolbar and columns.
CONTROLS_MIN_WIDTH = 34
APDU_PANEL_MIN_WIDTH = 30

_MODE_BUTTONS: tuple[tuple[BridgeMode, str, str], ...] = (
    (BridgeMode.PROXY_PASSTHROUGH, "mode-proxy-pass", "PROXY+PASS"),
    (BridgeMode.PROXY, "mode-proxy", "PROXY"),
    (BridgeMode.DIRECT, "mode-direct", "DIRECT"),
)

#: Cells the packed rows fall back to before the panel's width is known (its stylesheet width,
#: frame and row padding deducted as in ``_repack_tabs``).
_TAB_ROW_BUDGET = 36


@dataclass(frozen=True, slots=True)
class ControlTab:
    """One functional page of the controls panel.

    Adding a tab takes one ``ControlTab`` entry: its ``id`` names the tab button
    (``#ctrl-tab-<id>``) and the pane inside the ``ContentSwitcher`` (``#ctrl-pane-<id>``),
    ``compose`` yields the pane's widgets, ``badge`` optionally appends a live indicator to
    the tab label, and ``update`` refreshes any pane widgets from a new ``BridgeSnapshot``.
    """

    id: str
    label: str
    compose: Callable[[], ComposeResult]
    badge: Callable[[BridgeSnapshot], Text | None] | None = None
    update: Callable[[ControlsPanel, BridgeSnapshot], None] | None = None

    @property
    def button_id(self) -> str:
        return f"ctrl-tab-{self.id}"

    @property
    def pane_id(self) -> str:
        return f"ctrl-pane-{self.id}"


def _estimated_tab_width(index: int, tab: ControlTab) -> int:
    """Estimated rendered width (in cells) of ``tab``'s button including its worst-case badge."""
    prefix = 2 if index <= 9 else 0  # e.g. "1 "
    # Button adds 2 cells of built-in line-pad (1 on each side).
    badge_allowance = 7 if tab.id == "proactive" else (2 if tab.badge is not None else 0)
    return prefix + len(tab.label) + badge_allowance + 2


def _pack_tab_rows(
    tabs: Sequence[ControlTab], budget: int = _TAB_ROW_BUDGET
) -> list[list[tuple[int, ControlTab]]]:
    """Group tabs into as few rows as fit in ``budget`` cells without clipping.

    A single tab wider than ``budget`` still gets its own row rather than being cut.
    """
    rows: list[list[tuple[int, ControlTab]]] = []
    current: list[tuple[int, ControlTab]] = []
    used = 0
    for index, tab in enumerate(tabs, start=1):
        width = _estimated_tab_width(index, tab)
        needed = width if not current else used + 1 + width
        if current and needed > budget:
            rows.append(current)
            current = [(index, tab)]
            used = width
        else:
            current.append((index, tab))
            used = needed
    if current:
        rows.append(current)
    return rows


def _packed_tab_ids(rows: list[list[tuple[int, ControlTab]]]) -> tuple[tuple[str, ...], ...]:
    """The ids a packed layout puts on each row: two packings that agree here agree on screen."""
    return tuple(tuple(tab.id for _index, tab in row) for row in rows)


def _compose_bridge() -> ComposeResult:
    yield Static("MODE", classes="ctrl-section-label")
    with Horizontal(classes="ctrl-row"):
        for _mode, btn_id, label in _MODE_BUTTONS:
            yield Button(label, id=btn_id, classes="ctrl-mode-btn")
    yield Static("FALLBACK & LINK", classes="ctrl-section-label")
    with Horizontal(classes="ctrl-row"):
        yield Button("FB:PASS", id="act-fallback", classes="ctrl-act-btn")
        yield Button("Ping", id="act-ping", classes="ctrl-act-btn")
        yield Button("Reconn", id="act-reconn", classes="ctrl-act-btn")
        yield Button("Device", id="act-device", classes="ctrl-act-btn")
    yield Static("swSIM LINK", classes="ctrl-section-label")
    with Horizontal(classes="ctrl-row"):
        yield Static("", id="swsim-state", classes="ctrl-hint")
        yield Button("swSIM…", id="act-swsim", classes="ctrl-act-btn")


def _render_swsim_state(snap: BridgeSnapshot) -> Text:
    """One line on the swSIM link: connected, waiting for one, or offline with the error."""
    t = Text()
    if snap.swsim_connected:
        t.append("● ", style="bold bright_green")
        t.append(snap.swsim_peer, style="white")
    elif snap.server_running:
        t.append("○ ", style="bold yellow")
        t.append(f"WAITING {snap.server_host}:{snap.server_port}", style="dim")
    else:
        t.append("○ ", style="bold red")
        t.append(f"OFFLINE {snap.server_host}:{snap.server_port}", style="dim")
        if snap.swsim_error:
            # Said here in short; the event log has it whole.
            t.append(f" — {snap.swsim_error}", style="bright_red")
    return t


def _update_bridge(panel: ControlsPanel, snap: BridgeSnapshot) -> None:
    for mode, btn_id, _label in _MODE_BUTTONS:
        btn = panel.query_one(f"#{btn_id}", Button)
        btn.set_class(snap.mode is mode, "-selected")
    fb_btn = panel.query_one("#act-fallback", Button)
    fb_btn.label = "FB:PASS" if snap.fallback_passthrough else "FB:OFF"
    fb_btn.set_class(snap.fallback_passthrough, "-selected")
    panel.query_one("#swsim-state", Static).update(_render_swsim_state(snap))


def _compose_atr() -> ComposeResult:
    yield Static("CURRENT ATR", classes="ctrl-section-label")
    yield Static("From the reader's last reset · click to copy", classes="ctrl-hint")
    yield AtrScroller(id="atr-current")
    yield Static("CUSTOM ATR", classes="ctrl-section-label")
    yield Static("Hex 2..33B from 3B; empty = none", classes="ctrl-hint")
    with Horizontal(classes="ctrl-row"):
        yield Input(placeholder="Custom ATR hex, empty = none", id="atr-input")
    with Horizontal(classes="ctrl-row"):
        yield Button("Set", id="act-atr-set", classes="ctrl-send-btn ctrl-fill-btn")
        yield Button("Sync ATR", id="act-atr", classes="ctrl-act-btn")


def _badge_atr(snap: BridgeSnapshot) -> Text | None:
    return Text("●", style="bold bright_cyan") if snap.custom_atr else None


def _update_atr(panel: ControlsPanel, snap: BridgeSnapshot) -> None:
    # The scroller holds the ATR the reader last sent; a click on it copies the hex.
    panel.query_one("#atr-current", AtrScroller).set_atr(snap.atr)
    # The box shows the custom ATR in effect, and is not rewritten while one is typed.
    shown = fmt_hex(snap.custom_atr)
    if shown != panel._shown_atr:
        panel._shown_atr = shown
        panel.query_one("#atr-input", Input).value = shown


def _compose_apdu() -> ComposeResult:
    yield Static("RAW CARD_XFER", classes="ctrl-section-label")
    yield Static("Sent straight to the real card", classes="ctrl-hint")
    with Horizontal(classes="ctrl-row"):
        yield Input(placeholder="CARD_XFER hex (00A4000C023F00)", id="xfer-input")
    with Horizontal(classes="ctrl-row"):
        yield Button("Send", id="act-xfer", classes="ctrl-send-btn ctrl-fill-btn")


#: What the decode pane says before the box holds something to read.
_PA_DECODE_EMPTY = "(nothing typed to read)"


def _compose_proactive() -> ComposeResult:
    yield Static("PROACTIVE HIJACK (CTRL_PA)", classes="ctrl-section-label")
    yield Static("Hex, 5..255 bytes — the device judges the command", classes="ctrl-hint")
    with Horizontal(classes="ctrl-row"):
        yield Input(placeholder="Proactive cmd hex", id="proactive-input")
        # One cell, with no line padding around what it says (the stylesheet parser will
        # not take ``line-pad: 0``, so it is said here).
        wipe = Button("×", id="act-pa-wipe", classes="ctrl-cell-btn -empty")
        wipe.styles.line_pad = 0
        yield wipe
    # What is typed, read the way the inspector reads a FETCH's answer: the ``D0``
    # container or the bare TLVs, whichever is in the box.  What the box loses focus with
    # — editing done, as it were — is what the pane reads, and the actions keep below it.
    pane = Vertical(id="pa-decode")
    pane.border_title = "DECODE"
    with pane, VerticalScroll(id="pa-decode-scroll"):
        yield Static(Text(_PA_DECODE_EMPTY, style="dim"), id="pa-decode-view")
    with Horizontal(classes="ctrl-row"):
        yield Button("Arm", id="act-pa-arm", classes="ctrl-send-btn ctrl-fill-btn")
        yield Button("Clear", id="act-pa-clear", classes="ctrl-act-btn")
    with Horizontal(classes="ctrl-row"):
        yield Button("Read TR", id="act-pa-read", classes="ctrl-act-btn")
        yield Button("POLL:?", id="act-pa-poll", classes="ctrl-act-btn")
    yield PaBuilder(id="pa-builder")
    yield BipRunner(id="bip-runner")


def _badge_proactive(snap: BridgeSnapshot) -> Text | None:
    armed = bool(snap.proactive_armed)
    poll = snap.proactive_poll is True
    if not armed and not poll:
        return None
    badge = Text()
    if armed:
        badge.append("●", style="bold bright_yellow")
    if poll:
        if armed:
            badge.append(" ")
        badge.append("POLL", style="bold bright_magenta")
    return badge


def _update_proactive(panel: ControlsPanel, snap: BridgeSnapshot) -> None:
    # The box shows the armed command, and is not rewritten while one is typed.
    shown_pa = fmt_hex(snap.proactive_armed)
    if shown_pa != panel._shown_pa:
        panel._shown_pa = shown_pa
        panel.query_one("#proactive-input", Input).value = shown_pa
        # What the box was rewritten to hold is what the pane reads.
        panel._refresh_proactive_decode()
    # The poll button shows what the device last answered, "?" until it has.
    poll_btn = panel.query_one("#act-pa-poll", Button)
    poll = snap.proactive_poll
    poll_label = "POLL:?" if poll is None else ("POLL:ON" if poll else "POLL:OFF")
    if str(poll_btn.label) != poll_label:
        poll_btn.label = poll_label
        poll_btn.refresh(layout=True)
    poll_btn.set_class(poll is True, "-selected")


_HIGHLIGHT_STYLES: dict[str, str] = {
    "cyan": "bold cyan",
    "green": "bold bright_green",
    "magenta": "bold bright_magenta",
    "yellow": "bold bright_yellow",
}


def _render_bit_strip(entry: ProfileByte) -> Text:
    """Visual 8-bit indicator ``[b8..b1]``: green for capabilities, yellow for RFU, dim for 0."""
    rfu = entry.rfu_mask
    t = Text("[", style="dim")
    for bit in range(8, 0, -1):
        bit_mask = 1 << (bit - 1)
        if entry.raw & bit_mask:
            t.append("●", style="bold bright_yellow" if (rfu & bit_mask) else "bold bright_green")
        else:
            t.append("·", style="dim")
    t.append("]", style="dim")
    return t


def _render_profile_empty() -> Text:
    t = Text()
    t.append("○ Not received yet\n", style="bold dim")
    t.append(
        "Waiting for TERMINAL PROFILE (INS 10) from the terminal (shows latest).",
        style="dim",
    )
    return t


def _render_profile_capture(capture: TerminalProfileCapture) -> Text:
    profile = decode_terminal_profile(capture.data)
    by_num = {entry.byte_num: entry for entry in profile.bytes}

    t = Text()
    t.append("● TERMINAL PROFILE", style="bold bright_green")
    t.append(f"  {profile.length}B", style="bold cyan")
    t.append(f" · {profile.feature_count} features", style="bright_green")
    if profile.rfu_count:
        t.append(f" · {profile.rfu_count} RFU", style="bold bright_yellow")
    if capture.count > 1:
        t.append(f" · Latest #{capture.count}", style="bold bright_magenta")
    t.append("\n")
    t.append(f"{capture.timestamp} · {capture.kind} · SW {capture.sw_hex}\n", style="dim")

    highlights = summarize_terminal_profile(profile)
    if highlights:
        t.append("SUMMARY  ", style="bold dim")
        for idx, h in enumerate(highlights):
            if idx:
                t.append(" · ", style="dim")
            t.append(f"{h.label} ", style="dim")
            t.append(h.value, style=_HIGHLIGHT_STYLES.get(h.tone, "bold cyan"))
        t.append("\n")

    # The classes are listed only once there is a bit set that could support one.
    if profile.bytes:
        append_classes(t, profile)

    t.append("BYTES    ", style="bold dim")
    if not capture.data:
        t.append("(no profile data)\n", style="dim")
    else:
        for idx, raw in enumerate(capture.data, start=1):
            if idx > 1:
                t.append(" ", style="dim")
            entry = by_num.get(idx)
            if raw == 0 or entry is None:
                style = "dim"
            elif entry.rfu_mask == raw:
                style = "bold bright_yellow"
            else:
                style = "bold cyan"
            t.append(f"{raw:02X}", style=style)
        t.append("\n")

    t.append("\n")

    if profile.length == 0:
        t.append("  (no profile data)", style="dim")
        return t
    if not profile.bytes:
        t.append("  (all zero bytes — no capabilities enabled)", style="dim")
        return t

    for entry_idx, entry in enumerate(profile.bytes):
        if entry_idx:
            t.append("\n")
        t.append(f"Byte {entry.byte_num:>2} ", style="bold cyan")
        t.append(f"({entry.raw:02X}) ", style="dim")
        t.append_text(_render_bit_strip(entry))
        t.append(f" {entry.category}\n", style="bold white")
        for item in entry.items:
            bit_style = "bright_yellow" if item.rfu else "green"
            name_style = "bright_yellow" if item.rfu else "white"
            t.append(f"  {item.bits:<5} ", style=bit_style)
            t.append(item.name, style=name_style)
            if item.formatted_value is not None:
                t.append(": ", style="dim")
                t.append(item.formatted_value, style="bold cyan")
            t.append("\n")
    return t


def _compose_profile() -> ComposeResult:
    # The scroll with the vim keys: `h` `j` `k` `l` scroll it as the arrow keys do, once it
    # has the focus.
    with VimScroll(id="tp-scroll"):
        yield Static(_render_profile_empty(), id="tp-view")


def _badge_profile(snap: BridgeSnapshot) -> Text | None:
    if snap.terminal_profile is None:
        return None
    return Text("●", style="bold bright_green")


def _update_profile(panel: ControlsPanel, snap: BridgeSnapshot) -> None:
    if snap.terminal_profile == panel._shown_tp:
        return
    panel._shown_tp = snap.terminal_profile
    view = panel.query_one("#tp-view", Static)
    if snap.terminal_profile is None:
        view.update(_render_profile_empty())
    else:
        view.update(_render_profile_capture(snap.terminal_profile))


#: Built-in functional tabs shown in the controls panel, in display (and shortcut) order.
DEFAULT_CONTROL_TABS: tuple[ControlTab, ...] = (
    ControlTab(id="bridge", label="Bridge", compose=_compose_bridge, update=_update_bridge),
    ControlTab(
        id="atr",
        label="ATR",
        compose=_compose_atr,
        badge=_badge_atr,
        update=_update_atr,
    ),
    ControlTab(id="apdu", label="APDU", compose=_compose_apdu),
    ControlTab(
        id="proactive",
        label="Proactive",
        compose=_compose_proactive,
        badge=_badge_proactive,
        update=_update_proactive,
    ),
    ControlTab(
        id="profile",
        label="Profile",
        compose=_compose_profile,
        badge=_badge_profile,
        update=_update_profile,
    ),
)


class ControlsPanel(DragBorder, Vertical):
    """Always-present tabbed controls side panel with multi-row panes and pinned capture."""

    #: The inner border is the seam with APDU Flow: on its right while Controls is the
    #: left panel, on its left once the app has swapped them (`x`).
    drag_edges: frozenset[Edge] = frozenset({"right"})
    drag_minimum = CONTROLS_MIN_WIDTH
    drag_reserve = APDU_PANEL_MIN_WIDTH

    class Action(StrEnum):
        """What a control button asks the app to do."""

        PING = "ping"
        SYNC_ATR = "sync_atr"
        RECONNECT = "reconnect"
        SHOW_DEVICES = "show_devices"
        SWSIM_CONFIG = "swsim_config"
        TOGGLE_FALLBACK = "toggle_fallback"
        PROACTIVE_CLEAR = "proactive_clear"
        PROACTIVE_READ = "proactive_read"
        PROACTIVE_POLL = "proactive_poll"

    class ModeRequested(Message):
        def __init__(self, mode: BridgeMode) -> None:
            super().__init__()
            self.mode = mode

    class ActionRequested(Message):
        def __init__(self, action: ControlsPanel.Action) -> None:
            super().__init__()
            self.action = action

    class CardXferRequested(Message):
        def __init__(self, raw_hex: str) -> None:
            super().__init__()
            self.raw_hex = raw_hex

    class AtrRequested(Message):
        def __init__(self, raw_hex: str) -> None:
            super().__init__()
            self.raw_hex = raw_hex

    class ProactiveArmRequested(Message):
        def __init__(self, raw_hex: str) -> None:
            super().__init__()
            self.raw_hex = raw_hex

    class BipRunRequested(Message):
        """A button of the BIP RUN panel was pressed: ``step`` is the command to run, and
        ``options`` what the panel's boxes hold, the proactive box's hex among them for ``arm``."""

        def __init__(self, step: str, options: dict[str, str]) -> None:
            super().__init__()
            self.step = step
            self.options = options

    class TabChanged(Message):
        """Posted when the user or a shortcut switches the active controls tab."""

        def __init__(self, tab_id: str) -> None:
            super().__init__()
            self.tab_id = tab_id

    #: The custom ATR the ATR box shows; rewritten only once the configured one is another.
    _shown_atr: str = ""

    #: The proactive command the box shows; rewritten only once the armed one is another.
    _shown_pa: str = ""

    #: The latest TERMINAL PROFILE rendered in the Profile tab; None until one arrives.
    _shown_tp: TerminalProfileCapture | None = None

    #: Button id of each action button.
    _ACTION_BUTTONS: ClassVar[dict[str, Action]] = {
        "act-ping": Action.PING,
        "act-atr": Action.SYNC_ATR,
        "act-reconn": Action.RECONNECT,
        "act-device": Action.SHOW_DEVICES,
        "act-swsim": Action.SWSIM_CONFIG,
        "act-fallback": Action.TOGGLE_FALLBACK,
        "act-pa-clear": Action.PROACTIVE_CLEAR,
        "act-pa-read": Action.PROACTIVE_READ,
        "act-pa-poll": Action.PROACTIVE_POLL,
    }

    def __init__(
        self,
        *,
        tabs: Sequence[ControlTab] | None = None,
        extra_tabs: Sequence[ControlTab] = (),
        initial_tab: str | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        resolved = tuple(DEFAULT_CONTROL_TABS if tabs is None else tabs) + tuple(extra_tabs)
        if not resolved:
            raise ValueError("ControlsPanel requires at least one ControlTab")
        by_id: dict[str, ControlTab] = {}
        for tab in resolved:
            if tab.id in by_id:
                raise ValueError(f"Duplicate controls tab id: {tab.id!r}")
            by_id[tab.id] = tab
        self._tabs: tuple[ControlTab, ...] = resolved
        self._tab_by_id: dict[str, ControlTab] = by_id
        self._tab_by_button: dict[str, str] = {tab.button_id: tab.id for tab in resolved}
        self._tab_labels: dict[str, Text] = {}
        #: Cells a tab row may take, from the panel's size; the stylesheet guess until mounted.
        self._tab_budget: int = _TAB_ROW_BUDGET
        #: The tab ids as they sit in the rows now: a new budget that packs the very same
        #: rows is no reason to rebuild the DOM at all (a percent width finds its real
        #: budget one layout after the guess, and startup has no business remaking buttons).
        self._tab_row_ids: tuple[tuple[str, ...], ...] = _packed_tab_ids(
            _pack_tab_rows(self._tabs, self._tab_budget)
        )
        #: A focus the active tab's button owes: asked for while the rows were being rebuilt
        #: (the buttons are then absent for a few awaited beats) and paid once they are back.
        self._focus_pending: bool = False
        if initial_tab is not None and initial_tab not in by_id:
            raise ValueError(f"Unknown initial controls tab: {initial_tab!r}")
        self._active_tab: str = initial_tab or resolved[0].id

    @property
    def active_tab(self) -> str:
        """Id of the tab currently shown."""
        return self._active_tab

    @property
    def tab_ids(self) -> tuple[str, ...]:
        """Ids of the registered tabs, in display order."""
        return tuple(tab.id for tab in self._tabs)

    def compose(self) -> ComposeResult:
        with Vertical(id="ctrl-tabs"):
            yield from self._compose_tab_rows()
        with ContentSwitcher(id="ctrl-pages", initial=self._tab_by_id[self._active_tab].pane_id):
            for tab in self._tabs:
                with Vertical(id=tab.pane_id, classes="ctrl-pane"):
                    yield from tab.compose()

    def _compose_tab_rows(self) -> ComposeResult:
        for row in _pack_tab_rows(self._tabs, self._tab_budget):
            with Horizontal(classes="ctrl-tab-row"):
                for index, tab in row:
                    cls = "ctrl-tab-btn -selected" if tab.id == self._active_tab else "ctrl-tab-btn"
                    # The cached label (a badge it may carry) when there is one: what the
                    # buttons showed stays what the rebuilt ones show.
                    label = self._tab_labels.get(tab.id) or self._render_tab_label(index, tab, None)
                    yield Button(label, id=tab.button_id, classes=cls)

    def on_mount(self) -> None:
        self.border_title = "CONTROLS"
        # The box losing focus is editing done, and the decode pane reads then; Blur does
        # not bubble, so the screen's focused widget is what is watched for it.
        self.watch(self.screen, "focused", self._on_screen_focus_moved, init=False)

    async def _on_resize(self, event: Resize) -> None:
        # Only the panel's own size matters, not its container's; a not-yet-laid-out panel
        # is no reason to scatter the tabs.
        if event.size.width > 0:
            await self._repack_tabs(event.size.width)

    async def _repack_tabs(self, panel_width: int) -> None:
        """Lay the tab buttons out again, in as few rows as the panel is now wide for."""
        # What a row can hold: the panel's content width (its size less its frame), less
        # the rows' side padding (the stylesheet's ``0 1``).
        budget = max(1, panel_width - self.gutter.width - 2)
        rows = _pack_tab_rows(self._tabs, budget)
        row_ids = _packed_tab_ids(rows)
        # Rows that pack the same are rows that look the same: the DOM keeps as it is.
        if row_ids == self._tab_row_ids:
            self._tab_budget = budget
            return
        self._tab_budget = budget
        self._tab_row_ids = row_ids
        tabs = self.query_one("#ctrl-tabs", Vertical)
        focused = self.app.focused
        refocus = focused is not None and tabs in focused.ancestors_with_self
        # The rows go and come back rebuilt: the removal is waited out, or the buttons
        # mounted onto it would share the ids of the ones still being taken away.  While
        # they are away the awaits let other messages run — the button-reading methods
        # below find none, and a focus asked for in that gap is paid here, once they are
        # back.
        await tabs.remove_children(".ctrl-tab-row")
        await tabs.mount_compose(self._compose_tab_rows())
        if refocus or self._focus_pending:
            # Focus was on one of the rows' buttons: it lands on the active tab's new one.
            self._focus_pending = False
            self.focus_active_tab()

    def select_tab(self, tab_id: str) -> bool:
        """Activate ``tab_id``; returns ``False`` if no tab has that id."""
        tab = self._tab_by_id.get(tab_id)
        if tab is None:
            return False
        changed = tab_id != self._active_tab
        self._active_tab = tab_id
        if self.is_mounted:
            self.query_one("#ctrl-pages", ContentSwitcher).current = tab.pane_id
            for candidate in self._tabs:
                # A rebuild has the buttons away; the new ones read _active_tab.
                with contextlib.suppress(NoMatches):
                    self.query_one(f"#{candidate.button_id}", Button).set_class(
                        candidate.id == tab_id, "-selected"
                    )
        if changed:
            self.post_message(self.TabChanged(tab_id))
        return True

    def select_tab_index(self, index: int) -> bool:
        """Activate the 1-based ``index``-th tab; returns ``False`` when out of range."""
        if not 1 <= index <= len(self._tabs):
            return False
        return self.select_tab(self._tabs[index - 1].id)

    def focus_active_tab(self) -> None:
        """Move focus onto the active tab button (e.g. when APDU Flow is hidden)."""
        tab = self._tab_by_id[self._active_tab]
        try:
            self.query_one(f"#{tab.button_id}", Button).focus()
        except NoMatches:
            # A rebuild has the buttons away: the rebuilt active button is focused at the
            # rebuild's end, where the rows are whole again.
            self._focus_pending = True

    def update_snapshot(self, snap: BridgeSnapshot) -> None:
        for index, tab in enumerate(self._tabs, start=1):
            if tab.badge is not None:
                rendered = self._render_tab_label(index, tab, snap)
                prev = self._tab_labels.get(tab.id)
                if prev is None or prev.plain != rendered.plain or prev.spans != rendered.spans:
                    needs_layout = prev is None or len(prev.plain) != len(rendered.plain)
                    self._tab_labels[tab.id] = rendered
                    try:
                        tab_btn = self.query_one(f"#{tab.button_id}", Button)
                    except NoMatches:
                        pass  # a rebuild has the buttons away; the new one takes the cached label
                    else:
                        tab_btn.label = rendered
                        if needs_layout:
                            tab_btn.refresh(layout=True)
            if tab.update is not None:
                tab.update(self, snap)

    def focus_atr(self) -> None:
        self.select_tab("atr")
        self.query_one("#atr-input", Input).focus()

    @staticmethod
    def _render_tab_label(index: int, tab: ControlTab, snap: BridgeSnapshot | None) -> Text:
        label = Text()
        if index <= 9:
            label.append(f"{index} ", style="dim")
        label.append(tab.label)
        if snap is not None and tab.badge is not None:
            badge = tab.badge(snap)
            if badge is not None:
                label.append(" ")
                label.append_text(badge)
        return label

    @on(Button.Pressed, ".ctrl-tab-btn")
    def _on_tab_btn(self, event: Button.Pressed) -> None:
        tab_id = self._tab_by_button.get(event.button.id or "")
        if tab_id is not None:
            self.select_tab(tab_id)

    @on(Button.Pressed, ".ctrl-mode-btn")
    def _on_mode_btn(self, event: Button.Pressed) -> None:
        btn_id = event.button.id or ""
        for mode, expected_id, _label in _MODE_BUTTONS:
            if btn_id == expected_id:
                self.post_message(self.ModeRequested(mode))
                break

    @on(Button.Pressed, ".ctrl-act-btn")
    def _on_act_btn(self, event: Button.Pressed) -> None:
        action = self._ACTION_BUTTONS.get(event.button.id or "")
        if action is not None:
            self.post_message(self.ActionRequested(action))

    @on(Button.Pressed, "#act-xfer")
    def _on_xfer_btn(self) -> None:
        self._submit_xfer()

    @on(Input.Submitted, "#xfer-input")
    def _on_xfer_submit(self) -> None:
        self._submit_xfer()

    def _submit_xfer(self) -> None:
        inp = self.query_one("#xfer-input", Input)
        raw = inp.value.strip()
        if not raw:
            return
        try:
            parse_apdu_hex(raw)
        except ValueError as exc:
            # The text stays to be corrected; what is wrong with it is said on the screen.
            self.notify(str(exc), title="CARD_XFER", severity="error", markup=False)
            return
        inp.value = ""
        self.post_message(self.CardXferRequested(raw))

    def restore_xfer(self, raw_hex: str) -> None:
        """Put a command the bridge could not send back into the box, to be sent again."""
        self.query_one("#xfer-input", Input).value = raw_hex

    @on(Button.Pressed, "#act-atr-set")
    def _on_atr_btn(self) -> None:
        self._submit_atr()

    @on(Input.Submitted, "#atr-input")
    def _on_atr_submit(self) -> None:
        self._submit_atr()

    def _submit_atr(self) -> None:
        raw = self.query_one("#atr-input", Input).value.strip()
        try:
            parse_atr_hex(raw)
        except ValueError as exc:
            # The text stays to be corrected; what is wrong with it is said on the screen.
            self.notify(str(exc), title="ATR", severity="error", markup=False)
            return
        # Empty text clears the custom ATR, so the box is not emptied here: it comes to
        # show the ATR in effect once the bridge has taken this one.
        self.post_message(self.AtrRequested(raw))

    @on(Button.Pressed, "#act-pa-arm")
    def _on_pa_btn(self) -> None:
        self._submit_proactive()

    @on(Button.Pressed, "#act-pa-wipe")
    def _on_pa_wipe(self) -> None:
        # The box alone: what is typed goes, and the armed command stays as it is.
        self.query_one("#proactive-input", Input).value = ""
        self._refresh_proactive_decode()

    def _on_screen_focus_moved(self, was_focused: Widget | None, focused: Widget | None) -> None:
        # Editing is done when the box loses focus: what it then holds is what the pane
        # reads.  (Blur does not bubble, so the screen's focus is what is watched.)
        if was_focused is not None and was_focused.id == "proactive-input":
            self._refresh_proactive_decode()

    def _refresh_proactive_decode(self) -> None:
        """Read the box's hex as the inspector reads a FETCH's answer, into the pane."""
        view = self.query_one("#pa-decode-view", Static)
        # The pane does not wrap what it read: a line runs on, and scrolls sideways.
        t = Text(no_wrap=True)
        raw = self.query_one("#proactive-input", Input).value.strip()
        if not raw:
            t.append(_PA_DECODE_EMPTY, style="dim")
            view.update(t)
            return
        try:
            cmd = parse_proactive_hex(raw)
        except ValueError as exc:
            # What is wrong with the hex is said in the pane, and the text stays to be fixed.
            t.append(str(exc), style="bright_red")
            view.update(t)
            return
        append_cat(t, "PROACTIVE COMMAND", decode_proactive_command(cmd))
        if not t.plain.strip():
            t.append("(pySim is not installed — the hex alone stands)", style="dim")
        view.update(t)

    @on(PaBuilder.Generated)
    def _on_pa_generated(self, event: PaBuilder.Generated) -> None:
        # What was built goes into the box and under the DECODE pane's eye, and the box
        # comes into view; arming it stays the Arm button's to do.
        box = self.query_one("#proactive-input", Input)
        box.value = event.raw_hex
        self._refresh_proactive_decode()
        box.scroll_visible(animate=False)

    @on(Input.Changed, "#proactive-input")
    def _on_pa_changed(self) -> None:
        # The × only glows while there is something in the box to wipe; what is set
        # here also covers the armed command the box is rewritten with.
        empty = not self.query_one("#proactive-input", Input).value.strip()
        self.query_one("#act-pa-wipe", Button).set_class(empty, "-empty")

    @on(Input.Submitted, "#proactive-input")
    def _on_pa_submit(self) -> None:
        self._submit_proactive()

    @on(BipRunner.StepRequested)
    def _on_bip_step(self, event: BipRunner.StepRequested) -> None:
        # The device is the app's to drive, as with the arm; the proactive box's hex goes along
        # for the step that arms it as it is.
        box = self.query_one("#proactive-input", Input).value
        self.post_message(self.BipRunRequested(event.step, {**event.options, "box": box}))

    def bip_busy(self, on: bool) -> None:
        """A click of the BIP RUN panel is running, or has ended: its buttons wait, or do not."""
        self.query_one("#bip-runner", BipRunner).busy(on)

    def bip_say(self, line: bip.Line) -> None:
        """A line of the BIP RUN list, as the click that is running says it."""
        self.query_one("#bip-runner", BipRunner).say(line)

    def bip_answered(self, answer: bip.Answer | None) -> None:
        """A click of the BIP RUN panel ended with the terminal's ``answer``, or with none."""
        self.query_one("#bip-runner", BipRunner).answered(answer)

    def _submit_proactive(self) -> None:
        raw = self.query_one("#proactive-input", Input).value.strip()
        try:
            parse_proactive_hex(raw)
        except ValueError as exc:
            # The text stays to be corrected; what is wrong with it is said on the screen.
            self.notify(str(exc), title="PROACTIVE", severity="error", markup=False)
            return
        # The box comes to show the armed command with the next state, once the device
        # has taken it; what it refuses stays in it.
        self.post_message(self.ProactiveArmRequested(raw))
