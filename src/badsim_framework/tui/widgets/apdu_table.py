"""Interactive filterable APDU traffic table panel."""

from __future__ import annotations

from collections import deque
from functools import cached_property
from typing import Any, ClassVar

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Horizontal, Vertical
from textual.coordinate import Coordinate
from textual.events import Click, MouseScrollDown, MouseScrollUp
from textual.message import Message
from textual.timer import Timer
from textual.widgets import Button, DataTable, Input

from badsim_framework.apdu import fmt_hex
from badsim_framework.apdu_fs import FileEntry
from badsim_framework.events import ApduRecord, Peer
from badsim_framework.fetch_log import FetchedCommand
from badsim_framework.tui.theme import KIND_STYLES, SW_STYLES
from badsim_framework.tui.widgets.border_drag import DragBorder, Edge
from badsim_framework.tui.widgets.file_tree import (
    APDU_LEFT_MIN_WIDTH,
    FILES_MIN_WIDTH,
    FileTreePanel,
)
from badsim_framework.tui.widgets.inspector import InspectorPanel
from badsim_framework.tui.widgets.proactive_tree import ProactivePanel
from badsim_framework.tui.widgets.vim_keys import take_key

MAX_APDU_RECORDS = 5000

#: Cells given to the payload preview, so that it cannot push the Info column, which says
#: what came of the exchange, out of view.  A longer preview ends in an ellipsis.
PAYLOAD_WIDTH = 24

#: Seconds of quiet in the search box before the table is searched, as on the web page.
SEARCH_DELAY = 0.15

_FILTER_BUTTONS: tuple[tuple[str, str], ...] = (
    ("ALL", "filter-all"),
    ("PROXY", "filter-proxy"),
    ("PASS", "filter-pass"),
    ("DIRECT", "filter-direct"),
)

#: Short names of the peers in the table's ``Flow`` column.
_PEER_SHORT: dict[Peer, str] = {
    Peer.READER: "Reader",
    Peer.SWSIM: "swSIM",
    Peer.REAL_CARD: "Real",
    Peer.CARD: "Card",
    Peer.TUI: "TUI",
}


def _compact_flow(rec: ApduRecord) -> str:
    """Direction as a short glyph, e.g. ``⇄swSIM`` for reader traffic, ``TUI⇄R`` for the TUI's."""
    if rec.source is Peer.READER:
        return f"⇄{_PEER_SHORT[rec.target]}"
    return f"{_PEER_SHORT[rec.source]}⇄{_PEER_SHORT[rec.target][0]}"


def _preview_payload(cmd_data: bytes, resp_data: bytes) -> Text:
    """Build a concise single-line preview of cmd/resp payload bytes."""
    t = Text(no_wrap=True, overflow="ellipsis")
    if cmd_data:
        hex_str = fmt_hex(cmd_data[:8])
        if len(cmd_data) > 8:
            hex_str += f" …({len(cmd_data)}B)"
        t.append("→ ", style="cyan")
        t.append(hex_str, style="cyan")
    if resp_data:
        if cmd_data:
            t.append("  ", style="dim")
        hex_str = fmt_hex(resp_data[:8])
        if len(resp_data) > 8:
            hex_str += f" …({len(resp_data)}B)"
        t.append("← ", style="green")
        t.append(hex_str, style="white")
    if not cmd_data and not resp_data:
        t.append("—", style="dim")
    return t


class TrafficTable(DataTable[Text]):  # every cell of it is a Text, with its style
    """The table of exchanges; it says when the user moves about in it.

    Following the newest row is the panel's business.  The table only reports a move made
    by hand (keys, a click, the mouse wheel), once the move is done.  Textual calls the
    ``_on_*`` handlers of every class in the hierarchy, so the ones here do nothing by
    themselves: the cursor and the scrolling are left to ``DataTable`` and ``Widget``.
    """

    class UserMoved(Message):
        """Posted once a move made by hand is done: the cursor or the view is elsewhere."""

    # The vim keys, as the arrow keys, while the table has the focus: `h` `j` `k` `l` for
    # `←` `↓` `↑` `→`.  `j` and `k` are the arrows' own actions, so the following of the newest
    # row hears of these moves as of those.  `h` and `l` scroll, through the two below: a table
    # with nothing to scroll sideways takes its `l` still, rather than pass it on.
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("h", "vim_left", "Left", show=False),
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("l", "vim_right", "Right", show=False),
    ]

    def action_vim_left(self) -> None:
        take_key(self.action_cursor_left)

    def action_vim_right(self) -> None:
        take_key(self.action_cursor_right)

    def _report_move(self) -> None:
        # Deferred: the handlers of the base classes, which make the move, run after these.
        self.call_after_refresh(self.post_message, self.UserMoved())

    def action_cursor_up(self) -> None:
        super().action_cursor_up()
        self._report_move()

    def action_cursor_down(self) -> None:
        super().action_cursor_down()
        self._report_move()

    def action_page_up(self) -> None:
        super().action_page_up()
        self._report_move()

    def action_page_down(self) -> None:
        super().action_page_down()
        self._report_move()

    def action_scroll_top(self) -> None:
        super().action_scroll_top()
        self._report_move()

    def action_scroll_bottom(self) -> None:
        super().action_scroll_bottom()
        self._report_move()

    async def _on_click(self, event: Click) -> None:
        if event.style.meta.get("row", -1) >= 0:  # a click on a cell moves the cursor there
            self._report_move()

    def _on_mouse_scroll_up(self, event: MouseScrollUp) -> None:
        self._report_move()

    def _on_mouse_scroll_down(self, event: MouseScrollDown) -> None:
        self._report_move()


class SideColumn(DragBorder, Vertical):
    """The column beside the flow's own: the FILES tree above, the proactive commands below.

    Its left border is the seam the column is widened and narrowed by, as the FILES pane's own
    was while the pane stood there alone; the column's height is the flow's body's.
    """

    drag_edges: frozenset[Edge] = frozenset({"left"})
    drag_minimum = FILES_MIN_WIDTH
    drag_reserve = APDU_LEFT_MIN_WIDTH


class ApduFlowPanel(Vertical):
    """Main APDU stream view with mode pills, live search, and auto-scroll."""

    class ApduSelected(Message):
        """Posted when the user highlights or selects an APDU row."""

        def __init__(self, record: ApduRecord | None) -> None:
            super().__init__()
            self.record = record

    class SaveCaptureRequested(Message):
        """Posted when the toolbar's Save button asks for the session capture on disk."""

    class LoadCaptureRequested(Message):
        """Posted when the toolbar's Load button asks for a saved capture to be read in."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._records: deque[ApduRecord] = deque(maxlen=MAX_APDU_RECORDS)
        self._by_key: dict[str, ApduRecord] = {}
        self._in_table: set[str] = set()  # the records that have their row in the table
        self._highlighted: ApduRecord | None = None  # the record under the cursor
        self._kind_filter: str = "ALL"
        self._query: str = ""
        self._auto_scroll: bool = True
        self._search_timer: Timer | None = None

    @cached_property
    def _table(self) -> TrafficTable:
        """The table widget, looked up once: the panel's own, there from the start."""
        return self.query_one("#apdu-table", TrafficTable)

    @cached_property
    def _files(self) -> FileTreePanel:
        """The FILES pane, looked up once: the panel's own, there from the start."""
        return self.query_one("#file-panel", FileTreePanel)

    @cached_property
    def _proactive(self) -> ProactivePanel:
        """The PROACTIVE CMDS pane, looked up once: under the FILES pane from the start."""
        return self.query_one("#proactive-panel", ProactivePanel)

    @property
    def auto_scroll(self) -> bool:
        return self._auto_scroll

    def compose(self) -> ComposeResult:
        with Horizontal(id="apdu-toolbar"):
            for label, btn_id in _FILTER_BUTTONS:
                cls = "filter-btn -selected" if label == "ALL" else "filter-btn"
                yield Button(label, id=btn_id, classes=cls)
            yield Input(
                placeholder="Filter cmd / hex / SW…",
                id="apdu-search",
            )
            yield Button("Follow: ON", id="btn-follow", classes="toolbar-toggle -on")
            # One of Save and Load sits here, on the capture's emptiness: Save while it
            # has packets to save, Load while it has none — empty at the start.
            yield Button("Save", id="act-save", classes="toolbar-toggle -hidden")
            yield Button("Load", id="act-load", classes="toolbar-toggle")
        with Horizontal(id="apdu-main"):
            with Vertical(id="apdu-left"):
                yield TrafficTable(id="apdu-table", cursor_type="row", zebra_stripes=True)
                yield InspectorPanel(id="inspector-panel")
            with SideColumn(id="apdu-side"):
                yield FileTreePanel(id="file-panel")
                yield ProactivePanel(id="proactive-panel")

    def on_mount(self) -> None:
        self.border_title = "APDU FLOW"
        table = self._table
        table.add_columns("#", "Time", "Mode", "Flow", "Command", "Header", "SW")
        table.add_column("Payload", width=PAYLOAD_WIDTH)
        table.add_column("Info")

    def add_record(self, record: ApduRecord) -> None:
        if len(self._records) == self._records.maxlen:
            self._forget_oldest()
        self._records.append(record)
        self._by_key[str(record.index)] = record
        # The FILES tree grows with the exchange too, and the FETCHes are filed as they come.
        self._files.apply_record(record)
        self._proactive.apply_record(record)

        if record.matches_filter(self._kind_filter, self._query):
            self._append_row(record)
            self._follow_newest()

    def _append_row(self, record: ApduRecord) -> None:
        key = str(record.index)
        mode_text = Text(record.kind, style=KIND_STYLES.get(record.kind, "white"))
        sw_style = SW_STYLES.get(record.sw_severity, "white")
        sw_text = Text(record.sw_hex, style=sw_style)
        info = record.sw_desc
        if record.note:
            info = f"{info} · {record.note}"

        self._table.add_row(
            Text(str(record.index), style="dim"),
            Text(record.timestamp, style="dim"),
            mode_text,
            Text(_compact_flow(record), style="bright_blue"),
            Text(record.cmd_name, style="bold white"),
            Text(record.hdr_hex, style="cyan"),
            sw_text,
            _preview_payload(record.cmd_data, record.resp_data),
            Text(info, style="dim" if record.sw_severity == "ok" else sw_style),
            key=key,
        )
        self._in_table.add(key)

    def _follow_newest(self) -> None:
        """With the newest rows followed, the cursor goes to the newest one; the view follows."""
        if self._auto_scroll and self._table.row_count:
            self._table.move_cursor(row=self._table.row_count - 1, animate=False)

    def _forget_oldest(self) -> None:
        """Make room for one more record: the oldest one goes, and its row with it."""
        table = self._table
        oldest = self._records.popleft()
        key = str(oldest.index)
        del self._by_key[key]
        if key not in self._in_table:
            return
        self._in_table.discard(key)
        table.remove_row(key)
        if self._auto_scroll:
            return  # the cursor goes to the row that is the newest once it has been added
        row = table.cursor_row
        if row > 0:
            # Every row above the cursor went up one: the cursor goes with it, so that the
            # same exchange stays under it.
            table.move_cursor(row=row - 1, animate=False, scroll=False)
        elif table.row_count:
            # The exchange under the cursor is the one that went: the inspector hears
            # which one took its place.
            first = table.coordinate_to_cell_key(Coordinate(0, 0)).row_key.value
            self.post_message(self.ApduSelected(self._by_key.get(str(first))))

    def _rebuild_table(self) -> None:
        """Lay the table out again: the filter or the search has changed."""
        table = self._table
        shown = [rec for rec in self._records if rec.matches_filter(self._kind_filter, self._query)]
        # The rows go in first and the cursor is placed once at the end: moving it after
        # every row would walk the whole table for each one.
        table.clear()
        self._in_table.clear()
        for rec in shown:
            self._append_row(rec)
        if self._auto_scroll:
            self._follow_newest()
        elif self._highlighted in shown:
            # The exchange under the cursor stays there, wherever the filter has put it.
            table.move_cursor(row=shown.index(self._highlighted), animate=False)
        if not shown:
            self.post_message(self.ApduSelected(None))

    def set_kind_filter(self, kind: str) -> None:
        if self._kind_filter == kind:
            return
        self._kind_filter = kind
        for label, btn_id in _FILTER_BUTTONS:
            btn = self.query_one(f"#{btn_id}", Button)
            btn.set_class(label == kind, "-selected")
        self._rebuild_table()

    def toggle_auto_scroll(self) -> bool:
        self._set_auto_scroll(not self._auto_scroll)
        if self._auto_scroll:
            self._follow_newest()
        return self._auto_scroll

    def _set_auto_scroll(self, follow: bool) -> None:
        """Follow the newest rows, or stop: the Follow button says which."""
        if follow == self._auto_scroll:
            return
        self._auto_scroll = follow
        btn = self.query_one("#btn-follow", Button)
        btn.label = "Follow: ON" if follow else "Follow: OFF"
        btn.set_class(follow, "-on")

    @on(TrafficTable.UserMoved)
    def _on_user_moved(self) -> None:
        """A move by hand: the newest row is followed only while it is the one in view.

        Leaving it, by keys, a click or the mouse wheel, stops the following, so that new
        rows stop pulling the cursor away from what is being read.  Coming back to it, or
        pressing ``s``, takes the following up again.
        """
        table = self._table
        if table.row_count:
            self._set_auto_scroll(
                table.cursor_row == table.row_count - 1 and table.is_vertical_scroll_end
            )

    def focus_search(self) -> None:
        self.query_one("#apdu-search", Input).focus()

    def set_capture_state(self, live: bool, packets: int) -> None:
        """One of Save and Load sits in the toolbar, on the capture's emptiness: Save
        while there are packets to save, Load while there are none.  Either is dead
        while a ``-o`` capture streams: there is nothing left to save, and a live
        recording is this session's traffic only."""
        empty = packets == 0
        self.query_one("#act-save", Button).set_class(empty, "-hidden")
        self.query_one("#act-load", Button).set_class(not empty, "-hidden")
        self.query_one("#act-save", Button).disabled = live
        self.query_one("#act-load", Button).disabled = live

    def clear_records(self) -> None:
        self._records.clear()
        self._by_key.clear()
        self._in_table.clear()
        self._highlighted = None
        self._files.clear()  # what the flow said about the card's files goes with it
        self._proactive.clear()  # and what it said about the FETCHes
        self._table.clear()
        self.post_message(self.ApduSelected(None))

    def relabel_files(self) -> None:
        """The files say their names again: the specifications were read after the tree grew."""
        self._files.relabel()

    def sync_side_column(self) -> None:
        """One of the side column's two panes was shown or hidden: the column goes with them —
        shown while either pane is, and gone while neither is."""
        both_hidden = self._files.has_class("-hidden") and self._proactive.has_class("-hidden")
        self.query_one("#apdu-side", SideColumn).set_class(both_hidden, "-hidden")

    def jump_to(self, index: int) -> bool:
        """Bring the flow's ``#index`` exchange under the table's cursor.

        The newest rows stop being followed, as when the cursor is moved by hand: the
        exchange gone to is what is being read now.  False when the exchange is not in
        the table — filtered out, or scrolled out of the window of recent ones.
        """
        table = self._table
        if str(index) not in self._in_table:
            return False
        row = table.get_row_index(str(index))
        self._set_auto_scroll(False)
        table.move_cursor(row=row, animate=False)
        return True

    def file_of(self, index: int) -> FileEntry | None:
        """The file the ``#index`` exchange was filed on, where it was on one."""
        return self._files.file_of(index)

    def reveal_file(self, entry: FileEntry) -> None:
        """The FILES tree's cursor goes to ``entry``, its folders opened to show it."""
        self._files.reveal_file(entry)

    def command_of(self, index: int) -> FetchedCommand | None:
        """The proactive command the ``#index`` exchange's FETCH delivered, where it did."""
        return self._proactive.command_of(index)

    def reveal_command(self, entry: FetchedCommand) -> None:
        """The PROACTIVE CMDS tree's cursor goes to ``entry``."""
        self._proactive.reveal_command(entry)

    @on(Button.Pressed, ".filter-btn")
    def _on_filter_btn(self, event: Button.Pressed) -> None:
        btn_id = event.button.id or ""
        for label, expected_id in _FILTER_BUTTONS:
            if btn_id == expected_id:
                self.set_kind_filter(label)
                break

    @on(Button.Pressed, "#btn-follow")
    def _on_follow_btn(self) -> None:
        self.toggle_auto_scroll()

    @on(Button.Pressed, "#act-save")
    def _on_save_btn(self) -> None:
        self.post_message(self.SaveCaptureRequested())

    @on(Button.Pressed, "#act-load")
    def _on_load_btn(self) -> None:
        self.post_message(self.LoadCaptureRequested())

    @on(Input.Changed, "#apdu-search")
    def _on_search_changed(self, event: Input.Changed) -> None:
        self._query = event.value.strip()
        # Searched for once the typing pauses, as on the web page: with a table that is
        # full, a rebuild for every character would be felt.
        if self._search_timer is not None:
            self._search_timer.stop()
        self._search_timer = self.set_timer(SEARCH_DELAY, self._rebuild_table)

    @on(DataTable.RowHighlighted, "#apdu-table")
    def _on_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        key = str(event.row_key.value) if event.row_key is not None else ""
        record = self._by_key.get(key)
        self._highlighted = record
        self.post_message(self.ApduSelected(record))

    @on(DataTable.RowSelected, "#apdu-table")
    def _on_row_selected(self, event: DataTable.RowSelected) -> None:
        key = str(event.row_key.value) if event.row_key is not None else ""
        self.post_message(self.ApduSelected(self._by_key.get(key)))
