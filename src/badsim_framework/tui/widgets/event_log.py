"""Collapsible bottom system, control, and reset event log panel."""

from __future__ import annotations

from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Vertical
from textual.widgets import RichLog

from badsim_framework.events import EventKind, LogRecord
from badsim_framework.tui.theme import BADGE_STYLES, MESSAGE_STYLES
from badsim_framework.tui.widgets.border_drag import DragBorder, Edge
from badsim_framework.tui.widgets.vim_keys import VimRichLog

#: How far the log goes when its top border is dragged: dragged short it keeps two lines of
#: it, dragged tall it leaves the workspace room for both of its panes.
EVENT_LOG_MIN_HEIGHT = 4
WORKSPACE_MIN_HEIGHT = 10


class EventLogPanel(DragBorder, Vertical):
    """Structured event log keeping SYS/CTRL/RESET/ERROR separate from APDU rows."""

    #: The top border is the seam with the workspace above.
    drag_edges: frozenset[Edge] = frozenset({"top"})
    drag_minimum = EVENT_LOG_MIN_HEIGHT
    drag_reserve = WORKSPACE_MIN_HEIGHT

    def compose(self) -> ComposeResult:
        # The log with the vim keys: `h` `j` `k` `l` scroll it as the arrow keys do, once
        # it has the focus.
        yield VimRichLog(id="event-log", highlight=False, markup=False, max_lines=1000, wrap=True)

    def on_mount(self) -> None:
        self.border_title = "EVENTS & CONTROL LOG"

    def append_record(self, record: LogRecord) -> None:
        log_widget = self.query_one("#event-log", RichLog)
        line = Text()
        line.append(record.timestamp, style="dim")
        line.append(" ")
        line.append(f"[{record.kind!s:<6}]", style=BADGE_STYLES.get(record.kind, "bold white"))
        line.append(" ")
        if record.kind is EventKind.RESET:
            # A reset is good news, but it deserves its own colour.
            msg_style = "bright_blue"
        elif record.kind is EventKind.DEBUG:
            msg_style = "dim"
        else:
            msg_style = MESSAGE_STYLES.get(record.severity, "white")
        line.append(record.message, style=msg_style)
        log_widget.write(line)

    def clear_log(self) -> None:
        self.query_one("#event-log", RichLog).clear()
