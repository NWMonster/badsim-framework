"""The APDU inspector: the detail of the row the table has under its cursor, or — when a
file is selected in the FILES tree — the reads and writes that file has seen, or — when a
proactive command is selected in the PROACTIVE CMDS tree — the FETCHes that delivered it.
The faces reference each other: every ``#``number is a link back to its row in the flow, the
record's face carries a link to the file its exchange was on and to the command its FETCH
delivered, and an exchange picked in a file's or a command's list shows its own decode under
the list.
"""

from __future__ import annotations

from functools import cached_property
from typing import Any, ClassVar

from rich.style import Style as RichStyle
from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Vertical
from textual.geometry import Region
from textual.style import Style as TextualStyle
from textual.widgets import OptionList, Static

from badsim_framework import fileinfo
from badsim_framework.apdu import fmt_hex
from badsim_framework.apdu_fs import FileEntry, FileOp, OpView
from badsim_framework.cat import (
    CatDecoded,
    decode_proactive_command,
    decode_terminal_response,
    is_fetch,
    is_terminal_response,
)
from badsim_framework.events import ApduRecord
from badsim_framework.fetch_log import FetchedCommand, FetchRef
from badsim_framework.fileinfo import DIM, EMPTY, ERROR, Field, Reading
from badsim_framework.terminal_profile import (
    TerminalProfile,
    decode_terminal_profile,
    is_terminal_profile,
)
from badsim_framework.tui.theme import CLASS_STYLES, KIND_STYLES, SW_STYLES
from badsim_framework.tui.widgets.border_drag import DragBorder, Edge
from badsim_framework.tui.widgets.vim_keys import VimScroll

#: Minimum heights (in rows) inside APDU Flow when the inspector's top border is dragged:
#: the inspector dragged short keeps its title and a read, and dragged tall leaves the
#: table room to keep its rows visible.
INSPECTOR_MIN_HEIGHT = 5
APDU_TABLE_MIN_HEIGHT = 4

#: How an exchange on a file is written: its verb, in the colour of what it did.
_OP_STYLES = {"R": "green", "W": "yellow", "S": "cyan"}

#: What a picked exchange did with its bytes, as the block under the list says it.
_OP_VERBS = {"R": "READ", "W": "WROTE", "S": "SEARCHED FOR"}


def _link(action: str, look: str = "dim") -> RichStyle:
    """A span's look with an action in it: what the span is styled with stays as it was,
    and a click on it runs the action, which Textual reads out of the span's meta."""
    meta = TextualStyle.from_meta({"@click": action}).rich_style
    return meta + RichStyle.parse(look)


def _format_hex_dump(data: bytes, *, width: int = 8) -> str:
    """Format bytes as compact offset + hex + ASCII lines."""
    lines: list[str] = []
    for off in range(0, len(data), width):
        chunk = data[off : off + width]
        hex_part = " ".join(f"{b:02X}" for b in chunk).ljust(width * 3 - 1)
        ascii_part = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)
        lines.append(f"{off:04X}  {hex_part}  {ascii_part}")
    return "\n".join(lines)


def append_classes(t: Text, profile: TerminalProfile) -> None:
    """Append the list of the classes the profile says the terminal supports, as the Profile
    tab lists them: a glyph and the class's letter for each — supported, partly, or not."""
    if not profile.classes:
        return
    t.append("CLASSES  ", style="bold dim")
    for index, profile_class in enumerate(profile.classes):
        if index:
            t.append(" ", style="dim")
        glyph, style = CLASS_STYLES[profile_class.support]
        t.append(glyph + profile_class.name, style=style)
    t.append("\n")


def _append_terminal_profile(t: Text, data: bytes) -> None:
    """Append the decoded TERMINAL PROFILE capability breakdown to ``t``."""
    profile = decode_terminal_profile(data)
    summary = f"{profile.length}B, {profile.feature_count} supported"
    if profile.rfu_count:
        summary += f", {profile.rfu_count} RFU"
    t.append(f"\nTERMINAL PROFILE ({summary})\n", style="bold dim")

    if profile.length == 0:
        t.append("  (no profile data)\n", style="dim")
        return
    if not profile.bytes:
        t.append("  (no capabilities enabled)\n", style="dim")
        return

    append_classes(t, profile)

    for entry in profile.bytes:
        t.append(f"Byte {entry.byte_num} ", style="bold cyan")
        t.append(f"({entry.raw:02X}) ", style="dim")
        t.append(f"{entry.category}\n", style="bold white")
        for item in entry.items:
            bit_style = "bright_yellow" if item.rfu else "green"
            name_style = "bright_yellow" if item.rfu else "white"
            t.append(f"  {item.bits:<5} ", style=bit_style)
            t.append(item.name, style=name_style)
            if item.formatted_value is not None:
                t.append(": ", style="dim")
                t.append(item.formatted_value, style="bold cyan")
            t.append("\n")


def append_cat(t: Text, label: str, decoded: CatDecoded | None) -> None:
    """Append what pySim read of a proactive command or of a TERMINAL RESPONSE, its fields
    listed as a file's decoded content is; where nothing was read of it, why."""
    if decoded is None:
        return  # pySim is not in: the hex dump alone says it
    t.append(f"\n{label}" + (f" ({decoded.name})" if decoded.name else "") + "\n", style="bold dim")
    _append_fields(t, decoded.fields)
    if decoded.note:
        t.append(f"  ({decoded.note})\n", style="bright_yellow")


def _render_op(op: FileOp) -> Text:
    """One exchange row: the flow's number, the verb, and where and what it did.

    The number is a link: the flow's cursor goes to that exchange when it is clicked,
    while the row itself picks the exchange's own decode for under the list.
    """
    t = Text(no_wrap=True)
    t.append(f"#{op.index:<6}", style=_link(f"app.jump_to_flow({op.index})"))
    t.append(f"{op.op} ", style=_OP_STYLES.get(op.op, "white"))
    if op.mode == "bin":
        t.append(f"bin off {op.offset_or_record:04X}", style="cyan")
    else:
        t.append(f"rec #{op.offset_or_record}", style="cyan")
    # The data that came is the truer length: a read held back by 61xx grows with its
    # GET RESPONSE, and a write's data is what it was.
    t.append(f"  {len(op.data) or op.length:3}B  ", style="white")
    sw_style = SW_STYLES.get(op.sw_severity, "white")
    t.append(f"{fmt_hex(op.sw) if op.sw else '-- --'} {op.sw_desc}", style=sw_style)
    return t


def _render_fetch(ref: FetchRef) -> Text:
    """One FETCH of a command's list: the flow's number, when it came, what it brought, and
    how the card answered.

    The number is a link: the flow's cursor goes to that exchange when it is clicked, while
    the row itself picks the FETCH's own decode for under the list.
    """
    t = Text(no_wrap=True)
    t.append(f"#{ref.index:<6}", style=_link(f"app.jump_to_flow({ref.index})"))
    t.append(f"{ref.timestamp}  ", style="dim")
    t.append(f"{len(ref.data):3}B  ", style="white")
    sw_style = SW_STYLES.get(ref.sw_severity, "white")
    t.append(f"{fmt_hex(ref.sw) if ref.sw else '-- --'} {ref.sw_desc}", style=sw_style)
    return t


#: The content of a file is dumped no further than this: what a card file holds is
#: small, and a runaway read must not fill the pane.
_CONTENT_CAP = 32768

#: How wide a decoded field's name column is.
_FIELD_NAME_WIDTH = 22


def _append_fields(t: Text, fields: tuple[Field, ...], indent: int = 1) -> None:
    """Append decoded fields, one a line: a leaf its name and its value, a container its own
    fields two steps in under its name.  What is off, empty or unused is dim."""
    pad = "  " * indent
    for item in fields:
        if item.children:
            t.append(f"{pad}{item.name}\n", style="white")
            _append_fields(t, item.children, indent + 1)
            continue
        style = "dim" if item.tone == DIM else "white"
        t.append(pad, style=style)
        if item.name:
            t.append(f"{item.name:<{_FIELD_NAME_WIDTH}} ", style=style)
        value = "—" if item.value is None else str(item.value)
        t.append(value + "\n", style="cyan" if item.value is not None else style)


def _append_note(t: Text, reading: Reading, indent: int = 0) -> None:
    """Append why a reading is not whole, where it is not."""
    if reading.note:
        style = (
            "bright_red"
            if reading.status == ERROR
            else "dim"
            if reading.status == EMPTY
            else "bright_yellow"
        )
        t.append("  " * indent + f"({reading.note})\n", style=style)


def _append_decoded(t: Text, reading: Reading) -> None:
    """Append what a whole file's content was read as: its line, its fields, and where it is
    not whole, why."""
    if reading.summary:
        t.append(reading.summary + "\n", style="bold green")
    if reading.fields:
        t.append("DECODED\n", style="bold dim")
        _append_fields(t, reading.fields)
    _append_note(t, reading)


def _render_file_content(entry: FileEntry) -> Text | None:
    """The file's last known content, as the exchanges on it left it.

    Reads and writes together make up what the file was last known to hold; bytes no
    exchange spoke of show as ``??``.  Where pySim is in and knows the file, what it read
    of the content is said above the dump — a whole file's line, and its fields — or
    beside each record: its line, and its fields under it.
    """
    reading = fileinfo.read(entry)
    if entry.structure == "rec" or any(op.mode == "rec" for op in entry.ops):
        records = entry.known_records()
        if not records:
            return None
        t = Text(no_wrap=True)
        decoded = reading.records or {}
        for number in sorted(records):
            data = records[number]
            t.append(f"REC {number:02} {len(data):3}B  ", style="dim")
            t.append(fmt_hex(data), style="white")
            said = decoded.get(number)
            if said is not None and said.summary:
                t.append("  " + said.summary, style="green")
            t.append("\n")
            if said is not None:
                _append_fields(t, said.fields)
                _append_note(t, said, indent=1)
        return t
    known = entry.known_bytes()
    if not known:
        return None
    t = Text(no_wrap=True)
    if reading.file is not None:
        _append_decoded(t, reading.file)
    highest = min(max(known), _CONTENT_CAP)
    for base in range(0, highest + 1, 8):
        hex_parts: list[str] = []
        plain: list[str] = []
        for off in range(base, base + 8):
            byte = known.get(off)
            if byte is None:
                hex_parts.append("??")
                plain.append(" ")
            else:
                hex_parts.append(f"{byte:02X}")
                plain.append(chr(byte) if 0x20 <= byte < 0x7F else ".")
        t.append(f"{base:04X}  ", style="dim")
        t.append(" ".join(hex_parts), style="white")
        t.append("  " + "".join(plain), style="dim")
        t.append("\n")
    return t


def _render_op_view(entry: FileEntry, op: FileOp) -> Text:
    """The picked exchange's own bytes, and what the specifications read of them alone.

    The bytes are shown whatever came of the exchange; the decode is of them and nothing
    else — the file's merged content stays below, as it ever was.  A transparent file's
    layout runs from its first byte, so a slice from further in reads as nothing: that is
    said, rather than left a blank.
    """
    t = Text(no_wrap=True)
    if not op.data:
        t.append("nothing carried\n", style="dim")
        return t
    t.append(f"{_OP_VERBS.get(op.op, op.op)} ({len(op.data)}B)\n", style="bold dim")
    t.append(_format_hex_dump(op.data) + "\n", style="cyan" if op.op == "W" else "white")
    said = OpView(entry, op).reading()
    if said is not None:
        _append_decoded(t, said)
    elif op.mode == "bin" and op.offset_or_record and fileinfo.lookup(entry.path).spec is not None:
        t.append(
            f"(the layout runs from the file's first byte; this slice starts at off"
            f" {op.offset_or_record:04X})\n",
            style="dim",
        )
    return t


def _render_fetch_view(ref: FetchRef) -> Text:
    """The picked FETCH's own bytes, and what pySim read of them alone.

    The bytes are shown whatever came of the exchange; what pySim reads of a proactive command
    goes under them, as it does in the record's face.
    """
    t = Text(no_wrap=True)
    if not ref.data:
        t.append("nothing brought\n", style="dim")
        return t
    t.append(f"FETCHED ({len(ref.data)}B)\n", style="bold dim")
    t.append(_format_hex_dump(ref.data) + "\n", style="white")
    append_cat(t, "PROACTIVE COMMAND", ref.decoded())
    return t


class FileOpsList(OptionList):
    """The reads and writes one file has seen, a row each; ``j`` and ``k`` walk them.

    A picked row shows that exchange's own decode under the list, picked again it goes;
    the flow's number a row starts with is a link, taking the flow's cursor there.

    The list stands its whole height in the panel's one body — never a pane of its own
    beside the content — so the body's scroll scrolls it with the rest, and a walk with
    the keys brings the body along to where the walk is.
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
    ]

    def scroll_to_highlight(self, top: bool = False) -> None:
        """The row walked to is brought into view of the body's scroll, as of the list's own."""
        super().scroll_to_highlight(top=top)
        if not self.has_focus:
            return  # the panel was re-shown, not walked: the body stays where it is read
        body = self.parent
        if not isinstance(body, VimScroll) or not self.is_mounted:
            return
        highlighted = self.highlighted
        if highlighted is None:
            return
        # Where the row sits in the body's scroll, told as the list's own scroll is told:
        # by its line among its rows — what the base's scroll goes by too — said from
        # where the list itself sits in the body.
        self._update_lines()
        try:
            row_y = self._index_to_line[highlighted]
        except KeyError:
            return
        own = self.virtual_region
        gutter = self.styles.gutter
        region = Region(
            own.x + gutter.left,
            own.y + gutter.top + row_y - self.scroll_offset.y,
            own.width,
            self._heights[highlighted],
        )
        body.scroll_to_region(region, animate=False, immediate=True)


class FetchRefsList(FileOpsList):
    """The FETCHes that delivered a proactive command, a row each: the file's list, standing
    its whole height in the body of the command's face as that one does in the file's."""


class InspectorPanel(DragBorder, Vertical):
    """Embedded lower pane inside APDU Flow: details of the selected APDU exchange."""

    #: The top border is the seam with the table above.
    drag_edges: frozenset[Edge] = frozenset({"top"})
    drag_minimum = INSPECTOR_MIN_HEIGHT
    drag_reserve = APDU_TABLE_MIN_HEIGHT

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._file_entry: FileEntry | None = None  # the file the ops list is speaking of
        self._picked_op: FileOp | None = None  # the exchange whose own decode is shown
        self._command: FetchedCommand | None = None  # the command the FETCH list is speaking of
        self._picked_fetch: FetchRef | None = None  # the FETCH whose own decode is shown

    @cached_property
    def _ops(self) -> FileOpsList:
        """The ops list, looked up once: the panel's own, there from the start."""
        return self.query_one("#inspector-file-ops", FileOpsList)

    @cached_property
    def _fetches(self) -> FetchRefsList:
        """The FETCH list, looked up once: the panel's own, there from the start."""
        return self.query_one("#inspector-cmd-fetches", FetchRefsList)

    def compose(self) -> ComposeResult:
        yield Static("INSPECTOR", id="inspector-title")
        # The scroll with the vim keys: `h` `j` `k` `l` scroll it as the arrow keys do, once
        # it has the focus.
        with VimScroll(id="inspector-scroll"):
            yield Static(self._render_empty(), id="inspector-body")
        # The file's face is one body of its own: its head, its exchanges, and what they
        # left of its content, all in the one scroll — the same vim keys scroll it, and
        # the exchanges and the content are never split between two panes.  A picked
        # exchange's own decode sits between them, as long as it is picked.
        with VimScroll(id="inspector-file-scroll", classes="-hidden"):
            yield Static("", id="inspector-file-head")
            yield FileOpsList(id="inspector-file-ops")
            yield Static("", id="inspector-file-opview", classes="-hidden")
            yield Static("", id="inspector-file-content")
        # The command's face is a body the same way: its head, and the FETCHes that delivered
        # it — a picked FETCH's own decode under them, as long as it is picked.
        with VimScroll(id="inspector-cmd-scroll", classes="-hidden"):
            yield Static("", id="inspector-cmd-head")
            yield FetchRefsList(id="inspector-cmd-fetches")
            yield Static("", id="inspector-cmd-view", classes="-hidden")

    def show_record(
        self,
        record: ApduRecord | None,
        entry: FileEntry | None = None,
        command: FetchedCommand | None = None,
    ) -> None:
        """An exchange of the flow — or none — is what is spoken of again, with the file
        it was on and the command its FETCH delivered, where it was on one and delivered one."""
        self._file_entry = None
        self._command = None
        self._mode(file=False)
        body = self.query_one("#inspector-body", Static)
        if record is None:
            body.update(self._render_empty())
        else:
            body.update(self._render_record(record, entry, command))

    def show_file(self, entry: FileEntry | None) -> None:
        """One of the card's files: its exchanges, newest first, and its content — one body."""
        self._command = None
        self._mode(file=True)
        scroll = self.query_one("#inspector-file-scroll", VimScroll)
        head = self.query_one("#inspector-file-head", Static)
        ops = self._ops
        content = self.query_one("#inspector-file-content", Static)
        another_file = self._file_entry is not entry
        self._file_entry = entry
        ops.clear_options()
        if entry is None:
            self._picked_op = None
            self._show_op_view()
            head.update(self._render_file_none())
            content.update(Text())
            content.set_class(True, "-hidden")
            scroll.scroll_home(animate=False)
            return
        head.update(self._render_file_head(entry))
        for op in reversed(entry.ops):  # the newest first: what just happened is on top
            ops.add_option(_render_op(op))
        if entry.ops:
            ops.highlighted = 0
        if self._picked_op is not None and not any(op is self._picked_op for op in entry.ops):
            # The picked exchange is not this file's: another file has come to be shown,
            # or the one it was on lost it with the traffic cleared.
            self._picked_op = None
        self._show_op_view()
        rendered = _render_file_content(entry)
        # A file nothing was read from yet keeps the pane to its head and its exchanges.
        content.set_class(rendered is None, "-hidden")
        content.update(rendered if rendered is not None else Text())
        # A file newly come to is read from its head; one that only grew is left where it
        # was being read.
        if another_file:
            scroll.scroll_home(animate=False)

    def show_command(self, entry: FetchedCommand | None) -> None:
        """One of the proactive commands the FETCHes delivered: the FETCHes that did, the
        newest first — one body.  The newest of them are listed, as many as a list is remade
        for; the count is of them all."""
        self._mode(command=True)
        scroll = self.query_one("#inspector-cmd-scroll", VimScroll)
        head = self.query_one("#inspector-cmd-head", Static)
        fetches = self._fetches
        another = self._command is not entry
        self._command = entry
        fetches.clear_options()
        if entry is None:
            self._picked_fetch = None
            self._show_fetch_view()
            head.update(self._render_command_none())
            scroll.scroll_home(animate=False)
            return
        listed = entry.newest()
        head.update(self._render_command_head(entry, len(listed)))
        for ref in reversed(listed):  # the newest first: what just happened is on top
            fetches.add_option(_render_fetch(ref))
        if listed:
            fetches.highlighted = 0
        if not any(ref is self._picked_fetch for ref in listed):
            # The picked FETCH is not among those listed: another command has come to be
            # shown, the one it delivered lost it with the traffic cleared, or newer FETCHes
            # pushed it out of the list.
            self._picked_fetch = None
        self._show_fetch_view()
        # A command newly come to is read from its head; one that only grew is left where it
        # was being read.
        if another:
            scroll.scroll_home(animate=False)

    def _mode(self, *, file: bool = False, command: bool = False) -> None:
        """The inspector speaks of an exchange, of a file, or of a command: never of two."""
        self.query_one("#inspector-scroll", VimScroll).set_class(file or command, "-hidden")
        self.query_one("#inspector-file-scroll", VimScroll).set_class(not file, "-hidden")
        self.query_one("#inspector-cmd-scroll", VimScroll).set_class(not command, "-hidden")

    def _show_op_view(self) -> None:
        """The picked exchange's own decode, under the list — or the place it took, gone."""
        entry = self._file_entry
        op = self._picked_op
        rendered = _render_op_view(entry, op) if entry is not None and op is not None else None
        view = self.query_one("#inspector-file-opview", Static)
        view.set_class(rendered is None, "-hidden")
        view.update(rendered if rendered is not None else Text())

    @on(FileOpsList.OptionSelected, "#inspector-file-ops")
    def _on_op_selected(self, event: FileOpsList.OptionSelected) -> None:
        """A row picked in the list: that exchange's own decode goes under the list — or,
        being the one already shown, it goes away."""
        entry = self._file_entry
        if entry is None or not 0 <= event.option_index < len(entry.ops):
            return
        # The list is newest first; the exchange it speaks of is that far from the end.
        op = entry.ops[len(entry.ops) - 1 - event.option_index]
        self._picked_op = None if op is self._picked_op else op
        self._show_op_view()

    def _show_fetch_view(self) -> None:
        """The picked FETCH's own decode, under the list — or the place it took, gone."""
        picked = self._picked_fetch
        rendered = _render_fetch_view(picked) if picked is not None else None
        view = self.query_one("#inspector-cmd-view", Static)
        view.set_class(rendered is None, "-hidden")
        view.update(rendered if rendered is not None else Text())

    @on(FetchRefsList.OptionSelected, "#inspector-cmd-fetches")
    def _on_fetch_selected(self, event: FetchRefsList.OptionSelected) -> None:
        """A row picked in the FETCH list: that FETCH's own decode goes under the list — or,
        being the one already shown, it goes away."""
        entry = self._command
        if entry is None:
            return
        listed = entry.newest()
        if not 0 <= event.option_index < len(listed):
            return
        # The list is newest first; the FETCH it speaks of is that far from the end.
        ref = listed[len(listed) - 1 - event.option_index]
        self._picked_fetch = None if ref is self._picked_fetch else ref
        self._show_fetch_view()

    @staticmethod
    def _render_command_none() -> Text:
        t = Text()
        t.append("No command selected\n\n", style="bold dim")
        t.append(
            "Walk the PROACTIVE CMDS tree: the command under its cursor is shown here.",
            style="dim",
        )
        return t

    @staticmethod
    def _render_command_head(entry: FetchedCommand, listed: int) -> Text:
        """The head of a command's face: what it is, how many FETCHes delivered it, and where
        in the flow the first and the last of them were — numbers that are links, as the
        ones the list starts its rows with are."""
        t = Text()
        t.append("PROACTIVE COMMAND ", style="bold dim")
        t.append(entry.name, style="bold cyan")
        if entry.is_command:
            t.append(f" (type {entry.type_of_command:02X})", style="dim")
        t.append("\n")
        count = entry.count
        times = "once" if count == 1 else f"{count} times"
        t.append(f"fetched {times}", style="white")
        if count:
            first, last = entry.fetches[0], entry.fetches[-1]
            t.append(" · first at flow ", style="dim")
            t.append(f"#{first.index}", style=_link(f"app.jump_to_flow({first.index})"))
            t.append(" · last at flow ", style="dim")
            t.append(f"#{last.index}", style=_link(f"app.jump_to_flow({last.index})"))
        if count > listed:
            t.append(f"\nthe newest {listed} of them are listed", style="dim")
        return t

    @staticmethod
    def _render_file_none() -> Text:
        t = Text()
        t.append("No file selected\n\n", style="bold dim")
        t.append("Walk the FILES tree: the file under its cursor is shown here.", style="dim")
        return t

    @staticmethod
    def _render_file_head(entry: FileEntry) -> Text:
        t = Text()
        t.append("FILE ", style="bold dim")
        t.append(entry.path_label, style="bold cyan")
        if entry.name:
            t.append(f" {entry.name}", style="bold white")
        t.append("\n")
        info = fileinfo.lookup(entry.path)
        if info.desc:
            t.append(f"{fileinfo.KIND_TEXT.get(info.kind, 'file')} · {info.desc}\n", style="dim")
        t.append("selected at flow ", style="dim")
        t.append(
            f"#{entry.select_index}",
            style=_link(f"app.jump_to_flow({entry.select_index})"),
        )
        counts = []
        if entry.read_count:
            counts.append(f"{entry.read_count} read{'s' if entry.read_count > 1 else ''}")
        if entry.write_count:
            counts.append(f"{entry.write_count} write{'s' if entry.write_count > 1 else ''}")
        if counts:
            t.append(" · " + " · ".join(counts), style="dim")
        if not entry.found:
            t.append(" · not found", style="red")
        if not entry.ops:
            t.append("\nNo reads or writes on this file yet.", style="dim")
        return t

    @staticmethod
    def _render_empty() -> Text:
        t = Text()
        t.append("No APDU selected\n\n", style="bold dim")
        t.append(
            "Highlight any row in the APDU table to inspect CLA/INS/P1/P2/P3, "
            "command & response hex dumps, and status word details.",
            style="dim",
        )
        return t

    @staticmethod
    def _render_record(
        rec: ApduRecord, entry: FileEntry | None, command: FetchedCommand | None = None
    ) -> Text:
        """An exchange whole — and, where it was on one of the card's files, that file, and
        where its FETCH delivered a proactive command, that command: each as a link, taking
        the pane's tree to it when the link is clicked."""
        t = Text()
        mode_style = KIND_STYLES.get(rec.kind, "bold white")
        sw_style = SW_STYLES.get(rec.sw_severity, "white")

        t.append(f"#{rec.index} ", style="dim")
        t.append(f"[{rec.kind}] ", style=mode_style)
        t.append(f"{rec.cmd_name}\n", style="bold white")
        t.append(f"{rec.timestamp}", style="dim")
        if rec.sess_id is not None:
            t.append(f"  s={rec.sess_id}", style="dim")
        if rec.seq is not None:
            t.append(f"  #{rec.seq}", style="dim")
        t.append("  SW ", style="dim")
        t.append(f"{rec.sw_hex} ({rec.sw_desc})\n", style=sw_style)
        t.append(f"{rec.source} -> {rec.target}", style="bright_blue")
        t.append(" / ", style="dim")
        t.append(f"{rec.target} -> {rec.source}\n", style="green")
        if entry is not None:
            t.append("FILE ", style="bold dim")
            t.append(
                entry.path_label + (f" {entry.name}" if entry.name else "") + "\n",
                style=_link(f"app.reveal_file({rec.index})", look="cyan underline"),
            )
        if command is not None and command.is_command:
            t.append("PROACTIVE COMMAND ", style="bold dim")
            t.append(
                command.name + "\n",
                style=_link(f"app.reveal_command({rec.index})", look="cyan underline"),
            )

        if rec.note:
            t.append("Note: ", style="bold dim")
            t.append(f"{rec.note}\n", style="bright_yellow")

        t.append("\nHDR  ", style="bold dim")
        if len(rec.cmd_hdr) == 5:
            cla, ins, p1, p2, p3 = rec.cmd_hdr
            t.append("CLA ", style="dim")
            t.append(f"{cla:02X} ", style="bold cyan")
            t.append("INS ", style="dim")
            t.append(f"{ins:02X} ", style="bold cyan")
            t.append("P1 ", style="dim")
            t.append(f"{p1:02X} ", style="cyan")
            t.append("P2 ", style="dim")
            t.append(f"{p2:02X} ", style="cyan")
            t.append("P3 ", style="dim")
            t.append(f"{p3:02X}\n", style="cyan")
        else:
            t.append(f"{rec.hdr_hex}\n", style="cyan")

        if rec.cmd_data:
            t.append(f"\nCMD DATA ({len(rec.cmd_data)}B)\n", style="bold dim")
            t.append(_format_hex_dump(rec.cmd_data) + "\n", style="cyan")
        else:
            t.append("CMD  ", style="bold dim")
            t.append("(none)\n", style="dim")

        # A TERMINAL RESPONSE's business is its command data: what pySim reads of it goes
        # under the bytes, as a file's decode goes under its dump.
        if is_terminal_response(rec.cmd_hdr) and rec.cmd_data:
            append_cat(t, "TERMINAL RESPONSE", decode_terminal_response(rec.cmd_data))
            t.append("\n")

        if is_terminal_profile(rec.cmd_hdr):
            _append_terminal_profile(t, rec.cmd_data)
            if not rec.resp_data:
                t.append("\n")

        if rec.resp_data:
            t.append(f"\nRESP DATA ({len(rec.resp_data)}B)\n", style="bold dim")
            t.append(_format_hex_dump(rec.resp_data), style="white")
            # What a FETCH brought is a proactive command: its decode goes under the bytes.
            if is_fetch(rec.cmd_hdr):
                append_cat(t, "PROACTIVE COMMAND", decode_proactive_command(rec.resp_data))
        else:
            t.append("RSP  ", style="bold dim")
            t.append("(none)", style="dim")
        return t
