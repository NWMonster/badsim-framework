"""The FILES pane: the card's file hierarchy, grown live out of the APDU flow.

A SELECT puts a file in the tree (an application by its AID at the top, the rest by its
file id under the directory the card is in), and the reads and writes that follow are
counted on the file they were done on.  A file is named as the specifications name it,
where pySim is in and knows it by where it sits — ``6F07 EF.IMSI`` — and by its id alone
otherwise.  The file under the tree's cursor is told to the inspector, which lists its
exchanges; each of them carries the flow's number it was.
"""

from __future__ import annotations

from functools import cached_property
from typing import Any, ClassVar, Self

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.binding import Binding, BindingType
from textual.containers import Vertical
from textual.message import Message
from textual.widgets import Static, Tree
from textual.widgets.tree import TreeNode

from badsim_framework.apdu_fs import CardFileTracker, FileEntry
from badsim_framework.events import ApduRecord

#: The side column the FILES pane sits in (``apdu_table.SideColumn``, with the PROACTIVE CMDS
#: pane under the files): never narrower than a file's name and its counts, and the flow's
#: column never squeezed past the width its table needs.
FILES_MIN_WIDTH = 16
APDU_LEFT_MIN_WIDTH = 40


def _label(entry: FileEntry) -> Text:
    """The node's text: the file's own label, and the traffic it saw.

    The text is whole on one line, however long an AID makes it: the tree scrolls
    sideways to read it, rather than cutting it to the pane's width.
    """
    t = Text(no_wrap=True)
    t.append(entry.label, style="bold white" if entry.found else "red")
    if not entry.found:
        t.append(" ✗", style="red")
    counts = []
    if entry.read_count:
        counts.append(f"{entry.read_count}R")
    if entry.write_count:
        counts.append(f"{entry.write_count}W")
    if counts:
        t.append(f" · {' '.join(counts)}", style="dim")
    return t


def _path_label(path: tuple[int | bytes, ...]) -> Text:
    """A plain node for a path's middle the traffic jumped into without selecting."""
    t = Text(no_wrap=True)
    last = path[-1] if path else None
    if isinstance(last, bytes):
        t.append(f"AID {last.hex().upper()}", style="dim")
    elif last is not None:
        t.append(f"{last:04X}", style="dim")
    return t


class FileTree(Tree[FileEntry | None]):
    """The card's files, walked with the vim keys the way a file manager's tree is.

    The files sit at the top of the pane — there is no root line above them — and a file
    with nothing under it wears no marker to open it with.  ``j`` and ``k`` walk the
    visible rows; ``l`` opens a directory and steps into it; ``h`` folds one — or, on a
    file, steps back out to its parent, as a Windows explorer's tree does.  The keys are
    the tree's alone: none of them reaches the app.
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("l", "files_step_in", "In", show=False),
        Binding("h", "files_step_out", "Out", show=False),
    ]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__("", **kwargs)
        self.show_root = False  # the card's files at the top: no root line above them
        self._tracker = CardFileTracker()
        #: A node for every entry the traffic has selected, by the path it sits at.
        self._file_nodes: dict[tuple[int | bytes, ...], TreeNode[FileEntry | None]] = {}

    def on_mount(self) -> None:
        # The root is not shown, but it is what the top-level files hang from: it stays
        # open, or none of them would be seen.
        self.root.expand()

    def clear(self) -> Self:
        """All the traffic has built is gone; the pane is empty until traffic says more."""
        self._tracker.clear()
        self._file_nodes.clear()
        super().clear()  # the tree's own clear remakes the root, its children all gone
        self.move_cursor(None)
        return self

    def apply_record(self, record: ApduRecord) -> list[FileEntry]:
        """One exchange read in: the entries it touched, grown or relabelled in place."""
        changed = self._tracker.apply(record)
        for entry in changed:
            self._sync(entry)
        return changed

    def file_of(self, index: int) -> FileEntry | None:
        """The file the ``#index`` exchange was filed on, where it was on one."""
        return self._tracker.filed.get(index)

    def reveal(self, entry: FileEntry) -> None:
        """The cursor goes to ``entry``, every folder above it opened to show it.

        The file told of is the inspector's to show: the cursor coming to the node is
        what says it, as it does when the tree is walked.  The lines a folded tree left
        are stale until the folders' opening is refreshed, so the cursor goes to the
        node once that is done, by its line as the refresh drew it.
        """
        node = self._file_nodes.get(entry.path)
        if node is None:
            return
        parent = node.parent
        while parent is not None and parent is not self.root:
            parent.expand()
            parent = parent.parent
        self.call_after_refresh(self.move_cursor, node)

    def relabel(self) -> None:
        """Every file says its name again: the specifications were read, after the tree grew."""
        for node in self._file_nodes.values():
            if node.data is not None:
                node.set_label(_label(node.data))

    def _sync(self, entry: FileEntry) -> None:
        """The tree says what the entry says: a node for it, under its parent, labelled."""
        node = self._file_nodes.get(entry.path)
        if node is None:
            parent = self._node_for(entry.path[:-1])
            node = self._file_nodes[entry.path] = parent.add(
                _label(entry), data=entry, allow_expand=False
            )
            self._opened(parent)  # a file that arrives is seen where it arrives
        else:
            node.data = entry
            node.set_label(_label(entry))

    def _node_for(self, path: tuple[int | bytes, ...]) -> TreeNode[FileEntry | None]:
        """The node at ``path``, made if it is not there yet."""
        node = self._file_nodes.get(path)
        if node is not None:
            return node
        if not path:
            return self.root
        parent = self._node_for(path[:-1])
        node = self._file_nodes[path] = parent.add(_path_label(path), data=None, allow_expand=False)
        self._opened(parent)
        return node

    def _opened(self, parent: TreeNode[FileEntry | None]) -> None:
        """The parent has its first child: it is a folder now, and shown open to show it.

        Until then it sat without the marker, as a file does: only what has something
        under it can be opened.  A parent the user has folded stays folded when more
        arrives under it; it opens only by hand, or by a cursor stepping into it.
        """
        parent.allow_expand = True
        if len(parent.children) == 1:
            parent.expand()

    # -- The vim keys, as a file manager's tree walks --------------------------------

    def action_files_step_in(self) -> None:
        """``l``: open a closed directory; in an open one, go to its first file."""
        node = self.cursor_node
        if node is None:
            # The cursor is on nothing (the tree grew under it): `l` steps onto the first
            # file at the top, as `j` would.
            if self.root.children:
                self.move_cursor(self.root.children[0])
            return
        if node.is_expanded:
            if node.children:
                self.move_cursor(node.children[0])
        elif node.allow_expand:
            node.expand()

    def action_files_step_out(self) -> None:
        """``h``: fold an open directory; anywhere else, step back out to the parent."""
        node = self.cursor_node
        if node is None:
            return
        if node.is_expanded:
            node.collapse()
        elif node.parent not in (None, self.root):
            # A file at the top of the tree has no parent to step out to.
            self.move_cursor(node.parent)

    # -- The cursor's node is seen whole ---------------------------------------------

    def watch_cursor_line(self, previous_line: int, line: int) -> None:
        super().watch_cursor_line(previous_line, line)
        # The base brings the line into view; the label on it, sideways, is brought
        # in here, so a long name (an AID's) reads to its end without the scrollbar.
        self.call_after_refresh(self._reveal_label, line)

    def _reveal_label(self, line: int) -> None:
        region = self._get_label_region(line)
        if region is not None:
            self.scroll_to_region(region, animate=False)


class FileTreePanel(Vertical):
    """The FILES side pane: the card's files, and what the traffic did with each.

    It fills the top of the side column it shares with the PROACTIVE CMDS pane below it; the
    column's own left border is the seam the two are widened and narrowed by.
    """

    class FileSelected(Message):
        """Posted when the cursor comes to a file (``None`` when nothing is under it)."""

        def __init__(self, entry: FileEntry | None) -> None:
            super().__init__()
            self.entry = entry

    class FileJumpRequested(Message):
        """Posted when a file is picked in the tree: to go, in the flow, to the
        exchange that selected it."""

        def __init__(self, entry: FileEntry) -> None:
            super().__init__()
            self.entry = entry

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._selected: FileEntry | None = None

    @cached_property
    def _tree(self) -> FileTree:
        """The tree itself, looked up once: the panel's own, there from the start."""
        return self.query_one("#file-tree", FileTree)

    def compose(self) -> ComposeResult:
        yield Static("FILES", id="files-title")
        yield FileTree(id="file-tree")

    def apply_record(self, record: ApduRecord) -> None:
        """One exchange in: the tree grows, and the file being listed stays current."""
        changed = self._tree.apply_record(record)
        if self._selected is not None and any(e is self._selected for e in changed):
            # Its reads and writes grew: the inspector's list of them is remade.
            self.post_message(self.FileSelected(self._selected))

    def file_of(self, index: int) -> FileEntry | None:
        """The file the ``#index`` exchange was filed on, where it was on one."""
        return self._tree.file_of(index)

    def reveal_file(self, entry: FileEntry) -> None:
        """The tree's cursor goes to ``entry``, its folders opened to show it."""
        self._tree.reveal(entry)

    def clear(self) -> None:
        """The flow's records went; what they said about the card's files goes with them."""
        self._selected = None
        self._tree.clear()

    def relabel(self) -> None:
        """The files say their names again, and the file being listed is told of once more."""
        self._tree.relabel()
        if self._selected is not None:
            self.post_message(self.FileSelected(self._selected))

    @on(Tree.NodeHighlighted)
    @on(Tree.NodeSelected)
    def _on_node_cursor(self, event: Tree.NodeHighlighted[FileEntry | None]) -> None:
        """The cursor has come to a node: the file it holds is the one selected."""
        self._selected = event.node.data
        self.post_message(self.FileSelected(event.node.data))

    @on(Tree.NodeSelected)
    def _on_node_selected(self, event: Tree.NodeSelected[FileEntry | None]) -> None:
        """A file picked in the tree: the exchange that selected it is the one to go to."""
        if event.node.data is not None:
            self.post_message(self.FileJumpRequested(event.node.data))
