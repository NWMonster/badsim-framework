"""The PROACTIVE CMDS pane: the proactive commands the reader's FETCHes delivered, each with
how many FETCHes delivered it.

A FETCH puts its command in the tree — a node a command, made the first time it is fetched
and counted with every FETCH after — in the order the commands were first fetched; a FETCH
that brought no command is counted apart.  The command under the tree's cursor is told to the
inspector, which lists the FETCHes that delivered it, each carrying the flow's number it was.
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

from badsim_framework.events import ApduRecord
from badsim_framework.fetch_log import NO_COMMAND, UNREADABLE, FetchedCommand, FetchLog
from badsim_framework.tui.widgets.border_drag import DragBorder, Edge

#: The PROACTIVE CMDS pane is never shorter than its title and two commands; and, dragged
#: tall, it leaves the FILES tree above it no shorter than that either.
PROACTIVE_MIN_HEIGHT = 4
FILES_MIN_HEIGHT = 4


def _label(entry: FetchedCommand) -> Text:
    """The node's text: the command's name, and how many FETCHes delivered it.

    What a FETCH brought that was no command is said too — dim where nothing came, red where
    what came reads as none.  The text is whole on one line, however long a name makes it: the
    tree scrolls sideways to read it, rather than cutting it to the pane's width.
    """
    t = Text(no_wrap=True)
    if entry.type_of_command == NO_COMMAND:
        t.append(entry.name, style="dim")
    elif entry.type_of_command == UNREADABLE:
        t.append(entry.name, style="red")
    else:
        t.append(entry.name, style="bold white")
    t.append(f" · {entry.count}×", style="dim")
    return t


class ProactiveTree(Tree[FetchedCommand]):
    """The proactive commands the FETCHes delivered, one under another, as the traffic fetched
    them.

    The commands sit at the top of the pane — there is no root line above them — and nothing is
    under them: ``j`` and ``k`` walk the rows.  The keys are the tree's alone: none of them
    reaches the app.
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
    ]

    def __init__(self, **kwargs: Any) -> None:
        super().__init__("", **kwargs)
        self.show_root = False  # the commands at the top: no root line above them
        self._log = FetchLog()
        #: A node for every entry the traffic has fetched, by the type of command.
        self._command_nodes: dict[int, TreeNode[FetchedCommand]] = {}

    def on_mount(self) -> None:
        # The root is not shown, but it is what the commands hang from: it stays open, or none
        # of them would be seen.
        self.root.expand()

    def clear(self) -> Self:
        """All the traffic has fetched is gone; the pane is empty until traffic says more."""
        self._log.clear()
        self._command_nodes.clear()
        super().clear()  # the tree's own clear remakes the root, its children all gone
        self.move_cursor(None)
        return self

    def apply_record(self, record: ApduRecord) -> FetchedCommand | None:
        """One exchange read in: the entry its FETCH was filed on, made or relabelled in place;
        ``None`` where it was no FETCH."""
        entry = self._log.apply(record)
        if entry is not None:
            self._sync(entry)
        return entry

    def command_of(self, index: int) -> FetchedCommand | None:
        """The command the ``#index`` exchange's FETCH delivered, where it delivered one."""
        return self._log.filed.get(index)

    def reveal(self, entry: FetchedCommand) -> None:
        """The cursor goes to ``entry``'s node.

        The command told of is the inspector's to show: the cursor coming to the node is what
        says it, as it does when the tree is walked.
        """
        node = self._command_nodes.get(entry.type_of_command)
        if node is not None:
            self.move_cursor(node)

    def _sync(self, entry: FetchedCommand) -> None:
        """The tree says what the entry says: a node for it, at the end, labelled."""
        node = self._command_nodes.get(entry.type_of_command)
        if node is None:
            node = self._command_nodes[entry.type_of_command] = self.root.add(
                _label(entry), data=entry, allow_expand=False
            )
        else:
            node.data = entry
            node.set_label(_label(entry))


class ProactivePanel(DragBorder, Vertical):
    """The PROACTIVE CMDS side pane, under the FILES tree: what the reader's FETCHes delivered."""

    #: The top border is the seam with the FILES tree above it.
    drag_edges: frozenset[Edge] = frozenset({"top"})
    drag_minimum = PROACTIVE_MIN_HEIGHT
    drag_reserve = FILES_MIN_HEIGHT

    class CommandSelected(Message):
        """Posted when the cursor comes to a command (``None`` when nothing is under it)."""

        def __init__(self, entry: FetchedCommand | None) -> None:
            super().__init__()
            self.entry = entry

    class CommandJumpRequested(Message):
        """Posted when a command is picked in the tree: to go, in the flow, to the FETCH that
        delivered it last."""

        def __init__(self, entry: FetchedCommand) -> None:
            super().__init__()
            self.entry = entry

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._selected: FetchedCommand | None = None

    @cached_property
    def _tree(self) -> ProactiveTree:
        """The tree itself, looked up once: the panel's own, there from the start."""
        return self.query_one("#proactive-tree", ProactiveTree)

    def compose(self) -> ComposeResult:
        yield Static("PROACTIVE CMDS", id="proactive-title")
        yield ProactiveTree(id="proactive-tree")

    def apply_record(self, record: ApduRecord) -> None:
        """One exchange in: the tree grows, and the command being listed stays current."""
        entry = self._tree.apply_record(record)
        if entry is not None and entry is self._selected:
            # Its FETCHes grew: the inspector's list of them is remade.
            self.post_message(self.CommandSelected(entry))

    def command_of(self, index: int) -> FetchedCommand | None:
        """The command the ``#index`` exchange's FETCH delivered, where it delivered one."""
        return self._tree.command_of(index)

    def reveal_command(self, entry: FetchedCommand) -> None:
        """The tree's cursor goes to ``entry``, and the inspector comes to list its FETCHes —
        told here where the cursor stood on it already, as a move would say nothing."""
        cursor = self._tree.cursor_node
        if cursor is not None and cursor.data is entry:
            self.post_message(self.CommandSelected(entry))
            return
        self._tree.reveal(entry)

    def clear(self) -> None:
        """The flow's records went; what they said about the FETCHes goes with them."""
        self._selected = None
        self._tree.clear()

    @on(Tree.NodeHighlighted)
    @on(Tree.NodeSelected)
    def _on_node_cursor(self, event: Tree.NodeHighlighted[FetchedCommand]) -> None:
        """The cursor has come to a node: the command it holds is the one selected — or none,
        where it left the last one it was on.

        The tree says its hidden root is under the cursor while nothing is — as it does once
        made, before any command came.  That is no news of a change, and is not passed on.
        """
        entry = event.node.data
        if entry is None and self._selected is None:
            return
        self._selected = entry
        self.post_message(self.CommandSelected(entry))

    @on(Tree.NodeSelected)
    def _on_node_selected(self, event: Tree.NodeSelected[FetchedCommand]) -> None:
        """A command picked in the tree: the FETCH that delivered it last is the one to go to."""
        if event.node.data is not None and event.node.data.fetches:
            self.post_message(self.CommandJumpRequested(event.node.data))
