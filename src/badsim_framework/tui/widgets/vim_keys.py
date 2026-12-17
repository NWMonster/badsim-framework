"""The vim keys: in a panel that scrolls, ``h`` ``j`` ``k`` ``l`` are its arrow keys.

A widget's bindings are heard only while it has the focus, so these come into play once the
panel is selected: with a click, or with ``Tab``.  Elsewhere the keys are what the app binds
them to.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import ClassVar, Final

from textual.actions import SkipAction
from textual.binding import Binding, BindingType
from textual.containers import VerticalScroll
from textual.widgets import RichLog


def take_key(action: Callable[[], None]) -> None:
    """Run the action an arrow key runs, and keep the key even where the action passes it on.

    A scroll action declines (raises ``SkipAction``) where its widget cannot scroll that way,
    and the key then goes on to the next binding: for ``l``, the app's own, which hides the
    event log.  Here the key has been used, if only to find that there is nothing to scroll.
    """
    with contextlib.suppress(SkipAction):
        action()


#: ``h`` ``j`` ``k`` ``l`` where the arrow keys scroll: ``←`` ``↓`` ``↑`` ``→``.
VIM_SCROLL_BINDINGS: Final[list[BindingType]] = [
    Binding("h", "vim_left", "Left", show=False),
    Binding("j", "vim_down", "Down", show=False),
    Binding("k", "vim_up", "Up", show=False),
    Binding("l", "vim_right", "Right", show=False),
]


class VimScroll(VerticalScroll):
    """A column that scrolls, where ``h`` ``j`` ``k`` ``l`` scroll as the arrow keys do."""

    BINDINGS: ClassVar[list[BindingType]] = VIM_SCROLL_BINDINGS

    def action_vim_left(self) -> None:
        take_key(self.action_scroll_left)

    def action_vim_right(self) -> None:
        take_key(self.action_scroll_right)

    def action_vim_down(self) -> None:
        take_key(self.action_scroll_down)

    def action_vim_up(self) -> None:
        take_key(self.action_scroll_up)


class VimRichLog(RichLog):
    """A log where ``h`` ``j`` ``k`` ``l`` scroll as the arrow keys do."""

    BINDINGS: ClassVar[list[BindingType]] = VIM_SCROLL_BINDINGS

    def action_vim_left(self) -> None:
        take_key(self.action_scroll_left)

    def action_vim_right(self) -> None:
        take_key(self.action_scroll_right)

    def action_vim_down(self) -> None:
        take_key(self.action_scroll_down)

    def action_vim_up(self) -> None:
        take_key(self.action_scroll_up)
