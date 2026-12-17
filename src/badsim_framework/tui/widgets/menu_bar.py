"""The menu bar under the header: dropdowns over the actions the keys already reach.

The bar is mouse-first: a click opens one menu of rows, each naming the action it runs and
the key that runs it without the menu.  It is the keyboard's reach too: the app's Esc lands
the focus on the first title (File), Enter or the down arrow opens it, the arrows and Enter
walk and pick its rows, and Esc hands the focus back out.  The rows are the one place every
menu action is named, so the keyboard shortcuts screen (``screens.KeysScreen``) reads the
same :data:`MENUS`.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, VerticalGroup
from textual.events import Click
from textual.geometry import Offset
from textual.message import Message
from textual.screen import ModalScreen
from textual.widgets import Static

#: The mark of a checkable row that is on.
_CHECK = "✓"


@dataclass(frozen=True, slots=True)
class MenuItem:
    """One row of a menu: what it says, the app action it runs, and the key that also does."""

    label: str
    action: str
    key: str = ""
    """The key's display, empty when the action has none of its own."""
    check: str | None = None
    """Name under which the menu bar's check source reports whether the row is on."""


@dataclass(frozen=True, slots=True)
class Menu:
    """One menu of the bar; ``None`` among the items is a separator."""

    label: str
    items: tuple[MenuItem | None, ...]


#: The menus, in the order they sit in the bar.  The actions are the app's ``action_*``
#: methods; the checks are read live when the menu opens (the app's ``_menu_checks``).
MENUS: tuple[Menu, ...] = (
    Menu(
        "File",
        (
            MenuItem("Save capture…", "save_capture", "Ctrl+S"),
            MenuItem("Load capture…", "load_capture", "Ctrl+O"),
            None,
            MenuItem("Quit", "quit", "q"),
        ),
    ),
    Menu(
        "View",
        (
            MenuItem("APDU Flow", "toggle_apdu_flow", "o", check="apdu_flow"),
            MenuItem("Inspector", "toggle_inspector", "i", check="inspector"),
            MenuItem("Files", "toggle_files", "e", check="files"),
            MenuItem("Proactive commands", "toggle_proactive", "Shift+P", check="proactive"),
            MenuItem("Event Log", "toggle_log", "l", check="log"),
            None,
            MenuItem("Swap sides", "swap_workspace", "x"),
            MenuItem("Follow newest", "toggle_follow", "s", check="follow"),
        ),
    ),
    Menu(
        "Bridge",
        (
            MenuItem("Ping", "ping", "p"),
            MenuItem("Sync ATR", "sync_atr", "a"),
            MenuItem("Reconnect", "reconnect", "r"),
            MenuItem("Choose device…", "show_devices", "d"),
            MenuItem("swSIM connection…", "swsim_config", "w"),
            MenuItem("Cycle mode", "cycle_mode", "m"),
            MenuItem("Fallback passthrough", "toggle_fallback", check="fallback"),
        ),
    ),
    Menu(
        "Settings",
        (
            MenuItem("Auto-sync ATR on connect", "toggle_sync_atr", check="sync_atr"),
            MenuItem("Verbose debug logging", "toggle_verbose", check="verbose"),
            MenuItem("Proxy wait timeout…", "proxy_timeout"),
        ),
    ),
    Menu(
        "Session",
        (
            MenuItem("Clear APDU flow", "clear_records", "c"),
            MenuItem("Clear event log", "clear_log", "Shift+C"),
        ),
    ),
    Menu(
        "Help",
        (MenuItem("Keyboard shortcuts", "shortcuts"),),
    ),
)

#: Keys of their own that no menu row runs, for the shortcuts screen alone: the controls'
#: tabs by their numbers, the ATR box, and Esc between the controls and the bar's File menu.
EXTRA_KEYS: tuple[tuple[str, str], ...] = (
    ("1–9", "Controls tab"),
    ("t", "ATR box"),
    ("Esc", "Controls ⇄ File menu"),
)


class MenuTitle(Static):
    """One menu's name in the bar; clicked, or opened with Enter, its dropdown comes up."""

    can_focus = True

    class Open(Message):
        """The title asks the bar to open its dropdown."""

        def __init__(self, index: int) -> None:
            super().__init__()
            self.index = index

    BINDINGS = [
        Binding("enter", "open", "Open", show=False),
        Binding("down", "open", "Open", show=False),
    ]

    def __init__(self, index: int, label: str) -> None:
        super().__init__(label, id=f"menu-title-{index}", classes="menu-title")
        self.index = index

    def action_open(self) -> None:
        self.post_message(self.Open(self.index))


class MenuRow(Static):
    """One row of an open menu; clicked, its action is run."""

    def __init__(self, index: int, text: Text) -> None:
        super().__init__(text, classes="menu-row")
        self.index = index


class MenuBar(Horizontal):
    """The bar of menu titles, with one menu open at a time in an overlay."""

    class MenuSelected(Message):
        """A row was picked: ``action`` names the app action to run."""

        def __init__(self, action: str) -> None:
            super().__init__()
            self.action = action

    def __init__(self, checks: Callable[[], dict[str, bool]]) -> None:
        super().__init__(id="menu-bar")
        self._checks = checks
        self._open: int | None = None

    def compose(self) -> ComposeResult:
        for index, menu in enumerate(MENUS):
            yield MenuTitle(index, menu.label)

    def on_click(self, event: Click) -> None:
        if isinstance(event.control, MenuTitle):
            self._open_menu(event.control.index)

    def on_menu_title_open(self, event: MenuTitle.Open) -> None:
        """The focused title asked for its dropdown (Enter or the down arrow on it)."""
        self._open_menu(event.index)

    def focus_first(self) -> None:
        """The keyboard's way into the bar: the first title (File) takes the focus."""
        self.query_one("#menu-title-0", MenuTitle).focus()

    def _open_menu(self, index: int) -> None:
        """Open menu ``index``; while one is up, its overlay has every click, so this
        only opens from a closed bar."""
        if self._open is not None:
            return
        title = self.query_one(f"#menu-title-{index}", MenuTitle)
        title.set_class(True, "-open")
        self._open = index

        def switch(target: int) -> None:
            self.app.call_later(self._open_menu, target)

        overlay: MenuOverlay = MenuOverlay(
            index,
            MENUS[index],
            self._checks(),
            anchor=Offset(title.region.x, self.region.y + 1),
            switch=switch,
        )
        self.app.push_screen(overlay, callback=self._menu_closed)

    def _menu_closed(self, action: str | None) -> None:
        """The overlay is down: the title goes dark, and a picked row is announced."""
        if self._open is not None:
            self.query_one(f"#menu-title-{self._open}", MenuTitle).set_class(False, "-open")
            self._open = None
        if action is not None:
            self.post_message(self.MenuSelected(action))


class MenuOverlay(ModalScreen[str | None]):
    """One open menu: the dropdown under its title, over a screen that eats the rest.

    Dismissed with the picked row's action, or ``None`` for none: Esc, a click off the
    rows, or a move to another menu, which has the bar open that one instead.
    """

    BINDINGS = [
        Binding("escape", "close", "Close", show=False),
        Binding("up", "cursor_up", "Up", show=False),
        Binding("down", "cursor_down", "Down", show=False),
        Binding("enter", "choose", "Choose", show=False),
        Binding("left", "previous_menu", "Menu", show=False),
        Binding("right", "next_menu", "Menu", show=False),
    ]

    def __init__(
        self,
        index: int,
        menu: Menu,
        checks: dict[str, bool],
        *,
        anchor: Offset,
        switch: Callable[[int], None],
    ) -> None:
        super().__init__()
        self._index = index
        self._switch = switch
        self._checks = checks
        self._anchor = anchor
        self._rows: list[MenuRow] = []
        self._actions: list[str] = []
        self._highlighted = 0
        labels = [item.label for item in menu.items if item is not None]
        self._label_width = max(len(label) for label in labels)
        self._key_width = max(
            (len(item.key) for item in menu.items if item is not None and item.key), default=0
        )

    def _row_text(self, item: MenuItem) -> Text:
        """One row: its mark, its label, and its key at the end of the widest one."""
        text = Text()
        checked = self._checks.get(item.check, False) if item.check is not None else None
        if checked is None:
            text.append("  ")
        else:
            text.append(f"{_CHECK} " if checked else "  ", style="bright_green" if checked else "")
        text.append(item.label.ljust(self._label_width))
        if self._key_width:
            tail = item.key.rjust(self._key_width) if item.key else " " * self._key_width
            text.append(f"  {tail}", style="dim")
        return text

    def compose(self) -> ComposeResult:
        dropdown = VerticalGroup(classes="menu-dropdown")
        dropdown.styles.offset = self._anchor
        with dropdown:
            for item in MENUS[self._index].items:
                if item is None:
                    yield Static(Text(self._separator(), style="dim"), classes="menu-sep")
                    continue
                row = MenuRow(len(self._rows), self._row_text(item))
                self._rows.append(row)
                self._actions.append(item.action)
                yield row
        if self._rows:
            self._set_highlight(0)

    def _separator(self) -> str:
        """A line as wide as the rows: their mark, their label, and their key column."""
        width = 2 + self._label_width
        if self._key_width:
            width += 2 + self._key_width
        return "─" * width

    def _set_highlight(self, index: int) -> None:
        self._rows[self._highlighted].set_class(False, "-highlighted")
        self._highlighted = index
        self._rows[index].set_class(True, "-highlighted")

    def on_click(self, event: Click) -> None:
        control = event.control
        if isinstance(control, MenuRow):
            self.dismiss(self._actions[control.index])
        else:
            self.dismiss(None)  # off the rows: the menu goes, as with Esc

    def action_close(self) -> None:
        self.dismiss(None)

    def action_cursor_up(self) -> None:
        self._move(-1)

    def action_cursor_down(self) -> None:
        self._move(1)

    def _move(self, delta: int) -> None:
        if self._rows:
            self._set_highlight((self._highlighted + delta) % len(self._rows))

    def action_choose(self) -> None:
        if self._rows:
            self.dismiss(self._actions[self._highlighted])

    def action_previous_menu(self) -> None:
        self._to_menu(self._index - 1)

    def action_next_menu(self) -> None:
        self._to_menu(self._index + 1)

    def _to_menu(self, index: int) -> None:
        self.dismiss(None)
        self._switch(index % len(MENUS))
