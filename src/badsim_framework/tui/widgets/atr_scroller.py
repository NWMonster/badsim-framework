"""A single-line ATR viewer: inline horizontal scrolling, and a click copies it."""

from __future__ import annotations

from typing import Any, ClassVar

from rich.text import Text
from textual.binding import Binding, BindingType
from textual.events import (
    MouseDown,
    MouseMove,
    MouseScrollDown,
    MouseScrollLeft,
    MouseScrollRight,
    MouseScrollUp,
    MouseUp,
    Resize,
)
from textual.widgets import Static

from badsim_framework.apdu import fmt_hex


class AtrScroller(Static, can_focus=True):
    """Single-line full ATR viewer with inline horizontal scrolling when ATR overflows.

    Supports mouse wheel scrolling (both vertical and horizontal wheels), clicking the
    ``◄`` / ``►`` edge indicators, dragging horizontally with the left mouse button, and
    keyboard ``←`` / ``→`` / ``Home`` / ``End`` navigation when focused.  A plain click on
    the value itself copies it to the clipboard.
    """

    ALLOW_SELECT: ClassVar[bool] = False
    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("left", "scroll_atr_left", "Scroll ATR Left", show=False),
        Binding("right", "scroll_atr_right", "Scroll ATR Right", show=False),
        Binding("home", "scroll_atr_home", "Scroll ATR Start", show=False),
        Binding("end", "scroll_atr_end", "Scroll ATR End", show=False),
        # The vim keys for the two of them, as in the other panels.
        Binding("h", "scroll_atr_left", "Scroll ATR Left", show=False),
        Binding("l", "scroll_atr_right", "Scroll ATR Right", show=False),
    ]

    _WHEEL_STEP: ClassVar[int] = 6  # two ATR hex bytes ("XX YY ")
    _ARROW_STEP: ClassVar[int] = 9  # three ATR hex bytes

    def __init__(self, **kwargs: Any) -> None:
        super().__init__("", **kwargs)
        self._atr_bytes: bytes = b""
        self._atr_text: str = ""
        self._offset_x: int = 0
        self._drag_origin: tuple[int, int] | None = None
        self._dragged: bool = False

    @property
    def atr_text(self) -> str:
        """Full formatted ATR hex string, or empty before a reset has arrived."""
        return self._atr_text

    @property
    def offset_x(self) -> int:
        """Current horizontal character offset into :attr:`atr_text`."""
        return self._offset_x

    @property
    def max_offset(self) -> int:
        """Maximum horizontal character offset for the current viewport width."""
        width = self.size.width
        text_len = len(self._atr_text)
        if width <= 0 or text_len <= width:
            return 0
        if width <= 2:
            return text_len - width
        # At the right edge, ``◄`` takes 1 cell and the remaining ``width - 1`` show the tail.
        return max(0, text_len - (width - 1))

    def set_atr(self, atr: bytes) -> None:
        """Update displayed ATR; reset horizontal scroll only when the ATR bytes change."""
        if atr == self._atr_bytes:
            return
        self._atr_bytes = atr
        self._atr_text = fmt_hex(atr)
        self._offset_x = 0
        self.refresh()

    def scroll_to_offset(self, offset: int) -> bool:
        """Clamp and apply horizontal character offset; returns True if it changed."""
        clamped = max(0, min(self.max_offset, offset))
        if clamped == self._offset_x:
            return False
        self._offset_x = clamped
        self.refresh()
        return True

    def scroll_by(self, delta: int) -> bool:
        """Scroll horizontally by ``delta`` characters; returns True if the offset moved."""
        return self.scroll_to_offset(self._offset_x + delta)

    def render(self) -> Text:
        if not self._atr_text:
            return Text(
                "Waiting for reader reset (ATR)", style="dim", no_wrap=True, overflow="ellipsis"
            )

        width = self.size.width
        text = self._atr_text
        if width <= 0 or len(text) <= width:
            self._offset_x = 0
            return Text(text, style="cyan", no_wrap=True)

        max_off = self.max_offset
        if self._offset_x > max_off:
            self._offset_x = max_off

        if width <= 2:
            return Text(text[self._offset_x : self._offset_x + width], style="cyan", no_wrap=True)

        has_left = self._offset_x > 0
        has_right = self._offset_x < max_off
        visible_chars = width - (1 if has_left else 0) - (1 if has_right else 0)
        window = text[self._offset_x : self._offset_x + visible_chars]

        out = Text(no_wrap=True)
        if has_left:
            out.append("◄", style="bold bright_blue")
        out.append(window, style="bright_cyan" if self.has_focus else "cyan")
        if has_right:
            out.append("►", style="bold bright_blue")
        return out

    def on_resize(self, _event: Resize) -> None:
        clamped = min(self._offset_x, self.max_offset)
        if clamped != self._offset_x:
            self._offset_x = clamped

    def action_scroll_atr_left(self) -> None:
        self.scroll_by(-self._WHEEL_STEP)

    def action_scroll_atr_right(self) -> None:
        self.scroll_by(self._WHEEL_STEP)

    def action_scroll_atr_home(self) -> None:
        self.scroll_to_offset(0)

    def action_scroll_atr_end(self) -> None:
        self.scroll_to_offset(self.max_offset)

    def _on_mouse_scroll_left(self, event: MouseScrollLeft) -> None:
        if self.max_offset > 0:
            self.scroll_by(-self._WHEEL_STEP)
            event.stop()

    def _on_mouse_scroll_right(self, event: MouseScrollRight) -> None:
        if self.max_offset > 0:
            self.scroll_by(self._WHEEL_STEP)
            event.stop()

    def _on_mouse_scroll_up(self, event: MouseScrollUp) -> None:
        if self.max_offset > 0:
            self.scroll_by(-self._WHEEL_STEP)
            event.stop()

    def _on_mouse_scroll_down(self, event: MouseScrollDown) -> None:
        if self.max_offset > 0:
            self.scroll_by(self._WHEEL_STEP)
            event.stop()

    async def _on_mouse_down(self, event: MouseDown) -> None:
        if event.button != 1:
            return
        self._drag_origin = (event.screen_x, self._offset_x)
        self._dragged = False
        if self.max_offset > 0:
            self.capture_mouse()

    def _on_mouse_move(self, event: MouseMove) -> None:
        if self._drag_origin is None:
            return
        origin_x, start_offset = self._drag_origin
        dx = event.screen_x - origin_x
        if dx != 0:
            self._dragged = True
            self.scroll_to_offset(start_offset - dx)

    async def _on_mouse_up(self, event: MouseUp) -> None:
        if self._drag_origin is None:
            return
        was_dragged = self._dragged
        self._drag_origin = None
        self._dragged = False
        self.release_mouse()
        if was_dragged:
            return
        if self.max_offset > 0:
            # Clicking the left or right overflow indicator steps along the ATR.
            if event.x == 0 and self._offset_x > 0:
                self.scroll_by(-self._ARROW_STEP)
                return
            if event.x >= self.size.width - 1 and self._offset_x < self.max_offset:
                self.scroll_by(self._ARROW_STEP)
                return
        # A plain click on the value copies it, as the one place the ATR is shown whole.
        if self._atr_text:
            self.app.copy_to_clipboard(self._atr_text)
            self.notify(f"ATR copied ({len(self._atr_bytes)}B)", title="ATR", markup=False)
