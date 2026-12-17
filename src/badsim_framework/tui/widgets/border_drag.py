"""A panel whose own border is the seam: the mouse drags it to give the panel another size."""

from __future__ import annotations

from typing import ClassVar, Literal

from textual.events import Leave, MouseDown, MouseMove, MouseUp
from textual.widget import Widget

#: A border cell that resizes the panel it belongs to.
Edge = Literal["left", "right", "top", "bottom"]

#: The way a seam runs along each edge: the side ones size width, the top and bottom height.
_AXES: dict[Edge, Literal["x", "y"]] = {
    "left": "x",
    "right": "x",
    "top": "y",
    "bottom": "y",
}

#: The edges a panel grows across: dragging the other two inward takes room from it.
_EDGES_THAT_GROW: frozenset[Edge] = frozenset(("right", "bottom"))


class DragBorder(Widget):
    """A panel one of whose border cells the mouse drags to give the panel another size.

    Mixed into a panel's own bases ahead of its container: the panel says which of its
    border cells are seams (``drag_edges`` — the side facing the panel it trades size
    with), how far it goes: never smaller than ``drag_minimum``, never bigger than what
    leaves the other siblings that take the room left over (the stylesheet's ``1fr`` ones)
    ``drag_reserve`` cells.  A panel sized in cells by the stylesheet can always be brought
    back to that size.

    Where the seam used to sit as a cell of its own, the border is it: the border lights
    up under the pointer and while it drags (``-seam-hot``, ``-seam-drag``), and a drag
    selects no text.
    """

    ALLOW_SELECT: ClassVar[bool] = False
    """A drag moves the border; it selects no text."""

    #: The border cells that resize the panel; the app may rewrite it (Controls' seam
    #: crosses over when the panels swap sides).
    drag_edges: frozenset[Edge] = frozenset()

    #: The panel is never made smaller than this, in cells.
    drag_minimum: int = 0

    #: Cells the other panels keep when this one grows as far as it may.
    drag_reserve: int = 0

    #: The border under a drag, where the mouse went down, and the panel's size then;
    #: None while no drag is on.
    _dragged_from: tuple[Edge, int, int] | None = None

    #: The panel's cell size as the stylesheet gives it (0 when it uses a flexible unit).
    _natural: int | None = None

    # -- Dragging -----------------------------------------------------------------

    async def _on_mouse_down(self, event: MouseDown) -> None:
        edge = self._edge_at(event)
        if edge is None or event.button != 1:
            return
        self._dragged_from = (edge, self._position(edge, event), self._measure(edge))
        # The mouse is captured: the moves reach the border wherever the pointer goes.
        self.capture_mouse()
        self.add_class("-seam-drag")

    def _on_mouse_move(self, event: MouseMove) -> None:
        if self._dragged_from is None:
            # Not dragged: the border lights up only while the pointer is on one of its
            # cells, and `Leave` puts the light out when the pointer goes elsewhere.
            self.set_class(self._edge_at(event) is not None, "-seam-hot")
            return
        edge, origin, size = self._dragged_from
        delta = self._position(edge, event) - origin
        new_size = size + delta if edge in _EDGES_THAT_GROW else size - delta
        self._set_size(new_size, _AXES[edge])

    async def _on_mouse_up(self, event: MouseUp) -> None:
        if self._dragged_from is None:
            return
        self._dragged_from = None
        self.release_mouse()
        self.remove_class("-seam-drag")

    def _on_leave(self, event: Leave) -> None:
        if self._dragged_from is None:
            self.remove_class("-seam-hot")

    # -- The pointer's place and the panel's size ---------------------------------

    def _edge_at(self, event: MouseDown | MouseMove) -> Edge | None:
        """The border cell the pointer is on, where it is one the panel resizes by."""
        region = self.region
        dx = event.screen_x - region.x
        dy = event.screen_y - region.y
        if not (0 <= dx < region.width and 0 <= dy < region.height):
            return None
        for edge in self.drag_edges:
            if edge == "left" and dx == 0:
                return edge
            if edge == "right" and dx == region.width - 1:
                return edge
            if edge == "top" and dy == 0:
                return edge
            if edge == "bottom" and dy == region.height - 1:
                return edge
        return None

    def _position(self, edge: Edge, event: MouseDown | MouseMove) -> int:
        return event.screen_x if _AXES[edge] == "x" else event.screen_y

    def _measure(self, edge: Edge) -> int:
        """The panel's width or height along the seam, border and padding included."""
        size = self.outer_size
        return size.width if _AXES[edge] == "x" else size.height

    def _set_size(self, size: int, axis: Literal["x", "y"]) -> None:
        """Give the panel ``size`` cells, as far as it may take."""
        # The other panels that take the room left over have it now: the panel grows into theirs.
        spare = sum(self._measure_of(widget, axis) for widget in self._flexible_siblings(axis))
        spare -= self.drag_reserve
        widest = max(
            self.drag_minimum,
            self._natural_size(axis),
            self._measure_of(self, axis) + max(0, spare),
        )
        size = min(max(size, self.drag_minimum), widest)
        # Only another size is a new layout: the mouse moves on where the border cannot.
        if self._cells(axis) != size:
            if axis == "x":
                self.styles.width = size
            else:
                self.styles.height = size

    def _natural_size(self, axis: Literal["x", "y"]) -> int:
        """The panel's cell size as the stylesheet gives it, or 0 for flexible units.

        Read the first time it is wanted, before a drag writes an inline cell size: a panel
        sized in cells can always return to its stylesheet size even in a narrow terminal,
        while a flexible ``1fr`` panel respects ``drag_reserve`` dynamically.
        """
        if self._natural is None:
            cells = self._cells(axis)
            self._natural = cells if cells is not None else 0
        return self._natural

    def _cells(self, axis: Literal["x", "y"]) -> int | None:
        """The panel's styled width or height in cells; None where it is in other units."""
        return self._styled_cells(self, axis)

    def _measure_of(self, widget: Widget, axis: Literal["x", "y"]) -> int:
        """The widget's width or height, border and padding included."""
        size = widget.outer_size
        return size.width if axis == "x" else size.height

    def _styled_cells(self, widget: Widget, axis: Literal["x", "y"]) -> int | None:
        styled = widget.styles.width if axis == "x" else widget.styles.height
        return styled.cells if styled is not None else None

    def _flexible_siblings(self, axis: Literal["x", "y"]) -> list[Widget]:
        """The other panels beside the seam that take what room is left over."""
        parent = self.parent
        if parent is None:
            return []
        return [
            widget
            for widget in parent.displayed_children
            if widget is not self and self._takes_the_room_left(widget, axis)
        ]

    def _takes_the_room_left(self, widget: Widget, axis: Literal["x", "y"]) -> bool:
        """Whether the widget has the room the others leave (the stylesheet's ``1fr`` ones)."""
        styled = widget.styles.width if axis == "x" else widget.styles.height
        return not widget.styles.is_docked and styled is not None and styled.is_fraction
