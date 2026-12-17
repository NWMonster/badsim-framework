"""The proactive builder: a command of the catalog picked from a dropdown, its parameters
laid out as a form, and Generate, which writes what was filled in into the proactive box.

The form is drawn straight from the catalog (:mod:`badsim_framework.cat_build`): a parameter is
a row — its label, then a box, a dropdown or a switch by its kind — holding its default,
unless another command left a value by the same name.  Generate only fills the box and what
reads it; arming the command stays the Arm button's to do.
"""

from __future__ import annotations

import textwrap
from typing import Any

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Button, Input, Select, Static

from badsim_framework.apdu import fmt_hex
from badsim_framework.cat_build import (
    COMMANDS,
    CommandSpec,
    Param,
    build_proactive,
    command_by_id,
    field_id,
)

#: What the hint line says while no field of the form has the focus.
_HINT_IDLE = "Pick a command: its parameters come up below, their defaults filled in"


class PaBuilder(Vertical):
    """The builder under the proactive box: pick a command, fill in its parameters, and
    Generate writes the command's hex into the box above."""

    class Generated(Message):
        """A command was built; ``raw_hex`` is what the proactive box is to hold."""

        def __init__(self, raw_hex: str) -> None:
            super().__init__()
            self.raw_hex = raw_hex

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        #: The command whose form is up; ``None`` until one is picked.
        self._spec: CommandSpec | None = None
        #: What the forms held, by parameter name: a command that asks for the same
        #: parameter finds it filled in as it was left.
        self._kept: dict[str, object] = {}
        #: The rows the hint line is kept at for the command whose form is up, at the width
        #: it was last measured; ``0`` until it could be.
        self._hint_rows = 0

    def compose(self) -> ComposeResult:
        yield Static("BUILDER", classes="ctrl-section-label")
        yield Static("Generate fills the hex box above", classes="ctrl-hint")
        yield Select(
            [(spec.name, spec.id) for spec in COMMANDS],
            prompt="Build a command…",
            id="pa-build-cmd",
            compact=True,
        )
        yield Static(_HINT_IDLE, id="pa-build-hint", classes="ctrl-hint")
        yield Vertical(id="pa-build-fields")
        yield Button(
            "Generate", id="act-pa-build", classes="ctrl-send-btn ctrl-fill-btn", disabled=True
        )

    def on_mount(self) -> None:
        # The hint line speaks of the field that has the focus.  Focus does not bubble, so
        # the screen's focused widget is what is watched for it, as the panel does for its box.
        self.watch(self.screen, "focused", self._on_focus_moved, init=False)

    @on(Select.Changed, "#pa-build-cmd")
    async def _on_command_chosen(self, event: Select.Changed) -> None:
        spec = None if event.value is Select.NULL else command_by_id(str(event.value))
        await self._show(spec)

    async def _show(self, spec: CommandSpec | None) -> None:
        """Ask for ``spec``'s parameters, or for none of them where ``spec`` is ``None``."""
        self._remember()
        self._spec = spec
        fields = self.query_one("#pa-build-fields", Vertical)
        # The rows go and come back rebuilt: the removal is waited out, or the controls
        # mounted onto it would share the ids of the ones still being taken away.
        await fields.remove_children()
        await fields.mount_compose(self._compose_fields(spec))
        self.query_one("#act-pa-build", Button).disabled = spec is None
        self._fit_hint()

    def on_resize(self) -> None:
        # The rows a text takes depend on how wide the line is: a pane dragged narrower
        # asks for more of them.
        self._fit_hint()

    def _fit_hint(self) -> None:
        """Keep the hint line at one height for the command whose form is up, come which
        field has the focus: as many rows as the longest of what it can say takes at its
        width.  Were it to grow and shrink with each text, the fields under it would move
        with every move of the focus, and a switch would slip from under the pointer that
        pressed it."""
        hint = self.query("#pa-build-hint").first()
        if not isinstance(hint, Static):  # resized before its own children are up
            return
        width = hint.content_size.width
        if width <= 0:  # not laid out yet; its first resize comes with the width
            return
        lines = [_HINT_IDLE]
        for param in self._spec.params if self._spec is not None else ():
            if param.hint:
                lines.append(f"{param.label}: {param.hint}")
        rows = max(len(textwrap.wrap(line, width, break_on_hyphens=False)) or 1 for line in lines)
        if rows != self._hint_rows:
            self._hint_rows = rows
            hint.styles.min_height = rows

    def _compose_fields(self, spec: CommandSpec | None) -> ComposeResult:
        if spec is None:
            return
        for param in spec.params:
            value = self._initial(param)
            with Horizontal(classes="ctrl-field-row"):
                yield Static(param.label, classes="ctrl-field-label")
                match param.kind:
                    case "flag":
                        on = value is True
                        classes = "ctrl-act-btn ctrl-flag-btn" + (" -selected" if on else "")
                        yield Button("ON" if on else "OFF", id=field_id(param), classes=classes)
                    case "choice":
                        yield Select(
                            param.choices,
                            value=value,
                            allow_blank=False,
                            id=field_id(param),
                            compact=True,
                        )
                    case _:
                        yield Input(
                            str(value),
                            placeholder="needed" if param.required else _short(param.hint),
                            id=field_id(param),
                            classes="pa-build-input",
                        )

    def _initial(self, param: Param) -> str | int | bool:
        """What a field starts out holding: what was kept for its parameter where its kind
        still takes it — a choice only among its own — else the parameter's default."""
        kept = self._kept.get(param.name)
        if param.kind == "flag" and isinstance(kept, bool):
            return kept
        if param.kind == "choice" and isinstance(kept, int):
            choices = {chosen for _, chosen in param.choices}
            return kept if kept in choices else param.default
        if param.kind != "choice" and param.kind != "flag" and isinstance(kept, str):
            return kept
        return param.default

    def _remember(self) -> None:
        """Keep what the form holds, by parameter name, before it goes."""
        if self._spec is not None:
            for param in self._spec.params:
                self._kept[param.name] = self._value_of(param)

    def _value_of(self, param: Param) -> object:
        """What ``param``'s field holds: the text typed, the value chosen, or on or off."""
        field = self.query(f"#{field_id(param)}").first()
        if isinstance(field, Input):
            return field.value
        if isinstance(field, Select):
            return None if field.value is Select.NULL else field.value
        if isinstance(field, Button):
            return field.has_class("-selected")
        return None

    def _on_focus_moved(self, was_focused: Widget | None, focused: Widget | None) -> None:
        self._speak_of(focused)

    def _speak_of(self, focused: Widget | None) -> None:
        """The hint line says what the field that has the focus — or is the dropdown of —
        is for; the builder's own line while it is none of them."""
        line = _HINT_IDLE
        spec = self._spec
        if spec is not None and focused is not None:
            for widget in focused.ancestors_with_self:
                param = next((p for p in spec.params if field_id(p) == widget.id), None)
                if param is not None:
                    line = f"{param.label}: {param.hint}" if param.hint else _HINT_IDLE
                    break
        # As text, not as markup: a hint is the specification's wording, brackets and all.
        self.query_one("#pa-build-hint", Static).update(Text(line))

    @on(Button.Pressed, ".ctrl-flag-btn")
    def _on_flag(self, event: Button.Pressed) -> None:
        # A switch is its own state: the button says on or off, and wears the highlight on.
        event.stop()
        on = not event.button.has_class("-selected")
        event.button.set_class(on, "-selected")
        event.button.label = "ON" if on else "OFF"

    @on(Button.Pressed, "#act-pa-build")
    def _on_generate(self) -> None:
        spec = self._spec
        if spec is None:
            return
        values = {param.name: self._value_of(param) for param in spec.params}
        try:
            cmd = build_proactive(spec.id, values)
        except ValueError as exc:
            # What was filled in stays to be corrected; what is wrong with it is said.
            self.notify(str(exc), title="BUILDER", severity="error", markup=False)
            return
        self.post_message(self.Generated(fmt_hex(cmd)))

    @on(Input.Submitted, ".pa-build-input")
    def _on_field_submitted(self) -> None:
        # Enter in any box of the form is Generate, as the button is out of reach below.
        self._on_generate()


def _short(hint: str) -> str:
    """The first clause of a hint, for the greyed text of a box that holds nothing yet."""
    return hint.split("; ")[0]
