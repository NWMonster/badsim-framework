"""The BIP RUN panel under the builder: an address, a port and a few choices, and a button a
command — Arm, Connect, Disconnect, Send, Receive — each of which arms its command and reads
the TERMINAL RESPONSE back, into the RUN list under the buttons.

One click is one exchange, as :mod:`badsim_framework.bip` lays it out; the device is the app's to
drive: a click goes up as ``StepRequested``, and the lines come back through :meth:`BipRunner.say`
as the exchange goes on.  The list is the session in order — what was armed, what the device
said of it, what the terminal answered — from Connect through Send and Receive to Disconnect,
each exchange under the last.
"""

from __future__ import annotations

from typing import Any

from rich.text import Text
from textual import on
from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.message import Message
from textual.widgets import Button, Input, Select, Static

from badsim_framework import bip

#: What the RUN list says before a step has run.
_RUN_EMPTY = "(no step run yet)"

#: How each tone of a line looks in the list.
_TONES: dict[bip.Tone, str] = {
    "title": "bold bright_cyan",
    "hex": "dim",
    "ok": "bold bright_green",
    "warn": "bold bright_yellow",
    "err": "bold bright_red",
    "dim": "dim",
    "": "",
}

#: The boxes of the panel that take text, by the name :func:`badsim_framework.bip.build_step` knows
#: their option by.
_BOXES = ("host", "port", "buffer", "channel", "data", "rx-len", "wait")

#: The dropdowns of the panel, by theirs.
_CHOICES = ("transport", "link", "coding")


def _field(label: str, control: Input | Select[str]) -> ComposeResult:
    """A box of the panel: its name, then the box — laid out as a parameter of the builder is."""
    with Horizontal(classes="ctrl-field-row"):
        yield Static(label, classes="ctrl-field-label")
        yield control


class BipRunner(Vertical):
    """The RUN panel under the builder: an address and a few boxes, a button a BIP command, and
    the RUN list, where every click leaves what it armed and what the terminal answered."""

    class StepRequested(Message):
        """A button of the panel was pressed: ``step`` is what it asked for, and ``options`` what
        the boxes hold, by their names."""

        def __init__(self, step: str, options: dict[str, str]) -> None:
            super().__init__()
            self.step = step
            self.options = options

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        #: The RUN list so far: a step under the last.
        self._list = Text(_RUN_EMPTY, style="dim")

    def compose(self) -> ComposeResult:
        yield Static("BIP RUN", classes="ctrl-section-label")
        yield Static(
            "Each click arms one command and reads the terminal's answer",
            classes="ctrl-hint ctrl-hint-wrap",
        )
        yield from _field(
            "HOST",
            Input(placeholder="IPv4, like 192.168.1.10", id="bip-host", classes="bip-run-input"),
        )
        yield from _field(
            "PORT",
            Input(placeholder="1..65535, in decimal", id="bip-port", classes="bip-run-input"),
        )
        yield from _field(
            "TRANSPORT",
            Select(
                [(f"{name} ({code:02X})", key) for key, (code, name) in bip.TRANSPORTS.items()],
                value="tcp",
                allow_blank=False,
                id="bip-transport",
                compact=True,
            ),
        )
        yield from _field(
            "LINK",
            Select(
                [(said, key) for key, said in bip.LINKS.items()],
                value="immediate",
                allow_blank=False,
                id="bip-link",
                compact=True,
            ),
        )
        yield from _field(
            "BUFFER",
            Input("512", placeholder="bytes, 0..65535", id="bip-buffer", classes="bip-run-input"),
        )
        yield from _field(
            "CHANNEL",
            Input(
                "1",
                placeholder="1..7; Connect fills it in",
                id="bip-channel",
                classes="bip-run-input",
            ),
        )
        yield from _field(
            "DATA",
            Input(
                placeholder="to send: hex, like 48 65, or text",
                id="bip-data",
                classes="bip-run-input",
            ),
        )
        yield from _field(
            "CODING",
            Select(
                [(said, key) for key, said in bip.CODINGS.items()],
                value="hex",
                allow_blank=False,
                id="bip-coding",
                compact=True,
            ),
        )
        yield from _field(
            "RX LEN",
            Input(
                "255", placeholder="1..255 bytes to read", id="bip-rx-len", classes="bip-run-input"
            ),
        )
        yield from _field(
            "WAIT",
            Input(
                "10",
                placeholder="seconds for the answer, 1..3600",
                id="bip-wait",
                classes="bip-run-input",
            ),
        )
        yield Static(
            "Arm: the box's command as it is · the rest: built from these boxes",
            classes="ctrl-hint ctrl-hint-wrap",
        )
        # The buttons in the order a session goes: Connect, Send, Receive, Disconnect, with
        # Arm — the box's own command — first.
        with Horizontal(classes="ctrl-row"):
            yield Button("Arm", id="act-bip-arm", classes="ctrl-act-btn bip-run-btn")
            yield Button(
                "Connect", id="act-bip-connect", classes="ctrl-send-btn ctrl-fill-btn bip-run-btn"
            )
            yield Button("Send", id="act-bip-send", classes="ctrl-act-btn bip-run-btn")
        with Horizontal(classes="ctrl-row"):
            yield Button("Receive", id="act-bip-receive", classes="ctrl-act-btn bip-run-btn")
            yield Button("Disconnect", id="act-bip-disconnect", classes="ctrl-act-btn bip-run-btn")
            wipe = Button("×", id="act-bip-wipe", classes="ctrl-cell-btn")
            wipe.styles.line_pad = 0
            yield wipe
        # The RUN list: what was armed and what was answered, wrapping where a line is long —
        # it is words as much as hex — and scrolled to its end as it grows.
        pane = Vertical(id="bip-run")
        pane.border_title = "RUN"
        with pane, VerticalScroll(id="bip-run-scroll"):
            yield Static(self._list, id="bip-run-view")

    @on(Button.Pressed, ".bip-run-btn")
    def _on_step(self, event: Button.Pressed) -> None:
        # A step is the app's to run, on the device; the panel's own action buttons are not these.
        event.stop()
        step = (event.button.id or "").removeprefix("act-bip-")
        self.post_message(self.StepRequested(step, self.options()))

    @on(Button.Pressed, "#act-bip-wipe")
    def _on_wipe(self, event: Button.Pressed) -> None:
        # The list alone: what the device has armed stays as it is.
        event.stop()
        self._list = Text(_RUN_EMPTY, style="dim")
        self.query_one("#bip-run-view", Static).update(self._list)

    def options(self) -> dict[str, str]:
        """What the boxes hold, by the names :func:`badsim_framework.bip.build_step` takes."""
        held: dict[str, str] = {}
        for name in _BOXES:
            held[name.replace("-", "_")] = self.query_one(f"#bip-{name}", Input).value
        for name in _CHOICES:
            chosen = self.query_one(f"#bip-{name}", Select).value
            held[name] = str(chosen)
        return held

    def say(self, line: bip.Line) -> None:
        """Add ``line`` to the RUN list — a step's title under an empty line, the rest of the
        step one column in under it — and keep the list's end in view."""
        if line.tone == "title" and self._list.plain != _RUN_EMPTY:
            self._list.append("\n")
        if self._list.plain == _RUN_EMPTY:
            self._list = Text()
        under = "" if line.tone == "title" else " "
        self._list.append(under + line.text + "\n", style=_TONES[line.tone])
        self.query_one("#bip-run-view", Static).update(self._list)
        self.query_one("#bip-run-scroll", VerticalScroll).scroll_end(animate=False)

    def busy(self, on: bool) -> None:
        """A click is running, or has ended: the buttons wait for it, or take clicks again."""
        for button in self.query(".bip-run-btn"):
            button.disabled = on

    def answered(self, answer: bip.Answer | None) -> None:
        """A click ended.  A channel the terminal gave goes into the CHANNEL box, for the steps
        that go down it."""
        if answer is not None and answer.channel:
            self.query_one("#bip-channel", Input).value = str(answer.channel)
