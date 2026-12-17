"""Rich ``Text`` styles of the widgets, by traffic kind, status severity and event kind.

Keeping them in one place makes the table, the inspector and the event log agree.

The interface wears GitHub Dark and may wear no other scheme: ``GITHUB_DARK`` is the
Textual theme ``BridgeTuiApp`` registers and pins itself to, and ``GITHUB_DARK_TERMINAL``
is what the widgets' colour names (``cyan``, ``bright_green``, and friends) resolve to —
so a terminal of any palette shows the same colours as the web GUI (``BridgeTuiApp``,
``styles.tcss`` and the web GUI's ``style.css`` all take their colours from this scheme).
"""

from __future__ import annotations

from rich.terminal_theme import TerminalTheme
from textual.theme import Theme

from badsim_framework.config import BridgeMode
from badsim_framework.events import EventKind, Severity, TrafficKind
from badsim_framework.terminal_profile import ClassSupport

#: GitHub Dark, the palette this interface wears everywhere, the web GUI's own.  The
#: accents give the meanings the traffic speaks of — red is an error, green ok, yellow a
#: warning, blue the direction of a flow, violet a pass-through, and cyan a proxy — and
#: white and grey say foreground and muted.
GITHUB_DARK = Theme(
    name="github-dark",
    primary="#58a6ff",
    secondary="#bc8cff",
    accent="#d2a8ff",
    warning="#d29922",
    error="#f85149",
    success="#3fb950",
    foreground="#e6edf3",
    background="#0d1117",
    surface="#161b22",
    panel="#161b22",
    boost="#21262d",
    dark=True,
    variables={
        "block-cursor-background": "#58a6ff",
        "block-cursor-foreground": "#0d1117",
        "block-cursor-text-style": "none",
        "footer-key-foreground": "#58a6ff",
        "input-selection-background": "#1f6feb 40%",
        "button-color-foreground": "#ffffff",
    },
)

#: The same scheme, as the sixteen ANSI slots (GitHub's own Dark Default terminal
#: colours): the names the widgets' ``Text`` styles use resolve through it, so ``cyan``
#: is GitHub's cyan whatever the terminal wears.  The plain ``white`` sits a step under
#: the bright one, as the web GUI's ``--text`` sits under its ``--white``.
GITHUB_DARK_TERMINAL = TerminalTheme(
    (13, 17, 23),
    (230, 237, 243),
    [
        (72, 79, 88),  # black
        (255, 123, 114),  # red
        (63, 185, 80),  # green
        (210, 153, 34),  # yellow
        (88, 166, 255),  # blue
        (188, 140, 255),  # magenta
        (57, 197, 207),  # cyan
        (201, 209, 217),  # white
    ],
    [
        (110, 118, 129),  # bright black: the grey
        (255, 161, 152),  # bright red
        (126, 231, 135),  # bright green
        (242, 204, 96),  # bright yellow
        (121, 192, 255),  # bright blue
        (210, 168, 255),  # bright magenta
        (86, 212, 221),  # bright cyan
        (240, 246, 252),  # bright white
    ],
)

KIND_STYLES: dict[TrafficKind, str] = {
    TrafficKind.PROXY: "bold bright_cyan",
    TrafficKind.PASS: "bold bright_magenta",
    TrafficKind.DIRECT: "bold bright_yellow",
}

SW_STYLES: dict[str, str] = {
    "ok": "bold bright_green",
    "warn": "bold bright_yellow",
    "err": "bold bright_red",
}

BADGE_STYLES: dict[EventKind, str] = {
    EventKind.SYS: "bold white",
    EventKind.CTRL: "bold cyan",
    EventKind.RESET: "bold bright_blue",
    EventKind.WARN: "bold bright_yellow",
    EventKind.ERROR: "bold bright_red",
    EventKind.DEBUG: "dim magenta",
}

MESSAGE_STYLES: dict[Severity, str] = {
    Severity.INFO: "white",
    Severity.WARN: "bright_yellow",
    Severity.ERR: "bright_red",
}

MODE_STYLES: dict[BridgeMode, str] = {
    BridgeMode.PROXY_PASSTHROUGH: "bold bright_cyan",
    BridgeMode.PROXY: "bold cyan",
    BridgeMode.DIRECT: "bold bright_yellow",
}

#: How a Card Application Toolkit class is shown in a TERMINAL PROFILE's list of them: the
#: glyph, then the style — a filled dot for supported, a half one for partly, an empty one
#: for not.
CLASS_STYLES: dict[ClassSupport, tuple[str, str]] = {
    ClassSupport.YES: ("●", "bold bright_green"),
    ClassSupport.PARTIAL: ("◐", "bold bright_yellow"),
    ClassSupport.NO: ("○", "dim"),
}
