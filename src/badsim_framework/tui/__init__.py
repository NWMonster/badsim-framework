"""Textual front end of the console (``badsim-console --tui``)."""

from badsim_framework.config import BridgeConfig
from badsim_framework.tui.app import BridgeTuiApp, run_tui

__all__ = [
    "BridgeConfig",
    "BridgeTuiApp",
    "run_tui",
]
