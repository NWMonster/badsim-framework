"""Web front end of the console (``badsim-console --web``).

A page in the browser with the TUI's features, served by the standard library only:
``state.py`` keeps what the bridge reported, ``api.py`` takes the page's commands,
``server.py`` speaks HTTP, and ``app.py`` runs the lot next to a ``BridgeController``.
"""

from badsim_framework.config import BridgeConfig
from badsim_framework.web.app import run_web

__all__ = [
    "BridgeConfig",
    "run_web",
]
