"""Running the bridge with the web front end (``badsim-console --web``).

The same ``BridgeController`` the TUI runs, with a page for a front end: what it reports
goes to the pages as events, and what the pages ask for comes back to it on the event loop.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import sys
from collections.abc import Callable
from typing import TextIO

from badsim_framework import fileinfo
from badsim_framework.ble_transport import ScanningBleLink
from badsim_framework.config import BridgeConfig
from badsim_framework.events import BridgeSink
from badsim_framework.server import SwiccServer
from badsim_framework.tui.controller import BridgeController
from badsim_framework.tui.sink import TuiLoggingHandler
from badsim_framework.web.api import WebApi
from badsim_framework.web.server import WebServer
from badsim_framework.web.state import WebState


def _announce(url: str) -> None:
    """Tell where the page is: the terminal shows nothing else."""
    print(f"Web GUI on {url}  (Ctrl+C stops the bridge)", flush=True)


async def serve_web(
    config: BridgeConfig,
    *,
    host: str,
    port: int,
    announce: Callable[[str], None] = _announce,
    ble_factory: Callable[..., ScanningBleLink] | None = None,
    server_factory: Callable[..., SwiccServer] | None = None,
) -> int:
    """Run the bridge with the web front end until a page quits it or it is interrupted.

    ``announce`` hears the URL to open, once the page can be reached.  The exit code is 0,
    or 1 when the page cannot be served at ``host:port``.
    """
    state = WebState()
    # The files' names are the specifications', which pySim reads while the page is served:
    # the whole tree is said again when they are in.
    fileinfo.on_ready(state.files_renamed)
    controller = BridgeController(
        config,
        on_apdu=state.on_apdu,
        on_log=state.on_log,
        on_state=state.on_state,
        ble_factory=ble_factory,
        server_factory=server_factory,
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    verbose = _VerboseLogging(config, controller.sink)
    api = WebApi(
        controller, state, on_quit=lambda: _stop(loop, stop), on_verbose=verbose.set_enabled
    )
    state.on_state(controller.snapshot())

    # The page is served before the bridge starts: a port that cannot be bound is reported
    # without a BLE scan having been begun.
    server = WebServer(api)
    try:
        url = server.start(host, port)
    except OSError as exc:
        _report(f"cannot serve the web GUI on {host}:{port}: {exc}")
        controller.capture.close()
        return 1

    try:
        verbose.apply_initial()
        controller.start()
        announce(url)
        for sig in (signal.SIGINT, signal.SIGTERM):
            # Windows ProactorEventLoop does not support add_signal_handler; Ctrl+C
            # then surfaces as KeyboardInterrupt, which asyncio.run lets through.
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, stop.set)
        await stop.wait()
        return 0
    finally:
        verbose.close()
        api.stop_accepting()
        state.publish("stopped", {})
        api.end_streams()
        server.stop()
        await controller.stop()


def run_web(config: BridgeConfig, *, host: str, port: int) -> int:
    """Run the bridge with the web front end; returns the process exit code."""
    # Silence standard logging: what the bridge reports is on the page.
    logging.basicConfig(level=logging.CRITICAL + 1, handlers=[logging.NullHandler()])
    # pySim takes a moment to import: the files' names are read while the page comes up.
    fileinfo.start_loading()
    try:
        return asyncio.run(serve_web(config, host=host, port=port))
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        _report(str(exc) or type(exc).__name__)
        return 1


def _stop(loop: asyncio.AbstractEventLoop, stop: asyncio.Event) -> None:
    """End the run from another thread; the page's Quit lands here on an HTTP thread."""
    with contextlib.suppress(RuntimeError):  # the loop is closing already
        loop.call_soon_threadsafe(stop.set)


def _report(message: str, stream: TextIO = sys.stderr) -> None:
    """Say what went wrong; standard logging is silenced, so it is said directly."""
    print(f"badsim-console: {message}", file=stream)


class _VerboseLogging:
    """The package's debug logging, into the event log while it is wanted.

    With ``-v``, or the Settings menu's toggle, the package's log records reach the event
    log as DEBUG lines, as the TUI's do.  The wanted state arrives through
    :meth:`set_enabled` from the API; ``apply_initial`` and ``close`` put the handler in
    and take it back out around the run.
    """

    def __init__(self, config: BridgeConfig, sink: BridgeSink) -> None:
        self._config = config
        self._sink = sink
        self._handler: logging.Handler | None = None
        self._level: int | None = None

    def apply_initial(self) -> None:
        """Put the handler in, or not, as the config asked for it at startup."""
        package = logging.getLogger("badsim_framework")
        self._level = package.level
        if self._config.verbose:
            self.set_enabled(True)

    def set_enabled(self, enabled: bool) -> None:
        """Install or remove the handler, as the toggle asks; the flag itself is set
        already, by whoever heard of the toggle first."""
        package = logging.getLogger("badsim_framework")
        if enabled and self._handler is None:
            package.setLevel(logging.DEBUG)
            handler: logging.Handler = TuiLoggingHandler(self._sink)
            handler.setFormatter(logging.Formatter("%(message)s"))
            package.addHandler(handler)
            self._handler = handler
        elif not enabled and self._handler is not None:
            package.removeHandler(self._handler)
            self._handler = None
            if self._level is not None:
                package.setLevel(self._level)
                self._level = None

    def close(self) -> None:
        """Take the handler back out, and the logger's level with it."""
        if self._handler is not None:
            self.set_enabled(False)
        elif self._level is not None:
            logging.getLogger("badsim_framework").setLevel(self._level)
            self._level = None
