"""The web front end's API: what a page can read and what it can ask the bridge to do.

Everything here runs on the HTTP server's threads.  The bridge is driven from its runner's
event loop, so a command is scheduled onto it; what the command then reports comes back
through :class:`~badsim_framework.web.state.WebState`, not in the response: the page hears of
it in its event log.
"""

from __future__ import annotations

import asyncio
import queue
from collections.abc import Callable, Coroutine
from enum import StrEnum
from functools import partial
from pathlib import Path
from typing import Any, TypeVar, cast

from badsim_framework import bip
from badsim_framework.apdu import fmt_hex, parse_apdu_hex
from badsim_framework.cat import decode_proactive_command
from badsim_framework.cat_build import build_proactive, commands_to_json
from badsim_framework.ccm_protocol import parse_atr_hex
from badsim_framework.config import BRIDGE_MODES, BridgeMode
from badsim_framework.proactive import parse_proactive_hex
from badsim_framework.tui.capture import capture_path_status, load_path_status
from badsim_framework.tui.controller import BridgeController
from badsim_framework.web.state import WebState, cat_to_json, path_from_json

T = TypeVar("T")

#: Seconds a page waits for a command before it is told the bridge is not answering.
COMMAND_TIMEOUT = 30.0


class WebError(Exception):
    """A request the API refuses, with the HTTP status to answer it with."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class Command(StrEnum):
    """What a page can ask for; the value is the ``action`` of a command."""

    PING = "ping"
    SYNC_ATR = "sync_atr"
    SET_ATR = "set_atr"
    RECONNECT = "reconnect"
    SHOW_DEVICES = "show_devices"
    HIDE_DEVICES = "hide_devices"
    CHOOSE_DEVICE = "choose_device"
    RESCAN_DEVICES = "rescan_devices"
    GO_OFFLINE = "go_offline"
    SWSIM_CONFIG = "swsim_config"
    TOGGLE_FALLBACK = "toggle_fallback"
    SET_MODE = "set_mode"
    CYCLE_MODE = "cycle_mode"
    TOGGLE_SYNC_ATR = "toggle_sync_atr"
    SET_TIMEOUT = "set_timeout"
    SET_VERBOSE = "set_verbose"
    CARD_XFER = "card_xfer"
    PROACTIVE_ARM = "proactive_arm"
    PROACTIVE_CLEAR = "proactive_clear"
    PROACTIVE_READ_TR = "proactive_read_tr"
    PROACTIVE_POLL = "proactive_poll"
    PROACTIVE_BUILD = "proactive_build"
    BIP_RUN = "bip_run"
    BIP_CLEAR = "bip_clear"
    CLEAR_RECORDS = "clear_records"
    CLEAR_LOG = "clear_log"
    SAVE_CAPTURE = "save_capture"
    LOAD_CAPTURE = "load_capture"
    QUIT = "quit"


def _failed(exc: BaseException) -> WebError:
    """The command went wrong; say how, in its own words."""
    return WebError(500, str(exc) or type(exc).__name__)


def _text(body: dict[str, Any], key: str) -> str:
    """The string argument ``key`` of a command."""
    value = body.get(key)
    if not isinstance(value, str):
        raise WebError(400, f'"{key}" must be a string')
    return value


def _mode(body: dict[str, Any]) -> BridgeMode:
    value = _text(body, "mode")
    try:
        return BridgeMode(value)
    except ValueError as exc:
        raise WebError(400, f"Unknown mode: {value!r}") from exc


def _options(body: dict[str, Any]) -> dict[str, str]:
    """The ``options`` of a BIP RUN click: what the panel's boxes hold, every one of them text."""
    options = body.get("options", {})
    if not isinstance(options, dict):
        raise WebError(400, '"options" must be an object of strings')
    if not all(isinstance(value, str) for value in options.values()):
        raise WebError(400, '"options" must be an object of strings')
    return cast("dict[str, str]", options)


class WebApi:
    """The web front end's view of one running bridge."""

    def __init__(
        self,
        controller: BridgeController,
        state: WebState,
        *,
        on_quit: Callable[[], None],
        on_verbose: Callable[[bool], None] | None = None,
    ) -> None:
        """Remember the bridge, and the event loop it runs on; construct on that loop.

        ``on_verbose`` hears the verbose debug logging's wanted state, to add or remove
        the handler that lets it reach the event log.
        """
        self._controller = controller
        self._state = state
        self._on_quit = on_quit
        self._on_verbose = on_verbose
        self._loop = asyncio.get_running_loop()
        self._closing = False

    # -- What a page reads ------------------------------------------------------

    def state(self) -> dict[str, Any]:
        """The latest status snapshot."""
        return self._state.state()

    def capture(self) -> dict[str, Any]:
        """The session capture as the save and quit dialogs need to know it.

        ``packets`` is the number of APDU exchanges the capture holds: they are all a
        capture file is made of.
        """
        capture = self._controller.capture
        return {
            "summary": capture.summary(),
            "path": str(capture.path) if capture.path is not None else None,
            "save_path": str(self._controller.capture_save_path()),
            "load_path": self._controller.capture_load_path(),
            "is_live": capture.is_live,
            "packets": capture.packet_count,
            "has_unsaved": capture.has_unsaved,
        }

    def check_path(self, raw: str) -> dict[str, Any]:
        """What saving the session to ``raw`` would do, or why it cannot be."""
        level, message = capture_path_status(raw)
        return {"level": level, "message": message}

    def check_load_path(self, raw: str) -> dict[str, Any]:
        """What loading the capture at ``raw`` would do, or why it cannot be."""
        level, message = load_path_status(raw)
        return {"level": level, "message": message}

    def op(self, raw_path: str, raw_index: str) -> dict[str, Any]:
        """One exchange on a file — the flow's number it was — with what the specifications
        read of its bytes alone, for the page's inspector to show under the file's list."""
        try:
            path = path_from_json(raw_path.split("/") if raw_path else [])
            index = int(raw_index)
        except ValueError as exc:
            raise WebError(400, "Not a file's path and an exchange's number") from exc
        try:
            return self._state.op(path, index)
        except LookupError as exc:
            raise WebError(404, str(exc)) from exc

    def decode_proactive(self, raw_hex: str) -> dict[str, Any]:
        """What pySim reads of a proactive command typed as hex, as the page reads it.

        The inspector's read of a FETCH's answer, of the box's bytes alone: the ``D0``
        BER-TLV container or the bare comprehension TLVs, whichever is typed.  Nothing
        under ``"proactive"`` says pySim is not in, and the hex alone stands.
        """
        try:
            cmd = parse_proactive_hex(raw_hex)
        except ValueError as exc:
            raise WebError(400, str(exc)) from exc
        said = decode_proactive_command(cmd)
        return {"proactive": None if said is None else cat_to_json(said)}

    def proactive_commands(self) -> dict[str, Any]:
        """The proactive commands the builder offers, each with the parameters it asks for;
        the page draws the builder's form from this."""
        return {"commands": commands_to_json()}

    def subscribe(self) -> queue.Queue[bytes]:
        """Join the event stream: a queue of frames, the next ones after a ``sync``."""
        return self._state.subscribe()

    def unsubscribe(self, subscriber: queue.Queue[bytes]) -> None:
        self._state.unsubscribe(subscriber)

    def end_streams(self) -> None:
        """End every page's stream; the bridge is stopping."""
        self._state.close()

    # -- What a page asks for ---------------------------------------------------

    def command(self, body: dict[str, Any]) -> dict[str, Any]:
        """Do what a page asked for.

        The answer only says that the command was accepted; what came of it is reported on
        the event stream.  Saving is the exception: its result is the answer itself, so that
        the page's dialog can show why a save failed.  Building a proactive command is the
        other: its bytes are the answer.  A raw APDU or a custom ATR that the bridge will not
        take is refused in the answer too, so that the page can keep what was typed; so are
        an address the swICC server cannot listen on, a device that is no longer in the list
        of those in range, and a parameter the builder cannot write.
        """
        if self._closing:
            raise WebError(503, "The bridge is stopping")
        action = body.get("action")
        try:
            command = Command(str(action))
        except ValueError as exc:
            raise WebError(400, f"Unknown action: {action!r}") from exc

        controller = self._controller
        match command:
            case Command.PING:
                self._on_loop(controller.ping())
            case Command.SYNC_ATR:
                self._on_loop(controller.sync_atr())
            case Command.SET_ATR:
                raw = _text(body, "hex")
                try:
                    parse_atr_hex(raw)
                except ValueError as exc:
                    raise WebError(400, str(exc)) from exc
                refused = self._on_loop(controller.set_custom_atr(raw))
                if refused is not None:
                    raise WebError(409, refused)
            case Command.RECONNECT:
                self._call_on_loop(controller.reconnect_ble)
            case Command.SHOW_DEVICES:
                self._call_on_loop(controller.show_devices)
            case Command.HIDE_DEVICES:
                self._call_on_loop(controller.hide_devices)
            case Command.RESCAN_DEVICES:
                self._call_on_loop(controller.rescan_devices)
            case Command.CHOOSE_DEVICE:
                address = _text(body, "address")
                if not self._call_on_loop(partial(controller.choose_device, address)):
                    raise WebError(404, f"No device at {address} is in the list; rescan")
            case Command.GO_OFFLINE:
                self._call_on_loop(controller.go_offline)
            case Command.SWSIM_CONFIG:
                host = _text(body, "host")
                port = _text(body, "port")
                listen = body.get("listen")
                if not isinstance(listen, bool):
                    raise WebError(400, '"listen" must be a boolean')
                refused = self._call_on_loop(
                    partial(controller.configure_swsim, host, port, listen)
                )
                if refused is not None:
                    raise WebError(409, refused)
            case Command.TOGGLE_FALLBACK:
                self._call_on_loop(controller.toggle_fallback_passthrough)
            case Command.SET_MODE:
                self._on_loop(controller.set_mode(_mode(body)))
            case Command.CYCLE_MODE:
                self._on_loop(self._cycle_mode())
            case Command.TOGGLE_SYNC_ATR:
                self._on_loop(controller.toggle_sync_atr())
            case Command.SET_TIMEOUT:
                refused = self._on_loop(controller.set_timeout_ms(_text(body, "ms")))
                if refused is not None:
                    raise WebError(400, refused)
            case Command.SET_VERBOSE:
                enabled = body.get("enabled")
                if not isinstance(enabled, bool):
                    raise WebError(400, '"enabled" must be a boolean')
                self._call_on_loop(partial(controller.set_verbose, enabled))
                if self._on_verbose is not None:
                    self._on_verbose(enabled)
            case Command.CARD_XFER:
                raw = _text(body, "hex")
                try:
                    parse_apdu_hex(raw)
                except ValueError as exc:
                    raise WebError(400, str(exc)) from exc
                refused = self._on_loop(controller.send_card_xfer(raw))
                if refused is not None:
                    raise WebError(409, refused)
            case Command.PROACTIVE_ARM:
                raw = _text(body, "hex")
                try:
                    parse_proactive_hex(raw)
                except ValueError as exc:
                    raise WebError(400, str(exc)) from exc
                refused = self._on_loop(controller.proactive_arm(raw))
                if refused is not None:
                    raise WebError(409, refused)
            case Command.PROACTIVE_CLEAR:
                self._on_loop(controller.proactive_clear())
            case Command.PROACTIVE_READ_TR:
                self._on_loop(controller.proactive_read_tr())
            case Command.PROACTIVE_POLL:
                self._on_loop(controller.proactive_poll_toggle())
            case Command.PROACTIVE_BUILD:
                built = self._build_proactive(_text(body, "command"), body.get("values", {}))
                return {"ok": True, "hex": fmt_hex(built)}
            case Command.BIP_RUN:
                self._start_bip_run(_text(body, "step"), _options(body))
            case Command.BIP_CLEAR:
                self._state.clear_bip()
            case Command.CLEAR_RECORDS:
                self._call_on_loop(self._clear_records)
            case Command.CLEAR_LOG:
                self._call_on_loop(self._clear_log)
            case Command.SAVE_CAPTURE:
                return {"path": str(self._save_capture(_text(body, "path")))}
            case Command.LOAD_CAPTURE:
                path, loaded, skipped = self._load_capture(_text(body, "path"))
                return {"path": str(path), "loaded": loaded, "skipped": skipped}
            case Command.QUIT:
                self._closing = True
                self._on_quit()
        return {"ok": True}

    def stop_accepting(self) -> None:
        """The bridge is stopping: commands are refused from now on."""
        self._closing = True

    def _start_bip_run(self, step: str, options: dict[str, str]) -> None:
        """Run one click of the BIP RUN panel on the bridge's loop, answering the page at
        once: a click takes as long as the reader takes to answer, and what comes of it —
        every line of the RUN list — reaches the page on the event stream, the end of the
        click after them, so that the page knows when its buttons may take another.
        """
        if step not in {name for name, _ in bip.STEPS}:
            raise WebError(400, f"No such BIP step: {step!r}")

        def say(line: bip.Line) -> None:
            self._state.on_bip({"text": line.text, "tone": line.tone})

        async def run() -> None:
            channel: int | None = None
            try:
                answered = await self._controller.bip_run(step, options, on_line=say)
                if answered is not None and answered.channel:
                    channel = answered.channel
            except Exception as exc:  # the page has to hear the click out, whatever came of it
                say(bip.Line(f"the click went wrong: {exc}", "err"))
            finally:
                self._state.on_bip({"done": True, "channel": channel})

        if self._loop.is_closed():  # asked of it before the coroutine is made, or it is never run
            raise WebError(503, "The bridge is stopping")
        asyncio.run_coroutine_threadsafe(run(), self._loop)

    def _build_proactive(self, command_id: str, values: object) -> bytes:
        """The bytes of the proactive command the builder filled in: arithmetic on this
        thread alone, nothing the bridge has a hand in.  What is wrong with the values is the
        builder's to say, in the parameter's own words."""
        if not isinstance(values, dict):
            raise WebError(400, '"values" must be an object')
        try:
            return build_proactive(command_id, values)
        except ValueError as exc:
            raise WebError(400, str(exc)) from exc

    def _on_loop(self, coro: Coroutine[Any, Any, T]) -> T:
        """Await ``coro`` on the bridge's event loop and return what it returns.

        A command that fails is the page's to know; the loop being gone means the bridge
        is stopping.
        """
        try:
            future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        except RuntimeError as exc:  # the loop is closed, and took nothing with it
            coro.close()
            raise WebError(503, "The bridge is stopping") from exc
        try:
            return future.result(timeout=COMMAND_TIMEOUT)
        except asyncio.CancelledError as exc:
            raise WebError(503, "The bridge is stopping") from exc
        except TimeoutError as exc:
            if future.done():  # the command itself timed out, talking to the device
                raise _failed(exc) from exc
            future.cancel()
            raise WebError(504, "The bridge did not answer in time") from exc
        except Exception as exc:
            raise _failed(exc) from exc

    def _call_on_loop(self, action: Callable[[], T]) -> T:
        """Run the plain ``action`` on the bridge's event loop: it sets the loop's own state."""

        async def run() -> T:
            return action()

        return self._on_loop(run())

    def _clear_records(self) -> None:
        """The pages and the session lose the traffic together; the counters start again.

        Run on the bridge's loop, where the records come from: none of them lands between
        what a page shows and what a later save holds.
        """
        self._state.clear_records()
        self._controller.clear_records()

    def _clear_log(self) -> None:
        """The pages and the session lose the log together, on the bridge's loop."""
        self._state.clear_log()
        self._controller.clear_log()

    async def _cycle_mode(self) -> None:
        """Switch to the next mode, in the order the TUI cycles through them."""
        modes = BRIDGE_MODES
        index = modes.index(self._controller.mode)
        await self._controller.set_mode(modes[(index + 1) % len(modes)])

    def _save_capture(self, raw_path: str) -> Path:
        """Write the session on this thread: a blocking file operation, not bridge work."""
        capture = self._controller.capture
        if capture.is_live:
            raise WebError(409, f"Capture is already recording to {capture.path}")
        try:
            return self._controller.save_capture(raw_path)
        except ValueError as exc:
            raise WebError(400, str(exc)) from exc
        except RuntimeError as exc:
            raise WebError(409, str(exc)) from exc
        except OSError as exc:
            raise WebError(500, str(exc)) from exc

    def _load_capture(self, raw_path: str) -> tuple[Path, int, int]:
        """Read a saved capture into the session, on this thread like the save writes one:
        a blocking file operation, and its records go out through locks either way.

        The answer says how the read went — the page's dialog needs more than a log
        line would say — and the exchanges themselves arrive on the event stream,
        like live traffic.
        """
        try:
            return self._controller.load_capture(raw_path)
        except ValueError as exc:
            raise WebError(400, str(exc)) from exc
        except RuntimeError as exc:
            raise WebError(409, str(exc)) from exc
        except OSError as exc:
            raise WebError(500, str(exc)) from exc
