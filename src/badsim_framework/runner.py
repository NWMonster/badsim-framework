"""Drives one bridge process: wiring, the BLE link lifecycle and the reconnect loop.

``BridgeRunner`` owns the swICC server, the BLE client and the bridge of one process,
and is the only place that knows their start-up and shut-down order.  The console CLI,
the TUI and the web GUI all run a runner; they differ only in the sinks they attach to it.

Threads: the server accepts sessions on its own thread, the BLE backend may call back
on one of its threads, and everything else happens on the event loop that runs
:meth:`BridgeRunner.run`.  The runner is the seam: it marshals server callbacks onto
the loop and keeps blocking card exchanges off it.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import logging
from collections.abc import Callable, Coroutine
from enum import StrEnum
from typing import Any

from badsim_framework.ble_transport import (
    BadSimBleClient,
    BleTarget,
    DiscoveredDevice,
    ScanningBleLink,
)
from badsim_framework.bridge import BleSwiccBridge
from badsim_framework.config import BridgeConfig, BridgeMode
from badsim_framework.events import BridgeRecord, BridgeSink, EventKind, LogRecord, Severity
from badsim_framework.handler import SwiccServerHandler
from badsim_framework.server import SwiccServer
from badsim_framework.session import SwiccCardSession

logger = logging.getLogger(__name__)


class BleLinkState(StrEnum):
    """Lifecycle of the BLE link, as the status bar shows it."""

    IDLE = "IDLE"
    CHOOSING = "CHOOSING"
    """No device to go to yet: the ones in range are listed until one is chosen."""
    SCANNING = "SCANNING"
    CONNECTED = "CONNECTED"
    RECONNECTING = "RECONNECTING"
    DISCONNECTED = "DISCONNECTED"
    OFFLINE = "OFFLINE"
    """No link is wanted: none is looked for, until one is asked for again."""


class _SlotWatcher(SwiccServerHandler):
    """Keeps the device's ATR in step with the bridged slot.

    The server calls this on its own thread; the card exchanges it triggers run on
    the runner's event loop.
    """

    def __init__(self, runner: BridgeRunner) -> None:
        self._runner = runner

    def on_client_connected(self, slot: int, session: SwiccCardSession) -> None:
        host, port = session.peer_addr
        self._runner.emit(
            LogRecord(EventKind.SYS, f"swSIM connected on slot {slot} ({host}:{port})")
        )
        self._runner.notify_changed()
        if self._runner.follows_swsim_atr(slot):
            self._runner.spawn(self._runner.bridge.sync_swsim_atr(session))

    def on_client_disconnected(self, slot: int, session: SwiccCardSession) -> None:
        self._runner.emit(LogRecord(EventKind.SYS, f"swSIM disconnected from slot {slot}"))
        self._runner.notify_changed()
        if self._runner.follows_swsim_atr(slot):
            self._runner.spawn(self._runner.bridge.clear_custom_atr())


def _log_failure(future: concurrent.futures.Future[None]) -> None:
    if future.cancelled():
        return
    exc = future.exception()
    if exc is not None:
        logger.error("Background task failed", exc_info=exc)


class BridgeRunner:
    """Owns the server, BLE client and bridge, and keeps the BLE link up.

    Construct it (which wires everything), call :meth:`start` on the event loop, then
    await :meth:`run`, or run it as a task, until :meth:`request_stop` is called, and
    finish with :meth:`stop`.

    Where a link goes to is the device asked for on the command line, a device chosen out
    of the list of those in range (:meth:`choose_device`), or, once a link was made in this
    run, that very device.  The list is put up by itself until anything was linked to, and
    only on request after that: a link that drops is then retried silently, for as long as
    it takes.  Offline, none of it: nothing is looked for until a link is asked for.
    """

    def __init__(
        self,
        config: BridgeConfig,
        *,
        sink: BridgeSink,
        ble_factory: Callable[..., ScanningBleLink] = BadSimBleClient,
        server_factory: Callable[..., SwiccServer] = SwiccServer,
        on_change: Callable[[], None] | None = None,
    ) -> None:
        self.config = config
        self._sink = sink
        self._on_change = on_change
        self._offline = bool(config.offline)
        self._state = BleLinkState.OFFLINE if self._offline else BleLinkState.IDLE
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event = asyncio.Event()
        self._disconnect_event = asyncio.Event()
        self._wake_event = asyncio.Event()
        self._preempt_event = asyncio.Event()

        self._server: SwiccServer = server_factory(host=config.host, port=config.port)
        self._ble: ScanningBleLink = ble_factory(
            device_name=config.device_name,
            address=config.address,
            scan_timeout=config.scan_timeout,
            on_disconnect=self._on_ble_disconnect,
        )
        # Where a link goes to, in the order it is tried: the device just chosen out of the
        # list, the one last linked to, the one asked for on the command line.
        asked_for = BleTarget(config.device_name, config.address)
        self._asked_for = asked_for if asked_for.name or asked_for.address else None
        self._pick: BleTarget | None = None
        self._pinned: BleTarget | None = None
        self._choosing = False
        self._connect_error: str | None = None
        self._swsim_error: str | None = None
        self._discovery = self._ble.discovery
        # The list is the front ends' to show; they hear that it moved on like any other change.
        self._discovery.on_change = self.notify_changed
        self._bridge = BleSwiccBridge(
            self._server,
            self._ble,
            slot=config.slot,
            # With no mode asked for the bridge starts out in the default one; each link
            # then follows the device instead of telling it a mode.
            mode=config.mode or BridgeMode.PROXY_PASSTHROUGH,
            fallback_passthrough=config.fallback_passthrough,
            sink=sink,
            # A mode the device reports about itself puts the bridge in step, and the
            # front ends hear of it the same way they hear of every other change.
            on_mode_changed=self.notify_changed,
        )
        self._server.add_handler(_SlotWatcher(self))
        self._ble.set_on_packet(self._bridge.handle_ble_packet)

    @property
    def server(self) -> SwiccServer:
        return self._server

    @property
    def ble(self) -> ScanningBleLink:
        return self._ble

    @property
    def bridge(self) -> BleSwiccBridge:
        return self._bridge

    @property
    def state(self) -> BleLinkState:
        return self._state

    @property
    def target(self) -> BleTarget | None:
        """The device the next link goes to; ``None`` while there is none, chosen or asked for."""
        return self._pick or self._pinned or self._asked_for

    @property
    def target_label(self) -> str:
        """What the target is called in a log line; empty while there is none."""
        target = self.target
        return target.label if target is not None else ""

    @property
    def choosing(self) -> bool:
        """Whether the devices in range are to be listed for a choice.

        So by itself until a device was linked to in this run, and again on request.
        """
        return self._choosing

    @property
    def connect_error(self) -> str | None:
        """Why the last try to link a device came to nothing; ``None`` since the last link."""
        return self._connect_error

    @property
    def swsim_error(self) -> str | None:
        """Why the swICC server last failed to listen; ``None`` since it last managed to."""
        return self._swsim_error

    @property
    def devices(self) -> tuple[DiscoveredDevice, ...]:
        """The devices the scan lists right now."""
        return tuple(self._discovery.devices())

    @property
    def is_connected(self) -> bool:
        return self._ble.is_connected

    def emit(self, record: BridgeRecord) -> None:
        self._sink.emit(record)

    def notify_changed(self) -> None:
        """Tell the owner that the state it displays may have changed (any thread)."""
        if self._on_change is not None:
            self._on_change()

    def spawn(self, coro: Coroutine[Any, Any, None]) -> None:
        """Run a coroutine on the runner's event loop; safe to call from any thread."""
        assert self._loop is not None, "start() must have been called first"
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        future.add_done_callback(_log_failure)

    # -- Lifecycle ------------------------------------------------------------

    def start(self) -> None:
        """Start the swICC server and remember the loop; call once, on the event loop."""
        if self._loop is not None:
            return
        self._loop = asyncio.get_running_loop()
        self._stop_event.clear()
        try:
            self._server.start()
        except OSError as exc:
            # Not listening is the same state the front ends' swSIM dialog leaves behind:
            # the error is theirs to see, and to try another address from.
            self._swsim_error = str(exc) or type(exc).__name__
            self.emit(
                LogRecord(
                    EventKind.ERROR,
                    f"swICC server cannot listen on {self.config.host}:{self.config.port}: "
                    f"{self._swsim_error} — swSIM offline",
                    Severity.ERR,
                )
            )
            return
        host, port = self._server.bound_address
        self.emit(
            LogRecord(
                EventKind.SYS,
                f"swICC server listening on {host}:{port} (slot {self.config.slot})",
            )
        )

    async def run(self) -> None:
        """Scan, connect and serve until :meth:`request_stop`, reconnecting on every drop.

        With no device to go to, the ones in range are listed until one is chosen — and
        while offline, nothing of the sort: none is looked for until a link is asked for
        (:meth:`choose_device`, :meth:`show_devices`, :meth:`reconnect_now`).
        """
        if self._loop is None:
            self.start()
        interval = self.config.reconnect_interval
        try:
            while not self._stop_event.is_set():
                self._disconnect_event.clear()
                self._wake_event.clear()
                self._preempt_event.clear()
                if self._offline:
                    # No link is wanted: none is looked for, until one is asked for
                    # again (choose_device, show_devices, reconnect_now).
                    with contextlib.suppress(Exception):
                        await self._discovery.stop()
                    self._set_choosing(False)
                    self._set_state(BleLinkState.OFFLINE)
                    await self._sleep_or_wake(interval)
                    continue
                target = self.target
                if target is None:
                    # Nothing to go to: the devices in range are listed until one is chosen.
                    self._set_choosing(True)
                    await self._scan_or_report(interval)
                    self._set_state(BleLinkState.CHOOSING)
                    await self._sleep_or_wake(interval)
                    continue

                self._set_state(BleLinkState.SCANNING)
                self.emit(LogRecord(EventKind.SYS, f"Scanning for BLE device '{target.label}'..."))
                linked = await self._attempt(target)
                if linked is None:
                    continue  # stopping, or asked for another device meanwhile
                if not linked:
                    self._set_state(BleLinkState.RECONNECTING)
                    # A list that is up goes on filling while the next try waits.
                    if self._choosing:
                        await self._scan_or_report(interval)
                    if self.target is not None:
                        await self._sleep_or_wake(interval)
                    continue

                await self._run_link()

                if not self._stop_event.is_set():
                    self._set_state(BleLinkState.RECONNECTING)
                    self.emit(LogRecord(EventKind.SYS, f"Reconnecting BLE in {interval:g}s..."))
                    await self._sleep_or_wake(interval)
        finally:
            self._set_state(BleLinkState.DISCONNECTED)
            with contextlib.suppress(Exception):
                await self._discovery.stop()

    def request_stop(self) -> None:
        """Make :meth:`run` return; call on the event loop's thread."""
        self._stop_event.set()
        self._disconnect_event.set()
        self._wake_event.set()

    def reconnect_now(self) -> None:
        """Reconnect right away: drop the active link, or skip the rest of the back-off."""
        self._resume()
        self._wake_event.set()
        if self._ble.is_connected:
            self._disconnect_event.set()

    def go_offline(self) -> None:
        """No link is wanted: the one up is dropped, none is looked for, until one is
        asked for again (:meth:`choose_device`, :meth:`show_devices`,
        :meth:`reconnect_now`)."""
        self._offline = True
        self._set_choosing(False)
        # A try under way or a back-off being slept out gives way at once; a link up
        # is ended, and the loop parks itself in the offline state.
        self._preempt_event.set()
        self._wake_event.set()
        if self._ble.is_connected:
            self._disconnect_event.set()
        self.notify_changed()

    def _resume(self) -> None:
        """A link is asked for again: offline ends, and whatever asks goes on from there."""
        if not self._offline:
            return
        self._offline = False
        self._wake_event.set()
        self.notify_changed()

    def stop(self) -> None:
        """Stop the swICC server and close its sessions (once :meth:`run` has returned)."""
        self._server.stop()

    # -- The swSIM link (the swICC server) --------------------------------------

    def reconfigure_swsim(self, host: str, port: int, *, listen: bool) -> None:
        """Point the swICC server at ``host:port`` and start or stop listening there.

        Listening on the very address it is on already asks for nothing: the swSIM
        session up stays up.  Anything else stops the server first — dropping a swSIM
        connected (it is the swSIM's process that must dial in again) — then moves the
        address on both the server and the config, and listens again where ``listen``
        asks for it.  A listen that cannot be bound leaves the server stopped, with the
        reason in :attr:`swsim_error` for the front ends to show.
        """
        unchanged = listen and self._server.running and self._server.bound_address == (host, port)
        if not unchanged:
            self._server.stop()
            self._server.host = host
            self._server.port = port
            self.config.host, self.config.port = host, port
            self._swsim_error = None
            if listen:
                try:
                    self._server.start()
                except OSError as exc:
                    self._swsim_error = str(exc) or type(exc).__name__
        self.notify_changed()

    # -- Choosing a device ----------------------------------------------------

    def choose_device(self, address: str) -> bool:
        """The user chose the device at ``address`` out of the list: link to it from now on.

        The choice takes the place of whatever was being tried, a link included.  The list
        stays up, saying that it is connecting, until the link is.  Returns whether the
        device was still listed to be chosen.
        """
        device = self._discovery.device(address)
        if device is None:
            # Gone unheard for too long to be linked to, whatever the list last showed: the
            # list is had again, without it.
            self.notify_changed()
            return False
        self._resume()
        self._pick = BleTarget.of(device)
        self._connect_error = None
        self._set_choosing(True)
        # A try for another device, under way or sleeping out its back-off, gives way at once.
        self._preempt_event.set()
        self._wake_event.set()
        if self._ble.is_connected:
            self._disconnect_event.set()
        self.notify_changed()
        return True

    def show_devices(self) -> None:
        """The user asked for the list: it comes up, while what was being tried goes on."""
        self._resume()
        changed = self._set_choosing(True)
        if self._ble.is_connected:
            # The link loop is parked on the link, so the scan is started from here.
            self.spawn(self._scan_or_report(self.config.reconnect_interval))
        if changed:
            self.notify_changed()

    def hide_devices(self) -> None:
        """The user put the list away; a device to go to is what lets them."""
        if self.target is None:
            return
        changed = self._set_choosing(False)
        if self._ble.is_connected:
            self.spawn(self._discovery.stop())
        if changed:
            self.notify_changed()

    def rescan_devices(self) -> None:
        """The user asked to look again: the list starts afresh."""
        self._discovery.rescan()

    # -- Link lifecycle -------------------------------------------------------

    async def _attempt(self, target: BleTarget) -> bool | None:
        """Try to link ``target``.

        ``False`` when it could not be, with the reason kept for the front ends to show;
        ``None`` when the try was cut short by the stop request, or by a device chosen
        meanwhile.
        """
        attempt = asyncio.ensure_future(self._link(target))
        preempt = asyncio.ensure_future(self._preempt_event.wait())
        stop = asyncio.ensure_future(self._stop_event.wait())
        try:
            await asyncio.wait({attempt, preempt, stop}, return_when=asyncio.FIRST_COMPLETED)
        except BaseException:
            attempt.cancel()
            raise
        finally:
            preempt.cancel()
            stop.cancel()

        if not attempt.done():
            # Cut short: the half-made link is closed before another device is tried.
            attempt.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await attempt
            return None
        try:
            await attempt
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            # A device that could not be linked is not tried again unasked...
            self._pick = None
            self._connect_error = str(exc) or type(exc).__name__
            # ...and until anything was linked to in this run, the choice is the user's.
            if self._pinned is None:
                self._set_choosing(True)
            if self.target is None:
                # Nothing is left to go to: the list stays up until a device is chosen.
                after = "choose a device from the list"
            else:
                after = f"retrying in {self.config.reconnect_interval:g}s..."
            self.emit(
                LogRecord(
                    EventKind.ERROR,
                    f"BLE connect failed: {exc}; {after}",
                    Severity.ERR,
                )
            )
            return False
        return True

    async def _link(self, target: BleTarget) -> None:
        """Scan for ``target`` and connect to it; raises if either comes to nothing.

        The scan is let go for the connect itself, as the one-shot look it replaces did:
        a connection is made the more surely without one running beside it.
        """
        try:
            await self._discovery.start()
            device = await self._discovery.wait_for(target, self.config.scan_timeout)
        except Exception as exc:
            raise RuntimeError(f"cannot scan for BLE devices: {exc}") from exc
        if device is None:
            raise RuntimeError(target.missing(self.config.scan_timeout))
        await self._discovery.stop()
        await self._ble.connect_to(device)
        # From now on this very device is the one gone back to, told apart by its address.
        self._pinned = BleTarget.of(device)
        self._pick = None

    async def _scan_or_report(self, interval: float) -> None:
        """Have the scan on, for the list; say so in the log if Bluetooth will not.

        Nothing comes of it while the scan already is on.
        """
        if self._discovery.scanning:
            return
        try:
            await self._discovery.start()
        except Exception as exc:
            self._connect_error = f"cannot scan for BLE devices: {exc}"
            self.emit(
                LogRecord(
                    EventKind.ERROR,
                    f"BLE scan failed: {exc}; retrying in {interval:g}s...",
                    Severity.ERR,
                )
            )

    async def _run_link(self) -> None:
        """Drive one BLE link from setup until it drops, then return so caller reconnects."""
        self._connect_error = None
        list_closed = self._set_choosing(False)
        # Nothing is looked for while the link is up, unless the list is asked for again.
        with contextlib.suppress(Exception):
            await self._discovery.stop()
        if not self._set_state(BleLinkState.CONNECTED) and list_closed:
            self.notify_changed()
        self.emit(
            LogRecord(
                EventKind.SYS,
                f"BLE connected (frag_cap={self._ble.frag_cap}B), TX Notify enabled",
            )
        )
        bridge, ble = self._bridge, self._ble
        try:
            bridge.reset_link_state()
            if self.config.mode is None:
                await self._follow_device_mode(bridge)
            else:
                await bridge.ensure_mode(bridge.mode.ccm_mode)

            if self.config.timeout_ms is not None:
                with contextlib.suppress(TimeoutError):
                    await bridge.set_timeout(self.config.timeout_ms)

            session = self._server.get_session(self.config.slot)
            if self.config.sync_atr:
                await self.sync_atr(session)

            # The device keeps its poll setting across resets; asking once keeps the
            # bridge in step with it, the way the mode is asked for when following.
            await bridge.sync_proactive_poll()

            self.emit(LogRecord(EventKind.SYS, "Bridge running, waiting for reader traffic."))
            stop_task = asyncio.create_task(self._stop_event.wait())
            disc_task = asyncio.create_task(self._disconnect_event.wait())
            try:
                await asyncio.wait({stop_task, disc_task}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                stop_task.cancel()
                disc_task.cancel()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.emit(LogRecord(EventKind.ERROR, f"BLE session failed: {exc!r}", Severity.ERR))
        finally:
            # The device is left in the mode it is in, chosen at start-up or since; only
            # the link is closed.
            if ble.is_connected:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(ble.disconnect(), timeout=3.0)
            bridge.reset_link_state()
            self._set_state(BleLinkState.DISCONNECTED)

    async def sync_atr(self, session: SwiccCardSession | None) -> None:
        """Give the device the ATR in effect: the custom one, or else what swSIM answers."""
        if self.config.custom_atr:
            await self._bridge.sync_custom_atr(self.config.custom_atr)
        elif session is not None:
            await self._bridge.sync_swsim_atr(session)

    def follows_swsim_atr(self, slot: int) -> bool:
        """Whether a swSIM session on ``slot`` is what the device's ATR follows.

        False with a custom ATR in effect: swSIM coming or going changes nothing then.
        """
        return self.config.slot == slot and self.config.sync_atr and not self.config.custom_atr

    async def _follow_device_mode(self, bridge: BleSwiccBridge) -> None:
        """Run in whatever mode the device is in, which nobody asked to have changed.

        The device saves its mode, so this is also how a run picks up what an earlier one
        left behind.  The bridge is put in step by the ``CTRL_PONG`` itself, as by every
        other mode-bearing message; this only says which mode that turned out to be.
        """
        device_mode = await bridge.device_mode()
        if device_mode is None:
            self.emit(
                LogRecord(
                    EventKind.WARN,
                    f"Device did not answer CTRL_PING; keeping {bridge.mode.label}",
                    Severity.WARN,
                )
            )
            return
        mode = BridgeMode.following(device_mode)
        self.emit(
            LogRecord(EventKind.SYS, f"Device is in {device_mode.name} mode; running {mode.label}")
        )

    async def _sleep_or_wake(self, delay: float) -> None:
        """Wait ``delay`` seconds, unless stopping or asked to reconnect right away.

        The wake request stays set across the link teardown that follows it, so a
        manual reconnect does not sit out the back-off; the next loop clears it.
        """
        if delay <= 0 or self._stop_event.is_set():
            return
        stop_task = asyncio.create_task(self._stop_event.wait())
        wake_task = asyncio.create_task(self._wake_event.wait())
        try:
            await asyncio.wait(
                {stop_task, wake_task},
                timeout=delay,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            stop_task.cancel()
            wake_task.cancel()

    def _set_state(self, state: BleLinkState) -> bool:
        """Show the link as being in ``state``; returns whether that was news."""
        if state is not self._state:
            self._state = state
            self.notify_changed()
            return True
        return False

    def _set_choosing(self, choosing: bool) -> bool:
        """Note whether the list is up; whether that was news is for the caller to pass on.

        It is not passed on here, so that a change that comes with one of state is told of
        once, with it.
        """
        if choosing == self._choosing:
            return False
        self._choosing = choosing
        return True

    def _on_ble_disconnect(self) -> None:
        """Called by the BLE client when the link dropped (already marshalled to the loop)."""
        self._bridge.reset_link_state()
        self.emit(LogRecord(EventKind.ERROR, "BLE disconnected", Severity.ERR))
        self._set_state(BleLinkState.DISCONNECTED)
        self._disconnect_event.set()
