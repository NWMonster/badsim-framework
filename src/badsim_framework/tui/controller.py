"""The TUI's use of a bridge: a status snapshot, the live controls and the session capture."""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Callable, Iterator, Mapping
from pathlib import Path

from badsim_framework import bip
from badsim_framework.apdu import fmt_hex, parse_apdu_hex
from badsim_framework.ble_framing import BLE_DEVICE_NAME
from badsim_framework.ble_transport import BadSimBleClient, ScanningBleLink
from badsim_framework.bridge import PA_TIMEOUT, BleSwiccBridge
from badsim_framework.ccm_protocol import CcmStatus, PaResponse, parse_atr_hex, parse_card_resp
from badsim_framework.config import MAX_TIMEOUT_MS, MIN_TIMEOUT_MS, BridgeConfig, BridgeMode
from badsim_framework.events import (
    ApduRecord,
    BridgeRecord,
    BridgeSink,
    EventKind,
    FanOutSink,
    LogRecord,
    Peer,
    ResetRecord,
    Severity,
    TrafficKind,
)
from badsim_framework.pcapng_reader import read_capture
from badsim_framework.proactive import parse_proactive_hex
from badsim_framework.protocol import parse_swsim_address
from badsim_framework.runner import BridgeRunner
from badsim_framework.server import SwiccServer
from badsim_framework.terminal_profile import is_terminal_profile
from badsim_framework.tui.capture import SessionCapture, capture_path_from_text, format_size
from badsim_framework.tui.models import BridgeSnapshot, TerminalProfileCapture, TrafficStats
from badsim_framework.tui.sink import TuiSink

#: How often a click of the BIP RUN panel, waiting for the reader's TERMINAL RESPONSE, asks the
#: device whether it keeps one: the answer is then known to have come within a quarter of a
#: second of when it did, and nothing of the asking is in the event log.
TR_POLL_INTERVAL = 0.25


class BridgeController:
    """What the TUI can do with a bridge, with no widget in sight.

    Owns the ``BridgeRunner`` and the session capture.  Records reach the app only
    through the callbacks given here; the app is responsible for getting them onto
    its own thread.
    """

    def __init__(
        self,
        config: BridgeConfig,
        *,
        on_apdu: Callable[[ApduRecord], None] | None = None,
        on_log: Callable[[LogRecord], None] | None = None,
        on_state: Callable[[BridgeSnapshot], None] | None = None,
        ble_factory: Callable[..., ScanningBleLink] | None = None,
        server_factory: Callable[..., SwiccServer] | None = None,
    ) -> None:
        self.config = config
        self._on_apdu_cb = on_apdu
        self._on_log_cb = on_log
        self._on_state_cb = on_state
        self._stats = TrafficStats()
        self._sess_id: int | None = None
        self._clk_hz: int | None = None
        self._atr = b""
        # The command the device has armed, as this side took it.  The device is the one
        # that knows (arming is not readable back), so the mirror only changes when a
        # command the device took is known to have gone in — or to have been cleared.
        self._proactive_armed = b""
        # The BIP RUN panel takes one click at a time, and numbers its commands as they go.
        self._bip_running = False
        self._bip_number = 0
        self._terminal_profile: TerminalProfileCapture | None = None
        self._terminal_profile_count = 0
        # While a saved capture's records are read in, the widgets are told of them
        # once at the end instead of for every one of them.
        self._suppress_notify = 0

        self.capture = SessionCapture(config.capture_path)
        self._tui_sink = TuiSink(
            on_apdu=self._handle_apdu, on_log=self._handle_log, on_reset=self._handle_reset
        )
        self.sink: BridgeSink = FanOutSink(self._tui_sink, self.capture)
        self._runner = BridgeRunner(
            config,
            sink=self.sink,
            ble_factory=ble_factory or BadSimBleClient,
            server_factory=server_factory or SwiccServer,
            on_change=self._notify_state,
        )
        self._task: asyncio.Task[None] | None = None
        self._started = False

    @property
    def mode(self) -> BridgeMode:
        return self._runner.bridge.mode

    @property
    def is_ble_connected(self) -> bool:
        return self._runner.is_connected

    @property
    def server(self) -> SwiccServer:
        return self._runner.server

    @property
    def bridge(self) -> BleSwiccBridge:
        return self._runner.bridge

    def snapshot(self) -> BridgeSnapshot:
        """Build a fresh point-in-time snapshot of the bridge status."""
        runner = self._runner
        host, port = runner.server.bound_address
        session = runner.server.get_session(self.config.slot)
        capture_path = self.capture.path
        target = runner.target
        return BridgeSnapshot(
            ble_state=runner.state,
            ble_device=(target.name or target.address or "") if target is not None else "",
            ble_address=(target.address or "") if target is not None else "",
            ble_choosing=runner.choosing,
            ble_error=runner.connect_error or "",
            # Only the list that is up is worth carrying along.
            ble_devices=runner.devices if runner.choosing else (),
            ble_frag_cap=runner.ble.frag_cap if runner.ble.is_connected else 0,
            server_host=host,
            server_port=port,
            server_running=runner.server.running,
            slot=self.config.slot,
            swsim_connected=session is not None and session.connected,
            swsim_peer=(
                f"{session.peer_addr[0]}:{session.peer_addr[1]}"
                if session is not None and session.connected
                else ""
            ),
            swsim_error=runner.swsim_error or "",
            mode=runner.bridge.mode,
            fallback_passthrough=runner.bridge.fallback_passthrough,
            sync_atr=self.config.sync_atr,
            timeout_ms=self.config.timeout_ms,
            verbose=self.config.verbose,
            custom_atr=self.config.custom_atr,
            proactive_armed=self._proactive_armed,
            proactive_poll=runner.bridge.proactive_poll,
            sess_id=self._sess_id,
            clk_hz=self._clk_hz,
            atr=self._atr,
            terminal_profile=self._terminal_profile,
            capture_path=str(capture_path) if capture_path is not None else None,
            capture_packets=self.capture.packet_count,
            capture_unsaved=self.capture.has_unsaved,
            stats=TrafficStats(
                total=self._stats.total,
                proxy=self._stats.proxy,
                passthrough=self._stats.passthrough,
                direct=self._stats.direct,
                ok=self._stats.ok,
                warn=self._stats.warn,
                err=self._stats.err,
            ),
        )

    def _emit(self, record: BridgeRecord) -> None:
        self.sink.emit(record)

    def _notify_state(self) -> None:
        if self._suppress_notify:
            return  # a bulk read tells the widgets once it is done
        if self._on_state_cb is not None:
            self._on_state_cb(self.snapshot())

    @contextlib.contextmanager
    def _quiet_state(self) -> Iterator[None]:
        """Have :meth:`_notify_state` hold its peace, while many records are read in."""
        self._suppress_notify += 1
        try:
            yield
        finally:
            self._suppress_notify -= 1

    def _handle_apdu(self, record: ApduRecord) -> None:
        self._stats.record(record)
        if is_terminal_profile(record.cmd_hdr):
            self._terminal_profile_count += 1
            self._terminal_profile = TerminalProfileCapture(
                data=record.cmd_data,
                timestamp=record.timestamp,
                kind=record.kind.value,
                sw_hex=record.sw_hex,
                count=self._terminal_profile_count,
            )
        if self._on_apdu_cb is not None:
            self._on_apdu_cb(record)
        self._notify_state()

    def _handle_log(self, record: LogRecord) -> None:
        if self._on_log_cb is not None:
            self._on_log_cb(record)

    def _handle_reset(self, record: ResetRecord) -> None:
        self._sess_id = record.sess_id
        self._clk_hz = record.clk_hz
        self._atr = record.atr
        self._notify_state()

    # -- Lifecycle ------------------------------------------------------------

    def start(self) -> None:
        """Start the swICC server and the BLE loop; call on the app's event loop.

        The loop is a waiting one while offline: no link is looked for until a front
        end asks for it.
        """
        if self._started:
            return
        self._started = True
        if self.capture.path is not None:
            self._emit(LogRecord(EventKind.SYS, f"Recording PCAPNG capture to {self.capture.path}"))
        if self.config.offline:
            self._emit(LogRecord(EventKind.SYS, "BLE offline — Device (d) lists the devices"))
        self._runner.start()
        self._notify_state()
        self._task = asyncio.create_task(self._runner.run(), name="badsim-tui-ble-loop")

    async def stop(self) -> None:
        """Stop the BLE link, the server and the capture; the device keeps its mode."""
        if not self._started:
            self.capture.close()
            return
        self._started = False
        self._runner.request_stop()
        task = self._task
        if task is not None:
            # The link loop is gone either way; the server is stopped below.
            with contextlib.suppress(TimeoutError, asyncio.CancelledError):
                await asyncio.wait_for(task, timeout=4.0)
            self._task = None
        self._runner.stop()
        self.capture.close()

    # -- Interactive actions --------------------------------------------------

    async def set_mode(self, mode: BridgeMode) -> None:
        """Switch the bridge mode live; the device is told at once when the link is up.

        A mode chosen here also becomes the one the device is put into on every later link,
        in place of following whatever mode it is in.
        """
        self.config.mode = mode
        self._runner.bridge.mode = mode
        self._notify_state()

        if not self.is_ble_connected:
            self._emit(
                LogRecord(EventKind.SYS, f"Mode set to {mode.label}; applied on BLE connect")
            )
            return
        try:
            await self._runner.bridge.set_mode(mode.ccm_mode)
        except Exception as exc:
            self._emit(
                LogRecord(EventKind.CTRL, f"Failed to set mode {mode.label}: {exc}", Severity.ERR)
            )

    async def ping(self) -> None:
        """Send CTRL_PING and report the round-trip time."""
        if not self.is_ble_connected:
            self._emit(
                LogRecord(EventKind.CTRL, "BLE not connected — cannot send PING", Severity.WARN)
            )
            return
        started = time.perf_counter()
        try:
            await self._runner.bridge.ping()
            rtt_ms = (time.perf_counter() - started) * 1000.0
            self._emit(LogRecord(EventKind.CTRL, f"PING RTT {rtt_ms:.1f}ms"))
        except Exception as exc:
            self._emit(LogRecord(EventKind.CTRL, f"PING failed: {exc}", Severity.ERR))

    async def sync_atr(self) -> None:
        """Push the ATR in effect to the device: the custom one, or swSIM's own.

        Syncing swSIM's own ATR resets swSIM first, to read it.
        """
        if not self.is_ble_connected:
            self._emit(
                LogRecord(EventKind.CTRL, "BLE not connected — cannot sync ATR", Severity.WARN)
            )
            return
        session = self._runner.server.get_session(self.config.slot)
        if self.config.custom_atr or session is not None:
            await self._runner.sync_atr(session)
            return
        self._emit(
            LogRecord(
                EventKind.CTRL,
                f"No swSIM connected on slot {self.config.slot}",
                Severity.WARN,
            )
        )

    def set_verbose(self, enabled: bool) -> None:
        """Show or stop showing the package's debug logging in the front end's event log.

        Only the flag and the status are the controller's business: the front end moves
        its own handler, hearing of the change from its caller.
        """
        self.config.verbose = enabled
        state = "ON" if enabled else "OFF"
        self._emit(LogRecord(EventKind.SYS, f"Verbose debug logging: {state}"))
        self._notify_state()

    async def toggle_sync_atr(self) -> None:
        """Turn the ATR push on every link on or off, whichever it is not.

        Turned on while a link is up, the ATR in effect is pushed now, as connect would
        have; turned off, it only stops the pushes to come.
        """
        self.config.sync_atr = not self.config.sync_atr
        state = "ON" if self.config.sync_atr else "OFF"
        self._emit(LogRecord(EventKind.SYS, f"Auto-sync ATR on connect: {state}"))
        self._notify_state()
        if self.is_ble_connected and self.config.sync_atr:
            await self.sync_atr()

    async def set_timeout_ms(self, raw: str) -> str | None:
        """Make ``raw`` the BadSIM proxy wait timeout in ms; empty clears it.

        Returns why it was not taken (not a number in 1000..60000, or the device refusing
        it), or ``None`` once it is in effect.  A value the device refuses is reported in
        the event log too; it stays configured either way, to be set on the next link.
        """
        text = raw.strip()
        if text:
            try:
                timeout_ms = int(text)
            except ValueError:
                refused = (
                    f"Timeout must be a number of ms in {MIN_TIMEOUT_MS}..{MAX_TIMEOUT_MS},"
                    f" got {text!r}"
                )
                self._emit(LogRecord(EventKind.CTRL, refused, Severity.ERR))
                return refused
            if not MIN_TIMEOUT_MS <= timeout_ms <= MAX_TIMEOUT_MS:
                refused = (
                    f"Timeout must be in {MIN_TIMEOUT_MS}..{MAX_TIMEOUT_MS} ms, got {timeout_ms}"
                )
                self._emit(LogRecord(EventKind.CTRL, refused, Severity.ERR))
                return refused
        else:
            timeout_ms = None
        self.config.timeout_ms = timeout_ms
        self._notify_state()
        if timeout_ms is None:
            # The device has no message for going back to its default: what was cleared
            # stops at the next link, where none is set.
            self._emit(
                LogRecord(EventKind.SYS, "Proxy wait timeout cleared; the next link sets none")
            )
            return None
        if not self.is_ble_connected:
            self._emit(
                LogRecord(
                    EventKind.SYS,
                    f"Proxy wait timeout set to {timeout_ms} ms; applied on BLE connect",
                )
            )
            return None
        try:
            await self._runner.bridge.set_timeout(timeout_ms)
        except Exception as exc:
            message = f"Setting the proxy wait timeout failed: {exc}"
            self._emit(LogRecord(EventKind.CTRL, message, Severity.ERR))
            return message
        self._emit(
            LogRecord(EventKind.SYS, f"Proxy wait timeout set to {timeout_ms} ms on the device")
        )
        return None

    async def set_custom_atr(self, raw_hex: str) -> str | None:
        """Make ``raw_hex`` the ATR the device presents in place of swSIM's own; empty clears it.

        Returns why it was not taken (not an ATR the device takes), or ``None`` once it is
        the configured one: the device is told at once when the link is up, and otherwise on
        the next one (by Sync ATR only, with ``sync_atr`` off).  A device that refuses it is
        reported in the event log, as one that takes it is; the ATR stays configured either
        way.
        """
        try:
            atr = parse_atr_hex(raw_hex)
        except ValueError as exc:
            self._emit(LogRecord(EventKind.CTRL, f"ATR: {exc}", Severity.ERR))
            return str(exc)
        self.config.custom_atr = atr
        self._notify_state()

        if not self.is_ble_connected:
            if not atr:
                self._emit(LogRecord(EventKind.SYS, "Custom ATR cleared"))
            elif self.config.sync_atr:
                self._emit(
                    LogRecord(EventKind.SYS, "Custom ATR set; pushed to the device on BLE connect")
                )
            else:
                self._emit(LogRecord(EventKind.SYS, "Custom ATR set; push it with Sync ATR"))
        elif atr:
            await self._runner.bridge.sync_custom_atr(atr)
        else:
            await self._runner.bridge.clear_custom_atr()
            # Back to what the device presents with no custom ATR: swSIM's, where one is served.
            session = self._runner.server.get_session(self.config.slot)
            if session is not None and self.config.sync_atr:
                await self._runner.bridge.sync_swsim_atr(session)
        return None

    def toggle_fallback_passthrough(self) -> bool:
        """Toggle between passing commands to the real card and rejecting them without swSIM."""
        bridge = self._runner.bridge
        bridge.fallback_passthrough = not bridge.fallback_passthrough
        state = "ON (RealCard)" if bridge.fallback_passthrough else "OFF (no passthrough)"
        self._emit(LogRecord(EventKind.SYS, f"Fallback passthrough: {state}"))
        self._notify_state()
        return bridge.fallback_passthrough

    def reconnect_ble(self) -> None:
        """Drop the link, or skip the rest of the back-off, to reconnect right away."""
        self._emit(LogRecord(EventKind.SYS, "Manual BLE reconnect requested"))
        self._runner.reconnect_now()

    def go_offline(self) -> None:
        """No BLE link is wanted: the one up is dropped, none is looked for, and the
        traffic already read (a loaded capture among it) is there to be analysed.
        The device list — ``d`` — asks for a link again."""
        self._runner.go_offline()
        self._emit(LogRecord(EventKind.SYS, "BLE offline — Device (d) lists the devices again"))

    def configure_swsim(self, raw_host: str, raw_port: str, listen: bool) -> str | None:
        """Point the swSIM link at the address the config window holds, and listen or not.

        Listening on the address is what a swSIM dials into; disconnecting stops the
        swICC server, dropping a swSIM connected.  Returns why the address was not taken
        (not a listenable one, or one that cannot be bound), or ``None`` once applied.
        A bind that fails is in the event log too, and leaves the link offline — the
        server stopped, the reason on it — until it is tried again.
        """
        try:
            host, port = parse_swsim_address(raw_host, raw_port)
        except ValueError as exc:
            self._emit(LogRecord(EventKind.CTRL, f"swSIM address: {exc}", Severity.ERR))
            return str(exc)
        self._runner.reconfigure_swsim(host, port, listen=listen)
        if not listen:
            self._emit(
                LogRecord(EventKind.SYS, f"swSIM offline — nothing listens on {host}:{port}")
            )
            return None
        error = self._runner.swsim_error
        if error is not None:
            message = f"swICC server cannot listen on {host}:{port}: {error} — swSIM offline"
            self._emit(LogRecord(EventKind.ERROR, message, Severity.ERR))
            return message
        self._emit(
            LogRecord(
                EventKind.SYS,
                f"swICC server listening on {host}:{port} (slot {self.config.slot})",
            )
        )
        return None

    def choose_device(self, address: str) -> bool:
        """Link to the device at ``address``, chosen out of the list.

        ``False`` if it is gone from the list.  From then on that is the device gone back to
        when a link drops.
        """
        if not self._runner.choose_device(address):
            return False
        self._emit(LogRecord(EventKind.SYS, f"BLE device chosen: {self._runner.target_label}"))
        return True

    def show_devices(self) -> None:
        """List the devices in range, to choose the one to link to."""
        self._runner.show_devices()

    def hide_devices(self) -> None:
        """Put the list of devices away, and go on with what was being tried."""
        self._runner.hide_devices()

    def rescan_devices(self) -> None:
        """Look again: the list of devices starts afresh."""
        self._runner.rescan_devices()

    async def send_card_xfer(self, raw_hex: str) -> str | None:
        """Send a raw hex APDU to the physical card via CCM CARD_XFER.

        Returns why it did not go out, or ``None`` once it went: the card's answer is then a
        PASS row, and a refusal by the device a CTRL line.  What went wrong is said in the
        event log as well.
        """
        try:
            apdu = parse_apdu_hex(raw_hex)
        except ValueError as exc:
            self._emit(LogRecord(EventKind.CTRL, f"CARD_XFER: {exc}", Severity.ERR))
            return str(exc)
        if not self.is_ble_connected:
            refused = "BLE not connected — cannot send CARD_XFER"
            self._emit(LogRecord(EventKind.CTRL, refused, Severity.WARN))
            return refused
        try:
            resp = await self._runner.bridge.card_xfer(apdu)
            card = parse_card_resp(resp)
        except Exception as exc:
            refused = f"CARD_XFER ({fmt_hex(apdu[:5])}) failed: {exc}"
            self._emit(LogRecord(EventKind.CTRL, refused, Severity.ERR))
            return refused
        if card.status is not CcmStatus.OK:
            return None  # the CTRL line already reported the device's refusal
        self._emit(
            ApduRecord(
                TrafficKind.PASS,
                Peer.TUI,
                Peer.REAL_CARD,
                apdu[:5],
                apdu[5:],
                card.data,
                card.sw,
                seq=resp.seq,
                note="CARD_XFER",
            )
        )
        return None

    # -- Proactive command hijack (CTRL_PA) -------------------------------------

    async def proactive_arm(self, raw_hex: str) -> str | None:
        """Arm a proactive command the device offers the reader in place of a ``9000``.

        Returns why it was not taken (not a command the device arms, or nothing to send
        it with), or ``None`` once the box can show it as the armed one.  Arming replaces
        what was armed before and discards a TERMINAL RESPONSE kept from an earlier one,
        so what was armed is not re-armed behind the user's back: the mirror only changes
        when the device is known to have taken the command.
        """
        try:
            cmd = parse_proactive_hex(raw_hex)
        except ValueError as exc:
            self._emit(LogRecord(EventKind.CTRL, f"PROACTIVE arm: {exc}", Severity.ERR))
            return str(exc)
        if not self.is_ble_connected:
            refused = "BLE not connected — cannot arm the proactive command"
            self._emit(LogRecord(EventKind.CTRL, refused, Severity.WARN))
            return refused
        pa = await self._runner.bridge.pa_arm(cmd)
        if pa is None:
            return "Proactive arm did not complete; see the event log"
        if pa.status is not CcmStatus.OK:
            # The device did not store it; the old armed command, if any, stays in effect.
            refused = f"Device refused the proactive command: {self._pa_reason(pa)}"
            self._emit(LogRecord(EventKind.WARN, refused, Severity.WARN))
            return refused
        self._proactive_armed = cmd
        self._emit(
            LogRecord(
                EventKind.SYS,
                f"Proactive command armed ({len(cmd)}B): offered on the next real-card 9000",
            )
        )
        self._notify_state()
        return None

    async def proactive_clear(self) -> str | None:
        """Disarm: an armed command stops waiting, and a kept TERMINAL RESPONSE is discarded.

        Returns why it could not be sent, or ``None`` once the device took it.
        """
        if not self.is_ble_connected:
            refused = "BLE not connected — cannot clear the proactive command"
            self._emit(LogRecord(EventKind.CTRL, refused, Severity.WARN))
            return refused
        pa = await self._runner.bridge.pa_clear()
        if pa is None:
            return "Proactive clear did not complete; see the event log"
        if pa.status is not CcmStatus.OK:
            refused = f"Device refused the proactive clear: {self._pa_reason(pa)}"
            self._emit(LogRecord(EventKind.WARN, refused, Severity.WARN))
            return refused
        self._proactive_armed = b""
        self._emit(LogRecord(EventKind.SYS, "Proactive command cleared; the hijack is off"))
        self._notify_state()
        return None

    async def proactive_read_tr(self) -> str | None:
        """Read the TERMINAL RESPONSE the device kept from the last hijacked command.

        Returns why there is none to read (or nothing to send the request with), or
        ``None`` once the request was answered: the exchange is a pair of CTRL lines,
        and the TR itself a line of its own.
        """
        if not self.is_ble_connected:
            refused = "BLE not connected — cannot read the proactive TR"
            self._emit(LogRecord(EventKind.CTRL, refused, Severity.WARN))
            return refused
        pa = await self._runner.bridge.pa_read_tr()
        if pa is None:
            return "Proactive TR read did not complete; see the event log"
        if pa.status is not CcmStatus.OK:
            refused = f"Device refused the proactive TR read: {self._pa_reason(pa)}"
            self._emit(LogRecord(EventKind.WARN, refused, Severity.WARN))
            return refused
        if not pa.tr:
            self._emit(LogRecord(EventKind.WARN, "No proactive TR saved yet", Severity.WARN))
            return "No proactive TR saved yet"
        self._say_tr_read(pa.tr)
        return None

    def _say_tr_read(self, tr: bytes) -> None:
        """The kept TERMINAL RESPONSE, whole, in a CTRL line of the event log."""
        self._emit(LogRecord(EventKind.CTRL, f"Proactive TR read ({len(tr)}B): {fmt_hex(tr)}"))

    # -- The BIP RUN panel: a command armed, waited for and read back ------------------

    async def bip_run(
        self, step: str, options: Mapping[str, str], *, on_line: Callable[[bip.Line], None]
    ) -> bip.Answer | None:
        """One click of the BIP RUN panel: a command built from the panel's boxes, armed on
        the device, and the TERMINAL RESPONSE the reader gives it read back — each said in
        ``on_line`` as it happens, in the words the RUN list shows.

        ``step`` and ``options`` are what :func:`badsim_framework.bip.build_step` takes, the boxes
        by their names; ``wait`` among them is the seconds to wait for the response.  Returns
        what the terminal answered, or ``None`` where nothing did: the device out of reach or
        refusing the command, the reader never fetching it, the link failing some other way —
        each is said in a line.  One click at a time: a second, while a first is still waiting,
        is said so and does nothing.
        """
        if self._bip_running:
            on_line(bip.Line("a BIP step is already running: let it end first", "err"))
            return None
        self._bip_running = True
        try:
            try:
                wait = bip.wait_of(options)
                number = self._bip_number % 0xFF + 1
                command = bip.build_step(step, options, number=number)
            except ValueError as exc:
                # What a box holds that cannot be written is said with the box's name.
                on_line(bip.Line(str(exc), "err"))
                return None
            self._bip_number = number  # a command written takes its number; a refusal none
            for line in bip.armed_lines(command):
                on_line(line)
            try:
                refused = await self.proactive_arm(fmt_hex(command.data))
                if refused is not None:
                    on_line(bip.Line(f"not armed · {refused}", "err"))
                    return None
                on_line(bip.Line("the device took it", "dim"))
                asked = time.monotonic()
                tr = await self._proactive_answer(wait)
            except ConnectionError:
                on_line(bip.Line("the BLE link dropped", "err"))
                return None
            except Exception as exc:  # a click has to be heard out, whatever came of it
                on_line(bip.Line(f"the click went wrong: {exc}", "err"))
                return None
            if tr is None:
                on_line(
                    bip.Line(
                        f"no answer in {wait:g} s: the reader has not fetched the command", "warn"
                    )
                )
                return None
            # Asked for at every poll, the answer is known to have come within the time said.
            on_line(bip.Line(f"answered within {time.monotonic() - asked:.1f} s", "dim"))
            self._say_tr_read(tr)
            answer = bip.read_answer(tr)
            for line in bip.answer_lines(command, answer):
                on_line(line)
            return answer
        finally:
            self._bip_running = False

    async def _proactive_answer(self, wait: float) -> bytes | None:
        """The TERMINAL RESPONSE the reader gave the armed command: asked of the device again
        and again — quietly, as the RUN list reports the wait itself — until it keeps one, or
        ``wait`` seconds pass.  ``None`` where none came.

        Arming discards a kept response, so the first one the device keeps afterwards is the
        reader's answer to the command just armed.
        """
        deadline = time.monotonic() + wait
        while (left := deadline - time.monotonic()) > 0:
            pa = await self._runner.bridge.pa_read_tr(timeout=min(PA_TIMEOUT, left), quiet=True)
            if pa is not None and pa.tr:
                return pa.tr
            await asyncio.sleep(min(TR_POLL_INTERVAL, max(0.0, deadline - time.monotonic())))
        return None

    async def proactive_poll_toggle(self) -> str | None:
        """Turn the device's idle FETCH poll on or off, whichever it is not.

        Returns why it could not be sent, or ``None`` once the device answered with the
        switch as it now has it (which is what the next snapshot shows, whatever the
        toggle asked for).
        """
        if not self.is_ble_connected:
            refused = "BLE not connected — cannot set the proactive poll"
            self._emit(LogRecord(EventKind.CTRL, refused, Severity.WARN))
            return refused
        on = self._runner.bridge.proactive_poll is not True
        pa, _poll = await self._runner.bridge.pa_poll_set(on)
        if pa is None:
            return "Proactive poll set did not complete; see the event log"
        if pa.status is not CcmStatus.OK:
            refused = f"Device refused the proactive poll set: {self._pa_reason(pa)}"
            self._emit(LogRecord(EventKind.WARN, refused, Severity.WARN))
            return refused
        state = "ON" if self._runner.bridge.proactive_poll else "OFF"
        self._emit(
            LogRecord(
                EventKind.SYS,
                f"Proactive poll: {state} (idle FETCH loop "
                + ("kept going)" if self._runner.bridge.proactive_poll else "stopped)"),
            )
        )
        self._notify_state()
        return None

    def _pa_reason(self, pa: PaResponse) -> str:
        """What a refused CTRL_PA answer says, in one clause."""
        if pa.status is CcmStatus.UNSUPPORTED:
            return "the proactive hijack is not built into this device (PA_ENABLE=0)"
        return f"status {int(pa.status)} ({pa.status.name})"

    def reset_stats(self) -> None:
        """Reset traffic counters and the APDU numbering."""
        self._stats.reset()
        self._tui_sink.reset_counter()
        self._notify_state()

    def clear_records(self) -> None:
        """The traffic is cleared: it leaves the session capture, and the counters start again."""
        self.capture.clear_records()
        self.reset_stats()

    def clear_log(self) -> None:
        """The event log is cleared.  Its lines were never part of the session capture."""
        self._notify_state()

    # -- Session capture ------------------------------------------------------

    def capture_summary(self) -> str:
        return self.capture.summary()

    def capture_load_path(self) -> str:
        """Path the load dialog offers: the last capture saved, else nothing to suggest."""
        path = self.capture.last_path
        return str(path) if path is not None else ""

    def load_capture(self, raw_path: str) -> tuple[Path, int, int]:
        """Read the APDU exchanges a saved PCAPNG capture holds into the session.

        Every exchange of the file goes through the bridge's own sink, so it is
        numbered, counted and kept exactly like live traffic: the flow, the FILES
        tree and the inspector read it as they do on line, it is part of a later save,
        and whatever arrives after it — live exchanges, another file — follows it.
        A capture that streams with ``-o`` is not loaded into: what it holds is this
        session's live traffic, and nothing else.

        Returns ``(path, loaded, skipped)``: the file as read, its exchanges, and the
        packets among them that were not an exchange.

        Raises:
            ValueError: For unusable input, or a file that is no PCAPNG capture.
            RuntimeError: While a capture streams with ``-o``.
            OSError: If the file cannot be read.
        """
        path = capture_path_from_text(raw_path)
        if self.capture.is_live:
            raise RuntimeError(f"Capture is already recording to {self.capture.path}")
        loaded = read_capture(path)
        with self._quiet_state():
            for record in loaded.records:
                self._emit(record)
        parts = [f"Loaded {len(loaded.records)} APDUs from {path}"]
        if loaded.skipped:
            parts.append(f" ({loaded.skipped} packets passed over)")
        if loaded.truncated:
            parts.append(", the file ending mid-block, read to there")
        self._emit(LogRecord(EventKind.SYS, "".join(parts)))
        self._notify_state()
        return path, len(loaded.records), loaded.skipped

    def capture_save_path(self) -> Path:
        """Path offered by the save dialog, named after the device actually connected.

        Until one was, it is named after the one asked for or chosen; with neither, the
        device's default name stands in.
        """
        target = self._runner.target
        asked_for = (target.name or target.address) if target is not None else None
        return self.capture.default_path(self._runner.ble.peer_name or asked_for or BLE_DEVICE_NAME)

    def save_capture(self, raw_path: str) -> Path:
        """Write the buffered session capture to ``raw_path``; returns the path written.

        Raises ``ValueError`` for unusable input and ``OSError`` if the file cannot be
        written.
        """
        path, packets, size = self.capture.save(raw_path)
        # Only the event log hears the confirmation; a log line is not an APDU, so it
        # could not make the session unsaved again anyway.
        self._tui_sink.emit(
            LogRecord(
                EventKind.SYS,
                f"Saved session capture ({packets} APDUs, {format_size(size)}) to {path}",
            )
        )
        self._notify_state()
        return path
