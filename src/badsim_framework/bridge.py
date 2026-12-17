"""Bridge between the BadSIM BLE relay protocol (v1) and SwiccServer / swSIM.

``BleSwiccBridge`` connects two sides:

* towards the device (``BadSimBleClient`` or any other ``BlePacketTransport``) it speaks
  CCM frames: proxy actions (``ACT_*``) and control requests out, reader events
  (``CMD_*``, ``EVT_*``) and responses in;
* towards swSIM it drives the ``SwiccCardSession`` of one server slot.

Everything it has to say about that it reports as records through a ``BridgeSink``; it
never prints or logs on behalf of a front end.  Its coroutines run on the event loop,
and blocking card exchanges are offloaded to worker threads.

Starting and stopping the link, reconnecting and keeping the device's ATR in effect
is the job of ``BridgeRunner``, which owns a bridge.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from badsim_framework.ccm_channel import RESPONSE_TYPES, CcmControlChannel
from badsim_framework.ccm_protocol import (
    CcmDirectDir,
    CcmFrame,
    CcmMode,
    CcmMsgType,
    CcmPaOp,
    CcmProtocolError,
    CcmStatus,
    CmdDataEvent,
    CmdHdrEvent,
    PaResponse,
    build_act_need_data,
    build_act_passthrough,
    build_act_reply,
    build_card_xfer,
    build_ctrl_atr_set,
    build_ctrl_mode_set,
    build_ctrl_pa,
    build_ctrl_ping,
    build_ctrl_timeout_set,
    ctrl_status,
    describe_request,
    describe_response,
    is_direct_packet,
    parse_cmd_data,
    parse_cmd_hdr,
    parse_ctrl_pong,
    parse_direct_packet,
    parse_evt_abort,
    parse_evt_reset,
    parse_pa_resp,
)
from badsim_framework.config import BridgeMode
from badsim_framework.events import (
    AbortRecord,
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
from badsim_framework.protocol import SwiccDisconnectedError, SwiccError, SwiccNetMessage
from badsim_framework.server import SwiccServer
from badsim_framework.session import SwiccCardSession

if TYPE_CHECKING:
    # Only needed for annotations: the bridge itself does not use the BLE stack.
    from badsim_framework.ble_transport import BlePacketTransport

logger = logging.getLogger(__name__)

#: 6F 00, what the bridge answers when it cannot give the reader swSIM's own answer.
_NO_DIAGNOSIS = b"\x6f\x00"

#: How long one CTRL_PA exchange may take.  In DIRECT mode the device only drains the
#: BLE queue just before each reader command, so a request sent while the reader is
#: idle waits for one; 20s covers that without the tool giving up on a busy device.
PA_TIMEOUT = 20.0


@dataclass(slots=True)
class _PendingCommand:
    sess_id: int
    cmd_seq: int
    hdr: CmdHdrEvent
    waiting_data: bool = False


class _CtrlLog:
    """Tells the bridge's sink about its control traffic, as ``CTRL`` lines.

    A request can be muted (:meth:`mute`): the one who asks then reports the exchange in its
    own words, and the lines of the request, of its answer and of its timeout are not told.
    """

    def __init__(self, emit: Callable[[BridgeRecord], None]) -> None:
        self._emit = emit
        self._muted: set[int] = set()

    def mute(self, seq: int) -> None:
        """Hold back the lines of the request numbered ``seq``, until it is answered or given up."""
        self._muted.add(seq)

    def unmute(self, seq: int) -> None:
        """Let the request numbered ``seq`` be told of again.  An answer or a timeout does this
        by itself; an exchange that ends with neither — the link resetting while it waited —
        would else hold its number back, and silence the next request to wear it."""
        self._muted.discard(seq)

    def on_request(self, req: CcmFrame) -> None:
        if req.seq in self._muted:
            return
        self._emit(LogRecord(EventKind.CTRL, describe_request(req)))

    def on_response(self, resp: CcmFrame) -> None:
        if resp.seq in self._muted:
            self._muted.discard(resp.seq)
            return
        self._log_response(resp, late=False)

    def on_timeout(self, req: CcmFrame, timeout: float) -> None:
        if req.seq in self._muted:
            self._muted.discard(req.seq)
            return
        self._emit(
            LogRecord(
                EventKind.CTRL,
                f"{req.msg_type.name} seq={req.seq} timed out after {timeout:.1f}s",
                Severity.WARN,
            )
        )

    def on_late_response(self, resp: CcmFrame) -> None:
        self._log_response(resp, late=True)

    def _log_response(self, resp: CcmFrame, *, late: bool) -> None:
        line, result = describe_response(resp, late=late)
        severity = Severity.INFO if result == "ok" else Severity.ERR
        self._emit(LogRecord(EventKind.CTRL, line, severity))


class BleSwiccBridge:
    """Bridges a BadSIM device in PROXY mode to the swSIM session of one server slot.

    Feed every packet the device sends through :meth:`handle_ble_packet`; answers go
    back over ``transport``.
    """

    def __init__(
        self,
        server: SwiccServer,
        transport: BlePacketTransport,
        *,
        slot: int = 0,
        mode: BridgeMode = BridgeMode.PROXY_PASSTHROUGH,
        fallback_passthrough: bool = True,
        sink: BridgeSink | None = None,
        on_mode_changed: Callable[[], None] | None = None,
    ) -> None:
        self.server = server
        self.transport = transport
        self.slot = slot
        self.fallback_passthrough = fallback_passthrough
        self._mode = mode
        self._sink: BridgeSink = sink if sink is not None else FanOutSink()
        self._ctrl_log = _CtrlLog(self._emit)
        self._ctrl = CcmControlChannel(transport, observer=self._ctrl_log)
        self._on_mode_changed = on_mode_changed

        self._pending_cmd: _PendingCommand | None = None
        self._passthrough_hdrs: dict[int, tuple[bytes, str | None]] = {}
        self._current_sess_id: int | None = None
        self._custom_atr_synced = False
        # Whether the device's idle FETCH poll is on, as its own answer said last;
        # None until a link has asked (the device keeps the setting across resets).
        self.proactive_poll: bool | None = None

    @property
    def mode(self) -> BridgeMode:
        """How commands are handled; may be switched while the bridge runs.

        Kept in step with the mode the device reports, message by message; the two
        PROXY flavours are the bridge's own choice and the device cannot tell them apart.
        """
        return self._mode

    @mode.setter
    def mode(self, mode: BridgeMode) -> None:
        self._mode = BridgeMode(mode)

    @property
    def passthrough_on_6f00(self) -> bool:
        """Whether a 6F00 from swSIM is left to the real card (``mode`` decides)."""
        return self._mode.passthrough_on_6f00

    def reset_link_state(self) -> None:
        """Forget anything tied to the previous BLE link; call on disconnect and (re)connect."""
        self._pending_cmd = None
        self._passthrough_hdrs.clear()
        self._custom_atr_synced = False
        self._ctrl.reset()

    def _emit(self, record: BridgeRecord) -> None:
        self._sink.emit(record)

    # -- Keeping in step with the mode the device reports -----------------------

    def _follow_reported_mode(self, mode: CcmMode) -> None:
        """Bring the bridge's mode in step with ``mode``, the one the device reports.

        A message that proves the device left DIRECT is run as the default PROXY flavour
        when the bridge was in DIRECT; already in one PROXY flavour, it stays in it, for
        the device cannot tell the two apart.  Nothing happens when the mode was already
        in step, quietly: no log line, no notification.
        """
        if mode is CcmMode.DIRECT:
            new = BridgeMode.DIRECT
        elif self._mode is BridgeMode.DIRECT:
            new = BridgeMode.PROXY_PASSTHROUGH
        else:
            return
        if new is self._mode:
            return
        old = self._mode
        self._mode = new
        self._emit(
            LogRecord(
                EventKind.SYS,
                f"Device is in {mode.name} mode; running {new.label} (was {old.label})",
            )
        )
        if self._on_mode_changed is not None:
            self._on_mode_changed()

    def _follow_reported_ctrl_mode(self, frame: CcmFrame) -> None:
        """Follow the mode a control response reports, if it carries one at all.

        ``CTRL_PONG`` reports it whatever it was asked; ``CTRL_MODE_RESP`` only on a
        mode it accepted.  A response without a readable mode is left alone.
        """
        payload = frame.payload
        if frame.msg_type == CcmMsgType.CTRL_PONG:
            if len(payload) < 5:
                return
            raw = payload[1]
        elif frame.msg_type == CcmMsgType.CTRL_MODE_RESP:
            if len(payload) != 2 or ctrl_status(frame) != int(CcmStatus.OK):
                return
            raw = payload[1]
        else:
            return
        # A mode byte the protocol does not know is not one to follow.
        with contextlib.suppress(ValueError):
            self._follow_reported_mode(CcmMode(raw))

    # -- High-level CCM control helpers ---------------------------------------

    async def ping(self, echo: bytes = b"", timeout: float = 5.0) -> CcmFrame:
        req = build_ctrl_ping(self._ctrl.next_seq(), echo)
        return await self._ctrl.request(req, CcmMsgType.CTRL_PONG, timeout)

    async def set_mode(self, mode: CcmMode, timeout: float = 5.0) -> CcmFrame:
        req = build_ctrl_mode_set(self._ctrl.next_seq(), mode)
        return await self._ctrl.request(req, CcmMsgType.CTRL_MODE_RESP, timeout)

    async def _request_retrying(
        self,
        name: str,
        request: Callable[[float], Coroutine[Any, Any, CcmFrame]],
        *,
        retries: int,
        timeout: float,
    ) -> CcmFrame | None:
        """Await ``request(timeout)``, and again on a timeout, so a lost first BLE packet recovers.

        ``name`` says which request it is in the log.  Returns ``None`` when the device never
        answered.
        """
        attempts = max(1, retries)
        for attempt in range(1, attempts + 1):
            try:
                return await request(timeout)
            except TimeoutError:
                if attempt < attempts and self.transport.is_connected:
                    logger.warning(
                        "%s timed out (attempt %d/%d), retrying...", name, attempt, attempts
                    )
                    continue
                return None
        return None

    async def ensure_mode(
        self,
        mode: CcmMode,
        *,
        retries: int = 2,
        timeout: float = 3.0,
    ) -> CcmFrame | None:
        """Send CTRL_MODE_SET and retry on timeout so a lost first BLE packet recovers.

        Returns ``None`` when the device never answered.
        """
        return await self._request_retrying(
            f"CTRL_MODE_SET({mode.name})",
            lambda timeout: self.set_mode(mode, timeout=timeout),
            retries=retries,
            timeout=timeout,
        )

    async def device_mode(self, *, retries: int = 2, timeout: float = 3.0) -> CcmMode | None:
        """Ask which mode the device is in, retrying on a timeout as :meth:`ensure_mode` does.

        The protocol has no request for the mode alone: ``CTRL_PING`` has it, in its answer.
        Returns ``None`` when the device never answered, or not with a ``CTRL_PONG`` that
        reports a mode.  The ``CTRL_PONG`` also puts the bridge in step with the mode it
        reports, as every mode-bearing message does.
        """
        resp = await self._request_retrying(
            "CTRL_PING",
            lambda timeout: self.ping(timeout=timeout),
            retries=retries,
            timeout=timeout,
        )
        if resp is None:
            return None
        try:
            pong = parse_ctrl_pong(resp)
        except ValueError:
            return None
        return pong.mode if pong.status is CcmStatus.OK else None

    async def set_atr(self, atr: bytes = b"", timeout: float = 5.0) -> CcmFrame:
        req = build_ctrl_atr_set(self._ctrl.next_seq(), atr)
        return await self._ctrl.request(req, CcmMsgType.CTRL_ATR_RESP, timeout)

    async def set_timeout(self, timeout_ms: int, timeout: float = 5.0) -> CcmFrame:
        req = build_ctrl_timeout_set(self._ctrl.next_seq(), timeout_ms)
        return await self._ctrl.request(req, CcmMsgType.CTRL_TIMEOUT_RESP, timeout)

    async def card_xfer(self, apdu: bytes, timeout: float = 10.0) -> CcmFrame:
        req = build_card_xfer(self._ctrl.next_seq(), apdu)
        return await self._ctrl.request(req, CcmMsgType.CARD_RESP, timeout)

    # -- Proactive hijack control (CTRL_PA) -------------------------------------

    async def _pa_exchange(
        self,
        op: CcmPaOp,
        param: int,
        data: bytes = b"",
        timeout: float = PA_TIMEOUT,
        *,
        quiet: bool = False,
    ) -> PaResponse | None:
        """One CTRL_PA exchange; ``None`` when the device did not answer in time.

        The CTRL lines the exchange logs are all a timeout adds: the caller reports the
        answer, or says what its own absence means, in its own words.  A quiet exchange logs
        nothing of itself, its timeout included: it is for one who asks again and again until
        an answer comes, and reports the whole of that.  An answer that cannot be read is
        said either way.
        """
        req = build_ctrl_pa(self._ctrl.next_seq(), op, param, data)
        if quiet:
            self._ctrl_log.mute(req.seq)
        try:
            resp = await self._ctrl.request(req, CcmMsgType.CTRL_PA_RESP, timeout)
            return parse_pa_resp(resp, op)
        except TimeoutError:
            if quiet:
                return None
            hint = ""
            if self._mode is BridgeMode.DIRECT:
                hint = (
                    "; in DIRECT mode the device only drains BLE before each reader "
                    "command — trigger one (e.g. a PC/SC connect) or switch to PROXY"
                )
            self._emit(
                LogRecord(
                    EventKind.WARN,
                    f"CTRL_PA({op.name}) seq={req.seq} timed out after {timeout:.0f}s{hint}",
                    Severity.WARN,
                )
            )
            return None
        except (CcmProtocolError, ValueError) as exc:
            self._emit(
                LogRecord(
                    EventKind.ERROR,
                    f"Malformed CTRL_PA_RESP seq={req.seq}: {exc}",
                    Severity.ERR,
                )
            )
            return None
        finally:
            if quiet:
                self._ctrl_log.unmute(req.seq)

    async def pa_arm(self, cmd: bytes, timeout: float = PA_TIMEOUT) -> PaResponse | None:
        """Set ``cmd`` as the command the hijack offers the reader (op=00).

        Arming replaces whatever was set before and discards a TERMINAL RESPONSE the
        device had kept from an earlier one.
        """
        return await self._pa_exchange(CcmPaOp.SET, 0x00, cmd, timeout)

    async def pa_clear(self, timeout: float = PA_TIMEOUT) -> PaResponse | None:
        """Clear the armed command and a kept TR; the poll switch stays as it is (op=01)."""
        return await self._pa_exchange(CcmPaOp.CLEAR, 0x00, timeout=timeout)

    async def pa_read_tr(
        self, timeout: float = PA_TIMEOUT, *, quiet: bool = False
    ) -> PaResponse | None:
        """Read the TERMINAL RESPONSE the device kept from the last hijacked command (op=02).

        A device that keeps none answers ``OK`` with ``trLen=0``: nothing to read is
        not a failure.  A quiet read logs nothing of itself, as :meth:`_pa_exchange` says.
        """
        return await self._pa_exchange(CcmPaOp.READ_TR, 0x00, timeout=timeout, quiet=quiet)

    async def pa_poll_set(
        self, on: bool, timeout: float = PA_TIMEOUT
    ) -> tuple[PaResponse | None, bool | None]:
        """Turn the idle FETCH poll on or off; returns the answer and the switch it reports.

        Every poll answer carries the switch as the device now has it, so what the
        request set is confirmed rather than assumed.
        """
        pa = await self._pa_exchange(CcmPaOp.POLL, 0x01 if on else 0x00, timeout=timeout)
        if pa is not None and pa.status is CcmStatus.OK and pa.poll is not None:
            self.proactive_poll = pa.poll
        return pa, pa.poll if pa is not None else None

    async def pa_poll_query(self, timeout: float = PA_TIMEOUT) -> bool | None:
        """Ask whether the idle FETCH poll is on; ``None`` when no answer says."""
        pa = await self._pa_exchange(CcmPaOp.POLL, 0x02, timeout=timeout)
        if pa is not None and pa.status is CcmStatus.OK and pa.poll is not None:
            self.proactive_poll = pa.poll
            return pa.poll
        return None

    async def sync_proactive_poll(self, timeout: float = PA_TIMEOUT) -> None:
        """Ask the device whether its idle FETCH poll is on, and keep what it answered.

        The device keeps the setting across resets, so one ask on every link is what puts
        the bridge in step with it.  A device that does not answer, or one without the
        proactive hijack built in, leaves it unknown; the front ends show it as that.
        """
        try:
            poll = await self.pa_poll_query(timeout)
        except Exception as exc:
            self._emit(LogRecord(EventKind.SYS, f"Proactive poll not asked: {exc}", Severity.WARN))
            return
        if poll is None:
            self._emit(
                LogRecord(
                    EventKind.SYS,
                    "Device did not answer the proactive poll query "
                    "(not built in?); it stays unknown",
                    Severity.WARN,
                )
            )
            return
        state = "ON" if poll else "OFF"
        self._emit(LogRecord(EventKind.SYS, f"Proactive poll: {state}"))

    async def sync_custom_atr(self, atr: bytes) -> None:
        """Push a custom ATR to the device in place of swSIM's own, via CTRL_ATR_SET."""
        if not self.transport.is_connected:
            return
        await self._push_atr(atr, "custom")

    async def sync_swsim_atr(self, session: SwiccCardSession) -> None:
        """Reset swSIM and push its ATR to the device via CTRL_ATR_SET."""
        if not self.transport.is_connected:
            return
        try:
            reply = await asyncio.to_thread(session.mock_reset, cold=True, pps=True)
        except Exception as exc:
            self._emit(
                LogRecord(
                    EventKind.SYS, f"Failed to sync swSIM ATR to the device: {exc}", Severity.WARN
                )
            )
            return
        if not (reply.is_success and reply.buf):
            self._emit(
                LogRecord(
                    EventKind.SYS,
                    "swSIM did not answer the reset with an ATR; the device keeps its own",
                    Severity.WARN,
                )
            )
            return
        await self._push_atr(reply.buf, "swSIM")

    async def _push_atr(self, atr: bytes, whose: str) -> None:
        """Make ``atr`` the device's ATR and report what came of it; ``whose`` names it."""
        try:
            resp = await self.set_atr(atr)
        except Exception as exc:
            self._emit(
                LogRecord(
                    EventKind.SYS, f"Failed to sync {whose} ATR to the device: {exc}", Severity.WARN
                )
            )
            return
        if ctrl_status(resp) == int(CcmStatus.OK):
            self._custom_atr_synced = True
            self._emit(LogRecord(EventKind.SYS, f"Synced {whose} ATR ({len(atr)}B) to the device"))
        else:
            self._emit(
                LogRecord(
                    EventKind.SYS,
                    f"Device rejected the {whose} ATR (status {ctrl_status(resp)})",
                    Severity.WARN,
                )
            )

    async def clear_custom_atr(self) -> None:
        """Clear a synced custom ATR so the real card's own ATR is used again."""
        if not self._custom_atr_synced:
            return
        if not self.transport.is_connected:
            self._custom_atr_synced = False
            return
        try:
            resp = await self.set_atr(b"")
            self._custom_atr_synced = False
            logger.debug("Cleared custom ATR on the device (resp=%s)", resp.payload.hex())
        except Exception as exc:
            self._emit(
                LogRecord(
                    EventKind.SYS,
                    f"Failed to clear the custom ATR on the device: {exc}",
                    Severity.WARN,
                )
            )

    # -- Incoming BLE packet dispatcher ---------------------------------------

    async def handle_ble_packet(self, payload: bytes) -> None:
        """Entry point for every reassembled packet received from the device."""
        if is_direct_packet(payload):
            parsed = parse_direct_packet(payload)
            if parsed is not None:
                # A relayed exchange is the device speaking DIRECT mode itself.
                self._follow_reported_mode(CcmMode.DIRECT)
                if parsed.dir is CcmDirectDir.BLE_INJECT:
                    source, target, note = Peer.BRIDGE, Peer.CARD, "BLE inject"
                else:
                    source, target, note = Peer.READER, Peer.CARD, None
                self._emit(
                    ApduRecord(
                        TrafficKind.DIRECT,
                        source,
                        target,
                        parsed.hdr,
                        parsed.cmd_data,
                        parsed.resp_data,
                        parsed.sw,
                        note=note,
                    )
                )
                return

        try:
            frame = CcmFrame.from_bytes(payload)
        except CcmProtocolError as exc:
            self._emit(LogRecord(EventKind.ERROR, f"Malformed BLE packet: {exc}", Severity.ERR))
            return

        if frame.msg_type in RESPONSE_TYPES:
            self._ctrl.handle_response(frame)
            # Soon, not now: the request waiting for this answer resumes first and
            # logs it, so the step the answer causes is said after it.
            asyncio.get_running_loop().call_soon(self._follow_reported_ctrl_mode, frame)
            return

        # A proxied command, its data or a passthrough answer is the device speaking
        # PROXY mode itself.
        if frame.msg_type in (
            CcmMsgType.CMD_HDR,
            CcmMsgType.CMD_DATA,
            CcmMsgType.EVT_PASSTHROUGH_RES,
        ):
            self._follow_reported_mode(CcmMode.PROXY)

        try:
            if frame.msg_type == CcmMsgType.EVT_RESET:
                await self._handle_evt_reset(frame)
            elif frame.msg_type == CcmMsgType.EVT_ABORT:
                self._handle_evt_abort(frame)
            elif frame.msg_type == CcmMsgType.CMD_HDR:
                await self._handle_cmd_hdr(parse_cmd_hdr(frame))
            elif frame.msg_type == CcmMsgType.CMD_DATA:
                await self._handle_cmd_data(parse_cmd_data(frame))
            elif frame.msg_type == CcmMsgType.EVT_PASSTHROUGH_RES:
                self._handle_evt_passthrough_res(frame)
        except (CcmProtocolError, ValueError) as exc:
            self._emit(
                LogRecord(
                    EventKind.ERROR,
                    f"Malformed {frame.msg_type.name} seq={frame.seq}: {exc}",
                    Severity.ERR,
                )
            )

    def _handle_evt_passthrough_res(self, frame: CcmFrame) -> None:
        logger.debug("EVT_PASSTHROUGH_RES seq=%d payload=%s", frame.seq, frame.payload.hex())
        cmd_hdr, note = self._passthrough_hdrs.pop(frame.seq, (b"\x00\x00\x00\x00\x00", None))
        if len(frame.payload) < 4:
            self._emit(
                LogRecord(
                    EventKind.ERROR,
                    f"Malformed EVT_PASSTHROUGH_RES seq={frame.seq} (len={len(frame.payload)})",
                    Severity.ERR,
                )
            )
            return
        sess_id = frame.payload[0]
        cmd_data_len = frame.payload[1]
        cmd_data = frame.payload[2 : 2 + cmd_data_len]
        rest = frame.payload[2 + cmd_data_len :]
        resp_data = rest[:-2] if len(rest) >= 2 else b""
        sw = rest[-2:] if len(rest) >= 2 else b""
        self._emit(
            ApduRecord(
                TrafficKind.PASS,
                Peer.READER,
                Peer.REAL_CARD,
                cmd_hdr,
                cmd_data,
                resp_data,
                sw,
                sess_id=sess_id,
                seq=frame.seq,
                note=note,
            )
        )

    async def _handle_evt_reset(self, frame: CcmFrame) -> None:
        evt = parse_evt_reset(frame)
        self._current_sess_id = evt.sess_id
        self._pending_cmd = None
        self._passthrough_hdrs.clear()
        self._follow_reported_mode(evt.mode)
        self._emit(ResetRecord(evt.sess_id, evt.clk_hz, evt.mode, evt.atr))
        session = self.server.get_session(self.slot)
        if session is not None:
            try:
                await asyncio.to_thread(session.mock_reset, cold=True, pps=True)
            except SwiccDisconnectedError:
                self._emit(
                    LogRecord(
                        EventKind.ERROR,
                        f"swSIM disconnected during reset (slot {self.slot})",
                        Severity.ERR,
                    )
                )

    def _handle_evt_abort(self, frame: CcmFrame) -> None:
        evt = parse_evt_abort(frame)
        self._emit(AbortRecord(evt.sess_id, evt.cmd_seq, evt.reason))
        if self._pending_cmd is not None and self._pending_cmd.cmd_seq == evt.cmd_seq:
            self._pending_cmd = None

    async def _send_ble_frame(self, frame: CcmFrame) -> bool:
        """Send an action frame over BLE, reporting cleanly if the link dropped."""
        try:
            await self.transport.send_packet(frame.to_bytes())
            return True
        except Exception as exc:
            self._emit(
                LogRecord(
                    EventKind.ERROR,
                    f"BLE send failed ({frame.msg_type.name} seq={frame.seq}): {exc}",
                    Severity.ERR,
                )
            )
            return False

    async def _send_passthrough(
        self, cmd_seq: int, *, cmd_hdr: bytes = b"", note: str | None = None
    ) -> None:
        if cmd_hdr:
            self._passthrough_hdrs[cmd_seq] = (cmd_hdr, note)
        if not await self._send_ble_frame(build_act_passthrough(cmd_seq)) and cmd_hdr:
            self._passthrough_hdrs.pop(cmd_seq, None)

    async def _fallback_no_card(
        self, cmd_seq: int, *, cmd_hdr: bytes = b"", sess_id: int | None = None
    ) -> None:
        """Answer a command although no swSIM session can: through the real card or with 6F00."""
        if self.fallback_passthrough:
            await self._send_passthrough(cmd_seq, cmd_hdr=cmd_hdr, note="no swSIM -> RealCard")
            return
        if not await self._send_ble_frame(build_act_reply(cmd_seq, _NO_DIAGNOSIS)):
            return
        if cmd_hdr:
            self._emit(
                ApduRecord(
                    TrafficKind.PROXY,
                    Peer.READER,
                    Peer.SWSIM,
                    cmd_hdr,
                    sw=_NO_DIAGNOSIS,
                    sess_id=sess_id,
                    seq=cmd_seq,
                    note="no swSIM connected",
                )
            )

    async def _query_swsim(
        self,
        func: Callable[[], SwiccNetMessage],
        *,
        cmd_seq: int,
        cmd_hdr: bytes,
        sess_id: int,
    ) -> SwiccNetMessage | None:
        """Run a blocking swICC exchange off the event loop.

        Returns ``None`` when the reader was already answered instead (no card connected
        anymore, or the card broke the swICC protocol).
        """
        try:
            return await asyncio.to_thread(func)
        except SwiccDisconnectedError:
            self._pending_cmd = None
            await self._fallback_no_card(cmd_seq, cmd_hdr=cmd_hdr, sess_id=sess_id)
        except SwiccError as exc:
            self._pending_cmd = None
            self._emit(
                LogRecord(
                    EventKind.ERROR,
                    f"swSIM protocol error for seq={cmd_seq}: {exc}",
                    Severity.ERR,
                )
            )
            await self._send_ble_frame(build_act_reply(cmd_seq, _NO_DIAGNOSIS))
        return None

    async def _reply_to_reader(
        self,
        cmd_seq: int,
        swsim_buf: bytes,
        *,
        ins: int,
        le: int,
        had_cmd_data: bool,
        cmd_hdr: bytes,
        cmd_data: bytes = b"",
        sess_id: int | None = None,
    ) -> None:
        """Send swSIM's final response to the device as ACT_REPLY (or passthrough)."""
        reply_payload = self._t0_reply_for_ccm(swsim_buf, ins=ins, le=le, had_cmd_data=had_cmd_data)
        if self.passthrough_on_6f00 and reply_payload == _NO_DIAGNOSIS:
            logger.debug("swSIM returned 6F00 for seq=%d; falling back to ACT_PASSTHROUGH", cmd_seq)
            await self._send_passthrough(cmd_seq, cmd_hdr=cmd_hdr, note="swSIM 6F00 -> RealCard")
            return
        if not await self._send_ble_frame(build_act_reply(cmd_seq, reply_payload)):
            return
        self._emit(
            ApduRecord(
                TrafficKind.PROXY,
                Peer.READER,
                Peer.SWSIM,
                cmd_hdr,
                cmd_data,
                reply_payload[:-2],
                reply_payload[-2:],
                sess_id=sess_id,
                seq=cmd_seq,
            )
        )

    async def _handle_cmd_hdr(self, evt: CmdHdrEvent) -> None:
        self._current_sess_id = evt.sess_id
        pending = _PendingCommand(sess_id=evt.sess_id, cmd_seq=evt.cmd_seq, hdr=evt)
        self._pending_cmd = pending
        logger.debug("CMD_HDR sess=%d seq=%d hdr=%s", evt.sess_id, evt.cmd_seq, evt.hdr.hex())

        session = self.server.get_session(self.slot)
        if session is None:
            logger.debug("No swSIM on slot %d for CMD_HDR seq=%d", self.slot, evt.cmd_seq)
            self._pending_cmd = None
            await self._fallback_no_card(evt.cmd_seq, cmd_hdr=evt.hdr, sess_id=evt.sess_id)
            return

        # One frame advances swSIM's state machine by one step, so the session
        # pumps it until it reports the procedure byte or the final response.
        reply = await self._query_swsim(
            lambda: session.start_command(evt.hdr),
            cmd_seq=evt.cmd_seq,
            cmd_hdr=evt.hdr,
            sess_id=evt.sess_id,
        )
        if reply is None or self._pending_cmd is not pending:
            # Answered already, or the command was dropped by a reset/abort/link
            # reset that arrived while swSIM was busy.
            return

        buf = reply.buf
        ins = evt.ins

        if reply.is_success and len(buf) == 1 and buf[0] in (ins, (~ins & 0xFF)):
            if reply.buf_len_exp > 0:
                # Case-3/4: procedure byte INS, and the card expects P3 data bytes.
                if reply.buf_len_exp != evt.p3:
                    # The reader cannot send another length than P3 says: unservable.
                    self._emit(
                        LogRecord(
                            EventKind.WARN,
                            f"swSIM expects {reply.buf_len_exp} bytes for seq={evt.cmd_seq} "
                            f"but P3 is {evt.p3}; answering 6F00",
                            Severity.WARN,
                        )
                    )
                    buf = _NO_DIAGNOSIS
                else:
                    pending.waiting_data = True
                    ack_opt = None if buf[0] == ins else buf[0]
                    sent = await self._send_ble_frame(build_act_need_data(evt.cmd_seq, ack=ack_opt))
                    if not sent and self._pending_cmd is pending:
                        self._pending_cmd = None
                    return
            else:
                # Case-1/2: procedure byte INS with no data expected; the card
                # answers as soon as it is stepped again.
                reply = await self._query_swsim(
                    session.continue_command,
                    cmd_seq=evt.cmd_seq,
                    cmd_hdr=evt.hdr,
                    sess_id=evt.sess_id,
                )
                if reply is None or self._pending_cmd is not pending:
                    return
                buf = reply.buf

        # Final response from swSIM.
        self._pending_cmd = None
        await self._reply_to_reader(
            evt.cmd_seq,
            buf,
            ins=ins,
            le=evt.le,
            had_cmd_data=False,
            cmd_hdr=evt.hdr,
            sess_id=evt.sess_id,
        )

    async def _handle_cmd_data(self, evt: CmdDataEvent) -> None:
        pending = self._pending_cmd
        if pending is None or not pending.waiting_data or pending.cmd_seq != evt.cmd_seq:
            self._emit(
                LogRecord(EventKind.ERROR, f"Unexpected CMD_DATA seq={evt.cmd_seq}", Severity.ERR)
            )
            return

        logger.debug("CMD_DATA sess=%d seq=%d data=%s", evt.sess_id, evt.cmd_seq, evt.data.hex())

        session = self.server.get_session(self.slot)
        if session is None:
            self._pending_cmd = None
            await self._fallback_no_card(evt.cmd_seq, cmd_hdr=pending.hdr.hdr, sess_id=evt.sess_id)
            return

        reply = await self._query_swsim(
            lambda: session.continue_command(evt.data),
            cmd_seq=evt.cmd_seq,
            cmd_hdr=pending.hdr.hdr,
            sess_id=evt.sess_id,
        )
        if reply is None or self._pending_cmd is not pending:
            return

        self._pending_cmd = None
        await self._reply_to_reader(
            evt.cmd_seq,
            reply.buf,
            ins=pending.hdr.ins,
            le=pending.hdr.le,
            had_cmd_data=True,
            cmd_hdr=pending.hdr.hdr,
            cmd_data=evt.data,
            sess_id=evt.sess_id,
        )

    def _t0_reply_for_ccm(
        self, swsim_buf: bytes, *, ins: int, le: int, had_cmd_data: bool
    ) -> bytes:
        """Normalize swSIM's final T=0 response to the BadSIM ACT_REPLY payload rules.

        swICC reports a completed command as ``data + SW1 SW2`` or ``SW1 SW2``
        (procedure bytes never reach this method). Per BadSIM v1 spec section 4.1:
        - After CMD_DATA (Case-3/4): payload MUST be exactly 2 bytes (SW1 SW2).
        - Without CMD_DATA (Case-1/2): payload is either 2 bytes (SW1 SW2) or
          ``le + 2`` bytes (data + SW1 SW2), WITHOUT the leading INS procedure byte
          (the MCU prepends INS automatically).
        """
        if had_cmd_data:
            if len(swsim_buf) >= 2:
                return swsim_buf[-2:]
            self._emit(
                LogRecord(
                    EventKind.WARN,
                    f"swSIM returned {len(swsim_buf)} bytes after command data; answering 6F00",
                    Severity.WARN,
                )
            )
            return _NO_DIAGNOSIS

        if len(swsim_buf) == 2:
            return swsim_buf

        # swICC never reports the INS procedure byte, but tolerate one.
        if len(swsim_buf) == 1 + le + 2 and swsim_buf[0] == ins:
            return swsim_buf[1:]

        if len(swsim_buf) == le + 2:
            return swsim_buf

        self._emit(
            LogRecord(
                EventKind.WARN,
                f"Unexpected swSIM response length {len(swsim_buf)} (ins=0x{ins:02X} le={le}): "
                f"{swsim_buf.hex()}; answering 6F00",
                Severity.WARN,
            )
        )
        return _NO_DIAGNOSIS
