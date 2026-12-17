"""BadSIM BLE relay protocol (v1) frame definitions and codecs.

Wire format inside a single BLE packet payload (big-endian multi-byte ints)::

    Byte:   0       1       2       3       4 .. (N-1)
          [0xFF]  [0x01]  [TYPE]   [SEQ]    [PAYLOAD...]
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import Enum, IntEnum

from badsim_framework.apdu import fmt_hex

CCM_MAGIC = 0xFF
CCM_VERSION = 0x01
CCM_HDR_LEN = 4


class CcmProtocolError(ValueError):
    """Raised when a BadSIM v1 frame is malformed."""


class CcmMode(IntEnum):
    DIRECT = 0x00
    PROXY = 0x01


class CcmStatus(IntEnum):
    OK = 0x00
    INVALID_PARAM = 0x01
    CARD_IO_FAILED = 0x02
    RESET_ABORTED = 0x03
    SAVE_FAILED = 0x04
    UNSUPPORTED = 0x05


class CcmAbortReason(IntEnum):
    BLE_TIMEOUT = 0x01
    READER_DATA_UNDERRUN = 0x02
    READER_RESET = 0x03
    INVALID_ACTION_OR_LEN = 0x04


class CcmMsgType(IntEnum):
    # Reader proxy flow & events (MCU -> BLE)
    CMD_HDR = 0x01
    CMD_DATA = 0x02
    EVT_RESET = 0x03
    EVT_PASSTHROUGH_RES = 0x04
    EVT_ABORT = 0x05

    # Proxy actions (BLE -> MCU)
    ACT_NEED_DATA = 0x81
    ACT_REPLY = 0x82
    ACT_PASSTHROUGH = 0x83

    # Control & local card access requests (BLE -> MCU)
    CTRL_PING = 0x20
    CTRL_MODE_SET = 0x21
    CTRL_ATR_SET = 0x22
    CARD_XFER = 0x23
    CTRL_TIMEOUT_SET = 0x24
    CTRL_PA = 0x25

    # Control & local card access responses (MCU -> BLE)
    CTRL_PONG = 0xA0
    CTRL_MODE_RESP = 0xA1
    CTRL_ATR_RESP = 0xA2
    CARD_RESP = 0xA3
    CTRL_TIMEOUT_RESP = 0xA4
    CTRL_PA_RESP = 0xA5


@dataclass(slots=True)
class CcmFrame:
    """Generic BadSIM v1 protocol frame."""

    msg_type: CcmMsgType
    seq: int
    payload: bytes = b""

    def to_bytes(self) -> bytes:
        if not (0 <= self.seq <= 0xFF):
            raise CcmProtocolError(f"seq out of range: {self.seq}")
        return bytes((CCM_MAGIC, CCM_VERSION, int(self.msg_type), self.seq)) + self.payload

    @classmethod
    def from_bytes(cls, raw: bytes) -> CcmFrame:
        if len(raw) < CCM_HDR_LEN:
            raise CcmProtocolError(f"Frame too short: {len(raw)} < {CCM_HDR_LEN}")
        if raw[0] != CCM_MAGIC or raw[1] != CCM_VERSION:
            raise CcmProtocolError(f"Invalid magic/version: {raw[0]:02X} {raw[1]:02X}")
        try:
            msg_type = CcmMsgType(raw[2])
        except ValueError as exc:
            raise CcmProtocolError(f"Unknown message type: 0x{raw[2]:02X}") from exc
        return cls(msg_type=msg_type, seq=raw[3], payload=raw[CCM_HDR_LEN:])


@dataclass(slots=True)
class CmdHdrEvent:
    cmd_seq: int
    sess_id: int
    hdr: bytes  # 5-byte CLA INS P1 P2 P3

    @property
    def cla(self) -> int:
        return self.hdr[0]

    @property
    def ins(self) -> int:
        return self.hdr[1]

    @property
    def p1(self) -> int:
        return self.hdr[2]

    @property
    def p2(self) -> int:
        return self.hdr[3]

    @property
    def p3(self) -> int:
        return self.hdr[4]

    @property
    def le(self) -> int:
        return 256 if self.p3 == 0 else self.p3


@dataclass(slots=True)
class CmdDataEvent:
    cmd_seq: int
    sess_id: int
    data: bytes


@dataclass(slots=True)
class ResetEvent:
    sess_id: int
    clk_hz: int
    mode: CcmMode
    atr: bytes


@dataclass(slots=True)
class AbortEvent:
    cmd_seq: int
    sess_id: int
    reason: CcmAbortReason


def parse_cmd_hdr(frame: CcmFrame) -> CmdHdrEvent:
    if len(frame.payload) != 6:
        raise CcmProtocolError(f"CMD_HDR payload must be 6 bytes, got {len(frame.payload)}")
    return CmdHdrEvent(cmd_seq=frame.seq, sess_id=frame.payload[0], hdr=frame.payload[1:6])


def parse_cmd_data(frame: CcmFrame) -> CmdDataEvent:
    if len(frame.payload) < 1:
        raise CcmProtocolError("CMD_DATA payload must be at least 1 byte")
    return CmdDataEvent(cmd_seq=frame.seq, sess_id=frame.payload[0], data=frame.payload[1:])


def parse_evt_reset(frame: CcmFrame) -> ResetEvent:
    if len(frame.payload) < 7:
        raise CcmProtocolError(f"EVT_RESET payload too short: {len(frame.payload)}")
    sess_id, clk_hz, mode_raw, atr_len = struct.unpack_from(">BIBB", frame.payload, 0)
    atr = frame.payload[7 : 7 + atr_len]
    if len(atr) != atr_len:
        raise CcmProtocolError(f"EVT_RESET ATR length mismatch: declared {atr_len}, got {len(atr)}")
    return ResetEvent(sess_id=sess_id, clk_hz=clk_hz, mode=CcmMode(mode_raw), atr=atr)


def parse_evt_abort(frame: CcmFrame) -> AbortEvent:
    if len(frame.payload) != 2:
        raise CcmProtocolError(f"EVT_ABORT payload must be 2 bytes, got {len(frame.payload)}")
    return AbortEvent(
        cmd_seq=frame.seq,
        sess_id=frame.payload[0],
        reason=CcmAbortReason(frame.payload[1]),
    )


def build_act_need_data(cmd_seq: int, ack: int | None = None) -> CcmFrame:
    payload = b"" if ack is None else bytes((ack & 0xFF,))
    return CcmFrame(CcmMsgType.ACT_NEED_DATA, cmd_seq, payload)


def build_act_reply(cmd_seq: int, reply_data: bytes) -> CcmFrame:
    if len(reply_data) < 2 or len(reply_data) > 258:
        raise CcmProtocolError(f"ACT_REPLY payload length invalid: {len(reply_data)}")
    return CcmFrame(CcmMsgType.ACT_REPLY, cmd_seq, reply_data)


def build_act_passthrough(cmd_seq: int) -> CcmFrame:
    return CcmFrame(CcmMsgType.ACT_PASSTHROUGH, cmd_seq, b"")


def build_ctrl_ping(req_seq: int, echo: bytes = b"") -> CcmFrame:
    if len(echo) > 32:
        raise CcmProtocolError(f"CTRL_PING echo too long: {len(echo)} > 32")
    return CcmFrame(CcmMsgType.CTRL_PING, req_seq, echo)


def build_ctrl_mode_set(req_seq: int, mode: CcmMode) -> CcmFrame:
    return CcmFrame(CcmMsgType.CTRL_MODE_SET, req_seq, bytes((int(mode),)))


def build_ctrl_atr_set(req_seq: int, atr: bytes = b"") -> CcmFrame:
    if atr and (len(atr) < 2 or len(atr) > 33 or atr[0] != 0x3B):
        raise CcmProtocolError("Custom ATR must be empty or 2..33 bytes starting with 0x3B")
    return CcmFrame(CcmMsgType.CTRL_ATR_SET, req_seq, atr)


def parse_atr_hex(text: str) -> bytes:
    """The custom ATR in ``text``, typed as hex; empty text is no custom ATR.

    ``3BDF96``, ``3B DF 96`` and ``3b:df:96`` all read the same, as a command does in
    :func:`badsim_framework.apdu.parse_apdu_hex`.

    Raises:
        CcmProtocolError: If ``text`` is not hex, or is not an ATR the device takes.
    """
    compact = text.strip().replace(" ", "").replace(":", "")
    try:
        atr = bytes.fromhex(compact)
    except ValueError as exc:
        raise CcmProtocolError(f"Invalid hex ATR: {text.strip()!r}") from exc
    build_ctrl_atr_set(0, atr)
    return atr


def build_ctrl_timeout_set(req_seq: int, timeout_ms: int) -> CcmFrame:
    if not (1000 <= timeout_ms <= 60000):
        raise CcmProtocolError(f"timeout_ms must be in [1000, 60000], got {timeout_ms}")
    return CcmFrame(CcmMsgType.CTRL_TIMEOUT_SET, req_seq, struct.pack(">H", timeout_ms))


def build_card_xfer(req_seq: int, apdu: bytes) -> CcmFrame:
    if len(apdu) < 5:
        raise CcmProtocolError(f"CARD_XFER APDU must be at least 5 bytes, got {len(apdu)}")
    return CcmFrame(CcmMsgType.CARD_XFER, req_seq, apdu)


# -- Proactive hijack control (CTRL_PA) ---------------------------------------
#
# One request, four sub-operations, one answer shape per operation:
#   CTRL_PA      [op][param][data...]: op=00 set (param=0, data=command 5..255B),
#                01 clear (param=0, no data), 02 read the kept TR (param=0, no data),
#                03 poll (param=01 on / 00 off / 02 query, no data)
#   CTRL_PA_RESP [status]: op=00/01 answer nothing more
#                [status][trLen][tr...]: op=02, trLen=0 meaning nothing kept
#                [status][poll]: op=03, all three params answer the switch as it is


#: Sub-operation byte of ``CTRL_PA``: which hijack control one request carries.
class CcmPaOp(IntEnum):
    SET = 0x00
    CLEAR = 0x01
    READ_TR = 0x02
    POLL = 0x03


def build_ctrl_pa(req_seq: int, op: CcmPaOp, param: int, data: bytes = b"") -> CcmFrame:
    """One ``CTRL_PA`` request, checked the way the device checks its envelope.

    The device answers ``ERR_PARAM`` — leaving its state alone — for anything this
    refuses: an operation it does not know, a parameter that operation does not take,
    or data where none belongs (or none where some must).
    """
    if op is CcmPaOp.SET:
        if param != 0x00:
            raise CcmProtocolError("CTRL_PA set: param must be 0x00")
        if not (5 <= len(data) <= 255):
            raise CcmProtocolError(
                f"CTRL_PA set: command data must be 5..255 bytes (got {len(data)})"
            )
    elif op is CcmPaOp.CLEAR:
        if param != 0x00:
            raise CcmProtocolError("CTRL_PA clear: param must be 0x00")
        if data:
            raise CcmProtocolError("CTRL_PA clear takes no data")
    elif op is CcmPaOp.READ_TR:
        if param != 0x00:
            raise CcmProtocolError("CTRL_PA read TR: param must be 0x00")
        if data:
            raise CcmProtocolError("CTRL_PA read TR takes no data")
    elif op is CcmPaOp.POLL:
        if param not in (0x00, 0x01, 0x02):
            raise CcmProtocolError(f"CTRL_PA poll: param must be 0..2 (got 0x{param:02X})")
        if data:
            raise CcmProtocolError("CTRL_PA poll takes no data")
    else:
        raise CcmProtocolError(f"CTRL_PA: unknown op 0x{int(op):02X}")
    return CcmFrame(CcmMsgType.CTRL_PA, req_seq, bytes((int(op), param)) + data)


def ctrl_status(frame: CcmFrame) -> int | None:
    """Leading ``status`` byte shared by all control/card responses, or ``None`` if empty."""
    return frame.payload[0] if frame.payload else None


# -- Control and card responses (MCU -> BLE) ---------------------------------
#
# Payload layouts following the leading status byte:
#   CTRL_PONG         [status][mode][sessId][clkLocked][atrLen]
#   CTRL_MODE_RESP    [status][mode]
#   CTRL_ATR_RESP     [status][customAtrLen]
#   CTRL_TIMEOUT_RESP [status][timeoutMs hi][timeoutMs lo]
#   CARD_RESP         [status][resp...][SW1][SW2]
#   CTRL_PA_RESP      [status] (set/clear)
#                     [status][trLen][tr...] (read TR; trLen=0 = nothing kept)
#                     [status][poll] (poll: the switch as it now is)


@dataclass(slots=True)
class CardResponse:
    """Payload of ``CARD_RESP``: the card's answer to a ``CARD_XFER`` request."""

    status: CcmStatus
    data: bytes
    sw: bytes


def parse_card_resp(frame: CcmFrame) -> CardResponse:
    """Split a ``CARD_RESP`` payload into status, response data and status word."""
    if len(frame.payload) < 3:
        raise CcmProtocolError(
            f"CARD_RESP payload must be at least 3 bytes, got {len(frame.payload)}"
        )
    status = ctrl_status(frame)
    assert status is not None
    return CardResponse(status=CcmStatus(status), data=frame.payload[1:-2], sw=frame.payload[-2:])


@dataclass(slots=True)
class PaResponse:
    """Payload of ``CTRL_PA_RESP``, split the way its ``op`` says it is laid out.

    ``tr`` is the kept TERMINAL RESPONSE an ``op=02`` read found (empty where the
    device keeps none, which is not an error), ``poll`` the switch as the device
    reports it (an ``op=03`` answer always carries it).
    """

    op: CcmPaOp
    status: CcmStatus
    tr: bytes = b""
    poll: bool | None = None


def parse_pa_resp(frame: CcmFrame, op: CcmPaOp) -> PaResponse:
    """Split a ``CTRL_PA_RESP`` payload into status and the ``op``-shaped tail.

    The answer shape follows the operation the request carried, which the caller
    knows and passes as ``op``; the frame itself does not repeat it.  A refusal
    carries its status alone — whichever operation it refuses — so the tail is
    only looked for in an ``OK`` answer.
    """
    if frame.msg_type is not CcmMsgType.CTRL_PA_RESP:
        raise CcmProtocolError(f"not a CTRL_PA_RESP: {frame.msg_type.name}")
    payload = frame.payload
    if not payload:
        raise CcmProtocolError("CTRL_PA_RESP payload must be at least 1 byte")
    status = CcmStatus(payload[0])
    if status is not CcmStatus.OK:
        if len(payload) != 1:
            raise CcmProtocolError("CTRL_PA_RESP refusal answer must be exactly 1 byte")
        return PaResponse(op=op, status=status)
    if op is CcmPaOp.READ_TR:
        if len(payload) < 2:
            raise CcmProtocolError("CTRL_PA_RESP read TR answer missing its trLen")
        tr_len = payload[1]
        tr = payload[2:]
        if len(tr) != tr_len:
            raise CcmProtocolError(f"CTRL_PA_RESP TR length mismatch: {tr_len} declared, {len(tr)}")
        return PaResponse(op=CcmPaOp.READ_TR, status=status, tr=tr)
    if op is CcmPaOp.POLL:
        if len(payload) != 2:
            raise CcmProtocolError("CTRL_PA_RESP poll answer must be exactly 2 bytes")
        return PaResponse(op=CcmPaOp.POLL, status=status, poll=payload[1] != 0x00)
    if len(payload) != 1:
        raise CcmProtocolError("CTRL_PA_RESP set/clear answer must be exactly 1 byte")
    return PaResponse(op=op, status=status)


@dataclass(slots=True)
class PongResponse:
    """Payload of ``CTRL_PONG``: the state the device reports about itself.

    There is no request that asks for the mode alone; this answer carries it.
    """

    status: CcmStatus
    mode: CcmMode
    sess_id: int
    clock_locked: int
    atr_len: int
    echo: bytes = b""


def parse_ctrl_pong(frame: CcmFrame) -> PongResponse:
    """Split a ``CTRL_PONG`` payload into status, mode, session and the echoed bytes."""
    if len(frame.payload) < 5:
        raise CcmProtocolError(
            f"CTRL_PONG payload must be at least 5 bytes, got {len(frame.payload)}"
        )
    status, mode, sess_id, clock_locked, atr_len = frame.payload[:5]
    return PongResponse(
        status=CcmStatus(status),
        mode=CcmMode(mode),
        sess_id=sess_id,
        clock_locked=clock_locked,
        atr_len=atr_len,
        echo=frame.payload[5:],
    )


def build_ctrl_pong(
    req_seq: int,
    status: CcmStatus,
    mode: CcmMode,
    sess_id: int,
    clock_locked: int,
    atr_len: int,
) -> CcmFrame:
    return CcmFrame(
        CcmMsgType.CTRL_PONG,
        req_seq,
        bytes((int(status), int(mode), sess_id & 0xFF, clock_locked & 0xFF, atr_len & 0xFF)),
    )


def build_ctrl_mode_resp(req_seq: int, status: CcmStatus, mode: CcmMode) -> CcmFrame:
    return CcmFrame(CcmMsgType.CTRL_MODE_RESP, req_seq, bytes((int(status), int(mode))))


def build_ctrl_atr_resp(req_seq: int, status: CcmStatus, custom_atr_len: int) -> CcmFrame:
    return CcmFrame(CcmMsgType.CTRL_ATR_RESP, req_seq, bytes((int(status), custom_atr_len & 0xFF)))


def build_ctrl_timeout_resp(req_seq: int, status: CcmStatus, timeout_ms: int) -> CcmFrame:
    return CcmFrame(
        CcmMsgType.CTRL_TIMEOUT_RESP,
        req_seq,
        bytes((int(status),)) + struct.pack(">H", timeout_ms),
    )


def build_card_resp(
    req_seq: int, status: CcmStatus, data: bytes = b"", sw: bytes = b""
) -> CcmFrame:
    return CcmFrame(CcmMsgType.CARD_RESP, req_seq, bytes((int(status),)) + data + sw)


def build_ctrl_pa_resp(
    req_seq: int, op: CcmPaOp, status: CcmStatus, *, tr: bytes = b"", poll: bool | None = None
) -> CcmFrame:
    """The device's ``CTRL_PA_RESP``, spelled out for the fakes that answer one.

    The ``op``-shaped tail comes with an ``OK`` alone: an answer that refuses carries
    only its status, whichever operation it refuses.
    """
    payload = bytearray((int(status),))
    if status is CcmStatus.OK:
        if op is CcmPaOp.READ_TR:
            payload.append(len(tr))
            payload.extend(tr)
        elif op is CcmPaOp.POLL:
            assert poll is not None
            payload.append(0x01 if poll else 0x00)
    return CcmFrame(CcmMsgType.CTRL_PA_RESP, req_seq, bytes(payload))


# -- Human-readable descriptions ---------------------------------------------


def _enum_name(enum_cls: type[Enum], value: int) -> str:
    try:
        return enum_cls(value).name
    except ValueError:
        return f"0x{value:02X}"


def describe_request(frame: CcmFrame) -> str:
    """Describe an outgoing control/card request, e.g. ``→ CTRL_MODE_SET seq=1 mode=PROXY``."""
    payload = frame.payload
    if frame.msg_type == CcmMsgType.CTRL_MODE_SET and len(payload) == 1:
        detail = f"mode={_enum_name(CcmMode, payload[0])}"
    elif frame.msg_type == CcmMsgType.CTRL_TIMEOUT_SET and len(payload) == 2:
        detail = f"timeoutMs={int.from_bytes(payload, 'big')}"
    elif frame.msg_type == CcmMsgType.CTRL_ATR_SET:
        detail = f"atr({len(payload)}B)={fmt_hex(payload)}" if payload else "atr=default"
    elif frame.msg_type == CcmMsgType.CTRL_PING:
        detail = f"echo={fmt_hex(payload)}" if payload else ""
    elif frame.msg_type == CcmMsgType.CTRL_PA and len(payload) >= 2:
        detail = f"op={_enum_name(CcmPaOp, payload[0])} param=0x{payload[1]:02X}"
        if len(payload) > 2:
            detail += f" data({len(payload) - 2}B)={fmt_hex(payload[2:])}"
    else:
        detail = fmt_hex(payload)
    return f"→ {frame.msg_type.name} seq={frame.seq} {detail}".rstrip()


def describe_response(frame: CcmFrame, *, late: bool = False) -> tuple[str, str]:
    """Decode a control/card response into ``(line, severity)``; severity is ok/err."""
    if not frame.payload:
        return (f"← {frame.msg_type.name} seq={frame.seq} EMPTY RESPONSE", "err")
    payload = frame.payload
    severity = "ok" if payload[0] == int(CcmStatus.OK) else "err"
    text = f"status={_enum_name(CcmStatus, payload[0])}"
    consumed = 1
    if frame.msg_type == CcmMsgType.CTRL_MODE_RESP and len(payload) == 2:
        text += f" mode={_enum_name(CcmMode, payload[1])}"
        consumed = 2
    elif frame.msg_type == CcmMsgType.CTRL_ATR_RESP and len(payload) == 2:
        text += f" customAtrLen={payload[1]}"
        consumed = 2
    elif frame.msg_type == CcmMsgType.CTRL_TIMEOUT_RESP and len(payload) == 3:
        text += f" timeoutMs={int.from_bytes(payload[1:3], 'big')}"
        consumed = 3
    elif frame.msg_type == CcmMsgType.CTRL_PONG and len(payload) >= 5:
        text += (
            f" mode={_enum_name(CcmMode, payload[1])} sessId={payload[2]}"
            f" clkLocked={payload[3]} atrLen={payload[4]}"
        )
        consumed = 5
    elif frame.msg_type == CcmMsgType.CARD_RESP and len(payload) >= 3:
        text += f" resp={fmt_hex(payload[1:-2])} sw={fmt_hex(payload[-2:])}"
        consumed = len(payload)
    elif frame.msg_type == CcmMsgType.CTRL_PA_RESP and len(payload) == 2:
        # The tail byte is the poll switch for op=03; an op=02 answer carries
        # trLen+TR and is described by whoever asked for it.
        text += f" poll={'ON' if payload[1] else 'OFF'}"
        consumed = 2
    if len(payload) > consumed:
        text += f" data={fmt_hex(payload[consumed:])}"
    line = f"← {frame.msg_type.name} seq={frame.seq} {text}"
    if late:
        line += " (late, after its request timed out)"
    return line, severity


# -- DIRECT mode raw relay ---------------------------------------------------
#
# In DIRECT mode the MCU does not wrap what it relays in CCM frames.  It notifies
# ``[dir:1B][cmdLen:2B BE][command (cmdLen bytes)][response (rest)]`` of each exchange,
# which cannot start with the CCM magic byte (a valid CLA never is 0xFF):
#
#   dir:    0x01 = reader command relayed to the card
#           0x02 = APDU injected from the BLE side
#   cmdLen: total length of the command part, header included; the response is
#           whatever follows it and may be empty.


class CcmDirectDir(IntEnum):
    """Who issued the command a DIRECT-mode packet carries."""

    READER_RELAY = 0x01
    BLE_INJECT = 0x02


DIRECT_HDR_LEN = 3


@dataclass(slots=True)
class DirectPacket:
    """One DIRECT-mode raw relay packet, split by its own ``cmdLen`` boundary."""

    dir: CcmDirectDir
    hdr: bytes  # 5-byte CLA INS P1 P2 P3
    cmd_data: bytes = b""
    resp_data: bytes = b""
    sw: bytes = b""

    @property
    def command(self) -> bytes:
        """The whole command, header and data — ``cmdLen`` bytes on the wire."""
        return self.hdr + self.cmd_data


def is_direct_packet(payload: bytes) -> bool:
    """Whether a BLE packet is a DIRECT-mode raw relay rather than a CCM frame."""
    return len(payload) >= 2 and payload[0] != CCM_MAGIC


def parse_direct_packet(payload: bytes) -> DirectPacket | None:
    """Split a DIRECT-mode raw relay packet by its ``dir`` and ``cmdLen`` fields.

    The response part is the bytes after the command; its trailing 2 bytes are the
    status word when there are any.  Returns ``None`` if the packet does not hold
    a direction byte, a ``cmdLen`` and a 5-byte command header.
    """
    if len(payload) < DIRECT_HDR_LEN + 5:
        return None
    try:
        dir_ = CcmDirectDir(payload[0])
    except ValueError:
        return None
    cmd_len = int.from_bytes(payload[1:3], "big")
    if cmd_len < 5 or cmd_len > len(payload) - DIRECT_HDR_LEN:
        return None

    command = payload[DIRECT_HDR_LEN : DIRECT_HDR_LEN + cmd_len]
    response = payload[DIRECT_HDR_LEN + cmd_len :]
    sw = response[-2:] if len(response) >= 2 else b""
    return DirectPacket(
        dir=dir_,
        hdr=command[:5],
        cmd_data=command[5:],
        resp_data=response[: len(response) - len(sw)],
        sw=sw,
    )
