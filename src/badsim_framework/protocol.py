"""swICC network protocol definitions and framing helpers.

Binary wire format matches ``lib/swicc/include/swicc/net.h`` and
``lib/swicc/src/net.c`` (packed little-endian struct)::

    struct swicc_net_msg_hdr_s  { uint32_t size; };
    struct swicc_net_msg_data_s {
        uint32_t cont_state;
        uint32_t buf_len_exp;
        uint8_t  ctrl;
        uint8_t  buf[SWICC_DATA_MAX + 2];
    };
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from enum import IntEnum, IntFlag
from ipaddress import IPv4Address

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 37324

SWICC_DATA_MAX = 256
SWICC_BUF_MAX = SWICC_DATA_MAX + 2  # 256 data bytes + 2 status bytes (SW1, SW2)
MAX_CLIENT_SLOTS = 8

_HDR_STRUCT = struct.Struct("<I")
_DATA_PREFIX_STRUCT = struct.Struct("<IIB")
_DATA_PREFIX_SIZE = _DATA_PREFIX_STRUCT.size  # 9 bytes
_MAX_DATA_SIZE = _DATA_PREFIX_SIZE + SWICC_BUF_MAX  # 267 bytes


class SwiccError(Exception):
    """Base exception for swICC server protocol errors."""


class SwiccProtocolError(SwiccError):
    """Raised when a message violates the swICC wire protocol."""


class SwiccDisconnectedError(SwiccError):
    """Raised when the remote peer closes the connection unexpectedly."""


class SwiccNetCtrl(IntEnum):
    """Control values in ``swicc_net_msg_data_st.ctrl``."""

    # Requests (server -> client)
    NONE = 0
    KEEPALIVE = 1
    MOCK_RESET_COLD_PPS_Y = 2
    MOCK_RESET_WARM_PPS_Y = 3
    MOCK_RESET_COLD_PPS_N = 4
    MOCK_RESET_WARM_PPS_N = 5

    # Responses (client -> server)
    SUCCESS = 0xF0
    FAILURE = 0x0F


class SwiccContact(IntFlag):
    """Electrical contact state bitmask from ``lib/swicc/include/swicc/io.h``."""

    NONE = 0

    VCC = 1 << 1
    C1 = VCC
    VALID_VCC = 1 << 2
    VALID_C1 = VALID_VCC

    RST = 1 << 3
    C2 = RST
    VALID_RST = 1 << 4
    VALID_C2 = VALID_RST

    CLK = 1 << 5
    C3 = CLK
    VALID_CLK = 1 << 6
    VALID_C3 = VALID_CLK

    SPU = 1 << 11
    C6 = SPU
    VALID_SPU = 1 << 12
    VALID_C6 = VALID_SPU

    IO = 1 << 13
    C7 = IO
    VALID_IO = 1 << 14
    VALID_C7 = VALID_IO

    VALID_ALL = VALID_VCC | VALID_RST | VALID_CLK | VALID_SPU | VALID_IO


@dataclass(slots=True)
class SwiccNetMessage:
    """Represents a single ``swicc_net_msg_st`` frame."""

    cont_state: int = 0
    buf_len_exp: int = 0
    ctrl: int = SwiccNetCtrl.NONE
    buf: bytes = b""

    def __post_init__(self) -> None:
        if not isinstance(self.buf, (bytes, bytearray)):
            raise TypeError("buf must be bytes or bytearray")
        if isinstance(self.buf, bytearray):
            self.buf = bytes(self.buf)
        if len(self.buf) > SWICC_BUF_MAX:
            raise SwiccProtocolError(f"buf length {len(self.buf)} exceeds maximum {SWICC_BUF_MAX}")
        if not (0 <= self.cont_state <= 0xFFFFFFFF):
            raise SwiccProtocolError(f"cont_state out of uint32 range: {self.cont_state}")
        if not (0 <= self.buf_len_exp <= 0xFFFFFFFF):
            raise SwiccProtocolError(f"buf_len_exp out of uint32 range: {self.buf_len_exp}")
        if not (0 <= self.ctrl <= 0xFF):
            raise SwiccProtocolError(f"ctrl out of uint8 range: {self.ctrl}")

    @property
    def data_size(self) -> int:
        return _DATA_PREFIX_SIZE + len(self.buf)

    @property
    def is_success(self) -> bool:
        return self.ctrl == SwiccNetCtrl.SUCCESS

    @property
    def is_failure(self) -> bool:
        return self.ctrl == SwiccNetCtrl.FAILURE

    @property
    def contacts(self) -> SwiccContact:
        return SwiccContact(self.cont_state)

    def to_bytes(self) -> bytes:
        """Serialize the message into a wire frame."""
        size = self.data_size
        return (
            _HDR_STRUCT.pack(size)
            + _DATA_PREFIX_STRUCT.pack(self.cont_state, self.buf_len_exp, int(self.ctrl))
            + self.buf
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> SwiccNetMessage:
        """Deserialize a complete wire frame (header + data)."""
        if len(raw) < _HDR_STRUCT.size:
            raise SwiccProtocolError(f"Frame too short for header: {len(raw)} < {_HDR_STRUCT.size}")
        (size,) = _HDR_STRUCT.unpack_from(raw, 0)
        if size < _DATA_PREFIX_SIZE or size > _MAX_DATA_SIZE:
            raise SwiccProtocolError(
                f"Invalid payload size {size}, expected [{_DATA_PREFIX_SIZE}, {_MAX_DATA_SIZE}]"
            )
        expected_total = _HDR_STRUCT.size + size
        if len(raw) != expected_total:
            raise SwiccProtocolError(
                f"Frame length mismatch: got {len(raw)}, expected {expected_total}"
            )
        cont_state, buf_len_exp, ctrl = _DATA_PREFIX_STRUCT.unpack_from(raw, _HDR_STRUCT.size)
        buf = raw[_HDR_STRUCT.size + _DATA_PREFIX_SIZE :]
        return cls(
            cont_state=cont_state,
            buf_len_exp=buf_len_exp,
            ctrl=ctrl,
            buf=buf,
        )


def recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly ``n`` bytes from ``sock`` or raise ``SwiccDisconnectedError``."""
    if n == 0:
        return b""
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        try:
            chunk = sock.recv(remaining)
        except OSError as exc:
            raise SwiccDisconnectedError(f"Socket recv failed: {exc}") from exc
        if not chunk:
            raise SwiccDisconnectedError("Connection closed by peer")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_message(sock: socket.socket) -> SwiccNetMessage:
    """Receive and decode one ``SwiccNetMessage`` from ``sock``."""
    hdr_bytes = recv_exact(sock, _HDR_STRUCT.size)
    (size,) = _HDR_STRUCT.unpack(hdr_bytes)
    if size < _DATA_PREFIX_SIZE or size > _MAX_DATA_SIZE:
        raise SwiccProtocolError(
            f"Invalid payload size {size}, expected [{_DATA_PREFIX_SIZE}, {_MAX_DATA_SIZE}]"
        )
    data_bytes = recv_exact(sock, size)
    cont_state, buf_len_exp, ctrl = _DATA_PREFIX_STRUCT.unpack_from(data_bytes, 0)
    buf = data_bytes[_DATA_PREFIX_SIZE:]
    return SwiccNetMessage(
        cont_state=cont_state,
        buf_len_exp=buf_len_exp,
        ctrl=ctrl,
        buf=buf,
    )


def send_message(sock: socket.socket, msg: SwiccNetMessage) -> None:
    """Encode and send one ``SwiccNetMessage`` over ``sock``."""
    frame = msg.to_bytes()
    try:
        sock.sendall(frame)
    except OSError as exc:
        raise SwiccDisconnectedError(f"Socket send failed: {exc}") from exc


def parse_swsim_address(raw_host: str, raw_port: str) -> tuple[str, int]:
    """The listen address the front ends' address boxes stand for.

    Empty fields fall back to the defaults swSIM dials (``DEFAULT_HOST``,
    ``DEFAULT_PORT``); the host must be a numeric IPv4 address — the one kind swsim's
    ``connect()`` takes — and the port 1..65535.  Raises ``ValueError`` with the reason
    otherwise.
    """
    host_text = raw_host.strip()
    if not host_text:
        host = DEFAULT_HOST
    else:
        try:
            host = IPv4Address(host_text).compressed
        except ValueError as exc:
            raise ValueError(f"{raw_host.strip()!r} is not an IPv4 address") from exc

    port_text = raw_port.strip()
    if not port_text:
        return host, DEFAULT_PORT
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError(f"Port {raw_port.strip()!r} is not a number") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"Port must be in 1..65535, got {port}")
    return host, port
