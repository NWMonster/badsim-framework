"""Streaming PCAPNG writer encapsulating ISO 7816 SIM traffic over GSMTAP.

Produces Wireshark-compatible ``.pcapng`` capture files using only the Python
standard library:

* **APDUs** are encapsulated as Raw IPv4 -> UDP (port 4729) -> GSMTAP v2
  ``GSMTAP_TYPE_SIM`` / ``GSMTAP_SIM_APDU`` so Wireshark's built-in ``gsm_sim``
  dissector decodes ISO 7816-4 / GSM 11.11 / USIM commands, FCP templates,
  authentication tuples, status words, and ``GET RESPONSE`` correlations out of
  the box.
* Everything else the bridge reports (``SYS``, ``CTRL``, ``RESET``, ``ABORT``,
  ``WARN``, ``ERROR``, ``DEBUG``) stays out of the capture: a capture file holds
  APDU exchanges, and only those.
* **PCAPNG metadata** includes three Interface Description Blocks (``PROXY``,
  ``PASS``, ``DIRECT``), a Name Resolution Block (NRB) mapping synthetic
  loopback endpoints to the bridge's peers (``Reader``, ``swSIM``,
  ``RealCard``, ``Card``, ``swicc-bridge``, ``TUI``), and per-packet UTF-8
  comments (``epb_opt_comment``).

Every block is flushed immediately with an unspecified section length (``-1``),
so captures remain valid and readable even while live or after Ctrl+C.

``ApduPcapngWriter`` may also be created without a path: the capture is then
buffered in memory and :meth:`ApduPcapngWriter.save_to` exports everything recorded
so far as a regular capture file, byte-identical to what the streaming writer
produces.

The module also tells what its own writing stands for — which capture interface is
which traffic kind, which address which peer (:func:`kind_of_interface`,
:func:`peer_of_address`) — which is what reading such a capture back
(:mod:`badsim_framework.pcapng_reader`) needs.
"""

from __future__ import annotations

import contextlib
import io
import os
import platform
import struct
import tempfile
import threading
import time
from pathlib import Path
from types import TracebackType
from typing import BinaryIO

from badsim_framework.events import (
    ApduRecord,
    BridgeRecord,
    Peer,
    TrafficKind,
)

# PCAPNG block types
PCAPNG_SHB = 0x0A0D0D0A  # Section Header Block
PCAPNG_IDB = 0x00000001  # Interface Description Block
PCAPNG_NRB = 0x00000004  # Name Resolution Block
PCAPNG_EPB = 0x00000006  # Enhanced Packet Block

PCAPNG_BYTE_ORDER_MAGIC = 0x1A2B3C4D
PCAPNG_VERSION_MAJOR = 1
PCAPNG_VERSION_MINOR = 0

# PCAPNG option / record codes
_OPT_ENDOFOPT = 0
_OPT_COMMENT = 1
_SHB_OS = 3
_SHB_USERAPPL = 4
_IDB_NAME = 2
_IDB_DESCRIPTION = 3
_IDB_TSRESOL = 9
_NRB_RECORD_END = 0
_NRB_RECORD_IPV4 = 1

# Link layer & network constants
LINKTYPE_RAW = 101  # Raw IP (IPv4/IPv6)
_SNAPLEN = 65535
_IP_PROTO_UDP = 17
_MAX_UDP_PAYLOAD = 65507  # 65535 - 20 (IPv4) - 8 (UDP)
_MAX_COMMENT_BYTES = 16384

# GSMTAP v2 constants (Osmocom)
GSMTAP_PORT = 4729
GSMTAP_VERSION = 2
GSMTAP_HDR_LEN_WORDS = 4  # 4 * 4 = 16 bytes
GSMTAP_TYPE_SIM = 0x04

GSMTAP_SIM_APDU = 0x00

# Interface IDs written in the section header sequence
IF_PROXY = 0
IF_PASS = 1
IF_DIRECT = 2

_INTERFACES: tuple[tuple[str, str], ...] = (
    ("PROXY", "Reader <-> swSIM proxied ISO 7816 traffic"),
    ("PASS", "Reader/TUI <-> RealCard passthrough ISO 7816 traffic"),
    ("DIRECT", "Reader <-> Card DIRECT mode ISO 7816 traffic"),
)

# Synthetic loopback IPv4 endpoints resolved via PCAPNG NRB
ADDR_READER = bytes((127, 0, 0, 1))
ADDR_SWSIM = bytes((127, 0, 0, 2))
ADDR_REAL_CARD = bytes((127, 0, 0, 3))
ADDR_CARD = bytes((127, 0, 0, 4))
ADDR_BRIDGE = bytes((127, 0, 0, 5))
ADDR_TUI = bytes((127, 0, 0, 6))

#: Address standing in for each peer.
_PEER_ADDRESS: dict[Peer, bytes] = {
    Peer.READER: ADDR_READER,
    Peer.SWSIM: ADDR_SWSIM,
    Peer.REAL_CARD: ADDR_REAL_CARD,
    Peer.CARD: ADDR_CARD,
    Peer.BRIDGE: ADDR_BRIDGE,
    Peer.TUI: ADDR_TUI,
}

_NRB_ENTRIES: tuple[tuple[bytes, str], ...] = tuple(
    (address, str(peer)) for peer, address in _PEER_ADDRESS.items()
)


def _pad4(data: bytes) -> bytes:
    rem = len(data) & 3
    if rem:
        return data + (b"\x00" * (4 - rem))
    return data


def _encode_option(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + _pad4(value)


def _encode_options(options: list[tuple[int, bytes]]) -> bytes:
    if not options:
        return b""
    parts = [_encode_option(code, value) for code, value in options]
    parts.append(_encode_option(_OPT_ENDOFOPT, b""))
    return b"".join(parts)


def _encode_block(block_type: int, body: bytes) -> bytes:
    total_len = 12 + len(body)
    return struct.pack("<II", block_type, total_len) + body + struct.pack("<I", total_len)


def _truncate_utf8(text: str, max_bytes: int) -> bytes:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return raw
    return raw[:max_bytes].decode("utf-8", errors="ignore").encode("utf-8")


def _inet_checksum(data: bytes) -> int:
    """Compute RFC 1071 16-bit one's-complement Internet checksum."""
    if len(data) & 1:
        data += b"\x00"
    total: int = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total & 0xFFFF) + (total >> 16)
    total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _build_ipv4_udp(
    src_ip: bytes,
    dst_ip: bytes,
    src_port: int,
    dst_port: int,
    payload: bytes,
    *,
    ip_id: int = 0,
) -> bytes:
    udp_len = 8 + len(payload)
    udp_no_csum = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
    pseudo_hdr = src_ip + dst_ip + struct.pack("!BBH", 0, _IP_PROTO_UDP, udp_len)
    udp_csum = _inet_checksum(pseudo_hdr + udp_no_csum)
    if udp_csum == 0:
        udp_csum = 0xFFFF
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, udp_csum) + payload

    total_len = 20 + udp_len
    ip_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # Version=4, IHL=5 (20 bytes)
        0,  # DSCP/ECN
        total_len,
        ip_id & 0xFFFF,
        0,  # Flags / Fragment Offset
        64,  # TTL
        _IP_PROTO_UDP,
        0,  # Checksum placeholder
        src_ip,
        dst_ip,
    )
    ip_csum = _inet_checksum(ip_no_csum)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id & 0xFFFF,
        0,
        64,
        _IP_PROTO_UDP,
        ip_csum,
        src_ip,
        dst_ip,
    )
    return ip_hdr + udp


def _build_gsmtap(msg_type: int, sub_type: int, payload: bytes) -> bytes:
    hdr = struct.pack(
        "!BBBBHbbIBBBB",
        GSMTAP_VERSION,
        GSMTAP_HDR_LEN_WORDS,
        msg_type,
        0,  # timeslot
        0,  # arfcn
        0,  # signal_dbm
        0,  # snr_db
        0,  # frame_number
        sub_type,
        0,  # antenna_nr
        0,  # sub_slot
        0,  # res
    )
    return hdr + payload


#: Capture interface (see ``_INTERFACES``) of each traffic kind.
_INTERFACE_OF: dict[TrafficKind, int] = {
    TrafficKind.PROXY: IF_PROXY,
    TrafficKind.PASS: IF_PASS,
    TrafficKind.DIRECT: IF_DIRECT,
}

#: The traffic kind a capture interface stands for, for reading a capture back.
_KIND_OF_INTERFACE: dict[int, TrafficKind] = {i: k for k, i in _INTERFACE_OF.items()}

#: The peer a synthetic loopback address stands for, for reading a capture back.
_PEER_OF_ADDRESS: dict[bytes, Peer] = {a: p for p, a in _PEER_ADDRESS.items()}


def kind_of_interface(interface_id: int) -> TrafficKind | None:
    """The traffic kind a capture interface stands for; ``None`` for one unknown."""
    return _KIND_OF_INTERFACE.get(interface_id)


def peer_of_address(address: bytes) -> Peer | None:
    """The peer a packet's address stands for; ``None`` for one the capture does not name."""
    return _PEER_OF_ADDRESS.get(bytes(address[:4]))


class ApduPcapngWriter:
    """Thread-safe streaming PCAPNG writer for swICC / BadSIM traffic.

    It is a ``BridgeSink``, but records only APDU exchanges: a reset, an abort or
    a log line is not traffic, so it has no place in a capture file.  With a ``path``
    the capture streams to that file; without one it is buffered in memory until
    :meth:`save_to` exports it.
    """

    def __init__(
        self,
        path: str | Path | None = None,
        *,
        app_name: str = "badsim-framework",
    ) -> None:
        self.path = Path(path) if path is not None else None
        self._app_name = app_name
        self._pid = os.getpid()
        self._lock = threading.Lock()
        self._buffer: io.BytesIO | None = None
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._file: BinaryIO | None = self.path.open("wb")
        else:
            self._file = self._buffer = io.BytesIO()
        self._last_ts_us = 0
        self._ip_id = 0
        self._packet_count = 0
        self._write_preamble_locked()

    @property
    def packet_count(self) -> int:
        """APDU exchanges written so far: every packet is one."""
        return self._packet_count

    def _write_preamble_locked(self) -> None:
        assert self._file is not None
        os_desc = platform.platform()
        shb_opts = _encode_options(
            [
                (_SHB_OS, _truncate_utf8(os_desc, 256)),
                (_SHB_USERAPPL, _truncate_utf8(self._app_name, 128)),
            ]
        )
        shb_body = (
            struct.pack(
                "<IHHq",
                PCAPNG_BYTE_ORDER_MAGIC,
                PCAPNG_VERSION_MAJOR,
                PCAPNG_VERSION_MINOR,
                -1,  # Unspecified section length for streaming / crash safety
            )
            + shb_opts
        )
        self._file.write(_encode_block(PCAPNG_SHB, shb_body))

        for name, description in _INTERFACES:
            idb_opts = _encode_options(
                [
                    (_IDB_NAME, name.encode("utf-8")),
                    (_IDB_DESCRIPTION, description.encode("utf-8")),
                    (_IDB_TSRESOL, bytes((6,))),  # 10^-6 s (microseconds)
                ]
            )
            idb_body = struct.pack("<HHI", LINKTYPE_RAW, 0, _SNAPLEN) + idb_opts
            self._file.write(_encode_block(PCAPNG_IDB, idb_body))

        nrb_records = [
            _encode_option(_NRB_RECORD_IPV4, ip_bytes + host.encode("utf-8") + b"\x00")
            for ip_bytes, host in _NRB_ENTRIES
        ]
        nrb_records.append(_encode_option(_NRB_RECORD_END, b""))
        self._file.write(_encode_block(PCAPNG_NRB, b"".join(nrb_records)))
        self._file.flush()

    def _resolve_ts_us_locked(self, timestamp_us: int | None) -> int:
        """Timestamp of the next packet: the record's own, but never before the last packet's.

        A record carries the moment it was created, which can precede that of a record
        another thread wrote in between.  Captures have to stay in time order, so an
        earlier timestamp is raised to the last one written.
        """
        ts_us = time.time_ns() // 1000 if timestamp_us is None else timestamp_us
        ts_us = max(ts_us, self._last_ts_us)
        self._last_ts_us = ts_us
        return ts_us

    def _write_epb_locked(
        self,
        interface_id: int,
        src_ip: bytes,
        dst_ip: bytes,
        gsmtap_payload: bytes,
        *,
        comment: str | None = None,
        timestamp_us: int | None = None,
    ) -> None:
        if self._file is None:
            return
        self._packet_count += 1
        ts_us = self._resolve_ts_us_locked(timestamp_us)
        self._ip_id = (self._ip_id + 1) & 0xFFFF
        pkt = _build_ipv4_udp(
            src_ip,
            dst_ip,
            GSMTAP_PORT,
            GSMTAP_PORT,
            gsmtap_payload,
            ip_id=self._ip_id,
        )
        pkt_len = len(pkt)
        opts = (
            _encode_options([(_OPT_COMMENT, _truncate_utf8(comment, _MAX_COMMENT_BYTES))])
            if comment
            else b""
        )
        epb_body = (
            struct.pack(
                "<IIIII",
                interface_id,
                (ts_us >> 32) & 0xFFFFFFFF,
                ts_us & 0xFFFFFFFF,
                pkt_len,
                pkt_len,
            )
            + _pad4(pkt)
            + opts
        )
        self._file.write(_encode_block(PCAPNG_EPB, epb_body))
        self._file.flush()

    def emit(self, record: BridgeRecord) -> None:
        """Record one bridge record (the ``BridgeSink`` interface): APDUs, and only those."""
        if isinstance(record, ApduRecord):
            self.write_apdu(record)

    def write_apdu(self, apdu: ApduRecord) -> None:
        """Record an ISO 7816 APDU exchange as a GSMTAP SIM APDU packet."""
        apdu_bytes = apdu.cmd_hdr + apdu.cmd_data + apdu.resp_data + apdu.sw
        apdu_bytes = apdu_bytes[: _MAX_UDP_PAYLOAD - (GSMTAP_HDR_LEN_WORDS * 4)]
        gsmtap = _build_gsmtap(GSMTAP_TYPE_SIM, GSMTAP_SIM_APDU, apdu_bytes)

        # The comment repeats what Wireshark shows in its columns, for tools that
        # only read comments.
        parts = [
            f"[{apdu.kind}] {apdu.source} -> {apdu.target} / {apdu.target} -> {apdu.source}",
            apdu.cmd_name,
        ]
        meta: list[str] = []
        if apdu.sess_id is not None:
            meta.append(f"s={apdu.sess_id}")
        if apdu.seq is not None:
            meta.append(f"#{apdu.seq}")
        if meta:
            parts.append(f"({' '.join(meta)})")
        if apdu.sw:
            sw_text = f"SW={apdu.sw_hex}"
            if len(apdu.sw) == 2:
                sw_text += f" ({apdu.sw_desc})"
            parts.append(sw_text)
        if apdu.note:
            parts.append(f"[{apdu.note}]")

        with self._lock:
            self._write_epb_locked(
                _INTERFACE_OF[apdu.kind],
                _PEER_ADDRESS[apdu.source],
                _PEER_ADDRESS[apdu.target],
                gsmtap,
                comment=" | ".join(parts),
                timestamp_us=apdu.timestamp_us,
            )

    def save_to(self, path: str | Path) -> tuple[int, int]:
        """Export an in-memory capture to ``path`` as a complete PCAPNG file.

        An existing file is replaced atomically (via a temporary file and rename),
        so a failed save never destroys the previous capture.

        Args:
            path: Destination ``.pcapng`` file; missing parent directories are created.

        Returns:
            ``(apdu_count, size_bytes)`` of the saved snapshot.

        Raises:
            RuntimeError: If this writer streams to a file or has been closed.
            OSError: If the destination cannot be written.
        """
        dest = Path(path)
        with self._lock:
            if self._file is None or self._buffer is None:
                raise RuntimeError("save_to() requires an open in-memory capture")
            data = self._buffer.getvalue()
            packets = self._packet_count
        dest.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=dest.parent, prefix=f".{dest.name}.", suffix=".part")
        try:
            with os.fdopen(fd, "wb") as tmp:
                tmp.write(data)
            os.replace(tmp_name, dest)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
            raise
        return packets, len(data)

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                self._file.flush()
                self._file.close()
                self._file = None
            self._buffer = None

    def __enter__(self) -> ApduPcapngWriter:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
