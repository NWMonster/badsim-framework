"""Reading a PCAPNG capture back: every APDU exchange it holds, an ``ApduRecord`` each.

The writer (:mod:`badsim_framework.pcapng`) leaves the interface a packet went out on to
say which path an exchange took, the addresses to say which peers it went between,
and the packet's comment to say the session, the sequence and the note it carried.
Reading those back gives records the front ends cannot tell from live traffic: fed
to them the ordinary way, the flow, the FILES tree and the inspector grow as they do
on line.

The reader is lenient, as a reader of files has to be.  A capture a crash cut short
ends in the middle of a block: what is whole is read, and the file's tail said so.  A
capture some other tool wrote is read too, as far as it holds GSMTAP SIM packets:
its packets say nothing of sessions and paths, so its exchanges are read as DIRECT
traffic between the reader and the card, its ATR packets parting one card session
from the next.  Packets that are not an APDU exchange are counted and passed over.

Only the Python standard library is used, and only what a capture file itself says:
no Wireshark, no pySim, no card.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass
from pathlib import Path

from badsim_framework.apdu import split_apdu_exchange
from badsim_framework.events import ApduRecord, Peer, TrafficKind
from badsim_framework.pcapng import (
    GSMTAP_HDR_LEN_WORDS,
    GSMTAP_PORT,
    GSMTAP_TYPE_SIM,
    GSMTAP_VERSION,
    PCAPNG_BYTE_ORDER_MAGIC,
    PCAPNG_EPB,
    PCAPNG_IDB,
    PCAPNG_SHB,
    kind_of_interface,
    peer_of_address,
)

#: The GSMTAP SIM sub-types a capture can hold: an APDU exchange, and an ATR.
_SIM_APDU = 0x00
_SIM_ATR = 0x01

#: The IDB option that says a packet's timestamps' resolution (``if_tsresol``).
_IDB_TSRESOL = 9
#: The EPB option that carries a packet's comment.
_EPB_COMMENT = 1

#: IP protocol number of UDP.
_IP_PROTO_UDP = 17

#: An Ethernet header's length, and where it says which protocol it carries.
_ETHERNET_LEN = 14
_ETHERTYPE_IPV4 = b"\x08\x00"

#: What a session, a sequence number and a note look like in a packet's comment
#: (``badsim_framework.pcapng`` writes them, in its own words).
_SESS_IN_COMMENT = re.compile(r"\bs=(\d+)")
_SEQ_IN_COMMENT = re.compile(r"#(\d+)")
_NOTE_IN_COMMENT = re.compile(r"\[([^\]]*)\]\s*$")


@dataclass(slots=True)
class CaptureLoad:
    """What :func:`read_capture` made of a capture file.

    The records keep the timestamp each exchange happened at, so the flow reads the
    file's own time; their ``index`` is the front ends' to give, as any record's is.
    """

    records: list[ApduRecord]
    skipped: int
    """Packets the file holds that were not an APDU exchange: an ATR, other traffic."""
    truncated: bool
    """The file ends in the middle of a block: a capture a crash cut short."""


@dataclass(slots=True)
class _Interface:
    """What an Interface Description Block said about the packets on an interface."""

    tsresol: int = 6  # the resolution PCAPNG itself defaults to: 10^-6 s


def _parse_options(buf: bytes) -> dict[int, bytes]:
    """The options a block carries, by code; the first of each, and no values past
    the buffer's end."""
    opts: dict[int, bytes] = {}
    pos = 0
    while pos + 4 <= len(buf):
        code, length = struct.unpack_from("<HH", buf, pos)
        pos += 4
        if code == 0:
            break
        opts[code] = buf[pos : pos + length]
        pos += (length + 3) & ~3
    return opts


#: Microseconds one tick of each decimal resolution spans, 10^0..10^-6 s a tick.
_TICK_US = (1_000_000, 100_000, 10_000, 1_000, 100, 10, 1)
#: Ticks one microsecond holds, of the resolutions finer than it: 100ns, 10ns, 1ns.
_TICKS_PER_US = (10, 100, 1_000)


def _timestamp_us(ts: int, tsresol: int) -> int:
    """A packet's timestamp, said in microseconds.

    A resolution of 0..9 counts in negative powers of ten — the finer than a
    microsecond read to the microsecond — and 128..255 in negative powers of two
    (PCAPNG §4.2.3).  Anything else is taken as the default's, microseconds.
    """
    if 0 <= tsresol <= 6:
        return ts * _TICK_US[tsresol]
    if 7 <= tsresol <= 9:
        return ts // _TICKS_PER_US[tsresol - 7]
    if 128 <= tsresol <= 255:
        return ts * 1_000_000 // (1 << (tsresol - 128))
    return ts


def _parse_comment(comment: str) -> tuple[int | None, int | None, str | None]:
    """The session, the sequence number and the note a packet's comment carries.

    The comment says what Wireshark's columns say, with the bridge's own words after
    it (``badsim_framework.pcapng``): ``s=`` the session, ``#`` the sequence, and a note
    in brackets at the end.  A comment without them — another writer's, or one of the
    bridge's own from before it wrote them — reads as one that says none.
    """
    sess = _SESS_IN_COMMENT.search(comment)
    seq = _SEQ_IN_COMMENT.search(comment)
    note = _NOTE_IN_COMMENT.search(comment)
    return (
        int(sess[1]) if sess is not None else None,
        int(seq[1]) if seq is not None else None,
        note[1] if note is not None else None,
    )


def _gsmtap_payload(packet: bytes) -> tuple[int, bytes, bytes, bytes] | None:
    """The GSMTAP SIM sub-type and payload of a packet, with its addresses; ``None``
    when the packet is not one.

    A capture off a Linux interface says raw IP while it holds Ethernet, so an
    Ethernet header is unwrapped wherever the packet is not IPv4 to begin with.
    """
    if (packet[0] & 0xF0) != 0x40 and packet[12:14] == _ETHERTYPE_IPV4:
        packet = packet[_ETHERNET_LEN:]
    if len(packet) < 20 or (packet[0] >> 4) != 4:
        return None
    ihl = (packet[0] & 0x0F) * 4
    if packet[9] != _IP_PROTO_UDP or len(packet) < ihl + 8:
        return None
    src_ip, dst_ip = packet[12:16], packet[16:20]
    udp = packet[ihl:]
    sport, dport, _ulen = struct.unpack_from("!HHH", udp, 0)
    if sport != GSMTAP_PORT or dport != GSMTAP_PORT:
        return None
    gsmtap = udp[8:]
    if len(gsmtap) < GSMTAP_HDR_LEN_WORDS * 4:
        return None
    # The header is fixed: version, its own length in words, the message type, and the
    # sub-type — after the 4-byte frame number, the thirteenth byte of it — that says
    # which SIM message the payload holds.
    ver, hdr_words, msg_type = gsmtap[0], gsmtap[1], gsmtap[2]
    if ver != GSMTAP_VERSION or msg_type != GSMTAP_TYPE_SIM:
        return None
    return gsmtap[12], gsmtap[hdr_words * 4 :], src_ip, dst_ip


def read_capture(path: str | Path) -> CaptureLoad:
    """Read the APDU exchanges a PCAPNG capture file holds, one ``ApduRecord`` each.

    Only what the file itself says is read: the interfaces its packets went out on,
    the addresses they went between, and the comments they carry.  A block cut short
    at the file's end ends the reading there, the whole blocks before it kept.

    Raises:
        ValueError: If the path is not a file, or what it holds is not a PCAPNG
            capture (no Section Header Block).
        OSError: If the file cannot be read.
    """
    file = Path(path)
    if not file.is_file():
        raise ValueError(f"No capture file at {path}")
    raw = file.read_bytes()

    order = "<"
    saw_shb = False
    interfaces: dict[int, _Interface] = {}
    records: list[ApduRecord] = []
    skipped = 0
    truncated = False
    session = 0  # what an ATR packet parts, in a capture that carries no comments

    pos = 0
    while pos < len(raw):
        if pos + 12 > len(raw):
            truncated = True
            break
        btype = struct.unpack_from(order + "I", raw, pos)[0]
        if btype == PCAPNG_SHB:
            # A section header's byte-order magic says the order of everything in it.
            if struct.unpack_from("<I", raw, pos + 8)[0] == PCAPNG_BYTE_ORDER_MAGIC:
                order = "<"
            elif struct.unpack_from(">I", raw, pos + 8)[0] == PCAPNG_BYTE_ORDER_MAGIC:
                order = ">"
            else:
                raise ValueError(f"Not a PCAPNG capture: {path}")
            saw_shb = True
        total_len = struct.unpack_from(order + "I", raw, pos + 4)[0]
        if total_len < 12 or pos + total_len > len(raw):
            truncated = True
            break
        body = raw[pos + 8 : pos + total_len - 4]
        pos += total_len

        if btype == PCAPNG_IDB:
            _link_type, _reserved, _snaplen = struct.unpack_from(order + "HHI", body, 0)
            opts = _parse_options(body[8:])
            interfaces[len(interfaces)] = _Interface((opts.get(_IDB_TSRESOL) or b"\x06")[0])
        elif btype == PCAPNG_EPB:
            if_id, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack_from(order + "IIIII", body, 0)
            packet = body[20 : 20 + cap_len]
            opts = _parse_options(body[20 + ((cap_len + 3) & ~3) :])
            comment = opts.get(_EPB_COMMENT, b"").decode("utf-8", errors="replace")
            interface = interfaces.get(if_id)
            parsed = None if interface is None else _gsmtap_payload(packet)
            if parsed is not None and parsed[0] == _SIM_ATR:
                session += 1  # an ATR: what follows is a new card session
            if interface is None or parsed is None or parsed[0] != _SIM_APDU:
                skipped += 1  # another interface's traffic, an ATR, or not SIM at all
                continue
            _sub_type, tpdu, src_ip, dst_ip = parsed
            if len(tpdu) < 5:
                skipped += 1  # not even a command's header
                continue
            sess_id, seq, note = _parse_comment(comment)
            if comment:
                # This bridge's own writing: its interfaces say which path an exchange
                # took, its addresses which peers it went between, its comment the rest.
                kind = kind_of_interface(if_id) or TrafficKind.DIRECT
                source = peer_of_address(src_ip) or Peer.READER
                target = peer_of_address(dst_ip) or Peer.CARD
            else:
                # Another tool's capture says none of that: its exchanges read as
                # DIRECT traffic between the reader and the card, as pySim's own
                # traces are read (tests/test_capture_trace.py).
                sess_id = sess_id if sess_id is not None else (session or None)
                kind, source, target = TrafficKind.DIRECT, Peer.READER, Peer.CARD
            hdr, cmd_data, resp_data, sw = split_apdu_exchange(tpdu)
            records.append(
                ApduRecord(
                    kind,
                    source,
                    target,
                    hdr,
                    cmd_data,
                    resp_data,
                    sw,
                    sess_id=sess_id,
                    seq=seq,
                    note=note,
                    timestamp_us=_timestamp_us((ts_hi << 32) | ts_lo, interface.tsresol),
                )
            )

    if not saw_shb:
        raise ValueError(f"Not a PCAPNG capture: {path}")
    return CaptureLoad(records=records, skipped=skipped, truncated=truncated)
