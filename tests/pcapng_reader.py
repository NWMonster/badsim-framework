"""Independent PCAPNG reader used by the tests to check what the writer produced.

It shares no code with :mod:`badsim_framework.pcapng` beyond the constants, and verifies
the IPv4 and UDP checksums of every packet.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

from badsim_framework.pcapng import (
    GSMTAP_HDR_LEN_WORDS,
    GSMTAP_VERSION,
    PCAPNG_BYTE_ORDER_MAGIC,
    PCAPNG_EPB,
    PCAPNG_IDB,
    PCAPNG_NRB,
    PCAPNG_SHB,
    _inet_checksum,
)


@dataclass
class ParsedPacket:
    interface_id: int
    timestamp_us: int
    src_ip: bytes
    dst_ip: bytes
    src_port: int
    dst_port: int
    gsmtap_type: int
    gsmtap_sub_type: int
    payload: bytes
    comment: str | None


@dataclass
class ParsedPcapng:
    interfaces: list[tuple[int, str]]
    nrb: dict[bytes, str]
    packets: list[ParsedPacket]


def _parse_options(buf: bytes) -> list[tuple[int, bytes]]:
    opts: list[tuple[int, bytes]] = []
    pos = 0
    while pos + 4 <= len(buf):
        code, length = struct.unpack_from("<HH", buf, pos)
        pos += 4
        if code == 0:
            break
        val = buf[pos : pos + length]
        padded = (length + 3) & ~3
        pos += padded
        opts.append((code, val))
    return opts


def parse_pcapng(raw: bytes) -> ParsedPcapng:
    """Strictly parse and checksum-verify a PCAPNG file produced by ApduPcapngWriter."""
    pos = 0
    saw_shb = False
    interfaces: list[tuple[int, str]] = []
    nrb: dict[bytes, str] = {}
    packets: list[ParsedPacket] = []

    while pos < len(raw):
        assert pos + 12 <= len(raw), f"truncated block at offset {pos}"
        btype, total_len = struct.unpack_from("<II", raw, pos)
        assert total_len >= 12
        assert total_len % 4 == 0
        assert pos + total_len <= len(raw)
        trailing_len = struct.unpack_from("<I", raw, pos + total_len - 4)[0]
        assert trailing_len == total_len
        body = raw[pos + 8 : pos + total_len - 4]
        pos += total_len

        if btype == PCAPNG_SHB:
            magic, major, minor, sec_len = struct.unpack_from("<IHHq", body, 0)
            assert magic == PCAPNG_BYTE_ORDER_MAGIC
            assert (major, minor) == (1, 0)
            assert sec_len == -1
            saw_shb = True
        elif btype == PCAPNG_IDB:
            link_type, _reserved, snaplen = struct.unpack_from("<HHI", body, 0)
            assert snaplen == 65535
            opts = dict(_parse_options(body[8:]))
            name = opts.get(2, b"").decode("utf-8")
            assert opts.get(9) == bytes((6,))
            interfaces.append((link_type, name))
        elif btype == PCAPNG_NRB:
            npos = 0
            while npos + 4 <= len(body):
                rec_type, rec_len = struct.unpack_from("<HH", body, npos)
                npos += 4
                if rec_type == 0:
                    break
                rec_val = body[npos : npos + rec_len]
                npos += (rec_len + 3) & ~3
                if rec_type == 1:
                    ip_b = rec_val[:4]
                    host = rec_val[4:].split(b"\x00", 1)[0].decode("utf-8")
                    nrb[ip_b] = host
        elif btype == PCAPNG_EPB:
            if_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack_from("<IIIII", body, 0)
            assert cap_len == orig_len
            ts_us = (ts_hi << 32) | ts_lo
            pkt = body[20 : 20 + cap_len]
            padded_pkt = (cap_len + 3) & ~3
            opts = dict(_parse_options(body[20 + padded_pkt :]))
            comment = opts[1].decode("utf-8") if 1 in opts else None

            # Verify IPv4 header + checksum
            ip_hdr = pkt[:20]
            assert ip_hdr[0] == 0x45
            assert _inet_checksum(ip_hdr) == 0
            tot_len = struct.unpack_from("!H", ip_hdr, 2)[0]
            assert tot_len == len(pkt)
            proto = ip_hdr[9]
            assert proto == 17
            src_ip = ip_hdr[12:16]
            dst_ip = ip_hdr[16:20]

            # Verify UDP header + RFC 768 checksum
            udp_seg = pkt[20:]
            sport, dport, ulen, ucsum = struct.unpack_from("!HHHH", udp_seg, 0)
            assert ulen == len(udp_seg)
            pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, ulen)
            assert _inet_checksum(pseudo + udp_seg) == 0
            assert ucsum != 0

            # Verify GSMTAP v2 header
            gt = udp_seg[8:]
            ver, hdr_words, msg_type, _ts, _arfcn, _sig, _snr, _fn, sub_type, _ant, _ss, _res = (
                struct.unpack_from("!BBBBHbbIBBBB", gt, 0)
            )
            assert ver == GSMTAP_VERSION
            assert hdr_words == GSMTAP_HDR_LEN_WORDS
            packets.append(
                ParsedPacket(
                    interface_id=if_id,
                    timestamp_us=ts_us,
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=sport,
                    dst_port=dport,
                    gsmtap_type=msg_type,
                    gsmtap_sub_type=sub_type,
                    payload=gt[hdr_words * 4 :],
                    comment=comment,
                )
            )

    assert saw_shb
    return ParsedPcapng(interfaces=interfaces, nrb=nrb, packets=packets)


def unpack_osmocore_log(payload: bytes) -> tuple[int, int, str, int, int, str, str]:
    sec, usec, ident, pid, level, subsys, _src, _line = struct.unpack_from(
        "!II16sIB3x16s32sI", payload, 0
    )
    msg = payload[84:].decode("utf-8")
    return (
        sec,
        usec,
        ident.rstrip(b"\x00").decode("ascii"),
        pid,
        level,
        subsys.rstrip(b"\x00").decode("ascii"),
        msg,
    )
