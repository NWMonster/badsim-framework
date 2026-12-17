"""A capture read back: what the writer wrote is what the reader says it holds.

``badsim_framework.pcapng_reader`` is the reader of this project's own captures first —
every field the writer lays down comes back out — and of other tools' GSMTAP SIM
captures second, as far as they go: their packets say nothing of sessions and paths,
so their exchanges read as DIRECT traffic between the reader and the card, with an
ATR parting one card session from the next.

The tests that read a capture someone else wrote build it block by block, for the
writer's own preamble says things a foreign capture would not.
"""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import pytest

from badsim_framework.apdu import RESPONSE_ONLY_INS, split_apdu_exchange
from badsim_framework.events import ApduRecord, Peer, TrafficKind
from badsim_framework.pcapng import (
    ADDR_CARD,
    ADDR_READER,
    GSMTAP_PORT,
    GSMTAP_SIM_APDU,
    GSMTAP_TYPE_SIM,
    LINKTYPE_RAW,
    PCAPNG_BYTE_ORDER_MAGIC,
    PCAPNG_EPB,
    PCAPNG_IDB,
    PCAPNG_SHB,
    ApduPcapngWriter,
    _build_gsmtap,
    _build_ipv4_udp,
    _encode_options,
    _pad4,
)
from badsim_framework.pcapng_reader import read_capture
from tests.fakes import apdu_record

#: A moment the tests pin their records to, so the timestamps read back exact.
T0 = 1_700_000_000_123_456

#: Exchanges of every kind and shape: a case-4 SELECT (command data and an answer), a
#: case-2 READ BINARY (answer only), a case-3 TERMINAL PROFILE (command data only), a
#: GET RESPONSE, a TUI passthrough with a note, and a device's local maintenance frame
#: with neither session nor sequence.
WRITTEN: list[ApduRecord] = [
    apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "00A4000C02",
        cmd_data="3F00",
        resp_data="6F168F0A0000000084088F0A2F00",
        sw="9000",
        sess_id=1,
        seq=3,
        timestamp_us=T0,
    ),
    apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "00B0000004",
        resp_data="89441234",
        sw="9000",
        sess_id=1,
        seq=4,
        timestamp_us=T0 + 1_000,
    ),
    apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "8010000004",
        cmd_data="FFFFFFFF",
        sw="9000",
        sess_id=1,
        seq=5,
        timestamp_us=T0 + 2_000,
    ),
    apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "00C0000004",
        resp_data="01020304",
        sw="9000",
        sess_id=1,
        seq=6,
        timestamp_us=T0 + 3_000,
    ),
    apdu_record(
        TrafficKind.PASS,
        Peer.TUI,
        Peer.REAL_CARD,
        "00A4000C02",
        cmd_data="3F00",
        resp_data="9F16",
        sw="9F16",
        note="CARD_XFER",
        seq=7,
        timestamp_us=T0 + 4_000,
    ),
    apdu_record(
        TrafficKind.DIRECT,
        Peer.BRIDGE,
        Peer.CARD,
        "F012000000",
        note="BLE inject",
        timestamp_us=T0 + 5_000,
    ),
]


def _write_capture(path: Path, records: list[ApduRecord]) -> None:
    with ApduPcapngWriter(path) as writer:
        for record in records:
            writer.write_apdu(record)


def _fields(record: ApduRecord) -> Any:
    return (
        record.kind,
        record.source,
        record.target,
        record.cmd_hdr,
        record.cmd_data,
        record.resp_data,
        record.sw,
        record.sess_id,
        record.seq,
        record.note,
        record.timestamp_us,
    )


def test_a_capture_read_back_holds_every_field_the_writer_laid_down(tmp_path: Path) -> None:
    """What the flow keeps of an exchange is what the file says it was: the path it
    took, which peers it went between, its session, its sequence, its note, its time."""
    out = tmp_path / "capture.pcapng"
    _write_capture(out, WRITTEN)
    loaded = read_capture(out)
    assert loaded.skipped == 0
    assert not loaded.truncated
    assert [_fields(record) for record in loaded.records] == [_fields(r) for r in WRITTEN]
    # The front ends' numbering is theirs to give, as any live record's is.
    assert [record.index for record in loaded.records] == [0] * len(WRITTEN)


def test_a_capture_cut_short_by_a_crash_is_read_to_the_last_whole_block(
    tmp_path: Path,
) -> None:
    """The writer flushes block by block, so a tail cut short takes nothing before it."""
    out = tmp_path / "capture.pcapng"
    _write_capture(out, WRITTEN)
    whole = out.read_bytes()
    out.write_bytes(whole[:-9])  # into the last block: the last exchange is gone
    loaded = read_capture(out)
    assert loaded.truncated
    assert loaded.skipped == 0
    assert [_fields(record) for record in loaded.records] == [_fields(r) for r in WRITTEN[:-1]]


def test_a_path_that_holds_no_capture_is_said_so(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="No capture file"):
        read_capture(tmp_path / "missing.pcapng")
    empty = tmp_path / "empty.pcapng"
    empty.write_bytes(b"")
    with pytest.raises(ValueError, match="Not a PCAPNG"):
        read_capture(empty)
    other = tmp_path / "other.bin"
    other.write_bytes(b"not a capture at all, whatever it looks like")
    with pytest.raises(ValueError, match="Not a PCAPNG"):
        read_capture(other)


# -- Blocks of a capture built by hand, as another tool's capture is ----------------


def _block(order: str, block_type: int, body: bytes) -> bytes:
    """One PCAPNG block, its lengths in ``order`` (a section header says which)."""
    total = 12 + len(body)
    return struct.pack(order + "II", block_type, total) + body + struct.pack(order + "I", total)


def _shb(order: str) -> bytes:
    return _block(order, PCAPNG_SHB, struct.pack(order + "IHHq", PCAPNG_BYTE_ORDER_MAGIC, 1, 0, -1))


def _idb(order: str) -> bytes:
    body = struct.pack(order + "HHI", LINKTYPE_RAW, 0, 65535) + _encode_options([])
    return _block(order, PCAPNG_IDB, body)


def _epb(
    order: str,
    payload: bytes,
    *,
    interface_id: int = 0,
    sub_type: int = GSMTAP_SIM_APDU,
    timestamp_us: int = T0,
) -> bytes:
    packet = _build_ipv4_udp(
        ADDR_READER,
        ADDR_CARD,
        GSMTAP_PORT,
        GSMTAP_PORT,
        _build_gsmtap(GSMTAP_TYPE_SIM, sub_type, payload),
    )
    body = struct.pack(
        order + "IIIII",
        interface_id,
        (timestamp_us >> 32) & 0xFFFFFFFF,
        timestamp_us & 0xFFFFFFFF,
        len(packet),
        len(packet),
    )
    return _block(order, PCAPNG_EPB, body + _pad4(packet))


def test_a_foreign_sim_capture_reads_as_direct_traffic_between_reader_and_card(
    tmp_path: Path,
) -> None:
    """Another tool's capture says nothing of this bridge's paths: its exchanges are
    DIRECT traffic between the reader and the card, and an ATR packet parts one card
    session from the next."""
    out = tmp_path / "foreign.pcapng"
    out.write_bytes(
        b"".join(
            (
                _shb("<"),
                _idb("<"),
                _epb("<", bytes.fromhex("00A40004023F00612F")),
                _epb("<", bytes.fromhex("3BF8110000"), sub_type=0x01),  # the ATR
                _epb(
                    "<",
                    bytes.fromhex("00C000002F") + bytes(0x2F) + bytes.fromhex("9000"),
                    timestamp_us=T0 + 9_000,
                ),
            )
        )
    )
    loaded = read_capture(out)
    assert loaded.skipped == 1  # the ATR, which is no exchange
    assert not loaded.truncated
    before, after = loaded.records
    assert (before.kind, before.source, before.target, before.sess_id) == (
        TrafficKind.DIRECT,
        Peer.READER,
        Peer.CARD,
        None,  # before any ATR said a session
    )
    assert before.timestamp_us == T0
    assert (before.cmd_hdr, before.cmd_data, before.resp_data, before.sw) == (
        bytes.fromhex("00A4000402"),
        b"\x3f\x00",
        b"",
        b"\x61\x2f",
    )
    assert (after.sess_id, after.timestamp_us) == (1, T0 + 9_000)
    assert (after.cmd_hdr, len(after.resp_data), after.sw) == (
        bytes.fromhex("00C000002F"),
        0x2F,
        b"\x90\x00",
    )


def test_a_capture_whose_section_is_big_endian_reads_the_same(tmp_path: Path) -> None:
    out = tmp_path / "bigendian.pcapng"
    out.write_bytes(
        _shb(">") + _idb(">") + _epb(">", bytes.fromhex("00B0000002BEEF9000"), timestamp_us=T0)
    )
    (record,) = read_capture(out).records
    assert record.timestamp_us == T0
    assert (record.cmd_hdr, record.resp_data, record.sw) == (
        bytes.fromhex("00B0000002"),
        b"\xbe\xef",
        b"\x90\x00",
    )


def test_a_packet_that_is_no_apdu_exchange_is_counted_and_passed_over(
    tmp_path: Path,
) -> None:
    """Traffic that is not GSMTAP SIM, on an interface the file never described, or
    too short to hold a command's header: counted, not read."""
    out = tmp_path / "mixed.pcapng"
    other_udp = _build_ipv4_udp(ADDR_READER, ADDR_CARD, 9999, 9999, b"not gsmtap at all")
    epb = struct.pack(
        "<IIIII", 0, (T0 >> 32) & 0xFFFFFFFF, T0 & 0xFFFFFFFF, len(other_udp), len(other_udp)
    )
    out.write_bytes(
        b"".join(
            (
                _shb("<"),
                _idb("<"),
                _epb("<", b"\x00\xa4"),  # not even a command's header
                _epb("<", bytes.fromhex("00A40004023F00612F"), interface_id=7),
                _block("<", PCAPNG_EPB, epb + _pad4(other_udp)),
            )
        )
    )
    loaded = read_capture(out)
    assert loaded.skipped == 3
    assert loaded.records == []


# -- Splitting an exchange's bytes ----------------------------------------------------


def test_an_exchange_splits_by_its_instructions_case() -> None:
    """The instructions that read only: P3 says the answer's length, no command data.
    The rest carry P3 bytes of their own; a case-1 command answers with a status word."""
    assert split_apdu_exchange(
        bytes.fromhex("00A4000C02") + bytes.fromhex("3F00") + b"FCI" + b"\x90\x00"
    ) == (
        bytes.fromhex("00A4000C02"),
        bytes.fromhex("3F00"),
        b"FCI",
        b"\x90\x00",
    )
    assert split_apdu_exchange(bytes.fromhex("00B0000004") + b"DATA" + b"\x90\x00") == (
        bytes.fromhex("00B0000004"),
        b"",
        b"DATA",
        b"\x90\x00",
    )
    assert split_apdu_exchange(bytes.fromhex("0070000000") + b"\x01" + b"\x90\x00") == (
        bytes.fromhex("0070000000"),
        b"",
        b"\x01",  # MANAGE CHANNEL opens a channel: the card picks the number
        b"\x90\x00",
    )
    # Cut short: a lone byte after the header cannot be a status word.
    assert split_apdu_exchange(bytes.fromhex("00B0000004") + b"X") == (
        bytes.fromhex("00B0000004"),
        b"",
        b"X",
        b"",
    )
    assert split_apdu_exchange(b"\x00") == (b"\x00", b"", b"", b"")


@pytest.mark.parametrize("ins", sorted(RESPONSE_ONLY_INS))
def test_the_reading_instructions_read_only(ins: int) -> None:
    """Every instruction the set names takes no command data on the wire."""
    assert split_apdu_exchange(bytes((0x00, ins, 0, 0, 4)) + b"ABCD" + b"\x90\x00") == (
        bytes((0x00, ins, 0, 0, 4)),
        b"",
        b"ABCD",
        b"\x90\x00",
    )
