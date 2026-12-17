"""Tests for the streaming GSMTAP-over-PCAPNG writer."""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

from badsim_framework.ccm_protocol import CcmAbortReason, CcmMode
from badsim_framework.events import (
    AbortRecord,
    EventKind,
    LogRecord,
    Peer,
    ResetRecord,
    Severity,
    TrafficKind,
)
from badsim_framework.pcapng import (
    ADDR_BRIDGE,
    ADDR_CARD,
    ADDR_READER,
    ADDR_REAL_CARD,
    ADDR_SWSIM,
    ADDR_TUI,
    GSMTAP_PORT,
    GSMTAP_SIM_APDU,
    GSMTAP_TYPE_SIM,
    IF_DIRECT,
    IF_PASS,
    IF_PROXY,
    LINKTYPE_RAW,
    ApduPcapngWriter,
)
from tests.fakes import apdu_record
from tests.pcapng_reader import parse_pcapng


def test_pcapng_preamble_interfaces_and_nrb(tmp_path: Path) -> None:
    out = tmp_path / "empty.pcapng"
    with ApduPcapngWriter(out):
        pass

    parsed = parse_pcapng(out.read_bytes())
    assert parsed.interfaces == [
        (LINKTYPE_RAW, "PROXY"),
        (LINKTYPE_RAW, "PASS"),
        (LINKTYPE_RAW, "DIRECT"),
    ]
    assert parsed.nrb == {
        ADDR_READER: "Reader",
        ADDR_SWSIM: "swSIM",
        ADDR_REAL_CARD: "RealCard",
        ADDR_CARD: "Card",
        ADDR_BRIDGE: "swicc-bridge",
        ADDR_TUI: "TUI",
    }
    assert parsed.packets == []


def test_pcapng_records_every_kind_of_apdu(tmp_path: Path) -> None:
    out = tmp_path / "session.pcapng"
    t0 = 1_700_000_000_000_000

    with ApduPcapngWriter(out) as writer:
        # PROXY Case-3 SELECT
        writer.emit(
            apdu_record(
                TrafficKind.PROXY,
                Peer.READER,
                Peer.SWSIM,
                "00A4000402",
                cmd_data="3F00",
                sw="6110",
                sess_id=1,
                seq=1,
                timestamp_us=t0 + 2_000,
            )
        )
        # PASS Case-2 READ BINARY (Reader -> RealCard)
        writer.emit(
            apdu_record(
                TrafficKind.PASS,
                Peer.READER,
                Peer.REAL_CARD,
                "00B0000004",
                resp_data="01020304",
                sw="9000",
                sess_id=1,
                seq=2,
                note="swSIM 6F00 -> RealCard",
                timestamp_us=t0 + 3_000,
            )
        )
        # PASS CARD_XFER (TUI -> RealCard)
        writer.emit(
            apdu_record(
                TrafficKind.PASS,
                Peer.TUI,
                Peer.REAL_CARD,
                "00A4000C02",
                cmd_data="3F00",
                sw="9000",
                seq=3,
                note="CARD_XFER",
                timestamp_us=t0 + 4_000,
            )
        )
        # DIRECT APDU (Reader -> Card)
        writer.emit(
            apdu_record(
                TrafficKind.DIRECT,
                Peer.READER,
                Peer.CARD,
                "0084000002",
                resp_data="A264",
                sw="9000",
                timestamp_us=t0 + 5_000,
            )
        )

    parsed = parse_pcapng(out.read_bytes())
    assert len(parsed.packets) == 4

    # 0: PROXY SELECT
    p0 = parsed.packets[0]
    assert p0.interface_id == IF_PROXY
    assert (p0.src_ip, p0.dst_ip) == (ADDR_READER, ADDR_SWSIM)
    assert (p0.src_port, p0.dst_port) == (GSMTAP_PORT, GSMTAP_PORT)
    assert (p0.gsmtap_type, p0.gsmtap_sub_type) == (GSMTAP_TYPE_SIM, GSMTAP_SIM_APDU)
    assert p0.payload == bytes.fromhex("00A40004023F006110")
    assert p0.comment == (
        "[PROXY] Reader -> swSIM / swSIM -> Reader | SELECT | (s=1 #1) | SW=61 10 (MORE DATA (16B))"
    )

    # 1: PASS Reader -> RealCard
    p1 = parsed.packets[1]
    assert p1.interface_id == IF_PASS
    assert (p1.src_ip, p1.dst_ip) == (ADDR_READER, ADDR_REAL_CARD)
    assert p1.payload == bytes.fromhex("00B0000004010203049000")
    assert p1.comment is not None
    assert "swSIM 6F00 -> RealCard" in p1.comment

    # 2: PASS TUI -> RealCard (CARD_XFER)
    p2 = parsed.packets[2]
    assert p2.interface_id == IF_PASS
    assert (p2.src_ip, p2.dst_ip) == (ADDR_TUI, ADDR_REAL_CARD)
    assert p2.payload == bytes.fromhex("00A4000C023F009000")
    assert p2.comment is not None
    assert "CARD_XFER" in p2.comment

    # 3: DIRECT Reader -> Card
    p3 = parsed.packets[3]
    assert p3.interface_id == IF_DIRECT
    assert (p3.src_ip, p3.dst_ip) == (ADDR_READER, ADDR_CARD)
    assert p3.payload == bytes.fromhex("0084000002A2649000")


def test_pcapng_holds_apdus_only(tmp_path: Path) -> None:
    """Resets, aborts and log lines are not traffic: none of them reaches the file."""
    out = tmp_path / "events_only.pcapng"
    atr = bytes.fromhex("3B9F96801FC78031E073FE211B6407120100829000")
    t0 = 1_700_000_000_000_000

    with ApduPcapngWriter(out) as writer:
        writer.emit(LogRecord(EventKind.SYS, "BLE connected", timestamp_us=t0))
        writer.emit(ResetRecord(1, 3_571_200, CcmMode.PROXY, atr, timestamp_us=t0 + 1_000))
        writer.emit(AbortRecord(2, 4, CcmAbortReason.BLE_TIMEOUT, timestamp_us=t0 + 7_000))
        writer.emit(LogRecord(EventKind.CTRL, "timed out", Severity.WARN, timestamp_us=t0 + 8_000))
        writer.emit(LogRecord(EventKind.DEBUG, "trace", timestamp_us=t0 + 9_000))
        # A reset without an ATR is just as much a non-APDU record.
        writer.emit(ResetRecord(2, 3_571_200, CcmMode.DIRECT, b"", timestamp_us=t0 + 6_000))
        assert writer.packet_count == 0

    assert parse_pcapng(out.read_bytes()).packets == []


def test_pcapng_streaming_flush_close_and_thread_safety(tmp_path: Path) -> None:
    out = tmp_path / "concurrent.pcapng"
    writer = ApduPcapngWriter(out)

    # Even before close(), the file on disk is a valid readable PCAPNG.
    writer.emit(
        apdu_record(
            TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00B0000002", resp_data="AABB", sw="9000"
        )
    )
    mid = parse_pcapng(out.read_bytes())
    assert len(mid.packets) == 1

    # Concurrent multi-threaded writes must not corrupt blocks or break time order.
    errors: list[Exception] = []

    def _worker(worker_id: int) -> None:
        try:
            for i in range(15):
                writer.emit(
                    apdu_record(
                        TrafficKind.PROXY,
                        Peer.READER,
                        Peer.SWSIM,
                        f"00B0{worker_id:02X}{i:02X}01",
                        resp_data=f"{i:02X}",
                        sw="9000",
                    )
                )
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=_worker, args=(w,)) for w in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors

    writer.close()
    # Idempotent close and safe no-op writes after close.
    writer.close()
    writer.emit(LogRecord(EventKind.SYS, "after close"))

    parsed = parse_pcapng(out.read_bytes())
    assert len(parsed.packets) == 1 + 4 * 15
    timestamps = [p.timestamp_us for p in parsed.packets]
    assert timestamps == sorted(timestamps)


def test_pcapng_keeps_packets_in_time_order(tmp_path: Path) -> None:
    """An APDU written after a later one gets that one's timestamp, never an earlier one."""
    out = tmp_path / "unordered.pcapng"
    t0 = 1_700_000_000_000_000
    with ApduPcapngWriter(out) as writer:
        writer.emit(
            apdu_record(
                TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00B0000002", timestamp_us=t0 + 500
            )
        )
        writer.emit(
            apdu_record(
                TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00B0000102", timestamp_us=t0 + 100
            )
        )
        writer.emit(
            apdu_record(
                TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00B0000202", timestamp_us=t0 + 600
            )
        )

    packets = parse_pcapng(out.read_bytes()).packets
    assert [p.timestamp_us for p in packets] == [t0 + 500, t0 + 500, t0 + 600]
    assert [p.payload for p in packets] == [
        bytes.fromhex("00B0000002"),
        bytes.fromhex("00B0000102"),
        bytes.fromhex("00B0000202"),
    ]


def _record_sample_traffic(writer: ApduPcapngWriter, t0: int = 1_700_000_000_000_000) -> None:
    """Write a fixed sequence of capture records with explicit timestamps."""
    writer.emit(LogRecord(EventKind.SYS, "Bridge started", timestamp_us=t0))
    writer.emit(ResetRecord(1, 3_571_200, CcmMode.PROXY, b"\x3b\x9f\x96", timestamp_us=t0 + 1000))
    writer.emit(
        apdu_record(
            TrafficKind.PROXY,
            Peer.READER,
            Peer.SWSIM,
            "00A4000402",
            cmd_data="3F00",
            sw="9000",
            sess_id=1,
            seq=1,
            timestamp_us=t0 + 2000,
        )
    )
    writer.emit(LogRecord(EventKind.SYS, "BLE disconnected", Severity.ERR, timestamp_us=t0 + 3000))


def test_pcapng_in_memory_capture_matches_streaming_file(tmp_path: Path) -> None:
    """A buffered session exported with save_to() is byte-identical to -o streaming."""
    with ApduPcapngWriter(tmp_path / "streamed.pcapng") as streamed:
        _record_sample_traffic(streamed)

    buffered = ApduPcapngWriter()
    try:
        assert buffered.path is None
        _record_sample_traffic(buffered)
        assert buffered.packet_count == 1  # only the APDU became a packet
        packets, size = buffered.save_to(tmp_path / "new" / "dir" / "session.pcapng")
    finally:
        buffered.close()

    assert packets == 1
    assert size == (tmp_path / "new" / "dir" / "session.pcapng").stat().st_size
    assert (tmp_path / "new" / "dir" / "session.pcapng").read_bytes() == (
        tmp_path / "streamed.pcapng"
    ).read_bytes()


def test_pcapng_in_memory_capture_keeps_recording_after_save(tmp_path: Path) -> None:
    dest = tmp_path / "session.pcapng"
    buffered = ApduPcapngWriter()
    try:
        buffered.emit(apdu_record(TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00A4000C02"))
        assert buffered.save_to(dest) == (1, dest.stat().st_size)

        # Traffic after a save stays in the buffer; the next save is a full snapshot.
        buffered.emit(apdu_record(TrafficKind.PASS, Peer.READER, Peer.REAL_CARD, "00B0000004"))
        assert buffered.packet_count == 2
        assert buffered.save_to(dest)[0] == 2
    finally:
        buffered.close()

    parsed = parse_pcapng(dest.read_bytes())
    assert len(parsed.packets) == 2
    assert [p.interface_id for p in parsed.packets] == [IF_PROXY, IF_PASS]

    # A closed or file-backed writer has nothing to export.
    with pytest.raises(RuntimeError):
        buffered.save_to(dest)
    with ApduPcapngWriter(tmp_path / "live.pcapng") as live, pytest.raises(RuntimeError):
        live.save_to(tmp_path / "copy.pcapng")
    assert not (tmp_path / "copy.pcapng").exists()


def test_pcapng_failed_save_keeps_previous_capture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dest = tmp_path / "session.pcapng"
    buffered = ApduPcapngWriter()
    try:
        buffered.emit(apdu_record(TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00A4000C02"))
        buffered.save_to(dest)
        original = dest.read_bytes()
        buffered.emit(apdu_record(TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00B0000004"))

        def _replace_fails(src: str, dst: str) -> None:
            raise OSError("rename blocked")

        monkeypatch.setattr(os, "replace", _replace_fails)
        with pytest.raises(OSError, match="rename blocked"):
            buffered.save_to(dest)
    finally:
        buffered.close()

    assert dest.read_bytes() == original
    assert [p.name for p in tmp_path.iterdir()] == ["session.pcapng"]


@pytest.mark.skipif(
    shutil.which("tshark") is None,
    reason="tshark not installed on PATH",
)
def test_pcapng_dissects_cleanly_with_tshark(tmp_path: Path) -> None:
    out = tmp_path / "wireshark_check.pcapng"
    t0 = 1_700_000_000_000_000
    fcp = bytes.fromhex("620E8202782183023F008A01058B032F0601")

    with ApduPcapngWriter(out) as writer:
        writer.emit(LogRecord(EventKind.SYS, "Bridge started", timestamp_us=t0))
        writer.emit(
            apdu_record(
                TrafficKind.PROXY,
                Peer.READER,
                Peer.SWSIM,
                "00A4000402",
                cmd_data="3F00",
                sw="6110",
                sess_id=1,
                seq=1,
                timestamp_us=t0 + 20_000,
            )
        )
        writer.emit(
            apdu_record(
                TrafficKind.PROXY,
                Peer.READER,
                Peer.SWSIM,
                "00C0000010",
                resp_data=fcp.hex(),
                sw="9000",
                sess_id=1,
                seq=2,
                timestamp_us=t0 + 30_000,
            )
        )
        writer.emit(
            apdu_record(
                TrafficKind.PASS,
                Peer.READER,
                Peer.REAL_CARD,
                "00B0000004",
                resp_data="01020304",
                sw="9000",
                sess_id=1,
                seq=3,
                note="swSIM 6F00 -> RealCard",
                timestamp_us=t0 + 40_000,
            )
        )
        writer.emit(AbortRecord(1, 4, CcmAbortReason.BLE_TIMEOUT, timestamp_us=t0 + 50_000))

    # Validate IPv4 & UDP checksums, interface names, protocols, comments, and NRB resolution.
    fields = subprocess.check_output(
        [
            "tshark",
            "-N",
            "n",
            "-r",
            str(out),
            "-o",
            "ip.check_checksum:TRUE",
            "-o",
            "udp.check_checksum:TRUE",
            "-T",
            "fields",
            "-e",
            "frame.interface_name",
            "-e",
            "ip.checksum.status",
            "-e",
            "udp.checksum.status",
            "-e",
            "_ws.col.protocol",
            "-e",
            "frame.comment",
        ],
        text=True,
        stderr=subprocess.DEVNULL,
    ).splitlines()
    assert len(fields) == 3

    rows = [line.split("\t") for line in fields]
    assert [r[0] for r in rows] == ["PROXY", "PROXY", "PASS"]
    assert all(r[1] == "1" and r[2] == "1" for r in rows)  # 1 == Good checksum
    assert [r[3] for r in rows] == ["GSM SIM", "GSM SIM", "GSM SIM"]
    assert "swSIM 6F00 -> RealCard" in rows[2][4]

    # Verify deep protocol dissection of SELECT + GET RESPONSE (FCP).
    verbose = subprocess.check_output(
        ["tshark", "-r", str(out), "-V"],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    assert "File ID: MF (0x3f00)" in verbose
    assert "Template tag: FCP template (0x62)" in verbose
    assert "[Related To: 1]" in verbose

    if shutil.which("capinfos") is not None:
        info = subprocess.check_output(
            ["capinfos", str(out)],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        assert "pcapng" in info
        assert "Strict time order:   True" in info
        assert "Number of interfaces in file: 3" in info
        assert "Number of resolved IPv4 addresses in file: 6" in info
