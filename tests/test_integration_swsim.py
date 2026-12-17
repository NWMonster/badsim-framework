"""End-to-end tests against the real swSIM binary.

Skipped unless swSIM is available: set ``SWICC_SWSIM_BIN`` to the ``swsim``
executable and ``SWICC_SWSIM_DATA`` to its ``data`` directory (by default a
``swsim`` checkout next to this repository is used). swSIM connects to the
swICC server over TCP, so run these tests where the binary runs, e.g. in WSL:

    python3 -m pytest tests/test_integration_swsim.py
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from badsim_framework import SwiccCardSession, SwiccServer
from badsim_framework.bridge import BleSwiccBridge
from badsim_framework.ccm_protocol import CcmAbortReason, CcmFrame, CcmMsgType
from badsim_framework.config import BridgeMode
from tests.fakes import RecordingBleTransport, cmd_data_frame, cmd_hdr_frame, evt_reset_frame

_REPO = Path(__file__).resolve().parents[1]
_SWSIM = _REPO.parent / "swsim"


def _swsim_bin() -> Path | None:
    bin_path = (
        Path(os.environ["SWICC_SWSIM_BIN"])
        if "SWICC_SWSIM_BIN" in os.environ
        else _SWSIM / "build" / "swsim.elf"
    )
    # The binary is a Linux ELF that has to reach the server over loopback.
    if bin_path.is_file() and platform.system() == "Linux":
        return bin_path
    return None


SWSIM_BIN = _swsim_bin()
SWSIM_DATA = Path(os.environ.get("SWICC_SWSIM_DATA", str(_SWSIM / "data")))

if SWSIM_BIN is None:
    pytest.skip(
        "swSIM binary not available (set SWICC_SWSIM_BIN; needs Linux or WSL)",
        allow_module_level=True,
    )

#: swicc_atr from the swsim repository (lib/swicc/src/atr.c).
SWICC_ATR = bytes.fromhex("3BDF960090103F07008031E0677377696363000073FE210006")
#: Contact state the card reports once reset: I/O asserted and valid.
CARD_IO_CONTACTS = 0x6000

SELECT_BY_ID = bytes.fromhex("00A4000402")
STATUS = bytes.fromhex("80F2000C00")
READ_ICCID = bytes.fromhex("00B000000A")
GSM_SELECT = bytes.fromhex("A0A4000002")


def _mf_ef_contents(fid: str) -> bytes:
    """Body of transparent EF ``fid`` directly under the MF in ``usim.json``."""
    disk = json.loads((SWSIM_DATA / "usim.json").read_text(encoding="utf-8"))
    mf = next(item for item in disk["disk"] if item["type"] == "file_mf")
    ef = next(item for item in mf["contents"] if item.get("id") == fid)
    return bytes.fromhex(ef["contents"]["contents"])


def _is_success_sw(sw: bytes) -> bool:
    """90 00, or 91 XX while swSIM still has a proactive command to fetch."""
    return len(sw) == 2 and (sw == b"\x90\x00" or sw[0] == 0x91)


@contextmanager
def _real_swsim(tmp_path: Path) -> Iterator[tuple[SwiccServer, SwiccCardSession]]:
    """A SwiccServer with the real swSIM binary connected to slot 0."""
    server = SwiccServer(host="127.0.0.1", port=0, client_timeout=5.0)
    server.start()
    host, port = server.bound_address
    proc = subprocess.Popen(
        [
            str(SWSIM_BIN),
            "--ip",
            host,
            "--port",
            str(port),
            "--fs",
            str(tmp_path / "test.swiccfs"),
            "--fs-gen",
            str(SWSIM_DATA / "usim.json"),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 10.0
        session = server.get_session(0)
        while session is None and time.monotonic() < deadline:
            if proc.poll() is not None:
                stderr = proc.stderr.read() if proc.stderr is not None else ""
                raise RuntimeError(f"swSIM exited early:\n{stderr}")
            time.sleep(0.02)
            session = server.get_session(0)
        if session is None:
            raise RuntimeError("swSIM did not connect to the swICC server")
        yield server, session
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        server.stop()


class _Link:
    """The real swSIM behind a BleSwiccBridge with a fake BLE transport."""

    def __init__(self, tmp_path: Path, **bridge_kwargs: Any) -> None:
        self._real_swsim = _real_swsim(tmp_path)
        self._bridge_kwargs = bridge_kwargs
        self.transport = RecordingBleTransport()
        # Assigned when entering.
        self.server: SwiccServer
        self.session: SwiccCardSession
        self.bridge: BleSwiccBridge

    async def __aenter__(self) -> _Link:
        self.server, self.session = self._real_swsim.__enter__()
        self.bridge = BleSwiccBridge(self.server, self.transport, slot=0, **self._bridge_kwargs)
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        self._real_swsim.__exit__(None, None, None)

    @property
    def last(self) -> CcmFrame:
        return CcmFrame.from_bytes(self.transport.sent[-1])

    async def handle(self, packet: bytes) -> None:
        await self.bridge.handle_ble_packet(packet)

    async def select(self, seq: int, fid: bytes) -> None:
        """3GPP SELECT of ``fid``: swSIM asks for the data, then answers "61 XX"."""
        await self.handle(cmd_hdr_frame(seq, SELECT_BY_ID))
        assert self.last == CcmFrame(CcmMsgType.ACT_NEED_DATA, seq, b"")
        await self.handle(cmd_data_frame(seq, fid))
        assert self.last.msg_type is CcmMsgType.ACT_REPLY
        assert self.last.seq == seq
        assert self.last.payload[:1] == b"\x61"


async def test_reader_reset_select_and_read_iccid(tmp_path: Path) -> None:
    async with _Link(tmp_path) as link:
        # The mock reset returns swSIM's ATR and leaves it waiting for a command.
        atr_reply = link.session.mock_reset(cold=True, pps=True)
        assert atr_reply.buf == SWICC_ATR
        assert (link.session.last_cont_state, link.session.expected_rx_len) == (
            CARD_IO_CONTACTS,
            0,
        )

        # The reader resets: the bridge resets swSIM the same way.
        await link.handle(evt_reset_frame())
        assert link.session.command_ready

        # 3GPP SELECT MF by file ID (Case 3): swSIM asks for the data...
        await link.handle(cmd_hdr_frame(1, SELECT_BY_ID))
        assert link.last == CcmFrame(CcmMsgType.ACT_NEED_DATA, 1, b"")
        # ...and answers "61 XX": the FCP is fetched with GET RESPONSE.
        await link.handle(cmd_data_frame(1, b"\x3f\x00"))
        assert link.last.msg_type is CcmMsgType.ACT_REPLY
        assert link.last.payload[:1] == b"\x61"
        fcp_len = link.last.payload[1]

        # Case 2 GET RESPONSE: the FCP, without the procedure byte.
        await link.handle(cmd_hdr_frame(2, bytes((0x00, 0xC0, 0x00, 0x00, fcp_len))))
        assert link.last.msg_type is CcmMsgType.ACT_REPLY
        assert link.last.payload[:1] == b"\x62"
        assert link.last.payload[-2:] == b"\x90\x00"
        assert len(link.last.payload) == fcp_len + 2

        # READ BINARY (Case 2 as well) on EF.ICCID.
        await link.select(3, b"\x2f\xe2")
        await link.handle(cmd_hdr_frame(4, READ_ICCID))
        assert link.last == CcmFrame(CcmMsgType.ACT_REPLY, 4, _mf_ef_contents("2FE2") + b"\x90\x00")


async def test_first_command_without_reader_reset(tmp_path: Path) -> None:
    """swSIM only reacts to data frames after a reset, so the bridge must not rely on EVT_RESET."""

    async with _Link(tmp_path) as link:
        assert not link.session.command_ready
        await link.handle(cmd_hdr_frame(1, STATUS))
        assert link.last.msg_type is CcmMsgType.ACT_REPLY
        assert link.last.seq == 1
        assert _is_success_sw(link.last.payload)
        assert link.session.command_ready

        if link.last.payload[0] == 0x91:
            # A proactive command is pending right after start: the reader fetches it.
            await link.handle(
                cmd_hdr_frame(2, bytes((0x80, 0x12, 0x00, 0x00, link.last.payload[1])))
            )
            assert link.last.msg_type is CcmMsgType.ACT_REPLY
            assert link.last.payload[-2:] == b"\x90\x00"
            assert len(link.last.payload) > 2


async def test_aborted_select_does_not_desync_swsim(tmp_path: Path) -> None:
    async with _Link(tmp_path) as link:
        await link.handle(evt_reset_frame())
        await link.select(1, b"\x2f\xe2")

        # The reader abandons SELECT MF after swSIM asked for its data...
        await link.handle(cmd_hdr_frame(2, SELECT_BY_ID))
        assert link.last.msg_type is CcmMsgType.ACT_NEED_DATA
        await link.handle(
            CcmFrame(
                CcmMsgType.EVT_ABORT, 2, bytes((1, int(CcmAbortReason.READER_RESET)))
            ).to_bytes()
        )
        # ...so EF.ICCID is still the selected file and can be read.
        await link.handle(cmd_hdr_frame(3, READ_ICCID))
        assert link.last == CcmFrame(CcmMsgType.ACT_REPLY, 3, _mf_ef_contents("2FE2") + b"\x90\x00")


async def test_gsm_select_and_get_response(tmp_path: Path) -> None:
    """GSM 11.11 commands answer "9F XX"; GET RESPONSE returns the data without a procedure byte."""

    async with _Link(tmp_path) as link:
        await link.handle(evt_reset_frame())
        await link.handle(cmd_hdr_frame(1, GSM_SELECT))
        assert link.last == CcmFrame(CcmMsgType.ACT_NEED_DATA, 1, b"")
        await link.handle(cmd_data_frame(1, b"\x3f\x00"))
        assert link.last.msg_type is CcmMsgType.ACT_REPLY
        assert link.last.payload[:1] == b"\x9f"
        fci_len = link.last.payload[1]

        await link.handle(cmd_hdr_frame(2, bytes((0xA0, 0xC0, 0x00, 0x00, fci_len))))
        assert link.last.msg_type is CcmMsgType.ACT_REPLY
        fci, sw = link.last.payload[:-2], link.last.payload[-2:]
        assert len(fci) == fci_len
        assert _is_success_sw(sw)


async def test_unsupported_instruction(tmp_path: Path) -> None:
    async with _Link(tmp_path) as link:
        await link.handle(evt_reset_frame())
        await link.handle(cmd_hdr_frame(1, bytes.fromhex("0084000000")))
        assert link.last == CcmFrame(CcmMsgType.ACT_REPLY, 1, b"\x6d\x00")


async def test_verify_pin_6f00_is_left_to_the_real_card(tmp_path: Path) -> None:
    """swSIM does not implement VERIFY PIN with a PIN and answers 6F 00."""

    async with _Link(tmp_path, mode=BridgeMode.PROXY_PASSTHROUGH) as link:
        await link.handle(evt_reset_frame())
        await link.handle(cmd_hdr_frame(1, bytes.fromhex("0020000108")))
        assert link.last == CcmFrame(CcmMsgType.ACT_NEED_DATA, 1, b"")
        await link.handle(cmd_data_frame(1, b"1234FFFF"))
        assert link.last == CcmFrame(CcmMsgType.ACT_PASSTHROUGH, 1, b"")
