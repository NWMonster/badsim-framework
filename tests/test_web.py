"""Tests for the web front end: what it keeps, its API, its HTTP server and a full run."""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import json
import queue
import re
import socket
import struct
import time
from collections.abc import Awaitable, Callable
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import pytest

import badsim_framework.fileinfo as fileinfo
import tests.fake_pysim as fake_pysim
from badsim_framework import bip
from badsim_framework.apdu import fmt_hex
from badsim_framework.ble_framing import BLE_DEVICE_NAME
from badsim_framework.ble_transport import DiscoveredDevice
from badsim_framework.ccm_protocol import CcmFrame, CcmMode, CcmMsgType, CcmPaOp
from badsim_framework.cli.console import (
    DEFAULT_WEB_HOST,
    DEFAULT_WEB_PORT,
    build_parser,
    config_from_args,
)
from badsim_framework.config import BridgeConfig, BridgeMode
from badsim_framework.events import ApduRecord, EventKind, LogRecord, Peer, TrafficKind
from badsim_framework.fetch_log import LISTED_FETCHES, NO_COMMAND, UNREADABLE
from badsim_framework.pcapng import (
    GSMTAP_SIM_APDU,
    GSMTAP_TYPE_SIM,
    ApduPcapngWriter,
)
from badsim_framework.runner import BleLinkState
from badsim_framework.tui.controller import BridgeController
from badsim_framework.tui.models import BridgeSnapshot
from badsim_framework.web.api import WebApi, WebError
from badsim_framework.web.app import serve_web
from badsim_framework.web.server import WebServer, _static_files
from badsim_framework.web.state import (
    MAX_APDUS,
    MAX_BACKLOG,
    MAX_BIP_ENTRIES,
    MAX_LOG_LINES,
    WebState,
)
from tests.fakes import MOCK_ADDRESS, MockBleDevice, apdu_record, device_factory, wait_until
from tests.pcapng_reader import parse_pcapng

#: The reader's GET CHALLENGE relayed in DIRECT mode's ``dir + cmdLen`` framing.
_DIRECT_GET_CHALLENGE = bytes.fromhex("0100050084000002A2649000")
#: The APDU as the traffic row and the capture hold it.
_GET_CHALLENGE = bytes.fromhex("0084000002A2649000")
_JSON = {"Content-Type": "application/json"}


def _event(frame: bytes) -> tuple[str, dict[str, Any]]:
    """The name and the data of one event, as a page receives it."""
    lines = frame.decode().splitlines()
    assert lines[0].startswith("event: ")
    assert lines[1].startswith("data: ")
    assert lines[2:] == [""]
    return lines[0][len("event: ") :], json.loads(lines[1][len("data: ") :])


def _drain(subscriber: queue.Queue[bytes]) -> list[bytes]:
    frames = []
    while True:
        try:
            frames.append(subscriber.get_nowait())
        except queue.Empty:
            return frames


def _connection(url: str) -> tuple[http.client.HTTPConnection, str]:
    """A connection to the front end, and the target of ``url`` on it."""
    route = urlsplit(url)
    assert route.hostname is not None
    connection = http.client.HTTPConnection(route.hostname, route.port, timeout=5)
    target = route.path + (f"?{route.query}" if route.query else "")
    return connection, target


def _request(
    method: str, url: str, body: bytes | None = None, headers: dict[str, str] | None = None
) -> tuple[int, dict[str, str], bytes]:
    """One HTTP request to the front end; returns the status, the headers and the body."""
    connection, target = _connection(url)
    try:
        connection.request(method, target, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, dict(response.headers), response.read()
    finally:
        connection.close()


def _post(url: str, payload: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    return _request("POST", url, json.dumps(payload).encode(), _JSON)


def _frame(response: http.client.HTTPResponse) -> bytes:
    return b"".join(response.readline() for _ in range(3))


def _stream(url: str, on_sync: Callable[[], None], count: int) -> list[tuple[str, dict[str, Any]]]:
    """The ``sync`` event of the event stream, then ``count`` that follow; ``on_sync`` between."""
    connection, _ = _connection(url)
    try:
        connection.request("GET", "/api/events")
        response = connection.getresponse()
        assert (response.status, response.getheader("Content-Type")) == (
            200,
            "text/event-stream; charset=utf-8",
        )
        frames = [_event(_frame(response))]
        on_sync()
        frames.extend(_event(_frame(response)) for _ in range(count))
        return frames
    finally:
        connection.close()


def _events_until_end(url: str, on_sync: Callable[[], None]) -> list[str]:
    """The names of the events a page receives, from its ``sync`` until its stream is ended."""
    connection, _ = _connection(url)
    try:
        connection.request("GET", "/api/events")
        names = []
        for line in connection.getresponse():
            if not line.startswith(b"event: "):
                continue  # the data of an event, or a heartbeat
            names.append(line[len(b"event: ") :].decode().strip())
            if len(names) == 1:
                on_sync()
        return names
    finally:
        connection.close()


async def _until(check: Callable[[], Awaitable[bool]], timeout: float = 2.0) -> None:
    """Wait until ``check`` holds; fails the test if it does not within ``timeout``."""
    deadline = time.monotonic() + timeout
    while not await check():
        if time.monotonic() > deadline:
            raise AssertionError(f"condition was not met within {timeout:g}s")
        await asyncio.sleep(0.01)


def _apdu_payloads(path: Path) -> list[bytes]:
    """APDU payloads of a capture file, in capture order."""
    return [
        packet.payload
        for packet in parse_pcapng(path.read_bytes()).packets
        if (packet.gsmtap_type, packet.gsmtap_sub_type) == (GSMTAP_TYPE_SIM, GSMTAP_SIM_APDU)
    ]


#: What the runner reports once a link is up and set up; before that, traffic goes unanswered.
_RUNNING = "Bridge running, waiting for reader traffic."


class _Stack:
    """A bridge run by a fake device, with the web API on top of it, on the test's event loop."""

    def __init__(
        self,
        *,
        capture_path: str | None = None,
        device_cls: type[MockBleDevice] = MockBleDevice,
        device_name: str | None = BLE_DEVICE_NAME,
    ) -> None:
        self.state = WebState()
        self.ble: list[MockBleDevice] = []
        self.apdus: list[ApduRecord] = []
        self.logs: list[LogRecord] = []
        self.quits = 0
        self.controller = BridgeController(
            BridgeConfig(
                port=0, reconnect_interval=0.05, capture_path=capture_path, device_name=device_name
            ),
            on_apdu=self._on_apdu,
            on_log=self._on_log,
            on_state=self.state.on_state,
            ble_factory=device_factory(self.ble, device_cls),
        )
        self.api = WebApi(self.controller, self.state, on_quit=self._quit)

    def _on_apdu(self, record: ApduRecord) -> None:
        self.apdus.append(record)
        self.state.on_apdu(record)

    def _on_log(self, record: LogRecord) -> None:
        self.logs.append(record)
        self.state.on_log(record)

    def _quit(self) -> None:
        self.quits += 1

    def links_up(self) -> int:
        """How many links the bridge has brought up and set up so far."""
        return [record.message for record in self.logs].count(_RUNNING)

    async def running_after(self, before: int) -> None:
        """Wait for the next link to be set up: until then the device answers nothing else."""
        await wait_until(lambda: self.links_up() > before)

    async def start(self) -> None:
        self.controller.start()
        await self.running_after(0)

    async def stop(self) -> None:
        self.state.close()
        await self.controller.stop()


def test_web_state_keeps_what_the_tui_keeps_and_brings_new_pages_up_to_date() -> None:
    state = WebState()
    state.on_state(BridgeSnapshot())
    state.on_log(LogRecord(EventKind.SYS, "hello"))
    select = apdu_record(
        TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00A4000402", cmd_data="A00001", sw="9000"
    )
    state.on_apdu(replace(select, index=1))  # the controller's sink numbers the exchanges
    state.on_apdu(replace(select, index=2))

    page = state.subscribe()
    raw = page.get_nowait()
    assert raw.startswith(b"event: sync\ndata: {")
    assert raw.endswith(b"}\n\n")
    name, sync = _event(raw)
    assert name == "sync"
    assert sync["state"]["ble_state"] == "IDLE"
    assert [(log["kind"], log["message"]) for log in sync["logs"]] == [("SYS", "hello")]
    first, second = sync["apdus"]
    assert (first["index"], second["index"]) == (1, 2)
    # The bytes as the TUI shows them, and what they are called.
    assert (first["kind"], first["source"], first["target"]) == ("PROXY", "Reader", "swSIM")
    assert (first["cmd_name"], first["hdr_hex"], first["cmd_data"]) == (
        "SELECT",
        "00 A4 00 04 02",
        "A0 00 01",
    )
    assert (first["sw_hex"], first["sw_desc"], first["sw_severity"]) == ("90 00", "OK", "ok")

    # From then on, every record reaches the page as it comes — and the select, a file
    # system exchange, tells the page of the file it spoke of as well.
    state.on_log(LogRecord(EventKind.CTRL, "PING RTT 1.0ms"))
    state.on_apdu(replace(select, index=3))
    state.on_state(replace(BridgeSnapshot(), mode=BridgeMode.DIRECT))
    name, data = _event(page.get_nowait())
    assert (name, data["kind"], data["message"]) == ("log", "CTRL", "PING RTT 1.0ms")
    assert _event(page.get_nowait())[1]["index"] == 3
    name, files = _event(page.get_nowait())
    assert name == "files"  # the select, by the file id its data began with, said a file
    (entry,) = files["entries"]
    assert (entry["path"], entry["label"], entry["found"]) == (["A000"], "A000", True)
    name, data = _event(page.get_nowait())
    assert (name, data["mode"], data["mode_label"]) == ("state", "direct", "DIRECT")

    # The custom ATR in effect, as hex; empty where there is none.
    assert data["custom_atr"] == ""
    state.on_state(replace(BridgeSnapshot(), custom_atr=b"\x3b\xdf\x96"))
    name, data = _event(page.get_nowait())
    assert (name, data["custom_atr"]) == ("state", "3B DF 96")

    # The armed proactive command, as hex; empty where none is, the poll answered or not.
    assert data["proactive_armed"] == ""
    assert data["proactive_poll"] is None
    state.on_state(
        replace(BridgeSnapshot(), proactive_armed=b"\x81\x03\x01\x02\x00", proactive_poll=True)
    )
    name, data = _event(page.get_nowait())
    assert (name, data["proactive_armed"], data["proactive_poll"]) == (
        "state",
        "81 03 01 02 00",
        True,
    )

    # Clearing the traffic forgets the rows alone, and tells the page so; the log stays.
    state.clear_records()
    assert _event(page.get_nowait()) == ("cleared", {"apdus": True, "log": False})
    page = state.subscribe()
    _, sync = _event(page.get_nowait())
    assert (sync["apdus"], [log["message"] for log in sync["logs"]]) == (
        [],
        ["hello", "PING RTT 1.0ms"],
    )

    # Clearing the log forgets the lines alone.
    state.clear_log()
    assert _event(page.get_nowait()) == ("cleared", {"apdus": False, "log": True})
    _, sync = _event(state.subscribe().get_nowait())
    assert (sync["apdus"], sync["logs"]) == ([], [])

    # As much as the TUI remembers, and no more: 5000 rows, 1000 lines.
    for index in range(MAX_APDUS + 5):
        state.on_apdu(replace(select, index=index))
    for _ in range(MAX_LOG_LINES + 5):
        state.on_log(LogRecord(EventKind.DEBUG, "line"))
    _, sync = _event(state.subscribe().get_nowait())
    assert [row["index"] for row in sync["apdus"]] == list(range(5, MAX_APDUS + 5))
    assert len(sync["logs"]) == MAX_LOG_LINES

    # A page that stops reading is let go: its stream ends, and it will sync again.
    slow = state.subscribe()
    for _ in range(MAX_BACKLOG):  # the sync frame and these fill it up
        state.on_log(LogRecord(EventKind.DEBUG, "line"))
    state.on_log(LogRecord(EventKind.DEBUG, "one too many"))
    assert _drain(slow) == [b""]  # what ends a stream

    # Ending a stream sends what is still queued first: the page hears that the bridge stopped.
    page = state.subscribe()
    state.publish("stopped", {})
    state.close()
    sync_frame, stopped_frame, end = _drain(page)
    assert _event(sync_frame)[0] == "sync"
    assert _event(stopped_frame) == ("stopped", {})
    assert end == b""


def test_web_state_lists_the_bip_run_and_forgets_it_on_its_own() -> None:
    """The BIP RUN list is entries on the stream: a line as the click that is running says it,
    and the end of that click after its lines.  A page coming late gets the list whole in its
    sync; the wipe forgets the list alone; and it is no longer than the rest."""
    state = WebState()
    page = state.subscribe()
    assert _event(page.get_nowait())[1]["bip"] == []  # the sync: nothing run yet

    opened = {"text": "CONNECT · OPEN CHANNEL · TCP 10.0.0.1:80 · link at once", "tone": "title"}
    state.on_bip(opened)
    state.on_bip({"done": True, "channel": 2})
    assert [_event(frame) for frame in _drain(page)] == [
        ("bip", opened),
        ("bip", {"done": True, "channel": 2}),
    ]
    session = [opened, {"done": True, "channel": 2}]
    assert _event(state.subscribe().get_nowait())[1]["bip"] == session

    # The wipe forgets the list alone, and tells the page so.
    state.clear_bip()
    assert _event(page.get_nowait()) == ("bip_cleared", {})
    assert _event(state.subscribe().get_nowait())[1]["bip"] == []

    # As much as the TUI remembers, and no more: the oldest lines go.
    for index in range(MAX_BIP_ENTRIES + 5):
        state.on_bip({"text": f"line {index}", "tone": ""})
    kept = _event(state.subscribe().get_nowait())[1]["bip"]
    assert [entry["text"] for entry in kept] == [
        f"line {index}" for index in range(5, MAX_BIP_ENTRIES + 5)
    ]
    state.close()


async def test_web_api_drives_the_bridge(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    stack = _Stack()
    try:
        await stack.start()
        ble, api, controller = stack.ble[0], stack.api, stack.controller

        # Commands arrive on the HTTP server's threads; they run on the bridge's loop.
        await asyncio.to_thread(api.command, {"action": "ping"})
        assert any(re.fullmatch(r"PING RTT \d+\.\dms", record.message) for record in stack.logs)

        # The mode is switched on the device at once; cycling wraps round to the first.
        await asyncio.to_thread(api.command, {"action": "set_mode", "mode": "direct"})
        assert (controller.mode, ble.sent_modes()) == (BridgeMode.DIRECT, [CcmMode.DIRECT])
        await asyncio.to_thread(api.command, {"action": "cycle_mode"})
        assert (controller.mode, ble.sent_modes()[-1]) == (
            BridgeMode.PROXY_PASSTHROUGH,
            CcmMode.PROXY,
        )

        # A raw APDU goes to the real card and comes back as a PASS row, as in the TUI.
        await asyncio.to_thread(api.command, {"action": "card_xfer", "hex": "00 A4 00 0C 02 3F 00"})
        (xfer,) = [record for record in stack.apdus if record.note == "CARD_XFER"]
        assert (xfer.kind, xfer.source, xfer.target) == (
            TrafficKind.PASS,
            Peer.TUI,
            Peer.REAL_CARD,
        )
        assert (xfer.hdr_hex, xfer.resp_data, xfer.sw) == (
            "00 A4 00 0C 02",
            b"\x62\x02",
            b"\x90\x00",
        )
        # What is not a command is refused in the answer: the page keeps what was typed.
        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(
                api.command, {"action": "card_xfer", "hex": "00 A4 00 0C 02 3F 0Z"}
            )
        assert (refused.value.status, refused.value.message) == (
            400,
            "Invalid hex APDU: '00 A4 00 0C 02 3F 0Z'",
        )

        # The proactive hijack: armed, read out and cleared, each its own CTRL exchange;
        # what is not a proactive command is refused in the answer, as the ATR is.
        await asyncio.to_thread(api.command, {"action": "proactive_arm", "hex": "81 03 01 02 00"})
        assert ble.proactive_armed == bytes.fromhex("8103010200")
        assert stack.state.state()["proactive_armed"] == "81 03 01 02 00"
        assert any("Proactive command armed (5B)" in record.message for record in stack.logs)

        assert await asyncio.to_thread(api.command, {"action": "proactive_read_tr"}) == {"ok": True}
        assert any("No proactive TR saved yet" in record.message for record in stack.logs)

        ble.proactive_tr = bytes.fromhex("8103010200820183")
        await asyncio.to_thread(api.command, {"action": "proactive_read_tr"})
        assert any("Proactive TR read (8B)" in record.message for record in stack.logs)

        await asyncio.to_thread(api.command, {"action": "proactive_poll"})
        assert ble.proactive_poll is True
        assert stack.state.state()["proactive_poll"] is True

        await asyncio.to_thread(api.command, {"action": "proactive_clear"})
        assert ble.proactive_armed is None
        assert stack.state.state()["proactive_armed"] == ""
        assert any("hijack is off" in record.message for record in stack.logs)

        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(api.command, {"action": "proactive_arm", "hex": "810301"})
        assert (refused.value.status, refused.value.message) == (
            400,
            "Proactive command must be 5..255 bytes (got 3)",
        )
        # Not a command-details TLV, but hex of a full request: the page takes it, and
        # the device is the one that judges the bytes — it says no to this one.
        with pytest.raises(WebError) as device_refused:
            await asyncio.to_thread(api.command, {"action": "proactive_arm", "hex": "8203010200"})
        assert (device_refused.value.status, device_refused.value.message) == (
            409,
            "Device refused the proactive command: status 1 (INVALID_PARAM)",
        )

        await asyncio.to_thread(api.command, {"action": "toggle_fallback"})
        assert controller.bridge.fallback_passthrough is False
        assert stack.state.state()["fallback_passthrough"] is False

        links_up = stack.links_up()
        await asyncio.to_thread(api.command, {"action": "reconnect"})
        assert "Manual BLE reconnect requested" in [record.message for record in stack.logs]
        await stack.running_after(links_up)

        # What a command cannot do is said in the log, not raised.
        await asyncio.to_thread(api.command, {"action": "sync_atr"})
        assert any("No swSIM connected" in record.message for record in stack.logs)

        # A custom ATR is the device's with no swSIM to read one from; empty text clears it,
        # and the page is told of either through the state.
        await asyncio.to_thread(api.command, {"action": "set_atr", "hex": "3B 9F 96 80"})
        assert (controller.config.custom_atr, ble.sent_atrs()) == (
            b"\x3b\x9f\x96\x80",
            [b"\x3b\x9f\x96\x80"],
        )
        assert stack.state.state()["custom_atr"] == "3B 9F 96 80"
        assert "Synced custom ATR (4B) to the device" in [record.message for record in stack.logs]
        await asyncio.to_thread(api.command, {"action": "set_atr", "hex": ""})
        assert (controller.config.custom_atr, ble.sent_atrs()[-1]) == (b"", b"")
        assert stack.state.state()["custom_atr"] == ""

        # What does go wrong inside a command is the page's to know.
        async def _link_dropped() -> None:
            raise ConnectionError("the link dropped")

        monkeypatch.setattr(controller, "sync_atr", _link_dropped)
        with pytest.raises(WebError) as failed:
            await asyncio.to_thread(api.command, {"action": "sync_atr"})
        assert (failed.value.status, failed.value.message) == (500, "the link dropped")

        # Clearing the traffic empties what the pages show, zeroes the counters, and takes
        # the rows out of the session; the log stays.
        await asyncio.to_thread(api.command, {"action": "clear_records"})
        assert stack.state.state()["stats"]["total"] == 0
        _, sync = _event(stack.state.subscribe().get_nowait())
        assert (sync["apdus"], bool(sync["logs"])) == ([], True)

        # Clearing the log takes the lines off the page; the traffic since the first
        # clear is left, and counted on.  The capture never held the lines either way.
        await stack.ble[0].inject_packet(_DIRECT_GET_CHALLENGE)
        await wait_until(lambda: stack.state.state()["stats"]["total"] == 1)
        await asyncio.to_thread(api.command, {"action": "clear_log"})
        assert stack.state.state()["stats"]["total"] == 1
        _, sync = _event(stack.state.subscribe().get_nowait())
        assert ([row["hdr_hex"] for row in sync["apdus"]], sync["logs"]) == (
            ["00 84 00 00 02"],
            [],
        )

        # Saving answers with where the session went: the APDUs the clears left, and no more.
        saved = await asyncio.to_thread(
            api.command, {"action": "save_capture", "path": str(tmp_path / "session")}
        )
        assert saved == {"path": str(tmp_path / "session.pcapng")}
        kept = parse_pcapng((tmp_path / "session.pcapng").read_bytes()).packets
        assert [packet.gsmtap_type for packet in kept] == [GSMTAP_TYPE_SIM]
        assert kept[0].payload == _GET_CHALLENGE
        assert (await asyncio.to_thread(api.capture))["has_unsaved"] is False

        # The path check says what saving would do: a file that is there, a directory, a new one.
        async def check(raw: str) -> dict[str, Any]:
            return await asyncio.to_thread(api.check_path, raw)

        (tmp_path / "caps.old").mkdir()
        assert await check(str(tmp_path / "session.pcapng")) == {
            "level": "warn",
            "message": "File exists — it will be overwritten.",
        }
        assert await check(str(tmp_path / "caps.old")) == {
            "level": "err",
            "message": "This is a directory — enter a file name.",
        }
        assert await check("trace") == {"level": "ok", "message": ""}
        assert await check(str(tmp_path / "new" / "capture")) == {
            "level": "dim",
            "message": f"Directory {tmp_path / 'new'} will be created.",
        }

        # The swSIM link's address is taken or refused: taken, the server listens there
        # and the error of a last failure goes away; refused, the page's dialog shows why.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            free_port = int(sock.getsockname()[1])
        assert await asyncio.to_thread(
            api.command,
            {"action": "swsim_config", "host": "", "port": str(free_port), "listen": True},
        ) == {"ok": True}
        assert stack.state.state()["server_host"] == "127.0.0.1"  # an empty box: what swsim dials
        assert stack.state.state()["server_port"] == free_port
        assert stack.state.state()["server_running"] is True
        assert stack.state.state()["swsim_error"] == ""

        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen(1)
            taken_host, taken_port = taken.getsockname()[:2]
            with pytest.raises(WebError) as refused:
                await asyncio.to_thread(
                    api.command,
                    {
                        "action": "swsim_config",
                        "host": str(taken_host),
                        "port": str(taken_port),
                        "listen": True,
                    },
                )
        assert refused.value.status == 409
        assert str(taken_port) in refused.value.message
        # The link is offline now: nothing listens, the address asked for is what the
        # status shows with the reason on it, and the log has the error whole.
        assert stack.state.state()["server_running"] is False
        assert (stack.state.state()["server_host"], stack.state.state()["server_port"]) == (
            str(taken_host),
            taken_port,
        )
        assert stack.state.state()["swsim_error"] != ""
        assert any(
            f"swICC server cannot listen on {taken_host}:{taken_port}" in record.message
            for record in stack.logs
        )

        # Disconnecting, on an address or not, is not an error but a state.
        assert await asyncio.to_thread(
            api.command,
            {
                "action": "swsim_config",
                "host": str(taken_host),
                "port": str(taken_port),
                "listen": False,
            },
        ) == {"ok": True}
        assert stack.state.state()["server_running"] is False
        assert stack.state.state()["swsim_error"] == ""

        refused_commands: list[tuple[dict[str, Any], str]] = [
            ({}, "Unknown action: None"),
            ({"action": "set_mode", "mode": "sideways"}, "Unknown mode: 'sideways'"),
            ({"action": "card_xfer", "hex": 5}, '"hex" must be a string'),
            ({"action": "card_xfer", "hex": "00A4"}, "APDU must be at least 5 bytes (got 2)"),
            ({"action": "set_atr", "hex": 5}, '"hex" must be a string'),
            (
                {"action": "set_atr", "hex": "3B"},
                "Custom ATR must be empty or 2..33 bytes starting with 0x3B",
            ),
            ({"action": "save_capture", "path": "  "}, "Enter a file path"),
            (
                {"action": "swsim_config", "host": 5, "port": "37324", "listen": True},
                '"host" must be a string',
            ),
            (
                {"action": "swsim_config", "host": "127.0.0.1", "port": 37324, "listen": True},
                '"port" must be a string',
            ),
            (
                {"action": "swsim_config", "host": "127.0.0.1", "port": "37324"},
                '"listen" must be a boolean',
            ),
        ]
        for body, message in refused_commands:
            with pytest.raises(WebError) as refused:
                await asyncio.to_thread(api.command, body)
            assert (refused.value.status, refused.value.message) == (400, message)

        # Quitting is accepted once; the bridge is stopping.
        assert await asyncio.to_thread(api.command, {"action": "quit"}) == {"ok": True}
        assert stack.quits == 1
        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(api.command, {"action": "ping"})
        assert refused.value.status == 503
    finally:
        await stack.stop()


async def test_web_api_refuses_to_save_a_capture_that_streams_to_a_file(
    tmp_path: Path,
) -> None:
    live = tmp_path / "live.pcapng"
    stack = _Stack(capture_path=str(live))
    try:
        await stack.start()
        await stack.ble[0].inject_packet(_DIRECT_GET_CHALLENGE)
        info = await asyncio.to_thread(stack.api.capture)
        assert (info["is_live"], info["path"], info["has_unsaved"]) == (True, str(live), False)
        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(stack.api.command, {"action": "save_capture", "path": "copy"})
        assert refused.value.status == 409
        # Nor is a saved capture read into a live recording: it is this session's own
        # traffic, streamed as it happened, and nothing else.
        saved = tmp_path / "saved.pcapng"
        with ApduPcapngWriter(saved) as writer:
            writer.write_apdu(
                apdu_record(TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00A4000402", sw="9000")
            )
        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(
                stack.api.command, {"action": "load_capture", "path": str(saved)}
            )
        assert (refused.value.status, refused.value.message) == (
            409,
            f"Capture is already recording to {live}",
        )
        # Nor can a page clear anything out of the recording.
        await asyncio.to_thread(stack.api.command, {"action": "clear_records"})
        await asyncio.to_thread(stack.api.command, {"action": "clear_log"})
        assert _apdu_payloads(live) == [_GET_CHALLENGE]
    finally:
        await stack.stop()
    assert _apdu_payloads(live) == [_GET_CHALLENGE]


async def test_web_api_reads_the_proactive_box_as_the_inspector_reads_a_fetch() -> None:
    """What the page's proactive pane is sent for the `↻`: pySim's read of the box's hex —
    the ``D0`` container or the bare TLVs, whichever is typed — or a refusal with why."""
    stack = _Stack()
    try:
        said = await asyncio.to_thread(
            stack.api.decode_proactive,
            "D0 11 81 03 01 21 00 82 02 02 82 8D 06 04 48 65 6C 6C 6F",
        )
        assert said["proactive"]["name"] == "DISPLAY TEXT"
        bare = await asyncio.to_thread(stack.api.decode_proactive, "81 03 01 02 00 82 02 02 82")
        assert bare["proactive"]["name"] == "MORE TIME"

        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(stack.api.decode_proactive, "81 0Z 01")
        assert refused.value.status == 400
    finally:
        await stack.stop()


async def test_web_api_builds_what_a_page_fills_in() -> None:
    """The page's builder is served: the catalog its form is drawn from, and the bytes of what
    was filled in — the ``D0`` container, built on the server's own thread — or a refusal with
    why, in the parameter's own words."""
    stack = _Stack()
    try:
        catalog = await asyncio.to_thread(stack.api.proactive_commands)
        listed = catalog["commands"]
        assert listed[0]["id"] == "display_text"
        assert listed[0]["params"][0] == {
            "name": "text",
            "label": "TEXT",
            "kind": "text",
            "default": "",
            "required": True,
            "choices": [],
            "hint": "",
        }
        coding = listed[0]["params"][1]
        assert (coding["kind"], coding["default"], coding["choices"][:2]) == (
            "choice",
            -1,
            [["AUTO", -1], ["GSM 7-bit (04)", 4]],
        )

        built = await asyncio.to_thread(
            stack.api.command,
            {"action": "proactive_build", "command": "display_text", "values": {"text": "Hello"}},
        )
        assert built == {
            "ok": True,
            "hex": "D0 11 81 03 01 21 80 82 02 81 82 8D 06 04 48 65 6C 6C 6F",
        }

        # What is wrong with what was filled in is refused with why, by the parameter's label;
        # so is a command that is not in the catalog, and a body that is not shaped right.
        for body, said in (
            (
                {
                    "action": "proactive_build",
                    "command": "display_text",
                    "values": {"text": " ", "source": "81"},
                },
                "TEXT is needed",
            ),
            (
                {
                    "action": "proactive_build",
                    "command": "display_text",
                    "values": {"text": "Hi", "source": "zz"},
                },
                "SRC DEV is not hex: 'zz'",
            ),
            (
                {"action": "proactive_build", "command": "no_such_command", "values": {}},
                "Unknown proactive command: 'no_such_command'",
            ),
            (
                {"action": "proactive_build", "command": "display_text", "values": "Hello"},
                '"values" must be an object',
            ),
            ({"action": "proactive_build", "values": {}}, '"command" must be a string'),
        ):
            with pytest.raises(WebError) as refused:
                await asyncio.to_thread(stack.api.command, body)
            assert (refused.value.status, refused.value.message) == (400, said)
    finally:
        await stack.stop()


async def test_web_server_serves_the_catalog_and_builds_on_request() -> None:
    """Over HTTP: the catalog is a read, building is a command, and the two are told apart."""
    stack = _Stack()
    server = WebServer(stack.api)
    await stack.start()
    url = await asyncio.to_thread(server.start, "127.0.0.1", 0)
    try:
        status, _, body = await asyncio.to_thread(_request, "GET", url + "/api/proactive_commands")
        assert status == 200
        assert [command["id"] for command in json.loads(body)["commands"]][:3] == [
            "display_text",
            "run_at_command",
            "send_ss",
        ]
        # The catalog is only read; the bridge is asked nothing by it.
        status, _, _ = await asyncio.to_thread(
            _request, "POST", url + "/api/proactive_commands", b"{}", _JSON
        )
        assert status == 405
        status, _, body = await asyncio.to_thread(
            _post, url + "/api/command", {"action": "proactive_build", "command": "more_time"}
        )
        assert (status, json.loads(body)) == (
            200,
            {"ok": True, "hex": "D0 09 81 03 01 02 00 82 02 81 82"},
        )
        status, _, body = await asyncio.to_thread(
            _post,
            url + "/api/command",
            {"action": "proactive_build", "command": "more_time", "values": []},
        )
        assert (status, json.loads(body)) == (400, {"error": '"values" must be an object'})
        # Building arms nothing: the only CTRL_PA the device was sent is the bridge's own
        # question about the poll at link-up — no set of a command.
        asked = [
            frame.payload
            for frame in stack.ble[0].sent_frames
            if frame.msg_type is CcmMsgType.CTRL_PA
        ]
        # The bridge's own question about the poll at link-up is there, and no set of a command.
        assert asked
        assert all(payload[0] != int(CcmPaOp.SET) for payload in asked)
    finally:
        stack.state.close()
        server.stop()
        await stack.stop()


#: What the terminal answers an OPEN CHANNEL with, as pySim's own relay answers: the command's
#: number echoed, the result, and the channel status and buffer size it asked after.
BIP_OPENED = "81 03 02 40 01 82 02 82 81 83 01 00 B8 02 82 00 B9 02 02 00"


async def test_web_api_runs_a_bip_click_and_streams_the_run_list() -> None:
    """A click of the BIP RUN panel is answered at once — it takes as long as the reader takes
    to answer — and what comes of it reaches the page on the stream: every line of the RUN
    list, then the end of the click, with the channel the terminal opened.  A step there is no
    button for, or boxes that are not text, is refused with why."""
    stack = _Stack()
    try:
        await stack.start()
        ble = stack.ble[0]
        page = stack.state.subscribe()
        _event(page.get_nowait())  # the sync: nothing run yet

        async def heard() -> list[dict[str, Any]]:
            """What the page hears of one click, to the end of it; the state an arm changes by
            the way is not the list's."""
            entries: list[dict[str, Any]] = []
            while not (entries and entries[-1].get("done")):
                name, data = _event(await asyncio.to_thread(page.get, True, 5))
                if name == "bip":
                    entries.append(data)
            return entries

        async def the_reader(trs: list[str]) -> None:
            """A moment after each command is armed, fetch it and answer it — with the next of
            ``trs``, until there are none left."""
            fetched: list[bytes | None] = []
            while True:
                await asyncio.sleep(0.2)
                armed = ble.proactive_armed
                if armed is None or armed in fetched or not trs:
                    continue
                fetched.append(armed)
                await asyncio.sleep(0.3)
                ble.proactive_tr = bytes.fromhex(trs.pop(0))

        # What a box holds that cannot be written is said in the list — the panel's own words,
        # or the builder's — and the click ends there: nothing is armed.
        for step, options, said in (
            (
                "connect",
                {"host": "nope", "port": "80"},
                "HOST is an IPv4 address, like 192.168.1.10, not 'nope'",
            ),
            ("send", {}, "DATA is needed"),
        ):
            click = {"action": "bip_run", "step": step, "options": options}
            assert await asyncio.to_thread(stack.api.command, click) == {"ok": True}
            assert await heard() == [{"text": said, "tone": "err"}, {"done": True, "channel": None}]
        assert ble.proactive_armed is None

        # The reader does not answer: the list says what was armed, and that the wait ran out.
        boxes = {"host": "10.0.0.1", "port": "80"}
        click = {"action": "bip_run", "step": "connect", "options": {**boxes, "wait": "1"}}
        assert await asyncio.to_thread(stack.api.command, click) == {"ok": True}
        entries = await heard()
        assert entries[:2] == [
            {"text": "CONNECT · OPEN CHANNEL · TCP 10.0.0.1:80 · link at once", "tone": "title"},
            {"text": "armed  D0 1C 81 03 01 40 01", "tone": "hex"},
        ]
        assert entries[-2:] == [
            {"text": "no answer in 1 s: the reader has not fetched the command", "tone": "warn"},
            {"done": True, "channel": None},
        ]
        assert ble.proactive_armed == bip.build_step("connect", boxes).data

        # The reader answers: what it said is the list's, and the channel it opened comes with
        # the end of the click.
        reading = asyncio.ensure_future(the_reader([BIP_OPENED]))
        try:
            click = {"action": "bip_run", "step": "connect", "options": {**boxes, "wait": "5"}}
            assert await asyncio.to_thread(stack.api.command, click) == {"ok": True}
            entries = await heard()
            assert entries[-4:] == [
                {"text": "performed successfully", "tone": "ok"},
                {"text": "channel 2 · link up", "tone": "ok"},
                {"text": "buffer 512 bytes", "tone": ""},
                {"done": True, "channel": 2},
            ]
        finally:
            reading.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await reading

        # The clicks, in the order they ran, are a page's list — each under the last; and the
        # waiting's polls are the list's alone to report: the event log holds the two arms.
        listed = _event(stack.state.subscribe().get_nowait())[1]["bip"]
        assert [entry for entry in listed if entry.get("done")] == [
            {"done": True, "channel": None},
            {"done": True, "channel": None},
            {"done": True, "channel": None},
            {"done": True, "channel": 2},
        ]
        assert not [record for record in stack.logs if "op=READ_TR" in record.message]
        assert len([record for record in stack.logs if "op=SET" in record.message]) == 2

        # The wipe is an ask of its own, and a page hears it.
        assert await asyncio.to_thread(stack.api.command, {"action": "bip_clear"}) == {"ok": True}
        assert [name for name, _ in map(_event, _drain(page))][-1] == "bip_cleared"
        assert _event(stack.state.subscribe().get_nowait())[1]["bip"] == []

        # A step there is no button for, and boxes that are not text, are refused with why.
        for body, said in (
            ({"action": "bip_run", "step": "status", "options": {}}, "No such BIP step: 'status'"),
            (
                {"action": "bip_run", "step": "send", "options": []},
                '"options" must be an object of strings',
            ),
            (
                {"action": "bip_run", "step": "send", "options": {"data": 1}},
                '"options" must be an object of strings',
            ),
            ({"action": "bip_run", "options": {}}, '"step" must be a string'),
        ):
            with pytest.raises(WebError) as refused:
                await asyncio.to_thread(stack.api.command, body)
            assert (refused.value.status, refused.value.message) == (400, said)
    finally:
        await stack.stop()


async def test_web_server_runs_a_bip_click_and_streams_its_list() -> None:
    """Over HTTP: a click is a command answered at once, and its RUN list is events on the
    stream — a ``bip`` a line, the end of the click after them; a step there is no button for
    is refused with why; the wipe is a command of its own."""
    stack = _Stack()
    server = WebServer(stack.api)
    await stack.start()
    url = await asyncio.to_thread(server.start, "127.0.0.1", 0)
    try:

        def click() -> None:
            status, _, body = _post(
                url + "/api/command",
                {"action": "bip_run", "step": "send", "options": {"data": "Hello"}},
            )
            assert (status, json.loads(body)) == (200, {"ok": True})

        frames = await asyncio.to_thread(_stream, url, click, 2)
        name, sync = frames[0]
        assert (name, sync["bip"]) == ("sync", [])
        assert frames[1:] == [
            ("bip", {"text": "DATA is not hex: 'Hello'", "tone": "err"}),
            ("bip", {"done": True, "channel": None}),
        ]
        assert stack.ble[0].proactive_armed is None

        status, _, body = await asyncio.to_thread(
            _post, url + "/api/command", {"action": "bip_run", "step": "status", "options": {}}
        )
        assert (status, json.loads(body)) == (400, {"error": "No such BIP step: 'status'"})
        status, _, body = await asyncio.to_thread(
            _post, url + "/api/command", {"action": "bip_clear"}
        )
        assert (status, json.loads(body)) == (200, {"ok": True})
        assert _event(stack.state.subscribe().get_nowait())[1]["bip"] == []
    finally:
        stack.state.close()
        server.stop()
        await stack.stop()


async def test_web_api_loads_a_saved_capture_into_the_pages_and_the_session(
    tmp_path: Path,
) -> None:
    """A page's Load reads a capture in as the bridge's own records: the pages hear them
    as live traffic — rows, and the files the exchanges name — and a later save keeps
    them with whatever else the session holds."""
    saved = tmp_path / "saved.pcapng"
    written = [
        apdu_record(
            TrafficKind.DIRECT,
            Peer.READER,
            Peer.CARD,
            "00A4000C02",
            cmd_data="3F00",
            sw="9000",
            sess_id=1,
            seq=1,
        ),
        apdu_record(
            TrafficKind.DIRECT,
            Peer.READER,
            Peer.CARD,
            "00B0000004",
            resp_data="89441234",
            sw="9000",
            sess_id=1,
            seq=2,
        ),
    ]
    with ApduPcapngWriter(saved) as writer:
        for record in written:
            writer.write_apdu(record)

    stack = _Stack()
    try:
        await stack.start()
        api = stack.api
        page = stack.state.subscribe()
        assert _event(page.get_nowait())[0] == "sync"  # drained: what follows is live

        # What loading the entered path would do: what is there is said by its size,
        # what is not, or a directory, is said why not.
        async def check(raw: str) -> dict[str, Any]:
            return await asyncio.to_thread(api.check_load_path, raw)

        missing = await check(str(tmp_path / "nope.pcapng"))
        assert (missing["level"], missing["message"].split(" —")[0]) == ("err", "No such file")
        there = await check(str(saved))
        assert (there["level"], there["message"].startswith("A capture of ")) == ("ok", True)
        (tmp_path / "caps.pcapng").mkdir()
        assert await check(str(tmp_path / "caps.pcapng")) == {
            "level": "err",
            "message": "This is a directory — enter a capture file.",
        }

        result = await asyncio.to_thread(
            api.command, {"action": "load_capture", "path": str(saved)}
        )
        assert result == {"path": str(saved), "loaded": 2, "skipped": 0}

        # The page hears the exchanges as they are read in, and the files they name:
        # one row and one file per exchange, then the load said and the state come.
        _, first = _event(page.get_nowait())
        assert _event(page.get_nowait())[0] == "files"
        _, second = _event(page.get_nowait())
        assert _event(page.get_nowait())[0] == "files"
        assert (first["index"], first["cmd_name"], first["sw_hex"]) == (1, "SELECT", "90 00")
        assert (second["index"], second["resp_data"]) == (2, "89 44 12 34")
        assert any("Loaded 2 APDUs" in record.message for record in stack.logs)

        # A page that opens now is brought up to date whole, like after live traffic.
        _, sync = _event(stack.state.subscribe().get_nowait())
        assert [row["index"] for row in sync["apdus"]] == [1, 2]
        assert [entry["path"] for entry in sync["files"]["entries"]] == [["3F00"]]
        assert sync["state"]["stats"]["total"] == 2

        # What followed the loaded exchanges is kept after them, and a save holds both.
        await stack.ble[0].inject_packet(_DIRECT_GET_CHALLENGE)
        await wait_until(lambda: stack.state.state()["stats"]["total"] == 3)
        assert (await asyncio.to_thread(api.capture))["load_path"] == ""
        saved_to = await asyncio.to_thread(
            api.command, {"action": "save_capture", "path": str(tmp_path / "session")}
        )
        assert saved_to == {"path": str(tmp_path / "session.pcapng")}
        capture_info = await asyncio.to_thread(api.capture)
        assert capture_info["load_path"] == str(tmp_path / "session.pcapng")
        assert _apdu_payloads(tmp_path / "session.pcapng") == [
            bytes.fromhex("00A4000C02") + bytes.fromhex("3F00") + b"\x90\x00",
            bytes.fromhex("00B0000004") + bytes.fromhex("89441234") + b"\x90\x00",
            _GET_CHALLENGE,
        ]
    finally:
        await stack.stop()


async def test_web_api_go_offline_ends_the_link_and_any_ask_ends_the_offline() -> None:
    stack = _Stack()
    try:
        await stack.start()
        ble = stack.ble[0]
        assert ble.is_connected

        await asyncio.to_thread(stack.api.command, {"action": "go_offline"})
        await wait_until(lambda: not ble.is_connected)
        await wait_until(lambda: stack.state.state()["ble_state"] == "OFFLINE")
        state = stack.state.state()
        assert state["ble_choosing"] is False
        assert "BLE offline — Device (d) lists the devices again" in [
            record.message for record in stack.logs
        ]

        # A page asks for the devices: offline ends, and the link is back with the ask.
        await asyncio.to_thread(stack.api.command, {"action": "show_devices"})
        await wait_until(lambda: stack.state.state()["ble_state"] != "OFFLINE")
        # The link is on again; the socket is up a moment before the state says CONNECTED.
        await wait_until(lambda: stack.state.state()["ble_state"] == "CONNECTED")
        assert ble.is_connected
    finally:
        await stack.stop()


async def test_web_api_refuses_a_raw_apdu_while_the_device_is_out_of_reach() -> None:
    class _NeverFound(MockBleDevice):
        async def connect(self) -> None:
            raise RuntimeError("device not found")

    stack = _Stack(device_cls=_NeverFound)
    try:
        stack.controller.start()
        await wait_until(lambda: any("BLE connect failed" in log.message for log in stack.logs))

        # The answer says why the bridge did not send it, so that the page keeps the text.
        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(
                stack.api.command, {"action": "card_xfer", "hex": "00A4000C023F00"}
            )
        assert (refused.value.status, refused.value.message) == (
            409,
            "BLE not connected — cannot send CARD_XFER",
        )
    finally:
        await stack.stop()


async def test_web_api_says_why_a_raw_apdu_did_not_go_out() -> None:
    class _LinkDropsIt(MockBleDevice):
        """Connected, but the write of a CARD_XFER fails, as on a link that dropped."""

        async def send_packet(self, payload: bytes) -> None:
            if CcmFrame.from_bytes(payload).msg_type is CcmMsgType.CARD_XFER:
                raise RuntimeError("link lost")
            await super().send_packet(payload)

    stack = _Stack(device_cls=_LinkDropsIt)
    try:
        await stack.start()

        # The answer says what became of the command, as the log does: the page keeps the text.
        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(
                stack.api.command, {"action": "card_xfer", "hex": "00A4000C023F00"}
            )
        failed = "CARD_XFER (00 A4 00 0C 02) failed: link lost"
        assert (refused.value.status, refused.value.message) == (409, failed)
        assert failed in [log.message for log in stack.logs if log.kind is EventKind.CTRL]
        assert not stack.apdus  # nothing went to the card, so there is no row for it
    finally:
        await stack.stop()


async def test_web_server_serves_the_page_the_api_and_the_event_stream(
    tmp_path: Path,
) -> None:
    stack = _Stack()
    server = WebServer(stack.api)
    await stack.start()
    url = await asyncio.to_thread(server.start, "127.0.0.1", 0)
    try:
        # The page, and what it is made of: nothing is cached, an update shows on reload.
        status, headers, body = await asyncio.to_thread(_request, "GET", url + "/")
        assert (status, headers["Content-Type"], headers["Cache-Control"]) == (
            200,
            "text/html; charset=utf-8",
            "no-store",
        )
        assert "APDU FLOW" in body.decode()
        assert "EVENTS &amp; CONTROL LOG" in body.decode()
        # The controls are a panel of their own, the ATR box among them, and the two clears.
        assert 'id="controls-panel"' in body.decode()
        assert 'id="atr-form"' in body.decode()
        assert 'id="act-clear"' in body.decode()
        assert 'id="act-clear-log"' in body.decode()
        for name, content_type in (
            ("app.js", "text/javascript; charset=utf-8"),
            ("style.css", "text/css; charset=utf-8"),
        ):
            status, headers, _ = await asyncio.to_thread(_request, "GET", f"{url}/{name}")
            assert (status, headers["Content-Type"]) == (200, content_type)

        # The status, the capture, and what saving to a path would do.
        status, _, body = await asyncio.to_thread(_request, "GET", url + "/api/state")
        state = json.loads(body)
        assert (status, state["ble_state"]) == (200, "CONNECTED")
        assert state["server_port"] == stack.controller.server.bound_address[1]
        status, _, body = await asyncio.to_thread(_request, "GET", url + "/api/capture")
        assert (status, json.loads(body)["is_live"]) == (200, False)
        (tmp_path / "caps.old").mkdir()  # a directory that keeps its name: no .pcapng is added
        status, _, body = await asyncio.to_thread(
            _request,
            "GET",
            f"{url}/api/capture/check?path={quote(str(tmp_path / 'caps.old'))}",
        )
        assert (status, json.loads(body)["level"]) == (200, "err")

        # A command, posted as JSON.
        status, _, body = await asyncio.to_thread(
            _post, url + "/api/command", {"action": "set_mode", "mode": "direct"}
        )
        assert (status, json.loads(body)) == (200, {"ok": True})
        assert stack.ble[0].sent_modes() == [CcmMode.DIRECT]

        # Another site's page is kept out: by the name it came under, and by what it posts.
        status, _, body = await asyncio.to_thread(
            _request, "GET", url + "/api/state", headers={"Host": "evil.example"}
        )
        assert (status, json.loads(body)) == (403, {"error": "Not a name this server answers to"})
        status, _, _ = await asyncio.to_thread(
            _request,
            "POST",
            url + "/api/command",
            b"action=quit",
            {"Content-Type": "text/plain"},
        )
        assert status == 415
        status, _, body = await asyncio.to_thread(
            _request, "POST", url + "/api/command", b"not json", _JSON
        )
        assert (status, json.loads(body)) == (400, {"error": "The body is not valid JSON"})
        status, _, body = await asyncio.to_thread(
            _request, "POST", url + "/api/command", b"[1]", _JSON
        )
        assert (status, json.loads(body)) == (400, {"error": "Expected a JSON object"})
        assert stack.quits == 0

        # What is not there, or not allowed, is said so.
        status, _, _ = await asyncio.to_thread(_request, "GET", url + "/nowhere")
        assert status == 404
        status, _, _ = await asyncio.to_thread(_request, "POST", url + "/api/state", b"{}", _JSON)
        assert status == 405

        # A page is brought up to date when it opens, and hears of what happens after.
        synced = asyncio.Event()
        loop = asyncio.get_running_loop()

        def page_is_up_to_date() -> None:
            loop.call_soon_threadsafe(synced.set)

        stream = asyncio.create_task(asyncio.to_thread(_stream, url, page_is_up_to_date, 3))
        await asyncio.wait_for(synced.wait(), timeout=5)
        await stack.ble[0].inject_packet(_DIRECT_GET_CHALLENGE)
        await wait_until(lambda: stack.state.state()["stats"]["total"] == 1)
        # A page hears of a clear too, and of which of the two it was.
        await asyncio.to_thread(_post, url + "/api/command", {"action": "clear_log"})
        frames = await asyncio.wait_for(stream, timeout=5)
        assert [name for name, _ in frames] == ["sync", "apdu", "state", "cleared"]
        assert frames[1][1]["hdr_hex"] == "00 84 00 00 02"
        assert frames[3][1] == {"apdus": False, "log": True}
    finally:
        stack.state.close()
        server.stop()
        await stack.stop()


def test_web_page_sizes_its_panels_at_the_splitters_beside_them() -> None:
    """Five splitters size five panels: the one between Controls and APDU Flow gives Controls
    its width, the one above the embedded Inspector gives it its height, the one beside the
    side column gives it its width, the one between the two panes of that column gives the
    proactive commands their height under the FILES tree, and the one above the event log
    gives the log its height.  The page, the stylesheet and the script have to agree on which
    splitter sizes which panel, and on the variable its size comes by."""
    page, script, style = (
        _static_files()[name][0].decode() for name in ("index.html", "app.js", "style.css")
    )
    squashed = "".join(script.split())  # the calls are written over several lines
    for splitter, panel, axis, variable in (
        ("controls-split", "controls-panel", "x", "--controls-width"),
        ("inspector-split", "inspector-panel", "y", "--inspector-height"),
        ("files-split", "files-panel", "x", "--files-width"),
        ("log-split", "event-panel", "y", "--log-height"),
    ):
        # The stylesheet sizes the panel by the variable...
        assert f"var({variable}" in style
        # ...that the script sets while its splitter is dragged...
        assert f'draggable($("{splitter}"),$("{panel}"),"{axis}"' in squashed
        assert f'setProperty("{variable}"' in squashed
        # ...and the splitter is hidden with the panel it belongs to, and comes back with it.
        assert f'$("{splitter}").classList.toggle("hidden", hidden)' in script
    # The seam of the side column sizes the commands under the tree by the same steps, and is
    # there only while both of the column's panes are, to divide.
    assert "var(--proactive-height, 45%)" in style
    assert 'draggable($("side-split"),$("proactive-panel"),"y"' in squashed
    assert 'setProperty("--proactive-height"' in squashed
    assert '$("side-split").classList.toggle("hidden", !files || !proactive);' in script
    # In the page, each splitter is next to the panel it sizes.
    at = {
        name: page.index(f'id="{name}"')
        for name in (
            "controls-panel",
            "controls-split",
            "apdu-panel",
            "apdu-table-wrap",
            "inspector-split",
            "inspector-panel",
            "files-split",
            "apdu-side",
            "files-panel",
            "side-split",
            "proactive-panel",
            "log-split",
            "event-panel",
        )
    }
    # The seam lies between Controls (before it) and APDU Flow (after it)...
    assert at["controls-panel"] < at["controls-split"] < at["apdu-panel"]
    # ...the Inspector's seam is inside APDU Flow, right above the Inspector, under the
    # table, and the FILES seam beside the side column, after the flow's own column — with
    # the commands' seam inside the column, right under the tree...
    assert at["apdu-panel"] < at["apdu-table-wrap"] < at["inspector-split"] < at["inspector-panel"]
    assert (
        at["inspector-panel"]
        < at["files-split"]
        < at["apdu-side"]
        < at["files-panel"]
        < at["side-split"]
        < at["proactive-panel"]
    )
    # ...and the log's seam is right above the log.
    assert at["apdu-panel"] < at["log-split"] < at["event-panel"]


def test_web_page_wires_the_clears_it_shows() -> None:
    """Each clear button of the page asks for its own clear, and so does its key."""
    page, script = (_static_files()[name][0].decode() for name in ("index.html", "app.js"))
    for button, action, key in (
        ("act-clear", "clear_records", "c"),
        ("act-clear-log", "clear_log", "C"),
    ):
        assert f'id="{button}"' in page
        assert f'$("{button}").onclick = () => command("{action}")' in script
        assert f'{key}: () => command("{action}")' in script


def test_web_page_wires_the_proactive_controls_it_shows() -> None:
    """The proactive hijack's own form and buttons, each asking for its own command; and the
    forms are separate, so that one button submits its own and no other."""
    page, script = (_static_files()[name][0].decode() for name in ("index.html", "app.js"))
    for button, action in (
        ("act-pa-clear", "proactive_clear"),
        ("act-pa-read", "proactive_read_tr"),
        ("act-pa-poll", "proactive_poll"),
    ):
        assert f'id="{button}" type="button"' in page
        assert f'$("{button}").onclick = () => command("{action}")' in script
    # The arm is the form's submit; the box keeps what was typed until the state says.
    assert 'id="proactive-form"' in page
    assert '{ action: "proactive_arm", hex: raw }' in script
    # The ATR, the CARD_XFER, the proactive hijack, its builder and the BIP RUN panel are
    # forms of their own: one button submits no other.
    assert page.count('<form class="ctrl-form"') == 5
    for form in ("atr-form", "xfer-form", "proactive-form", "pa-build-form", "bip-form"):
        assert f'id="{form}"' in page
    # The builder is a form of its own under the actions: its dropdown, the line that speaks
    # of the field in focus, the fields and Generate — the submit, asking for the bytes.
    proactive = page[page.index('id="ctrl-pane-proactive"') : page.index('id="ctrl-pane-profile"')]
    assert (
        proactive.index('id="proactive-form"')
        < proactive.index('id="pa-build-form"')
        < proactive.index('id="pa-build-cmd"')
        < proactive.index('id="pa-build-hint"')
        < proactive.index('id="pa-build-fields"')
        < proactive.index('id="act-pa-build" type="submit"')
    )
    assert 'request("/api/proactive_commands")' in script
    assert "initProactiveBuilder();" in script
    # The line keeps one height whatever it says: every text it can say for a command is
    # stacked in one cell, the tallest of them setting the height, and only the one said is
    # shown — so that the form under it stays put as the focus moves from field to field.
    style = _static_files()["style.css"][0].decode()
    assert "#pa-build-hint {\n  display: grid;\n}" in style
    assert ".build-hint-line {\n  grid-area: 1 / 1;\n  visibility: hidden;\n}" in style
    assert ".build-hint-line.shown {\n  visibility: visible;\n}" in style
    rendered = script[script.index("function renderBuilderFields(") :]
    assert "stackBuilderHints(spec);" in rendered
    spoken = script[script.index("function speakBuilderField(") :]
    assert 'line.classList.toggle("shown", line === said)' in spoken
    squashed = "".join(script.split())  # the call is written over several lines
    assert '{action:"proactive_build",command:commandId,values:builderValues(),}' in squashed
    # What was built goes into the box and under the DECODE pane's eye, as in the TUI.
    generated = script[script.index("async function generateProactive()") :]
    assert 'const box = $("proactive-input");\n  box.value = built.hex;' in generated
    # The box's × hears of it: setting a value programmatically fires no input event.
    wipe_note = "updateProactiveWipe(); // setting the value programmatically fires no input event"
    assert wipe_note in generated
    assert "refreshProactiveDecode();" in generated
    # Save sits in the APDU toolbar, asking for the session capture; the swap of the two
    # sides has no button in the controls, only the header's and the `x` key.
    assert 'id="act-save" type="button"' in page
    assert (
        page.index('id="btn-follow"')
        < page.index('id="act-save"')
        < page.index('id="apdu-table-wrap"')
    )
    assert '$("act-save").onclick = () => openSaveDialog' in script


def test_web_page_wires_the_bip_run_panel_it_shows() -> None:
    """The BIP RUN panel under the builder: a form of its own, so that none of its buttons
    submits another; the boxes the server builds the commands from, holding what the TUI's do;
    a button a step, asking for it with what the boxes hold — the proactive box's hex with
    them, for Arm; and the RUN list the stream fills, the end of a click giving the buttons
    back and the channel Connect opened going into the CHANNEL box."""
    page, script, style = (
        _static_files()[name][0].decode() for name in ("index.html", "app.js", "style.css")
    )
    proactive = page[page.index('id="ctrl-pane-proactive"') : page.index('id="ctrl-pane-profile"')]
    assert (
        proactive.index('id="pa-build-form"')
        < proactive.index('id="act-pa-build" type="submit"')
        < proactive.index('id="bip-form"')
        < proactive.index('id="bip-host"')
        < proactive.index('id="bip-port"')
        < proactive.index('id="bip-transport"')
        < proactive.index('id="bip-channel"')
        < proactive.index('id="bip-data"')
        < proactive.index('id="bip-wait"')
        < proactive.index('id="act-bip-arm"')
        < proactive.index('id="act-bip-connect"')
        < proactive.index('id="act-bip-wipe"')
        < proactive.index('id="bip-run"')
    )
    # Every button is of the button kind: a submit would take the page elsewhere.
    for button in ("arm", "connect", "disconnect", "send", "receive", "wipe"):
        assert f'id="act-bip-{button}" type="button"' in page
    # The boxes hold a session's defaults, as the TUI's do; HOST and PORT are the session's to say.
    for box, value in (("buffer", "512"), ("channel", "1"), ("rx-len", "255"), ("wait", "10")):
        assert f'id="bip-{box}" type="text" value="{value}"' in page
    assert 'id="bip-host" type="text" placeholder=' in page
    assert 'id="bip-port" type="text" placeholder=' in page

    # A button a step, asking for it with what the boxes hold — the proactive box's hex among
    # them, for the step that arms it as it is; the wipe asks for the list alone.
    assert (
        "for (const step of BIP_STEPS) $(`act-bip-${step}`).onclick = () => runBip(step);" in script
    )
    assert 'const options = { box: $("proactive-input").value };' in script
    assert 'const BIP_STEPS = ["arm", "connect", "disconnect", "send", "receive"];' in script
    squashed = "".join(script.split())
    assert '{action:"bip_run",step,options:bipOptions()}' in squashed
    assert '$("act-bip-wipe").onclick = () => command("bip_clear");' in script
    assert "initBipRun();" in script

    # A line of the list is an event; the list comes whole on a sync; the end of a click gives
    # the buttons back, and the channel opened fills the box for the steps that go down it.
    assert 'events.addEventListener("bip", ({ data }) => addBipEntry(JSON.parse(data)));' in script
    assert 'events.addEventListener("bip_cleared", () => renderBip([]));' in script
    assert "renderBip(bip);" in script
    assert "setBipRunning(entries.length > 0 && !entries.at(-1).done);" in script
    assert 'if (entry.channel) $("bip-channel").value = String(entry.channel);' in script
    # A click at a time: the buttons wait for the end of the one running.
    assert "async function runBip(step) {\n  if (bipRunning) return;" in script
    # A step's title to a line under an empty one, the rest of the step one column in under it.
    started = script[script.index("function appendBipLine(") :]
    assert (
        'if (entry.tone === "title" && body.children.length) body.append(el("div", "bip-gap"));'
        in started
    )
    assert 'const under = entry.tone === "title" ? "" : " ";' in started
    for tone in ("title", "hex", "ok", "warn", "err", "dim"):
        assert f".bip-{tone}" in style[style.index(".bip-title {") : style.index("/* ATR tab")]
    # A line is words as much as hex: it wraps where it is long.
    assert "white-space: pre-wrap;" in style[style.index("#bip-run-body {") :]


def test_web_page_lays_out_the_workspace_and_the_unified_status_bar() -> None:
    """Controls and APDU Flow share the workspace row with the Inspector embedded in APDU
    Flow's lower half; Controls cannot be hidden, APDU Flow is toggled with `o` and the
    Inspector only while APDU Flow is there; the two sides swap with `x`; and one STATUS
    panel is pinned above the footer, with no ATR of it — the ATR tab shows that one."""
    page, script, style = (
        _static_files()[name][0].decode() for name in ("index.html", "app.js", "style.css")
    )
    workspace = page[page.index('<main id="workspace">') : page.index("</main>")]
    # Controls, the vertical seam, then APDU Flow; the Inspector is inside APDU Flow, under
    # the table.
    assert (
        workspace.index('id="controls-panel"')
        < workspace.index('id="controls-split"')
        < workspace.index('id="apdu-panel"')
        < workspace.index('id="apdu-table-wrap"')
        < workspace.index('id="inspector-split"')
        < workspace.index('id="inspector-panel"')
    )
    assert 'class="ctrl-section-title">MODE<' in workspace  # the panes are laid out in groups
    assert 'class="ctrl-section-title">FALLBACK &amp; LINK<' in workspace
    for tab_id in ("bridge", "atr", "apdu", "proactive", "profile"):
        assert f'aria-controls="ctrl-pane-{tab_id}"' in workspace

    # Below the workspace: the event log, then one STATUS panel, then the footer with the keys.
    below = page[page.index("</main>") :]
    assert (
        below.index('id="event-panel"') < below.index('id="status-bar"') < below.index("<footer>")
    )
    status = page[page.index('id="status-bar"') : page.index("<footer>")]
    for cell in ("stat-ble", "stat-swsim", "stat-card", "stat-traffic"):
        assert f'id="{cell}"' in status
    assert "atr" not in status  # the ATR is the ATR tab's to show, not the status bar's
    assert "stat-card" not in page[: page.index('id="status-bar"')]  # no status left at the top

    # Controls is always there: nothing hides it, and no key is bound to that.
    assert "toggleControls" not in script
    assert "o: toggleApduFlow," in script
    assert "x: swapWorkspace," in script
    assert "i: toggleInspector," in script
    assert "e: toggleFiles," in script
    assert "P: toggleProactive," in script
    assert 'id="act-swap-layout"' in page
    assert 'id="act-toggle-apdu"' in page
    assert 'id="act-toggle-files"' in page
    assert 'id="act-toggle-proactive" type="button"' in page
    assert '$("act-swap-layout").onclick = () => swapWorkspace();' in script
    assert '$("act-toggle-apdu").onclick = () => toggleApduFlow();' in script
    assert '$("act-toggle-files").onclick = () => toggleFiles();' in script
    assert '$("act-toggle-proactive").onclick = () => toggleProactive();' in script

    # The Inspector may be shown or hidden only while APDU Flow is — the FILES tree and the
    # proactive commands under it too.
    def gated(code: str) -> bool:
        body = code[code.index("{") + 1 :]
        return body.lstrip().startswith("if (!apduFlowVisible()) return;")

    for toggle_name in ("toggleInspector", "toggleFiles", "toggleProactive"):
        toggle = script[script.index(f"function {toggle_name}()") :]
        assert gated(toggle)
    # Hiding APDU Flow takes its seam with it and gives Controls the whole row.
    assert '$("controls-split").classList.toggle("hidden", hidden);' in script
    assert '$("workspace").classList.toggle("no-apdu", hidden);' in script
    # The side column is either pane's: hidden with the pane hidden last, its seam with it —
    # and its own seam is between its panes only while both are there.
    assert '$("apdu-side").classList.toggle("hidden", hidden);' in script
    assert '$("files-split").classList.toggle("hidden", hidden);' in script
    assert '$("apdu-main").classList.toggle("no-files", hidden);' in script
    assert '$("side-split").classList.toggle("hidden", !files || !proactive);' in script
    assert "#apdu-side" in style
    assert "#workspace.no-apdu" in style
    assert "#workspace.swapped" in style

    # The whole ATR, in the ATR tab's own click-to-copy line, that scrolls sideways when it
    # is too long for the pane.
    assert 'id="atr-current"' in workspace
    assert 'class="ctrl-section-title">CURRENT ATR<' in workspace
    assert "current.textContent = atr;" in script  # every byte, not the first eight
    assert "overflow-x: auto" in style
    assert "#atr-current" in style
    assert "#status-grid" in style
    # A click on it — or Enter on it, as a button it is — copies the hex.
    assert '$("atr-current").onclick = copyCurrentAtr;' in script
    assert "navigator.clipboard.writeText(atr)" in script
    assert 'event.key === "Enter" || event.key === " "' in script


async def test_serve_web_runs_until_a_page_quits(tmp_path: Path) -> None:
    announced: list[str] = []
    ble: list[MockBleDevice] = []
    run = asyncio.create_task(
        serve_web(
            BridgeConfig(port=0, reconnect_interval=0.05, verbose=True),
            host="127.0.0.1",
            port=0,
            announce=announced.append,
            ble_factory=device_factory(ble),
        )
    )
    try:
        await wait_until(lambda: bool(announced))
        url = announced[0]

        async def on_the_page() -> dict[str, Any]:
            """What a page that opens now is brought up to date with."""
            [(name, sync)] = await asyncio.to_thread(_stream, url, lambda: None, 0)
            assert name == "sync"
            return sync

        async def bridge_is_running() -> bool:
            return any(log["message"] == _RUNNING for log in (await on_the_page())["logs"])

        async def traffic_is_on_the_page() -> bool:
            return int((await on_the_page())["state"]["stats"]["total"]) == 1

        # Until the link is set up, the bridge answers nothing; the runner says when it is.
        await _until(bridge_is_running)
        await ble[0].inject_packet(_DIRECT_GET_CHALLENGE)  # what the reader sends, as a raw blob
        await _until(traffic_is_on_the_page)

        sync = await on_the_page()
        assert [row["hdr_hex"] for row in sync["apdus"]] == ["00 84 00 00 02"]
        # With -v, the program's own logging is on the page as well.
        assert any(log["kind"] == "DEBUG" for log in sync["logs"])

        # The session can be saved from the page, and quitting there ends the run.
        status, _, body = await asyncio.to_thread(
            _post, url + "/api/command", {"action": "save_capture", "path": str(tmp_path / "s")}
        )
        assert (status, json.loads(body)) == (200, {"path": str(tmp_path / "s.pcapng")})
        assert _apdu_payloads(tmp_path / "s.pcapng") == [_GET_CHALLENGE]

        # A page that is open hears that the bridge stopped, before its stream ends.
        synced = asyncio.Event()
        loop = asyncio.get_running_loop()

        def page_is_up_to_date() -> None:
            loop.call_soon_threadsafe(synced.set)

        open_page = asyncio.create_task(
            asyncio.to_thread(_events_until_end, url, page_is_up_to_date)
        )
        await asyncio.wait_for(synced.wait(), timeout=5)

        status, _, _ = await asyncio.to_thread(_post, url + "/api/command", {"action": "quit"})
        assert status == 200
        assert await asyncio.wait_for(run, timeout=5) == 0
        assert (await asyncio.wait_for(open_page, timeout=5))[-1] == "stopped"
        assert not ble[0].is_connected
        # The page is gone with it.
        with pytest.raises(OSError, match=r"refused|10061"):
            await asyncio.to_thread(_request, "GET", url + "/api/state")
    finally:
        run.cancel()
        with contextlib.suppress(Exception, asyncio.CancelledError):
            await run


async def test_serve_web_stops_cleanly_when_interrupted() -> None:
    """Ctrl+C cancels the run; the link is closed and the page is gone all the same."""
    announced: list[str] = []
    ble: list[MockBleDevice] = []
    run = asyncio.create_task(
        serve_web(
            BridgeConfig(port=0, reconnect_interval=0.05),
            host="127.0.0.1",
            port=0,
            announce=announced.append,
            ble_factory=device_factory(ble),
        )
    )
    try:
        await wait_until(lambda: bool(announced))
        url = announced[0]
        await wait_until(lambda: bool(ble) and ble[0].is_connected)

        # What asyncio.run does on Ctrl+C: it cancels the tasks and waits for them to finish.
        run.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(run, timeout=5)
        assert not ble[0].is_connected
        with pytest.raises(OSError, match=r"refused|10061"):
            await asyncio.to_thread(_request, "GET", url + "/api/state")
    finally:
        run.cancel()
        with contextlib.suppress(Exception, asyncio.CancelledError):
            await run


async def test_serve_web_reports_a_port_it_cannot_bind_and_starts_nothing() -> None:
    announced: list[str] = []
    ble: list[MockBleDevice] = []
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen()
        code = await serve_web(
            BridgeConfig(port=0),
            host="127.0.0.1",
            port=taken.getsockname()[1],
            announce=announced.append,
            ble_factory=device_factory(ble),
        )
    assert (code, announced) == (1, [])
    assert ble[0].connects == 0


def test_web_is_a_front_end_of_its_own() -> None:
    parser = build_parser()
    args = parser.parse_args(["--web"])
    assert (args.web, args.tui, args.web_host, args.web_port) == (
        True,
        False,
        DEFAULT_WEB_HOST,
        DEFAULT_WEB_PORT,
    )
    assert DEFAULT_WEB_PORT == 27_374
    # The rest of the command line reads the same as without --web.
    args = parser.parse_args(["--web", "--web-port", "8080", "--set-direct"])
    assert (args.web_port, config_from_args(args).mode) == (8080, BridgeMode.DIRECT)
    assert parser.parse_args([]).web is False

    # The TUI and the web GUI are alternatives: one front end per run.
    with pytest.raises(SystemExit):
        parser.parse_args(["--tui", "--web"])


def test_web_state_and_page_decode_terminal_profile_in_inspector() -> None:
    """TERMINAL PROFILE exchanges carry their decoded bitmap on SSE; other commands do not."""
    state = WebState()
    page = state.subscribe()
    assert _event(page.get_nowait())[0] == "sync"

    select = apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "00A4000402",
        cmd_data="3F00",
        sw="9000",
        index=1,
    )
    tp_data = bytearray(14)
    tp_data[0] = 0x03  # b1 Profile download, b2 SMS-PP data download
    tp_data[12] = 0x42  # b2 GPRS bearer, b6-b8 2 channels
    tp_data[13] = 0x90  # b1-b5 16 chars down, b8 Screen Sizing Parameters
    tp = apdu_record(
        TrafficKind.PROXY,
        Peer.READER,
        Peer.SWSIM,
        "801000000E",
        cmd_data=tp_data.hex().upper(),
        sw="9000",
        index=2,
    )

    state.on_apdu(select)
    state.on_apdu(tp)

    _, select_msg = _event(page.get_nowait())
    assert "terminal_profile" not in select_msg
    # The select grew the card's tree too; the profile carries no bitmap of its own.
    name, files = _event(page.get_nowait())
    assert name == "files"
    assert files["entries"][0]["path"] == ["3F00"]

    _, tp_msg = _event(page.get_nowait())
    decoded = tp_msg["terminal_profile"]
    assert decoded["length"] == 14
    assert decoded["feature_count"] == 6
    assert decoded["rfu_count"] == 0
    assert [entry["byte"] for entry in decoded["bytes"]] == [1, 13, 14]
    assert decoded["bytes"][1]["items"][1] == {
        "bits": "b6-b8",
        "name": "Number of channels supported by terminal",
        "value": "2",
    }
    # The classes ride along, by letter in their order: Byte 13 is BIP, so class "e" — the
    # fifth — and nothing else.
    assert " ".join(c["name"] for c in decoded["classes"]) == (
        "a b c d e g h i j k l m n o q r s t u x z aa ac ad af ag ah ai al am"
    )
    assert [c["support"] for c in decoded["classes"]] == ["no"] * 4 + ["yes"] + ["no"] * 25

    # A page that opens later gets the decoded bitmap in its sync event as well.
    _, sync = _event(state.subscribe().get_nowait())
    assert "terminal_profile" not in sync["apdus"][0]
    assert sync["apdus"][1]["terminal_profile"] == decoded

    # The static page renders rec.terminal_profile with the matching stylesheet classes.
    script, style = (_static_files()[name][0].decode() for name in ("app.js", "style.css"))
    assert "renderTerminalProfile(rec.terminal_profile)" in script
    # Its line of classes goes through the ``line`` helper the way the status bar's does: the
    # pairs spread, not passed as one argument (which renders one garbled span).
    assert "section.append(line(...parts));" in script
    for cls in (
        ".tp-section",
        ".tp-byte-hdr",
        ".tp-item",
        ".tp-bits",
        ".tp-val",
        ".tp-rfu",
        ".tp-class.is-yes",
        ".tp-class.is-partial",
        ".tp-class.is-no",
    ):
        assert cls in style


def test_web_state_grows_the_files_tree_from_the_traffic() -> None:
    """The server parses the card's files out of the traffic — as the TUI does — and the
    page hears of each file an exchange touches, and of the whole tree on a sync."""
    state = WebState()
    page = state.subscribe()
    assert _event(page.get_nowait())[0] == "sync"

    def rec(
        hdr: str,
        index: int,
        *,
        cmd: str = "",
        resp: str = "",
        sw: str = "9000",
    ) -> ApduRecord:
        return apdu_record(
            TrafficKind.DIRECT,
            Peer.READER,
            Peer.CARD,
            hdr,
            cmd_data=cmd,
            resp_data=resp,
            sw=sw,
            index=index,
            sess_id=1,
        )

    # The reader's opening, and a read held back by a status word, finished by its
    # GET RESPONSE — the same session as the tracker's own tests walk through.
    state.on_apdu(rec("00A4000C02", 1, cmd="3F00", resp="6203820138"))
    state.on_apdu(rec("00A4000C02", 2, cmd="7F20"))
    state.on_apdu(rec("00A4000C02", 3, cmd="6F07", resp="6206820407870009"))
    state.on_apdu(rec("00B0000004", 4, sw="6110"))
    state.on_apdu(rec("00C0000004", 5, resp="08490620"))

    # What the page heard: a files event per exchange that touched a file.
    events = []
    while True:
        frame = _drain_page(page)
        if frame is None:
            break
        events.append(_event(frame))

    files_events = [data for name, data in events if name == "files"]
    assert len(files_events) == 5  # one per exchange; the GET RESPONSE finished the read

    by_path = {tuple(entry["path"]): entry for data in files_events for entry in data["entries"]}
    imsi = by_path[("3F00", "7F20", "6F07")]
    # pySim is not read in a test unless one reads it: the file is known by its id alone,
    # and nothing is read of its content.
    assert (imsi["label"], imsi["name"], imsi["found"]) == ("6F07", "", True)
    assert (imsi["desc"], imsi["kind"], imsi["name_source"]) == ("", "", "none")
    assert (imsi["structure"], imsi["sfi"], imsi["size"]) == ("bin", 7, 9)
    assert (imsi["select_index"], imsi["read_count"], imsi["write_count"]) == (3, 1, 0)
    (read,) = imsi["ops"]
    # The read's data is whole: what the GET RESPONSE brought is part of it.
    assert (read["index"], read["op"], read["mode"], read["offset_or_record"]) == (4, "R", "bin", 0)
    assert (read["data"], read["sw_desc"]) == ("08 49 06 20", "MORE DATA (16B)")
    assert (imsi["decoded"], imsi["content"], imsi["records"]) == (None, None, {})
    assert by_path[("3F00",)]["label"] == "3F00"

    # A page that opens now gets the whole tree in its sync, ready to nest.
    _, sync = _event(state.subscribe().get_nowait())
    paths = [tuple(entry["path"]) for entry in sync["files"]["entries"]]
    assert paths == [("3F00",), ("3F00", "7F20"), ("3F00", "7F20", "6F07")]

    # An exchange that is not the card's file system's business says nothing to the page.
    state.on_apdu(rec("0084000002", 6, resp="A264"))
    assert _event(page.get_nowait())[0] == "apdu"  # the row, and no files event after it

    # Clearing the traffic takes the tree with it, in the same word to the page.
    state.clear_records()
    assert _event(page.get_nowait()) == ("cleared", {"apdus": True, "log": False})
    _, sync = _event(state.subscribe().get_nowait())
    assert sync["files"]["entries"] == []


def _drain_page(page: queue.Queue[bytes]) -> bytes | None:
    """One frame the page has queued, or None when it has none."""
    with contextlib.suppress(queue.Empty):
        return page.get_nowait()
    return None


def _page_events(page: queue.Queue[bytes]) -> list[tuple[str, dict[str, Any]]]:
    """Every event the page has queued, oldest first."""
    events = []
    while (frame := _drain_page(page)) is not None:
        events.append(_event(frame))
    return events


def _file_exchange(hdr: str, index: int, *, cmd: str = "", resp: str = "") -> ApduRecord:
    """An exchange of the reader's on the card's files in one session, answered 90 00."""
    return apdu_record(
        TrafficKind.DIRECT,
        Peer.READER,
        Peer.CARD,
        hdr,
        cmd_data=cmd,
        resp_data=resp,
        sw="9000",
        index=index,
        sess_id=1,
    )


def _files_heard(
    events: list[tuple[str, dict[str, Any]]],
) -> dict[tuple[str, ...], dict[str, Any]]:
    """The files the page heard of in ``events``, by their paths, the latest word of each."""
    return {
        tuple(entry["path"]): entry
        for name, data in events
        if name == "files"
        for entry in data["entries"]
    }


def test_web_state_names_and_reads_the_files_once_the_specifications_are_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With the specifications in — pySim's, a stand-in's here — a page is told of every file
    again in one event: each named by where it sits, with what was read of its content beside
    its bytes.  A file the traffic reaches later comes so as it arrives."""
    monkeypatch.setattr(fileinfo, "_state", fileinfo._State())
    state = WebState()
    page = state.subscribe()
    assert _event(page.get_nowait())[0] == "sync"

    # The reader walks to the IMSI and reads it whole, while the specifications are not in.
    for index, (hdr, cmd, resp) in enumerate(
        [
            ("00A4000C02", "3F00", ""),
            ("00A4000C02", "7F20", ""),
            ("00A4000C02", "6F07", ""),
            ("00B0000009", "", "084906202143658709"),
        ],
        start=1,
    ):
        state.on_apdu(_file_exchange(hdr, index, cmd=cmd, resp=resp))
    heard = _files_heard(_page_events(page))
    assert sorted(heard) == [("3F00",), ("3F00", "7F20"), ("3F00", "7F20", "6F07")]
    assert heard[("3F00", "7F20", "6F07")]["label"] == "6F07"

    # They are in: one word to the page, the whole tree, every file with its name.
    fileinfo.install(fake_pysim.knowledge())
    state.files_renamed()
    [(name, whole)] = _page_events(page)
    assert name == "files"
    assert [tuple(entry["path"]) for entry in whole["entries"]] == [
        ("3F00",),
        ("3F00", "7F20"),
        ("3F00", "7F20", "6F07"),
    ]
    mf, df_gsm, imsi = whole["entries"]
    assert (mf["label"], mf["desc"], mf["kind"], mf["name_source"]) == (
        "3F00 MF",
        "Master File (directory root)",
        "master file",
        "path",
    )
    assert (df_gsm["label"], df_gsm["name"], df_gsm["kind"]) == (
        "7F20 DF.GSM",
        "DF.GSM",
        "dedicated file",
    )
    # A directory has no content to read.
    assert (mf["decoded"], mf["content"], mf["records"]) == (None, None, {})
    assert (imsi["label"], imsi["name"], imsi["desc"], imsi["kind"]) == (
        "6F07 EF.IMSI",
        "EF.IMSI",
        "IMSI",
        "transparent file",
    )
    # What was read of the content: a line to go with the bytes, and the fields under it.
    assert imsi["decoded"] == "IMSI 460-02-1234567890"
    assert imsi["content"] == {
        "status": "ok",
        "note": "",
        "summary": "IMSI 460-02-1234567890",
        "fields": [{"name": "imsi", "value": "460021234567890", "dim": False, "children": []}],
    }
    assert imsi["decoded_records"] == {}

    # The traffic goes on, and a file it reaches is named as it arrives.
    state.on_apdu(_file_exchange("00A4000C02", 5, cmd="6F46"))
    events = _page_events(page)
    assert [name for name, _ in events] == ["apdu", "files"]
    (spn,) = events[1][1]["entries"]
    assert (spn["path"], spn["label"], spn["content"]) == (
        ["3F00", "7F20", "6F46"],
        "6F46 EF.SPN",
        None,  # nothing has been read of it yet
    )

    # A record file: what was read of each record goes with its line, and a search is filed
    # as a search — with what it looked for, not as a record's content.
    for index, (hdr, cmd, resp) in enumerate(
        [
            ("00A4000C02", "3F00", ""),
            ("00A4000C02", "7F10", ""),
            ("00A4000C02", "5F3A", ""),
            ("00A4000C02", "4F3A", "62068204421F001E"),
            ("00B201041E", "", fake_pysim.number_record(b"alice", "13800138000").hex()),
            ("00A2010402", "FFFF", "01"),
        ],
        start=6,
    ):
        state.on_apdu(_file_exchange(hdr, index, cmd=cmd, resp=resp))
    adn = _files_heard(_page_events(page))[("3F00", "7F10", "5F3A", "4F3A")]
    assert (adn["label"], adn["kind"], adn["structure"], adn["size"]) == (
        "4F3A EF.ADN",
        "linear fixed file",
        "rec",
        30,
    )
    alice = fmt_hex(fake_pysim.number_record(b"alice", "13800138000"))
    assert [(op["op"], op["offset_or_record"], op["data"]) for op in adn["ops"]] == [
        ("R", 1, alice),
        ("S", 1, "FF FF"),
    ]
    assert (adn["decoded"], adn["decoded_records"]) == (None, {"1": "alice 13800138000"})
    assert list(adn["records"]) == ["1"]  # the search's answer is no record
    read = adn["records"]["1"]
    assert (read["status"], read["note"], read["summary"]) == ("ok", "", "alice 13800138000")
    assert read["fields"][:3] == [
        {"name": "alpha_id", "value": "alice", "dim": False, "children": []},
        {"name": "len_of_bcd", "value": 12, "dim": False, "children": []},
        {
            "name": "ton_npi",
            "value": None,
            "dim": False,
            "children": [
                {"name": "ext", "value": "on", "dim": False, "children": []},
                {"name": "type_of_number", "value": "unknown", "dim": False, "children": []},
                {"name": "numbering_plan_id", "value": "isdn_e164", "dim": False, "children": []},
            ],
        },
    ]

    # A page that opens now has it all in its sync: the names and the readings.
    _, sync = _event(state.subscribe().get_nowait())
    again = _files_heard([("files", sync["files"])])
    assert again[("3F00", "7F20", "6F07")] == imsi
    assert again[("3F00", "7F10", "5F3A", "4F3A")] == adn


def test_web_state_tells_each_exchange_which_file_it_was_on() -> None:
    """Every exchange that touched one of the card's files carries that file's path with it
    — the page's record links back to the FILES tree by it — and one on no file carries
    none.  A page that opens now hears it in its sync, with every exchange it is brought
    up to date on."""
    state = WebState()
    page = state.subscribe()
    assert _event(page.get_nowait())[0] == "sync"

    for index, (hdr, cmd, resp) in enumerate(
        [
            ("00A4000C02", "3F00", ""),
            ("00A4000C02", "7F20", ""),
            ("00A4000C02", "6F07", ""),
            ("00B0000009", "", "084906202143658709"),
        ],
        start=1,
    ):
        state.on_apdu(_file_exchange(hdr, index, cmd=cmd, resp=resp))

    heard = _page_events(page)
    assert [name for name, _ in heard] == ["apdu", "files"] * 4
    assert [data["file"] for name, data in heard if name == "apdu"] == [
        ["3F00"],
        ["3F00", "7F20"],
        ["3F00", "7F20", "6F07"],
        ["3F00", "7F20", "6F07"],
    ]

    # An exchange on no file carries none.
    state.on_apdu(_file_exchange("0084000004", 5, resp="AABBCCDD"))
    (name, data), *_ = _page_events(page)
    assert (name, "file" in data) == ("apdu", False)

    _, sync = _event(state.subscribe().get_nowait())
    assert [row.get("file") for row in sync["apdus"]] == [
        ["3F00"],
        ["3F00", "7F20"],
        ["3F00", "7F20", "6F07"],
        ["3F00", "7F20", "6F07"],
        None,
    ]


def test_web_state_files_each_fetch_by_the_command_it_delivered() -> None:
    """Every FETCH is heard by a page as the proactive command it delivered — the command, with
    how many FETCHes delivered it so far and the FETCH that came — and the FETCH's own record
    carries the command, for the page's link back to the pane; a FETCH that brought no command,
    or bytes that are none, is filed apart.  A page that opens now hears it all in its sync:
    each command, its count, and the newest of its FETCHes."""
    state = WebState()
    page = state.subscribe()
    assert _event(page.get_nowait())[0] == "sync"

    #: DISPLAY TEXT in the card's ``D0`` container; MORE TIME as the hijack arms it.
    display_text = "D0118103012100820202828D060448656C6C6F"
    more_time = "810301020082020282"
    session = [
        ("801000001E", {"cmd": "00" * 10}, None),  # TERMINAL PROFILE: no FETCH
        ("8012000017", {}, NO_COMMAND),  # the card had nothing to say
        ("8012000017", {"resp": display_text}, 0x21),
        ("801400000C", {"cmd": "810301210082028281030100"}, None),  # the reader's answer
        ("8012000017", {"resp": more_time}, 0x02),
        ("8012000017", {"resp": "D009" + more_time}, 0x02),
        ("8012000017", {"resp": "00FF01"}, UNREADABLE),  # bytes that are no command
    ]
    for index, (hdr, fields, _command) in enumerate(session, start=1):
        state.on_apdu(_file_exchange(hdr, index, **fields))

    heard = _page_events(page)
    # Each exchange is the page's row; after a FETCH's comes the command it delivered.
    assert [name for name, _ in heard] == [
        "apdu",
        "apdu",
        "proactive",
        "apdu",
        "proactive",
        "apdu",
        "apdu",
        "proactive",
        "apdu",
        "proactive",
        "apdu",
        "proactive",
    ]
    assert [data.get("command") for name, data in heard if name == "apdu"] == [
        None,
        NO_COMMAND,
        0x21,
        None,
        0x02,
        0x02,
        UNREADABLE,
    ]
    said = [data for name, data in heard if name == "proactive"]
    assert [
        (entry["type"], entry["name"], entry["count"], [ref["index"] for ref in entry["fetches"]])
        for entry in said
    ] == [
        (NO_COMMAND, "(no command)", 1, [2]),
        (0x21, "DISPLAY TEXT", 1, [3]),
        (0x02, "MORE TIME", 1, [5]),
        (0x02, "MORE TIME", 2, [6]),  # grown: the count of both, and only the FETCH that came
        (UNREADABLE, "(unreadable)", 1, [7]),
    ]

    # A FETCH is the exchange's own line, the command's bytes, and what pySim reads of them.
    (fetched,) = said[1]["fetches"]
    assert (fetched["index"], fetched["data"], fetched["sw_hex"]) == (
        3,
        fmt_hex(bytes.fromhex(display_text)),  # spaced, as the page shows hex
        "90 00",
    )
    assert (fetched["sw_desc"], fetched["sw_severity"], fetched["timestamp"] != "") == (
        "OK",
        "ok",
        True,
    )
    assert fetched["proactive"]["name"] == "DISPLAY TEXT"
    (nothing,) = said[0]["fetches"]
    assert (nothing["data"], nothing["proactive"]) == ("", None)
    (garbage,) = said[4]["fetches"]
    assert garbage["proactive"]["note"].startswith("pySim could not read it")

    # A page that opens now has every command whole in its sync, its FETCHes oldest first.
    _, sync = _event(state.subscribe().get_nowait())
    listed = [
        (entry["name"], entry["count"], [ref["index"] for ref in entry["fetches"]])
        for entry in sync["proactive"]["entries"]
    ]
    assert listed == [
        ("(no command)", 1, [2]),
        ("DISPLAY TEXT", 1, [3]),
        ("MORE TIME", 2, [5, 6]),
        ("(unreadable)", 1, [7]),
    ]
    assert [row.get("command") for row in sync["apdus"]] == [
        None,
        NO_COMMAND,
        0x21,
        None,
        0x02,
        0x02,
        UNREADABLE,
    ]

    # A command fetched more times than a page lists is still heard of FETCH by FETCH, and
    # brought up to date by its count and its newest FETCHes.
    first = len(session) + 1
    for index in range(first, first + LISTED_FETCHES + 5):
        state.on_apdu(_file_exchange("8012000017", index, resp=more_time))
    last_name, last = _page_events(page)[-1]
    assert (last_name, last["count"], [ref["index"] for ref in last["fetches"]]) == (
        "proactive",
        2 + LISTED_FETCHES + 5,
        [first + LISTED_FETCHES + 4],
    )
    _, sync = _event(state.subscribe().get_nowait())
    (more,) = [entry for entry in sync["proactive"]["entries"] if entry["type"] == 0x02]
    assert (more["count"], len(more["fetches"])) == (2 + LISTED_FETCHES + 5, LISTED_FETCHES)
    assert [ref["index"] for ref in (more["fetches"][0], more["fetches"][-1])] == [
        first + 5,
        first + LISTED_FETCHES + 4,
    ]

    # Clearing the flow takes the commands with it.
    state.clear_records()
    assert _event(page.get_nowait()) == ("cleared", {"apdus": True, "log": False})
    _, sync = _event(state.subscribe().get_nowait())
    assert sync["proactive"] == {"entries": []}


async def test_a_page_asks_for_an_exchange_own_decode_and_the_server_reads_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``/api/op`` answers with one exchange's own bytes and what the specifications read of
    them alone: the record as it was read, a slice of a transparent file from further in
    saying why it reads as nothing, a search carrying its pattern with no reading of it.
    What is not a file the traffic found, or not one of its exchanges, is said so."""
    monkeypatch.setattr(fileinfo, "_state", fileinfo._State())
    fileinfo.install(fake_pysim.knowledge())
    stack = _Stack()
    server = WebServer(stack.api)
    await stack.start()
    url = await asyncio.to_thread(server.start, "127.0.0.1", 0)
    try:
        alice = fake_pysim.number_record(b"alice", "13800138000").hex()
        for index, (hdr, cmd, resp) in enumerate(
            [
                ("00A4000C02", "3F00", ""),
                ("00A4000C02", "7F20", ""),
                ("00A4000C02", "6F07", ""),
                ("00B0040005", "", "1234567890"),  # a slice from further into the IMSI
                ("00A4000C02", "3F00", ""),
                ("00A4000C02", "7F10", ""),
                ("00A4000C02", "5F3A", ""),
                ("00A4000C02", "4F3A", "62068204421F001E"),
                ("00B201041E", "", alice),
                ("00A2010402", "FFFF", "01"),  # a search among the records
            ],
            start=1,
        ):
            stack.state.on_apdu(_file_exchange(hdr, index, cmd=cmd, resp=resp))

        async def op_of(path: str, index: str) -> tuple[int, dict[str, Any]]:
            status, _, body = await asyncio.to_thread(
                _request, "GET", f"{url}/api/op?path={quote(path)}&index={index}"
            )
            return status, json.loads(body)

        # The read of alice's record: its own bytes, its own line and fields — as the
        # file's merged reading says of that record, said of the exchange alone.
        status, detail = await op_of("3F00/7F10/5F3A/4F3A", "9")
        assert (status, detail["data"], detail["note"]) == (
            200,
            fmt_hex(fake_pysim.number_record(b"alice", "13800138000")),
            "",
        )
        assert detail["reading"]["summary"] == "alice 13800138000"
        assert detail["reading"]["fields"][0] == {
            "name": "alpha_id",
            "value": "alice",
            "dim": False,
            "children": [],
        }

        # The slice from further into the IMSI: its bytes, and why nothing is read of them.
        status, detail = await op_of("3F00/7F20/6F07", "4")
        assert (status, detail["data"], detail["reading"]) == (200, "12 34 56 78 90", None)
        assert detail["note"] == (
            "the layout runs from the file's first byte; this slice starts at off 0400"
        )

        # The search: its pattern is carried, and no reading is made of it.
        status, detail = await op_of("3F00/7F10/5F3A/4F3A", "10")
        assert (status, detail["data"], detail["reading"], detail["note"]) == (
            200,
            "FF FF",
            None,
            "",
        )

        # What is not there is said so, not thrown away: a file the traffic never found, an
        # exchange the file never saw, an index that is not a number.
        assert await op_of("3F00/DEAD", "9") == (404, {"error": "no such file"})
        assert await op_of("3F00/7F20/6F07", "99") == (
            404,
            {"error": "no such exchange on the file"},
        )
        bad, _ = await op_of("3F00/7F20/6F07", "nine")
        assert bad == 400
    finally:
        stack.state.close()
        server.stop()
        await stack.stop()


def test_web_page_lets_a_file_be_walked_listed_and_jumped_from() -> None:
    """The page nests the files the server parsed, lists the file under its selection in
    the inspector — newest exchange first, each going back to its row in the flow — and
    the tree is cleared with the flow, hidden with `e`, and sized by its splitter."""
    page, script, style = (
        _static_files()[name][0].decode() for name in ("index.html", "app.js", "style.css")
    )
    # The pane sits beside the flow's own column, in the flow's body.
    assert 'id="apdu-main"' in page
    assert 'id="apdu-left"' in page
    assert (
        page.index('id="inspector-panel"')
        < page.index('id="files-split"')
        < page.index('id="files-panel"')
    )
    assert 'class="panel-title">FILES<' in page
    assert 'id="files-body"' in page

    # The page hears the tree as it grows, and whole on a sync.
    assert 'events.addEventListener("files"' in script
    assert "for (const entry of files.entries) fileEntries.set" in script
    assert "renderFiles();" in script
    # A file clicked is the one listed, its exchanges newest first.  An exchange clicked
    # shows its own decode under the list, and its flow's number goes to its row — as the
    # file's select's own number does.
    assert "label.onclick = () => showFile(entry);" in script
    assert "row.onclick = () => toggleOpDetail(op);" in script
    assert "num.onclick = (event) => {" in script
    assert "jumpToFlow(op.index);" in script
    assert "jump.onclick = () => jumpToFlow(entry.select_index);" in script
    assert "for (const op of [...entry.ops].reverse()) ops.append(fileOpRow(op));" in script
    # The exchange's own decode: asked of the server by the file's path and the flow's
    # number, and kept only while it is the one picked.
    assert (
        'const query = `path=${encodeURIComponent(entry.path.join("/"))}&index=${op.index}`;'
        in (script)
    )
    assert "if (detail.reading) section.append(...fileReading(detail.reading, 0));" in script
    assert "opDetail = opDetail === op.index ? null : op.index;" in script
    # The record carries the file its exchange was on, as a link the other way: the tree
    # opens the folders above the file, selects it, and is scrolled to it.
    assert "ref.onclick = () => revealFile(entry);" in script
    assert "function revealFile(entry) {" in script
    assert "node.dataset.path = key;" in script
    assert 'filesCollapsed.delete(entry.path.slice(0, i).join("/"));' in script
    assert 'node.scrollIntoView({ block: "nearest" });' in script
    # A jump the table cannot make is said, not thrown away: as in the TUI.
    assert "showNotice(`Flow #${index} is not in the table (filtered out, or gone)`);" in script
    # The content is read again from what the exchanges carried, with holes for the rest.
    assert 'hexes.push("??");' in script
    assert "entry.decoded" in script
    assert "entry.decoded_records[String(number)]" in script
    # What the server read of the content by the file's specification goes with the bytes:
    # the fields under a DECODED heading of their own for a whole file, under its line for a
    # record — a container's fields under its name, a step in — and why a reading is not
    # whole where it is not.  A search is a search: its own colour, and not heard of as content.
    assert 'const verb = op.op === "R" ? "green" : op.op === "S" ? "cyan" : "warn";' in script
    assert 'if (op.op === "S" || op.sw_severity === "err" || !op.data) continue;' in script
    assert "if (read) section.append(...fileReading(read, 1));" in script
    assert "if (entry.content) section.append(...fileReading(entry.content, 0));" in script
    assert 'if (depth === 0) nodes.push(el("div", "label", "DECODED"));' in script
    assert "nodes.push(fileFields(reading.fields, depth));" in script
    assert 'const box = el("div", "file-fields");' in script
    assert "row.style.paddingLeft = `${depth * 14}px`;" in script
    assert "if (field.children.length) box.append(fileFields(field.children, depth + 1));" in (
        script
    )
    assert 'return el("div", `file-note${tone}`, `(${reading.note})`);' in script
    for cls in (".file-fields", ".file-note", ".file-note.err", ".cyan"):
        assert cls in style
    # The picked exchange's own decode under the list, and the flow's numbers as links.
    for cls in (".file-op-num", ".file-op-detail", ".file-ref"):
        assert cls in style
    # What the specifications say of a file goes under its title; and a page hearing of the
    # files again — their names have come, or the file's reads have grown — lists the file
    # it was listing as it now stands.
    assert "if (entry.desc) {" in script
    assert (
        'body.append(line(["dim", `${entry.kind ? `${entry.kind} · ` : ""}${entry.desc}`]));'
        in script
    )
    # ...but not while the inspector lists a command: that is a face of its own.
    assert (
        'if (filesSelected && inspectorFace !== "command") '
        "showFile(fileEntries.get(filesSelected));" in script
    )
    assert 'entries.some((entry) => entry.path.join("/") === filesSelected)' in script
    # Clearing the flow takes the tree with it.
    assert "fileEntries.clear();" in script
    # The stylesheet lays the tree beside the flow, and hides it with its splitter.
    assert "grid-template-columns: minmax(0, 1fr) 8px var(--files-width, 260px)" in style
    assert "#apdu-main.no-files" in style
    assert "#files-panel" in style
    assert ".file-label.selected" in style
    assert ".file-op" in style


def test_web_page_lets_the_commands_the_fetches_delivered_be_listed_and_jumped_from() -> None:
    """The page files the FETCHes by the proactive command each delivered, in a pane under the
    FILES tree of the same column, as the TUI's does: a row a command with how many FETCHes
    delivered it; the command clicked is listed in the inspector — newest FETCH first, each
    going back to its row in the flow, its own bytes and decode under the list when picked —
    and the pane is cleared with the flow, hidden with `Shift+P`, and sized by its splitter."""
    page, script, style = (
        _static_files()[name][0].decode() for name in ("index.html", "app.js", "style.css")
    )
    # The pane sits under the FILES tree, in the side column beside the flow's own column.
    assert (
        page.index('id="files-split"')
        < page.index('id="apdu-side"')
        < page.index('id="files-panel"')
        < page.index('id="side-split"')
        < page.index('id="proactive-panel"')
    )
    assert 'class="panel-title">PROACTIVE CMDS<' in page
    assert 'id="proactive-body"' in page
    assert "<kbd>Shift+P</kbd> Proactive" in page

    # The page hears each FETCH as it comes — under the command it came, with the count of all
    # the command's FETCHes and the one that came — and the commands whole on a sync, the
    # newest of each one's FETCHes with them, which the page keeps newest first.
    assert 'events.addEventListener("proactive", ({ data }) => {' in script
    assert "entry.count = heard.count;" in script
    assert "entry.fetches.unshift(...heard.fetches);" in script
    assert "entry.fetches.length = Math.min(entry.fetches.length, LISTED_FETCHES);" in script
    assert "for (const entry of proactive.entries) {" in script
    assert (
        "fetchEntries.set(String(entry.type), { ...entry, fetches: [...entry.fetches].reverse() });"
        in script
    )
    # A row is a command's name and its count; what brought no command is said dim, what
    # reads as none in red.
    assert 'const tone = entry.type === NO_COMMAND ? " quiet" : entry.type === UNREADABLE' in script
    assert 'label.append(el("span", "file-counts", ` · ${entry.count}×`));' in script
    # A command clicked is the one listed, its FETCHes newest first; a FETCH clicked shows its
    # own bytes and decode under the list, and its flow's number goes to its row.
    assert (
        "showCommand(entry);\n    renderProactive(); // the selection is the row's highlight"
        in script
    )
    assert "fetchDetail = fetchDetail === ref.index ? null : ref.index;" in script
    assert "jumpToFlow(ref.index);" in script
    assert (
        "for (const ref of entry.fetches) fetches.append(fetchRow(ref)); // newest first" in script
    )
    assert 'section.append(el("pre", "", hexDump(ref.data)));' in script
    assert 'if (ref.proactive) section.append(renderCat("PROACTIVE COMMAND", ref.proactive));' in (
        script
    )
    # Only the newest of a command's FETCHes are listed, and the listing says so.
    assert "if (entry.count > entry.fetches.length) {" in script
    assert "`the newest ${entry.fetches.length} of them are listed`" in script
    # The record carries the command its FETCH delivered, as a link the other way: the pane
    # selects the command, and is scrolled to it.  A FETCH that brought no command has none.
    assert "if (rec.command !== undefined && rec.command !== NO_COMMAND) {" in script
    assert "ref.onclick = () => revealCommand(entry);" in script
    assert "function revealCommand(entry) {" in script
    assert "node.dataset.type = key;" in script
    # The inspector shows one of three — a record, a file, or a command — and a sync, or a
    # page hearing of the files again, relists what it was listing only while it lists it.
    assert 'let inspectorFace = "record";' in script
    assert (
        'if (proactiveSelected && inspectorFace === "command") showCommand('
        "fetchEntries.get(proactiveSelected));" in script
    )
    # Clearing the flow takes the commands with it.
    assert "fetchEntries.clear();" in script
    # The stylesheet lays the pane under the tree, a share of the column's height; alone in the
    # column — the tree hidden — it fills it.
    assert "#apdu-side" in style
    assert "#proactive-panel" in style
    assert "#apdu-side.no-files #proactive-panel" in style
    assert ".file-label.quiet .file-name" in style


def test_web_page_organizes_controls_into_extensible_tabs() -> None:
    """The web controls split into five functional tabs and expose a tab registry so future
    sections plug in without rewriting the switcher; nothing else is pinned below them."""
    page, script, style = (
        _static_files()[name][0].decode() for name in ("index.html", "app.js", "style.css")
    )
    # The title, then the tablist, the panes; the panes are the panel's end.
    header_pos = page.index('id="ctrl-header"')
    tabs_pos = page.index('id="ctrl-tabs"')
    pages_pos = page.index('id="ctrl-pages"')
    assert header_pos < tabs_pos < pages_pos
    assert page.index("</main>") > pages_pos
    # No swap bar under the panes: the header's button and the `x` key are the swap's ways.
    assert "ctrl-swap" not in page
    # The capture state lives in the STATUS panel's traffic cell, not in the controls.
    assert "capture-status" not in page
    assert '$("act-save").disabled = s.capture_path !== null;' in script
    assert '["label", "  CAP "]' in script

    for tab_id in ("bridge", "atr", "apdu", "proactive", "profile"):
        assert f'id="ctrl-tab-{tab_id}"' in page
        assert f'aria-controls="ctrl-pane-{tab_id}"' in page
        assert f'id="ctrl-pane-{tab_id}"' in page
    assert 'id="tp-panel"' in page
    # Sync ATR sits inside #atr-form as a plain button so clicking it does not submit the form.
    assert 'id="act-atr" type="button"' in page
    assert "Tabs" in page

    # Extensible registration API, 1..9 shortcuts, `t` reveal, and stopping keeps tabs clickable.
    assert "function registerControlTab(" in script
    assert "window.swiccControls = {" in script
    assert "selectControlTabIndex" in script
    assert "t: focusAtr," in script
    assert "updateProfileControls" in script
    assert "profileTabBadge" in script
    assert "#controls-panel button:not(.ctrl-tab):not(.ctrl-view-btn)" in script
    for selector in (
        ".ctrl-header",
        ".ctrl-tabs",
        ".ctrl-tab",
        ".tab-badge",
        "#ctrl-pages",
        ".tp-bytemap",
        ".tp-cards",
        ".tp-classes",
        ".tp-class-chip.is-yes",
        ".tp-class-chip.is-partial",
        ".tp-class-chip.is-no",
    ):
        assert selector in style


async def test_web_state_tracks_latest_terminal_profile_for_controls_tab() -> None:
    """BridgeController + WebState push None before arrival and the latest decoded TERMINAL
    PROFILE (with highlights, raw byte map and count) whenever one arrives."""
    stack = _Stack()
    await stack.start()
    try:
        assert stack.state.state()["terminal_profile"] is None

        # First TERMINAL PROFILE arrives in DIRECT mode.
        tp1 = bytearray(15)
        tp1[0] = 0x0B
        tp1[6] = 0x20  # RFU
        tp1[12] = 0x62
        tp1[13] = 0x96
        tp1[14] = 0xD0
        cmd1 = bytes((0x80, 0x10, 0x00, 0x00, len(tp1))) + bytes(tp1)
        await stack.ble[0].inject_packet(
            bytes((0x01,)) + struct.pack(">H", len(cmd1)) + cmd1 + b"\x90\x00"
        )
        await wait_until(lambda: stack.state.state()["terminal_profile"] is not None)

        first = stack.state.state()["terminal_profile"]
        assert first["count"] == 1
        assert first["length"] == 15
        assert first["feature_count"] == 9
        assert first["rfu_count"] == 1
        assert first["kind"] == "DIRECT"
        assert first["sw_hex"] == "90 00"
        assert len(first["raw_bytes"]) == 15
        assert first["raw_bytes"][0] == "0B"
        assert any(h["label"] == "Display" and "22x80" in h["value"] for h in first["highlights"])
        by_byte = {entry["byte"]: entry for entry in first["bytes"]}
        assert by_byte[7]["rfu_mask"] == 0x20
        assert {c["name"]: c["support"] for c in first["classes"]}["e"] == "yes"

        # Non-TERMINAL-PROFILE traffic leaves the latest profile untouched.
        await stack.ble[0].inject_packet(_DIRECT_GET_CHALLENGE)
        await wait_until(lambda: stack.state.state()["stats"]["total"] == 2)
        assert stack.state.state()["terminal_profile"]["count"] == 1

        # Second TERMINAL PROFILE overwrites the first and increments count; sync carries it.
        tp2 = bytearray(36)
        tp2[2] = 0x01
        tp2[35] = 0x08
        cmd2 = bytes((0x80, 0x10, 0x00, 0x00, len(tp2))) + bytes(tp2)
        await stack.ble[0].inject_packet(
            bytes((0x01,)) + struct.pack(">H", len(cmd2)) + cmd2 + b"\x90\x00"
        )
        await wait_until(lambda: stack.state.state()["terminal_profile"]["count"] == 2)

        _, sync = _event(stack.state.subscribe().get_nowait())
        latest = sync["state"]["terminal_profile"]
        assert (latest["count"], latest["length"], latest["feature_count"]) == (2, 36, 2)
        assert any(h["label"] == "Tech" and "5G/NG-RAN" in h["value"] for h in latest["highlights"])
    finally:
        await stack.stop()


# -- Choosing a device out of the list ----------------------------------------------


#: Another device of ours, a test puts in range next to the mock one.
_OTHER = "AA:BB:CC:DD:EE:02"


def test_web_state_carries_the_devices_in_range_while_a_choice_is_wanted() -> None:
    """The page learns from the state alone that the list is up, and what is on it."""
    state = WebState()
    page = state.subscribe()
    assert _event(page.get_nowait())[0] == "sync"

    listed = (
        DiscoveredDevice("BadSIM-1337", MOCK_ADDRESS, -50, True),
        DiscoveredDevice("JBL Live", _OTHER, -71, False),
    )
    state.on_state(
        replace(
            BridgeSnapshot(),
            ble_state=BleLinkState.CHOOSING,
            ble_choosing=True,
            ble_devices=listed,
        )
    )
    name, data = _event(page.get_nowait())
    assert name == "state"
    assert (data["ble_state"], data["ble_choosing"]) == ("CHOOSING", True)
    # No device asked for yet, and nothing has gone wrong: there is nothing to say.
    assert (data["ble_device"], data["ble_address"], data["ble_error"]) == ("", "", "")
    assert data["ble_devices"] == [
        {"name": "BadSIM-1337", "address": MOCK_ADDRESS, "rssi": -50, "candidate": True},
        {"name": "JBL Live", "address": _OTHER, "rssi": -71, "candidate": False},
    ]

    # A page opened later is brought up to date with it, the list included.
    _, sync = _event(state.subscribe().get_nowait())
    assert sync["state"]["ble_devices"] == data["ble_devices"]
    assert sync["state"]["ble_choosing"] is True

    # Gone back to a device that is not heard: said with its address, and without the list.
    state.on_state(
        replace(
            BridgeSnapshot(),
            ble_state=BleLinkState.RECONNECTING,
            ble_device="BadSIM-1337",
            ble_address=MOCK_ADDRESS,
            ble_error=f"BLE device with address {MOCK_ADDRESS} not found",
        )
    )
    name, data = _event(page.get_nowait())
    assert (name, data["ble_choosing"], data["ble_devices"]) == ("state", False, [])
    assert (data["ble_device"], data["ble_address"]) == ("BadSIM-1337", MOCK_ADDRESS)
    assert data["ble_error"] == f"BLE device with address {MOCK_ADDRESS} not found"


async def test_web_api_lists_the_devices_and_links_to_the_one_chosen() -> None:
    """No device asked for: the page is given the list to choose from, and its choice is
    linked to."""
    stack = _Stack(device_name=None)
    try:
        stack.controller.start()
        ble, api, snapshot = stack.ble[0], stack.api, stack.controller.snapshot
        await wait_until(lambda: snapshot().ble_choosing)
        ble.discovery.see("Other reader", _OTHER, candidate=True)
        page = stack.state.subscribe()
        assert _event(page.get_nowait())[0] == "sync"

        # A rescan is a state like any other: the page hears of the list through it.
        await asyncio.to_thread(api.command, {"action": "rescan_devices"})
        name, data = _event(page.get_nowait())
        assert name == "state"
        assert (data["ble_state"], data["ble_choosing"], data["ble_device"]) == (
            "CHOOSING",
            True,
            "",
        )
        assert [(device["name"], device["candidate"]) for device in data["ble_devices"]] == [
            ("BadSIM-1337", True),
            ("Other reader", True),
        ]
        assert not ble.is_connected

        # With nothing to go back to, the list stays up when asked to go.
        await asyncio.to_thread(api.command, {"action": "hide_devices"})
        assert snapshot().ble_choosing

        # A choice is made by the device's address out of the list; one not in it is no choice.
        with pytest.raises(WebError) as unlisted:
            await asyncio.to_thread(
                api.command, {"action": "choose_device", "address": "AA:BB:CC:DD:EE:FF"}
            )
        assert (unlisted.value.status, unlisted.value.message) == (
            404,
            "No device at AA:BB:CC:DD:EE:FF is in the list; rescan",
        )
        await asyncio.to_thread(api.command, {"action": "choose_device", "address": _OTHER})
        await wait_until(lambda: ble.is_connected and not snapshot().ble_choosing)
        assert [device.address for device in ble.linked_to] == [_OTHER]
        assert "BLE device chosen: Other reader (AA:BB:CC:DD:EE:02)" in [
            record.message for record in stack.logs
        ]

        # A link that drops is gone back to without asking; the list stays down.
        ble.is_connected = False
        ble.on_disconnect()
        await wait_until(lambda: ble.connects == 2 and ble.is_connected)
        assert not snapshot().ble_choosing

        # On request it comes up over the link, scan and all, and goes when put away.
        await asyncio.to_thread(api.command, {"action": "show_devices"})
        await wait_until(lambda: snapshot().ble_choosing and ble.discovery.scanning)
        assert ble.is_connected
        await asyncio.to_thread(api.command, {"action": "hide_devices"})
        await wait_until(lambda: not snapshot().ble_choosing and not ble.discovery.scanning)
    finally:
        await stack.stop()


def test_web_page_lets_a_device_be_chosen_from_a_list() -> None:
    """The page has the dialog the devices in range are listed in, asks for it by button and by
    key, asks for a row's device by its address, and styles the rows and the status line."""
    page, script, style = (
        _static_files()[name][0].decode() for name in ("index.html", "app.js", "style.css")
    )
    start = page.index('<dialog id="device-dialog"')
    dialog = page[start : page.index("</dialog>", start)]
    for part in (
        'id="device-status"',
        'id="device-hint"',
        'id="device-list"',
        'id="device-rescan"',
        'id="device-close"',
        'id="device-offline"',
    ):
        assert part in dialog

    assert 'id="act-device" type="button"' in page
    assert "<kbd>d</kbd> Device" in page
    assert 'd: () => command("show_devices"),' in script
    assert '$("act-device").onclick = () => command("show_devices");' in script
    assert "renderDevices(state)" in script
    assert '{ action: "choose_device", address }' in script
    assert '$("device-rescan").onclick = () => command("rescan_devices");' in script
    assert '$("device-offline").onclick = () => command("go_offline");' in script
    # The list is up exactly while the bridge says so, never by the page's own leave.
    assert "if (!s.ble_choosing) {" in script
    assert "dialog.showModal();" in script
    # With nothing to go back to it has no way back, so it does not stand between `q` and
    # quitting, and its hint says so.
    assert "if (stopped || (dialogOpen() && !deviceListAlone())) return;" in script
    assert "const quits = action === KEYS.q && deviceListAlone();" in script
    assert "if (!action || (dialogOpen() && !quits) ||" in script
    assert '"Click a device to connect · ↑ ↓ move · Offline needs no device · q to quit"' in script
    assert '"Click a device to connect · ↑ ↓ move · Esc to go back"' in script
    for selector in (".device-dialog", "#device-list", ".device-row", ".device-row.candidate"):
        assert selector in style


def test_web_page_loads_a_saved_capture_by_button_and_key() -> None:
    """The page has the load dialog a capture is asked for in — beside Save in the
    toolbar, and under Ctrl+O — its path checked as it is typed, and the load asked
    for by the answer it gets."""
    page, script, _style = (
        _static_files()[name][0].decode() for name in ("index.html", "app.js", "style.css")
    )
    assert 'id="act-load" type="button"' in page
    assert (
        page.index('id="act-save"')
        < page.index('id="act-load"')
        < page.index('id="apdu-table-wrap"')
    )
    assert "<kbd>Ctrl+O</kbd> Load" in page

    start = page.index('<dialog id="load-dialog"')
    dialog = page[start : page.index("</dialog>", start)]
    for part in (
        'id="load-summary"',
        'id="load-path"',
        'id="load-status"',
        'id="load-confirm"',
        'id="load-cancel"',
    ):
        assert part in dialog

    # The dialog is opened by the button and by the key; a live recording is said why
    # not, as the save dialog is.  The path is checked as it is typed, against the
    # load's own endpoint, and the load asked for by the command it goes through.
    assert '$("act-load").onclick = () => openLoadDialog' in script
    assert 'key === "s"' in script
    assert 'key === "o"' in script
    assert "openLoadDialog" in script
    assert "Capture is recording to ${capture.path} — live traffic only" in script
    assert "/api/load/check?path=" in script
    assert 'action: "load_capture"' in script
    assert '$("load-confirm").onclick = confirm' in script
    # The Load button is dead while a `-o` capture streams, as Save is.
    assert '$("act-load").disabled = s.capture_path !== null;' in script


async def test_serve_web_comes_up_asking_for_a_device_when_none_is_named() -> None:
    """With no device asked for, a page that opens finds the devices in range listed, and the one
    chosen there is what gets linked to, and gone back to."""
    announced: list[str] = []
    ble: list[MockBleDevice] = []
    run = asyncio.create_task(
        serve_web(
            BridgeConfig(port=0, device_name=None, reconnect_interval=0.05),
            host="127.0.0.1",
            port=0,
            announce=announced.append,
            ble_factory=device_factory(ble),
        )
    )
    try:
        await wait_until(lambda: bool(announced))
        url = announced[0]

        async def page_state() -> dict[str, Any]:
            """What a page that opens now is brought up to date with."""
            [(name, sync)] = await asyncio.to_thread(_stream, url, lambda: None, 0)
            assert name == "sync"
            state: dict[str, Any] = sync["state"]
            return state

        # Nothing is linked to, and nothing is tried: the page has the list instead.
        async def list_is_up() -> bool:
            return bool((await page_state())["ble_choosing"])

        await _until(list_is_up)
        ble[0].discovery.see("Other reader", _OTHER, candidate=True)
        state = await page_state()
        assert not ble[0].is_connected
        assert (state["ble_state"], state["ble_device"]) == ("CHOOSING", "")
        assert [(device["name"], device["candidate"]) for device in state["ble_devices"]] == [
            ("BadSIM-1337", True),
            ("Other reader", True),
        ]

        # The choice is the device's address; that it was linked to comes back in the state.
        status, _, body = await asyncio.to_thread(
            _post, url + "/api/command", {"action": "choose_device", "address": _OTHER}
        )
        assert (status, body) == (200, b'{"ok": true}')

        async def linked_without_the_list() -> bool:
            state = await page_state()
            return state["ble_state"] == "CONNECTED" and not state["ble_choosing"]

        await _until(linked_without_the_list)
        assert [device.address for device in ble[0].linked_to] == [_OTHER]
        state = await page_state()
        assert (state["ble_device"], state["ble_address"]) == ("Other reader", _OTHER)

        # The link drops: gone back to at once, and the page is not asked anything.
        ble[0].is_connected = False
        ble[0].on_disconnect()
        await wait_until(lambda: ble[0].connects == 2 and ble[0].is_connected)
        state = await page_state()
        assert (state["ble_state"], state["ble_choosing"]) == ("CONNECTED", False)

        status, _, _ = await asyncio.to_thread(_post, url + "/api/command", {"action": "quit"})
        assert status == 200
        assert await asyncio.wait_for(run, timeout=5) == 0
    finally:
        run.cancel()
        with contextlib.suppress(Exception, asyncio.CancelledError):
            await run


async def test_serve_web_comes_up_offline_and_a_pages_ask_brings_the_devices() -> None:
    """Started offline (the CLI's default for ``--web``): a page that opens finds the
    main UI with no list up and nothing scanned for, and its ask brings the devices."""
    announced: list[str] = []
    ble: list[MockBleDevice] = []
    run = asyncio.create_task(
        serve_web(
            BridgeConfig(port=0, device_name=None, offline=True, reconnect_interval=0.05),
            host="127.0.0.1",
            port=0,
            announce=announced.append,
            ble_factory=device_factory(ble),
        )
    )
    try:
        await wait_until(lambda: bool(announced))
        url = announced[0]

        async def page_sync() -> dict[str, Any]:
            """What a page that opens now is brought up to date with."""
            [(name, sync)] = await asyncio.to_thread(_stream, url, lambda: None, 0)
            assert name == "sync"
            return sync

        sync = await page_sync()
        assert (sync["state"]["ble_state"], sync["state"]["ble_choosing"]) == ("OFFLINE", False)
        assert not ble[0].discovery.scanning
        assert not ble[0].linked_to
        assert any(
            log["message"] == "BLE offline — Device (d) lists the devices" for log in sync["logs"]
        )

        # A page asks for the devices: offline ends, and the list comes up with the scan.
        status, _, _ = await asyncio.to_thread(
            _post, url + "/api/command", {"action": "show_devices"}
        )
        assert status == 200

        async def list_is_up() -> bool:
            return bool((await page_sync())["state"]["ble_choosing"])

        await _until(list_is_up)
        assert ble[0].discovery.scanning

        status, _, _ = await asyncio.to_thread(_post, url + "/api/command", {"action": "quit"})
        assert status == 200
        assert await asyncio.wait_for(run, timeout=5) == 0
    finally:
        run.cancel()
        with contextlib.suppress(Exception, asyncio.CancelledError):
            await run


async def test_web_api_serves_the_settings_menu_commands() -> None:
    """The Settings menu's commands: the auto-sync ATR toggle, the proxy wait timeout,
    and the verbose logging toggle, each heard of by the state and the front end."""
    stack = _Stack()
    verbose_seen: list[bool] = []
    api = WebApi(stack.controller, stack.state, on_quit=stack._quit, on_verbose=verbose_seen.append)
    try:
        # Auto-sync ATR: on by default, the toggle turns it off and back on.
        assert stack.state.state()["sync_atr"] is True
        await asyncio.to_thread(api.command, {"action": "toggle_sync_atr"})
        assert (stack.controller.config.sync_atr, stack.state.state()["sync_atr"]) == (False, False)
        assert any("Auto-sync ATR on connect: OFF" in record.message for record in stack.logs)
        await asyncio.to_thread(api.command, {"action": "toggle_sync_atr"})
        assert stack.controller.config.sync_atr is True

        # The proxy wait timeout: taken in range, refused out of it, cleared by empty.
        assert stack.state.state()["timeout_ms"] is None
        await asyncio.to_thread(api.command, {"action": "set_timeout", "ms": "2500"})
        assert (stack.controller.config.timeout_ms, stack.state.state()["timeout_ms"]) == (
            2500,
            2500,
        )
        assert any("applied on BLE connect" in record.message for record in stack.logs)
        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(api.command, {"action": "set_timeout", "ms": "600"})
        assert refused.value.status == 400
        with pytest.raises(WebError) as refused:
            await asyncio.to_thread(api.command, {"action": "set_timeout", "ms": "soon"})
        assert refused.value.status == 400
        assert stack.controller.config.timeout_ms == 2500
        await asyncio.to_thread(api.command, {"action": "set_timeout", "ms": ""})
        assert (stack.controller.config.timeout_ms, stack.state.state()["timeout_ms"]) == (
            None,
            None,
        )  # type: ignore[comparison-overlap]

        # Verbose logging: the flag and the state say so, and the page's callback hears.
        await asyncio.to_thread(api.command, {"action": "set_verbose", "enabled": True})
        assert (
            stack.controller.config.verbose,
            stack.state.state()["verbose"],
            verbose_seen,
        ) == (True, True, [True])
        assert any("Verbose debug logging: ON" in record.message for record in stack.logs)
        with pytest.raises(WebError) as missing:
            await asyncio.to_thread(api.command, {"action": "set_verbose", "enabled": "yes"})
        assert (missing.value.status, missing.value.message) == (
            400,
            '"enabled" must be a boolean',
        )
        await asyncio.to_thread(api.command, {"action": "set_verbose", "enabled": False})
        assert verbose_seen == [True, False]
    finally:
        await stack.stop()


def test_web_page_has_the_menubar_and_the_dialogs_its_menus_open() -> None:
    """The menu bar sits under the header, built by the script from the menus the Help
    dialog lists, posting the commands the server's API takes."""
    page, script, style = (
        _static_files()[name][0].decode() for name in ("index.html", "app.js", "style.css")
    )
    assert page.index('id="menubar"') < page.index('<main id="workspace">')
    squashed = "".join(script.split())
    assert "constMENUS=[" in squashed
    assert "initMenubar();" in squashed
    # The dialogs the File and Settings menus open, and the keys dialog the Help menu fills.
    for dialog in ("timeout-dialog", "keys-dialog"):
        assert f'id="{dialog}"' in page
    assert "openKeysDialog()" in script
    # The commands no other control posts: the Settings menu's three.
    for action in ("toggle_sync_atr", "set_verbose", "set_timeout"):
        assert f'"{action}"' in script
    # The bar, its dropdowns and their checks are styled.
    for rule in ("#menubar", ".menu-btn", ".menu-item", ".menu-check", ".keys-groups"):
        assert rule in style
