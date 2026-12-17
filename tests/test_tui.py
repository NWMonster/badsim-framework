"""Tests for the Textual TUI: its widgets, the controller and the session capture."""

from __future__ import annotations

import asyncio
import contextlib
import html
import logging
import re
import socket
import struct
import textwrap
import time
from dataclasses import replace
from pathlib import Path, PurePath
from typing import Any

import pytest
from bleak.backends.device import BLEDevice
from rich.text import Text
from textual.app import ComposeResult
from textual.color import Color
from textual.containers import Horizontal, Vertical
from textual.pilot import Pilot
from textual.widget import Widget
from textual.widgets import (
    Button,
    ContentSwitcher,
    DataTable,
    Input,
    OptionList,
    RichLog,
    Select,
    Static,
)

import badsim_framework.fileinfo as fileinfo
import badsim_framework.tui.widgets.apdu_table as apdu_table
import badsim_framework.tui.widgets.controls as controls
import tests.fake_pysim as fake_pysim
from badsim_framework import bip
from badsim_framework.apdu import fmt_hex
from badsim_framework.apdu_fs import CardFileTracker
from badsim_framework.ccm_protocol import CcmFrame, CcmMode, CcmMsgType, CcmPaOp
from badsim_framework.config import BridgeConfig, BridgeMode
from badsim_framework.events import (
    ApduRecord,
    EventKind,
    FanOutSink,
    LogRecord,
    Peer,
    ResetRecord,
    Severity,
    TrafficKind,
)
from badsim_framework.pcapng import (
    GSMTAP_SIM_APDU,
    GSMTAP_TYPE_SIM,
    IF_PROXY,
    ApduPcapngWriter,
)
from badsim_framework.tui.app import (
    APDU_PANEL_MIN_WIDTH,
    APDU_TABLE_MIN_HEIGHT,
    CONTROLS_MIN_WIDTH,
    EVENT_LOG_MIN_HEIGHT,
    FILES_MIN_HEIGHT,
    INSPECTOR_MIN_HEIGHT,
    PROACTIVE_MIN_HEIGHT,
    WORKSPACE_MIN_HEIGHT,
    BridgeTuiApp,
)
from badsim_framework.tui.capture import SessionCapture, capture_path_from_text
from badsim_framework.tui.controller import BridgeController
from badsim_framework.tui.models import BridgeSnapshot, TrafficStats
from badsim_framework.tui.screens import (
    DevicePickerScreen,
    KeysScreen,
    LoadCaptureScreen,
    ProxyTimeoutScreen,
    QuitPromptScreen,
    SaveCaptureScreen,
    SwsimConfigScreen,
)
from badsim_framework.tui.sink import TuiSink
from badsim_framework.tui.widgets import (
    ApduFlowPanel,
    AtrScroller,
    BipRunner,
    ControlsPanel,
    ControlTab,
    EventLogPanel,
    FileTree,
    FileTreePanel,
    InspectorPanel,
    MenuBar,
    ProactivePanel,
    ProactiveTree,
    StatusBar,
    VimScroll,
)
from badsim_framework.tui.widgets.inspector import _FIELD_NAME_WIDTH
from badsim_framework.tui.widgets.menu_bar import EXTRA_KEYS, MENUS, MenuOverlay, MenuRow, MenuTitle
from tests.fakes import (
    MOCK_ADDRESS,
    MockBleDevice,
    apdu_record,
    device_factory,
    wait_until,
)
from tests.pcapng_reader import ParsedPacket, parse_pcapng

#: The reader's GET CHALLENGE relayed in DIRECT mode's ``dir + cmdLen`` framing.
_DIRECT_GET_CHALLENGE = bytes.fromhex("0100050084000002A2649000")
#: The reader's SELECT MF relayed the same way: command data, then SW only.
_DIRECT_SELECT_MF = bytes.fromhex("01000700A40004023F009000")
#: The APDUs as the capture holds them: header, data, response and status word.
_GET_CHALLENGE = bytes.fromhex("0084000002A2649000")
_SELECT_MF = bytes.fromhex("00A40004023F009000")


def test_tui_sink_turns_records_into_callbacks_and_numbers_the_apdus(
    tmp_path: Path,
) -> None:
    apdus: list[ApduRecord] = []
    logs: list[LogRecord] = []
    resets: list[ResetRecord] = []
    # Wired the way the controller wires it: every record reaches both.
    pcap_path = tmp_path / "tui_apdu.pcapng"
    capture = SessionCapture(pcap_path)
    sink = FanOutSink(
        TuiSink(on_apdu=apdus.append, on_log=logs.append, on_reset=resets.append), capture
    )

    sink.emit(LogRecord(EventKind.SYS, "hello"))
    reset = ResetRecord(2, 3_571_200, CcmMode.PROXY, b"\x3b\x9f\x96")
    sink.emit(reset)
    sink.emit(
        apdu_record(
            TrafficKind.PROXY,
            Peer.READER,
            Peer.SWSIM,
            "00A4040003",
            cmd_data="A00001",
            sw="6110",
            sess_id=2,
            seq=5,
            note="test",
        )
    )
    capture.close()

    assert len(apdus) == 1
    assert apdus[0].index == 1  # the table's key for the row
    assert apdus[0].cmd_name == "SELECT"
    assert apdus[0].sw_severity == "ok"
    assert resets == [reset]
    # A reset is both handed on as such and written to the event log.
    assert [record.message for record in logs] == ["hello", reset.summary]
    assert logs[1].kind is EventKind.RESET

    # The capture file holds the APDU exchange, and nothing of the rest.
    parsed = parse_pcapng(pcap_path.read_bytes())
    assert len(parsed.packets) == 1
    (pkt_apdu,) = parsed.packets
    assert pkt_apdu.interface_id == IF_PROXY
    assert (pkt_apdu.gsmtap_type, pkt_apdu.gsmtap_sub_type) == (GSMTAP_TYPE_SIM, GSMTAP_SIM_APDU)
    assert pkt_apdu.payload == bytes.fromhex("00A4040003A000016110")
    assert pkt_apdu.comment is not None
    assert "61 10 (MORE DATA (16B))" in pkt_apdu.comment
    assert "[test]" in pkt_apdu.comment


async def test_tui_app_flow_filtering_controls_and_clean_shutdown() -> None:
    created_ble: list[MockBleDevice] = []

    def _ble_factory(*args: Any, **kwargs: Any) -> MockBleDevice:
        client = MockBleDevice(*args, **kwargs)
        created_ble.append(client)
        return client

    cfg = BridgeConfig(port=0, reconnect_interval=0.05)
    app = BridgeTuiApp(cfg, ble_factory=_ble_factory)
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        assert len(created_ble) == 1
        ble = created_ble[0]
        assert ble.is_connected

        # Inject EVT_RESET so ATR / clock / session populate in StatusBar
        atr = b"\x3b\x9f\x96"
        reset_payload = struct.pack(">BIBB", 1, 3_571_200, int(CcmMode.PROXY), len(atr)) + atr
        await ble.inject_packet(CcmFrame(CcmMsgType.EVT_RESET, 1, reset_payload).to_bytes())

        # Inject a DIRECT packet and a CMD_HDR while no swSIM is connected (defaults to PASS)
        assert app.controller.bridge.fallback_passthrough is True
        await ble.inject_packet(_DIRECT_GET_CHALLENGE)
        cmd_hdr_payload = bytes((1,)) + bytes.fromhex("00A4040002")
        await ble.inject_packet(CcmFrame(CcmMsgType.CMD_HDR, 2, cmd_hdr_payload).to_bytes())
        await pilot.pause(0.05)

        assert any(f.msg_type == CcmMsgType.ACT_PASSTHROUGH and f.seq == 2 for f in ble.sent_frames)
        table = app.query_one("#apdu-table", DataTable)
        assert table.row_count == 2

        # Filter to DIRECT only
        await pilot.click("#filter-direct")
        await pilot.pause(0.02)
        assert table.row_count == 1

        # Filter back to ALL and test text search; it is searched once the typing pauses.
        await pilot.click("#filter-all")
        search = app.query_one("#apdu-search", Input)
        search.value = "SELECT"
        await pilot.pause(0.25)
        assert table.row_count == 1

        # Clear search
        search.value = ""
        await pilot.pause(0.25)
        assert table.row_count == 2

        # Test CARD_XFER submission via the APDU controls tab
        await pilot.click("#ctrl-tab-apdu")
        xfer_input = app.query_one("#xfer-input", Input)
        xfer_input.value = "00A40004023F00"
        await pilot.click("#act-xfer")
        await pilot.pause(0.05)
        assert table.row_count == 3

        # Switch back to the Bridge tab: Ping, Fallback toggle (True -> False), and DIRECT mode
        await pilot.click("#ctrl-tab-bridge")
        await pilot.click("#act-ping")
        await pilot.click("#act-fallback")
        await pilot.click("#mode-direct")
        await pilot.pause(0.05)
        assert app.controller.mode is BridgeMode.DIRECT
        assert app.controller.bridge.fallback_passthrough is False
        assert app.controller.bridge.passthrough_on_6f00 is False

        # Toggle Inspector (while APDU Flow is visible), APDU Flow, and Event Log.
        # Controls is always present and cannot be hidden.
        assert not hasattr(app, "action_toggle_controls")
        await pilot.press("i")
        assert app.query_one("#inspector-panel").has_class("-hidden")
        await pilot.press("i")
        assert not app.query_one("#inspector-panel").has_class("-hidden")

        await pilot.press("o")
        assert app.query_one("#apdu-panel").has_class("-hidden")
        assert not app.query_one("#controls-panel").has_class("-hidden")
        # Inspector cannot be toggled while APDU Flow is hidden.
        await pilot.press("i")
        assert not app.query_one("#inspector-panel").has_class("-hidden")
        await pilot.press("o")
        assert not app.query_one("#apdu-panel").has_class("-hidden")

        await pilot.press("l")
        assert app.query_one("#event-panel").has_class("-hidden")
        await pilot.press("l")
        assert not app.query_one("#event-panel").has_class("-hidden")

        # Clear records: the table and the counters go, the event log stays.
        await pilot.press("c")
        await pilot.pause(0.02)
        assert table.row_count == 0
        assert app.controller.snapshot().stats.total == 0
        assert app.query_one("#event-log", RichLog).lines

        # An APDU that no save has written keeps the session unsaved: quitting asks
        # about it; Esc keeps the app running.  A cleared session would not ask: only
        # APDUs can be saved, and there are none left to.
        await ble.inject_packet(_DIRECT_GET_CHALLENGE)
        await pilot.pause(0.05)
        await pilot.press("q")
        await pilot.pause(0.2)
        assert isinstance(app.screen, QuitPromptScreen)
        await pilot.press("escape")
        await pilot.pause(0.1)
        assert not isinstance(app.screen, QuitPromptScreen)
        assert created_ble[0].is_connected

        # Discard and quit while in DIRECT mode: the device is left in it.
        await pilot.press("q")
        await pilot.pause(0.2)
        await pilot.click("#quit-discard")
        await pilot.pause(0.1)

    sent_modes = [
        CcmMode(f.payload[0])
        for f in created_ble[0].sent_frames
        if f.msg_type == CcmMsgType.CTRL_MODE_SET
    ]
    # The device was followed in its own PROXY mode, switched to DIRECT, and left in it.
    assert sent_modes == [CcmMode.DIRECT]
    assert not created_ble[0].is_connected


async def test_tui_mode_chosen_before_the_link_is_up_is_applied_on_connect() -> None:
    """A mode chosen in the TUI is applied on connect, even where the device would be followed."""

    created_ble: list[MockBleDevice] = []

    class _NotFoundAtFirst(MockBleDevice):
        async def connect(self) -> None:
            if not self.connects:
                self.connects += 1
                raise RuntimeError("device not found")
            await super().connect()

    def _ble_factory(*args: Any, **kwargs: Any) -> MockBleDevice:
        client = _NotFoundAtFirst(*args, **kwargs)
        created_ble.append(client)
        return client

    app = BridgeTuiApp(BridgeConfig(port=0, reconnect_interval=30.0), ble_factory=_ble_factory)
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        await wait_until(lambda: bool(created_ble) and created_ble[0].connects == 1)
        assert not app.controller.is_ble_connected

        # Nothing was linked to yet, so the failed try put the devices in range up for a
        # choice.  The device asked for goes on being tried behind the list, which goes away
        # for that very reason.
        await wait_until(lambda: isinstance(app.screen, DevicePickerScreen))
        await pilot.press("escape")
        await pilot.pause(0.05)
        assert not isinstance(app.screen, DevicePickerScreen)

        # The device is in PROXY; following it would never make it DIRECT.
        await pilot.click("#mode-direct")
        await pilot.pause(0.05)
        assert app.controller.mode is BridgeMode.DIRECT
        assert not app.controller.is_ble_connected

        # Skip the back-off: on the link that follows, the device is told the chosen mode.
        await pilot.click("#act-reconn")
        await wait_until(lambda: created_ble[0].sent_modes() == [CcmMode.DIRECT])
        assert app.controller.is_ble_connected


def _static_text(widget: Static) -> str:
    visual = widget.render()
    return visual.plain if hasattr(visual, "plain") else str(visual)


def _exchange(index: int) -> ApduRecord:
    """An exchange as DIRECT mode reports them, numbered as the TUI numbers them."""
    return apdu_record(
        TrafficKind.DIRECT,
        Peer.READER,
        Peer.CARD,
        "00B0000004",
        resp_data="11223344",
        sw="9000",
        index=index,
    )


def _screenshot_lines(svg: str) -> list[str]:
    """The lines of an exported screenshot, top to bottom, each as its pieces read."""
    rows: dict[float, list[str]] = {}
    for y, text in re.findall(r'<text [^>]*\sy="([\d.]+)"[^>]*>(.*?)</text>', svg):
        rows.setdefault(float(y), []).append(html.unescape(text))
    return ["".join(pieces) for _, pieces in sorted(rows.items())]


def _log_text(app: BridgeTuiApp) -> str:
    """The event log's lines joined, as the panel wrote them."""
    strips = app.query_one("#event-log", RichLog).lines
    return "\n".join("".join(segment.text for segment in strip) for strip in strips)


async def test_tui_search_finds_hex_however_it_is_spaced() -> None:
    """``00A4`` finds the header shown as ``00 A4 …``, as ``00 a4`` does."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        ble = created_ble[0]
        await ble.inject_packet(_DIRECT_GET_CHALLENGE)
        cmd_hdr_payload = bytes((1,)) + bytes.fromhex("00A4040002")
        await ble.inject_packet(CcmFrame(CcmMsgType.CMD_HDR, 2, cmd_hdr_payload).to_bytes())
        await pilot.pause(0.05)
        table = app.query_one("#apdu-table", DataTable)
        assert table.row_count == 2

        search = app.query_one("#apdu-search", Input)
        # Typed as one word, the table is searched before the typing pauses.
        search.value = "00a4"
        await pilot.pause(0.02)
        assert table.row_count == 2
        await pilot.pause(0.25)
        assert table.row_count == 1

        for needle, rows in (("00 A4", 1), ("9000", 2), ("6A82", 0), ("get challenge", 1)):
            search.value = needle
            await pilot.pause(0.25)
            assert table.row_count == rows, needle


async def test_tui_following_the_newest_row_ends_when_the_cursor_leaves_it() -> None:
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        ble = created_ble[0]
        table = app.query_one("#apdu-table", DataTable)
        follow = app.query_one("#btn-follow", Button)

        async def traffic() -> None:
            """One more exchange, waited for until it is a row."""
            rows = table.row_count
            await ble.inject_packet(_DIRECT_GET_CHALLENGE)
            await wait_until(lambda: table.row_count == rows + 1)

        for _ in range(4):
            await traffic()
        assert follow.label == "Follow: ON"

        # Walking up with the keys stops the following: new rows leave the cursor alone.
        table.focus()
        await pilot.press("up", "up")
        await pilot.pause(0.05)
        assert follow.label == "Follow: OFF"
        reading = table.cursor_row
        assert reading == table.row_count - 3
        await traffic()
        assert table.cursor_row == reading

        # Back on the newest row (one further down than it was), the rows are followed again.
        for _ in range(3):
            await pilot.press("down")
        await pilot.pause(0.05)
        assert table.cursor_row == table.row_count - 1
        assert follow.label == "Follow: ON"
        await traffic()
        assert table.cursor_row == table.row_count - 1


async def test_tui_table_forgets_the_oldest_row_with_its_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The table has no more rows than there are records.  The oldest row goes with its
    record, and the exchange under the cursor stays under the cursor."""
    monkeypatch.setattr(apdu_table, "MAX_APDU_RECORDS", 6)
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        table = app.query_one("#apdu-table", DataTable)
        inspector = app.query_one("#inspector-body", Static)

        for index in range(1, 8):  # one more than the table keeps
            panel.add_record(_exchange(index))
        await pilot.pause(0.05)
        assert table.row_count == 6
        assert table.cursor_row == 5  # followed to the newest
        assert _static_text(inspector).startswith("#7 ")

        panel.toggle_auto_scroll()  # the cursor reads older rows from here on
        table.move_cursor(row=2, animate=False)  # exchange 4; the table holds 2 to 7
        await pilot.pause(0.05)
        assert _static_text(inspector).startswith("#4 ")

        # The rows above the cursor went up one: it went with them.
        panel.add_record(_exchange(8))
        await pilot.pause(0.05)
        assert table.row_count == 6
        assert table.cursor_row == 1
        assert _static_text(inspector).startswith("#4 ")

        # The exchange under the cursor is the one that went: the inspector hears which
        # one took its place.
        table.move_cursor(row=0, animate=False)
        await pilot.pause(0.05)
        assert _static_text(inspector).startswith("#3 ")
        panel.add_record(_exchange(9))
        await pilot.pause(0.05)
        assert table.cursor_row == 0
        assert _static_text(inspector).startswith("#4 ")


async def test_tui_filter_change_leaves_the_cursor_on_its_exchange() -> None:
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        table = app.query_one("#apdu-table", DataTable)
        inspector = app.query_one("#inspector-body", Static)
        for index in range(1, 6):
            to_card = index in (2, 5)
            panel.add_record(
                apdu_record(
                    TrafficKind.PASS if to_card else TrafficKind.PROXY,
                    Peer.READER,
                    Peer.REAL_CARD if to_card else Peer.SWSIM,
                    "00B0000004",
                    resp_data="11223344",
                    sw="9000",
                    index=index,
                )
            )
        panel.toggle_auto_scroll()  # the cursor reads older rows from here on
        table.move_cursor(row=4, animate=False)  # exchange 5
        await pilot.pause(0.05)
        assert _static_text(inspector).startswith("#5 ")

        # Only what went to the real card is shown: exchange 5 still is, so it stays
        # under the cursor, wherever the filter has put it.
        await pilot.click("#filter-pass")
        await pilot.pause(0.05)
        assert table.row_count == 2
        assert table.cursor_row == 1
        assert _static_text(inspector).startswith("#5 ")

        # Hidden by the filter, it is let go of: the first of what is shown takes its place.
        await pilot.click("#filter-proxy")
        await pilot.pause(0.05)
        assert table.cursor_row == 0
        assert _static_text(inspector).startswith("#1 ")


async def test_tui_card_xfer_keeps_what_is_not_a_command_and_says_what_is_wrong() -> None:
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        await pilot.click("#ctrl-tab-apdu")
        xfer = app.query_one("#xfer-input", Input)
        xfer.focus()

        # Not a command: it stays in the box, and what is wrong with it is said on screen.
        for bad in ("00 A4 00 0C 02 3F 0Z", "00A4"):
            xfer.value = bad
            await pilot.press("enter")
            await pilot.pause(0.05)
            assert xfer.value == bad
        assert [(notice.message, notice.severity) for notice in app._notifications] == [
            ("Invalid hex APDU: '00 A4 00 0C 02 3F 0Z'", "error"),
            ("APDU must be at least 5 bytes (got 2)", "error"),
        ]

        # A command: it goes, and the box is left empty for the next one.
        xfer.value = "00 A4 00 0C 02 3F 00"
        await pilot.press("enter")
        await pilot.pause(0.1)
        assert xfer.value == ""
        assert CcmMsgType.CARD_XFER in created_ble[0].sent_types()


async def test_tui_card_xfer_stays_in_the_box_while_the_device_is_out_of_reach() -> None:
    class _NeverFound(MockBleDevice):
        async def connect(self) -> None:
            raise RuntimeError("device not found")

    app = BridgeTuiApp(BridgeConfig(port=0, reconnect_interval=30.0), ble_factory=_NeverFound)
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        # Nothing was linked to yet, so the failed try put the list of devices up; a device
        # was asked for, so it goes on being tried once the list is put away.
        await wait_until(lambda: isinstance(app.screen, DevicePickerScreen))
        await pilot.press("escape")
        await pilot.pause(0.05)
        await pilot.click("#ctrl-tab-apdu")
        xfer = app.query_one("#xfer-input", Input)
        xfer.focus()
        xfer.value = "00A4000C023F00"
        await pilot.press("enter")
        await pilot.pause(0.1)
        # To be sent again once the link is up; the screen says why it was not.
        assert xfer.value == "00A4000C023F00"
        assert [(notice.message, notice.severity) for notice in app._notifications] == [
            ("BLE not connected — cannot send CARD_XFER", "warning")
        ]


#: A custom ATR, as ``--atr`` or the ATR box gives one.
_ATR = bytes.fromhex("3BDF9680")


async def test_tui_atr_box_sets_the_atr_the_device_presents() -> None:
    """The box shows the custom ATR in effect; what is typed in it takes that place."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05, custom_atr=_ATR),
        ble_factory=_ble_client_factory(created_ble),
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: len(created_ble[0].sent_atrs()) == 1)
        ble = created_ble[0]
        atr_box = app.query_one("#atr-input", Input)

        # Asked for on the command line, it is the device's once the link is up, with no
        # swSIM to read an ATR from; the box shows it.
        assert ble.sent_atrs() == [_ATR]
        assert atr_box.value == "3B DF 96 80"

        # Not an ATR: it stays in the box, and what is wrong with it is said on screen.
        await pilot.click("#ctrl-tab-atr")
        atr_box.focus()
        for bad in ("3B", "00 9F 96", "3B DF 9"):
            atr_box.value = bad
            await pilot.press("enter")
            await pilot.pause(0.05)
            assert atr_box.value == bad
        assert [(notice.message, notice.severity) for notice in app._notifications] == [
            ("Custom ATR must be empty or 2..33 bytes starting with 0x3B", "error"),
            ("Custom ATR must be empty or 2..33 bytes starting with 0x3B", "error"),
            ("Invalid hex ATR: '3B DF 9'", "error"),
        ]
        assert ble.sent_atrs() == [_ATR]

        # Another one goes to the device at once, however it is spaced, and the box comes
        # to show it the way the bridge spells it.
        atr_box.value = "3b:df:96:81"
        await pilot.press("enter")
        await wait_until(lambda: len(ble.sent_atrs()) == 2)
        assert app.controller.config.custom_atr == b"\x3b\xdf\x96\x81"
        assert ble.sent_atrs() == [_ATR, b"\x3b\xdf\x96\x81"]
        await pilot.pause(0.05)
        assert atr_box.value == "3B DF 96 81"

        # Left empty: the device is told to present an ATR of its own again.
        atr_box.value = ""
        await pilot.press("enter")
        await wait_until(lambda: len(ble.sent_atrs()) == 3)
        assert (ble.sent_atrs()[-1], app.controller.config.custom_atr) == (b"", b"")
        await pilot.pause(0.05)
        assert atr_box.value == ""


async def test_tui_sync_atr_needs_no_swsim_while_a_custom_atr_is_in_effect() -> None:
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05, custom_atr=_ATR),
        ble_factory=_ble_client_factory(created_ble),
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: len(created_ble[0].sent_atrs()) == 1)
        ble = created_ble[0]

        # `t` is the way into the ATR box, as `f` is into the search.  Left again, or `a`
        # would be typed there.
        await pilot.press("t")
        assert app.query_one("#atr-input", Input).has_focus
        await pilot.press("escape")
        assert not app.query_one("#atr-input", Input).has_focus

        # No swSIM is connected, and none is needed: the ATR in effect is pushed again.
        await pilot.press("a")
        await wait_until(lambda: len(ble.sent_atrs()) == 2)
        assert ble.sent_atrs() == [_ATR, _ATR]

        # With the custom ATR cleared, and no swSIM in its place, there is nothing to sync.
        app.query_one("#atr-input", Input).value = ""
        await pilot.press("t")
        await pilot.press("enter")
        await wait_until(lambda: len(ble.sent_atrs()) == 3)
        assert ble.sent_atrs()[-1] == b""
        await pilot.press("escape")
        await pilot.press("a")
        await pilot.pause(0.05)
        assert len(ble.sent_atrs()) == 3


async def test_tui_status_bar_has_no_atr_and_the_controls_atr_tab_scrolls_and_copies() -> None:
    """The 2-row STATUS bar sits pinned above the Footer and holds no ATR; the Controls
    panel's ATR tab shows the card's ATR in its place, scrolls a long one sideways, and a
    plain click on it copies the hex."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(90, 30)) as pilot:
        await pilot.pause(0.05)
        status = app.query_one("#status-bar", StatusBar)
        log = app.query_one("#event-panel", EventLogPanel)
        workspace = app.query_one("#workspace")
        controls = app.query_one("#controls-panel", ControlsPanel)
        assert not status.query(AtrScroller)  # the ATR is the ATR tab's to show now

        # Pinned at the bottom: below workspace and event log, directly above the 1-row Footer.
        assert workspace.region.bottom < log.region.bottom <= status.region.y
        assert status.region.bottom == app.size.height - 1
        assert status.outer_size.height == 4

        await pilot.click("#ctrl-tab-atr")
        await pilot.pause(0.05)
        scroller = controls.query_one("#atr-current", AtrScroller)
        assert scroller.render().plain == "Waiting for reader reset (ATR)"

        long_atr = bytes((0x3B,)) + bytes(range(1, 33))  # max 33B ATR (98 hex chars)
        counted = TrafficStats(
            total=1234, proxy=1200, passthrough=30, direct=4, ok=1230, warn=3, err=1
        )
        snap = replace(
            app.controller.snapshot(),
            stats=counted,
            atr=long_atr,
            sess_id=1,
            clk_hz=3_571_200,
        )
        controls.update_snapshot(snap)
        await pilot.pause(0.05)

        rendered_screen = "\n".join(_screenshot_lines(app.export_screenshot()))
        rendered_screen = rendered_screen.replace("\xa0", " ")  # the export's blanks
        for token in ("BLE", "swSIM", "MODE", "APDUs", "PRX", "DIR", "ATR", "3B 01"):
            assert token in rendered_screen

        # All 33 bytes are kept (not the first 8), and the line scrolls sideways to fit.
        assert len(scroller.atr_text.split(" ")) == 33
        assert scroller.max_offset > 0
        assert scroller.offset_x == 0
        initial_line = scroller.render().plain
        assert initial_line.startswith("3B 01")
        assert initial_line.endswith("►")
        assert "◄" not in initial_line

        # Keyboard scrolling when focused reaches the middle and the tail byte ("20").
        scroller.focus()
        await pilot.press("right")
        assert scroller.offset_x > 0
        mid_line = scroller.render().plain
        assert mid_line.startswith("◄")
        assert mid_line.endswith("►")

        await pilot.press("end")
        assert scroller.offset_x == scroller.max_offset
        end_line = scroller.render().plain
        assert end_line.startswith("◄")
        assert end_line.endswith("1F 20")
        assert "►" not in end_line

        # The vim keys scroll it the same way: `l` goes right, `h` comes back.
        await pilot.press("home")
        await pilot.press("l")
        assert scroller.offset_x > 0
        await pilot.press("h")
        assert scroller.offset_x == 0
        await pilot.press("end")  # back at the tail, where the checks below start

        # Updating counters with the same ATR preserves the user's horizontal scroll offset.
        saved_offset = scroller.offset_x
        controls.update_snapshot(replace(snap, stats=TrafficStats(total=1235, proxy=1201, ok=1231)))
        await pilot.pause(0.02)
        assert scroller.offset_x == saved_offset

        # Mouse drag pans the ATR horizontally; a new ATR resets offset back to 0.
        x, y = scroller.region.offset
        await pilot.mouse_down("#atr-current", offset=(4, 0))
        await pilot.hover(offset=(x + 10, y))
        await pilot.mouse_up(offset=(x + 10, y))
        await pilot.pause(0.05)
        assert scroller.offset_x < saved_offset

        controls.update_snapshot(replace(snap, atr=bytes.fromhex("3B9F96")))
        await pilot.pause(0.02)
        assert scroller.offset_x == 0
        assert scroller.max_offset == 0
        assert scroller.render().plain == "3B 9F 96"

        # A plain click on the value — a drag or an arrow it is not — copies the hex.
        await pilot.click("#atr-current")
        await pilot.pause(0.05)
        assert app.clipboard == "3B 9F 96"


def _edge_cell(edge: str, region_width: int, region_height: int) -> tuple[int, int]:
    """The panel's own cell at the middle of its ``edge`` border."""
    middle = {"left": (0, region_height // 2), "right": (region_width - 1, region_height // 2)}
    ends = {"top": (region_width // 2, 0), "bottom": (region_width // 2, region_height - 1)}
    return (middle | ends)[edge]


async def _drag(pilot: Pilot[None], selector: str, edge: str, *moves: int) -> None:
    """Press the mouse on a panel's border ``edge``, drag it by each of ``moves`` cells, let go."""
    panel = pilot.app.query_one(selector)
    region = panel.region
    start = _edge_cell(edge, region.width, region.height)
    origin = (region.x + start[0], region.y + start[1])
    along_x = edge in ("left", "right")

    def at(move: int) -> tuple[int, int]:
        """The screen cell ``move`` cells along from the pressed border."""
        return (origin[0] + move, origin[1]) if along_x else (origin[0], origin[1] + move)

    assert await pilot.mouse_down(selector, offset=start)  # the press lands on the border
    for move in moves:
        await pilot.hover(offset=at(move))
        await pilot.pause(0.05)
    await pilot.mouse_up(offset=at(moves[-1]))
    await pilot.pause(0.05)


async def test_tui_border_between_controls_and_apdu_flow_resizes_hides_and_swaps() -> None:
    """Controls (default left) and APDU Flow (right) share one row, sized by dragging the
    border between them, swap sides with `x`, and Controls expands to full width when APDU
    Flow is hidden (`o`)."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        controls = app.query_one("#controls-panel", ControlsPanel)
        apdu = app.query_one("#apdu-panel", ApduFlowPanel)
        inspector = app.query_one("#inspector-panel", InspectorPanel)

        def widths() -> tuple[int, int]:
            return controls.outer_size.width, apdu.outer_size.width

        assert app.controls_on_left is True
        assert controls.region.y == apdu.region.y
        assert controls.outer_size.height == apdu.outer_size.height
        assert controls.region.right == apdu.region.x
        # 130 columns: the workspace keeps 128 beside its padding, 51 of them the controls'
        # (40% of the 128) and 77 the APDU Flow's.
        assert widths() == (51, 77)

        # Hovering the inner border lights it up; moving off puts the light out.
        border_cell = _edge_cell("right", controls.region.width, controls.region.height)
        await pilot.hover("#controls-panel", offset=border_cell)
        await pilot.pause(0.05)
        assert controls.has_class("-seam-hot")
        await pilot.hover("#apdu-table")
        await pilot.pause(0.05)
        assert not controls.has_class("-seam-hot")

        # Controls is on the left: dragging right (+5) grows Controls and shrinks APDU Flow.
        # The tab rows reflow as the width crosses their packing thresholds, remaking the
        # buttons, so the focus is held by its tab, not by one button object.
        focused = app.focused
        assert focused is not None
        assert focused.has_class("ctrl-tab-btn")
        focused_id = focused.id
        await _drag(pilot, "#controls-panel", "right", 5)
        assert widths() == (56, 72)
        await _drag(pilot, "#controls-panel", "right", -7)
        assert widths() == (49, 79)
        focused_again = app.focused
        assert focused_again is not None
        assert (focused_again.id, focused_again.has_class("ctrl-tab-btn")) == (
            focused_id,
            True,
        )

        # Capture holds until release; right mouse button does not drag.
        border_cell = _edge_cell("right", controls.region.width, controls.region.height)
        await pilot.mouse_down("#controls-panel", offset=border_cell)
        await pilot.hover(offset=(controls.region.x + border_cell[0] + 5, controls.region.y))
        await pilot.pause(0.05)
        assert (app.mouse_captured, controls.has_class("-seam-drag")) == (controls, True)
        await pilot.mouse_up(offset=(controls.region.x + border_cell[0] + 5, controls.region.y))
        await pilot.pause(0.05)
        assert (app.mouse_captured, controls.has_class("-seam-drag")) == (None, False)
        assert widths() == (54, 74)

        await pilot.mouse_down("#controls-panel", offset=border_cell, button=3)
        assert app.mouse_captured is None
        await pilot.mouse_up("#controls-panel", offset=border_cell)

        # Clamp at APDU_PANEL_MIN_WIDTH (dragging far right) and CONTROLS_MIN_WIDTH (far left).
        ctrl_w, apdu_w = widths()
        x = controls.region.right - 1
        await _drag(pilot, "#controls-panel", "right", app.size.width - 1 - x)
        assert widths() == (ctrl_w + apdu_w - APDU_PANEL_MIN_WIDTH, APDU_PANEL_MIN_WIDTH)
        x = controls.region.right - 1
        await _drag(pilot, "#controls-panel", "right", 1 - x)
        narrow = widths()
        assert narrow == (CONTROLS_MIN_WIDTH, ctrl_w + apdu_w - CONTROLS_MIN_WIDTH)

        # Hiding APDU Flow (`o`) hides it (and the embedded Inspector), expands Controls
        # to full width — the border cell it took comes with it — and makes `i` a no-op
        # until APDU Flow returns.
        await pilot.press("o")
        await pilot.pause(0.05)
        assert apdu.has_class("-hidden")
        assert not controls.has_class("-hidden")
        assert controls.outer_size.width == ctrl_w + apdu_w
        assert not inspector.has_class("-hidden")
        await pilot.press("i")
        assert not inspector.has_class("-hidden")  # gated while APDU Flow is hidden

        # Restoring APDU Flow (`o`) brings back the previous dragged Controls width.
        await pilot.press("o")
        await wait_until(lambda: widths() == narrow)

        # Swapping left/right (`x`) moves Controls to the right and flips the border over:
        # now Controls is on the right, and dragging its left border LEFT (-6) grows it.
        await pilot.press("x")
        await pilot.pause(0.05)
        assert app.controls_on_left is False
        assert apdu.region.right == controls.region.x
        await _drag(pilot, "#controls-panel", "left", -6)
        assert widths() == (CONTROLS_MIN_WIDTH + 6, narrow[1] - 6)

        # `x` again swaps Controls back to the left; it has no button now, the key is the way.
        await pilot.press("x")
        await pilot.pause(0.05)
        assert app.controls_on_left is True
        assert controls.region.right == apdu.region.x


async def test_tui_embedded_inspector_border_inside_apdu_flow_is_dragged_with_the_mouse() -> None:
    """Inspector sits in the lower half of the flow's own column and its top border is
    dragged vertically against the table, beside the FILES pane."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        left = app.query_one("#apdu-left")
        table = app.query_one("#apdu-table")
        inspector = app.query_one("#inspector-panel", InspectorPanel)

        assert inspector.parent is left
        assert table.region.bottom == inspector.region.y

        def heights() -> tuple[int, int]:
            return inspector.outer_size.height, table.outer_size.height

        insp_h, tbl_h = heights()
        assert abs(insp_h - tbl_h) <= 1  # lower half / upper half split

        # Dragged up (-3), Inspector grows and the table shrinks by the same 3 rows.
        await _drag(pilot, "#inspector-panel", "top", -3)
        assert heights() == (insp_h + 3, tbl_h - 3)

        # Clamps at APDU_TABLE_MIN_HEIGHT (far up) and INSPECTOR_MIN_HEIGHT (far down).
        total = insp_h + tbl_h
        y = inspector.region.y
        await _drag(pilot, "#inspector-panel", "top", -y)
        assert heights() == (total - APDU_TABLE_MIN_HEIGHT, APDU_TABLE_MIN_HEIGHT)
        y = inspector.region.y
        await _drag(pilot, "#inspector-panel", "top", app.size.height - 1 - y)
        short = (INSPECTOR_MIN_HEIGHT, total - INSPECTOR_MIN_HEIGHT)
        assert heights() == short

        # `i` hides Inspector while APDU Flow is visible, and restores exact height.
        await pilot.press("i")
        assert inspector.has_class("-hidden")
        await pilot.pause(0.05)
        assert table.outer_size.height == total
        await pilot.press("i")
        await wait_until(lambda: heights() == short)


def test_card_file_tracker_grows_the_card_and_files_the_reads_and_writes() -> None:
    """The traffic's SELECTs build the hierarchy; its reads and writes land on the file,
    named by what the SELECT's FCI said about it, and finished by its GET RESPONSEs."""
    tracker = CardFileTracker()

    def rec(
        hdr: str,
        index: int,
        *,
        cmd: str = "",
        resp: str = "",
        sw: str = "9000",
        sess: int = 1,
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
            sess_id=sess,
        )

    # The MF, its FCI saying it is a directory (USIM's 0x38; GSM's would be 0x1F).
    mf = tracker.apply(rec("00A4000C02", 1, cmd="3F00", resp="6203820138"))[-1]
    assert mf.path == (0x3F00,)
    assert mf.structure == "df"
    df_gsm = tracker.apply(rec("00A4000C02", 2, cmd="7F20"))[-1]  # no FCI: naming says
    assert df_gsm.path == (0x3F00, 0x7F20)
    # The IMSI: its FCI says transparent, nine bytes, short file id 7.
    imsi = tracker.apply(rec("00A4000C02", 3, cmd="6F07", resp="6206820407870009"))[-1]
    assert imsi.path == (0x3F00, 0x7F20, 0x6F07)
    assert (imsi.structure, imsi.sfi, imsi.size) == ("bin", 7, 9)
    # pySim is not read in a test unless one reads it: a file is then known by its id alone.
    assert [mf.label, df_gsm.label, imsi.label] == ["3F00", "7F20", "6F07"]

    # Read and write on the selected file, at offsets 0 and 4.
    assert tracker.apply(rec("00B0000009", 4, resp="084906200040046511")) == [imsi]
    assert tracker.apply(rec("00D6000402", 5, cmd="1122")) == [imsi]
    assert (imsi.read_count, imsi.write_count) == (1, 1)
    read, write = imsi.ops
    assert (read.index, read.op, read.mode, read.offset_or_record, read.length) == (
        4,
        "R",
        "bin",
        0,
        9,
    )
    assert (write.index, write.op, write.mode, write.offset_or_record, write.length) == (
        5,
        "W",
        "bin",
        4,
        2,
    )
    assert write.data == bytes.fromhex("1122")

    # By its short id: the file the FCI named, the offset in P2 beside it.
    assert tracker.apply(rec("00B0870404", 6)) == [imsi]
    assert (imsi.ops[-1].mode, imsi.ops[-1].offset_or_record) == ("bin", 4)
    # Le 0 asks for all 256 bytes.
    assert tracker.apply(rec("00B0870000", 7)) == [imsi]
    assert imsi.ops[-1].length == 256

    # Records: P2's 0x04 says the number is P1's; next and previous step from there.
    assert tracker.apply(rec("00B2010404", 8, resp="0102030405060708")) == [imsi]
    assert (imsi.ops[-1].mode, imsi.ops[-1].offset_or_record) == ("rec", 1)
    assert tracker.apply(rec("00B2000004", 9, resp="1111111111111111")) == [imsi]
    assert imsi.ops[-1].offset_or_record == 2
    assert tracker.apply(rec("00B2000104", 10, resp="2222222222222222")) == [imsi]
    assert imsi.ops[-1].offset_or_record == 1
    # By short id, in P2's upper bits beside the mode: the number in P1 still counts.
    assert tracker.apply(rec("00B2013C04", 11, resp="3333333333333333")) == [imsi]
    assert imsi.ops[-1].offset_or_record == 1
    # The content the records left: the last exchange on each record is what is known.
    assert imsi.known_records() == {
        1: bytes.fromhex("3333333333333333"),
        2: bytes.fromhex("1111111111111111"),
    }

    # A read answered with data held back: the GET RESPONSE that follows finishes it.
    assert tracker.apply(rec("00B0000004", 12, sw="6110")) == [imsi]
    assert imsi.ops[-1].data == b""
    tracker.apply(rec("00C0000010", 13, resp="AABBCCDD"))
    assert imsi.ops[-1].data == bytes.fromhex("AABBCCDD")

    # A select answered the same way: its FCI comes by the GET RESPONSE too.
    sms = tracker.apply(rec("00A4000C02", 14, cmd="6F3C", sw="6110"))[-1]
    assert sms.structure == ""  # nothing has said yet
    tracker.apply(rec("00C0000010", 15, resp="6206820442820014"))
    assert (sms.structure, sms.sfi, sms.size) == ("rec", 2, 20)

    # A select that failed, for an application: nothing is built for it.
    before = len(tracker.entries)
    assert tracker.apply(rec("00A4040408", 16, cmd="A0000000090002", sw="6A82")) == []
    assert len(tracker.entries) == before
    # A file the card does not have keeps its place in the tree, marked; current kept:
    # the read that follows works on the file selected last, the SMS.
    missed = tracker.apply(rec("00A4000C02", 17, cmd="6F99", sw="6A82"))[-1]
    assert (missed.path, missed.found) == ((0x3F00, 0x7F20, 0x6F99), False)
    assert tracker.apply(rec("00B0000004", 18)) == [sms]

    # A path select walks the tree again: the same files, none of them new.
    assert tracker.apply(rec("00A4080C04", 19, cmd="3F007F20")) == [df_gsm]

    # An application by its AID, at the top; its files select under it.
    usim = tracker.apply(rec("00A4040408", 20, cmd="A0000000871002"))[-1]
    assert usim.path == (bytes.fromhex("A0000000871002"),)
    assert usim.label == "AID A0000000871002"
    ef = tracker.apply(rec("00A4000C02", 21, cmd="6F07"))[-1]
    assert ef.path == (*usim.path, 0x6F07)
    assert ef.path_label == "AID:A0000000871002/6F07"

    # A new session is a reset card: nothing is selected until something is again.
    assert tracker.apply(rec("00B0000004", 22, sess=2)) == []
    iccid = tracker.apply(rec("00A4000C02", 23, sess=2, cmd="2FE2"))[-1]
    assert iccid.path == (0x2FE2,)
    assert tracker.apply(rec("00B000000A", 24, sess=2)) == [iccid]

    # The content the exchanges left: the read's bytes, the write's over them, and the
    # GET RESPONSE's read over those.
    known = imsi.known_bytes()
    assert [known[off] for off in range(9)] == [
        0xAA,
        0xBB,
        0xCC,
        0xDD,
        0x11,
        0x22,
        0x04,
        0x65,
        0x11,
    ]

    tracker.clear()
    assert not tracker.entries


async def test_tui_files_tree_grows_walks_and_jumps_the_flow() -> None:
    """The FILES tree grows out of the selects and reads/writes; the file under its cursor
    lists its exchanges in the inspector, a picked one shows its own decode under the
    list, and the flow's number a row starts with goes to the flow — as the record's FILE
    link comes back to the tree."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        table = app.query_one("#apdu-table", DataTable)
        tree = app.query_one("#file-tree", FileTree)
        files = app.query_one("#file-panel", FileTreePanel)
        follow = app.query_one("#btn-follow", Button)

        def feed(hdr: str, index: int, *, cmd: str = "", resp: str = "", sw: str = "9000") -> None:
            panel.add_record(
                apdu_record(
                    TrafficKind.DIRECT,
                    Peer.READER,
                    Peer.CARD,
                    hdr,
                    cmd_data=cmd,
                    resp_data=resp,
                    sw=sw,
                    index=index,
                )
            )

        # A session: the directories walked, and the IMSI read and rewritten.
        feed("00A4000C02", 1, cmd="3F00")
        feed("00A4000C02", 2, cmd="7F20")
        feed("00A4000C02", 3, cmd="6F07")
        feed("00B0000009", 4, resp="084906200040046511")
        feed("00D6000402", 5, cmd="1122")
        await pilot.pause(0.05)

        # The tree says what the traffic did: the files, and the counts on the IMSI.  pySim
        # is not read in a test unless one reads it: the files are known by their ids alone.
        mf = tree.root.children[0]
        df_gsm = mf.children[0]
        imsi = df_gsm.children[0]
        assert mf.data is not None
        assert mf.data.label == "3F00"
        assert df_gsm.data is not None
        assert df_gsm.data.label == "7F20"
        assert imsi.data is not None
        assert imsi.data.label == "6F07"
        assert str(imsi.label) == "6F07 · 1R 1W"

        # The files sit at the top of the pane: no root line above them.  A file with
        # nothing under it wears no marker to open it with; a directory does.
        assert tree.get_node_at_line(0) is mf
        assert df_gsm.allow_expand is True
        assert imsi.allow_expand is False

        # The side column — the FILES pane above, PROACTIVE CMDS below it — trades width with
        # the flow's own column, dragged by its left border; the FILES pane fills its width.
        side = app.query_one("#apdu-side")
        assert files.outer_size.width == side.outer_size.width - 1  # less the seam itself
        assert side.outer_size.width == 24
        left = app.query_one("#apdu-left")
        before_left = left.outer_size.width
        await _drag(pilot, "#apdu-side", "left", 5)
        assert side.outer_size.width == 19
        assert left.outer_size.width == before_left + 5
        await _drag(pilot, "#apdu-side", "left", -5)
        assert side.outer_size.width == 24

        # `e` hides the FILES pane; while APDU Flow is away it does nothing.
        await pilot.press("e")
        assert files.has_class("-hidden")
        await pilot.press("e")
        assert not files.has_class("-hidden")
        await pilot.press("o")
        await pilot.press("e")
        assert not files.has_class("-hidden")  # gated while the flow is hidden
        await pilot.press("o")
        await pilot.pause(0.05)

        tree.focus()
        # `l` steps in: onto the directory, onto the file; on the file it goes nowhere.
        await pilot.press("l", "l", "l")
        assert tree.cursor_node is imsi
        await pilot.pause(0.05)
        # The inspector has come to list the file's exchanges, the newest first, and
        # below them the content the exchanges have left of the file so far.
        head = app.query_one("#inspector-file-head", Static)
        assert "6F07" in _static_text(head)
        assert "1 read · 1 write" in _static_text(head)
        ops = app.query_one("#inspector-file-ops", OptionList)
        assert ops.option_count == 2
        content = app.query_one("#inspector-file-content", Static)
        assert "08 49 06 20 11 22 04 65" in _static_text(content)
        assert "DECODED" not in _static_text(content)  # nothing is read of it without pySim

        # `h` steps back out: to the directory, which folds, then to its own parent.
        await pilot.press("h")
        assert tree.cursor_node is df_gsm
        assert df_gsm.is_expanded
        await pilot.press("h")
        assert tree.cursor_node is df_gsm
        assert df_gsm.is_collapsed
        await pilot.press("h")
        assert tree.cursor_node is mf

        # `l` opens a folded directory; `j` walks the rows, `k` comes back up one.
        await pilot.press("l")  # the MF's first child: the directory, still folded
        assert tree.cursor_node is df_gsm
        await pilot.press("l")  # `l` on a folded directory opens it
        assert df_gsm.is_expanded
        await pilot.press("j")
        assert tree.cursor_node is imsi
        await pilot.press("k")
        assert tree.cursor_node is df_gsm

        # At the top of the tree, `h` folds an open directory; from a folded top-level
        # one there is nowhere to step out to.
        tree.move_cursor(mf)
        await pilot.press("h")
        assert tree.cursor_node is mf
        assert mf.is_collapsed
        await pilot.press("h")
        assert tree.cursor_node is mf
        # Back down onto the file for the jumps below: the directories open again.
        await pilot.press("l", "j", "l")
        assert tree.cursor_node is imsi

        # Enter on the file goes to the exchange that selected it, in the flow: the
        # table's cursor on its row, the following of the newest rows off, the
        # inspector on the select itself.
        await pilot.press("enter")
        await pilot.pause(0.1)
        assert table.cursor_row == table.get_row_index("3")
        assert follow.label == "Follow: OFF"
        assert _static_text(app.query_one("#inspector-body", Static)).startswith("#3 ")

        # The record carries the file its exchange was on, as a link: clicked, the FILES
        # tree goes to that file again — a directory folded along the way opens to show
        # it, and the inspector lists the file's exchanges once more.  The write's row is
        # gone to off the tree, as a click on the row itself would go to it.
        tree.focus()
        await pilot.press("h")  # out to the directory above the file
        await pilot.press("h")  # folded: the file is out of sight
        assert df_gsm.is_collapsed
        panel.jump_to(5)
        await pilot.pause(0.1)
        body = app.query_one("#inspector-body", Static)
        assert _static_text(body).startswith("#5 ")
        assert "FILE 3F00/7F20/6F07" in _static_text(body)
        await pilot.click(body, offset=(8, 3))
        await pilot.pause(0.1)
        assert tree.cursor_node is imsi
        assert df_gsm.is_expanded
        assert ops.option_count == 2

        # Picking one of the file's exchanges shows that exchange's own decode under the
        # list — the top row is the newest one, the write — and picking it again puts it
        # away; the flow's cursor stays where it was.
        ops.focus()
        await pilot.press("enter")
        await pilot.pause(0.1)
        opview = app.query_one("#inspector-file-opview", Static)
        assert not opview.has_class("-hidden")
        assert "WROTE (2B)" in _static_text(opview)
        assert "0000  11 22" in _static_text(opview)
        assert table.cursor_row == table.get_row_index("5")
        await pilot.press("enter")
        await pilot.pause(0.1)
        assert opview.has_class("-hidden")

        # The flow's number a row starts with is a link: clicked, the flow's cursor goes
        # to that exchange — the read's row, the one below — and the inspector comes to
        # it.  (The list's own top row is empty above its options.)
        await pilot.click(ops, offset=(2, 2))
        await pilot.pause(0.1)
        assert table.cursor_row == table.get_row_index("4")
        assert _static_text(app.query_one("#inspector-body", Static)).startswith("#4 ")

        # Traffic that comes for the file under the tree's cursor shows as it comes:
        # the list and the content grow on the spot, and the picked exchange's decode
        # stayed with it through the jump and back.
        feed("00B0000404", 6, resp="00F0F1F2")
        await pilot.pause(0.1)
        assert ops.option_count == 3
        assert str(imsi.label) == "6F07 · 2R 1W"
        assert "00 F0 F1 F2" in _static_text(content)
        assert not opview.has_class("-hidden")

        # A directory the user has folded stays folded when a new file arrives under it.
        tree.focus()
        await pilot.press("h")  # out to the directory, from the file the cursor is on
        assert tree.cursor_node is df_gsm
        await pilot.press("h")  # `h` on it folds it
        assert df_gsm.is_collapsed
        feed("00A4000C02", 7, cmd="6F3C")
        await pilot.pause(0.05)
        assert df_gsm.is_collapsed  # the SMS that arrived did not open it again
        await pilot.press("l")  # opened by hand: the SMS is under the IMSI
        assert df_gsm.is_expanded
        assert [child.data.label for child in df_gsm.children if child.data is not None] == [
            "6F07",
            "6F3C",
        ]

        # A probe for an application the card does not have: nothing comes of it.
        before = len(tree.root.children)
        feed("00A4040408", 8, cmd="A0000000090002", sw="6A82")
        await pilot.pause(0.05)
        assert len(tree.root.children) == before

        # The application the card does have: at the top, its AID whole.
        feed("00A4040408", 9, cmd="A0000000871002")
        await pilot.pause(0.05)
        app_node = tree.root.children[-1]
        assert app_node.data is not None
        assert str(app_node.label) == "AID A0000000871002"

        # An exchange the filter has put away, or one that never was: nowhere to go.
        panel.set_kind_filter("PASS")
        assert panel.jump_to(4) is False
        assert panel.jump_to(99) is False
        panel.set_kind_filter("ALL")
        await pilot.pause(0.05)

        # `c` clears the flow: the table and the tree go together, the inspector resets.
        await pilot.press("c")
        await pilot.pause(0.05)
        assert table.row_count == 0
        assert not tree.root.children
        assert _static_text(app.query_one("#inspector-body", Static)).startswith("No APDU selected")


@pytest.fixture
def specs(monkeypatch: pytest.MonkeyPatch) -> None:
    """No specifications in, and this test's own to put in: as it is with pySim not read."""
    monkeypatch.setattr(fileinfo, "_state", fileinfo._State())


def _feed_file_exchange(
    panel: ApduFlowPanel, hdr: str, index: int, *, cmd: str = "", resp: str = ""
) -> None:
    """An exchange of the reader's on the card's files into the APDU flow, answered 90 00."""
    panel.add_record(
        apdu_record(
            TrafficKind.DIRECT,
            Peer.READER,
            Peer.CARD,
            hdr,
            cmd_data=cmd,
            resp_data=resp,
            sw="9000",
            index=index,
        )
    )


@pytest.mark.usefixtures("specs")
async def test_tui_files_take_their_names_once_the_specifications_are_read() -> None:
    """The tree grows while pySim is still being read: every file says its name once the
    specifications are in, and the file being listed is spoken of again, its content read."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        tree = app.query_one("#file-tree", FileTree)
        head = app.query_one("#inspector-file-head", Static)
        content = app.query_one("#inspector-file-content", Static)

        _feed_file_exchange(panel, "00A4000C02", 1, cmd="3F00")
        _feed_file_exchange(panel, "00A4000C02", 2, cmd="7F20")
        _feed_file_exchange(panel, "00A4000C02", 3, cmd="6F07")
        _feed_file_exchange(panel, "00B0000009", 4, resp="084906202143658709")
        await pilot.pause(0.05)
        mf = tree.root.children[0]
        df_gsm = mf.children[0]
        imsi = df_gsm.children[0]
        assert [str(node.label) for node in (mf, df_gsm, imsi)] == [
            "3F00",
            "7F20",
            "6F07 · 1R",
        ]
        tree.move_cursor(imsi)
        await pilot.pause(0.05)
        assert "DECODED" not in _static_text(content)

        # pySim is read, and the app is told: the tree says every file's name again, and the
        # inspector — speaking of the file under the cursor — says it too, and reads it.
        fileinfo.install(fake_pysim.knowledge())
        await pilot.pause(0.05)
        assert [str(node.label) for node in (mf, df_gsm, imsi)] == [
            "3F00 MF",
            "7F20 DF.GSM",
            "6F07 EF.IMSI · 1R",
        ]
        spoken = _static_text(head)
        assert spoken.startswith("FILE 3F00/7F20/6F07 EF.IMSI")
        assert "transparent file · IMSI" in spoken
        read = _static_text(content)
        assert "IMSI 460-02-1234567890" in read
        assert "DECODED" in read
        assert "imsi" in read
        assert "460021234567890" in read
        # The hex dump is where it was, below what was read of it.
        assert "08 49 06 20 21 43 65" in read

        # A file the traffic reaches from now on is named as it arrives.
        _feed_file_exchange(panel, "00A4000C02", 5, cmd="6F46")
        await pilot.pause(0.05)
        assert str(df_gsm.children[1].label) == "6F46 EF.SPN"


@pytest.mark.usefixtures("specs")
async def test_tui_lists_a_records_fields_under_its_line() -> None:
    """A record file's records each say their thing on their line, with their fields listed
    under it; a search among them is listed as one, carrying what it looked for.  An
    exchange picked in the list shows its own decode under it."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        tree = app.query_one("#file-tree", FileTree)
        ops = app.query_one("#inspector-file-ops", OptionList)
        content = app.query_one("#inspector-file-content", Static)
        fileinfo.install(fake_pysim.knowledge())
        alice = fake_pysim.number_record(b"alice", "13800138000").hex()
        for index, (hdr, cmd, resp) in enumerate(
            [
                ("00A4000C02", "3F00", ""),
                ("00A4000C02", "7F10", ""),
                ("00A4000C02", "5F3A", ""),
                ("00A4000C02", "4F3A", "62068204421F001E"),
                ("00B201041E", "", alice),
                ("00B202041E", "", "FF" * 30),  # a record never written
                ("00A2010402", "FFFF", "01"),  # a search for the empty record's start
            ],
            start=1,
        ):
            _feed_file_exchange(panel, hdr, index, cmd=cmd, resp=resp)
        await pilot.pause(0.05)
        adn = tree.root.children[0].children[0].children[0].children[0]
        assert str(adn.label) == "4F3A EF.ADN · 2R"  # the two reads; a search is no read
        tree.move_cursor(adn)
        await pilot.pause(0.05)
        spoken = _static_text(content)
        lines = spoken.splitlines()

        def said(name: str, value: str) -> str:
            return f"{name:<{_FIELD_NAME_WIDTH}} {value}"

        # The record read says its thing at the end of its line, its fields under it.
        assert "REC 01  30B" in spoken
        assert "alice 13800138000" in spoken
        at = lines.index(next(line for line in lines if line.startswith("REC 01")))
        assert [line.strip() for line in lines[at + 1 : at + 10]] == [
            said("alpha_id", "alice"),
            said("len_of_bcd", "12"),
            "ton_npi",
            said("ext", "on"),
            said("type_of_number", "unknown"),
            said("numbering_plan_id", "isdn_e164"),
            said("dialing_nr", "13800138000"),
            said("cap_conf_id", "255"),
            said("ext1_record_id", "255"),
        ]
        # The record never written is in the dump as it was read, with nothing read of it;
        # the search's answer is no record.
        empty = next(i for i, line in enumerate(lines) if line.startswith("REC 02"))
        assert lines[empty].startswith("REC 02  30B  FF FF FF FF")
        assert [line for line in lines[empty + 1 :] if line.strip()] == []

        # An exchange picked in the list shows its own decode under the list: the read of
        # alice's record, its own bytes and their fields — picked again, it goes away.
        ops.focus()
        await pilot.press("j", "j")  # onto the read of alice's record, below the newer two
        await pilot.press("enter")
        await pilot.pause(0.1)
        opview = app.query_one("#inspector-file-opview", Static)
        own = _static_text(opview)
        assert own.startswith("READ (30B)")
        assert "alice 13800138000" in own
        assert said("alpha_id", "alice") in own
        await pilot.press("enter")
        await pilot.pause(0.1)
        assert opview.has_class("-hidden")

        # The search is in the list of the file's exchanges, the newest first, as a search.
        assert ops.option_count == 3
        search = str(ops.get_option_at_index(0).prompt)
        assert search.startswith("#7")
        assert "S rec #1" in search
        assert "2B" in search


async def test_tui_a_files_inspector_is_one_scrollable_body() -> None:
    """The inspector of a file is one body with one scroll: its head, its exchanges, and its
    content are never split between two panes, and a walk of the exchanges with ``j`` ``k``
    brings the body along to where the walk is."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        tree = app.query_one("#file-tree", FileTree)
        ops = app.query_one("#inspector-file-ops", OptionList)
        content = app.query_one("#inspector-file-content", Static)
        scroll = app.query_one("#inspector-file-scroll", VimScroll)

        # A record file read record by record, until the exchanges and the records together
        # outgrow the pane.
        for index, (hdr, cmd, resp) in enumerate(
            [
                ("00A4000C02", "3F00", ""),
                ("00A4000C02", "7F10", ""),
                ("00A4000C02", "5F3A", ""),
                ("00A4000C02", "4F3A", "62068204421F001E"),
            ],
            start=1,
        ):
            _feed_file_exchange(panel, hdr, index, cmd=cmd, resp=resp)
        for number in range(1, 15):  # a read of each record: an exchange and a REC line each
            _feed_file_exchange(panel, f"00B2{number:02X}041E", 4 + number, resp="AA" * 30)
        await pilot.pause(0.05)
        adn = tree.root.children[0].children[0].children[0].children[0]
        tree.move_cursor(adn)
        await pilot.pause(0.05)

        # One body: the exchanges and the content are both in the one scroll, and it is the
        # one that scrolls — the list stands its whole height, with nothing of its own.
        assert (ops.parent, content.parent) == (scroll, scroll)
        assert ops.outer_size.height >= ops.option_count
        assert ops.max_scroll_y == 0
        assert scroll.max_scroll_y > 0

        # A walk of the exchanges with `j` brings the body along to where the walk is; `k`
        # back up brings it along the other way, to where the walk ends.
        ops.focus()
        for _ in range(ops.option_count - 1):
            await pilot.press("j")
        await pilot.pause(0.05)
        walked = scroll.scroll_offset.y
        assert walked > 0
        for _ in range(ops.option_count - 1):
            await pilot.press("k")
        await pilot.pause(0.05)
        assert scroll.scroll_offset.y < walked

        # A file newly come to is read from its head, wherever the last one was left.
        for _ in range(ops.option_count - 1):
            await pilot.press("j")
        await pilot.pause(0.05)
        assert scroll.scroll_offset.y > 0
        df_phonebook = adn.parent
        tree.move_cursor(df_phonebook)
        await pilot.pause(0.05)
        assert scroll.scroll_offset.y == 0


async def test_tui_proactive_cmds_pane_files_the_fetches_by_their_command() -> None:
    """The PROACTIVE CMDS pane, under FILES in the side column, grows a node a proactive command
    as the FETCHes deliver them — each counted, and a FETCH that brought no command counted
    apart — and the command under its cursor lists its FETCHes in the inspector, each going
    back to its row in the flow; a record's link the other way takes the tree to the command
    its FETCH delivered."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        table = app.query_one("#apdu-table", DataTable)
        tree = app.query_one("#proactive-tree", ProactiveTree)
        files = app.query_one("#file-panel", FileTreePanel)
        proactive = app.query_one("#proactive-panel", ProactivePanel)
        side = app.query_one("#apdu-side")
        left = app.query_one("#apdu-left")
        follow = app.query_one("#btn-follow", Button)

        def feed(hdr: str, index: int, *, cmd: str = "", resp: str = "") -> None:
            panel.add_record(
                apdu_record(
                    TrafficKind.PROXY,
                    Peer.READER,
                    Peer.SWSIM,
                    hdr,
                    cmd_data=cmd,
                    resp_data=resp,
                    sw="9000",
                    index=index,
                )
            )

        #: DISPLAY TEXT in the card's ``D0`` container; MORE TIME as the hijack arms it.
        display_text = "D0118103012100820202828D060448656C6C6F"
        more_time = "810301020082020282"

        # The pane sits under the FILES pane in the side column, the two sharing its height
        # until the seam between them is dragged, and taking its width.
        assert (proactive.parent, files.parent) == (side, side)
        assert (proactive.region.y, proactive.region.x) == (files.region.bottom, files.region.x)
        files_height, proactive_height = files.outer_size.height, proactive.outer_size.height
        assert abs(files_height - proactive_height) <= 1  # half and half

        # The seam trades height between the two panes, and each keeps a minimum.
        far = side.outer_size.height  # dragged by the column's own height: past either end
        await _drag(pilot, "#proactive-panel", "top", -2)
        assert (files.outer_size.height, proactive.outer_size.height) == (
            files_height - 2,
            proactive_height + 2,
        )
        await _drag(pilot, "#proactive-panel", "top", far)
        assert (files.outer_size.height, proactive.outer_size.height) == (
            side.outer_size.height - PROACTIVE_MIN_HEIGHT,
            PROACTIVE_MIN_HEIGHT,
        )
        await _drag(pilot, "#proactive-panel", "top", -far)
        assert (files.outer_size.height, proactive.outer_size.height) == (
            FILES_MIN_HEIGHT,
            side.outer_size.height - FILES_MIN_HEIGHT,
        )

        # A session: the profile, a FETCH with nothing to fetch, commands fetched.
        feed("801000001E", 1, cmd="00" * 10)
        feed("8012000017", 2)
        feed("8012000017", 3, resp=display_text)
        feed("801400000C", 4, cmd="810301210082028281030100")
        feed("8012000017", 5, resp=more_time)
        feed("8012000017", 6, resp="D009" + more_time)
        feed("00A4000C02", 7, cmd="3F00")
        feed("8012000017", 8, resp="00FF01")  # bytes that are no command
        await pilot.pause(0.05)

        # A node a command, in the order they were first fetched, each with how many FETCHes
        # delivered it — at the top of the pane, with nothing to open.
        nodes = tree.root.children
        assert [str(node.label) for node in nodes] == [
            "(no command) · 1×",
            "DISPLAY TEXT · 1×",
            "MORE TIME · 2×",
            "(unreadable) · 1×",
        ]
        assert tree.get_node_at_line(0) is nodes[0]
        assert not any(node.allow_expand for node in nodes)

        # `j` walks onto the commands; the one under the cursor is listed in the inspector —
        # the inspector's third face, in place of the record's.
        head = app.query_one("#inspector-cmd-head", Static)
        fetches = app.query_one("#inspector-cmd-fetches", OptionList)
        view = app.query_one("#inspector-cmd-view", Static)
        record_scroll = app.query_one("#inspector-scroll", VimScroll)
        tree.focus()
        await pilot.press("j")
        assert tree.cursor_node is nodes[0]
        await pilot.pause(0.05)
        assert record_scroll.has_class("-hidden")
        assert _static_text(head).startswith("PROACTIVE COMMAND (no command)")
        assert [str(option.prompt)[:3] for option in fetches.options] == ["#2 "]

        await pilot.press("j")
        assert tree.cursor_node is nodes[1]
        await pilot.pause(0.05)
        spoken = _static_text(head)
        assert spoken.startswith("PROACTIVE COMMAND DISPLAY TEXT (type 21)")
        assert "fetched once · first at flow #3 · last at flow #3" in spoken
        (row,) = [str(option.prompt) for option in fetches.options]
        assert (row[:3], "19B" in row, "90 00 OK" in row) == ("#3 ", True, True)

        # MORE TIME: its two FETCHes, the newest first.
        await pilot.press("j")
        await pilot.pause(0.05)
        assert [str(option.prompt)[:3] for option in fetches.options] == ["#6 ", "#5 "]
        assert "fetched 2 times · first at flow #5 · last at flow #6" in _static_text(head)

        # A row picked shows that FETCH's own bytes, and what pySim reads of them, under the
        # list; picked again, it goes away.
        fetches.focus()
        await pilot.press("enter")
        await pilot.pause(0.1)
        own = _static_text(view)
        assert not view.has_class("-hidden")
        assert own.startswith("FETCHED (11B)")  # the newest one: in the card's container
        assert "0000  D0 09 81 03 01 02 00 82" in own
        assert "PROACTIVE COMMAND (MORE TIME)" in own
        await pilot.press("enter")
        await pilot.pause(0.1)
        assert view.has_class("-hidden")

        # The flow's number a row starts with is a link: clicked, the flow's cursor goes to
        # that exchange — the newest FETCH — and the inspector comes to its record, which
        # carries the command its FETCH delivered as a link the other way.  (The list's own
        # top row is empty above its options.)
        await pilot.click(fetches, offset=(2, 1))
        await pilot.pause(0.1)
        assert table.cursor_row == table.get_row_index("6")
        assert follow.label == "Follow: OFF"
        body = app.query_one("#inspector-body", Static)
        shown = _static_text(body)
        assert shown.startswith("#6 ")
        assert "PROACTIVE COMMAND MORE TIME" in shown
        assert not record_scroll.has_class("-hidden")
        await pilot.click(body, offset=(20, 3))  # the PROACTIVE COMMAND line's link, its name
        await pilot.pause(0.1)
        assert tree.cursor_node is nodes[2]
        assert fetches.option_count == 2
        assert record_scroll.has_class("-hidden")

        # Traffic that comes for the command under the cursor shows as it comes.
        feed("8012000017", 9, resp=more_time)
        await pilot.pause(0.1)
        assert str(nodes[2].label) == "MORE TIME · 3×"
        assert [str(option.prompt)[:3] for option in fetches.options] == ["#9 ", "#6 ", "#5 "]

        # Enter on a command goes to the FETCH that delivered it last, in the flow.
        tree.focus()
        await pilot.press("enter")
        await pilot.pause(0.1)
        assert table.cursor_row == table.get_row_index("9")
        assert _static_text(body).startswith("#9 ")

        # Shift+P hides the pane — the FILES pane takes the column — and brings it back.
        await pilot.press("P")
        assert proactive.has_class("-hidden")
        assert (side.has_class("-hidden"), app._menu_checks()["proactive"]) == (False, False)
        assert files.outer_size.height == side.outer_size.height
        await pilot.press("P")
        assert (proactive.has_class("-hidden"), app._menu_checks()["proactive"]) == (False, True)
        # A pane that goes away takes the focus with it: the table reads it instead.
        tree.focus()
        await pilot.press("P")
        assert app.focused is table
        await pilot.press("P")
        assert not proactive.has_class("-hidden")

        # With both panes hidden the side column goes, and the flow's column takes its width;
        # either pane shown brings the column back.
        flow_width = left.outer_size.width
        await pilot.press("e")
        await pilot.press("P")
        assert (files.has_class("-hidden"), proactive.has_class("-hidden")) == (True, True)
        assert side.has_class("-hidden")
        assert left.outer_size.width == flow_width + 24
        await pilot.press("e")
        assert not side.has_class("-hidden")
        # While APDU Flow is away, the pane is not toggled, as the FILES pane is not.
        await pilot.press("o")
        await pilot.press("P")
        assert proactive.has_class("-hidden")
        await pilot.press("o")
        await pilot.press("P")
        assert not proactive.has_class("-hidden")

        # `c` clears the flow: the commands go with it.
        await pilot.press("c")
        await pilot.pause(0.05)
        assert table.row_count == 0
        assert not tree.root.children


async def test_tui_border_above_the_event_log_is_dragged_with_the_mouse() -> None:
    """The log's own top border trades height with the workspace while StatusBar stays pinned."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        log = app.query_one("#event-panel", EventLogPanel)
        workspace = app.query_one("#workspace")
        status = app.query_one("#status-bar", StatusBar)

        def heights() -> tuple[int, int]:
            return log.outer_size.height, workspace.outer_size.height

        status_y = status.region.y
        # One row of the 38 belongs to the menu bar under the header; the log keeps its
        # stylesheet 8, and the workspace the room the old seam's row spent on nothing.
        assert heights() == (8, 23)
        assert workspace.region.bottom == log.region.y
        lines = _screenshot_lines(app.export_screenshot())
        (title_row,) = [
            number for number, line in enumerate(lines) if "EVENTS\xa0&\xa0CONTROL\xa0LOG" in line
        ]
        # The title sits on the log's own top border: the line is the seam now.
        border_line = lines[title_row].replace("EVENTS\xa0&\xa0CONTROL\xa0LOG", "")
        assert set(border_line) - {" ", "\xa0"} == {"─", "╭", "╮"}

        await _drag(pilot, "#event-panel", "top", -5)
        assert heights() == (13, 18)
        assert status.region.y == status_y

        await _drag(pilot, "#event-panel", "top", 7)
        assert heights() == (6, 25)
        assert status.region.y == status_y

        log_short, workspace_tall = heights()
        y = log.region.y
        await _drag(pilot, "#event-panel", "top", -y)
        assert heights() == (
            log_short + workspace_tall - WORKSPACE_MIN_HEIGHT,
            WORKSPACE_MIN_HEIGHT,
        )
        y = log.region.y
        await _drag(pilot, "#event-panel", "top", app.size.height - 1 - y)
        short = (EVENT_LOG_MIN_HEIGHT, log_short + workspace_tall - EVENT_LOG_MIN_HEIGHT)
        assert heights() == short

        await pilot.press("l")
        assert log.has_class("-hidden")
        await pilot.pause(0.05)
        assert status.region.y == status_y  # StatusBar stays pinned at the bottom
        await pilot.press("l")
        await wait_until(lambda: heights() == short)


async def test_tui_border_clamps_a_percent_panel_in_a_narrow_terminal() -> None:
    """In a narrow terminal the percent width would shrink Controls with the room; the
    stylesheet's floor keeps it whole, and the dragged border keeps it between
    CONTROLS_MIN_WIDTH and what APDU Flow can spare."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(72, 30)) as pilot:
        await pilot.pause(0.05)
        controls = app.query_one("#controls-panel", ControlsPanel)
        apdu = app.query_one("#apdu-panel", ApduFlowPanel)

        def widths() -> tuple[int, int]:
            return controls.outer_size.width, apdu.outer_size.width

        # 72 columns: 70 beside the workspace's padding; 40% of them would be 28 cells,
        # below the panel's floor, so Controls keeps its CONTROLS_MIN_WIDTH and the flow
        # takes the rest.
        assert widths() == (CONTROLS_MIN_WIDTH, 36)
        await _drag(pilot, "#controls-panel", "right", -20)
        assert widths() == (CONTROLS_MIN_WIDTH, 36)  # already at the floor: no move
        # Dragged wide, the flow's APDU_PANEL_MIN_WIDTH is the ceiling: 34 + 6.
        await _drag(pilot, "#controls-panel", "right", 30)
        assert widths() == (CONTROLS_MIN_WIDTH + 6, 30)


def _apdu_payloads(path: Path) -> list[bytes]:
    """APDU payloads of a capture file, in capture order."""
    parsed = parse_pcapng(path.read_bytes())
    return [
        p.payload
        for p in parsed.packets
        if (p.gsmtap_type, p.gsmtap_sub_type) == (GSMTAP_TYPE_SIM, GSMTAP_SIM_APDU)
    ]


def _ble_client_factory(created: list[MockBleDevice]) -> Any:
    def _ble_factory(*args: Any, **kwargs: Any) -> MockBleDevice:
        client = MockBleDevice(*args, **kwargs)
        created.append(client)
        return client

    return _ble_factory


async def _click_below_the_decode_pane(pilot: Pilot[None], selector: str) -> None:
    """Click a Proactive tab action.  The action rows sit under the DECODE pane, past the
    pane's fold on a terminal this size, so they are scrolled in before the click."""
    pilot.app.query_one(selector).scroll_visible(animate=False)
    await pilot.pause(0.05)
    await pilot.click(selector)


def test_capture_path_from_text_normalizes_typed_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))

    typed = tmp_path / "caps" / "session.pcapng"
    # Quotes pasted from Explorer's "Copy as path" and stray whitespace are dropped.
    assert capture_path_from_text(f'  "{typed}"  ') == typed
    # A bare name gets the capture extension; an explicit one is kept as typed.
    assert capture_path_from_text("trace") == Path("trace.pcapng")
    assert capture_path_from_text("trace.cap") == Path("trace.cap")
    assert capture_path_from_text("~/session") == tmp_path / "session.pcapng"

    for empty in ("", "   ", '""'):
        with pytest.raises(ValueError, match="file path"):
            capture_path_from_text(empty)


def test_controller_names_capture_after_connected_ble_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    class _RenamedBle(MockBleDevice):
        peer_name = "Bee:SIM 1337?"

    controller = BridgeController(BridgeConfig(port=0), ble_factory=_RenamedBle)
    try:
        default = controller.capture_save_path()
        assert default.parent == tmp_path
        # ':' and '?' are replaced, the name keeps its space; then '_' + start time.
        assert re.fullmatch(r"Bee_SIM 1337__\d{8}-\d{6}\.pcapng", default.name)

        chosen = controller.save_capture(str(tmp_path / "elsewhere" / "chosen"))
        assert chosen == tmp_path / "elsewhere" / "chosen.pcapng"
        # Later saves offer the previous file again so "Save" updates it in place.
        assert controller.capture_save_path() == chosen
    finally:
        controller.capture.close()

    # Before any connection the name scanned for is used instead.
    class _NotYetConnectedBle(MockBleDevice):
        peer_name = ""

    controller = BridgeController(BridgeConfig(port=0), ble_factory=_NotYetConnectedBle)
    try:
        assert controller.capture_save_path().name.startswith("BadSIM-1337_")
    finally:
        controller.capture.close()


@pytest.mark.parametrize(
    ("sync_atr", "said"),
    [(True, "pushed to the device on BLE connect"), (False, "push it with Sync ATR")],
)
async def test_controller_keeps_a_custom_atr_set_while_the_device_is_out_of_reach(
    sync_atr: bool, said: str
) -> None:
    """With no link up it is kept for the next one, not refused like a command to send."""
    logs: list[LogRecord] = []
    controller = BridgeController(
        BridgeConfig(port=0, sync_atr=sync_atr), on_log=logs.append, ble_factory=MockBleDevice
    )
    try:
        assert await controller.set_custom_atr("3B DF 96") is None
        assert controller.config.custom_atr == b"\x3b\xdf\x96"
        assert [record.message for record in logs] == [f"Custom ATR set; {said}"]

        assert await controller.set_custom_atr("") is None
        assert (controller.config.custom_atr, logs[-1].message) == (b"", "Custom ATR cleared")

        # What the device will not take is said in the log, and returned to the caller.
        too_short = "Custom ATR must be empty or 2..33 bytes starting with 0x3B"
        assert await controller.set_custom_atr("3B") == too_short
        assert (logs[-1].message, logs[-1].severity) == (f"ATR: {too_short}", Severity.ERR)
        assert controller.config.custom_atr == b""
    finally:
        controller.capture.close()


def test_session_capture_buffers_until_saved(tmp_path: Path) -> None:
    capture = SessionCapture()
    try:
        assert not capture.has_unsaved
        # Log lines and resets are not traffic: neither counts, neither is kept.
        capture.emit(LogRecord(EventKind.SYS, "hello"))
        capture.emit(
            apdu_record(TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00A4000402", sw="9000")
        )
        assert capture.packet_count == 1
        assert capture.has_unsaved

        path, packets, size = capture.save(str(tmp_path / "session"))
        assert path == tmp_path / "session.pcapng"
        assert packets == 1
        assert size == path.stat().st_size
        # Nothing arrived since the save; a log line does not count as traffic.
        assert not capture.has_unsaved
        capture.emit(LogRecord(EventKind.WARN, "later traffic"))
        assert not capture.has_unsaved
    finally:
        capture.close()

    assert _apdu_payloads(path) == [bytes.fromhex("00A40004029000")]

    # With -o the capture streams straight to the file; there is nothing left to save, and
    # nothing a front end clears takes anything out of the recording.
    live_path = tmp_path / "live.pcapng"
    live = SessionCapture(live_path)
    try:
        assert live.is_live
        live.emit(LogRecord(EventKind.SYS, "streaming"))
        live.clear_records()
        assert (live.packet_count, live.has_unsaved) == (0, False)
        with pytest.raises(RuntimeError):
            live.save(str(tmp_path / "copy"))
    finally:
        live.close()
    assert parse_pcapng(live_path.read_bytes()).packets == []


def test_session_capture_saves_only_what_was_not_cleared(tmp_path: Path) -> None:
    """What a front end cleared is no part of a later save; what it left is, in its order."""
    select = apdu_record(TrafficKind.PROXY, Peer.READER, Peer.SWSIM, "00A4000402", sw="9000")
    read = apdu_record(TrafficKind.PASS, Peer.READER, Peer.REAL_CARD, "00B0000004", sw="9000")
    capture = SessionCapture()
    try:
        capture.emit(LogRecord(EventKind.SYS, "hello"))
        capture.emit(select)
        capture.emit(read)
        capture.emit(LogRecord(EventKind.CTRL, "bye"))

        def saved(name: str) -> list[ParsedPacket]:
            """The packets of the session written to ``name``: all that were still kept."""
            path, packets, _size = capture.save(str(tmp_path / name))
            assert (packets, capture.has_unsaved) == (capture.packet_count, False)
            return parse_pcapng(path.read_bytes()).packets

        # The log lines were never part of the capture; the traffic is all it holds.
        kept = saved("traffic")
        assert [packet.payload for packet in kept] == [
            bytes.fromhex("00A40004029000"),
            bytes.fromhex("00B00000049000"),
        ]

        # The traffic cleared: nothing is left to save.
        capture.clear_records()
        assert (capture.packet_count, capture.has_unsaved) == (0, False)

        # A record in the place of a cleared one is a new one: set against the packet count
        # of the last save alone, it would pass for saved.
        capture.emit(select)
        assert (capture.packet_count, capture.has_unsaved) == (1, True)
    finally:
        capture.close()


def test_controller_save_capture_reports_where_it_wrote_the_session(tmp_path: Path) -> None:
    logs: list[LogRecord] = []
    snapshots: list[BridgeSnapshot] = []
    controller = BridgeController(
        BridgeConfig(port=0), on_log=logs.append, on_state=snapshots.append
    )
    try:
        controller.sink.emit(
            apdu_record(TrafficKind.PASS, Peer.READER, Peer.REAL_CARD, "00B0000004", sw="9000")
        )
        assert controller.capture_summary().startswith("1 APDUs captured since ")

        path = controller.save_capture(str(tmp_path / "session"))
        assert path == tmp_path / "session.pcapng"
        assert re.fullmatch(
            rf"Saved session capture \(1 APDUs, \d+ B\) to {re.escape(str(path))}",
            logs[-1].message,
        )
        assert not controller.capture.has_unsaved
        # The confirmation is for the event log; it is no traffic, so the capture
        # holds the one packet that was saved.
        assert controller.capture.packet_count == 1
        # Saving is a state change: the widgets hear about it.
        assert snapshots
    finally:
        controller.capture.close()
    assert _apdu_payloads(path) == [bytes.fromhex("00B00000049000")]


async def test_tui_quit_prompt_saves_session_as_pcapng_named_after_ble_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    created_ble: list[MockBleDevice] = []

    cfg = BridgeConfig(port=0, reconnect_interval=0.05)
    app = BridgeTuiApp(cfg, ble_factory=_ble_client_factory(created_ble))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        await created_ble[0].inject_packet(_DIRECT_GET_CHALLENGE)
        await pilot.pause(0.05)
        assert app.controller.capture.has_unsaved

        await pilot.press("q")
        await pilot.pause(0.2)
        assert isinstance(app.screen, QuitPromptScreen)

        # "Save…" has focus: Enter opens the save dialog, Enter accepts the default path.
        await pilot.press("enter")
        await pilot.pause(0.2)
        assert isinstance(app.screen, SaveCaptureScreen)
        default = app.screen.query_one("#save-path", Input).value
        assert PurePath(default).parent == tmp_path
        assert re.fullmatch(r"BadSIM-1337_\d{8}-\d{6}\.pcapng", PurePath(default).name)

        await pilot.press("enter")
        await pilot.pause(0.2)
        assert not created_ble[0].is_connected

    (capture,) = tmp_path.glob("*.pcapng")
    assert _apdu_payloads(capture) == [_GET_CHALLENGE]


async def test_tui_mid_session_save_overwrite_and_quit_without_new_traffic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    created_ble: list[MockBleDevice] = []

    cfg = BridgeConfig(port=0, reconnect_interval=0.05)
    app = BridgeTuiApp(cfg, ble_factory=_ble_client_factory(created_ble))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        ble = created_ble[0]
        await ble.inject_packet(_DIRECT_GET_CHALLENGE)
        await pilot.pause(0.05)

        # Save to a custom location; the missing folder and extension are filled in.
        await pilot.press("ctrl+s")
        await pilot.pause(0.2)
        assert isinstance(app.screen, SaveCaptureScreen)
        app.screen.query_one("#save-path", Input).value = str(tmp_path / "captures" / "session")
        await pilot.pause(0.05)
        assert "will be created" in _static_text(app.screen.query_one("#save-status", Static))
        await pilot.press("enter")
        await pilot.pause(0.2)

        saved = tmp_path / "captures" / "session.pcapng"
        assert _apdu_payloads(saved) == [_GET_CHALLENGE]
        assert not isinstance(app.screen, SaveCaptureScreen)
        assert ble.is_connected
        assert not app.controller.capture.has_unsaved

        # New traffic makes the session unsaved again; the dialog (here via the
        # Save button) offers the same file and warns before replacing it.
        await ble.inject_packet(_DIRECT_SELECT_MF)
        await pilot.pause(0.05)
        await pilot.click("#act-save")
        await pilot.pause(0.2)
        assert app.screen.query_one("#save-path", Input).value == str(saved)
        assert "will be overwritten" in _static_text(app.screen.query_one("#save-status", Static))
        await pilot.press("enter")
        await pilot.pause(0.2)
        assert _apdu_payloads(saved) == [_GET_CHALLENGE, _SELECT_MF]

        # An unwritable path keeps the dialog open with the error; Esc saves nothing.
        (tmp_path / "blocker").write_text("not a directory")
        await pilot.press("ctrl+s")
        await pilot.pause(0.2)
        app.screen.query_one("#save-path", Input).value = str(tmp_path / "blocker" / "x.pcapng")
        await pilot.press("enter")
        await pilot.pause(0.1)
        assert isinstance(app.screen, SaveCaptureScreen)
        assert _static_text(app.screen.query_one("#save-status", Static))
        await pilot.press("escape")
        await pilot.pause(0.1)
        assert not isinstance(app.screen, SaveCaptureScreen)

        # Nothing new since the last save: quitting exits without asking.
        await pilot.press("q")
        await pilot.pause(0.2)
        assert not ble.is_connected


async def test_tui_clearing_takes_the_traffic_and_the_log_out_of_the_saved_session(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``c`` clears the traffic and the counters, ``C`` the event log.  A later save holds
    what came after them, and none of what they cleared."""
    monkeypatch.chdir(tmp_path)
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        ble = created_ble[0]
        table = app.query_one("#apdu-table", DataTable)
        event_log = app.query_one("#event-log", RichLog)
        await ble.inject_packet(_DIRECT_GET_CHALLENGE)
        await pilot.pause(0.05)
        assert (table.row_count, bool(event_log.lines)) == (1, True)

        # `c`: the rows and the counters go; the log stays.
        await pilot.press("c")
        await pilot.pause(0.05)
        assert (table.row_count, app.controller.snapshot().stats.total) == (0, 0)
        assert event_log.lines

        # `C`: the log goes; the row that came since stays, numbered from the start again.
        await ble.inject_packet(_DIRECT_SELECT_MF)
        await wait_until(lambda: table.row_count == 1)
        await pilot.press("C")
        await pilot.pause(0.05)
        assert not event_log.lines
        assert app.controller.snapshot().stats.total == 1
        assert _static_text(app.query_one("#inspector-body", Static)).startswith("#1 ")

        # The session is saved with what the clears left: the one exchange, and no log.
        await pilot.press("ctrl+s")
        await pilot.pause(0.2)
        assert isinstance(app.screen, SaveCaptureScreen)
        app.screen.query_one("#save-path", Input).value = str(tmp_path / "session")
        await pilot.press("enter")
        await pilot.pause(0.2)
        assert not isinstance(app.screen, SaveCaptureScreen)

    (capture,) = tmp_path.glob("*.pcapng")
    assert [packet.payload for packet in parse_pcapng(capture.read_bytes()).packets] == [_SELECT_MF]


async def test_tui_with_output_file_streams_capture_and_quits_without_prompt(
    tmp_path: Path,
) -> None:
    live_log = tmp_path / "live.pcapng"
    created_ble: list[MockBleDevice] = []

    cfg = BridgeConfig(port=0, reconnect_interval=0.05, capture_path=str(live_log))
    app = BridgeTuiApp(cfg, ble_factory=_ble_client_factory(created_ble))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        assert app.controller.capture.is_live
        # The Save button sits in the APDU toolbar, dead while a `-o` capture streams.
        assert app.query_one("#apdu-panel > #apdu-toolbar #act-save", Button).disabled
        # The status bar names the file the live capture streams to.
        assert "live.pcapng" in _static_text(app.query_one("#stat-traffic", Static))

        await created_ble[0].inject_packet(_DIRECT_GET_CHALLENGE)
        await pilot.pause(0.05)
        # Packets reach the file immediately, exactly like the CLI's -o.
        assert _apdu_payloads(live_log) == [_GET_CHALLENGE]
        assert not app.controller.capture.has_unsaved

        # Clearing the traffic and the log empties the screen; the recording stays whole.
        await pilot.press("c")
        await pilot.press("C")
        await created_ble[0].inject_packet(_DIRECT_SELECT_MF)
        await pilot.pause(0.05)
        assert app.query_one("#apdu-table", DataTable).row_count == 1
        assert not app.query_one("#event-log", RichLog).lines
        assert _apdu_payloads(live_log) == [_GET_CHALLENGE, _SELECT_MF]

        await pilot.press("q")
        await pilot.pause(0.2)
        assert not created_ble[0].is_connected


# -- The proactive command hijack -------------------------------------------------


async def test_controller_arms_clears_and_reads_a_proactive_command() -> None:
    """Arming, clearing and reading the kept TR, each told in the log as its own CTRL exchange."""
    logs: list[LogRecord] = []
    controller = BridgeController(
        BridgeConfig(port=0),
        on_log=logs.append,
        ble_factory=MockBleDevice,
    )
    try:
        # Nothing is connected: nothing goes out, and each is refused with a line.
        for refused in (
            await controller.proactive_arm("81 03 01 02 00"),
            await controller.proactive_clear(),
            await controller.proactive_read_tr(),
            await controller.proactive_poll_toggle(),
        ):
            assert refused == "BLE not connected — cannot arm the proactive command" or refused
        assert all("BLE not connected" in record.message for record in logs)
        logs.clear()

        # What the box would not take is said in the log, and returned to the caller:
        # only the hex and the one-request length are judged here, not the command.
        bad = "Proactive command must be 5..255 bytes (got 3)"
        assert await controller.proactive_arm("81 03 01") == bad
        assert (logs[-1].message, logs[-1].severity) == (f"PROACTIVE arm: {bad}", Severity.ERR)
        # Not a command-details TLV, but hex of a full request: the box takes it, and
        # the device is the one that judges the bytes.
        refused = await controller.proactive_arm("8203010200")
        assert refused is not None
        assert "BLE not connected" in refused

        # A link comes up: the commands go out as CTRL_PAs, each a pair of CTRL lines.
        controller.start()
        try:
            await wait_until(lambda: controller.is_ble_connected)
            logs.clear()
            ble = controller.bridge.transport
            assert isinstance(ble, MockBleDevice)
            assert ble.proactive_poll is False  # asked once, on the link coming up
            assert await controller.proactive_arm("81 03 01 02 00") is None
            assert ble.proactive_armed == bytes.fromhex("8103010200")
            assert controller.snapshot().proactive_armed == bytes.fromhex("8103010200")
            # The link's own poll ask went first; the arm is the CTRL_PA after it.
            arms = [
                frame
                for frame in ble.sent_pa_frames()
                if frame.payload[:2] == b"\x00\x00"  # op=set, param=0
            ]
            assert arms[-1].payload == bytes((0x00, 0x00)) + bytes.fromhex("8103010200")
            assert "Proactive command armed (5B)" in logs[-1].message

            # The arming discarded the earlier TR: none is there to read yet, and the
            # device says so with trLen=0 rather than an error.
            assert await controller.proactive_read_tr() == "No proactive TR saved yet"
            assert "No proactive TR saved yet" in logs[-1].message

            # The reader answers the hijacked command: the TR it sent back is read out
            # whole, in a line of its own — the exchange is CTRL lines, not an APDU row.
            ble.proactive_tr = bytes.fromhex("8103010200820183")
            assert await controller.proactive_read_tr() is None
            assert "Proactive TR read (8B): 81 03 01 02 00 82 01 83" in logs[-1].message

            # Arming again discards the kept TR: it is gone from the device too.
            assert await controller.proactive_arm("81 03 01 06 00") is None
            assert ble.proactive_armed == bytes.fromhex("8103010600")
            assert await controller.proactive_read_tr() == "No proactive TR saved yet"

            # The clear disarms, and the mirror comes to show nothing armed.
            assert await controller.proactive_clear() is None
            assert ble.proactive_armed is None
            assert ble.proactive_tr is None
            assert controller.snapshot().proactive_armed == b""
            assert "Proactive command cleared; the hijack is off" in logs[-1].message

            # The poll flips to what it was not, and shows in the next snapshot.
            assert await controller.proactive_poll_toggle() is None
            assert (ble.proactive_poll, controller.snapshot().proactive_poll) is not None
            assert controller.snapshot().proactive_poll is True
            assert "Proactive poll: ON" in logs[-1].message
        finally:
            await controller.stop()
    finally:
        controller.capture.close()


async def test_the_proactive_tab_reads_what_the_box_holds_into_its_decode_pane() -> None:
    """Leaving the box — editing done, as it were — reads it into the DECODE pane the way
    the inspector reads a FETCH's answer: the command's name and its fields, `D0` container
    or bare TLVs; not hex, an empty box, and what the box is rewritten to hold are said
    there too, and what was read does not wrap."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(90, 30)) as pilot:
        await pilot.pause(0.05)
        controls = app.query_one("#controls-panel", ControlsPanel)
        await pilot.click("#ctrl-tab-proactive")
        await pilot.pause(0.05)
        pane = controls.query_one("#pa-decode-view", Static)
        scroller = controls.query_one("#pa-decode-scroll")
        box = controls.query_one("#proactive-input", Input)

        # An empty box reads as nothing to read; the pane opens saying so.
        assert "(nothing typed to read)" in _static_text(pane)

        # The D0 container a card answers a FETCH with, and the bare TLVs the hijack
        # arms: both read as their command, its fields under its name.
        box.value = "D0 11 81 03 01 21 00 82 02 02 82 8D 06 04 48 65 6C 6C 6F"
        box.focus()
        await pilot.pause(0.05)
        box.blur()
        await pilot.pause(0.05)
        assert "PROACTIVE COMMAND (DISPLAY TEXT)" in _static_text(pane)
        assert "text_string" in _static_text(pane)

        box.value = "81 03 01 02 00 82 02 02 82"
        box.focus()
        await pilot.pause(0.05)
        box.blur()
        await pilot.pause(0.05)
        assert "PROACTIVE COMMAND (MORE TIME)" in _static_text(pane)

        # Hex the box would not arm is refused in the pane, with why, and stays to be fixed.
        box.value = "81 0Z 01"
        box.focus()
        await pilot.pause(0.05)
        box.blur()
        await pilot.pause(0.05)
        assert "Invalid proactive command hex" in _static_text(pane)

        # What was read does not wrap: a text string long enough to be wider than the pane
        # makes its line run on, with the sideways scrollbar to reach its tail.
        box.value = f"D0498103012100820202828D3D04{'41' * 60}"
        box.focus()
        await pilot.pause(0.05)
        box.blur()
        await pilot.pause(0.05)
        assert scroller.max_scroll_x > 0
        assert scroller.horizontal_scrollbar.display

        # What the box is rewritten to hold — the armed command, say — is read with it.
        snap = replace(app.controller.snapshot(), proactive_armed=bytes.fromhex("8103010200"))
        controls.update_snapshot(snap)
        await pilot.pause(0.05)
        assert "PROACTIVE COMMAND (MORE TIME)" in _static_text(pane)


async def test_controller_says_what_a_build_without_the_hijack_answers() -> None:
    """A device whose firmware left the hijack out answers ERR_UNSUP; the control says so."""

    class _WithoutTheHijack(MockBleDevice):
        pa_enabled = False

    logs: list[LogRecord] = []
    controller = BridgeController(
        BridgeConfig(port=0), on_log=logs.append, ble_factory=_WithoutTheHijack
    )
    try:
        controller.start()
        try:
            await wait_until(lambda: controller.is_ble_connected)
            assert await controller.proactive_arm("81 03 01 02 00") == (
                "Device refused the proactive command: "
                "the proactive hijack is not built into this device (PA_ENABLE=0)"
            )
            assert await controller.proactive_clear() == (
                "Device refused the proactive clear: "
                "the proactive hijack is not built into this device (PA_ENABLE=0)"
            )
            assert await controller.proactive_read_tr() == (
                "Device refused the proactive TR read: "
                "the proactive hijack is not built into this device (PA_ENABLE=0)"
            )
            assert await controller.proactive_poll_toggle() == (
                "Device refused the proactive poll set: "
                "the proactive hijack is not built into this device (PA_ENABLE=0)"
            )
        finally:
            await controller.stop()
    finally:
        controller.capture.close()


#: What the terminal answers the BIP steps with, as pySim's own relay answers: the command
#: details echoed — the number is the RUN panel's, a command a number — the result, and what
#: the command asked after.
OPENED_TR = "81 03 03 40 01 82 02 82 81 83 01 00 B8 02 82 00 B9 02 02 00"
CLOSED_TR = "81 03 04 41 00 82 02 82 81 83 01 00"


async def test_controller_runs_a_bip_step_and_says_the_whole_exchange() -> None:
    """One click: the command built from the boxes, armed, the TERMINAL RESPONSE waited for and
    read back — each said in a line as it happens.  The waiting's polls are the list's alone to
    report: the event log holds the arm and the answer read, and nothing asked in between."""
    logs: list[LogRecord] = []
    controller = BridgeController(
        BridgeConfig(port=0), on_log=logs.append, ble_factory=MockBleDevice
    )
    try:
        # Nothing is connected: the command is built and said, and not arming it is said too.
        lines: list[bip.Line] = []
        options = {"host": "10.0.0.1", "port": "80"}
        assert await controller.bip_run("connect", options, on_line=lines.append) is None
        assert [line.text for line in lines][:2] == [
            "CONNECT · OPEN CHANNEL · TCP 10.0.0.1:80 · link at once",
            "armed  D0 1C 81 03 01 40 01",
        ]
        assert (lines[-1].text, lines[-1].tone) == (
            "not armed · BLE not connected — cannot arm the proactive command",
            "err",
        )

        controller.start()
        try:
            await wait_until(lambda: controller.is_ble_connected)
            ble = controller.bridge.transport
            assert isinstance(ble, MockBleDevice)
            await wait_until(lambda: controller.snapshot().proactive_poll is False)

            # What a box holds that cannot be written is said with its name: nothing is armed,
            # and no command number is spent on it.
            lines.clear()
            bad = await controller.bip_run(
                "connect", {"host": "nope", "port": "80"}, on_line=lines.append
            )
            assert bad is None
            assert [(line.text, line.tone) for line in lines] == [
                ("HOST is an IPv4 address, like 192.168.1.10, not 'nope'", "err")
            ]
            assert ble.proactive_armed is None

            # The reader does not fetch the command: the wait runs out, and says so.
            logs.clear()
            lines.clear()
            asked = time.monotonic()
            waiting = {"host": "10.0.0.1", "port": "80", "wait": "1"}
            none = await controller.bip_run("connect", waiting, on_line=lines.append)
            assert none is None
            assert 1.0 <= time.monotonic() - asked < 3.0
            # The second command written: the first went to a device not there.
            assert ble.proactive_armed == bip.build_step("connect", options, number=2).data
            said = [line.text for line in lines]
            assert said[0] == "CONNECT · OPEN CHANNEL · TCP 10.0.0.1:80 · link at once"
            assert said[-2:] == [
                "the device took it",
                "no answer in 1 s: the reader has not fetched the command",
            ]
            assert lines[-1].tone == "warn"
            polls = [frame for frame in ble.sent_pa_frames() if frame.payload[0] == CcmPaOp.READ_TR]
            assert len(polls) >= 2  # asked for again and again...
            assert not [record for record in logs if "op=READ_TR" in record.message]  # ...quietly
            arms = [record.message for record in logs if "op=SET" in record.message]
            assert len(arms) == 1
            assert "data(30B)" in arms[0]
            assert any("Proactive command armed (30B)" in record.message for record in logs)

            # The reader answers: the TR is read as soon as the device keeps it, the command
            # numbered as the next one — its answer echoes it — and the answer is returned.
            logs.clear()
            lines.clear()
            asyncio.get_running_loop().call_later(
                0.4, setattr, ble, "proactive_tr", bytes.fromhex(OPENED_TR)
            )
            asked = time.monotonic()
            answer = await controller.bip_run(
                "connect", {"host": "10.0.0.1", "port": "80", "wait": "5"}, on_line=lines.append
            )
            assert time.monotonic() - asked < 3.0
            assert answer is not None
            assert (answer.channel, answer.link_up, answer.buffer) == (2, True, 512)
            said = [line.text for line in lines]
            assert said[0] == "CONNECT · OPEN CHANNEL · TCP 10.0.0.1:80 · link at once"
            assert said[1] == "armed  D0 1C 81 03 03 40 01"
            assert (said[6], said[8:]) == (
                "the device took it",
                [
                    "TR     81 03 03 40 01 82 02",
                    "       82 81 83 01 00 B8 02",
                    "       82 00 B9 02 02 00",
                    "performed successfully",
                    "channel 2 · link up",
                    "buffer 512 bytes",
                ],
            )
            assert re.fullmatch(r"answered within \d+\.\d s", said[7])
            # The answer read is an event of the log's own, as any read TR is.
            read = bytes.fromhex(OPENED_TR)
            assert logs[-1].message == f"Proactive TR read ({len(read)}B): {fmt_hex(read)}"
            assert not [record for record in logs if "op=READ_TR" in record.message]

            # A second click while a first is still waiting does nothing, and says so.
            lines.clear()
            asyncio.get_running_loop().call_later(
                0.4, setattr, ble, "proactive_tr", bytes.fromhex(CLOSED_TR)
            )
            first = asyncio.ensure_future(
                controller.bip_run(
                    "disconnect", {"channel": "2", "wait": "5"}, on_line=lines.append
                )
            )
            await asyncio.sleep(0.1)
            again = await controller.bip_run(
                "send", {"channel": "2", "data": "01"}, on_line=lines.append
            )
            assert again is None
            assert lines[-1].text == "a BIP step is already running: let it end first"
            closed = await first
            assert closed is not None
            assert closed.result == 0x00
            # Three commands armed in all: two connects and the disconnect — the click refused
            # while a step was running armed nothing.
            sets = [
                frame
                for frame in ble.sent_pa_frames()
                if frame.payload[:2] == b"\x00\x00"  # op=set, param=0
            ]
            assert len(sets) == 3
        finally:
            await controller.stop()
    finally:
        controller.capture.close()


@pytest.mark.parametrize(
    ("raised", "said"),
    [
        (ConnectionError("BLE link reset"), "the BLE link dropped"),
        (RuntimeError("the BLE stack gave up"), "the click went wrong: the BLE stack gave up"),
    ],
)
async def test_controller_says_a_bip_step_the_link_failed_under(
    raised: Exception, said: str
) -> None:
    """The link failing while a step waits for its answer — resetting, or the BLE stack giving
    up some other way — ends the step in a line; and the step is over: the next click is taken,
    and the front end running it is left with no exception to show."""

    class _FailsWhileWaiting(MockBleDevice):
        async def send_packet(self, payload: bytes) -> None:
            frame = CcmFrame.from_bytes(payload)
            if frame.msg_type is CcmMsgType.CTRL_PA and frame.payload[0] == CcmPaOp.READ_TR:
                raise raised
            await super().send_packet(payload)

    lines: list[bip.Line] = []
    controller = BridgeController(
        BridgeConfig(port=0), on_log=lambda record: None, ble_factory=_FailsWhileWaiting
    )
    try:
        controller.start()
        try:
            await wait_until(lambda: controller.is_ble_connected)
            assert await controller.bip_run("disconnect", {}, on_line=lines.append) is None
            assert [line.text for line in lines][-2:] == [
                "the device took it",
                said,
            ]
            assert lines[-1].tone == "err"
            # Not left running: the next click is taken, and ends the same way.
            lines.clear()
            assert await controller.bip_run("receive", {}, on_line=lines.append) is None
            assert lines[-1].text == said
        finally:
            await controller.stop()
    finally:
        controller.capture.close()


async def test_tui_proactive_controls_talk_to_the_device() -> None:
    """The Proactive tab: arm, read the TR, clear and the poll button, end to end."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)
        ble = created_ble[0]
        await wait_until(lambda: app.controller.snapshot().proactive_poll is False)
        await pilot.click("#ctrl-tab-proactive")

        # Arm: the box keeps what was typed until the device has taken it; then it is
        # the armed command the box shows.
        box = app.query_one("#proactive-input", Input)
        box.value = "81 03 01 02 00"
        await _click_below_the_decode_pane(pilot, "#act-pa-arm")
        await wait_until(lambda: ble.proactive_armed is not None)
        assert box.value == "81 03 01 02 00"

        # The poll button says what the device last answered, and flips with a click.
        poll_btn = app.query_one("#act-pa-poll", Button)
        assert poll_btn.label == "POLL:OFF"
        await _click_below_the_decode_pane(pilot, "#act-pa-poll")
        await wait_until(lambda: ble.proactive_poll is True)
        assert poll_btn.label == "POLL:ON"
        assert poll_btn.has_class("-selected")

        # A TR the reader sent is read out whole: a CTRL line of the exchange, not a row.
        ble.proactive_tr = bytes.fromhex("8103010200820183")
        rows_before = app.query_one("#apdu-table", DataTable).row_count
        await _click_below_the_decode_pane(pilot, "#act-pa-read")
        await wait_until(lambda: "Proactive TR read (8B)" in _log_text(app))
        assert app.query_one("#apdu-table", DataTable).row_count == rows_before

        # Clear disarms; the box comes to show nothing armed.
        await _click_below_the_decode_pane(pilot, "#act-pa-clear")
        await wait_until(lambda: ble.proactive_armed is None)
        await wait_until(lambda: box.value == "")


async def test_tui_proactive_refusals_are_said_on_the_screen() -> None:
    """What the box would not take stays in it, and a toast says why."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)
        await pilot.click("#ctrl-tab-proactive")

        # Not a proactive command: the text stays, and what is wrong with it is said.
        box = app.query_one("#proactive-input", Input)
        box.value = "ZZ"
        await _click_below_the_decode_pane(pilot, "#act-pa-arm")
        await pilot.pause(0.05)
        assert box.value == "ZZ"
        assert [(notice.message, notice.severity) for notice in app._notifications] == [
            ("Invalid proactive command hex: 'ZZ'", "error")
        ]


async def _choose_from(pilot: Pilot[Any], dropdown: Select[str], typed: str) -> None:
    """Choose from a dropdown the way the keyboard does: open it, type the option's name
    until the highlight is on it, and take it."""
    dropdown.focus()
    await pilot.press("enter")
    for char in typed:
        await pilot.press(char)
    await pilot.press("enter")
    await pilot.pause(0.05)


#: DISPLAY TEXT saying "Hello", the UICC to the terminal, as the builder writes it with its
#: defaults: the text in the 8-bit default alphabet, left for the user to clear.
BUILT_HELLO = "D0 11 81 03 01 21 80 82 02 81 82 8D 06 04 48 65 6C 6C 6F"


async def test_tui_builder_writes_what_it_builds_into_the_box() -> None:
    """The BUILDER under the actions: a command picked from its dropdown brings its
    parameters up with their defaults in them; Generate writes what was filled in into the
    box, as the ``D0`` container a card answers a FETCH with, and the DECODE pane reads it.
    What cannot be built is said on the screen, and the box keeps what it held."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(90, 30)) as pilot:
        await pilot.pause(0.05)
        controls = app.query_one("#controls-panel", ControlsPanel)
        await pilot.click("#ctrl-tab-proactive")
        await pilot.pause(0.05)
        box = controls.query_one("#proactive-input", Input)
        pane = controls.query_one("#pa-decode-view", Static)
        generate = controls.query_one("#act-pa-build", Button)
        fields = controls.query_one("#pa-build-fields", Vertical)
        dropdown = controls.query_one("#pa-build-cmd", Select)
        hint = controls.query_one("#pa-build-hint", Static)

        # Until a command is picked, there is no form and nothing to generate.
        assert generate.disabled
        assert not fields.children

        # DISPLAY TEXT: its parameters come up, each holding its default — the UICC to the
        # terminal, the text left for the user to clear, the text itself still to be typed.
        await _choose_from(pilot, dropdown, "display")
        assert dropdown.value == "display_text"
        assert not generate.disabled
        assert controls.query_one("#pa-build-source", Input).value == "81"
        assert controls.query_one("#pa-build-destination", Input).value == "82"
        assert str(controls.query_one("#pa-build-user_clear", Button).label) == "ON"
        text = controls.query_one("#pa-build-text", Input)
        assert text.value == ""
        assert text.placeholder == "needed"
        # A parameter's dropdown takes its own row, whole: what it holds is there to be read.
        coding = controls.query_one("#pa-build-coding", Select)
        row = coding.parent
        assert isinstance(row, Widget)
        assert (coding.region.y, coding.outer_size.height) == (row.region.y, 1)

        # The line under the dropdown says what the field that has the focus is for.
        controls.query_one("#pa-build-source", Input).focus()
        await pilot.pause(0.05)
        assert str(hint.content).startswith("SRC DEV:")

        # It keeps one height come which field has the focus — as many rows as the longest
        # of what it can say — so that the form under it stays put as the focus moves: what
        # it says fits in it, and a parameter without a hint leaves it the shorter line in
        # the same room.
        def rows_of(text: str) -> int:
            return len(textwrap.wrap(text, hint.content_size.width, break_on_hyphens=False))

        rows = hint.outer_size.height
        assert rows_of(str(hint.content)) <= rows
        text = controls.query_one("#pa-build-text", Input)
        text.focus()
        await pilot.pause(0.05)
        assert str(hint.content) == (
            "Pick a command: its parameters come up below, their defaults filled in"
        )
        assert rows_of(str(hint.content)) < rows
        assert hint.outer_size.height == rows

        # Generate writes the box, and the pane reads what it holds.
        text.focus()
        await pilot.press("H", "e", "l", "l", "o")
        await pilot.pause(0.05)
        await _click_below_the_decode_pane(pilot, "#act-pa-build")
        await pilot.pause(0.05)
        assert box.value == BUILT_HELLO
        assert "PROACTIVE COMMAND (DISPLAY TEXT)" in _static_text(pane)
        assert "48656c6c6f" in _static_text(pane)

        # A switch turned off goes into the bytes: with USER CLEAR off, the qualifier is 00.
        await _click_below_the_decode_pane(pilot, "#pa-build-user_clear")
        await _click_below_the_decode_pane(pilot, "#act-pa-build")
        await pilot.pause(0.05)
        assert box.value == "D0 11 81 03 01 21 00 82 02 81 82 8D 06 04 48 65 6C 6C 6F"

        # What cannot be built — the text left blank — is said, and the box keeps what it held.
        text = controls.query_one("#pa-build-text", Input)
        text.value = ""
        await _click_below_the_decode_pane(pilot, "#act-pa-build")
        await pilot.pause(0.05)
        assert box.value == "D0 11 81 03 01 21 00 82 02 81 82 8D 06 04 48 65 6C 6C 6F"
        assert [(notice.message, notice.severity) for notice in app._notifications] == [
            ("TEXT is needed", "error")
        ]

        # Enter in a box of the form is Generate, and a device of one's own goes in with it.
        text.value = "Hi"
        source = controls.query_one("#pa-build-source", Input)
        source.focus()
        source.value = "83"
        await pilot.press("enter")
        await pilot.pause(0.05)
        assert box.value == "D0 0E 81 03 01 21 00 82 02 83 82 8D 03 04 48 69"

        # Another command asks for the same devices: what was typed for them is kept.
        await _choose_from(pilot, dropdown, "more")
        assert controls.query_one("#pa-build-source", Input).value == "83"
        await _click_below_the_decode_pane(pilot, "#act-pa-build")
        await pilot.pause(0.05)
        assert box.value == "D0 09 81 03 01 02 00 82 02 83 82"


async def test_tui_builder_output_arms_on_the_device() -> None:
    """What the builder wrote arms as it is: the device takes the ``D0`` container whole, and
    the box comes to show it as the armed command."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)
        ble = created_ble[0]
        await pilot.click("#ctrl-tab-proactive")
        await _choose_from(pilot, app.query_one("#pa-build-cmd", Select), "display")
        app.query_one("#pa-build-text", Input).focus()
        await pilot.press("H", "e", "l", "l", "o")
        await _click_below_the_decode_pane(pilot, "#act-pa-build")
        await pilot.pause(0.05)
        box = app.query_one("#proactive-input", Input)
        assert box.value == BUILT_HELLO

        await _click_below_the_decode_pane(pilot, "#act-pa-arm")
        await wait_until(lambda: ble.proactive_armed is not None)
        assert ble.proactive_armed == bytes.fromhex("D0118103012180820281828D060448656C6C6F")
        assert box.value == BUILT_HELLO


#: What the RUN panel's boxes are filled with for a session: a channel to one address, and
#: "Hello\r\n" to send down it.
BIP_BOXES = {
    "#bip-host": "192.168.1.10",
    "#bip-port": "8080",
    "#bip-wait": "3",
    "#bip-data": "48 65 6C 6C 6F 0D 0A",
}
#: What each click of that session arms — a command a number — and what the terminal answers,
#: as pySim's own relay answers: the command's number echoed.
BIP_SESSION = (
    (
        "arm",
        "D0 09 81 03 01 02 00 82 02 81 82",
        "81 03 01 02 00 82 02 82 81 83 01 00",
    ),
    (
        "connect",
        "D0 1C 81 03 02 40 01 82 02 81 82 B5 01 03 B9 02 02 00 BE 05 21 C0 A8 01 0A BC 03 02 1F 90",
        "81 03 02 40 01 82 02 82 81 83 01 00 B8 02 82 00 B9 02 02 00",
    ),
    (
        "send",  # channel 2, as Connect's answer filled the CHANNEL box in
        "D0 12 81 03 03 43 01 82 02 81 22 B6 07 48 65 6C 6C 6F 0D 0A",
        "81 03 03 43 01 82 02 82 81 83 01 00 B7 01 F9",
    ),
    (
        "receive",
        "D0 0C 81 03 04 42 00 82 02 81 22 B7 01 FF",
        "81 03 04 42 00 82 02 82 81 83 01 00 B6 05 48 65 6C 6C 6F B7 01 00",
    ),
    (
        "disconnect",
        "D0 09 81 03 05 41 00 82 02 81 22",
        "81 03 05 41 00 82 02 82 81 83 01 00",
    ),
)


async def _click_settled(pilot: Pilot[Any], selector: str) -> None:
    """Click a button of the BIP RUN panel once the pane has settled where it scrolled to.
    The panel sits at the Proactive pane's bottom: in the moment after the scroll the layout
    still has the pane a row from its end — where the button is laid out, its border is drawn
    yet — and a click before the next refresh lands on that border."""
    button = pilot.app.query_one(selector, Button)
    seen = False
    for _ in range(20):
        button.scroll_visible(animate=False)
        await pilot.pause(0.05)
        x, y = button.region.offset
        under = pilot.app.screen.get_widget_at(x, y)[0] is button
        if under and seen:
            break
        seen = under
    await pilot.click(selector)


async def test_tui_bip_run_lists_a_session_in_order() -> None:
    """The BIP RUN panel: a click is one exchange — Arm the box's own command, then Connect,
    Send, Receive and Disconnect — and the RUN list holds the session in the order it ran, each
    exchange under the last.  The channel Connect opened fills the CHANNEL box for the steps
    after it; a click is one at a time; the list is the wipe's alone to clear."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 44)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)
        ble = created_ble[0]
        await wait_until(lambda: app.controller.snapshot().proactive_poll is False)
        await pilot.click("#ctrl-tab-proactive")
        runner = app.query_one("#bip-runner", BipRunner)
        view = app.query_one("#bip-run-view", Static)

        # The boxes hold a session's defaults, as the options the controller takes them.
        assert runner.options() == {
            "host": "",
            "port": "",
            "buffer": "512",
            "channel": "1",
            "data": "",
            "rx_len": "255",
            "wait": "10",
            "transport": "tcp",
            "link": "immediate",
            "coding": "hex",
        }
        assert _static_text(view) == "(no step run yet)"
        for selector, value in BIP_BOXES.items():
            app.query_one(selector, Input).value = value
        app.query_one("#proactive-input", Input).value = BIP_SESSION[0][1].lower()

        answers = iter(BIP_SESSION)
        fetched: list[bytes | None] = []
        #: For each step, whether its buttons were waiting with it, seen between its arm and
        #: its answer.
        waiting_with_it: list[bool] = []

        async def the_reader() -> None:
            """A moment after each command is armed, fetch it and answer it — with the TR the
            session has for it, a command at a time, in order."""
            while True:
                await asyncio.sleep(0.2)
                armed = ble.proactive_armed
                if armed is None or armed in fetched:
                    continue
                waiting_with_it.append(all(button.disabled for button in app.query(".bip-run-btn")))
                fetched.append(armed)
                await asyncio.sleep(0.3)
                ble.proactive_tr = bytes.fromhex(next(answers)[2])

        async def run_step(step: str, wanted: bytes, fetched_by_then: int) -> None:
            """Click the step's button, and wait its exchange out: the command armed, the
            reader fetching it, and the buttons — waiting with the step — taking clicks again
            once its answer is read."""
            button = app.query_one(f"#act-bip-{step}", Button)
            await _click_settled(pilot, f"#act-bip-{step}")
            await wait_until(lambda: ble.proactive_armed == wanted)
            await wait_until(lambda: len(fetched) == fetched_by_then, timeout=5.0)
            await wait_until(lambda: not button.disabled, timeout=5.0)

        reading = asyncio.ensure_future(the_reader())
        try:
            for number, (step, armed, _) in enumerate(BIP_SESSION, start=1):
                await run_step(step, bytes.fromhex(armed), number)
            assert waiting_with_it == [True] * len(BIP_SESSION)
            assert all(not button.disabled for button in app.query(".bip-run-btn"))
            assert app.query_one("#bip-channel", Input).value == "2"
        finally:
            reading.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await reading

        # The session, in the order it ran: a step's title to a line, the rest of it one
        # column in, an empty line between steps.
        said = _static_text(view).splitlines()
        assert [line for line in said if not line.startswith(" ")] == [
            "ARM · MORE TIME",
            "",
            "CONNECT · OPEN CHANNEL · TCP 192.168.1.10:8080 · link at once",
            "",
            "SEND · SEND DATA · channel 2 · 7 bytes",
            "",
            "RECEIVE · RECEIVE DATA · channel 2 · up to 255 bytes",
            "",
            "DISCONNECT · CLOSE CHANNEL · channel 2",
        ]
        # One exchange in the list: what was armed, that the device took it and when it was
        # answered, the response whole, and what it says.
        at = said.index("CONNECT · OPEN CHANNEL · TCP 192.168.1.10:8080 · link at once")
        exchange = said[at + 1 :]
        assert exchange[:6] == [
            " armed  D0 1C 81 03 02 40 01",
            "        82 02 81 82 B5 01 03",
            "        B9 02 02 00 BE 05 21",
            "        C0 A8 01 0A BC 03 02",
            "        1F 90",
            " the device took it",
        ]
        assert re.fullmatch(r" answered within \d+\.\d s", exchange[6])
        assert exchange[7:13] == [
            " TR     81 03 02 40 01 82 02",
            "        82 81 83 01 00 B8 02",
            "        82 00 B9 02 02 00",
            " performed successfully",
            " channel 2 · link up",
            " buffer 512 bytes",
        ]
        assert exchange[13] == ""  # the next step under an empty line
        for line in (
            " Tx buffer free: 249 bytes",
            " received 5 bytes",
            " rx     48 65 6C 6C 6F",
            ' "Hello"',
        ):
            assert line in said
        # Each exchange of the five said that it went well.
        assert said.count(" performed successfully") == 5

        # The wipe clears the list alone: what the device has armed stays as it is.
        await _click_settled(pilot, "#act-bip-wipe")
        await wait_until(lambda: _static_text(view) == "(no step run yet)")
        assert ble.proactive_armed == bytes.fromhex(BIP_SESSION[-1][1])

        def the_list_says(line: str) -> bool:
            return line in _static_text(view).splitlines()

        # What a box holds that cannot be written is said in the list, and nothing is armed.
        app.query_one("#bip-host", Input).value = "nope"
        await _click_settled(pilot, "#act-bip-connect")
        refused = " HOST is an IPv4 address, like 192.168.1.10, not 'nope'"
        await wait_until(lambda: the_list_says(refused))
        assert ble.proactive_armed == bytes.fromhex(BIP_SESSION[-1][1])
        assert not app.query_one("#act-bip-connect", Button).disabled

        # The reader does not fetch the command: the wait runs out, and the list says so —
        # the sixth command, as the five before it took a number each.
        app.query_one("#bip-host", Input).value = "192.168.1.10"
        app.query_one("#bip-wait", Input).value = "1"
        await _click_settled(pilot, "#act-bip-connect")
        unanswered = " no answer in 1 s: the reader has not fetched the command"
        await wait_until(lambda: the_list_says(unanswered), timeout=4.0)
        connect = app.query_one("#act-bip-connect", Button)
        await wait_until(lambda: not connect.disabled)
        assert ble.proactive_armed is not None
        assert ble.proactive_armed[:7] == bytes.fromhex("D0 1C 81 03 06 40 01")


async def test_tui_inspector_decodes_terminal_profile_bitmap() -> None:
    """Selecting a TERMINAL PROFILE APDU lists its decoded capabilities in the inspector."""
    tp_bytes = bytearray(15)
    tp_bytes[0] = 0x0B  # b1 Profile download, b2 SMS-PP, b4 Menu selection
    tp_bytes[6] = 0x20  # b6 RFU
    tp_bytes[12] = 0x62  # b2 GPRS bearer, b6-b8 3 channels
    tp_bytes[13] = 0x96  # b1-b5 22 chars down, b8 Screen Sizing Parameters
    tp_bytes[14] = 0xD0  # b1-b7 80 chars across, b8 Variable size fonts

    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        inspector = app.query_one("#inspector-body", Static)

        panel.add_record(
            apdu_record(
                TrafficKind.PROXY,
                Peer.READER,
                Peer.SWSIM,
                f"80100000{len(tp_bytes):02X}",
                cmd_data=tp_bytes.hex().upper(),
                sw="9000",
                index=1,
            )
        )
        await pilot.pause(0.05)
        rendered = _static_text(inspector)
        assert "TERMINAL PROFILE (15B, 9 supported, 1 RFU)" in rendered
        assert "Byte 1 (0B) Download" in rendered
        assert "Profile download" in rendered
        assert "3GPP: SMS-PP data download" in rendered
        assert "Menu selection" in rendered
        assert "Byte 7 (20)" in rendered
        assert "RFU" in rendered
        assert "Number of channels supported by terminal: 3" in rendered
        assert "Number of characters supported down the terminal display: 22" in rendered
        assert "Number of characters supported across the terminal display: 80" in rendered

        # The classes come first, each a glyph and its letter: only "e" is supported here
        # (the BIP byte 13), and class "a" is not — Byte 7 carries an RFU bit, no command.
        # The row wraps with the pane, so it is read whole.
        listed = rendered[rendered.index("CLASSES") : rendered.index("Byte 1 (0B)")]
        assert " ".join(listed.split()) == (
            "CLASSES ○a ○b ○c ○d ●e ○g ○h ○i ○j ○k ○l ○m ○n ○o ○q ○r ○s ○t ○u ○x ○z "
            "○aa ○ac ○ad ○af ○ag ○ah ○ai ○al ○am"
        )

        # Empty and all-zero TERMINAL PROFILE payloads say so cleanly.
        panel.add_record(
            apdu_record(
                TrafficKind.PROXY,
                Peer.READER,
                Peer.SWSIM,
                "8010000000",
                cmd_data="",
                sw="9000",
                index=2,
            )
        )
        await pilot.pause(0.05)
        assert "(no profile data)" in _static_text(inspector)

        panel.add_record(
            apdu_record(
                TrafficKind.PROXY,
                Peer.READER,
                Peer.SWSIM,
                "8010000004",
                cmd_data="00000000",
                sw="9000",
                index=3,
            )
        )
        await pilot.pause(0.05)
        assert "(no capabilities enabled)" in _static_text(inspector)

        # Non-TERMINAL PROFILE exchanges render without a TERMINAL PROFILE section.
        panel.add_record(_exchange(4))
        await pilot.pause(0.05)
        assert "TERMINAL PROFILE (" not in _static_text(inspector)


async def test_tui_controls_tabs_switch_preserve_drafts_and_show_live_badges() -> None:
    """Tabs switch by click or 1..4, keep unsaved drafts, reveal on shortcut, and show badges."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)
        ble = created_ble[0]
        await wait_until(lambda: app.controller.snapshot().proactive_poll is False)

        controls = app.query_one("#controls-panel", ControlsPanel)
        switcher = app.query_one("#ctrl-pages", ContentSwitcher)
        assert controls.tab_ids == ("bridge", "atr", "apdu", "proactive", "profile")
        assert (controls.active_tab, switcher.current) == ("bridge", "ctrl-pane-bridge")

        # Number keys switch tabs directly; draft text stays intact across switches.
        await pilot.press("3")
        assert (controls.active_tab, switcher.current) == ("apdu", "ctrl-pane-apdu")
        app.query_one("#xfer-input", Input).value = "00A40004"

        await pilot.press("1")
        assert (controls.active_tab, switcher.current) == ("bridge", "ctrl-pane-bridge")
        await pilot.click("#ctrl-tab-apdu")
        assert controls.active_tab == "apdu"
        assert app.query_one("#xfer-input", Input).value == "00A40004"

        # `t` focuses the ATR input directly, and unused digit keys leave the active tab intact.
        await pilot.press("9")
        assert controls.active_tab == "apdu"
        await pilot.press("t")
        assert controls.active_tab == "atr"
        assert app.query_one("#atr-input", Input).has_focus
        await pilot.press("escape")

        await pilot.press("4")
        assert controls.active_tab == "proactive"

        # Live badges mark active ATR override and proactive arm/poll state on tab headers.
        atr_tab = app.query_one("#ctrl-tab-atr", Button)
        pa_tab = app.query_one("#ctrl-tab-proactive", Button)
        assert "●" not in str(atr_tab.label)
        assert "●" not in str(pa_tab.label)
        assert "POLL" not in str(pa_tab.label)

        await app.controller.set_custom_atr("3B DF 96 80")
        await pilot.pause(0.05)
        assert "●" in str(atr_tab.label)
        await app.controller.set_custom_atr("")
        await pilot.pause(0.05)
        assert "●" not in str(atr_tab.label)

        app.query_one("#proactive-input", Input).value = "81 03 01 02 00"
        await _click_below_the_decode_pane(pilot, "#act-pa-arm")
        await wait_until(lambda: ble.proactive_armed is not None)
        await pilot.pause(0.05)
        assert "●" in str(pa_tab.label)
        assert "POLL" not in str(pa_tab.label)

        await _click_below_the_decode_pane(pilot, "#act-pa-poll")
        await wait_until(lambda: ble.proactive_poll is True)
        await pilot.pause(0.05)
        assert "●" in str(pa_tab.label)
        assert "POLL" in str(pa_tab.label)
        # Re-laid out after the label grew: both markers appear on screen, not clipped.
        tab_strip = "\n".join(_screenshot_lines(app.export_screenshot()))
        assert "Proactive" in tab_strip
        assert "POLL" in tab_strip

        await _click_below_the_decode_pane(pilot, "#act-pa-clear")
        await wait_until(lambda: ble.proactive_armed is None)
        await pilot.pause(0.05)
        assert "●" not in str(pa_tab.label)
        assert "POLL" in str(pa_tab.label)


async def test_tui_controls_accepts_extra_tabs_via_control_tab_interface() -> None:
    """Adding a new Controls tab requires only one ControlTab definition."""

    def compose_custom() -> ComposeResult:
        with Horizontal(classes="ctrl-row"):
            yield Static("custom-body", id="custom-tab-status")

    def update_custom(panel: ControlsPanel, snap: BridgeSnapshot) -> None:
        panel.query_one("#custom-tab-status", Static).update(f"mode={snap.mode.value}")

    extra = ControlTab(
        id="custom",
        label="Custom",
        compose=compose_custom,
        badge=lambda snap: Text("ON", style="bold green") if snap.fallback_passthrough else None,
        update=update_custom,
    )

    with pytest.raises(ValueError, match="at least one"):
        ControlsPanel(tabs=())
    with pytest.raises(ValueError, match="Duplicate"):
        ControlsPanel(extra_tabs=(extra, extra))
    with pytest.raises(ValueError, match="Unknown initial"):
        ControlsPanel(initial_tab="missing")

    app = BridgeTuiApp(
        BridgeConfig(port=0),
        ble_factory=_ble_client_factory([]),
        extra_control_tabs=(extra,),
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        controls = app.query_one("#controls-panel", ControlsPanel)
        assert controls.tab_ids == ("bridge", "atr", "apdu", "proactive", "profile", "custom")
        custom_btn = app.query_one("#ctrl-tab-custom", Button)
        assert "6 Custom" in str(custom_btn.label)
        assert "ON" in str(custom_btn.label)

        # Digit 6 activates the 6th tab automatically, and snapshots refresh its body.
        await pilot.press("6")
        assert controls.active_tab == "custom"
        assert _static_text(app.query_one("#custom-tab-status", Static)) == (
            f"mode={app.controller.mode.value}"
        )


def test_controls_tab_rows_are_packed_to_the_available_width() -> None:
    """Tabs take as few rows as the width allows; a tab too wide for it stands alone."""
    tabs = controls.DEFAULT_CONTROL_TABS
    # Widths as the stylesheet renders them: the number prefix, label, worst-case badge
    # allowance, and 2 cells of button padding.
    widths = [controls._estimated_tab_width(i, t) for i, t in enumerate(tabs, start=1)]
    assert widths == [10, 9, 8, 20, 13]

    # Wide panel: one row holding everything, joined by 1-cell margins.
    everything = sum(widths) + len(widths) - 1
    assert controls._pack_tab_rows(tabs, everything) == [
        [(1, tabs[0]), (2, tabs[1]), (3, tabs[2]), (4, tabs[3]), (5, tabs[4])]
    ]
    # The rows' fallback budget (_TAB_ROW_BUDGET, 36 cells, guessed before the panel's
    # width is known): Bridge, ATR and APDU share the first row, Proactive and Profile
    # the second.
    assert _row_tab_ids(controls._pack_tab_rows(tabs, 36)) == [
        ["bridge", "atr", "apdu"],
        ["proactive", "profile"],
    ]
    # Narrower: rows scatter one tab at a time as they stop fitting.
    assert _row_tab_ids(controls._pack_tab_rows(tabs, 30)) == [
        ["bridge", "atr", "apdu"],
        ["proactive"],
        ["profile"],
    ]
    assert _row_tab_ids(controls._pack_tab_rows(tabs, 20)) == [
        ["bridge", "atr"],
        ["apdu"],
        ["proactive"],
        ["profile"],
    ]
    # A tab wider than the whole budget keeps its own row rather than being cut.
    wide = ControlTab(id="wide", label="A Rather Long Label", compose=lambda: iter(()))
    assert _row_tab_ids(controls._pack_tab_rows((tabs[0], wide), 8)) == [
        ["bridge"],
        ["wide"],
    ]


def _row_tab_ids(rows: list[list[tuple[int, ControlTab]]]) -> list[list[str]]:
    return [[tab.id for _index, tab in row] for row in rows]


def _row_tab_ids_rows(app: BridgeTuiApp) -> list[list[str]]:
    """The tab ids as the buttons sit in the panel's rows right now."""
    rows: list[list[str]] = []
    for row in app.query(".ctrl-tab-row"):
        rows.append([(button.id or "").removeprefix("ctrl-tab-") for button in row.query(Button)])
    return rows


async def test_tui_controls_tab_rows_repack_as_the_panel_is_resized() -> None:
    """The tab rows merge as Controls grows and scatter as it shrinks, keeping the selected
    tab, its focus, and the badges the snapshots gave the buttons."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        controls = app.query_one("#controls-panel", ControlsPanel)

        # The stylesheet's percent panel (40% of the 128 here: 51 cells) — Bridge, ATR and
        # APDU on the first row.
        assert controls.outer_size.width == 51
        assert _row_tab_ids_rows(app) == [
            ["bridge", "atr", "apdu"],
            ["proactive", "profile"],
        ]

        # Select the proactive tab and put the focus on its button: both must survive.
        await pilot.click("#ctrl-tab-proactive")
        await pilot.pause(0.05)
        assert controls.active_tab == "proactive"
        assert app.query_one("#ctrl-tab-proactive", Button).has_focus

        # Narrowed to the minimum: APDU leaves Proactive's row.
        await _drag(pilot, "#controls-panel", "right", -(51 - CONTROLS_MIN_WIDTH))
        await wait_until(lambda: controls.outer_size.width == CONTROLS_MIN_WIDTH)
        await pilot.pause(0.05)
        assert _row_tab_ids_rows(app) == [
            ["bridge", "atr", "apdu"],
            ["proactive"],
            ["profile"],
        ]
        assert app.query_one("#ctrl-tab-proactive", Button).has_class("-selected")
        assert app.query_one("#ctrl-tab-proactive", Button).has_focus

        # Grown wide: everything merges back into the first row.
        await _drag(pilot, "#controls-panel", "right", 68 - CONTROLS_MIN_WIDTH)
        await wait_until(lambda: controls.outer_size.width == 68)
        await pilot.pause(0.05)
        assert _row_tab_ids_rows(app) == [["bridge", "atr", "apdu", "proactive", "profile"]]
        assert app.query_one("#ctrl-tab-proactive", Button).has_class("-selected")
        assert app.query_one("#ctrl-tab-proactive", Button).has_focus

        # A badge a snapshot gave a button stays on it across the repack.
        await app.controller.set_custom_atr("3B DF 96 80")
        await wait_until(lambda: "●" in str(app.query_one("#ctrl-tab-atr", Button).label))
        await _drag(pilot, "#controls-panel", "right", -(68 - 51))
        await wait_until(lambda: controls.outer_size.width == 51)
        await pilot.pause(0.05)
        assert "●" in str(app.query_one("#ctrl-tab-atr", Button).label)
        # And the tab still opens what it did: switching works on the rebuilt rows.
        await pilot.click("#ctrl-tab-bridge")
        assert controls.active_tab == "bridge"


def _direct_terminal_profile(payload: bytes) -> bytes:
    """Build a DIRECT-mode relayed TERMINAL PROFILE exchange carrying ``payload``."""
    cmd = bytes((0x80, 0x10, 0x00, 0x00, len(payload))) + payload
    return bytes((0x01,)) + struct.pack(">H", len(cmd)) + cmd + b"\x90\x00"


async def test_tui_profile_tab_shows_empty_then_latest_terminal_profile_at_full_height() -> None:
    """The Profile tab shares Controls' full workspace height, starts empty, updates on each
    TERMINAL PROFILE, and always displays the most recent one."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)
        ble = created_ble[0]
        controls = app.query_one("#controls-panel", ControlsPanel)
        apdu = app.query_one("#apdu-panel", ApduFlowPanel)
        profile_tab = app.query_one("#ctrl-tab-profile", Button)
        view = app.query_one("#tp-view", Static)

        full_height = controls.outer_size.height
        assert full_height == apdu.outer_size.height

        # Before any TERMINAL PROFILE arrives: empty notice, no badge, full workspace height.
        assert app.controller.snapshot().terminal_profile is None
        assert "●" not in str(profile_tab.label)
        await pilot.press("5")
        await pilot.pause(0.05)
        assert controls.active_tab == "profile"
        assert "Not received yet" in _static_text(view)
        assert controls.outer_size.height == full_height

        # First TERMINAL PROFILE arrives while viewing the Profile tab.
        tp1 = bytearray(15)
        tp1[0] = 0x0B  # Download: b1, b2, b4
        tp1[6] = 0x20  # Byte 7 b6 RFU
        tp1[12] = 0x62  # Byte 13: GPRS + 3 channels
        tp1[13] = 0x96  # Byte 14: 22 rows + Screen sizing
        tp1[14] = 0xD0  # Byte 15: 80 cols + VarFont
        await ble.inject_packet(_direct_terminal_profile(bytes(tp1)))
        await wait_until(lambda: app.controller.snapshot().terminal_profile is not None)
        await pilot.pause(0.05)

        assert "●" in str(profile_tab.label)
        assert controls.outer_size.height == full_height
        rendered1 = _static_text(view)
        assert "TERMINAL PROFILE" in rendered1
        assert "15B" in rendered1
        assert "9 features" in rendered1
        assert "1 RFU" in rendered1
        assert "22x80 · VarFont" in rendered1
        assert "3ch · GPRS" in rendered1
        assert "3GPP: SMS-PP data download" in rendered1
        assert "Latest #" not in rendered1
        assert "CLASSES  ○a ○b ○c ○d ●e ○g" in rendered1

        # Switching back to Bridge keeps full height intact.
        await pilot.press("1")
        await pilot.pause(0.05)
        assert controls.outer_size.height == full_height

        # A second TERMINAL PROFILE replaces the first and marks it as Latest #2.
        tp2 = bytearray(36)
        tp2[2] = 0x01  # Byte 3 b1 DISPLAY TEXT
        tp2[35] = 0x08  # Byte 36 b4 5G Slice(s) information
        await ble.inject_packet(_direct_terminal_profile(bytes(tp2)))
        await wait_until(
            lambda: (tp := app.controller.snapshot().terminal_profile) is not None and tp.count == 2
        )
        assert controls.outer_size.height == full_height

        await pilot.press("5")
        await pilot.pause(0.05)
        assert controls.outer_size.height == full_height
        rendered2 = _static_text(view)
        assert "36B" in rendered2
        assert "Latest #2" in rendered2
        assert "5G/NG-RAN" in rendered2
        assert "DISPLAY TEXT" in rendered2
        assert "22x80" not in rendered2  # first profile was replaced by the latest

        # Local maintenance CLA=0xF0 INS=0x10 is ignored as a TERMINAL PROFILE.
        local_f010 = (
            bytes((0x01,)) + struct.pack(">H", 5) + bytes.fromhex("F010000000") + b"\x90\x00"
        )
        await ble.inject_packet(local_f010)
        await pilot.pause(0.05)
        tp_now = app.controller.snapshot().terminal_profile
        assert tp_now is not None
        assert tp_now.count == 2


async def test_tui_vim_keys_walk_the_table_as_its_arrows_do() -> None:
    """With the table selected — it has the focus — `k` and `j` are `↑` and `↓` (the following
    of the newest row hears of them, and the inspector reads the row) and `h` and `l` are
    `←` and `→`: while the table is the one selected, `l` is not the log's."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        table = app.query_one("#apdu-table", DataTable)
        inspector = app.query_one("#inspector-body", Static)
        follow = app.query_one("#btn-follow", Button)
        log = app.query_one("#event-panel", EventLogPanel)
        for index in range(1, 6):
            panel.add_record(_exchange(index))
        await pilot.pause(0.05)
        assert follow.label == "Follow: ON"

        # `k` walks up as `↑` does: the following ends, and the inspector reads that row.
        table.focus()
        await pilot.press("k", "k")
        await pilot.pause(0.05)
        assert follow.label == "Follow: OFF"
        assert table.cursor_row == 2
        assert _static_text(inspector).startswith("#3 ")
        # A row that arrives leaves the cursor where `k` put it.
        panel.add_record(_exchange(6))
        await pilot.pause(0.05)
        assert table.cursor_row == 2

        # `j` walks down as `↓` does; back on the newest row, the rows are followed again.
        for _ in range(3):
            await pilot.press("j")
        await pilot.pause(0.05)
        assert table.cursor_row == table.row_count - 1
        assert follow.label == "Follow: ON"
        assert _static_text(inspector).startswith("#6 ")

        # `l` and `h` scroll the table as `→` and `←` do, and hide no log.
        assert table.max_scroll_x > 0  # the columns run past the panel at this width
        await pilot.press("l")
        await pilot.wait_for_scheduled_animations()
        assert table.scroll_x > 0
        await pilot.press("h")
        await pilot.wait_for_scheduled_animations()
        assert table.scroll_x == 0
        assert not log.has_class("-hidden")


async def test_tui_vim_keys_scroll_the_log_the_inspector_the_profile_and_the_atr() -> None:
    """Once selected, the log, the inspector and the Profile tab scroll with `j` and `k` as
    with `↓` and `↑`, and the Controls' ATR tab goes along with `l` and `h`."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    # Narrow enough that the longest ATR there is runs past its row.
    async with app.run_test(size=(90, 30)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)
        ble = created_ble[0]
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        log = app.query_one("#event-panel", EventLogPanel)
        log_view = app.query_one("#event-log", RichLog)
        inspector = app.query_one("#inspector-scroll", VimScroll)
        profile = app.query_one("#tp-scroll", VimScroll)
        controls = app.query_one("#controls-panel", ControlsPanel)
        atr = controls.query_one("#atr-current", AtrScroller)

        # Each holds more than it shows: a log of many lines, a profile with every bit set, an
        # exchange with a long response, a 33-byte ATR.
        for number in range(40):
            log.append_record(LogRecord(EventKind.SYS, f"line {number}"))
        await ble.inject_packet(_direct_terminal_profile(bytes((0xFF,)) * 15))
        await wait_until(lambda: app.controller.snapshot().terminal_profile is not None)
        await pilot.pause(0.1)  # its exchange is a row by now, which the bridge numbered 1
        panel.add_record(replace(_exchange(2), resp_data=bytes(range(120))))
        await pilot.press("2")  # the ATR tab, laid out so its scroller can overflow
        controls.update_snapshot(
            replace(app.controller.snapshot(), atr=bytes((0x3B,)) + bytes(range(1, 33)))
        )
        await pilot.pause(0.1)
        assert atr.max_offset > 0  # while its tab is the one shown; a hidden pane is 0 wide
        await pilot.press("5")  # the Profile tab, whose analysis is longer than its pane
        await pilot.pause(0.1)

        # The log sits at its end, where its newest line went; the others at their start.
        assert log_view.max_scroll_y > 0
        assert log_view.scroll_y == log_view.max_scroll_y
        assert (inspector.scroll_y, profile.scroll_y) == (0, 0)
        assert inspector.max_scroll_y > 0
        assert profile.max_scroll_y > 0
        assert _static_text(app.query_one("#inspector-body", Static)).startswith("#2 ")

        log_view.focus()
        await pilot.press("k")
        await pilot.wait_for_scheduled_animations()
        assert log_view.scroll_y < log_view.max_scroll_y
        await pilot.press("j")
        await pilot.wait_for_scheduled_animations()
        assert log_view.scroll_y == log_view.max_scroll_y

        inspector.focus()
        await pilot.press("j")
        await pilot.wait_for_scheduled_animations()
        assert inspector.scroll_y > 0
        await pilot.press("k")
        await pilot.wait_for_scheduled_animations()
        assert inspector.scroll_y == 0

        profile.focus()
        await pilot.press("j")
        await pilot.wait_for_scheduled_animations()
        assert profile.scroll_y > 0

        await pilot.press("2")  # back to the ATR tab, whose scroller takes the keys
        atr.focus()
        await pilot.press("l")
        assert atr.offset_x > 0
        await pilot.press("h")
        assert atr.offset_x == 0


async def test_tui_a_selected_panel_keeps_its_l_even_where_it_has_nothing_to_scroll() -> None:
    """`l` is the app's key for the event log, except in a selected panel, where it is `→`.
    With something to scroll or without, no selected panel passes the key on: the log is
    hidden only from elsewhere, as before."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    # Wide enough for every column of the table, with nothing in any panel to scroll.
    async with app.run_test(size=(220, 44)) as pilot:
        await pilot.pause(0.05)
        table = app.query_one("#apdu-table", DataTable)
        log = app.query_one("#event-panel", EventLogPanel)
        assert table.max_scroll_x == 0
        await pilot.press("5")  # the Profile tab, so that its scroll can take the focus

        for selector, tab_key in (
            ("#apdu-table", None),
            ("#inspector-scroll", None),
            ("#event-log", None),
            ("#tp-scroll", None),
            ("#atr-current", "2"),  # its tab first: a hidden pane cannot take the focus
        ):
            if tab_key is not None:
                await pilot.press(tab_key)
            app.query_one(selector, Widget).focus()
            await pilot.press("l", "h", "j", "k")
            await pilot.pause(0.05)
            assert not log.has_class("-hidden"), selector

        # From the controls, where `h` `j` `k` `l` are no panel's keys, `l` hides the log still.
        app.query_one("#ctrl-tab-bridge", Button).focus()
        await pilot.press("l")
        assert log.has_class("-hidden")
        await pilot.press("l")
        assert not log.has_class("-hidden")


async def test_tui_the_selected_panel_shows_where_the_vim_keys_go() -> None:
    """The panel that has the focus — the one whose `h` `j` `k` `l` are the arrow keys — is
    framed in blue; inside APDU Flow, the inspector's title says when it is that one."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)
        controls = app.query_one("#controls-panel", ControlsPanel)
        apdu = app.query_one("#apdu-panel", ApduFlowPanel)
        log = app.query_one("#event-panel", EventLogPanel)
        title = app.query_one("#inspector-title", Static)
        idle, selected = Color(0x30, 0x36, 0x3D), Color(0x58, 0xA6, 0xFF)

        def frames() -> tuple[Color, Color, Color]:
            """The frame colours of Controls, APDU Flow and the event log."""
            return (
                controls.styles.border_top[1],
                apdu.styles.border_top[1],
                log.styles.border_top[1],
            )

        # The focus starts on a controls tab button, so Controls is the one framed.
        assert app.focused is app.query_one("#ctrl-tab-bridge", Button)
        assert frames() == (selected, idle, idle)
        assert title.styles.background == Color(0x16, 0x1B, 0x22)

        app.query_one("#apdu-table", DataTable).focus()
        await pilot.pause(0.05)
        assert frames() == (idle, selected, idle)
        assert title.styles.background == Color(0x16, 0x1B, 0x22)

        # The inspector lies inside APDU Flow: that panel stays framed, and the title lights up.
        app.query_one("#inspector-scroll", VimScroll).focus()
        await pilot.pause(0.05)
        assert frames() == (idle, selected, idle)
        assert title.styles.background == Color(0x1F, 0x6F, 0xEB)

        app.query_one("#event-log", RichLog).focus()
        await pilot.pause(0.05)
        assert frames() == (idle, idle, selected)
        assert title.styles.background == Color(0x16, 0x1B, 0x22)


async def test_tui_the_theme_is_github_dark_and_none_other_may_be_picked() -> None:
    """The app is GitHub Dark from its first frame, the only scheme there is: the
    palette's Theme command is gone, and asking for another scheme finds none."""
    app = BridgeTuiApp(BridgeConfig(port=0), ble_factory=_ble_client_factory([]))
    async with app.run_test(size=(130, 38)):
        await asyncio.sleep(0)
        assert app.theme == "github-dark"
        assert list(app.available_themes) == ["github-dark"]
        # The app is dark, and the widgets' colour names mean GitHub Dark's colours.
        assert app.current_theme.dark
        assert app.ansi_theme.background_color.hex == "#0d1117"
        assert app.ansi_theme.ansi_colors[6].hex == "#39c5cf"  # cyan
        # The system commands the palette offers: Quit and Keys, and no Theme to pick.
        commands = {command.title for command in app.get_system_commands(app.screen)}
        assert "Theme" not in commands


# -- Choosing a device out of the list ----------------------------------------------


#: Another device of ours, a test puts in range next to the mock one.
_OTHER = "AA:BB:CC:DD:EE:02"


def _device_rows(picker: DevicePickerScreen) -> list[str]:
    """What the list shows, a row at a time."""
    options = picker.query_one("#device-list", OptionList).options
    return [str(option.prompt) for option in options]


def _status_text(picker: DevicePickerScreen) -> str:
    return _static_text(picker.query_one("#device-status", Static))


def _linked_to(device: MockBleDevice) -> list[str]:
    """Addresses of the devices the mock was linked to, in order."""
    return [linked.address for linked in device.linked_to]


async def test_tui_with_no_device_named_lists_the_devices_in_range_to_choose_from() -> None:
    """No device asked for: the TUI comes up with the devices in range listed, and links to
    the one chosen."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, device_name=None, reconnect_interval=0.05),
        ble_factory=_ble_client_factory(created_ble),
    )

    def rows_shown() -> int:
        """Rows on the device list, once that is up."""
        screen = app.screen
        return len(_device_rows(screen)) if isinstance(screen, DevicePickerScreen) else 0

    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and isinstance(app.screen, DevicePickerScreen))
        picker = app.screen
        assert isinstance(picker, DevicePickerScreen)
        assert not app.controller.is_ble_connected
        assert "Scanning… 1 device found" in _status_text(picker)

        discovery = created_ble[0].discovery
        discovery.see("JBL Live", _OTHER, rssi=-71)
        discovery.see("Other reader", "AA:BB:CC:DD:EE:03", candidate=True, rssi=-66)
        await wait_until(lambda: rows_shown() == 3)
        # What looks like ours comes first, the rest by signal; the address tells them apart.
        rows = _device_rows(picker)
        assert rows[0].startswith("● BadSIM-1337")
        assert rows[1].startswith("● Other reader")
        assert "AA:BB:CC:DD:EE:03" in rows[1]
        assert rows[2].startswith("  JBL Live")
        assert "-71 dBm" in rows[2]
        assert "Scanning… 3 devices found" in _status_text(picker)

        # With nothing to go back to there is no way back: Esc leaves the list up, and Back
        # is not offered.
        assert picker.query_one("#device-back", Button).display is False
        await pilot.press("escape")
        await pilot.pause(0.05)
        assert app.screen is picker

        # `j` moves as `↓` does; Enter links to the device it has come to, and the list goes down.
        await pilot.press("j", "enter")
        await wait_until(lambda: app.controller.is_ble_connected)
        await pilot.pause(0.1)
        assert not isinstance(app.screen, DevicePickerScreen)
        assert _linked_to(created_ble[0]) == ["AA:BB:CC:DD:EE:03"]
        # The status bar names it with the end of its address: two may go by the same name.
        shown = _static_text(app.query_one("#stat-ble", Static))
        assert "● CONNECTED" in shown
        assert "Other reader (DD:EE:03)" in shown

        # The link drops: gone back to silently, to that same device, without asking again.
        created_ble[0].is_connected = False
        created_ble[0].on_disconnect()
        await wait_until(lambda: created_ble[0].connects == 2 and app.controller.is_ble_connected)
        assert not isinstance(app.screen, DevicePickerScreen)
        assert _linked_to(created_ble[0]) == ["AA:BB:CC:DD:EE:03"] * 2

        # `d` asks for the list; linked already, it says so, and there is a way back now.
        await pilot.press("d")
        await wait_until(lambda: isinstance(app.screen, DevicePickerScreen))
        picker = app.screen
        assert isinstance(picker, DevicePickerScreen)
        assert "Linked to Other reader" in _status_text(picker)
        assert picker.query_one("#device-back", Button).display is True
        await pilot.press("escape")
        await pilot.pause(0.05)
        assert not isinstance(app.screen, DevicePickerScreen)
        assert app.controller.is_ble_connected


async def test_tui_device_button_lists_the_devices_and_a_choice_switches_to_it() -> None:
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)
        created_ble[0].discovery.see("Other reader", _OTHER, candidate=True)

        await pilot.click("#act-device")
        await wait_until(lambda: isinstance(app.screen, DevicePickerScreen))
        picker = app.screen
        assert isinstance(picker, DevicePickerScreen)

        # A row down is the other reader: Enter links to it in place of the one linked to.
        await pilot.press("down", "enter")
        await wait_until(lambda: created_ble[0].connects == 2 and app.controller.is_ble_connected)
        await pilot.pause(0.1)
        assert not isinstance(app.screen, DevicePickerScreen)
        assert _linked_to(created_ble[0]) == [MOCK_ADDRESS, _OTHER]
        assert "Other reader (DD:EE:02)" in _static_text(app.query_one("#stat-ble", Static))


class _RefusesOne(MockBleDevice):
    """Will not be linked to at the one address; any other device is fine."""

    async def connect_to(self, device: BLEDevice) -> None:
        if device.address == _OTHER:
            self.linked_to.append(device)
            raise RuntimeError("GATT error 133")
        await super().connect_to(device)


async def test_tui_a_device_that_could_not_be_linked_leaves_the_list_up_saying_why() -> None:
    created_ble: list[MockBleDevice] = []

    def _ble_factory(*args: Any, **kwargs: Any) -> MockBleDevice:
        client = _RefusesOne(*args, **kwargs)
        created_ble.append(client)
        return client

    app = BridgeTuiApp(
        BridgeConfig(port=0, device_name=None, reconnect_interval=0.05), ble_factory=_ble_factory
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and isinstance(app.screen, DevicePickerScreen))
        picker = app.screen
        assert isinstance(picker, DevicePickerScreen)
        # Heard the more strongly, the device that will refuse comes first.  The highlight
        # stays on the device it was on, which that moved a row down.
        created_ble[0].discovery.see("Other reader", _OTHER, candidate=True, rssi=-40)
        await wait_until(lambda: len(_device_rows(picker)) == 2)
        assert picker.query_one("#device-list", OptionList).highlighted == 1

        await pilot.press("up", "enter")
        await wait_until(lambda: "GATT error 133" in _status_text(picker))
        await pilot.pause(0.1)
        # Tried the once, and not again by itself: the list stays up, says why, takes another.
        assert app.screen is picker
        assert _linked_to(created_ble[0]) == [_OTHER]
        assert picker.query_one("#device-back", Button).display is False  # nothing to go back to

        await pilot.press("down", "enter")
        await wait_until(lambda: app.controller.is_ble_connected)
        await pilot.pause(0.1)
        assert not isinstance(app.screen, DevicePickerScreen)
        assert _linked_to(created_ble[0]) == [_OTHER, MOCK_ADDRESS]


async def test_tui_device_list_over_the_quit_prompt_goes_down_with_the_link() -> None:
    """The list may come up over the quit prompt; the link takes it down and leaves the prompt.

    A modal screen keeps every key and click to itself, so the list, itself modal, can only
    ever come up over another dialog, never have one come up over it.
    """

    class _AnswersWhenTold(MockBleDevice):
        """Comes to the first try only once the test says whether it will be linked to."""

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.answer: asyncio.Event = asyncio.Event()
            self.refuse = True

        async def connect(self) -> None:
            await self.answer.wait()
            self.answer.clear()
            if self.refuse:
                raise RuntimeError("device not found")
            await super().connect()

    def _ble_factory(*args: Any, **kwargs: Any) -> _AnswersWhenTold:
        client = _AnswersWhenTold(*args, **kwargs)
        created_ble.append(client)
        return client

    created_ble: list[_AnswersWhenTold] = []
    app = BridgeTuiApp(BridgeConfig(port=0, reconnect_interval=30.0), ble_factory=_ble_factory)
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble))
        ble = created_ble[0]

        # An APDU no save has written keeps the session unsaved, and the first try is
        # still waiting for the device when quitting asks about it.
        await ble.inject_packet(_DIRECT_GET_CHALLENGE)
        await pilot.pause(0.05)
        await pilot.press("q")
        await pilot.pause(0.2)
        assert isinstance(app.screen, QuitPromptScreen)

        # It comes to nothing: nothing was linked yet, so the list comes up, over the prompt.
        ble.answer.set()
        await wait_until(lambda: isinstance(app.screen, DevicePickerScreen))
        picker = app.screen
        assert isinstance(picker, DevicePickerScreen)
        await pilot.pause(0.2)  # up on the stack at once; shown once mounted
        assert "still trying BadSIM-1337" in _status_text(picker)

        # Linked to at the next try: the list goes down, and the prompt is where it was.
        ble.refuse = False
        ble.answer.set()
        app.controller.reconnect_ble()
        await wait_until(lambda: app.controller.is_ble_connected)
        await pilot.pause(0.1)
        assert isinstance(app.screen, QuitPromptScreen)

        await pilot.press("escape")
        await pilot.pause(0.2)
        assert not isinstance(app.screen, QuitPromptScreen)
        assert not isinstance(app.screen, DevicePickerScreen)
        assert app.controller.is_ble_connected


async def test_tui_a_device_gone_from_range_when_chosen_leaves_the_list_for_another() -> None:
    """A row whose device is no longer heard is no choice: it goes off the list, which stays up
    and takes the next one."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, device_name=None, reconnect_interval=0.05),
        ble_factory=_ble_client_factory(created_ble),
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and isinstance(app.screen, DevicePickerScreen))
        picker = app.screen
        assert isinstance(picker, DevicePickerScreen)
        discovery = created_ble[0].discovery
        discovery.see("Other reader", _OTHER, candidate=True, rssi=-40)
        rows = picker.query_one("#device-list", OptionList)
        await wait_until(lambda: len(rows.options) == 2)
        # Heard the more strongly, the other reader is first; the highlight stays on the mock.
        assert rows.highlighted == 1

        # It leaves range where nothing else advertises, so the list still shows it when chosen.
        discovery.in_range.pop(_OTHER.lower())
        await pilot.press("up", "enter")
        await wait_until(lambda: len(rows.options) == 1)
        assert _device_rows(picker)[0].startswith("● BadSIM-1337")
        assert app.screen is picker
        assert created_ble[0].linked_to == []

        # The choice is free again, on the device the highlight went to with the list.
        await pilot.press("enter")
        await wait_until(lambda: app.controller.is_ble_connected)
        await pilot.pause(0.1)
        assert not isinstance(app.screen, DevicePickerScreen)
        assert _linked_to(created_ble[0]) == [MOCK_ADDRESS]


async def test_tui_the_list_with_no_way_back_is_left_by_ctrl_q() -> None:
    """With nothing to go back to, the list keeps every key of the screen to itself, `q`
    included; Ctrl+Q is Textual's own from anywhere, and quits as from the screen beneath:
    the question about the session comes up over the list."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, device_name=None, reconnect_interval=0.05),
        ble_factory=_ble_client_factory(created_ble),
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and isinstance(app.screen, DevicePickerScreen))
        picker = app.screen
        assert isinstance(picker, DevicePickerScreen)
        assert "Ctrl+Q quit" in _static_text(picker.query_one("#device-hint", Static))

        await pilot.press("q")
        await pilot.pause(0.1)
        assert app.screen is picker
        assert app.is_running

        # The question is about the APDUs no save has written; one is all it takes.
        await created_ble[0].inject_packet(_DIRECT_GET_CHALLENGE)
        await pilot.pause(0.05)
        await pilot.press("ctrl+q")
        await wait_until(lambda: isinstance(app.screen, QuitPromptScreen))
        # Kept from the list underneath; answering the question is what ends the run.
        assert picker in app.screen_stack
        await pilot.click("#quit-discard")
        await wait_until(lambda: not app.is_running)
    assert app.return_code == 0
    assert not app.controller.server.running
    assert created_ble[0].linked_to == []


# -- Offline, and loading a saved capture --------------------------------------------


async def test_tui_offline_puts_the_list_down_and_asks_for_the_devices_again() -> None:
    """The picker's Offline: the list goes down with no link made, the main UI is there
    on its own, and `d` lists the devices again."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, device_name=None, reconnect_interval=0.05),
        ble_factory=_ble_client_factory(created_ble),
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and isinstance(app.screen, DevicePickerScreen))
        picker = app.screen
        assert isinstance(picker, DevicePickerScreen)
        assert str(picker.query_one("#device-offline", Button).label) == "Offline"
        await wait_until(lambda: created_ble[0].discovery.scanning)

        await pilot.press("o")
        await wait_until(lambda: not isinstance(app.screen, DevicePickerScreen))
        assert not app.controller.is_ble_connected
        assert not created_ble[0].discovery.scanning
        shown = _static_text(app.query_one("#stat-ble", Static))
        assert "OFFLINE" in shown
        assert "BLE offline — Device (d) lists the devices again" in _log_text(app)

        # `d`: the devices again, and the scan back with them.
        await pilot.press("d")
        await wait_until(lambda: isinstance(app.screen, DevicePickerScreen))
        await wait_until(lambda: created_ble[0].discovery.scanning)


async def test_tui_offline_from_a_link_up_says_disconnect_and_drops_it() -> None:
    """From a link up, the picker's button calls itself Disconnect, and does just that."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)

        await pilot.press("d")
        await wait_until(lambda: isinstance(app.screen, DevicePickerScreen))
        picker = app.screen
        assert isinstance(picker, DevicePickerScreen)
        assert str(picker.query_one("#device-offline", Button).label) == "Disconnect"

        await pilot.press("o")
        await wait_until(lambda: not created_ble[0].is_connected)
        await wait_until(lambda: not isinstance(app.screen, DevicePickerScreen))
        shown = _static_text(app.query_one("#stat-ble", Static))
        assert "OFFLINE" in shown


async def test_tui_started_offline_comes_up_with_no_list_and_no_scan() -> None:
    """Started offline (the CLI's default for ``--tui``): the main UI from the first
    moment, nothing scanned for."""
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, device_name=None, offline=True, reconnect_interval=0.05),
        ble_factory=_ble_client_factory(created_ble),
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble))
        await pilot.pause(0.1)
        assert not isinstance(app.screen, DevicePickerScreen)
        assert not created_ble[0].discovery.scanning
        assert not created_ble[0].linked_to
        shown = _static_text(app.query_one("#stat-ble", Static))
        assert "OFFLINE" in shown
        assert "BLE offline — Device (d) lists the devices" in _log_text(app)

        # The devices asked for again: offline ends, and the list comes up.
        await pilot.press("d")
        await wait_until(lambda: isinstance(app.screen, DevicePickerScreen))


#: A saved session to load: the MF selected, one of its files, and a read of it.
_SAVED_SELECT_MF = apdu_record(
    TrafficKind.DIRECT,
    Peer.READER,
    Peer.CARD,
    "00A4000C02",
    cmd_data="3F00",
    sw="9000",
    sess_id=1,
    seq=1,
    timestamp_us=1_700_000_000_000_000,
)
_SAVED_SELECT_ICCID = apdu_record(
    TrafficKind.DIRECT,
    Peer.READER,
    Peer.CARD,
    "00A4000C02",
    cmd_data="2FE2",
    sw="9000",
    sess_id=1,
    seq=2,
    timestamp_us=1_700_000_001_000_000,
)
_SAVED_READ_ICCID = apdu_record(
    TrafficKind.DIRECT,
    Peer.READER,
    Peer.CARD,
    "00B0000004",
    resp_data="89441234",
    sw="9000",
    sess_id=1,
    seq=3,
    timestamp_us=1_700_000_002_000_000,
)

#: The same exchanges as a capture holds them: header, data, response and status word.
_SAVED_SELECT_MF_TPDU = bytes.fromhex("00A4000C023F009000")
_SAVED_SELECT_ICCID_TPDU = bytes.fromhex("00A4000C022FE29000")
_SAVED_READ_ICCID_TPDU = bytes.fromhex("00B0000004894412349000")


async def test_tui_a_saved_capture_loads_into_the_flow_and_the_files_and_is_saved_with(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ctrl+O reads a capture in: its exchanges land in the flow and on the card's
    files like live ones, whatever live traffic there was comes after them, and a
    later save holds them all."""
    monkeypatch.chdir(tmp_path)
    saved = tmp_path / "saved.pcapng"
    with ApduPcapngWriter(saved) as writer:
        for record in (_SAVED_SELECT_MF, _SAVED_SELECT_ICCID, _SAVED_READ_ICCID):
            writer.write_apdu(record)

    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=0.05), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)

        await pilot.press("ctrl+o")
        await wait_until(lambda: isinstance(app.screen, LoadCaptureScreen))
        app.screen.query_one("#load-path", Input).value = str(saved)
        await pilot.press("enter")
        table = app.query_one("#apdu-table", DataTable)
        await wait_until(lambda: table.row_count == 3)
        panel = app.query_one("#apdu-panel", ApduFlowPanel)
        assert app.controller.capture.packet_count == 3  # kept as part of the session
        assert app.controller.capture.has_unsaved

        # The FILES tree says what the exchanges said: the file the read was on.
        iccid = panel.file_of(3)
        assert iccid is not None
        assert iccid.path == (0x3F00, 0x2FE2)
        assert iccid.read_count == 1
        assert "Loaded 3 APDUs" in _log_text(app)

        # Live traffic that follows comes after the loaded exchanges, numbered on.
        await created_ble[0].inject_packet(_DIRECT_GET_CHALLENGE)
        await wait_until(lambda: table.row_count == 4)
        assert panel.file_of(4) is None  # the GET CHALLENGE was on no file

        # A save holds the loaded exchanges and the live ones together.
        await pilot.press("ctrl+s")
        await wait_until(lambda: isinstance(app.screen, SaveCaptureScreen))
        await pilot.press("enter")
        await wait_until(lambda: not isinstance(app.screen, SaveCaptureScreen))
        written = app.controller.capture.last_path
        assert written is not None
        parsed = parse_pcapng(written.read_bytes())
        assert [packet.payload for packet in parsed.packets] == [
            _SAVED_SELECT_MF_TPDU,
            _SAVED_SELECT_ICCID_TPDU,
            _SAVED_READ_ICCID_TPDU,
            _GET_CHALLENGE,
        ]


async def test_tui_a_streaming_capture_needs_no_loaded_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With ``-o`` recording, the Load button is dead and a load is refused: a live
    recording holds this session's traffic, and nothing else."""
    monkeypatch.chdir(tmp_path)
    live = tmp_path / "live.pcapng"
    saved = tmp_path / "saved.pcapng"
    with ApduPcapngWriter(saved) as writer:
        writer.write_apdu(_SAVED_SELECT_MF)

    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, capture_path=str(live), reconnect_interval=0.05),
        ble_factory=_ble_client_factory(created_ble),
    )
    async with app.run_test(size=(130, 38)):
        await wait_until(lambda: bool(created_ble) and created_ble[0].is_connected)
        assert app.query_one("#act-load", Button).disabled

        with pytest.raises(RuntimeError, match="already recording"):
            app.controller.load_capture(str(saved))
        table = app.query_one("#apdu-table", DataTable)
        assert table.row_count == 0  # nothing was read in


# -- The swSIM connection (its dialog, and the controller behind it) ------------------


async def test_controller_takes_or_refuses_the_swsim_address() -> None:
    """The address a swSIM dials into: taken, the server listens there; an unbindable
    one is refused with the reason, leaving the link offline, the error in the log."""
    logs: list[LogRecord] = []
    controller = BridgeController(
        BridgeConfig(port=0), on_log=logs.append, ble_factory=MockBleDevice
    )
    try:
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen(1)
            taken_host, taken_port = taken.getsockname()[:2]
            refused = controller.configure_swsim(str(taken_host), str(taken_port), True)
            assert refused is not None
            assert str(taken_port) in refused
            assert not controller.server.running
            assert (controller.snapshot().server_host, controller.snapshot().server_port) == (
                str(taken_host),
                taken_port,
            )
            assert controller.snapshot().swsim_error != ""
            assert any(
                f"swICC server cannot listen on {taken_host}:{taken_port}" in record.message
                for record in logs
            )
            assert [record.severity for record in logs] == [Severity.ERR]

        # A usable address is listened on, and the failure is forgotten.
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            free_port = int(sock.getsockname()[1])
        assert controller.configure_swsim("", str(free_port), True) is None
        assert controller.snapshot().server_running
        assert (controller.snapshot().server_host, controller.snapshot().server_port) == (
            "127.0.0.1",
            free_port,
        )
        assert controller.snapshot().swsim_error == ""
        assert logs[-1].message == f"swICC server listening on 127.0.0.1:{free_port} (slot 0)"

        # An address the page typed badly never reaches the server.
        bad = "'localhost' is not an IPv4 address"
        assert controller.configure_swsim("localhost", "37324", True) == bad
        assert [record.message for record in logs][-1] == f"swSIM address: {bad}"
        assert controller.snapshot().server_running  # what listened, still listens

        # Disconnecting is a state, not an error, and it says what stopped.
        assert controller.configure_swsim("", "", False) is None
        assert not controller.server.running
        assert controller.snapshot().swsim_error == ""
        assert logs[-1].message == "swSIM offline — nothing listens on 127.0.0.1:37324"
    finally:
        controller.capture.close()


async def test_tui_the_swsim_dialog_opens_connects_and_keeps_a_taken_port_said() -> None:
    created_ble: list[MockBleDevice] = []
    app = BridgeTuiApp(
        BridgeConfig(port=0, reconnect_interval=30.0), ble_factory=_ble_client_factory(created_ble)
    )
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.pause(0.05)

        # `w` opens the dialog, prefilled with the address the server is listening on.
        await pilot.press("w")
        await pilot.pause(0.2)
        screen = app.screen
        assert isinstance(screen, SwsimConfigScreen)
        host_box = screen.query_one("#swsim-host", Input)
        port_box = screen.query_one("#swsim-port", Input)
        bound_host, bound_port = app.controller.server.bound_address
        assert (host_box.value, port_box.value) == (bound_host, str(bound_port))
        assert "Will listen on" in _static_text(screen.query_one("#swsim-status", Static))

        # A taken port refuses the connect: the dialog stays open saying why, the link
        # goes offline — the status bar says so — and the log has the error whole.
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen(1)
            taken_host, taken_port = taken.getsockname()[:2]
            port_box.value = str(taken_port)
            host_box.value = str(taken_host)
            await pilot.pause(0.05)
            await pilot.click("#swsim-connect")
            await pilot.pause(0.2)
            assert isinstance(app.screen, SwsimConfigScreen)
            assert str(taken_port) in _static_text(app.screen.query_one("#swsim-status", Static))
            assert not app.controller.server.running
            assert "swICC server cannot listen on" in _log_text(app)
        assert "OFFLINE" in StatusBar._render_swsim(app.controller.snapshot()).plain

        # Dismissing the error and connecting to a free port listens again.
        await pilot.press("escape")
        await pilot.pause(0.2)
        assert not isinstance(app.screen, SwsimConfigScreen)
        await pilot.press("w")
        await pilot.pause(0.2)
        screen = app.screen
        assert isinstance(screen, SwsimConfigScreen)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            free_port = int(sock.getsockname()[1])
        host_box = screen.query_one("#swsim-host", Input)
        port_box = screen.query_one("#swsim-port", Input)
        host_box.value = ""
        port_box.value = str(free_port)
        await pilot.pause(0.05)
        await pilot.click("#swsim-connect")
        await pilot.pause(0.2)
        assert not isinstance(app.screen, SwsimConfigScreen)
        assert app.controller.server.running
        assert app.controller.snapshot().server_port == free_port
        # The Bridge tab's own line says the link is waiting again.
        assert "WAITING" in _static_text(app.query_one("#swsim-state", Static))


# -- The settings the menus reach (the controller behind the toggles) -----------------


async def test_controller_toggles_sync_atr_and_sets_the_proxy_timeout_offline() -> None:
    """With no link up, the settings are kept for the next one, not refused like a command."""
    logs: list[LogRecord] = []
    controller = BridgeController(
        BridgeConfig(port=0), on_log=logs.append, ble_factory=MockBleDevice
    )
    try:
        # Auto-sync ATR: the toggle flips it either way.
        assert controller.snapshot().sync_atr is True
        await controller.toggle_sync_atr()
        assert (controller.config.sync_atr, controller.snapshot().sync_atr) == (False, False)
        assert logs[-1].message == "Auto-sync ATR on connect: OFF"
        await controller.toggle_sync_atr()
        assert controller.snapshot().sync_atr is True

        # The proxy wait timeout: taken in range, refused out of it, cleared by empty.
        assert controller.snapshot().timeout_ms is None
        assert await controller.set_timeout_ms("2500") is None
        assert (controller.config.timeout_ms, controller.snapshot().timeout_ms) == (2500, 2500)
        assert logs[-1].message == "Proxy wait timeout set to 2500 ms; applied on BLE connect"
        assert await controller.set_timeout_ms("600") == (
            "Timeout must be in 1000..60000 ms, got 600"
        )
        assert await controller.set_timeout_ms("soon") == (
            "Timeout must be a number of ms in 1000..60000, got 'soon'"
        )
        assert controller.config.timeout_ms == 2500
        assert await controller.set_timeout_ms("") is None
        assert (controller.config.timeout_ms, controller.snapshot().timeout_ms) == (None, None)  # type: ignore[comparison-overlap]
        assert logs[-1].message == "Proxy wait timeout cleared; the next link sets none"

        # Verbose: the flag and the status are the controller's part.
        controller.set_verbose(True)
        assert (controller.config.verbose, controller.snapshot().verbose) == (True, True)
        assert logs[-1].message == "Verbose debug logging: ON"
    finally:
        controller.capture.close()


async def test_controller_sets_the_proxy_timeout_on_the_device_when_linked() -> None:
    created_ble: list[MockBleDevice] = []
    logs: list[LogRecord] = []
    controller = BridgeController(
        BridgeConfig(port=0), on_log=logs.append, ble_factory=device_factory(created_ble)
    )
    try:
        controller.start()
        await wait_until(lambda: controller.is_ble_connected)
        ble = controller.bridge.transport
        assert isinstance(ble, MockBleDevice)

        assert await controller.set_timeout_ms("2500") is None
        assert controller.config.timeout_ms == 2500
        assert ble.sent_types()[-1] is CcmMsgType.CTRL_TIMEOUT_SET
        assert ble.sent_frames[-1].payload == (2500).to_bytes(2, "big")
        assert logs[-1].message == "Proxy wait timeout set to 2500 ms on the device"

        # Out of range, the device is not asked; what was configured stays.
        sent = len(ble.sent_frames)
        assert await controller.set_timeout_ms("600") == (
            "Timeout must be in 1000..60000 ms, got 600"
        )
        assert len(ble.sent_frames) == sent

        # Cleared, the next link sets none: the device has no clear to be told of.
        assert await controller.set_timeout_ms("") is None
        assert controller.config.timeout_ms is None
        assert len(ble.sent_frames) == sent
    finally:
        await controller.stop()
        controller.capture.close()


# -- The menu bar ---------------------------------------------------------------------


async def test_tui_the_menu_bar_opens_dropdowns_and_their_actions_run() -> None:
    """The bar's titles open the menus; a picked row runs the app action it names."""
    app = BridgeTuiApp(BridgeConfig(offline=True))
    async with app.run_test(size=(130, 38)) as pilot:
        bar = app.query_one(MenuBar)
        titles = list(bar.query(MenuTitle))
        assert len(titles) == len(MENUS)

        await pilot.click("#menu-title-0")
        await pilot.pause()
        overlay = app.screen
        assert isinstance(overlay, MenuOverlay)
        assert len(list(overlay.query(MenuRow))) == sum(
            1 for item in MENUS[0].items if item is not None
        )

        # The second row of the File menu is Load capture: Enter picks it, the load
        # dialog opens, and Esc puts it and the menu away.
        await pilot.press("down")
        await pilot.press("enter")
        await wait_until(lambda: isinstance(app.screen, LoadCaptureScreen))
        await pilot.press("escape")
        await wait_until(lambda: len(app.screen_stack) == 1)
        assert not any(title.has_class("-open") for title in bar.query(MenuTitle))

        # Esc closes a menu where it stands.
        await pilot.click("#menu-title-4")
        await wait_until(lambda: isinstance(app.screen, MenuOverlay))
        await pilot.press("escape")
        await wait_until(lambda: len(app.screen_stack) == 1)

        # The Settings menu's second row is the verbose toggle: it flips the flag, and
        # the package's debug lines come onto the event log; off again, they go.
        await pilot.click("#menu-title-3")
        await wait_until(lambda: isinstance(app.screen, MenuOverlay))
        await pilot.press("down")
        await pilot.press("enter")
        await wait_until(lambda: app.config.verbose)
        assert app.controller.snapshot().verbose is True
        assert logging.getLogger("badsim_framework").level == logging.DEBUG
        await pilot.click("#menu-title-3")
        await wait_until(lambda: isinstance(app.screen, MenuOverlay))
        await pilot.press("down")
        await pilot.press("enter")
        await wait_until(lambda: not app.config.verbose)
        assert logging.getLogger("badsim_framework").level == logging.NOTSET


async def test_tui_esc_swaps_the_focus_between_controls_and_the_file_menu() -> None:
    """The global Esc: from anywhere the focus lands on the bar's File title, Enter opens
    the menu, the arrows and Enter pick a row, and Esc from the title goes back out."""
    app = BridgeTuiApp(BridgeConfig(offline=True))
    async with app.run_test(size=(130, 38)) as pilot:
        bar = app.query_one(MenuBar)

        # The startup focus stays on the controls, though the titles take the focus now.
        assert not isinstance(app.focused, MenuTitle)

        # From the table — from anywhere, really — Esc puts the focus on the File title.
        app.query_one("#apdu-table", DataTable).focus()
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()
        focused = app.focused
        assert isinstance(focused, MenuTitle)
        assert focused.index == 0

        # Enter opens the File menu; down and Enter pick its second row, Load capture,
        # whose dialog Esc puts away with the menu.
        await pilot.press("enter")
        await wait_until(lambda: isinstance(app.screen, MenuOverlay))
        await pilot.press("down")
        await pilot.press("enter")
        await wait_until(lambda: isinstance(app.screen, LoadCaptureScreen))
        await pilot.press("escape")
        await wait_until(lambda: len(app.screen_stack) == 1)
        assert not any(title.has_class("-open") for title in bar.query(MenuTitle))

        # The title has the focus back with the menu down; Esc hands it to the controls.
        assert isinstance(app.focused, MenuTitle)
        await pilot.press("escape")
        await pilot.pause()
        focused = app.focused
        assert focused is not None
        assert focused.has_class("ctrl-tab-btn")


async def test_tui_the_shortcuts_screen_lists_every_menu_action() -> None:
    app = BridgeTuiApp(BridgeConfig(offline=True))
    async with app.run_test(size=(130, 38)) as pilot:
        await pilot.press("question_mark")
        await wait_until(lambda: isinstance(app.screen, KeysScreen))
        expected = sum(1 for menu in MENUS for item in menu.items if item is not None)
        assert len(list(app.screen.query(".keys-row"))) == expected + len(EXTRA_KEYS)
        await pilot.press("escape")
        await wait_until(lambda: len(app.screen_stack) == 1)


async def test_tui_the_proxy_timeout_dialog_sets_and_refuses() -> None:
    app = BridgeTuiApp(BridgeConfig(offline=True))
    async with app.run_test(size=(130, 38)) as pilot:
        app.action_proxy_timeout()
        await wait_until(lambda: isinstance(app.screen, ProxyTimeoutScreen))
        screen = app.screen
        assert isinstance(screen, ProxyTimeoutScreen)
        # The dialog's layout is settled over a few passes, as in the swSIM dialog test.
        await pilot.pause(0.05)
        assert screen.query_one("#timeout-ms", Input).value == ""  # nothing set yet

        screen.query_one("#timeout-ms", Input).value = "2500"
        await pilot.click("#timeout-set")
        await wait_until(lambda: app.controller.config.timeout_ms == 2500)
        await wait_until(lambda: len(app.screen_stack) == 1)

        # A value the bridge will not take keeps the dialog up, saying why.
        app.action_proxy_timeout()
        await wait_until(lambda: isinstance(app.screen, ProxyTimeoutScreen))
        screen = app.screen
        assert isinstance(screen, ProxyTimeoutScreen)
        await pilot.pause(0.05)
        assert screen.query_one("#timeout-ms", Input).value == "2500"  # the one in effect
        screen.query_one("#timeout-ms", Input).value = "600"
        await pilot.click("#timeout-set")
        await pilot.pause()
        assert isinstance(app.screen, ProxyTimeoutScreen)
        assert "1000..60000" in _static_text(screen.query_one("#timeout-status", Static))
        await pilot.press("escape")
        await wait_until(lambda: len(app.screen_stack) == 1)
        assert app.controller.config.timeout_ms == 2500  # what was refused changed nothing
