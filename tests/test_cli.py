"""Tests for ``badsim-console``: its arguments, the plain front end, and ``--tui``."""

from __future__ import annotations

import asyncio
import contextlib
import io
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest

from badsim_framework.cli import console as cli
from badsim_framework.config import BridgeConfig, BridgeMode
from badsim_framework.console import ConsoleSink
from badsim_framework.events import BridgeSink, FanOutSink
from badsim_framework.pcapng import (
    GSMTAP_SIM_APDU,
    GSMTAP_TYPE_SIM,
    IF_DIRECT,
    ApduPcapngWriter,
)
from badsim_framework.runner import BridgeRunner
from tests.fakes import MockBleDevice, RecordingSink, device_factory, evt_reset_frame, wait_until
from tests.pcapng_reader import parse_pcapng

#: The reader's GET CHALLENGE relayed in DIRECT mode's ``dir + cmdLen`` framing.
DIRECT_GET_CHALLENGE = bytes.fromhex("0100050084000002A2649000")
#: The APDU as the console line and the capture hold it.
GET_CHALLENGE = bytes.fromhex("0084000002A2649000")
#: The console front end has no list of devices to choose from: the device is named on the
#: command line.  (The TUI and the web GUI have a list, and need no name.)
OVER_BLE = ("--device-name", "BadSIM-1337")


def test_cli_mode_arguments() -> None:
    parser = cli.build_parser()
    defaults = parser.parse_args([])
    # Without a mode option the bridge runs in whatever mode the device is in.
    assert defaults.mode is None
    assert defaults.fallback_passthrough is True
    assert defaults.capture is None
    assert defaults.tui is False

    assert parser.parse_args(["--fallback-passthrough"]).fallback_passthrough is True
    assert parser.parse_args(["--no-fallback-passthrough"]).fallback_passthrough is False

    assert parser.parse_args(["--proxy-passthrough"]).mode is BridgeMode.PROXY_PASSTHROUGH
    assert parser.parse_args(["--set-proxy"]).mode is BridgeMode.PROXY
    assert parser.parse_args(["--setproxy"]).mode is BridgeMode.PROXY
    assert parser.parse_args(["--set-direct"]).mode is BridgeMode.DIRECT
    assert parser.parse_args(["--setdirect"]).mode is BridgeMode.DIRECT
    # The modes exclude each other.
    with pytest.raises(SystemExit):
        parser.parse_args(["--set-proxy", "--set-direct"])


def test_cli_output_option_keeps_its_first_name() -> None:
    parser = cli.build_parser()
    assert parser.parse_args(["-o", "x.pcapng"]).capture == "x.pcapng"
    assert parser.parse_args(["--output", "x.pcapng"]).capture == "x.pcapng"
    assert parser.parse_args(["--apdu-log", "x.pcapng"]).capture == "x.pcapng"


def test_cli_config_from_args_covers_every_option() -> None:
    args = cli.build_parser().parse_args(
        [
            "--host",
            "127.0.0.1",
            "--port",
            "5000",
            "--slot",
            "1",
            "--device-name",
            "Other",
            "--address",
            "AA:BB:CC:DD:EE:FF",
            "--scan-timeout",
            "3.5",
            "--reconnect-interval",
            "0.5",
            "--timeout-ms",
            "2000",
            "--set-direct",
            "--no-sync-atr",
            "--atr",
            "3B DF 96 80",
            "--no-fallback-passthrough",
            "--connect",
            "-o",
            "cap.pcapng",
            "-v",
        ]
    )
    assert cli.config_from_args(args) == BridgeConfig(
        host="127.0.0.1",
        port=5000,
        slot=1,
        device_name="Other",
        address="AA:BB:CC:DD:EE:FF",
        scan_timeout=3.5,
        reconnect_interval=0.5,
        timeout_ms=2000,
        mode=BridgeMode.DIRECT,
        sync_atr=False,
        custom_atr=b"\x3b\xdf\x96\x80",
        fallback_passthrough=False,
        capture_path="cap.pcapng",
        offline=False,
        verbose=True,
    )
    # Without any option, the configuration is the dataclass's own defaults but for the
    # device: none is asked for, which the front ends with a list take as their cue.
    asked_for_nothing = cli.config_from_args(cli.build_parser().parse_args([]))
    assert asked_for_nothing == BridgeConfig(device_name=None)


def test_cli_the_front_ends_start_offline_unless_connect_is_given() -> None:
    """The TUI and the web GUI come up with no link wanted: their Device (d) and Reconn
    (r) ask for one, whatever device was named.  The console, with no way to ask, always
    connects."""
    parser = cli.build_parser()
    for front_end in ("--tui", "--web"):
        assert cli.config_from_args(parser.parse_args([front_end])).offline is True
        asked = cli.config_from_args(parser.parse_args([front_end, "--connect"]))
        assert asked.offline is False
    for named in (OVER_BLE, ("--address", "AA:BB:CC:DD:EE:FF")):
        assert cli.config_from_args(parser.parse_args(list(named))).offline is False


def test_cli_atr_option_takes_what_the_device_takes() -> None:
    parser = cli.build_parser()
    # Spaced as you like, as in the TUI and the web GUI.
    assert parser.parse_args(["--atr", "3B DF 96"]).atr == b"\x3b\xdf\x96"
    assert parser.parse_args([]).atr == b""
    for bad in ("3B", "0096", "3B DF 9"):
        with pytest.raises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            parser.parse_args(["--atr", bad])


class _Served:
    """``cli.serve`` with a fake device, a captured console and a recording sink."""

    def __init__(self, args: list[str], extra_sinks: list[BridgeSink]) -> None:
        self.created: list[MockBleDevice] = []
        self.records = RecordingSink()
        self.out = io.StringIO()
        self.config = cli.config_from_args(cli.build_parser().parse_args(args))
        self.sink = FanOutSink(ConsoleSink(self.out, use_color=False), self.records, *extra_sinks)
        self.runner = BridgeRunner(
            self.config, sink=self.sink, ble_factory=device_factory(self.created)
        )
        self.task: asyncio.Task[None] | None = None
        self.port = 0


@asynccontextmanager
async def _served(
    args: list[str], *, extra_sinks: list[BridgeSink] | None = None
) -> AsyncIterator[_Served]:
    served = _Served(args, extra_sinks or [])
    served.task = asyncio.create_task(cli.serve(served.runner, served.sink))
    try:
        await wait_until(lambda: served.runner.is_connected)
        served.port = served.runner.server.bound_address[1]
        yield served
    finally:
        served.runner.request_stop()
        assert served.task is not None
        await asyncio.wait_for(served.task, timeout=2.0)


async def test_cli_console_shows_the_lifecycle_and_the_traffic() -> None:
    async with _served(["--port", "0", *OVER_BLE]) as served:
        await served.created[0].inject_packet(DIRECT_GET_CHALLENGE)
        await wait_until(lambda: len(served.records.apdus) == 1)
        port = served.port

    text = served.out.getvalue()
    assert f"swICC server listening on 127.0.0.1:{port} (slot 0)" in text
    assert "Scanning for BLE device 'BadSIM-1337'..." in text
    # With no mode option, the device is asked which mode it is in and followed.
    assert "Device is in PROXY mode; running PROXY+PASS" in text
    assert "Bridge running, waiting for reader traffic." in text
    assert "[DIRECT] Reader -> Card" in text
    assert "A2 64 | 90 00 (OK)" in text
    # serve() tears the link and the server down on its way out.
    assert not served.created[0].is_connected
    assert not served.runner.server.running


async def test_cli_output_option_streams_a_pcapng_capture(tmp_path: Path) -> None:
    pcap_path = tmp_path / "capture.pcapng"
    with ApduPcapngWriter(pcap_path) as capture:
        async with _served(
            ["--port", "0", *OVER_BLE, "-o", str(pcap_path)], extra_sinks=[capture]
        ) as served:
            assert served.config.capture_path == str(pcap_path)
            assert "Recording PCAPNG capture to" in served.out.getvalue()

            device = served.created[0]
            await device.inject_packet(evt_reset_frame(atr=b"\x3b\x9f\x96"))
            await device.inject_packet(DIRECT_GET_CHALLENGE)
            await wait_until(lambda: len(served.records.apdus) == 1)

            # Packets reach the file while the bridge runs, not only on exit.  The count
            # is the APDU exchange alone: the reset and the log lines are not traffic.
            assert capture.packet_count == 1

    parsed = parse_pcapng(pcap_path.read_bytes())
    apdu_pkts = [
        p
        for p in parsed.packets
        if (p.gsmtap_type, p.gsmtap_sub_type) == (GSMTAP_TYPE_SIM, GSMTAP_SIM_APDU)
    ]
    assert parsed.packets == apdu_pkts  # the file holds APDUs, and only those
    assert len(apdu_pkts) == 1
    assert apdu_pkts[0].interface_id == IF_DIRECT
    assert apdu_pkts[0].payload == GET_CHALLENGE


def test_cli_run_console_exits_cleanly_on_ctrl_c() -> None:
    """Ctrl+C reaches asyncio.run() as KeyboardInterrupt; that is a normal exit."""

    class _InterruptedWhileScanning(MockBleDevice):
        async def connect(self) -> None:
            raise KeyboardInterrupt

    out = io.StringIO()
    rc = cli.run_console(
        BridgeConfig(port=0),
        stream=out,
        use_color=False,
        ble_factory=device_factory([], _InterruptedWhileScanning),
    )

    assert rc == 0
    assert "swICC server listening on" in out.getvalue()


def test_cli_run_console_reports_a_failure_as_one_error_line() -> None:
    def _no_bluetooth(*args: Any, **kwargs: Any) -> MockBleDevice:
        raise RuntimeError("no Bluetooth adapter found")

    out = io.StringIO()
    rc = cli.run_console(
        BridgeConfig(port=0), stream=out, use_color=False, ble_factory=_no_bluetooth
    )

    assert rc == 1
    assert out.getvalue().endswith("[ERROR ] no Bluetooth adapter found\n")


def test_cli_main_runs_the_console_with_the_parsed_config(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[BridgeConfig, dict[str, Any]]] = []

    def _fake_run_console(config: BridgeConfig, **kwargs: Any) -> int:
        seen.append((config, kwargs))
        return 0

    monkeypatch.setattr(cli, "run_console", _fake_run_console)
    # main() silences Python's own logging for the console; keep that out of the test run.
    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: None)

    assert (
        cli.main(
            ["--device-name", "BadSIM-1337", "--no-color", "--set-proxy", "-o", "trace.pcapng"]
        )
        == 0
    )
    assert seen == [
        (
            BridgeConfig(
                device_name="BadSIM-1337",
                mode=BridgeMode.PROXY,
                capture_path="trace.pcapng",
            ),
            {"use_color": False},
        )
    ]


def test_cli_console_needs_the_device_named(capsys: pytest.CaptureFixture[str]) -> None:
    """The console has no list of devices to choose from: which one is said on the command line."""
    parser = cli.build_parser()
    assert parser.parse_args([]).device_name is None

    with pytest.raises(SystemExit) as exit_info:
        cli.main(["--no-color"])
    assert exit_info.value.code == 2
    assert "the console front end needs --device-name NAME or --address ADDR" in (
        capsys.readouterr().err
    )

    # Its address says which device as well as its name would.
    addressed = cli.config_from_args(parser.parse_args(["--address", "AA:BB:CC:DD:EE:FF"]))
    assert (addressed.device_name, addressed.address) == (None, "AA:BB:CC:DD:EE:FF")
    # The front ends with a list need neither: they have the devices in range to choose from.
    for front_end in ("--tui", "--web"):
        config = cli.config_from_args(parser.parse_args([front_end]))
        assert (config.device_name, config.address) == (None, None)


def test_cli_main_hands_over_to_the_tui(monkeypatch: pytest.MonkeyPatch) -> None:
    import badsim_framework.tui as tui_pkg

    captured: list[BridgeConfig] = []

    def _fake_run_tui(config: BridgeConfig) -> int:
        captured.append(config)
        return 0

    monkeypatch.setattr(tui_pkg, "run_tui", _fake_run_tui)

    rc = cli.main(
        [
            "--tui",
            "--port",
            "9999",
            "--set-direct",
            "--no-fallback-passthrough",
            "-o",
            "trace.pcapng",
            "-v",
        ]
    )
    assert rc == 0
    # No device is asked for and none is looked for at start-up: the TUI is offline until
    # its Device (d) or Reconn (r) asks for a link.
    assert captured == [
        BridgeConfig(
            port=9999,
            device_name=None,
            mode=BridgeMode.DIRECT,
            fallback_passthrough=False,
            capture_path="trace.pcapng",
            offline=True,
            verbose=True,
        )
    ]
