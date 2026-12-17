"""``badsim-console``: the BadSIM BLE console with a plain front end.

Drives the BadSIM hardware from the PC -- device control, APDU debugging and attack
testing -- and bridges it to swSIM over swICC when one is wanted.  The plain front end
prints what the bridge reports as coloured lines and, with ``-o``, streams a PCAPNG
capture.  ``--tui`` starts the interactive terminal front end instead, ``--web`` one for
the browser.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import signal
from collections.abc import Callable
from typing import TextIO

from badsim_framework.ble_transport import BadSimBleClient, ScanningBleLink
from badsim_framework.ccm_protocol import parse_atr_hex
from badsim_framework.config import BridgeConfig, BridgeMode
from badsim_framework.console import ConsoleSink
from badsim_framework.events import BridgeSink, EventKind, FanOutSink, LogRecord, Severity
from badsim_framework.pcapng import ApduPcapngWriter
from badsim_framework.protocol import DEFAULT_HOST, DEFAULT_PORT
from badsim_framework.runner import BridgeRunner

#: Where the web GUI listens unless told otherwise.
DEFAULT_WEB_HOST = "127.0.0.1"
DEFAULT_WEB_PORT = 27_374


def _custom_atr(raw: str) -> bytes:
    """The ``--atr`` argument: an ATR typed as hex, empty for none."""
    try:
        return parse_atr_hex(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="badsim-console",
        description=(
            "Drive the BadSIM BLE relay (v1) from the PC: device control, APDU debugging "
            "and attack testing; bridges to swSIM over swICC when one is wanted."
        ),
    )
    parser.add_argument(
        "--host",
        default=DEFAULT_HOST,
        help=f"swICC TCP server bind host (default: {DEFAULT_HOST})",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=DEFAULT_PORT,
        help=f"swICC TCP server bind port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--slot",
        type=int,
        default=0,
        help="swICC card slot index to bridge (default: 0)",
    )
    parser.add_argument(
        "--device-name",
        default=None,
        help=(
            "BLE peripheral name to scan for. The plain front end needs it (or --address); "
            "--tui and --web list the devices in range to choose from instead"
        ),
    )
    parser.add_argument(
        "--address",
        default=None,
        help="BLE device address/UUID instead of its name (skips name filtering)",
    )
    parser.add_argument(
        "--scan-timeout",
        type=float,
        default=10.0,
        help="BLE scan timeout in seconds (default: 10.0)",
    )
    parser.add_argument(
        "--reconnect-interval",
        type=float,
        default=2.0,
        help="Seconds to wait before retrying BLE connection (default: 2.0)",
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=None,
        help="Optional BadSIM proxy wait timeout in ms (1000..60000)",
    )
    mode_group = parser.add_argument_group(
        "mode",
        description=(
            "With none of these, the console runs in whatever mode the device is in. "
            "Either way the device keeps its mode when the console exits."
        ),
    ).add_mutually_exclusive_group()
    mode_group.add_argument(
        "--proxy-passthrough",
        dest="mode",
        action="store_const",
        const=BridgeMode.PROXY_PASSTHROUGH,
        help="PROXY mode with passthrough to real card for commands swSIM rejects",
    )
    mode_group.add_argument(
        "--set-proxy",
        "--setproxy",
        dest="mode",
        action="store_const",
        const=BridgeMode.PROXY,
        help="Pure PROXY mode without passthrough to real card",
    )
    mode_group.add_argument(
        "--set-direct",
        "--setdirect",
        dest="mode",
        action="store_const",
        const=BridgeMode.DIRECT,
        help="DIRECT mode: the device talks to the real card itself, the console only watches",
    )
    # No mode option: the device is asked which mode it is in, not told one.
    parser.set_defaults(mode=None)
    parser.add_argument(
        "--no-sync-atr",
        action="store_true",
        help="Do not automatically push the ATR to BLE device on connect",
    )
    parser.add_argument(
        "--atr",
        type=_custom_atr,
        default=b"",
        metavar="HEX",
        help=(
            "Custom ATR (hex, 2..33 bytes starting with 3B) the device presents in place of "
            "swSIM's own, e.g. 3BDF960090103F0700"
        ),
    )
    fb_group = parser.add_mutually_exclusive_group()
    fb_group.add_argument(
        "--fallback-passthrough",
        dest="fallback_passthrough",
        action="store_true",
        help="Send ACT_PASSTHROUGH to real card when no swSIM is connected (default)",
    )
    fb_group.add_argument(
        "--no-fallback-passthrough",
        dest="fallback_passthrough",
        action="store_false",
        help=(
            "Reply to the reader itself instead of passing through to the real card "
            "when no swSIM is connected"
        ),
    )
    parser.set_defaults(fallback_passthrough=True)
    parser.add_argument(
        "-o",
        "--output",
        "--apdu-log",  # the first name this option had; kept for existing scripts
        dest="capture",
        default=None,
        help="Optional path of a .pcapng capture file for post-analysis (e.g. Wireshark)",
    )
    parser.add_argument(
        "--connect",
        action="store_true",
        help=(
            "Ask for the BLE link at startup, instead of starting offline: scan for the "
            "device named with --device-name/--address, or list the ones in range. "
            "--tui and --web start offline; their Device (d) and Reconn (r) ask for a link"
        ),
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output",
    )
    frontend = parser.add_mutually_exclusive_group()
    frontend.add_argument(
        "--tui",
        action="store_true",
        help=(
            "Launch the interactive Textual TUI instead of plain CLI output "
            "(the session can be saved as PCAPNG on exit or with Ctrl+S)"
        ),
    )
    frontend.add_argument(
        "--web",
        action="store_true",
        help=(
            "Serve a web GUI in the browser instead of plain CLI output: "
            "what the TUI shows, on --web-host and --web-port"
        ),
    )
    parser.add_argument(
        "--web-host",
        default=DEFAULT_WEB_HOST,
        help=f"Host the web GUI listens on (default: {DEFAULT_WEB_HOST})",
    )
    parser.add_argument(
        "--web-port",
        type=int,
        default=DEFAULT_WEB_PORT,
        help=f"Port the web GUI listens on (default: {DEFAULT_WEB_PORT})",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable detailed BLE/relay debug logging alongside the APDU flow view",
    )
    return parser


def config_from_args(args: argparse.Namespace) -> BridgeConfig:
    """Turn parsed command-line arguments into a :class:`BridgeConfig`.

    The TUI and the web GUI start with no link wanted — their ``Device`` and ``Reconn``
    ask for one — unless ``--connect`` is given; the console, with no way to ask, always
    connects.
    """
    return BridgeConfig(
        host=args.host,
        port=args.port,
        slot=args.slot,
        device_name=args.device_name,
        address=args.address,
        scan_timeout=args.scan_timeout,
        reconnect_interval=args.reconnect_interval,
        timeout_ms=args.timeout_ms,
        mode=args.mode,
        sync_atr=not args.no_sync_atr,
        custom_atr=args.atr,
        fallback_passthrough=args.fallback_passthrough,
        capture_path=args.capture,
        offline=(args.tui or args.web) and not args.connect,
        verbose=args.verbose,
    )


async def serve(runner: BridgeRunner, sink: BridgeSink) -> None:
    """Run ``runner`` until SIGINT/SIGTERM (where handled) or :meth:`BridgeRunner.request_stop`."""
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        # Windows ProactorEventLoop does not support add_signal_handler; Ctrl+C
        # then surfaces as KeyboardInterrupt, which asyncio.run lets through.
        with contextlib.suppress(NotImplementedError):
            loop.add_signal_handler(sig, runner.request_stop)
    runner.start()
    if runner.config.capture_path:
        sink.emit(
            LogRecord(EventKind.SYS, f"Recording PCAPNG capture to {runner.config.capture_path}")
        )
    try:
        await runner.run()
    finally:
        runner.stop()


def run_console(
    config: BridgeConfig,
    *,
    stream: TextIO | None = None,
    use_color: bool = True,
    ble_factory: Callable[..., ScanningBleLink] = BadSimBleClient,
) -> int:
    """Run the bridge with the console front end until interrupted; returns the exit code."""
    sinks: list[BridgeSink] = [ConsoleSink(stream, use_color=use_color)]
    capture: ApduPcapngWriter | None = None
    if config.capture_path:
        capture = ApduPcapngWriter(config.capture_path)
        sinks.append(capture)
    sink = FanOutSink(*sinks)
    try:
        runner = BridgeRunner(config, sink=sink, ble_factory=ble_factory)
        asyncio.run(serve(runner, sink))
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        sink.emit(LogRecord(EventKind.ERROR, str(exc), Severity.ERR))
        return 1
    finally:
        if capture is not None:
            capture.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.tui or args.web or args.device_name or args.address):
        # Only the TUI and the web GUI have a list of the devices in range to choose from.
        parser.error("the console front end needs --device-name NAME or --address ADDR")
    config = config_from_args(args)
    if args.tui:
        # Imported here: the TUI is an alternative front end and pulls in Textual.
        from badsim_framework.tui import run_tui

        return run_tui(config)
    if args.web:
        # Imported here: like the TUI, the web front end is an alternative to the console.
        from badsim_framework.web import run_web

        return run_web(config, host=args.web_host, port=args.web_port)
    if args.verbose:
        logging.basicConfig(
            level=logging.DEBUG,
            format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        )
    else:
        # Silence standard logging so only what the bridge reports is shown.
        logging.basicConfig(level=logging.CRITICAL + 1)
    return run_console(config, use_color=not args.no_color)


if __name__ == "__main__":
    raise SystemExit(main())
