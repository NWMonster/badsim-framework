"""``badsim-card-read``: dump files of the physical card as a swSIM disk JSON.

Two steps, so that the list of files can be edited in between::

    badsim-card-read learn --swsim-data ../swsim/data --out read_spec.json
    badsim-card-read read  --device-name BadSIM-... --spec read_spec.json --output card_dump.json

``learn`` takes the file layout from swSIM's disk JSON (``usim.json`` / ``gsm.json``).
``read`` then locates each file of the spec on the real card by its MF/DF/EF path.  By
default the card sits behind a BadSIM device and is read over the BadSIM ``CARD_XFER``
control message; which device that is has to be said (``--device-name`` or ``--address``),
as this has no list of the devices in range to choose from.  ``--reader`` reads it from a
PC/SC reader of this machine instead, no Bluetooth involved.  The dump has the format of
``usim.json``, so swSIM can be given it with ``--fs-gen``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import cast

from badsim_framework.ble_transport import BadSimBleClient, BleLink, BleTarget
from badsim_framework.card.access import ApduTransport, PhysicalCard
from badsim_framework.card.errors import CardError
from badsim_framework.card.pcsc import PcscCardChannel, list_readers
from badsim_framework.card.spec import (
    TYPE_TRANSPARENT,
    EfSpec,
    ReadResult,
    Spec,
    spec_from_json,
    spec_to_json,
)
from badsim_framework.card.swsim_disk import build_disk_json, learn_from_swsim_data, walk_swsim_disk
from badsim_framework.ccm_channel import CcmControlChannel
from badsim_framework.ccm_protocol import CcmMode

#: The PC/SC channel ``read`` builds unless a test puts a fake card in its place.
#: (A module-level singleton: a ``cast`` call in a default argument is a lint error.)
_DEFAULT_PCSC_FACTORY = cast(Callable[..., ApduTransport], PcscCardChannel)


def load_spec(path: Path) -> Spec:
    """The read spec in ``path``.

    A swSIM disk JSON, or a dump written by ``read``, is accepted as well: its files then
    are the spec.
    """
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if "files" not in data and isinstance(data.get("disk"), list):
        return walk_swsim_disk(data, source=str(path))
    return spec_from_json(data)


def save_spec(spec: Spec, path: Path) -> None:
    """Write ``spec`` to ``path`` as read spec JSON, creating the folder it goes into."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as f:
        json.dump(spec_to_json(spec), f, indent=4)
        f.write("\n")


async def _cmd_learn(args: argparse.Namespace) -> int:
    spec = learn_from_swsim_data([Path(p) for p in args.swsim_data])
    out = Path(args.out)
    save_spec(spec, out)
    n_files = sum(1 for e in spec.files if e.read)
    print(f"Learned {len(spec.files)} EFs ({n_files} enabled) -> {out}")
    for entry in spec.files:
        detail = (
            f"size={entry.size}"
            if entry.type == TYPE_TRANSPARENT
            else f"rcrd_size={entry.rcrd_size} records={entry.max_records}"
        )
        print(f"  {entry.path}/{entry.id:<4}  {entry.display_name:<24} {detail}")
    return 0


def _choose_reader(requested: str | int | None) -> str:
    """The reader to use: ``requested`` (a name, an index, or empty to pick it here).

    With more than one reader and nothing given, the list is printed and the choice is
    asked on the terminal.  A single reader is taken without asking, so that a plain
    ``read --reader`` works when exactly one is attached.
    """
    readers = list_readers()
    if not readers:
        raise CardError("No PC/SC reader found on this machine")
    if requested is None or requested == "":
        if len(readers) == 1:
            print(f"PC/SC reader: {readers[0]}")
            return readers[0]
        print("PC/SC readers found:")
        for idx, name in enumerate(readers, start=1):
            print(f"  {idx}. {name}")
        while True:
            choice = input(f"Choose a reader [1-{len(readers)}]: ").strip()
            if choice.isdigit() and 1 <= int(choice) <= len(readers):
                return readers[int(choice) - 1]
            print(f"Please enter a number between 1 and {len(readers)}.")
    if isinstance(requested, int):
        if not 0 <= requested < len(readers):
            raise CardError(
                f"Reader #{requested} does not exist; this machine has "
                + ", ".join(f"#{i} {name}" for i, name in enumerate(readers))
            )
        return readers[requested]
    for name in readers:
        if name == requested:
            return name
    # Not an exact name: try it as a substring, the way PC/SC tools do.
    matches = [name for name in readers if requested in name]
    if len(matches) == 1:
        return matches[0]
    known = "; ".join(readers)
    raise CardError(f"No PC/SC reader matches '{requested}'; this machine has: {known}")


async def _cmd_read(args: argparse.Namespace) -> int:
    spec = load_spec(Path(args.spec))
    todo = [e for e in spec.files if e.read]
    if not todo:
        print('No enabled files in the spec (all have "read": false).')
        return 1

    ble: BleLink | None = None
    pcsc: ApduTransport | None = None
    ccm: CcmControlChannel | None = None
    if args.reader is not None or args.reader_index is not None:
        chosen = _choose_reader(args.reader_index if args.reader is None else args.reader)
        pcsc = args.pcsc_factory(chosen)
    else:
        ble = args.ble_factory(
            device_name=args.device_name,
            address=args.address,
            scan_timeout=args.scan_timeout,
        )
        ccm = CcmControlChannel(ble)
        ble.set_on_packet(ccm.handle_packet)

    if pcsc is not None:
        card = PhysicalCard(pcsc, xfer_timeout=args.xfer_timeout)
        print("Opening the PC/SC reader...")
        await pcsc.connect()
        print(f"PC/SC connected ({pcsc.reader}).")
    else:
        assert ble is not None
        assert ccm is not None
        card = PhysicalCard(ccm, xfer_timeout=args.xfer_timeout)
        print(f"Scanning for BLE device '{BleTarget(args.device_name, args.address).label}'...")
        await ble.connect()
        print("BLE connected.")
    results: list[ReadResult] = []
    failures: list[tuple[EfSpec, str]] = []
    try:
        if args.ping:
            await card.ping()
            print("Device ping OK." if ble is not None else "Card reachable.")
        if args.direct and ble is not None:
            try:
                await card.set_mode(CcmMode.DIRECT)
                print("Device set to DIRECT mode.")
            except CardError as exc:
                print(f"Warning: could not set DIRECT mode: {exc}")

        if args.pin:
            await card.verify_pin(args.pin)
            print("PIN verified.")

        for idx, entry in enumerate(todo, start=1):
            label = f"[{idx}/{len(todo)}] {entry.path}/{entry.id} {entry.display_name}"
            try:
                result = await card.read_entry(
                    entry,
                    spec,
                    chunk=args.chunk,
                    max_bytes=args.max_bytes,
                    hard_cap_records=args.max_records,
                )
            except CardError as exc:
                failures.append((entry, str(exc)))
                print(f"{label}: FAILED - {exc}")
                continue
            results.append(result)
            amount = (
                f"{len(result.records)} records x {result.rec_len}B"
                if result.is_record_file
                else f"{len(result.data or b'')}B"
            )
            print(f"{label}: {amount}" + (" (truncated)" if result.truncated else ""))

        if not results:
            print("No files could be read from the card.")
            return 1

        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8", newline="\n") as f:
            json.dump(build_disk_json(results, spec), f, indent=4)
            f.write("\n")
        print(f"Wrote {len(results)}/{len(todo)} files to {out}")
        if failures:
            print("Failures:")
            for entry, err in failures:
                print(f"  {entry.path}/{entry.id} {entry.display_name}: {err}")
        return 0
    finally:
        if ble is not None:
            if args.direct and ble.is_connected:
                try:
                    await card.set_mode(CcmMode.PROXY, timeout=2.0)
                    print("Device restored to PROXY mode.")
                except Exception:
                    pass
            await ble.disconnect()
        else:
            assert pcsc is not None
            await pcsc.disconnect()


def build_parser(
    *,
    ble_factory: Callable[..., BleLink] = BadSimBleClient,
    pcsc_factory: Callable[..., ApduTransport] = _DEFAULT_PCSC_FACTORY,
) -> argparse.ArgumentParser:
    """The command line.

    ``ble_factory`` builds the BLE client and ``pcsc_factory`` the PC/SC channel of
    ``read``; tests put a fake card in their place.
    """
    parser = argparse.ArgumentParser(
        prog="badsim-card-read",
        description="Read selected EFs from a real card -- behind the BadSIM device over "
        "BLE, or in a PC/SC reader of this machine (--reader) -- and dump them as a swsim "
        "disk JSON. The file layout is learned from swsim's usim.json/gsm.json.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_learn = sub.add_parser("learn", help="Generate a read spec JSON from swsim disk JSON files")
    p_learn.add_argument(
        "--swsim-data",
        nargs="+",
        required=True,
        help="swsim disk JSON files and/or directories containing them (e.g. ../swsim/data)",
    )
    p_learn.add_argument(
        "--out", default="read_spec.json", help="Output spec path (default: read_spec.json)"
    )
    p_learn.set_defaults(func=_cmd_learn)

    p_read = sub.add_parser("read", help="Read the spec's files from the real card")
    p_read.add_argument(
        "--spec", default="read_spec.json", help="Read spec JSON (default: read_spec.json)"
    )
    p_read.add_argument(
        "--output",
        default="card_dump.json",
        help="Output swsim disk JSON (default: card_dump.json)",
    )
    p_read.add_argument(
        "--reader",
        nargs="?",
        const="",
        default=None,
        help="Read from a PC/SC reader of this machine instead of over BLE: its name "
        "(or a substring of it), or nothing to pick one from a list. With a single "
        "reader attached it is taken without asking.",
    )
    p_read.add_argument(
        "--reader-index",
        type=int,
        default=None,
        metavar="N",
        help="Like --reader, but the reader is chosen by its 0-based number in the list",
    )
    p_read.add_argument(
        "--device-name",
        default=None,
        help="BLE peripheral name to scan for (needed unless --address or --reader is given)",
    )
    p_read.add_argument(
        "--address", default=None, help="BLE device address/UUID instead of its name"
    )
    p_read.add_argument(
        "--scan-timeout", type=float, default=10.0, help="BLE scan timeout in seconds"
    )
    p_read.add_argument(
        "--xfer-timeout",
        type=float,
        default=10.0,
        help="CARD_XFER / PC/SC response timeout in seconds (default: 10.0)",
    )
    p_read.add_argument(
        "--direct",
        action="store_true",
        help="Switch the device to DIRECT mode while reading (restores PROXY at exit)",
    )
    p_read.add_argument(
        "--no-ping", dest="ping", action="store_false", help="Skip the initial ping"
    )
    p_read.set_defaults(ping=True, direct=False)
    p_read.add_argument(
        "--pin",
        default=None,
        help="Optional PIN1/CHV1 (4..8 digits) to verify before reading",
    )
    p_read.add_argument(
        "--chunk",
        type=int,
        default=255,
        help="READ BINARY chunk size in bytes (default: 255)",
    )
    p_read.add_argument(
        "--max-bytes",
        type=int,
        default=8192,
        help="Cap for transparent EFs of unknown size (default: 8192)",
    )
    p_read.add_argument(
        "--max-records",
        type=int,
        default=255,
        help="Hard cap on records per linear-fixed/cyclic EF (default: 255)",
    )
    p_read.set_defaults(func=_cmd_read, ble_factory=ble_factory, pcsc_factory=pcsc_factory)
    return parser


def main(
    argv: list[str] | None = None,
    *,
    ble_factory: Callable[..., BleLink] = BadSimBleClient,
    pcsc_factory: Callable[..., ApduTransport] = _DEFAULT_PCSC_FACTORY,
) -> int:
    """Run the command line; returns the process exit code.

    ``ble_factory`` is what ``read`` builds its BLE client with, and ``pcsc_factory`` what
    it builds its PC/SC channel with (the real ones unless a test puts a fake card in
    their place).
    """
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = build_parser(ble_factory=ble_factory, pcsc_factory=pcsc_factory)
    args = parser.parse_args(argv)
    over_ble = args.command == "read" and args.reader is None and args.reader_index is None
    if over_ble and not (args.device_name or args.address):
        # Nothing here can list the devices in range, as the bridge's TUI and web GUI do.
        parser.error("read over BLE needs --device-name NAME or --address ADDR")
    run_command: Callable[[argparse.Namespace], Awaitable[int]] = args.func
    try:
        return asyncio.run(run_command(args))
    except KeyboardInterrupt:
        return 130
    except (CardError, FileNotFoundError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:  # the PC/SC service talking in WinSCard terms
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
