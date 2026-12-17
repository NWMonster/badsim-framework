"""Async BLE client for BadSIM using bleak, and the scan that finds devices to link to."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import threading
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Protocol

from bleak import BleakClient, BleakScanner
from bleak.backends.characteristic import BleakGATTCharacteristic
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData, BaseBleakScanner

from badsim_framework.ble_framing import (
    BLE_DEFAULT_ATT_MTU,
    BLE_DEVICE_NAME,
    BLE_RX_CHAR_UUID,
    BLE_SERVICE_UUID,
    BLE_TX_CHAR_UUID,
    BleReassembler,
    calc_frag_cap,
    fragment_packet,
)

logger = logging.getLogger(__name__)

PacketCallback = Callable[[bytes], Awaitable[None] | None]


class BlePacketTransport(Protocol):
    """The link a bridge talks to the device over: packets out, connection state.

    ``BadSimBleClient`` implements it with Bluetooth; tests use simple in-memory fakes.
    """

    @property
    def is_connected(self) -> bool: ...

    async def send_packet(self, payload: bytes) -> None: ...


class BleLink(BlePacketTransport, Protocol):
    """A BLE client as its owner drives it: ``BlePacketTransport`` plus connecting.

    The bridge runner and ``badsim-card-read`` take one of these; ``BadSimBleClient`` is the
    real one.
    """

    @property
    def frag_cap(self) -> int: ...

    @property
    def peer_name(self) -> str: ...

    def set_on_packet(self, callback: Any) -> None: ...

    async def connect(self) -> None: ...

    async def disconnect(self) -> None: ...


def _advertises_service(adv: AdvertisementData) -> bool:
    """Whether an advertisement offers the device's service (0xAE30)."""
    return BLE_SERVICE_UUID in {uuid.lower() for uuid in (adv.service_uuids or ())}


@dataclass(frozen=True, slots=True)
class BleTarget:
    """The device a link goes to.

    By address where one is known, which tells two devices called the same apart; else by
    name, or by the service the device advertises.
    """

    name: str | None = None
    address: str | None = None

    @classmethod
    def of(cls, device: BLEDevice) -> BleTarget:
        """The device a scan found: known by its address from now on."""
        return cls(device.name, device.address)

    @property
    def label(self) -> str:
        """What the device is called in a log line: its name, with the address if there is one."""
        if self.address and self.name:
            return f"{self.name} ({self.address})"
        return self.address or self.name or ""

    def matches(self, device: BLEDevice, adv: AdvertisementData) -> bool:
        """Whether an advertisement is this device's."""
        if self.address:
            return device.address.lower() == self.address.lower()
        if not self.name:
            return False
        if device.name == self.name or adv.local_name == self.name:
            return True
        return _advertises_service(adv)

    def missing(self, timeout: float) -> str:
        """Why no link was made: the device was not heard within ``timeout`` seconds."""
        if self.address:
            return f"BLE device with address {self.address} not found"
        return f"BLE device '{self.name}' (service 0xAE30) not found within {timeout}s"


@dataclass(frozen=True, slots=True)
class DiscoveredDevice:
    """A device the scan found, as the list to choose from shows it."""

    name: str
    address: str
    rssi: int
    """Signal strength of its last advertisement, in dBm."""
    candidate: bool
    """Advertises the device's service, or goes by its default name: most likely one of ours."""


class BleDiscovery(Protocol):
    """Looking for BLE devices: what is in range, and one device in particular.

    ``BleakDiscovery`` scans with bleak; the tests' ``MockDiscovery`` has what a test lists.
    """

    on_change: Callable[[], None] | None
    """Told, now and then while scanning, that the list moved on."""

    @property
    def scanning(self) -> bool: ...

    async def start(self) -> None: ...

    async def stop(self) -> None: ...

    def rescan(self) -> None: ...

    def devices(self) -> list[DiscoveredDevice]: ...

    def device(self, address: str) -> BLEDevice | None: ...

    async def wait_for(self, target: BleTarget, timeout: float) -> BLEDevice | None: ...


#: A device stays listed this long after it was last heard.
STALE_AFTER = 30.0

#: How often at the most the list is reported changed: advertisements come in floods.
_NOTIFY_EVERY = 0.25

#: A device heard this recently is linked to as it was found; it need not advertise again first.
FRESH_FOR = 2.0


@dataclass(slots=True)
class _Heard:
    """One device as the scan last heard it."""

    device: BLEDevice
    adv: AdvertisementData
    name: str
    candidate: bool
    at: float


class BleakDiscovery:
    """Lists the BLE devices in range, and watches for one in particular, with one scanner.

    The list a user chooses from and the wait for the device the next link goes to want the
    same advertisements, so both read one scan.  Only devices that say a name are listed; a
    device whose name comes with a later advertisement joins the list then, and one gone
    unheard for ``STALE_AFTER`` seconds leaves it then.
    """

    def __init__(self, *, backend: type[BaseBleakScanner] | None = None) -> None:
        self.on_change: Callable[[], None] | None = None
        self._backend = backend
        self._scanner: BleakScanner | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_thread_id: int | None = None
        self._heard: dict[str, _Heard] = {}
        self._waiters: list[tuple[BleTarget, asyncio.Future[BLEDevice]]] = []
        self._notify_handle: asyncio.TimerHandle | None = None

    @property
    def scanning(self) -> bool:
        return self._scanner is not None

    async def start(self) -> None:
        """Scan until :meth:`stop`; already scanning, nothing is done."""
        if self._scanner is not None:
            return
        self._loop = asyncio.get_running_loop()
        self._loop_thread_id = threading.get_ident()
        scanner = BleakScanner(self._on_advertisement, backend=self._backend)
        # Bound before the scan runs: what arrives while it starts up is heard too.
        self._scanner = scanner
        try:
            await scanner.start()
        except BaseException:
            # A scanner that could not start is dropped whole; the next start makes another.
            self._scanner = None
            raise
        # What an earlier scan left listed goes stale on its own time.
        self._expect_staleness()

    async def stop(self) -> None:
        """Stop scanning; the list stays as it is until the next start adds to it."""
        scanner, self._scanner = self._scanner, None
        if self._notify_handle is not None:
            self._notify_handle.cancel()
            self._notify_handle = None
        if scanner is not None:
            await scanner.stop()

    def rescan(self) -> None:
        """Forget what was found: the list starts again with whatever is in range now."""
        self._heard.clear()
        if self._notify_handle is not None:
            self._notify_handle.cancel()
            self._notify_handle = None
        if self.on_change is not None:
            self.on_change()

    def devices(self) -> list[DiscoveredDevice]:
        """What is listed now: the devices that look like ours first, the rest by signal."""
        now = time.monotonic()
        heard = [entry for entry in self._heard.values() if now - entry.at <= STALE_AFTER]
        heard.sort(key=lambda entry: (not entry.candidate, -entry.adv.rssi))
        return [
            DiscoveredDevice(entry.name, entry.device.address, entry.adv.rssi, entry.candidate)
            for entry in heard
        ]

    def device(self, address: str) -> BLEDevice | None:
        """The device with ``address`` as the scan last heard it, while it is still listed."""
        entry = self._heard.get(address.lower())
        if entry is None or time.monotonic() - entry.at > STALE_AFTER:
            return None
        return entry.device

    async def wait_for(self, target: BleTarget, timeout: float) -> BLEDevice | None:
        """The device ``target`` stands for; ``None`` if it was not heard within ``timeout``.

        A device heard a moment ago counts as heard, so that a choice out of the list is
        linked to at once.  The scan has to be running.
        """
        now = time.monotonic()
        for entry in self._heard.values():
            if now - entry.at <= FRESH_FOR and target.matches(entry.device, entry.adv):
                return entry.device
        future: asyncio.Future[BLEDevice] = asyncio.get_running_loop().create_future()
        waiter = (target, future)
        self._waiters.append(waiter)
        try:
            return await asyncio.wait_for(future, timeout)
        except TimeoutError:
            return None
        finally:
            self._waiters.remove(waiter)

    def _on_advertisement(self, device: BLEDevice, adv: AdvertisementData) -> None:
        """bleak calls this for every advertisement; have it booked on the scan's own loop."""
        loop = self._loop
        if loop is None or not self.scanning:
            return  # still on its way from a scan that is over
        if threading.get_ident() == self._loop_thread_id:
            self._book(device, adv)
        else:
            loop.call_soon_threadsafe(self._book, device, adv)

    def _book(self, device: BLEDevice, adv: AdvertisementData) -> None:
        """Take one advertisement into the list, and to whoever waits for the device."""
        name = adv.local_name or device.name
        if not name:
            return  # nothing to show a device by yet
        now = time.monotonic()
        candidate = name == BLE_DEVICE_NAME or _advertises_service(adv)
        self._heard[device.address.lower()] = _Heard(device, adv, name, candidate, now)
        for target, future in self._waiters:
            if not future.done() and target.matches(device, adv):
                future.set_result(device)
        self._changed()

    def _changed(self) -> None:
        """Report that the list moved on, no oftener than every ``_NOTIFY_EVERY`` seconds."""
        loop = self._loop
        if loop is None or self.on_change is None or self._notify_handle is not None:
            return
        self._notify_handle = loop.call_later(_NOTIFY_EVERY, self._notify)

    def _notify(self) -> None:
        """Say the list moved on: a device was heard, or one went unheard for too long."""
        self._notify_handle = None
        now = time.monotonic()
        for address, entry in list(self._heard.items()):
            if now - entry.at > STALE_AFTER:
                del self._heard[address]
        if self.scanning and self.on_change is not None:
            self.on_change()
        self._expect_staleness()

    def _expect_staleness(self) -> None:
        """Have the list gone over once more when the device heard longest ago is due to go.

        So a device that left is off the list in time, whether or not anything else is heard.
        """
        loop = self._loop
        if (
            loop is None
            or self.on_change is None
            or not self.scanning
            or not self._heard
            or self._notify_handle is not None
        ):
            return
        oldest = min(entry.at for entry in self._heard.values())
        due_in = max(oldest + STALE_AFTER - time.monotonic(), 0.0)
        self._notify_handle = loop.call_later(due_in, self._notify)


class ScanningBleLink(BleLink, Protocol):
    """A BLE link that looks for the devices it could go to.

    What the bridge runner needs of a client: ``BadSimBleClient`` is the real one, and the
    tests' ``MockBleDevice`` plays it.
    """

    @property
    def discovery(self) -> BleDiscovery: ...

    async def connect_to(self, device: BLEDevice) -> None: ...


class BadSimBleClient:
    """Connects to BadSIM over BLE GATT and exchanges reassembled packets."""

    def __init__(
        self,
        *,
        device_name: str = BLE_DEVICE_NAME,
        address: str | None = None,
        scan_timeout: float = 10.0,
        on_packet: PacketCallback | None = None,
        on_disconnect: Callable[[], None] | None = None,
    ) -> None:
        self.device_name = device_name
        self.address = address
        self.scan_timeout = scan_timeout
        self._on_packet = on_packet
        self._on_disconnect = on_disconnect

        self._client: BleakClient | None = None
        self._reassembler = BleReassembler()
        self._send_lock = asyncio.Lock()
        self._frag_cap = calc_frag_cap(BLE_DEFAULT_ATT_MTU)
        self._loop: asyncio.AbstractEventLoop | None = None
        self._loop_thread_id: int | None = None
        self._connecting: bool = False
        self._rx_tasks: set[asyncio.Task[Any]] = set()
        self._peer_name = ""
        self.discovery: BleDiscovery = BleakDiscovery()

    @property
    def frag_cap(self) -> int:
        return self._frag_cap

    @property
    def is_connected(self) -> bool:
        return self._client is not None and self._client.is_connected

    @property
    def peer_name(self) -> str:
        """Name of the device the last successful connection was made to.

        Empty until the first connection. This is the name reported by the Bluetooth
        stack, which is the device address when it advertises no name.
        """
        return self._peer_name

    def set_on_packet(self, callback: PacketCallback | None) -> None:
        self._on_packet = callback

    def _refresh_frag_cap(self, client: BleakClient) -> int:
        try:
            mtu = getattr(client, "mtu_size", None)
        except Exception:
            mtu = None
        if isinstance(mtu, int) and mtu >= BLE_DEFAULT_ATT_MTU:
            self._frag_cap = calc_frag_cap(mtu)
        return self._frag_cap

    def _is_loop_thread(self) -> bool:
        return (
            self._loop is None
            or self._loop_thread_id is None
            or threading.get_ident() == self._loop_thread_id
        )

    def _on_rx_task_done(self, task: asyncio.Task[Any]) -> None:
        self._rx_tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.error("Unhandled error in BLE packet handler: %s", exc, exc_info=exc)

    def _process_rx_fragment(self, raw: bytes) -> None:
        logger.debug("BLE RX frag (%dB): %s", len(raw), raw.hex())
        packet = self._reassembler.feed(raw)
        if packet is None or self._on_packet is None:
            return
        logger.debug("BLE RX pkt (%dB): %s", len(packet), packet.hex())
        try:
            res = self._on_packet(packet)
        except Exception:
            logger.exception("Unhandled error in BLE packet callback")
            return
        if asyncio.iscoroutine(res):
            loop = self._loop
            if loop is None:
                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    res.close()
                    return
            task = loop.create_task(res)
            self._rx_tasks.add(task)
            task.add_done_callback(self._on_rx_task_done)

    async def _find_device(self) -> BLEDevice:
        """Scan afresh for the device asked for by ``device_name`` / ``address``.

        A one-shot look, as ``badsim-card-read`` wants it: the scan is on for the look only.
        The bridge runner keeps it on instead, for the list to choose from.
        """
        if not self.device_name and not self.address:
            raise RuntimeError("No BLE device to look for: give a name or an address")
        target = BleTarget(self.device_name, self.address)
        try:
            await self.discovery.start()
            device = await self.discovery.wait_for(target, self.scan_timeout)
        finally:
            await self.discovery.stop()
        if device is None:
            raise RuntimeError(target.missing(self.scan_timeout))
        return device

    def _handle_disconnect(self, client: BleakClient) -> None:
        if client is not self._client:
            # A link we closed ourselves, or one left over from a failed connect().
            return
        self._client = None
        self._reassembler.reset()
        if self._connecting:
            # Connection dropped during setup; connect() will clean up and raise.
            return
        logger.warning("BLE disconnected")
        if self._on_disconnect is not None:
            if not self._is_loop_thread() and self._loop is not None:
                self._loop.call_soon_threadsafe(self._on_disconnect)
            else:
                self._on_disconnect()

    def _handle_notify(self, _char: BleakGATTCharacteristic, data: bytearray) -> None:
        raw = bytes(data)
        if not self._is_loop_thread() and self._loop is not None:
            self._loop.call_soon_threadsafe(self._process_rx_fragment, raw)
        else:
            self._process_rx_fragment(raw)

    async def connect(self) -> None:
        """Scan for the device asked for by name, then :meth:`connect_to` it."""
        await self.connect_to(await self._find_device())

    async def connect_to(self, device: BLEDevice) -> None:
        """Connect to ``device`` as a scan found it, negotiate MTU, and subscribe to TX Notify.

        Passing the scanned device spares bleak a scan of its own before connecting.
        """
        self._loop = asyncio.get_running_loop()
        self._loop_thread_id = threading.get_ident()
        logger.info("Connecting to BLE device %s (%s)...", device.name, device.address)

        client = BleakClient(device, disconnected_callback=self._handle_disconnect)
        self._connecting = True
        try:
            await client.connect()
            self._frag_cap = calc_frag_cap(BLE_DEFAULT_ATT_MTU)
            self._refresh_frag_cap(client)
            self._reassembler.reset()
            # Bind _client before enabling notifications so packets arriving
            # immediately on CCCD write can already reply via send_packet().
            self._client = client
            await client.start_notify(BLE_TX_CHAR_UUID, self._handle_notify)
            if self._client is not client or not client.is_connected:
                raise RuntimeError("BLE device disconnected during notification setup")
            self._refresh_frag_cap(client)
        except BaseException:
            if self._client is client:
                self._client = None
            self._reassembler.reset()
            # Leave no half-open link behind, or the peripheral (which accepts a
            # single central) may refuse the next attempt.
            with contextlib.suppress(Exception):
                await client.disconnect()
            raise
        finally:
            self._connecting = False

        mtu = getattr(client, "mtu_size", BLE_DEFAULT_ATT_MTU) or BLE_DEFAULT_ATT_MTU
        logger.info("BLE connected: ATT MTU=%d, frag_cap=%d", mtu, self._frag_cap)
        logger.info("Subscribed to TX Notify (%s)", BLE_TX_CHAR_UUID)
        self._peer_name = device.name or device.address

    async def disconnect(self) -> None:
        client = self._client
        self._client = None
        self._reassembler.reset()
        if client is not None and client.is_connected:
            with contextlib.suppress(Exception):
                await client.stop_notify(BLE_TX_CHAR_UUID)
            await client.disconnect()

    async def send_packet(self, payload: bytes) -> None:
        """Fragment and write a complete packet to RX (0xAE01) using Write Without Response."""
        async with self._send_lock:
            client = self._client
            if client is None or not client.is_connected:
                raise RuntimeError("BLE client is not connected")

            frag_cap = self._refresh_frag_cap(client)
            fragments = fragment_packet(payload, frag_cap)
            logger.debug(
                "BLE TX pkt (%dB, %d frags): %s",
                len(payload),
                len(fragments),
                payload.hex(),
            )
            for frag in fragments:
                if not client.is_connected:
                    raise RuntimeError("BLE client disconnected during send")
                logger.debug("BLE TX frag (%dB): %s", len(frag), frag.hex())
                await client.write_gatt_char(BLE_RX_CHAR_UUID, frag, response=False)
