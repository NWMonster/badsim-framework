"""Tests for BadSimBleClient link bookkeeping and the scan, with no Bluetooth stack."""

from __future__ import annotations

import asyncio
import logging
from typing import Any, ClassVar, Literal, cast

import pytest
from bleak import BleakClient
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData, AdvertisementDataCallback, BaseBleakScanner

from badsim_framework import ble_transport
from badsim_framework.ble_framing import BLE_SERVICE_UUID
from badsim_framework.ble_transport import BadSimBleClient, BleakDiscovery, BleTarget


class _FakeBleakClient:
    def __init__(self, mtu_size: int = 23) -> None:
        self.is_connected = True
        self.disconnected = False
        self.mtu_size = mtu_size
        self.writes: list[tuple[str, bytes, bool]] = []
        self._notify_cb: Any = None

    async def connect(self) -> None:
        self.is_connected = True

    async def start_notify(self, uuid: str, cb: Any) -> None:
        self._notify_cb = cb

    async def stop_notify(self, uuid: str) -> None:
        pass

    async def disconnect(self) -> None:
        self.disconnected = True
        self.is_connected = False

    async def write_gatt_char(self, uuid: str, data: bytes, response: bool = False) -> None:
        self.writes.append((uuid, bytes(data), response))


def test_unsolicited_drop_of_the_active_link_is_reported() -> None:
    drops: list[int] = []
    ble = BadSimBleClient(on_disconnect=lambda: drops.append(1))

    # Callback of a client that is no longer the active one.
    ble._handle_disconnect(cast(BleakClient, object()))
    assert drops == []

    # The fakes are not BleakClient instances; that is exactly what the client must not care about.
    active = cast(BleakClient, _FakeBleakClient())
    ble._client = active
    assert ble.is_connected

    ble._handle_disconnect(active)
    assert drops == [1]
    assert not ble.is_connected


async def test_closing_the_link_ourselves_is_not_reported_as_a_drop() -> None:
    # bleak's WinRT backend invokes the same callback when we disconnect ourselves.
    drops: list[int] = []
    ble = BadSimBleClient(on_disconnect=lambda: drops.append(1))
    fake = _FakeBleakClient()
    ble._client = cast(BleakClient, fake)

    await ble.disconnect()

    assert drops == []
    assert fake.disconnected
    assert not ble.is_connected


async def test_connect_binds_client_before_start_notify_so_early_packets_can_reply(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A notification arriving during start_notify must already be able to reply."""

    class _EarlyNotifyClient(_FakeBleakClient):
        def __init__(self, device: Any, disconnected_callback: Any = None) -> None:
            super().__init__(mtu_size=247)
            self.disconnected_callback = disconnected_callback

        async def start_notify(self, uuid: str, cb: Any) -> None:
            await super().start_notify(uuid, cb)
            # Peripheral immediately notifies before start_notify returns.
            cb(None, bytearray(b"\x01\x01\xff\x01\x01\x01\x01\x00\xa4\x00\x04\x02"))

    fake_clients: list[_EarlyNotifyClient] = []

    def _client_ctor(device: Any, disconnected_callback: Any = None) -> _EarlyNotifyClient:
        c = _EarlyNotifyClient(device, disconnected_callback=disconnected_callback)
        fake_clients.append(c)
        return c

    class _FakeDev:
        name = "BadSIM-1337"
        address = "AA:BB:CC:DD:EE:FF"

    monkeypatch.setattr(ble_transport, "BleakClient", _client_ctor)
    replied = asyncio.Event()

    async def _on_packet(pkt: bytes) -> None:
        assert pkt == b"\xff\x01\x01\x01\x01\x00\xa4\x00\x04\x02"
        await ble.send_packet(b"\xff\x01\x83\x01")
        replied.set()

    ble = BadSimBleClient(on_packet=_on_packet)

    async def _fake_find() -> Any:
        return _FakeDev()

    monkeypatch.setattr(ble, "_find_device", _fake_find)
    await ble.connect()
    assert ble.peer_name == "BadSIM-1337"
    await asyncio.wait_for(replied.wait(), timeout=1.0)
    assert ble.frag_cap == 242
    assert len(fake_clients) == 1
    assert fake_clients[0].writes[0][1] == b"\x01\x01\xff\x01\x83\x01"
    await ble.disconnect()


async def test_peer_name_is_kept_after_disconnect_and_falls_back_to_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ble = BadSimBleClient()
    assert ble.peer_name == ""

    class _UnnamedDev:
        name = None
        address = "AA-BB-CC-DD-EE-FF"

    async def _fake_find() -> Any:
        return _UnnamedDev()

    monkeypatch.setattr(ble, "_find_device", _fake_find)
    monkeypatch.setattr(
        ble_transport, "BleakClient", lambda device, disconnected_callback=None: _FakeBleakClient()
    )
    await ble.connect()
    await ble.disconnect()

    # Kept after the link closes so the session can still be named after the device.
    assert ble.peer_name == "AA-BB-CC-DD-EE-FF"

    await ble.connect()
    await ble.disconnect()


async def test_send_packet_refreshes_dynamic_mtu_and_checks_disconnect() -> None:
    ble = BadSimBleClient()
    active = _FakeBleakClient(mtu_size=23)
    ble._client = cast(BleakClient, active)

    # Initially MTU=23 -> frag_cap=18 -> 20B payload splits into 2 fragments.
    await ble.send_packet(b"\xaa" * 20)
    assert len(active.writes) == 2
    assert ble.frag_cap == 18

    # WinRT finishes MTU negotiation asynchronously -> MTU=247 -> 1 fragment.
    active.writes.clear()
    active.mtu_size = 247
    await ble.send_packet(b"\xbb" * 20)
    assert len(active.writes) == 1
    assert ble.frag_cap == 242

    # Disconnected client raises cleanly.
    active.is_connected = False
    with pytest.raises(RuntimeError, match="not connected"):
        await ble.send_packet(b"\xcc")


async def test_rx_notify_logs_handler_errors_cleanly(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def _boom(pkt: bytes) -> None:
        raise ValueError("boom")

    ble = BadSimBleClient(on_packet=_boom)
    ble._loop = asyncio.get_running_loop()

    with caplog.at_level(logging.ERROR, logger="badsim_framework.ble_transport"):
        ble._handle_notify(None, bytearray(b"\x01\x01\xaa"))  # type: ignore[arg-type]
        await asyncio.sleep(0.02)

    assert "Unhandled error in BLE packet handler" in caplog.text
    assert not ble._rx_tasks


# -- The scan -----------------------------------------------------------------------


class _FakeScanner(BaseBleakScanner):
    """The platform's scanner, with the advertisements a test hands it instead of radio ones."""

    last: ClassVar[_FakeScanner | None] = None
    """The one the scan made last: each start makes a new scanner."""

    def __init__(
        self,
        detection_callback: AdvertisementDataCallback | None,
        service_uuids: list[str] | None,
        scanning_mode: Literal["active", "passive"] = "active",
        **kwargs: Any,
    ) -> None:
        super().__init__(detection_callback, service_uuids)
        self.starts = 0
        self.stops = 0
        _FakeScanner.last = self

    async def start(self) -> None:
        self.starts += 1

    async def stop(self) -> None:
        self.stops += 1

    def hear(
        self, name: str | None, address: str, *, rssi: int = -60, service: bool = False
    ) -> BLEDevice:
        """Have the device at ``address`` advertise: it says ``name``, and with ``service`` ours."""
        advertisement = AdvertisementData(
            name, {}, {}, [BLE_SERVICE_UUID] if service else [], None, rssi, ()
        )
        device = self.create_or_update_device(address, address, name, None, advertisement)
        self.call_detection_callbacks(device, advertisement)
        return device


def _advertisement(name: str | None, *, service: bool = False) -> AdvertisementData:
    return AdvertisementData(name, {}, {}, [BLE_SERVICE_UUID] if service else [], None, -60, ())


def test_ble_target_is_told_apart_by_address_once_one_is_known() -> None:
    twin_a = BLEDevice("AA:BB:CC:DD:EE:01", "BadSIM-1337", None)
    twin_b = BLEDevice("AA:BB:CC:DD:EE:02", "BadSIM-1337", None)
    advertisement = _advertisement("BadSIM-1337")

    # Asked for by name, either of two so called will do, as before.
    by_name = BleTarget("BadSIM-1337", None)
    assert by_name.matches(twin_a, advertisement)
    assert by_name.matches(twin_b, advertisement)
    # ...as will a device of ours that says another name: it advertises the service.
    renamed = BLEDevice("AA:BB:CC:DD:EE:03", "Renamed", None)
    assert not by_name.matches(renamed, _advertisement("Renamed"))
    assert by_name.matches(renamed, _advertisement("Renamed", service=True))

    # Linked to once, it is the very device that is gone back to, by its address.
    pinned = BleTarget.of(twin_b)
    assert pinned.matches(twin_b, advertisement)
    assert not pinned.matches(twin_a, advertisement)
    assert pinned.label == "BadSIM-1337 (AA:BB:CC:DD:EE:02)"
    assert pinned.missing(10.0) == "BLE device with address AA:BB:CC:DD:EE:02 not found"
    assert by_name.label == "BadSIM-1337"
    not_found = "BLE device 'BadSIM-1337' (service 0xAE30) not found within 10.0s"
    assert by_name.missing(10.0) == not_found

    # Asked for by address alone, it is told apart the same way; asked for by nothing, nothing is.
    assert BleTarget(None, "AA:BB").label == "AA:BB"
    nothing = BleTarget()
    assert nothing.label == ""
    assert not nothing.matches(twin_a, advertisement)


async def test_scan_lists_what_says_a_name_ours_first_and_the_rest_by_signal() -> None:
    scan = BleakDiscovery(backend=_FakeScanner)
    await scan.start()
    assert scan.scanning
    scanner = cast(_FakeScanner, _FakeScanner.last)
    scanner.hear("JBL Live", "AA:BB:CC:DD:EE:02", rssi=-71)
    # Its name may come with a later advertisement.
    scanner.hear(None, "AA:BB:CC:DD:EE:03", rssi=-30)
    scanner.hear("Renamed reader", "AA:BB:CC:DD:EE:04", rssi=-80, service=True)
    scanner.hear("BadSIM-1337", "AA:BB:CC:DD:EE:01", rssi=-55)

    # Only what says a name; what looks like ours first, each group strongest first.
    assert [(device.name, device.candidate) for device in scan.devices()] == [
        ("BadSIM-1337", True),
        ("Renamed reader", True),
        ("JBL Live", False),
    ]
    # Told by the address, in any case; what is not listed is not had.
    had = scan.device("aa:bb:cc:dd:ee:01")
    assert had is not None
    assert had.name == "BadSIM-1337"
    assert scan.device("AA:BB:CC:DD:EE:03") is None

    # A name come late brings its device in, where its signal puts it.
    scanner.hear("Galaxy Watch", "AA:BB:CC:DD:EE:03", rssi=-30)
    assert [device.name for device in scan.devices()] == [
        "BadSIM-1337",
        "Renamed reader",
        "Galaxy Watch",
        "JBL Live",
    ]


async def test_scan_forgets_what_went_unheard_for_a_while(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ble_transport, "STALE_AFTER", 0.2)
    monkeypatch.setattr(ble_transport, "_NOTIFY_EVERY", 0.02)
    scan = BleakDiscovery(backend=_FakeScanner)
    changes: list[int] = []
    scan.on_change = lambda: changes.append(1)
    await scan.start()
    scanner = cast(_FakeScanner, _FakeScanner.last)
    scanner.hear("JBL Live", "AA:BB:CC:DD:EE:02")
    await asyncio.sleep(0.1)
    assert [device.name for device in scan.devices()] == ["JBL Live"]
    assert changes == [1]

    # Nothing else is heard, and still the device goes off the list by itself, said once.
    await asyncio.sleep(0.25)
    assert scan.devices() == []
    assert scan.device("AA:BB:CC:DD:EE:02") is None
    assert changes == [1, 1]

    # Back in range, it is listed again, and goes off again the same way.
    scanner.hear("JBL Live", "AA:BB:CC:DD:EE:02")
    await asyncio.sleep(0.1)
    assert changes == [1, 1, 1]
    await asyncio.sleep(0.25)
    assert (changes, scan.devices()) == ([1, 1, 1, 1], [])


async def test_scan_waits_for_the_device_asked_for() -> None:
    scan = BleakDiscovery(backend=_FakeScanner)
    await scan.start()
    scanner = cast(_FakeScanner, _FakeScanner.last)
    wanted = BleTarget(None, "AA:BB:CC:DD:EE:09")
    waiting = asyncio.ensure_future(scan.wait_for(wanted, timeout=2.0))

    # Another device's advertisements do not end the wait; the wanted one's do.
    scanner.hear("Other", "AA:BB:CC:DD:EE:08")
    await asyncio.sleep(0)
    assert not waiting.done()
    scanner.hear("Wanted", "AA:BB:CC:DD:EE:09")
    found = await asyncio.wait_for(waiting, timeout=1.0)
    assert found is not None
    assert found.address == "AA:BB:CC:DD:EE:09"

    # Heard just now, it need not say so again: by address or by name, it is handed over at once.
    assert await scan.wait_for(wanted, timeout=0.01) is found
    assert await scan.wait_for(BleTarget("Wanted", None), timeout=0.01) is found
    # What never advertises is waited for no longer than said.
    assert await scan.wait_for(BleTarget("Nobody", None), timeout=0.01) is None


async def test_scan_reports_changes_now_and_then_not_with_every_advertisement() -> None:
    scan = BleakDiscovery(backend=_FakeScanner)
    changes: list[int] = []
    scan.on_change = lambda: changes.append(1)
    await scan.start()
    scanner = cast(_FakeScanner, _FakeScanner.last)

    # Advertisements come in floods; what came of them is told once the flood has settled.
    for rssi in range(-80, -70):
        scanner.hear("JBL Live", "AA:BB:CC:DD:EE:02", rssi=rssi)
    await asyncio.sleep(0.05)
    assert changes == []
    await asyncio.sleep(0.25)
    assert changes == [1]

    # Asking for the list afresh is told of at once.
    scan.rescan()
    assert changes == [1, 1]
    assert scan.devices() == []


async def test_scan_starts_and_stops_once_however_often_asked() -> None:
    scan = BleakDiscovery(backend=_FakeScanner)
    await scan.start()
    await scan.start()
    first = cast(_FakeScanner, _FakeScanner.last)
    assert (first.starts, first.stops) == (1, 0)
    first.hear("JBL Live", "AA:BB:CC:DD:EE:02")

    await scan.stop()
    await scan.stop()
    assert (first.starts, first.stops) == (1, 1)
    assert not scan.scanning

    # Off and on again is another scanner, with the list as it was left: it only grows by hearing.
    await scan.start()
    again = cast(_FakeScanner, _FakeScanner.last)
    assert again is not first
    assert (first.starts, again.starts) == (1, 1)
    assert [device.name for device in scan.devices()] == ["JBL Live"]


class _NoRadio(_FakeScanner):
    async def start(self) -> None:
        raise RuntimeError("no Bluetooth adapter found")


async def test_scan_that_cannot_start_is_not_left_half_scanning() -> None:
    scan = BleakDiscovery(backend=_NoRadio)
    with pytest.raises(RuntimeError, match="no Bluetooth adapter found"):
        await scan.start()
    assert not scan.scanning
    await scan.stop()  # nothing to stop: this must not raise
