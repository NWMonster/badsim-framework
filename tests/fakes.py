"""Hardware-free stand-ins shared by the tests.

* :class:`RecordingBleTransport` plays the BLE link for the bridge: it records what is
  sent and answers nothing.
* :class:`MockBleDevice` plays the BadSIM device for the runner: it connects on
  demand and answers control requests the way the BadSIM firmware does, and comes with
  a :class:`MockDiscovery` for the scan that finds it.
* :class:`RecordingSink` collects the records the bridge reports, and
  :func:`apdu_record` builds one from hex strings.
* The ``*_frame`` helpers build the device-to-host events the bridge reacts to, and
  :func:`wait_until` waits for something the bridge does asynchronously.
"""

from __future__ import annotations

import asyncio
import struct
import threading
import time
from collections.abc import Callable
from typing import Any

from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

from badsim_framework.ble_framing import BLE_DEVICE_NAME, BLE_SERVICE_UUID
from badsim_framework.ble_transport import BleTarget, DiscoveredDevice
from badsim_framework.ccm_protocol import (
    CcmFrame,
    CcmMode,
    CcmMsgType,
    CcmPaOp,
    CcmStatus,
    build_card_resp,
    build_ctrl_atr_resp,
    build_ctrl_mode_resp,
    build_ctrl_pa_resp,
    build_ctrl_pong,
    build_ctrl_timeout_resp,
)
from badsim_framework.events import (
    ApduRecord,
    BridgeRecord,
    EventKind,
    LogRecord,
    Peer,
    TrafficKind,
)

#: The reader's (real) card ATR as BadSIM reports it in EVT_RESET.
DEFAULT_ATR = b"\x3b\xf8\x11\x00\x00"


def carries_command_details(data: bytes) -> bool:
    """Whether ``data`` is a proactive command as the firmware's SetCmd takes it: the ``81 03``
    command details TLV first, or the ``D0`` BER-TLV container a card answers a FETCH with
    around one — its length a byte, or ``81`` and a byte where the command is a long one."""
    if data[:1] == b"\xd0":
        data = data[3:] if data[1:2] == b"\x81" else data[2:]
    return data[:2] == b"\x81\x03"


def apdu_record(
    kind: TrafficKind,
    source: Peer,
    target: Peer,
    hdr: str,
    *,
    cmd_data: str = "",
    resp_data: str = "",
    sw: str = "",
    **fields: Any,
) -> ApduRecord:
    """An ``ApduRecord`` built from hex strings; ``fields`` are its keyword-only ones."""
    return ApduRecord(
        kind,
        source,
        target,
        bytes.fromhex(hdr),
        bytes.fromhex(cmd_data),
        bytes.fromhex(resp_data),
        bytes.fromhex(sw),
        **fields,
    )


class RecordingBleTransport:
    """``BlePacketTransport`` that records every packet sent and never answers."""

    is_connected = True

    def __init__(self) -> None:
        self.sent: list[bytes] = []

    async def send_packet(self, payload: bytes) -> None:
        self.sent.append(payload)

    @property
    def last(self) -> CcmFrame:
        """The frame sent most recently."""
        return CcmFrame.from_bytes(self.sent[-1])


class RecordingSink:
    """``BridgeSink`` that keeps every record it is given, from any thread."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.records: list[BridgeRecord] = []

    def emit(self, record: BridgeRecord) -> None:
        with self._lock:
            self.records.append(record)

    @property
    def apdus(self) -> list[ApduRecord]:
        """The APDU exchanges received, in order."""
        with self._lock:
            return [record for record in self.records if isinstance(record, ApduRecord)]

    @property
    def logs(self) -> list[LogRecord]:
        """The log lines received, in order."""
        with self._lock:
            return [record for record in self.records if isinstance(record, LogRecord)]

    def messages(self, kind: EventKind | None = None) -> list[str]:
        """Text of the log lines received, in order; only those of ``kind`` if given."""
        with self._lock:
            return [
                record.message
                for record in self.records
                if isinstance(record, LogRecord) and (kind is None or record.kind is kind)
            ]


#: Address the mock device goes by; a test gives the others it lists their own.
MOCK_ADDRESS = "AA:BB:CC:DD:EE:01"


def _advertisement(name: str | None, rssi: int, candidate: bool) -> AdvertisementData:
    """What a device advertises: the device's service if it is one of ours.

    Nothing else of it is looked at.
    """
    return AdvertisementData(
        local_name=name,
        manufacturer_data={},
        service_data={},
        service_uuids=[BLE_SERVICE_UUID] if candidate else [],
        tx_power=None,
        rssi=rssi,
        platform_data=(),
    )


class MockDiscovery:
    """``BleDiscovery`` with no Bluetooth: what a test puts in range is, and nothing else is.

    The mock device itself is in range from the start, so that a runner with a device name
    to go to finds it as the real one would.
    """

    def __init__(self) -> None:
        self.on_change: Callable[[], None] | None = None
        self.scanning = False
        self.starts = 0
        self.in_range: dict[str, tuple[BLEDevice, AdvertisementData]] = {}
        self.see(BLE_DEVICE_NAME, MOCK_ADDRESS)

    def see(
        self,
        name: str | None,
        address: str,
        *,
        rssi: int = -50,
        candidate: bool | None = None,
    ) -> BLEDevice:
        """Have a device come into range.

        ``candidate`` is whether it advertises the device's service; by default only a
        device going by the default name is one.
        """
        if candidate is None:
            candidate = name == BLE_DEVICE_NAME
        device = BLEDevice(address, name, None)
        self.in_range[address.lower()] = (device, _advertisement(name, rssi, candidate))
        self._changed()
        return device

    def gone(self, address: str) -> None:
        """Have the device at ``address`` leave range."""
        self.in_range.pop(address.lower(), None)
        self._changed()

    async def start(self) -> None:
        self.scanning = True
        self.starts += 1

    async def stop(self) -> None:
        self.scanning = False

    def rescan(self) -> None:
        self._changed()

    def devices(self) -> list[DiscoveredDevice]:
        # As the real scan lists them: only devices that say a name.
        found = [
            DiscoveredDevice(
                adv.local_name or device.address,
                device.address,
                adv.rssi,
                BLE_SERVICE_UUID in adv.service_uuids,
            )
            for device, adv in self.in_range.values()
            if adv.local_name is not None
        ]
        found.sort(key=lambda device: (not device.candidate, -device.rssi))
        return found

    def device(self, address: str) -> BLEDevice | None:
        found = self.in_range.get(address.lower())
        return None if found is None else found[0]

    async def wait_for(self, target: BleTarget, timeout: float) -> BLEDevice | None:
        """What is in range answers at once; what is not never does, so ``timeout`` passes."""
        for device, adv in self.in_range.values():
            if target.matches(device, adv):
                return device
        await asyncio.sleep(timeout)
        return None

    def _changed(self) -> None:
        if self.on_change is not None:
            self.on_change()


class MockBleDevice:
    """The device end of the BLE link, answering control requests in memory.

    The ``CTRL_PA`` proactive control is answered the way the firmware answers it: an
    armed command and a kept TERMINAL RESPONSE of its own, discarded and replaced as
    the firmware does it, and an envelope the firmware would refuse refused the same.
    Other APDUs get the same canned answer every time.
    """

    peer_name = BLE_DEVICE_NAME
    #: The mode the device is in, kept the way the firmware keeps it: CTRL_MODE_SET changes
    #: it and CTRL_PONG reports it.  A blank device starts in PROXY.
    mode = CcmMode.PROXY

    #: Whether the proactive hijack is built in, as ``PA_ENABLE`` decides at compile time.
    #: A device without it answers every valid CTRL_PA with ERR_UNSUP, as the firmware
    #: does when its hooks were never registered.
    pa_enabled = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self.is_connected = False
        self.connects = 0
        self.frag_cap = 242
        self._on_packet: Any = None
        self.on_disconnect: Any = kwargs.get("on_disconnect")
        self.sent_frames: list[CcmFrame] = []
        # The scan as the tests need it: this device is in range, under the name it goes by.
        self.discovery = MockDiscovery()
        self.linked_to: list[BLEDevice] = []
        # The proactive hijack state, kept the way the firmware keeps it: the armed
        # command, the TERMINAL RESPONSE kept for the reader that asks for it, and the
        # poll switch, which the device remembers across resets.
        self.proactive_armed: bytes | None = None
        self.proactive_tr: bytes | None = None
        self.proactive_poll = False

    def set_on_packet(self, callback: Any) -> None:
        self._on_packet = callback

    async def connect(self) -> None:
        self.connects += 1
        self.is_connected = True

    async def connect_to(self, device: BLEDevice) -> None:
        """Be linked to as the scan found ``device``: the same as :meth:`connect`, noted."""
        self.linked_to.append(device)
        await self.connect()

    async def disconnect(self) -> None:
        self.is_connected = False

    async def send_packet(self, payload: bytes) -> None:
        frame = CcmFrame.from_bytes(payload)
        self.sent_frames.append(frame)
        response = self._respond(frame)
        if response is not None and self._on_packet is not None:
            await self._on_packet(response.to_bytes())

    def _respond(self, frame: CcmFrame) -> CcmFrame | None:
        """Answer a request the way the firmware does: echo its sequence number."""
        ok = CcmStatus.OK
        if frame.msg_type == CcmMsgType.CTRL_MODE_SET:
            self.mode = CcmMode(frame.payload[0])
            return build_ctrl_mode_resp(frame.seq, ok, self.mode)
        if frame.msg_type == CcmMsgType.CTRL_PING:
            return build_ctrl_pong(frame.seq, ok, self.mode, sess_id=1, clock_locked=1, atr_len=3)
        if frame.msg_type == CcmMsgType.CTRL_ATR_SET:
            return build_ctrl_atr_resp(frame.seq, ok, len(frame.payload))
        if frame.msg_type == CcmMsgType.CTRL_TIMEOUT_SET:
            timeout_ms = int.from_bytes(frame.payload, "big")
            return build_ctrl_timeout_resp(frame.seq, ok, timeout_ms)
        if frame.msg_type == CcmMsgType.CTRL_PA:
            return self._answer_ctrl_pa(frame)
        if frame.msg_type == CcmMsgType.CARD_XFER:
            return build_card_resp(frame.seq, ok, b"\x62\x02", b"\x90\x00")
        if frame.msg_type == CcmMsgType.ACT_PASSTHROUGH:
            # The MCU forwards to the real card and reports what it answered.
            return CcmFrame(CcmMsgType.EVT_PASSTHROUGH_RES, frame.seq, bytes((1, 0)) + b"\x90\x00")
        return None

    def _answer_ctrl_pa(self, frame: CcmFrame) -> CcmFrame:
        """Answer one CTRL_PA the way ``bridge_handle_ctrl_pa`` does, envelope and all.

        The envelope is checked first, whatever the build: a bad one answers ERR_PARAM
        even with the hijack left out.  A valid request a build without the hijack
        cannot serve answers ERR_UNSUP.
        """
        payload = frame.payload
        if len(payload) < 2:  # not even an op and a param
            return build_ctrl_pa_resp(frame.seq, CcmPaOp.SET, CcmStatus.INVALID_PARAM)
        op, param = payload[0], payload[1]
        data = payload[2:]

        if op == int(CcmPaOp.SET):
            if param != 0x00 or len(data) < 5 or len(data) > 255:
                return build_ctrl_pa_resp(frame.seq, CcmPaOp.SET, CcmStatus.INVALID_PARAM)
            if not self.pa_enabled:
                return build_ctrl_pa_resp(frame.seq, CcmPaOp.SET, CcmStatus.UNSUPPORTED)
            # SetCmd refuses what is neither an 81 03 command details TLV nor the D0
            # BER-TLV container a card answers a FETCH with one in.
            if not carries_command_details(data):
                return build_ctrl_pa_resp(frame.seq, CcmPaOp.SET, CcmStatus.INVALID_PARAM)
            self.proactive_armed = data
            self.proactive_tr = None  # setting discards a TR kept from an earlier command
            return build_ctrl_pa_resp(frame.seq, CcmPaOp.SET, CcmStatus.OK)
        if op == int(CcmPaOp.CLEAR):
            if param != 0x00 or data:
                return build_ctrl_pa_resp(frame.seq, CcmPaOp.CLEAR, CcmStatus.INVALID_PARAM)
            if not self.pa_enabled:
                return build_ctrl_pa_resp(frame.seq, CcmPaOp.CLEAR, CcmStatus.UNSUPPORTED)
            self.proactive_armed = None
            self.proactive_tr = None  # the poll switch stays as it is
            return build_ctrl_pa_resp(frame.seq, CcmPaOp.CLEAR, CcmStatus.OK)
        if op == int(CcmPaOp.READ_TR):
            if param != 0x00 or data:
                return build_ctrl_pa_resp(frame.seq, CcmPaOp.READ_TR, CcmStatus.INVALID_PARAM)
            if not self.pa_enabled:
                return build_ctrl_pa_resp(frame.seq, CcmPaOp.READ_TR, CcmStatus.UNSUPPORTED)
            tr = self.proactive_tr or b""
            return build_ctrl_pa_resp(frame.seq, CcmPaOp.READ_TR, CcmStatus.OK, tr=tr)
        if op == int(CcmPaOp.POLL):
            if data or param not in (0x00, 0x01, 0x02):
                return build_ctrl_pa_resp(frame.seq, CcmPaOp.POLL, CcmStatus.INVALID_PARAM)
            if not self.pa_enabled:
                return build_ctrl_pa_resp(frame.seq, CcmPaOp.POLL, CcmStatus.UNSUPPORTED)
            if param != 0x02:
                self.proactive_poll = param == 0x01
            return build_ctrl_pa_resp(
                frame.seq, CcmPaOp.POLL, CcmStatus.OK, poll=self.proactive_poll
            )
        return build_ctrl_pa_resp(frame.seq, CcmPaOp.SET, CcmStatus.INVALID_PARAM)  # unknown op

    async def inject_packet(self, payload: bytes) -> None:
        """Deliver ``payload`` to the host as if the device had notified it."""
        assert self._on_packet is not None
        await self._on_packet(payload)

    def sent_types(self) -> list[CcmMsgType]:
        """Types of every frame sent so far, in order."""
        return [frame.msg_type for frame in self.sent_frames]

    def sent_modes(self) -> list[CcmMode]:
        """Modes of every CTRL_MODE_SET sent so far, in order."""
        return [
            CcmMode(frame.payload[0])
            for frame in self.sent_frames
            if frame.msg_type == CcmMsgType.CTRL_MODE_SET
        ]

    def sent_atrs(self) -> list[bytes]:
        """ATR payloads of every CTRL_ATR_SET sent so far, in order."""
        return [
            frame.payload for frame in self.sent_frames if frame.msg_type == CcmMsgType.CTRL_ATR_SET
        ]

    def sent_apdus(self) -> list[bytes]:
        """APDUs of every CARD_XFER sent so far."""
        return [
            frame.payload for frame in self.sent_frames if frame.msg_type is CcmMsgType.CARD_XFER
        ]

    def sent_pa_frames(self) -> list[CcmFrame]:
        """Every CTRL_PA sent so far, in order."""
        return [frame for frame in self.sent_frames if frame.msg_type is CcmMsgType.CTRL_PA]


def device_factory(
    created: list[MockBleDevice], device_cls: type[MockBleDevice] = MockBleDevice
) -> Callable[..., MockBleDevice]:
    """A ``ble_factory`` that builds ``device_cls`` and appends each one to ``created``."""

    def factory(*args: Any, **kwargs: Any) -> MockBleDevice:
        device = device_cls(*args, **kwargs)
        created.append(device)
        return device

    return factory


async def wait_until(predicate: Callable[[], bool], timeout: float = 2.0) -> None:
    """Wait for ``predicate`` to become true; fails the test if it does not within ``timeout``."""
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() > deadline:
            raise AssertionError(f"condition was not met within {timeout:g}s")
        await asyncio.sleep(0.01)


def cmd_hdr_frame(seq: int, hdr: bytes, sess_id: int = 1) -> bytes:
    """CMD_HDR: the reader sent the 5-byte header of a command."""
    return CcmFrame(CcmMsgType.CMD_HDR, seq, bytes((sess_id,)) + hdr).to_bytes()


def cmd_data_frame(seq: int, data: bytes, sess_id: int = 1) -> bytes:
    """CMD_DATA: the reader sent the command data the bridge asked for."""
    return CcmFrame(CcmMsgType.CMD_DATA, seq, bytes((sess_id,)) + data).to_bytes()


def evt_reset_frame(
    sess_id: int = 1, atr: bytes = DEFAULT_ATR, mode: CcmMode = CcmMode.PROXY
) -> bytes:
    """EVT_RESET: the reader reset the card in its slot, in the mode the device is in."""
    payload = struct.pack(">BIBB", sess_id, 3_571_200, int(mode), len(atr)) + atr
    return CcmFrame(CcmMsgType.EVT_RESET, 0, payload).to_bytes()
