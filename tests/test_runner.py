"""Tests for BridgeRunner: start-up, the reconnect loop, shutdown, and the swSIM ATR sync.

The BLE side is ``MockBleDevice``, so these run without Bluetooth.
"""

from __future__ import annotations

import asyncio
import socket
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, closing
from typing import Any

import pytest
from bleak.backends.device import BLEDevice

from badsim_framework.ble_transport import BleTarget
from badsim_framework.ccm_protocol import CcmFrame, CcmMode, CcmMsgType
from badsim_framework.config import BridgeConfig, BridgeMode
from badsim_framework.events import EventKind
from badsim_framework.runner import BleLinkState, BridgeRunner
from tests.fakes import (
    MOCK_ADDRESS,
    MockBleDevice,
    RecordingSink,
    device_factory,
    evt_reset_frame,
    wait_until,
)
from tests.mock_swsim import SWICC_ATR, MockSwSim, start_mock_swsim


class _Running:
    """A runner driven by ``run()`` in a background task, until the test stops it."""

    def __init__(
        self, config: BridgeConfig, device_cls: type[MockBleDevice] = MockBleDevice
    ) -> None:
        self.created: list[MockBleDevice] = []
        self.records = RecordingSink()
        self.states: list[BleLinkState] = []
        self.runner = BridgeRunner(
            config,
            sink=self.records,
            ble_factory=device_factory(self.created, device_cls),
            on_change=self._note_state,
        )
        self._task: asyncio.Task[None] | None = None

    def _note_state(self) -> None:
        self.states.append(self.runner.state)

    @property
    def device(self) -> MockBleDevice:
        return self.created[0]

    @property
    def messages(self) -> list[str]:
        return self.records.messages()

    def start(self) -> None:
        self._task = asyncio.create_task(self.runner.run())

    async def stop(self) -> None:
        if self._task is not None:
            self.runner.request_stop()
            await asyncio.wait_for(self._task, timeout=2.0)
            self._task = None
        self.runner.stop()


@asynccontextmanager
async def _running(
    config: BridgeConfig, device_cls: type[MockBleDevice] = MockBleDevice
) -> AsyncIterator[_Running]:
    run = _Running(config, device_cls)
    run.start()
    try:
        yield run
    finally:
        await run.stop()


class _NotFoundAtFirst(MockBleDevice):
    """Is not there for the first scan."""

    async def connect(self) -> None:
        if not self.connects:
            self.connects += 1
            raise RuntimeError("device not found")
        await super().connect()


class _DropsFirstLink(MockBleDevice):
    """Loses the link shortly after the first connection."""

    async def connect(self) -> None:
        await super().connect()
        if self.connects == 1:
            asyncio.get_running_loop().call_later(0.03, self._drop_link)

    def _drop_link(self) -> None:
        self.is_connected = False
        self.on_disconnect()


class _InDirectMode(MockBleDevice):
    """Is in DIRECT mode, as one left there by an earlier run is: the device saves its mode."""

    mode = CcmMode.DIRECT


class _BackInDirectMode(_DropsFirstLink):
    """Loses the first link and comes back in DIRECT mode, as if it had been switched meanwhile."""

    async def connect(self) -> None:
        await super().connect()
        if self.connects == 2:
            self.mode = CcmMode.DIRECT


class _NotSayingItsMode(MockBleDevice):
    """Answers CTRL_PING with a refusal instead of the state it is in."""

    def _respond(self, frame: CcmFrame) -> CcmFrame | None:
        if frame.msg_type == CcmMsgType.CTRL_PING:
            return CcmFrame(CcmMsgType.CTRL_PONG, frame.seq, bytes((2, 1, 1, 1, 3)))
        return super()._respond(frame)


async def test_runner_starts_the_server_and_sets_up_the_device() -> None:
    async with _running(BridgeConfig(port=0, mode=BridgeMode.DIRECT, timeout_ms=1500)) as run:
        await wait_until(lambda: run.runner.is_connected)
        host, port = run.runner.server.bound_address
        assert run.runner.server.running
        assert run.runner.state is BleLinkState.CONNECTED

        # The device is put into the mode that was asked for and given the proxy timeout...
        assert run.device.sent_modes() == [CcmMode.DIRECT]
        timeouts = [
            frame.payload
            for frame in run.device.sent_frames
            if frame.msg_type == CcmMsgType.CTRL_TIMEOUT_SET
        ]
        assert timeouts == [(1500).to_bytes(2, "big")]
        # ...but keeps its own ATR: no swSIM is connected whose ATR could be pushed.
        assert run.device.sent_atrs() == []

        assert f"swICC server listening on {host}:{port} (slot 0)" in run.messages
        assert "Bridge running, waiting for reader traffic." in run.messages
        assert run.states == [BleLinkState.SCANNING, BleLinkState.CONNECTED]


async def test_runner_without_a_mode_option_runs_in_the_mode_the_device_is_in() -> None:
    async with _running(BridgeConfig(port=0)) as run:
        await wait_until(lambda: "Bridge running, waiting for reader traffic." in run.messages)

        # The device is asked which mode it is in, not told one, and its idle FETCH poll
        # is asked after too.  Its PROXY cannot say whether a rejected command should go
        # to the real card, so that is the default.
        assert run.device.sent_types() == [CcmMsgType.CTRL_PING, CcmMsgType.CTRL_PA]
        assert run.runner.bridge.mode is BridgeMode.PROXY_PASSTHROUGH
        assert "Device is in PROXY mode; running PROXY+PASS" in run.messages
        assert "Proactive poll: OFF" in run.messages


async def test_runner_without_a_mode_option_follows_a_device_left_in_direct() -> None:
    async with _running(BridgeConfig(port=0), _InDirectMode) as run:
        await wait_until(lambda: "Bridge running, waiting for reader traffic." in run.messages)

        assert run.device.sent_types() == [CcmMsgType.CTRL_PING, CcmMsgType.CTRL_PA]
        assert run.runner.bridge.mode is BridgeMode.DIRECT
        assert "Device is in DIRECT mode; running DIRECT" in run.messages


async def test_runner_keeps_its_mode_when_the_device_does_not_say_its_own() -> None:
    async with _running(BridgeConfig(port=0), _NotSayingItsMode) as run:
        await wait_until(lambda: "Bridge running, waiting for reader traffic." in run.messages)
        assert run.runner.bridge.mode is BridgeMode.PROXY_PASSTHROUGH

    # The bridge goes on in the default mode, and does not tell the device one either.
    assert run.device.sent_modes() == []
    assert "Device did not answer CTRL_PING; keeping PROXY+PASS" in run.messages


async def test_runner_stop_leaves_the_device_in_its_mode() -> None:
    run = _Running(BridgeConfig(port=0, mode=BridgeMode.DIRECT))
    run.start()
    await wait_until(lambda: run.runner.is_connected)
    await run.stop()

    # The device keeps the mode it was put into: nothing is sent to it on the way out.
    assert run.device.sent_modes() == [CcmMode.DIRECT]
    assert not run.device.is_connected
    assert run.runner.state is BleLinkState.DISCONNECTED
    assert not run.runner.server.running
    assert run.states[-1] is BleLinkState.DISCONNECTED


async def test_runner_stop_after_following_sends_the_device_nothing_more() -> None:
    async with _running(BridgeConfig(port=0), _InDirectMode) as run:
        await wait_until(lambda: run.runner.bridge.mode is BridgeMode.DIRECT)

    # Followed into DIRECT, and left there: the ping and the poll ask are all the device
    # was ever sent.
    assert run.device.sent_types() == [CcmMsgType.CTRL_PING, CcmMsgType.CTRL_PA]
    assert not run.device.is_connected


async def test_runner_sets_an_asked_for_mode_once() -> None:
    async with _running(BridgeConfig(port=0, mode=BridgeMode.PROXY_PASSTHROUGH)) as run:
        await wait_until(lambda: run.runner.is_connected)
    assert run.device.sent_modes() == [CcmMode.PROXY]
    assert not run.device.is_connected


async def test_runner_retries_after_a_failed_connect() -> None:
    async with _running(BridgeConfig(port=0, reconnect_interval=0.01), _NotFoundAtFirst) as run:
        await wait_until(lambda: run.runner.is_connected)

    assert run.device.connects == 2
    assert "BLE connect failed: device not found; retrying in 0.01s..." in run.messages
    assert run.states[:3] == [
        BleLinkState.SCANNING,
        BleLinkState.RECONNECTING,
        BleLinkState.SCANNING,
    ]


async def test_runner_reconnects_after_the_link_drops() -> None:
    async with _running(BridgeConfig(port=0, reconnect_interval=0.01), _DropsFirstLink) as run:
        await wait_until(lambda: run.device.connects == 2 and run.runner.is_connected)

        # Every link starts with the device being asked for its mode again, and its poll.
        assert run.device.sent_types() == [
            CcmMsgType.CTRL_PING,
            CcmMsgType.CTRL_PA,
            CcmMsgType.CTRL_PING,
            CcmMsgType.CTRL_PA,
        ]
        assert run.states == [
            BleLinkState.SCANNING,
            BleLinkState.CONNECTED,
            BleLinkState.DISCONNECTED,
            BleLinkState.RECONNECTING,
            BleLinkState.SCANNING,
            BleLinkState.CONNECTED,
        ]

    assert "BLE disconnected" in run.records.messages(EventKind.ERROR)
    assert "Reconnecting BLE in 0.01s..." in run.messages
    assert run.messages.count("Bridge running, waiting for reader traffic.") == 2


async def test_runner_follows_the_device_on_every_link() -> None:
    """A device that changed its mode while the link was down is followed into the new one."""

    async with _running(BridgeConfig(port=0, reconnect_interval=0.01), _BackInDirectMode) as run:
        await wait_until(
            lambda: run.device.connects == 2 and run.runner.bridge.mode is BridgeMode.DIRECT
        )

        assert run.device.sent_types() == [
            CcmMsgType.CTRL_PING,
            CcmMsgType.CTRL_PA,
            CcmMsgType.CTRL_PING,
            CcmMsgType.CTRL_PA,
        ]


async def test_runner_puts_an_asked_for_mode_on_every_link() -> None:
    """One that was asked for wins: a device that came back in another mode is put right again."""

    async with _running(
        BridgeConfig(port=0, reconnect_interval=0.01, mode=BridgeMode.DIRECT), _DropsFirstLink
    ) as run:
        await wait_until(lambda: run.device.connects == 2 and run.runner.is_connected)

        assert run.device.sent_modes() == [CcmMode.DIRECT, CcmMode.DIRECT]


async def test_runner_reconnect_now_does_not_wait_out_the_back_off() -> None:
    """A manual reconnect drops the link and reconnects at once, whatever the interval."""

    async with _running(BridgeConfig(port=0, reconnect_interval=30.0)) as run:
        await wait_until(lambda: run.runner.is_connected)
        run.runner.reconnect_now()
        await wait_until(lambda: run.device.connects == 2 and run.runner.is_connected)

    assert run.device.sent_types() == [
        CcmMsgType.CTRL_PING,
        CcmMsgType.CTRL_PA,
        CcmMsgType.CTRL_PING,
        CcmMsgType.CTRL_PA,
    ]


async def test_runner_reconnect_now_skips_the_back_off_after_a_failed_connect() -> None:
    async with _running(BridgeConfig(port=0, reconnect_interval=30.0), _NotFoundAtFirst) as run:
        await wait_until(lambda: "BLE connect failed" in "".join(run.messages))
        run.runner.reconnect_now()
        await wait_until(lambda: run.runner.is_connected)

    assert run.device.connects == 2


async def test_runner_pushes_swsim_atr_on_connect_and_clears_it_on_disconnect() -> None:
    async with _running(BridgeConfig(port=0)) as run:
        await wait_until(lambda: run.runner.is_connected)
        start_mock_swsim(MockSwSim(), run.runner.server)
        await wait_until(lambda: len(run.device.sent_atrs()) == 1)

        # swSIM arriving after the link is up gets the device its ATR right away.
        assert run.device.sent_atrs() == [SWICC_ATR]
        assert f"Synced swSIM ATR ({len(SWICC_ATR)}B) to the device" in run.messages
        assert any(m.startswith("swSIM connected on slot 0 (127.0.0.1:") for m in run.messages)

        assert run.runner.server.disconnect_slot(0)
        await wait_until(lambda: len(run.device.sent_atrs()) == 2)
        # ...and the real card's ATR is handed back when swSIM leaves.
        assert run.device.sent_atrs() == [SWICC_ATR, b""]
        assert "swSIM disconnected from slot 0" in run.messages


@pytest.mark.parametrize("config", [{"sync_atr": False}, {"slot": 1}])
async def test_runner_leaves_the_device_atr_alone_unless_it_serves_that_swsim(
    config: dict[str, Any],
) -> None:
    async with _running(BridgeConfig(port=0, **config)) as run:
        await wait_until(lambda: run.runner.is_connected)
        start_mock_swsim(MockSwSim(), run.runner.server)  # connects to slot 0
        await wait_until(lambda: "swSIM connected on slot 0" in "".join(run.messages))
        # An ATR sync starts with a card reset, which takes longer than this.
        await asyncio.sleep(0.05)
        assert run.device.sent_atrs() == []


#: An ATR that is neither swSIM's nor the real card's: one asked for.
CUSTOM_ATR = bytes.fromhex("3B9F968031")


async def test_runner_pushes_a_custom_atr_on_every_link_without_a_swsim() -> None:
    async with _running(
        BridgeConfig(port=0, reconnect_interval=0.01, custom_atr=CUSTOM_ATR), _DropsFirstLink
    ) as run:
        await wait_until(lambda: len(run.device.sent_atrs()) == 2)

        # Once per link, and for no swSIM: there is none to read an ATR from.
        assert run.device.sent_atrs() == [CUSTOM_ATR, CUSTOM_ATR]
        assert f"Synced custom ATR ({len(CUSTOM_ATR)}B) to the device" in run.messages


async def test_runner_keeps_a_custom_atr_through_swsim_coming_and_going() -> None:
    async with _running(BridgeConfig(port=0, custom_atr=CUSTOM_ATR)) as run:
        await wait_until(lambda: len(run.device.sent_atrs()) == 1)

        # swSIM arriving neither replaces the ATR with its own, nor does leaving clear it.
        start_mock_swsim(MockSwSim(), run.runner.server)
        await wait_until(lambda: "swSIM connected on slot 0" in "".join(run.messages))
        assert run.runner.server.disconnect_slot(0)
        await wait_until(lambda: "swSIM disconnected from slot 0" in "".join(run.messages))
        # An ATR sync starts with a card reset, which takes longer than this.
        await asyncio.sleep(0.05)
        assert run.device.sent_atrs() == [CUSTOM_ATR]


async def test_runner_leaves_a_custom_atr_unpushed_with_no_sync_asked_for() -> None:
    """``sync_atr`` off means nothing is pushed by itself, a custom ATR included."""
    async with _running(BridgeConfig(port=0, sync_atr=False, custom_atr=CUSTOM_ATR)) as run:
        await wait_until(lambda: "Bridge running, waiting for reader traffic." in run.messages)
        assert run.device.sent_atrs() == []


async def test_runner_reports_what_the_device_sends() -> None:
    """The packets the device notifies end up as records, through the bridge."""

    async with _running(BridgeConfig(port=0)) as run:
        await wait_until(lambda: run.runner.is_connected)
        # The reader's GET CHALLENGE, relayed in DIRECT mode's ``dir + cmdLen`` framing.
        await run.device.inject_packet(bytes.fromhex("0100050084000002A2649000"))

    [apdu] = run.records.apdus
    assert apdu.kind.value == "DIRECT"
    assert apdu.resp_data == b"\xa2\x64"


async def test_runner_follows_the_mode_the_traffic_proves_mid_link() -> None:
    """A DIRECT relay watched from PROXY mode puts the bridge in DIRECT, mid-link."""

    async with _running(BridgeConfig(port=0)) as run:
        await wait_until(lambda: "Bridge running, waiting for reader traffic." in run.messages)
        assert run.runner.bridge.mode is BridgeMode.PROXY_PASSTHROUGH

        # The reader's GET CHALLENGE, relayed in DIRECT mode's ``dir + cmdLen`` framing.
        await run.device.inject_packet(bytes.fromhex("0100050084000002A2649000"))
        await wait_until(lambda: run.runner.bridge.mode is BridgeMode.DIRECT)

        # The mode the device speaks for itself is said in the log, and told to the owner.
        assert "Device is in DIRECT mode; running DIRECT (was PROXY+PASS)" in run.messages


async def test_runner_follows_the_mode_a_reset_reports_mid_link() -> None:
    """An EVT_RESET that says DIRECT puts the bridge in DIRECT, mid-link."""

    async with _running(BridgeConfig(port=0)) as run:
        await wait_until(lambda: "Bridge running, waiting for reader traffic." in run.messages)
        assert run.runner.bridge.mode is BridgeMode.PROXY_PASSTHROUGH

        await run.device.inject_packet(evt_reset_frame(mode=CcmMode.DIRECT))
        await wait_until(lambda: run.runner.bridge.mode is BridgeMode.DIRECT)


def test_runner_stop_before_start_only_stops_the_server() -> None:
    runner = BridgeRunner(
        BridgeConfig(port=0), sink=RecordingSink(), ble_factory=device_factory([])
    )
    runner.request_stop()
    runner.stop()  # nothing was started; this must not raise
    assert not runner.server.running


async def test_runner_run_starts_the_server_when_start_was_not_called() -> None:
    runner = BridgeRunner(
        BridgeConfig(port=0), sink=RecordingSink(), ble_factory=device_factory([])
    )
    task = asyncio.create_task(runner.run())
    try:
        await wait_until(lambda: runner.is_connected)
        assert runner.server.running
    finally:
        runner.request_stop()
        await asyncio.wait_for(task, timeout=2.0)
        runner.stop()


# -- Choosing a device out of the list ----------------------------------------------


class _RefusesLink(MockBleDevice):
    """Is there to be found, but will not be linked to."""

    async def connect(self) -> None:
        raise RuntimeError("GATT error")


class _SlowToLink(MockBleDevice):
    """Takes forever to link to, long enough for a choice of another device to cut it short."""

    async def connect_to(self, device: BLEDevice) -> None:
        if device.address == MOCK_ADDRESS:
            self.linked_to.append(device)
            await asyncio.sleep(30)
            await self.connect()
        else:
            await super().connect_to(device)


#: Another device of ours, a test puts in range next to the mock one.
OTHER_ADDRESS = "AA:BB:CC:DD:EE:02"


async def test_runner_with_no_device_named_lists_the_ones_in_range_until_one_is_chosen() -> None:
    """No device asked for: nothing is tried, and the one to link to is chosen out of the list."""
    async with _running(BridgeConfig(port=0, device_name=None, reconnect_interval=0.01)) as run:
        await wait_until(lambda: run.runner.choosing)
        assert run.runner.state is BleLinkState.CHOOSING
        assert run.runner.target is None
        assert run.runner.target_label == ""
        assert run.device.discovery.scanning
        await asyncio.sleep(0.03)
        assert run.device.linked_to == []  # nothing is gone for by itself

        run.device.discovery.see("Another reader", OTHER_ADDRESS, candidate=True)
        assert [device.name for device in run.runner.devices] == [
            "BadSIM-1337",
            "Another reader",
        ]

        # With nothing to go back to, the list cannot be put away, and an address that is
        # not in it is no choice: the list is had again, without it.
        run.runner.hide_devices()
        assert run.runner.choosing
        told = len(run.states)
        assert run.runner.choose_device("AA:BB:CC:DD:EE:FF") is False
        assert len(run.states) == told + 1
        assert run.runner.choosing

        assert run.runner.choose_device(OTHER_ADDRESS) is True
        await wait_until(lambda: run.runner.is_connected)
        assert not run.runner.choosing
        assert [device.address for device in run.device.linked_to] == [OTHER_ADDRESS]
        assert run.runner.target_label == f"Another reader ({OTHER_ADDRESS})"


async def test_runner_goes_back_to_the_device_chosen_beside_one_of_the_same_name() -> None:
    """Once linked, that very device is the one gone back to: told apart by its address."""
    async with _running(
        BridgeConfig(port=0, device_name=None, reconnect_interval=0.01), _DropsFirstLink
    ) as run:
        run.device.discovery.see("BadSIM-1337", OTHER_ADDRESS)  # the chosen one's twin
        assert run.runner.choose_device(OTHER_ADDRESS) is True
        await wait_until(lambda: run.device.connects == 2 and run.runner.is_connected)

        # Both links went to the twin chosen, not to the one that was in range first.
        assert [device.address for device in run.device.linked_to] == [OTHER_ADDRESS] * 2
        assert run.runner.target == BleTarget("BadSIM-1337", OTHER_ADDRESS)
        assert not run.runner.choosing  # a dropped link is no reason to ask again


async def test_runner_goes_back_by_address_once_linked_by_name() -> None:
    """Asked for by name, the first link may go to either of two so called; the next goes back."""
    async with _running(BridgeConfig(port=0, reconnect_interval=0.01), _DropsFirstLink) as run:
        run.device.discovery.see("BadSIM-1337", OTHER_ADDRESS)  # a twin of the mock device
        await wait_until(lambda: run.device.connects == 2 and run.runner.is_connected)

        assert [device.address for device in run.device.linked_to] == [MOCK_ADDRESS] * 2
        assert "Scanning for BLE device 'BadSIM-1337 (AA:BB:CC:DD:EE:01)'..." in run.messages


async def test_runner_puts_the_list_up_while_nothing_was_linked_yet() -> None:
    """A try that fails before any link was made puts the choice to the user.

    The device asked for goes on being tried behind the list; a link takes the list down.
    """
    async with _running(BridgeConfig(port=0, reconnect_interval=30.0), _NotFoundAtFirst) as run:
        await wait_until(lambda: run.runner.choosing)
        assert run.runner.connect_error == "device not found"
        assert run.runner.target is not None
        assert run.device.discovery.scanning  # the list goes on filling meanwhile

        run.runner.reconnect_now()
        await wait_until(lambda: run.runner.is_connected)
        assert not run.runner.choosing
        assert run.runner.connect_error is None


async def test_runner_does_not_try_again_a_device_that_could_not_be_linked() -> None:
    """A choice that came to nothing is not retried unasked: the list stays up, saying why."""
    async with _running(
        BridgeConfig(port=0, device_name=None, reconnect_interval=0.01), _RefusesLink
    ) as run:
        await wait_until(lambda: run.runner.choosing)
        assert run.runner.choose_device(MOCK_ADDRESS) is True
        await wait_until(lambda: run.runner.connect_error == "GATT error")

        await wait_until(lambda: run.runner.state is BleLinkState.CHOOSING)
        await asyncio.sleep(0.03)
        assert len(run.device.linked_to) == 1  # tried once, and then left to the user
        assert run.runner.target is None
        assert run.runner.choosing
        assert "BLE connect failed: GATT error; choose a device from the list" in run.messages


async def test_runner_leaves_the_list_down_once_anything_was_linked() -> None:
    """A link that drops is retried silently, list or no list: the list comes up when asked for."""
    async with _running(BridgeConfig(port=0, reconnect_interval=0.01, scan_timeout=0.05)) as run:
        await wait_until(lambda: run.runner.is_connected)

        # Linked already: the list comes up on request, the scan started from the link.
        run.runner.show_devices()
        assert run.runner.choosing
        await wait_until(lambda: run.device.discovery.scanning)
        assert run.runner.is_connected
        run.runner.hide_devices()
        assert not run.runner.choosing
        await wait_until(lambda: not run.device.discovery.scanning)

        # The device goes out of range: gone back to all the same, and nothing is asked.
        run.device.is_connected = False
        run.device.discovery.gone(MOCK_ADDRESS)
        run.device.on_disconnect()
        await wait_until(lambda: run.runner.connect_error is not None)
        await asyncio.sleep(0.03)
        assert not run.runner.choosing
        assert run.runner.target.address == MOCK_ADDRESS
        assert (
            f"BLE connect failed: BLE device with address {MOCK_ADDRESS} not found; "
            "retrying in 0.01s..."
        ) in run.messages
        assert run.runner.devices == ()  # and nothing of the list is carried along

        # Asked for all the same, it comes up; with a device to go back to, it goes away.
        run.runner.show_devices()
        assert run.runner.choosing
        run.runner.hide_devices()
        assert not run.runner.choosing


async def test_runner_a_choice_while_linked_switches_to_that_device() -> None:
    async with _running(BridgeConfig(port=0, reconnect_interval=0.01)) as run:
        await wait_until(lambda: run.runner.is_connected)
        run.device.discovery.see("Other reader", OTHER_ADDRESS, candidate=True)

        assert run.runner.choose_device(OTHER_ADDRESS) is True
        await wait_until(lambda: run.device.connects == 2 and run.runner.is_connected)

        # The link to the first device made way, and it is the other one gone back to from now on.
        assert [device.address for device in run.device.linked_to] == [MOCK_ADDRESS, OTHER_ADDRESS]
        assert run.runner.target == BleTarget("Other reader", OTHER_ADDRESS)


async def test_runner_a_choice_cuts_short_the_try_under_way() -> None:
    """Choosing a device while another is being linked to: that try gives way at once."""
    run = _Running(BridgeConfig(port=0, reconnect_interval=0.01), _SlowToLink)
    run.device.discovery.see("Other reader", OTHER_ADDRESS, candidate=True)
    run.start()
    try:
        await wait_until(
            lambda: [device.address for device in run.device.linked_to] == [MOCK_ADDRESS]
        )
        assert not run.runner.is_connected

        assert run.runner.choose_device(OTHER_ADDRESS) is True
        # Long before the slow try would have come to anything, the chosen device is linked to.
        await wait_until(lambda: run.runner.is_connected)
        assert run.device.linked_to[-1].address == OTHER_ADDRESS
    finally:
        await run.stop()


async def test_runner_offline_wants_no_link_and_holds_the_list_down() -> None:
    """No link wanted: nothing is scanned for, the list is down, and the loop sits in
    the offline state until something asks for a link again."""
    async with _running(BridgeConfig(port=0, device_name=None, reconnect_interval=0.01)) as run:
        await wait_until(lambda: run.runner.choosing)
        assert run.device.discovery.scanning

        run.runner.go_offline()
        await wait_until(lambda: run.runner.state is BleLinkState.OFFLINE)
        assert not run.runner.choosing  # the list goes down: the choice is "no link"
        assert not run.device.discovery.scanning
        assert not run.device.linked_to
        await asyncio.sleep(0.05)
        assert run.runner.state is BleLinkState.OFFLINE  # it stays put
        assert not run.device.discovery.scanning

        # Asking for the list is asking for a link again: the scan comes back.
        run.runner.show_devices()
        await wait_until(lambda: run.device.discovery.scanning)
        assert run.runner.choosing


async def test_runner_offline_drops_the_link_it_has() -> None:
    """Offline from a link up: the link is ended, and none is looked for after it."""
    async with _running(BridgeConfig(port=0, reconnect_interval=0.01)) as run:
        await wait_until(lambda: run.runner.is_connected)

        run.runner.go_offline()
        await wait_until(lambda: not run.device.is_connected)
        await wait_until(lambda: run.runner.state is BleLinkState.OFFLINE)
        assert not run.device.discovery.scanning
        connects = run.device.connects
        await asyncio.sleep(0.05)
        assert run.device.connects == connects  # none is gone for unasked


async def test_runner_offline_ends_when_a_device_is_chosen() -> None:
    """Offline is no bar to a choice made after it: the device is linked to at once."""
    async with _running(BridgeConfig(port=0, device_name=None, reconnect_interval=0.01)) as run:
        await wait_until(lambda: run.runner.choosing)
        run.device.discovery.see("Another reader", OTHER_ADDRESS, candidate=True)
        run.runner.go_offline()
        await wait_until(lambda: run.runner.state is BleLinkState.OFFLINE)

        assert run.runner.choose_device(OTHER_ADDRESS) is True
        await wait_until(lambda: run.runner.is_connected)
        assert run.runner.state is BleLinkState.CONNECTED


async def test_runner_started_offline_is_offline_from_the_first_moment() -> None:
    """``--offline`` asks for no link from the start: the list never comes up."""
    runner = BridgeRunner(
        BridgeConfig(port=0, device_name=None, offline=True),
        sink=RecordingSink(),
        ble_factory=device_factory([], MockBleDevice),
    )
    try:
        assert runner.state is BleLinkState.OFFLINE  # said before the loop even runs
        task = asyncio.create_task(runner.run())
        await wait_until(lambda: runner.state is BleLinkState.OFFLINE)
        await asyncio.sleep(0.05)
        assert not runner.choosing

        runner.reconnect_now()  # `r`: a link asked for again
        await wait_until(lambda: runner.choosing)
    finally:
        runner.request_stop()
        await asyncio.wait_for(task, timeout=2.0)
        runner.stop()


# -- The swSIM link (the swICC server's address, and listening on it) -----------------


def _free_port() -> int:
    """A port nothing holds right now, for a move of the server's address."""
    with closing(socket.socket()) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def test_runner_reconfigure_swsim_moves_the_server_to_the_address_given() -> None:
    config = BridgeConfig(port=0)
    async with _running(config) as run:
        await wait_until(lambda: run.runner.server.running)
        port = _free_port()

        run.runner.reconfigure_swsim("127.0.0.1", port, listen=True)

        assert (run.runner.server.host, run.runner.server.port) == ("127.0.0.1", port)
        assert (config.host, config.port) == ("127.0.0.1", port)
        assert run.runner.server.running
        assert run.runner.server.bound_address == ("127.0.0.1", port)
        assert run.runner.swsim_error is None
        assert "swSIM connected on slot" not in "".join(run.messages)


async def test_runner_reconfigure_swsim_listening_on_the_same_address_asks_for_nothing() -> None:
    """The very address it is on already: no stop, no start, and the swSIM stays."""
    async with _running(BridgeConfig(port=0)) as run:
        await wait_until(lambda: run.runner.server.running)
        host, port = run.runner.server.bound_address
        start_mock_swsim(MockSwSim(), run.runner.server)
        await wait_until(lambda: run.runner.server.get_session(0) is not None)
        session = run.runner.server.get_session(0)

        run.runner.reconfigure_swsim(host, port, listen=True)

        assert run.runner.server.get_session(0) is session  # the very session, still on
        assert run.runner.server.running


async def test_runner_reconfigure_swsim_disconnect_stops_the_server_and_drops_the_swsim() -> None:
    async with _running(BridgeConfig(port=0)) as run:
        await wait_until(lambda: run.runner.server.running)
        host, port = run.runner.server.bound_address
        start_mock_swsim(MockSwSim(), run.runner.server)
        await wait_until(lambda: "swSIM connected on slot 0" in "".join(run.messages))

        run.runner.reconfigure_swsim(host, port, listen=False)

        assert not run.runner.server.running
        await wait_until(lambda: run.runner.server.get_session(0) is None)
        assert "swSIM disconnected from slot 0" in run.messages

        # And listening again on it takes the server back up.
        run.runner.reconfigure_swsim(host, port, listen=True)
        assert run.runner.server.running


async def test_runner_reconfigure_swsim_reports_an_address_it_cannot_listen_on() -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        taken_host, taken_port = taken.getsockname()[:2]
        async with _running(BridgeConfig(port=0)) as run:
            await wait_until(lambda: run.runner.server.running)

            run.runner.reconfigure_swsim(str(taken_host), int(taken_port), listen=True)

            # The link is offline — nothing listens — but the address asked for is what the
            # status shows, and the runner went on running regardless.
            assert not run.runner.server.running
            assert run.runner.swsim_error is not None
            assert run.runner.server.bound_address == (str(taken_host), int(taken_port))
            assert run.runner.config.host == str(taken_host)
            assert run.runner.config.port == int(taken_port)


async def test_runner_starts_into_swsim_offline_when_the_port_is_taken() -> None:
    with socket.socket() as taken:
        taken.bind(("127.0.0.1", 0))
        taken.listen(1)
        taken_host, taken_port = taken.getsockname()[:2]
        async with _running(
            BridgeConfig(host=str(taken_host), port=int(taken_port), device_name=None, offline=True)
        ) as run:
            # The runner's task binds when the loop first runs it; wait for it to fail.
            await wait_until(lambda: run.runner.swsim_error is not None)
            assert not run.runner.server.running
            assert any(
                message.startswith(f"swICC server cannot listen on {taken_host}:{taken_port}")
                for message in run.messages
            )

            # The dialog's fix works from here too: another address is listened on.
            port = _free_port()
            run.runner.reconfigure_swsim(str(taken_host), port, listen=True)
            assert run.runner.server.running
            assert run.runner.swsim_error is None
