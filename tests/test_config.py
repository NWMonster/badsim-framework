"""Tests for the bridge configuration shared by the console CLI and the TUI."""

from __future__ import annotations

from badsim_framework.ble_framing import BLE_DEVICE_NAME
from badsim_framework.ccm_protocol import CcmMode
from badsim_framework.config import BRIDGE_MODES, BridgeConfig, BridgeMode
from badsim_framework.protocol import DEFAULT_HOST, DEFAULT_PORT


def test_bridge_modes_decide_the_device_mode_and_the_passthrough_policy() -> None:
    assert BridgeMode.PROXY_PASSTHROUGH.ccm_mode is CcmMode.PROXY
    assert BridgeMode.PROXY_PASSTHROUGH.passthrough_on_6f00 is True
    assert BridgeMode.PROXY.ccm_mode is CcmMode.PROXY
    assert BridgeMode.PROXY.passthrough_on_6f00 is False
    assert BridgeMode.DIRECT.ccm_mode is CcmMode.DIRECT
    assert BridgeMode.DIRECT.passthrough_on_6f00 is False


def test_bridge_modes_are_spelled_as_on_the_command_line() -> None:
    assert BridgeMode("proxy-passthrough") is BridgeMode.PROXY_PASSTHROUGH
    assert BridgeMode("proxy") is BridgeMode.PROXY
    assert BridgeMode("direct") is BridgeMode.DIRECT
    assert [mode.label for mode in BRIDGE_MODES] == ["PROXY+PASS", "PROXY", "DIRECT"]


def test_bridge_mode_following_the_device() -> None:
    # The device cannot tell the two PROXY modes apart, so its PROXY is the default one.
    assert BridgeMode.following(CcmMode.PROXY) is BridgeMode.PROXY_PASSTHROUGH
    assert BridgeMode.following(CcmMode.DIRECT) is BridgeMode.DIRECT


def test_bridge_config_defaults() -> None:
    config = BridgeConfig()
    assert (config.host, config.port, config.slot) == (DEFAULT_HOST, DEFAULT_PORT, 0)
    assert config.device_name == BLE_DEVICE_NAME
    # No mode of its own: the bridge runs in whatever mode the device is in.
    assert config.mode is None
    assert (config.sync_atr, config.fallback_passthrough, config.verbose) == (True, True, False)
    assert (config.address, config.timeout_ms, config.capture_path) == (None, None, None)
    # No custom ATR: the device gets swSIM's own, where a swSIM is served.
    assert config.custom_atr == b""
