"""BadSIM BLE GATT fragmentation and reassembly layer.

Matches the BadSIM BLE communication protocol specification:
- Device name: ``BadSIM-<serial>``
- Service UUID: ``0000AE30-0000-1000-8000-00805F9B34FB``
- RX Char (Write Without Response): ``0000AE01-0000-1000-8000-00805F9B34FB``
- TX Char (Notify): ``0000AE02-0000-1000-8000-00805F9B34FB``
- Fragment format: ``[total:1B][seq:1B (1..total)][data:0..frag_cap]``
- Payload length range: ``1..512`` bytes
- ``frag_cap = min(att_mtu - 3 - 2, 242)``
"""

from __future__ import annotations

BLE_DEVICE_NAME = "BadSIM-1337"
BLE_SERVICE_UUID = "0000ae30-0000-1000-8000-00805f9b34fb"
BLE_RX_CHAR_UUID = "0000ae01-0000-1000-8000-00805f9b34fb"
BLE_TX_CHAR_UUID = "0000ae02-0000-1000-8000-00805f9b34fb"

BLE_DEFAULT_ATT_MTU = 23
BLE_MAX_ATT_MTU = 247
BLE_MAX_FRAG_CAP = 242
BLE_MAX_PAYLOAD_LEN = 512
BLE_FRAG_HDR_LEN = 2


class BleFramingError(ValueError):
    """Raised when a BLE packet cannot be fragmented."""


def calc_frag_cap(att_mtu: int = BLE_DEFAULT_ATT_MTU) -> int:
    """Calculate maximum data bytes per fragment for a given ATT MTU."""
    cap = min(att_mtu - 3 - BLE_FRAG_HDR_LEN, BLE_MAX_FRAG_CAP)
    if cap < 1:
        raise BleFramingError(f"ATT MTU too small for fragmentation: {att_mtu}")
    return cap


def fragment_packet(payload: bytes, frag_cap: int) -> list[bytes]:
    """Split a complete payload (1..512 bytes) into ``[total][seq][data]`` fragments."""
    if not payload:
        raise BleFramingError("BLE payload must not be empty (1..512 bytes)")
    if len(payload) > BLE_MAX_PAYLOAD_LEN:
        raise BleFramingError(
            f"BLE payload length {len(payload)} exceeds maximum {BLE_MAX_PAYLOAD_LEN}"
        )
    if frag_cap < 1 or frag_cap > BLE_MAX_FRAG_CAP:
        raise BleFramingError(f"frag_cap {frag_cap} out of valid range [1, {BLE_MAX_FRAG_CAP}]")

    chunks = [payload[i : i + frag_cap] for i in range(0, len(payload), frag_cap)]
    total = len(chunks)
    if total > 255:
        raise BleFramingError(f"Fragment count {total} exceeds uint8 maximum 255")

    return [bytes((total, seq)) + chunk for seq, chunk in enumerate(chunks, start=1)]


class BleReassembler:
    """Reassembles ``[total][seq][data...]`` notifications into complete packets."""

    def __init__(self, max_payload_len: int = BLE_MAX_PAYLOAD_LEN) -> None:
        self._max_payload_len = max_payload_len
        self._expected_total: int = 0
        self._expected_seq: int = 0
        self._buf = bytearray()

    def reset(self) -> None:
        """Discard any in-progress partial packet."""
        self._expected_total = 0
        self._expected_seq = 0
        self._buf.clear()

    def feed(self, fragment: bytes) -> bytes | None:
        """Feed one GATT Notify fragment.

        Returns the complete reassembled payload when ``seq == total``, or
        ``None`` if more fragments are needed or the fragment was invalid.
        """
        if len(fragment) < BLE_FRAG_HDR_LEN:
            return None

        total = fragment[0]
        seq = fragment[1]
        data = fragment[BLE_FRAG_HDR_LEN:]

        if total == 0 or seq == 0 or seq > total:
            self.reset()
            return None

        if seq == 1:
            self.reset()
            self._expected_total = total
            self._expected_seq = 1
        else:
            if self._expected_total != total or seq != self._expected_seq:
                self.reset()
                return None

        if len(self._buf) + len(data) > self._max_payload_len:
            self.reset()
            return None

        self._buf.extend(data)

        if seq == total:
            if not self._buf:
                self.reset()
                return None
            packet = bytes(self._buf)
            self.reset()
            return packet

        self._expected_seq += 1
        return None
