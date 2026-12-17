"""The device's proactive command hijack: the CTRL_PA control message (0x25).

The device arms a custom proactive command on request, then offers it to the reader in
place of one of the real card's own ``9000`` answers, delivers it on the reader's FETCH,
and keeps the TERMINAL RESPONSE the reader sends back for the one exchange that asked
for it.  Everything here is the wire side of that: the ``CTRL_PA`` requests to send,
and what the device's ``CTRL_PA_RESP`` answers mean.

One request carries one of four sub-operations — set, clear, read the kept TR, poll
switch — and the answer's shape follows the operation: a bare status for set and
clear, ``trLen`` plus the TR itself for a read, the switch as it now is for a poll.
The other way of driving the same state, the reader-side ``F0 12`` local commands,
shares it; whichever was written last is the one in effect.

The hijack answers as its own protocol frames, never as DIRECT-mode relay traces
(``dir + cmdLen`` prefix): the exchange is invisible to the relayed command flow, and
shows up as ``CTRL`` lines rather than APDU rows.
"""

from __future__ import annotations

#: The command data of one set request: at least the command details TLV, at most
#: what a single CTRL_PA payload can carry.
_MIN_CMD_LEN = 5
_MAX_CMD_LEN = 255

#: The empty proactive command the poll offers the reader: MORE TIME, which the
#: protocol lets the device send without changing anything the reader keeps.
_POLL_NOOP_CMD = bytes((0x81, 0x03, 0x01, 0x02, 0x00))


def parse_proactive_hex(text: str) -> bytes:
    """The bytes of a proactive command typed as hex, or an empty one.

    ``8103010200``, ``81 03 01 02 00`` and ``81:03:01:02:00`` all read the same, so that
    a command can be pasted the way it is written anywhere else.  Only the hex is judged
    here, plus the 5..255 bytes one CTRL_PA request can carry: whether the bytes are a
    command the device arms is its call, and it says so on the arm itself.

    Raises:
        ValueError: If ``text`` is not hex, or is not one request's worth of bytes.
    """
    compact = text.strip().replace(" ", "").replace(":", "")
    try:
        cmd = bytes.fromhex(compact)
    except ValueError as exc:
        raise ValueError(f"Invalid proactive command hex: {text.strip()!r}") from exc
    if not (_MIN_CMD_LEN <= len(cmd) <= _MAX_CMD_LEN):
        raise ValueError(f"Proactive command must be 5..255 bytes (got {len(cmd)})")
    return cmd
