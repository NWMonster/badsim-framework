"""Client framework of the BadSIM project: a swICC server with a bridge to the BadSIM BLE
device, and a card dumper that dumps a physical SIM as swSIM disk JSON.

The package is layered; a module imports only the ones listed before it:

* :mod:`~badsim_framework.protocol`, :mod:`~badsim_framework.session`,
  :mod:`~badsim_framework.handler`, :mod:`~badsim_framework.server` -- the swICC TCP server
  swSIM connects to.  What this package exports at top level is this server's API.
* :mod:`~badsim_framework.apdu` -- what APDU instructions and status words are called.
* :mod:`~badsim_framework.ble_framing`, :mod:`~badsim_framework.ble_transport`,
  :mod:`~badsim_framework.ccm_protocol` -- how to talk to the device: packets over BLE,
  and the frames inside them.
* :mod:`~badsim_framework.ccm_channel` -- request/response exchanges with the device.
* :mod:`~badsim_framework.events` -- the records the bridge reports, and the sink it reports
  them through.
* :mod:`~badsim_framework.bridge` -- joins the two sides: the device's reader traffic is answered
  by swSIM, and whatever happens becomes a record.
* :mod:`badsim_framework.fileinfo` -- what the specifications say of the card's files: pySim's
  file tree, read once, names a file by where it sits and lays out its content.  It imports
  no other module of the package.
* :mod:`~badsim_framework.apdu_fs` -- the card's file hierarchy, grown out of the exchanges: what
  was selected, and the reads and writes that followed, on which logical channel.  A file is a
  path of ids; the names come from :mod:`~badsim_framework.fileinfo`.
* :mod:`~badsim_framework.config`, :mod:`~badsim_framework.runner` -- how a bridge is configured and
  run: server, BLE link, reconnecting.
* :mod:`~badsim_framework.console`, :mod:`~badsim_framework.pcapng`, :mod:`badsim_framework.tui`,
  :mod:`badsim_framework.web` -- what becomes of the records: terminal lines, a capture file,
  the interactive terminal and browser front ends.
* :mod:`badsim_framework.card` -- reading the files of the physical card: behind the BLE
  device, or in a PC/SC reader; nothing to do with swICC.
* :mod:`badsim_framework.cli` -- the two command lines built on all that.

``README.md`` has the picture as a whole.
"""

from badsim_framework.handler import SwiccServerHandler
from badsim_framework.protocol import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    MAX_CLIENT_SLOTS,
    SWICC_BUF_MAX,
    SWICC_DATA_MAX,
    SwiccContact,
    SwiccDisconnectedError,
    SwiccError,
    SwiccNetCtrl,
    SwiccNetMessage,
    SwiccProtocolError,
    recv_exact,
    recv_message,
    send_message,
)
from badsim_framework.server import SwiccServer
from badsim_framework.session import SwiccCardSession

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "MAX_CLIENT_SLOTS",
    "SWICC_BUF_MAX",
    "SWICC_DATA_MAX",
    "SwiccCardSession",
    "SwiccContact",
    "SwiccDisconnectedError",
    "SwiccError",
    "SwiccNetCtrl",
    "SwiccNetMessage",
    "SwiccProtocolError",
    "SwiccServer",
    "SwiccServerHandler",
    "recv_exact",
    "recv_message",
    "send_message",
]
