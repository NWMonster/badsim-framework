"""The physical card in a PC/SC reader of this machine, instead of behind the BLE device.

pyscard (``smartcard``) is imported only when a reader is asked for: the rest of the
package, the bridge included, runs without it.

* :func:`list_readers` -- the PC/SC readers this machine offers.
* :class:`PcscCardChannel` -- the transport of one card in one of them.  It speaks the
  ``xfer`` term of :class:`~badsim_framework.card.access.ApduTransport`, so that
  :class:`~badsim_framework.card.access.PhysicalCard` can be given either it or a
  :class:`~badsim_framework.ccm_channel.CcmControlChannel`.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from typing import Any

from badsim_framework.card.errors import CardError

logger = logging.getLogger(__name__)


def list_readers() -> list[str]:
    """The names of the PC/SC readers this machine offers, in PC/SC's own order.

    Raises:
        CardError: When pyscard is not installed, or no reader is there, or the PC/SC
            service is not running.
    """
    try:
        from smartcard.Exceptions import NoReadersException
        from smartcard.System import readers
    except ImportError as exc:
        raise CardError(
            "pyscard is not installed; install it (e.g. 'uv pip install pyscard') "
            "to read from a PC/SC reader"
        ) from exc
    try:
        found = readers()
    except NoReadersException as exc:
        raise CardError("No PC/SC reader found on this machine") from exc
    except Exception as exc:  # the PC/SC service not running, and its kin
        raise CardError(f"Could not list PC/SC readers: {exc}") from exc
    if not found:
        raise CardError("No PC/SC reader found on this machine")
    return [str(r) for r in found]


def _exc_str(exc: BaseException) -> str:
    """What pyscard reports, without its traceback-worthy wrapper classes."""
    text = str(exc).strip()
    return text or exc.__class__.__name__


def _open_connection(reader: str) -> Any:
    """A fresh card connection for ``reader`` (blocking; pyscard is not async).

    ``PCSCCardConnection`` directly, rather than through ``CardRequest``: the request's
    SCARDCONTEXT does not outlive it, and its answer's connection is left against a
    context that is already gone ("Context already released").  Whether a card is in the
    reader is found out when the channel connects, not here.
    """
    from smartcard.pcsc.PCSCCardConnection import PCSCCardConnection

    return PCSCCardConnection(reader)


class PcscCardChannel:
    """The card in one PC/SC reader, chosen by its name or by its index in the list.

    As a transport it is the counterpart of the CCM channel behind BLE: one ``xfer`` per
    APDU, no request numbering, and no packets arriving outside a request.  Whether a
    card is in the reader is found out on connecting.
    """

    def __init__(self, reader: str | int) -> None:
        """``reader`` is a reader name from :func:`list_readers`, or its 0-based index."""
        self.reader = reader
        self._conn: Any = None
        self._lock = asyncio.Lock()

    @property
    def is_connected(self) -> bool:
        return self._conn is not None

    async def connect(self) -> None:
        """Open the reader and power the card in it; raises ``CardError`` when none is in."""
        reader = await self._resolve_reader()
        try:
            conn = await asyncio.to_thread(_open_connection, reader)
        except Exception as exc:
            raise CardError(f"Could not open PC/SC reader '{reader}': {_exc_str(exc)}") from exc
        try:
            await asyncio.to_thread(conn.connect)
        except Exception as exc:

            def _close() -> None:
                with contextlib.suppress(Exception):
                    conn.disconnect()
                with contextlib.suppress(Exception):
                    conn.release()

            await asyncio.to_thread(_close)
            reason = _exc_str(exc) or "no card in the reader"
            raise CardError(f"Could not reset the card in '{reader}': {reason}") from exc
        self._conn = conn
        self.reader = reader
        protocol = "T=0/T=1 (reader's choice)"
        atr = ""
        with contextlib.suppress(Exception):
            from smartcard.util import toHexString

            protocol = conn.getProtocol()
            atr = toHexString(conn.getATR())
        logger.info("PC/SC connected: reader='%s', protocol=%s, ATR=%s", reader, protocol, atr)

    async def disconnect(self) -> None:
        """Give the connection back; further ``xfer`` calls are errors until reconnected."""
        conn, self._conn = self._conn, None
        if conn is not None:

            def _close() -> None:
                with contextlib.suppress(Exception):
                    conn.disconnect()
                with contextlib.suppress(Exception):
                    conn.release()  # the SCARDCONTEXT the connection established

            await asyncio.to_thread(_close)

    async def xfer(self, apdu: bytes, timeout: float = 10.0) -> tuple[bytes, bytes]:
        """One APDU exchange with the card: returns ``(resp_data, sw)``.

        Raises:
            CardError: When the card or reader does not answer, or the answer is broken.
        """
        async with self._lock:
            conn = self._conn
            if conn is None:
                raise CardError("PC/SC reader is not connected")
            try:
                fut = asyncio.get_running_loop().run_in_executor(None, conn.transmit, list(apdu))
                data, sw1, sw2 = await asyncio.wait_for(fut, timeout=timeout)
            except TimeoutError as exc:
                raise CardError(f"PC/SC transmit timed out after {timeout:.1f}s") from exc
            except Exception as exc:
                raise CardError(f"PC/SC transmit failed: {_exc_str(exc)}") from exc
        if sw1 < 0 or sw1 > 255 or sw2 < 0 or sw2 > 255:
            raise CardError(f"PC/SC transmit returned a broken answer for {apdu.hex().upper()}")
        return bytes(data), bytes((sw1, sw2))

    async def _resolve_reader(self) -> str:
        """The reader name, when ``self.reader`` is an index into :func:`list_readers`."""
        if isinstance(self.reader, str):
            return self.reader
        names = list_readers()
        try:
            return names[self.reader]
        except IndexError as exc:
            raise CardError(
                f"PC/SC reader #{self.reader} does not exist ({len(names)} found)"
            ) from exc
